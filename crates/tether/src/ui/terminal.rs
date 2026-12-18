//! Terminal sessions: the other computer's command line, drawn from a
//! vt100 screen in a monospace grid.

use super::{
    remote::RemoteWindow,
    theme::{Theme, c, font},
    widgets::MONO,
};
use gpui::{
    Bounds, Context, Div, FontWeight, HighlightStyle, Hsla, KeyDownEvent, Pixels, StyledText, Window, canvas, div,
    prelude::*, px, rgb,
};
use std::{cell::Cell, rc::Rc};
use tether_proto::msg::Msg;

/// Text size in the terminal.
const SIZE: f32 = 13.;
/// Line height as a multiple of the text size.
const LINE: f32 = 1.35;
/// Lines kept above the screen.
const SCROLLBACK: usize = 2000;
const FG: u32 = 0xe6e6e6;
const BG: u32 = 0x161616;

pub(super) struct TermView {
    parser: vt100::Parser,
    /// Columns and rows last sent to the other computer.
    sent: Option<(u16, u16)>,
    /// Where the grid was last painted.
    area: Rc<Cell<Option<Bounds<Pixels>>>>,
    /// The shell ended: why, to show at the bottom.
    pub(super) ended: Option<String>,
    /// Lines scrolled back from the bottom.
    scroll: usize,
}

impl TermView {
    pub(super) fn new() -> Self {
        TermView { parser: vt100::Parser::new(24, 80, SCROLLBACK), sent: None, area: Rc::new(Cell::new(None)), ended: None, scroll: 0 }
    }

    pub(super) fn feed(&mut self, data: &[u8]) {
        self.parser.process(data);
        // New output brings the view back to the bottom.
        if self.scroll != 0 {
            self.scroll = 0;
            self.parser.screen_mut().set_scrollback(0);
        }
    }

    /// Bytes to send for a key press, if it types anything.
    pub(super) fn key(&self, ev: &KeyDownEvent) -> Option<Vec<u8>> {
        let k = &ev.keystroke;
        let m = k.modifiers;
        let app_cursor = self.parser.screen().application_cursor();
        // Copy and paste stay with this computer.
        if m.platform {
            return None;
        }
        if let Some(b) = crate::term::key_bytes(&k.key, m.control, m.alt, m.shift, app_cursor) {
            return Some(b);
        }
        let t = k.key_char.as_ref().filter(|t| !t.is_empty())?;
        let mut b = Vec::new();
        if m.alt {
            b.push(0x1b);
        }
        b.extend_from_slice(t.as_bytes());
        Some(b)
    }

    fn scroll_by(&mut self, lines: i32) {
        let s = (self.scroll as i32 + lines).max(0) as usize;
        self.parser.screen_mut().set_scrollback(s);
        // vt100 stops at the oldest line it keeps.
        self.scroll = self.parser.screen().scrollback();
    }

    /// Columns and rows that fit, from the painted area and the font.
    fn fit(&self, window: &Window) -> Option<(u16, u16)> {
        let b = self.area.get()?;
        let ts = window.text_system();
        let id = ts.resolve_font(&gpui::font(MONO));
        let w = ts.em_advance(id, px(SIZE)).ok()?;
        let cols = (f32::from(b.size.width) / f32::from(w)).floor() as u16;
        let rows = (f32::from(b.size.height) / (SIZE * LINE)).floor() as u16;
        Some((cols.clamp(2, 1000), rows.clamp(2, 500)))
    }
}

/// An xterm color as RGB.
fn color(c: vt100::Color, default: u32) -> u32 {
    const BASE: [u32; 16] = [
        0x1e1e1e, 0xe05561, 0x8cc265, 0xd18f52, 0x4aa5f0, 0xc162de, 0x42b3c2, 0xd7dae0, 0x5c6370, 0xff616e, 0xa5e075, 0xf0a45d,
        0x4dc4ff, 0xde73ff, 0x4cd1e0, 0xffffff,
    ];
    match c {
        vt100::Color::Default => default,
        vt100::Color::Rgb(r, g, b) => (r as u32) << 16 | (g as u32) << 8 | b as u32,
        vt100::Color::Idx(i) if i < 16 => BASE[i as usize],
        vt100::Color::Idx(i) if i < 232 => {
            let i = i as u32 - 16;
            let v = |n: u32| if n == 0 { 0 } else { 55 + n * 40 };
            v(i / 36) << 16 | v(i / 6 % 6) << 8 | v(i % 6)
        }
        vt100::Color::Idx(i) => {
            let g = 8 + (i as u32 - 232) * 10;
            g << 16 | g << 8 | g
        }
    }
}

fn hsla(v: u32) -> Hsla {
    rgb(v).into()
}

/// One screen row as text with its colors, and the cursor drawn in.
fn row_text(screen: &vt100::Screen, row: u16, cols: u16, cursor: Option<u16>) -> StyledText {
    let mut text = String::new();
    let mut runs: Vec<(std::ops::Range<usize>, HighlightStyle)> = Vec::new();
    for col in 0..cols {
        let Some(cell) = screen.cell(row, col) else { break };
        if cell.is_wide_continuation() {
            continue;
        }
        let start = text.len();
        let s = cell.contents();
        text.push_str(if s.is_empty() { " " } else { s });
        let (mut fg, mut bg) = (color(cell.fgcolor(), FG), color(cell.bgcolor(), BG));
        if cell.inverse() != (cursor == Some(col)) {
            std::mem::swap(&mut fg, &mut bg);
        }
        let style = HighlightStyle {
            color: (fg != FG).then(|| hsla(fg)),
            background_color: (bg != BG).then(|| hsla(bg)),
            font_weight: cell.bold().then_some(FontWeight::BOLD),
            font_style: cell.italic().then_some(gpui::FontStyle::Italic),
            underline: cell.underline().then(|| gpui::UnderlineStyle { thickness: px(1.), ..Default::default() }),
            ..Default::default()
        };
        if style != HighlightStyle::default() {
            match runs.last_mut() {
                Some((r, s)) if r.end == start && *s == style => r.end = text.len(),
                _ => runs.push((start..text.len(), style)),
            }
        }
    }
    StyledText::new(text).with_highlights(runs)
}

impl RemoteWindow {
    pub(super) fn terminal_tab(&mut self, idx: usize, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let s = &mut self.tabs[idx];
        let connected = s.connected;
        let Some(term) = s.term.as_mut() else { return div() };
        // Match the shell's size to the window.
        if connected && term.ended.is_none() {
            if let Some((cols, rows)) = term.fit(window) {
                if term.sent != Some((cols, rows)) {
                    term.sent = Some((cols, rows));
                    term.parser.screen_mut().set_size(rows, cols);
                    let _ = s.handle.to_host.send(Msg::TermSize { cols, rows });
                }
            }
        }
        let screen = term.parser.screen();
        let (rows, cols) = screen.size();
        let cursor = (connected && !screen.hide_cursor() && term.scroll == 0 && term.ended.is_none()).then(|| screen.cursor_position());
        let mut grid = div().flex().flex_col();
        for r in 0..rows {
            let cur = cursor.filter(|(cr, _)| *cr == r).map(|(_, cc)| cc);
            grid = grid.child(div().h(px(SIZE * LINE)).whitespace_nowrap().child(row_text(screen, r, cols, cur)));
        }
        let area = term.area.clone();
        let ended = term.ended.clone();
        let focus = s.focus.clone();
        if connected && !focus.is_focused(window) {
            window.focus(&focus, cx);
        }
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(c(BG))
            .child(
                div()
                    .id(("term", idx))
                    .track_focus(&focus)
                    .flex_1()
                    .min_h_0()
                    .relative()
                    .overflow_hidden()
                    .p_2()
                    .font_family(MONO)
                    .text_size(px(SIZE))
                    .line_height(px(SIZE * LINE))
                    .text_color(c(FG))
                    .on_key_down(cx.listener(move |this, ev: &KeyDownEvent, _, cx| {
                        let Some(s) = this.tabs.get_mut(idx) else { return };
                        let Some(term) = s.term.as_mut() else { return };
                        if term.ended.is_some() {
                            return;
                        }
                        if let Some(b) = term.key(ev) {
                            if term.scroll != 0 {
                                term.scroll_by(-(term.scroll as i32));
                            }
                            let _ = s.handle.to_host.send(Msg::TermData(b));
                            cx.stop_propagation();
                            cx.notify();
                        }
                    }))
                    .on_scroll(cx.listener(move |this, ev: &gpui::ScrollEvent, window, cx| {
                        let Some(term) = this.tabs.get_mut(idx).and_then(|s| s.term.as_mut()) else { return };
                        let lines = match ev.delta {
                            gpui::ScrollDelta::Lines(p) => (p.y * 3.).round() as i32,
                            gpui::ScrollDelta::Pixels(p) => (f32::from(p.y) / (SIZE * LINE)).round() as i32,
                        };
                        let _ = window;
                        if lines != 0 {
                            term.scroll_by(lines);
                            cx.notify();
                        }
                    }))
                    .child(
                        canvas(move |bounds, _, _| area.set(Some(bounds)), |_, _, _, _| {})
                            .absolute()
                            .top(px(8.))
                            .left(px(8.))
                            .right(px(8.))
                            .bottom(px(8.)),
                    )
                    .child(grid),
            )
            .when_some(ended, |d, why| {
                d.child(
                    div()
                        .px_4()
                        .py_2()
                        .bg(c(t.pane))
                        .text_color(c(t.muted))
                        .text_size(px(font::BODY_MEDIUM))
                        .child(why),
                )
            })
    }
}
