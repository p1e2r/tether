//! The Recordings window: the recordings in the folder on the left, the
//! selected one playing on the right (play, pause, seek), and export to an
//! AVI video.

use super::{
    theme::{Theme, c, font, shape, theme},
    widgets::{Btn, button, icon, icon_button, toast},
};
use crate::i18n::{tr, trf};
use crate::recording::{self, Listed, Player};
use gpui::{
    Bounds, ClickEvent, Context, Corners, Div, FontWeight, MouseButton, MouseDownEvent, Pixels, Render, RenderImage, SharedString, Window,
    canvas, div, point, prelude::*, px, size,
};
use std::{
    cell::Cell,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

struct Row {
    item: Listed,
    /// Length, or why it can't be read.
    length: Result<u32, String>,
}

pub struct RecordingsWindow {
    dir: PathBuf,
    rows: Vec<Row>,
    selected: Option<usize>,
    player: Option<Player>,
    error: Option<String>,
    image: Option<Arc<RenderImage>>,
    /// Images no longer shown, freed at the next render.
    stale: Vec<Arc<RenderImage>>,
    /// Playing since (instant, position then).
    playing: Option<(Instant, u32)>,
    /// Where the seek bar was drawn.
    bar: Rc<Cell<Option<Bounds<Pixels>>>>,
    /// Export progress in thousandths, while exporting.
    export: Option<Arc<AtomicU32>>,
    toast: Option<(SharedString, Instant)>,
}

impl RecordingsWindow {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        super::prepare_window(window, cx);
        let mut w = RecordingsWindow {
            dir: recording::dir(),
            rows: vec![],
            selected: None,
            player: None,
            error: None,
            image: None,
            stale: vec![],
            playing: None,
            bar: Rc::new(Cell::new(None)),
            export: None,
            toast: None,
        };
        w.reload();
        if !w.rows.is_empty() {
            w.select(0);
        }
        w
    }

    fn reload(&mut self) {
        let keep = self.selected.and_then(|i| self.rows.get(i)).map(|r| r.item.path.clone());
        self.rows = recording::list(&self.dir)
            .into_iter()
            .map(|item| {
                let length = recording::Recording::open(&item.path).map(|r| r.duration_ms()).map_err(|e| format!("{e:#}"));
                Row { item, length }
            })
            .collect();
        self.selected = keep.and_then(|p| self.rows.iter().position(|r| r.item.path == p));
    }

    fn select(&mut self, i: usize) {
        self.selected = Some(i);
        self.playing = None;
        self.error = None;
        self.player = None;
        if let Some(img) = self.image.take() {
            self.stale.push(img);
        }
        let Some(r) = self.rows.get(i) else { return };
        match Player::open(&r.item.path) {
            Ok(p) => {
                self.player = Some(p);
                self.show_picture();
            }
            Err(e) => self.error = Some(format!("{e:#}")),
        }
    }

    /// Turn the player's picture into an image for the screen.
    fn show_picture(&mut self) {
        let Some(p) = &self.player else { return };
        let mut buf = p.picture.clone();
        for px in buf.chunks_exact_mut(4) {
            px.swap(0, 2);
        }
        let new = Arc::new(RenderImage::new(vec![image::Frame::new(buf)]));
        if let Some(old) = self.image.replace(new) {
            self.stale.push(old);
        }
    }

    fn pos(&self) -> u32 {
        match (self.playing, &self.player) {
            (Some((at, base)), Some(p)) => (base + at.elapsed().as_millis() as u32).min(p.duration_ms()),
            (_, Some(p)) => p.pos,
            _ => 0,
        }
    }

    fn toggle_play(&mut self, cx: &mut Context<Self>) {
        let Some(p) = &mut self.player else { return };
        if self.playing.is_some() {
            let pos = self.pos();
            self.playing = None;
            if let Some(p) = &mut self.player {
                p.pos = pos;
            }
        } else {
            if p.pos >= p.duration_ms() {
                let _ = p.seek(0);
                self.show_picture();
            }
            let base = self.player.as_ref().map(|p| p.pos).unwrap_or(0);
            self.playing = Some((Instant::now(), base));
            self.run(cx);
        }
        cx.notify();
    }

    /// Advance while playing, about 30 times a second.
    fn run(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(33)).await;
                let go = this.update(cx, |this, cx| {
                    if this.playing.is_none() {
                        return false;
                    }
                    let pos = this.pos();
                    let Some(p) = &mut this.player else { return false };
                    let changed = p.advance(pos).unwrap_or(false);
                    let end = pos >= p.duration_ms();
                    if changed {
                        this.show_picture();
                    }
                    if end {
                        this.playing = None;
                    }
                    cx.notify();
                    !end
                });
                if !matches!(go, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn seek_to(&mut self, ms: u32, cx: &mut Context<Self>) {
        let Some(p) = &mut self.player else { return };
        if let Err(e) = p.seek(ms) {
            self.error = Some(format!("{e:#}"));
        }
        if self.playing.is_some() {
            self.playing = Some((Instant::now(), p.pos));
        }
        self.show_picture();
        cx.notify();
    }

    fn export(&mut self, cx: &mut Context<Self>) {
        let Some(r) = self.selected.and_then(|i| self.rows.get(i)) else { return };
        if self.export.is_some() {
            return;
        }
        let src = r.item.path.clone();
        let out = src.with_extension("avi");
        let progress = Arc::new(AtomicU32::new(0));
        self.export = Some(progress.clone());
        let task = cx.background_spawn({
            let out = out.clone();
            async move { recording::export_avi(&src, &out, 10, |f| {
                progress.store((f * 1000.0) as u32, Ordering::Relaxed);
                true
            }) }
        });
        // Show the progress while it runs.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(200)).await;
                let busy = this.update(cx, |this, cx| {
                    cx.notify();
                    this.export.is_some()
                });
                if !matches!(busy, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.export = None;
                let msg = match r {
                    Ok(_) => trf("Saved {0}", &[&out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()]),
                    Err(e) => trf("Export failed: {0}", &[&format!("{e:#}")]),
                };
                this.show_toast(msg, cx);
            });
        })
        .detach();
        cx.notify();
    }

    fn show_toast(&mut self, s: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.toast = Some((s.into(), Instant::now()));
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(3100)).await;
            let _ = this.update(cx, |this, cx| {
                if this.toast.as_ref().is_some_and(|(_, at)| at.elapsed() >= Duration::from_secs(3)) {
                    this.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn list(&self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut rows = div().id("rec-list").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().p_2().gap_1();
        if self.rows.is_empty() {
            rows = rows.child(
                div()
                    .p_3()
                    .text_size(px(font::BODY_MEDIUM))
                    .text_color(c(t.muted))
                    .child(tr("No recordings yet. Press Record in a session's toolbar to make one.")),
            );
        }
        for (i, r) in self.rows.iter().enumerate() {
            let sel = self.selected == Some(i);
            let sub = match &r.length {
                Ok(ms) => format!("{}  ·  {}", recording::clock(*ms), size_label(r.item.size)),
                Err(e) => e.clone(),
            };
            rows = rows.child(
                div()
                    .id(("rec", i))
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(shape::LARGE))
                    .cursor_pointer()
                    .when(sel, |d| d.bg(c(t.tonal)).text_color(c(t.on_tonal)))
                    .when(!sel, |d| d.hover(move |s| s.bg(t.hover)))
                    .child(icon("film", 20., if sel { t.on_tonal } else { t.muted }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(div().text_size(px(font::BODY_MEDIUM)).overflow_hidden().text_ellipsis().whitespace_nowrap().child(r.item.name.clone()))
                            .child(div().text_size(px(font::BODY_SMALL)).text_color(c(if sel { t.on_tonal } else { t.muted })).child(sub)),
                    )
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.select(i);
                        cx.notify();
                    })),
            );
        }
        div()
            .w(px(320.))
            .flex_none()
            .flex()
            .flex_col()
            .bg(c(t.pane))
            .border_r_1()
            .border_color(c(t.border))
            .child(
                div()
                    .h(px(56.))
                    .px_4()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().text_size(px(font::TITLE_MEDIUM)).font_weight(FontWeight::MEDIUM).child(tr("Recordings")))
                    .child(icon_button(t, "rec-reload", "refresh-cw", 18.).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.reload();
                        cx.notify();
                    })))
                    .child(icon_button(t, "rec-folder", "folder-open", 18.).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        if let Err(e) = recording::open_folder(&this.dir) {
                            this.show_toast(format!("{e:#}"), cx);
                        }
                    }))),
            )
            .child(rows)
            .child(
                div()
                    .px_4()
                    .py_2()
                    .border_t_1()
                    .border_color(c(t.border))
                    .text_size(px(font::BODY_SMALL))
                    .text_color(c(t.muted))
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .child(self.dir.display().to_string()),
            )
    }

    fn player_view(&self, t: Theme, cx: &mut Context<Self>) -> Div {
        let Some(p) = &self.player else {
            let msg = self.error.clone().unwrap_or_else(|| tr("Pick a recording to play it.").into());
            return div().flex_1().flex().items_center().justify_center().text_color(c(t.muted)).child(msg);
        };
        let header = &p.rec.header;
        let title = self.selected.and_then(|i| self.rows.get(i)).map(|r| r.item.name.clone()).unwrap_or_default();
        let who = if header.incoming { trf("Session from {0}, recorded on this computer", &[&header.peer]) } else { trf("Session with {0}", &[&header.peer]) };
        let image = self.image.clone();
        let (w, h) = p.picture.dimensions();
        let screen = canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                let Some(image) = image else { return };
                let (bw, bh) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
                let s = (bw / w as f32).min(bh / h as f32);
                let (dw, dh) = (w as f32 * s, h as f32 * s);
                let draw = Bounds::new(point(bounds.origin.x + px((bw - dw) / 2.0), bounds.origin.y + px((bh - dh) / 2.0)), size(px(dw), px(dh)));
                let _ = window.paint_image(draw, draw, Corners::default(), image, 0, false);
            },
        )
        .size_full();
        let (pos, total) = (self.pos(), p.duration_ms().max(1));
        let frac = (pos as f32 / total as f32).clamp(0.0, 1.0);
        let bar_cell = self.bar.clone();
        let bar = div()
            .id("seek")
            .flex_1()
            .h(px(24.))
            .flex()
            .items_center()
            .cursor_pointer()
            .relative()
            .child(
                canvas(move |b, _, _| bar_cell.set(Some(b)), |_, _, _, _| {})
                    .absolute()
                    .inset_0(),
            )
            .child(
                div()
                    .w_full()
                    .h(px(4.))
                    .rounded_full()
                    .bg(c(t.surface_highest))
                    .child(div().h_full().w(gpui::relative(frac)).rounded_full().bg(c(t.accent))),
            )
            .child(div().absolute().top(px(6.)).left(gpui::relative(frac)).ml(px(-6.)).size(px(12.)).rounded_full().bg(c(t.accent)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                    let Some(b) = this.bar.get() else { return };
                    let f = (f32::from(ev.position.x - b.origin.x) / f32::from(b.size.width)).clamp(0.0, 1.0);
                    let total = this.player.as_ref().map(|p| p.duration_ms()).unwrap_or(0);
                    this.seek_to((f * total as f32) as u32, cx);
                }),
            );
        let playing = self.playing.is_some();
        let export_label = match &self.export {
            Some(p) => trf("Exporting {0}%", &[&(p.load(Ordering::Relaxed) / 10)]),
            None => tr("Export video").to_string(),
        };
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .h(px(56.))
                    .px_4()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(div().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).overflow_hidden().text_ellipsis().whitespace_nowrap().child(title))
                            .child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).child(who)),
                    )
                    .child(
                        button(t, "rec-export", export_label, Btn::Outline)
                            .disabled(self.export.is_some())
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.export(cx))),
                    ),
            )
            .child(div().flex_1().min_h_0().mx_4().rounded(px(shape::MEDIUM)).overflow_hidden().bg(gpui::black()).child(screen))
            .child(
                div()
                    .h(px(64.))
                    .px_4()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        icon_button(t, "rec-play", if playing { "pause" } else { "play" }, 20.)
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.toggle_play(cx))),
                    )
                    .child(
                        div()
                            .w(px(110.))
                            .flex_none()
                            .text_size(px(font::BODY_SMALL))
                            .text_color(c(t.muted))
                            .child(format!("{} / {}", recording::clock(pos), recording::clock(total))),
                    )
                    .child(bar),
            )
    }
}

fn size_label(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GB", b as f64 / (1u64 << 30) as f64)
    } else if b >= 1 << 20 {
        format!("{:.1} MB", b as f64 / (1u64 << 20) as f64)
    } else {
        format!("{} KB", (b / 1024).max(1))
    }
}

impl Render for RecordingsWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        for img in self.stale.drain(..) {
            cx.drop_image(img, Some(window));
        }
        let t = theme(cx);
        let toast_text = self.toast.as_ref().map(|(s, _)| s.clone());
        div()
            .size_full()
            .relative()
            .flex()
            .bg(c(t.bg))
            .text_color(c(t.text))
            .text_size(px(14.))
            .child(self.list(t, cx))
            .child(self.player_view(t, cx))
            .when_some(toast_text, |d, s| d.child(toast(t, s)))
    }
}
