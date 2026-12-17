//! Small building blocks shared by every window.

use super::theme::{ACCENT, BUTTON, ERR, Theme, c, ca, theme};
use gpui::{
    AnyElement, ClipboardItem, Context, Div, ElementId, EventEmitter, FocusHandle, FontWeight, KeyDownEvent, MouseButton,
    MouseDownEvent, Pixels, Point, Render, SharedString, Stateful, Svg, Window, anchored, deferred, div, prelude::*, px, svg,
};
use std::rc::Rc;

pub const MAC: bool = cfg!(target_os = "macos");

#[cfg(target_os = "macos")]
pub const MONO: &str = "Menlo";
#[cfg(target_os = "windows")]
pub const MONO: &str = "Consolas";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub const MONO: &str = "DejaVu Sans Mono";

pub fn icon(name: &str, size: f32, color: u32) -> Svg {
    svg().path(SharedString::from(format!("icons/{name}.svg"))).size(px(size)).flex_none().text_color(c(color))
}

// ---------------------------------------------------------------------------
// Text field.

#[derive(Clone, Copy, PartialEq)]
pub enum FieldStyle {
    /// A bordered box.
    Boxed,
    /// The big remote ID field: large text over a line.
    Big,
}

pub struct TextField {
    pub text: String,
    placeholder: SharedString,
    pub secret: bool,
    /// Show a secret field's text anyway (the eye button).
    pub reveal: bool,
    mono: bool,
    style: FieldStyle,
    pub focus: FocusHandle,
    /// The whole text is selected (Ctrl/Cmd+A): typing replaces it.
    all: bool,
}

pub struct Submit;
impl EventEmitter<Submit> for TextField {}

impl TextField {
    pub fn new(placeholder: &str, secret: bool, cx: &mut Context<Self>) -> Self {
        TextField {
            text: String::new(),
            placeholder: placeholder.to_string().into(),
            secret,
            reveal: false,
            mono: false,
            style: FieldStyle::Boxed,
            focus: cx.focus_handle(),
            all: false,
        }
    }

    pub fn big(mut self) -> Self {
        self.style = FieldStyle::Big;
        self
    }

    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    pub fn set(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        self.text = text.into();
        self.all = false;
        cx.notify();
    }

    /// Select the whole text, so typing replaces it (for rename boxes).
    pub fn select_all(&mut self, cx: &mut Context<Self>) {
        self.all = !self.text.is_empty();
        cx.notify();
    }

    pub fn take(&mut self, cx: &mut Context<Self>) -> String {
        cx.notify();
        std::mem::take(&mut self.text)
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let k = &ev.keystroke;
        let m = k.modifiers;
        let cmd = if MAC { m.platform } else { m.control };
        let all = std::mem::take(&mut self.all);
        match k.key.as_str() {
            "a" if cmd => self.all = !self.text.is_empty(),
            "backspace" if cmd || all => self.text.clear(),
            "backspace" => {
                self.text.pop();
            }
            "enter" => cx.emit(Submit),
            "v" if cmd => {
                if let Some(t) = cx.read_from_clipboard().and_then(|i| i.text()) {
                    if all {
                        self.text.clear();
                    }
                    self.text.push_str(t.trim());
                }
            }
            "c" if cmd && !self.secret => cx.write_to_clipboard(ClipboardItem::new_string(self.text.clone())),
            "x" if cmd && !self.secret => {
                cx.write_to_clipboard(ClipboardItem::new_string(std::mem::take(&mut self.text)));
            }
            "escape" | "left" | "right" | "home" | "end" => {}
            _ if m.control || m.platform => {
                self.all = all;
                return;
            }
            _ => match &k.key_char {
                Some(ch) if !ch.is_empty() && !ch.chars().any(char::is_control) => {
                    if all {
                        self.text.clear();
                    }
                    self.text.push_str(ch)
                }
                _ => {
                    self.all = all;
                    return;
                }
            },
        }
        cx.stop_propagation();
        cx.notify();
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme(cx);
        let focused = self.focus.is_focused(window);
        let shown = if self.secret && !self.reveal { "•".repeat(self.text.chars().count()) } else { self.text.clone() };
        let big = self.style == FieldStyle::Big;
        let caret = move || div().w(px(1.5)).h(px(if big { 26. } else { 16. })).bg(c(t.text));
        let empty = shown.is_empty();
        let base = div()
            .id("field")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(|this, _: &MouseDownEvent, window, cx| window.focus(&this.focus, cx)))
            .w_full()
            .flex()
            .items_center()
            .overflow_hidden()
            .cursor_text()
            .when(self.mono, |d| d.font_family(MONO));
        let base = if big {
            base.h(px(42.)).text_size(px(22.)).border_b_1().border_color(c(if focused { ACCENT } else { t.border }))
        } else {
            base.h(px(32.))
                .px_2()
                .text_size(px(14.))
                .rounded(px(4.))
                .bg(c(t.field))
                .border_1()
                .border_color(c(if focused { ACCENT } else { t.border }))
        };
        base.when(empty && focused, |d| d.child(caret()))
            .when(empty, |d| d.child(div().text_color(c(t.hint)).child(self.placeholder.clone())))
            .when(!empty, |d| d.child(div().text_color(c(t.text)).when(self.all && focused, |d| d.bg(ca(ACCENT, 0x40))).child(shown)))
            .when(!empty && focused, |d| d.child(caret()))
    }
}

// ---------------------------------------------------------------------------
// Buttons.

#[derive(Clone, Copy, PartialEq)]
pub enum Btn {
    /// Filled blue.
    Primary,
    /// Outlined.
    Outline,
    /// Filled red.
    Danger,
}

pub fn button(t: Theme, id: impl Into<ElementId>, label: impl Into<SharedString>, kind: Btn) -> Stateful<Div> {
    let d = div()
        .id(id)
        .h(px(28.))
        .px(px(14.))
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(4.))
        .text_size(px(13.))
        .cursor_pointer()
        .child(label.into());
    match kind {
        Btn::Primary => d.bg(c(ACCENT)).text_color(gpui::white()).hover(|s| s.bg(c(BUTTON))),
        Btn::Danger => d.bg(c(ERR)).text_color(gpui::white()).hover(|s| s.bg(ca(ERR, 0xd0))),
        Btn::Outline => d.border_1().border_color(c(t.border)).text_color(c(t.text)).hover(move |s| s.bg(c(t.hover))),
    }
}

/// A plain icon that lights up on hover.
pub fn icon_button(t: Theme, id: impl Into<ElementId>, name: &str, size: f32) -> Stateful<Div> {
    div()
        .id(id)
        .size(px(size + 8.))
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .rounded(px(4.))
        .cursor_pointer()
        .hover(move |s| s.bg(c(t.hover)))
        .child(icon(name, size, t.muted))
}

pub fn radio(t: Theme, id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_2()
        .py_1()
        .cursor_pointer()
        .child(
            div()
                .size(px(16.))
                .rounded_full()
                .border_2()
                .border_color(c(if on { ACCENT } else { t.hint }))
                .flex()
                .items_center()
                .justify_center()
                .when(on, |d| d.child(div().size(px(8.)).rounded_full().bg(c(ACCENT)))),
        )
        .child(div().text_size(px(14.)).text_color(c(t.text)).child(label.into()))
}

pub fn checkbox(t: Theme, id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_2()
        .py_1()
        .cursor_pointer()
        .child(
            div()
                .size(px(16.))
                .rounded(px(3.))
                .border_2()
                .border_color(c(if on { ACCENT } else { t.hint }))
                .when(on, |d| d.bg(c(ACCENT)))
                .flex()
                .items_center()
                .justify_center()
                .when(on, |d| d.child(icon("check", 12., 0xffffff))),
        )
        .child(div().text_size(px(14.)).text_color(c(t.text)).child(label.into()))
}

// ---------------------------------------------------------------------------
// Pop-up menus.

pub struct MenuItem<V> {
    pub label: SharedString,
    pub checked: Option<bool>,
    pub danger: bool,
    pub divider: bool,
    pub on: Rc<dyn Fn(&mut V, &mut Window, &mut Context<V>)>,
}

impl<V> MenuItem<V> {
    pub fn new(label: impl Into<SharedString>, on: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static) -> Self {
        MenuItem { label: label.into(), checked: None, danger: false, divider: false, on: Rc::new(on) }
    }
    pub fn checked(mut self, on: bool) -> Self {
        self.checked = Some(on);
        self
    }
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
    /// Draw a line above this item.
    pub fn divider(mut self) -> Self {
        self.divider = true;
        self
    }
}

pub struct Menu<V> {
    pub at: Point<Pixels>,
    pub items: Vec<MenuItem<V>>,
}

pub trait HasMenu: Sized + 'static {
    fn menu_slot(&mut self) -> &mut Option<Menu<Self>>;
}

/// Draws the open menu (if any) over the whole window.
pub fn menu_layer<V: HasMenu + Render>(view: &mut V, cx: &mut Context<V>) -> Option<AnyElement> {
    let t = theme(cx);
    let menu = view.menu_slot().as_ref()?;
    let mut list = div()
        .id("menu")
        .occlude()
        .min_w(px(180.))
        .py_1()
        .rounded(px(5.))
        .bg(c(t.bg))
        .border_1()
        .border_color(c(t.border))
        .shadow_lg()
        .flex()
        .flex_col();
    for (n, item) in menu.items.iter().enumerate() {
        if item.divider {
            list = list.child(div().my_1().h(px(1.)).bg(c(t.border)));
        }
        let on = item.on.clone();
        list = list.child(
            div()
                .id(("menu-item", n))
                .h(px(30.))
                .px_3()
                .flex()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .text_size(px(14.))
                .text_color(c(if item.danger { ERR } else { t.text }))
                .hover(move |s| s.bg(c(t.hover)))
                .child(div().flex_1().child(item.label.clone()))
                .when_some(item.checked, |d, on| d.child(div().w(px(16.)).when(on, |d| d.child(icon("check", 14., ACCENT)))))
                .on_click(cx.listener(move |this, _, window, cx| {
                    *this.menu_slot() = None;
                    on(this, window, cx);
                    cx.notify();
                })),
        );
    }
    let at = menu.at;
    Some(
        div()
            .absolute()
            .inset_0()
            .child(
                div().id("menu-backdrop").absolute().inset_0().occlude().on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| {
                        *this.menu_slot() = None;
                        cx.notify();
                    }),
                ),
            )
            .child(deferred(anchored().position(at).snap_to_window_with_margin(px(8.)).child(list)))
            .into_any_element(),
    )
}

// ---------------------------------------------------------------------------
// Dialogs.

/// A RustDesk-style dialog: title, body, buttons on the right, over a dim
/// backdrop.
pub fn dialog(t: Theme, title: impl Into<SharedString>, icon_name: Option<&str>, body: impl IntoElement, actions: Div) -> Div {
    div()
        .absolute()
        .inset_0()
        .bg(ca(0x000000, 0x80))
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .id("dialog")
                .occlude()
                .w(px(400.))
                .rounded(px(10.))
                .bg(c(t.bg))
                .border_1()
                .border_color(c(t.border))
                .shadow_lg()
                .p(px(24.))
                .flex()
                .flex_col()
                .gap_4()
                .text_color(c(t.text))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .when_some(icon_name, |d, i| d.child(icon(i, 20., ACCENT)))
                        .child(div().text_size(px(18.)).font_weight(FontWeight::SEMIBOLD).child(title.into())),
                )
                .child(div().w_full().text_size(px(14.)).child(body))
                .child(actions.flex().justify_end().gap_2()),
        )
}

pub fn toast(t: Theme, text: SharedString) -> Div {
    div().absolute().bottom(px(40.)).left_0().right_0().flex().justify_center().child(
        div()
            .px_4()
            .py_2()
            .rounded(px(6.))
            .bg(c(if t.dark { 0x3a3b42 } else { 0x333333 }))
            .text_color(gpui::white())
            .text_size(px(13.))
            .child(text),
    )
}

/// One row of a window's top tab bar.
pub fn tab(t: Theme, id: impl Into<ElementId>, icon_name: &str, label: impl Into<SharedString>, selected: bool) -> Stateful<Div> {
    div()
        .id(id)
        .h_full()
        .pl(px(10.))
        .pr(px(6.))
        .flex()
        .items_center()
        .gap(px(5.))
        .cursor_pointer()
        .text_size(px(13.))
        .when(selected, |d| d.bg(c(t.bg)))
        .text_color(c(if selected { t.selected_tab_text } else { t.tab_text }))
        .child(icon(icon_name, 14., if selected { ACCENT } else { t.tab_text }))
        .child(label.into())
}

/// "3 MB" style sizes.
pub fn fmt_size(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

/// Unix seconds as "2026-12-15 14:03" (UTC).
pub fn fmt_time(secs: i64) -> String {
    if secs <= 0 {
        return String::new();
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn time() {
        assert_eq!(super::fmt_time(0), "");
        assert_eq!(super::fmt_time(1_765_800_000), "2025-12-15 12:00");
    }
}
