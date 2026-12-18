//! Small building blocks shared by every window, in Material 3 style.
//!
//! Buttons, icon buttons, checkboxes, radios and chips are gpui-kit-material
//! components. The text field, menus, dialogs, snackbars and tabs stay this
//! app's own (they carry behavior the kit's versions don't: the Submit event,
//! a secret field with reveal, select-all, menus at the pointer, dialogs and
//! tabs drawn in the window itself), drawn with Material's roles and shapes.

use super::theme::{Theme, c, ca, font, shape, theme};
use gpui::{
    AnyElement, ClipboardItem, Context, Div, ElementId, EventEmitter, FocusHandle, FontWeight, KeyDownEvent, MouseButton,
    MouseDownEvent, Pixels, Point, Render, SharedString, Stateful, Svg, Window, anchored, deferred, div, prelude::*, px, svg,
};
use gpui_kit_material::components::{
    ButtonSize, ButtonTone, ButtonVariant, IconButton, InputChip, MaterialButton, MaterialCheckbox, MaterialRadio,
};
use gpui_kit_material::tokens::elevation;
use gpui_kit_material::icons::Style::Rounded;
use std::rc::Rc;

pub const MAC: bool = cfg!(target_os = "macos");

#[cfg(target_os = "macos")]
pub const MONO: &str = "Menlo";
#[cfg(target_os = "windows")]
pub const MONO: &str = "Consolas";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub const MONO: &str = "DejaVu Sans Mono";

/// An app icon (a Material Symbol) in a color.
pub fn icon(name: &str, size: f32, color: u32) -> Svg {
    icon_hsla(name, size, c(color))
}

pub fn icon_hsla(name: &str, size: f32, color: gpui::Hsla) -> Svg {
    svg().path(SharedString::from(super::icons::path(name, false))).size(px(size)).flex_none().text_color(color)
}

/// The filled form of an icon (a favorite's star).
pub fn icon_filled(name: &str, size: f32, color: u32) -> Svg {
    svg().path(SharedString::from(super::icons::path(name, true))).size(px(size)).flex_none().text_color(c(color))
}

/// A Material Symbol for a kit component, in the Rounded style like every
/// other icon (the only style built in).
pub fn kit_icon(name: &str) -> gpui_kit_material::icons::Icon {
    super::icons::symbol(name).unwrap_or_else(|| gpui_kit_material::icons::Symbol::named("help").expect("help symbol")).icon().style(Rounded).into()
}

/// Like [`kit_icon`], drawn filled (a solid record dot, say).
pub fn kit_icon_filled(name: &str) -> gpui_kit_material::icons::Icon {
    super::icons::symbol(name)
        .unwrap_or_else(|| gpui_kit_material::icons::Symbol::named("help").expect("help symbol"))
        .icon()
        .style(Rounded)
        .filled(true)
        .into()
}

// ---------------------------------------------------------------------------
// Text field.

#[derive(Clone, Copy, PartialEq)]
pub enum FieldStyle {
    /// Material outlined text field.
    Boxed,
    /// The big remote ID field: a Material filled text field with large text.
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
        // Material's caret is primary.
        let caret = move || div().w(px(2.)).h(px(if big { 28. } else { 18. })).bg(c(t.accent));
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
            // Filled text field: a container with top corners and an active
            // indicator line, 1px at rest and 2px primary when focused.
            base.h(px(52.))
                .px(px(16.))
                .text_size(px(font::TITLE_LARGE))
                .bg(c(t.surface_highest))
                .rounded_t(px(shape::XS))
                .when(focused, |d| d.border_b_2().border_color(c(t.accent)))
                .when(!focused, |d| d.border_b_1().border_color(c(t.muted)).hover(move |s| s.bg(c(t.surface_highest)).border_color(c(t.text))))
        } else {
            // Outlined text field: a 1px outline at rest, 2px primary when
            // focused, extra-small corners.
            base.h(px(40.))
                .px(px(if focused { 11. } else { 12. }))
                .text_size(px(font::BODY_MEDIUM))
                .rounded(px(shape::XS))
                .when(focused, |d| d.border_2().border_color(c(t.accent)))
                .when(!focused, |d| d.border_1().border_color(c(t.hint)).hover(move |s| s.border_color(c(t.text))))
        };
        base.when(empty && focused, |d| d.child(caret()))
            // The placeholder is English (marked with `n_`), translated as drawn.
            .when(empty, |d| d.child(div().text_color(c(t.muted)).child(crate::i18n::tr(&self.placeholder).to_string())))
            .when(!empty, |d| d.child(div().text_color(c(t.text)).when(self.all && focused, |d| d.bg(ca(t.accent, 0x40))).child(shown)))
            .when(!empty && focused, |d| d.child(caret()))
    }
}

// ---------------------------------------------------------------------------
// Buttons.

#[derive(Clone, Copy, PartialEq)]
pub enum Btn {
    /// Material filled button (primary).
    Primary,
    /// Material outlined button.
    Outline,
    /// Material filled button in the error roles.
    Danger,
    /// Material text button.
    Text,
}

/// A Material 3 common button (pill shape, label-large text), at the kit's
/// extra-small size (32px) so it sits where RustDesk's buttons do.
pub fn button(_t: Theme, id: impl Into<ElementId>, label: impl Into<SharedString>, kind: Btn) -> MaterialButton {
    let b = MaterialButton::new(id).button_size(ButtonSize::ExtraSmall).flex_none().child(label.into());
    match kind {
        Btn::Primary => b.variant(ButtonVariant::Filled),
        Btn::Outline => b.variant(ButtonVariant::Outlined),
        Btn::Danger => b.variant(ButtonVariant::Filled).tone(ButtonTone::Danger),
        Btn::Text => b.variant(ButtonVariant::Text),
    }
}

/// A Material 3 standard icon button (32px, 20px symbol). `size` is the
/// app's old icon size, kept only to pick the label.
pub fn icon_button(_t: Theme, id: impl Into<ElementId>, name: &str, _size: f32) -> IconButton {
    let label = name.replace('-', " ");
    IconButton::new(id, kit_icon(name), label).button_size(ButtonSize::ExtraSmall).flex_none()
}

/// A small round close button for tabs, chips and panels: too small for a
/// Material icon button, so drawn here with Material's state layer.
pub fn close_button(t: Theme, id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .size(px(20.))
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .rounded_full()
        .cursor_pointer()
        .hover(move |s| s.bg(t.hover))
        .active(move |s| s.bg(t.press))
        .child(icon("x", 14., t.muted))
}

/// A Material radio button with its label.
pub fn radio(_t: Theme, id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> MaterialRadio {
    MaterialRadio::new(id, label).visible_label(true).selected(on)
}

/// A Material checkbox with its label.
pub fn checkbox(_t: Theme, id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> MaterialCheckbox {
    MaterialCheckbox::new(id, label).show_label(true).checked(on)
}

/// An address book tag as a Material input chip: its color dot, selected
/// when picked.
pub fn tag_chip(id: impl Into<ElementId>, tag: impl Into<SharedString>, color: gpui::Hsla, on: bool) -> InputChip {
    InputChip::new(id, tag).avatar(div().size(px(10.)).m(px(7.)).rounded_full().bg(color)).selected(on)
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

/// Draws the open menu (if any) over the whole window: a Material menu
/// (surface container, extra-small corners, level 2 elevation).
/// A menu taller than the window scrolls.
pub fn menu_layer<V: HasMenu + Render>(view: &mut V, window: &Window, cx: &mut Context<V>) -> Option<AnyElement> {
    let t = theme(cx);
    let room = window.viewport_size().height - px(16.);
    let menu = view.menu_slot().as_ref()?;
    let any_check = menu.items.iter().any(|i| i.checked.is_some());
    let mut list = div()
        .id("menu")
        .occlude()
        .min_w(px(180.))
        .max_w(px(400.))
        .max_h(room)
        .overflow_y_scroll()
        .py(px(8.))
        .rounded(px(shape::XS))
        .bg(c(t.pane))
        .shadow(elevation::level(2))
        .flex()
        .flex_col();
    for (n, item) in menu.items.iter().enumerate() {
        if item.divider {
            list = list.child(div().flex_none().my(px(8.)).h(px(1.)).bg(c(t.border)));
        }
        let on = item.on.clone();
        let color = if item.danger { t.err } else { t.text };
        list = list.child(
            div()
                .id(("menu-item", n))
                .flex_none()
                .h(px(40.))
                .px(px(12.))
                .flex()
                .items_center()
                .gap(px(12.))
                .cursor_pointer()
                .text_size(px(font::LABEL_LARGE))
                .text_color(c(color))
                .hover(move |s| s.bg(t.hover))
                .active(move |s| s.bg(t.press))
                // Checkable items lead with the check, as Material menus do.
                .when(any_check, |d| {
                    d.child(div().w(px(20.)).flex_none().when(item.checked == Some(true), |d| d.child(icon("check", 20., t.accent))))
                })
                .child(div().flex_1().whitespace_nowrap().child(item.label.clone()))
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

/// A Material basic dialog in RustDesk's place: over a scrim, 28px corners,
/// surface container high, headline title (with its icon above, centered,
/// when there is one), body text, actions at the end.
pub fn dialog(t: Theme, title: impl Into<SharedString>, icon_name: Option<&str>, body: impl IntoElement, actions: Div) -> Div {
    let centered = icon_name.is_some();
    div()
        .absolute()
        .inset_0()
        .bg(ca(0x000000, 0x52))
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .id("dialog")
                .occlude()
                .w(px(400.))
                .rounded(px(shape::XL))
                .bg(c(t.surface_high))
                .shadow(elevation::level(3))
                .p(px(24.))
                .flex()
                .flex_col()
                .gap(px(16.))
                .text_color(c(t.text))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .when(centered, |d| d.items_center())
                        .gap(px(16.))
                        .when_some(icon_name, |d, i| d.child(icon(i, 24., t.secondary)))
                        .child(div().text_size(px(font::HEADLINE_SMALL)).line_height(px(32.)).child(title.into())),
                )
                .child(div().w_full().text_size(px(font::BODY_MEDIUM)).line_height(px(20.)).text_color(c(t.muted)).child(body))
                .child(actions.pt(px(8.)).flex().justify_end().gap(px(8.))),
        )
}

/// A Material snackbar: inverse surface, at the bottom.
pub fn toast(t: Theme, text: SharedString) -> Div {
    div().absolute().bottom(px(40.)).left_0().right_0().flex().justify_center().child(
        div()
            .min_w(px(200.))
            .max_w(px(560.))
            .px(px(16.))
            .py(px(14.))
            .rounded(px(shape::XS))
            .bg(c(t.inverse))
            .shadow(elevation::level(3))
            .text_color(c(t.on_inverse))
            .text_size(px(font::BODY_MEDIUM))
            .child(text),
    )
}

/// One tab of a window's top tab bar: a Material secondary tab (label and
/// icon, a primary indicator under the selected one) that can also hold a
/// status dot and a close button, as RustDesk's tabs do.
pub fn tab(t: Theme, id: impl Into<ElementId>, icon_name: &str, label: impl Into<SharedString>, selected: bool) -> Stateful<Div> {
    div()
        .id(id)
        .relative()
        .h_full()
        .pl(px(12.))
        .pr(px(8.))
        .flex()
        .items_center()
        .gap(px(6.))
        .cursor_pointer()
        .text_size(px(font::TITLE_SMALL))
        .font_weight(FontWeight::MEDIUM)
        .hover(move |s| s.bg(t.hover))
        .text_color(c(if selected { t.selected_tab_text } else { t.tab_text }))
        .child(icon(icon_name, 18., if selected { t.accent } else { t.tab_text }))
        .child(label.into())
        .when(selected, |d| d.child(indicator(t)))
}

/// Material's primary tab indicator: a 3px bar with rounded top corners
/// along the bottom of a (relative) tab.
pub fn indicator(t: Theme) -> Div {
    div().absolute().bottom_0().left(px(4.)).right(px(4.)).h(px(3.)).rounded_t(px(3.)).bg(c(t.accent))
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
