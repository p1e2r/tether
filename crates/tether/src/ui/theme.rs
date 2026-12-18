//! Colors and shapes. The layout follows RustDesk's desktop app; the look is
//! Material 3: every color here comes from a Material color role of the
//! Baseline scheme (from gpui-kit-material), in light or dark, or whatever the
//! system uses.

use crate::config::ThemePref;
use gpui::{App, Global, Hsla, WindowAppearance, rgb, rgba};
use gpui_kit_material::color::{
    ColorRole as R, Scheme,
    themes::{Contrast, ThemeId, ThemeMode},
};
use std::sync::OnceLock;

/// The app's colors, each from a Material color role, as `0xRRGGBB`.
#[derive(Clone, Copy)]
pub struct Theme {
    /// Main background (right side of the home screen, dialogs): surface.
    pub bg: u32,
    /// Left pane, tab bar: surface container.
    pub pane: u32,
    /// Lines and card edges: outline variant.
    pub border: u32,
    /// Text: on surface.
    pub text: u32,
    /// Secondary text and icons: on surface variant.
    pub muted: u32,
    /// Placeholders, quiet icons, field edges: outline.
    pub hint: u32,
    /// The hover state layer (on surface at 8%), over any surface.
    pub hover: Hsla,
    /// The pressed or selected state layer (on surface at 10%).
    pub press: Hsla,
    pub selected_tab_text: u32,
    pub tab_text: u32,
    /// Primary and on primary.
    pub accent: u32,
    pub on_accent: u32,
    /// Primary container and its content.
    pub accent_box: u32,
    pub on_accent_box: u32,
    /// Secondary container and its content (selected nav items, tonal buttons).
    pub tonal: u32,
    pub on_tonal: u32,
    /// Secondary (a dialog's hero icon).
    pub secondary: u32,
    /// Surface container low, high and highest.
    pub surface_low: u32,
    pub surface_high: u32,
    pub surface_highest: u32,
    /// Error.
    pub err: u32,
    pub err_box: u32,
    pub on_err_box: u32,
    /// Success and warning (the kit's status roles, harmonized with primary).
    pub ok: u32,
    pub warn: u32,
    /// Inverse surface (snackbars) and its text.
    pub inverse: u32,
    pub on_inverse: u32,
}

/// Material 3 shape scale (corner radii in px).
pub mod shape {
    pub const XS: f32 = 4.;
    pub const SMALL: f32 = 8.;
    pub const MEDIUM: f32 = 12.;
    pub const LARGE: f32 = 16.;
    pub const XL: f32 = 28.;
}

/// Material 3 type scale (font sizes in px) used across the app.
pub mod font {
    pub const HEADLINE_SMALL: f32 = 24.;
    pub const TITLE_LARGE: f32 = 22.;
    pub const TITLE_MEDIUM: f32 = 16.;
    pub const TITLE_SMALL: f32 = 14.;
    pub const BODY_MEDIUM: f32 = 14.;
    pub const BODY_SMALL: f32 = 12.;
    pub const LABEL_LARGE: f32 = 14.;
    pub const LABEL_MEDIUM: f32 = 12.;
    pub const LABEL_SMALL: f32 = 11.;
}

fn hex(s: &Scheme, r: R) -> u32 {
    s.get(r).to_argb() & 0x00ff_ffff
}

fn layer(on: u32, a: f32) -> Hsla {
    let mut h: Hsla = rgb(on).into();
    h.a = a;
    h
}

fn build(dark: bool) -> Theme {
    let s = scheme(dark);
    let text = hex(&s, R::ON_SURFACE);
    Theme {
        bg: hex(&s, R::SURFACE),
        pane: hex(&s, R::SURFACE_CONTAINER),
        border: hex(&s, R::OUTLINE_VARIANT),
        text,
        muted: hex(&s, R::ON_SURFACE_VARIANT),
        hint: hex(&s, R::OUTLINE),
        hover: layer(text, 0.08),
        press: layer(text, 0.10),
        selected_tab_text: text,
        tab_text: hex(&s, R::ON_SURFACE_VARIANT),
        accent: hex(&s, R::PRIMARY),
        on_accent: hex(&s, R::ON_PRIMARY),
        accent_box: hex(&s, R::PRIMARY_CONTAINER),
        on_accent_box: hex(&s, R::ON_PRIMARY_CONTAINER),
        tonal: hex(&s, R::SECONDARY_CONTAINER),
        on_tonal: hex(&s, R::ON_SECONDARY_CONTAINER),
        secondary: hex(&s, R::SECONDARY),
        surface_low: hex(&s, R::SURFACE_CONTAINER_LOW),
        surface_high: hex(&s, R::SURFACE_CONTAINER_HIGH),
        surface_highest: hex(&s, R::SURFACE_CONTAINER_HIGHEST),
        err: hex(&s, R::ERROR),
        err_box: hex(&s, R::ERROR_CONTAINER),
        on_err_box: hex(&s, R::ON_ERROR_CONTAINER),
        ok: hex(&s, R::SUCCESS),
        warn: hex(&s, R::WARNING),
        inverse: hex(&s, R::INVERSE_SURFACE),
        on_inverse: hex(&s, R::INVERSE_ON_SURFACE),
    }
}

/// The Material Baseline scheme, light or dark; a custom client's from its
/// accent color.
pub fn scheme(dark: bool) -> Scheme {
    if let Some(seed) = super::brand::accent() {
        return gpui_kit_material::color::dynamic::SeedScheme::new(seed).dark(dark).scheme();
    }
    ThemeId::Baseline.scheme(if dark { ThemeMode::Dark } else { ThemeMode::Light }, Contrast::Standard)
}

/// The user's choice, kept as a global so every view can read it.
pub struct Pref(pub ThemePref);
impl Global for Pref {}

pub fn is_dark(cx: &App) -> bool {
    let pref = cx.try_global::<Pref>().map(|p| p.0).unwrap_or_default();
    match pref {
        ThemePref::Light => false,
        ThemePref::Dark => true,
        ThemePref::System => matches!(cx.window_appearance(), WindowAppearance::Dark | WindowAppearance::VibrantDark),
    }
}

pub fn theme(cx: &App) -> Theme {
    static LIGHT: OnceLock<Theme> = OnceLock::new();
    static DARK: OnceLock<Theme> = OnceLock::new();
    if is_dark(cx) { *DARK.get_or_init(|| build(true)) } else { *LIGHT.get_or_init(|| build(false)) }
}

/// Point the Material kit's painted scheme (what its components draw with)
/// at the user's light or dark choice. Call at start and whenever the choice
/// or the system appearance changes; it does nothing if already there.
pub fn sync(cx: &mut App) {
    let want = scheme(is_dark(cx));
    if gpui_kit_material::theme::scheme() != want {
        gpui_kit_material::theme::init_component_theme(want, 1.0, cx);
        cx.refresh_windows();
    }
}

pub fn c(v: u32) -> Hsla {
    rgb(v).into()
}

/// Color with alpha, `a` from 0 to 255.
pub fn ca(v: u32, a: u8) -> Hsla {
    rgba((v << 8) | a as u32).into()
}

/// A stable color for a computer's card, like RustDesk's (made from its ID).
pub fn peer_color(id: &str, os: &str) -> Hsla {
    // FNV-1a, then a final mix so IDs that differ in one digit get far-apart hues.
    let mut h: u32 = 0x811c_9dc5;
    for b in id.bytes().chain(os.bytes()) {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    h ^= h >> 16;
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    // Dark enough for white text and icons on it (about 4.5:1).
    gpui::hsla((h % 360) as f32 / 360.0, 0.45, 0.42, 1.0)
}

/// A color for an address book tag, from its place in the tag list, so the
/// first dozen or so tags all look different.
pub fn tag_color(tag: &str, all: &[String], picked: &[(String, u32)]) -> Hsla {
    if let Some((_, rgb)) = picked.iter().find(|(t, _)| t == tag) {
        return gpui::rgb(*rgb).into();
    }
    let n = all.iter().position(|t| t == tag).unwrap_or_else(|| {
        let mut h: u32 = 0x811c_9dc5;
        for b in tag.bytes() {
            h = (h ^ b as u32).wrapping_mul(0x0100_0193);
        }
        h as usize
    });
    // Golden-ratio steps around the color wheel, starting at blue.
    let hue = (0.6 + n as f32 * 0.618_034).fract();
    gpui::hsla(hue, 0.65, if n % 2 == 0 { 0.5 } else { 0.42 }, 1.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn baseline_roles() {
        // Material 3 Baseline: primary #6750A4 light, #D0BCFF dark.
        let (l, d) = (super::build(false), super::build(true));
        assert_eq!(l.accent, 0x6750a4);
        assert_eq!(d.accent, 0xd0bcff);
    }
}
