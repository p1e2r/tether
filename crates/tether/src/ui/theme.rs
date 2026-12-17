//! Colors. The layout and palette follow RustDesk's desktop app so the two
//! feel the same; light and dark, or whatever the system uses.

use crate::config::ThemePref;
use gpui::{App, Global, Hsla, WindowAppearance, rgb, rgba};

#[derive(Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    /// Main background (right side of the home screen, dialogs).
    pub bg: u32,
    /// Left pane, cards, tab bar.
    pub pane: u32,
    pub border: u32,
    pub text: u32,
    pub muted: u32,
    pub hint: u32,
    pub hover: u32,
    pub field: u32,
    pub selected_tab_text: u32,
    pub tab_text: u32,
}

pub const ACCENT: u32 = 0x0071ff;
pub const BUTTON: u32 = 0x2c8cff;
pub const OK: u32 = 0x32bea6;
pub const ERR: u32 = 0xe04f5f;
pub const WARN: u32 = 0xf6c343;
pub const RED: u32 = 0xff5252;

const LIGHT: Theme = Theme {
    dark: false,
    bg: 0xffffff,
    pane: 0xefeff2,
    border: 0xcccccc,
    text: 0x1a1a1a,
    muted: 0x707070,
    hint: 0xaaaaaa,
    hover: 0xe5e5e5,
    field: 0xffffff,
    selected_tab_text: 0x000000,
    tab_text: 0x707070,
};

const DARK: Theme = Theme {
    dark: true,
    bg: 0x18191e,
    pane: 0x24252b,
    border: 0x555555,
    text: 0xffffff,
    muted: 0xb0b0b0,
    hint: 0x888888,
    hover: 0x3f3f3f,
    field: 0x18191e,
    selected_tab_text: 0xffffff,
    tab_text: 0xc0c0c0,
};

/// The user's choice, kept as a global so every view can read it.
pub struct Pref(pub ThemePref);
impl Global for Pref {}

pub fn theme(cx: &App) -> Theme {
    let pref = cx.try_global::<Pref>().map(|p| p.0).unwrap_or_default();
    let dark = match pref {
        ThemePref::Light => false,
        ThemePref::Dark => true,
        ThemePref::System => matches!(cx.window_appearance(), WindowAppearance::Dark | WindowAppearance::VibrantDark),
    };
    if dark { DARK } else { LIGHT }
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
    gpui::hsla((h % 360) as f32 / 360.0, 0.5, 0.55, 1.0)
}

/// A color for an address book tag, from its place in the tag list, so the
/// first dozen or so tags all look different.
pub fn tag_color(tag: &str, all: &[String]) -> Hsla {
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
