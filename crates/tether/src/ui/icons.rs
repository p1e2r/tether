//! Icons. The app names its icons with Lucide-style names; each draws as the
//! matching Google Material Symbol (Rounded, Apache-2.0, from
//! gpui-material-symbols through gpui-kit-material). The Lucide SVGs (ISC
//! license, see assets/icons/LICENSE) stay embedded as the fallback for any
//! name without a symbol.

use gpui_kit_material::icons::{Style, Symbol};
use std::{collections::HashMap, sync::OnceLock};

/// Lucide-style name to Material Symbol name.
const SYMBOLS: &[(&str, &str)] = &[
    ("activity", "speed"),
    ("arrow-down", "arrow_downward"),
    ("arrow-down-up", "swap_vert"),
    ("arrow-left", "arrow_back"),
    ("arrow-right", "arrow_forward"),
    ("arrow-right-left", "swap_horiz"),
    ("arrow-up", "arrow_upward"),
    ("book-user", "contacts"),
    ("cable", "cable"),
    ("check", "check"),
    ("chevron-down", "keyboard_arrow_down"),
    ("chevron-up", "keyboard_arrow_up"),
    ("circle-dot", "radio_button_checked"),
    ("circle-help", "help"),
    ("clipboard", "content_paste"),
    ("clock", "schedule"),
    ("compass", "explore"),
    ("copy", "content_copy"),
    ("ellipsis", "more_horiz"),
    ("ellipsis-vertical", "more_vert"),
    ("eye", "visibility"),
    ("file", "description"),
    ("folder", "folder"),
    ("folder-plus", "create_new_folder"),
    ("house", "home"),
    ("id-card", "badge"),
    ("info", "info"),
    ("keyboard", "keyboard"),
    ("laptop", "laptop_mac"),
    ("layout-grid", "grid_view"),
    ("list", "view_list"),
    ("lock", "lock"),
    ("log-in", "login"),
    ("log-out", "logout"),
    ("message-square", "chat"),
    ("monitor", "desktop_windows"),
    ("monitor-up", "screen_share"),
    ("mouse-pointer-2", "arrow_selector_tool"),
    ("network", "lan"),
    ("palette", "palette"),
    ("pencil", "edit"),
    ("phone", "call"),
    ("phone-off", "call_end"),
    ("pin", "push_pin"),
    ("pin-off", "keep_off"),
    ("plus", "add"),
    ("minus", "remove"),
    ("power", "power_settings_new"),
    ("refresh-cw", "refresh"),
    ("rotate-cw", "refresh"),
    ("search", "search"),
    ("settings", "settings"),
    ("shield-check", "verified_user"),
    ("star", "star"),
    ("terminal", "terminal"),
    ("trash", "delete"),
    ("videocam", "videocam"),
    ("tv-minimal", "tv"),
    ("user", "person"),
    ("user-round", "account_circle"),
    ("video", "videocam"),
    ("volume-2", "volume_up"),
    ("x", "close"),
    ("zap", "bolt"),
    ("record", "fiber_manual_record"),
    ("square", "stop"),
    ("volume-x", "volume_off"),
    ("eye-off", "visibility_off"),
    ("rotate-ccw", "restart_alt"),
    ("play", "play_arrow"),
    ("pause", "pause"),
    ("film", "movie"),
    ("download", "download"),
    ("folder-open", "folder_open"),
    ("keyboard-off", "keyboard_off"),
    ("printer", "print"),
    ("shield-plus", "admin_panel_settings"),
];

/// The Material Symbol for an app icon name, if there is one.
pub fn symbol(name: &str) -> Option<Symbol> {
    SYMBOLS.iter().find(|(n, _)| *n == name).and_then(|(_, s)| Symbol::named(s))
}

/// The asset path to draw an app icon from: its Material Symbol (filled or
/// not), else its own SVG.
pub fn path(name: &str, filled: bool) -> String {
    static PATHS: OnceLock<[HashMap<&'static str, String>; 2]> = OnceLock::new();
    let maps = PATHS.get_or_init(|| {
        let make = |fill: bool| {
            SYMBOLS
                .iter()
                .filter_map(|(n, _)| symbol(n).map(|s| (*n, s.icon().style(Style::Rounded).filled(fill).asset_path())))
                .collect::<HashMap<_, _>>()
        };
        [make(false), make(true)]
    });
    maps[filled as usize].get(name).cloned().unwrap_or_else(|| format!("icons/{name}.svg"))
}

mod built_in {
    include!(concat!(env!("OUT_DIR"), "/symbols.rs"));
}

/// The SVG of a Material Symbol asset path, if build.rs drew it (the symbols
/// in assets/symbols.txt, Rounded, outline and filled). The font itself isn't
/// built in.
pub fn built_in(path: &str) -> Option<&'static str> {
    let all = built_in::RENDERED;
    all.binary_search_by_key(&path, |(p, _)| *p).ok().map(|i| all[i].1)
}

/// Every built-in Material Symbol asset path.
pub fn built_in_paths() -> impl Iterator<Item = &'static str> {
    built_in::RENDERED.iter().map(|(p, _)| *p)
}

pub const ICONS: &[(&str, &[u8])] = &[
    ("icons/arrow-down-up.svg", include_bytes!("../../assets/icons/arrow-down-up.svg")),
    ("icons/arrow-left.svg", include_bytes!("../../assets/icons/arrow-left.svg")),
    ("icons/arrow-right.svg", include_bytes!("../../assets/icons/arrow-right.svg")),
    ("icons/arrow-right-left.svg", include_bytes!("../../assets/icons/arrow-right-left.svg")),
    ("icons/arrow-up.svg", include_bytes!("../../assets/icons/arrow-up.svg")),
    ("icons/book-user.svg", include_bytes!("../../assets/icons/book-user.svg")),
    ("icons/cable.svg", include_bytes!("../../assets/icons/cable.svg")),
    ("icons/check.svg", include_bytes!("../../assets/icons/check.svg")),
    ("icons/chevron-down.svg", include_bytes!("../../assets/icons/chevron-down.svg")),
    ("icons/chevron-up.svg", include_bytes!("../../assets/icons/chevron-up.svg")),
    ("icons/circle-dot.svg", include_bytes!("../../assets/icons/circle-dot.svg")),
    ("icons/circle-help.svg", include_bytes!("../../assets/icons/circle-help.svg")),
    ("icons/clipboard.svg", include_bytes!("../../assets/icons/clipboard.svg")),
    ("icons/clock.svg", include_bytes!("../../assets/icons/clock.svg")),
    ("icons/compass.svg", include_bytes!("../../assets/icons/compass.svg")),
    ("icons/copy.svg", include_bytes!("../../assets/icons/copy.svg")),
    ("icons/ellipsis.svg", include_bytes!("../../assets/icons/ellipsis.svg")),
    ("icons/ellipsis-vertical.svg", include_bytes!("../../assets/icons/ellipsis-vertical.svg")),
    ("icons/eye.svg", include_bytes!("../../assets/icons/eye.svg")),
    ("icons/file.svg", include_bytes!("../../assets/icons/file.svg")),
    ("icons/folder.svg", include_bytes!("../../assets/icons/folder.svg")),
    ("icons/folder-plus.svg", include_bytes!("../../assets/icons/folder-plus.svg")),
    ("icons/house.svg", include_bytes!("../../assets/icons/house.svg")),
    ("icons/info.svg", include_bytes!("../../assets/icons/info.svg")),
    ("icons/keyboard.svg", include_bytes!("../../assets/icons/keyboard.svg")),
    ("icons/laptop.svg", include_bytes!("../../assets/icons/laptop.svg")),
    ("icons/layout-grid.svg", include_bytes!("../../assets/icons/layout-grid.svg")),
    ("icons/list.svg", include_bytes!("../../assets/icons/list.svg")),
    ("icons/lock.svg", include_bytes!("../../assets/icons/lock.svg")),
    ("icons/log-in.svg", include_bytes!("../../assets/icons/log-in.svg")),
    ("icons/message-square.svg", include_bytes!("../../assets/icons/message-square.svg")),
    ("icons/monitor.svg", include_bytes!("../../assets/icons/monitor.svg")),
    ("icons/monitor-up.svg", include_bytes!("../../assets/icons/monitor-up.svg")),
    ("icons/mouse-pointer-2.svg", include_bytes!("../../assets/icons/mouse-pointer-2.svg")),
    ("icons/network.svg", include_bytes!("../../assets/icons/network.svg")),
    ("icons/palette.svg", include_bytes!("../../assets/icons/palette.svg")),
    ("icons/pencil.svg", include_bytes!("../../assets/icons/pencil.svg")),
    ("icons/phone.svg", include_bytes!("../../assets/icons/phone.svg")),
    ("icons/pin.svg", include_bytes!("../../assets/icons/pin.svg")),
    ("icons/pin-off.svg", include_bytes!("../../assets/icons/pin-off.svg")),
    ("icons/plus.svg", include_bytes!("../../assets/icons/plus.svg")),
    ("icons/power.svg", include_bytes!("../../assets/icons/power.svg")),
    ("icons/refresh-cw.svg", include_bytes!("../../assets/icons/refresh-cw.svg")),
    ("icons/rotate-cw.svg", include_bytes!("../../assets/icons/rotate-cw.svg")),
    ("icons/search.svg", include_bytes!("../../assets/icons/search.svg")),
    ("icons/settings.svg", include_bytes!("../../assets/icons/settings.svg")),
    ("icons/shield-check.svg", include_bytes!("../../assets/icons/shield-check.svg")),
    ("icons/star.svg", include_bytes!("../../assets/icons/star.svg")),
    ("icons/trash.svg", include_bytes!("../../assets/icons/trash.svg")),
    ("icons/tv-minimal.svg", include_bytes!("../../assets/icons/tv-minimal.svg")),
    ("icons/user.svg", include_bytes!("../../assets/icons/user.svg")),
    ("icons/video.svg", include_bytes!("../../assets/icons/video.svg")),
    ("icons/volume-2.svg", include_bytes!("../../assets/icons/volume-2.svg")),
    ("icons/x.svg", include_bytes!("../../assets/icons/x.svg")),
    ("icons/zap.svg", include_bytes!("../../assets/icons/zap.svg")),
];

#[cfg(test)]
mod tests {
    #[test]
    fn every_icon_has_a_symbol() {
        for (p, _) in super::ICONS {
            let name = p.trim_start_matches("icons/").trim_end_matches(".svg");
            assert!(super::symbol(name).is_some(), "no Material Symbol for {name}");
        }
        for (n, _) in super::SYMBOLS {
            assert!(super::symbol(n).is_some(), "unknown symbol for {n}");
        }
    }

    /// The font isn't built in, only the SVGs build.rs drew from it: every
    /// symbol the app and the kit draw must be among them, and each must be
    /// what the font draws.
    #[test]
    fn every_symbol_is_built_in() {
        use gpui_kit_material::icons::{IconName, Style, SymbolIcon};
        let mut paths: Vec<String> = Vec::new();
        for (n, _) in super::SYMBOLS {
            for fill in [false, true] {
                paths.push(super::path(n, fill));
            }
        }
        // kit_icon's fallback, and the one drawn for a missing symbol.
        paths.push(gpui_kit_material::icons::Symbol::named("help").unwrap().icon().style(Style::Rounded).asset_path());
        for name in IconName::ALL {
            for fill in [false, true] {
                paths.push(name.symbol().icon().style(Style::Rounded).filled(fill).asset_path());
            }
        }
        for p in &paths {
            assert!(super::built_in(p).is_some(), "{p} isn't built in: add its name to assets/symbols.txt");
        }
        for p in super::built_in_paths() {
            let want = SymbolIcon::from_asset_path(p).unwrap().to_svg().unwrap();
            assert_eq!(super::built_in(p), Some(want.as_str()), "{p}");
        }
    }
}
