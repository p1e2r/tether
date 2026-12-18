//! The tray icon (the menu bar on macOS), as in RustDesk: it shows this
//! computer's ID, opens the main window, and quits. While it's up, closing
//! the main window leaves the app running to share this computer.
//!
//! On Linux it is a StatusNotifierItem over D-Bus (no GTK); desktops without
//! a tray (GNOME without its extension) just don't show it.

use super::{Windows, brand};
use crate::i18n::{tr, trf};
use futures::{StreamExt, channel::mpsc};
use gpui::{App, Global};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

struct Tray {
    icon: TrayIcon,
    open: MenuId,
    quit: MenuId,
    /// The ID shown in the tooltip.
    id: Option<String>,
}
impl Global for Tray {}

enum Event {
    Menu(MenuId),
    Clicked,
}

/// Put up the tray icon. Without a tray (or on an error) the app works as
/// before: closing the main window quits it.
pub fn start(cx: &mut App) {
    // A custom client or strategy may turn it off (`hide-tray`).
    if std::env::var_os("TETHER_NO_TRAY").is_some() || cx.global::<Windows>().core.cfg().flag("hide-tray") {
        return;
    }
    let open = MenuItem::new(trf("Open {0}", &[&brand::name()]), true, None);
    let quit = MenuItem::new(tr("Quit"), true, None);
    let menu = Menu::new();
    if let Err(e) = menu.append_items(&[&open, &quit]) {
        tracing::info!("no tray icon: {e}");
        return;
    }
    let icon = match TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip(brand::name()).with_icon(icon()).with_title(brand::name()).build() {
        Ok(i) => i,
        Err(e) => {
            tracing::info!("no tray icon: {e}");
            return;
        }
    };
    let (tx, mut rx) = mpsc::unbounded::<Event>();
    let menu_tx = tx.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        let _ = menu_tx.unbounded_send(Event::Menu(e.id));
    })));
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        let open = matches!(e, TrayIconEvent::DoubleClick { .. })
            || matches!(e, TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } if cfg!(target_os = "linux"));
        if open {
            let _ = tx.unbounded_send(Event::Clicked);
        }
    }));
    cx.set_global(Tray { icon, open: open.id().clone(), quit: quit.id().clone(), id: None });
    cx.global_mut::<Windows>().tray = true;
    cx.spawn(async move |cx| {
        while let Some(e) = rx.next().await {
            cx.update(|cx| {
                let t = cx.global::<Tray>();
                match e {
                    Event::Menu(id) if id == t.quit => cx.quit(),
                    Event::Menu(id) if id == t.open => super::open_main(cx),
                    Event::Clicked => super::open_main(cx),
                    Event::Menu(_) => {}
                }
            });
        }
    })
    .detach();
    refresh(cx);
}

/// Keep the tooltip's ID current.
pub fn refresh(cx: &mut App) {
    if !cx.has_global::<Tray>() {
        return;
    }
    let id = cx.global::<Windows>().core.state.lock().unwrap().id.clone();
    let tray = cx.global_mut::<Tray>();
    if tray.id == id {
        return;
    }
    let tip = match &id {
        Some(id) => format!("{}\n{} {}", brand::name(), tr("ID"), tether_proto::id::pretty(id)),
        None => brand::name().to_string(),
    };
    let _ = tray.icon.set_tooltip(Some(tip));
    tray.id = id;
}

/// The app's mark until it has a logo: a white "T" on a rounded square in the
/// Material primary color.
fn icon() -> Icon {
    const N: usize = 32;
    let mut px = vec![0u8; N * N * 4];
    let inside = |x: usize, y: usize| {
        let r = 7.0f32;
        let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
        let cx = fx.clamp(r, N as f32 - r);
        let cy = fy.clamp(r, N as f32 - r);
        (fx - cx).powi(2) + (fy - cy).powi(2) <= r * r
    };
    for y in 0..N {
        for x in 0..N {
            let i = (y * N + x) * 4;
            if !inside(x, y) {
                continue;
            }
            let t = ((8..24).contains(&x) && (7..11).contains(&y)) || ((14..18).contains(&x) && (7..25).contains(&y));
            let rgb = if t { [255, 255, 255] } else { [0x67, 0x50, 0xa4] };
            px[i..i + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
        }
    }
    Icon::from_rgba(px, N as u32, N as u32).expect("icon size")
}
