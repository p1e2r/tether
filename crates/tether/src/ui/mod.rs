//! Desktop UI, built on GPUI (Zed's native, GPU-rendered Rust UI framework).
//!
//! The windows follow RustDesk's desktop layout: a main window (home and
//! settings), a window of remote sessions, a window of file transfers, and a
//! small connection window on the computer being controlled.
//!
//! The look is Material 3, from gpui-kit-material (on Longbridge GPUI Kit):
//! its color roles, shapes and type scale, its buttons, selection controls
//! and chips, and Google's Material Symbols for icons.

pub mod brand;
mod cm;
mod files;
mod home;
mod icons;
mod ontop;
mod recordings;
mod remote;
mod theme;
mod terminal;
mod tray;
mod tunnels;
mod widgets;

use crate::core::CoreRef;
use crate::i18n::{n_, tr};
use futures::{StreamExt, channel::mpsc};
use gpui::{App, AppContext, AssetSource, Bounds, Global, SharedString, TitlebarOptions, WindowBounds, WindowHandle, WindowOptions, px, size};
use std::borrow::Cow;
use tether_proto::msg::SessionKind;

/// The icons: Material Symbols drawn to SVG at build time (see build.rs), and
/// the app's own SVGs behind them.
struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        if path.starts_with("material-symbols/") {
            if let Some(svg) = icons::built_in(path) {
                return Ok(Some(Cow::Borrowed(svg.as_bytes())));
            }
            // A symbol missing from assets/symbols.txt (a kit upgrade, say):
            // draw the help symbol rather than nothing, and say which.
            static WARNED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
            let mut warned = WARNED.lock().unwrap();
            if !warned.iter().any(|p| p == path) {
                tracing::warn!("icon {path} isn't built in; add it to crates/tether/assets/symbols.txt");
                warned.push(path.to_string());
            }
            let help = gpui_kit_material::icons::Symbol::named("help").expect("help symbol").icon().style(gpui_kit_material::icons::Style::Rounded).asset_path();
            return Ok(icons::built_in(&help).map(|svg| Cow::Borrowed(svg.as_bytes())));
        }
        Ok(icons::ICONS.iter().find(|(p, _)| *p == path).map(|(_, b)| Cow::Borrowed(*b)))
    }
    fn list(&self, path: &str) -> anyhow::Result<Vec<SharedString>> {
        Ok(icons::ICONS
            .iter()
            .map(|(p, _)| *p)
            .chain(icons::built_in_paths())
            .filter(|p| p.starts_with(path))
            .map(SharedString::from)
            .collect())
    }
}

/// Open windows, so a new session joins the existing one.
pub struct Windows {
    pub core: CoreRef,
    /// The main window (home and settings), while it's open.
    pub main: Option<WindowHandle<home::MainWindow>>,
    /// The tray icon is up, so closing the main window can leave the app
    /// running to share this computer.
    pub tray: bool,
    pub remote: Option<WindowHandle<remote::RemoteWindow>>,
    pub files: Option<WindowHandle<remote::RemoteWindow>>,
    pub tunnels: Option<WindowHandle<remote::RemoteWindow>>,
    pub terminals: Option<WindowHandle<remote::RemoteWindow>>,
    pub cm: Option<WindowHandle<cm::CmWindow>>,
    pub recordings: Option<WindowHandle<recordings::RecordingsWindow>>,
    /// The connection window is being opened.
    pub cm_opening: bool,
}
impl Global for Windows {}

pub fn run(core: CoreRef) -> anyhow::Result<()> {
    core.ui.store(true, std::sync::atomic::Ordering::Relaxed);
    let (wake_tx, wake_rx) = mpsc::unbounded::<()>();
    {
        let tx = wake_tx.clone();
        *core.notify.lock().unwrap() = Some(Box::new(move || {
            let _ = tx.unbounded_send(());
        }));
    }
    gpui_platform::application().with_assets(Assets).run(move |cx: &mut App| {
        gpui_kit::init(cx);
        gpui_kit_material::init(cx);
        crate::i18n::set(&core.cfg().language);
        brand::init(&core.cfg().provision);
        cx.set_global(theme::Pref(core.cfg().theme));
        theme::sync(cx);
        cx.set_global(Windows { core: core.clone(), main: None, tray: false, remote: None, files: None, tunnels: None, terminals: None, cm: None, recordings: None, cm_opening: false });
        // One loop for the core's wakes, whichever windows are open.
        let mut wake = wake_rx;
        cx.spawn(async move |cx| {
            while wake.next().await.is_some() {
                // Coalesce bursts (frames arrive fast).
                while wake.try_recv().is_ok() {}
                cx.update(on_core_change);
            }
        })
        .detach();
        tray::start(cx);
        cx.on_window_closed(|cx, _| {
            if !cx.windows().is_empty() {
                return;
            }
            // With the tray icon up, a copy that shares this computer keeps
            // running there (as RustDesk's does) so others can still connect.
            let w = cx.global::<Windows>();
            if w.tray && w.core.host_mode && w.core.cfg().incoming_allowed() {
                return;
            }
            cx.quit();
        })
        .detach();
        open_main(cx);
        cx.activate(true);
    });
    Ok(())
}

/// Open the main window, or bring it to the front.
pub fn open_main(cx: &mut App) {
    if let Some(h) = cx.global::<Windows>().main {
        if h.update(cx, |_, window, _| window.activate_window()).is_ok() {
            cx.activate(true);
            return;
        }
    }
    let core = cx.global::<Windows>().core.clone();
    let bounds = Bounds::centered(None, size(px(900.), px(620.)), cx);
    let task = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions { title: Some(brand::name().into()), ..Default::default() }),
            window_min_size: Some(size(px(720.), px(480.))),
            ..Default::default()
        },
        move |window, cx| cx.new(|cx| home::MainWindow::new(core, window, cx)),
    );
    cx.spawn(async move |cx| {
        if let Ok(h) = task.await {
            let _ = cx.update_global::<Windows, _>(|w, _| w.main = Some(h));
        }
    })
    .detach();
    cx.activate(true);
}

/// The core changed: show or close the connection window, switch sides when
/// asked, and refresh the main window if it's open.
fn on_core_change(cx: &mut App) {
    let core = cx.global::<Windows>().core.clone();
    home::sync_cm(&core, cx);
    // A computer we were controlling asked us to switch sides: it gets to
    // control this one, with the one-time token it was handed.
    let switches = std::mem::take(&mut core.state.lock().unwrap().switch_out);
    for (id, token) in switches {
        open_session(cx, id, token, SessionKind::Control);
    }
    if let Some(h) = cx.global::<Windows>().main {
        if h.update(cx, |view, _, cx| view.poll(cx)).is_err() {
            cx.global_mut::<Windows>().main = None;
        }
    }
    tray::refresh(cx);
}

/// Every window: Material's 14px rem (the kit's components are sized in
/// rems), and the kit's colors follow system light/dark changes.
fn prepare_window<V: 'static>(window: &mut gpui::Window, cx: &mut gpui::Context<V>) {
    window.set_rem_size(px(gpui_kit_material::tokens::typography::BASE_PX));
    cx.observe_window_appearance(window, |_, _, cx| {
        theme::sync(cx);
        cx.notify();
    })
    .detach();
}

/// Keeps the UI in step with the core: one wake per change.
fn spawn_wake<V: 'static>(mut rx: mpsc::UnboundedReceiver<()>, cx: &mut gpui::Context<V>, on: fn(&mut V, &mut gpui::Context<V>)) {
    cx.spawn(async move |this, cx| {
        while rx.next().await.is_some() {
            // Coalesce bursts (frames arrive fast).
            while rx.try_recv().is_ok() {}
            if this.update(cx, |this, cx| on(this, cx)).is_err() {
                break;
            }
        }
    })
    .detach();
}

/// Open the Recordings window, or bring it to the front.
pub fn open_recordings(cx: &mut App) {
    if let Some(h) = cx.global::<Windows>().recordings {
        if h.update(cx, |_, window, _| window.activate_window()).is_ok() {
            return;
        }
    }
    let bounds = Bounds::centered(None, size(px(1100.), px(680.)), cx);
    let task = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions { title: Some(tr("Recordings").into()), ..Default::default() }),
            window_min_size: Some(size(px(720.), px(420.))),
            ..Default::default()
        },
        |window, cx| cx.new(|cx| recordings::RecordingsWindow::new(window, cx)),
    );
    cx.spawn(async move |cx| {
        if let Ok(h) = task.await {
            let _ = cx.update_global::<Windows, _>(|w, _| w.recordings = Some(h));
        }
    })
    .detach();
}

/// Open a session to `target` in the remote window (or the file transfer
/// window), making the window if it isn't open.
pub fn open_session(cx: &mut App, target: String, password: String, kind: SessionKind) {
    // File transfer and port forwarding each get a window of their own, as in RustDesk.
    let files = kind == SessionKind::FileTransfer;
    let tunnel = kind == SessionKind::Tunnel;
    let terminal = kind == SessionKind::Terminal;
    let w = cx.global::<Windows>();
    let core = w.core.clone();
    // "Open each session in a new window" (RustDesk's tabs off).
    let own = !files && !tunnel && !terminal && core.cfg().new_window;
    let existing = if files { w.files } else if tunnel { w.tunnels } else if terminal { w.terminals } else { w.remote };
    if let Some(h) = existing.filter(|_| !own) {
        let (t, p) = (target.clone(), password.clone());
        let ok = h.update(cx, move |view, window, cx| {
            view.add(t, p, kind, window, cx);
            window.activate_window();
        });
        if ok.is_ok() {
            return;
        }
    }
    let title = if files {
        n_("File Transfer")
    } else if tunnel {
        n_("Port Forward")
    } else if terminal {
        n_("Terminal")
    } else {
        n_("Remote Desktop")
    };
    let task = open_remote_window(cx, core, files, title, move |v, window, cx| v.add(target, password, kind, window, cx));
    if own {
        task.detach();
        return;
    }
    cx.spawn(async move |cx| {
        if let Ok(h) = task.await {
            let _ = cx.update_global::<Windows, _>(|w, _| {
                if files {
                    w.files = Some(h)
                } else if tunnel {
                    w.tunnels = Some(h)
                } else if terminal {
                    w.terminals = Some(h)
                } else {
                    w.remote = Some(h)
                }
            });
        }
    })
    .detach();
}

/// Open display `display` of a computer in a window of its own (RustDesk's
/// "Show displays as individual windows").
pub fn open_display_window(cx: &mut App, target: String, password: String, kind: SessionKind, display: u8) {
    let core = cx.global::<Windows>().core.clone();
    open_remote_window(cx, core, false, n_("Remote Desktop"), move |v, window, cx| v.add_display(target, password, kind, display, window, cx)).detach();
}

/// Open a window of sessions and fill it with `fill`.
fn open_remote_window(
    cx: &mut App,
    core: CoreRef,
    files: bool,
    title: &'static str,
    fill: impl FnOnce(&mut remote::RemoteWindow, &mut gpui::Window, &mut gpui::Context<remote::RemoteWindow>) + 'static,
) -> gpui::Task<anyhow::Result<WindowHandle<remote::RemoteWindow>>> {
    let (wd, ht) = match title {
        "File Transfer" => (1000., 640.),
        "Port Forward" => (760., 480.),
        "Terminal" => (900., 560.),
        _ => (1200., 760.),
    };
    let bounds = Bounds::centered(None, size(px(wd), px(ht)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions { title: Some(tr(title).into()), ..Default::default() }),
            window_min_size: Some(size(px(560.), px(360.))),
            ..Default::default()
        },
        move |window, cx| {
            cx.new(|cx| {
                let mut v = remote::RemoteWindow::new(core, files, window, cx);
                fill(&mut v, window, cx);
                v
            })
        },
    )
}

/// Take out the menu entries a custom client or strategy hides
/// (`hide-toolbar-*`), keeping the line above a group.
pub(crate) fn drop_hidden<V>(cfg: &crate::config::Config, items: &mut Vec<widgets::MenuItem<V>>) {
    const HIDE: [(&str, &str); 7] = [
        ("hide-toolbar-tcp-tunneling", "TCP tunneling"),
        ("hide-toolbar-terminal", "Terminal"),
        ("hide-toolbar-view-camera", "View camera"),
        ("hide-toolbar-switch-sides", "Switch sides"),
        ("hide-toolbar-screenshot", "Take screenshot"),
        ("hide-toolbar-os-password", "OS password…"),
        ("hide-toolbar-send-clipboard-keystrokes", "Send clipboard keystrokes"),
    ];
    let gone: Vec<&str> = HIDE.iter().filter(|h| cfg.flag(h.0)).map(|h| crate::i18n::tr(h.1)).collect();
    if gone.is_empty() {
        return;
    }
    let mut i = 0;
    while i < items.len() {
        if gone.contains(&items[i].label.as_ref()) {
            let it = items.remove(i);
            if it.divider && i < items.len() {
                items[i].divider = true;
            }
        } else {
            i += 1;
        }
    }
    if let Some(f) = items.first_mut() {
        f.divider = false;
    }
}
