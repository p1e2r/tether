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
mod recordings;
mod remote;
mod theme;
mod tunnels;
mod widgets;

use crate::core::CoreRef;
use futures::{StreamExt, channel::mpsc};
use gpui::{App, AppContext, AssetSource, Bounds, Global, SharedString, TitlebarOptions, WindowBounds, WindowHandle, WindowOptions, px, size};
use std::borrow::Cow;
use tether_proto::msg::SessionKind;

/// The app's own SVG icons (the fallback behind Material Symbols).
struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        Ok(icons::ICONS.iter().find(|(p, _)| *p == path).map(|(_, b)| Cow::Borrowed(*b)))
    }
    fn list(&self, path: &str) -> anyhow::Result<Vec<SharedString>> {
        Ok(icons::ICONS.iter().filter(|(p, _)| p.starts_with(path)).map(|(p, _)| SharedString::from(*p)).collect())
    }
}

/// Open windows, so a new session joins the existing one.
pub struct Windows {
    pub core: CoreRef,
    pub remote: Option<WindowHandle<remote::RemoteWindow>>,
    pub files: Option<WindowHandle<remote::RemoteWindow>>,
    pub tunnels: Option<WindowHandle<remote::RemoteWindow>>,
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
    gpui_platform::application().with_assets(gpui_kit_material::icons::Assets::with(Assets)).run(move |cx: &mut App| {
        gpui_kit::init(cx);
        gpui_kit_material::init(cx);
        brand::init(&core.cfg().provision);
        cx.set_global(theme::Pref(core.cfg().theme));
        theme::sync(cx);
        cx.set_global(Windows { core: core.clone(), remote: None, files: None, tunnels: None, cm: None, recordings: None, cm_opening: false });
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(900.), px(620.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions { title: Some(brand::name().into()), ..Default::default() }),
                window_min_size: Some(size(px(720.), px(480.))),
                ..Default::default()
            },
            move |window, cx| cx.new(|cx| home::MainWindow::new(core, wake_rx, window, cx)),
        )
        .detach();
        cx.activate(true);
    });
    Ok(())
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
            titlebar: Some(TitlebarOptions { title: Some("Recordings".into()), ..Default::default() }),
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
    let w = cx.global::<Windows>();
    let core = w.core.clone();
    let existing = if files { w.files } else if tunnel { w.tunnels } else { w.remote };
    if let Some(h) = existing {
        let (t, p) = (target.clone(), password.clone());
        let ok = h.update(cx, move |view, window, cx| {
            view.add(t, p, kind, window, cx);
            window.activate_window();
        });
        if ok.is_ok() {
            return;
        }
    }
    let (wd, ht, title) = if files {
        (1000., 640., "File Transfer")
    } else if tunnel {
        (760., 480., "Port Forward")
    } else {
        (1200., 760., "Remote Desktop")
    };
    let bounds = Bounds::centered(None, size(px(wd), px(ht)), cx);
    let task = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions { title: Some(title.into()), ..Default::default() }),
            window_min_size: Some(size(px(560.), px(360.))),
            ..Default::default()
        },
        move |window, cx| {
            cx.new(|cx| {
                let mut v = remote::RemoteWindow::new(core, files, window, cx);
                v.add(target, password, kind, window, cx);
                v
            })
        },
    );
    cx.spawn(async move |cx| {
        if let Ok(h) = task.await {
            let _ = cx.update_global::<Windows, _>(|w, _| {
                if files {
                    w.files = Some(h)
                } else if tunnel {
                    w.tunnels = Some(h)
                } else {
                    w.remote = Some(h)
                }
            });
        }
    })
    .detach();
}
