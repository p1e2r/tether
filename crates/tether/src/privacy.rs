//! Privacy mode: the screen of the computer being controlled goes black for
//! anyone sitting at it, while the controller keeps seeing and using it.
//!
//! Each system does it its own way:
//! * Linux (X11): a black override-redirect window covers the screen and
//!   lets clicks through; screen capture then builds the picture from each
//!   window's own contents (the Composite extension), leaving that window out.
//! * Windows (10 2004 and later): a black topmost window marked
//!   `WDA_EXCLUDEFROMCAPTURE`, so screen capture never sees it.
//! * macOS: a black window at screen-saver level whose sharing type is
//!   "none", made by a small JavaScript for Automation helper (osascript).
//!   macOS 15 and later may capture it anyway; see UNFINISHED.md.
//!
//! The mode stays on while any session holds a [`Guard`].

use anyhow::{anyhow, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use tracing::info;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<Option<(usize, imp::Overlay)>> = Mutex::new(None);

/// Privacy mode is on (some session holds it). Only the X11 capture asks.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Keeps privacy mode on until dropped.
pub struct Guard(());

impl Drop for Guard {
    fn drop(&mut self) {
        let mut st = STATE.lock().unwrap();
        if let Some((n, _)) = st.as_mut() {
            *n -= 1;
            if *n == 0 {
                ACTIVE.store(false, Ordering::Release);
                if let Some((_, o)) = st.take() {
                    o.close();
                }
                info!("privacy mode off");
            }
        }
    }
}

/// Turn privacy mode on (or keep it on for one more session). Blocking.
pub fn enable() -> Result<Guard> {
    let mut st = STATE.lock().unwrap();
    match st.as_mut() {
        Some((n, _)) => *n += 1,
        None => {
            let o = imp::Overlay::open()?;
            *st = Some((1, o));
            ACTIVE.store(true, Ordering::Release);
            info!("privacy mode on");
        }
    }
    Ok(Guard(()))
}

/// The capture to use while privacy mode is on (Linux only: elsewhere the
/// system leaves the black window out of the normal capture).
#[cfg(target_os = "linux")]
pub use imp::Grabber;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::{
        sync::Arc,
        thread::JoinHandle,
        time::{Duration, Instant},
    };
    use x11rb::{
        connection::Connection,
        protocol::{
            composite::{self, ConnectionExt as _},
            shape,
            xfixes::{self, ConnectionExt as _},
            xproto::{self, ConnectionExt as _, CreateWindowAux, EventMask, StackMode, WindowClass},
            Event,
        },
        rust_connection::RustConnection,
        wrapper::ConnectionExt as _,
    };

    /// The black window's id, so capture leaves it out.
    static WINDOW: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    pub struct Overlay {
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl Overlay {
        pub fn open() -> Result<Overlay> {
            if std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v == "wayland") || std::env::var_os("DISPLAY").is_none() {
                anyhow::bail!("privacy mode needs an X11 desktop on Linux (Wayland isn't supported yet)");
            }
            let (conn, screen) = x11rb::connect(None).map_err(|e| anyhow!("can't open the display: {e}"))?;
            for ext in [composite::X11_EXTENSION_NAME, xfixes::X11_EXTENSION_NAME, shape::X11_EXTENSION_NAME] {
                if x11rb::connection::RequestConnection::extension_information(&conn, ext).ok().flatten().is_none() {
                    anyhow::bail!("privacy mode needs the X server's {ext} extension");
                }
            }
            conn.composite_query_version(0, 4)?.reply()?;
            conn.xfixes_query_version(5, 0)?.reply()?;
            let root = conn.setup().roots[screen].clone();
            // Keep every window's contents off screen too, so capture can read
            // what the black window hides.
            conn.composite_redirect_subwindows(root.root, composite::Redirect::AUTOMATIC)?.check()?;
            let win = conn.generate_id()?;
            conn.create_window(
                x11rb::COPY_DEPTH_FROM_PARENT,
                win,
                root.root,
                0,
                0,
                root.width_in_pixels,
                root.height_in_pixels,
                0,
                WindowClass::INPUT_OUTPUT,
                x11rb::COPY_FROM_PARENT,
                &CreateWindowAux::new().override_redirect(1).background_pixel(root.black_pixel).event_mask(EventMask::EXPOSURE),
            )?
            .check()?;
            conn.change_property8(xproto::PropMode::REPLACE, win, xproto::AtomEnum::WM_NAME, xproto::AtomEnum::STRING, b"Tether privacy mode")?;
            // An empty input shape: clicks go through to the windows below,
            // so the controller's mouse keeps working.
            let region = conn.generate_id()?;
            conn.xfixes_create_region(region, &[])?;
            conn.xfixes_set_window_shape_region(win, shape::SK::INPUT, 0, 0, region)?;
            conn.xfixes_destroy_region(region)?;
            conn.map_window(win)?;
            conn.flush()?;
            WINDOW.store(win, Ordering::Release);
            let stop = Arc::new(AtomicBool::new(false));
            let st = stop.clone();
            let thread = std::thread::Builder::new().name("tether-privacy".into()).spawn(move || run(conn, root, win, st))?;
            Ok(Overlay { stop, thread: Some(thread) })
        }

        pub fn close(mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            WINDOW.store(0, Ordering::Release);
        }
    }

    fn run(conn: RustConnection, root: xproto::Screen, win: u32, stop: Arc<AtomicBool>) {
        const TEXT: &[u8] = b"This computer is being used remotely.";
        let font = conn.generate_id().ok();
        let gc = conn.generate_id().ok();
        if let (Some(font), Some(gc)) = (font, gc) {
            let _ = conn.open_font(font, b"fixed");
            let _ = conn.create_gc(gc, win, &xproto::CreateGCAux::new().foreground(0x8a8a8a).background(root.black_pixel).font(font));
        }
        let draw = |conn: &RustConnection| {
            if let Some(gc) = gc {
                let x = (root.width_in_pixels as i32 - TEXT.len() as i32 * 6) / 2;
                let _ = conn.image_text8(win, gc, x.max(0) as i16, root.height_in_pixels as i16 / 2, TEXT);
                let _ = conn.flush();
            }
        };
        let mut last_raise = Instant::now() - Duration::from_secs(1);
        while !stop.load(Ordering::Acquire) {
            while let Ok(Some(ev)) = conn.poll_for_event() {
                if let Event::Expose(_) = ev {
                    draw(&conn);
                }
            }
            // Stay above windows opened later.
            if last_raise.elapsed() > Duration::from_millis(250) {
                let _ = conn.configure_window(win, &xproto::ConfigureWindowAux::new().stack_mode(StackMode::ABOVE));
                let _ = conn.flush();
                last_raise = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = conn.destroy_window(win);
        let _ = conn.flush();
        // Closing the connection also ends the redirection it asked for.
    }

    /// Builds the screen picture from the windows' own contents, without the
    /// black window. One per capture thread.
    pub struct Grabber {
        conn: RustConnection,
        root: u32,
    }

    impl Grabber {
        pub fn new() -> Result<Grabber> {
            let (conn, screen) = x11rb::connect(None).map_err(|e| anyhow!("can't open the display: {e}"))?;
            let root = conn.setup().roots[screen].root;
            Ok(Grabber { conn, root })
        }

        /// The rectangle (in root coordinates) as it would look without the black window.
        pub fn grab(&self, x: i32, y: i32, w: u32, h: u32) -> Result<image::RgbaImage> {
            let skip = WINDOW.load(Ordering::Acquire);
            let mut img = image::RgbaImage::from_pixel(w, h, image::Rgba([0, 0, 0, 255]));
            let tree = self.conn.query_tree(self.root)?.reply()?;
            for &child in &tree.children {
                if child == skip {
                    continue;
                }
                let Ok(Ok(attr)) = self.conn.get_window_attributes(child).map(|c| c.reply()) else { continue };
                if attr.map_state != xproto::MapState::VIEWABLE || attr.class != WindowClass::INPUT_OUTPUT {
                    continue;
                }
                let Ok(Ok(g)) = self.conn.get_geometry(child).map(|c| c.reply()) else { continue };
                let (ww, wh) = (g.width as i32 + 2 * g.border_width as i32, g.height as i32 + 2 * g.border_width as i32);
                // The part of the window inside the rectangle.
                let (x0, y0) = ((g.x as i32).max(x), (g.y as i32).max(y));
                let (x1, y1) = ((g.x as i32 + ww).min(x + w as i32), (g.y as i32 + wh).min(y + h as i32));
                if x1 <= x0 || y1 <= y0 {
                    continue;
                }
                let pix = self.conn.generate_id()?;
                if self.conn.composite_name_window_pixmap(child, pix)?.check().is_err() {
                    continue;
                }
                let r = self
                    .conn
                    .get_image(xproto::ImageFormat::Z_PIXMAP, pix, (x0 - g.x as i32) as i16, (y0 - g.y as i32) as i16, (x1 - x0) as u16, (y1 - y0) as u16, !0)
                    .map(|c| c.reply());
                let _ = self.conn.free_pixmap(pix);
                let Ok(Ok(r)) = r else { continue };
                let (rw, rh) = ((x1 - x0) as usize, (y1 - y0) as usize);
                if r.data.len() < rw * rh * 4 || !(r.depth == 24 || r.depth == 32) {
                    continue;
                }
                for row in 0..rh {
                    for col in 0..rw {
                        let s = (row * rw + col) * 4;
                        let p = image::Rgba([r.data[s + 2], r.data[s + 1], r.data[s], 255]);
                        img.put_pixel((x0 - x) as u32 + col as u32, (y0 - y) as u32 + row as u32, p);
                    }
                }
            }
            Ok(img)
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::{
        sync::{mpsc, Arc},
        thread::JoinHandle,
        time::Duration,
    };
    use windows::{
        core::w,
        Win32::{
            Foundation::{HWND, LPARAM, LRESULT, WPARAM},
            Graphics::Gdi::{GetStockObject, BLACK_BRUSH, HBRUSH},
            System::LibraryLoader::GetModuleHandleW,
            UI::WindowsAndMessaging::*,
        },
    };

    pub struct Overlay {
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    unsafe extern "system" fn proc(h: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        unsafe { DefWindowProcW(h, m, w, l) }
    }

    impl Overlay {
        pub fn open() -> Result<Overlay> {
            let stop = Arc::new(AtomicBool::new(false));
            let st = stop.clone();
            let (tx, rx) = mpsc::channel::<Result<()>>();
            let thread = std::thread::Builder::new().name("tether-privacy".into()).spawn(move || unsafe {
                let inst = match GetModuleHandleW(None) {
                    Ok(i) => i,
                    Err(e) => {
                        let _ = tx.send(Err(anyhow!("{e}")));
                        return;
                    }
                };
                let class = WNDCLASSW {
                    lpfnWndProc: Some(proc),
                    hInstance: inst.into(),
                    lpszClassName: w!("TetherPrivacy"),
                    hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
                    ..Default::default()
                };
                RegisterClassW(&class);
                let (x, y) = (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN));
                let (cw, ch) = (GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
                let hwnd = match CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE,
                    w!("TetherPrivacy"),
                    w!("Tether privacy mode"),
                    WS_POPUP,
                    x,
                    y,
                    cw,
                    ch,
                    None,
                    None,
                    Some(inst.into()),
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = tx.send(Err(anyhow!("can't make the privacy window: {e}")));
                        return;
                    }
                };
                let _ = SetLayeredWindowAttributes(hwnd, windows::Win32::Foundation::COLORREF(0), 255, LWA_ALPHA);
                // Screen capture (ours included) leaves this window out.
                if let Err(e) = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) {
                    let _ = DestroyWindow(hwnd);
                    let _ = tx.send(Err(anyhow!("privacy mode needs Windows 10 version 2004 or later ({e})")));
                    return;
                }
                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                let _ = tx.send(Ok(()));
                let mut n = 0u32;
                while !st.load(Ordering::Acquire) {
                    let mut msg = MSG::default();
                    while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    n += 1;
                    if n % 5 == 0 {
                        let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = DestroyWindow(hwnd);
            })?;
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => Ok(Overlay { stop, thread: Some(thread) }),
                Ok(Err(e)) => Err(e),
                Err(_) => {
                    stop.store(true, Ordering::Release);
                    Err(anyhow!("the privacy window didn't open"))
                }
            }
        }

        pub fn close(mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::{process::Child, time::Duration};

    /// Black, borderless, above everything, ignored by the mouse, and left
    /// out of screen sharing.
    const SCRIPT: &str = r#"
ObjC.import('Cocoa');
var app = $.NSApplication.sharedApplication;
app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
var screens = $.NSScreen.screens;
var keep = [];
for (var i = 0; i < screens.count; i++) {
  var w = $.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(screens.objectAtIndex(i).frame, $.NSWindowStyleMaskBorderless, $.NSBackingStoreBuffered, false);
  w.backgroundColor = $.NSColor.blackColor;
  w.level = $.NSScreenSaverWindowLevel;
  w.sharingType = $.NSWindowSharingNone;
  w.ignoresMouseEvents = true;
  w.collectionBehavior = $.NSWindowCollectionBehaviorCanJoinAllSpaces | $.NSWindowCollectionBehaviorStationary;
  w.orderFrontRegardless;
  keep.push(w);
}
app.run;
"#;

    pub struct Overlay {
        child: Child,
    }

    impl Overlay {
        pub fn open() -> Result<Overlay> {
            let mut child = std::process::Command::new("osascript")
                .args(["-l", "JavaScript", "-e", SCRIPT])
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| anyhow!("can't start the privacy window: {e}"))?;
            std::thread::sleep(Duration::from_millis(800));
            if let Ok(Some(status)) = child.try_wait() {
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    use std::io::Read;
                    let _ = e.read_to_string(&mut err);
                }
                anyhow::bail!("the privacy window closed at once ({status}): {}", err.trim());
            }
            Ok(Overlay { child })
        }

        pub fn close(mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
mod imp {
    use super::*;
    pub struct Overlay;
    impl Overlay {
        pub fn open() -> Result<Overlay> {
            anyhow::bail!("privacy mode isn't supported on this system")
        }
        pub fn close(self) {}
    }
}
