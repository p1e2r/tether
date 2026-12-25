//! Wayland: the screen and the input go through the desktop portal, as in
//! RustDesk. One portal session asks the person at this computer once for
//! both (GNOME and KDE show their "Remote desktop" dialog). The picture
//! comes as a PipeWire stream per display; mouse and keyboard go through
//! the portal's RemoteDesktop calls. Desktops whose portal only shares the
//! screen (wlroots ones such as sway) get the input from enigo's Wayland
//! virtual keyboard and pointer instead.

use crate::capture::{pace, Coder, Control, Geometry};
use anyhow::{anyhow, Result};
use ashpd::desktop::{
    remote_desktop::{Axis, DeviceType, KeyState, RemoteDesktop, SelectDevicesOptions},
    screencast::{CursorMode, Screencast, SelectSourcesOptions, SourceType},
    PersistMode,
};
use pipewire::{
    context::ContextRc,
    main_loop::MainLoopRc,
    properties,
    spa::{
        param::{
            format::{FormatProperties, MediaSubtype, MediaType},
            format_utils,
            video::{VideoFormat, VideoInfoRaw},
            ParamType,
        },
        pod::{self, serialize::PodSerializer, Pod},
        utils::{Direction, Fraction, Rectangle, SpaTypes},
    },
    stream::{StreamFlags, StreamRc},
};
use std::{
    io::Cursor,
    os::fd::OwnedFd,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tether_proto::msg::{DisplayInfo, Key, MouseButton, Msg};
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Is this a Wayland session? Then the X11 capture only sees X programs.
pub fn active() -> bool {
    let wayland_type = std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t == "wayland");
    let wayland_only = std::env::var_os("WAYLAND_DISPLAY").is_some() && std::env::var_os("DISPLAY").is_none();
    wayland_type || wayland_only
}

/// One shared display: its PipeWire node and where it is on the desktop.
#[derive(Clone, Copy, Debug)]
pub struct Screen {
    pub node: u32,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

enum Input {
    Motion { node: u32, x: f64, y: f64 },
    Button { code: i32, down: bool },
    Scroll { dx: i32, dy: i32 },
    Key { sym: i32, down: bool },
}

/// A started portal session. Dropping it ends the session (the desktop's
/// "being shared" sign goes away).
pub struct Portal {
    pub screens: Vec<Screen>,
    /// Mouse and keyboard go through the portal.
    pub input: bool,
    fd: OwnedFd,
    tx: std::sync::mpsc::Sender<Input>,
}

struct Opened {
    screens: Vec<Screen>,
    input: bool,
    fd: OwnedFd,
    token: Option<String>,
}

impl Portal {
    /// Ask the person at this computer to share the screen (and the mouse
    /// and keyboard with `want_input`). `token` skips the question where
    /// the desktop remembers an earlier yes. Returns the new token to keep.
    pub fn start(want_input: bool, token: Option<String>) -> Result<(Arc<Portal>, Option<String>)> {
        let (res_tx, res_rx) = std::sync::mpsc::channel::<Result<Opened>>();
        let (tx, rx) = std::sync::mpsc::channel::<Input>();
        std::thread::Builder::new().name("tether-portal".into()).spawn(move || {
            futures::executor::block_on(async move {
                let sc = match Screencast::new().await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = res_tx.send(Err(anyhow!("no screen sharing portal: {e}")));
                        return;
                    }
                };
                let sources = SelectSourcesOptions::default()
                    .set_cursor_mode(CursorMode::EMBEDDED)
                    .set_sources(SourceType::MONITOR)
                    .set_multiple(true);
                // Screen and input together where the desktop offers both.
                let rd = match want_input {
                    true => match RemoteDesktop::new().await {
                        Ok(rd) if rd.available_device_types().await.is_ok_and(|t| t.contains(DeviceType::KEYBOARD | DeviceType::POINTER)) => Some(rd),
                        _ => None,
                    },
                    false => None,
                };
                if let Some(rd) = rd {
                    let opened = async {
                        let session = rd.create_session(Default::default()).await?;
                        let mut devices = SelectDevicesOptions::default().set_devices(DeviceType::KEYBOARD | DeviceType::POINTER);
                        if rd.version() >= 2 {
                            devices = devices.set_persist_mode(PersistMode::ExplicitlyRevoked).set_restore_token(token.as_deref());
                        }
                        rd.select_devices(&session, devices).await?;
                        sc.select_sources(&session, sources).await?;
                        let resp = rd.start(&session, None, Default::default()).await?.response()?;
                        let screens = resp.streams().iter().map(screen).collect::<Vec<_>>();
                        let fd = sc.open_pipe_wire_remote(&session, Default::default()).await?;
                        let input = resp.devices().contains(DeviceType::POINTER);
                        anyhow::Ok((session, Opened { screens, input, fd, token: resp.restore_token().map(str::to_owned) }))
                    }
                    .await;
                    match opened {
                        Ok((session, o)) => {
                            let _ = res_tx.send(Ok(o));
                            serve_input(&rd, &session, rx).await;
                            let _ = session.close().await;
                        }
                        Err(e) => {
                            let _ = res_tx.send(Err(e));
                        }
                    }
                    return;
                }
                let opened = async {
                    let session = sc.create_session(Default::default()).await?;
                    let sources = if sc.version() >= 4 { sources.set_persist_mode(PersistMode::ExplicitlyRevoked).set_restore_token(token.as_deref()) } else { sources };
                    sc.select_sources(&session, sources).await?;
                    let resp = sc.start(&session, None, Default::default()).await?.response()?;
                    let screens = resp.streams().iter().map(screen).collect::<Vec<_>>();
                    let fd = sc.open_pipe_wire_remote(&session, Default::default()).await?;
                    anyhow::Ok((session, Opened { screens, input: false, fd, token: resp.restore_token().map(str::to_owned) }))
                }
                .await;
                match opened {
                    Ok((session, o)) => {
                        let _ = res_tx.send(Ok(o));
                        // Nothing to send through the portal: wait for the end.
                        while rx.recv().is_ok() {}
                        let _ = session.close().await;
                    }
                    Err(e) => {
                        let _ = res_tx.send(Err(e));
                    }
                }
            });
        })?;
        let o = res_rx.recv().map_err(|_| anyhow!("the portal stopped"))?.map_err(|e| {
            if e.downcast_ref::<ashpd::Error>().is_some_and(|e| matches!(e, ashpd::Error::Response(ashpd::desktop::ResponseError::Cancelled))) {
                anyhow!("the person at that computer didn't allow screen sharing")
            } else {
                anyhow!("that computer's desktop didn't share its screen ({e})")
            }
        })?;
        if o.screens.is_empty() {
            return Err(anyhow!("no display was shared"));
        }
        info!("portal: {} display(s), input {}", o.screens.len(), if o.input { "through the portal" } else { "not through the portal" });
        Ok((Arc::new(Portal { screens: o.screens, input: o.input, fd: o.fd, tx }), o.token))
    }

    /// The shared displays, as the other side lists them.
    pub fn displays(&self) -> Vec<DisplayInfo> {
        self.screens
            .iter()
            .enumerate()
            .map(|(i, s)| DisplayInfo { index: i as u8, name: format!("Display {}", i + 1), width: s.w, height: s.h, primary: i == 0 })
            .collect()
    }
}

fn screen(s: &ashpd::desktop::screencast::Stream) -> Screen {
    let (x, y) = s.position().unwrap_or((0, 0));
    let (w, h) = s.size().unwrap_or((0, 0));
    Screen { node: s.pipe_wire_node_id(), x, y, w: w.max(0) as u32, h: h.max(0) as u32 }
}

/// Send mouse and keyboard through the portal until the session ends.
async fn serve_input(rd: &RemoteDesktop, session: &ashpd::desktop::Session<RemoteDesktop>, rx: std::sync::mpsc::Receiver<Input>) {
    while let Ok(first) = rx.recv() {
        // Many moves queue up while one call is out: only the last matters.
        let mut batch = vec![first];
        while let Ok(m) = rx.try_recv() {
            if let (Some(Input::Motion { .. }), Input::Motion { .. }) = (batch.last(), &m) {
                batch.pop();
            }
            batch.push(m);
        }
        for m in batch {
            let r = match m {
                Input::Motion { node, x, y } => rd.notify_pointer_motion_absolute(session, node, x, y, Default::default()).await,
                Input::Button { code, down } => rd.notify_pointer_button(session, code, state(down), Default::default()).await,
                Input::Scroll { dx, dy } => {
                    let mut r = Ok(());
                    if dy != 0 {
                        r = rd.notify_pointer_axis_discrete(session, Axis::Vertical, dy, Default::default()).await;
                    }
                    if dx != 0 && r.is_ok() {
                        r = rd.notify_pointer_axis_discrete(session, Axis::Horizontal, dx, Default::default()).await;
                    }
                    r
                }
                Input::Key { sym, down } => rd.notify_keyboard_keysym(session, sym, state(down), Default::default()).await,
            };
            if let Err(e) = r {
                warn!("portal input: {e}");
            }
        }
    }
}

fn state(down: bool) -> KeyState {
    if down { KeyState::Pressed } else { KeyState::Released }
}

/// Mouse and keyboard through the portal, for the input thread.
pub struct PortalInput {
    portal: Arc<Portal>,
    held: crate::input::Held,
}

impl PortalInput {
    pub fn new(portal: Arc<Portal>) -> Self {
        PortalInput { portal, held: Default::default() }
    }

    /// Let go of every key and mouse button held from the other side.
    pub fn release_all(&mut self) {
        for m in self.held.releases() {
            self.apply_rest(m);
        }
    }

    fn send(&self, m: Input) {
        let _ = self.portal.tx.send(m);
    }

    pub fn apply(&mut self, ctl: &Control, m: Msg) {
        self.held.note(&m);
        match m {
            Msg::MouseMove { x, y } => {
                let idx = (ctl.display.load(Ordering::Relaxed) as usize).min(self.portal.screens.len().saturating_sub(1));
                let s = self.portal.screens[idx];
                let g = *ctl.geometry.lock().unwrap();
                // Picture pixels to the stream's own (logical) size.
                let (iw, ih) = if g.img_w == 0 { (s.w.max(1), s.h.max(1)) } else { (g.img_w, g.img_h.max(1)) };
                let x = x.clamp(0, iw as i32 - 1) as f64 * s.w.max(1) as f64 / iw as f64;
                let y = y.clamp(0, ih as i32 - 1) as f64 * s.h.max(1) as f64 / ih as f64;
                self.send(Input::Motion { node: s.node, x, y });
            }
            m => self.apply_rest(m),
        }
    }

    /// Everything but moves (which need the picture's size).
    fn apply_rest(&mut self, m: Msg) {
        match m {
            Msg::MouseButton { button, down } => {
                // Linux evdev button codes.
                let code = match button {
                    MouseButton::Left => 0x110,
                    MouseButton::Right => 0x111,
                    MouseButton::Middle => 0x112,
                    MouseButton::Back => 0x113,
                    MouseButton::Forward => 0x114,
                };
                self.send(Input::Button { code, down });
            }
            Msg::Scroll { dx, dy } => self.send(Input::Scroll { dx, dy }),
            Msg::Key { key, down } => {
                if let Some(sym) = keysym(key) {
                    self.send(Input::Key { sym, down });
                }
            }
            Msg::Text(s) => {
                for c in s.chars() {
                    let sym = char_keysym(c);
                    self.send(Input::Key { sym, down: true });
                    self.send(Input::Key { sym, down: false });
                }
            }
            Msg::Action(tether_proto::msg::RemoteAction::CtrlAltDel) => {
                for (sym, down) in [(0xffe3, true), (0xffe9, true), (0xffff, true), (0xffff, false), (0xffe9, false), (0xffe3, false)] {
                    self.send(Input::Key { sym, down });
                }
            }
            _ => {}
        }
    }
}

impl Drop for PortalInput {
    fn drop(&mut self) {
        // Let go of anything still held so no key or button stays down here.
        self.release_all();
    }
}

/// X keysym of a character: Latin-1 as is, the rest in the Unicode range.
fn char_keysym(c: char) -> i32 {
    let u = c as u32;
    if (0x20..=0x7e).contains(&u) || (0xa0..=0xff).contains(&u) { u as i32 } else { 0x0100_0000 | u as i32 }
}

fn keysym(k: Key) -> Option<i32> {
    Some(match k {
        Key::Char(c) => char_keysym(c),
        Key::Enter => 0xff0d,
        Key::Escape => 0xff1b,
        Key::Backspace => 0xff08,
        Key::Tab => 0xff09,
        Key::Space => 0x20,
        Key::Delete => 0xffff,
        Key::Home => 0xff50,
        Key::End => 0xff57,
        Key::PageUp => 0xff55,
        Key::PageDown => 0xff56,
        Key::Left => 0xff51,
        Key::Up => 0xff52,
        Key::Right => 0xff53,
        Key::Down => 0xff54,
        Key::Shift => 0xffe1,
        Key::Control => 0xffe3,
        Key::Alt => 0xffe9,
        Key::Meta => 0xffeb,
        Key::CapsLock => 0xffe5,
        Key::Insert => 0xff63,
        Key::PrintScreen => 0xff61,
        Key::F(n @ 1..=24) => 0xffbe + n as i32 - 1,
        #[allow(unreachable_patterns)]
        _ => return None,
    })
}

/// Capture the shared displays from their PipeWire streams until `ctl.stop`.
pub fn spawn_capture(portal: Arc<Portal>, ctl: Arc<Control>, out: mpsc::Sender<Msg>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("tether-capture".into())
        .spawn(move || capture_loop(portal, ctl, out))
        .expect("spawn capture")
}

fn capture_loop(portal: Arc<Portal>, ctl: Arc<Control>, out: mpsc::Sender<Msg>) {
    let mut coder = Coder::default();
    let mut ack_wait_since: Option<Instant> = None;
    let latest: Arc<Mutex<Option<image::RgbaImage>>> = Arc::new(Mutex::new(None));
    let mut stream: Option<(usize, StreamThread)> = None;
    while !ctl.stop.load(Ordering::Acquire) {
        let started = Instant::now();
        let Some((fps, interval)) = pace(&ctl, &mut ack_wait_since) else { continue };
        let idx = (ctl.display.load(Ordering::Relaxed) as usize).min(portal.screens.len() - 1);
        if stream.as_ref().is_none_or(|(i, t)| *i != idx || t.handle.is_finished()) {
            stream = None;
            *latest.lock().unwrap() = None;
            match portal.fd.try_clone() {
                Ok(fd) => stream = Some((idx, StreamThread::start(fd, portal.screens[idx].node, latest.clone()))),
                Err(e) => warn!("pipewire: {e}"),
            }
        }
        let img = latest.lock().unwrap().clone();
        if let Some(img) = img {
            let s = portal.screens[idx];
            let (w, h) = img.dimensions();
            *ctl.geometry.lock().unwrap() = Geometry { x: s.x, y: s.y, img_w: w, img_h: h, mon_w: s.w.max(1), mon_h: s.h.max(1) };
            if !coder.push(&ctl, &out, idx as u32, img, fps) {
                break;
            }
        }
        if let Some(rest) = interval.checked_sub(started.elapsed()) {
            std::thread::sleep(rest);
        }
    }
}

/// A PipeWire main loop on its own thread, keeping the newest picture of one stream.
struct StreamThread {
    quit: pipewire::channel::Sender<()>,
    handle: std::thread::JoinHandle<()>,
}

impl StreamThread {
    fn start(fd: OwnedFd, node: u32, latest: Arc<Mutex<Option<image::RgbaImage>>>) -> Self {
        let (quit, quit_rx) = pipewire::channel::channel::<()>();
        let handle = std::thread::Builder::new()
            .name("tether-pipewire".into())
            .spawn(move || {
                if let Err(e) = run_stream(fd, node, latest, quit_rx) {
                    warn!("pipewire: {e:#}");
                    std::thread::sleep(Duration::from_millis(500));
                }
            })
            .expect("spawn pipewire");
        StreamThread { quit, handle }
    }
}

impl Drop for StreamThread {
    fn drop(&mut self) {
        let _ = self.quit.send(());
    }
}

fn run_stream(fd: OwnedFd, node: u32, latest: Arc<Mutex<Option<image::RgbaImage>>>, quit: pipewire::channel::Receiver<()>) -> Result<()> {
    pipewire::init();
    let main_loop = MainLoopRc::new(None)?;
    let context = ContextRc::new(&main_loop, None)?;
    let core = context.connect_fd_rc(fd, None)?;
    let stream = StreamRc::new(
        core,
        "Tether",
        properties::properties! {
            *pipewire::keys::MEDIA_TYPE => "Video",
            *pipewire::keys::MEDIA_CATEGORY => "Capture",
            *pipewire::keys::MEDIA_ROLE => "Screen",
        },
    )?;
    let _listener = stream
        .add_local_listener_with_user_data(VideoInfoRaw::default())
        .param_changed(|_, format, id, param| {
            let Some(param) = param else { return };
            if id != ParamType::Format.as_raw() {
                return;
            }
            if let Ok((MediaType::Video, MediaSubtype::Raw)) = format_utils::parse_format(param) {
                if let Err(e) = format.parse(param) {
                    warn!("pipewire format: {e:?}");
                }
            }
        })
        .process(move |stream, format| {
            let Some(mut buffer) = stream.dequeue_buffer() else { return };
            let datas = buffer.datas_mut();
            let Some(d) = datas.first_mut() else { return };
            let size = format.size();
            let (w, h) = (size.width, size.height);
            let stride = d.chunk().stride().max(0) as usize;
            let offset = d.chunk().offset() as usize;
            let Some(bytes) = d.data() else { return };
            if let Some(img) = to_rgba(format.format(), w, h, stride, &bytes[offset.min(bytes.len())..]) {
                *latest.lock().unwrap() = Some(img);
            }
        })
        .register()?;
    let obj = pod::object!(
        SpaTypes::ObjectParamFormat,
        ParamType::EnumFormat,
        pod::property!(FormatProperties::MediaType, Id, MediaType::Video),
        pod::property!(FormatProperties::MediaSubtype, Id, MediaSubtype::Raw),
        pod::property!(FormatProperties::VideoFormat, Choice, Enum, Id, VideoFormat::BGRx, VideoFormat::BGRx, VideoFormat::RGBx, VideoFormat::BGRA, VideoFormat::RGBA, VideoFormat::RGB),
        pod::property!(
            FormatProperties::VideoSize,
            Choice,
            Range,
            Rectangle,
            Rectangle { width: 1280, height: 720 },
            Rectangle { width: 1, height: 1 },
            Rectangle { width: 8192, height: 8192 }
        ),
        pod::property!(
            FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            Fraction { num: 60, denom: 1 },
            Fraction { num: 0, denom: 1 },
            Fraction { num: 1000, denom: 1 }
        ),
    );
    let values = PodSerializer::serialize(Cursor::new(Vec::new()), &pod::Value::Object(obj)).map_err(|e| anyhow!("{e:?}"))?.0.into_inner();
    let mut params = [Pod::from_bytes(&values).ok_or_else(|| anyhow!("bad format pod"))?];
    stream.connect(Direction::Input, Some(node), StreamFlags::AUTOCONNECT | StreamFlags::MAP_BUFFERS, &mut params)?;
    let ml = main_loop.clone();
    let _quit = quit.attach(main_loop.loop_(), move |_| ml.quit());
    main_loop.run();
    Ok(())
}

/// A raw PipeWire picture as RGBA, honouring the row stride.
fn to_rgba(format: VideoFormat, w: u32, h: u32, stride: usize, src: &[u8]) -> Option<image::RgbaImage> {
    let bpp = match format {
        VideoFormat::RGB => 3,
        VideoFormat::BGRx | VideoFormat::RGBx | VideoFormat::BGRA | VideoFormat::RGBA => 4,
        _ => return None,
    };
    let (w, h) = (w as usize, h as usize);
    let stride = if stride == 0 { w * bpp } else { stride };
    if w == 0 || h == 0 || src.len() < stride * (h - 1) + w * bpp {
        return None;
    }
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        let row = &src[y * stride..y * stride + w * bpp];
        let dst = &mut out[y * w * 4..(y + 1) * w * 4];
        for (s, d) in row.chunks_exact(bpp).zip(dst.chunks_exact_mut(4)) {
            match format {
                VideoFormat::BGRx | VideoFormat::BGRA => d.copy_from_slice(&[s[2], s[1], s[0], 255]),
                _ => d.copy_from_slice(&[s[0], s[1], s[2], 255]),
            }
        }
    }
    image::RgbaImage::from_raw(w as u32, h as u32, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysyms() {
        assert_eq!(keysym(Key::Char('a')), Some(0x61));
        assert_eq!(keysym(Key::Char('é')), Some(0xe9));
        assert_eq!(keysym(Key::Char('€')), Some(0x0100_20ac));
        assert_eq!(keysym(Key::Enter), Some(0xff0d));
        assert_eq!(keysym(Key::F(1)), Some(0xffbe));
        assert_eq!(keysym(Key::F(12)), Some(0xffc9));
    }

    #[test]
    fn stride_and_order() {
        // 2x2 BGRx with 4 bytes of padding per row.
        let src = [3, 2, 1, 0, 6, 5, 4, 0, 9, 9, 9, 9, 30, 20, 10, 0, 60, 50, 40, 0, 9, 9, 9, 9];
        let img = to_rgba(VideoFormat::BGRx, 2, 2, 12, &src).unwrap();
        assert_eq!(img.get_pixel(0, 0).0, [1, 2, 3, 255]);
        assert_eq!(img.get_pixel(1, 1).0, [40, 50, 60, 255]);
        assert!(to_rgba(VideoFormat::BGRx, 2, 2, 12, &src[..10]).is_none());
    }

    /// Reads one picture from a PipeWire video source, the way a portal's
    /// stream is read. Needs a running PipeWire and a source node, e.g.
    /// `gst-launch-1.0 videotestsrc ! pipewiresink mode=provide`, with its
    /// id in TETHER_TEST_PW_NODE.
    #[test]
    #[ignore]
    fn pipewire_stream() {
        let node: u32 = std::env::var("TETHER_TEST_PW_NODE").unwrap().parse().unwrap();
        let dir = std::env::var("XDG_RUNTIME_DIR").unwrap();
        let sock = std::os::unix::net::UnixStream::connect(format!("{dir}/pipewire-0")).unwrap();
        let latest = Arc::new(Mutex::new(None));
        let t = StreamThread::start(sock.into(), node, latest.clone());
        let deadline = Instant::now() + Duration::from_secs(10);
        while latest.lock().unwrap().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let img = latest.lock().unwrap().take().expect("a picture");
        if let Ok(out) = std::env::var("TETHER_TEST_PW_OUT") {
            img.save(out).unwrap();
        }
        assert!(img.width() > 0 && img.height() > 0);
        drop(t);
    }
}
