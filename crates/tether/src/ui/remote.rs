//! The remote desktop window (and, in files mode, the file transfer window):
//! one tab per session, the screen, a floating toolbar, and the password,
//! connecting and error dialogs inside the tab.

use super::{
    files::FilesView,
    terminal::TermView,
    tunnels::TunnelView,
    theme::{Theme, c, font, shape, theme},
    open_remote_window,
    widgets::{
        Btn, HasMenu, MAC, Menu, MenuItem, Submit, TextField, button, checkbox, close_button, dialog, icon, icon_button, icon_filled, kit_icon_filled, kit_icon, menu_layer, tab,
        toast,
    },
};
use gpui_kit_material::{
    components::{ButtonSize, ButtonTone, CheckboxState, IconButton, IconButtonVariant},
    tokens::elevation,
};
use crate::{
    config::{CodecPref, KeyboardMode, Quality, ScrollStyle, ViewOpts, ViewStyle},
    controller::{self, Event},
    core::{ChatLine, CoreRef},
};
use crate::i18n::{n_, tr, trf};
use futures::channel::mpsc;
use gpui::{
    AnyElement, Bounds, ClickEvent, Context, Corners, Div, Entity, FocusHandle, FontWeight, KeyDownEvent, KeyUpEvent, Modifiers,
    ModifiersChangedEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, NavigationDirection, Pixels, Point, Render,
    RenderImage, ScrollDelta, ScrollEvent, SharedString, Window, canvas, div, point, prelude::*, px, size,
};
use std::{
    cell::Cell,
    collections::HashSet,
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tether_proto::msg::{DisplayInfo, HostInfo, Key, MouseButton as RButton, Msg, Permissions, RemoteAction, SessionKind};

/// How long to keep trying after the other computer restarts.
const RESTART_WAIT: Duration = Duration::from_secs(600);

/// A click handler for a dialog button.
type Step = Box<dyn Fn(&ClickEvent, &mut Window, &mut gpui::App) + 'static>;

pub struct NeedPassword {
    waiting: bool,
    error: Option<String>,
    /// The two-step check: the box takes a code from an authenticator app.
    code: bool,
    /// Linux headless: a user name and password for an account there.
    linux: bool,
}

pub struct Session {
    pub(super) target: String,
    kind: SessionKind,
    password: String,
    pub(super) handle: controller::Handle,
    status: String,
    pub(super) connected: bool,
    closed: Option<String>,
    need_pw: Option<NeedPassword>,
    /// Put the cursor in the password dialog's first field on the next frame.
    focus_pw: bool,
    pw_field: Entity<TextField>,
    /// Linux headless: the account's user name.
    user_field: Entity<TextField>,
    /// Remote screen in BGRA, as GPUI wants it.
    pixels: Vec<u8>,
    size: (usize, usize),
    dirty: bool,
    image: Option<Arc<RenderImage>>,
    displays: Vec<DisplayInfo>,
    display: u8,
    /// The display this window was opened for, when each display has a
    /// window of its own.
    want_display: Option<u8>,
    /// Open the other displays in windows of their own once connected.
    split_displays: bool,
    /// Displays still to open in windows of their own.
    spawn_displays: Vec<u8>,
    perms: Permissions,
    pub(super) info: Option<HostInfo>,
    key_changed: bool,
    quality: Quality,
    pub(super) focus: FocusHandle,
    /// Where the screen was last drawn and its scale (window px per remote px).
    view: Rc<Cell<Option<(Bounds<Pixels>, f32)>>>,
    last_mouse: (i32, i32),
    mods: Modifiers,
    down: HashSet<String>,
    sid: u64,
    chat_open: bool,
    chat: Vec<ChatLine>,
    unread: usize,
    chat_input: Entity<TextField>,
    pub(super) files: Option<FilesView>,
    pub(super) tunnel: Option<TunnelView>,
    /// Terminal sessions: the shell's screen.
    pub(super) term: Option<TermView>,
    /// This side records the session: the file and when it started.
    recording: Option<(std::path::PathBuf, Instant)>,
    /// The other computer records the session itself.
    host_recording: bool,
    /// The other computer's sound plays here.
    sound: bool,
    privacy: bool,
    /// The other computer's mouse and keyboard are blocked.
    blocked: bool,
    /// The restart question is showing.
    confirm_restart: bool,
    /// The OS password dialog is showing: what is typed goes to the other
    /// computer as keystrokes, then Enter.
    os_password: bool,
    /// "Remember password" is ticked in the password box.
    remember_pw: bool,
    /// "Trust this device" is ticked in the two-step check.
    trust_device: bool,
    /// Custom image quality and frames per second, when picked over the presets.
    custom_quality: Option<(u8, u16)>,
    /// The custom quality dialog is open with these values.
    quality_dialog: Option<(u8, u16)>,
    /// The codec picked for this session.
    codec: CodecPref,
    /// Sizes each display over there can switch to, and its size now.
    resolutions: std::collections::HashMap<u8, ((u32, u32), Vec<(u32, u32)>)>,
    /// Restart was asked for at this time (the session ending soon after is expected).
    restart_asked: Option<Instant>,
    /// The other computer is restarting: reconnecting since then.
    restarting: Option<Instant>,
    /// When to try connecting again while it restarts.
    retry_at: Option<Instant>,
    /// The server's name for this session (relay sessions only): notes go
    /// to the audit log under it.
    server_session: Option<String>,
    /// The note dialog is showing; `true`: close the tab after it.
    note: Option<bool>,
    /// The end-of-session note was asked for already.
    note_asked: bool,
    note_field: Entity<TextField>,
    ask_for_note: bool,
    /// Display and input options, remembered for this computer.
    opts: ViewOpts,
    /// The other computer's mouse pointer, in its screen's pixels.
    cursor: Option<(i32, i32)>,
    /// Where the local mouse is over the screen (Original size follows it).
    pointer: Rc<Cell<Option<Point<Pixels>>>>,
    /// With scroll bars: the part of a large screen shown, as fractions
    /// across and down (0 is the left or top edge).
    pan: Rc<Cell<(f32, f32)>>,
    /// The area the screen is drawn in, as last painted.
    area: Rc<Cell<Option<Bounds<Pixels>>>>,
    /// A scroll bar is being dragged: down the screen (or across), where the
    /// mouse went down and the fraction then.
    bar_drag: Option<(bool, f32, f32)>,
    /// The custom scale dialog is open with this percent.
    scale_dialog: Option<u16>,
    /// Quality monitor: frames and bytes this second, and the last results.
    meter: (Instant, u32, usize),
    fps: u32,
    bytes_per_sec: usize,
    delay: Option<u32>,
    /// "Switch sides" was asked with this token at this time.
    switching: Option<(String, Instant)>,
    /// Voice call: none, calling (waiting for an answer) or on.
    call: CallUi,
    /// Where the session's events wake: the window it is in (it changes
    /// when the tab moves to a window of its own).
    wake: Arc<Mutex<mpsc::UnboundedSender<()>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.connected && self.opts.lock_after && self.perms.input && self.kind == SessionKind::Control {
            let _ = self.handle.to_host.send(Msg::Action(RemoteAction::LockScreen));
        }
        let _ = self.handle.to_host.send(Msg::Bye("closed".into()));
    }
}

impl Session {
    fn send(&self, m: Msg) {
        let _ = self.handle.to_host.send(m);
    }

    /// Change a display or input option and remember it for this computer.
    fn set_opts(&mut self, core: &CoreRef, f: impl FnOnce(&mut ViewOpts)) {
        f(&mut self.opts);
        self.handle.clipboard.store(!self.opts.no_clipboard, std::sync::atomic::Ordering::Relaxed);
        self.send_follow();
        let (target, opts) = (self.target.clone(), self.opts);
        core.update_cfg(|c| c.peers.entry(target).or_default().view = opts);
    }

    /// Ask the other computer to say when its pointer or front window moves
    /// to another display, as the options say.
    fn send_follow(&self) {
        if self.connected && self.kind == SessionKind::Control {
            self.send(Msg::SetFollow { cursor: self.opts.follow_cursor, window: self.opts.follow_window });
        }
    }

    /// The view is larger than the window can move around: original size or
    /// a custom scale.
    fn movable(&self) -> bool {
        matches!(self.opts.style, ViewStyle::Original | ViewStyle::Custom)
    }

    /// Mouse and keyboard go to the other computer.
    fn input_on(&self) -> bool {
        self.connected && self.perms.input && self.kind == SessionKind::Control && !self.opts.view_only
    }

    fn remote_pos(&self, p: Point<Pixels>) -> Option<(i32, i32)> {
        let (b, s) = self.view.get()?;
        if !b.contains(&p) {
            return None;
        }
        let x = f32::from(p.x - b.origin.x) / s;
        let y = f32::from(p.y - b.origin.y) / s;
        Some((x.floor() as i32, y.floor() as i32))
    }

    /// Show the end-of-session note dialog, once, when this app asks for
    /// notes and the server knows the session.
    fn ask_note(&mut self, then_close: bool) -> bool {
        if self.note_asked || self.server_session.is_none() || !self.ask_for_note {
            return false;
        }
        self.note_asked = true;
        self.note = Some(then_close);
        true
    }

    fn label(&self, core: &CoreRef) -> String {
        let alias = core.cfg().peers.get(&self.target).map(|p| p.alias.clone()).unwrap_or_default();
        if alias.is_empty() { tether_proto::id::pretty(&self.target) } else { alias }
    }

    /// Apply an event. Returns a line to show briefly, if any.
    fn apply(&mut self, ev: Event) -> Option<String> {
        match ev {
            Event::Status(s) => {
                if self.restarting.is_none() {
                    // The controller's status lines are English; known ones are translated.
                    self.status = tr(&s).to_string()
                }
            }
            Event::Term(d) => {
                if let Some(t) = self.term.as_mut() {
                    t.feed(&d)
                }
            }
            Event::TermExit { code, error } => {
                if let Some(t) = self.term.as_mut() {
                    t.ended = Some(match (error, code) {
                        (Some(e), _) => trf("The terminal closed: {0}.", &[&e]),
                        (None, Some(c)) => trf("The shell ended (exit code {0}).", &[&c]),
                        (None, None) => tr("The shell ended.").into(),
                    });
                }
            }
            Event::NeedPassword { waiting, error } => {
                self.need_pw = Some(NeedPassword { waiting, error, code: false, linux: false });
                self.focus_pw = true;
            }
            Event::NeedCode { error } => {
                self.need_pw = Some(NeedPassword { waiting: false, error, code: true, linux: false });
                self.focus_pw = true;
            }
            Event::NeedLinuxLogin { error } => {
                self.need_pw = Some(NeedPassword { waiting: false, error, code: false, linux: true });
                self.focus_pw = true;
            }
            Event::Perms(p) => self.perms = p,
            Event::Connected { displays, perms, info, key_changed, session, .. } => {
                let back = self.restarting.take().is_some();
                self.server_session = session;
                self.note_asked = false;
                self.retry_at = None;
                self.connected = true;
                self.closed = None;
                self.need_pw = None;
                self.display = displays.iter().find(|d| d.primary).map(|d| d.index).unwrap_or(0);
                if let Some(d) = self.want_display.filter(|d| displays.iter().any(|x| x.index == *d)) {
                    if d != self.display {
                        self.display = d;
                        self.send(Msg::SelectDisplay(d));
                    }
                } else if self.want_display.is_none() && !back && matches!(self.kind, SessionKind::Control | SessionKind::View) && self.split_displays {
                    // The first window keeps the main display; each other
                    // display opens in a window of its own.
                    let main = self.display;
                    self.spawn_displays = displays.iter().map(|d| d.index).filter(|i| *i != main).collect();
                }
                self.displays = displays;
                self.perms = perms;
                self.info = info;
                self.key_changed = key_changed;
                self.status.clear();
                // RustDesk's RDP item: forward a free port to Remote Desktop.
                if self.perms.tunnel && self.tunnel.as_ref().is_some_and(|v| v.rdp && v.rows.is_empty()) {
                    let _ = self.handle.tunnels.send(crate::controller::TunnelCmd::Add(crate::tunnel::Forward { local_port: 0, host: "localhost".into(), port: super::tunnels::RDP_PORT }));
                }
                if !matches!(self.kind, SessionKind::FileTransfer | SessionKind::Tunnel) {
                    let (quality, fps) = self.quality.preset();
                    self.send(Msg::SetQuality { quality, fps });
                }
                if self.opts.follow_cursor || self.opts.follow_window {
                    self.send_follow();
                }
                if let Some(f) = self.files.as_mut() {
                    f.sep = if self.info.as_ref().is_some_and(|i| i.os == "windows") { "\\" } else { "/" };
                    let req = f.req();
                    let _ = self.handle.to_host.send(Msg::Roots { req });
                }
                if back {
                    return Some(tr("The computer is back").into());
                }
            }
            Event::Frame { size, patches, bytes, .. } => {
                self.meter.1 += 1;
                self.meter.2 += bytes;
                if self.meter.0.elapsed() >= Duration::from_secs(1) {
                    let secs = self.meter.0.elapsed().as_secs_f32();
                    self.fps = (self.meter.1 as f32 / secs).round() as u32;
                    self.bytes_per_sec = (self.meter.2 as f32 / secs) as usize;
                    self.meter = (Instant::now(), 0, 0);
                }
                if self.size != size {
                    self.size = size;
                    self.pixels = vec![0; size.0 * size.1 * 4];
                    for px in self.pixels.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
                let (w, h) = size;
                for p in patches {
                    if p.x + p.w > w || p.y + p.h > h || p.rgba.len() < p.w * p.h * 4 {
                        continue;
                    }
                    for row in 0..p.h {
                        let src = &p.rgba[row * p.w * 4..(row + 1) * p.w * 4];
                        let off = ((p.y + row) * w + p.x) * 4;
                        let dst = &mut self.pixels[off..off + p.w * 4];
                        // RGBA to BGRA a pixel at a time (see x11grab's to_rgba).
                        for (d, s) in dst.chunks_exact_mut(4).zip(src.chunks_exact(4)) {
                            let v = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                            d.copy_from_slice(&((v.swap_bytes() >> 8) | 0xff00_0000).to_le_bytes());
                        }
                    }
                }
                self.dirty = true;
            }
            Event::Cursor { x, y } => self.cursor = Some((x, y)),
            Event::FollowDisplay(d) => {
                if d != self.display && self.displays.iter().any(|x| x.index == d) {
                    self.display = d;
                    self.cursor = None;
                    self.send(Msg::SelectDisplay(d));
                }
            }
            Event::Delay(ms) => self.delay = Some(ms),
            Event::Clipboard(_) => {}
            Event::Fs(m) => {
                if let Some(f) = self.files.as_mut() {
                    if f.on_fs(m) {
                        let path = f.remote.path.clone();
                        let path = if path.is_empty() { f.remote.roots.first().cloned().unwrap_or_default() } else { path };
                        f.list_remote(&self.handle, path);
                    }
                }
            }
            Event::Transfer { xfer, file, bytes, done, error } => {
                if let Some(f) = self.files.as_mut() {
                    if let Some(side) = f.on_transfer(xfer, file, bytes, done, error) {
                        f.refresh(&self.handle, side);
                    }
                }
            }
            Event::Forward { fwd, bound, error } => {
                if let Some(v) = self.tunnel.as_mut() {
                    let rdp = v.rdp && fwd.port == super::tunnels::RDP_PORT && fwd.host == "localhost";
                    v.on_forward(fwd, bound, error);
                    if let (true, Some(port)) = (rdp, bound) {
                        v.rdp = false;
                        if let Err(e) = super::tunnels::launch_rdp(port) {
                            v.error = Some(e);
                        }
                    }
                }
            }
            Event::Tunnels(n) => {
                if let Some(v) = self.tunnel.as_mut() {
                    v.conns = n;
                }
            }
            Event::Chat(t) => {
                self.chat.push(ChatLine { mine: false, text: t });
                if !self.chat_open {
                    self.unread += 1;
                }
            }
            Event::Recording { on, file, error } => {
                if let Some(e) = error {
                    return Some(capitalize(&e));
                }
                if on {
                    self.recording = file.map(|f| (f, Instant::now()));
                } else {
                    self.recording = None;
                    if let Some(f) = file.filter(|f| f.exists()) {
                        return Some(trf("Recording saved: {0}", &[&f.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()]));
                    }
                }
            }
            Event::HostRecording(on) => self.host_recording = on,
            Event::Sound { on, error } => {
                self.sound = on;
                if let Some(e) = error {
                    return Some(trf("No sound: {0}", &[&e]));
                }
            }
            Event::Voice { on, error } => {
                let was = self.call;
                self.call = if on { CallUi::On } else { CallUi::None };
                if let Some(e) = error {
                    return Some(capitalize(&e));
                }
                return match (was, on) {
                    (CallUi::On, true) | (CallUi::None, false) => None,
                    (_, true) => Some(tr("Voice call started").into()),
                    (_, false) => Some(tr("Voice call ended").into()),
                };
            }
            Event::Resolutions { display, current, list } => {
                if let Some(d) = self.displays.iter_mut().find(|d| d.index == display) {
                    (d.width, d.height) = current;
                }
                self.resolutions.insert(display, (current, list));
            }
            Event::Printed { file, error } => {
                return Some(match (file, error) {
                    (_, Some(e)) => trf("Couldn't print the document from the other computer: {0}", &[&e]),
                    (Some(f), None) => trf("Printed a document from the other computer (copy in {0})", &[&f.display().to_string()]),
                    (None, None) => return None,
                });
            }
            Event::Privacy { on, error } => {
                self.privacy = on;
                if let Some(e) = error {
                    return Some(capitalize(&e));
                }
                return Some(if on { tr("Privacy mode on: the other screen is black") } else { tr("Privacy mode off") }.into());
            }
            Event::ActionDone { action: a @ (RemoteAction::BlockInputOn | RemoteAction::BlockInputOff), error } => {
                self.blocked = a == RemoteAction::BlockInputOn;
                if let Some(e) = error {
                    return Some(capitalize(&e));
                }
                return Some(if self.blocked { tr("The other computer's mouse and keyboard are blocked") } else { tr("The other computer's mouse and keyboard work again") }.into());
            }
            Event::ActionDone { action, error } => match (action, error) {
                (_, Some(e)) => {
                    if matches!(action, RemoteAction::Restart | RemoteAction::Elevate) {
                        self.restart_asked = None;
                    }
                    if action == RemoteAction::SwitchSides {
                        self.switching = None;
                    }
                    return Some(capitalize(&e));
                }
                (RemoteAction::Restart, None) => {
                    self.restart_asked = Some(Instant::now());
                    return Some(tr("The other computer is restarting").into());
                }
                (RemoteAction::LockScreen, None) => return Some(tr("Locked the other computer").into()),
                (RemoteAction::Elevate, None) => {
                    // Like a restart: the session ends, then comes back.
                    self.restart_asked = Some(Instant::now());
                    return Some(trf("The other computer is starting {0} again with administrator rights", &[&super::brand::name()]).into());
                }
                (RemoteAction::SwitchSides, _) => {}
                _ => {}
            },
            Event::Closed(r) => {
                let was = self.connected;
                self.connected = false;
                self.need_pw = None;
                self.recording = None;
                self.sound = false;
                self.privacy = false;
                self.blocked = false;
                // Expected after a restart: wait for the computer to come back.
                if self.restart_asked.is_some_and(|t| t.elapsed() < Duration::from_secs(120)) && was {
                    self.restart_asked = None;
                    self.restarting = Some(Instant::now());
                }
                if let Some(since) = self.restarting {
                    if since.elapsed() < RESTART_WAIT {
                        self.retry_at = Some(Instant::now() + Duration::from_secs(if was { 15 } else { 5 }));
                        self.status = tr("Waiting for the computer to come back…").into();
                        return None;
                    }
                    self.restarting = None;
                    self.closed = Some(tr("the computer didn't come back after restarting").into());
                    return None;
                }
                self.closed = Some(r);
                if was {
                    self.ask_note(false);
                }
            }
        }
        None
    }

    /// Turn the pixel buffer into a GPU image when it changed. Old images are
    /// returned so the caller can free them.
    fn refresh_image(&mut self) -> Option<Arc<RenderImage>> {
        if !self.dirty || self.size.0 == 0 {
            return None;
        }
        self.dirty = false;
        let buf = image::RgbaImage::from_raw(self.size.0 as u32, self.size.1 as u32, self.pixels.clone())?;
        let new = Arc::new(RenderImage::new(vec![image::Frame::new(buf)]));
        self.image.replace(new)
    }

    // --- input --------------------------------------------------------------

    fn mouse_move(&mut self, p: Point<Pixels>) {
        if self.drag_bar(p) {
            return;
        }
        if let Some(r) = self.remote_pos(p) {
            if r != self.last_mouse {
                self.last_mouse = r;
                self.send(Msg::MouseMove { x: r.0, y: r.1 });
            }
        }
    }

    fn mouse_button(&mut self, p: Point<Pixels>, b: MouseButton, down: bool) {
        if !down && self.bar_drag.take().is_some() {
            return;
        }
        let swap = self.opts.swap_buttons;
        let button = match b {
            MouseButton::Left if swap => RButton::Right,
            MouseButton::Right if swap => RButton::Left,
            MouseButton::Left => RButton::Left,
            MouseButton::Right => RButton::Right,
            MouseButton::Middle => RButton::Middle,
            MouseButton::Navigate(NavigationDirection::Back) => RButton::Back,
            MouseButton::Navigate(NavigationDirection::Forward) => RButton::Forward,
        };
        if let Some(r) = self.remote_pos(p) {
            self.last_mouse = r;
            self.send(Msg::MouseMove { x: r.0, y: r.1 });
        } else if down {
            return;
        }
        self.send(Msg::MouseButton { button, down });
    }

    fn scroll(&mut self, ev: &ScrollEvent) {
        let (dx, dy) = match ev.delta {
            ScrollDelta::Lines(d) => (d.x, d.y),
            ScrollDelta::Pixels(d) => (f32::from(d.x) / 40.0, f32::from(d.y) / 40.0),
        };
        let (dx, dy) = ((-dx).round() as i32, (-dy).round() as i32);
        let (dx, dy) = if self.opts.reverse_wheel { (-dx, -dy) } else { (dx, dy) };
        if dx != 0 || dy != 0 {
            self.send(Msg::Scroll { dx, dy });
        }
    }

    /// Move a dragged scroll bar. Returns whether one is dragged.
    fn drag_bar(&mut self, p: Point<Pixels>) -> bool {
        let Some((down, start, frac)) = self.bar_drag else { return false };
        let (Some(area), Some((draw, _))) = (self.area.get(), self.view.get()) else { return true };
        let (len, room) = if down { (f32::from(draw.size.height), f32::from(area.size.height)) } else { (f32::from(draw.size.width), f32::from(area.size.width)) };
        let (_, travel) = bar_thumb(room, len);
        let at = f32::from(if down { p.y } else { p.x });
        let f = if travel > 0.0 { (frac + (at - start) / travel).clamp(0.0, 1.0) } else { 0.0 };
        let (x, y) = self.pan.get();
        self.pan.set(if down { (x, f) } else { (f, y) });
        true
    }

    /// Local "command" key becomes Control when a Mac controls a PC.
    fn platform_key(&self) -> Key {
        let host_mac = self.info.as_ref().is_some_and(|i| i.os == "macos");
        if MAC && !host_mac { Key::Control } else { Key::Meta }
    }

    fn sync_mods(&mut self, m: Modifiers) {
        let plat = self.platform_key();
        let mut pairs = vec![(self.mods.control, m.control, Key::Control), (self.mods.alt, m.alt, Key::Alt), (self.mods.platform, m.platform, plat)];
        if self.opts.keyboard == KeyboardMode::Map {
            pairs.push((self.mods.shift, m.shift, Key::Shift));
        }
        for (was, now, k) in pairs {
            if was != now {
                self.send(Msg::Key { key: k, down: now });
            }
        }
        self.mods = m;
    }

    fn key_down(&mut self, ev: &KeyDownEvent) {
        let k = &ev.keystroke;
        let m = k.modifiers;
        self.sync_mods(m);
        if self.opts.keyboard == KeyboardMode::Map {
            // Each key down and up over there as here; modifiers are already sent.
            if let Some(key) = map_key(&k.key).or_else(|| char_key(&k.key)) {
                if self.down.insert(k.key.clone()) || ev.is_held {
                    self.send(Msg::Key { key, down: true });
                }
            }
            return;
        }
        let chord = m.control || m.platform || (m.alt && !MAC);
        if !chord {
            if let Some(t) = &k.key_char {
                if !t.is_empty() && !t.chars().any(char::is_control) {
                    self.send(Msg::Text(t.clone()));
                    return;
                }
            }
        }
        if let Some(key) = map_key(&k.key) {
            if m.shift {
                self.send(Msg::Key { key: Key::Shift, down: true });
            }
            self.send(Msg::Key { key, down: true });
            if m.shift {
                self.send(Msg::Key { key: Key::Shift, down: false });
            }
            self.down.insert(k.key.clone());
        }
    }

    fn key_up(&mut self, ev: &KeyUpEvent) {
        if self.down.remove(&ev.keystroke.key) {
            if let Some(key) = map_key(&ev.keystroke.key).or_else(|| char_key(&ev.keystroke.key)) {
                self.send(Msg::Key { key, down: false });
            }
        }
    }
}

/// A key that types one character, as itself (lower case).
fn char_key(name: &str) -> Option<Key> {
    let mut chars = name.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_control() => Some(Key::Char(c.to_lowercase().next().unwrap_or(c))),
        _ => None,
    }
}

fn map_key(name: &str) -> Option<Key> {
    Some(match name {
        "enter" => Key::Enter,
        "escape" => Key::Escape,
        "backspace" => Key::Backspace,
        "tab" => Key::Tab,
        "space" => Key::Space,
        "delete" => Key::Delete,
        "insert" => Key::Insert,
        "home" => Key::Home,
        "end" => Key::End,
        "pageup" => Key::PageUp,
        "pagedown" => Key::PageDown,
        "left" => Key::Left,
        "right" => Key::Right,
        "up" => Key::Up,
        "down" => Key::Down,
        _ => {
            if let Some(n) = name.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()) {
                if (1..=24).contains(&n) {
                    return Some(Key::F(n));
                }
            }
            let mut ch = name.chars();
            let c = ch.next()?;
            if ch.next().is_some() {
                return None;
            }
            Key::Char(c.to_ascii_lowercase())
        }
    })
}


// ---------------------------------------------------------------------------
// The window.

pub struct RemoteWindow {
    core: CoreRef,
    files_mode: bool,
    wake: mpsc::UnboundedSender<()>,
    pub(super) tabs: Vec<Session>,
    active: usize,
    next_sid: u64,
    toolbar_open: bool,
    /// The toolbar hides when the mouse goes down the screen.
    toolbar_unpinned: bool,
    menu: Option<Menu<Self>>,
    toast: Option<(SharedString, Instant)>,
    /// "Keep this window on top" is on.
    on_top: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallUi {
    None,
    Calling,
    On,
}

impl HasMenu for RemoteWindow {
    fn menu_slot(&mut self) -> &mut Option<Menu<Self>> {
        &mut self.menu
    }
}

impl RemoteWindow {
    pub fn new(core: CoreRef, files_mode: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (wake, rx) = mpsc::unbounded();
        super::spawn_wake(rx, cx, Self::poll);
        super::prepare_window(window, cx);
        // Tick once a second while something shows a running clock.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let alive = this.update(cx, |this, cx| {
                    if this.tabs.iter().any(|t| t.recording.is_some() || t.restarting.is_some()) {
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();
        let toolbar_unpinned = core.cfg().toolbar_unpinned;
        RemoteWindow { core, files_mode, wake, tabs: vec![], active: 0, next_sid: 0, toolbar_open: true, toolbar_unpinned, menu: None, toast: None, on_top: false }
    }

    fn poll(&mut self, cx: &mut Context<Self>) {
        let mut notes = Vec::new();
        let mut split = Vec::new();
        for t in &mut self.tabs {
            while let Ok(ev) = t.handle.events.try_recv() {
                if let Some(n) = t.apply(ev) {
                    notes.push(n);
                }
            }
            for d in t.spawn_displays.drain(..) {
                split.push((t.target.clone(), t.password.clone(), t.kind, d));
            }
        }
        for (target, password, kind, d) in split {
            super::open_display_window(cx, target, password, kind, d);
        }
        if let Some(n) = notes.pop() {
            self.toast(n, cx);
        }
        self.retry_restarted(cx);
        cx.notify();
    }

    /// While a computer restarts, connect to it again every few seconds.
    fn retry_restarted(&mut self, cx: &mut Context<Self>) {
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        for i in 0..self.tabs.len() {
            let Some(at) = self.tabs[i].retry_at else { continue };
            if at <= now {
                self.tabs[i].retry_at = None;
                self.redial(i);
            } else {
                next = Some(next.map_or(at, |n| n.min(at)));
            }
        }
        if let Some(at) = next {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(at.saturating_duration_since(Instant::now()) + Duration::from_millis(50)).await;
                let _ = this.update(cx, |this, cx| {
                    this.retry_restarted(cx);
                    cx.notify();
                });
            })
            .detach();
        }
    }

    /// Start the tab's session again in place (after a restart).
    fn redial(&mut self, i: usize) {
        let t = &mut self.tabs[i];
        let _ = t.handle.to_host.send(Msg::Bye("closed".into()));
        let w = t.wake.clone();
        t.handle = controller::start(self.core.clone(), t.target.clone(), t.password.clone(), t.kind, true, move || {
            let _ = w.lock().unwrap().unbounded_send(());
        });
        t.handle.clipboard.store(!t.opts.no_clipboard, std::sync::atomic::Ordering::Relaxed);
        t.closed = None;
        t.connected = false;
        t.need_pw = None;
    }

    /// Save what the other computer's screen shows now as a PNG in
    /// Pictures/Tether, and say where.
    fn screenshot(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(t) = self.tabs.get(idx) else { return };
        let (w, h) = t.size;
        if w == 0 || h == 0 || t.pixels.len() < w * h * 4 {
            return;
        }
        // The buffer is BGRA (what GPUI draws); PNG wants RGBA.
        let mut rgba = t.pixels[..w * h * 4].to_vec();
        for p in rgba.chunks_exact_mut(4) {
            p.swap(0, 2);
            p[3] = 255;
        }
        let dir = dirs::picture_dir().or_else(dirs::home_dir).unwrap_or_else(|| std::path::PathBuf::from(".")).join("Tether");
        let base = format!("{} {}", crate::recording::stamp(crate::recording::now_unix()), crate::recording::safe_name(&t.target));
        // Two in the same second get files of their own.
        let res = std::fs::create_dir_all(&dir).map_err(|e| e.to_string()).and_then(|_| {
            let img = image::RgbaImage::from_raw(w as u32, h as u32, rgba).ok_or_else(|| "bad size".to_string())?;
            let (f, path) = crate::recording::create_unique(&dir, &base, "png").map_err(|e| e.to_string())?;
            let mut out = std::io::BufWriter::new(f);
            let r = img.write_to(&mut out, image::ImageFormat::Png).map_err(|e| e.to_string()).and_then(|_| std::io::Write::flush(&mut out).map_err(|e| e.to_string()));
            if r.is_err() {
                drop(out);
                let _ = std::fs::remove_file(&path);
            }
            r.map(|_| path)
        });
        match res {
            Ok(path) => self.toast(trf("Screenshot saved to {0}", &[&path.display()]), cx),
            Err(e) => self.toast(trf("Couldn't save the screenshot: {0}", &[&e]), cx),
        }
    }

    fn toast(&mut self, s: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.toast = Some((s.into(), Instant::now()));
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(2600)).await;
            let _ = this.update(cx, |this, cx| {
                if this.toast.as_ref().is_some_and(|(_, at)| at.elapsed() >= Duration::from_millis(2500)) {
                    this.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Start a session in a new tab (or in place of tab `at`).
    pub fn add(&mut self, target: String, password: String, kind: SessionKind, window: &mut Window, cx: &mut Context<Self>) {
        self.add_at(target, password, kind, None, None, window, cx)
    }

    /// Start a session in a new tab that shows display `display`.
    pub fn add_display(&mut self, target: String, password: String, kind: SessionKind, display: u8, window: &mut Window, cx: &mut Context<Self>) {
        self.add_at(target, password, kind, None, Some(display), window, cx)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_at(&mut self, target: String, password: String, kind: SessionKind, at: Option<usize>, want_display: Option<u8>, window: &mut Window, cx: &mut Context<Self>) {
        let wake = Arc::new(Mutex::new(self.wake.clone()));
        let w = wake.clone();
        let handle = controller::start(self.core.clone(), target.clone(), password.clone(), kind, true, move || {
            let _ = w.lock().unwrap().unbounded_send(());
        });
        self.next_sid += 1;
        let sid = self.next_sid;
        let (chat_input, note_field, pw_field, user_field) = self.session_fields(sid, window, cx);
        let files = (kind == SessionKind::FileTransfer).then(|| {
            let input = cx.new(|cx| TextField::new(n_("Folder name"), false, cx));
            cx.subscribe_in(&input, window, move |this, field, _: &Submit, _, cx| {
                let name = field.update(cx, |f, cx| f.take(cx));
                if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                    if let Some(f) = t.files.as_mut() {
                        if let Some(side) = f.naming {
                            f.mkdir(&t.handle, side, &name);
                        }
                    }
                    cx.notify();
                }
            })
            .detach();
            FilesView::new(None, input)
        });
        let tunnel = (kind == SessionKind::Tunnel).then(|| {
            let mut v = TunnelView::new(cx);
            let mut next = super::tunnels::RDP_NEXT.lock().unwrap();
            if let Some(n) = next.iter().position(|t| *t == target) {
                next.remove(n);
                v.rdp = true;
            }
            v
        });
        let term = (kind == SessionKind::Terminal).then(TermView::new);
        let s = Session {
            target,
            kind,
            password,
            handle,
            status: tr("Connecting…").into(),
            connected: false,
            closed: None,
            need_pw: None,
            focus_pw: false,
            pw_field,
            user_field,
            pixels: vec![],
            size: (0, 0),
            dirty: false,
            image: None,
            displays: vec![],
            display: 0,
            want_display,
            split_displays: self.core.cfg().displays_in_windows,
            spawn_displays: Vec::new(),
            perms: Permissions::NONE,
            info: None,
            key_changed: false,
            quality: self.core.cfg().quality,
            focus: cx.focus_handle(),
            view: Rc::new(Cell::new(None)),
            last_mouse: (-1, -1),
            mods: Modifiers::default(),
            down: HashSet::new(),
            sid,
            chat_open: false,
            chat: Vec::new(),
            unread: 0,
            chat_input,
            files,
            tunnel,
            term,
            recording: None,
            host_recording: false,
            sound: false,
            privacy: false,
            blocked: false,
            confirm_restart: false,
            os_password: false,
            remember_pw: false,
            trust_device: false,
            custom_quality: None,
            quality_dialog: None,
            codec: self.core.cfg().codec,
            resolutions: Default::default(),
            restart_asked: None,
            restarting: None,
            retry_at: None,
            server_session: None,
            note: None,
            note_asked: false,
            note_field,
            ask_for_note: self.core.cfg().ask_for_note(),
            opts: Default::default(),
            cursor: None,
            pointer: Rc::new(Cell::new(None)),
            pan: Rc::new(Cell::new((0.0, 0.0))),
            area: Rc::new(Cell::new(None)),
            bar_drag: None,
            scale_dialog: None,
            meter: (Instant::now(), 0, 0),
            fps: 0,
            bytes_per_sec: 0,
            delay: None,
            switching: None,
            call: CallUi::None,
            wake,
        };
        let mut s = s;
        s.opts = self.core.cfg().peers.get(&s.target).map(|p| p.view).unwrap_or_default();
        s.handle.clipboard.store(!s.opts.no_clipboard, std::sync::atomic::Ordering::Relaxed);
        let focus = s.focus.clone();
        let idx = match at {
            Some(i) => {
                self.tabs.insert(i, s);
                i
            }
            None => {
                self.tabs.push(s);
                self.tabs.len() - 1
            }
        };
        self.active = idx;
        window.focus(&focus, cx);
        cx.notify();
    }

    /// A session's text fields, answering in this window.
    fn session_fields(&mut self, sid: u64, window: &mut Window, cx: &mut Context<Self>) -> (Entity<TextField>, Entity<TextField>, Entity<TextField>, Entity<TextField>) {
        let chat_input = cx.new(|cx| TextField::new(n_("Type a message"), false, cx));
        cx.subscribe_in(&chat_input, window, move |this, field, _: &Submit, _, cx| {
            let text = field.update(cx, |f, cx| f.take(cx)).trim().to_string();
            if text.is_empty() {
                return;
            }
            if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                t.send(Msg::Chat(text.clone()));
                t.chat.push(ChatLine { mine: true, text });
                cx.notify();
            }
        })
        .detach();
        let note_field = cx.new(|cx| TextField::new(n_("What was done in this session"), false, cx));
        cx.subscribe_in(&note_field, window, move |this, _, _: &Submit, window, cx| this.save_note(sid, true, window, cx)).detach();
        let pw_field = cx.new(|cx| TextField::new(n_("Password"), true, cx));
        cx.subscribe_in(&pw_field, window, move |this, _, _: &Submit, _, cx| this.submit_password(sid, cx)).detach();
        let user_field = cx.new(|cx| TextField::new(n_("User name"), false, cx));
        cx.subscribe_in(&user_field, window, move |this, _, _: &Submit, window, cx| {
            if let Some(t) = this.tabs.iter().find(|t| t.sid == sid) {
                let f = t.pw_field.read(cx).focus.clone();
                window.focus(&f, cx);
            }
        })
        .detach();
        (chat_input, note_field, pw_field, user_field)
    }

    /// Take over a live session moved here from another window.
    fn adopt(&mut self, mut s: Session, window: &mut Window, cx: &mut Context<Self>) {
        self.next_sid += 1;
        let sid = self.next_sid;
        let (chat_input, note_field, pw_field, user_field) = self.session_fields(sid, window, cx);
        s.sid = sid;
        s.chat_input = chat_input;
        s.note_field = note_field;
        s.pw_field = pw_field;
        s.user_field = user_field;
        s.focus = cx.focus_handle();
        s.image = None;
        s.dirty = true;
        *s.wake.lock().unwrap() = self.wake.clone();
        let focus = s.focus.clone();
        self.tabs.push(s);
        self.active = self.tabs.len() - 1;
        window.focus(&focus, cx);
        let _ = self.wake.unbounded_send(());
        cx.notify();
    }

    /// Move tab `i`, still connected, to a window of its own (as dragging a
    /// tab out of RustDesk's window).
    fn move_to_window(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if i >= self.tabs.len() || self.tabs.len() < 2 {
            return;
        }
        let s = self.tabs.remove(i);
        if let Some(img) = s.image.clone() {
            cx.drop_image(img, Some(window));
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        open_remote_window(cx, self.core.clone(), self.files_mode, n_("Remote Desktop"), move |v, window, cx| v.adopt(s, window, cx)).detach();
        cx.notify();
    }

    /// Send the note (when `save` and there is one) and close the dialog,
    /// and the tab if it was closing.
    fn save_note(&mut self, sid: u64, save: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(i) = self.tabs.iter().position(|t| t.sid == sid) else { return };
        let t = &mut self.tabs[i];
        let Some(then_close) = t.note.take() else { return };
        let text = t.note_field.update(cx, |f, cx| f.take(cx)).trim().to_string();
        let mut saved = false;
        if save && !text.is_empty() {
            if let Some(session) = t.server_session.clone() {
                self.core.send(tether_proto::rendezvous::ToServer::Audit(tether_proto::rendezvous::AuditEvent::Note { session, note: text }));
                saved = true;
            }
        }
        if then_close {
            self.close_tab(i, window, cx);
        } else {
            window.focus(&self.tabs[i].focus, cx);
            if saved {
                self.toast(tr("Note saved"), cx);
            }
            cx.notify();
        }
    }

    fn submit_password(&mut self, sid: u64, cx: &mut Context<Self>) {
        let Some(t) = self.tabs.iter_mut().find(|t| t.sid == sid) else { return };
        let pw = t.pw_field.update(cx, |f, cx| f.take(cx));
        if t.os_password {
            // Type the other computer's own sign-in password, then Enter.
            t.os_password = false;
            if !pw.is_empty() && t.connected {
                t.send(Msg::Text(pw));
                t.send(Msg::Key { key: Key::Enter, down: true });
                t.send(Msg::Key { key: Key::Enter, down: false });
            }
            cx.notify();
            return;
        }
        if pw.is_empty() {
            return;
        }
        if t.need_pw.as_ref().is_some_and(|n| n.linux) {
            let user = t.user_field.update(cx, |f, cx| f.take(cx));
            let _ = t.handle.password.send((format!("{}\n{pw}", user.trim()), false));
            t.need_pw = None;
            t.status = tr("Starting the desktop on the other computer…").into();
            cx.notify();
            return;
        }
        if t.need_pw.as_ref().is_some_and(|n| n.code) {
            let _ = t.handle.password.send((pw, t.trust_device));
            t.need_pw = None;
            t.status = tr("Checking the code…").into();
            cx.notify();
            return;
        }
        t.password = pw.clone();
        let _ = t.handle.password.send((pw, t.remember_pw));
        if let Some(n) = t.need_pw.as_mut() {
            n.error = None;
        }
        // Keep the box up while someone there may still click Accept.
        if !t.need_pw.as_ref().is_some_and(|n| n.waiting) {
            t.need_pw = None;
        }
        t.status = tr("Logging in…").into();
        cx.notify();
    }

    fn close_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if i >= self.tabs.len() {
            return;
        }
        if self.tabs[i].connected && self.tabs[i].ask_note(true) {
            let f = self.tabs[i].note_field.read(cx).focus.clone();
            window.focus(&f, cx);
            cx.notify();
            return;
        }
        let t = self.tabs.remove(i);
        if let Some(img) = t.image.clone() {
            cx.drop_image(img, Some(window));
        }
        drop(t);
        if self.active >= self.tabs.len() && self.active > 0 {
            self.active -= 1;
        }
        if self.tabs.is_empty() {
            window.remove_window();
        }
        cx.notify();
    }

    /// Ask the other computer to control this one instead, then close this
    /// tab once it has connected back (as RustDesk's "Switch sides").
    fn switch_sides(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(t) = self.tabs.get_mut(i) else { return };
        let token = tether_proto::crypto::random_password(32);
        let from = t.info.as_ref().map(|h| h.id.clone()).filter(|id| !id.is_empty());
        self.core.state.lock().unwrap().switch_tokens.push(crate::core::SwitchToken { token: token.clone(), from, at: Instant::now() });
        t.send(Msg::SwitchSides(token.clone()));
        t.switching = Some((token, Instant::now()));
        let sid = t.sid;
        self.toast(tr("Waiting for the other computer to connect back…"), cx);
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(400)).await;
                let done = this.update_in(cx, |this, window, cx| {
                    let Some(i) = this.tabs.iter().position(|t| t.sid == sid) else { return true };
                    let Some((token, at)) = this.tabs[i].switching.clone() else { return true };
                    let waiting = this.core.state.lock().unwrap().switch_tokens.iter().any(|t| t.token == token);
                    if at.elapsed() >= Duration::from_secs(crate::core::SWITCH_SECONDS) {
                        this.core.state.lock().unwrap().switch_tokens.retain(|t| t.token != token);
                        this.tabs[i].switching = None;
                        this.toast(tr("The other computer didn't connect back"), cx);
                        return true;
                    }
                    if waiting {
                        return false;
                    }
                    // Used: the other computer is in control now.
                    let t = &mut this.tabs[i];
                    t.ask_for_note = false;
                    t.opts.lock_after = false;
                    this.close_tab(i, window, cx);
                    true
                });
                if done.unwrap_or(true) {
                    break;
                }
            }
        })
        .detach();
    }

    fn reconnect(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let old = self.tabs.remove(i);
        if let Some(img) = old.image.clone() {
            cx.drop_image(img, Some(window));
        }
        let (target, password, kind) = (old.target.clone(), old.password.clone(), old.kind);
        // Come back on the same display, and don't open the others again.
        let display = old.connected.then_some(old.display).or(old.want_display);
        drop(old);
        self.add_at(target, password, kind, Some(i), display, window, cx);
    }

    // --- views --------------------------------------------------------------

    fn tab_bar(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut bar = div().h(px(40.)).flex_none().flex().items_center().bg(c(t.pane)).border_b_1().border_color(c(t.border));
        for (i, s) in self.tabs.iter().enumerate() {
            let sel = i == self.active;
            let ic = match s.kind {
                SessionKind::FileTransfer => "folder",
                SessionKind::Tunnel => "cable",
                SessionKind::Terminal => "terminal",
                SessionKind::Camera => "videocam",
                _ => "monitor",
            };
            let dot = if s.connected { t.ok } else if s.closed.is_some() { t.err } else { t.warn };
            bar = bar.child(
                tab(t, ("tab", i), ic, s.label(&self.core), sel)
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.active = i;
                        if let Some(t) = this.tabs.get(i) {
                            window.focus(&t.focus, cx);
                        }
                        cx.notify();
                    }))
                    .child(div().size(px(8.)).rounded_full().bg(c(dot)))
                    .child(close_button(t, ("close", i)).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        cx.stop_propagation();
                        this.close_tab(i, window, cx)
                    }))),
            );
        }
        bar
    }

    /// A toolbar button: a Material filled tonal icon button (or a filled
    /// error one, for disconnect).
    fn tool(id: impl Into<gpui::ElementId>, ic: &str, danger: bool) -> IconButton {
        let label = ic.replace('-', " ");
        let glyph = if ic == "record" { kit_icon_filled(ic) } else { kit_icon(ic) };
        let b = IconButton::new(id, glyph, label).button_size(ButtonSize::ExtraSmall);
        if danger { b.variant(IconButtonVariant::Filled).tone(ButtonTone::Danger) } else { b.variant(IconButtonVariant::Tonal) }
    }

    /// A toolbar button that shows a state: filled while on (red for
    /// `danger`, like a recording in progress).
    fn tool_on(id: impl Into<gpui::ElementId>, ic: &str, on: bool, danger: bool) -> IconButton {
        let b = Self::tool(id, ic, false);
        match (on, danger) {
            (false, _) => b,
            (true, false) => b.variant(IconButtonVariant::Filled),
            (true, true) => b.variant(IconButtonVariant::Filled).tone(ButtonTone::Danger),
        }
    }

    /// A small badge over a toolbar button.
    fn badged(button: IconButton, badge: Div) -> Div {
        div().relative().child(button).child(badge)
    }

    fn toolbar(&mut self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Div {
        // Buttons a custom client or strategy hides (`hide-toolbar-*`).
        let hide = {
            let cfg = self.core.cfg();
            [
                cfg.flag("hide-toolbar-display-settings"),
                cfg.flag("hide-toolbar-keyboard-settings"),
                cfg.flag("hide-toolbar-voice-call"),
                cfg.flag("hide-recording-button"),
            ]
        };
        let s = &self.tabs[idx];
        if !self.toolbar_open {
            return div().absolute().top_0().left_0().right_0().flex().justify_center().child(
                div()
                    .id("toolbar-show")
                    .px_4()
                    .rounded_b(px(shape::MEDIUM))
                    .bg(c(t.surface_high))
                    .shadow(elevation::level(2))
                    .cursor_pointer()
                    .hover(move |s| s.bg(c(t.surface_highest)))
                    .child(icon("chevron-down", 20., t.muted))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.toolbar_open = true;
                        cx.notify();
                    })),
            );
        }
        let mut bar = div().flex().items_center().gap(px(6.));
        // Monitors.
        let display_no = div()
            .absolute()
            .top(px(-2.))
            .right(px(-2.))
            .min_w(px(16.))
            .h(px(16.))
            .px(px(4.))
            .rounded_full()
            .bg(c(t.accent))
            .text_color(c(t.on_accent))
            .text_size(px(font::LABEL_SMALL))
            .flex()
            .items_center()
            .justify_center()
            .child(format!("{}", s.display + 1));
        bar = bar.child(Self::badged(
            Self::tool("tb-display", "monitor", false).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(s) = this.tabs.get(idx) else { return };
                let cur = s.display;
                let items = s
                    .displays
                    .iter()
                    .map(|d| {
                        let n = d.index;
                        MenuItem::new(trf("Display {0}  ({1}×{2})", &[&(n + 1), &d.width, &d.height]), move |this: &mut Self, _, _| {
                            if let Some(t) = this.tabs.get_mut(idx) {
                                t.display = n;
                                t.send(Msg::SelectDisplay(n));
                            }
                        })
                        .checked(cur == n)
                    })
                    .collect::<Vec<_>>();
                let mut items = items;
                // Resolution of the display shown, as RustDesk's display menu.
                if let Some((now, list)) = s.resolutions.get(&cur).filter(|_| s.perms.input && !s.opts.view_only) {
                    let now = *now;
                    let mut list = list.clone();
                    if list.len() > 12 {
                        // Many modes: keep the ones shaped like the screen now.
                        let ratio = now.0 as f32 / now.1.max(1) as f32;
                        list.retain(|&(w, h)| (w, h) == now || ((w as f32 / h.max(1) as f32) - ratio).abs() < 0.02);
                        list.truncate(12);
                    }
                    for (n, (w, h)) in list.into_iter().enumerate() {
                        let item = MenuItem::new(trf("Resolution {0}×{1}", &[&w, &h]), move |this: &mut Self, _, _| {
                            if let Some(t) = this.tabs.get(idx) {
                                t.send(Msg::SetResolution { display: cur, width: w, height: h });
                            }
                        })
                        .checked((w, h) == now);
                        items.push(if n == 0 { item.divider() } else { item });
                    }
                }
                this.menu = Some(Menu { at: ev.position(), items });
                cx.notify();
            })),
            display_no,
        ));
        // Display settings.
        bar = bar.when(!hide[0], |bar| bar.child(Self::tool("tb-quality", "tv-minimal", false).on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
            let window_full = window.is_fullscreen();
            let Some(s) = this.tabs.get(idx) else { return };
            let cur = s.quality;
            let opts = s.opts;
            let (custom, codec) = (s.custom_quality, s.codec);
            let mut items: Vec<MenuItem<Self>> = [
                (ViewStyle::Original, tr("Original size")),
                (ViewStyle::Shrink, tr("Shrink to fit")),
                (ViewStyle::Stretch, tr("Stretch to fit")),
            ]
            .into_iter()
            .map(|(v, label)| {
                MenuItem::new(label, move |this: &mut Self, _, _| {
                    let core = this.core.clone();
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.set_opts(&core, |o| o.style = v);
                    }
                })
                .checked(opts.style == v)
            })
            .collect();
            items.push(
                MenuItem::new(trf("Scale {0}%…", &[&(opts.scale_factor() * 100.).round()]), move |this: &mut Self, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.scale_dialog = Some((t.opts.scale_factor() * 100.).round() as u16);
                    }
                })
                .checked(opts.style == ViewStyle::Custom),
            );
            if matches!(opts.style, ViewStyle::Original | ViewStyle::Custom) {
                for (n, (v, label)) in [(ScrollStyle::Auto, tr("Scroll with the mouse")), (ScrollStyle::Bars, tr("Scroll bars"))].into_iter().enumerate() {
                    let item = MenuItem::new(label, move |this: &mut Self, _, _| {
                        let core = this.core.clone();
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.set_opts(&core, |o| o.scroll = v);
                        }
                    })
                    .checked(opts.scroll == v);
                    items.push(if n == 0 { item.divider() } else { item });
                }
            }
            for (n, q) in Quality::ALL.into_iter().enumerate() {
                let item = MenuItem::new(tr(q.label()), move |this: &mut Self, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.quality = q;
                        t.custom_quality = None;
                        let (quality, fps) = q.preset();
                        t.send(Msg::SetQuality { quality, fps });
                    }
                })
                .checked(cur == q && custom.is_none());
                items.push(if n == 0 { item.divider() } else { item });
            }
            items.push(
                MenuItem::new(tr("Custom…"), move |this: &mut Self, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.quality_dialog = Some(t.custom_quality.unwrap_or_else(|| t.quality.preset()));
                    }
                })
                .checked(custom.is_some()),
            );
            if s.kind == SessionKind::Control {
                for (n, c) in CodecPref::ALL.into_iter().enumerate() {
                    let item = MenuItem::new(trf("Codec: {0}", &[&tr(c.label())]), move |this: &mut Self, _, _| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.codec = c;
                            t.send(Msg::SetCodec(c.codec()));
                        }
                    })
                    .checked(codec == c);
                    items.push(if n == 0 { item.divider() } else { item });
                }
            }
            let toggle = |label: &'static str, on: bool, f: fn(&mut ViewOpts)| {
                MenuItem::new(label, move |this: &mut Self, _, _| {
                    let core = this.core.clone();
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.set_opts(&core, f);
                    }
                })
                .checked(on)
            };
            items.push(toggle(tr("Show remote cursor"), opts.show_remote_cursor, |o| o.show_remote_cursor ^= true).divider());
            if opts.show_remote_cursor {
                items.push(toggle(tr("Zoom cursor"), opts.zoom_cursor, |o| o.zoom_cursor ^= true));
            }
            if s.kind == SessionKind::Control {
                items.push(toggle(tr("Follow remote cursor"), opts.follow_cursor, |o| o.follow_cursor ^= true));
                if s.displays.len() > 1 {
                    items.push(toggle(tr("Follow remote window focus"), opts.follow_window, |o| o.follow_window ^= true));
                }
            }
            items.push(toggle(tr("Show quality monitor"), opts.quality_monitor, |o| o.quality_monitor ^= true));
            items.push(
                MenuItem::new(tr("Refresh"), move |this: &mut Self, _, _| {
                    if let Some(t) = this.tabs.get(idx) {
                        t.send(Msg::Refresh);
                    }
                })
                .divider(),
            );
            items.push(
                MenuItem::new(tr("Keep this window on top"), move |this: &mut Self, window, cx| {
                    let on = !this.on_top;
                    match super::ontop::set(window, on) {
                        Ok(()) => this.on_top = on,
                        Err(e) => this.toast(trf("Can't keep the window on top: {0}", &[&e]), cx),
                    }
                })
                .checked(this.on_top)
                .divider(),
            );
            items.push(MenuItem::new(tr("Full screen"), move |_: &mut Self, window, _| window.toggle_fullscreen()).checked(window_full));
            if this.tabs.len() > 1 {
                items.push(MenuItem::new(tr("Move to a new window"), move |this: &mut Self, window, cx| this.move_to_window(idx, window, cx)));
            }
            this.menu = Some(Menu { at: ev.position(), items });
            cx.notify();
        }))));
        // Keyboard and mouse.
        if s.kind == SessionKind::Control && (s.perms.input || s.perms.clipboard) && !hide[1] {
            bar = bar.child(Self::tool("tb-input", "keyboard", false).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(s) = this.tabs.get(idx) else { return };
                let (opts, perms) = (s.opts, s.perms);
                let toggle = |label: &'static str, on: bool, f: fn(&mut ViewOpts)| {
                    MenuItem::new(label, move |this: &mut Self, _, _| {
                        let core = this.core.clone();
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.set_opts(&core, f);
                        }
                    })
                    .checked(on)
                };
                let mut items = Vec::new();
                if perms.input {
                    for (v, label) in [(KeyboardMode::Map, tr("Map mode")), (KeyboardMode::Translate, tr("Translate mode"))] {
                        items.push(
                            MenuItem::new(label, move |this: &mut Self, _, _| {
                                let core = this.core.clone();
                                if let Some(t) = this.tabs.get_mut(idx) {
                                    t.set_opts(&core, |o| o.keyboard = v);
                                }
                            })
                            .checked(opts.keyboard == v),
                        );
                    }
                    items.push(toggle(tr("View only"), opts.view_only, |o| o.view_only ^= true).divider());
                    items.push(toggle(tr("Swap left and right mouse buttons"), opts.swap_buttons, |o| o.swap_buttons ^= true));
                    items.push(toggle(tr("Reverse mouse wheel"), opts.reverse_wheel, |o| o.reverse_wheel ^= true));
                    items.push(toggle(tr("Lock the computer when the session ends"), opts.lock_after, |o| o.lock_after ^= true));
                }
                if perms.clipboard {
                    items.push(toggle(tr("Turn off clipboard sharing"), opts.no_clipboard, |o| o.no_clipboard ^= true));
                }
                this.menu = Some(Menu { at: ev.position(), items });
                cx.notify();
            })));
        }
        // Voice call.
        if s.kind == SessionKind::Control && s.perms.audio && !hide[2] {
            let call = s.call;
            bar = bar.child(Self::tool_on("tb-call", if call == CallUi::None { "phone" } else { "phone-off" }, call != CallUi::None, call != CallUi::None).on_click(cx.listener(
                move |this, _: &ClickEvent, _, cx| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        if t.call == CallUi::None {
                            t.send(Msg::VoiceCall(true));
                            t.call = CallUi::Calling;
                        } else {
                            t.send(Msg::VoiceCall(false));
                            t.call = CallUi::None;
                        }
                    }
                    cx.notify();
                },
            )));
        }
        // Sound.
        if s.perms.audio {
            let on = s.sound;
            bar = bar.child(Self::tool_on("tb-sound", if on { "volume-2" } else { "volume-x" }, false, false).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(t) = this.tabs.get_mut(idx) {
                    t.send(Msg::AudioOn(!t.sound));
                    // Shown at once; the session confirms or says why not.
                    t.sound = !t.sound;
                }
                cx.notify();
            })));
        }
        // Record.
        if s.perms.recording && !hide[3] {
            let on = s.recording.is_some();
            bar = bar.child(Self::tool_on("tb-record", if on { "square" } else { "record" }, on, true).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(t) = this.tabs.get(idx) {
                    let _ = t.handle.record.send(t.recording.is_none());
                }
                cx.notify();
            })));
        }
        // Privacy mode.
        if s.perms.privacy && s.kind == SessionKind::Control {
            let on = s.privacy;
            bar = bar.child(Self::tool_on("tb-privacy", if on { "eye-off" } else { "eye" }, on, false).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(t) = this.tabs.get(idx) {
                    t.send(Msg::Action(if t.privacy { RemoteAction::PrivacyOff } else { RemoteAction::PrivacyOn }));
                }
                cx.notify();
            })));
        }
        // The actions menu (RustDesk's lightning bolt): other session kinds,
        // keys, passwords, restart and switching sides.
        if s.kind == SessionKind::Control {
            bar = bar.child(Self::tool("tb-actions", "zap", false).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(s) = this.tabs.get(idx) else { return };
                let act = |label: &'static str, a: RemoteAction| {
                    MenuItem::new(label, move |this: &mut Self, _, _| {
                        if let Some(t) = this.tabs.get(idx) {
                            t.send(Msg::Action(a));
                        }
                    })
                };
                // Groups, with a line between them.
                let mut groups: Vec<Vec<MenuItem<Self>>> = vec![Vec::new()];
                let mut items = Vec::new();
                if s.perms.file_transfer {
                    items.push(MenuItem::new(tr("Transfer file"), move |this: &mut Self, _, cx| {
                        if let Some(t) = this.tabs.get(idx) {
                            super::open_session(cx, t.target.clone(), t.password.clone(), SessionKind::FileTransfer);
                        }
                    }));
                }
                if s.perms.tunnel {
                    items.push(MenuItem::new(tr("TCP tunneling"), move |this: &mut Self, _, cx| {
                        if let Some(t) = this.tabs.get(idx) {
                            super::open_session(cx, t.target.clone(), t.password.clone(), SessionKind::Tunnel);
                        }
                    }));
                }
                if s.server_session.is_some() && s.connected {
                    items.push(MenuItem::new(tr("Note"), move |this: &mut Self, window, cx| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.note = Some(false);
                            let f = t.note_field.read(cx).focus.clone();
                            window.focus(&f, cx);
                        }
                    }));
                }
                groups.push(std::mem::take(&mut items));
                if s.perms.input {
                    items.push(act(tr("Insert Ctrl + Alt + Del"), RemoteAction::CtrlAltDel));
                    items.push(act(tr("Insert Lock"), RemoteAction::LockScreen));
                    items.push(MenuItem::new(tr("OS password…"), move |this: &mut Self, window, cx| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.os_password = true;
                            let f = t.pw_field.read(cx).focus.clone();
                            window.focus(&f, cx);
                        }
                    }));
                    items.push(MenuItem::new(tr("Send clipboard keystrokes"), move |this: &mut Self, _, cx| {
                        let text = cx.read_from_clipboard().and_then(|c| c.text()).unwrap_or_default();
                        if text.is_empty() {
                            this.toast(tr("The clipboard has no text"), cx);
                        } else if let Some(t) = this.tabs.get(idx) {
                            t.send(Msg::Text(text));
                        }
                    }));
                    if s.info.as_ref().is_some_and(|i| i.os == "windows") {
                        items.push(act(tr("Request elevation"), RemoteAction::Elevate));
                    }
                    if s.perms.block_input {
                        items.push(if s.blocked { act(tr("Unblock user input"), RemoteAction::BlockInputOff) } else { act(tr("Block user input"), RemoteAction::BlockInputOn) });
                    }
                } else {
                    items.push(act(tr("Insert Lock"), RemoteAction::LockScreen));
                }
                if s.image.is_some() {
                    items.push(MenuItem::new(tr("Take screenshot"), move |this: &mut Self, _, cx| this.screenshot(idx, cx)));
                }
                groups.push(std::mem::take(&mut items));
                if s.perms.actions {
                    items.push(
                        MenuItem::new(tr("Restart remote device…"), move |this: &mut Self, _, _| {
                            if let Some(t) = this.tabs.get_mut(idx) {
                                t.confirm_restart = true;
                            }
                        })
                        .danger(),
                    );
                }
                // Only when this app shares this screen and knows the
                // other computer's ID to let in.
                if s.perms.input && this.core.host_mode && s.info.is_some() && s.switching.is_none() {
                    groups.push(std::mem::take(&mut items));
                    items.push(MenuItem::new(tr("Switch sides"), move |this: &mut Self, window, cx| this.switch_sides(idx, window, cx)));
                }
                groups.push(items);
                let mut items = Vec::new();
                for g in groups.into_iter().filter(|g| !g.is_empty()) {
                    let first = items.is_empty();
                    for (n, item) in g.into_iter().enumerate() {
                        items.push(if n == 0 && !first { item.divider() } else { item });
                    }
                }
                super::drop_hidden(&this.core.cfg(), &mut items);
                this.menu = Some(Menu { at: ev.position(), items });
                cx.notify();
            })));
        }
        if s.perms.chat() {
            let unread = s.unread;
            let dot = div().absolute().top(px(2.)).right(px(2.)).size(px(8.)).rounded_full().bg(c(t.err)).when(unread == 0, |d| d.invisible());
            bar = bar.child(Self::badged(
                Self::tool("tb-chat", "message-square", false)
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.chat_open = !t.chat_open;
                            t.unread = 0;
                            let f = if t.chat_open { t.chat_input.read(cx).focus.clone() } else { t.focus.clone() };
                            window.focus(&f, cx);
                            cx.notify();
                        }
                    })),
                dot,
            ));
        }
        if s.perms.file_transfer {
            bar = bar.child(Self::tool("tb-files", "folder", false).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(t) = this.tabs.get(idx) {
                    super::open_session(cx, t.target.clone(), t.password.clone(), SessionKind::FileTransfer);
                }
            })));
        }
        // Pinned: the toolbar stays; otherwise it hides when the mouse leaves it.
        let pinned = !self.toolbar_unpinned;
        bar = bar.child(Self::tool_on("tb-pin", if pinned { "pin" } else { "pin-off" }, pinned, false).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
            this.toolbar_unpinned = pinned;
            this.core.update_cfg(|c| c.toolbar_unpinned = pinned);
            cx.notify();
        })));
        bar = bar.child(Self::tool("tb-close", "x", true).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.close_tab(idx, window, cx))));

        div().absolute().top_0().left_0().right_0().flex().flex_col().items_center().child(
            div()
                .flex()
                .flex_col()
                .items_center()
                // A Material floating toolbar: surface container high, fully
                // rounded, level 3 elevation.
                .child(div().mt(px(8.)).px(px(8.)).py(px(6.)).rounded_full().bg(c(t.surface_high)).shadow(elevation::level(3)).child(bar))
                .child(
                    div()
                        .id("toolbar-hide")
                        .mt(px(4.))
                        .px_3()
                        .rounded_full()
                        .bg(c(t.surface_high))
                        .shadow(elevation::level(1))
                        .cursor_pointer()
                        .hover(move |s| s.bg(c(t.surface_highest)))
                        .child(icon("chevron-up", 18., t.muted))
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.toolbar_open = false;
                            cx.notify();
                        })),
                ),
        )
    }

    /// Recording and privacy mode, shown over the screen's top left corner.
    fn status_pills(&self, idx: usize, t: Theme) -> Option<Div> {
        let s = &self.tabs[idx];
        let pill = |ic: &str, text: String, color: u32| {
            div()
                .flex()
                .items_center()
                .gap(px(6.))
                .px_3()
                .h(px(28.))
                .rounded_full()
                .bg(c(t.surface_high))
                .shadow(elevation::level(2))
                .text_size(px(font::LABEL_MEDIUM))
                .text_color(c(t.text))
                .child(if ic == "record" { icon_filled(ic, 14., color) } else { icon(ic, 14., color) })
                .child(text)
        };
        let mut col = div().absolute().top(px(12.)).left(px(12.)).flex().flex_col().items_start().gap_2();
        let mut any = false;
        if let Some((_, at)) = &s.recording {
            let secs = at.elapsed().as_secs();
            col = col.child(pill("record", trf("Recording  {0}", &[&crate::recording::clock(secs as u32 * 1000)]), t.err));
            any = true;
        }
        if s.host_recording {
            col = col.child(pill("record", tr("Recorded by the other computer").into(), t.err));
            any = true;
        }
        if s.privacy {
            col = col.child(pill("eye-off", tr("Privacy mode on").into(), t.accent));
            any = true;
        }
        if s.blocked {
            col = col.child(pill("keyboard-off", tr("Their input is blocked").into(), t.accent));
            any = true;
        }
        if s.opts.view_only && s.kind == SessionKind::Control {
            col = col.child(pill("eye", tr("View only").into(), t.accent));
            any = true;
        }
        if s.call != CallUi::None {
            col = col.child(pill("phone", if s.call == CallUi::Calling { tr("Calling…") } else { tr("Voice call") }.into(), t.accent));
            any = true;
        }
        if s.opts.quality_monitor {
            let speed = if s.bytes_per_sec >= 1_000_000 {
                format!("{:.1} MB/s", s.bytes_per_sec as f32 / 1e6)
            } else {
                format!("{} KB/s", s.bytes_per_sec / 1000)
            };
            let delay = s.delay.map(|d| format!("{d} ms")).unwrap_or_else(|| "…".into());
            // Nothing changed on that screen lately: no frames, no data.
            let idle = s.meter.0.elapsed() > Duration::from_secs(2);
            let fps = if idle { 0 } else { s.fps };
            let speed = if idle { "0 KB/s".to_string() } else { speed };
            col = col.child(pill("activity", trf("{0} fps  ·  {1}  ·  delay {2}  ·  {3}", &[&fps, &speed, &delay, &tr(s.quality.label())]), t.accent));
            any = true;
        }
        any.then_some(col)
    }

    fn chat_box(&self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Div {
        let s = &self.tabs[idx];
        let mut log = div().id(("chat-log", idx)).flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_2().p_3();
        if s.chat.is_empty() {
            log = log.child(div().text_size(px(12.)).text_color(c(t.hint)).child(tr("Messages go to the person at the other computer.")));
        }
        for l in &s.chat {
            log = log.child(
                div().flex().when(l.mine, |d| d.justify_end()).child(
                    div()
                        .max_w(px(220.))
                        .px_3()
                        .py(px(6.))
                        .rounded(px(shape::LARGE))
                        .text_size(px(font::BODY_MEDIUM))
                        .when(l.mine, |d| d.bg(c(t.accent)).text_color(c(t.on_accent)))
                        .when(!l.mine, |d| d.bg(c(t.surface_highest)).text_color(c(t.text)))
                        .child(l.text.clone()),
                ),
            );
        }
        div()
            .absolute()
            .bottom(px(16.))
            .right(px(16.))
            .w(px(300.))
            .h(px(380.))
            .rounded(px(shape::LARGE))
            .bg(c(t.surface_low))
            .shadow(elevation::level(3))
            .overflow_hidden()
            .occlude()
            .flex()
            .flex_col()
            .text_color(c(t.text))
            .child(
                div()
                    .h(px(48.))
                    .px_4()
                    .flex()
                    .items_center()
                    .child(icon("message-square", 20., t.accent))
                    .child(div().ml_3().flex_1().text_size(px(font::TITLE_MEDIUM)).font_weight(FontWeight::MEDIUM).child(tr("Chat")))
                    .child(close_button(t, "chat-close").on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.chat_open = false;
                            window.focus(&t.focus, cx);
                        }
                        cx.notify();
                    }))),
            )
            .child(log)
            .child(div().p_2().child(s.chat_input.clone()))
    }

    /// Dialog for a tab that isn't connected: connecting, password, or error.
    /// A − or + button in the custom quality dialog.
    fn quality_step(cx: &mut Context<Self>, sid: u64, dq: i16, df: i16) -> Step {
        Box::new(cx.listener(move |this: &mut Self, _: &ClickEvent, _, cx| {
            if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                if let Some((q, f)) = t.quality_dialog.as_mut() {
                    *q = (*q as i16 + dq).clamp(10, 95) as u8;
                    *f = fps_stepped(*f, df);
                }
            }
            cx.notify();
        }))
    }

    /// A − or + button in the custom scale dialog: steps of 10 up to 200%,
    /// then 50.
    fn scale_step(cx: &mut Context<Self>, sid: u64, d: i32) -> Step {
        Box::new(cx.listener(move |this: &mut Self, _: &ClickEvent, _, cx| {
            if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                if let Some(p) = t.scale_dialog.as_mut() {
                    *p = scale_stepped(*p, d);
                }
            }
            cx.notify();
        }))
    }

    fn tab_dialog(&mut self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        let s = &self.tabs[idx];
        let sid = s.sid;
        if s.note.is_some() {
            let name = s.info.as_ref().map(|i| i.hostname.clone()).filter(|h| !h.is_empty()).unwrap_or_else(|| s.label(&self.core));
            return Some(dialog(
                t,
                tr("Note for this session"),
                Some("pencil"),
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(trf("Your session with {0}. The note goes in the server's audit log.", &[&name]))
                    .child(s.note_field.clone()),
                div()
                    .flex()
                    .child(button(t, "note-skip", tr("Skip"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.save_note(sid, false, window, cx))))
                    .child(button(t, "note-save", tr("Save"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.save_note(sid, true, window, cx)))),
            ));
        }
        if let Some((q, f)) = s.quality_dialog.filter(|_| s.connected) {
            let row = |id: &'static str, label: &'static str, value: String, minus: Step, plus: Step| {
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().child(label))
                    .child(icon_button(t, (id, 0usize), "minus", 18.).on_click(minus))
                    .child(div().w(px(56.)).flex().justify_center().child(value))
                    .child(icon_button(t, (id, 1usize), "plus", 18.).on_click(plus))
            };
            return Some(dialog(
                t,
                tr("Custom quality"),
                Some("tv-minimal"),
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(row("cq-q", tr("Image quality"), format!("{q}%"), Self::quality_step(cx, sid, -5, 0), Self::quality_step(cx, sid, 5, 0)))
                    .child(row("cq-f", tr("Frames per second"), format!("{f}"), Self::quality_step(cx, sid, 0, -5), Self::quality_step(cx, sid, 0, 5)))
                    .child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).child(tr("The other computer may cap these with its own limits. Above 60, the real rate depends on how fast it captures its screen and on the network."))),
                div()
                    .flex()
                    .child(button(t, "cq-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            t.quality_dialog = None;
                        }
                        cx.notify();
                    })))
                    .child(button(t, "cq-ok", tr("OK"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            if let Some((quality, fps)) = t.quality_dialog.take() {
                                t.custom_quality = Some((quality, fps));
                                t.send(Msg::SetQuality { quality, fps });
                            }
                        }
                        cx.notify();
                    }))),
            ));
        }
        if let Some(pct) = s.scale_dialog.filter(|_| s.connected) {
            return Some(dialog(
                t,
                tr("Custom scale"),
                Some("tv-minimal"),
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().flex_1().child(tr("Scale")))
                            .child(icon_button(t, ("sc", 0usize), "minus", 18.).on_click(Self::scale_step(cx, sid, -10)))
                            .child(div().w(px(64.)).flex().justify_center().child(format!("{pct}%")))
                            .child(icon_button(t, ("sc", 1usize), "plus", 18.).on_click(Self::scale_step(cx, sid, 10))),
                    )
                    .child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).child(tr("100% shows one pixel over there as one pixel here. A larger screen moves with the mouse or scroll bars."))),
                div()
                    .flex()
                    .child(button(t, "sc-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            t.scale_dialog = None;
                        }
                        cx.notify();
                    })))
                    .child(button(t, "sc-ok", tr("OK"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        let core = this.core.clone();
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            if let Some(p) = t.scale_dialog.take() {
                                t.set_opts(&core, |o| {
                                    o.style = ViewStyle::Custom;
                                    o.scale = p;
                                });
                            }
                        }
                        cx.notify();
                    }))),
            ));
        }
        if s.os_password && s.connected {
            return Some(dialog(
                t,
                tr("OS password"),
                Some("lock"),
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(tr("The password you use to sign in on the remote computer. It is typed there, followed by Enter, and not saved."))
                    .child(s.pw_field.clone()),
                div()
                    .flex()
                    .child(button(t, "ospw-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            t.os_password = false;
                            t.pw_field.update(cx, |f, cx| {
                                f.take(cx);
                            });
                            window.focus(&t.focus, cx);
                        }
                        cx.notify();
                    })))
                    .child(button(t, "ospw-ok", tr("OK"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.submit_password(sid, cx)))),
            ));
        }
        if s.confirm_restart && s.connected {
            let name = s.info.as_ref().map(|i| i.hostname.clone()).filter(|h| !h.is_empty()).unwrap_or_else(|| s.label(&self.core));
            return Some(dialog(
                t,
                tr("Restart the remote computer?"),
                Some("rotate-ccw"),
                div().flex().flex_col().gap_2().child(trf("{0} restarts now. Anything unsaved there is lost.", &[&name])).child(
                    div()
                        .text_size(px(font::BODY_SMALL))
                        .text_color(c(t.muted))
                        .child(trf("This session waits and connects again when the computer is back. That works when {0} runs there as a service.", &[&super::brand::name()])),
                ),
                div()
                    .flex()
                    .child(button(t, "restart-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            t.confirm_restart = false;
                        }
                        cx.notify();
                    })))
                    .child(button(t, "restart-ok", tr("Restart"), Btn::Danger).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                            t.confirm_restart = false;
                            t.restart_asked = Some(Instant::now());
                            t.send(Msg::Action(RemoteAction::Restart));
                        }
                        cx.notify();
                    }))),
            ));
        }
        if let Some(r) = &s.closed {
            let title = if s.connected { tr("Disconnected") } else { tr("Connection Error") };
            return Some(dialog(
                t,
                title,
                Some("circle-help"),
                div().child(capitalize(r)),
                div()
                    .flex()
                    .child(button(t, "err-close", tr("Close"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                            this.close_tab(i, window, cx);
                        }
                    })))
                    .child(button(t, "err-retry", tr("Reconnect"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                            this.reconnect(i, window, cx);
                        }
                    }))),
            ));
        }
        if s.connected {
            return None;
        }
        if let Some(n) = &s.need_pw {
            let body = div()
                .flex()
                .flex_col()
                .gap_3()
                .when(n.waiting, |d| {
                    d.child(
                        div()
                            .flex()
                            .items_start()
                            .gap_2()
                            .text_size(px(13.))
                            .text_color(c(t.muted))
                            .child(icon("clock", 14., t.muted).mt(px(2.)))
                            .child(div().flex_1().min_w_0().child(tr("Waiting for the other person to accept. You can also type the password."))),
                    )
                })
                .child(div().flex().items_center().gap_2().child(div().flex_1().child(s.pw_field.clone())).child(
                    icon_button(t, "pw-eye", "eye", 16.).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(t) = this.tabs.iter().find(|t| t.sid == sid) {
                            t.pw_field.update(cx, |f, cx| {
                                f.reveal = !f.reveal;
                                cx.notify();
                            });
                        }
                    })),
                ))
                .when_some(n.error.clone(), |d, e| d.child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.err)).child(tr(&e).to_string())))
                .when(!n.code && !n.linux, |d| {
                    d.child(checkbox(t, "pw-remember", tr("Remember password"), s.remember_pw).on_change(cx.listener(
                        move |this, on: &CheckboxState, _, cx| {
                            if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                                t.remember_pw = *on == CheckboxState::Checked;
                            }
                            cx.notify();
                        },
                    )))
                })
                .when(n.code, |d| {
                    d.child(checkbox(t, "pw-trust", tr("Trust this device"), s.trust_device).on_change(cx.listener(
                        move |this, on: &CheckboxState, _, cx| {
                            if let Some(t) = this.tabs.iter_mut().find(|t| t.sid == sid) {
                                t.trust_device = *on == CheckboxState::Checked;
                            }
                            cx.notify();
                        },
                    )))
                });
            let body = if n.linux {
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(div().text_size(px(13.)).text_color(c(t.muted)).child(tr("No desktop is running on that Linux computer. Sign in to an account there to start one.")))
                    .child(s.user_field.clone())
                    .child(body)
            } else if n.code {
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(div().text_size(px(13.)).text_color(c(t.muted)).child(tr("Enter the 6-digit code from the authenticator app set up on that computer.")))
                    .child(body)
            } else {
                body
            };
            return Some(dialog(
                t,
                if n.linux { tr("Sign in to the Linux computer") } else if n.code { tr("Two-step verification") } else { tr("Password Required") },
                Some("lock"),
                body,
                div()
                    .flex()
                    .child(button(t, "pw-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                            this.close_tab(i, window, cx);
                        }
                    })))
                    .child(button(t, "pw-ok", tr("OK"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.submit_password(sid, cx)))),
            ));
        }
        if let Some(since) = s.restarting {
            let secs = since.elapsed().as_secs();
            return Some(dialog(
                t,
                tr("Restarting…"),
                None,
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .text_color(c(t.muted))
                    .child(tr("Waiting for the computer to come back. This session connects again on its own."))
                    .child(div().text_size(px(font::BODY_SMALL)).child(trf("Waiting {0}", &[&format!("{:02}:{:02}", secs / 60, secs % 60)]))),
                div().flex().child(button(t, "restart-wait-cancel", tr("Stop waiting"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                        this.close_tab(i, window, cx);
                    }
                }))),
            ));
        }
        Some(dialog(
            t,
            tr("Connecting…"),
            None,
            div().text_color(c(t.muted)).child(s.status.clone()),
            div().flex().child(button(t, "conn-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                    this.close_tab(i, window, cx);
                }
            }))),
        ))
    }

    fn screen(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        if let Some(old) = self.tabs[idx].refresh_image() {
            cx.drop_image(old, Some(window));
        }
        let t = &self.tabs[idx];
        let image = t.image.clone();
        let (w, h) = t.size;
        let view = t.view.clone();
        let style = t.opts.style;
        let scale = t.opts.scale_factor();
        let pointer = t.pointer.clone();
        let (pan, area_cell) = (t.pan.clone(), t.area.clone());
        let bars = t.movable() && t.opts.scroll == ScrollStyle::Bars;
        // Following the pointer over there: the view keeps it in sight.
        let follow_remote = t.opts.follow_cursor && t.movable();
        let remote_at = t.cursor;
        let cursor = t.opts.show_remote_cursor.then_some(t.cursor).flatten();
        let zoom_cursor = t.opts.zoom_cursor;
        let screen = canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                area_cell.set(Some(bounds));
                let Some(image) = image else {
                    view.set(None);
                    return;
                };
                let focus = match remote_at.filter(|_| follow_remote) {
                    Some((x, y)) => {
                        let f = ((x as f32 / w.max(1) as f32).clamp(0.0, 1.0), (y as f32 / h.max(1) as f32).clamp(0.0, 1.0));
                        if bars {
                            pan.set(f);
                        }
                        Focus::Frac(f)
                    }
                    None if bars => Focus::Frac(pan.get()),
                    None => Focus::Mouse(pointer.get()),
                };
                let (draw, s) = fit(bounds, (w, h), style, scale, window.scale_factor(), focus);
                window.with_content_mask(Some(gpui::ContentMask { bounds }), |window| {
                    let _ = window.paint_image(draw, draw, Corners::default(), image, 0, false);
                    if let Some((cx_, cy_)) = cursor {
                        // Zoomed: as big as the pointer is over there.
                        let size = if zoom_cursor { (s * window.scale_factor()).clamp(0.25, 8.0) } else { 1.0 };
                        paint_cursor(window, point(draw.origin.x + px(cx_ as f32 * s), draw.origin.y + px(cy_ as f32 * s)), size);
                    }
                });
                view.set(Some((draw, s)));
            },
        )
        .size_full();
        let input = t.input_on();
        let follow = t.movable() && t.opts.scroll == ScrollStyle::Auto;
        let mut area = div().id(("screen", idx)).relative().size_full().bg(gpui::black()).track_focus(&t.focus).child(screen);
        if follow {
            // The view follows the mouse, input or not.
            area = area.on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
                if let Some(t) = this.tabs.get_mut(idx) {
                    t.pointer.set(Some(ev.position));
                    cx.notify();
                }
            }));
        }
        // Not pinned: the toolbar hides once the mouse goes down the screen.
        area = area.on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
            if this.toolbar_open && this.toolbar_unpinned && this.menu.is_none() {
                let top = this.tabs.get(idx).and_then(|t| t.area.get()).map(|a| a.origin.y).unwrap_or_default();
                if ev.position.y > top + px(TOOLBAR_ROOM) {
                    this.toolbar_open = false;
                    cx.notify();
                }
            }
        }));
        if bars {
            // Dragging works with input off too.
            area = area
                .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        if t.bar_drag.is_some() && !t.input_on() {
                            t.drag_bar(ev.position);
                        }
                        if t.bar_drag.is_some() {
                            cx.notify();
                        }
                    }
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, _| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            if !t.input_on() {
                                t.bar_drag = None;
                            }
                        }
                    }),
                );
            if let (Some(a), Some((draw, _))) = (t.area.get(), t.view.get()) {
                let (x, y) = t.pan.get();
                for down in [false, true] {
                    let (room, len, f) = if down { (f32::from(a.size.height), f32::from(draw.size.height), y) } else { (f32::from(a.size.width), f32::from(draw.size.width), x) };
                    if len <= room + 0.5 {
                        continue;
                    }
                    let (thumb, travel) = bar_thumb(room, len);
                    let track = div().id(("bar", down as usize)).absolute().bg(gpui::hsla(0., 0., 0., 0.35)).cursor_pointer();
                    let track = if down { track.top_0().right_0().bottom(px(BAR)).w(px(BAR)) } else { track.left_0().bottom_0().right(px(BAR)).h(px(BAR)) };
                    let knob = div().absolute().rounded_full().bg(gpui::hsla(0., 0., 1., 0.55));
                    let knob = if down { knob.left(px(2.)).w(px(BAR - 4.)).top(px(f * travel)).h(px(thumb)) } else { knob.top(px(2.)).h(px(BAR - 4.)).left(px(f * travel)).w(px(thumb)) };
                    let origin = if down { f32::from(a.origin.y) } else { f32::from(a.origin.x) };
                    area = area.child(track.child(knob).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            let Some(t) = this.tabs.get_mut(idx) else { return };
                            let at = f32::from(if down { ev.position.y } else { ev.position.x });
                            let (px_, py_) = t.pan.get();
                            let cur = if down { py_ } else { px_ };
                            // On the track outside the knob: jump there.
                            let start = origin + cur * travel;
                            let f = if at < start || at > start + thumb { ((at - origin - thumb / 2.) / travel.max(1.)).clamp(0.0, 1.0) } else { cur };
                            t.pan.set(if down { (px_, f) } else { (f, py_) });
                            t.bar_drag = Some((down, at, f));
                            cx.notify();
                        }),
                    ));
                }
            }
        }
        if input {
            area = area
                .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.mouse_move(ev.position)
                    }
                }))
                .on_scroll(cx.listener(move |this, ev: &ScrollEvent, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.scroll(ev)
                    }
                }))
                .on_key_down(cx.listener(move |this, ev: &KeyDownEvent, _, cx| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.key_down(ev);
                        cx.stop_propagation();
                    }
                }))
                .on_key_up(cx.listener(move |this, ev: &KeyUpEvent, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.key_up(ev)
                    }
                }))
                .on_modifiers_changed(cx.listener(move |this, ev: &ModifiersChangedEvent, _, _| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.sync_mods(ev.modifiers)
                    }
                }));
            for b in [
                MouseButton::Left,
                MouseButton::Right,
                MouseButton::Middle,
                MouseButton::Navigate(NavigationDirection::Back),
                MouseButton::Navigate(NavigationDirection::Forward),
            ] {
                area = area
                    .on_mouse_down(
                        b,
                        cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                            if let Some(t) = this.tabs.get_mut(idx) {
                                window.focus(&t.focus, cx);
                                t.mouse_button(ev.position, b, true);
                            }
                        }),
                    )
                    .on_mouse_up(
                        b,
                        cx.listener(move |this, ev: &MouseUpEvent, _, _| {
                            if let Some(t) = this.tabs.get_mut(idx) {
                                t.mouse_button(ev.position, b, false);
                            }
                        }),
                    );
            }
        }
        area.into_any_element()
    }
}

fn scale_stepped(p: u16, d: i32) -> u16 {
    let p = p as i32;
    let by = if p + d > 200 || (p > 200 && d < 0) { d * 5 } else { d };
    (p + by).clamp(10, 1000) as u16
}

/// How far down the screen the toolbar reaches, with its hide button.
const TOOLBAR_ROOM: f32 = 140.;

/// Scroll bar thickness.
const BAR: f32 = 10.;

/// A scroll bar's knob length and how far it can move, for a view `len`
/// long in a window `room` long.
fn bar_thumb(room: f32, len: f32) -> (f32, f32) {
    let track = (room - BAR).max(1.);
    let thumb = (track * room / len.max(1.)).clamp(24.0_f32.min(track), track);
    (thumb, track - thumb)
}

/// What decides the part of a large screen shown.
#[derive(Clone, Copy)]
enum Focus {
    /// The local mouse's place across the window.
    Mouse(Option<Point<Pixels>>),
    /// Fractions across and down.
    Frac((f32, f32)),
}

/// Where to draw a remote screen of `img` pixels inside `bounds`, and the
/// scale (window px per remote px). In original size or a custom scale a
/// screen larger than the window moves with `focus`, so every part can be
/// reached.
fn fit(bounds: Bounds<Pixels>, img: (usize, usize), style: ViewStyle, custom: f32, scale_factor: f32, focus: Focus) -> (Bounds<Pixels>, f32) {
    let (w, h) = (img.0.max(1) as f32, img.1.max(1) as f32);
    let (bw, bh) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
    let fit = (bw / w).min(bh / h);
    let one = 1.0 / scale_factor.max(0.1);
    let s = match style {
        ViewStyle::Stretch => fit,
        ViewStyle::Shrink => fit.min(one),
        ViewStyle::Original => one,
        ViewStyle::Custom => one * custom,
    };
    let (dw, dh) = (w * s, h * s);
    let place = |len: f32, area: f32, origin: f32, f: f32| {
        if len <= area {
            return origin + (area - len) / 2.0;
        }
        origin - (len - area) * f.clamp(0.0, 1.0)
    };
    let (fx, fy) = match focus {
        Focus::Frac(f) => f,
        Focus::Mouse(m) => m
            .map(|m| (f32::from(m.x - bounds.origin.x) / bw.max(1.), f32::from(m.y - bounds.origin.y) / bh.max(1.)))
            .unwrap_or((0.0, 0.0)),
    };
    let x = place(dw, bw, f32::from(bounds.origin.x), fx);
    let y = place(dh, bh, f32::from(bounds.origin.y), fy);
    (Bounds::new(point(px(x), px(y)), size(px(dw), px(dh))), s)
}

/// The other computer's mouse pointer: a small white arrow with a dark edge.
/// `size` 1 is its usual size.
fn paint_cursor(window: &mut Window, at: Point<Pixels>, size: f32) {
    let pts = [(0., 0.), (0., 16.), (4.5, 12.), (7.5, 18.5), (10., 17.5), (7., 11.), (12., 11.)];
    let path = |mut b: gpui::PathBuilder| {
        b.move_to(point(at.x + px(pts[0].0 * size), at.y + px(pts[0].1 * size)));
        for (x, y) in &pts[1..] {
            b.line_to(point(at.x + px(*x * size), at.y + px(*y * size)));
        }
        b.close();
        b.build().ok()
    };
    if let Some(p) = path(gpui::PathBuilder::fill()) {
        window.paint_path(p, gpui::white());
    }
    if let Some(p) = path(gpui::PathBuilder::stroke(px(1.))) {
        window.paint_path(p, gpui::black());
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

impl Render for RemoteWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme(cx);
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len().saturating_sub(1);
        }
        let mut body = div().flex_1().min_h_0().relative().flex().flex_col();
        if let Some(tab) = self.tabs.get_mut(self.active).filter(|t| t.focus_pw) {
            tab.focus_pw = false;
            let linux = tab.need_pw.as_ref().is_some_and(|n| n.linux);
            let f = if linux { tab.user_field.read(cx).focus.clone() } else { tab.pw_field.read(cx).focus.clone() };
            window.focus(&f, cx);
        }
        if !self.tabs.is_empty() {
            let idx = self.active;
            let files = self.tabs[idx].kind == SessionKind::FileTransfer;
            if files {
                body = body.child(self.files_tab(idx, t, cx));
            } else if self.tabs[idx].kind == SessionKind::Tunnel {
                body = body.child(self.tunnel_tab(idx, t, cx));
            } else if self.tabs[idx].kind == SessionKind::Terminal {
                body = body.child(self.terminal_tab(idx, t, window, cx));
            } else {
                body = body.child(self.screen(idx, window, cx));
                if self.tabs[idx].connected {
                    body = body.child(self.toolbar(idx, t, cx));
                    if self.tabs[idx].key_changed {
                        body = body.child(
                            div()
                                .absolute()
                                .bottom(px(12.))
                                .left(px(12.))
                                .px_4()
                                .py(px(14.))
                                .rounded(px(shape::XS))
                                .bg(c(t.err_box))
                                .text_color(c(t.on_err_box))
                                .shadow(elevation::level(3))
                                .text_size(px(font::BODY_MEDIUM))
                                .child(tr("This computer's key changed since last time. If it wasn't reinstalled, disconnect.")),
                        );
                    }
                    if self.tabs[idx].chat_open {
                        body = body.child(self.chat_box(idx, t, cx));
                    }
                    if let Some(p) = self.status_pills(idx, t) {
                        body = body.child(p);
                    }
                }
            }
            if let Some(d) = self.tab_dialog(idx, t, cx) {
                body = body.child(d);
            }
        }
        let toast_text = self.toast.as_ref().map(|(s, _)| s.clone());
        let _ = self.files_mode;
        div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(c(t.bg))
            .text_color(c(t.text))
            .text_size(px(14.))
            .child(self.tab_bar(t, cx))
            .child(body)
            .when_some(menu_layer(self, window, cx), |d, m| d.child(m))
            .when_some(toast_text, |d, s| d.child(toast(t, s)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_steps() {
        assert_eq!(scale_stepped(100, 10), 110);
        assert_eq!(scale_stepped(200, 10), 250);
        assert_eq!(scale_stepped(250, -10), 200);
        assert_eq!(scale_stepped(10, -10), 10);
        assert_eq!(scale_stepped(1000, 10), 1000);
    }

    #[test]
    fn custom_scale_and_focus() {
        let b = Bounds::new(point(px(0.), px(0.)), size(px(800.), px(600.)));
        // 200% of a 1000x500 screen on a 1x display: 2000x1000, scrolled to the end.
        let (d, s) = fit(b, (1000, 500), ViewStyle::Custom, 2.0, 1.0, Focus::Frac((1.0, 1.0)));
        assert_eq!(s, 2.0);
        assert_eq!((f32::from(d.origin.x), f32::from(d.origin.y)), (-1200., -400.));
        // Fits: centred whatever the focus.
        let (d, _) = fit(b, (400, 300), ViewStyle::Custom, 1.0, 1.0, Focus::Frac((1.0, 1.0)));
        assert_eq!((f32::from(d.origin.x), f32::from(d.origin.y)), (200., 150.));
        let (thumb, travel) = bar_thumb(600., 1000.);
        assert!(thumb > 24. && travel > 0. && (thumb + travel - 590.).abs() < 0.01);
    }
}

/// The frame rates the custom quality dialog steps through.
const FPS_STEPS: [u16; 19] = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 75, 90, 120, 144, 165, 200, 240];

/// The next frame rate up (d > 0) or down from `f` in the dialog.
fn fps_stepped(f: u16, d: i16) -> u16 {
    if d > 0 {
        FPS_STEPS.iter().copied().find(|&s| s > f).unwrap_or(FPS_STEPS[FPS_STEPS.len() - 1])
    } else {
        FPS_STEPS.iter().rev().copied().find(|&s| s < f).unwrap_or(FPS_STEPS[0])
    }
}

#[cfg(test)]
mod fps_tests {
    use super::fps_stepped;

    #[test]
    fn steps_up_to_240() {
        assert_eq!(fps_stepped(60, 5), 75);
        assert_eq!(fps_stepped(240, 5), 240);
        assert_eq!(fps_stepped(144, -5), 120);
        assert_eq!(fps_stepped(5, -5), 5);
        assert_eq!(fps_stepped(33, 5), 35);
    }
}
