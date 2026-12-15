//! Desktop UI, built on GPUI (Zed's native, GPU-rendered Rust UI framework).

use crate::{
    config::Accept,
    controller::{self, Event},
    core::{ChatLine, CoreRef, Link},
};
use futures::{StreamExt, channel::mpsc};
use gpui::{
    AnyElement, App, Bounds, ClickEvent, ClipboardItem, Context, Corners, Div, ElementId, Entity, EventEmitter, FocusHandle,
    Hsla, KeyDownEvent, KeyUpEvent, Modifiers, ModifiersChangedEvent, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, NavigationDirection, Pixels, Point, Render, RenderImage, ScrollDelta, ScrollEvent, SharedString,
    Stateful, TitlebarOptions, Window, WindowBounds, WindowOptions, canvas, div, point, prelude::*, px, rgb, rgba, size,
};
use std::{
    cell::Cell,
    collections::HashSet,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use tether_proto::msg::{DisplayInfo, FileEntry, HostInfo, Key, MouseButton as RButton, Msg, Permissions, RemoteAction, SessionKind};

const BG: u32 = 0x121214;
const CARD: u32 = 0x1b1b1f;
const FIELD: u32 = 0x0e0e10;
const BORDER: u32 = 0x2a2a30;
const HOVER: u32 = 0x2c2c33;
const TEXT: u32 = 0xececf1;
const MUTED: u32 = 0x8a8a93;
const ACCENT: u32 = 0xff5a1f;
const GREEN: u32 = 0x3dd68c;
const AMBER: u32 = 0xe8b339;
const RED: u32 = 0xe5484d;

#[cfg(target_os = "macos")]
const MONO: &str = "Menlo";
#[cfg(target_os = "windows")]
const MONO: &str = "Consolas";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const MONO: &str = "DejaVu Sans Mono";

const MAC: bool = cfg!(target_os = "macos");

pub fn run(core: CoreRef) -> anyhow::Result<()> {
    core.ui.store(true, std::sync::atomic::Ordering::Relaxed);
    let (wake_tx, wake_rx) = mpsc::unbounded::<()>();
    {
        let tx = wake_tx.clone();
        *core.notify.lock().unwrap() = Some(Box::new(move || {
            let _ = tx.unbounded_send(());
        }));
    }
    gpui_platform::application().run(move |cx: &mut App| {
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(1040.), px(660.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions { title: Some("Tether".into()), ..Default::default() }),
                window_min_size: Some(size(px(660.), px(460.))),
                ..Default::default()
            },
            move |window, cx| cx.new(|cx| Shell::new(core, wake_tx, wake_rx, window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// A small single-line text field.

pub struct TextField {
    pub text: String,
    placeholder: SharedString,
    secret: bool,
    mono: bool,
    focus: FocusHandle,
}

pub struct Submit;
impl EventEmitter<Submit> for TextField {}

impl TextField {
    fn new(placeholder: &str, secret: bool, mono: bool, cx: &mut Context<Self>) -> Self {
        TextField { text: String::new(), placeholder: placeholder.to_string().into(), secret, mono, focus: cx.focus_handle() }
    }

    fn set(&mut self, text: String, cx: &mut Context<Self>) {
        self.text = text;
        cx.notify();
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let k = &ev.keystroke;
        let m = k.modifiers;
        let cmd = if MAC { m.platform } else { m.control };
        match k.key.as_str() {
            "backspace" if cmd => self.text.clear(),
            "backspace" => {
                self.text.pop();
            }
            "enter" => cx.emit(Submit),
            "v" if cmd => {
                if let Some(t) = cx.read_from_clipboard().and_then(|i| i.text()) {
                    self.text.push_str(t.trim());
                }
            }
            "c" if cmd && !self.secret => cx.write_to_clipboard(ClipboardItem::new_string(self.text.clone())),
            "x" if cmd && !self.secret => {
                cx.write_to_clipboard(ClipboardItem::new_string(std::mem::take(&mut self.text)));
            }
            _ if m.control || m.platform => return,
            _ => match &k.key_char {
                Some(c) if !c.is_empty() && !c.chars().any(char::is_control) => self.text.push_str(c),
                _ => return,
            },
        }
        cx.stop_propagation();
        cx.notify();
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus.is_focused(window);
        let shown = if self.secret { "•".repeat(self.text.chars().count()) } else { self.text.clone() };
        let caret = || div().w(px(1.5)).h(px(18.)).bg(rgb(ACCENT));
        let empty = shown.is_empty();
        div()
            .id("field")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(|this, _: &MouseDownEvent, window, cx| window.focus(&this.focus, cx)))
            .w_full()
            .h(px(38.))
            .px_3()
            .flex()
            .items_center()
            .overflow_hidden()
            .rounded_md()
            .bg(rgb(FIELD))
            .border_1()
            .border_color(rgb(if focused { ACCENT } else { BORDER }))
            .cursor_text()
            .when(self.mono, |d| d.font_family(MONO))
            .when(empty && focused, |d| d.child(caret()))
            .when(empty, |d| d.child(div().text_color(rgb(MUTED)).child(self.placeholder.clone())))
            .when(!empty, |d| d.child(div().text_color(rgb(TEXT)).child(shown)))
            .when(!empty && focused, |d| d.child(caret()))
    }
}

// ---------------------------------------------------------------------------
// Remote sessions.

struct Session {
    target: String,
    kind: SessionKind,
    password: String,
    handle: controller::Handle,
    status: String,
    connected: bool,
    closed: Option<String>,
    /// Remote screen in BGRA, as GPUI wants it.
    pixels: Vec<u8>,
    size: (usize, usize),
    dirty: bool,
    image: Option<Arc<RenderImage>>,
    displays: Vec<DisplayInfo>,
    display: u8,
    perms: Permissions,
    info: Option<HostInfo>,
    fingerprint: String,
    key_changed: bool,
    quality: usize,
    focus: FocusHandle,
    /// Where the screen was last drawn and its scale (window px per remote px).
    view: Rc<Cell<Option<(Bounds<Pixels>, f32)>>>,
    last_mouse: (i32, i32),
    mods: Modifiers,
    down: HashSet<String>,
    fps: (Instant, u32, f32),
    sid: u64,
    panel: Panel,
    chat: Vec<ChatLine>,
    unread: usize,
    chat_input: Entity<TextField>,
    files: Option<FilesView>,
}

#[derive(Clone, Copy, PartialEq)]
enum Panel {
    None,
    Chat,
    Files,
}

impl Session {
    fn send(&self, m: Msg) {
        let _ = self.handle.to_host.send(m);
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

    fn apply(&mut self, ev: Event) {
        match ev {
            Event::Status(s) => self.status = s,
            Event::NeedPassword { error, .. } => self.status = error.unwrap_or_else(|| "Enter the password".into()),
            Event::Perms(p) => self.perms = p,
            Event::Connected { displays, perms, info, fingerprint, key_changed } => {
                self.connected = true;
                self.closed = None;
                self.display = displays.iter().find(|d| d.primary).map(|d| d.index).unwrap_or(0);
                self.displays = displays;
                self.perms = perms;
                self.info = info;
                self.fingerprint = fingerprint;
                self.key_changed = key_changed;
                self.status.clear();
            }
            Event::Frame { size, patches, .. } => {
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
                        for (d, s) in dst.chunks_exact_mut(4).zip(src.chunks_exact(4)) {
                            d[0] = s[2];
                            d[1] = s[1];
                            d[2] = s[0];
                            d[3] = 255;
                        }
                    }
                }
                self.dirty = true;
                self.fps.1 += 1;
                let el = self.fps.0.elapsed().as_secs_f32();
                if el >= 1.0 {
                    self.fps = (Instant::now(), 0, self.fps.1 as f32 / el);
                }
            }
            Event::Cursor { .. } => {}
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
            Event::Chat(t) => {
                self.chat.push(ChatLine { mine: false, text: t });
                if self.panel != Panel::Chat {
                    self.unread += 1;
                }
            }
            Event::Closed(r) => {
                self.connected = false;
                self.closed = Some(r);
            }
        }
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
        if let Some(r) = self.remote_pos(p) {
            if r != self.last_mouse {
                self.last_mouse = r;
                self.send(Msg::MouseMove { x: r.0, y: r.1 });
            }
        }
    }

    fn mouse_button(&mut self, p: Point<Pixels>, b: MouseButton, down: bool) {
        let button = match b {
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
        if dx != 0 || dy != 0 {
            self.send(Msg::Scroll { dx, dy });
        }
    }

    /// Local "command" key becomes Control when a Mac controls a PC.
    fn platform_key(&self) -> Key {
        let host_mac = self.info.as_ref().is_some_and(|i| i.os == "macos");
        if MAC && !host_mac { Key::Control } else { Key::Meta }
    }

    fn sync_mods(&mut self, m: Modifiers) {
        let plat = self.platform_key();
        let pairs = [(self.mods.control, m.control, Key::Control), (self.mods.alt, m.alt, Key::Alt), (self.mods.platform, m.platform, plat)];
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
            if let Some(key) = map_key(&ev.keystroke.key) {
                self.send(Msg::Key { key, down: false });
            }
        }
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

struct Shell {
    core: CoreRef,
    wake: mpsc::UnboundedSender<()>,
    tabs: Vec<Session>,
    /// 0 = home, n = tabs[n-1]
    active: usize,
    connect_id: Entity<TextField>,
    connect_pw: Entity<TextField>,
    server: Entity<TextField>,
    perm: Entity<TextField>,
    settings: bool,
    toast: Option<(SharedString, Instant)>,
    next_sid: u64,
    /// Reply fields for chats in incoming sessions, by session.
    incoming_chat: std::collections::HashMap<String, Entity<TextField>>,
    /// Session of the accept prompt last brought to the front.
    last_ask: Option<String>,
}

impl Shell {
    fn new(core: CoreRef, wake: mpsc::UnboundedSender<()>, mut wake_rx: mpsc::UnboundedReceiver<()>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.spawn(async move |this, cx| {
            while wake_rx.next().await.is_some() {
                if this.update(cx, |this, cx| this.poll(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        let connect_id = cx.new(|cx| TextField::new("Remote ID", false, true, cx));
        let connect_pw = cx.new(|cx| TextField::new("Password", true, false, cx));
        let server = cx.new(|cx| TextField::new("wss://remote.example.com", false, true, cx));
        let perm = cx.new(|cx| TextField::new("At least 6 characters", true, false, cx));
        server.update(cx, |f, cx| f.set(core.cfg().server, cx));
        for f in [&connect_id, &connect_pw] {
            cx.subscribe_in(f, window, |this, _, _: &Submit, window, cx| this.connect(SessionKind::Control, window, cx)).detach();
        }
        window.focus(&connect_id.read(cx).focus.clone(), cx);
        Shell { core, wake, tabs: vec![], active: 0, connect_id, connect_pw, server, perm, settings: false, toast: None, next_sid: 0, incoming_chat: Default::default(), last_ask: None }
    }

    fn poll(&mut self, cx: &mut Context<Self>) {
        for t in &mut self.tabs {
            while let Ok(ev) = t.handle.events.try_recv() {
                t.apply(ev);
            }
        }
        cx.notify();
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

    fn connect(&mut self, kind: SessionKind, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.connect_id.read(cx).text.clone();
        if tether_proto::id::normalize(&id).is_none() {
            self.toast("Enter the other computer's ID", cx);
            return;
        }
        let pw = self.connect_pw.update(cx, |f, cx| {
            let p = std::mem::take(&mut f.text);
            cx.notify();
            p
        });
        self.open_session(id, pw, kind, None, window, cx);
    }

    fn open_session(&mut self, target: String, password: String, kind: SessionKind, at: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        let wake = self.wake.clone();
        let handle = controller::start(self.core.clone(), target.clone(), password.clone(), kind, true, move || {
            let _ = wake.unbounded_send(());
        });
        self.next_sid += 1;
        let sid = self.next_sid;
        let chat_input = cx.new(|cx| TextField::new("Message", false, false, cx));
        cx.subscribe_in(&chat_input, window, move |this, field, _: &Submit, _, cx| {
            let text = field.update(cx, |f, cx| {
                let t = std::mem::take(&mut f.text);
                cx.notify();
                t
            });
            let text = text.trim().to_string();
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
        let s = Session {
            target,
            kind,
            password,
            handle,
            status: "Starting…".into(),
            connected: false,
            closed: None,
            pixels: vec![],
            size: (0, 0),
            dirty: false,
            image: None,
            displays: vec![],
            display: 0,
            perms: Permissions::NONE,
            info: None,
            fingerprint: String::new(),
            key_changed: false,
            quality: 1,
            focus: cx.focus_handle(),
            view: Rc::new(Cell::new(None)),
            last_mouse: (-1, -1),
            mods: Modifiers::default(),
            down: HashSet::new(),
            fps: (Instant::now(), 0, 0.0),
            sid,
            panel: Panel::None,
            chat: Vec::new(),
            unread: 0,
            chat_input,
            files: None,
        };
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
        self.active = idx + 1;
        window.focus(&focus, cx);
        cx.notify();
    }

    fn close_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let t = self.tabs.remove(i);
        t.send(Msg::Bye("closed".into()));
        if let Some(img) = t.image {
            cx.drop_image(img, Some(window));
        }
        if self.active > i || self.active > self.tabs.len() {
            self.active -= 1;
        }
        cx.notify();
    }

    // --- views --------------------------------------------------------------

    fn tab_bar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let link = self.core.state.lock().unwrap().link.clone();
        let (dot, label) = match &link {
            Link::Online => (GREEN, "Ready".to_string()),
            Link::Connecting => (AMBER, "Connecting…".to_string()),
            Link::Offline(e) => (RED, format!("Offline: {e}")),
        };
        let label = if label.chars().count() > 46 { format!("{}…", label.chars().take(46).collect::<String>()) } else { label };
        let mut tabs = div().flex().items_center().gap_1().child(
            tab_chip("tab-home", "Home", self.active == 0).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.active = 0;
                cx.notify();
            })),
        );
        for (i, t) in self.tabs.iter().enumerate() {
            let state = if t.connected { "● " } else if t.closed.is_some() { "○ " } else { "◌ " };
            tabs = tabs.child(
                div()
                    .flex()
                    .items_center()
                    .child(tab_chip(("tab", i), format!("{state}{}", tether_proto::id::pretty(&t.target)), self.active == i + 1).on_click(
                        cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.active = i + 1;
                            if let Some(t) = this.tabs.get(i) {
                                window.focus(&t.focus, cx);
                            }
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .id(("close", i))
                            .px_1()
                            .rounded_sm()
                            .text_color(rgb(MUTED))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(HOVER)).text_color(rgb(TEXT)))
                            .child("×")
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.close_tab(i, window, cx))),
                    ),
            );
        }
        div()
            .flex()
            .items_center()
            .gap_3()
            .px_4()
            .py_2()
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(div().text_color(rgb(ACCENT)).font_weight(gpui::FontWeight::BOLD).child("tether"))
            .child(tabs)
            .child(div().flex_1())
            .child(div().flex().items_center().gap_2().child(div().size(px(8.)).rounded_full().bg(rgb(dot))).child(div().text_xs().text_color(rgb(MUTED)).child(label)))
            .child(button("settings", "Settings", Style::Ghost).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.settings = !this.settings;
                let server = this.core.cfg().server;
                this.server.update(cx, |f, cx| f.set(server, cx));
                cx.notify();
            })))
    }

    fn home(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let (id, otp, incoming, has_perm, recent) = {
            let st = self.core.state.lock().unwrap();
            (st.id.clone(), st.otp.clone(), st.incoming.clone(), st.cfg.permanent.is_some(), st.cfg.recent.clone())
        };
        let id_text = id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| "—".into());

        let mut col = div().flex().flex_col().gap_4().p_6();
        self.incoming_chat.retain(|s, _| incoming.iter().any(|i| &i.session == s));
        for (n, inc) in incoming.into_iter().enumerate() {
            let what = match inc.kind {
                SessionKind::View => "viewing",
                SessionKind::FileTransfer => "transferring files with",
                _ => "controlling",
            };
            let field = self.incoming_chat.entry(inc.session.clone()).or_insert_with(|| {
                let f = cx.new(|cx| TextField::new("Reply", false, false, cx));
                let core = self.core.clone();
                let session = inc.session.clone();
                cx.subscribe(&f, move |_, field, _: &Submit, cx| {
                    let text = field.update(cx, |f, cx| {
                        let t = std::mem::take(&mut f.text);
                        cx.notify();
                        t
                    });
                    if !text.trim().is_empty() {
                        core.incoming_chat(&session, text.trim().to_string());
                    }
                })
                .detach();
                f
            });
            let chat = inc.chat.clone();
            let field = field.clone();
            let mut c = card().flex().flex_col().gap_3().border_color(rgb(ACCENT)).child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(div().size(px(8.)).rounded_full().bg(rgb(ACCENT)))
                    .child(div().flex_1().child(format!("{} is {what} this computer", inc.who)))
                    .child(button(("drop", n), "Disconnect", Style::Danger).on_click(move |_, _, _| inc.disconnect())),
            );
            if !chat.is_empty() {
                let mut log = div().flex().flex_col().gap_1();
                for l in chat.iter().rev().take(6).rev() {
                    log = log.child(
                        div()
                            .flex()
                            .gap_2()
                            .child(div().text_color(rgb(if l.mine { ACCENT } else { MUTED })).child(if l.mine { "You" } else { "Them" }))
                            .child(l.text.clone()),
                    );
                }
                c = c.child(log).child(field);
            }
            col = col.child(c);
        }

        let raw_id = id_text.replace(' ', "");
        let this_pc = card()
            .flex_1()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_color(rgb(MUTED)).child("This computer"))
            .child(div().text_xs().text_color(rgb(MUTED)).mt_2().child("ID"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(div().font_family(MONO).text_2xl().font_weight(gpui::FontWeight::SEMIBOLD).child(id_text.clone()))
                    .when(id.is_some(), |d| {
                        d.child(button("copy-id", "Copy", Style::Ghost).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(raw_id.clone()));
                            this.toast("ID copied", cx);
                        })))
                    }),
            )
            .child(div().text_xs().text_color(rgb(MUTED)).mt_2().child("One-time password"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(div().font_family(MONO).text_xl().child(otp.clone()))
                    .child(button("copy-pw", "Copy", Style::Ghost).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(otp.clone()));
                        this.toast("Password copied", cx);
                    })))
                    .child(button("new-pw", "New", Style::Ghost).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.core.new_otp();
                        cx.notify();
                    }))),
            )
            .child(div().mt_2().text_xs().text_color(rgb(MUTED)).child(if has_perm {
                "Unattended access is on: a permanent password is set."
            } else {
                "Share your ID and password only with people you trust."
            }));

        let connect = card()
            .flex_1()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().text_color(rgb(MUTED)).child("Control another computer"))
            .child(self.connect_id.clone())
            .child(self.connect_pw.clone())
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(button("connect", "Connect", Style::Primary).on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.connect(SessionKind::Control, window, cx)
                    })))
                    .child(button("view", "View only", Style::Ghost).on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.connect(SessionKind::View, window, cx)
                    }))),
            );

        col = col.child(div().flex().flex_row().gap_4().child(this_pc).child(connect));

        if !recent.is_empty() {
            let mut chips = div().flex().flex_wrap().gap_2();
            for (n, r) in recent.into_iter().enumerate() {
                let pretty = tether_proto::id::pretty(&r);
                let field = self.connect_id.clone();
                chips = chips.child(button(("recent", n), pretty.clone(), Style::Ghost).font_family(MONO).on_click(cx.listener(
                    move |_, _: &ClickEvent, window, cx| {
                        field.update(cx, |f, cx| f.set(pretty.clone(), cx));
                        window.focus(&field.read(cx).focus.clone(), cx);
                    },
                )));
            }
            col = col.child(div().flex().flex_col().gap_2().child(div().text_color(rgb(MUTED)).child("Recent")).child(chips));
        }
        col.into_any_element()
    }

    fn session(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        if let Some(old) = self.tabs[idx].refresh_image() {
            cx.drop_image(old, Some(window));
        }
        let t = &self.tabs[idx];
        let name = t.info.as_ref().map(|i| format!("{}  ·  {}", i.hostname, i.os)).unwrap_or_else(|| tether_proto::id::pretty(&t.target));

        // Toolbar.
        let mut bar = div().flex().items_center().gap_2().px_4().py_2().bg(rgb(CARD)).border_b_1().border_color(rgb(BORDER)).child(
            div().font_weight(gpui::FontWeight::SEMIBOLD).mr_2().child(name),
        );
        if t.connected {
            if t.displays.len() > 1 {
                for d in t.displays.clone() {
                    let n = d.index;
                    bar = bar.child(
                        tab_chip(("disp", n as usize), format!("Screen {}", n + 1), t.display == n).on_click(cx.listener(
                            move |this, _: &ClickEvent, _, cx| {
                                if let Some(t) = this.tabs.get_mut(idx) {
                                    t.display = n;
                                    t.send(Msg::SelectDisplay(n));
                                    cx.notify();
                                }
                            },
                        )),
                    );
                }
                bar = bar.child(div().w(px(1.)).h(px(18.)).bg(rgb(BORDER)));
            }
            for (q, label) in ["Fast", "Balanced", "Best"].into_iter().enumerate() {
                bar = bar.child(tab_chip(("q", q), label, t.quality == q).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.quality = q;
                        let (quality, fps) = [(35u8, 20u8), (70, 30), (90, 30)][q];
                        t.send(Msg::SetQuality { quality, fps });
                        cx.notify();
                    }
                })));
            }
            if t.perms.input {
                bar = bar.child(button("cad", "Ctrl+Alt+Del", Style::Ghost).on_click(cx.listener(move |this, _: &ClickEvent, _, _| {
                    if let Some(t) = this.tabs.get(idx) {
                        t.send(Msg::Action(RemoteAction::CtrlAltDel));
                    }
                })));
            }
        }
        bar = bar.child(div().flex_1());
        if t.connected {
            if t.perms.chat {
                let label = if t.unread > 0 { format!("Chat ({})", t.unread) } else { "Chat".to_string() };
                bar = bar.child(tab_chip("chat", label, t.panel == Panel::Chat).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        t.panel = if t.panel == Panel::Chat { Panel::None } else { Panel::Chat };
                        t.unread = 0;
                        let f = if t.panel == Panel::Chat { t.chat_input.read(cx).focus.clone() } else { t.focus.clone() };
                        window.focus(&f, cx);
                        cx.notify();
                    }
                })));
            }
            if t.perms.file_transfer {
                bar = bar.child(tab_chip("files", "Files", t.panel == Panel::Files).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    let Some(t) = this.tabs.get_mut(idx) else { return };
                    if t.panel == Panel::Files {
                        t.panel = Panel::None;
                        window.focus(&t.focus, cx);
                    } else {
                        t.panel = Panel::Files;
                        if t.files.is_none() {
                            let sid = t.sid;
                            let input = cx.new(|cx| TextField::new("Folder name", false, false, cx));
                            cx.subscribe_in(&input, window, move |this, field, _: &Submit, _, cx| {
                                let name = field.update(cx, |f, cx| {
                                    let t = std::mem::take(&mut f.text);
                                    cx.notify();
                                    t
                                });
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
                            let mut f = FilesView::new(t.info.as_ref().map(|i| i.os.as_str()), input);
                            let req = f.req();
                            t.send(Msg::Roots { req });
                            t.files = Some(f);
                        }
                    }
                    cx.notify();
                })));
            }
        }
        if t.connected {
            bar = bar
                .child(div().text_xs().text_color(rgb(MUTED)).font_family(MONO).child(format!("{:.0} fps  ·  key {}", t.fps.2, t.fingerprint.split('-').take(2).collect::<Vec<_>>().join("-"))))
                .child(button("bye", "Disconnect", Style::Danger).on_click(cx.listener(move |this, _: &ClickEvent, _, _| {
                    if let Some(t) = this.tabs.get(idx) {
                        t.send(Msg::Bye("disconnected".into()));
                    }
                })));
        }

        // Screen.
        let image = t.image.clone();
        let (w, h) = t.size;
        let view = t.view.clone();
        let screen = canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                let Some(image) = image else {
                    view.set(None);
                    return;
                };
                let (bw, bh) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
                let s = (bw / w as f32).min(bh / h as f32);
                let (dw, dh) = (w as f32 * s, h as f32 * s);
                let draw = Bounds::new(
                    point(bounds.origin.x + px((bw - dw) / 2.0), bounds.origin.y + px((bh - dh) / 2.0)),
                    size(px(dw), px(dh)),
                );
                let _ = window.paint_image(draw, draw, Corners::default(), image, 0, false);
                view.set(Some((draw, s)));
            },
        )
        .size_full();

        let overlay = if let Some(r) = &t.closed {
            Some((format!("Session ended: {r}"), true))
        } else if !t.connected {
            Some((t.status.clone(), false))
        } else if t.image.is_none() {
            Some(("Waiting for the screen…".to_string(), false))
        } else {
            None
        };
        let input = t.connected && t.perms.input;

        let mut area = div()
            .id(("screen", idx))
            .flex_1()
            .min_w_0()
            .relative()
            .bg(gpui::black())
            .track_focus(&t.focus)
            .child(screen);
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
        if let Some((text, ended)) = overlay {
            area = area.child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .child(div().text_color(rgb(MUTED)).child(text))
                    .when(ended, |d| {
                        d.child(button("again", "Reconnect", Style::Primary).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            let old = this.tabs.remove(idx);
                            if let Some(img) = old.image {
                                cx.drop_image(img, Some(window));
                            }
                            this.open_session(old.target, old.password, old.kind, Some(idx), window, cx);
                        })))
                    }),
            );
        }

        let side = (t.panel == Panel::Chat).then(|| chat_panel(&t.chat, t.chat_input.clone(), ("chat-log", idx)));
        let area = match (&t.files, t.panel) {
            (Some(f), Panel::Files) if t.connected => self.files_view(idx, f, cx),
            _ => div().flex_1().min_h_0().flex().flex_row().child(area).when_some(side, |d, p| d.child(p)),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(bar)
            .when(t.key_changed, |d| {
                d.child(
                    div()
                        .px_4()
                        .py_2()
                        .bg(rgba(0xe8b33922))
                        .text_color(rgb(AMBER))
                        .child("This computer's key changed since last time. If it wasn't reinstalled, disconnect."),
                )
            })
            .child(area)
            .into_any_element()
    }

    fn files_view(&self, idx: usize, f: &FilesView, cx: &mut Context<Self>) -> Div {
        let mut transfers = div().flex().flex_col().gap_1();
        for t in f.transfers.iter().rev().take(5) {
            let (color, state) = match (&t.error, t.done) {
                (Some(e), _) => (RED, e.clone()),
                (None, true) => (GREEN, format!("done, {}", fmt_size(t.bytes))),
                (None, false) => (MUTED, format!("{}  {}", t.file, fmt_size(t.bytes))),
            };
            let xfer = t.xfer;
            transfers = transfers.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(div().w(px(220.)).overflow_hidden().child(t.label.clone()))
                    .child(div().flex_1().overflow_hidden().text_color(rgb(color)).child(state))
                    .when(!t.done, |d| {
                        d.child(button(("cancel", xfer as usize), "Cancel", Style::Ghost).on_click(cx.listener(move |this, _: &ClickEvent, _, _| {
                            if let Some(t) = this.tabs.get(idx) {
                                let _ = t.handle.files.send(controller::FileCmd::Cancel(xfer));
                            }
                        })))
                    }),
            );
        }
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .gap_3()
                    .child(self.pane_view(idx, f, Side::Local, cx))
                    .child(self.pane_view(idx, f, Side::Remote, cx)),
            )
            .when(!f.transfers.is_empty(), |d| d.child(card().p_3().text_xs().child(transfers)))
    }

    fn pane_view(&self, idx: usize, f: &FilesView, side: Side, cx: &mut Context<Self>) -> Div {
        let pane = match side {
            Side::Local => &f.local,
            Side::Remote => &f.remote,
        };
        let k = side as usize;
        let act = move |cx: &mut Context<Self>, name: &'static str, label: &'static str, style: Style, go: fn(&mut FilesView, &controller::Handle, Side)| {
            button((name, k), label, style).on_click(cx.listener(move |this: &mut Shell, _: &ClickEvent, window, cx| {
                if let Some(t) = this.tabs.get_mut(idx) {
                    if let Some(f) = t.files.as_mut() {
                        go(f, &t.handle, side);
                        if f.naming == Some(side) {
                            window.focus(&f.name_input.read(cx).focus.clone(), cx);
                        }
                    }
                    cx.notify();
                }
            }))
        };
        let has_sel = pane.selected.is_some();
        let confirm = f.confirm_delete == Some(side);
        let mut tools = div()
            .flex()
            .items_center()
            .gap_1()
            .child(act(cx, "up", "Up", Style::Ghost, |f, h, s| {
                let p = f.pane(s).path.clone();
                if let Some(parent) = f.parent(s, &p) {
                    f.open(h, s, parent);
                }
            }))
            .child(act(cx, "refresh", "Refresh", Style::Ghost, |f, h, s| f.refresh(h, s)))
            .child(act(cx, "mkdir", "New folder", Style::Ghost, |f, _, s| {
                f.naming = if f.naming == Some(s) { None } else { Some(s) };
            }));
        if has_sel {
            tools = tools.child(if confirm {
                act(cx, "del", "Delete?", Style::Danger, |f, h, s| f.delete(h, s))
            } else {
                act(cx, "del", "Delete", Style::Ghost, |f, _, s| f.confirm_delete = Some(s))
            });
        }
        tools = tools.child(div().flex_1());
        if has_sel {
            tools = tools.child(match side {
                Side::Local => act(cx, "send", "Send →", Style::Primary, |f, h, _| f.transfer(h, Side::Local)),
                Side::Remote => act(cx, "get", "← Get", Style::Primary, |f, h, _| f.transfer(h, Side::Remote)),
            });
        }

        let mut roots = div().flex().flex_wrap().gap_1();
        for (n, r) in pane.roots.iter().enumerate() {
            let r2 = r.clone();
            roots = roots.child(
                tab_chip(("root", k * 100 + n), r.clone(), pane.path == *r).text_xs().on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if let Some(t) = this.tabs.get_mut(idx) {
                        if let Some(f) = t.files.as_mut() {
                            f.open(&t.handle, side, r2.clone());
                        }
                        cx.notify();
                    }
                })),
            );
        }

        let mut list = div().id(("list", k)).flex_1().min_h_0().overflow_y_scroll().flex().flex_col();
        if pane.path.is_empty() {
            list = list.child(div().p_3().text_color(rgb(MUTED)).child("Loading…"));
        } else if pane.entries.is_empty() {
            list = list.child(div().p_3().text_color(rgb(MUTED)).child("Empty folder"));
        }
        const MAX_ROWS: usize = 2000;
        for (i, e) in pane.entries.iter().enumerate().take(MAX_ROWS) {
            let sel = pane.selected == Some(i);
            let is_dir = e.is_dir;
            let name = e.name.clone();
            list = list.child(
                div()
                    .id(("row", k * 1_000_000 + i))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .when(sel, |d| d.bg(rgb(0x3a2318)))
                    .when(!sel, |d| d.hover(|s| s.bg(rgb(HOVER))))
                    .child(div().w(px(16.)).text_color(rgb(if is_dir { ACCENT } else { MUTED })).child(if is_dir { "▸" } else { " " }))
                    .child(div().flex_1().overflow_hidden().child(e.name.clone()))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(if is_dir { String::new() } else { fmt_size(e.size) }))
                    .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                        let Some(t) = this.tabs.get_mut(idx) else { return };
                        let Some(f) = t.files.as_mut() else { return };
                        f.confirm_delete = None;
                        if ev.click_count() >= 2 && is_dir {
                            let dir = f.pane(side).path.clone();
                            let path = f.join(side, &dir, &name);
                            f.open(&t.handle, side, path);
                        } else {
                            f.pane(side).selected = Some(i);
                        }
                        cx.notify();
                    })),
            );
        }
        if pane.entries.len() > MAX_ROWS {
            list = list.child(div().p_2().text_xs().text_color(rgb(MUTED)).child(format!("…and {} more", pane.entries.len() - MAX_ROWS)));
        }

        card()
            .p_3()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_color(rgb(MUTED)).child(match side {
                Side::Local => "This computer",
                Side::Remote => "Other computer",
            }))
            .child(div().font_family(MONO).text_xs().overflow_hidden().child(if pane.path.is_empty() { "…".to_string() } else { pane.path.clone() }))
            .when(pane.roots.len() > 1, |d| d.child(roots))
            .child(tools)
            .when(f.naming == Some(side), |d| {
                d.child(div().flex().gap_2().child(div().flex_1().child(f.name_input.clone())).child(button(("mk", k), "Create", Style::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    let Some(t) = this.tabs.get_mut(idx) else { return };
                    let Some(f) = t.files.as_mut() else { return };
                    let name = f.name_input.update(cx, |i, cx| {
                        let n = std::mem::take(&mut i.text);
                        cx.notify();
                        n
                    });
                    f.mkdir(&t.handle, side, &name);
                    cx.notify();
                }))))
            })
            .when_some(pane.error.clone(), |d, e| d.child(div().text_xs().text_color(rgb(RED)).child(e)))
            .child(list)
    }

    /// Someone without a password asks to come in.
    fn ask_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let ask = self.core.state.lock().unwrap().asks.first().cloned()?;
        if self.last_ask.as_deref() != Some(ask.session.as_str()) {
            self.last_ask = Some(ask.session.clone());
            window.activate_window();
        }
        let what = match ask.kind {
            SessionKind::View => "see your screen",
            SessionKind::FileTransfer => "transfer files with this computer",
            SessionKind::Tunnel => "forward ports through this computer",
            SessionKind::Control => "control this computer",
        };
        let (yes, no) = (self.core.clone(), self.core.clone());
        let (s1, s2) = (ask.session.clone(), ask.session.clone());
        Some(
            div()
                .absolute()
                .inset_0()
                .bg(rgba(0x000000b0))
                .occlude()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    card()
                        .w(px(420.))
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(div().text_lg().font_weight(gpui::FontWeight::SEMIBOLD).child(ask.who.clone()))
                        .child(div().text_color(rgb(MUTED)).child(format!("wants to {what}.")))
                        .child(
                            div()
                                .flex()
                                .justify_end()
                                .gap_2()
                                .child(button("ask-no", "Decline", Style::Ghost).on_click(move |_, _, _| no.answer(&s2, false)))
                                .child(button("ask-yes", "Accept", Style::Primary).on_click(move |_, _, _| yes.answer(&s1, true))),
                        ),
                )
                .into_any_element(),
        )
    }

    fn settings_panel(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let cfg = self.core.cfg();
        let fp = tether_proto::crypto::fingerprint(&cfg.keypair.public);
        div()
            .id("settings-backdrop")
            .absolute()
            .inset_0()
            .bg(rgba(0x000000b0))
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.settings = false;
                cx.notify();
            }))
            .child(
                card()
                    .id("settings")
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .w(px(480.))
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(div().text_lg().font_weight(gpui::FontWeight::SEMIBOLD).child("Settings"))
                    .child(div().text_xs().text_color(rgb(MUTED)).child("Server"))
                    .child(
                        div().flex().gap_2().child(div().flex_1().child(self.server.clone())).child(
                            button("save-server", "Save", Style::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let s = this.server.read(cx).text.trim().to_string();
                                this.core.update_cfg(|c| c.server = s);
                                this.core.reconnect();
                                this.toast("Server saved", cx);
                            })),
                        ),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).mt_2().child(if cfg.permanent.is_some() {
                        "Permanent password (set): type a new one to change it"
                    } else {
                        "Permanent password for unattended access (not set)"
                    }))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(div().flex_1().child(self.perm.clone()))
                            .child(button("set-perm", "Set", Style::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let p = this.perm.read(cx).text.clone();
                                if p.chars().count() < 6 {
                                    this.toast("Use at least 6 characters", cx);
                                    return;
                                }
                                this.perm.update(cx, |f, cx| f.set(String::new(), cx));
                                this.core.update_cfg(|c| c.set_permanent(Some(&p)));
                                this.toast("Permanent password set", cx);
                            })))
                            .when(cfg.permanent.is_some(), |d| {
                                d.child(button("rm-perm", "Remove", Style::Danger).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| c.set_permanent(None));
                                    this.toast("Permanent password removed", cx);
                                })))
                            }),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).mt_2().child("Let people in with"))
                    .child({
                        let mut row = div().flex().gap_2();
                        for (n, (mode, label)) in
                            [(Accept::Password, "Password"), (Accept::Click, "Click to accept"), (Accept::Both, "Either")].into_iter().enumerate()
                        {
                            let style = if cfg.accept == mode { Style::Primary } else { Style::Ghost };
                            row = row.child(button(("accept-mode", n), label, style).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.core.update_cfg(|c| c.accept = mode);
                                cx.notify();
                            })));
                        }
                        row
                    })
                    .child(div().mt_2().text_xs().text_color(rgb(MUTED)).font_family(MONO).child(format!("Key fingerprint  {fp}")))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(format!("Tether {}  ·  MIT license", env!("CARGO_PKG_VERSION"))))
                    .child(div().flex().justify_end().child(button("close-settings", "Done", Style::Ghost).on_click(cx.listener(
                        |this, _: &ClickEvent, _, cx| {
                            this.settings = false;
                            cx.notify();
                        },
                    )))),
            )
    }
}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.active > self.tabs.len() {
            self.active = 0;
        }
        let body = if self.active == 0 { self.home(cx) } else { self.session(self.active - 1, window, cx) };
        let toast = self.toast.as_ref().map(|(t, _)| t.clone());
        div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .text_sm()
            .child(self.tab_bar(cx))
            .child(div().flex_1().min_h_0().flex().flex_col().child(body))
            .when(self.settings, |d| d.child(self.settings_panel(cx)))
            .when_some(self.ask_prompt(window, cx), |d, p| d.child(p))
            .when_some(toast, |d, t| {
                d.child(
                    div().absolute().bottom_6().left_0().right_0().flex().justify_center().child(
                        div().px_4().py_2().rounded_lg().bg(rgb(CARD)).border_1().border_color(rgb(BORDER)).child(t),
                    ),
                )
            })
    }
}

// ---------------------------------------------------------------------------
// Small building blocks.

fn chat_panel(lines: &[ChatLine], input: Entity<TextField>, id: impl Into<ElementId>) -> Div {
    let mut log = div().id(id).flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_2().p_3();
    if lines.is_empty() {
        log = log.child(div().text_xs().text_color(rgb(MUTED)).child("Messages go to the person at the other computer."));
    }
    for l in lines {
        log = log.child(
            div().flex().when(l.mine, |d| d.justify_end()).child(
                div()
                    .max_w(px(220.))
                    .px_3()
                    .py_1p5()
                    .rounded_lg()
                    .bg(rgb(if l.mine { 0x3a2318 } else { 0x26262c }))
                    .child(l.text.clone()),
            ),
        );
    }
    div()
        .w(px(300.))
        .flex()
        .flex_col()
        .bg(rgb(CARD))
        .border_l_1()
        .border_color(rgb(BORDER))
        .child(log)
        .child(div().p_3().border_t_1().border_color(rgb(BORDER)).child(input))
}

fn card() -> Div {
    div().p_5().rounded_xl().bg(rgb(CARD)).border_1().border_color(rgb(BORDER))
}

#[derive(Clone, Copy)]
enum Style {
    Primary,
    Ghost,
    Danger,
}

fn button(id: impl Into<ElementId>, label: impl Into<SharedString>, style: Style) -> Stateful<Div> {
    let (bg, fg, hover): (Hsla, Hsla, Hsla) = match style {
        Style::Primary => (rgb(ACCENT).into(), gpui::white(), rgb(0xff7240).into()),
        Style::Ghost => (rgb(0x26262c).into(), rgb(TEXT).into(), rgb(HOVER).into()),
        Style::Danger => (rgba(0xe5484d22).into(), rgb(RED).into(), rgba(0xe5484d44).into()),
    };
    div()
        .id(id)
        .px_3()
        .py_1p5()
        .rounded_md()
        .bg(bg)
        .text_color(fg)
        .cursor_pointer()
        .hover(move |s| s.bg(hover))
        .child(label.into())
}

fn tab_chip(id: impl Into<ElementId>, label: impl Into<SharedString>, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .cursor_pointer()
        .text_color(rgb(if active { TEXT } else { MUTED }))
        .when(active, |d| d.bg(rgb(0x26262c)))
        .hover(|s| s.bg(rgb(HOVER)).text_color(rgb(TEXT)))
        .child(label.into())
}

// ---------------------------------------------------------------------------
// File manager (inside a session): this computer on the left, the other one on
// the right.

#[derive(Clone, Copy, PartialEq)]
enum Side {
    Local,
    Remote,
}

#[derive(Default)]
struct Pane {
    path: String,
    entries: Vec<FileEntry>,
    selected: Option<usize>,
    error: Option<String>,
    roots: Vec<String>,
}

struct TransferRow {
    xfer: u32,
    label: String,
    file: String,
    bytes: u64,
    done: bool,
    error: Option<String>,
}

struct FilesView {
    local: Pane,
    remote: Pane,
    /// Path separator on the other computer.
    sep: &'static str,
    transfers: Vec<TransferRow>,
    next_xfer: u32,
    next_req: u32,
    /// Request whose listing we're waiting for.
    list_req: u32,
    naming: Option<Side>,
    confirm_delete: Option<Side>,
    name_input: Entity<TextField>,
}

impl FilesView {
    fn new(host_os: Option<&str>, name_input: Entity<TextField>) -> Self {
        let mut v = FilesView {
            local: Pane::default(),
            remote: Pane::default(),
            sep: if host_os == Some("windows") { "\\" } else { "/" },
            transfers: Vec::new(),
            next_xfer: 0,
            next_req: 0,
            list_req: 0,
            naming: None,
            confirm_delete: None,
            name_input,
        };
        v.local.roots = crate::files::roots();
        let home = v.local.roots.first().cloned().unwrap_or_else(|| "/".into());
        v.list_local(&home);
        v
    }

    fn pane(&mut self, s: Side) -> &mut Pane {
        match s {
            Side::Local => &mut self.local,
            Side::Remote => &mut self.remote,
        }
    }

    fn list_local(&mut self, path: &str) {
        match crate::files::list(path) {
            Ok((p, e)) => {
                self.local.path = p;
                self.local.entries = visible(e);
                self.local.selected = None;
                self.local.error = None;
            }
            Err(e) => self.local.error = Some(format!("{path}: {e}")),
        }
    }

    fn req(&mut self) -> u32 {
        self.next_req += 1;
        self.next_req
    }

    fn list_remote(&mut self, s: &controller::Handle, path: String) {
        let req = self.req();
        self.list_req = req;
        let _ = s.to_host.send(Msg::ListDir { req, path });
    }

    fn join(&self, side: Side, dir: &str, name: &str) -> String {
        match side {
            Side::Local => std::path::Path::new(dir).join(name).to_string_lossy().into_owned(),
            Side::Remote if dir.ends_with(self.sep) => format!("{dir}{name}"),
            Side::Remote => format!("{dir}{}{name}", self.sep),
        }
    }

    fn parent(&self, side: Side, path: &str) -> Option<String> {
        match side {
            Side::Local => std::path::Path::new(path).parent().map(|p| p.to_string_lossy().into_owned()),
            Side::Remote => {
                let t = path.trim_end_matches(self.sep);
                let i = t.rfind(self.sep)?;
                let p = &t[..i];
                // "/" on Unix, "C:\" on Windows.
                Some(if p.is_empty() || p.ends_with(':') { format!("{p}{}", self.sep) } else { p.to_string() })
            }
        }
    }

    fn open(&mut self, s: &controller::Handle, side: Side, path: String) {
        self.confirm_delete = None;
        match side {
            Side::Local => self.list_local(&path),
            Side::Remote => self.list_remote(s, path),
        }
    }

    fn refresh(&mut self, s: &controller::Handle, side: Side) {
        let p = self.pane(side).path.clone();
        if !p.is_empty() {
            self.open(s, side, p);
        }
    }

    fn selected_path(&mut self, side: Side) -> Option<(String, bool)> {
        let pane = self.pane(side);
        let e = pane.entries.get(pane.selected?)?.clone();
        let dir = pane.path.clone();
        Some((self.join(side, &dir, &e.name), e.is_dir))
    }

    fn transfer(&mut self, s: &controller::Handle, from: Side) {
        let Some((path, _)) = self.selected_path(from) else { return };
        self.next_xfer += 1;
        let xfer = self.next_xfer;
        let name = path.rsplit(['/', '\\']).next().unwrap_or(&path).to_string();
        let (cmd, label) = match from {
            Side::Local => {
                let remote_dir = self.remote.path.clone();
                (controller::FileCmd::Upload { xfer, local: path.into(), remote_dir }, format!("↑ {name}"))
            }
            Side::Remote => {
                let local_dir = std::path::PathBuf::from(&self.local.path);
                (controller::FileCmd::Download { xfer, remote: path, local_dir }, format!("↓ {name}"))
            }
        };
        if from == Side::Local && self.remote.path.is_empty() {
            return;
        }
        let _ = s.files.send(cmd);
        self.transfers.push(TransferRow { xfer, label, file: String::new(), bytes: 0, done: false, error: None });
    }

    fn delete(&mut self, s: &controller::Handle, side: Side) {
        self.confirm_delete = None;
        let Some((path, _)) = self.selected_path(side) else { return };
        match side {
            Side::Local => {
                if let Err(e) = crate::files::remove(&path) {
                    self.local.error = Some(e.to_string());
                }
                self.refresh(s, Side::Local);
            }
            Side::Remote => {
                let req = self.req();
                let _ = s.to_host.send(Msg::Remove { req, path });
            }
        }
    }

    fn mkdir(&mut self, s: &controller::Handle, side: Side, name: &str) {
        self.naming = None;
        let name = name.trim();
        if name.is_empty() || name.contains(['/', '\\']) {
            return;
        }
        let dir = self.pane(side).path.clone();
        let path = self.join(side, &dir, name);
        match side {
            Side::Local => {
                if let Err(e) = std::fs::create_dir_all(&path) {
                    self.local.error = Some(e.to_string());
                }
                self.refresh(s, Side::Local);
            }
            Side::Remote => {
                let req = self.req();
                let _ = s.to_host.send(Msg::Mkdir { req, path });
            }
        }
    }

    /// Answers from the other computer. Returns true when the remote listing
    /// should be refreshed.
    fn on_fs(&mut self, m: Msg) -> bool {
        match m {
            Msg::RootsList { roots, .. } => {
                let first = self.remote.path.is_empty();
                self.remote.roots = roots;
                return first;
            }
            Msg::DirEntries { req, path, entries } if req == self.list_req => {
                self.remote.path = path;
                self.remote.entries = visible(entries);
                self.remote.selected = None;
                self.remote.error = None;
            }
            Msg::FsOk { .. } => return true,
            Msg::FsError { req, msg } => {
                self.remote.error = Some(msg);
                let _ = req;
            }
            _ => {}
        }
        false
    }

    fn on_transfer(&mut self, xfer: u32, file: String, bytes: u64, done: bool, error: Option<String>) -> Option<Side> {
        let row = self.transfers.iter_mut().find(|t| t.xfer == xfer)?;
        if !file.is_empty() {
            row.file = file;
        }
        row.bytes = bytes;
        row.error = error.or(row.error.take());
        row.done = done;
        // Show the new files once a transfer finishes.
        (done).then(|| if row.label.starts_with('↓') { Side::Local } else { Side::Remote })
    }
}

/// Hide dot files, like most file managers do by default.
fn visible(mut e: Vec<FileEntry>) -> Vec<FileEntry> {
    e.retain(|e| !e.name.starts_with('.'));
    e
}

fn fmt_size(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}
