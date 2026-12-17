//! The remote desktop window (and, in files mode, the file transfer window):
//! one tab per session, the screen, a floating toolbar, and the password,
//! connecting and error dialogs inside the tab.

use super::{
    files::FilesView,
    tunnels::TunnelView,
    theme::{Theme, c, font, shape, theme},
    widgets::{
        Btn, HasMenu, MAC, Menu, MenuItem, Submit, TextField, button, close_button, dialog, icon, icon_button, kit_icon, menu_layer, tab,
        toast,
    },
};
use gpui_kit_material::{
    components::{ButtonSize, ButtonTone, IconButton, IconButtonVariant},
    tokens::elevation,
};
use crate::{
    config::Quality,
    controller::{self, Event},
    core::{ChatLine, CoreRef},
};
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
    sync::Arc,
    time::{Duration, Instant},
};
use tether_proto::msg::{DisplayInfo, HostInfo, Key, MouseButton as RButton, Msg, Permissions, RemoteAction, SessionKind};

pub struct NeedPassword {
    waiting: bool,
    error: Option<String>,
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
    pw_field: Entity<TextField>,
    /// Remote screen in BGRA, as GPUI wants it.
    pixels: Vec<u8>,
    size: (usize, usize),
    dirty: bool,
    image: Option<Arc<RenderImage>>,
    displays: Vec<DisplayInfo>,
    display: u8,
    perms: Permissions,
    pub(super) info: Option<HostInfo>,
    key_changed: bool,
    quality: Quality,
    focus: FocusHandle,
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
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.handle.to_host.send(Msg::Bye("closed".into()));
    }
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

    fn label(&self, core: &CoreRef) -> String {
        let alias = core.cfg().peers.get(&self.target).map(|p| p.alias.clone()).unwrap_or_default();
        if alias.is_empty() { tether_proto::id::pretty(&self.target) } else { alias }
    }

    fn apply(&mut self, ev: Event) {
        match ev {
            Event::Status(s) => self.status = s,
            Event::NeedPassword { waiting, error } => self.need_pw = Some(NeedPassword { waiting, error }),
            Event::Perms(p) => self.perms = p,
            Event::Connected { displays, perms, info, key_changed, .. } => {
                self.connected = true;
                self.closed = None;
                self.need_pw = None;
                self.display = displays.iter().find(|d| d.primary).map(|d| d.index).unwrap_or(0);
                self.displays = displays;
                self.perms = perms;
                self.info = info;
                self.key_changed = key_changed;
                self.status.clear();
                if !matches!(self.kind, SessionKind::FileTransfer | SessionKind::Tunnel) {
                    let (quality, fps) = self.quality.preset();
                    self.send(Msg::SetQuality { quality, fps });
                }
                if let Some(f) = self.files.as_mut() {
                    f.sep = if self.info.as_ref().is_some_and(|i| i.os == "windows") { "\\" } else { "/" };
                    let req = f.req();
                    let _ = self.handle.to_host.send(Msg::Roots { req });
                }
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
            Event::Forward { fwd, bound, error } => {
                if let Some(v) = self.tunnel.as_mut() {
                    v.on_forward(fwd, bound, error);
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
            Event::Closed(r) => {
                self.connected = false;
                self.need_pw = None;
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

pub struct RemoteWindow {
    core: CoreRef,
    files_mode: bool,
    wake: mpsc::UnboundedSender<()>,
    pub(super) tabs: Vec<Session>,
    active: usize,
    next_sid: u64,
    toolbar_open: bool,
    menu: Option<Menu<Self>>,
    toast: Option<(SharedString, Instant)>,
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
        RemoteWindow { core, files_mode, wake, tabs: vec![], active: 0, next_sid: 0, toolbar_open: true, menu: None, toast: None }
    }

    fn poll(&mut self, cx: &mut Context<Self>) {
        for t in &mut self.tabs {
            while let Ok(ev) = t.handle.events.try_recv() {
                t.apply(ev);
            }
        }
        cx.notify();
    }

    #[allow(dead_code)]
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
        self.add_at(target, password, kind, None, window, cx)
    }

    fn add_at(&mut self, target: String, password: String, kind: SessionKind, at: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        let wake = self.wake.clone();
        let handle = controller::start(self.core.clone(), target.clone(), password.clone(), kind, true, move || {
            let _ = wake.unbounded_send(());
        });
        self.next_sid += 1;
        let sid = self.next_sid;
        let chat_input = cx.new(|cx| TextField::new("Type a message", false, cx));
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
        let pw_field = cx.new(|cx| TextField::new("Password", true, cx));
        cx.subscribe_in(&pw_field, window, move |this, _, _: &Submit, _, cx| this.submit_password(sid, cx)).detach();
        let files = (kind == SessionKind::FileTransfer).then(|| {
            let input = cx.new(|cx| TextField::new("Folder name", false, cx));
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
        let tunnel = (kind == SessionKind::Tunnel).then(|| TunnelView::new(cx));
        let s = Session {
            target,
            kind,
            password,
            handle,
            status: "Connecting…".into(),
            connected: false,
            closed: None,
            need_pw: None,
            pw_field,
            pixels: vec![],
            size: (0, 0),
            dirty: false,
            image: None,
            displays: vec![],
            display: 0,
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
        self.active = idx;
        window.focus(&focus, cx);
        cx.notify();
    }

    fn submit_password(&mut self, sid: u64, cx: &mut Context<Self>) {
        let Some(t) = self.tabs.iter_mut().find(|t| t.sid == sid) else { return };
        let pw = t.pw_field.update(cx, |f, cx| f.take(cx));
        if pw.is_empty() {
            return;
        }
        t.password = pw.clone();
        let _ = t.handle.password.send(pw);
        if let Some(n) = t.need_pw.as_mut() {
            n.error = None;
        }
        // Keep the box up while someone there may still click Accept.
        if !t.need_pw.as_ref().is_some_and(|n| n.waiting) {
            t.need_pw = None;
        }
        t.status = "Logging in…".into();
        cx.notify();
    }

    fn close_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if i >= self.tabs.len() {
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

    fn reconnect(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let old = self.tabs.remove(i);
        if let Some(img) = old.image.clone() {
            cx.drop_image(img, Some(window));
        }
        let (target, password, kind) = (old.target.clone(), old.password.clone(), old.kind);
        drop(old);
        self.add_at(target, password, kind, Some(i), window, cx);
    }

    // --- views --------------------------------------------------------------

    fn tab_bar(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut bar = div().h(px(40.)).flex_none().flex().items_center().bg(c(t.pane)).border_b_1().border_color(c(t.border));
        for (i, s) in self.tabs.iter().enumerate() {
            let sel = i == self.active;
            let ic = match s.kind {
                SessionKind::FileTransfer => "folder",
                SessionKind::Tunnel => "cable",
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
        let b = IconButton::new(id, kit_icon(ic), label).button_size(ButtonSize::ExtraSmall);
        if danger { b.variant(IconButtonVariant::Filled).tone(ButtonTone::Danger) } else { b.variant(IconButtonVariant::Tonal) }
    }

    /// A small badge over a toolbar button.
    fn badged(button: IconButton, badge: Div) -> Div {
        div().relative().child(button).child(badge)
    }

    fn toolbar(&mut self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Div {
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
                        MenuItem::new(format!("Display {}  ({}×{})", n + 1, d.width, d.height), move |this: &mut Self, _, _| {
                            if let Some(t) = this.tabs.get_mut(idx) {
                                t.display = n;
                                t.send(Msg::SelectDisplay(n));
                            }
                        })
                        .checked(cur == n)
                    })
                    .collect();
                this.menu = Some(Menu { at: ev.position(), items });
                cx.notify();
            })),
            display_no,
        ));
        // Display settings.
        bar = bar.child(Self::tool("tb-quality", "tv-minimal", false).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
            let Some(s) = this.tabs.get(idx) else { return };
            let cur = s.quality;
            let mut items: Vec<MenuItem<Self>> = Quality::ALL
                .into_iter()
                .map(|q| {
                    MenuItem::new(q.label(), move |this: &mut Self, _, _| {
                        if let Some(t) = this.tabs.get_mut(idx) {
                            t.quality = q;
                            let (quality, fps) = q.preset();
                            t.send(Msg::SetQuality { quality, fps });
                        }
                    })
                    .checked(cur == q)
                })
                .collect();
            items.push(
                MenuItem::new("Refresh", move |this: &mut Self, _, _| {
                    if let Some(t) = this.tabs.get(idx) {
                        t.send(Msg::Refresh);
                    }
                })
                .divider(),
            );
            this.menu = Some(Menu { at: ev.position(), items });
            cx.notify();
        })));
        // Keyboard and actions.
        if s.perms.input {
            bar = bar.child(Self::tool("tb-keyboard", "keyboard", false).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(s) = this.tabs.get(idx) else { return };
                let act = |label: &'static str, a: RemoteAction| {
                    MenuItem::new(label, move |this: &mut Self, _, _| {
                        if let Some(t) = this.tabs.get(idx) {
                            t.send(Msg::Action(a.clone()));
                        }
                    })
                };
                let mut items = vec![act("Insert Ctrl + Alt + Del", RemoteAction::CtrlAltDel), act("Insert Lock", RemoteAction::LockScreen)];
                if s.perms.actions {
                    items.push(act("Restart remote device", RemoteAction::Restart).divider().danger());
                }
                this.menu = Some(Menu { at: ev.position(), items });
                cx.notify();
            })));
        }
        if s.perms.chat {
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

    fn chat_box(&self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Div {
        let s = &self.tabs[idx];
        let mut log = div().id(("chat-log", idx)).flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_2().p_3();
        if s.chat.is_empty() {
            log = log.child(div().text_size(px(12.)).text_color(c(t.hint)).child("Messages go to the person at the other computer."));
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
                    .child(div().ml_3().flex_1().text_size(px(font::TITLE_MEDIUM)).font_weight(FontWeight::MEDIUM).child("Chat"))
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
    fn tab_dialog(&mut self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        let s = &self.tabs[idx];
        let sid = s.sid;
        if let Some(r) = &s.closed {
            let title = if s.connected { "Disconnected" } else { "Connection Error" };
            return Some(dialog(
                t,
                title,
                Some("circle-help"),
                div().child(capitalize(r)),
                div()
                    .flex()
                    .child(button(t, "err-close", "Close", Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                            this.close_tab(i, window, cx);
                        }
                    })))
                    .child(button(t, "err-retry", "Reconnect", Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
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
                            .child(div().flex_1().min_w_0().child("Waiting for the other person to accept. You can also type the password.")),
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
                .when_some(n.error.clone(), |d, e| d.child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.err)).child(e)));
            return Some(dialog(
                t,
                "Password Required",
                Some("lock"),
                body,
                div()
                    .flex()
                    .child(button(t, "pw-cancel", "Cancel", Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        if let Some(i) = this.tabs.iter().position(|t| t.sid == sid) {
                            this.close_tab(i, window, cx);
                        }
                    })))
                    .child(button(t, "pw-ok", "OK", Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.submit_password(sid, cx)))),
            ));
        }
        Some(dialog(
            t,
            "Connecting…",
            None,
            div().text_color(c(t.muted)).child(s.status.clone()),
            div().flex().child(button(t, "conn-cancel", "Cancel", Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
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
        let input = t.connected && t.perms.input && t.kind == SessionKind::Control;
        let mut area = div().id(("screen", idx)).size_full().bg(gpui::black()).track_focus(&t.focus).child(screen);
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
        if !self.tabs.is_empty() {
            let idx = self.active;
            let files = self.tabs[idx].kind == SessionKind::FileTransfer;
            if files {
                body = body.child(self.files_tab(idx, t, cx));
            } else if self.tabs[idx].kind == SessionKind::Tunnel {
                body = body.child(self.tunnel_tab(idx, t, cx));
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
                                .child("This computer's key changed since last time. If it wasn't reinstalled, disconnect."),
                        );
                    }
                    if self.tabs[idx].chat_open {
                        body = body.child(self.chat_box(idx, t, cx));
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
            .when_some(menu_layer(self, cx), |d, m| d.child(m))
            .when_some(toast_text, |d, s| d.child(toast(t, s)))
    }
}
