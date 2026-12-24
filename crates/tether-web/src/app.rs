//! The browser glue: the `/web/` page's form and session view, the two
//! WebSockets, the canvas, mouse and keyboard. All decisions are in
//! `machine`; this only moves bytes and pixels.

use crate::input::{Buttons, Keyboard, Keys};
use crate::keys::KeyEvent;
use crate::machine::{Action, Options, Session};
use crate::transfer::{Download, Next, Store, Uploads, DOWNLOAD_MAX};
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    rc::Rc,
};
use tether_proto::msg::{
    FileEntry, MouseButton, Msg, Permissions, RemoteAction, Tile, FILE_CHUNK,
};
use wasm_bindgen::{prelude::*, JsCast};
use wasm_bindgen_futures::{spawn_local, JsFuture};
use web_sys::{
    BinaryType, Blob, CanvasRenderingContext2d, ClipboardEvent, CloseEvent, Document, Element,
    HtmlCanvasElement, HtmlInputElement, HtmlSelectElement, ImageBitmap, KeyboardEvent,
    MessageEvent, MouseEvent, WebSocket, WheelEvent,
};

/// Pause sending an upload while the relay socket holds more than this.
const UPLOAD_BUFFER: u32 = 4 << 20;

struct Frame {
    seq: u32,
    width: u32,
    height: u32,
    tiles: Vec<Tile>,
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    rv: Option<WebSocket>,
    relay: Option<WebSocket>,
    frames: VecDeque<Frame>,
    drawing: bool,
    /// Keys held down over there, released if the canvas loses focus.
    keyboard: Keyboard,
    /// Mouse buttons held over there, released wherever they are let go.
    buttons: Buttons,
    /// Ctrl/Cmd+V was pressed (numbered, for its timeout): the paste event
    /// brings the text. Cleared by the paste, the next key or the timeout.
    paste_pending: Option<u32>,
    paste_seq: u32,
    /// A tile didn't decode: ask for a whole frame (at most once a second).
    refresh_due: bool,
    last_refresh: f64,
    last_move: (i32, i32),
    wheel: (f64, f64),
    /// Bumped per session, so callbacks of an old one do nothing.
    epoch: u32,
    /// Request and transfer numbers for the file panel.
    next_id: u32,
    files: Files,
    /// The text the other computer last copied.
    remote_clip: String,
}

#[derive(Default)]
struct Files {
    /// The folder shown; `None` is the list of drives and the home folder.
    path: Option<String>,
    /// Only the answer to the newest listing is shown.
    list_req: u32,
    downloads: HashMap<u32, Download<Parts>>,
    uploads: Uploads,
    /// Shown once the folder list that follows comes in.
    note: Option<String>,
}

/// A download's bytes, kept by the page as they come (outside WebAssembly
/// memory, which never shrinks), then handed to a Blob without joining them.
#[derive(Default)]
struct Parts(Vec<js_sys::Uint8Array>);

impl Store for Parts {
    fn push(&mut self, bytes: &[u8]) {
        self.0.push(js_sys::Uint8Array::from(bytes));
    }
    fn append(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }
}

type Shared = Rc<RefCell<State>>;

struct Ui {
    doc: Document,
    root: Element,
    canvas: HtmlCanvasElement,
    ctx: CanvasRenderingContext2d,
}

thread_local! {
    static UI: RefCell<Option<Rc<Ui>>> = const { RefCell::new(None) };
}

fn ui() -> Rc<Ui> {
    UI.with(|u| u.borrow().clone()).expect("started")
}

fn el(id: &str) -> Option<Element> {
    ui().doc.get_element_by_id(id)
}

fn input(id: &str) -> Option<HtmlInputElement> {
    el(id).and_then(|e| e.dyn_into().ok())
}

fn set_text(id: &str, t: &str) {
    if let Some(e) = el(id) {
        e.set_text_content(Some(t));
    }
}

fn show(id: &str, on: bool) {
    if let Some(e) = el(id) {
        if on {
            let _ = e.remove_attribute("hidden");
        } else {
            let _ = e.set_attribute("hidden", "");
        }
    }
}

fn on<E: JsCast + 'static>(
    target: &web_sys::EventTarget,
    ev: &str,
    mut f: impl FnMut(E) + 'static,
) {
    let cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
        f(e.unchecked_into::<E>())
    });
    let _ = target.add_event_listener_with_callback(ev, cb.as_ref().unchecked_ref());
    cb.forget();
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

fn pinned(id: &str) -> Option<Vec<u8>> {
    storage()?
        .get_item(&format!("tether.hostkey.{id}"))
        .ok()
        .flatten()
        .and_then(|h| hex::decode(h).ok())
}

/// Runs as soon as the module loads. If the client can't start, the page
/// says why instead of loading forever.
#[wasm_bindgen(start)]
pub fn main() {
    if let Err(e) = start() {
        let why = e.as_string().unwrap_or_else(|| format!("{e:?}"));
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            if let Some(m) = doc.get_element_by_id("w-msg") {
                m.set_text_content(Some(&format!("The web client didn't start: {why}")));
            }
            if let Some(l) = doc.get_element_by_id("w-loading") {
                let _ = l.set_attribute("hidden", "");
            }
        }
    }
}

fn start() -> Result<(), JsValue> {
    let win = web_sys::window().ok_or("no window")?;
    let doc = win.document().ok_or("no document")?;
    let root = doc.get_element_by_id("web").ok_or("no #web")?;
    let canvas: HtmlCanvasElement = doc
        .get_element_by_id("w-canvas")
        .ok_or("no canvas")?
        .dyn_into()?;
    let ctx: CanvasRenderingContext2d = canvas.get_context("2d")?.ok_or("no 2d")?.dyn_into()?;
    UI.with(|u| {
        *u.borrow_mut() = Some(Rc::new(Ui {
            doc: doc.clone(),
            root,
            canvas: canvas.clone(),
            ctx,
        }))
    });
    let st: Shared = Rc::new(RefCell::new(State::default()));

    // The connect form.
    if let Some(f) = el("w-connect") {
        let st = st.clone();
        on(&f, "submit", move |e: web_sys::Event| {
            e.prevent_default();
            connect(&st);
        });
    }
    if let Some(b) = el("w-forget") {
        on(&b, "click", move |_: MouseEvent| {
            let id = input("w-id").map(|i| i.value()).unwrap_or_default();
            if let (Some(s), Some(id)) = (storage(), tether_proto::id::normalize(&id)) {
                let _ = s.remove_item(&format!("tether.hostkey.{id}"));
            }
            show("w-forget", false);
            set_text(
                "w-msg",
                "The old key is forgotten. Connect again to trust the computer's new key.",
            );
        });
    }
    // The password the host asked for.
    if let Some(f) = el("w-pwform") {
        let st = st.clone();
        on(&f, "submit", move |e: web_sys::Event| {
            e.prevent_default();
            let pw = input("w-pw2").map(|i| i.value()).unwrap_or_default();
            if let Some(i) = input("w-pw2") {
                i.set_value("");
            }
            let acts = st
                .borrow_mut()
                .session
                .as_mut()
                .map(|s| s.password(&pw))
                .unwrap_or_default();
            if !acts.is_empty() {
                show("w-pwform", false);
                status("Checking the password…");
            }
            run(&st, acts);
        });
    }
    // The toolbar.
    if let Some(c) = input("w-viewonly") {
        let st = st.clone();
        let c2 = c.clone();
        on(&c, "change", move |_: web_sys::Event| {
            if let Some(s) = st.borrow_mut().session.as_mut() {
                s.set_view_only(c2.checked());
            }
            ui().root
                .class_list()
                .toggle_with_force("view-only", c2.checked())
                .ok();
        });
    }
    if let Some(b) = el("w-cad") {
        let st = st.clone();
        on(&b, "click", move |_: MouseEvent| {
            send(&st, Msg::Action(RemoteAction::CtrlAltDel));
            ui().canvas.focus().ok();
        });
    }
    if let Some(f) = el("w-typeform") {
        let st = st.clone();
        on(&f, "submit", move |e: web_sys::Event| {
            e.prevent_default();
            if let Some(i) = input("w-type") {
                let t = i.value();
                if !t.is_empty() {
                    send(&st, Msg::Text(t));
                    i.set_value("");
                }
            }
            ui().canvas.focus().ok();
        });
    }
    if let Some(b) = el("w-full") {
        on(&b, "click", move |_: MouseEvent| {
            if let Some(w) = el("w-screen") {
                let _ = w.request_fullscreen();
            }
            ui().canvas.focus().ok();
        });
    }
    if let Some(b) = el("w-bye") {
        let st = st.clone();
        on(&b, "click", move |_: MouseEvent| {
            let acts = st
                .borrow_mut()
                .session
                .as_mut()
                .map(|s| s.disconnect())
                .unwrap_or_default();
            run(&st, acts);
        });
    }

    panels(&st);

    // Mouse. Buttons are pressed on the canvas but let go anywhere: a drag
    // that ends outside the canvas (or the window) still releases there.
    let target: &web_sys::EventTarget = canvas.as_ref();
    {
        let st = st.clone();
        on(win.as_ref(), "mousemove", move |e: MouseEvent| {
            if !on_canvas(&e) && !st.borrow().buttons.any() {
                return;
            }
            let (x, y) = remote_xy(&e);
            let same = st.borrow().last_move == (x, y);
            if !same {
                st.borrow_mut().last_move = (x, y);
                send(&st, Msg::MouseMove { x, y });
            }
        });
    }
    {
        let st = st.clone();
        on(target, "mousedown", move |e: MouseEvent| {
            e.prevent_default();
            ui().canvas.focus().ok();
            let Some(button) = mouse_button(&e) else { return };
            if st.borrow_mut().buttons.down(button) {
                let (x, y) = remote_xy(&e);
                send(&st, Msg::MouseMove { x, y });
                send(&st, Msg::MouseButton { button, down: true });
            }
        });
    }
    {
        let st = st.clone();
        on(win.as_ref(), "mouseup", move |e: MouseEvent| {
            let Some(button) = mouse_button(&e) else { return };
            if st.borrow_mut().buttons.up(button) {
                if on_canvas(&e) {
                    e.prevent_default();
                }
                let (x, y) = remote_xy(&e);
                send(&st, Msg::MouseMove { x, y });
                send(&st, Msg::MouseButton { button, down: false });
            }
        });
    }
    on(target, "contextmenu", move |e: MouseEvent| {
        e.prevent_default()
    });
    {
        let st = st.clone();
        on(target, "wheel", move |e: WheelEvent| {
            e.prevent_default();
            // Lines, like the app (a pixel delta of 40 is about a line).
            let k = match e.delta_mode() {
                0 => 1.0 / 40.0,
                1 => 1.0,
                _ => 3.0,
            };
            let (dx, dy) = {
                let mut s = st.borrow_mut();
                s.wheel.0 += e.delta_x() * k;
                s.wheel.1 += e.delta_y() * k;
                let (dx, dy) = (s.wheel.0.trunc(), s.wheel.1.trunc());
                s.wheel.0 -= dx;
                s.wheel.1 -= dy;
                (dx as i32, dy as i32)
            };
            if dx != 0 || dy != 0 {
                send(&st, Msg::Scroll { dx, dy });
            }
        });
    }

    // Keyboard.
    {
        let st = st.clone();
        on(target, "keydown", move |e: KeyboardEvent| {
            flush_paste(&st);
            let keys = with_key(&e, |ev| {
                let mut s = st.borrow_mut();
                (!s.keyboard.is_paste(ev)).then(|| s.keyboard.down(ev))
            });
            match keys {
                Some(keys) => {
                    e.prevent_default();
                    send_keys(&st, keys);
                }
                // Let the browser paste; the paste event sends the text.
                None => start_paste(&st),
            }
        });
    }
    {
        let st = st.clone();
        on(target, "keyup", move |e: KeyboardEvent| {
            e.prevent_default();
            flush_paste(&st);
            let keys = with_key(&e, |ev| st.borrow_mut().keyboard.up(ev));
            send_keys(&st, keys);
        });
    }
    // Focus lost (another element, another window or tab): let go of
    // everything held over there.
    {
        let st = st.clone();
        on(target, "blur", move |_: web_sys::FocusEvent| release_all(&st));
    }
    {
        let st = st.clone();
        on(win.as_ref(), "blur", move |_: web_sys::FocusEvent| release_all(&st));
    }
    {
        let st = st.clone();
        on(doc.as_ref(), "visibilitychange", move |_: web_sys::Event| {
            if ui().doc.hidden() {
                release_all(&st);
            }
        });
    }
    {
        // Paste goes to the focused element and bubbles up to the document.
        let st2 = st.clone();
        on(doc.as_ref(), "paste", move |e: ClipboardEvent| {
            let u = ui();
            let c: &Element = u.canvas.as_ref();
            if u.doc.active_element().is_some_and(|a| a == *c) {
                paste(&st2, e);
            }
        });
    }

    // Prefill from the page (`/web/?id=...`).
    if let Some(id) = ui().root.get_attribute("data-id").filter(|s| !s.is_empty()) {
        if let Some(i) = input("w-id") {
            i.set_value(&id);
        }
    }
    show("w-loading", false);
    show("w-connect", true);
    Ok(())
}

fn paste(st: &Shared, e: ClipboardEvent) {
    let pending = st.borrow_mut().paste_pending.take().is_some();
    if !pending && !st.borrow().session.as_ref().is_some_and(|s| s.live()) {
        return;
    }
    e.prevent_default();
    e.stop_propagation();
    let text = e
        .clipboard_data()
        .and_then(|d| d.get_data("text").ok())
        .unwrap_or_default();
    if text.is_empty() && !pending {
        return;
    }
    // Put the text on the other computer's clipboard, then press its paste
    // keys (with no text here, its own clipboard is pasted).
    if !text.is_empty() {
        send(st, Msg::Clipboard(text));
    }
    let keys = st.borrow().keyboard.paste_keys();
    send_keys(st, keys);
}

/// Ctrl/Cmd+V went down: the browser's paste event should follow at once.
fn start_paste(st: &Shared) {
    let seq = {
        let mut s = st.borrow_mut();
        s.paste_seq = s.paste_seq.wrapping_add(1);
        s.paste_pending = Some(s.paste_seq);
        s.paste_seq
    };
    let st = st.clone();
    let late = Closure::once_into_js(move || {
        if st.borrow().paste_pending == Some(seq) {
            flush_paste(&st);
        }
    });
    if let Some(w) = web_sys::window() {
        let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(late.unchecked_ref(), 1000);
    }
}

/// No paste event came for Ctrl/Cmd+V (Safari doesn't send one to a
/// canvas): press the other computer's paste keys anyway, so the key isn't
/// lost and nothing waits for a paste that won't come.
fn flush_paste(st: &Shared) {
    if st.borrow_mut().paste_pending.take().is_none() {
        return;
    }
    let keys = st.borrow().keyboard.paste_keys();
    send_keys(st, keys);
}

/// Let go of every key and button held over there.
fn release_all(st: &Shared) {
    let (keys, buttons) = {
        let mut s = st.borrow_mut();
        s.paste_pending = None;
        (s.keyboard.release_all(), s.buttons.release_all())
    };
    for button in buttons {
        send(st, Msg::MouseButton { button, down: false });
    }
    send_keys(st, keys);
}

fn send_keys(st: &Shared, keys: Keys) {
    for (key, down) in keys {
        send(st, Msg::Key { key, down });
    }
}

/// A key event as `keys` reads it.
fn with_key<R>(e: &KeyboardEvent, f: impl FnOnce(&KeyEvent) -> R) -> R {
    let (code, key) = (e.code(), e.key());
    f(&KeyEvent {
        code: &code,
        key: &key,
        ctrl: e.ctrl_key(),
        alt: e.alt_key(),
        meta: e.meta_key(),
        alt_graph: e.get_modifier_state("AltGraph"),
    })
}

/// This computer is a Mac (or an iPad or iPhone with a keyboard).
fn client_mac() -> bool {
    web_sys::window()
        .and_then(|w| w.navigator().platform().ok())
        .is_some_and(|p| p.starts_with("Mac") || p.starts_with("iP"))
}

fn mouse_button(e: &MouseEvent) -> Option<MouseButton> {
    Some(match e.button() {
        0 => MouseButton::Left,
        1 => MouseButton::Middle,
        2 => MouseButton::Right,
        3 => MouseButton::Back,
        4 => MouseButton::Forward,
        _ => return None,
    })
}

fn on_canvas(e: &MouseEvent) -> bool {
    let u = ui();
    let c: &Element = u.canvas.as_ref();
    e.target()
        .and_then(|t| t.dyn_into::<Element>().ok())
        .is_some_and(|t| t == *c)
}

/// Where a mouse event is on the other computer's screen.
fn remote_xy(e: &MouseEvent) -> (i32, i32) {
    let c = &ui().canvas;
    let r = c.get_bounding_client_rect();
    if r.width() <= 0.0 || r.height() <= 0.0 {
        return (0, 0);
    }
    let x = (e.client_x() as f64 - r.left()) * c.width() as f64 / r.width();
    let y = (e.client_y() as f64 - r.top()) * c.height() as f64 / r.height();
    (
        x.clamp(0.0, c.width().saturating_sub(1) as f64) as i32,
        y.clamp(0.0, c.height().saturating_sub(1) as f64) as i32,
    )
}

fn status(t: &str) {
    set_text("w-status", t);
}

fn send(st: &Shared, m: Msg) {
    let acts = st
        .borrow_mut()
        .session
        .as_mut()
        .map(|s| s.input(m))
        .unwrap_or_default();
    run(st, acts);
}

fn connect(st: &Shared) {
    let id = input("w-id").map(|i| i.value()).unwrap_or_default();
    let pw = input("w-pw").map(|i| i.value()).unwrap_or_default();
    let view = input("w-view").is_some_and(|i| i.checked());
    let ticket = ui().root.get_attribute("data-ticket").unwrap_or_default();
    let target = tether_proto::id::normalize(&id).unwrap_or_default();
    let session = Session::new(Options {
        ticket,
        target: id.clone(),
        password: pw,
        view_only: view,
        pinned: pinned(&target),
    });
    show("w-forget", false);
    set_text("w-msg", "");
    set_text("w-title", &tether_proto::id::pretty(&target));
    if let Some(c) = input("w-viewonly") {
        c.set_checked(view);
    }
    ui().root
        .class_list()
        .toggle_with_force("view-only", view)
        .ok();
    let epoch = {
        let mut s = st.borrow_mut();
        close_sockets(&mut s);
        s.epoch += 1;
        s.session = Some(session);
        s.frames.clear();
        s.keyboard = Keyboard::new(client_mac());
        s.buttons = Buttons::default();
        s.paste_pending = None;
        s.refresh_due = false;
        s.epoch
    };
    show("w-connect", false);
    show("w-session", true);
    show("w-pwform", false);
    ui().root.class_list().add_1("connecting").ok();
    status("Connecting to the server…");
    let loc = web_sys::window().unwrap().location();
    let proto = if loc.protocol().unwrap_or_default() == "https:" {
        "wss:"
    } else {
        "ws:"
    };
    let url = format!("{proto}//{}/ws/rendezvous", loc.host().unwrap_or_default());
    match open_ws(st, &url, false, epoch) {
        Ok(ws) => st.borrow_mut().rv = Some(ws),
        Err(_) => ended(st, "Couldn't reach the server"),
    }
}

fn open_ws(st: &Shared, url: &str, relay: bool, epoch: u32) -> Result<WebSocket, JsValue> {
    let ws = WebSocket::new(url)?;
    ws.set_binary_type(BinaryType::Arraybuffer);
    let target: &web_sys::EventTarget = ws.as_ref();
    {
        let st = st.clone();
        on(target, "open", move |_: web_sys::Event| {
            if st.borrow().epoch != epoch {
                return;
            }
            let acts = st
                .borrow_mut()
                .session
                .as_mut()
                .map(|s| {
                    if relay {
                        s.relay_open()
                    } else {
                        s.rendezvous_open()
                    }
                })
                .unwrap_or_default();
            run(&st, acts);
        });
    }
    {
        let st = st.clone();
        on(target, "message", move |e: MessageEvent| {
            if st.borrow().epoch != epoch {
                return;
            }
            let Ok(buf) = e.data().dyn_into::<js_sys::ArrayBuffer>() else {
                return;
            };
            let b = js_sys::Uint8Array::new(&buf).to_vec();
            let acts = st
                .borrow_mut()
                .session
                .as_mut()
                .map(|s| {
                    if relay {
                        s.relay_message(&b)
                    } else {
                        s.rendezvous_message(&b)
                    }
                })
                .unwrap_or_default();
            run(&st, acts);
        });
    }
    {
        let st = st.clone();
        on(target, "close", move |_: CloseEvent| {
            if st.borrow().epoch != epoch {
                return;
            }
            let acts = st
                .borrow_mut()
                .session
                .as_mut()
                .map(|s| s.socket_closed(relay))
                .unwrap_or_default();
            run(&st, acts);
        });
    }
    Ok(ws)
}

fn close_sockets(s: &mut State) {
    for ws in [s.rv.take(), s.relay.take()].into_iter().flatten() {
        let _ = ws.close();
    }
}

fn ended(st: &Shared, why: &str) {
    {
        let mut s = st.borrow_mut();
        close_sockets(&mut s);
        s.epoch += 1;
        s.session = None;
        s.frames.clear();
        s.files = Files::default();
        s.remote_clip.clear();
    }
    for id in [
        "w-chat",
        "w-files",
        "w-clip",
        "w-screens",
        "w-chat-btn",
        "w-files-btn",
    ] {
        show(id, false);
    }
    if let Some(e) = el("w-chat-log") {
        e.set_inner_html("");
    }
    let r = &ui().root;
    r.class_list().remove_2("connecting", "live").ok();
    show("w-session", false);
    show("w-connect", true);
    set_text("w-msg", why);
    show("w-forget", why.contains("key changed"));
    if let Some(i) = input("w-pw") {
        i.set_value("");
    }
}

fn run(st: &Shared, acts: Vec<Action>) {
    for a in acts {
        match a {
            Action::SendRendezvous(b) => {
                if let Some(ws) = st.borrow().rv.as_ref() {
                    let _ = ws.send_with_u8_array(&b);
                }
            }
            Action::CloseRendezvous => {
                if let Some(ws) = st.borrow_mut().rv.take() {
                    let _ = ws.close();
                }
            }
            Action::OpenRelay(url) => {
                let epoch = st.borrow().epoch;
                match open_ws(st, &url, true, epoch) {
                    Ok(ws) => st.borrow_mut().relay = Some(ws),
                    Err(_) => {
                        ended(st, "Couldn't reach the relay (on an https page, the relay needs a wss:// address)");
                        return;
                    }
                }
            }
            Action::SendRelay(b) => {
                if let Some(ws) = st.borrow().relay.as_ref() {
                    let _ = ws.send_with_u8_array(&b);
                }
            }
            Action::Status(t) => status(&t),
            Action::NeedPassword { error } => {
                show("w-pwform", true);
                status(
                    &error
                        .map(|e| format!("{e}. Type the password again."))
                        .unwrap_or_else(|| "This computer wants its password".into()),
                );
                if let Some(i) = input("w-pw2") {
                    let _ = i.focus();
                }
            }
            Action::NeedCode { error } => {
                show("w-pwform", true);
                status(
                    &error
                        .map(|e| format!("{e}. Type the code again."))
                        .unwrap_or_else(|| "This computer also wants a code from its authenticator app".into()),
                );
                if let Some(i) = input("w-pw2") {
                    i.set_value("");
                    let _ = i.focus();
                }
            }
            Action::Pin { id, key } => {
                if let Some(s) = storage() {
                    let k = format!("tether.hostkey.{id}");
                    if s.get_item(&k).ok().flatten().is_none() {
                        let _ = s.set_item(&k, &hex::encode(key));
                    }
                }
            }
            Action::Connected {
                name, os, perms, ..
            } => {
                let r = &ui().root;
                r.class_list().remove_1("connecting").ok();
                r.class_list().add_1("live").ok();
                show("w-pwform", false);
                set_text("w-title", &name);
                st.borrow_mut().keyboard.host_mac = os.contains("mac");
                let mut note = format!(
                    "Connected{}",
                    if os.is_empty() {
                        String::new()
                    } else {
                        format!(" ({os})")
                    }
                );
                if !perms.input {
                    note.push_str(": view only (no mouse and keyboard allowed)");
                }
                status(&note);
                if let Some(b) = el("w-cad") {
                    let _ = b.toggle_attribute_with_force("disabled", !perms.actions);
                }
                screens(st);
                panel_perms(perms);
                let _ = ui().canvas.focus();
            }
            Action::Frame {
                seq,
                width,
                height,
                tiles,
                ..
            } => {
                let start = {
                    let mut s = st.borrow_mut();
                    s.frames.push_back(Frame {
                        seq,
                        width,
                        height,
                        tiles,
                    });
                    !std::mem::replace(&mut s.drawing, true)
                };
                if start {
                    let st = st.clone();
                    spawn_local(async move { draw_frames(st).await });
                }
            }
            Action::Clipboard(t) => {
                show("w-clip", !t.is_empty());
                st.borrow_mut().remote_clip = t.clone();
                copy_text(t, false);
            }
            Action::Chat(t) => {
                chat_line(&t, false);
                if el("w-chat").is_some_and(|e| e.has_attribute("hidden")) {
                    if let Some(b) = el("w-chat-btn") {
                        let _ = b.class_list().add_1("badge-dot");
                    }
                }
            }
            Action::Files(m) => file_msg(st, m),
            Action::Perms(p) => {
                if let Some(b) = el("w-cad") {
                    let _ = b.toggle_attribute_with_force("disabled", !p.actions);
                }
                panel_perms(p);
            }
            Action::Closed(why) => {
                ended(st, &why);
                return;
            }
        }
    }
}

/// Draw queued frames in order; acknowledge each once it is on the canvas.
async fn draw_frames(st: Shared) {
    loop {
        let (f, epoch) = {
            let mut s = st.borrow_mut();
            match s.frames.pop_front() {
                Some(f) => (f, s.epoch),
                None => {
                    s.drawing = false;
                    return;
                }
            }
        };
        let u = ui();
        if u.canvas.width() != f.width || u.canvas.height() != f.height {
            u.canvas.set_width(f.width);
            u.canvas.set_height(f.height);
        }
        let win = web_sys::window().unwrap();
        // A tile that doesn't decode leaves its area stale until a whole
        // frame comes: draw the others, then ask for one.
        let mut failed = false;
        let mut pending = Vec::with_capacity(f.tiles.len());
        for t in &f.tiles {
            let arr = js_sys::Array::new();
            arr.push(&js_sys::Uint8Array::from(&t.jpeg[..]));
            let opts = web_sys::BlobPropertyBag::new();
            opts.set_type("image/jpeg");
            let p = Blob::new_with_u8_array_sequence_and_options(&arr, &opts)
                .and_then(|blob| win.create_image_bitmap_with_blob(&blob));
            match p {
                Ok(p) => pending.push((t.x, t.y, JsFuture::from(p))),
                Err(_) => failed = true,
            }
        }
        // All decode at once; draw them together, as one frame.
        let mut bitmaps = Vec::with_capacity(pending.len());
        for (x, y, p) in pending {
            match p.await.map(|b| b.dyn_into::<ImageBitmap>()) {
                Ok(Ok(b)) => bitmaps.push((x, y, b)),
                _ => failed = true,
            }
        }
        for (x, y, b) in bitmaps {
            let _ = u.ctx.draw_image_with_image_bitmap(&b, x as f64, y as f64);
            b.close();
        }
        if st.borrow().epoch != epoch {
            continue;
        }
        let acts = st
            .borrow_mut()
            .session
            .as_mut()
            .map(|s| s.frame_drawn(f.seq))
            .unwrap_or_default();
        run(&st, acts);
        let refresh = {
            let mut s = st.borrow_mut();
            s.refresh_due |= failed;
            let now = js_sys::Date::now();
            let due = s.refresh_due && now - s.last_refresh >= 1000.0;
            if due {
                s.refresh_due = false;
                s.last_refresh = now;
            }
            due
        };
        if refresh {
            send(&st, Msg::Refresh);
        }
    }
}

// --- screens, chat, files and the clipboard ----------------------------------------------

/// The screen picker, shown when the other computer has more than one.
fn screens(st: &Shared) {
    let Some(sel) = el("w-screens").and_then(|e| e.dyn_into::<HtmlSelectElement>().ok()) else {
        return;
    };
    sel.set_inner_html("");
    let (list, cur) = match st.borrow().session.as_ref() {
        Some(s) => (s.displays().to_vec(), s.display()),
        None => return,
    };
    for (n, d) in list.iter().enumerate() {
        let Ok(o) = ui().doc.create_element("option") else {
            continue;
        };
        let _ = o.set_attribute("value", &d.index.to_string());
        let name = if d.name.is_empty() {
            String::new()
        } else {
            format!(" {}", d.name)
        };
        o.set_text_content(Some(&format!(
            "Screen {}{name} ({}×{}){}",
            n + 1,
            d.width,
            d.height,
            if d.primary { ", main" } else { "" }
        )));
        if d.index == cur {
            let _ = o.set_attribute("selected", "");
        }
        let _ = sel.append_child(&o);
    }
    show("w-screens", list.len() > 1);
}

/// Chat and file buttons follow what the other computer allows.
fn panel_perms(p: Permissions) {
    show("w-chat-btn", p.chat());
    show("w-files-btn", p.file_transfer);
    if !p.chat() {
        show("w-chat", false);
    }
    if !p.file_transfer {
        show("w-files", false);
    }
}

fn panels(st: &Shared) {
    if let Some(sel) = el("w-screens").and_then(|e| e.dyn_into::<HtmlSelectElement>().ok()) {
        let st = st.clone();
        let s2 = sel.clone();
        on(&sel, "change", move |_: web_sys::Event| {
            if let Ok(i) = s2.value().parse::<u8>() {
                let acts = st
                    .borrow_mut()
                    .session
                    .as_mut()
                    .map(|s| s.select_display(i))
                    .unwrap_or_default();
                run(&st, acts);
            }
            ui().canvas.focus().ok();
        });
    }
    // Chat.
    if let Some(b) = el("w-chat-btn") {
        on(&b.clone(), "click", move |_: MouseEvent| {
            let open = el("w-chat").is_some_and(|e| e.has_attribute("hidden"));
            show("w-chat", open);
            let _ = b.class_list().remove_1("badge-dot");
            if open {
                if let Some(i) = input("w-chat-in") {
                    let _ = i.focus();
                }
            }
        });
    }
    if let Some(b) = el("w-chat-x") {
        on(&b, "click", move |_: MouseEvent| show("w-chat", false));
    }
    if let Some(f) = el("w-chat-form") {
        let st = st.clone();
        on(&f, "submit", move |e: web_sys::Event| {
            e.prevent_default();
            let Some(i) = input("w-chat-in") else { return };
            let t = i.value();
            if t.trim().is_empty() {
                return;
            }
            let acts = st
                .borrow_mut()
                .session
                .as_mut()
                .map(|s| s.input(Msg::Chat(t.clone())))
                .unwrap_or_default();
            if !acts.is_empty() {
                chat_line(&t, true);
                i.set_value("");
            }
            run(&st, acts);
        });
    }
    // Files.
    if let Some(b) = el("w-files-btn") {
        let st = st.clone();
        on(&b, "click", move |_: MouseEvent| {
            let open = el("w-files").is_some_and(|e| e.has_attribute("hidden"));
            show("w-files", open);
            if open {
                let path = st.borrow().files.path.clone();
                list(&st, path);
            }
        });
    }
    if let Some(b) = el("w-files-x") {
        on(&b, "click", move |_: MouseEvent| show("w-files", false));
    }
    if let Some(b) = el("w-files-up") {
        let st = st.clone();
        on(&b, "click", move |_: MouseEvent| {
            let up = st.borrow().files.path.as_deref().and_then(parent);
            list(&st, up);
        });
    }
    if let Some(ul) = el("w-files-list") {
        let st = st.clone();
        on(&ul, "click", move |e: MouseEvent| {
            let Some(b) = e
                .target()
                .and_then(|t| t.dyn_into::<Element>().ok())
                .and_then(|t| t.closest("button").ok().flatten())
            else {
                return;
            };
            let Some(path) = b.get_attribute("data-path") else {
                return;
            };
            match b.get_attribute("data-act").as_deref() {
                Some("open") => list(&st, Some(path)),
                Some("get") => download(&st, path, false),
                Some("getdir") => download(&st, path, true),
                _ => {}
            }
        });
    }
    if let Some(pick) = input("w-files-pick") {
        let st = st.clone();
        let p2 = pick.clone();
        on(&pick, "change", move |_: web_sys::Event| {
            let mut files = Vec::new();
            if let Some(l) = p2.files() {
                for i in 0..l.length() {
                    if let Some(f) = l.get(i) {
                        files.push(f);
                    }
                }
            }
            p2.set_value("");
            let (dir, epoch) = {
                let s = st.borrow();
                (s.files.path.clone(), s.epoch)
            };
            match dir {
                Some(dir) if !files.is_empty() => {
                    let st = st.clone();
                    spawn_local(async move { upload(st, files, dir, epoch).await });
                }
                Some(_) => {}
                None => files_note("Open a folder first, then upload into it."),
            }
        });
    }
    // The other computer's clipboard.
    if let Some(b) = el("w-clip") {
        let st = st.clone();
        on(&b, "click", move |_: MouseEvent| {
            let t = st.borrow().remote_clip.clone();
            copy_text(t, true);
        });
    }
}

fn chat_line(t: &str, me: bool) {
    let Some(log) = el("w-chat-log") else { return };
    let Ok(p) = ui().doc.create_element("p") else {
        return;
    };
    p.set_text_content(Some(&format!("{}: {t}", if me { "You" } else { "Them" })));
    if me {
        let _ = p.class_list().add_1("me");
    }
    let _ = log.append_child(&p);
    log.set_scroll_top(log.scroll_height());
}

/// Put text on this computer's clipboard. Browsers allow it only on a secure
/// page, and some only right after a click, so the button is the fallback.
fn copy_text(t: String, clicked: bool) {
    let Some(nav) = web_sys::window().map(|w| w.navigator()) else {
        return;
    };
    let clip = js_sys::Reflect::get(&nav, &"clipboard".into())
        .ok()
        .filter(|v| v.is_object());
    let f = clip
        .as_ref()
        .and_then(|c| js_sys::Reflect::get(c, &"writeText".into()).ok())
        .and_then(|f| f.dyn_into::<js_sys::Function>().ok());
    let (Some(clip), Some(f)) = (clip, f) else {
        if clicked {
            status("This browser only allows copying on an https page");
        }
        return;
    };
    let Ok(p) = f
        .call1(&clip, &JsValue::from_str(&t))
        .and_then(|p| p.dyn_into::<js_sys::Promise>())
    else {
        return;
    };
    spawn_local(async move {
        match JsFuture::from(p).await {
            Ok(_) => status("Copied the other computer's clipboard"),
            Err(_) if clicked => status("The browser didn't allow copying"),
            Err(_) => {
                status("The other computer copied text: press Copy their clipboard to copy it here")
            }
        }
    });
}

fn files_note(t: &str) {
    set_text("w-files-msg", t);
}

fn next_id(st: &Shared) -> u32 {
    let mut s = st.borrow_mut();
    s.next_id = s.next_id.wrapping_add(1).max(1);
    s.next_id
}

/// List a folder on the other computer, or its drives and home folder.
fn list(st: &Shared, path: Option<String>) {
    let req = next_id(st);
    st.borrow_mut().files.list_req = req;
    files_note("Loading…");
    send(
        st,
        match path {
            Some(path) => Msg::ListDir { req, path },
            None => Msg::Roots { req },
        },
    );
}

fn download(st: &Shared, path: String, folder: bool) {
    let xfer = next_id(st);
    let d = if folder {
        Download::folder(format!("{}.zip", crate::transfer::file_name(&path)))
    } else {
        Download::file()
    };
    st.borrow_mut().files.downloads.insert(xfer, d);
    files_note(&format!("Downloading {}…", base_name(&path)));
    send(st, Msg::Download { xfer, path });
}

async fn upload(st: Shared, files: Vec<web_sys::File>, dir: String, epoch: u32) {
    let xfer = next_id(&st);
    st.borrow_mut().files.uploads.start(xfer);
    let n = files.len();
    files_note(&format!(
        "Sending {n} file{}…",
        if n == 1 { "" } else { "s" }
    ));
    send(&st, Msg::Upload { xfer, dir });
    for f in files {
        let name: String = f
            .name()
            .chars()
            .map(|c| if c == '/' || c == '\\' { '_' } else { c })
            .collect();
        let size = f.size();
        if !upload_goes_on(&st, xfer, epoch) {
            return;
        }
        send(
            &st,
            Msg::FileStart {
                xfer,
                path: name.clone(),
                size: size as u64,
            },
        );
        let mut off = 0.0;
        while off < size {
            let end = (off + FILE_CHUNK as f64).min(size);
            let Ok(part) = f.slice_with_f64_and_f64(off, end) else {
                return fail_upload(&st, xfer, &name);
            };
            let Ok(buf) = JsFuture::from(part.array_buffer()).await else {
                return fail_upload(&st, xfer, &name);
            };
            if !upload_goes_on(&st, xfer, epoch) {
                return;
            }
            send(
                &st,
                Msg::FileChunk {
                    xfer,
                    data: js_sys::Uint8Array::new(&buf).to_vec(),
                },
            );
            off = end;
            while st
                .borrow()
                .relay
                .as_ref()
                .is_some_and(|ws| ws.buffered_amount() > UPLOAD_BUFFER)
            {
                sleep(50).await;
                if st.borrow().epoch != epoch {
                    return;
                }
            }
        }
        if !upload_goes_on(&st, xfer, epoch) {
            return;
        }
        send(&st, Msg::FileEnd { xfer });
    }
    if upload_goes_on(&st, xfer, epoch) {
        send(&st, Msg::TransferDone { xfer, error: None });
    }
}

/// Whether to send more of an upload. Once the other computer reported an
/// error or ended the transfer, nothing more is sent; a transfer it still
/// has open is ended, and its answer says why it stopped.
fn upload_goes_on(st: &Shared, xfer: u32, epoch: u32) -> bool {
    if st.borrow().epoch != epoch {
        return false;
    }
    let next = st.borrow().files.uploads.next(xfer);
    match next {
        Next::Send => true,
        Next::Stop { tell_host } => {
            if tell_host {
                send(
                    st,
                    Msg::TransferDone {
                        xfer,
                        error: Some("stopped".into()),
                    },
                );
            }
            false
        }
    }
}

fn fail_upload(st: &Shared, xfer: u32, name: &str) {
    send(st, Msg::FileCancel { xfer });
    st.borrow_mut().files.uploads.done(xfer);
    files_note(&format!("Couldn't read {name} on this computer"));
}

async fn sleep(ms: i32) {
    let p = js_sys::Promise::new(&mut |done, _| {
        if let Some(w) = web_sys::window() {
            let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(&done, ms);
        }
    });
    let _ = JsFuture::from(p).await;
}

/// Answers from the other computer for the file panel.
fn file_msg(st: &Shared, m: Msg) {
    match m {
        Msg::RootsList { req, roots } if req == st.borrow().files.list_req => {
            st.borrow_mut().files.path = None;
            let entries: Vec<(String, String, Option<u64>)> =
                roots.into_iter().map(|r| (r.clone(), r, None)).collect();
            show_list("Drives and home folder", &entries, true);
            if let Some(n) = st.borrow_mut().files.note.take() {
                files_note(&n);
            }
        }
        Msg::DirEntries {
            req,
            path,
            mut entries,
        } if req == st.borrow().files.list_req => {
            entries.sort_by(|a: &FileEntry, b: &FileEntry| {
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            let rows: Vec<(String, String, Option<u64>)> = entries
                .iter()
                .map(|e| {
                    (
                        e.name.clone(),
                        join(&path, &e.name),
                        (!e.is_dir).then_some(e.size),
                    )
                })
                .collect();
            show_list(&path, &rows, false);
            st.borrow_mut().files.path = Some(path);
            if let Some(n) = st.borrow_mut().files.note.take() {
                files_note(&n);
            }
        }
        Msg::FsError { req, msg } if req == st.borrow().files.list_req => files_note(&msg),
        Msg::FileStart { xfer, path, size } => {
            let big = {
                let mut s = st.borrow_mut();
                match s.files.downloads.get_mut(&xfer) {
                    Some(d) => d.start(&path, size).is_err(),
                    None => return,
                }
            };
            if big {
                too_big(st, xfer);
            }
        }
        Msg::FileChunk { xfer, data } => {
            let big = {
                let mut s = st.borrow_mut();
                match s.files.downloads.get_mut(&xfer) {
                    Some(d) => d.chunk(&data).is_err(),
                    None => return,
                }
            };
            if big {
                too_big(st, xfer);
            }
        }
        Msg::FileEnd { xfer } => {
            let done = st
                .borrow_mut()
                .files
                .downloads
                .get_mut(&xfer)
                .and_then(|d| d.end());
            if let Some((name, data)) = done {
                save(&name, data);
            }
        }
        Msg::FileError { xfer, msg } => {
            let ours = {
                let mut s = st.borrow_mut();
                s.files.downloads.contains_key(&xfer) || s.files.uploads.error(xfer)
            };
            if ours {
                files_note(&msg);
            }
        }
        Msg::TransferDone { xfer, error } => {
            let down = st.borrow_mut().files.downloads.remove(&xfer);
            let up = st.borrow_mut().files.uploads.done(xfer);
            if let Some(d) = down {
                match error {
                    Some(e) => files_note(&format!("The download stopped: {e}")),
                    None => {
                        let (files, skipped) = (d.files, d.skipped);
                        if let Some((name, data)) = d.finish() {
                            save(&name, data);
                        }
                        let mut note = format!(
                            "Downloaded {files} file{}",
                            if files == 1 { "" } else { "s" }
                        );
                        if skipped > 0 {
                            note.push_str(&format!(
                                "; left out {skipped} (a name that isn't safe to save, or the zip is full)"
                            ));
                        }
                        files_note(&note);
                    }
                }
            } else if up {
                match error {
                    Some(e) => files_note(&format!("The upload stopped: {e}")),
                    None => {
                        let path = st.borrow().files.path.clone();
                        list(st, path);
                        st.borrow_mut().files.note = Some("Sent".into());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Fill the file list: (name, path on the other computer, size for a file).
fn show_list(title: &str, rows: &[(String, String, Option<u64>)], roots: bool) {
    set_text("w-files-path", title);
    files_note(if rows.is_empty() {
        "This folder is empty"
    } else {
        ""
    });
    let Some(ul) = el("w-files-list") else { return };
    ul.set_inner_html("");
    let doc = ui().doc.clone();
    for (name, path, size) in rows {
        let (Ok(li), Ok(b)) = (doc.create_element("li"), doc.create_element("button")) else {
            continue;
        };
        let _ = b.set_attribute("type", "button");
        let _ = b.set_attribute("data-path", path);
        let _ = b.set_attribute("data-act", if size.is_some() { "get" } else { "open" });
        let _ = b.set_attribute("title", if size.is_some() { "Download" } else { "Open" });
        let folder_name = if name.ends_with(['/', '\\']) {
            name.clone()
        } else {
            format!("{name}/")
        };
        b.set_text_content(Some(&if size.is_some() {
            name.clone()
        } else {
            folder_name
        }));
        let _ = li.append_child(&b);
        if roots {
            let _ = ul.append_child(&li);
            continue;
        }
        let Ok(extra) = doc.create_element(if size.is_some() { "span" } else { "button" }) else {
            continue;
        };
        match size {
            Some(n) => {
                let _ = extra.set_attribute("class", "size");
                extra.set_text_content(Some(&pretty_size(*n)));
            }
            None => {
                let _ = extra.set_attribute("type", "button");
                let _ = extra.set_attribute("class", "size");
                let _ = extra.set_attribute("data-path", path);
                let _ = extra.set_attribute("data-act", "getdir");
                let _ = extra.set_attribute("title", "Download this folder as a zip");
                extra.set_text_content(Some("Download"));
            }
        }
        let _ = li.append_child(&extra);
        let _ = ul.append_child(&li);
    }
}

/// Too much to keep in a browser tab: stop the download.
fn too_big(st: &Shared, xfer: u32) {
    st.borrow_mut().files.downloads.remove(&xfer);
    send(st, Msg::FileCancel { xfer });
    files_note(&format!(
        "That's over {} MB, too much to download in a browser. Use the Tether app for it.",
        DOWNLOAD_MAX >> 20
    ));
}

/// Hand a downloaded file to the browser, its parts as they are.
fn save(name: &str, data: Parts) {
    let arr = js_sys::Array::new();
    for part in data.0 {
        arr.push(&part);
    }
    let Ok(blob) = Blob::new_with_u8_array_sequence(&arr) else {
        return;
    };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else {
        return;
    };
    if let Ok(a) = ui().doc.create_element("a").and_then(|a| {
        a.dyn_into::<web_sys::HtmlAnchorElement>()
            .map_err(Into::into)
    }) {
        a.set_href(&url);
        a.set_download(name);
        a.click();
    }
    // Let the download start before the memory goes.
    let revoke = Closure::once_into_js(move || {
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    if let Some(w) = web_sys::window() {
        let _ =
            w.set_timeout_with_callback_and_timeout_and_arguments_0(revoke.unchecked_ref(), 60_000);
    }
}

fn sep_of(p: &str) -> char {
    if p.contains('\\') && !p.contains('/') {
        '\\'
    } else {
        '/'
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with(['/', '\\']) {
        format!("{dir}{name}")
    } else {
        format!("{dir}{}{name}", sep_of(dir))
    }
}

/// The folder above `p`, or `None` at a drive or `/` (back to the drive list).
fn parent(p: &str) -> Option<String> {
    let t = p.trim_end_matches(['/', '\\']);
    let i = t.rfind(['/', '\\'])?;
    let head = &t[..i];
    if head.is_empty() {
        return (!t.is_empty()).then(|| "/".to_string());
    }
    if head.ends_with(':') {
        return Some(format!("{head}\\"));
    }
    Some(head.to_string())
}

fn base_name(p: &str) -> &str {
    p.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(p)
}

fn pretty_size(n: u64) -> String {
    let f = n as f64;
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.0} KB", f / 1024.0),
        1_048_576..=1_073_741_823 => format!("{:.1} MB", f / 1_048_576.0),
        _ => format!("{:.1} GB", f / 1_073_741_824.0),
    }
}
