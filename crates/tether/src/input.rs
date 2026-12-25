//! Input injection on the host. Runs on its own thread because the
//! platform input handles are not `Send` everywhere.

use crate::capture::{Control, Geometry};
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};
use std::sync::{mpsc, Arc};
use tether_proto::msg::{Key, MouseButton, Msg, RemoteAction};
use tracing::warn;

pub struct Injector {
    tx: mpsc::Sender<Cmd>,
}

enum Cmd {
    Input(Msg),
    /// Let go of every key and mouse button the other side holds down.
    ReleaseAll,
}

/// Keys and mouse buttons the other side holds down here, so they can be
/// let go of when its input stops (turned off, or the session ended) before
/// the "up" arrives.
#[derive(Default)]
pub(crate) struct Held {
    keys: Vec<Key>,
    buttons: Vec<MouseButton>,
}

impl Held {
    /// Follow a message about to be applied.
    pub(crate) fn note(&mut self, m: &Msg) {
        fn track<T: PartialEq + Copy>(v: &mut Vec<T>, x: T, down: bool) {
            if !down {
                v.retain(|h| *h != x);
            } else if !v.contains(&x) {
                v.push(x);
            }
        }
        match *m {
            Msg::Key { key, down } => track(&mut self.keys, key, down),
            Msg::MouseButton { button, down } => track(&mut self.buttons, button, down),
            _ => {}
        }
    }

    /// The messages that let go of everything held (forgotten after).
    pub(crate) fn releases(&mut self) -> Vec<Msg> {
        let buttons = std::mem::take(&mut self.buttons).into_iter().map(|button| Msg::MouseButton { button, down: false });
        let keys = std::mem::take(&mut self.keys).into_iter().rev().map(|key| Msg::Key { key, down: false });
        buttons.chain(keys).collect()
    }
}

impl Injector {
    #[cfg(not(target_os = "linux"))]
    pub fn spawn(ctl: Arc<Control>) -> Self {
        Self::spawn_enigo(ctl)
    }

    /// On Wayland the desktop portal moves the mouse and types, when it
    /// offered to; otherwise enigo does (X11, or wlroots' virtual input).
    #[cfg(target_os = "linux")]
    pub fn spawn(ctl: Arc<Control>, portal: Option<Arc<crate::wayland::Portal>>) -> Self {
        let Some(portal) = portal else { return Self::spawn_enigo(ctl) };
        let (tx, rx) = mpsc::channel::<Cmd>();
        std::thread::Builder::new()
            .name("tether-input".into())
            .spawn(move || {
                // Dropping it at the end lets go of anything still held.
                let mut input = crate::wayland::PortalInput::new(portal);
                while let Ok(c) = rx.recv() {
                    match c {
                        Cmd::Input(m) => input.apply(&ctl, m),
                        Cmd::ReleaseAll => input.release_all(),
                    }
                }
            })
            .expect("spawn input");
        Injector { tx }
    }

    fn spawn_enigo(ctl: Arc<Control>) -> Self {
        let (tx, rx) = mpsc::channel::<Cmd>();
        std::thread::Builder::new()
            .name("tether-input".into())
            .spawn(move || {
                let mut enigo = match Enigo::new(&Settings::default()) {
                    Ok(e) => e,
                    Err(e) => {
                        warn!("input injection unavailable: {e}");
                        return;
                    }
                };
                let mut held = Held::default();
                let mut desk = crate::desktop::Follow::default();
                let release = |enigo: &mut Enigo, held: &mut Held| {
                    for m in held.releases() {
                        let _ = apply(enigo, &ctl, m);
                    }
                };
                while let Ok(c) = rx.recv() {
                    desk.sync();
                    match c {
                        Cmd::Input(m) => {
                            held.note(&m);
                            if let Err(e) = apply(&mut enigo, &ctl, m) {
                                warn!("input: {e}");
                            }
                        }
                        Cmd::ReleaseAll => release(&mut enigo, &mut held),
                    }
                }
                // Release anything still held so the host isn't left with a
                // stuck key or a button down mid-drag.
                release(&mut enigo, &mut held);
            })
            .expect("spawn input");
        Injector { tx }
    }

    pub fn send(&self, m: Msg) {
        let _ = self.tx.send(Cmd::Input(m));
    }

    /// Let go of every key and button held from the other side (its input
    /// was just turned off, so their "up" won't come through).
    pub fn release_all(&self) {
        let _ = self.tx.send(Cmd::ReleaseAll);
    }
}

fn apply(e: &mut Enigo, ctl: &Control, m: Msg) -> Result<(), enigo::InputError> {
    match m {
        Msg::MouseMove { x, y } => {
            let g = *ctl.geometry.lock().unwrap();
            let (sx, sy) = scale(&g, x, y);
            e.move_mouse(g.x + sx, g.y + sy, Coordinate::Abs)?;
        }
        Msg::MouseButton { button, down } => {
            let b = match button {
                MouseButton::Left => Button::Left,
                MouseButton::Right => Button::Right,
                MouseButton::Middle => Button::Middle,
                MouseButton::Back => Button::Back,
                MouseButton::Forward => Button::Forward,
            };
            e.button(b, if down { Direction::Press } else { Direction::Release })?;
        }
        Msg::Scroll { dx, dy } => {
            if dy != 0 {
                e.scroll(dy, Axis::Vertical)?;
            }
            if dx != 0 {
                e.scroll(dx, Axis::Horizontal)?;
            }
        }
        Msg::Key { key, down } => {
            if let Some(k) = map_key(key) {
                e.key(k, if down { Direction::Press } else { Direction::Release })?;
            }
        }
        Msg::Text(s) => e.text(&s)?,
        Msg::Action(RemoteAction::CtrlAltDel) => {
            // Real Ctrl+Alt+Del needs a system service on Windows (later round);
            // send the combination so it at least works where it can.
            e.key(enigo::Key::Control, Direction::Press)?;
            e.key(enigo::Key::Alt, Direction::Press)?;
            e.key(enigo::Key::Delete, Direction::Click)?;
            e.key(enigo::Key::Alt, Direction::Release)?;
            e.key(enigo::Key::Control, Direction::Release)?;
        }
        _ => {}
    }
    Ok(())
}

/// Image pixels -> injector coordinates (handles HiDPI scaling).
fn scale(g: &Geometry, x: i32, y: i32) -> (i32, i32) {
    if g.img_w == 0 {
        // Nothing captured yet: pass the position through unchanged.
        return (x, y);
    }
    let x = x.clamp(0, g.img_w.max(1) as i32 - 1);
    let y = y.clamp(0, g.img_h.max(1) as i32 - 1);
    if g.img_w == 0 || g.img_w == g.mon_w {
        return (x, y);
    }
    (
        (x as i64 * g.mon_w as i64 / g.img_w as i64) as i32,
        (y as i64 * g.mon_h as i64 / g.img_h.max(1) as i64) as i32,
    )
}

fn map_key(k: Key) -> Option<enigo::Key> {
    use enigo::Key as E;
    Some(match k {
        Key::Char(c) => E::Unicode(c),
        Key::Enter => E::Return,
        Key::Escape => E::Escape,
        Key::Backspace => E::Backspace,
        Key::Tab => E::Tab,
        Key::Space => E::Space,
        Key::Delete => E::Delete,
        Key::Home => E::Home,
        Key::End => E::End,
        Key::PageUp => E::PageUp,
        Key::PageDown => E::PageDown,
        Key::Left => E::LeftArrow,
        Key::Right => E::RightArrow,
        Key::Up => E::UpArrow,
        Key::Down => E::DownArrow,
        Key::Shift => E::Shift,
        Key::Control => E::Control,
        Key::Alt => E::Alt,
        Key::Meta => E::Meta,
        Key::CapsLock => E::CapsLock,
        #[cfg(not(target_os = "macos"))]
        Key::Insert => E::Insert,
        #[cfg(not(target_os = "macos"))]
        Key::PrintScreen => E::PrintScr,
        Key::F(n) => match n {
            1 => E::F1,
            2 => E::F2,
            3 => E::F3,
            4 => E::F4,
            5 => E::F5,
            6 => E::F6,
            7 => E::F7,
            8 => E::F8,
            9 => E::F9,
            10 => E::F10,
            11 => E::F11,
            12 => E::F12,
            _ => return None,
        },
        #[allow(unreachable_patterns)]
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_keys_and_buttons_are_let_go() {
        let mut h = Held::default();
        for m in [
            Msg::Key { key: Key::Shift, down: true },
            Msg::MouseButton { button: MouseButton::Left, down: true },
            Msg::Key { key: Key::Char('a'), down: true },
            Msg::Key { key: Key::Char('a'), down: false },
            Msg::MouseButton { button: MouseButton::Right, down: true },
            Msg::MouseButton { button: MouseButton::Right, down: false },
            Msg::Key { key: Key::Control, down: true },
        ] {
            h.note(&m);
        }
        let r = h.releases();
        assert_eq!(
            format!("{r:?}"),
            format!(
                "{:?}",
                [
                    Msg::MouseButton { button: MouseButton::Left, down: false },
                    Msg::Key { key: Key::Control, down: false },
                    Msg::Key { key: Key::Shift, down: false },
                ]
            )
        );
        assert!(h.releases().is_empty(), "forgotten once let go");
    }
}
