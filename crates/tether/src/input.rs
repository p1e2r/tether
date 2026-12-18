//! Input injection on the host. Runs on its own thread because the
//! platform input handles are not `Send` everywhere.

use crate::capture::{Control, Geometry};
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};
use std::sync::{mpsc, Arc};
use tether_proto::msg::{Key, MouseButton, Msg, RemoteAction};
use tracing::warn;

pub struct Injector {
    tx: mpsc::Sender<Msg>,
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
        let (tx, rx) = mpsc::channel::<Msg>();
        std::thread::Builder::new()
            .name("tether-input".into())
            .spawn(move || {
                let mut input = crate::wayland::PortalInput::new(portal);
                while let Ok(m) = rx.recv() {
                    input.apply(&ctl, m);
                }
            })
            .expect("spawn input");
        Injector { tx }
    }

    fn spawn_enigo(ctl: Arc<Control>) -> Self {
        let (tx, rx) = mpsc::channel::<Msg>();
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
                let mut held: Vec<Key> = Vec::new();
                let mut desk = crate::desktop::Follow::default();
                while let Ok(m) = rx.recv() {
                    desk.sync();
                    if let Err(e) = apply(&mut enigo, &ctl, &mut held, m) {
                        warn!("input: {e}");
                    }
                }
                // Release anything still held so the host isn't left with a stuck key.
                for k in held {
                    if let Some(k) = map_key(k) {
                        let _ = enigo.key(k, Direction::Release);
                    }
                }
            })
            .expect("spawn input");
        Injector { tx }
    }

    pub fn send(&self, m: Msg) {
        let _ = self.tx.send(m);
    }
}

fn apply(e: &mut Enigo, ctl: &Control, held: &mut Vec<Key>, m: Msg) -> Result<(), enigo::InputError> {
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
                if down {
                    if !held.contains(&key) {
                        held.push(key);
                    }
                } else {
                    held.retain(|h| *h != key);
                }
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
