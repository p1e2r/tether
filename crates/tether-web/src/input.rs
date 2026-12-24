//! What the other computer has held down: keys and mouse buttons pressed
//! from this page, so each gets its release, also when the browser doesn't
//! send one (focus lost, a drag let go outside the page, macOS dropping the
//! key-up of keys pressed with Cmd).

use crate::keys::{self, KeyEvent};
use tether_proto::msg::{Key, MouseButton};

struct Held {
    /// The physical key (`code`), or `key` when the browser gives no code.
    id: String,
    /// What was sent for it, so its release sends the same.
    key: Key,
    /// The key is this computer's Meta (Cmd) key.
    meta: bool,
    /// Pressed over there now (a modifier let go for an AltGr character
    /// is held here but not there).
    on_host: bool,
}

/// The keyboard, as the other computer sees it.
#[derive(Default)]
pub struct Keyboard {
    /// This computer is a Mac.
    pub mac: bool,
    /// The other computer is a Mac.
    pub host_mac: bool,
    held: Vec<Held>,
}

/// Key presses and releases to send, in order.
pub type Keys = Vec<(Key, bool)>;

impl Keyboard {
    pub fn new(mac: bool) -> Self {
        Keyboard {
            mac,
            ..Default::default()
        }
    }

    fn host_holds(&self, k: Key) -> bool {
        self.held.iter().any(|h| h.on_host && h.key == k)
    }

    /// Cmd on a Mac is Control on a PC, as in the app.
    fn platform(&self, k: Key) -> Key {
        if k == Key::Meta && self.mac && !self.host_mac {
            Key::Control
        } else {
            k
        }
    }

    /// The key went down.
    pub fn down(&mut self, ev: &KeyEvent) -> Keys {
        let id = id(ev);
        let Some(raw) = keys::map(ev, self.mac) else {
            return vec![];
        };
        let key = self.platform(raw);
        let mut out = vec![];
        if matches!(key, Key::Char(_)) && keys::composed(ev, self.mac) {
            for m in [Key::Control, Key::Alt] {
                if self.host_holds(m) {
                    out.push((m, false));
                    for h in self.held.iter_mut().filter(|h| h.key == m) {
                        h.on_host = false;
                    }
                }
            }
        }
        if let Some(h) = self.held.iter().find(|h| h.id == id) {
            // Auto-repeat: press the same key again (not modifiers).
            if !keys::is_modifier(h.key) {
                out.push((h.key, true));
            }
            return out;
        }
        let already = keys::is_modifier(key) && self.host_holds(key);
        self.held.push(Held {
            id,
            key,
            meta: raw == Key::Meta,
            on_host: true,
        });
        if !already {
            out.push((key, true));
        }
        out
    }

    /// The key went up.
    pub fn up(&mut self, ev: &KeyEvent) -> Keys {
        let id = id(ev);
        let Some(i) = self.held.iter().position(|h| h.id == id) else {
            return vec![];
        };
        let h = self.held.remove(i);
        let mut out = vec![];
        if h.meta {
            // macOS sends no key-up for keys pressed while Cmd is down.
            let mut rest = vec![];
            for k in std::mem::take(&mut self.held) {
                if keys::is_modifier(k.key) {
                    rest.push(k);
                } else if k.on_host && !out.contains(&(k.key, false)) {
                    out.push((k.key, false));
                }
            }
            self.held = rest;
        }
        if h.on_host && !self.host_holds(h.key) {
            out.push((h.key, false));
        }
        out
    }

    /// Let go of everything (the page lost focus).
    pub fn release_all(&mut self) -> Keys {
        let mut held = std::mem::take(&mut self.held);
        // Keys first, then the modifiers they were pressed with.
        held.sort_by_key(|h| keys::is_modifier(h.key));
        let mut out: Keys = vec![];
        for h in held {
            if h.on_host && !out.contains(&(h.key, false)) {
                out.push((h.key, false));
            }
        }
        out
    }

    /// The paste shortcut of the other computer (Cmd+V on a Mac, Ctrl+V
    /// elsewhere), leaving the modifiers as the user holds them.
    pub fn paste_keys(&self) -> Keys {
        let m = if self.host_mac {
            Key::Meta
        } else {
            Key::Control
        };
        let mut out = vec![];
        let mut restore = vec![];
        for x in [Key::Control, Key::Meta] {
            if x != m && self.host_holds(x) {
                out.push((x, false));
                restore.push((x, true));
            }
        }
        let had = self.host_holds(m);
        if !had {
            out.push((m, true));
        }
        out.push((Key::Char('v'), true));
        out.push((Key::Char('v'), false));
        if !had {
            out.push((m, false));
        }
        out.extend(restore);
        out
    }

    /// This key event is the browser's paste shortcut (Cmd+V on a Mac,
    /// Ctrl+V elsewhere), by the letter the layout gives.
    pub fn is_paste(&self, ev: &KeyEvent) -> bool {
        let held = if self.mac { ev.meta } else { ev.ctrl };
        held && !ev.alt && !ev.alt_graph && keys::map(ev, self.mac) == Some(Key::Char('v'))
    }
}

fn id(ev: &KeyEvent) -> String {
    if ev.code.is_empty() {
        ev.key.to_string()
    } else {
        ev.code.to_string()
    }
}

/// Mouse buttons held over there.
#[derive(Default)]
pub struct Buttons(Vec<MouseButton>);

impl Buttons {
    /// Pressed here: true if it is to be pressed there.
    pub fn down(&mut self, b: MouseButton) -> bool {
        if self.0.contains(&b) {
            return false;
        }
        self.0.push(b);
        true
    }

    /// Let go anywhere: true if it was held there.
    pub fn up(&mut self, b: MouseButton) -> bool {
        let n = self.0.len();
        self.0.retain(|x| *x != b);
        self.0.len() != n
    }

    pub fn any(&self) -> bool {
        !self.0.is_empty()
    }

    /// Let go of all (the page lost focus or was hidden).
    pub fn release_all(&mut self) -> Vec<MouseButton> {
        std::mem::take(&mut self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev<'a>(code: &'a str, key: &'a str) -> KeyEvent<'a> {
        KeyEvent {
            code,
            key,
            ..Default::default()
        }
    }

    /// Ctrl or Meta held, as the browser reports it on the next key.
    fn with(mut e: KeyEvent, ctrl: bool, meta: bool) -> KeyEvent {
        e.ctrl = ctrl;
        e.meta = meta;
        e
    }

    #[test]
    fn press_and_release() {
        let mut k = Keyboard::new(false);
        assert_eq!(k.down(&ev("KeyQ", "a")), vec![(Key::Char('a'), true)]);
        // Shift changes `key` before the release: the release still matches.
        assert_eq!(k.down(&ev("ShiftLeft", "Shift")), vec![(Key::Shift, true)]);
        assert_eq!(k.up(&ev("KeyQ", "A")), vec![(Key::Char('a'), false)]);
        assert_eq!(k.up(&ev("ShiftLeft", "Shift")), vec![(Key::Shift, false)]);
        // A release of a key never pressed here sends nothing.
        assert_eq!(k.up(&ev("KeyB", "b")), vec![]);
    }

    /// Losing focus releases every key, also ones mapped by `key` alone
    /// (the old release looked them up by `code` again and found nothing).
    #[test]
    fn blur_releases_every_held_key() {
        let mut k = Keyboard::new(false);
        k.down(&ev("ControlLeft", "Control"));
        k.down(&with(ev("IntlRo", "ろ"), true, false));
        k.down(&ev("", "é"));
        k.down(&ev("Numpad4", "ArrowLeft"));
        assert_eq!(
            k.release_all(),
            vec![
                (Key::Char('ろ'), false),
                (Key::Char('é'), false),
                (Key::Left, false),
                (Key::Control, false),
            ]
        );
        assert_eq!(k.release_all(), vec![]);
    }

    /// macOS sends no key-up for C after Cmd+C: Cmd's release lets go of it.
    #[test]
    fn meta_release_lets_go_of_keys_pressed_with_it() {
        let mut k = Keyboard::new(true);
        k.host_mac = true;
        assert_eq!(k.down(&ev("MetaLeft", "Meta")), vec![(Key::Meta, true)]);
        assert_eq!(
            k.down(&with(ev("KeyC", "c"), false, true)),
            vec![(Key::Char('c'), true)]
        );
        k.down(&ev("ShiftLeft", "Shift"));
        assert_eq!(
            k.up(&ev("MetaLeft", "Meta")),
            vec![(Key::Char('c'), false), (Key::Meta, false)]
        );
        // Shift is still held here, so it stays held there.
        assert_eq!(k.release_all(), vec![(Key::Shift, false)]);
    }

    /// Cmd is Control on a PC, as in the app.
    #[test]
    fn mac_command_is_control_on_a_pc() {
        let mut k = Keyboard::new(true);
        assert_eq!(k.down(&ev("MetaLeft", "Meta")), vec![(Key::Control, true)]);
        assert_eq!(k.up(&ev("MetaLeft", "Meta")), vec![(Key::Control, false)]);
        k.host_mac = true;
        assert_eq!(k.down(&ev("MetaLeft", "Meta")), vec![(Key::Meta, true)]);
    }

    /// Two keys for one modifier: it stays down until both are up.
    #[test]
    fn both_shift_keys() {
        let mut k = Keyboard::new(false);
        assert_eq!(k.down(&ev("ShiftLeft", "Shift")), vec![(Key::Shift, true)]);
        assert_eq!(k.down(&ev("ShiftRight", "Shift")), vec![]);
        assert_eq!(k.up(&ev("ShiftLeft", "Shift")), vec![]);
        assert_eq!(k.up(&ev("ShiftRight", "Shift")), vec![(Key::Shift, false)]);
    }

    /// AltGr on Windows comes with a Control press: the character goes
    /// without Control held over there.
    #[test]
    fn altgr_character_without_ctrl_alt() {
        let mut k = Keyboard::new(false);
        assert_eq!(
            k.down(&ev("ControlLeft", "Control")),
            vec![(Key::Control, true)]
        );
        assert_eq!(k.down(&ev("AltRight", "AltGraph")), vec![]);
        let at = KeyEvent {
            ctrl: true,
            alt: true,
            alt_graph: true,
            ..ev("KeyQ", "@")
        };
        assert_eq!(
            k.down(&at),
            vec![(Key::Control, false), (Key::Char('@'), true)]
        );
        assert_eq!(k.up(&at), vec![(Key::Char('@'), false)]);
        assert_eq!(k.up(&ev("AltRight", "AltGraph")), vec![]);
        assert_eq!(k.up(&ev("ControlLeft", "Control")), vec![]);
    }

    /// The paste shortcut leaves the modifiers as the user holds them.
    #[test]
    fn paste_restores_held_modifiers() {
        // Ctrl+V from a PC to a PC: Ctrl is already held.
        let mut k = Keyboard::new(false);
        k.down(&ev("ControlLeft", "Control"));
        assert_eq!(
            k.paste_keys(),
            vec![(Key::Char('v'), true), (Key::Char('v'), false)]
        );
        // From a PC to a Mac: Cmd+V there, then Ctrl held again.
        k.host_mac = true;
        assert_eq!(
            k.paste_keys(),
            vec![
                (Key::Control, false),
                (Key::Meta, true),
                (Key::Char('v'), true),
                (Key::Char('v'), false),
                (Key::Meta, false),
                (Key::Control, true),
            ]
        );
        // From a Mac to a PC: Cmd is Control there, already held.
        let mut k = Keyboard::new(true);
        k.down(&ev("MetaLeft", "Meta"));
        assert_eq!(
            k.paste_keys(),
            vec![(Key::Char('v'), true), (Key::Char('v'), false)]
        );
        // Nothing held (a paste from the browser's menu).
        let k = Keyboard::new(false);
        assert_eq!(
            k.paste_keys(),
            vec![
                (Key::Control, true),
                (Key::Char('v'), true),
                (Key::Char('v'), false),
                (Key::Control, false),
            ]
        );
    }

    /// Paste is detected by the layout's letter (Dvorak's V is on `Period`).
    #[test]
    fn paste_by_logical_key() {
        let pc = Keyboard::new(false);
        assert!(pc.is_paste(&with(ev("Period", "v"), true, false)));
        assert!(!pc.is_paste(&with(ev("KeyV", "k"), true, false)));
        assert!(pc.is_paste(&with(ev("KeyV", "м"), true, false)));
        assert!(!pc.is_paste(&ev("KeyV", "v")));
        let mac = Keyboard::new(true);
        assert!(mac.is_paste(&with(ev("KeyV", "v"), false, true)));
        // Ctrl+V doesn't paste in a Mac browser: it goes over as keys.
        assert!(!mac.is_paste(&with(ev("KeyV", "v"), true, false)));
    }

    /// A button let go outside the page is still released there.
    #[test]
    fn buttons() {
        let mut b = Buttons::default();
        assert!(b.down(MouseButton::Left));
        assert!(!b.down(MouseButton::Left));
        assert!(b.any());
        assert!(b.up(MouseButton::Left));
        assert!(!b.up(MouseButton::Left));
        assert!(b.down(MouseButton::Right));
        assert!(b.down(MouseButton::Left));
        assert_eq!(b.release_all(), vec![MouseButton::Right, MouseButton::Left]);
        assert!(!b.any());
    }
}
