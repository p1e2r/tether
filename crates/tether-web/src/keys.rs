//! Browser keys to Tether keys, the way the app sends them: a key that types
//! a character sends that character (`KeyboardEvent.key`, so the user's own
//! layout counts), letters lowercase with Shift separately; other keys
//! (arrows, F-keys, Enter, modifiers) by name.

use tether_proto::msg::Key;

/// What the page knows about one key event.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyEvent<'a> {
    /// `KeyboardEvent.code`: the physical key ("KeyA", "Numpad4", ...).
    pub code: &'a str,
    /// `KeyboardEvent.key`: what the key means in the current layout
    /// ("a", "&", "ArrowLeft", "Dead", ...).
    pub key: &'a str,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
    /// AltGr is held (`getModifierState("AltGraph")`).
    pub alt_graph: bool,
}

/// The Tether key for an event, if it has one. `mac`: this computer is a Mac.
pub fn map(ev: &KeyEvent, mac: bool) -> Option<Key> {
    if let Some(k) = named(ev.key) {
        return k;
    }
    let mut ch = ev.key.chars();
    match (ch.next(), ch.next()) {
        (Some(c), None) if !c.is_control() => {
            // A shortcut (Ctrl, Cmd) on a layout whose letters aren't Latin:
            // the letter that key has on a US keyboard, as shortcuts expect.
            let chord = (ev.ctrl || ev.meta) && !ev.alt_graph && !composed(ev, mac);
            if chord && !c.is_ascii() {
                if let Some(u) = us_char(ev.code) {
                    return Some(Key::Char(u));
                }
            }
            Some(Key::Char(c.to_lowercase().next().unwrap_or(c)))
        }
        // "Dead", "Process", "Unidentified": nothing to type yet. A key the
        // browser couldn't name still counts if its position names it.
        _ if ev.key.is_empty() || ev.key == "Unidentified" => named_code(ev.code),
        _ => None,
    }
}

/// The character was made with AltGr (or Option on a Mac): it already is
/// what the user wants typed, without Ctrl or Alt over there.
pub fn composed(ev: &KeyEvent, mac: bool) -> bool {
    ev.alt_graph || (mac && ev.alt && !ev.ctrl && !ev.meta)
}

/// Shift, Control, Alt and Meta.
pub fn is_modifier(k: Key) -> bool {
    matches!(k, Key::Shift | Key::Control | Key::Alt | Key::Meta)
}

/// Keys that don't type a character, by `KeyboardEvent.key`. `Some(None)`:
/// a key that is deliberately not sent (AltGr itself).
fn named(key: &str) -> Option<Option<Key>> {
    if let Some(n) = key.strip_prefix('F').and_then(|n| n.parse::<u8>().ok()) {
        return Some((1..=24).contains(&n).then_some(Key::F(n)));
    }
    Some(Some(match key {
        "Enter" => Key::Enter,
        "Escape" | "Esc" => Key::Escape,
        "Backspace" => Key::Backspace,
        "Tab" => Key::Tab,
        " " | "Spacebar" => Key::Space,
        "Delete" | "Del" => Key::Delete,
        "Insert" => Key::Insert,
        "Home" => Key::Home,
        "End" => Key::End,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "ArrowLeft" | "Left" => Key::Left,
        "ArrowRight" | "Right" => Key::Right,
        "ArrowUp" | "Up" => Key::Up,
        "ArrowDown" | "Down" => Key::Down,
        "Shift" => Key::Shift,
        "Control" => Key::Control,
        "Alt" => Key::Alt,
        "Meta" | "OS" | "Super" | "Hyper" => Key::Meta,
        "CapsLock" => Key::CapsLock,
        "PrintScreen" => Key::PrintScreen,
        // Typing with it is handled by `composed`; pressing it over there
        // would turn the next character into a Ctrl+Alt shortcut.
        "AltGraph" => return Some(None),
        _ => return None,
    }))
}

/// Keys that don't type a character, by `KeyboardEvent.code`.
fn named_code(code: &str) -> Option<Key> {
    if let Some(n) = code.strip_prefix('F').and_then(|n| n.parse::<u8>().ok()) {
        return (1..=24).contains(&n).then_some(Key::F(n));
    }
    Some(match code {
        "Enter" | "NumpadEnter" => Key::Enter,
        "Escape" => Key::Escape,
        "Backspace" => Key::Backspace,
        "Tab" => Key::Tab,
        "Space" => Key::Space,
        "Delete" => Key::Delete,
        "Insert" => Key::Insert,
        "Home" => Key::Home,
        "End" => Key::End,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "ArrowLeft" => Key::Left,
        "ArrowRight" => Key::Right,
        "ArrowUp" => Key::Up,
        "ArrowDown" => Key::Down,
        "ShiftLeft" | "ShiftRight" => Key::Shift,
        "ControlLeft" | "ControlRight" => Key::Control,
        "AltLeft" | "AltRight" => Key::Alt,
        "MetaLeft" | "MetaRight" | "OSLeft" | "OSRight" => Key::Meta,
        "CapsLock" => Key::CapsLock,
        "PrintScreen" => Key::PrintScreen,
        _ => return None,
    })
}

/// The character a key position types on a US keyboard, unshifted.
pub fn us_char(code: &str) -> Option<char> {
    let one = |s: &str| {
        let mut ch = s.chars();
        match (ch.next(), ch.next()) {
            (Some(c), None) => Some(c),
            _ => None,
        }
    };
    if let Some(c) = code.strip_prefix("Key").and_then(one) {
        return c.is_ascii_alphabetic().then(|| c.to_ascii_lowercase());
    }
    if let Some(c) = code.strip_prefix("Digit").and_then(one) {
        return c.is_ascii_digit().then_some(c);
    }
    Some(match code {
        "Minus" => '-',
        "Equal" => '=',
        "BracketLeft" => '[',
        "BracketRight" => ']',
        "Backslash" | "IntlBackslash" => '\\',
        "Semicolon" => ';',
        "Quote" => '\'',
        "Backquote" => '`',
        "Comma" => ',',
        "Period" => '.',
        "Slash" => '/',
        _ => return None,
    })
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

    fn ctrl<'a>(code: &'a str, key: &'a str) -> KeyEvent<'a> {
        KeyEvent {
            ctrl: true,
            ..ev(code, key)
        }
    }

    #[test]
    fn keys() {
        assert_eq!(map(&ev("KeyA", "A"), false), Some(Key::Char('a')));
        assert_eq!(map(&ev("F11", "F11"), false), Some(Key::F(11)));
        assert_eq!(map(&ev("ShiftRight", "Shift"), false), Some(Key::Shift));
        assert_eq!(map(&ev("ArrowUp", "ArrowUp"), false), Some(Key::Up));
        assert_eq!(map(&ev("Slash", "/"), false), Some(Key::Char('/')));
        assert_eq!(map(&ev("Space", " "), false), Some(Key::Space));
        assert_eq!(map(&ev("", "é"), false), Some(Key::Char('é')));
        assert_eq!(map(&ev("Unidentified", "Dead"), false), None);
        assert_eq!(map(&ev("F99", "F99"), false), None);
        assert_eq!(map(&ev("KeyE", "Dead"), false), None);
        assert_eq!(
            map(&ev("ArrowLeft", "Unidentified"), false),
            Some(Key::Left)
        );
    }

    /// The user's layout decides the character, not the key's US position.
    #[test]
    fn layouts_type_their_own_characters() {
        // AZERTY: the A key is where Q is on US, the digit row types symbols.
        assert_eq!(map(&ev("KeyQ", "a"), false), Some(Key::Char('a')));
        assert_eq!(map(&ev("Digit1", "&"), false), Some(Key::Char('&')));
        assert_eq!(map(&ev("Digit7", "è"), false), Some(Key::Char('è')));
        // QWERTZ: Y and Z swapped, ß on the minus key.
        assert_eq!(map(&ev("KeyY", "z"), false), Some(Key::Char('z')));
        assert_eq!(map(&ev("Minus", "ß"), false), Some(Key::Char('ß')));
        // Cyrillic.
        assert_eq!(map(&ev("KeyF", "а"), false), Some(Key::Char('а')));
        // Shift gives the shifted character; letters stay lowercase (Shift is
        // held over there too).
        assert_eq!(map(&ev("Digit1", "!"), false), Some(Key::Char('!')));
        assert_eq!(map(&ev("KeyQ", "A"), false), Some(Key::Char('a')));
    }

    /// AltGr characters go as the character, not Ctrl+Alt and a US letter.
    #[test]
    fn altgr_types_the_character() {
        let e = KeyEvent {
            ctrl: true,
            alt: true,
            alt_graph: true,
            ..ev("KeyQ", "@")
        };
        assert_eq!(map(&e, false), Some(Key::Char('@')));
        assert!(composed(&e, false));
        assert_eq!(map(&ev("AltRight", "AltGraph"), false), None);
        // Option on a Mac makes characters too; Alt elsewhere is a shortcut.
        let opt = KeyEvent {
            alt: true,
            ..ev("KeyF", "ƒ")
        };
        assert!(composed(&opt, true));
        assert!(!composed(&opt, false));
        assert_eq!(map(&opt, true), Some(Key::Char('ƒ')));
    }

    /// Shortcuts send the letter the layout gives, or the US letter where
    /// the layout's isn't Latin.
    #[test]
    fn shortcuts() {
        // Dvorak: Ctrl + the key labelled V on US is Ctrl+K.
        assert_eq!(map(&ctrl("KeyV", "k"), false), Some(Key::Char('k')));
        assert_eq!(map(&ctrl("Period", "v"), false), Some(Key::Char('v')));
        // Russian: Ctrl+С is Ctrl+C.
        assert_eq!(map(&ctrl("KeyC", "с"), false), Some(Key::Char('c')));
        assert_eq!(map(&ctrl("KeyC", "C"), false), Some(Key::Char('c')));
        // Cmd+Option+F on a Mac: the browser reports ƒ.
        let e = KeyEvent {
            meta: true,
            alt: true,
            ..ev("KeyF", "ƒ")
        };
        assert_eq!(map(&e, true), Some(Key::Char('f')));
    }

    /// With NumLock off the keypad is navigation, as `key` says.
    #[test]
    fn numpad_without_numlock_navigates() {
        assert_eq!(map(&ev("Numpad4", "ArrowLeft"), false), Some(Key::Left));
        assert_eq!(map(&ev("Numpad7", "Home"), false), Some(Key::Home));
        assert_eq!(map(&ev("Numpad3", "PageDown"), false), Some(Key::PageDown));
        assert_eq!(
            map(&ev("NumpadDecimal", "Delete"), false),
            Some(Key::Delete)
        );
        assert_eq!(map(&ev("Numpad0", "Insert"), false), Some(Key::Insert));
        assert_eq!(map(&ev("Numpad5", "Clear"), false), None);
        // NumLock on: digits.
        assert_eq!(map(&ev("Numpad4", "4"), false), Some(Key::Char('4')));
        assert_eq!(map(&ev("NumpadAdd", "+"), false), Some(Key::Char('+')));
        assert_eq!(map(&ev("NumpadEnter", "Enter"), false), Some(Key::Enter));
    }
}
