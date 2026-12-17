//! Browser keys to Tether keys, by physical key (`KeyboardEvent.code`), the
//! way the app sends them: letters and digits lowercase, Shift separately.

use tether_proto::msg::Key;

/// `code` is `KeyboardEvent.code` ("KeyA", "Digit1", "ArrowLeft", ...);
/// `key` is `KeyboardEvent.key`, used for layouts the codes don't cover.
pub fn map(code: &str, key: &str) -> Option<Key> {
    if let Some(c) = code.strip_prefix("Key") {
        let mut ch = c.chars();
        if let (Some(c), None) = (ch.next(), ch.next()) {
            return Some(Key::Char(c.to_ascii_lowercase()));
        }
    }
    if let Some(d) = code.strip_prefix("Digit") {
        let mut ch = d.chars();
        if let (Some(c), None) = (ch.next(), ch.next()) {
            return Some(Key::Char(c));
        }
    }
    if let Some(d) = code.strip_prefix("Numpad") {
        let mut ch = d.chars();
        if let (Some(c), None) = (ch.next(), ch.next()) {
            if c.is_ascii_digit() {
                return Some(Key::Char(c));
            }
        }
    }
    if let Some(n) = code.strip_prefix('F').and_then(|n| n.parse::<u8>().ok()) {
        if (1..=24).contains(&n) {
            return Some(Key::F(n));
        }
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
        "Minus" | "NumpadSubtract" => Key::Char('-'),
        "Equal" => Key::Char('='),
        "BracketLeft" => Key::Char('['),
        "BracketRight" => Key::Char(']'),
        "Backslash" | "IntlBackslash" => Key::Char('\\'),
        "Semicolon" => Key::Char(';'),
        "Quote" => Key::Char('\''),
        "Backquote" => Key::Char('`'),
        "Comma" => Key::Char(','),
        "Period" | "NumpadDecimal" => Key::Char('.'),
        "Slash" | "NumpadDivide" => Key::Char('/'),
        "NumpadMultiply" => Key::Char('*'),
        "NumpadAdd" => Key::Char('+'),
        _ => {
            // Another layout's key: its character, if it is one.
            let mut ch = key.chars();
            match (ch.next(), ch.next()) {
                (Some(c), None) if !c.is_control() => Key::Char(c.to_lowercase().next().unwrap_or(c)),
                _ => return None,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys() {
        assert_eq!(map("KeyA", "A"), Some(Key::Char('a')));
        assert_eq!(map("Digit7", "&"), Some(Key::Char('7')));
        assert_eq!(map("F11", "F11"), Some(Key::F(11)));
        assert_eq!(map("ShiftRight", "Shift"), Some(Key::Shift));
        assert_eq!(map("ArrowUp", "ArrowUp"), Some(Key::Up));
        assert_eq!(map("Slash", "/"), Some(Key::Char('/')));
        assert_eq!(map("", "é"), Some(Key::Char('é')));
        assert_eq!(map("Unidentified", "Dead"), None);
        assert_eq!(map("F99", "F99"), None);
    }
}
