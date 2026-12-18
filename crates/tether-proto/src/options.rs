//! RustDesk's client option keys (its "advanced settings"): the `hide-*`,
//! `disable-*` and `preset-*` keys and the ones for ordinary settings, by
//! RustDesk's names. A custom client sets them as overrides (the user can't
//! change them) or defaults (until the user chooses), and a strategy sets
//! them for its devices. The app takes them in RustDesk's order: override,
//! then strategy, then the user's own choice, then default.
//!
//! Values are strings; flags are `Y` or `N`. `preset-*` keys are for the
//! server: it files a device that enrolls with the custom client under the
//! user, strategy, group and address book they name.

use std::collections::BTreeMap;

pub type Options = BTreeMap<String, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// `Y` or `N`.
    Flag,
    /// Any one-line text.
    Text,
    /// A whole number from 0 to 65535.
    Number,
    /// One of these words.
    Choice(&'static [&'static str]),
}

#[derive(Debug)]
pub struct Key {
    pub name: &'static str,
    pub kind: Kind,
    /// Used by the server when a device enrolls, not by the app.
    pub preset: bool,
    pub help: &'static str,
}

const fn k(name: &'static str, kind: Kind, help: &'static str) -> Key {
    Key { name, kind, preset: false, help }
}

const fn p(name: &'static str, help: &'static str) -> Key {
    Key { name, kind: Kind::Text, preset: true, help }
}

use Kind::*;

/// Every key tether knows, in the order the console lists them.
pub const KEYS: &[Key] = &[
    // Settings with a user choice.
    k("verification-method", Choice(&["use-temporary-password", "use-permanent-password", "use-both-passwords"]), "Which password lets people in"),
    k("temporary-password-length", Choice(&["6", "8", "10"]), "Length of the one-time password"),
    k("approve-mode", Choice(&["password", "click", "password-click"]), "Accept sessions with a password, a click or either"),
    k("access-mode", Choice(&["full", "view", "custom"]), "What people who connect may do: full access, screen share or the ticked permissions"),
    k("enable-keyboard", Flag, "Permission: mouse and keyboard"),
    k("enable-clipboard", Flag, "Permission: clipboard"),
    k("enable-file-transfer", Flag, "Permission: file transfer"),
    k("enable-camera", Flag, "Permission: camera"),
    k("enable-terminal", Flag, "Permission: terminal"),
    k("enable-audio", Flag, "Permission: audio"),
    k("enable-tunnel", Flag, "Permission: TCP tunneling"),
    k("enable-remote-restart", Flag, "Permission: restart and other actions"),
    k("enable-record-session", Flag, "Permission: recording"),
    k("enable-block-input", Flag, "Permission: block the user's input"),
    k("allow-remote-config-modification", Flag, "Permission: change this computer's settings"),
    k("enable-remote-printer", Flag, "Permission: remote printer"),
    k("enable-privacy-mode", Flag, "Permission: privacy mode"),
    k("enable-lan-discovery", Flag, "Find computers on the local network"),
    k("direct-server", Flag, "Direct IP access"),
    k("direct-access-port", Number, "Port for direct IP access"),
    k("whitelist", Text, "Addresses allowed to connect, separated by commas"),
    k("enable-udp-punch", Flag, "Try direct connections through NAT"),
    k("proxy-url", Text, "Proxy, like socks5://host:1080 or http://host:8080"),
    k("proxy-username", Text, "Proxy user name"),
    k("proxy-password", Text, "Proxy password"),
    k("default-connect-password", Text, "Password tried first when connecting out"),
    k("allow-auto-disconnect", Flag, "End idle incoming sessions"),
    k("auto-disconnect-timeout", Number, "Minutes before an idle session ends"),
    k("allow-only-conn-window-open", Flag, "Let people in only while the window is open"),
    k("allow-linux-headless", Flag, "Linux: with no desktop running, people who connect sign in and get a virtual desktop"),
    k("theme", Choice(&["light", "dark", "system"]), "Theme"),
    k("lang", Text, "Language code, like de or pt_br"),
    k("enable-check-update", Flag, "Check for updates on startup"),
    k("allow-auto-update", Flag, "Install updates automatically (Windows)"),
    k("image-quality", Choice(&["best", "balanced", "low"]), "Image quality of new sessions"),
    k("codec-preference", Choice(&["auto", "h264"]), "Video codec of new sessions"),
    k("enable-open-new-connections-in-tabs", Flag, "Open new sessions in tabs, not windows"),
    // Parts of the app to hide or lock.
    k("disable-settings", Flag, "No Settings page"),
    k("hide-general-settings", Flag, "Hide the General settings"),
    k("hide-security-settings", Flag, "Hide the Security settings"),
    k("hide-network-settings", Flag, "Hide the Network settings"),
    k("hide-server-settings", Flag, "Hide the server address settings"),
    k("hide-proxy-settings", Flag, "Hide the proxy settings"),
    k("disable-account", Flag, "No account login"),
    k("hide-account-password-login", Flag, "Log in with single sign-on only"),
    k("disable-ab", Flag, "No address book"),
    k("disable-discovery-panel", Flag, "No Discovered tab"),
    k("hide-username-on-card", Flag, "Don't show user names on computer cards"),
    k("hide-help-cards", Flag, "Don't show help and warning cards on Home"),
    k("disable-change-permanent-password", Flag, "The permanent password can't be changed"),
    k("disable-change-id", Flag, "The ID can't be changed"),
    k("disable-unlock-pin", Flag, "No PIN for the security settings"),
    k("disable-installation", Flag, "No Install option"),
    k("hide-tray", Flag, "No tray icon"),
    k("allow-command-line-settings-when-settings-disabled", Flag, "The command line may still change settings when they are locked"),
    k("hide-toolbar-tcp-tunneling", Flag, "Session toolbar: no TCP tunneling"),
    k("hide-toolbar-switch-sides", Flag, "Session toolbar: no Switch sides"),
    k("hide-toolbar-screenshot", Flag, "Session toolbar: no screenshot"),
    k("hide-toolbar-os-password", Flag, "Session toolbar: no OS password"),
    k("hide-toolbar-send-clipboard-keystrokes", Flag, "Session toolbar: no Send clipboard keystrokes"),
    k("hide-toolbar-display-settings", Flag, "Session toolbar: no display settings"),
    k("hide-toolbar-keyboard-settings", Flag, "Session toolbar: no keyboard settings"),
    k("hide-toolbar-voice-call", Flag, "Session toolbar: no voice call"),
    k("hide-toolbar-terminal", Flag, "No terminal sessions from this app"),
    k("hide-toolbar-view-camera", Flag, "No camera sessions from this app"),
    k("hide-recording-button", Flag, "Session toolbar: no recording button"),
    // For the server, when a device enrolls.
    p("preset-user-name", "The user the device belongs to"),
    p("preset-strategy-name", "The strategy the device gets"),
    p("preset-device-group-name", "The device group the device joins"),
    k("preset-device-name", Text, "The computer name this app reports"),
    k("preset-device-username", Text, "The user name this app reports"),
    p("preset-note", "The device's note in the console"),
    p("preset-address-book-name", "The address book the device is added to"),
    p("preset-address-book-tag", "Its tag in that address book"),
    p("preset-address-book-alias", "Its name in that address book"),
    p("preset-address-book-note", "Its note in that address book"),
];

/// Most entries in one set.
pub const MAX_ENTRIES: usize = 200;
/// Longest value.
pub const MAX_VALUE: usize = 1000;

pub fn key(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name == name)
}

/// RustDesk's `Y`, and the obvious other spellings.
pub fn is_yes(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "y" | "yes" | "true" | "1" | "on")
}

fn is_no(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "n" | "no" | "false" | "0" | "off")
}

/// Check one entry; the value as kept (flags as `Y`/`N`).
pub fn check(name: &str, value: &str) -> Result<String, String> {
    let k = key(name).ok_or_else(|| format!("Unknown option {name}"))?;
    let v = value.trim();
    if v.chars().count() > MAX_VALUE || v.chars().any(char::is_control) {
        return Err(format!("{name}: the value is one line of up to {MAX_VALUE} characters"));
    }
    match k.kind {
        Flag if is_yes(v) => Ok("Y".into()),
        Flag if is_no(v) => Ok("N".into()),
        Flag => Err(format!("{name} is Y or N")),
        Number => v.parse::<u16>().map(|n| n.to_string()).map_err(|_| format!("{name} is a whole number")),
        Choice(c) => c.iter().find(|c| c.eq_ignore_ascii_case(v)).map(|c| c.to_string()).ok_or_else(|| format!("{name} is one of: {}", c.join(", "))),
        Text => Ok(v.to_string()),
    }
}

/// Read `key=value` lines; blank lines and lines starting with `#` are
/// skipped. A later line for the same key wins.
pub fn parse(text: &str) -> Result<Options, String> {
    let mut o = Options::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| format!("Line {}: write key=value", n + 1))?;
        let k = k.trim();
        o.insert(k.to_string(), check(k, v).map_err(|e| format!("Line {}: {e}", n + 1))?);
    }
    if o.len() > MAX_ENTRIES {
        return Err(format!("Up to {MAX_ENTRIES} options"));
    }
    Ok(o)
}

/// Check a set given as a map (the API).
pub fn clean(o: &Options) -> Result<Options, String> {
    if o.len() > MAX_ENTRIES {
        return Err(format!("Up to {MAX_ENTRIES} options"));
    }
    o.iter().map(|(k, v)| Ok((k.clone(), check(k, v)?))).collect()
}

/// The lines [`parse`] reads.
pub fn format(o: &Options) -> String {
    o.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let o = parse("# comment\n\nhide-tray = yes\ntemporary-password-length=8\ntheme=Dark\nwhitelist=10.0.0.0/8, 192.168.1.5\n").unwrap();
        assert_eq!(o["hide-tray"], "Y");
        assert_eq!(o["temporary-password-length"], "8");
        assert_eq!(o["theme"], "dark");
        assert_eq!(o["whitelist"], "10.0.0.0/8, 192.168.1.5");
        assert_eq!(parse(&format(&o)).unwrap(), o);
        assert!(parse("nope=Y").unwrap_err().contains("Unknown option nope"));
        assert!(parse("hide-tray").is_err());
        assert!(parse("hide-tray=maybe").is_err());
        assert!(parse("temporary-password-length=7").is_err());
        assert!(parse("direct-access-port=70000").is_err());
        assert!(key("preset-user-name").unwrap().preset);
    }
}
