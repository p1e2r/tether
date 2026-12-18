//! The web client's server side: tickets that let a browser's rendezvous
//! connection act for a console user (or for nobody, where the admin allows
//! anonymous web access), the settings, and where the WebAssembly files are.
//!
//! A ticket is made with the `/web/` page and travels in the page itself, so
//! another site can't use a person's console session through a WebSocket of
//! its own (it can't read the page). A user's ticket only works while their
//! console session does.

use crate::{rendezvous::Account, Shared};
use std::{collections::HashMap, path::PathBuf, sync::Mutex};

pub const SETTING_ON: &str = "web_client";
pub const SETTING_ANON: &str = "web_anonymous";

/// A user's ticket lives as long as their console session, at most this long.
const USER_TTL: u64 = 12 * 3600;
/// A ticket for someone who isn't signed in.
const ANON_TTL: u64 = 3600;
const MAX_TICKETS: usize = 20_000;

/// The files `wasm-bindgen --target web` makes.
/// The files `packaging/web/build.sh` makes: the web client and the
/// console's behaviours (Rust, built to WebAssembly), wasm-bindgen's code
/// that loads each, and the one-line module that starts each one.
pub const ASSETS: [(&str, &str); 6] = [
    ("tether_web.js", "text/javascript; charset=utf-8"),
    ("tether_web_bg.wasm", "application/wasm"),
    ("tether_console.js", "text/javascript; charset=utf-8"),
    ("tether_console_bg.wasm", "application/wasm"),
    ("web-client.js", "text/javascript; charset=utf-8"),
    ("console.js", "text/javascript; charset=utf-8"),
];

struct Ticket {
    /// Console user and the hash of their console session.
    user: Option<(i64, String)>,
    expires: u64,
}

#[derive(Default)]
pub struct Tickets(Mutex<HashMap<String, Ticket>>);

/// The web client is on (the default).
pub fn enabled(st: &Shared) -> bool {
    st.db.setting(SETTING_ON).ok().flatten().as_deref() != Some("0")
}

/// People who aren't signed in may use it.
pub fn anonymous(st: &Shared) -> bool {
    enabled(st) && st.db.setting(SETTING_ANON).ok().flatten().as_deref() == Some("1")
}

/// Where the WebAssembly files are: `TETHER_WEB_DIR`; else a `web` folder
/// beside tetherd (the release download); else the Docker image's
/// `/usr/share/tether/web`; else `<data>/web`.
pub fn asset_dir(st: &Shared) -> PathBuf {
    if let Some(d) = std::env::var("TETHER_WEB_DIR").ok().filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    let beside = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("web")));
    for d in beside.into_iter().chain([PathBuf::from("/usr/share/tether/web")]) {
        if d.join(ASSETS[1].0).is_file() {
            return d;
        }
    }
    st.cfg.data_dir.join("web")
}

pub fn assets_present(st: &Shared) -> bool {
    let d = asset_dir(st);
    ASSETS.iter().all(|(f, _)| d.join(f).is_file())
}

/// A ticket for the `/web/` page. `user`: the console user and session hash.
pub fn issue(st: &Shared, user: Option<(i64, String)>) -> String {
    let t = tether_proto::crypto::random_token();
    let now = crate::now();
    let mut m = st.web.0.lock().unwrap();
    if m.len() >= MAX_TICKETS {
        m.retain(|_, v| v.expires > now);
        if m.len() >= MAX_TICKETS {
            // Still full: drop the oldest-expiring half.
            let mut by: Vec<(String, u64)> = m.iter().map(|(k, v)| (k.clone(), v.expires)).collect();
            by.sort_by_key(|(_, e)| *e);
            for (k, _) in by.into_iter().take(MAX_TICKETS / 2) {
                m.remove(&k);
            }
        }
    }
    let ttl = if user.is_some() { USER_TTL } else { ANON_TTL };
    m.insert(t.clone(), Ticket { user, expires: now + ttl });
    t
}

/// Check a ticket from a browser's `WebHello`: the account to act for (None:
/// not signed in), or why not.
pub fn redeem(st: &Shared, ticket: &str) -> Result<Option<Account>, String> {
    if !enabled(st) {
        return Err("The web client is turned off on this server".into());
    }
    let now = crate::now();
    let user = {
        let m = st.web.0.lock().unwrap();
        match m.get(ticket) {
            Some(t) if t.expires > now => t.user.clone(),
            _ => return Err("This page is out of date: reload it (and sign in again if asked)".into()),
        }
    };
    match user {
        None => {
            if anonymous(st) {
                Ok(None)
            } else {
                Err("Sign in to the console to use the web client".into())
            }
        }
        Some((uid, sess)) => {
            // Only while the console session lasts.
            let live = st.db.web_session(&sess, crate::web::IDLE_SECS, crate::web::MAX_AGE_SECS).ok().flatten().is_some_and(|s| s.user_id == uid && s.stage == "full");
            let user = st.db.user(uid).ok().flatten().filter(|u| !u.disabled);
            match (live, user) {
                (true, Some(u)) => Ok(Some(Account { user_id: u.id, name: u.name, token_id: 0 })),
                _ => {
                    st.web.0.lock().unwrap().remove(ticket);
                    Err("Your console session ended: sign in again".into())
                }
            }
        }
    }
}

/// Origins the page may open WebSockets to: this server and the relay nodes.
pub fn connect_sources(st: &Shared, host: &str) -> String {
    let mut v = vec!["'self'".to_string(), format!("ws://{host}"), format!("wss://{host}")];
    if let Some(p) = crate::idp::public_url(st) {
        if let Some((scheme, rest)) = p.split_once("://") {
            let h = rest.split('/').next().unwrap_or(rest);
            let ws = if scheme == "https" { "wss" } else { "ws" };
            v.push(format!("{ws}://{h}"));
        }
    }
    for r in st.db.relays().unwrap_or_default().into_iter().filter(|r| r.enabled) {
        if let Some((scheme, rest)) = r.url.split_once("://") {
            let h = rest.split('/').next().unwrap_or(rest);
            v.push(format!("{scheme}://{h}"));
        }
    }
    v.retain(|s| s.chars().all(|c| c.is_ascii_graphic() && c != ';' && c != ','));
    v.dedup();
    v.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Role;

    #[test]
    fn tickets() {
        let st = crate::test_state();
        // Anonymous tickets only work while the admin allows it.
        let anon = issue(&st, None);
        assert!(redeem(&st, &anon).is_err());
        st.db.set_setting(SETTING_ANON, Some("1")).unwrap();
        assert!(redeem(&st, &anon).unwrap().is_none());
        assert!(redeem(&st, "made-up").is_err());

        // A user's ticket lasts as long as their console session.
        let uid = st.db.create_user("ann", "x", Role::User, false).unwrap();
        st.db.create_web_session("sess-hash", uid, "csrf", "full", 3600, "127.0.0.1", None).unwrap();
        let t = issue(&st, Some((uid, "sess-hash".into())));
        assert_eq!(redeem(&st, &t).unwrap().unwrap().name, "ann");
        st.db.set_user_disabled(uid, true).unwrap();
        assert!(redeem(&st, &t).is_err());
        // ... and it's gone for good.
        st.db.set_user_disabled(uid, false).unwrap();
        assert!(redeem(&st, &t).is_err());
        let t = issue(&st, Some((uid, "sess-hash".into())));
        st.db.delete_web_session("sess-hash").unwrap();
        assert!(redeem(&st, &t).is_err());
        // A session that's still at its second step isn't enough.
        st.db.create_web_session("half", uid, "csrf", "totp", 3600, "127.0.0.1", None).unwrap();
        assert!(redeem(&st, &issue(&st, Some((uid, "half".into())))).is_err());

        // Off: nothing works.
        let t = issue(&st, None);
        st.db.set_setting(SETTING_ON, Some("0")).unwrap();
        assert!(!anonymous(&st));
        assert!(redeem(&st, &t).is_err());
    }

    #[test]
    fn connect_sources_are_clean() {
        let st = crate::test_state();
        let s = connect_sources(&st, "remote.example.com:21800");
        assert_eq!(s, "'self' ws://remote.example.com:21800 wss://remote.example.com:21800");
        assert!(connect_sources(&st, "evil.com; script-src *").split(' ').all(|p| !p.contains(';')));
    }
}
