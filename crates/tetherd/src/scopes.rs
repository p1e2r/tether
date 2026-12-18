//! What an API token may reach, as RustDesk Pro's token permissions: for each
//! area of the API, none, read or read and write. A token without scopes
//! (older tokens, or "full access") can do what its user can.

use std::collections::BTreeMap;

/// The API's areas: key and label.
pub const AREAS: [(&str, &str); 10] = [
    ("devices", "Devices"),
    ("users", "Users"),
    ("groups", "Groups"),
    ("access", "Access control and roles"),
    ("strategies", "Strategies"),
    ("books", "Address books"),
    ("sessions", "Sessions"),
    ("audit", "Audit log"),
    ("settings", "Relays and custom clients"),
    ("admin_roles", "Admin roles"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None,
    Read,
    Write,
}

impl Level {
    pub fn parse(s: &str) -> Level {
        match s {
            "rw" | "write" => Level::Write,
            "r" | "read" => Level::Read,
            _ => Level::None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Read => "r",
            Level::Write => "rw",
        }
    }
}

/// The area an API path belongs to (`None`: open to every token, like `/api/me`).
pub fn area_of(path: &str) -> Option<&'static str> {
    let rest = path.strip_prefix("/api/")?;
    let first = rest.split('/').next().unwrap_or("");
    Some(match first {
        "devices" => "devices",
        "users" => "users",
        "user-groups" | "device-groups" => "groups",
        "roles" | "rules" => "access",
        "strategies" => "strategies",
        "books" => "books",
        "sessions" => "sessions",
        "audit" => "audit",
        "relays" | "custom-clients" => "settings",
        "admin-roles" => "admin_roles",
        _ => return None,
    })
}

/// `devices:rw,audit:r` to a map; unknown areas are dropped.
pub fn parse(s: &str) -> BTreeMap<&'static str, Level> {
    let mut m = BTreeMap::new();
    for part in s.split(',') {
        let Some((k, v)) = part.trim().split_once(':') else { continue };
        if let Some((key, _)) = AREAS.iter().find(|(a, _)| *a == k.trim()) {
            let l = Level::parse(v.trim());
            if l != Level::None {
                m.insert(*key, l);
            }
        }
    }
    m
}

/// The stored form: `None` when every area is read and write.
pub fn format(m: &BTreeMap<&'static str, Level>) -> Option<String> {
    if AREAS.iter().all(|(a, _)| m.get(a) == Some(&Level::Write)) {
        return None;
    }
    Some(m.iter().filter(|(_, l)| **l != Level::None).map(|(a, l)| format!("{a}:{}", l.as_str())).collect::<Vec<_>>().join(","))
}

/// May a token with these scopes make this request?
pub fn allows(scopes: Option<&str>, path: &str, write: bool) -> bool {
    let Some(s) = scopes else { return true };
    let Some(area) = area_of(path) else { return true };
    let need = if write { Level::Write } else { Level::Read };
    parse(s).get(area).copied().unwrap_or(Level::None) >= need
}

/// One line for the token list, like "Devices: read, Audit log: read".
pub fn describe(scopes: Option<&str>) -> String {
    let Some(s) = scopes else { return "Full access".into() };
    let m = parse(s);
    if m.is_empty() {
        return "Only its own account".into();
    }
    AREAS
        .iter()
        .filter_map(|(a, label)| m.get(a).map(|l| format!("{label}: {}", if *l == Level::Write { "read and write" } else { "read" })))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes() {
        assert!(allows(None, "/api/users", true));
        let s = "devices:rw,audit:r,bogus:rw";
        assert!(allows(Some(s), "/api/devices/123", true));
        assert!(allows(Some(s), "/api/audit", false));
        assert!(!allows(Some(s), "/api/audit", true));
        assert!(!allows(Some(s), "/api/users", false));
        assert!(!allows(Some(s), "/api/device-groups", false));
        assert!(allows(Some(s), "/api/me", false), "its own account");
        assert!(allows(Some(""), "/api/me", false) && !allows(Some(""), "/api/devices", false));
        let m = parse(s);
        assert_eq!(format(&m).as_deref(), Some("audit:r,devices:rw"));
        let all: BTreeMap<_, _> = AREAS.iter().map(|(a, _)| (*a, Level::Write)).collect();
        assert_eq!(format(&all), None);
        assert_eq!(describe(Some("audit:r")), "Audit log: read");
        assert!(allows(Some("admin_roles:r"), "/api/admin-roles/3", false) && !allows(Some("admin_roles:r"), "/api/admin-roles/3", true));
        assert!(!allows(Some(s), "/api/admin-roles", false));
    }
}
