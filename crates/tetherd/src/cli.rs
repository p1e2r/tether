//! Server utility commands, like RustDesk's `rustdesk-utils`. They work on
//! the data folder (`TETHER_DATA`, default `./data`) without starting the
//! server, and are safe to run while it runs (the database waits for the
//! server's writes).
//!
//! * `set-password <user> [password | -]`
//! * `reset-2fa <user>`
//! * `reset-email-verification <user>`
//! * `genkeypair`, `validatekeypair [secret [public]]`: the key that signs
//!   custom clients' provisioning files (`<data>/provision_key`)
//! * `doctor`: checks the setup and prints a line for each check

use crate::{
    auth,
    db::{Db, NewAudit, User},
};
use anyhow::{anyhow, bail, Context, Result};
use std::{
    io::{BufRead, IsTerminal},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

pub const HELP: &str = "Usage:
  tetherd                                  the server (rendezvous, relay, web console, API)
  tetherd relay                            a relay node (needs TETHER_RELAY_KEY and TETHER_SERVER)
  tetherd set-password <user> [password]   set a user's password; without one, a random one is
                                           made and printed (they choose their own at the next
                                           login); `-` reads it from the first line of stdin
  tetherd reset-2fa <user>                 turn off the user's authenticator (and recovery codes)
  tetherd reset-email-verification <user>  turn off the user's emailed login codes
  tetherd genkeypair                       print a new key pair for signing custom clients
  tetherd validatekeypair [secret [public]]
                                           check <data>/provision_key (or the given key pair)
                                           and print its public key
  tetherd doctor                           check the data folder, database, ports, public
                                           address and email
  tetherd health                           exit 0 if the server on this machine answers on its port
                                           (TETHER_BIND's, default 21800); the image's health check
  tetherd help                             this text

The commands work on TETHER_DATA (default ./data) without starting the server.
See the README for the environment variables.";

/// The commands this module runs.
pub fn is_command(cmd: &str) -> bool {
    matches!(cmd, "set-password" | "reset-2fa" | "reset-email-verification" | "genkeypair" | "validatekeypair" | "doctor" | "health")
}

/// Run a command; the answer is the process's exit code.
pub fn run(cmd: &str, args: &[String]) -> Result<i32> {
    if cmd == "health" {
        return Ok(health());
    }
    let dir = data_dir();
    match cmd {
        "set-password" => {
            let (Some(name), rest) = (args.first(), args.get(1..).unwrap_or_default()) else { bail!("usage: tetherd set-password <user> [password | -]") };
            if rest.len() > 1 {
                bail!("usage: tetherd set-password <user> [password | -]");
            }
            let given = match rest.first().map(String::as_str) {
                Some("-") => Some(read_line()?),
                Some(p) => Some(p.to_string()),
                None => None,
            };
            let db = open_db(&dir)?;
            println!("{}", change_login(&db, name, given.as_deref())?);
            Ok(0)
        }
        "reset-2fa" => {
            let [name] = args else { bail!("usage: tetherd reset-2fa <user>") };
            println!("{}", reset_2fa(&open_db(&dir)?, name)?);
            Ok(0)
        }
        "reset-email-verification" => {
            let [name] = args else { bail!("usage: tetherd reset-email-verification <user>") };
            println!("{}", reset_email_verification(&open_db(&dir)?, name)?);
            Ok(0)
        }
        "genkeypair" => {
            let k = ed25519_dalek::SigningKey::from_bytes(&tether_proto::crypto::random_bytes::<32>());
            println!("Secret key:  {}", hex::encode(k.to_bytes()));
            println!("Public key:  {}", hex::encode(k.verifying_key().as_bytes()));
            println!("Fingerprint: {}", tether_proto::config::key_fingerprint(k.verifying_key().as_bytes()));
            println!("\nTo use it, put the secret key in {} before the server first starts\n(custom clients made with the old key stop accepting new settings).", dir.join("provision_key").display());
            Ok(0)
        }
        "validatekeypair" => {
            let r = match args {
                [] => {
                    let p = dir.join("provision_key");
                    let s = std::fs::read_to_string(&p).with_context(|| format!("can't read {} (it's made at the server's first start)", p.display()))?;
                    validate_keypair(s.trim(), None)
                }
                [secret] => validate_keypair(secret, None),
                [secret, public] => validate_keypair(secret, Some(public)),
                _ => bail!("usage: tetherd validatekeypair [secret [public]]"),
            };
            match r {
                Ok(m) => {
                    println!("{m}");
                    Ok(0)
                }
                Err(e) => {
                    println!("Invalid: {e}");
                    Ok(1)
                }
            }
        }
        "doctor" => {
            let checks = doctor(&dir);
            for c in &checks {
                println!("{:<5} {:<16} {}", c.level.word(), c.what, c.detail);
            }
            let fails = checks.iter().filter(|c| c.level == Level::Fail).count();
            let warns = checks.iter().filter(|c| c.level == Level::Warn).count();
            println!("\n{fails} problem(s), {warns} warning(s).");
            Ok(if fails > 0 { 1 } else { 0 })
        }
        other => bail!("unknown command {other:?}; see `tetherd help`"),
    }
}

fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("TETHER_DATA").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "./data".into()))
}

/// The server's database, which must exist already.
fn open_db(dir: &Path) -> Result<Db> {
    let p = dir.join("tether.db");
    if !p.exists() {
        bail!("no database at {} (set TETHER_DATA to the server's data folder)", p.display());
    }
    let db = Db::open(&p)?;
    db.0.lock().unwrap().busy_timeout(Duration::from_secs(10))?;
    Ok(db)
}

fn read_line() -> Result<String> {
    if std::io::stdin().is_terminal() {
        eprint!("Password (shown as you type; Ctrl+C to stop): ");
    }
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    let s = s.trim_end_matches(['\r', '\n']).to_string();
    if s.is_empty() {
        bail!("no password on stdin");
    }
    Ok(s)
}

fn find_user(db: &Db, name: &str) -> Result<User> {
    db.user_by_name(name.trim())?.ok_or_else(|| anyhow!("no user called {name:?}"))
}

fn audit(db: &Db, action: &str, user: &str, detail: &str) {
    let _ = db.audit(NewAudit { category: "console", action: action.into(), user: user.into(), detail: format!("{detail} (tetherd command on the server)"), ..Default::default() });
}

/// Set a password. With none given, a random one that must be changed at
/// the next login. Ends the user's console sessions.
pub fn change_login(db: &Db, name: &str, given: Option<&str>) -> Result<String> {
    let u = find_user(db, name)?;
    if u.is_ldap() {
        bail!("{} signs in with their LDAP directory password; change it in the directory", u.name);
    }
    let (pw, must_change) = match given {
        Some(p) => {
            if let Some(problem) = auth::password_problem(p) {
                bail!("{problem}");
            }
            (p.to_string(), false)
        }
        None => (auth::random_password(), true),
    };
    db.set_password(u.id, &auth::hash_password(&pw), must_change)?;
    db.delete_web_sessions(u.id, None)?;
    audit(db, "password_reset", &u.name, if must_change { "random password, to be changed at the next login" } else { "password set" });
    Ok(if must_change {
        format!("New password for {}: {pw}\nThey choose their own at the next login. Their console sessions were ended.", u.name)
    } else {
        format!("Password of {} set. Their console sessions were ended.", u.name)
    })
}

/// Turn off the authenticator (and its recovery codes).
pub fn reset_2fa(db: &Db, name: &str) -> Result<String> {
    let u = find_user(db, name)?;
    if !u.has_2fa() {
        return Ok(format!("{} has no authenticator; nothing changed.", u.name));
    }
    db.set_totp(u.id, None, 0, &[])?;
    audit(db, "2fa_reset", &u.name, "authenticator turned off");
    let mut m = format!("Two-step verification (authenticator) of {} turned off.", u.name);
    if u.require_2fa {
        m.push_str(" It is required for them, so they set it up again at the next login.");
    }
    Ok(m)
}

/// Turn off emailed login codes for the user.
pub fn reset_email_verification(db: &Db, name: &str) -> Result<String> {
    let u = find_user(db, name)?;
    let mut m = if u.email_login {
        db.set_email_login(u.id, false)?;
        audit(db, "email_login_off", &u.name, "emailed login codes turned off");
        format!("Emailed login codes of {} turned off.", u.name)
    } else {
        format!("{} hadn't turned on emailed login codes; nothing changed.", u.name)
    };
    if crate::idp::email_login_required_db(db) && !u.has_2fa() {
        m.push_str(" Note: the server requires emailed codes for everyone (Settings › Email), so they still get one.");
    }
    Ok(m)
}

/// Check a key pair (hex, as in `provision_key`); prints the public key.
pub fn validate_keypair(secret: &str, public: Option<&str>) -> Result<String, String> {
    let b = hex::decode(secret.trim()).map_err(|_| "the secret key isn't hex".to_string())?;
    let b: [u8; 32] = b.try_into().map_err(|_| "the secret key isn't 32 bytes".to_string())?;
    let k = ed25519_dalek::SigningKey::from_bytes(&b);
    let pk = k.verifying_key();
    if let Some(p) = public {
        let p = hex::decode(p.trim()).map_err(|_| "the public key isn't hex".to_string())?;
        if p != pk.as_bytes() {
            return Err("the public key doesn't belong to the secret key".into());
        }
    }
    // A signature made with it must check out.
    use ed25519_dalek::{Signer, Verifier};
    let sig = k.sign(b"tether validatekeypair");
    pk.verify(b"tether validatekeypair", &sig).map_err(|_| "the key can't sign".to_string())?;
    Ok(format!("Valid.\nPublic key:  {}\nFingerprint: {}", hex::encode(pk.as_bytes()), tether_proto::config::key_fingerprint(pk.as_bytes())))
}

// --- doctor --------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
    Info,
}

impl Level {
    fn word(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warn => "warn",
            Level::Fail => "FAIL",
            Level::Info => "info",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub level: Level,
    pub what: &'static str,
    pub detail: String,
}

fn check(level: Level, what: &'static str, detail: impl Into<String>) -> Check {
    Check { level, what, detail: detail.into() }
}

/// Can `addr` be bound (TCP, or UDP)? `Ok(false)`: something listens there already.
fn bindable(addr: SocketAddr, udp: bool) -> std::io::Result<bool> {
    let r = if udp { std::net::UdpSocket::bind(addr).map(drop) } else { std::net::TcpListener::bind(addr).map(drop) };
    match r {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Ok(false),
        Err(e) => Err(e),
    }
}

/// The public address, as typed: problems with it.
pub fn public_url_problem(url: &str) -> Option<(Level, String)> {
    let u = match reqwest::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return Some((Level::Fail, format!("{url} isn't a web address"))),
    };
    let host = u.host_str().unwrap_or("");
    let local = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    match u.scheme() {
        "https" | "wss" => None,
        "http" | "ws" if local => Some((Level::Info, format!("{url} is plain {} on this machine only", u.scheme()))),
        "http" | "ws" => Some((Level::Warn, format!("{url} isn't HTTPS: passwords and sessions' setup cross the network unencrypted; put it behind HTTPS"))),
        s => Some((Level::Fail, format!("{url}: {s}:// isn't http(s) or ws(s)"))),
    }
}

/// Check the setup. Doesn't change anything but a scratch file in the data folder.
pub fn doctor(dir: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    out.push(check(Level::Info, "version", env!("CARGO_PKG_VERSION")));
    // Data folder.
    if !dir.is_dir() {
        out.push(check(Level::Fail, "data folder", format!("{} doesn't exist (TETHER_DATA)", dir.display())));
        return out;
    }
    let probe = dir.join(format!(".doctor-{}", std::process::id()));
    match std::fs::write(&probe, b"x") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            out.push(check(Level::Ok, "data folder", format!("{} is writable", dir.display())));
        }
        Err(e) => out.push(check(Level::Fail, "data folder", format!("can't write to {}: {e}", dir.display()))),
    }
    // Database.
    let dbp = dir.join("tether.db");
    let db = if !dbp.exists() {
        out.push(check(Level::Warn, "database", format!("no {} yet (made at the first start)", dbp.display())));
        None
    } else {
        match rusqlite::Connection::open_with_flags(&dbp, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(c) => {
                let _ = c.busy_timeout(Duration::from_secs(10));
                match c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)) {
                    Ok(s) if s == "ok" => out.push(check(Level::Ok, "database", format!("{} opens, integrity check ok", dbp.display()))),
                    Ok(s) => out.push(check(Level::Fail, "database", format!("integrity check: {s} (restore a backup)"))),
                    Err(e) => out.push(check(Level::Fail, "database", format!("can't check it: {e}"))),
                }
            }
            Err(e) => out.push(check(Level::Fail, "database", format!("can't open {}: {e}", dbp.display()))),
        }
        match open_db(dir) {
            Ok(db) => Some(db),
            Err(e) => {
                out.push(check(Level::Fail, "database", format!("{e:#}")));
                None
            }
        }
    };
    #[cfg(unix)]
    if let Ok(m) = std::fs::metadata(&dbp) {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            out.push(check(Level::Warn, "database", format!("{} can be read by other users of this machine (chmod 600)", dbp.display())));
        }
    }
    // Users.
    if let Some(db) = &db {
        let users = db.users().unwrap_or_default();
        let admins = users.iter().filter(|u| u.is_admin() && !u.disabled).count();
        if admins == 0 && !users.is_empty() {
            out.push(check(Level::Fail, "users", "no enabled admin: use `tetherd set-password` on a user and make them admin, or restore one"));
        } else {
            out.push(check(Level::Ok, "users", format!("{} user(s), {admins} admin(s)", users.len())));
        }
        if dir.join(crate::INITIAL_PASSWORD_FILE).exists() {
            out.push(check(Level::Warn, "first admin", format!("{} is still there: log in as admin and choose a password", crate::INITIAL_PASSWORD_FILE)));
        }
    }
    // Keys.
    if std::env::var("TETHER_RELAY_SECRET").is_ok_and(|s| !s.is_empty()) {
        out.push(check(Level::Ok, "relay secret", "from TETHER_RELAY_SECRET"));
    } else {
        match std::fs::read_to_string(dir.join("relay_secret")) {
            Ok(s) if s.trim().len() >= 16 => out.push(check(Level::Ok, "relay secret", "relay_secret is there")),
            Ok(_) => out.push(check(Level::Fail, "relay secret", "relay_secret is too short; delete it to make a new one (sessions starting then fail once)")),
            Err(_) => out.push(check(Level::Info, "relay secret", "none yet (made at the first start)")),
        }
    }
    match std::fs::read_to_string(dir.join("provision_key")) {
        Ok(s) => match validate_keypair(s.trim(), None) {
            Ok(_) => out.push(check(Level::Ok, "signing key", "provision_key is valid")),
            Err(e) => out.push(check(Level::Fail, "signing key", format!("provision_key: {e}"))),
        },
        Err(_) => out.push(check(Level::Info, "signing key", "none yet (made at the first start)")),
    }
    // Ports.
    let bind = std::env::var("TETHER_BIND").unwrap_or_else(|_| format!("0.0.0.0:{}", tether_proto::DEFAULT_HTTP_PORT));
    match bind.parse::<SocketAddr>() {
        Ok(a) => match bindable(a, false) {
            Ok(true) => out.push(check(Level::Ok, "port", format!("TCP {a} is free"))),
            Ok(false) => out.push(check(Level::Info, "port", format!("TCP {a} is in use (the server is probably running)"))),
            Err(e) => out.push(check(Level::Fail, "port", format!("TCP {a}: {e}"))),
        },
        Err(_) => out.push(check(Level::Fail, "port", format!("TETHER_BIND {bind:?} isn't an address like 0.0.0.0:21800"))),
    }
    match std::env::var("TETHER_STUN_BIND").ok().filter(|s| !s.is_empty()) {
        Some(s) if s.eq_ignore_ascii_case("off") => out.push(check(Level::Info, "STUN", "off (no hole punching)")),
        v => match v.unwrap_or(bind.clone()).parse::<SocketAddr>() {
            Ok(a) => match bindable(a, true) {
                Ok(true) => out.push(check(Level::Ok, "STUN", format!("UDP {a} is free"))),
                Ok(false) => out.push(check(Level::Info, "STUN", format!("UDP {a} is in use (the server is probably running)"))),
                Err(e) => out.push(check(Level::Warn, "STUN", format!("UDP {a}: {e}"))),
            },
            Err(_) => out.push(check(Level::Fail, "STUN", "TETHER_STUN_BIND isn't an address like 0.0.0.0:21800")),
        },
    }
    // Public address.
    let setting = db.as_ref().map(crate::idp::public_url_setting_db).unwrap_or_default();
    let env = std::env::var("TETHER_PUBLIC_URL").ok().filter(|s| !s.trim().is_empty());
    match (setting.is_empty(), &env) {
        (true, None) => out.push(check(Level::Warn, "public address", "not set (Settings › General or TETHER_PUBLIC_URL): emailed links are off and sign-in redirects use each request's address")),
        _ => {
            for (from, url) in [("setting", (!setting.is_empty()).then_some(setting.clone())), ("TETHER_PUBLIC_URL", env.clone())] {
                let Some(url) = url else { continue };
                match public_url_problem(&url) {
                    None => out.push(check(Level::Ok, "public address", format!("{url} ({from})"))),
                    Some((l, m)) => out.push(check(l, "public address", format!("{m} ({from})"))),
                }
            }
        }
    }
    // Email.
    if let Some(db) = &db {
        let m = crate::idp::smtp_config_db(db);
        if !m.enabled {
            out.push(check(if crate::idp::email_login_required_db(db) { Level::Fail } else { Level::Info }, "email", "SMTP is off (no login codes, invitations or password reset emails)"));
        } else if let Some(p) = m.problem() {
            out.push(check(Level::Fail, "email", format!("SMTP is on but: {p}")));
        } else {
            let how = if m.oauth() { "Microsoft 365 OAuth 2.0" } else if m.username.is_empty() { "no login" } else { "password" };
            out.push(check(Level::Ok, "email", format!("SMTP {}:{} ({}, {how}); Settings › Email › Send a test email tries it", m.host, m.port, m.security)));
            if m.insecure {
                out.push(check(Level::Warn, "email", "the SMTP server's certificate isn't checked"));
            }
        }
    }
    // Extras.
    let bl = crate::limits::Blocklist::from_env();
    if let Some(p) = bl.path() {
        if p.exists() {
            out.push(check(Level::Ok, "blocklist", format!("{}: {} address(es) and range(s)", p.display(), bl.len())));
        } else {
            out.push(check(Level::Warn, "blocklist", format!("TETHER_BLOCKLIST is {} but there's no such file", p.display())));
        }
    }
    if crate::limits::always_use_relay_env() {
        out.push(check(Level::Info, "relay", "TETHER_ALWAYS_USE_RELAY: every session goes through a relay"));
    }
    out
}

/// The container's health check: does the server take a connection on its
/// own port? (The image has no shell to do this with.)
fn health() -> i32 {
    let port = std::env::var("TETHER_BIND")
        .ok()
        .and_then(|b| b.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()))
        .unwrap_or(21800);
    let ok = [std::net::IpAddr::from([127, 0, 0, 1]), std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST)]
        .into_iter()
        .any(|ip| std::net::TcpStream::connect_timeout(&(ip, port).into(), std::time::Duration::from_secs(2)).is_ok());
    if ok {
        0
    } else {
        eprintln!("nothing answers on port {port}");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("tetherd-cli-{}", tether_proto::crypto::random_token()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn user_commands() {
        let dir = temp_dir();
        let db = Db::open(&dir.join("tether.db")).unwrap();
        let id = db.create_user("ana", &auth::hash_password(&auth::random_password()), crate::db::Role::Admin, false).unwrap();
        assert!(change_login(&db, "nobody", None).is_err());
        let fresh = auth::random_password();
        assert!(change_login(&db, "ana", Some(&fresh[..5])).is_err(), "the usual password rules");
        let m = change_login(&db, "ana", Some(&fresh)).unwrap();
        assert!(m.contains("set"));
        let u = db.user(id).unwrap().unwrap();
        assert!(auth::verify_password(&u.pw_hash, &fresh) && !u.must_change);
        let m = change_login(&db, "ana", None).unwrap();
        let pw = m.lines().next().unwrap().rsplit(' ').next().unwrap();
        let u = db.user(id).unwrap().unwrap();
        assert!(auth::verify_password(&u.pw_hash, pw) && u.must_change, "a printed random password, to be changed");

        assert!(reset_2fa(&db, "ana").unwrap().contains("nothing changed"));
        db.set_totp(id, Some("JBSWY3DPEHPK3PXP"), 0, &["h".into()]).unwrap();
        reset_2fa(&db, "ana").unwrap();
        assert!(!db.user(id).unwrap().unwrap().has_2fa());

        db.set_email_login(id, true).unwrap();
        reset_email_verification(&db, "ana").unwrap();
        assert!(!db.user(id).unwrap().unwrap().email_login);
        db.set_setting("email_login_required", Some("1")).unwrap();
        assert!(reset_email_verification(&db, "ana").unwrap().contains("requires emailed codes"));
        // Each change is in the audit log.
        let n: i64 = db.0.lock().unwrap().query_row("SELECT COUNT(*) FROM audit WHERE detail LIKE '%tetherd command%'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keypairs() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let (s, p) = (hex::encode(k.to_bytes()), hex::encode(k.verifying_key().as_bytes()));
        let m = validate_keypair(&s, Some(&p)).unwrap();
        assert!(m.contains(&p));
        assert!(validate_keypair(&s, Some(&hex::encode([1u8; 32]))).is_err());
        assert!(validate_keypair("zz", None).is_err());
        assert!(validate_keypair(&hex::encode([1u8; 31]), None).is_err());
        // The same key the server loads from provision_key.
        let dir = temp_dir();
        let loaded = crate::custom::load_key(&dir).unwrap();
        let stored = std::fs::read_to_string(dir.join("provision_key")).unwrap();
        assert!(validate_keypair(stored.trim(), Some(&hex::encode(loaded.verifying_key().as_bytes()))).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_checks() {
        assert!(public_url_problem("https://remote.example.com").is_none());
        assert!(public_url_problem("wss://remote.example.com").is_none());
        assert_eq!(public_url_problem("http://remote.example.com").unwrap().0, Level::Warn);
        assert_eq!(public_url_problem("http://localhost:21800").unwrap().0, Level::Info);
        assert_eq!(public_url_problem("ftp://x").unwrap().0, Level::Fail);
        assert_eq!(public_url_problem("nonsense").unwrap().0, Level::Fail);

        let missing = doctor(Path::new("/nonexistent/tether-data"));
        assert!(missing.iter().any(|c| c.level == Level::Fail && c.what == "data folder"));

        let dir = temp_dir();
        let fresh = doctor(&dir);
        assert!(fresh.iter().any(|c| c.what == "data folder" && c.level == Level::Ok));
        assert!(fresh.iter().any(|c| c.what == "database" && c.level == Level::Warn), "{fresh:?}");
        {
            let db = Db::open(&dir.join("tether.db")).unwrap();
            db.create_user("admin", &auth::hash_password(&auth::random_password()), crate::db::Role::Admin, false).unwrap();
            db.set_setting("public_url", Some("https://remote.example.com")).unwrap();
        }
        crate::custom::load_key(&dir).unwrap();
        let c = doctor(&dir);
        let get = |w: &str| c.iter().filter(|x| x.what == w).collect::<Vec<_>>();
        assert!(get("database").iter().any(|x| x.level == Level::Ok && x.detail.contains("integrity check ok")), "{c:?}");
        assert!(!c.iter().any(|x| x.level == Level::Fail), "{c:?}");
        assert_eq!(get("users")[0].level, Level::Ok);
        assert_eq!(get("signing key")[0].level, Level::Ok);
        assert!(get("public address").iter().any(|x| x.level == Level::Ok && x.detail.contains("remote.example.com")));
        assert_eq!(get("email")[0].level, Level::Info, "email off");
        assert!(!get("port").is_empty());
        std::fs::write(dir.join("provision_key"), "not a key").unwrap();
        assert_eq!(doctor(&dir).iter().find(|x| x.what == "signing key").unwrap().level, Level::Fail);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
