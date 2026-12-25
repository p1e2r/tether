//! SQLite storage: devices, users, tokens, console sessions and the audit log.
//!
//! Tables are created with IF NOT EXISTS and new columns are added to old
//! tables only when missing, so a data folder from an earlier version keeps
//! working.

use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Mutex};

pub struct Db(pub(crate) Mutex<Connection>);

#[derive(Debug, Clone)]
pub struct Registered {
    pub id: String,
    pub disabled: bool,
}

fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub enum RegisterOutcome {
    Ok(Registered),
    BadSecret,
}

/// A device as the console and API show it.
#[derive(Debug, Clone, Serialize)]
pub struct Device {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub username: String,
    pub version: String,
    pub last_ip: String,
    pub created: i64,
    pub last_seen: i64,
    /// A name given in the console.
    pub alias: String,
    pub note: String,
    pub owner: Option<i64>,
    pub owner_name: Option<String>,
    pub disabled: bool,
    /// Device group (`None`: the default group).
    pub group: Option<i64>,
    /// Strategy assigned to this device itself.
    pub strategy: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    User,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::User => "user",
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "user" => Some(Role::User),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub role: Role,
    pub disabled: bool,
    /// Must pick a new password before doing anything else.
    pub must_change: bool,
    #[serde(skip)]
    pub pw_hash: String,
    /// Two-step verification secret (base32) once enabled.
    #[serde(skip)]
    pub totp_secret: Option<String>,
    /// Step of the last TOTP code accepted (codes work once).
    #[serde(skip)]
    pub totp_last_step: i64,
    pub created: i64,
    pub last_login: i64,
    /// User group (`None`: the default group).
    pub group: Option<i64>,
    /// Email address ("" when none), and whether it was verified (a code
    /// was sent to it, an admin set it, or the directory gave it).
    pub email: String,
    pub email_verified: bool,
    /// The user asked for an emailed code at every password login.
    pub email_login: bool,
    /// Where the account came from: `local`, `ldap`, `oidc:<provider>` or
    /// `github:<provider>`.
    pub source: String,
    /// Full name from the directory or the sign-in provider.
    pub display_name: String,
    /// An admin requires two-step verification for this user.
    pub require_2fa: bool,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }
    pub fn has_2fa(&self) -> bool {
        self.totp_secret.is_some()
    }
    /// Two-step verification is required and not set up yet: the console
    /// shows only the setup until it is, and the app can't log in.
    pub fn needs_2fa_setup(&self) -> bool {
        self.require_2fa && !self.has_2fa()
    }
    /// The account has a password kept by this server (not LDAP or SSO only).
    pub fn has_password(&self) -> bool {
        self.pw_hash.starts_with("$argon2")
    }
    /// The password is checked against LDAP / Active Directory.
    pub fn is_ldap(&self) -> bool {
        self.source == "ldap"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    /// For the REST API.
    Api,
    /// A device logged in to the account (the app's Settings › Account).
    Device,
}

impl TokenKind {
    fn as_str(self) -> &'static str {
        match self {
            TokenKind::Api => "api",
            TokenKind::Device => "device",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Token {
    pub id: i64,
    pub user_id: i64,
    pub kind: TokenKind,
    pub name: String,
    /// The first characters, to tell tokens apart.
    pub hint: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub last_used: i64,
    pub device_id: Option<String>,
    /// API token permissions (see `scopes`); `None` is full access.
    pub scopes: Option<String>,
}

/// A console login session.
#[derive(Debug, Clone)]
pub struct WebSession {
    pub user_id: i64,
    pub csrf: String,
    /// "full", or "2fa" while the second step is still to do.
    pub stage: String,
    pub flash: Option<String>,
    /// What to finish once the second step is done (`device:<hash>`: an
    /// app's browser sign-in).
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts: i64,
    /// conn, file, tunnel, alarm, console
    pub category: String,
    pub action: String,
    pub device_id: String,
    pub peer_id: String,
    pub user: String,
    pub ip: String,
    pub session: String,
    pub detail: String,
    /// Length of a session in seconds (session end records).
    pub seconds: Option<i64>,
    /// Bytes (file records).
    pub size: Option<i64>,
    /// How a session got in (connection start records), comma-separated.
    pub auth: String,
    /// Session type: control, view, file transfer, tunnel, terminal, camera.
    pub kind: String,
    /// A note an admin wrote on the record in the console.
    pub note: String,
}

/// A new audit record (the id and time are filled in).
#[derive(Debug, Clone, Default)]
pub struct NewAudit {
    pub category: &'static str,
    pub action: String,
    pub device_id: String,
    pub peer_id: String,
    pub user: String,
    pub ip: String,
    pub session: String,
    pub detail: String,
    pub seconds: Option<i64>,
    pub size: Option<i64>,
    pub auth: String,
    pub kind: String,
}

/// SQL: the audit log has records of a device with the ID `?1`.
const ID_USED: &str = "(EXISTS(SELECT 1 FROM audit WHERE device_id=?1) OR EXISTS(SELECT 1 FROM audit WHERE peer_id=?1))";

/// What a user may see of the audit log and the device list.
#[derive(Debug, Clone)]
pub enum Scope {
    All,
    /// A non-admin: their own devices, and records naming them.
    User { id: i64, name: String },
}

impl Scope {
    pub fn of(u: &User) -> Scope {
        if u.is_admin() {
            Scope::All
        } else {
            Scope::User { id: u.id, name: u.name.clone() }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub category: Option<String>,
    /// Matches device, peer, user, IP, action or detail.
    pub q: Option<String>,
    pub device: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// Session type ([`AuditRow::kind`]), or `not_logged_in` for records
    /// with no account.
    pub kind: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

pub(crate) fn cut(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Hostname and username: the ones set in the console win over the reported ones.
pub(crate) const DEVICE_COLS: &str = "d.id, COALESCE(NULLIF(d.hostname_set, ''), d.hostname), d.os, COALESCE(NULLIF(d.username_set, ''), d.username), d.version, d.last_ip, d.created, d.last_seen, d.alias, d.note, d.owner, u.name, d.disabled, d.group_id, d.strategy";

pub(crate) fn device_row(r: &Row) -> rusqlite::Result<Device> {
    Ok(Device {
        id: r.get(0)?,
        hostname: r.get(1)?,
        os: r.get(2)?,
        username: r.get(3)?,
        version: r.get(4)?,
        last_ip: r.get(5)?,
        created: r.get(6)?,
        last_seen: r.get(7)?,
        alias: r.get(8)?,
        note: r.get(9)?,
        owner: r.get(10)?,
        owner_name: r.get(11)?,
        disabled: r.get::<_, i64>(12)? != 0,
        group: r.get(13)?,
        strategy: r.get(14)?,
    })
}

pub(crate) const USER_COLS: &str = "id, name, role, disabled, must_change, pw_hash, totp_secret, totp_last_step, created, last_login, group_id, email, email_verified, email_login, source, display_name, require_2fa";

pub(crate) fn user_row(r: &Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        name: r.get(1)?,
        role: Role::parse(&r.get::<_, String>(2)?).unwrap_or(Role::User),
        disabled: r.get::<_, i64>(3)? != 0,
        must_change: r.get::<_, i64>(4)? != 0,
        pw_hash: r.get(5)?,
        totp_secret: r.get(6)?,
        totp_last_step: r.get(7)?,
        created: r.get(8)?,
        last_login: r.get(9)?,
        group: r.get(10)?,
        email: r.get(11)?,
        email_verified: r.get::<_, i64>(12)? != 0,
        email_login: r.get::<_, i64>(13)? != 0,
        source: r.get(14)?,
        display_name: r.get(15)?,
        require_2fa: r.get::<_, i64>(16)? != 0,
    })
}

const TOKEN_COLS: &str = "id, user_id, kind, name, hint, created, expires, last_used, device_id, scopes";

fn token_row(r: &Row) -> rusqlite::Result<Token> {
    Ok(Token {
        id: r.get(0)?,
        user_id: r.get(1)?,
        kind: if r.get::<_, String>(2)? == "device" { TokenKind::Device } else { TokenKind::Api },
        name: r.get(3)?,
        hint: r.get(4)?,
        created: r.get(5)?,
        expires: r.get(6)?,
        last_used: r.get(7)?,
        device_id: r.get(8)?,
        scopes: r.get(9)?,
    })
}

const AUDIT_COLS: &str = "id, ts, category, action, device_id, peer_id, user, ip, session, detail, seconds, size, auth, kind, note";

fn audit_row(r: &Row) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        id: r.get(0)?,
        ts: r.get(1)?,
        category: r.get(2)?,
        action: r.get(3)?,
        device_id: r.get(4)?,
        peer_id: r.get(5)?,
        user: r.get(6)?,
        ip: r.get(7)?,
        session: r.get(8)?,
        detail: r.get(9)?,
        seconds: r.get(10)?,
        size: r.get(11)?,
        auth: r.get(12)?,
        kind: r.get(13)?,
        note: r.get(14)?,
    })
}

/// Add `col` to `table` unless it's there already.
pub(crate) fn add_column(c: &Connection, table: &str, col: &str, def: &str) -> Result<()> {
    let mut stmt = c.prepare(&format!("PRAGMA table_info({table})"))?;
    let have = stmt.query_map([], |r| r.get::<_, String>(1))?.filter_map(|r| r.ok()).any(|n| n == col);
    if !have {
        c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {def}"))?;
    }
    Ok(())
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let c = Connection::open(path)?;
        Self::migrate(&c)?;
        Ok(Db(Mutex::new(c)))
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        let c = Connection::open_in_memory().unwrap();
        Self::migrate(&c).unwrap();
        Db(Mutex::new(c))
    }

    fn migrate(c: &Connection) -> Result<()> {
        c.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS devices (
               id TEXT PRIMARY KEY,
               uuid TEXT UNIQUE NOT NULL,
               secret_hash TEXT NOT NULL,
               pubkey BLOB NOT NULL,
               hostname TEXT NOT NULL DEFAULT '',
               os TEXT NOT NULL DEFAULT '',
               username TEXT NOT NULL DEFAULT '',
               version TEXT NOT NULL DEFAULT '',
               last_ip TEXT NOT NULL DEFAULT '',
               created INTEGER NOT NULL,
               last_seen INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT UNIQUE NOT NULL COLLATE NOCASE,
               pw_hash TEXT NOT NULL,
               role TEXT NOT NULL DEFAULT 'user',
               disabled INTEGER NOT NULL DEFAULT 0,
               must_change INTEGER NOT NULL DEFAULT 0,
               totp_secret TEXT,
               totp_pending TEXT,
               totp_last_step INTEGER NOT NULL DEFAULT 0,
               created INTEGER NOT NULL,
               last_login INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS recovery_codes (
               user_id INTEGER NOT NULL,
               hash TEXT NOT NULL,
               PRIMARY KEY (user_id, hash)
             );
             CREATE TABLE IF NOT EXISTS tokens (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_id INTEGER NOT NULL,
               kind TEXT NOT NULL,
               name TEXT NOT NULL DEFAULT '',
               hash TEXT UNIQUE NOT NULL,
               hint TEXT NOT NULL DEFAULT '',
               created INTEGER NOT NULL,
               expires INTEGER,
               last_used INTEGER NOT NULL DEFAULT 0,
               device_id TEXT
             );
             CREATE TABLE IF NOT EXISTS web_sessions (
               hash TEXT PRIMARY KEY,
               user_id INTEGER NOT NULL,
               csrf TEXT NOT NULL,
               stage TEXT NOT NULL DEFAULT 'full',
               created INTEGER NOT NULL,
               expires INTEGER NOT NULL,
               ip TEXT NOT NULL DEFAULT '',
               flash TEXT
             );
             CREATE TABLE IF NOT EXISTS audit (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ts INTEGER NOT NULL,
               category TEXT NOT NULL,
               action TEXT NOT NULL,
               device_id TEXT NOT NULL DEFAULT '',
               peer_id TEXT NOT NULL DEFAULT '',
               user TEXT NOT NULL DEFAULT '',
               ip TEXT NOT NULL DEFAULT '',
               session TEXT NOT NULL DEFAULT '',
               detail TEXT NOT NULL DEFAULT '',
               seconds INTEGER,
               size INTEGER
             );
             CREATE INDEX IF NOT EXISTS audit_cat_ts ON audit (category, ts);
             CREATE INDEX IF NOT EXISTS audit_device ON audit (device_id);",
        )?;
        // Round 3 columns on the round 1 devices table.
        add_column(c, "devices", "alias", "TEXT NOT NULL DEFAULT ''")?;
        add_column(c, "devices", "note", "TEXT NOT NULL DEFAULT ''")?;
        add_column(c, "devices", "owner", "INTEGER")?;
        add_column(c, "devices", "disabled", "INTEGER NOT NULL DEFAULT 0")?;
        // Round 11: the audit log's Authentication and Type columns, and notes.
        add_column(c, "audit", "auth", "TEXT NOT NULL DEFAULT ''")?;
        add_column(c, "audit", "kind", "TEXT NOT NULL DEFAULT ''")?;
        add_column(c, "audit", "note", "TEXT NOT NULL DEFAULT ''")?;
        // Round 14: the audit log's searches (by computer, by time, by
        // session) and the retention clean-up use these instead of a scan.
        c.execute_batch(
            "CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts);
             CREATE INDEX IF NOT EXISTS audit_peer ON audit (peer_id);
             CREATE INDEX IF NOT EXISTS audit_session ON audit (session);
             CREATE INDEX IF NOT EXISTS devices_owner ON devices (owner);
             CREATE INDEX IF NOT EXISTS tokens_user ON tokens (user_id);
             CREATE INDEX IF NOT EXISTS tokens_device ON tokens (device_id);
             CREATE INDEX IF NOT EXISTS web_sessions_user ON web_sessions (user_id);",
        )?;
        add_column(c, "devices", "hostname_set", "TEXT NOT NULL DEFAULT ''")?;
        add_column(c, "devices", "username_set", "TEXT NOT NULL DEFAULT ''")?;
        // Round 4: groups, roles, access rules, strategies, address books.
        crate::store::migrate(c)?;
        // Round 5: single sign-on, LDAP and email.
        crate::idp::store::migrate(c)?;
        // Round 6: relay nodes.
        crate::relays::migrate(c)?;
        crate::custom::migrate(c)?;
        // Round 8: admin roles.
        crate::adminroles::migrate(c)?;
        Ok(())
    }

    // --- devices -------------------------------------------------------------------

    /// Find or create the device for `uuid`, checking its secret.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &self,
        uuid: &str,
        secret: &str,
        pubkey: &[u8],
        hostname: &str,
        os: &str,
        username: &str,
        version: &str,
        ip: &str,
    ) -> Result<RegisterOutcome> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let (hostname, os, username, version) = (cut(hostname, 128), cut(os, 32), cut(username, 128), cut(version, 32));
        let existing: Option<(String, String, i64)> = c
            .query_row("SELECT id, secret_hash, disabled FROM devices WHERE uuid=?1", [uuid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let (id, disabled) = match existing {
            Some((id, sh, disabled)) => {
                if !tether_proto::crypto::ct_eq(sh.as_bytes(), hash(secret).as_bytes()) {
                    return Ok(RegisterOutcome::BadSecret);
                }
                c.execute(
                    "UPDATE devices SET pubkey=?2, hostname=?3, os=?4, username=?5, version=?6, last_ip=?7, last_seen=?8 WHERE id=?1",
                    params![id, pubkey, hostname, os, username, version, ip, now],
                )?;
                (id, disabled != 0)
            }
            None => loop {
                let id = tether_proto::id::random_id();
                let taken: bool = c.query_row(&format!("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1) OR {ID_USED}"), [&id], |r| r.get(0))?;
                if taken {
                    continue;
                }
                c.execute(
                    "INSERT INTO devices (id, uuid, secret_hash, pubkey, hostname, os, username, version, last_ip, created, last_seen)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)",
                    params![id, uuid, hash(secret), pubkey, hostname, os, username, version, ip, now],
                )?;
                break (id, false);
            },
        };
        Ok(RegisterOutcome::Ok(Registered { id, disabled }))
    }

    /// A device registered with this uuid already.
    pub fn uuid_known(&self, uuid: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE uuid=?1)", [uuid], |r| r.get(0))?)
    }

    pub fn exists(&self, id: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)", [id], |r| r.get(0))?)
    }

    pub fn touch_device(&self, id: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE devices SET last_seen=?2 WHERE id=?1", params![id, crate::now() as i64])?;
        Ok(())
    }

    pub fn device(&self, id: &str) -> Result<Option<Device>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {DEVICE_COLS} FROM devices d LEFT JOIN users u ON u.id=d.owner WHERE d.id=?1"), [id], device_row)
            .optional()?)
    }

    pub fn devices(&self, scope: &Scope) -> Result<Vec<Device>> {
        let c = self.0.lock().unwrap();
        let (sql, owner) = match scope {
            Scope::All => (format!("SELECT {DEVICE_COLS} FROM devices d LEFT JOIN users u ON u.id=d.owner ORDER BY d.last_seen DESC"), None),
            Scope::User { id, .. } => (
                format!("SELECT {DEVICE_COLS} FROM devices d LEFT JOIN users u ON u.id=d.owner WHERE d.owner=?1 ORDER BY d.last_seen DESC"),
                Some(*id),
            ),
        };
        let mut stmt = c.prepare(&sql)?;
        let rows = match owner {
            Some(o) => stmt.query_map([o], device_row)?.collect::<rusqlite::Result<Vec<_>>>()?,
            None => stmt.query_map([], device_row)?.collect::<rusqlite::Result<Vec<_>>>()?,
        };
        Ok(rows)
    }

    pub fn set_device_info(&self, id: &str, alias: &str, note: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE devices SET alias=?2, note=?3 WHERE id=?1", params![id, cut(alias, 64), cut(note, 500)])?;
        Ok(())
    }

    /// Console-set username and hostname (empty: the reported ones).
    /// `None` keeps a name as it is; `""` goes back to the reported one.
    pub fn set_device_names(&self, id: &str, username: Option<&str>, hostname: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute(
            "UPDATE devices SET username_set=COALESCE(?2, username_set), hostname_set=COALESCE(?3, hostname_set) WHERE id=?1",
            params![id, username.map(|u| cut(u, 64)), hostname.map(|h| cut(h, 64))],
        )?;
        Ok(())
    }

    pub fn set_device_owner(&self, id: &str, owner: Option<i64>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE devices SET owner=?2 WHERE id=?1", params![id, owner])?;
        Ok(())
    }

    pub fn set_device_disabled(&self, id: &str, disabled: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE devices SET disabled=?2 WHERE id=?1", params![id, disabled as i64])?;
        Ok(())
    }

    /// Delete a device and the device-login tokens it used.
    pub fn delete_device(&self, id: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("DELETE FROM tokens WHERE kind='device' AND device_id=?1", [id])?;
        c.execute("DELETE FROM devices WHERE id=?1", [id])?;
        Ok(())
    }

    /// Give a device a new ID. Fails when the new one is taken, or the audit
    /// log has records of an earlier device with it.
    pub fn change_device_id(&self, old: &str, new: &str) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let taken: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)", [new], |r| r.get(0))?;
        if taken {
            bail!("that ID is taken");
        }
        // A deleted device's records keep its ID; a device taking it would
        // take over that history.
        if tx.query_row(&format!("SELECT {ID_USED}"), [new], |r| r.get(0))? {
            bail!("that ID is taken by an earlier device's records");
        }
        if tx.execute("UPDATE devices SET id=?2 WHERE id=?1", params![old, new])? == 0 {
            bail!("no such device");
        }
        tx.execute("UPDATE tokens SET device_id=?2 WHERE device_id=?1", params![old, new])?;
        // Keep the device's history together under its new ID.
        tx.execute("UPDATE audit SET device_id=?2 WHERE device_id=?1", params![old, new])?;
        tx.execute("UPDATE audit SET peer_id=?2 WHERE peer_id=?1", params![old, new])?;
        tx.commit()?;
        Ok(())
    }

    // --- users ---------------------------------------------------------------------

    pub fn user_count(&self) -> Result<i64> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
    }

    pub fn create_user(&self, name: &str, pw_hash: &str, role: Role, must_change: bool) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE name=?1)", [name], |r| r.get(0))?;
        if taken {
            bail!("that username is taken");
        }
        c.execute(
            "INSERT INTO users (name, pw_hash, role, must_change, created) VALUES (?1,?2,?3,?4,?5)",
            params![name, pw_hash, role.as_str(), must_change as i64, crate::now() as i64],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn user(&self, id: i64) -> Result<Option<User>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {USER_COLS} FROM users WHERE id=?1"), [id], user_row).optional()?)
    }

    pub fn user_by_name(&self, name: &str) -> Result<Option<User>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {USER_COLS} FROM users WHERE name=?1"), [name], user_row).optional()?)
    }

    pub fn users(&self) -> Result<Vec<User>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY name"))?;
        let rows = stmt.query_map([], user_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Number of enabled admins other than `except`.
    pub fn other_admins(&self, except: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id<>?1", [except], |r| r.get(0))?)
    }

    pub fn set_password(&self, id: i64, pw_hash: &str, must_change: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET pw_hash=?2, must_change=?3 WHERE id=?1", params![id, pw_hash, must_change as i64])?;
        Ok(())
    }

    pub fn set_role(&self, id: i64, role: Role) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET role=?2 WHERE id=?1", params![id, role.as_str()])?;
        Ok(())
    }

    /// Disable or enable a user. Disabling ends their console sessions.
    pub fn set_user_disabled(&self, id: i64, disabled: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET disabled=?2 WHERE id=?1", params![id, disabled as i64])?;
        if disabled {
            c.execute("DELETE FROM web_sessions WHERE user_id=?1", [id])?;
        }
        Ok(())
    }

    pub fn delete_user(&self, id: i64) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM tokens WHERE user_id=?1", [id])?;
        tx.execute("DELETE FROM web_sessions WHERE user_id=?1", [id])?;
        tx.execute("DELETE FROM recovery_codes WHERE user_id=?1", [id])?;
        tx.execute("UPDATE devices SET owner=NULL WHERE owner=?1", [id])?;
        crate::store::forget_user(&tx, id)?;
        crate::adminroles::forget_user(&tx, id)?;
        crate::idp::store::forget_user(&tx, id)?;
        tx.execute("DELETE FROM users WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn touch_login(&self, id: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET last_login=?2 WHERE id=?1", params![id, crate::now() as i64])?;
        Ok(())
    }

    // --- two-step verification -------------------------------------------------------

    /// A secret shown as a QR code, waiting for the first code to confirm it.
    pub fn set_totp_pending(&self, id: i64, secret: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET totp_pending=?2 WHERE id=?1", params![id, secret])?;
        Ok(())
    }

    pub fn totp_pending(&self, id: i64) -> Result<Option<String>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT totp_pending FROM users WHERE id=?1", [id], |r| r.get(0)).optional()?.flatten())
    }

    /// Turn two-step verification on with `secret` and new recovery codes
    /// (hashes), or off with `None`.
    pub fn set_totp(&self, id: i64, secret: Option<&str>, last_step: i64, recovery_hashes: &[String]) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute(
            "UPDATE users SET totp_secret=?2, totp_pending=NULL, totp_last_step=?3 WHERE id=?1",
            params![id, secret, last_step],
        )?;
        tx.execute("DELETE FROM recovery_codes WHERE user_id=?1", [id])?;
        for h in recovery_hashes {
            tx.execute("INSERT OR IGNORE INTO recovery_codes (user_id, hash) VALUES (?1,?2)", params![id, h])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Record the step of an accepted code; false if a newer one was used
    /// in the meantime (a race between two logins with one code).
    pub fn use_totp_step(&self, id: i64, step: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("UPDATE users SET totp_last_step=?2 WHERE id=?1 AND totp_last_step<?2", params![id, step])? == 1)
    }

    pub fn replace_recovery_codes(&self, id: i64, hashes: &[String]) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM recovery_codes WHERE user_id=?1", [id])?;
        for h in hashes {
            tx.execute("INSERT OR IGNORE INTO recovery_codes (user_id, hash) VALUES (?1,?2)", params![id, h])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Use up a recovery code (its hash); true if it was there.
    pub fn use_recovery_code(&self, id: i64, hash: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM recovery_codes WHERE user_id=?1 AND hash=?2", params![id, hash])? == 1)
    }

    pub fn recovery_left(&self, id: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM recovery_codes WHERE user_id=?1", [id], |r| r.get(0))?)
    }

    // --- tokens --------------------------------------------------------------------

    pub fn create_token(&self, user_id: i64, kind: TokenKind, name: &str, hash: &str, hint: &str, expires: Option<i64>, device_id: Option<&str>) -> Result<i64> {
        let c = self.0.lock().unwrap();
        c.execute(
            "INSERT INTO tokens (user_id, kind, name, hash, hint, created, expires, device_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![user_id, kind.as_str(), cut(name, 64), hash, hint, crate::now() as i64, expires, device_id],
        )?;
        Ok(c.last_insert_rowid())
    }

    /// The token with this hash, if it's of `kind`, not expired and its user
    /// is enabled. Marks it used.
    pub fn check_token(&self, hash: &str, kind: TokenKind) -> Result<Option<(Token, User)>> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let tok = c
            .query_row(&format!("SELECT {TOKEN_COLS} FROM tokens WHERE hash=?1 AND kind=?2"), params![hash, kind.as_str()], token_row)
            .optional()?;
        let Some(tok) = tok else { return Ok(None) };
        if tok.expires.is_some_and(|e| e <= now) {
            return Ok(None);
        }
        let user = c.query_row(&format!("SELECT {USER_COLS} FROM users WHERE id=?1"), [tok.user_id], user_row).optional()?;
        let Some(user) = user.filter(|u| !u.disabled) else { return Ok(None) };
        if now - tok.last_used > 60 {
            c.execute("UPDATE tokens SET last_used=?2 WHERE id=?1", params![tok.id, now])?;
        }
        Ok(Some((tok, user)))
    }

    pub fn tokens(&self, user_id: i64) -> Result<Vec<Token>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {TOKEN_COLS} FROM tokens WHERE user_id=?1 ORDER BY created DESC"))?;
        let rows = stmt.query_map([user_id], token_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn token(&self, id: i64) -> Result<Option<Token>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {TOKEN_COLS} FROM tokens WHERE id=?1"), [id], token_row).optional()?)
    }

    pub fn set_token_device(&self, id: i64, device_id: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE tokens SET device_id=?2 WHERE id=?1", params![id, device_id])?;
        Ok(())
    }

    /// Device-login tokens a device used (it logs in again, or is deleted).
    pub fn delete_device_tokens(&self, device_id: &str) -> Result<Vec<i64>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare("SELECT id FROM tokens WHERE kind='device' AND device_id=?1")?;
        let ids = stmt.query_map([device_id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
        c.execute("DELETE FROM tokens WHERE kind='device' AND device_id=?1", [device_id])?;
        Ok(ids)
    }

    /// Logs every app out of a user's account: their device logins go.
    pub fn delete_user_device_tokens(&self, user_id: i64) -> Result<usize> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM tokens WHERE kind='device' AND user_id=?1", [user_id])?)
    }

    pub fn set_token_scopes(&self, id: i64, scopes: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE tokens SET scopes=?2 WHERE id=?1", params![id, scopes])?;
        Ok(())
    }

    pub fn set_require_2fa(&self, user_id: i64, on: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET require_2fa=?2 WHERE id=?1", params![user_id, on as i64])?;
        Ok(())
    }

    /// Device-login tokens made before `before` (for the two-step expiry).
    pub fn device_tokens_created_before(&self, before: i64) -> Result<Vec<Token>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {TOKEN_COLS} FROM tokens WHERE kind='device' AND created<=?1"))?;
        let rows = stmt.query_map([before], token_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_token(&self, id: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("DELETE FROM tokens WHERE id=?1", [id])?;
        Ok(())
    }

    // --- console sessions --------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_web_session(&self, hash: &str, user_id: i64, csrf: &str, stage: &str, ttl: i64, ip: &str, after: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        c.execute("DELETE FROM web_sessions WHERE expires<?1", [now])?;
        c.execute(
            "INSERT INTO web_sessions (hash, user_id, csrf, stage, created, expires, ip, after) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![hash, user_id, csrf, stage, now, now + ttl, ip, after],
        )?;
        Ok(())
    }

    /// A live session; pushes its expiry `ttl` seconds out (idle timeout),
    /// never past `max_age` from its start. A session still waiting for its
    /// second step is never pushed out and ends `SECOND_STEP_TTL` after it
    /// started, whatever the caller asks.
    pub fn web_session(&self, hash: &str, ttl: i64, max_age: i64) -> Result<Option<WebSession>> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        type Row = (i64, String, String, i64, i64, Option<String>, Option<String>);
        let row: Option<Row> = c
            .query_row("SELECT user_id, csrf, stage, created, expires, flash, after FROM web_sessions WHERE hash=?1", [hash], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
            })
            .optional()?;
        let Some((user_id, csrf, stage, created, expires, flash, after)) = row else { return Ok(None) };
        let (ttl, max_age) = if stage == "full" { (ttl, max_age) } else { (0, max_age.min(crate::web::SECOND_STEP_TTL)) };
        if expires <= now || now - created > max_age {
            c.execute("DELETE FROM web_sessions WHERE hash=?1", [hash])?;
            return Ok(None);
        }
        if expires - now < ttl - 60 {
            c.execute("UPDATE web_sessions SET expires=?2 WHERE hash=?1", params![hash, now + ttl])?;
        }
        Ok(Some(WebSession { user_id, csrf, stage, flash, after }))
    }

    pub fn delete_web_session(&self, hash: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("DELETE FROM web_sessions WHERE hash=?1", [hash])?;
        Ok(())
    }

    /// Sign a user out everywhere except, optionally, one session.
    pub fn delete_web_sessions(&self, user_id: i64, keep: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("DELETE FROM web_sessions WHERE user_id=?1 AND hash<>?2", params![user_id, keep.unwrap_or("")])?;
        Ok(())
    }

    /// A message shown once on the next page ("Saved", "Wrong code", ...).
    pub fn set_flash(&self, hash: &str, flash: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE web_sessions SET flash=?2 WHERE hash=?1", params![hash, flash])?;
        Ok(())
    }

    // --- audit log -------------------------------------------------------------------

    /// Delete audit entries older than `before` (Unix seconds).
    pub fn prune_audit(&self, before: i64) -> Result<usize> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM audit WHERE ts < ?1", [before])?)
    }

    pub fn audit(&self, a: NewAudit) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute(
            "INSERT INTO audit (ts, category, action, device_id, peer_id, user, ip, session, detail, seconds, size, auth, kind) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                crate::now() as i64,
                a.category,
                cut(&a.action, 64),
                cut(&a.device_id, 32),
                cut(&a.peer_id, 64),
                cut(&a.user, 64),
                cut(&a.ip, 64),
                cut(&a.session, 64),
                cut(&a.detail, 1000),
                a.seconds,
                a.size,
                cut(&a.auth, 120),
                cut(&a.kind, 32)
            ],
        )?;
        Ok(())
    }

    /// Write (or clear) an admin's note on one audit record.
    pub fn set_audit_note(&self, id: i64, note: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("UPDATE audit SET note=?1 WHERE id=?2", params![cut(note.trim(), 1000), id])? > 0)
    }

    /// One audit record, if `scope` may see it.
    pub fn audit_row(&self, scope: &Scope, id: i64) -> Result<Option<AuditRow>> {
        let c = self.0.lock().unwrap();
        let row = c.query_row(&format!("SELECT {AUDIT_COLS} FROM audit WHERE id=?1"), [id], audit_row).optional()?;
        let owner_of = |d: &str| -> rusqlite::Result<Option<i64>> { c.query_row("SELECT owner FROM devices WHERE id=?1", [d], |r| r.get(0)).optional().map(|o| o.flatten()) };
        let since = |u: i64| -> rusqlite::Result<i64> { Ok(c.query_row("SELECT created FROM users WHERE id=?1", [u], |r| r.get(0)).optional()?.unwrap_or(0)) };
        Ok(match (row, scope) {
            (Some(r), Scope::All) => Some(r),
            (Some(r), Scope::User { id, name }) => ((r.user == *name && r.ts >= since(*id)?) || owner_of(&r.device_id)? == Some(*id)).then_some(r),
            (None, _) => None,
        })
    }

    /// The files copied most often (file log, newest `days`): path, times, bytes.
    pub fn top_files(&self, scope: &Scope, days: i64, n: usize) -> Result<Vec<(String, i64, i64)>> {
        let rows = self.audit_rows(scope, &AuditFilter { category: Some("file".into()), since: Some(crate::now() as i64 - days * 86_400), limit: 10_000, ..Default::default() })?;
        let mut m: std::collections::HashMap<String, (i64, i64)> = std::collections::HashMap::new();
        for r in rows {
            let e = m.entry(r.detail).or_default();
            e.0 += 1;
            e.1 += r.size.unwrap_or(0);
        }
        let mut v: Vec<(String, i64, i64)> = m.into_iter().map(|(p, (k, b))| (p, k, b)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        Ok(v)
    }

    /// The host of a session that `controller` started (from the audit log's
    /// start entry, at most `days` old).
    pub fn session_host(&self, session: &str, controller: &str, days: i64) -> Result<Option<String>> {
        let c = self.0.lock().unwrap();
        let since = crate::now() as i64 - days * 86400;
        Ok(c.query_row(
            // `+` keeps SQLite on the session index (category's matches far more rows).
            "SELECT device_id FROM audit WHERE +category = 'conn' AND action = 'start' AND session = ?1 AND peer_id = ?2 AND +ts >= ?3 ORDER BY id DESC LIMIT 1",
            params![session, controller, since],
            |r| r.get(0),
        )
        .optional()?)
    }

    pub fn audit_rows(&self, scope: &Scope, f: &AuditFilter) -> Result<Vec<AuditRow>> {
        let c = self.0.lock().unwrap();
        let mut sql = format!("SELECT {AUDIT_COLS} FROM audit WHERE 1=1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        // Append a condition with one `?`, numbered after the arguments so far.
        fn push(sql: &mut String, args: &mut Vec<rusqlite::types::Value>, cond: &str, v: rusqlite::types::Value) {
            args.push(v);
            sql.push_str(&cond.replace('?', &format!("?{}", args.len())));
        }
        if let Scope::User { id, name } = scope {
            push(&mut sql, &mut args, " AND (device_id IN (SELECT id FROM devices WHERE owner=?)", (*id).into());
            push(&mut sql, &mut args, " OR (user=?", name.clone().into());
            // Records naming them since their account exists, not those of
            // an earlier user with the same name.
            push(&mut sql, &mut args, " AND ts >= COALESCE((SELECT created FROM users WHERE id=?), 0)))", (*id).into());
        }
        if let Some(cat) = &f.category {
            push(&mut sql, &mut args, " AND category=?", cat.clone().into());
        }
        if let Some(d) = f.device.as_deref().filter(|d| !d.is_empty()) {
            push(&mut sql, &mut args, " AND (device_id=? ", d.to_string().into());
            push(&mut sql, &mut args, " OR peer_id=?)", d.to_string().into());
        }
        if let Some(q) = f.q.as_deref().filter(|q| !q.is_empty()) {
            let like = format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            args.push(like.into());
            let n = args.len();
            let cols = ["device_id", "peer_id", "user", "ip", "action", "detail"];
            let ors: Vec<String> = cols.iter().map(|c| format!("{c} LIKE ?{n} ESCAPE '\\'")).collect();
            sql.push_str(&format!(" AND ({})", ors.join(" OR ")));
        }
        match f.kind.as_deref() {
            None | Some("") => {}
            Some("not_logged_in") => sql.push_str(" AND user=''"),
            Some(k) => push(&mut sql, &mut args, " AND kind=?", k.to_string().into()),
        }
        if let Some(s) = f.since {
            push(&mut sql, &mut args, " AND ts>=?", s.into());
        }
        if let Some(u) = f.until {
            push(&mut sql, &mut args, " AND ts<?", u.into());
        }
        sql.push_str(&format!(" ORDER BY id DESC LIMIT {} OFFSET {}", f.limit.clamp(1, 10_000), f.offset.min(i64::MAX as usize)));
        let mut stmt = c.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), audit_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_host_for_its_controller_only() {
        let db = Db::memory();
        db.audit(NewAudit { category: "conn", action: "start".into(), device_id: "111".into(), peer_id: "222".into(), session: "s1".into(), ..Default::default() }).unwrap();
        assert_eq!(db.session_host("s1", "222", 7).unwrap().as_deref(), Some("111"));
        assert_eq!(db.session_host("s1", "333", 7).unwrap(), None, "another device didn't run it");
        assert_eq!(db.session_host("s2", "222", 7).unwrap(), None);
    }

    #[test]
    fn audit_types_and_notes() {
        let db = Db::memory();
        db.audit(NewAudit { category: "conn", action: "start".into(), device_id: "111".into(), kind: "terminal".into(), auth: "permanent_password,two_step".into(), user: "bob".into(), ..Default::default() }).unwrap();
        db.audit(NewAudit { category: "conn", action: "start".into(), device_id: "111".into(), kind: "control".into(), ..Default::default() }).unwrap();
        let f = |k: &str| AuditFilter { kind: Some(k.into()), limit: 10, ..Default::default() };
        let t = db.audit_rows(&Scope::All, &f("terminal")).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].auth, "permanent_password,two_step");
        let anon = db.audit_rows(&Scope::All, &f("not_logged_in")).unwrap();
        assert_eq!((anon.len(), anon[0].kind.as_str()), (1, "control"));
        assert!(db.set_audit_note(t[0].id, "  checked with Bob  ").unwrap());
        assert_eq!(db.audit_row(&Scope::All, t[0].id).unwrap().unwrap().note, "checked with Bob");
        let carol = Scope::User { id: 9, name: "carol".into() };
        assert!(db.audit_row(&carol, t[0].id).unwrap().is_none(), "not hers to see");
        assert!(db.audit_row(&Scope::User { id: 9, name: "bob".into() }, t[0].id).unwrap().is_some());
    }

    #[test]
    fn users_tokens_audit() {
        let db = Db::memory();
        let a = db.create_user("admin", "h", Role::Admin, true).unwrap();
        assert!(db.create_user("ADMIN", "h", Role::User, false).is_err(), "names are case-insensitive");
        let b = db.create_user("bob", "h", Role::User, false).unwrap();
        assert_eq!(db.other_admins(a).unwrap(), 0);
        assert_eq!(db.other_admins(b).unwrap(), 1);
        assert!(db.user_by_name("Bob").unwrap().is_some());

        let (_, h) = crate::auth::new_token(crate::auth::API_PREFIX);
        db.create_token(b, TokenKind::Api, "ci", &h, "tth_abc", Some(crate::now() as i64 + 60), None).unwrap();
        assert!(db.check_token(&h, TokenKind::Api).unwrap().is_some());
        assert!(db.check_token(&h, TokenKind::Device).unwrap().is_none(), "kinds don't mix");
        db.set_user_disabled(b, true).unwrap();
        assert!(db.check_token(&h, TokenKind::Api).unwrap().is_none(), "disabled users' tokens stop working");
        db.set_user_disabled(b, false).unwrap();
        let (_, h2) = crate::auth::new_token(crate::auth::API_PREFIX);
        db.create_token(b, TokenKind::Api, "old", &h2, "x", Some(1), None).unwrap();
        assert!(db.check_token(&h2, TokenKind::Api).unwrap().is_none(), "expired");

        db.register("u1", "secretsecretsecret", &[0; 32], "pc", "linux", "bob", "0.1", "1.2.3.4").unwrap();
        let dev = db.devices(&Scope::All).unwrap().remove(0);
        db.set_device_owner(&dev.id, Some(b)).unwrap();
        db.audit(NewAudit { category: "conn", action: "start".into(), device_id: dev.id.clone(), ..Default::default() }).unwrap();
        db.audit(NewAudit { category: "console", action: "login".into(), user: "admin".into(), ..Default::default() }).unwrap();
        let bob = Scope::User { id: b, name: "bob".into() };
        assert_eq!(db.devices(&bob).unwrap().len(), 1);
        let f = AuditFilter { limit: 100, ..Default::default() };
        assert_eq!(db.audit_rows(&Scope::All, &f).unwrap().len(), 2);
        assert_eq!(db.audit_rows(&bob, &f).unwrap().len(), 1);
        let q = AuditFilter { q: Some("logi".into()), limit: 100, ..Default::default() };
        assert_eq!(db.audit_rows(&Scope::All, &q).unwrap().len(), 1);
        let q = AuditFilter { q: Some("%".into()), limit: 100, ..Default::default() };
        assert_eq!(db.audit_rows(&Scope::All, &q).unwrap().len(), 0, "% is literal");

        db.change_device_id(&dev.id, "office-pc").unwrap();
        assert_eq!(db.audit_rows(&bob, &f).unwrap()[0].device_id, "office-pc");
        db.register("u2", "secretsecretsecret", &[0; 32], "pc2", "linux", "x", "0.1", "1.2.3.4").unwrap();
        let other = db.devices(&Scope::All).unwrap().into_iter().find(|d| d.id != "office-pc").unwrap();
        assert!(db.change_device_id(&other.id, "office-pc").is_err(), "taken");

        db.delete_user(b).unwrap();
        assert!(db.device("office-pc").unwrap().unwrap().owner.is_none());
    }

    /// A new user with a deleted user's name doesn't see that user's records.
    #[test]
    fn reused_names_dont_inherit_history() {
        let db = Db::memory();
        let old = db.create_user("carol", "h", Role::User, false).unwrap();
        db.audit(NewAudit { category: "console", action: "login".into(), user: "carol".into(), detail: "the first carol".into(), ..Default::default() }).unwrap();
        db.0.lock().unwrap().execute("UPDATE audit SET ts=ts-100", []).unwrap();
        db.0.lock().unwrap().execute("UPDATE users SET created=created-200 WHERE id=?1", [old]).unwrap();
        let first = Scope::User { id: old, name: "carol".into() };
        let f = AuditFilter { limit: 100, ..Default::default() };
        let row = db.audit_rows(&first, &f).unwrap().remove(0);
        db.delete_user(old).unwrap();
        let new = db.create_user("carol", "h", Role::User, false).unwrap();
        let second = Scope::User { id: new, name: "carol".into() };
        assert!(db.audit_rows(&second, &f).unwrap().is_empty());
        assert!(db.audit_row(&second, row.id).unwrap().is_none());
        db.audit(NewAudit { category: "console", action: "login".into(), user: "carol".into(), ..Default::default() }).unwrap();
        assert_eq!(db.audit_rows(&second, &f).unwrap().len(), 1, "her own records");
    }

    #[test]
    fn huge_audit_offset_is_an_empty_page() {
        let db = Db::memory();
        db.audit(NewAudit { category: "conn", action: "start".into(), ..Default::default() }).unwrap();
        let f = AuditFilter { limit: 10, offset: usize::MAX, ..Default::default() };
        assert!(db.audit_rows(&Scope::All, &f).unwrap().is_empty());
    }
}
