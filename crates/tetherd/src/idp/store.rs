//! SQLite storage for round 5: sign-in providers (OIDC and GitHub), the
//! identities linked to users, sign-ins in progress, the apps' browser
//! sign-ins, emailed codes and password reset links.
//!
//! Secrets (a provider's client secret, the LDAP bind password, the SMTP
//! password) are stored here so the server can use them, and are never put
//! in anything that is serialized or shown back.

use crate::db::{add_column, cut, user_row, Db, User, USER_COLS};
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub fn migrate(c: &Connection) -> Result<()> {
    add_column(c, "users", "email", "TEXT NOT NULL DEFAULT ''")?;
    add_column(c, "users", "email_verified", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(c, "users", "email_login", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(c, "users", "source", "TEXT NOT NULL DEFAULT 'local'")?;
    add_column(c, "users", "display_name", "TEXT NOT NULL DEFAULT ''")?;
    add_column(c, "users", "require_2fa", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(c, "tokens", "scopes", "TEXT")?;
    add_column(c, "web_sessions", "after", "TEXT")?;
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS sso_providers (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           slug TEXT UNIQUE NOT NULL COLLATE NOCASE,
           kind TEXT NOT NULL,
           name TEXT NOT NULL,
           label TEXT NOT NULL DEFAULT '',
           enabled INTEGER NOT NULL DEFAULT 1,
           issuer TEXT NOT NULL DEFAULT '',
           api_base TEXT NOT NULL DEFAULT '',
           client_id TEXT NOT NULL DEFAULT '',
           client_secret TEXT NOT NULL DEFAULT '',
           scopes TEXT NOT NULL DEFAULT '',
           domains TEXT NOT NULL DEFAULT '',
           orgs TEXT NOT NULL DEFAULT '',
           auto_create INTEGER NOT NULL DEFAULT 0,
           link_email INTEGER NOT NULL DEFAULT 0,
           default_group INTEGER,
           created INTEGER NOT NULL,
           updated INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS identities (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           user_id INTEGER NOT NULL,
           provider INTEGER NOT NULL,
           subject TEXT NOT NULL,
           email TEXT NOT NULL DEFAULT '',
           name TEXT NOT NULL DEFAULT '',
           created INTEGER NOT NULL,
           last_used INTEGER NOT NULL DEFAULT 0,
           UNIQUE (provider, subject),
           UNIQUE (provider, user_id)
         );
         CREATE TABLE IF NOT EXISTS sso_states (
           hash TEXT PRIMARY KEY,
           provider INTEGER NOT NULL,
           nonce TEXT NOT NULL,
           verifier TEXT NOT NULL,
           browser TEXT NOT NULL,
           purpose TEXT NOT NULL,
           user_id INTEGER,
           device TEXT,
           redirect_uri TEXT NOT NULL,
           ip TEXT NOT NULL DEFAULT '',
           expires INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS device_logins (
           hash TEXT PRIMARY KEY,
           poll TEXT UNIQUE NOT NULL,
           device_id TEXT NOT NULL,
           device_name TEXT NOT NULL DEFAULT '',
           code TEXT NOT NULL,
           provider INTEGER NOT NULL,
           user_id INTEGER,
           status TEXT NOT NULL DEFAULT 'pending',
           error TEXT NOT NULL DEFAULT '',
           created INTEGER NOT NULL,
           expires INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS email_codes (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           user_id INTEGER NOT NULL,
           purpose TEXT NOT NULL,
           email TEXT NOT NULL,
           salt TEXT NOT NULL,
           hash TEXT NOT NULL,
           attempts INTEGER NOT NULL DEFAULT 0,
           created INTEGER NOT NULL,
           expires INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS reset_tokens (
           hash TEXT PRIMARY KEY,
           user_id INTEGER NOT NULL,
           created INTEGER NOT NULL,
           expires INTEGER NOT NULL
         );",
    )?;
    Ok(())
}

/// Clean up after a deleted user (inside its transaction): linked accounts
/// (so the same person can sign in again as a new user), emailed codes,
/// reset links and sign-ins in progress.
pub fn forget_user(tx: &rusqlite::Transaction, id: i64) -> Result<()> {
    for table in ["identities", "email_codes", "reset_tokens", "sso_states", "device_logins"] {
        tx.execute(&format!("DELETE FROM {table} WHERE user_id=?1"), [id])?;
    }
    Ok(())
}

/// What kind of sign-in a provider is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Any OpenID Connect provider (Google, Microsoft Entra, Okta, Keycloak...).
    Oidc,
    /// GitHub or GitHub Enterprise Server (OAuth 2, not OIDC).
    Github,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Oidc => "oidc",
            Kind::Github => "github",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "oidc" => Some(Kind::Oidc),
            "github" => Some(Kind::Github),
            _ => None,
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Kind::Oidc => "OpenID Connect",
            Kind::Github => "GitHub",
        }
    }
}

/// A sign-in provider. `client_secret` is never serialized.
#[derive(Debug, Clone, Serialize)]
pub struct Provider {
    pub id: i64,
    /// Used in URLs: `/auth/<kind>/<slug>/callback`.
    pub slug: String,
    pub kind: Kind,
    pub name: String,
    /// Button text ("Sign in with ..."); the name when empty.
    pub label: String,
    pub enabled: bool,
    /// OIDC: the issuer URL. GitHub: the web address (https://github.com).
    pub issuer: String,
    /// GitHub: the API address (https://api.github.com).
    pub api_base: String,
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret: String,
    pub secret_set: bool,
    pub scopes: String,
    /// Only emails in these domains may sign in (empty: any).
    pub domains: Vec<String>,
    /// GitHub: only members of these organizations (empty: anyone).
    pub orgs: Vec<String>,
    /// Make a Tether user at the first sign-in.
    pub auto_create: bool,
    /// Link to an existing user with the same verified email.
    pub link_email: bool,
    /// User group for users it makes (`None`: Default).
    pub default_group: Option<i64>,
    pub created: i64,
    pub updated: i64,
}

impl Provider {
    pub fn button(&self) -> String {
        if self.label.trim().is_empty() {
            format!("Sign in with {}", self.name)
        } else {
            self.label.clone()
        }
    }
    pub fn callback_path(&self) -> String {
        format!("/auth/{}/{}/callback", self.kind.as_str(), self.slug)
    }
    pub fn start_path(&self) -> String {
        format!("/auth/{}/{}/start", self.kind.as_str(), self.slug)
    }
    /// The `source` of users it makes.
    pub fn source(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.slug)
    }
    /// Is this email's domain allowed?
    pub fn domain_ok(&self, email: &str) -> bool {
        if self.domains.is_empty() {
            return true;
        }
        let Some((_, d)) = email.rsplit_once('@') else { return false };
        self.domains.iter().any(|x| x.eq_ignore_ascii_case(d))
    }
}

/// The fields of a provider an admin sets. `client_secret: None` keeps the
/// stored one.
#[derive(Debug, Clone, Default)]
pub struct ProviderInput {
    pub slug: String,
    pub kind: Option<Kind>,
    pub name: String,
    pub label: String,
    pub enabled: bool,
    pub issuer: String,
    pub api_base: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: String,
    pub domains: Vec<String>,
    pub orgs: Vec<String>,
    pub auto_create: bool,
    pub link_email: bool,
    pub default_group: Option<i64>,
}

const PROVIDER_COLS: &str =
    "id, slug, kind, name, label, enabled, issuer, api_base, client_id, client_secret, scopes, domains, orgs, auto_create, link_email, default_group, created, updated";

fn list(s: &str) -> Vec<String> {
    s.split([',', '\n', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

fn provider_row(r: &rusqlite::Row) -> rusqlite::Result<Provider> {
    let secret: String = r.get(9)?;
    Ok(Provider {
        id: r.get(0)?,
        slug: r.get(1)?,
        kind: Kind::parse(&r.get::<_, String>(2)?).unwrap_or(Kind::Oidc),
        name: r.get(3)?,
        label: r.get(4)?,
        enabled: r.get::<_, i64>(5)? != 0,
        issuer: r.get(6)?,
        api_base: r.get(7)?,
        client_id: r.get(8)?,
        secret_set: !secret.is_empty(),
        client_secret: secret,
        scopes: r.get(10)?,
        domains: list(&r.get::<_, String>(11)?),
        orgs: list(&r.get::<_, String>(12)?),
        auto_create: r.get::<_, i64>(13)? != 0,
        link_email: r.get::<_, i64>(14)? != 0,
        default_group: r.get(15)?,
        created: r.get(16)?,
        updated: r.get(17)?,
    })
}

/// An identity at a provider, linked to a user.
#[derive(Debug, Clone, Serialize)]
pub struct Identity {
    pub id: i64,
    pub user_id: i64,
    pub provider: i64,
    pub provider_name: String,
    pub kind: Kind,
    /// The provider's ID for the person (OIDC `sub`, GitHub's numeric user ID).
    pub subject: String,
    pub email: String,
    /// The name or login the provider gave.
    pub name: String,
    pub created: i64,
    pub last_used: i64,
}

const IDENTITY_COLS: &str = "i.id, i.user_id, i.provider, p.name, p.kind, i.subject, i.email, i.name, i.created, i.last_used";

fn identity_row(r: &rusqlite::Row) -> rusqlite::Result<Identity> {
    Ok(Identity {
        id: r.get(0)?,
        user_id: r.get(1)?,
        provider: r.get(2)?,
        provider_name: r.get(3)?,
        kind: Kind::parse(&r.get::<_, String>(4)?).unwrap_or(Kind::Oidc),
        subject: r.get(5)?,
        email: r.get(6)?,
        name: r.get(7)?,
        created: r.get(8)?,
        last_used: r.get(9)?,
    })
}

/// A sign-in on its way through a provider (the `state` parameter's row).
#[derive(Debug, Clone)]
pub struct SsoState {
    pub provider: i64,
    pub nonce: String,
    pub verifier: String,
    /// Hash of the cookie that ties the flow to the browser that started it.
    pub browser: String,
    /// `login`, `link` or `device`.
    pub purpose: String,
    /// The signed-in user who is linking an identity.
    pub user_id: Option<i64>,
    /// The app's browser sign-in this belongs to (hash).
    pub device: Option<String>,
    pub redirect_uri: String,
    pub ip: String,
}

/// An app's sign-in through the browser.
#[derive(Debug, Clone)]
pub struct DeviceLogin {
    pub hash: String,
    pub device_id: String,
    pub device_name: String,
    pub code: String,
    pub provider: i64,
    pub user_id: Option<i64>,
    /// `pending`, `done` or `failed`.
    pub status: String,
    pub error: String,
    pub expires: i64,
}

const DEVICE_LOGIN_COLS: &str = "hash, device_id, device_name, code, provider, user_id, status, error, expires";

fn device_login_row(r: &rusqlite::Row) -> rusqlite::Result<DeviceLogin> {
    Ok(DeviceLogin {
        hash: r.get(0)?,
        device_id: r.get(1)?,
        device_name: r.get(2)?,
        code: r.get(3)?,
        provider: r.get(4)?,
        user_id: r.get(5)?,
        status: r.get(6)?,
        error: r.get(7)?,
        expires: r.get(8)?,
    })
}

/// Result of checking an emailed code.
#[derive(Debug, PartialEq, Eq)]
pub enum CodeCheck {
    /// Right; the code is used up. Carries the address it was sent to.
    Ok(String),
    Wrong,
    /// No code waiting (never sent, expired, used, or too many wrong tries).
    Missing,
}

/// Wrong tries before an emailed code stops working.
pub const CODE_TRIES: i64 = 5;

fn salted(salt: &str, code: &str) -> String {
    hex::encode(Sha256::digest(format!("{salt}:{code}").as_bytes()))
}

impl Db {
    // --- providers ------------------------------------------------------------------

    pub fn providers(&self) -> Result<Vec<Provider>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {PROVIDER_COLS} FROM sso_providers ORDER BY name"))?;
        let rows = stmt.query_map([], provider_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn provider(&self, id: i64) -> Result<Option<Provider>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {PROVIDER_COLS} FROM sso_providers WHERE id=?1"), [id], provider_row).optional()?)
    }

    pub fn provider_by_slug(&self, slug: &str) -> Result<Option<Provider>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {PROVIDER_COLS} FROM sso_providers WHERE slug=?1"), [slug], provider_row).optional()?)
    }

    pub fn create_provider(&self, p: &ProviderInput) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM sso_providers WHERE slug=?1)", [&p.slug], |r| r.get(0))?;
        if taken {
            bail!("taken");
        }
        let now = crate::now() as i64;
        c.execute(
            &format!("INSERT INTO sso_providers ({}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?16)", &PROVIDER_COLS[4..]),
            params![
                p.slug,
                p.kind.unwrap_or(Kind::Oidc).as_str(),
                cut(&p.name, 64),
                cut(&p.label, 64),
                p.enabled as i64,
                cut(&p.issuer, 300),
                cut(&p.api_base, 300),
                cut(&p.client_id, 300),
                p.client_secret.as_deref().unwrap_or(""),
                cut(&p.scopes, 300),
                p.domains.join(","),
                p.orgs.join(","),
                p.auto_create as i64,
                p.link_email as i64,
                p.default_group,
                now
            ],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn update_provider(&self, id: i64, p: &ProviderInput) -> Result<()> {
        let c = self.0.lock().unwrap();
        let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM sso_providers WHERE slug=?1 AND id<>?2)", params![p.slug, id], |r| r.get(0))?;
        if taken {
            bail!("taken");
        }
        c.execute(
            "UPDATE sso_providers SET slug=?2, name=?3, label=?4, enabled=?5, issuer=?6, api_base=?7, client_id=?8, scopes=?9,
               domains=?10, orgs=?11, auto_create=?12, link_email=?13, default_group=?14, updated=?15 WHERE id=?1",
            params![
                id,
                p.slug,
                cut(&p.name, 64),
                cut(&p.label, 64),
                p.enabled as i64,
                cut(&p.issuer, 300),
                cut(&p.api_base, 300),
                cut(&p.client_id, 300),
                cut(&p.scopes, 300),
                p.domains.join(","),
                p.orgs.join(","),
                p.auto_create as i64,
                p.link_email as i64,
                p.default_group,
                crate::now() as i64
            ],
        )?;
        if let Some(s) = &p.client_secret {
            c.execute("UPDATE sso_providers SET client_secret=?2 WHERE id=?1", params![id, s])?;
        }
        Ok(())
    }

    /// Delete a provider and the identities linked through it.
    pub fn delete_provider(&self, id: i64) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM identities WHERE provider=?1", [id])?;
        tx.execute("DELETE FROM sso_states WHERE provider=?1", [id])?;
        tx.execute("DELETE FROM device_logins WHERE provider=?1", [id])?;
        tx.execute("DELETE FROM sso_providers WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    // --- identities -----------------------------------------------------------------

    pub fn identities(&self, user_id: i64) -> Result<Vec<Identity>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!(
            "SELECT {IDENTITY_COLS} FROM identities i JOIN sso_providers p ON p.id=i.provider WHERE i.user_id=?1 ORDER BY p.name"
        ))?;
        let rows = stmt.query_map([user_id], identity_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Every identity, for the users list.
    pub fn all_identities(&self) -> Result<Vec<Identity>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {IDENTITY_COLS} FROM identities i JOIN sso_providers p ON p.id=i.provider ORDER BY p.name"))?;
        let rows = stmt.query_map([], identity_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn identity_by_subject(&self, provider: i64, subject: &str) -> Result<Option<Identity>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(
            &format!("SELECT {IDENTITY_COLS} FROM identities i JOIN sso_providers p ON p.id=i.provider WHERE i.provider=?1 AND i.subject=?2"),
            params![provider, subject],
            identity_row,
        )
        .optional()?)
    }

    /// Link an identity to a user. Fails when the identity is linked to
    /// someone already, or the user has another identity at this provider.
    pub fn link_identity(&self, user_id: i64, provider: i64, subject: &str, email: &str, name: &str) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let n = c.execute(
            "INSERT OR IGNORE INTO identities (user_id, provider, subject, email, name, created, last_used) VALUES (?1,?2,?3,?4,?5,?6,?6)",
            params![user_id, provider, cut(subject, 255), cut(email, 255), cut(name, 128), now],
        )?;
        if n == 0 {
            bail!("already linked");
        }
        Ok(c.last_insert_rowid())
    }

    pub fn touch_identity(&self, id: i64, email: &str, name: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute(
            "UPDATE identities SET last_used=?2, email=?3, name=?4 WHERE id=?1",
            params![id, crate::now() as i64, cut(email, 255), cut(name, 128)],
        )?;
        Ok(())
    }

    /// Remove one of a user's identities; false when it isn't theirs.
    pub fn unlink_identity(&self, user_id: i64, id: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM identities WHERE id=?1 AND user_id=?2", params![id, user_id])? == 1)
    }

    // --- users ------------------------------------------------------------------------

    /// Users whose verified email is `email` (case-insensitive).
    pub fn users_by_verified_email(&self, email: &str) -> Result<Vec<User>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {USER_COLS} FROM users WHERE email_verified=1 AND email=?1 COLLATE NOCASE"))?;
        let rows = stmt.query_map([email.trim()], user_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// A user made by a sign-in provider or LDAP: no local password.
    pub fn create_external_user(&self, name: &str, source: &str, email: &str, verified: bool, display_name: &str, group: Option<i64>) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE name=?1)", [name], |r| r.get(0))?;
        if taken {
            bail!("that username is taken");
        }
        // A provider's default group that no longer exists means the default.
        let group = match group {
            Some(g) if c.query_row("SELECT EXISTS(SELECT 1 FROM user_groups WHERE id=?1 AND builtin=0)", [g], |r| r.get::<_, bool>(0))? => Some(g),
            _ => None,
        };
        c.execute(
            "INSERT INTO users (name, pw_hash, role, must_change, created, source, email, email_verified, display_name, group_id)
             VALUES (?1,'','user',0,?2,?3,?4,?5,?6,?7)",
            params![name, crate::now() as i64, source, cut(email, 255), verified as i64, cut(display_name, 128), group],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn user_name_taken(&self, name: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE name=?1)", [name], |r| r.get(0))?)
    }

    pub fn set_user_email(&self, id: i64, email: &str, verified: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET email=?2, email_verified=?3 WHERE id=?1", params![id, cut(email.trim(), 255), verified as i64])?;
        Ok(())
    }

    pub fn set_email_login(&self, id: i64, on: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET email_login=?2 WHERE id=?1", params![id, on as i64])?;
        Ok(())
    }

    pub fn set_display_name(&self, id: i64, name: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE users SET display_name=?2 WHERE id=?1", params![id, cut(name, 128)])?;
        Ok(())
    }

    /// Users with neither TOTP nor a verified email (they can't get codes).
    pub fn users_without_codes(&self) -> Result<Vec<String>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare("SELECT name FROM users WHERE disabled=0 AND totp_secret IS NULL AND email_verified=0 AND source IN ('local','ldap') ORDER BY name")?;
        let rows = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    // --- settings -------------------------------------------------------------------

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_setting(&self, key: &str, value: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        match value {
            Some(v) => c.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value=excluded.value",
                params![key, v],
            )?,
            None => c.execute("DELETE FROM settings WHERE key=?1", [key])?,
        };
        Ok(())
    }

    // --- sign-ins in progress ---------------------------------------------------------

    pub fn put_sso_state(&self, hash: &str, s: &SsoState, ttl: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        c.execute("DELETE FROM sso_states WHERE expires<?1", [now])?;
        c.execute(
            "INSERT INTO sso_states (hash, provider, nonce, verifier, browser, purpose, user_id, device, redirect_uri, ip, expires)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![hash, s.provider, s.nonce, s.verifier, s.browser, s.purpose, s.user_id, s.device, s.redirect_uri, s.ip, now + ttl],
        )?;
        Ok(())
    }

    /// Take (and delete) a sign-in's state: it works once.
    pub fn take_sso_state(&self, hash: &str) -> Result<Option<SsoState>> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let row = c
            .query_row(
                "DELETE FROM sso_states WHERE hash=?1 RETURNING provider, nonce, verifier, browser, purpose, user_id, device, redirect_uri, ip, expires",
                [hash],
                |r| {
                    Ok((
                        SsoState {
                            provider: r.get(0)?,
                            nonce: r.get(1)?,
                            verifier: r.get(2)?,
                            browser: r.get(3)?,
                            purpose: r.get(4)?,
                            user_id: r.get(5)?,
                            device: r.get(6)?,
                            redirect_uri: r.get(7)?,
                            ip: r.get(8)?,
                        },
                        r.get::<_, i64>(9)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.filter(|(_, exp)| *exp > now).map(|(s, _)| s))
    }

    // --- the apps' browser sign-ins ---------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_device_login(&self, hash: &str, poll: &str, device_id: &str, device_name: &str, code: &str, provider: i64, ttl: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        c.execute("DELETE FROM device_logins WHERE expires<?1", [now])?;
        // One at a time per device: a new one replaces an older one.
        c.execute("DELETE FROM device_logins WHERE device_id=?1", [device_id])?;
        c.execute(
            "INSERT INTO device_logins (hash, poll, device_id, device_name, code, provider, created, expires) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![hash, poll, device_id, cut(device_name, 128), code, provider, now, now + ttl],
        )?;
        Ok(())
    }

    /// A browser sign-in that hasn't expired.
    pub fn device_login(&self, hash: &str) -> Result<Option<DeviceLogin>> {
        let c = self.0.lock().unwrap();
        let d = c.query_row(&format!("SELECT {DEVICE_LOGIN_COLS} FROM device_logins WHERE hash=?1"), [hash], device_login_row).optional()?;
        Ok(d.filter(|d| d.expires > crate::now() as i64))
    }

    /// The browser finished (or gave up on) a sign-in that is still pending.
    pub fn finish_device_login(&self, hash: &str, user: Result<i64, &str>) -> Result<bool> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let n = match user {
            Ok(u) => c.execute("UPDATE device_logins SET status='done', user_id=?2 WHERE hash=?1 AND status='pending' AND expires>?3", params![hash, u, now])?,
            Err(e) => c.execute("UPDATE device_logins SET status='failed', error=?2 WHERE hash=?1 AND status='pending' AND expires>?3", params![hash, cut(e, 300), now])?,
        };
        Ok(n == 1)
    }

    /// The app asks how its sign-in went. A finished one is handed out once
    /// (and deleted); only to the device that started it.
    pub fn poll_device_login(&self, poll: &str, device_id: &str) -> Result<Option<DeviceLogin>> {
        let c = self.0.lock().unwrap();
        let d = c
            .query_row(&format!("SELECT {DEVICE_LOGIN_COLS} FROM device_logins WHERE poll=?1 AND device_id=?2"), params![poll, device_id], device_login_row)
            .optional()?;
        let Some(mut d) = d else { return Ok(None) };
        if d.expires <= crate::now() as i64 {
            c.execute("DELETE FROM device_logins WHERE hash=?1", [&d.hash])?;
            // Expired is expired, even if the browser finished: the app
            // should have picked it up by then.
            d.status = "failed".into();
            d.error = "The sign-in took too long. Try again.".into();
            return Ok(Some(d));
        }
        if d.status != "pending" {
            c.execute("DELETE FROM device_logins WHERE hash=?1", [&d.hash])?;
        }
        Ok(Some(d))
    }

    // --- emailed codes ----------------------------------------------------------------

    /// Store a new code for `purpose` (older ones for it stop working).
    pub fn put_email_code(&self, user_id: i64, purpose: &str, email: &str, code: &str, ttl: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        c.execute("DELETE FROM email_codes WHERE expires<?1", [now])?;
        c.execute("DELETE FROM email_codes WHERE user_id=?1 AND purpose=?2", params![user_id, purpose])?;
        let salt = tether_proto::crypto::random_token();
        c.execute(
            "INSERT INTO email_codes (user_id, purpose, email, salt, hash, created, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![user_id, purpose, email, salt, salted(&salt, code), now, now + ttl],
        )?;
        Ok(())
    }

    /// Check an emailed code. Right: used up. Wrong: counted; after
    /// `CODE_TRIES` wrong tries the code stops working.
    pub fn check_email_code(&self, user_id: i64, purpose: &str, code: &str) -> Result<CodeCheck> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let row: Option<(i64, String, String, String, i64)> = c
            .query_row(
                "SELECT id, email, salt, hash, attempts FROM email_codes WHERE user_id=?1 AND purpose=?2 AND expires>?3 ORDER BY id DESC LIMIT 1",
                params![user_id, purpose, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((id, email, salt, hash, attempts)) = row else { return Ok(CodeCheck::Missing) };
        if attempts >= CODE_TRIES {
            c.execute("DELETE FROM email_codes WHERE id=?1", [id])?;
            return Ok(CodeCheck::Missing);
        }
        let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
        if tether_proto::crypto::ct_eq(salted(&salt, &code).as_bytes(), hash.as_bytes()) {
            // Used up; a second use finds nothing.
            let n = c.execute("DELETE FROM email_codes WHERE id=?1", [id])?;
            return Ok(if n == 1 { CodeCheck::Ok(email) } else { CodeCheck::Missing });
        }
        c.execute("UPDATE email_codes SET attempts=attempts+1 WHERE id=?1", [id])?;
        if attempts + 1 >= CODE_TRIES {
            c.execute("DELETE FROM email_codes WHERE id=?1", [id])?;
        }
        Ok(CodeCheck::Wrong)
    }

    // --- password reset links ---------------------------------------------------------

    pub fn put_reset_token(&self, hash: &str, user_id: i64, ttl: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        c.execute("DELETE FROM reset_tokens WHERE expires<?1", [now])?;
        // Only the newest link works.
        c.execute("DELETE FROM reset_tokens WHERE user_id=?1", [user_id])?;
        c.execute("INSERT INTO reset_tokens (hash, user_id, created, expires) VALUES (?1,?2,?3,?4)", params![hash, user_id, now, now + ttl])?;
        Ok(())
    }

    /// Cancel a user's reset links and invites.
    pub fn delete_reset_tokens(&self, user_id: i64) -> Result<usize> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM reset_tokens WHERE user_id=?1", [user_id])?)
    }

    /// The user a reset link is for, if it still works (doesn't use it up).
    pub fn reset_token_user(&self, hash: &str) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT user_id FROM reset_tokens WHERE hash=?1 AND expires>?2", params![hash, crate::now() as i64], |r| r.get(0)).optional()?)
    }

    /// Use up a reset link; returns its user once.
    pub fn take_reset_token(&self, hash: &str) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        let row: Option<(i64, i64)> = c
            .query_row("DELETE FROM reset_tokens WHERE hash=?1 RETURNING user_id, expires", [hash], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(row.filter(|(_, e)| *e > crate::now() as i64).map(|(u, _)| u))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Role;

    fn input(slug: &str) -> ProviderInput {
        ProviderInput {
            slug: slug.into(),
            kind: Some(Kind::Oidc),
            name: "Example".into(),
            enabled: true,
            issuer: "https://id.example.com".into(),
            client_id: "tether".into(),
            client_secret: Some("very-secret-value".into()),
            domains: vec!["example.com".into()],
            ..Default::default()
        }
    }

    #[test]
    fn provider_secret_is_never_serialized() {
        let db = Db::memory();
        let id = db.create_provider(&input("example")).unwrap();
        let p = db.provider(id).unwrap().unwrap();
        assert_eq!(p.client_secret, "very-secret-value");
        assert!(p.secret_set);
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("very-secret-value"), "{json}");
        assert!(!json.contains("client_secret"));
        assert!(json.contains("\"secret_set\":true"));
        // Saving without a new secret keeps the old one.
        let mut i = input("example");
        i.client_secret = None;
        i.name = "Renamed".into();
        db.update_provider(id, &i).unwrap();
        let p = db.provider(id).unwrap().unwrap();
        assert_eq!((p.name.as_str(), p.client_secret.as_str()), ("Renamed", "very-secret-value"));
        assert!(db.create_provider(&input("EXAMPLE")).is_err(), "slugs are unique");
        assert!(p.domain_ok("a@Example.com") && !p.domain_ok("a@evil.com") && !p.domain_ok("nobody"));
    }

    #[test]
    fn identities_link_once() {
        let db = Db::memory();
        let p = db.create_provider(&input("example")).unwrap();
        let a = db.create_user("alice", "h", Role::User, false).unwrap();
        let b = db.create_user("bob", "h", Role::User, false).unwrap();
        db.link_identity(a, p, "sub-1", "alice@example.com", "Alice").unwrap();
        assert!(db.link_identity(b, p, "sub-1", "", "").is_err(), "one subject, one user");
        assert!(db.link_identity(a, p, "sub-2", "", "").is_err(), "one identity per provider per user");
        assert_eq!(db.identity_by_subject(p, "sub-1").unwrap().unwrap().user_id, a);
        let i = db.identities(a).unwrap().remove(0);
        assert!(!db.unlink_identity(b, i.id).unwrap(), "only the owner unlinks");
        assert!(db.unlink_identity(a, i.id).unwrap());
        db.link_identity(b, p, "sub-1", "", "").unwrap();
        db.delete_provider(p).unwrap();
        assert!(db.identities(b).unwrap().is_empty());
    }

    /// Deleting a user takes their linked accounts, codes and links with
    /// them, so the same person can sign in again as a new user.
    #[test]
    fn deleted_users_leave_nothing_behind() {
        let db = Db::memory();
        let p = db.create_provider(&input("example")).unwrap();
        let a = db.create_user("alice", "h", Role::User, false).unwrap();
        db.link_identity(a, p, "sub-1", "alice@example.com", "Alice").unwrap();
        db.put_email_code(a, "login", "alice@example.com", "123456", 600).unwrap();
        db.put_reset_token("link", a, 600).unwrap();
        db.delete_user(a).unwrap();
        assert!(db.identity_by_subject(p, "sub-1").unwrap().is_none());
        assert_eq!(db.reset_token_user("link").unwrap(), None);
        let count = |t: &str| -> i64 { db.0.lock().unwrap().query_row(&format!("SELECT COUNT(*) FROM {t} WHERE user_id=?1"), [a], |r| r.get(0)).unwrap() };
        for t in ["identities", "email_codes", "reset_tokens", "sso_states", "device_logins", "tokens", "web_sessions", "recovery_codes", "admin_role_members"] {
            assert_eq!(count(t), 0, "{t}");
        }
        let b = db.create_user("alice2", "h", Role::User, false).unwrap();
        db.link_identity(b, p, "sub-1", "alice@example.com", "Alice").unwrap();
        assert_eq!(db.identity_by_subject(p, "sub-1").unwrap().unwrap().user_id, b);
    }

    #[test]
    fn email_codes_expire_and_work_once() {
        let db = Db::memory();
        let u = db.create_user("carol", "h", Role::User, false).unwrap();
        assert_eq!(db.check_email_code(u, "login", "123456").unwrap(), CodeCheck::Missing);
        db.put_email_code(u, "login", "carol@example.com", "123456", 600).unwrap();
        assert_eq!(db.check_email_code(u, "verify", "123456").unwrap(), CodeCheck::Missing, "purposes don't mix");
        assert_eq!(db.check_email_code(u, "login", "654321").unwrap(), CodeCheck::Wrong);
        assert_eq!(db.check_email_code(u, "login", "123 456").unwrap(), CodeCheck::Ok("carol@example.com".into()));
        assert_eq!(db.check_email_code(u, "login", "123456").unwrap(), CodeCheck::Missing, "single use");
        // Expired.
        db.put_email_code(u, "login", "carol@example.com", "111111", -1).unwrap();
        assert_eq!(db.check_email_code(u, "login", "111111").unwrap(), CodeCheck::Missing, "expired");
        // A new code replaces the old one.
        db.put_email_code(u, "login", "c@example.com", "222222", 600).unwrap();
        db.put_email_code(u, "login", "c@example.com", "333333", 600).unwrap();
        assert_eq!(db.check_email_code(u, "login", "222222").unwrap(), CodeCheck::Wrong);
        // Too many wrong tries end the code, even before it expires.
        for _ in 0..CODE_TRIES {
            let _ = db.check_email_code(u, "login", "000000");
        }
        assert_eq!(db.check_email_code(u, "login", "333333").unwrap(), CodeCheck::Missing);
    }

    #[test]
    fn reset_tokens_work_once() {
        let db = Db::memory();
        let u = db.create_user("dave", "h", Role::User, false).unwrap();
        db.put_reset_token("h1", u, 1800).unwrap();
        assert_eq!(db.reset_token_user("h1").unwrap(), Some(u));
        assert_eq!(db.take_reset_token("h1").unwrap(), Some(u));
        assert_eq!(db.take_reset_token("h1").unwrap(), None, "single use");
        assert_eq!(db.reset_token_user("h1").unwrap(), None);
        db.put_reset_token("h2", u, -1).unwrap();
        assert_eq!(db.take_reset_token("h2").unwrap(), None, "expired");
        db.put_reset_token("h3", u, 1800).unwrap();
        db.put_reset_token("h4", u, 1800).unwrap();
        assert_eq!(db.take_reset_token("h3").unwrap(), None, "a newer link replaces an older one");
    }

    #[test]
    fn device_logins() {
        let db = Db::memory();
        let p = db.create_provider(&input("example")).unwrap();
        db.create_device_login("h", "poll", "123456789", "pc", "ABCD-EFGH", p, 300).unwrap();
        assert_eq!(db.poll_device_login("poll", "987654321").unwrap().map(|d| d.status), None, "other devices can't poll it");
        assert_eq!(db.poll_device_login("poll", "123456789").unwrap().unwrap().status, "pending");
        assert!(db.finish_device_login("h", Ok(7)).unwrap());
        assert!(!db.finish_device_login("h", Err("x")).unwrap(), "finished once");
        let d = db.poll_device_login("poll", "123456789").unwrap().unwrap();
        assert_eq!((d.status.as_str(), d.user_id), ("done", Some(7)));
        assert!(db.poll_device_login("poll", "123456789").unwrap().is_none(), "handed out once");
        db.create_device_login("h2", "poll2", "123456789", "pc", "X", p, -1).unwrap();
        assert!(db.device_login("h2").unwrap().is_none(), "expired");
        assert_eq!(db.poll_device_login("poll2", "123456789").unwrap().unwrap().status, "failed");
    }
}
