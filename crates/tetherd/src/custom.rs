//! Custom clients (RustDesk Pro's "custom client generator"), without a
//! build farm: the official app reads a provisioning file, `tether.cfg`, from
//! beside its executable (in a macOS app, `Contents/Resources`). The server
//! signs that file with its own Ed25519 key, so an app only takes settings
//! signed by the server it was made for (it pins the key the first time).
//!
//! An admin saves configurations (app name, server, relay, strategy, device
//! group, permanent password, settings locked or hidden, accent color, logo)
//! and downloads a package per system:
//! * with the release files in `TETHER_CLIENT_DIR` (default `<data>/clients`,
//!   the files from the GitHub release as they are), a ready app: Windows zip
//!   with the release's installer (renamed for the app), `tether.exe` and
//!   `tether.cfg`; the installer takes the app's name and settings from the
//!   `tether.cfg` next to it; macOS zip with the app and the file in its Resources; Linux
//!   tar.gz with the binary, the file and a `.desktop` entry;
//! * without them, the same packages with only the provisioning file and
//!   instructions. The server never downloads anything itself.
//!
//! Devices that start with such a file tell the server its enrollment token
//! (`ToServer::Enroll`), which files them in the configuration's device group
//! and strategy (once, unless an admin already placed them) and sends their
//! sessions through its relay.

use crate::{db::Db, Shared};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};
use tether_proto::config::{ProvisionConfig, SignedProvision};
use tether_proto::options::{self, Options};

/// Largest logo kept (PNG).
pub const MAX_LOGO: usize = 256 * 1024;

/// Accent color seeds offered in the form (Material 3 colors), plus any hex.
pub const SEEDS: [(&str, &str); 8] = [
    ("#6750a4", "Purple (default)"),
    ("#0b57d0", "Blue"),
    ("#006a6a", "Teal"),
    ("#146c2e", "Green"),
    ("#7c5800", "Amber"),
    ("#ff5a1f", "Orange"),
    ("#b3261e", "Red"),
    ("#5f6368", "Gray"),
];

pub fn migrate(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS custom_clients (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           app_name TEXT NOT NULL,
           server TEXT NOT NULL,
           relay INTEGER,
           strategy INTEGER,
           device_group INTEGER,
           password TEXT,
           settings TEXT NOT NULL DEFAULT 'open',
           accent TEXT NOT NULL DEFAULT '',
           logo BLOB,
           enroll TEXT UNIQUE NOT NULL,
           created INTEGER NOT NULL,
           updated INTEGER NOT NULL
         );",
    )?;
    crate::db::add_column(c, "devices", "custom_client", "INTEGER")?;
    crate::db::add_column(c, "custom_clients", "direction", "TEXT NOT NULL DEFAULT 'both'")?;
    crate::db::add_column(c, "custom_clients", "overrides", "TEXT NOT NULL DEFAULT ''")?;
    crate::db::add_column(c, "custom_clients", "defaults", "TEXT NOT NULL DEFAULT ''")?;
    // Who saved it last: its `preset-*` keys act with that user's permissions.
    crate::db::add_column(c, "custom_clients", "saved_by", "INTEGER")?;
    Ok(())
}

/// The server's signing key (`<data>/provision_key`, made at first start).
pub fn load_key(dir: &Path) -> Result<ed25519_dalek::SigningKey> {
    let p = dir.join("provision_key");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let b = hex::decode(s.trim()).context("provision_key")?;
        let b: [u8; 32] = b.try_into().map_err(|_| anyhow::anyhow!("provision_key: not 32 bytes"))?;
        return Ok(ed25519_dalek::SigningKey::from_bytes(&b));
    }
    let b = tether_proto::crypto::random_bytes::<32>();
    crate::write_private(&p, &hex::encode(b))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&b))
}

/// The public key's fingerprint, shown in the console and in the app.
pub fn fingerprint(st: &Shared) -> String {
    tether_proto::config::key_fingerprint(st.provision_key.verifying_key().as_bytes())
}

/// How the app's settings look to its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingsMode {
    /// Like the normal app.
    Open,
    /// Shown, can't be changed.
    Locked,
    /// No Settings page.
    Hidden,
}

impl SettingsMode {
    pub fn parse(s: &str) -> SettingsMode {
        match s {
            "locked" => SettingsMode::Locked,
            "hidden" => SettingsMode::Hidden,
            _ => SettingsMode::Open,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            SettingsMode::Open => "open",
            SettingsMode::Locked => "locked",
            SettingsMode::Hidden => "hidden",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SettingsMode::Open => "Can be changed",
            SettingsMode::Locked => "Shown, locked",
            SettingsMode::Hidden => "Hidden",
        }
    }
}

/// Which way sessions go, as RustDesk's custom client "direction".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Like the normal app.
    #[default]
    Both,
    /// Others connect to it; it can't connect out.
    Incoming,
    /// It connects out; nobody can connect to it.
    Outgoing,
}

impl Direction {
    pub const ALL: [Direction; 3] = [Direction::Both, Direction::Incoming, Direction::Outgoing];
    pub fn parse(s: &str) -> Direction {
        match s {
            "incoming" => Direction::Incoming,
            "outgoing" => Direction::Outgoing,
            _ => Direction::Both,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Both => "both",
            Direction::Incoming => "incoming",
            Direction::Outgoing => "outgoing",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Direction::Both => "Both ways",
            Direction::Incoming => "Incoming only",
            Direction::Outgoing => "Outgoing only",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomClient {
    pub id: i64,
    /// The configuration's name in the console.
    pub name: String,
    /// Shown in the app's windows.
    pub app_name: String,
    /// `wss://remote.example.com`.
    pub server: String,
    pub relay: Option<i64>,
    pub strategy: Option<i64>,
    pub device_group: Option<i64>,
    /// A permanent password set on every computer that starts with it.
    #[serde(skip)]
    pub password: Option<String>,
    pub settings: SettingsMode,
    pub direction: Direction,
    /// `#rrggbb` or "" for the default.
    pub accent: String,
    #[serde(skip)]
    pub logo: Option<Vec<u8>>,
    #[serde(skip)]
    pub enroll: String,
    pub created: i64,
    pub updated: i64,
    /// RustDesk's option keys ([`tether_proto::options`]): override
    /// settings (fixed) and default settings (until the user chooses).
    /// `preset-*` keys are used here when a device enrolls.
    pub overrides: Options,
    pub defaults: Options,
    /// The user who saved it last (`None`: saved before this was kept).
    #[serde(skip)]
    pub saved_by: Option<i64>,
}

impl CustomClient {
    /// It has `preset-*` keys, which this server uses when a device enrolls.
    pub fn has_presets(&self) -> bool {
        self.defaults.keys().chain(self.overrides.keys()).any(|k| k.starts_with("preset-"))
    }
}

const COLS: &str = "id, name, app_name, server, relay, strategy, device_group, password, settings, accent, logo, enroll, created, updated, direction, overrides, defaults, saved_by";

fn row(r: &rusqlite::Row) -> rusqlite::Result<CustomClient> {
    Ok(CustomClient {
        id: r.get(0)?,
        name: r.get(1)?,
        app_name: r.get(2)?,
        server: r.get(3)?,
        relay: r.get(4)?,
        strategy: r.get(5)?,
        device_group: r.get(6)?,
        password: r.get(7)?,
        settings: SettingsMode::parse(&r.get::<_, String>(8)?),
        accent: r.get(9)?,
        logo: r.get(10)?,
        enroll: r.get(11)?,
        created: r.get(12)?,
        updated: r.get(13)?,
        direction: Direction::parse(&r.get::<_, String>(14)?),
        overrides: options::parse(&r.get::<_, String>(15)?).unwrap_or_default(),
        defaults: options::parse(&r.get::<_, String>(16)?).unwrap_or_default(),
        saved_by: r.get(17)?,
    })
}

/// What an admin fills in. `password`: `None` keeps the stored one, `Some("")`
/// removes it. `logo`: `None` keeps it, `Some(empty)` removes it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClientInput {
    pub name: String,
    pub app_name: String,
    pub server: String,
    #[serde(default)]
    pub relay: Option<i64>,
    #[serde(default)]
    pub strategy: Option<i64>,
    #[serde(default)]
    pub device_group: Option<i64>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub settings: Option<String>,
    /// `both`, `incoming` or `outgoing`.
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub accent: String,
    /// Base64 in the API; raw bytes from the console's upload.
    #[serde(default, skip_serializing)]
    pub logo_base64: Option<String>,
    #[serde(skip)]
    pub logo: Option<Vec<u8>>,
    /// `None` keeps what is stored.
    #[serde(default)]
    pub overrides: Option<Options>,
    #[serde(default)]
    pub defaults: Option<Options>,
}

/// `#rgb` / `#rrggbb` (with or without #) to `#rrggbb`, or "" for none.
pub fn clean_accent(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    let d = s.strip_prefix('#').unwrap_or(s);
    if !d.chars().all(|c| c.is_ascii_hexdigit()) || !(d.len() == 3 || d.len() == 6) {
        return Err("The accent color is a hex color like #0b57d0".into());
    }
    let d = if d.len() == 3 { d.chars().flat_map(|c| [c, c]).collect() } else { d.to_string() };
    Ok(format!("#{}", d.to_ascii_lowercase()))
}

/// A PNG of sensible size: checks the signature and reads the size.
pub fn check_png(b: &[u8]) -> Result<(u32, u32), String> {
    if b.len() > MAX_LOGO {
        return Err(format!("The logo is up to {} KB", MAX_LOGO / 1024));
    }
    if b.len() < 24 || &b[..8] != b"\x89PNG\r\n\x1a\n" || &b[12..16] != b"IHDR" {
        return Err("The logo must be a PNG file".into());
    }
    let w = u32::from_be_bytes(b[16..20].try_into().unwrap());
    let h = u32::from_be_bytes(b[20..24].try_into().unwrap());
    if w == 0 || h == 0 || w > 2048 || h > 2048 {
        return Err("The logo is up to 2048 × 2048 pixels".into());
    }
    Ok((w, h))
}

impl ClientInput {
    fn clean(&self, st: &Shared) -> Result<ClientInput, String> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err("The configuration needs a name (up to 64 characters)".into());
        }
        let app = self.app_name.trim();
        if app.is_empty() || app.chars().count() > 40 || app.chars().any(|c| c.is_control() || "/\\:*?\"<>|".contains(c)) {
            return Err("The app name is 1 to 40 characters, without / \\ : * ? \" < > |".into());
        }
        let server = crate::relays::clean_url(&self.server).map_err(|_| "The server address looks like wss://remote.example.com".to_string())?;
        if let Some(r) = self.relay {
            st.db.relay(r).ok().flatten().ok_or("No such relay")?;
        }
        if let Some(s) = self.strategy {
            st.db.strategy(s).ok().flatten().ok_or("No such strategy")?;
        }
        if let Some(g) = self.device_group {
            st.db.device_group(g).ok().flatten().ok_or("No such device group")?;
        }
        if let Some(p) = &self.password {
            if !p.is_empty() && (p.chars().count() < 8 || p.len() > 128) {
                return Err("The permanent password is 8 to 128 characters".into());
            }
        }
        let logo = match (&self.logo, &self.logo_base64) {
            (Some(b), _) => Some(b.clone()),
            (None, Some(s)) => Some(B64.decode(s.trim()).map_err(|_| "logo_base64 isn't base64")?),
            (None, None) => None,
        };
        if let Some(b) = &logo {
            if !b.is_empty() {
                check_png(b)?;
            }
        }
        Ok(ClientInput {
            name: name.into(),
            app_name: app.into(),
            server,
            relay: self.relay,
            strategy: self.strategy,
            device_group: self.device_group,
            password: self.password.clone(),
            settings: Some(SettingsMode::parse(self.settings.as_deref().unwrap_or("open")).as_str().into()),
            direction: Some(Direction::parse(self.direction.as_deref().unwrap_or("both")).as_str().into()),
            accent: clean_accent(&self.accent)?,
            logo_base64: None,
            logo,
            overrides: self.overrides.as_ref().map(|o| options::clean(o).map_err(|e| format!("Override settings: {e}"))).transpose()?,
            defaults: self.defaults.as_ref().map(|o| options::clean(o).map_err(|e| format!("Default settings: {e}"))).transpose()?,
        })
    }
}

impl Db {
    pub fn custom_clients(&self) -> Result<Vec<CustomClient>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {COLS} FROM custom_clients ORDER BY name"))?;
        let rows = stmt.query_map([], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn custom_client(&self, id: i64) -> Result<Option<CustomClient>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {COLS} FROM custom_clients WHERE id=?1"), [id], row).optional()?)
    }

    fn custom_client_by_enroll(&self, token: &str) -> Result<Option<CustomClient>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {COLS} FROM custom_clients WHERE enroll=?1"), [token], row).optional()?)
    }

    fn save_custom_client(&self, id: Option<i64>, i: &ClientInput, saved_by: Option<i64>) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let taken: bool =
            c.query_row("SELECT EXISTS(SELECT 1 FROM custom_clients WHERE name=?1 AND id<>?2)", params![i.name, id.unwrap_or(0)], |r| r.get(0))?;
        if taken {
            bail!("There is a custom client called {} already", i.name);
        }
        let settings = i.settings.as_deref().unwrap_or("open");
        let direction = i.direction.as_deref().unwrap_or("both");
        match id {
            None => {
                c.execute(
                    "INSERT INTO custom_clients (name, app_name, server, relay, strategy, device_group, password, settings, accent, logo, enroll, created, updated, direction, overrides, defaults, saved_by)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12,?13,?14,?15,?16)",
                    params![
                        i.name,
                        i.app_name,
                        i.server,
                        i.relay,
                        i.strategy,
                        i.device_group,
                        i.password.as_deref().filter(|p| !p.is_empty()),
                        settings,
                        i.accent,
                        i.logo.as_deref().filter(|l| !l.is_empty()),
                        tether_proto::crypto::random_token(),
                        now,
                        direction,
                        i.overrides.as_ref().map(options::format).unwrap_or_default(),
                        i.defaults.as_ref().map(options::format).unwrap_or_default(),
                        saved_by
                    ],
                )?;
                Ok(c.last_insert_rowid())
            }
            Some(id) => {
                let n = c.execute(
                    "UPDATE custom_clients SET name=?2, app_name=?3, server=?4, relay=?5, strategy=?6, device_group=?7, settings=?8, accent=?9, updated=?10, direction=?11, saved_by=?12 WHERE id=?1",
                    params![id, i.name, i.app_name, i.server, i.relay, i.strategy, i.device_group, settings, i.accent, now, direction, saved_by],
                )?;
                if n == 0 {
                    bail!("No such custom client");
                }
                if let Some(p) = &i.password {
                    c.execute("UPDATE custom_clients SET password=?2 WHERE id=?1", params![id, Some(p.as_str()).filter(|p| !p.is_empty())])?;
                }
                if let Some(l) = &i.logo {
                    c.execute("UPDATE custom_clients SET logo=?2 WHERE id=?1", params![id, Some(l.as_slice()).filter(|l| !l.is_empty())])?;
                }
                if let Some(o) = &i.overrides {
                    c.execute("UPDATE custom_clients SET overrides=?2 WHERE id=?1", params![id, options::format(o)])?;
                }
                if let Some(o) = &i.defaults {
                    c.execute("UPDATE custom_clients SET defaults=?2 WHERE id=?1", params![id, options::format(o)])?;
                }
                Ok(id)
            }
        }
    }

    pub fn delete_custom_client(&self, id: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE devices SET custom_client=NULL WHERE custom_client=?1", [id])?;
        Ok(c.execute("DELETE FROM custom_clients WHERE id=?1", [id])? > 0)
    }

    /// Which way a device's custom client lets sessions go (both for a
    /// normal app).
    pub fn device_direction(&self, device: &str) -> Result<Direction> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(
            "SELECT cc.direction FROM devices d JOIN custom_clients cc ON cc.id = d.custom_client WHERE d.id=?1",
            [device],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .map(|s| Direction::parse(&s))
        .unwrap_or_default())
    }

    /// The relay a device's custom client asks for, if any.
    pub fn device_relay(&self, device: &str) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(
            "SELECT cc.relay FROM devices d JOIN custom_clients cc ON cc.id = d.custom_client WHERE d.id=?1",
            [device],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten())
    }

    /// How many devices enrolled with each custom client.
    pub fn custom_client_devices(&self) -> Result<std::collections::HashMap<i64, i64>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare("SELECT custom_client, COUNT(*) FROM devices WHERE custom_client IS NOT NULL GROUP BY custom_client")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// The custom client a device enrolled with.
    pub fn device_custom_client(&self, device: &str) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT custom_client FROM devices WHERE id=?1", [device], |r| r.get::<_, Option<i64>>(0)).optional()?.flatten())
    }

    /// File a device under a custom client. Its group and strategy are set
    /// only where an admin hasn't set them. Returns false if it was filed already.
    fn enroll_device(&self, device: &str, cc: &CustomClient) -> Result<bool> {
        let c = self.0.lock().unwrap();
        let cur: Option<(Option<i64>, Option<i64>, Option<i64>)> = c
            .query_row("SELECT custom_client, group_id, strategy FROM devices WHERE id=?1", [device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((client, group, strategy)) = cur else { return Ok(false) };
        if client == Some(cc.id) {
            return Ok(false);
        }
        c.execute("UPDATE devices SET custom_client=?2 WHERE id=?1", params![device, cc.id])?;
        // Only a group or strategy that still exists (an older version could
        // leave a deleted one on the custom client).
        if group.is_none() {
            if let Some(g) = cc.device_group {
                c.execute("UPDATE devices SET group_id=?2 WHERE id=?1 AND EXISTS(SELECT 1 FROM device_groups WHERE id=?2 AND builtin=0)", params![device, g])?;
            }
        }
        if strategy.is_none() {
            if let Some(s) = cc.strategy {
                c.execute("UPDATE devices SET strategy=?2 WHERE id=?1 AND EXISTS(SELECT 1 FROM strategies WHERE id=?2)", params![device, s])?;
            }
        }
        Ok(true)
    }
}

// --- changes (admins, audited) ---------------------------------------------------------

pub fn save(st: &Shared, a: &crate::actions::Actor, id: Option<i64>, i: &ClientInput) -> Result<i64, String> {
    a.need(st, crate::adminroles::Perm::CustomClientsEdit, crate::adminroles::On::Any)?;
    let i = i.clean(st)?;
    let new = id.is_none();
    let id = st.db.save_custom_client(id, &i, Some(a.user.id)).map_err(|e| e.to_string())?;
    a.audit(st, if new { "custom_client_add" } else { "custom_client_change" }, "", format!("{} (app name {})", i.name, i.app_name));
    Ok(id)
}

pub fn remove(st: &Shared, a: &crate::actions::Actor, id: i64) -> Result<(), String> {
    a.need(st, crate::adminroles::Perm::CustomClientsEdit, crate::adminroles::On::Any)?;
    let cc = st.db.custom_client(id).map_err(|e| e.to_string())?.ok_or("No such custom client")?;
    st.db.delete_custom_client(id).map_err(|e| e.to_string())?;
    a.audit(st, "custom_client_delete", "", cc.name);
    Ok(())
}

/// A device said it started with a custom client's file.
pub fn enroll(st: &Shared, device: &str, token: &str) {
    if token.is_empty() || token.len() > 128 {
        return;
    }
    let Ok(Some(cc)) = st.db.custom_client_by_enroll(token) else {
        tracing::debug!("device {device}: unknown enrollment token");
        return;
    };
    match st.db.enroll_device(device, &cc) {
        Ok(true) => {
            tracing::info!("device {device} enrolled with custom client {}", cc.name);
            st.audit(crate::db::NewAudit {
                category: "console",
                action: "device_enrolled".into(),
                device_id: device.into(),
                detail: format!("custom client {}", cc.name),
                ..Default::default()
            });
            apply_presets(st, device, &cc);
            crate::rendezvous::push_strategies(st);
        }
        Ok(false) => {}
        Err(e) => tracing::warn!("enroll {device}: {e:#}"),
    }
}

/// RustDesk's `preset-*` keys of a custom client, for a device that just
/// enrolled with it: its user, strategy, device group, note and address
/// book. Done as the user who last saved the custom client, with that
/// user's permissions now (audited); what they may not do, or a name that
/// doesn't exist on the server, is skipped with a warning.
fn apply_presets(st: &Shared, device: &str, cc: &CustomClient) {
    let mut o = cc.defaults.clone();
    o.extend(cc.overrides.iter().map(|(k, v)| (k.clone(), v.clone())));
    let get = |k: &str| o.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
    if !cc.has_presets() {
        return;
    }
    let Some(saver) = cc.saved_by.and_then(|id| st.db.user(id).ok().flatten()).filter(|u| !u.disabled) else {
        tracing::warn!(
            "device {device}, custom client {}: its preset-… keys were skipped; they apply once someone who may make those changes saves the custom client again",
            cc.name
        );
        return;
    };
    let a = crate::actions::Actor { user: &saver, ip: "", via: "custom client" };
    let ids = [device.to_string()];
    let warn = |what: &str, e: String| tracing::warn!("device {device}, custom client {}: {what}: {e}", cc.name);
    if let Some(u) = get("preset-user-name") {
        if let Err(e) = crate::actions::device_owner(st, &a, device, Some(u)) {
            warn("preset-user-name", e);
        }
    }
    if let Some(name) = get("preset-strategy-name") {
        match st.db.strategies().ok().and_then(|v| v.into_iter().find(|s| s.name.eq_ignore_ascii_case(name))) {
            Some(s) => {
                if let Err(e) = crate::policy::device_strategy(st, &a, &ids, Some(s.id)) {
                    warn("preset-strategy-name", e);
                }
            }
            None => warn("preset-strategy-name", format!("no strategy called {name}")),
        }
    }
    if let Some(name) = get("preset-device-group-name") {
        match st.db.device_groups().ok().and_then(|v| v.into_iter().find(|g| g.name.eq_ignore_ascii_case(name))) {
            Some(g) => {
                if let Err(e) = crate::policy::move_devices(st, &a, &ids, g.id) {
                    warn("preset-device-group-name", e);
                }
            }
            None => warn("preset-device-group-name", format!("no device group called {name}")),
        }
    }
    if let Some(note) = get("preset-note") {
        match crate::actions::device(st, &a, device) {
            Ok(d) => {
                if let Err(e) = crate::actions::device_info(st, &a, device, &d.alias, note) {
                    warn("preset-note", e);
                }
            }
            Err(e) => warn("preset-note", e),
        }
    }
    if let Some(name) = get("preset-address-book-name") {
        let book = st.db.shared_book_by_name(name).ok().flatten();
        match book {
            Some(b) => {
                let entry = tether_proto::book::BookEntry {
                    id: device.to_string(),
                    alias: get("preset-address-book-alias").unwrap_or_default().to_string(),
                    tags: get("preset-address-book-tag").map(|t| t.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()).unwrap_or_default(),
                    note: get("preset-address-book-note").unwrap_or_default().to_string(),
                    ..Default::default()
                };
                if let Err(e) = crate::policy::edit_book(st, &a, b.id, &[tether_proto::book::BookOp::Upsert(entry)]) {
                    warn("preset-address-book-name", e);
                }
            }
            None => warn("preset-address-book-name", format!("no address book called {name}")),
        }
    }
}

/// For the API.
pub fn client_json(st: &Shared, cc: &CustomClient) -> serde_json::Value {
    let mut v = serde_json::to_value(cc).unwrap_or_default();
    v["relay_name"] = serde_json::json!(cc.relay.and_then(|r| st.db.relay(r).ok().flatten()).map(|r| r.name));
    v["has_password"] = serde_json::json!(cc.password.is_some());
    v["has_logo"] = serde_json::json!(cc.logo.is_some());
    v["devices"] = serde_json::json!(st.db.custom_client_devices().unwrap_or_default().get(&cc.id).copied().unwrap_or(0));
    v["downloads"] = serde_json::json!(Target::ALL.iter().map(|t| serde_json::json!({
        "os": t.slug(), "label": t.label(), "with_app": release_file(&client_dir(st), *t).is_some(),
        "url": format!("/api/custom-clients/{}/download/{}", cc.id, t.slug()),
    })).collect::<Vec<_>>());
    v
}

// --- the provisioning file --------------------------------------------------------------

pub fn provision(st: &Shared, cc: &CustomClient) -> ProvisionConfig {
    let names = |id: Option<i64>, f: &dyn Fn(i64) -> Option<String>| id.and_then(f);
    ProvisionConfig {
        server: Some(cc.server.clone()),
        app_name: Some(cc.app_name.clone()),
        accent: Some(cc.accent.clone()).filter(|a| !a.is_empty()),
        device_group: names(cc.device_group, &|g| st.db.device_group(g).ok().flatten().map(|g| g.name)),
        enroll_token: Some(cc.enroll.clone()),
        permanent_password: cc.password.clone(),
        host_only: cc.direction == Direction::Incoming,
        outgoing_only: cc.direction == Direction::Outgoing,
        lock_settings: cc.settings != SettingsMode::Open,
        hide_settings: cc.settings == SettingsMode::Hidden,
        strategy: names(cc.strategy, &|s| st.db.strategy(s).ok().flatten().map(|s| s.name)),
        logo_png: cc.logo.as_ref().map(|l| B64.encode(l)),
        client: Some(cc.name.clone()),
        issued: crate::now(),
        overrides: for_app(&cc.overrides),
        defaults: for_app(&cc.defaults),
    }
}

/// The options the app reads (not the server's `preset-*` ones).
fn for_app(o: &Options) -> Options {
    o.iter().filter(|(k, _)| options::key(k).is_some_and(|k| !k.preset)).map(|(k, v)| (k.clone(), v.clone())).collect()
}

pub fn signed_file(st: &Shared, cc: &CustomClient) -> String {
    SignedProvision::sign(&provision(st, cc), &st.provision_key)
}

// --- packages -------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Windows,
    MacArm,
    MacIntel,
    Linux,
}

impl Target {
    pub const ALL: [Target; 4] = [Target::Windows, Target::MacArm, Target::MacIntel, Target::Linux];
    pub fn parse(s: &str) -> Option<Target> {
        Some(match s {
            "windows" => Target::Windows,
            "macos-aarch64" => Target::MacArm,
            "macos-x86_64" => Target::MacIntel,
            "linux" => Target::Linux,
            _ => return None,
        })
    }
    pub fn slug(self) -> &'static str {
        match self {
            Target::Windows => "windows",
            Target::MacArm => "macos-aarch64",
            Target::MacIntel => "macos-x86_64",
            Target::Linux => "linux",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Target::Windows => "Windows",
            Target::MacArm => "macOS (Apple silicon)",
            Target::MacIntel => "macOS (Intel)",
            Target::Linux => "Linux",
        }
    }
    /// The release file this package is made from.
    fn release_suffix(self) -> &'static str {
        match self {
            Target::Windows => "-windows-x86_64.zip",
            Target::MacArm => "-macos-aarch64.zip",
            Target::MacIntel => "-macos-x86_64.zip",
            Target::Linux => "-linux-x86_64.tar.gz",
        }
    }
}

/// Where the release files are (`TETHER_CLIENT_DIR`, default `<data>/clients`).
pub fn client_dir(st: &Shared) -> PathBuf {
    std::env::var("TETHER_CLIENT_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(|| st.cfg.data_dir.join("clients"))
}

/// The newest release file for a target in `dir` (`tether-<version><suffix>`).
pub fn release_file(dir: &Path, t: Target) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("tether-") && n.ends_with(t.release_suffix())))
        .collect();
    found.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    found.pop()
}

/// A name usable in file names: `Acme Remote` -> `acme-remote`.
pub fn slug(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let s = s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    if s.is_empty() { "tether".into() } else { s }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The release's Windows installer in `dir` (`tether-<version>-windows-x86_64-setup.exe`).
pub fn release_setup(dir: &Path) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("tether-") && n.ends_with("-windows-x86_64-setup.exe")))
        .collect();
    found.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    found.pop()
}

fn desktop_entry(app: &str) -> String {
    let a = app.replace(['\n', '\r'], " ");
    format!(
        "[Desktop Entry]\nType=Application\nName={a}\nGenericName=Remote Desktop\nComment=Share this screen or control another computer\nExec=tether\nTerminal=false\nCategories=Network;RemoteAccess;\n"
    )
}

fn readme(cc: &CustomClient, t: Target, with_app: bool, fp: &str) -> String {
    let mut s = format!(
        "{app}: a pre-configured Tether for {server}\n\nThe file tether.cfg holds the settings, signed by the server (key fingerprint {fp}).\nThe app reads it from beside its program file and only takes settings signed by this server.\n\n",
        app = cc.app_name,
        server = cc.server
    );
    let steps = match (t, with_app) {
        (Target::Windows, true) => "Windows: run the setup program in this folder, with tether.cfg next to it. It installs the app under this name\nand with these settings, adds it to the Start menu and to Settings > Apps, and can install the service for\nunattended access. /S installs without any window (add /ALLUSERS or /SERVICE as administrator).\nTo run it without installing, use tether.exe from this folder instead (when it's included).\n",
        (Target::Windows, false) => "Windows: this server has no release files (see TETHER_CLIENT_DIR), so the installer isn't included.\nDownload tether-<version>-windows-x86_64-setup.exe from the releases page, put it next to tether.cfg and run it:\nit installs the app under this name and with these settings.\n",
        (Target::MacArm | Target::MacIntel, true) => "macOS: move the app to Applications and open it (right-click › Open the first time: builds aren't notarized).\nThe settings file is inside the app (Contents/Resources/tether.cfg). Adding it changes the app, so a signed\nTether.app has to be signed again (codesign --force --deep --sign <identity>) before Gatekeeper accepts it.\n",
        (Target::MacArm | Target::MacIntel, false) => "macOS: this server has no release files (see TETHER_CLIENT_DIR), so the app isn't included.\nDownload tether-<version>-macos-<arch>.zip from the releases page and copy tether.cfg into\nTether.app/Contents/Resources/. Adding it changes the app: re-sign a signed app afterwards\n(codesign --force --deep --sign <identity> Tether.app).\n",
        (Target::Linux, true) => "Linux: run ./tether from this folder. To add it to the app menu, copy tether to ~/.local/bin (with tether.cfg next to it)\nand the .desktop file to ~/.local/share/applications.\n",
        (Target::Linux, false) => "Linux: this server has no release files (see TETHER_CLIENT_DIR), so the program isn't included.\nDownload tether-<version>-linux-x86_64.tar.gz from the releases page and put the tether binary next to tether.cfg.\n",
    };
    s.push_str(steps);
    s
}

type ZW = zip::ZipWriter<Cursor<Vec<u8>>>;

fn zip_add(z: &mut ZW, name: &str, data: &[u8], mode: u32) -> Result<()> {
    let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).unix_permissions(mode);
    z.start_file(name, o)?;
    z.write_all(data)?;
    Ok(())
}

fn tar_add(t: &mut tar::Builder<impl Write>, name: &str, data: &[u8], mode: u32) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(mode);
    h.set_mtime(crate::now());
    h.set_cksum();
    t.append_data(&mut h, name, data)?;
    Ok(())
}

/// A file from a release zip, by the end of its path.
fn zip_member(zip_path: &Path, ends_with: &str) -> Result<Option<Vec<u8>>> {
    let mut a = zip::ZipArchive::new(std::fs::File::open(zip_path)?)?;
    for i in 0..a.len() {
        let mut f = a.by_index(i)?;
        let name = f.name()?.to_string();
        if name == ends_with || name.ends_with(&format!("/{ends_with}")) {
            let mut v = Vec::new();
            f.read_to_end(&mut v)?;
            return Ok(Some(v));
        }
    }
    Ok(None)
}

/// Build the package: (file name, bytes, whether the app is in it).
pub fn package(st: &Shared, cc: &CustomClient, t: Target) -> Result<(String, Vec<u8>, bool)> {
    let cfg = signed_file(st, cc);
    let fp = fingerprint(st);
    let release = release_file(&client_dir(st), t);
    let s = slug(&cc.app_name);
    match t {
        Target::Windows => {
            let mut z: ZW = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let dir = format!("{s}/");
            let setup = release_setup(&client_dir(st)).map(std::fs::read).transpose()?;
            let exe = match &release {
                Some(p) => zip_member(p, "tether.exe")?,
                None => None,
            };
            if let Some(setup) = &setup {
                zip_add(&mut z, &format!("{dir}{s}-setup.exe"), setup, 0o755)?;
            }
            if let Some(exe) = &exe {
                zip_add(&mut z, &format!("{dir}tether.exe"), exe, 0o755)?;
            }
            zip_add(&mut z, &format!("{dir}tether.cfg"), cfg.as_bytes(), 0o644)?;
            zip_add(&mut z, &format!("{dir}README.txt"), readme(cc, t, setup.is_some(), &fp).replace('\n', "\r\n").as_bytes(), 0o644)?;
            let bytes = z.finish()?.into_inner();
            let full = setup.is_some() || exe.is_some();
            Ok((format!("{s}-windows{}.zip", if full { "" } else { "-config" }), bytes, full))
        }
        Target::MacArm | Target::MacIntel => {
            let app_dir = format!("{}.app", cc.app_name.replace('/', "-"));
            let mut z: ZW = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let with_app = release.is_some();
            if let Some(p) = &release {
                let mut a = zip::ZipArchive::new(std::fs::File::open(p)?)?;
                for i in 0..a.len() {
                    let name = a.by_index_raw(i)?.name()?.to_string();
                    let Some(rest) = name.strip_prefix("Tether.app/") else { continue };
                    let new = format!("{app_dir}/{rest}");
                    if rest == "Contents/Info.plist" {
                        let mut v = String::new();
                        a.by_index(i)?.read_to_string(&mut v)?;
                        let n = xml_escape(&cc.app_name);
                        let v = v
                            .replace("<key>CFBundleName</key><string>Tether</string>", &format!("<key>CFBundleName</key><string>{n}</string>"))
                            .replace("<key>CFBundleDisplayName</key><string>Tether</string>", &format!("<key>CFBundleDisplayName</key><string>{n}</string>"));
                        zip_add(&mut z, &new, v.as_bytes(), 0o644)?;
                    } else if rest != "Contents/Resources/tether.cfg" {
                        let f = a.by_index_raw(i)?;
                        z.raw_copy_file_rename(f, new)?;
                    }
                }
                zip_add(&mut z, &format!("{app_dir}/Contents/Resources/tether.cfg"), cfg.as_bytes(), 0o644)?;
            } else {
                zip_add(&mut z, &format!("{s}/tether.cfg"), cfg.as_bytes(), 0o644)?;
            }
            zip_add(&mut z, &format!("{}README.txt", if with_app { String::new() } else { format!("{s}/") }), readme(cc, t, with_app, &fp).as_bytes(), 0o644)?;
            let bytes = z.finish()?.into_inner();
            Ok((format!("{s}-{}{}.zip", t.slug(), if with_app { "" } else { "-config" }), bytes, with_app))
        }
        Target::Linux => {
            let mut binary = None;
            if let Some(p) = &release {
                let mut a = tar::Archive::new(flate2::read::GzDecoder::new(std::fs::File::open(p)?));
                for e in a.entries()? {
                    let mut e = e?;
                    let path = e.path()?.to_string_lossy().to_string();
                    if path.ends_with("/tether") || path == "tether" {
                        let mut v = Vec::new();
                        e.read_to_end(&mut v)?;
                        binary = Some(v);
                        break;
                    }
                }
            }
            let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut tb = tar::Builder::new(gz);
            if let Some(b) = &binary {
                tar_add(&mut tb, &format!("{s}/tether"), b, 0o755)?;
            }
            tar_add(&mut tb, &format!("{s}/tether.cfg"), cfg.as_bytes(), 0o644)?;
            tar_add(&mut tb, &format!("{s}/{s}.desktop"), desktop_entry(&cc.app_name).as_bytes(), 0o644)?;
            tar_add(&mut tb, &format!("{s}/README.txt"), readme(cc, t, binary.is_some(), &fp).as_bytes(), 0o644)?;
            let bytes = tb.into_inner()?.finish()?;
            Ok((format!("{s}-linux-x86_64{}.tar.gz", if binary.is_some() { "" } else { "-config" }), bytes, binary.is_some()))
        }
    }
}

/// Make a package and audit the download.
pub fn download(st: &Shared, a: &crate::actions::Actor, id: i64, t: Target) -> Result<(String, Vec<u8>), String> {
    a.need(st, crate::adminroles::Perm::CustomClientsView, crate::adminroles::On::Any)?;
    let cc = st.db.custom_client(id).map_err(|e| e.to_string())?.ok_or("No such custom client")?;
    let (name, bytes, with_app) = package(st, &cc, t).map_err(|e| format!("Couldn't make the package: {e:#}"))?;
    a.audit(st, "custom_client_download", "", format!("{} for {}{}", cc.name, t.label(), if with_app { "" } else { " (settings file only)" }));
    Ok((name, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accents_and_png() {
        assert_eq!(clean_accent("#0B57D0").unwrap(), "#0b57d0");
        assert_eq!(clean_accent("f50").unwrap(), "#ff5500");
        assert_eq!(clean_accent("").unwrap(), "");
        assert!(clean_accent("#12345").is_err() && clean_accent("red").is_err());
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&32u32.to_be_bytes());
        assert_eq!(check_png(&png).unwrap(), (64, 32));
        assert!(check_png(b"GIF89a.................").is_err());
        assert_eq!(slug("Acme Remote!"), "acme-remote");
        assert_eq!(slug("***"), "tether");
    }

    #[test]
    fn direction_is_kept_and_read_per_device() {
        let db = Db::open(std::path::Path::new(":memory:")).unwrap();
        let input = ClientInput {
            name: "Staff".into(),
            app_name: "Acme".into(),
            server: "wss://a.example.com".into(),
            direction: Some("outgoing".into()),
            ..Default::default()
        };
        let id = db.save_custom_client(None, &input, None).unwrap();
        assert_eq!(db.custom_client(id).unwrap().unwrap().direction, Direction::Outgoing);
        {
            let c = db.0.lock().unwrap();
            c.execute(
                "INSERT INTO devices (id, uuid, secret_hash, pubkey, hostname, os, username, version, last_ip, created, last_seen, custom_client)
                 VALUES ('111222333','u','h','k','pc','linux','me','0.1','1.2.3.4',0,0,?1)",
                [id],
            )
            .unwrap();
        }
        assert_eq!(db.device_direction("111222333").unwrap(), Direction::Outgoing);
        assert_eq!(db.device_direction("999").unwrap(), Direction::Both);
        let input = ClientInput { direction: Some("incoming".into()), ..input };
        db.save_custom_client(Some(id), &input, None).unwrap();
        assert_eq!(db.device_direction("111222333").unwrap(), Direction::Incoming);
        assert_eq!(Direction::parse("nonsense"), Direction::Both);
    }

    #[test]
    fn presets_at_enrollment() {
        let st = crate::test_state();
        let alice = st.db.create_user("alice", "x", crate::db::Role::User, false).unwrap();
        let strat = st.db.create_strategy("Kiosk", &Default::default()).unwrap();
        let group = st.db.create_group(true, "Office", "").unwrap();
        let book = st.db.create_book("Fleet", alice).unwrap();
        let opts = |t: &str| Some(options::parse(t).unwrap());
        let input = ClientInput {
            name: "Kiosk".into(),
            app_name: "Acme".into(),
            server: "wss://a.example.com".into(),
            overrides: opts("hide-tray=Y\npreset-strategy-name=kiosk"),
            defaults: opts("theme=dark\npreset-user-name=alice\npreset-device-group-name=office\npreset-note=Front desk\npreset-address-book-name=Fleet\npreset-address-book-tag=lobby, kiosk\npreset-address-book-alias=Desk 1"),
            ..Default::default()
        };
        let boss = st.db.create_user("boss", "x", crate::db::Role::Admin, false).unwrap();
        let boss = st.db.user(boss).unwrap().unwrap();
        let id = save(&st, &crate::actions::Actor { user: &boss, ip: "", via: "test" }, None, &input).unwrap();
        let cc = st.db.custom_client(id).unwrap().unwrap();
        assert_eq!(cc.overrides.get("hide-tray").map(String::as_str), Some("Y"));
        // The app gets its own keys, not the server's.
        let p = provision(&st, &cc);
        assert!(p.overrides.contains_key("hide-tray") && !p.overrides.contains_key("preset-strategy-name"));
        assert_eq!(p.defaults.keys().collect::<Vec<_>>(), ["theme"]);
        {
            let c = st.db.0.lock().unwrap();
            c.execute(
                "INSERT INTO devices (id, uuid, secret_hash, pubkey, hostname, os, username, version, last_ip, created, last_seen)
                 VALUES ('111222333','u','h','k','pc','linux','me','0.1','1.2.3.4',0,0)",
                [],
            )
            .unwrap();
        }
        enroll(&st, "111222333", &cc.enroll);
        let d = st.db.device("111222333").unwrap().unwrap();
        assert_eq!(d.owner, Some(alice));
        assert_eq!(d.strategy, Some(strat));
        assert_eq!(d.group, Some(group));
        assert_eq!(d.note, "Front desk");
        let b = st.db.book_content(book).unwrap();
        let e = b.entries.iter().find(|e| e.id == "111222333").unwrap();
        assert_eq!(e.alias, "Desk 1");
        assert_eq!(e.tags, ["lobby", "kiosk"]);
        // Bad keys are refused.
        let bad = ClientInput { overrides: opts("preset-note=x"), defaults: Some([("nope".to_string(), "1".to_string())].into()), ..input };
        assert!(bad.clean(&st).is_err());
    }

    fn add_device(st: &Shared, id: &str) {
        let c = st.db.0.lock().unwrap();
        c.execute(
            "INSERT INTO devices (id, uuid, secret_hash, pubkey, hostname, os, username, version, last_ip, created, last_seen)
             VALUES (?1,?1,'h','k','pc','linux','me','0.1','1.2.3.4',0,0)",
            [id],
        )
        .unwrap();
    }

    /// Presets act with the permissions of whoever saved the custom client.
    #[test]
    fn presets_follow_the_saver() {
        use crate::adminroles::{Kind, Perm, RoleInput};
        let st = crate::test_state();
        let mk = |name: &str, role: crate::db::Role| {
            let id = st.db.create_user(name, "x", role, false).unwrap();
            st.db.user(id).unwrap().unwrap()
        };
        let (boss, ana, alice) = (mk("boss", crate::db::Role::Admin), mk("ana", crate::db::Role::User), mk("alice", crate::db::Role::User));
        let a = crate::actions::Actor { user: &boss, ip: "", via: "test" };
        let r = crate::adminroles::create(&st, &a, &RoleInput { name: "Packager".into(), kind: Some(Kind::Global), permissions: vec![Perm::CustomClientsEdit], ..Default::default() }).unwrap();
        crate::adminroles::set_member(&st, &a, r, ana.id, true).unwrap();
        st.db.create_strategy("Kiosk", &Default::default()).unwrap();
        st.db.create_group(true, "Office", "").unwrap();
        let book = st.db.create_book("Fleet", alice.id).unwrap();
        let input = ClientInput {
            name: "Kiosk".into(),
            app_name: "Acme".into(),
            server: "wss://a.example.com".into(),
            defaults: Some(options::parse("preset-user-name=boss\npreset-strategy-name=Kiosk\npreset-device-group-name=Office\npreset-address-book-name=Fleet").unwrap()),
            ..Default::default()
        };
        let id = save(&st, &crate::actions::Actor { user: &ana, ip: "", via: "test" }, None, &input).unwrap();
        let cc = st.db.custom_client(id).unwrap().unwrap();
        add_device(&st, "111222333");
        enroll(&st, "111222333", &cc.enroll);
        let d = st.db.device("111222333").unwrap().unwrap();
        assert_eq!(st.db.device_custom_client("111222333").unwrap(), Some(id), "it enrolls");
        assert_eq!((d.owner, d.strategy, d.group), (None, None, None), "custom_clients.edit alone doesn't place devices");
        assert!(st.db.book_content(book).unwrap().entries.is_empty(), "nor add them to someone's address book");

        // Saved again by a full admin, the presets apply to the next device.
        save(&st, &a, Some(id), &input).unwrap();
        add_device(&st, "111222444");
        enroll(&st, "111222444", &cc.enroll);
        let d = st.db.device("111222444").unwrap().unwrap();
        assert_eq!(d.owner, Some(boss.id));
        assert!(d.strategy.is_some() && d.group.is_some());
    }

    /// Deleting a group or strategy clears it from custom clients and
    /// sign-in providers, and enrolling never files a device in a group that
    /// isn't there.
    #[test]
    fn deleted_groups_and_strategies_leave_no_references() {
        let st = crate::test_state();
        let strat = st.db.create_strategy("Kiosk", &Default::default()).unwrap();
        let dg = st.db.create_group(true, "Office", "").unwrap();
        let ug = st.db.create_group(false, "Staff", "").unwrap();
        let mut p = crate::idp::store::ProviderInput { slug: "corp".into(), kind: Some(crate::idp::store::Kind::Oidc), name: "Corp".into(), issuer: "https://id.example.com".into(), client_id: "t".into(), ..Default::default() };
        p.default_group = Some(ug);
        let pid = st.db.create_provider(&p).unwrap();
        let input = ClientInput { name: "Kiosk".into(), app_name: "Acme".into(), server: "wss://a.example.com".into(), strategy: Some(strat), device_group: Some(dg), ..Default::default() };
        let id = st.db.save_custom_client(None, &input, None).unwrap();
        st.db.delete_group(true, dg).unwrap();
        st.db.delete_group(false, ug).unwrap();
        st.db.delete_strategy(strat).unwrap();
        let cc = st.db.custom_client(id).unwrap().unwrap();
        assert_eq!((cc.device_group, cc.strategy), (None, None));
        assert_eq!(st.db.provider(pid).unwrap().unwrap().default_group, None);

        // A reference left by an older version is ignored.
        st.db.0.lock().unwrap().execute("UPDATE custom_clients SET device_group=999, strategy=998 WHERE id=?1", [id]).unwrap();
        let cc = st.db.custom_client(id).unwrap().unwrap();
        add_device(&st, "111222333");
        enroll(&st, "111222333", &cc.enroll);
        let d = st.db.device("111222333").unwrap().unwrap();
        assert_eq!((d.group, d.strategy), (None, None));
        let u = st.db.create_external_user("sso-ana", "oidc:corp", "", false, "", Some(ug)).unwrap();
        assert_eq!(st.db.user(u).unwrap().unwrap().group, None, "a sign-in's missing default group means the default");
    }

    #[test]
    fn release_files() {
        let d = std::env::temp_dir().join(format!("tether-cc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tether-0.2.0-windows-x86_64.zip"), b"x").unwrap();
        std::fs::write(d.join("tether-0.2.0-linux-x86_64.tar.gz"), b"x").unwrap();
        std::fs::write(d.join("tetherd-0.2.0-linux-x86_64.tar.gz"), b"x").unwrap();
        std::fs::write(d.join("tether-0.2.0-windows-x86_64-setup.exe"), b"x").unwrap();
        assert!(release_setup(&d).unwrap().ends_with("tether-0.2.0-windows-x86_64-setup.exe"));
        assert!(release_file(&d, Target::Windows).unwrap().ends_with("tether-0.2.0-windows-x86_64.zip"));
        assert!(release_file(&d, Target::Linux).unwrap().ends_with("tether-0.2.0-linux-x86_64.tar.gz"));
        assert!(release_file(&d, Target::MacArm).is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
