//! SQLite storage for round 4: user and device groups, control roles, access
//! rules, strategies (centralized settings) and server-side address books.
//!
//! A user or device with no group is in the default group (a row marked
//! `builtin`), so older data needs no rewrite.

use crate::{
    access::{self, ShareTo, Target},
    db::{add_column, cut, Db, User},
};
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;
use std::collections::BTreeMap;
use tether_proto::{
    book::{Book, BookEntry},
    msg::Permissions,
    rendezvous::Strategy,
};

pub fn migrate(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS user_groups (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           note TEXT NOT NULL DEFAULT '',
           builtin INTEGER NOT NULL DEFAULT 0,
           same_group INTEGER NOT NULL DEFAULT 0,
           member_role INTEGER,
           strategy INTEGER,
           created INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS device_groups (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           note TEXT NOT NULL DEFAULT '',
           builtin INTEGER NOT NULL DEFAULT 0,
           strategy INTEGER,
           created INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS roles (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           perms TEXT NOT NULL,
           builtin INTEGER NOT NULL DEFAULT 0,
           created INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS access_rules (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           user_group INTEGER NOT NULL,
           target_kind TEXT NOT NULL,
           target INTEGER NOT NULL,
           role INTEGER NOT NULL,
           created INTEGER NOT NULL,
           UNIQUE (user_group, target_kind, target)
         );
         CREATE TABLE IF NOT EXISTS strategies (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           body TEXT NOT NULL,
           created INTEGER NOT NULL,
           updated INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS settings (
           key TEXT PRIMARY KEY,
           value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS books (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT NOT NULL,
           owner INTEGER NOT NULL,
           personal INTEGER NOT NULL DEFAULT 0,
           tags TEXT NOT NULL DEFAULT '[]',
           rev INTEGER NOT NULL DEFAULT 1,
           created INTEGER NOT NULL
         );
         CREATE UNIQUE INDEX IF NOT EXISTS books_personal ON books (owner) WHERE personal=1;
         CREATE TABLE IF NOT EXISTS book_shares (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           book INTEGER NOT NULL,
           kind TEXT NOT NULL,
           target INTEGER NOT NULL,
           write INTEGER NOT NULL DEFAULT 0,
           UNIQUE (book, kind, target)
         );
         CREATE TABLE IF NOT EXISTS book_entries (
           book INTEGER NOT NULL,
           peer TEXT NOT NULL,
           alias TEXT NOT NULL DEFAULT '',
           tags TEXT NOT NULL DEFAULT '[]',
           note TEXT NOT NULL DEFAULT '',
           pos INTEGER NOT NULL DEFAULT 0,
           PRIMARY KEY (book, peer)
         );",
    )?;
    add_column(c, "users", "group_id", "INTEGER")?;
    add_column(c, "devices", "group_id", "INTEGER")?;
    add_column(c, "devices", "strategy", "INTEGER")?;
    add_column(c, "strategies", "enabled", "INTEGER NOT NULL DEFAULT 1")?;
    // Round 11: control roles as in RustDesk. A role is assigned to a user;
    // each permission is "use the client's setting", "enable" (`force`) or
    // "disable" (off in `perms`). "Default" and "Not Logged" are reserved.
    add_column(c, "roles", "force", "TEXT NOT NULL DEFAULT ''")?;
    add_column(c, "roles", "enabled", "INTEGER NOT NULL DEFAULT 1")?;
    add_column(c, "roles", "reserved", "TEXT")?;
    add_column(c, "users", "control_role", "INTEGER")?;
    // A strategy for the devices one user owns (RustDesk's per-user strategy).
    add_column(c, "users", "strategy", "INTEGER")?;
    // Address books as in RustDesk Pro: tag colours, a password for the
    // whole book and one per computer, and a recycle bin (`deleted`).
    add_column(c, "books", "tag_colors", "TEXT NOT NULL DEFAULT '[]'")?;
    add_column(c, "books", "password", "TEXT NOT NULL DEFAULT ''")?;
    add_column(c, "book_entries", "password", "TEXT NOT NULL DEFAULT ''")?;
    add_column(c, "book_entries", "deleted", "INTEGER")?;
    let now = crate::now() as i64;
    for table in ["user_groups", "device_groups"] {
        let have: bool = c.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE builtin=1)"), [], |r| r.get(0))?;
        if !have {
            // A group someone already called "Default" becomes the default.
            let n = c.execute(&format!("UPDATE {table} SET builtin=1 WHERE name='Default'"), [])?;
            if n == 0 {
                c.execute(&format!("INSERT INTO {table} (name, builtin, created) VALUES ('Default', 1, ?1)"), [now])?;
            }
        }
    }
    // The roles of rounds 4 to 10 ("Full control", "View only", "Support
    // without files") stay as ordinary roles; the two reserved ones are made
    // (or taken over, by name) once.
    for (key, name) in RESERVED_ROLES {
        let have: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM roles WHERE reserved=?1)", [key], |r| r.get(0))?;
        if !have {
            let n = c.execute("UPDATE roles SET reserved=?1, perms=?2, force='' WHERE name=?3 COLLATE NOCASE", params![key, perms_json(&Permissions::ALL), name])?;
            if n == 0 {
                c.execute("INSERT INTO roles (name, perms, builtin, created, reserved) VALUES (?1,?2,1,?3,?4)", params![name, perms_json(&Permissions::ALL), now, key])?;
            }
        }
    }
    c.execute("UPDATE roles SET builtin = (reserved IS NOT NULL)", [])?;
    Ok(())
}

/// The reserved control roles: (key, name). "Default" is every logged-in
/// user's without one of their own (or whose role is turned off), "Not
/// Logged" is for people not logged in to this server.
pub const RESERVED_ROLES: [(&str, &str); 2] = [("default", "Default"), ("not_logged", "Not Logged")];

/// One permission of a control role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleState {
    /// The connected computer's own setting decides.
    Client,
    Enable,
    Disable,
}

impl RoleState {
    pub fn parse(s: &str) -> Option<RoleState> {
        match s {
            "client" => Some(RoleState::Client),
            "enable" => Some(RoleState::Enable),
            "disable" => Some(RoleState::Disable),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RoleState::Client => "Use client settings",
            RoleState::Enable => "Enable",
            RoleState::Disable => "Disable",
        }
    }
}

fn perms_json(p: &Permissions) -> String {
    serde_json::to_string(p).unwrap_or_default()
}

fn perms_of(s: &str) -> Permissions {
    let mut v: serde_json::Value = serde_json::from_str(s).unwrap_or_default();
    fill_privacy(&mut v);
    serde_json::from_value(v).unwrap_or(Permissions::NONE)
}

/// Permissions saved before a permission existed take it from an older one:
/// privacy mode from the actions (lock, restart), the terminal from mouse
/// and keyboard, the camera from seeing the screen.
fn fill_privacy(v: &mut serde_json::Value) {
    if let Some(o) = v.as_object_mut() {
        for (new, from) in [("privacy", "actions"), ("terminal", "input"), ("camera", "view"), ("block_input", "input"), ("remote_config", "actions"), ("printer", "view")] {
            if !o.contains_key(new) {
                let on = o.get(from).and_then(|a| a.as_bool()).unwrap_or(false);
                o.insert(new.into(), on.into());
            }
        }
    }
}

fn strategy_of(s: &str) -> Strategy {
    let mut v: serde_json::Value = serde_json::from_str(s).unwrap_or_default();
    if let Some(p) = v.get_mut("perms") {
        fill_privacy(p);
    }
    serde_json::from_value(v).unwrap_or_default()
}

#[cfg(test)]
mod privacy_tests {
    #[test]
    fn old_permissions_get_privacy_from_actions() {
        let full = r#"{"view":true,"input":true,"clipboard":true,"file_transfer":true,"tunnel":true,"chat":true,"audio":true,"actions":true,"recording":true}"#;
        assert!(super::perms_of(full).privacy && super::perms_of(full).terminal && super::perms_of(full).camera);
        let view = r#"{"view":true,"input":false,"clipboard":false,"file_transfer":false,"tunnel":false,"chat":true,"audio":false,"actions":false,"recording":false}"#;
        assert!(!super::perms_of(view).privacy && super::perms_of(view).view);
        let s = super::strategy_of(&format!(r#"{{"perms":{full},"record_incoming":true}}"#));
        assert!(s.perms.unwrap().privacy && s.record_incoming == Some(true) && s.allow_privacy.is_none());
    }
}

fn tags_of(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

/// Remove what belongs to a user who is being deleted (inside their delete).
pub fn forget_user(tx: &Transaction, id: i64) -> Result<()> {
    tx.execute("DELETE FROM book_entries WHERE book IN (SELECT id FROM books WHERE owner=?1 AND personal=1)", [id])?;
    tx.execute("DELETE FROM books WHERE owner=?1 AND personal=1", [id])?;
    tx.execute("DELETE FROM book_shares WHERE kind='user' AND target=?1", [id])?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct UserGroup {
    pub id: i64,
    pub name: String,
    pub note: String,
    /// The default group: everyone not in another group. Can't be deleted.
    pub builtin: bool,
    /// Members reach each other's devices.
    pub same_group: bool,
    /// The role they get then (`None`: full control).
    pub member_role: Option<i64>,
    /// Strategy for the devices its members own.
    pub strategy: Option<i64>,
    pub created: i64,
    pub members: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceGroup {
    pub id: i64,
    pub name: String,
    pub note: String,
    pub builtin: bool,
    pub strategy: Option<i64>,
    pub created: i64,
    pub devices: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Role {
    pub id: i64,
    pub name: String,
    /// Allowed: everything not set to "Disable".
    pub perms: Permissions,
    /// Set to "Enable": on whatever the connected computer says.
    pub force: Permissions,
    /// "Default" or "Not Logged" (can't be renamed or deleted).
    pub builtin: bool,
    pub created: i64,
    pub enabled: bool,
    /// "default" or "not_logged".
    pub reserved: Option<String>,
}

impl Role {
    pub fn state(&self, field: &str) -> RoleState {
        let get = |p: Permissions| p.fields().iter().find(|f| f.0 == field).is_some_and(|f| f.2);
        if !get(self.perms) {
            RoleState::Disable
        } else if get(self.force) {
            RoleState::Enable
        } else {
            RoleState::Client
        }
    }
    /// (allowed, forced) from a state per permission; unnamed ones take
    /// "Use client settings". Seeing the screen is always allowed.
    pub fn from_states(states: &BTreeMap<String, RoleState>) -> Result<(Permissions, Permissions), String> {
        let (mut perms, mut force) = (Permissions::ALL, Permissions::NONE);
        for (k, v) in states {
            if k == "view" || !perms.set(k, *v != RoleState::Disable) {
                return Err(format!("Unknown permission \"{k}\""));
            }
            force.set(k, *v == RoleState::Enable);
        }
        Ok((perms, force))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub id: i64,
    pub user_group: i64,
    /// "user_group" or "device_group".
    pub target_kind: String,
    pub target: i64,
    pub role: i64,
    pub created: i64,
}

impl Rule {
    pub fn target(&self) -> Target {
        if self.target_kind == "device_group" { Target::DeviceGroup(self.target) } else { Target::UserGroup(self.target) }
    }
}

#[derive(Debug, Clone)]
pub struct StrategyRow {
    pub id: i64,
    pub name: String,
    pub body: Strategy,
    pub created: i64,
    pub updated: i64,
    /// Off keeps its assignments but devices stop getting its settings.
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookRow {
    pub id: i64,
    pub name: String,
    pub owner: i64,
    pub owner_name: Option<String>,
    pub personal: bool,
    pub rev: i64,
    pub created: i64,
    pub entries: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Share {
    pub id: i64,
    pub book: i64,
    /// "user", "group" or "everyone".
    pub kind: String,
    pub target: i64,
    pub target_name: Option<String>,
    /// May change computers (read and write, or full control).
    pub write: bool,
    /// 0 read only, 1 read and write, 2 full control.
    pub level: i64,
}

impl Share {
    pub fn to(&self) -> ShareTo {
        match self.kind.as_str() {
            "group" => ShareTo::Group(self.target),
            "everyone" => ShareTo::Everyone,
            _ => ShareTo::User(self.target),
        }
    }

    pub fn right(&self) -> access::BookRight {
        access::BookRight::from_level(self.level)
    }
}

/// A computer in an address book's recycle bin.
#[derive(Debug, Clone, Serialize)]
pub struct BinEntry {
    pub peer: String,
    pub alias: String,
    pub deleted: i64,
}

/// How long removed computers stay in an address book's recycle bin.
pub const BIN_DAYS: i64 = 30;

const UG_COLS: &str = "g.id, g.name, g.note, g.builtin, g.same_group, g.member_role, g.strategy, g.created,
    (SELECT COUNT(*) FROM users u WHERE COALESCE(u.group_id, (SELECT id FROM user_groups WHERE builtin=1)) = g.id)";
const DG_COLS: &str = "g.id, g.name, g.note, g.builtin, g.strategy, g.created,
    (SELECT COUNT(*) FROM devices d WHERE COALESCE(d.group_id, (SELECT id FROM device_groups WHERE builtin=1)) = g.id)";
const BOOK_COLS: &str = "b.id, b.name, b.owner, u.name, b.personal, b.rev, b.created, (SELECT COUNT(*) FROM book_entries e WHERE e.book=b.id AND e.deleted IS NULL)";

fn ug_row(r: &rusqlite::Row) -> rusqlite::Result<UserGroup> {
    Ok(UserGroup {
        id: r.get(0)?,
        name: r.get(1)?,
        note: r.get(2)?,
        builtin: r.get::<_, i64>(3)? != 0,
        same_group: r.get::<_, i64>(4)? != 0,
        member_role: r.get(5)?,
        strategy: r.get(6)?,
        created: r.get(7)?,
        members: r.get(8)?,
    })
}

fn dg_row(r: &rusqlite::Row) -> rusqlite::Result<DeviceGroup> {
    Ok(DeviceGroup {
        id: r.get(0)?,
        name: r.get(1)?,
        note: r.get(2)?,
        builtin: r.get::<_, i64>(3)? != 0,
        strategy: r.get(4)?,
        created: r.get(5)?,
        devices: r.get(6)?,
    })
}

const ROLE_COLS: &str = "id, name, perms, builtin, created, force, enabled, reserved";

fn role_row(r: &rusqlite::Row) -> rusqlite::Result<Role> {
    let force: String = r.get(5)?;
    Ok(Role {
        id: r.get(0)?,
        name: r.get(1)?,
        perms: perms_of(&r.get::<_, String>(2)?),
        builtin: r.get::<_, i64>(3)? != 0,
        created: r.get(4)?,
        force: if force.is_empty() { Permissions::NONE } else { perms_of(&force) },
        enabled: r.get::<_, i64>(6)? != 0,
        reserved: r.get(7)?,
    })
}

fn rule_row(r: &rusqlite::Row) -> rusqlite::Result<Rule> {
    Ok(Rule { id: r.get(0)?, user_group: r.get(1)?, target_kind: r.get(2)?, target: r.get(3)?, role: r.get(4)?, created: r.get(5)? })
}

fn strategy_row(r: &rusqlite::Row) -> rusqlite::Result<StrategyRow> {
    Ok(StrategyRow { id: r.get(0)?, name: r.get(1)?, body: strategy_of(&r.get::<_, String>(2)?), created: r.get(3)?, updated: r.get(4)?, enabled: r.get::<_, i64>(5)? != 0 })
}

fn book_row(r: &rusqlite::Row) -> rusqlite::Result<BookRow> {
    Ok(BookRow {
        id: r.get(0)?,
        name: r.get(1)?,
        owner: r.get(2)?,
        owner_name: r.get(3)?,
        personal: r.get::<_, i64>(4)? != 0,
        rev: r.get(5)?,
        created: r.get(6)?,
        entries: r.get(7)?,
    })
}

fn share_row(r: &rusqlite::Row) -> rusqlite::Result<Share> {
    let level: i64 = r.get(5)?;
    Ok(Share { id: r.get(0)?, book: r.get(1)?, kind: r.get(2)?, target: r.get(3)?, target_name: r.get(4)?, write: level >= 1, level })
}

fn taken(e: rusqlite::Error) -> anyhow::Error {
    if e.to_string().contains("UNIQUE") {
        anyhow::anyhow!("that name is taken")
    } else {
        e.into()
    }
}

fn default_id(c: &Connection, table: &str) -> Result<i64> {
    Ok(c.query_row(&format!("SELECT id FROM {table} WHERE builtin=1"), [], |r| r.get(0))?)
}

/// The facts `access::decide` needs about one request.
pub struct Facts {
    pub who: Option<access::Who>,
    pub dev: access::Dev,
    pub grants: access::Grants,
}

impl Db {
    // --- groups ----------------------------------------------------------------------

    pub fn default_user_group(&self) -> Result<i64> {
        default_id(&self.0.lock().unwrap(), "user_groups")
    }

    pub fn default_device_group(&self) -> Result<i64> {
        default_id(&self.0.lock().unwrap(), "device_groups")
    }

    pub fn user_groups(&self) -> Result<Vec<UserGroup>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {UG_COLS} FROM user_groups g ORDER BY g.builtin DESC, g.name"))?;
        let rows = stmt.query_map([], ug_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn user_group(&self, id: i64) -> Result<Option<UserGroup>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {UG_COLS} FROM user_groups g WHERE g.id=?1"), [id], ug_row).optional()?)
    }

    pub fn device_groups(&self) -> Result<Vec<DeviceGroup>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {DG_COLS} FROM device_groups g ORDER BY g.builtin DESC, g.name"))?;
        let rows = stmt.query_map([], dg_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn device_group(&self, id: i64) -> Result<Option<DeviceGroup>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {DG_COLS} FROM device_groups g WHERE g.id=?1"), [id], dg_row).optional()?)
    }

    /// `device`: a device group, else a user group.
    pub fn create_group(&self, device: bool, name: &str, note: &str) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let table = if device { "device_groups" } else { "user_groups" };
        c.execute(&format!("INSERT INTO {table} (name, note, created) VALUES (?1,?2,?3)"), params![cut(name, 64), cut(note, 500), crate::now() as i64])
            .map_err(taken)?;
        Ok(c.last_insert_rowid())
    }

    pub fn rename_group(&self, device: bool, id: i64, name: &str, note: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        let table = if device { "device_groups" } else { "user_groups" };
        c.execute(&format!("UPDATE {table} SET name=?2, note=?3 WHERE id=?1"), params![id, cut(name, 64), cut(note, 500)]).map_err(taken)?;
        Ok(())
    }

    pub fn set_user_group_options(&self, id: i64, same_group: bool, member_role: Option<i64>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE user_groups SET same_group=?2, member_role=?3 WHERE id=?1", params![id, same_group as i64, member_role])?;
        Ok(())
    }

    pub fn set_group_strategy(&self, device: bool, id: i64, strategy: Option<i64>) -> Result<()> {
        let c = self.0.lock().unwrap();
        let table = if device { "device_groups" } else { "user_groups" };
        c.execute(&format!("UPDATE {table} SET strategy=?2 WHERE id=?1"), params![id, strategy])?;
        Ok(())
    }

    /// Delete a group: its members go to the default group and its access
    /// rules go. The default group can't be deleted.
    pub fn delete_group(&self, device: bool, id: i64) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let (table, members, kind) = if device { ("device_groups", "devices", "device_group") } else { ("user_groups", "users", "user_group") };
        let builtin: Option<i64> = tx.query_row(&format!("SELECT builtin FROM {table} WHERE id=?1"), [id], |r| r.get(0)).optional()?;
        match builtin {
            None => bail!("no such group"),
            Some(1) => bail!("the default group can't be deleted"),
            _ => {}
        }
        tx.execute(&format!("UPDATE {members} SET group_id=NULL WHERE group_id=?1"), [id])?;
        tx.execute("DELETE FROM access_rules WHERE target_kind=?1 AND target=?2", params![kind, id])?;
        if device {
            tx.execute("UPDATE custom_clients SET device_group=NULL WHERE device_group=?1", [id])?;
        } else {
            tx.execute("DELETE FROM access_rules WHERE user_group=?1", [id])?;
            tx.execute("DELETE FROM book_shares WHERE kind='group' AND target=?1", [id])?;
            tx.execute("UPDATE sso_providers SET default_group=NULL WHERE default_group=?1", [id])?;
        }
        crate::adminroles::forget_group(&tx, device, id)?;
        tx.execute(&format!("DELETE FROM {table} WHERE id=?1"), [id])?;
        tx.commit()?;
        Ok(())
    }

    /// Put users in a user group (`None` or the default group's id: the default).
    pub fn set_users_group(&self, users: &[i64], group: Option<i64>) -> Result<usize> {
        let mut c = self.0.lock().unwrap();
        let def = default_id(&c, "user_groups")?;
        let g = group.filter(|g| *g != def);
        let tx = c.transaction()?;
        let mut n = 0;
        for u in users {
            n += tx.execute("UPDATE users SET group_id=?2 WHERE id=?1", params![u, g])?;
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn set_devices_group(&self, devices: &[String], group: Option<i64>) -> Result<usize> {
        let mut c = self.0.lock().unwrap();
        let def = default_id(&c, "device_groups")?;
        let g = group.filter(|g| *g != def);
        let tx = c.transaction()?;
        let mut n = 0;
        for d in devices {
            n += tx.execute("UPDATE devices SET group_id=?2 WHERE id=?1", params![d, g])?;
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn set_devices_strategy(&self, devices: &[String], strategy: Option<i64>) -> Result<usize> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let mut n = 0;
        for d in devices {
            n += tx.execute("UPDATE devices SET strategy=?2 WHERE id=?1", params![d, strategy])?;
        }
        tx.commit()?;
        Ok(n)
    }

    // --- roles and rules ---------------------------------------------------------------

    pub fn roles(&self) -> Result<Vec<Role>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {ROLE_COLS} FROM roles ORDER BY builtin DESC, reserved, id"))?;
        let rows = stmt.query_map([], role_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn role(&self, id: i64) -> Result<Option<Role>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {ROLE_COLS} FROM roles WHERE id=?1"), [id], role_row).optional()?)
    }

    pub fn reserved_role(&self, key: &str) -> Result<Option<Role>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {ROLE_COLS} FROM roles WHERE reserved=?1"), [key], role_row).optional()?)
    }

    pub fn create_role(&self, name: &str, perms: &Permissions, force: &Permissions, enabled: bool) -> Result<i64> {
        let c = self.0.lock().unwrap();
        c.execute(
            "INSERT INTO roles (name, perms, force, enabled, created) VALUES (?1,?2,?3,?4,?5)",
            params![cut(name, 64), perms_json(perms), perms_json(force), enabled as i64, crate::now() as i64],
        )
        .map_err(taken)?;
        Ok(c.last_insert_rowid())
    }

    pub fn update_role(&self, id: i64, name: &str, perms: &Permissions, force: &Permissions, enabled: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute(
            "UPDATE roles SET name=?2, perms=?3, force=?4, enabled=?5 WHERE id=?1",
            params![id, cut(name, 64), perms_json(perms), perms_json(force), enabled as i64],
        )
        .map_err(taken)?;
        Ok(())
    }

    /// How many users have a role.
    pub fn role_uses(&self, id: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT COUNT(*) FROM users WHERE control_role=?1", [id], |r| r.get(0))?)
    }

    /// Delete a role. Access rules and groups of older servers that named it
    /// only grant access now, so they keep working.
    pub fn delete_role(&self, id: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        let def: i64 = c.query_row("SELECT id FROM roles WHERE reserved='default'", [], |r| r.get(0))?;
        c.execute("UPDATE access_rules SET role=?2 WHERE role=?1", [id, def])?;
        c.execute("UPDATE user_groups SET member_role=NULL WHERE member_role=?1", [id])?;
        c.execute("DELETE FROM roles WHERE id=?1 AND reserved IS NULL", [id])?;
        Ok(())
    }

    /// The users' control role (`None`: Default).
    pub fn set_users_role(&self, users: &[i64], role: Option<i64>) -> Result<usize> {
        let c = self.0.lock().unwrap();
        let mut n = 0;
        for u in users {
            n += c.execute("UPDATE users SET control_role=?2 WHERE id=?1", params![u, role])?;
        }
        Ok(n)
    }

    /// The strategy for the devices these users own (`None`: none of their own).
    pub fn set_users_strategy(&self, users: &[i64], strategy: Option<i64>) -> Result<usize> {
        let c = self.0.lock().unwrap();
        let mut n = 0;
        for u in users {
            n += c.execute("UPDATE users SET strategy=?2 WHERE id=?1", params![u, strategy])?;
        }
        Ok(n)
    }

    pub fn user_strategy(&self, user: i64) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT strategy FROM users WHERE id=?1", [user], |r| r.get(0)).optional()?.flatten())
    }

    pub fn user_role(&self, user: i64) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT control_role FROM users WHERE id=?1", [user], |r| r.get(0)).optional()?.flatten())
    }

    /// What a controller's control role allows and turns on: their own role
    /// when it's on, else Default ("Not Logged" when not logged in). A role
    /// that is off, or missing, leaves everything to the connected computer.
    pub fn control_role(&self, user: Option<i64>) -> Result<(Permissions, Permissions)> {
        let c = self.0.lock().unwrap();
        let get = |sql: &str, p: i64| -> Result<Option<Role>> { Ok(c.query_row(&format!("SELECT {ROLE_COLS} FROM roles WHERE {sql}"), [p], role_row).optional()?) };
        let role = match user {
            None => c.query_row(&format!("SELECT {ROLE_COLS} FROM roles WHERE reserved='not_logged'"), [], role_row).optional()?,
            Some(u) => {
                let own: Option<i64> = c.query_row("SELECT control_role FROM users WHERE id=?1", [u], |r| r.get(0)).optional()?.flatten();
                match own.map(|r| get("id=?1 AND enabled=1", r)).transpose()?.flatten() {
                    Some(r) => Some(r),
                    None => c.query_row(&format!("SELECT {ROLE_COLS} FROM roles WHERE reserved='default'"), [], role_row).optional()?,
                }
            }
        };
        Ok(match role.filter(|r| r.enabled) {
            Some(r) => (Permissions { view: true, ..r.perms }, r.force.intersect(r.perms)),
            None => (Permissions::ALL, Permissions::NONE),
        })
    }

    pub fn rules(&self) -> Result<Vec<Rule>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare("SELECT id, user_group, target_kind, target, role, created FROM access_rules ORDER BY id")?;
        let rows = stmt.query_map([], rule_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn rule(&self, id: i64) -> Result<Option<Rule>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT id, user_group, target_kind, target, role, created FROM access_rules WHERE id=?1", [id], rule_row).optional()?)
    }

    /// Add a rule, or change the role of the same one.
    pub fn put_rule(&self, user_group: i64, target: Target, role: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let (kind, t) = match target {
            Target::UserGroup(g) => ("user_group", g),
            Target::DeviceGroup(g) => ("device_group", g),
        };
        c.execute(
            "INSERT INTO access_rules (user_group, target_kind, target, role, created) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT (user_group, target_kind, target) DO UPDATE SET role=excluded.role",
            params![user_group, kind, t, role, crate::now() as i64],
        )?;
        Ok(c.query_row("SELECT id FROM access_rules WHERE user_group=?1 AND target_kind=?2 AND target=?3", params![user_group, kind, t], |r| r.get(0))?)
    }

    pub fn delete_rule(&self, id: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("DELETE FROM access_rules WHERE id=?1", [id])?;
        Ok(())
    }

    /// Everything `access::decide` needs for `user` (None: not logged in)
    /// reaching `device`. None when the device doesn't exist.
    pub fn access_facts(&self, user: Option<i64>, device: &str) -> Result<Option<Facts>> {
        let c = self.0.lock().unwrap();
        let def_ug = default_id(&c, "user_groups")?;
        let def_dg = default_id(&c, "device_groups")?;
        let d: Option<(i64, Option<i64>, Option<i64>)> = c
            .query_row("SELECT disabled, owner, group_id FROM devices WHERE id=?1", [device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((disabled, owner, dgroup)) = d else { return Ok(None) };
        let owner_group = match owner {
            Some(o) => c.query_row("SELECT group_id FROM users WHERE id=?1", [o], |r| r.get::<_, Option<i64>>(0)).optional()?.map(|g| g.unwrap_or(def_ug)),
            None => None,
        };
        let group = dgroup.unwrap_or(def_dg);
        let dev = access::Dev { disabled: disabled != 0, owner, owner_group, group, default_group: group == def_dg };
        let who = match user {
            Some(u) => c
                .query_row("SELECT role, disabled, group_id FROM users WHERE id=?1", [u], |r| {
                    Ok(access::Who {
                        user_id: u,
                        admin: r.get::<_, String>(0)? == "admin",
                        disabled: r.get::<_, i64>(1)? != 0,
                        group: r.get::<_, Option<i64>>(2)?.unwrap_or(def_ug),
                    })
                })
                .optional()?,
            None => None,
        };
        let mut grants = access::Grants::default();
        if let Some(w) = &who {
            let (same, member_role): (i64, Option<i64>) =
                c.query_row("SELECT same_group, member_role FROM user_groups WHERE id=?1", [w.group], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, None));
            grants.same_group = same != 0;
            // Since round 11 groups and rules only grant access; what the
            // session may do comes from the user's control role.
            let _ = member_role;
            grants.member_role = None;
            let mut stmt = c.prepare("SELECT target_kind, target FROM access_rules WHERE user_group=?1")?;
            grants.rules = stmt
                .query_map([w.group], |r| {
                    let kind: String = r.get(0)?;
                    let t: i64 = r.get(1)?;
                    Ok((if kind == "device_group" { Target::DeviceGroup(t) } else { Target::UserGroup(t) }, Permissions::ALL))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
        }
        // A user who was deleted is "not logged in"; a token check stops that
        // earlier, this is the second line.
        let who = if user.is_some() && who.is_none() { Some(access::Who { user_id: -1, admin: false, disabled: true, group: def_ug }) } else { who };
        Ok(Some(Facts { who, dev, grants }))
    }

    // --- strategies ------------------------------------------------------------------

    pub fn strategies(&self) -> Result<Vec<StrategyRow>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare("SELECT id, name, body, created, updated, enabled FROM strategies ORDER BY name")?;
        let rows = stmt.query_map([], strategy_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn strategy(&self, id: i64) -> Result<Option<StrategyRow>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT id, name, body, created, updated, enabled FROM strategies WHERE id=?1", [id], strategy_row).optional()?)
    }

    pub fn create_strategy(&self, name: &str, body: &Strategy) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let now = crate::now() as i64;
        let mut body = body.clone();
        body.name = Some(cut(name, 64));
        c.execute(
            "INSERT INTO strategies (name, body, created, updated) VALUES (?1,?2,?3,?3)",
            params![cut(name, 64), serde_json::to_string(&body)?, now],
        )
        .map_err(taken)?;
        Ok(c.last_insert_rowid())
    }

    pub fn update_strategy(&self, id: i64, name: &str, body: &Strategy) -> Result<()> {
        let c = self.0.lock().unwrap();
        let mut body = body.clone();
        body.name = Some(cut(name, 64));
        c.execute(
            "UPDATE strategies SET name=?2, body=?3, updated=?4 WHERE id=?1",
            params![id, cut(name, 64), serde_json::to_string(&body)?, crate::now() as i64],
        )
        .map_err(taken)?;
        Ok(())
    }

    pub fn set_strategy_enabled(&self, id: i64, on: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE strategies SET enabled=?2, updated=?3 WHERE id=?1", params![id, on as i64, crate::now() as i64])?;
        Ok(())
    }

    /// Delete a strategy and take it off everything it was assigned to.
    pub fn delete_strategy(&self, id: i64) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("UPDATE devices SET strategy=NULL WHERE strategy=?1", [id])?;
        tx.execute("UPDATE device_groups SET strategy=NULL WHERE strategy=?1", [id])?;
        tx.execute("UPDATE user_groups SET strategy=NULL WHERE strategy=?1", [id])?;
        tx.execute("UPDATE users SET strategy=NULL WHERE strategy=?1", [id])?;
        tx.execute("UPDATE custom_clients SET strategy=NULL WHERE strategy=?1", [id])?;
        tx.execute("DELETE FROM settings WHERE key='default_strategy' AND value=?1", [id.to_string()])?;
        tx.execute("DELETE FROM strategies WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn default_strategy(&self) -> Result<Option<i64>> {
        let c = self.0.lock().unwrap();
        let v: Option<String> = c.query_row("SELECT value FROM settings WHERE key='default_strategy'", [], |r| r.get(0)).optional()?;
        Ok(v.and_then(|v| v.parse().ok()))
    }

    pub fn set_default_strategy(&self, id: Option<i64>) -> Result<()> {
        let c = self.0.lock().unwrap();
        match id {
            Some(id) => c.execute(
                "INSERT INTO settings (key, value) VALUES ('default_strategy', ?1) ON CONFLICT (key) DO UPDATE SET value=excluded.value",
                [id.to_string()],
            )?,
            None => c.execute("DELETE FROM settings WHERE key='default_strategy'", [])?,
        };
        Ok(())
    }

    /// The four layers of a device's strategy: the server default, its
    /// owner's user group, its device group and the device itself.
    /// Strategies from the weakest to the strongest: the server default, the
    /// owner's user group's, the device group's, the owner's own, the
    /// device's own.
    pub fn strategy_layers(&self, device: &str) -> Result<[Option<Strategy>; 5]> {
        let c = self.0.lock().unwrap();
        let get = |id: Option<i64>| -> Result<Option<Strategy>> {
            Ok(match id {
                Some(id) => c.query_row("SELECT body FROM strategies WHERE id=?1 AND enabled=1", [id], |r| r.get::<_, String>(0)).optional()?.map(|b| strategy_of(&b)),
                None => None,
            })
        };
        let def: Option<i64> =
            c.query_row("SELECT value FROM settings WHERE key='default_strategy'", [], |r| r.get::<_, String>(0)).optional()?.and_then(|v| v.parse().ok());
        let d: Option<(Option<i64>, Option<i64>, Option<i64>)> = c
            .query_row("SELECT owner, group_id, strategy FROM devices WHERE id=?1", [device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((owner, dgroup, dstrategy)) = d else { return Ok([get(def)?, None, None, None, None]) };
        let user_strategy: Option<i64> = match owner {
            Some(o) => c.query_row("SELECT strategy FROM users WHERE id=?1", [o], |r| r.get(0)).optional()?.flatten(),
            None => None,
        };
        let ug_strategy: Option<i64> = match owner {
            Some(o) => c
                .query_row(
                    "SELECT g.strategy FROM users u JOIN user_groups g ON g.id = COALESCE(u.group_id, (SELECT id FROM user_groups WHERE builtin=1)) WHERE u.id=?1",
                    [o],
                    |r| r.get(0),
                )
                .optional()?
                .flatten(),
            None => None,
        };
        let dg_strategy: Option<i64> = c
            .query_row(
                "SELECT strategy FROM device_groups WHERE id = COALESCE(?1, (SELECT id FROM device_groups WHERE builtin=1))",
                [dgroup],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok([get(def)?, get(ug_strategy)?, get(dg_strategy)?, get(user_strategy)?, get(dstrategy)?])
    }

    /// The effective strategy of a device (see `access::layer`).
    pub fn effective_strategy(&self, device: &str) -> Result<Strategy> {
        Ok(crate::access::layer(&self.strategy_layers(device)?))
    }

    // --- address books ---------------------------------------------------------------

    /// The user's own "My address book", made on first use.
    pub fn personal_book(&self, user: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let id: Option<i64> = c.query_row("SELECT id FROM books WHERE owner=?1 AND personal=1", [user], |r| r.get(0)).optional()?;
        if let Some(id) = id {
            return Ok(id);
        }
        c.execute("INSERT INTO books (name, owner, personal, created) VALUES ('My address book', ?1, 1, ?2)", params![user, crate::now() as i64])?;
        Ok(c.last_insert_rowid())
    }

    pub fn book(&self, id: i64) -> Result<Option<BookRow>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {BOOK_COLS} FROM books b LEFT JOIN users u ON u.id=b.owner WHERE b.id=?1"), [id], book_row).optional()?)
    }

    /// Every shared book (not personal ones) and this user's personal book.
    pub fn books_for_listing(&self, user: i64) -> Result<Vec<BookRow>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!(
            "SELECT {BOOK_COLS} FROM books b LEFT JOIN users u ON u.id=b.owner WHERE b.personal=0 OR b.owner=?1 ORDER BY b.personal DESC, b.name"
        ))?;
        let rows = stmt.query_map([user], book_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// A shared (not personal) address book by name, ignoring case.
    pub fn shared_book_by_name(&self, name: &str) -> Result<Option<BookRow>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(
            &format!("SELECT {BOOK_COLS} FROM books b LEFT JOIN users u ON u.id=b.owner WHERE b.personal=0 AND lower(b.name)=lower(?1) ORDER BY b.id LIMIT 1"),
            [name],
            book_row,
        )
        .optional()?)
    }

    pub fn book_shares(&self, book: i64) -> Result<Vec<Share>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT s.id, s.book, s.kind, s.target,
               CASE s.kind WHEN 'user' THEN (SELECT name FROM users WHERE id=s.target) WHEN 'group' THEN (SELECT name FROM user_groups WHERE id=s.target) ELSE 'Everyone' END,
               s.write FROM book_shares s WHERE s.book=?1 ORDER BY s.kind='everyone' DESC, s.kind DESC, s.id",
        )?;
        let rows = stmt.query_map([book], share_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The right `u` has on book `b`.
    pub fn book_right(&self, u: &User, b: &BookRow) -> Result<Option<access::BookRight>> {
        let group = match u.group {
            Some(g) => g,
            None => self.default_user_group()?,
        };
        let shares: Vec<(ShareTo, access::BookRight)> = self.book_shares(b.id)?.iter().map(|s| (s.to(), s.right())).collect();
        Ok(access::book_right(u.id, u.is_admin(), group, b.owner, b.personal, &shares))
    }

    pub fn create_book(&self, name: &str, owner: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        c.execute("INSERT INTO books (name, owner, personal, created) VALUES (?1,?2,0,?3)", params![cut(name, 64), owner, crate::now() as i64])?;
        Ok(c.last_insert_rowid())
    }

    pub fn rename_book(&self, id: i64, name: &str) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE books SET name=?2, rev=rev+1 WHERE id=?1", params![id, cut(name, 64)])?;
        Ok(())
    }

    pub fn delete_book(&self, id: i64) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM book_entries WHERE book=?1", [id])?;
        tx.execute("DELETE FROM book_shares WHERE book=?1", [id])?;
        tx.execute("DELETE FROM books WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    /// Share with a user, a group or everyone (or change the right of an
    /// existing share).
    pub fn put_share(&self, book: i64, to: ShareTo, right: access::BookRight) -> Result<()> {
        let c = self.0.lock().unwrap();
        let (kind, t) = match to {
            ShareTo::User(u) => ("user", u),
            ShareTo::Group(g) => ("group", g),
            ShareTo::Everyone => ("everyone", 0),
        };
        c.execute(
            "INSERT INTO book_shares (book, kind, target, write) VALUES (?1,?2,?3,?4)
             ON CONFLICT (book, kind, target) DO UPDATE SET write=excluded.write",
            params![book, kind, t, right.level()],
        )?;
        Ok(())
    }

    pub fn delete_share(&self, book: i64, share: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM book_shares WHERE id=?1 AND book=?2", params![share, book])? == 1)
    }

    pub fn book_content(&self, id: i64) -> Result<Book> {
        let c = self.0.lock().unwrap();
        let (tags, colors, password): (String, String, String) = c
            .query_row("SELECT tags, tag_colors, password FROM books WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?
            .unwrap_or_default();
        let mut stmt = c.prepare("SELECT peer, alias, tags, note, password FROM book_entries WHERE book=?1 AND deleted IS NULL ORDER BY pos, rowid")?;
        let entries = stmt
            .query_map([id], |r| {
                Ok(BookEntry { id: r.get(0)?, alias: r.get(1)?, tags: tags_of(&r.get::<_, String>(2)?), note: r.get(3)?, password: r.get(4)? })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Book { tags: tags_of(&tags), entries, colors: serde_json::from_str(&colors).unwrap_or_default(), password })
    }

    /// Replace a book's contents; returns its new revision. Computers that
    /// are no longer in it go to its recycle bin.
    pub fn save_book(&self, id: i64, b: &Book) -> Result<i64> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let now = crate::now() as i64;
        tx.execute(
            "UPDATE books SET tags=?2, tag_colors=?3, password=?4, rev=rev+1 WHERE id=?1",
            params![id, serde_json::to_string(&b.tags)?, serde_json::to_string(&b.colors)?, b.password],
        )?;
        tx.execute("UPDATE book_entries SET deleted=?2 WHERE book=?1 AND deleted IS NULL", params![id, now])?;
        for (i, e) in b.entries.iter().enumerate() {
            tx.execute(
                "INSERT OR REPLACE INTO book_entries (book, peer, alias, tags, note, pos, password, deleted) VALUES (?1,?2,?3,?4,?5,?6,?7,NULL)",
                params![id, e.id, e.alias, serde_json::to_string(&e.tags)?, e.note, i as i64, e.password],
            )?;
        }
        tx.execute("DELETE FROM book_entries WHERE book=?1 AND deleted IS NOT NULL AND deleted < ?2", params![id, now - BIN_DAYS * 86400])?;
        let rev: i64 = tx.query_row("SELECT rev FROM books WHERE id=?1", [id], |r| r.get(0))?;
        tx.commit()?;
        Ok(rev)
    }

    /// The computers in a book's recycle bin, newest first.
    pub fn book_bin(&self, id: i64) -> Result<Vec<BinEntry>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT peer, alias, deleted FROM book_entries WHERE book=?1 AND deleted IS NOT NULL AND deleted >= ?2 ORDER BY deleted DESC, peer",
        )?;
        let cutoff = crate::now() as i64 - BIN_DAYS * 86400;
        let rows = stmt.query_map(params![id, cutoff], |r| Ok(BinEntry { peer: r.get(0)?, alias: r.get(1)?, deleted: r.get(2)? }))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Put a computer back from the bin (at the end of the book); returns
    /// the new revision, or None if it isn't in the bin.
    pub fn restore_from_bin(&self, id: i64, peer: &str) -> Result<Option<i64>> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let pos: i64 = tx.query_row("SELECT COALESCE(MAX(pos), -1) + 1 FROM book_entries WHERE book=?1 AND deleted IS NULL", [id], |r| r.get(0))?;
        if tx.execute("UPDATE book_entries SET deleted=NULL, pos=?3 WHERE book=?1 AND peer=?2 AND deleted IS NOT NULL", params![id, peer, pos])? == 0 {
            return Ok(None);
        }
        tx.execute("UPDATE books SET rev=rev+1 WHERE id=?1", [id])?;
        let rev: i64 = tx.query_row("SELECT rev FROM books WHERE id=?1", [id], |r| r.get(0))?;
        tx.commit()?;
        Ok(Some(rev))
    }

    /// Delete computers from the bin for good: one, or all of them.
    pub fn purge_bin(&self, id: i64, peer: Option<&str>) -> Result<usize> {
        let c = self.0.lock().unwrap();
        Ok(match peer {
            Some(p) => c.execute("DELETE FROM book_entries WHERE book=?1 AND peer=?2 AND deleted IS NOT NULL", params![id, p])?,
            None => c.execute("DELETE FROM book_entries WHERE book=?1 AND deleted IS NOT NULL", [id])?,
        })
    }

    /// Users who can read a book (to tell their apps it changed).
    pub fn book_readers(&self, id: i64) -> Result<Vec<i64>> {
        let c = self.0.lock().unwrap();
        let def = default_id(&c, "user_groups")?;
        let mut stmt = c.prepare(
            "SELECT owner FROM books WHERE id=?1
             UNION SELECT id FROM users WHERE role='admin' AND (SELECT personal FROM books WHERE id=?1)=0
             UNION SELECT target FROM book_shares WHERE book=?1 AND kind='user'
             UNION SELECT u.id FROM users u JOIN book_shares s ON s.book=?1 AND s.kind='group' AND s.target=COALESCE(u.group_id, ?2)
             UNION SELECT u.id FROM users u JOIN book_shares s ON s.book=?1 AND s.kind='everyone'",
        )?;
        let rows = stmt.query_map(params![id, def], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Role as UserRole;

    #[test]
    fn groups_rules_strategies_books() {
        let db = Db::memory();
        let admin = db.create_user("admin", "h", UserRole::Admin, false).unwrap();
        let bob = db.create_user("bob", "h", UserRole::User, false).unwrap();
        let def_ug = db.default_user_group().unwrap();
        let def_dg = db.default_device_group().unwrap();
        assert_eq!(db.roles().unwrap().len(), 2, "Default and Not Logged");
        let support = db.create_group(false, "Support", "").unwrap();
        assert!(db.create_group(false, "support", "").is_err(), "names are unique, any case");
        let servers = db.create_group(true, "Servers", "").unwrap();
        db.register("u1", "secretsecretsecret", &[0; 32], "pc", "linux", "x", "0.1", "1.2.3.4").unwrap();
        let dev = db.devices(&crate::db::Scope::All).unwrap().remove(0).id;
        // Unmanaged, nobody logged in: allowed with the password.
        let f = db.access_facts(None, &dev).unwrap().unwrap();
        assert!(!f.dev.managed());
        assert!(db.access_facts(None, "nope12345").unwrap().is_none());
        // Bob in Support with a rule to Servers.
        db.set_users_group(&[bob], Some(support)).unwrap();
        db.set_devices_group(std::slice::from_ref(&dev), Some(servers)).unwrap();
        let def_role = db.reserved_role("default").unwrap().unwrap();
        db.put_rule(support, Target::DeviceGroup(servers), def_role.id).unwrap();
        db.put_rule(support, Target::DeviceGroup(servers), def_role.id).unwrap();
        assert_eq!(db.rules().unwrap().len(), 1, "the same rule twice is one rule");
        let f = db.access_facts(Some(bob), &dev).unwrap().unwrap();
        assert_eq!(f.who.as_ref().unwrap().group, support);
        assert!(f.dev.managed());
        match access::decide(f.who.as_ref(), &f.dev, false, true, &f.grants) {
            access::Decision::Allow { perms, granted, .. } => assert!(granted && perms == Permissions::ALL, "rules only grant access"),
            d => panic!("{d:?}"),
        }
        // Control roles: Bob gets Default until he has one of his own.
        assert_eq!(db.control_role(Some(bob)).unwrap(), (Permissions::ALL, Permissions::NONE));
        let mut states = BTreeMap::new();
        states.insert("file_transfer".to_string(), RoleState::Disable);
        states.insert("clipboard".to_string(), RoleState::Enable);
        let (p, force) = Role::from_states(&states).unwrap();
        let helpdesk = db.create_role("Helpdesk", &p, &force, true).unwrap();
        db.set_users_role(&[bob], Some(helpdesk)).unwrap();
        let (p2, f2) = db.control_role(Some(bob)).unwrap();
        assert!(!p2.file_transfer && p2.input && f2.clipboard && !f2.input);
        let r = db.role(helpdesk).unwrap().unwrap();
        assert_eq!((r.state("file_transfer"), r.state("clipboard"), r.state("input")), (RoleState::Disable, RoleState::Enable, RoleState::Client));
        assert_eq!(db.role_uses(helpdesk).unwrap(), 1);
        // A role that's off falls back to Default; Not Logged is for nobody logged in.
        db.update_role(helpdesk, "Helpdesk", &p, &force, false).unwrap();
        assert_eq!(db.control_role(Some(bob)).unwrap().0, Permissions::ALL);
        let nl = db.reserved_role("not_logged").unwrap().unwrap();
        db.update_role(nl.id, &nl.name, &Permissions { view: true, ..Permissions::NONE }, &Permissions::NONE, true).unwrap();
        assert!(!db.control_role(None).unwrap().0.input);
        db.delete_role(helpdesk).unwrap();
        db.delete_role(def_role.id).unwrap();
        assert!(db.reserved_role("default").unwrap().is_some(), "reserved roles stay");
        // Per-user strategy sits between the device group's and the device's.
        db.set_users_strategy(&[bob], None).unwrap();
        // Deleting the device group moves the device back and drops the rule.
        db.delete_group(true, servers).unwrap();
        assert_eq!(db.device(&dev).unwrap().unwrap().group, None);
        assert!(db.rules().unwrap().is_empty());
        assert!(db.delete_group(true, def_dg).is_err(), "the default group stays");
        assert_eq!(db.user_groups().unwrap().iter().find(|g| g.id == def_ug).unwrap().members, 1);

        // Strategy layers: default < user group < device group < device.
        let s = |f: fn(&mut Strategy)| {
            let mut x = Strategy::default();
            f(&mut x);
            x
        };
        let s_def = db.create_strategy("Base", &s(|x| { x.allow_incoming = Some(true); x.otp_length = Some(8); })).unwrap();
        let s_ug = db.create_strategy("Team", &s(|x| { x.otp_length = Some(6); x.require_login = Some(true); })).unwrap();
        let s_dg = db.create_strategy("Group", &s(|x| x.require_login = Some(false))).unwrap();
        let s_dev = db.create_strategy("Device", &s(|x| x.max_fps = Some(10))).unwrap();
        db.set_default_strategy(Some(s_def)).unwrap();
        db.set_device_owner(&dev, Some(bob)).unwrap();
        db.set_group_strategy(false, support, Some(s_ug)).unwrap();
        let e = db.effective_strategy(&dev).unwrap();
        assert_eq!((e.allow_incoming, e.otp_length, e.require_login), (Some(true), Some(6), Some(true)));
        db.set_group_strategy(true, def_dg, Some(s_dg)).unwrap();
        db.set_devices_strategy(std::slice::from_ref(&dev), Some(s_dev)).unwrap();
        let e = db.effective_strategy(&dev).unwrap();
        assert_eq!((e.otp_length, e.require_login, e.max_fps), (Some(6), Some(false), Some(10)));
        assert_eq!(e.name.as_deref(), Some("Device"));
        // A strategy turned off stays assigned but stops counting.
        db.set_strategy_enabled(s_dg, false).unwrap();
        assert_eq!(db.effective_strategy(&dev).unwrap().require_login, Some(true));
        assert!(!db.strategy(s_dg).unwrap().unwrap().enabled);
        db.set_strategy_enabled(s_dg, true).unwrap();
        assert_eq!(db.effective_strategy(&dev).unwrap().require_login, Some(false));
        db.delete_strategy(s_dev).unwrap();
        assert_eq!(db.device(&dev).unwrap().unwrap().strategy, None);
        assert_eq!(db.effective_strategy(&dev).unwrap().max_fps, None);
        let s_user = db.create_strategy("Bob's", &s(|x| { x.max_fps = Some(20); x.require_login = Some(true); })).unwrap();
        db.set_users_strategy(&[bob], Some(s_user)).unwrap();
        let e = db.effective_strategy(&dev).unwrap();
        assert_eq!((e.max_fps, e.require_login), (Some(20), Some(true)), "the owner's strategy wins over the device group's");
        db.delete_strategy(s_user).unwrap();
        assert_eq!(db.user_strategy(bob).unwrap(), None);

        // Books: personal is made once; shares decide who reads.
        let p = db.personal_book(bob).unwrap();
        assert_eq!(db.personal_book(bob).unwrap(), p);
        let shared = db.create_book("Customers", admin).unwrap();
        let bob_u = db.user(bob).unwrap().unwrap();
        let b = db.book(shared).unwrap().unwrap();
        assert_eq!(db.book_right(&bob_u, &b).unwrap(), None);
        db.put_share(shared, ShareTo::Group(support), access::BookRight::Read).unwrap();
        assert_eq!(db.book_right(&bob_u, &b).unwrap(), Some(access::BookRight::Read));
        db.put_share(shared, ShareTo::User(bob), access::BookRight::Write).unwrap();
        assert_eq!(db.book_right(&bob_u, &b).unwrap(), Some(access::BookRight::Write));
        let mut readers = db.book_readers(shared).unwrap();
        readers.sort();
        assert_eq!(readers, vec![admin, bob]);
        assert_eq!(db.book_readers(p).unwrap(), vec![bob], "admins don't read personal books");
        let mut book = Book::default();
        book.apply(&tether_proto::book::BookOp::Upsert(BookEntry { id: "123456789".into(), alias: "A".into(), tags: vec!["x".into()], ..Default::default() })).unwrap();
        let rev = db.save_book(shared, &book).unwrap();
        assert!(rev > b.rev);
        assert_eq!(db.book_content(shared).unwrap(), book);
        // Removing a computer puts it in the recycle bin, and it comes back.
        book.apply(&tether_proto::book::BookOp::Remove("123456789".into())).unwrap();
        db.save_book(shared, &book).unwrap();
        assert!(db.book_content(shared).unwrap().entries.is_empty());
        assert_eq!(db.book(shared).unwrap().unwrap().entries, 0);
        assert_eq!(db.book_bin(shared).unwrap().len(), 1);
        assert!(db.restore_from_bin(shared, "123456789").unwrap().is_some());
        assert_eq!(db.book_content(shared).unwrap().entries.len(), 1);
        assert!(db.book_bin(shared).unwrap().is_empty());
        db.save_book(shared, &Book::default()).unwrap();
        assert_eq!(db.purge_bin(shared, None).unwrap(), 1);
        assert!(db.restore_from_bin(shared, "123456789").unwrap().is_none());
        // A share to everyone reaches every user.
        let carol = db.create_user("carol", "h", UserRole::User, false).unwrap();
        db.put_share(shared, ShareTo::Everyone, access::BookRight::Manage).unwrap();
        assert!(db.book_readers(shared).unwrap().contains(&carol));
        assert_eq!(db.book_right(&db.user(carol).unwrap().unwrap(), &b).unwrap(), Some(access::BookRight::Manage));
        // Deleting bob removes his personal book and his user shares.
        db.delete_user(bob).unwrap();
        assert!(db.book(p).unwrap().is_none());
        assert_eq!(db.book_shares(shared).unwrap().len(), 2);
        db.delete_group(false, support).unwrap();
        assert_eq!(db.book_shares(shared).unwrap().len(), 1, "only the share to everyone is left");
    }
}
