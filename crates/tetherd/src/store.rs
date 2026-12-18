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
    let roles: i64 = c.query_row("SELECT COUNT(*) FROM roles", [], |r| r.get(0))?;
    if roles == 0 {
        for (name, p) in builtin_roles() {
            c.execute("INSERT INTO roles (name, perms, builtin, created) VALUES (?1,?2,1,?3)", params![name, perms_json(&p), now])?;
        }
    }
    Ok(())
}

/// The roles a new server starts with.
pub fn builtin_roles() -> [(&'static str, Permissions); 3] {
    [
        ("Full control", Permissions::ALL),
        ("View only", Permissions { view: true, ..Permissions::NONE }),
        ("Support without files", Permissions { file_transfer: false, tunnel: false, ..Permissions::ALL }),
    ]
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
        for (new, from) in [("privacy", "actions"), ("terminal", "input"), ("camera", "view")] {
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
    pub perms: Permissions,
    pub builtin: bool,
    pub created: i64,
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
    /// "user" or "group".
    pub kind: String,
    pub target: i64,
    pub target_name: Option<String>,
    pub write: bool,
}

impl Share {
    pub fn to(&self) -> ShareTo {
        if self.kind == "group" { ShareTo::Group(self.target) } else { ShareTo::User(self.target) }
    }
}

const UG_COLS: &str = "g.id, g.name, g.note, g.builtin, g.same_group, g.member_role, g.strategy, g.created,
    (SELECT COUNT(*) FROM users u WHERE COALESCE(u.group_id, (SELECT id FROM user_groups WHERE builtin=1)) = g.id)";
const DG_COLS: &str = "g.id, g.name, g.note, g.builtin, g.strategy, g.created,
    (SELECT COUNT(*) FROM devices d WHERE COALESCE(d.group_id, (SELECT id FROM device_groups WHERE builtin=1)) = g.id)";
const BOOK_COLS: &str = "b.id, b.name, b.owner, u.name, b.personal, b.rev, b.created, (SELECT COUNT(*) FROM book_entries e WHERE e.book=b.id)";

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

fn role_row(r: &rusqlite::Row) -> rusqlite::Result<Role> {
    Ok(Role { id: r.get(0)?, name: r.get(1)?, perms: perms_of(&r.get::<_, String>(2)?), builtin: r.get::<_, i64>(3)? != 0, created: r.get(4)? })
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
    Ok(Share { id: r.get(0)?, book: r.get(1)?, kind: r.get(2)?, target: r.get(3)?, target_name: r.get(4)?, write: r.get::<_, i64>(5)? != 0 })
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
        if !device {
            tx.execute("DELETE FROM access_rules WHERE user_group=?1", [id])?;
            tx.execute("DELETE FROM book_shares WHERE kind='group' AND target=?1", [id])?;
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
        let mut stmt = c.prepare("SELECT id, name, perms, builtin, created FROM roles ORDER BY builtin DESC, id")?;
        let rows = stmt.query_map([], role_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn role(&self, id: i64) -> Result<Option<Role>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row("SELECT id, name, perms, builtin, created FROM roles WHERE id=?1", [id], role_row).optional()?)
    }

    pub fn create_role(&self, name: &str, perms: &Permissions) -> Result<i64> {
        let c = self.0.lock().unwrap();
        c.execute("INSERT INTO roles (name, perms, created) VALUES (?1,?2,?3)", params![cut(name, 64), perms_json(perms), crate::now() as i64]).map_err(taken)?;
        Ok(c.last_insert_rowid())
    }

    pub fn update_role(&self, id: i64, name: &str, perms: &Permissions) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("UPDATE roles SET name=?2, perms=?3 WHERE id=?1", params![id, cut(name, 64), perms_json(perms)]).map_err(taken)?;
        Ok(())
    }

    /// How many rules and groups use a role.
    pub fn role_uses(&self, id: i64) -> Result<i64> {
        let c = self.0.lock().unwrap();
        let rules: i64 = c.query_row("SELECT COUNT(*) FROM access_rules WHERE role=?1", [id], |r| r.get(0))?;
        let groups: i64 = c.query_row("SELECT COUNT(*) FROM user_groups WHERE member_role=?1", [id], |r| r.get(0))?;
        Ok(rules + groups)
    }

    pub fn delete_role(&self, id: i64) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute("DELETE FROM roles WHERE id=?1", [id])?;
        Ok(())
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
            grants.member_role = match member_role {
                Some(r) => c.query_row("SELECT perms FROM roles WHERE id=?1", [r], |r| r.get::<_, String>(0)).optional()?.map(|p| perms_of(&p)),
                None => None,
            };
            let mut stmt = c.prepare(
                "SELECT r.target_kind, r.target, ro.perms FROM access_rules r JOIN roles ro ON ro.id=r.role WHERE r.user_group=?1",
            )?;
            grants.rules = stmt
                .query_map([w.group], |r| {
                    let kind: String = r.get(0)?;
                    let t: i64 = r.get(1)?;
                    Ok((if kind == "device_group" { Target::DeviceGroup(t) } else { Target::UserGroup(t) }, perms_of(&r.get::<_, String>(2)?)))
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
    pub fn strategy_layers(&self, device: &str) -> Result<[Option<Strategy>; 4]> {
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
        let Some((owner, dgroup, dstrategy)) = d else { return Ok([get(def)?, None, None, None]) };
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
        Ok([get(def)?, get(ug_strategy)?, get(dg_strategy)?, get(dstrategy)?])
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
               CASE s.kind WHEN 'user' THEN (SELECT name FROM users WHERE id=s.target) ELSE (SELECT name FROM user_groups WHERE id=s.target) END,
               s.write FROM book_shares s WHERE s.book=?1 ORDER BY s.kind DESC, s.id",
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
        let shares: Vec<(ShareTo, bool)> = self.book_shares(b.id)?.iter().map(|s| (s.to(), s.write)).collect();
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

    /// Share with a user or group (or change the right of an existing share).
    pub fn put_share(&self, book: i64, to: ShareTo, write: bool) -> Result<()> {
        let c = self.0.lock().unwrap();
        let (kind, t) = match to {
            ShareTo::User(u) => ("user", u),
            ShareTo::Group(g) => ("group", g),
        };
        c.execute(
            "INSERT INTO book_shares (book, kind, target, write) VALUES (?1,?2,?3,?4)
             ON CONFLICT (book, kind, target) DO UPDATE SET write=excluded.write",
            params![book, kind, t, write as i64],
        )?;
        Ok(())
    }

    pub fn delete_share(&self, book: i64, share: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM book_shares WHERE id=?1 AND book=?2", params![share, book])? == 1)
    }

    pub fn book_content(&self, id: i64) -> Result<Book> {
        let c = self.0.lock().unwrap();
        let tags: String = c.query_row("SELECT tags FROM books WHERE id=?1", [id], |r| r.get(0)).optional()?.unwrap_or_default();
        let mut stmt = c.prepare("SELECT peer, alias, tags, note FROM book_entries WHERE book=?1 ORDER BY pos, rowid")?;
        let entries = stmt
            .query_map([id], |r| Ok(BookEntry { id: r.get(0)?, alias: r.get(1)?, tags: tags_of(&r.get::<_, String>(2)?), note: r.get(3)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Book { tags: tags_of(&tags), entries })
    }

    /// Replace a book's contents; returns its new revision.
    pub fn save_book(&self, id: i64, b: &Book) -> Result<i64> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("UPDATE books SET tags=?2, rev=rev+1 WHERE id=?1", params![id, serde_json::to_string(&b.tags)?])?;
        tx.execute("DELETE FROM book_entries WHERE book=?1", [id])?;
        for (i, e) in b.entries.iter().enumerate() {
            tx.execute(
                "INSERT OR REPLACE INTO book_entries (book, peer, alias, tags, note, pos) VALUES (?1,?2,?3,?4,?5,?6)",
                params![id, e.id, e.alias, serde_json::to_string(&e.tags)?, e.note, i as i64],
            )?;
        }
        let rev: i64 = tx.query_row("SELECT rev FROM books WHERE id=?1", [id], |r| r.get(0))?;
        tx.commit()?;
        Ok(rev)
    }

    /// Users who can read a book (to tell their apps it changed).
    pub fn book_readers(&self, id: i64) -> Result<Vec<i64>> {
        let c = self.0.lock().unwrap();
        let def = default_id(&c, "user_groups")?;
        let mut stmt = c.prepare(
            "SELECT owner FROM books WHERE id=?1
             UNION SELECT id FROM users WHERE role='admin' AND (SELECT personal FROM books WHERE id=?1)=0
             UNION SELECT target FROM book_shares WHERE book=?1 AND kind='user'
             UNION SELECT u.id FROM users u JOIN book_shares s ON s.book=?1 AND s.kind='group' AND s.target=COALESCE(u.group_id, ?2)",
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
        assert_eq!(db.roles().unwrap().len(), 3);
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
        let view = db.roles().unwrap().into_iter().find(|r| r.name == "View only").unwrap();
        db.put_rule(support, Target::DeviceGroup(servers), view.id).unwrap();
        db.put_rule(support, Target::DeviceGroup(servers), view.id).unwrap();
        assert_eq!(db.rules().unwrap().len(), 1, "the same rule twice is one rule");
        let f = db.access_facts(Some(bob), &dev).unwrap().unwrap();
        assert_eq!(f.who.as_ref().unwrap().group, support);
        assert!(f.dev.managed());
        match access::decide(f.who.as_ref(), &f.dev, false, true, &f.grants) {
            access::Decision::Allow { perms, granted, .. } => assert!(granted && perms == view.perms),
            d => panic!("{d:?}"),
        }
        assert!(db.role_uses(view.id).unwrap() == 1);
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

        // Books: personal is made once; shares decide who reads.
        let p = db.personal_book(bob).unwrap();
        assert_eq!(db.personal_book(bob).unwrap(), p);
        let shared = db.create_book("Customers", admin).unwrap();
        let bob_u = db.user(bob).unwrap().unwrap();
        let b = db.book(shared).unwrap().unwrap();
        assert_eq!(db.book_right(&bob_u, &b).unwrap(), None);
        db.put_share(shared, ShareTo::Group(support), false).unwrap();
        assert_eq!(db.book_right(&bob_u, &b).unwrap(), Some(access::BookRight::Read));
        db.put_share(shared, ShareTo::User(bob), true).unwrap();
        assert_eq!(db.book_right(&bob_u, &b).unwrap(), Some(access::BookRight::Write));
        let mut readers = db.book_readers(shared).unwrap();
        readers.sort();
        assert_eq!(readers, vec![admin, bob]);
        assert_eq!(db.book_readers(p).unwrap(), vec![bob], "admins don't read personal books");
        let mut book = Book::default();
        book.apply(&tether_proto::book::BookOp::Upsert(BookEntry { id: "123456789".into(), alias: "A".into(), tags: vec!["x".into()], note: String::new() })).unwrap();
        let rev = db.save_book(shared, &book).unwrap();
        assert!(rev > b.rev);
        assert_eq!(db.book_content(shared).unwrap(), book);
        // Deleting bob removes his personal book and his user shares.
        db.delete_user(bob).unwrap();
        assert!(db.book(p).unwrap().is_none());
        assert_eq!(db.book_shares(shared).unwrap().len(), 1);
        db.delete_group(false, support).unwrap();
        assert!(db.book_shares(shared).unwrap().is_empty());
    }
}
