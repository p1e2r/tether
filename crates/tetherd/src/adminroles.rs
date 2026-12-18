//! Admin roles, as RustDesk Server Pro's: named sets of console permissions
//! that let a user who isn't a full admin manage part of the server.
//!
//! A role has a type fixed when it's made:
//! * `global`: over everything the permission covers;
//! * `individual`: over the holder's own devices and their own records;
//! * `group`: over the users in its target user groups and the devices in its
//!   target device groups (and devices in no group, if it says so).
//!
//! A user can hold many roles; what they may do is what any of them allows.
//! Full admins (`Role::Admin`) may do everything, and only they manage admin
//! roles, settings, sign-in, relays and other people's tokens.

use crate::{
    actions::{internal, Actor, Res},
    db::{Db, Device, User},
    AppState,
};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::HashSet;

pub fn migrate(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS admin_roles (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           kind TEXT NOT NULL,
           note TEXT NOT NULL DEFAULT '',
           perms TEXT NOT NULL DEFAULT '[]',
           unassigned INTEGER NOT NULL DEFAULT 0,
           created INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS admin_role_targets (
           role INTEGER NOT NULL,
           kind TEXT NOT NULL,
           target INTEGER NOT NULL,
           PRIMARY KEY (role, kind, target)
         );
         CREATE TABLE IF NOT EXISTS admin_role_members (
           role INTEGER NOT NULL,
           user_id INTEGER NOT NULL,
           PRIMARY KEY (role, user_id)
         );
         CREATE INDEX IF NOT EXISTS admin_role_members_user ON admin_role_members (user_id);",
    )?;
    Ok(())
}

/// A role's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Global,
    Individual,
    Group,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Global, Kind::Individual, Kind::Group];
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Global => "global",
            Kind::Individual => "individual",
            Kind::Group => "group",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s.trim())
    }
    pub fn label(self) -> &'static str {
        match self {
            Kind::Global => "Global",
            Kind::Individual => "Individual",
            Kind::Group => "Group",
        }
    }
    fn bit(self) -> u8 {
        match self {
            Kind::Global => G,
            Kind::Individual => I,
            Kind::Group => R,
        }
    }
}

const G: u8 = 1;
const I: u8 = 2;
const R: u8 = 4;

/// A permission, numbered as RustDesk Server Pro numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Perm {
    UsersView = 257,
    UsersCreate = 259,
    UsersInvite = 260,
    UsersDelete = 261,
    UsersEnableDisable = 262,
    UsersEditEmail = 263,
    UsersEditPassword = 264,
    UsersEditNote = 265,
    UsersManage2fa = 266,
    UsersForceLogout = 267,
    UsersChangeGroup = 268,
    UsersChangeStrategy = 269,
    UsersChangeControlRole = 270,
    UsersEditDisplayName = 271,
    DevicesView = 513,
    DevicesEnableDisable = 515,
    DevicesDelete = 516,
    DevicesEditInfo = 517,
    DevicesAssignToUser = 518,
    DevicesChangeGroup = 519,
    DevicesChangeStrategy = 520,
    UserGroupsView = 769,
    UserGroupsEdit = 770,
    DeviceGroupsView = 1025,
    DeviceGroupsEdit = 1026,
    DeviceGroupsChangeStrategy = 1027,
    AuditsView = 1281,
    AuditsEdit = 1282,
    StrategiesView = 1537,
    StrategiesEdit = 1538,
    CustomClientsView = 1793,
    CustomClientsEdit = 1794,
    ControlRolesView = 2049,
    ControlRolesEdit = 2050,
}

pub struct PermInfo {
    pub perm: Perm,
    pub name: &'static str,
    pub label: &'static str,
    /// Role types it's valid for (bits G, I, R).
    kinds: u8,
    /// Tether has nothing this permission changes yet.
    pub unused: bool,
}

impl PermInfo {
    pub fn id(&self) -> u16 {
        self.perm as u16
    }
    pub fn valid_for(&self, k: Kind) -> bool {
        self.kinds & k.bit() != 0
    }
    pub fn kinds(&self) -> Vec<Kind> {
        Kind::ALL.into_iter().filter(|k| self.valid_for(*k)).collect()
    }
}

macro_rules! p {
    ($perm:ident, $name:literal, $label:literal, $kinds:expr) => {
        PermInfo { perm: Perm::$perm, name: $name, label: $label, kinds: $kinds, unused: false }
    };
    ($perm:ident, $name:literal, $label:literal, $kinds:expr, unused) => {
        PermInfo { perm: Perm::$perm, name: $name, label: $label, kinds: $kinds, unused: true }
    };
}

/// Every permission, in RustDesk's order, by area.
pub const PERMS: &[PermInfo] = &[
    p!(UsersView, "users.view", "View", G | R),
    p!(UsersCreate, "users.create", "Create", G | R),
    p!(UsersInvite, "users.invite", "Invite by email", G | R),
    p!(UsersDelete, "users.delete", "Delete", G | R),
    p!(UsersEnableDisable, "users.enable_disable", "Enable and disable", G | R),
    p!(UsersEditEmail, "users.edit_email", "Edit email", G | R),
    p!(UsersEditPassword, "users.edit_password", "Reset password", G | R),
    p!(UsersEditNote, "users.edit_note", "Edit note", G | R, unused),
    p!(UsersManage2fa, "users.manage_2fa", "Two-step verification", G | R),
    p!(UsersForceLogout, "users.force_logout", "Log out everywhere", G | R),
    p!(UsersChangeGroup, "users.change_group", "Change group", G),
    p!(UsersChangeStrategy, "users.change_strategy", "Change strategy", G | R, unused),
    p!(UsersChangeControlRole, "users.change_control_role", "Change control role", G | R, unused),
    p!(UsersEditDisplayName, "users.edit_display_name", "Edit display name", G | R, unused),
    p!(DevicesView, "devices.view", "View", G | R),
    p!(DevicesEnableDisable, "devices.enable_disable", "Enable and disable", G | I | R),
    p!(DevicesDelete, "devices.delete", "Delete", G | I | R),
    p!(DevicesEditInfo, "devices.edit_info", "Edit name and note", G | I | R),
    p!(DevicesAssignToUser, "devices.assign_to_user", "Assign to a user", G),
    p!(DevicesChangeGroup, "devices.change_group", "Change group", G),
    p!(DevicesChangeStrategy, "devices.change_strategy", "Change strategy", G | I | R),
    p!(UserGroupsView, "user_groups.view", "View", G),
    p!(UserGroupsEdit, "user_groups.edit", "Edit (and their access rules)", G),
    p!(DeviceGroupsView, "device_groups.view", "View", G),
    p!(DeviceGroupsEdit, "device_groups.edit", "Edit", G),
    p!(DeviceGroupsChangeStrategy, "device_groups.change_strategy", "Change strategy", G),
    p!(AuditsView, "audits.view", "View", G | I),
    p!(AuditsEdit, "audits.edit", "Edit", G | I, unused),
    p!(StrategiesView, "strategies.view", "View", G),
    p!(StrategiesEdit, "strategies.edit", "Edit", G),
    p!(CustomClientsView, "custom_clients.view", "View and download", G),
    p!(CustomClientsEdit, "custom_clients.edit", "Edit", G),
    p!(ControlRolesView, "control_roles.view", "View", G),
    p!(ControlRolesEdit, "control_roles.edit", "Edit", G),
];

/// The areas the role form groups permissions under: (label, name prefix).
pub const AREAS: [(&str, &str); 8] = [
    ("Users", "users."),
    ("Devices", "devices."),
    ("User groups", "user_groups."),
    ("Device groups", "device_groups."),
    ("Audit log", "audits."),
    ("Strategies", "strategies."),
    ("Custom clients", "custom_clients."),
    ("Control roles", "control_roles."),
];

impl Perm {
    pub fn info(self) -> &'static PermInfo {
        PERMS.iter().find(|p| p.perm == self).expect("every permission is in PERMS")
    }
    pub fn id(self) -> u16 {
        self as u16
    }
    pub fn name(self) -> &'static str {
        self.info().name
    }
    pub fn from_id(id: u16) -> Option<Perm> {
        PERMS.iter().find(|p| p.id() == id).map(|p| p.perm)
    }
    pub fn from_name(s: &str) -> Option<Perm> {
        PERMS.iter().find(|p| p.name == s.trim()).map(|p| p.perm)
    }
}

/// An admin role with its targets and members.
#[derive(Debug, Clone, Serialize)]
pub struct AdminRole {
    pub id: i64,
    pub name: String,
    pub kind: Kind,
    pub note: String,
    /// Permission ids.
    pub permissions: Vec<u16>,
    /// Group roles: devices in no device group count as targets.
    pub unassigned: bool,
    pub user_groups: Vec<i64>,
    pub device_groups: Vec<i64>,
    /// User ids.
    pub members: Vec<i64>,
    pub created: i64,
}

impl AdminRole {
    pub fn has(&self, p: Perm) -> bool {
        self.permissions.contains(&p.id())
    }
    pub fn perm_names(&self) -> Vec<&'static str> {
        self.permissions.iter().filter_map(|i| Perm::from_id(*i)).map(Perm::name).collect()
    }
}

/// What the form or API asks for.
#[derive(Debug, Clone, Default)]
pub struct RoleInput {
    pub name: String,
    /// Fixed once the role exists; ignored on an update.
    pub kind: Option<Kind>,
    pub note: String,
    pub permissions: Vec<Perm>,
    pub unassigned: bool,
    pub user_groups: Vec<i64>,
    pub device_groups: Vec<i64>,
}

fn perms_text(ids: &[u16]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".into())
}

fn ids_of(s: &str) -> Vec<u16> {
    let v: Vec<u16> = serde_json::from_str(s).unwrap_or_default();
    v.into_iter().filter(|i| Perm::from_id(*i).is_some()).collect()
}

fn load(c: &Connection, id: i64) -> Result<Option<AdminRole>> {
    let row = c
        .query_row("SELECT id, name, kind, note, perms, unassigned, created FROM admin_roles WHERE id=?1", [id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?))
        })
        .optional()?;
    let Some((id, name, kind, note, perms, unassigned, created)) = row else { return Ok(None) };
    let targets = |k: &str| -> Result<Vec<i64>> {
        let mut s = c.prepare("SELECT target FROM admin_role_targets WHERE role=?1 AND kind=?2 ORDER BY target")?;
        let v = s.query_map(params![id, k], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(v)
    };
    let mut s = c.prepare("SELECT user_id FROM admin_role_members WHERE role=?1 ORDER BY user_id")?;
    let members = s.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
    Ok(Some(AdminRole {
        id,
        name,
        // An unknown type (a newer server's data) grants nothing beyond its own devices.
        kind: Kind::parse(&kind).unwrap_or(Kind::Individual),
        note,
        permissions: ids_of(&perms),
        unassigned: unassigned != 0,
        user_groups: targets("user_group")?,
        device_groups: targets("device_group")?,
        members,
        created,
    }))
}

fn put_targets(tx: &rusqlite::Transaction, id: i64, i: &RoleInput) -> Result<()> {
    tx.execute("DELETE FROM admin_role_targets WHERE role=?1", [id])?;
    for g in &i.user_groups {
        tx.execute("INSERT OR IGNORE INTO admin_role_targets (role, kind, target) VALUES (?1, 'user_group', ?2)", params![id, g])?;
    }
    for g in &i.device_groups {
        tx.execute("INSERT OR IGNORE INTO admin_role_targets (role, kind, target) VALUES (?1, 'device_group', ?2)", params![id, g])?;
    }
    Ok(())
}

fn unique(e: rusqlite::Error) -> anyhow::Error {
    if e.to_string().contains("UNIQUE") {
        anyhow::anyhow!("that name is taken")
    } else {
        e.into()
    }
}

impl Db {
    pub fn admin_roles(&self) -> Result<Vec<AdminRole>> {
        let c = self.0.lock().unwrap();
        let mut s = c.prepare("SELECT id FROM admin_roles ORDER BY name COLLATE NOCASE")?;
        let ids = s.query_map([], |r| r.get::<_, i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        ids.into_iter().filter_map(|id| load(&c, id).transpose()).collect()
    }

    pub fn admin_role(&self, id: i64) -> Result<Option<AdminRole>> {
        load(&self.0.lock().unwrap(), id)
    }

    /// The admin roles a user holds.
    pub fn admin_roles_of(&self, user: i64) -> Result<Vec<AdminRole>> {
        let c = self.0.lock().unwrap();
        let mut s = c.prepare("SELECT role FROM admin_role_members WHERE user_id=?1 ORDER BY role")?;
        let ids = s.query_map([user], |r| r.get::<_, i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        ids.into_iter().filter_map(|id| load(&c, id).transpose()).collect()
    }

    /// Ids of every user who holds an admin role.
    pub fn admin_role_holders(&self) -> Result<HashSet<i64>> {
        let c = self.0.lock().unwrap();
        let mut s = c.prepare("SELECT DISTINCT user_id FROM admin_role_members")?;
        let v = s.query_map([], |r| r.get::<_, i64>(0))?.collect::<rusqlite::Result<HashSet<_>>>()?;
        Ok(v)
    }

    pub fn create_admin_role(&self, i: &RoleInput, kind: Kind) -> Result<i64> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let ids: Vec<u16> = i.permissions.iter().map(|p| p.id()).collect();
        tx.execute(
            "INSERT INTO admin_roles (name, kind, note, perms, unassigned, created) VALUES (?1,?2,?3,?4,?5,?6)",
            params![i.name, kind.as_str(), i.note, perms_text(&ids), i.unassigned as i64, crate::now() as i64],
        )
        .map_err(unique)?;
        let id = tx.last_insert_rowid();
        put_targets(&tx, id, i)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn update_admin_role(&self, id: i64, i: &RoleInput) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        let ids: Vec<u16> = i.permissions.iter().map(|p| p.id()).collect();
        tx.execute(
            "UPDATE admin_roles SET name=?2, note=?3, perms=?4, unassigned=?5 WHERE id=?1",
            params![id, i.name, i.note, perms_text(&ids), i.unassigned as i64],
        )
        .map_err(unique)?;
        put_targets(&tx, id, i)?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_admin_role(&self, id: i64) -> Result<()> {
        let mut c = self.0.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM admin_role_targets WHERE role=?1", [id])?;
        tx.execute("DELETE FROM admin_role_members WHERE role=?1", [id])?;
        tx.execute("DELETE FROM admin_roles WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    /// Add (`true`) or remove a member. Returns whether anything changed.
    pub fn set_admin_role_member(&self, role: i64, user: i64, on: bool) -> Result<bool> {
        let c = self.0.lock().unwrap();
        let n = if on {
            c.execute("INSERT OR IGNORE INTO admin_role_members (role, user_id) VALUES (?1, ?2)", params![role, user])?
        } else {
            c.execute("DELETE FROM admin_role_members WHERE role=?1 AND user_id=?2", params![role, user])?
        };
        Ok(n > 0)
    }
}

/// Clean up after a deleted user (inside its transaction).
pub fn forget_user(tx: &rusqlite::Transaction, id: i64) -> Result<()> {
    tx.execute("DELETE FROM admin_role_members WHERE user_id=?1", [id])?;
    Ok(())
}

/// Clean up after a deleted group (inside its transaction).
pub fn forget_group(tx: &rusqlite::Transaction, device: bool, id: i64) -> Result<()> {
    tx.execute("DELETE FROM admin_role_targets WHERE kind=?1 AND target=?2", params![if device { "device_group" } else { "user_group" }, id])?;
    Ok(())
}

// --- the permission check -------------------------------------------------------------

/// What a permission is asked about.
#[derive(Clone, Copy)]
pub enum On<'a> {
    /// Nothing in particular: may they use it at all (open the page, make
    /// something new)?
    Any,
    User(&'a User),
    Device(&'a Device),
}

/// What one user may do, loaded once (for a page or a list).
pub struct Grants {
    me: i64,
    admin: bool,
    roles: Vec<AdminRole>,
    default_ug: i64,
    default_dg: i64,
    /// Users holding an admin role (role holders can't manage them).
    holders: HashSet<i64>,
}

impl Grants {
    pub fn of(st: &AppState, u: &User) -> Grants {
        if u.is_admin() {
            return Grants { me: u.id, admin: true, roles: vec![], default_ug: 0, default_dg: 0, holders: HashSet::new() };
        }
        let roles = st.db.admin_roles_of(u.id).unwrap_or_default();
        let (default_ug, default_dg, holders) = if roles.is_empty() {
            (0, 0, HashSet::new())
        } else {
            (st.db.default_user_group().unwrap_or(0), st.db.default_device_group().unwrap_or(0), st.db.admin_role_holders().unwrap_or_default())
        };
        Grants { me: u.id, admin: false, roles, default_ug, default_dg, holders }
    }

    /// A full admin.
    pub fn admin(&self) -> bool {
        self.admin
    }

    /// Has `p` through a global role (or is a full admin).
    pub fn global(&self, p: Perm) -> bool {
        self.admin || self.roles.iter().any(|r| r.kind == Kind::Global && r.has(p))
    }

    pub fn can(&self, p: Perm, on: On) -> bool {
        if self.admin {
            return true;
        }
        // A role only counts for the permissions valid for its type (the
        // server refuses others, but older or edited data might have them).
        let mut roles = self.roles.iter().filter(|r| r.has(p) && p.info().valid_for(r.kind));
        match on {
            On::Any => roles.next().is_some(),
            On::User(t) => {
                // Role holders never manage full admins or role holders
                // (themselves included: their own account is on My account),
                // so a role can't be used to take over a stronger account or
                // undo what an admin set on theirs.
                if p != Perm::UsersView && (t.is_admin() || t.id == self.me || self.holders.contains(&t.id)) {
                    return false;
                }
                let g = t.group.unwrap_or(self.default_ug);
                roles.any(|r| match r.kind {
                    Kind::Global => true,
                    Kind::Individual => false,
                    Kind::Group => r.user_groups.contains(&g),
                })
            }
            On::Device(d) => {
                let g = d.group.unwrap_or(self.default_dg);
                roles.any(|r| match r.kind {
                    Kind::Global => true,
                    Kind::Individual => d.owner == Some(self.me),
                    Kind::Group => r.device_groups.contains(&g) || (r.unassigned && g == self.default_dg),
                })
            }
        }
    }

    /// May they put a user in this user group (making a user, as a group role)?
    pub fn can_user_group(&self, p: Perm, group: i64) -> bool {
        self.admin || self.roles.iter().filter(|r| r.has(p) && p.info().valid_for(r.kind)).any(|r| r.kind == Kind::Global || (r.kind == Kind::Group && r.user_groups.contains(&group)))
    }

    /// The user groups a group role lets them use `p` in (`None`: any).
    pub fn user_groups_for(&self, p: Perm) -> Option<HashSet<i64>> {
        if self.global(p) {
            return None;
        }
        Some(self.roles.iter().filter(|r| r.kind == Kind::Group && r.has(p)).flat_map(|r| r.user_groups.iter().copied()).collect())
    }
}

/// The one permission check: may `user` do `p` on `on`? Full admins always may.
pub fn can(st: &AppState, user: &User, p: Perm, on: On) -> bool {
    user.is_admin() || Grants::of(st, user).can(p, on)
}

/// `Ok` when `can`, else the refusal (worded so the API answers 403).
pub fn need(st: &AppState, user: &User, p: Perm, on: On) -> Res {
    if can(st, user, p, on) {
        Ok(())
    } else {
        Err(denied(p))
    }
}

pub fn denied(p: Perm) -> String {
    format!("Only admins, or an admin role with {}, can do that", p.name())
}

/// The devices a user sees: their own, and what `devices.view` covers.
pub fn visible_devices(st: &AppState, u: &User) -> Vec<Device> {
    let g = Grants::of(st, u);
    if g.admin() || g.global(Perm::DevicesView) {
        return st.db.devices(&crate::db::Scope::All).unwrap_or_default();
    }
    if !g.can(Perm::DevicesView, On::Any) {
        return st.db.devices(&crate::db::Scope::of(u)).unwrap_or_default();
    }
    st.db.devices(&crate::db::Scope::All).unwrap_or_default().into_iter().filter(|d| d.owner == Some(u.id) || g.can(Perm::DevicesView, On::Device(d))).collect()
}

/// The names of the admin roles a user holds, for their pages ("" for none).
pub fn roles_line(st: &AppState, user: i64) -> String {
    st.db.admin_roles_of(user).unwrap_or_default().into_iter().map(|r| r.name).collect::<Vec<_>>().join(", ")
}

/// The users a user may see in the console (`users.view`).
pub fn visible_users(st: &AppState, u: &User) -> Vec<User> {
    let g = Grants::of(st, u);
    if !g.can(Perm::UsersView, On::Any) {
        return vec![];
    }
    st.db.users().unwrap_or_default().into_iter().filter(|x| g.can(Perm::UsersView, On::User(x))).collect()
}

/// What the audit log shows them: everything with a global `audits.view`,
/// otherwise their own devices and records (as before roles).
pub fn audit_scope(st: &AppState, u: &User) -> crate::db::Scope {
    if Grants::of(st, u).global(Perm::AuditsView) {
        crate::db::Scope::All
    } else {
        crate::db::Scope::of(u)
    }
}

// --- managing roles (full admins only) ------------------------------------------------

/// Check a role's input against its type.
fn check(st: &AppState, kind: Kind, i: &RoleInput) -> Res<RoleInput> {
    let name = crate::policy::name_of(&i.name, "role")?;
    let note = crate::policy::note_of(&i.note)?;
    let mut perms = Vec::new();
    for p in &i.permissions {
        if !p.info().valid_for(kind) {
            return Err(format!("{} can't be in a {} role", p.name(), kind.as_str()));
        }
        if !perms.contains(p) {
            perms.push(*p);
        }
    }
    let (mut ugs, mut dgs) = (Vec::new(), Vec::new());
    if kind == Kind::Group {
        for g in &i.user_groups {
            st.db.user_group(*g).map_err(internal)?.ok_or_else(|| format!("No such user group: {g}"))?;
            if !ugs.contains(g) {
                ugs.push(*g);
            }
        }
        for g in &i.device_groups {
            st.db.device_group(*g).map_err(internal)?.ok_or_else(|| format!("No such device group: {g}"))?;
            if !dgs.contains(g) {
                dgs.push(*g);
            }
        }
    }
    Ok(RoleInput { name, kind: Some(kind), note, permissions: perms, unassigned: kind == Kind::Group && i.unassigned, user_groups: ugs, device_groups: dgs })
}

fn describe(st: &AppState, r: &RoleInput) -> String {
    let mut s = format!("{} role, {} permission{}", r.kind.map(Kind::as_str).unwrap_or(""), r.permissions.len(), if r.permissions.len() == 1 { "" } else { "s" });
    if r.kind == Some(Kind::Group) {
        let ug: Vec<String> = r.user_groups.iter().filter_map(|g| crate::policy::group_name(st, false, *g).ok()).collect();
        let dg: Vec<String> = r.device_groups.iter().filter_map(|g| crate::policy::group_name(st, true, *g).ok()).collect();
        s.push_str(&format!("; user groups: {}; device groups: {}", if ug.is_empty() { "none".into() } else { ug.join(", ") }, if dg.is_empty() { "none".into() } else { dg.join(", ") }));
        if r.unassigned {
            s.push_str(" and devices in no group");
        }
    }
    s
}

pub fn role(st: &AppState, id: i64) -> Res<AdminRole> {
    st.db.admin_role(id).map_err(internal)?.ok_or_else(|| "No such admin role".into())
}

pub fn create(st: &AppState, a: &Actor, i: &RoleInput) -> Res<i64> {
    a.admin()?;
    let kind = i.kind.ok_or("Pick the role's type: global, individual or group")?;
    let r = check(st, kind, i)?;
    let id = st.db.create_admin_role(&r, kind).map_err(crate::policy::taken)?;
    a.audit(st, "admin_role_create", "", format!("\"{}\": {}", r.name, describe(st, &r)));
    Ok(id)
}

/// Change a role; its type stays.
pub fn update(st: &AppState, a: &Actor, id: i64, i: &RoleInput) -> Res {
    a.admin()?;
    let old = role(st, id)?;
    if i.kind.is_some_and(|k| k != old.kind) {
        return Err("A role's type can't change; make a new role instead".into());
    }
    let r = check(st, old.kind, i)?;
    st.db.update_admin_role(id, &r).map_err(crate::policy::taken)?;
    a.audit(st, "admin_role_update", "", format!("\"{}\": {}", r.name, describe(st, &r)));
    Ok(())
}

pub fn delete(st: &AppState, a: &Actor, id: i64) -> Res {
    a.admin()?;
    let old = role(st, id)?;
    st.db.delete_admin_role(id).map_err(internal)?;
    a.audit(st, "admin_role_delete", "", format!("\"{}\" ({} members)", old.name, old.members.len()));
    Ok(())
}

/// Give a user the role (`on`) or take it away.
pub fn set_member(st: &AppState, a: &Actor, id: i64, user: i64, on: bool) -> Res {
    a.admin()?;
    let r = role(st, id)?;
    let u = st.db.user(user).map_err(internal)?.ok_or("No such user")?;
    if st.db.set_admin_role_member(id, u.id, on).map_err(internal)? {
        a.audit(st, if on { "admin_role_member_add" } else { "admin_role_member_remove" }, "", format!("{} {} \"{}\"", u.name, if on { "added to" } else { "removed from" }, r.name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth, db::Role};

    fn user(st: &AppState, name: &str, role: Role) -> User {
        let id = st.db.create_user(name, &auth::hash_password(&auth::random_password()), role, false).unwrap();
        st.db.user(id).unwrap().unwrap()
    }

    fn device(st: &AppState, id: &str) -> Device {
        let uuid = format!("uuid-{id}");
        match st.db.register(&uuid, &auth::random_secret(), &[0; 32], "pc", "linux", "x", "0.1", "1.2.3.4").unwrap() {
            crate::db::RegisterOutcome::Ok(r) => st.db.change_device_id(&r.id, id).unwrap(),
            crate::db::RegisterOutcome::BadSecret => panic!("new device"),
        }
        st.db.device(id).unwrap().unwrap()
    }

    #[test]
    fn ids_and_types_match_rustdesk() {
        assert_eq!(PERMS.len(), 34);
        assert_eq!(Perm::from_id(257), Some(Perm::UsersView));
        assert_eq!(Perm::from_name("control_roles.edit").map(Perm::id), Some(2050));
        assert!(Perm::UsersChangeGroup.info().valid_for(Kind::Global) && !Perm::UsersChangeGroup.info().valid_for(Kind::Group));
        assert!(Perm::DevicesDelete.info().valid_for(Kind::Individual));
        assert!(!Perm::DevicesView.info().valid_for(Kind::Individual));
        assert!(Perm::AuditsView.info().valid_for(Kind::Individual) && !Perm::AuditsView.info().valid_for(Kind::Group));
        let mut seen = HashSet::new();
        assert!(PERMS.iter().all(|p| seen.insert(p.id())), "ids are unique");
        assert!(PERMS.iter().all(|p| AREAS.iter().any(|(_, pre)| p.name.starts_with(pre))));
    }

    #[test]
    fn invalid_permission_for_type_is_refused() {
        let st = crate::test_state();
        let boss = user(&st, "boss", Role::Admin);
        let a = Actor { user: &boss, ip: "127.0.0.1", via: "test" };
        let bad = RoleInput { name: "Helpdesk".into(), kind: Some(Kind::Group), permissions: vec![Perm::UsersView, Perm::UsersChangeGroup], ..Default::default() };
        assert!(create(&st, &a, &bad).unwrap_err().contains("users.change_group"));
        let bad = RoleInput { name: "Mine".into(), kind: Some(Kind::Individual), permissions: vec![Perm::DevicesView], ..Default::default() };
        assert!(create(&st, &a, &bad).is_err());
        let ok = RoleInput { name: "Mine".into(), kind: Some(Kind::Individual), permissions: vec![Perm::DevicesDelete, Perm::AuditsView], ..Default::default() };
        let id = create(&st, &a, &ok).unwrap();
        // The type is fixed.
        assert!(update(&st, &a, id, &RoleInput { kind: Some(Kind::Global), ..ok.clone() }).is_err());
        assert!(update(&st, &a, id, &RoleInput { permissions: vec![Perm::StrategiesView], kind: None, ..ok.clone() }).is_err());
        update(&st, &a, id, &RoleInput { name: "My devices".into(), kind: None, ..ok }).unwrap();
        assert_eq!(role(&st, id).unwrap().name, "My devices");
        // Only full admins manage roles.
        let ana = user(&st, "ana", Role::User);
        let b = Actor { user: &ana, ip: "127.0.0.1", via: "test" };
        assert!(create(&st, &b, &RoleInput { name: "x".into(), kind: Some(Kind::Global), ..Default::default() }).is_err());
        assert!(set_member(&st, &b, id, ana.id, true).is_err());
        // Changes are audited.
        let rows = st.db.audit_rows(&crate::db::Scope::All, &crate::db::AuditFilter { limit: 50, ..Default::default() }).unwrap();
        assert!(rows.iter().any(|r| r.action == "admin_role_create") && rows.iter().any(|r| r.action == "admin_role_update"));
    }

    #[test]
    fn scoping_global_group_individual() {
        let st = crate::test_state();
        let boss = user(&st, "boss", Role::Admin);
        let a = Actor { user: &boss, ip: "127.0.0.1", via: "test" };
        let sales = crate::policy::create_group(&st, &a, false, "Sales", "").unwrap();
        let lab = crate::policy::create_group(&st, &a, true, "Lab", "").unwrap();
        let (ana, bob, cy) = (user(&st, "ana", Role::User), user(&st, "bob", Role::User), user(&st, "cy", Role::User));
        crate::policy::move_users(&st, &a, &[bob.id], sales).unwrap();
        let bob = st.db.user(bob.id).unwrap().unwrap();
        let (d1, d2, d3) = (device(&st, "100000001"), device(&st, "100000002"), device(&st, "100000003"));
        crate::policy::move_devices(&st, &a, std::slice::from_ref(&d1.id), lab).unwrap();
        st.db.set_device_owner(&d3.id, Some(ana.id)).unwrap();
        let (d1, d3) = (st.db.device(&d1.id).unwrap().unwrap(), st.db.device(&d3.id).unwrap().unwrap());

        // Without roles: nothing new, and today's own-devices view.
        assert!(!can(&st, &ana, Perm::UsersView, On::Any));
        assert!(!can(&st, &ana, Perm::DevicesDelete, On::Device(&d3)));
        assert_eq!(visible_devices(&st, &ana).len(), 1);
        assert!(visible_users(&st, &ana).is_empty());
        assert!(matches!(audit_scope(&st, &ana), crate::db::Scope::User { .. }));
        assert!(can(&st, &boss, Perm::ControlRolesEdit, On::Any), "full admins can do everything");

        // A group role over Sales and Lab.
        let g = create(&st, &a, &RoleInput {
            name: "Sales helpdesk".into(),
            kind: Some(Kind::Group),
            permissions: vec![Perm::UsersView, Perm::UsersEditPassword, Perm::DevicesView, Perm::DevicesEditInfo],
            user_groups: vec![sales],
            device_groups: vec![lab],
            ..Default::default()
        })
        .unwrap();
        set_member(&st, &a, g, ana.id, true).unwrap();
        assert!(can(&st, &ana, Perm::UsersEditPassword, On::User(&bob)));
        assert!(!can(&st, &ana, Perm::UsersEditPassword, On::User(&cy)), "cy is in the default group");
        assert!(!can(&st, &ana, Perm::UsersDelete, On::User(&bob)), "not in the role");
        assert!(can(&st, &ana, Perm::DevicesEditInfo, On::Device(&d1)));
        assert!(!can(&st, &ana, Perm::DevicesEditInfo, On::Device(&d2)), "d2 has no group");
        let names: Vec<String> = visible_users(&st, &ana).into_iter().map(|u| u.name).collect();
        assert_eq!(names, ["bob"]);
        let mut seen: Vec<String> = visible_devices(&st, &ana).into_iter().map(|d| d.id).collect();
        seen.sort();
        assert_eq!(seen, [d1.id.clone(), d3.id.clone()], "the Lab device and her own");
        // Devices in no group, once the role says so.
        let mut r = role(&st, g).unwrap();
        r.unassigned = true;
        let input = RoleInput { name: r.name.clone(), kind: None, note: r.note.clone(), permissions: r.permissions.iter().filter_map(|i| Perm::from_id(*i)).collect(), unassigned: true, user_groups: r.user_groups.clone(), device_groups: r.device_groups.clone() };
        update(&st, &a, g, &input).unwrap();
        assert!(can(&st, &ana, Perm::DevicesEditInfo, On::Device(&d2)));

        // Role holders never manage admins or other role holders.
        st.db.set_users_group(&[boss.id], Some(sales)).unwrap();
        let boss2 = st.db.user(boss.id).unwrap().unwrap();
        assert!(can(&st, &ana, Perm::UsersView, On::User(&boss2)));
        assert!(!can(&st, &ana, Perm::UsersEditPassword, On::User(&boss2)));
        set_member(&st, &a, g, bob.id, true).unwrap();
        assert!(!can(&st, &ana, Perm::UsersEditPassword, On::User(&bob)), "bob holds a role now");
        set_member(&st, &a, g, bob.id, false).unwrap();
        st.db.set_users_group(&[ana.id], Some(sales)).unwrap();
        let ana2 = st.db.user(ana.id).unwrap().unwrap();
        assert!(!can(&st, &ana, Perm::UsersEditPassword, On::User(&ana2)), "not on herself either");

        // Individual: only her own devices.
        let i = create(&st, &a, &RoleInput { name: "Own".into(), kind: Some(Kind::Individual), permissions: vec![Perm::DevicesDelete, Perm::AuditsView], ..Default::default() }).unwrap();
        set_member(&st, &a, i, cy.id, true).unwrap();
        st.db.set_device_owner(&d2.id, Some(cy.id)).unwrap();
        let d2 = st.db.device(&d2.id).unwrap().unwrap();
        assert!(can(&st, &cy, Perm::DevicesDelete, On::Device(&d2)));
        assert!(!can(&st, &cy, Perm::DevicesDelete, On::Device(&d1)));
        assert!(matches!(audit_scope(&st, &cy), crate::db::Scope::User { .. }), "individual audit is her own records");

        // Global: everything the permission covers.
        let gl = create(&st, &a, &RoleInput { name: "Auditor".into(), kind: Some(Kind::Global), permissions: vec![Perm::AuditsView, Perm::DevicesView], ..Default::default() }).unwrap();
        set_member(&st, &a, gl, cy.id, true).unwrap();
        assert!(matches!(audit_scope(&st, &cy), crate::db::Scope::All));
        assert_eq!(visible_devices(&st, &cy).len(), 3);
        assert!(!can(&st, &cy, Perm::DevicesDelete, On::Device(&d1)), "view isn't delete");

        // Deleting a group or a user cleans up targets and members.
        crate::policy::delete_group(&st, &a, true, lab).unwrap();
        assert!(role(&st, g).unwrap().device_groups.is_empty());
        crate::actions::delete_user(&st, &a, cy.id).unwrap();
        assert!(role(&st, gl).unwrap().members.is_empty());
        delete(&st, &a, g).unwrap();
        assert!(st.db.admin_roles_of(ana.id).unwrap().is_empty());
    }

    #[test]
    fn migration_is_repeatable() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c).unwrap();
        c.execute("INSERT INTO admin_roles (name, kind, perms, created) VALUES ('x', 'global', '[257, 9999]', 0)", []).unwrap();
        migrate(&c).unwrap();
        let r = load(&c, 1).unwrap().unwrap();
        assert_eq!(r.permissions, [257], "unknown ids are dropped");
    }
}
