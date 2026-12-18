//! Round 4 actions for the console and the REST API: user and device groups,
//! control roles, access rules, strategies and address books. Like
//! `actions`, every change is checked and audited here, once.

use crate::{
    access::{BookRight, ShareTo, Target},
    actions::{internal, Actor, Res},
    adminroles::{On, Perm},
    db::User,
    store::{BookRow, Role, StrategyRow},
    AppState,
};
use tether_proto::{
    book::{Book, BookInfo, BookOp, MAX_ENTRIES},
    msg::Permissions,
    rendezvous::Strategy,
};

pub(crate) fn name_of(s: &str, what: &str) -> Res<String> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > 64 || s.chars().any(char::is_control) {
        return Err(format!("Give the {what} a name (up to 64 characters)"));
    }
    Ok(s.to_string())
}

pub(crate) fn note_of(s: &str) -> Res<String> {
    let s = s.trim();
    if s.chars().count() > 500 {
        return Err("Notes are up to 500 characters".into());
    }
    Ok(s.to_string())
}

pub(crate) fn taken(e: anyhow::Error) -> String {
    if e.to_string().contains("taken") {
        "That name is taken".into()
    } else {
        internal(e)
    }
}

fn kind(device: bool) -> &'static str {
    if device { "device group" } else { "user group" }
}

/// `user_groups.edit` or `device_groups.edit`.
fn edit_groups(st: &AppState, a: &Actor, device: bool) -> Res {
    a.need(st, if device { Perm::DeviceGroupsEdit } else { Perm::UserGroupsEdit }, On::Any)
}

// --- groups ----------------------------------------------------------------------

pub fn group_name(st: &AppState, device: bool, id: i64) -> Res<String> {
    let name = if device {
        st.db.device_group(id).map_err(internal)?.map(|g| g.name)
    } else {
        st.db.user_group(id).map_err(internal)?.map(|g| g.name)
    };
    name.ok_or_else(|| "No such group".into())
}

pub fn create_group(st: &AppState, a: &Actor, device: bool, name: &str, note: &str) -> Res<i64> {
    edit_groups(st, a, device)?;
    let name = name_of(name, "group")?;
    let id = st.db.create_group(device, &name, &note_of(note)?).map_err(taken)?;
    a.audit(st, "group_create", "", format!("{} \"{name}\"", kind(device)));
    Ok(id)
}

pub fn update_group(st: &AppState, a: &Actor, device: bool, id: i64, name: &str, note: &str) -> Res {
    edit_groups(st, a, device)?;
    let old = group_name(st, device, id)?;
    let name = name_of(name, "group")?;
    st.db.rename_group(device, id, &name, &note_of(note)?).map_err(taken)?;
    a.audit(st, "group_update", "", if old == name { format!("{} \"{name}\"", kind(device)) } else { format!("{} \"{old}\" renamed to \"{name}\"", kind(device)) });
    Ok(())
}

pub fn delete_group(st: &AppState, a: &Actor, device: bool, id: i64) -> Res {
    edit_groups(st, a, device)?;
    let name = group_name(st, device, id)?;
    st.db.delete_group(device, id).map_err(|e| {
        let m = e.to_string();
        if m.contains("default") { "The default group can't be deleted".to_string() } else { internal(e) }
    })?;
    a.audit(st, "group_delete", "", format!("{} \"{name}\" (its members moved to the default group)", kind(device)));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

/// "Members reach each other's devices" and with which role (`None`: full control).
pub fn user_group_options(st: &AppState, a: &Actor, id: i64, same_group: bool, member_role: Option<i64>) -> Res {
    a.need(st, Perm::UserGroupsEdit, On::Any)?;
    let name = group_name(st, false, id)?;
    let role = match member_role {
        Some(r) => Some(role(st, r)?),
        None => None,
    };
    st.db.set_user_group_options(id, same_group, member_role).map_err(internal)?;
    let _ = role;
    a.audit(st, "group_update", "", if same_group {
        format!("user group \"{name}\": members reach each other's devices")
    } else {
        format!("user group \"{name}\": members don't reach each other's devices")
    });
    Ok(())
}

/// A group's strategy: `device_groups.change_strategy`, or for user groups
/// `user_groups.edit`.
pub fn group_strategy(st: &AppState, a: &Actor, device: bool, id: i64, strategy: Option<i64>) -> Res {
    a.need(st, if device { Perm::DeviceGroupsChangeStrategy } else { Perm::UserGroupsEdit }, On::Any)?;
    let name = group_name(st, device, id)?;
    let s = strategy_name(st, strategy)?;
    st.db.set_group_strategy(device, id, strategy).map_err(internal)?;
    a.audit(st, "strategy_assign", "", format!("{} \"{name}\": {s}", kind(device)));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

fn strategy_name(st: &AppState, id: Option<i64>) -> Res<String> {
    Ok(match id {
        Some(id) => format!("strategy \"{}\"", strategy(st, id)?.name),
        None => "no strategy".into(),
    })
}

/// Put users in a user group (admins and `users.change_group`).
pub fn move_users(st: &AppState, a: &Actor, users: &[i64], group: i64) -> Res<usize> {
    a.need(st, Perm::UsersChangeGroup, On::Any)?;
    let gname = group_name(st, false, group)?;
    let mut names = Vec::new();
    for u in users {
        names.push(crate::actions::target_for(st, a, *u, Perm::UsersChangeGroup)?.name);
    }
    let n = st.db.set_users_group(users, Some(group)).map_err(internal)?;
    a.audit(st, "group_members", "", format!("{} → user group \"{gname}\"", names.join(", ")));
    crate::rendezvous::push_strategies(st);
    Ok(n)
}

/// Give users' devices a strategy of their own, or take it off (admins and
/// `users.change_strategy`).
pub fn user_strategy(st: &AppState, a: &Actor, users: &[i64], strategy: Option<i64>) -> Res<usize> {
    a.need(st, Perm::UsersChangeStrategy, On::Any)?;
    let s = strategy_name(st, strategy)?;
    let mut names = Vec::new();
    for u in users {
        names.push(crate::actions::target_for(st, a, *u, Perm::UsersChangeStrategy)?.name);
    }
    let n = st.db.set_users_strategy(users, strategy).map_err(internal)?;
    a.audit(st, "strategy_assign", "", format!("devices of {}: {s}", names.join(", ")));
    crate::rendezvous::push_strategies(st);
    Ok(n)
}

/// Put devices in a device group (admins and `devices.change_group`).
pub fn move_devices(st: &AppState, a: &Actor, devices: &[String], group: i64) -> Res<usize> {
    a.need(st, Perm::DevicesChangeGroup, On::Any)?;
    let gname = group_name(st, true, group)?;
    for d in devices {
        let dev = crate::actions::device(st, a, d)?;
        a.need(st, Perm::DevicesChangeGroup, On::Device(&dev))?;
    }
    let n = st.db.set_devices_group(devices, Some(group)).map_err(internal)?;
    for d in devices {
        a.audit(st, "group_members", d, format!("→ device group \"{gname}\""));
    }
    crate::rendezvous::push_strategies(st);
    Ok(n)
}

/// Give devices their own strategy, or take it off (admins and
/// `devices.change_strategy`).
pub fn device_strategy(st: &AppState, a: &Actor, devices: &[String], strategy: Option<i64>) -> Res<usize> {
    a.need(st, Perm::DevicesChangeStrategy, On::Any)?;
    let s = strategy_name(st, strategy)?;
    for d in devices {
        let dev = crate::actions::device(st, a, d)?;
        a.need(st, Perm::DevicesChangeStrategy, On::Device(&dev))?;
    }
    let n = st.db.set_devices_strategy(devices, strategy).map_err(internal)?;
    for d in devices {
        a.audit(st, "strategy_assign", d, s.clone());
    }
    crate::rendezvous::push_strategies(st);
    Ok(n)
}

// --- control roles ---------------------------------------------------------------

pub fn role(st: &AppState, id: i64) -> Res<Role> {
    st.db.role(id).map_err(internal)?.ok_or_else(|| "No such role".into())
}

fn perms_text(p: &Permissions) -> String {
    let on: Vec<&str> = p.fields().iter().filter(|f| f.2).map(|f| f.0).collect();
    if on.is_empty() { "nothing".into() } else { on.join(", ") }
}

fn role_text(perms: &Permissions, force: &Permissions, enabled: bool) -> String {
    let forced = perms_text(&force.intersect(*perms));
    let off: Vec<&str> = perms.fields().iter().filter(|f| !f.2).map(|f| f.0).collect();
    format!(
        "{}enable {forced}; disable {}",
        if enabled { "" } else { "(off) " },
        if off.is_empty() { "nothing".to_string() } else { off.join(", ") }
    )
}

pub fn create_role(st: &AppState, a: &Actor, name: &str, perms: Permissions, force: Permissions, enabled: bool) -> Res<i64> {
    a.need(st, Perm::ControlRolesEdit, On::Any)?;
    let name = name_of(name, "role")?;
    if crate::store::RESERVED_ROLES.iter().any(|(_, n)| n.eq_ignore_ascii_case(&name)) {
        return Err(format!("\"{name}\" is a reserved role name"));
    }
    let perms = Permissions { view: true, ..perms };
    let id = st.db.create_role(&name, &perms, &force, enabled).map_err(taken)?;
    a.audit(st, "role_create", "", format!("\"{name}\": {}", role_text(&perms, &force, enabled)));
    Ok(id)
}

pub fn update_role(st: &AppState, a: &Actor, id: i64, name: &str, perms: Permissions, force: Permissions, enabled: bool) -> Res {
    a.need(st, Perm::ControlRolesEdit, On::Any)?;
    let old = role(st, id)?;
    let name = if old.reserved.is_some() { old.name.clone() } else { name_of(name, "role")? };
    if old.reserved.is_none() && crate::store::RESERVED_ROLES.iter().any(|(_, n)| n.eq_ignore_ascii_case(&name)) {
        return Err(format!("\"{name}\" is a reserved role name"));
    }
    let perms = Permissions { view: true, ..perms };
    st.db.update_role(id, &name, &perms, &force, enabled).map_err(taken)?;
    a.audit(
        st,
        "role_update",
        "",
        format!("\"{}\"{}: {}", old.name, if old.name != name { format!(" renamed to \"{name}\"") } else { String::new() }, role_text(&perms, &force, enabled)),
    );
    Ok(())
}

/// Give users a control role (`None`: Default).
pub fn set_users_role(st: &AppState, a: &Actor, users: &[i64], role_id: Option<i64>) -> Res<usize> {
    a.need(st, Perm::UsersChangeControlRole, On::Any)?;
    let rname = match role_id {
        Some(r) => {
            let r = role(st, r)?;
            if r.reserved.as_deref() == Some("not_logged") {
                return Err("\"Not Logged\" is for people who aren't logged in".into());
            }
            // Default is stored as no role of their own.
            if r.reserved.is_some() { None } else { Some(r) }
        }
        None => None,
    };
    let mut names = Vec::new();
    for u in users {
        names.push(crate::actions::target_for(st, a, *u, Perm::UsersChangeControlRole)?.name);
    }
    let n = st.db.set_users_role(users, rname.as_ref().map(|r| r.id)).map_err(internal)?;
    a.audit(st, "user_role", "", format!("{} → control role \"{}\"", names.join(", "), rname.map(|r| r.name).unwrap_or_else(|| "Default".into())));
    Ok(n)
}

pub fn delete_role(st: &AppState, a: &Actor, id: i64) -> Res {
    a.need(st, Perm::ControlRolesEdit, On::Any)?;
    let r = role(st, id)?;
    if r.reserved.is_some() {
        return Err(format!("\"{}\" is reserved and can't be deleted (turn it off instead)", r.name));
    }
    let uses = st.db.role_uses(id).map_err(internal)?;
    if uses > 0 {
        return Err(format!("\"{}\" is the control role of {uses} user{}; change theirs first", r.name, if uses == 1 { "" } else { "s" }));
    }
    st.db.delete_role(id).map_err(internal)?;
    a.audit(st, "role_delete", "", format!("\"{}\"", r.name));
    Ok(())
}

// --- access rules ----------------------------------------------------------------

pub fn rule_text(st: &AppState, user_group: i64, target: Target, role_id: i64) -> Res<String> {
    let from = group_name(st, false, user_group)?;
    let to = match target {
        Target::UserGroup(g) => format!("devices of user group \"{}\"", group_name(st, false, g)?),
        Target::DeviceGroup(g) => format!("device group \"{}\"", group_name(st, true, g)?),
    };
    let _ = role_id;
    Ok(format!("\"{from}\" → {to}"))
}

pub fn put_rule(st: &AppState, a: &Actor, user_group: i64, target: Target, role_id: i64) -> Res<i64> {
    a.need(st, Perm::UserGroupsEdit, On::Any)?;
    let text = rule_text(st, user_group, target, role_id)?;
    let id = st.db.put_rule(user_group, target, role_id).map_err(internal)?;
    a.audit(st, "rule_put", "", text);
    Ok(id)
}

pub fn delete_rule(st: &AppState, a: &Actor, id: i64) -> Res {
    a.need(st, Perm::UserGroupsEdit, On::Any)?;
    let r = st.db.rule(id).map_err(internal)?.ok_or("No such rule")?;
    let text = rule_text(st, r.user_group, r.target(), r.role).unwrap_or_else(|_| format!("rule {id}"));
    st.db.delete_rule(id).map_err(internal)?;
    a.audit(st, "rule_delete", "", text);
    Ok(())
}

// --- strategies ------------------------------------------------------------------

pub fn strategy(st: &AppState, id: i64) -> Res<StrategyRow> {
    st.db.strategy(id).map_err(internal)?.ok_or_else(|| "No such strategy".into())
}

/// Check a strategy's values.
pub fn check_strategy(s: &Strategy) -> Res {
    if let Some(m) = &s.accept_mode {
        if !["password", "approve", "both"].contains(&m.as_str()) {
            return Err("Accept mode is password, approve or both".into());
        }
    }
    if let Some(n) = s.otp_length {
        if n != 0 && !(4..=16).contains(&n) {
            return Err("The one-time password is 4 to 16 characters (0 turns it off)".into());
        }
    }
    if let Some(q) = s.max_quality {
        if !(10..=100).contains(&q) {
            return Err("Highest quality is 10 to 100".into());
        }
    }
    if s.max_fps == Some(0) {
        return Err("Highest frame rate is at least 1 frame a second".into());
    }
    if let Some(w) = &s.ip_whitelist {
        if w.len() > 500 {
            return Err("An IP whitelist holds at most 500 addresses and ranges".into());
        }
        tether_proto::ipmatch::parse_list(w).map_err(|e| format!("IP whitelist: {e}"))?;
    }
    if let Some(p) = &s.permanent_password {
        if p.chars().count() < 8 || p.len() > 128 {
            return Err("A permanent password is 8 to 128 characters".into());
        }
    }
    Ok(())
}

/// The fields a strategy sets, for the audit log (never the password).
pub fn strategy_text(s: &Strategy) -> String {
    let mut v: Vec<String> = Vec::new();
    let b = |x: bool| if x { "on" } else { "off" };
    if let Some(x) = s.allow_incoming {
        v.push(format!("incoming {}", b(x)));
    }
    if let Some(x) = &s.accept_mode {
        v.push(format!("accept {x}"));
    }
    if let Some(p) = &s.perms {
        v.push(format!("allow {}", perms_text(p)));
    }
    if s.permanent_password.is_some() {
        v.push("permanent password set".into());
    }
    if let Some(x) = s.otp_length {
        v.push(format!("one-time password {x}"));
    }
    if let Some(x) = s.require_login {
        v.push(format!("require login {}", b(x)));
    }
    if let Some(x) = s.allow_direct {
        v.push(format!("direct {}", b(x)));
    }
    if let Some(x) = s.always_notify {
        v.push(format!("always ask {}", b(x)));
    }
    if let Some(x) = s.lock_settings {
        v.push(format!("lock settings {}", b(x)));
    }
    if let Some(x) = s.record_incoming {
        v.push(format!("record {}", b(x)));
    }
    if let Some(x) = s.ask_for_note {
        v.push(format!("ask for a note {}", b(x)));
    }
    if let Some(x) = s.max_quality {
        v.push(format!("quality ≤ {x}"));
    }
    if let Some(x) = s.max_fps {
        v.push(format!("fps ≤ {x}"));
    }
    if let Some(x) = s.allow_privacy {
        v.push(format!("privacy mode {}", b(x)));
    }
    if let Some(w) = &s.ip_whitelist {
        v.push(if w.is_empty() { "IP whitelist off".into() } else { format!("IP whitelist {}", w.join(" ")) });
    }
    if v.is_empty() { "sets nothing".into() } else { v.join(", ") }
}

/// A strategy as the API shows it: the password is never sent back.
pub fn strategy_json(s: &Strategy) -> serde_json::Value {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.remove("permanent_password");
        o.remove("name");
        o.insert("permanent_password_set".into(), s.permanent_password.is_some().into());
    }
    v
}

pub fn create_strategy(st: &AppState, a: &Actor, name: &str, body: &Strategy) -> Res<i64> {
    a.need(st, Perm::StrategiesEdit, On::Any)?;
    let name = name_of(name, "strategy")?;
    check_strategy(body)?;
    let id = st.db.create_strategy(&name, body).map_err(taken)?;
    a.audit(st, "strategy_create", "", format!("\"{name}\": {}", strategy_text(body)));
    Ok(id)
}

/// Change a strategy. `keep_password`: keep the stored permanent password
/// when `body` has none (forms never show it, so blank means "unchanged").
pub fn update_strategy(st: &AppState, a: &Actor, id: i64, name: &str, body: &Strategy, keep_password: bool) -> Res {
    a.need(st, Perm::StrategiesEdit, On::Any)?;
    let old = strategy(st, id)?;
    let name = name_of(name, "strategy")?;
    let mut body = body.clone();
    if keep_password && body.permanent_password.is_none() {
        body.permanent_password = old.body.permanent_password.clone();
    }
    check_strategy(&body)?;
    st.db.update_strategy(id, &name, &body).map_err(taken)?;
    let renamed = if old.name != name { format!(" renamed to \"{name}\"") } else { String::new() };
    a.audit(st, "strategy_update", "", format!("\"{}\"{renamed}: {}", old.name, strategy_text(&body)));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

/// Turn a strategy off or on. Off keeps where it's assigned, but devices
/// stop getting its settings until it's on again.
pub fn set_strategy_enabled(st: &AppState, a: &Actor, id: i64, on: bool) -> Res {
    a.need(st, Perm::StrategiesEdit, On::Any)?;
    let s = strategy(st, id)?;
    if s.enabled == on {
        return Ok(());
    }
    st.db.set_strategy_enabled(id, on).map_err(internal)?;
    a.audit(st, if on { "strategy_enable" } else { "strategy_disable" }, "", format!("\"{}\"", s.name));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

/// A copy of a strategy, unassigned, named "<name> copy" (or "copy 2", ...).
pub fn duplicate_strategy(st: &AppState, a: &Actor, id: i64) -> Res<i64> {
    a.need(st, Perm::StrategiesEdit, On::Any)?;
    let s = strategy(st, id)?;
    let names: Vec<String> = st.db.strategies().map_err(internal)?.into_iter().map(|r| r.name.to_lowercase()).collect();
    let base: String = s.name.chars().take(58).collect();
    let name = (1..)
        .map(|n| if n == 1 { format!("{base} copy") } else { format!("{base} copy {n}") })
        .find(|n| !names.contains(&n.to_lowercase()))
        .unwrap_or_default();
    let new = st.db.create_strategy(&name, &s.body).map_err(taken)?;
    a.audit(st, "strategy_create", "", format!("\"{name}\", a copy of \"{}\": {}", s.name, strategy_text(&s.body)));
    Ok(new)
}

pub fn delete_strategy(st: &AppState, a: &Actor, id: i64) -> Res {
    a.need(st, Perm::StrategiesEdit, On::Any)?;
    let s = strategy(st, id)?;
    st.db.delete_strategy(id).map_err(internal)?;
    a.audit(st, "strategy_delete", "", format!("\"{}\" (taken off everything it was assigned to)", s.name));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

pub fn set_default_strategy(st: &AppState, a: &Actor, id: Option<i64>) -> Res {
    a.need(st, Perm::StrategiesEdit, On::Any)?;
    let s = strategy_name(st, id)?;
    st.db.set_default_strategy(id).map_err(internal)?;
    a.audit(st, "strategy_assign", "", format!("server default: {s}"));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

// --- address books ---------------------------------------------------------------

/// The right a user has on a book; `None` when they can't see it.
pub fn right(st: &AppState, u: &User, b: &BookRow) -> Res<Option<BookRight>> {
    st.db.book_right(u, b).map_err(internal)
}

pub fn info(b: &BookRow, r: BookRight) -> BookInfo {
    BookInfo {
        id: b.id,
        name: b.name.clone(),
        personal: b.personal,
        writable: r >= BookRight::Write,
        owner: b.owner_name.clone().unwrap_or_else(|| "(deleted user)".into()),
        rev: b.rev,
        full: r >= BookRight::Manage,
    }
}

/// The books a user can read, "My address book" first (made if missing).
pub fn books(st: &AppState, u: &User) -> Res<Vec<(BookRow, BookRight)>> {
    st.db.personal_book(u.id).map_err(internal)?;
    let mut out = Vec::new();
    for b in st.db.books_for_listing(u.id).map_err(internal)? {
        if let Some(r) = right(st, u, &b)? {
            out.push((b, r));
        }
    }
    Ok(out)
}

/// A book the user can read (else "No such address book", whether or not it exists).
pub fn book(st: &AppState, u: &User, id: i64) -> Res<(BookRow, BookRight)> {
    let b = st.db.book(id).map_err(internal)?.ok_or("No such address book")?;
    let r = right(st, u, &b)?.ok_or("No such address book")?;
    Ok((b, r))
}

fn need(r: BookRight, want: BookRight) -> Res {
    if r >= want {
        Ok(())
    } else if want == BookRight::Write {
        Err("This address book is read-only for you".into())
    } else {
        Err("Only the address book's owner or an admin can do that".into())
    }
}

/// Make a shared address book owned by the actor.
pub fn create_book(st: &AppState, a: &Actor, name: &str) -> Res<i64> {
    let name = name_of(name, "address book")?;
    if !st.throttle.allow(&format!("book:{}", a.user.id), 50, 3600, crate::now()) {
        return Err("Too many new address books; try again later".into());
    }
    let id = st.db.create_book(&name, a.user.id).map_err(internal)?;
    a.audit(st, "book_create", "", format!("\"{name}\""));
    Ok(id)
}

pub fn rename_book(st: &AppState, a: &Actor, id: i64, name: &str) -> Res {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Manage)?;
    if b.personal {
        return Err("\"My address book\" keeps its name".into());
    }
    let name = name_of(name, "address book")?;
    st.db.rename_book(id, &name).map_err(internal)?;
    a.audit(st, "book_update", "", format!("\"{}\" renamed to \"{name}\"", b.name));
    st.hub.books_changed(&st.db.book_readers(id).unwrap_or_default(), None);
    Ok(())
}

pub fn delete_book(st: &AppState, a: &Actor, id: i64) -> Res {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Manage)?;
    if b.personal {
        return Err("\"My address book\" can't be deleted".into());
    }
    let readers = st.db.book_readers(id).unwrap_or_default();
    st.db.delete_book(id).map_err(internal)?;
    a.audit(st, "book_delete", "", format!("\"{}\" ({} entries)", b.name, b.entries));
    st.hub.books_changed(&readers, None);
    Ok(())
}

pub fn share_text(st: &AppState, to: ShareTo) -> Res<String> {
    Ok(match to {
        ShareTo::User(u) => format!("user {}", st.db.user(u).map_err(internal)?.ok_or("No such user")?.name),
        ShareTo::Group(g) => format!("user group \"{}\"", group_name(st, false, g)?),
        ShareTo::Everyone => "everyone".into(),
    })
}

/// The setting that lets users who aren't admins share address books
/// beyond their own user group (RustDesk Pro's "Allow non-admin to share
/// address books to other groups").
pub const SHARE_OTHER_GROUPS: &str = "book_share_other_groups";

pub fn share_other_groups(st: &AppState) -> bool {
    st.db.setting(SHARE_OTHER_GROUPS).ok().flatten().as_deref() == Some("1")
}

pub fn share_book(st: &AppState, a: &Actor, id: i64, to: ShareTo, level: BookRight) -> Res {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Manage)?;
    if b.personal {
        return Err("\"My address book\" is yours alone; make a shared address book to share computers".into());
    }
    let who = share_text(st, to)?;
    if !a.user.is_admin() && !share_other_groups(st) {
        let mine = match a.user.group {
            Some(g) => g,
            None => st.db.default_user_group().map_err(internal)?,
        };
        let theirs = match to {
            ShareTo::User(u) => {
                let u = st.db.user(u).map_err(internal)?.ok_or("No such user")?;
                Some(match u.group {
                    Some(g) => g,
                    None => st.db.default_user_group().map_err(internal)?,
                })
            }
            ShareTo::Group(g) => Some(g),
            ShareTo::Everyone => None,
        };
        if theirs != Some(mine) {
            return Err("Only admins can share address books outside your user group; an admin can allow it in Settings".into());
        }
    }
    st.db.put_share(id, to, level).map_err(internal)?;
    a.audit(st, "book_share", "", format!("\"{}\" shared with {who}, {}", b.name, level.label().to_lowercase()));
    st.hub.books_changed(&st.db.book_readers(id).unwrap_or_default(), None);
    Ok(())
}

pub fn unshare_book(st: &AppState, a: &Actor, id: i64, share: i64) -> Res {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Manage)?;
    let s = st.db.book_shares(id).map_err(internal)?.into_iter().find(|s| s.id == share).ok_or("No such share")?;
    let readers = st.db.book_readers(id).unwrap_or_default();
    st.db.delete_share(id, share).map_err(internal)?;
    a.audit(st, "book_unshare", "", format!("\"{}\" no longer shared with {}", b.name, share_text(st, s.to()).unwrap_or_else(|_| "a deleted user or group".into())));
    st.hub.books_changed(&readers, None);
    Ok(())
}

/// Apply changes to a book the actor may write to. All or nothing.
pub fn edit_book(st: &AppState, a: &Actor, id: i64, ops: &[BookOp]) -> Res<(BookInfo, Book)> {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Write)?;
    if ops.len() > MAX_ENTRIES {
        return Err("Too many changes at once".into());
    }
    if !st.throttle.allow(&format!("bookedit:{}", a.user.id), 600, 60, crate::now()) {
        return Err("Too many changes; try again in a minute".into());
    }
    let mut content = st.db.book_content(id).map_err(internal)?;
    for op in ops {
        content.apply(op).map_err(|e| {
            let mut m = e.to_string();
            m[..1].make_ascii_uppercase();
            m
        })?;
    }
    let rev = st.db.save_book(id, &content).map_err(internal)?;
    if !ops.is_empty() {
        a.audit(st, "book_edit", "", format!("\"{}\": {}", b.name, ops_text(ops)));
        st.hub.books_changed(&st.db.book_readers(id).unwrap_or_default(), Some(id));
    }
    let mut i = info(&b, r);
    i.rev = rev;
    Ok((i, content))
}

/// Set or clear the password for the whole book (full control only): the
/// apps use it for a computer that has no password of its own.
pub fn set_book_password(st: &AppState, a: &Actor, id: i64, password: &str) -> Res {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Manage)?;
    if password.chars().count() > 128 {
        return Err("The password is too long".into());
    }
    let mut content = st.db.book_content(id).map_err(internal)?;
    content.password = password.to_string();
    st.db.save_book(id, &content).map_err(internal)?;
    a.audit(st, "book_password", "", format!("\"{}\": password {}", b.name, if password.is_empty() { "cleared" } else { "set" }));
    st.hub.books_changed(&st.db.book_readers(id).unwrap_or_default(), Some(id));
    Ok(())
}

/// What's in a book's recycle bin (read and write).
pub fn book_bin(st: &AppState, u: &User, id: i64) -> Res<Vec<crate::store::BinEntry>> {
    let (_, r) = book(st, u, id)?;
    need(r, BookRight::Write)?;
    st.db.book_bin(id).map_err(internal)
}

pub fn restore_entry(st: &AppState, a: &Actor, id: i64, peer: &str) -> Res {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Write)?;
    st.db.restore_from_bin(id, peer).map_err(internal)?.ok_or("That computer isn't in the recycle bin")?;
    a.audit(st, "book_edit", "", format!("\"{}\": restored {peer} from the recycle bin", b.name));
    st.hub.books_changed(&st.db.book_readers(id).unwrap_or_default(), Some(id));
    Ok(())
}

/// Delete one computer, or everything, from the bin for good.
pub fn purge_bin(st: &AppState, a: &Actor, id: i64, peer: Option<&str>) -> Res<usize> {
    let (b, r) = book(st, a.user, id)?;
    need(r, BookRight::Write)?;
    let n = st.db.purge_bin(id, peer).map_err(internal)?;
    let what = match peer {
        Some(p) => format!("deleted {p} from the recycle bin"),
        None => format!("emptied the recycle bin ({n})"),
    };
    a.audit(st, "book_edit", "", format!("\"{}\": {what}", b.name));
    Ok(n)
}

fn ops_text(ops: &[BookOp]) -> String {
    if ops.len() == 1 {
        return match &ops[0] {
            BookOp::Upsert(e) => format!("saved {}", e.id),
            BookOp::Remove(id) => format!("removed {id}"),
            BookOp::AddTag(t) => format!("added tag \"{t}\""),
            BookOp::RenameTag { from, to } => format!("renamed tag \"{from}\" to \"{to}\""),
            BookOp::RemoveTag(t) => format!("removed tag \"{t}\""),
            BookOp::SetTagColor { tag, color: Some(c) } => format!("coloured tag \"{tag}\" #{c:06x}"),
            BookOp::SetTagColor { tag, color: None } => format!("reset the colour of tag \"{tag}\""),
        };
    }
    format!("{} changes", ops.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_rate_cap_takes_any_positive_number() {
        let with = |f| Strategy { max_fps: Some(f), ..Default::default() };
        assert!(check_strategy(&with(0)).is_err());
        for f in [1, 30, 240, 500, u16::MAX] {
            assert!(check_strategy(&with(f)).is_ok(), "{f}");
        }
    }
}
