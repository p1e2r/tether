//! What the console and the REST API can change, with the permission checks
//! and audit records in one place. Each action returns a message for the
//! person (or API caller) when it is refused.

use crate::{
    adminroles::{self, On, Perm},
    auth,
    db::{Device, NewAudit, Role, TokenKind, User},
    AppState,
};

pub type Res<T = ()> = Result<T, String>;

/// Who is acting, from where, and through what ("console" or "api").
pub struct Actor<'a> {
    pub user: &'a User,
    pub ip: &'a str,
    pub via: &'static str,
}

impl Actor<'_> {
    pub(crate) fn audit(&self, st: &AppState, action: &str, device: &str, detail: String) {
        st.audit(NewAudit {
            category: "console",
            action: action.into(),
            device_id: device.into(),
            user: self.user.name.clone(),
            ip: self.ip.into(),
            detail: if detail.is_empty() { self.via.to_string() } else { format!("{detail} ({})", self.via) },
            ..Default::default()
        });
    }
    pub(crate) fn admin(&self) -> Res {
        if self.user.is_admin() {
            Ok(())
        } else {
            Err("Only admins can do that".into())
        }
    }
    /// Full admins, or an admin role that covers `p` on `on`.
    pub(crate) fn need(&self, st: &AppState, p: Perm, on: On) -> Res {
        adminroles::need(st, self.user, p, on)
    }
    pub(crate) fn can(&self, st: &AppState, p: Perm, on: On) -> bool {
        adminroles::can(st, self.user, p, on)
    }
}

pub(crate) fn internal(e: anyhow::Error) -> String {
    tracing::error!("{e:#}");
    "The server ran into a problem; see its log".into()
}

/// A device the actor may see: admins see all, users their own, and an
/// admin role with `devices.view` what it covers.
pub fn device(st: &AppState, a: &Actor, id: &str) -> Res<Device> {
    match st.db.device(id).map_err(internal)? {
        Some(d) if a.user.is_admin() || d.owner == Some(a.user.id) || a.can(st, Perm::DevicesView, On::Device(&d)) => Ok(d),
        _ => Err("No such device".into()),
    }
}

fn mine(a: &Actor, d: &Device) -> bool {
    a.user.is_admin() || d.owner == Some(a.user.id)
}

pub fn device_info(st: &AppState, a: &Actor, id: &str, alias: &str, note: &str) -> Res {
    let d = device(st, a, id)?;
    if !mine(a, &d) {
        a.need(st, Perm::DevicesEditInfo, On::Device(&d))?;
    }
    st.db.set_device_info(&d.id, alias.trim(), note.trim()).map_err(internal)?;
    a.audit(st, "device_update", &d.id, format!("name \"{}\"", alias.trim()));
    Ok(())
}

/// Set the username and hostname the console shows for a device, over what
/// the device reports (empty goes back to the reported ones).
pub fn device_names(st: &AppState, a: &Actor, id: &str, username: Option<&str>, hostname: Option<&str>) -> Res {
    let d = device(st, a, id)?;
    if !mine(a, &d) {
        a.need(st, Perm::DevicesEditInfo, On::Device(&d))?;
    }
    let (u, h) = (username.map(str::trim), hostname.map(str::trim));
    if u.is_some_and(|u| u.chars().count() > 64) || h.is_some_and(|h| h.chars().count() > 64) {
        return Err("Names are up to 64 characters".into());
    }
    st.db.set_device_names(&d.id, u, h).map_err(internal)?;
    let mut said = Vec::new();
    if let Some(u) = u {
        said.push(format!("username \"{u}\""));
    }
    if let Some(h) = h {
        said.push(format!("hostname \"{h}\""));
    }
    a.audit(st, "device_update", &d.id, said.join(", "));
    Ok(())
}

/// Give a device to a user (by name), or take it away (`None`). Admins
/// and `devices.assign_to_user`.
pub fn device_owner(st: &AppState, a: &Actor, id: &str, owner: Option<&str>) -> Res {
    let d = device(st, a, id)?;
    a.need(st, Perm::DevicesAssignToUser, On::Device(&d))?;
    let user = match owner.map(str::trim).filter(|o| !o.is_empty()) {
        Some(name) => Some(st.db.user_by_name(name).map_err(internal)?.ok_or_else(|| format!("No user named {name}"))?),
        None => None,
    };
    st.db.set_device_owner(&d.id, user.as_ref().map(|u| u.id)).map_err(internal)?;
    a.audit(st, "device_owner", &d.id, match &user {
        Some(u) => format!("owner set to {}", u.name),
        None => "owner removed".into(),
    });
    // The owner's user group can bring a strategy.
    crate::rendezvous::push_strategies(st);
    Ok(())
}

/// Change a device's ID: its owner and admins (RustDesk has no role
/// permission for this).
pub fn device_change_id(st: &AppState, a: &Actor, id: &str, new_id: &str) -> Res<String> {
    let d = device(st, a, id)?;
    if !mine(a, &d) {
        return Err("Only admins and the device's owner can change its ID".into());
    }
    let new = auth::validate_new_id(new_id).map_err(str::to_string)?;
    if new == d.id {
        return Ok(new);
    }
    st.db.change_device_id(&d.id, &new).map_err(|e| match e.to_string() {
        m if m.contains("earlier device") => "That ID belonged to a device that was removed (the audit log keeps its records); choose another".to_string(),
        m if m.contains("taken") => "That ID is taken".to_string(),
        _ => internal(e),
    })?;
    st.hub.renamed(&d.id, &new);
    a.audit(st, "id_change", &new, format!("{} → {new}", d.id));
    Ok(new)
}

pub fn device_disabled(st: &AppState, a: &Actor, id: &str, disabled: bool) -> Res {
    let d = device(st, a, id)?;
    if !mine(a, &d) {
        a.need(st, Perm::DevicesEnableDisable, On::Device(&d))?;
    }
    st.db.set_device_disabled(&d.id, disabled).map_err(internal)?;
    if disabled {
        st.hub.disconnect(&d.id, "this device was disabled on the server");
    }
    a.audit(st, if disabled { "device_disable" } else { "device_enable" }, &d.id, String::new());
    Ok(())
}

/// Delete a device. If it's online it gets a new ID when it next registers.
pub fn device_delete(st: &AppState, a: &Actor, id: &str) -> Res {
    let d = device(st, a, id)?;
    a.need(st, Perm::DevicesDelete, On::Device(&d))?;
    // As in RustDesk Pro: disable first, so a device isn't deleted by
    // mistake while it's in use.
    if !d.disabled {
        return Err("Disable the device before you delete it".into());
    }
    st.db.delete_device(&d.id).map_err(internal)?;
    st.hub.disconnect(&d.id, "this device was removed from the server");
    a.audit(st, "device_delete", &d.id, format!("{} ({})", d.hostname, d.os));
    Ok(())
}

/// End a running session. Users may end sessions on their own devices or
/// their own outgoing sessions.
pub fn kill_session(st: &AppState, a: &Actor, session: &str) -> Res {
    let l = st.hub.live_session(session).ok_or("That session has ended")?;
    let mine = st.db.device(&l.host_id).ok().flatten().is_some_and(|d| d.owner == Some(a.user.id)) || l.user.as_deref() == Some(a.user.name.as_str());
    if !a.user.is_admin() && !mine {
        return Err("That session has ended".into());
    }
    if !st.hub.kill(session) {
        return Err("The device isn't connected to the server, so it can't be told to disconnect".into());
    }
    st.audit(NewAudit {
        category: "console",
        action: "session_kill".into(),
        device_id: l.host_id.clone(),
        peer_id: l.controller_id.clone().unwrap_or(l.controller_name.clone()),
        user: a.user.name.clone(),
        ip: a.ip.into(),
        session: session.into(),
        detail: format!("disconnected a {} session ({})", l.kind, a.via),
        ..Default::default()
    });
    Ok(())
}

/// Write (or clear) a note on an audit record: full admins, a global admin
/// role with Audit log > Edit, or an individual one on the user's own devices.
pub fn set_audit_note(st: &AppState, a: &Actor, id: i64, note: &str) -> Res {
    let scope = adminroles::audit_scope(st, a.user);
    let row = st.db.audit_row(&scope, id).map_err(internal)?.ok_or("No such record")?;
    let dev = if row.device_id.is_empty() { None } else { st.db.device(&row.device_id).ok().flatten() };
    let ok = match &dev {
        Some(d) => adminroles::can(st, a.user, Perm::AuditsEdit, On::Device(d)),
        None => a.user.is_admin() || adminroles::Grants::of(st, a.user).global(Perm::AuditsEdit),
    };
    if !ok {
        return Err("Only admins and roles with Audit log > Edit can write notes".into());
    }
    if note.chars().count() > 1000 {
        return Err("A note is at most 1000 characters".into());
    }
    st.db.set_audit_note(id, note).map_err(internal)?;
    a.audit(st, "audit_note", &row.device_id, format!("on record {id}"));
    Ok(())
}

// --- users (admins, and admin roles) ---------------------------------------------------

/// Who may add a user, and where: full admins anything; an admin role only
/// users (not admins), in a user group its scope covers.
fn may_add(st: &AppState, a: &Actor, p: Perm, role: Role, group: Option<i64>) -> Res<Option<i64>> {
    if a.user.is_admin() {
        return Ok(group);
    }
    a.need(st, p, On::Any)?;
    if role == Role::Admin {
        return Err("Only admins can make admins".into());
    }
    let g = adminroles::Grants::of(st, a.user);
    let group = match group {
        Some(id) => id,
        None => st.db.default_user_group().map_err(internal)?,
    };
    if !g.can_user_group(p, group) {
        return Err("Your admin role doesn't cover that user group".into());
    }
    Ok(Some(group))
}

/// Add a user, in a user group (`None`: the default group).
pub fn create_user_in(st: &AppState, a: &Actor, name: &str, password: &str, role: Role, group: Option<i64>) -> Res<i64> {
    let group = may_add(st, a, Perm::UsersCreate, role, group)?;
    let name = name.trim();
    if !auth::valid_username(name) {
        return Err("A username is 1 to 32 letters, digits, '.', '_' or '-'".into());
    }
    if let Some(p) = auth::password_problem(password) {
        return Err(p.into());
    }
    let h = auth::hash_password(password);
    let id = st.db.create_user(name, &h, role, true).map_err(|e| if e.to_string().contains("taken") { "That username is taken".to_string() } else { internal(e) })?;
    if let Some(g) = group {
        st.db.set_users_group(&[id], Some(g)).map_err(internal)?;
    }
    a.audit(st, "user_create", "", format!("{name} ({})", role.as_str()));
    Ok(id)
}

/// How long an emailed invite link works.
pub const INVITE_SECS: i64 = 7 * 24 * 3600;

/// Add a user who chooses their own password from an emailed link. Returns
/// the new user's id and the link's token; the caller sends the email.
#[cfg(test)]
pub fn invite_user(st: &AppState, a: &Actor, name: &str, email: &str, role: Role) -> Res<(i64, String)> {
    invite_user_in(st, a, name, email, role, None)
}

pub fn invite_user_in(st: &AppState, a: &Actor, name: &str, email: &str, role: Role, group: Option<i64>) -> Res<(i64, String)> {
    let group = may_add(st, a, Perm::UsersInvite, role, group)?;
    let name = name.trim();
    if !auth::valid_username(name) {
        return Err("A username is 1 to 32 letters, digits, '.', '_' or '-'".into());
    }
    let Some(email) = crate::idp::mail::normalize_email(email) else { return Err("That email address doesn't look right".into()) };
    // Nobody knows this password; the invite link replaces it.
    let h = auth::hash_password(&auth::random_secret());
    let id = st.db.create_user(name, &h, role, false).map_err(|e| if e.to_string().contains("taken") { "That username is taken".to_string() } else { internal(e) })?;
    st.db.set_user_email(id, &email, false).map_err(internal)?;
    if let Some(g) = group {
        st.db.set_users_group(&[id], Some(g)).map_err(internal)?;
    }
    let token = new_invite(st, id)?;
    a.audit(st, "user_invite", "", format!("{name} ({}) at {}", role.as_str(), crate::idp::mail::mask(&email)));
    Ok((id, token))
}

/// A fresh invite link for a user who hasn't logged in yet (the old one stops working).
pub fn reinvite_user(st: &AppState, a: &Actor, id: i64) -> Res<(User, String)> {
    let u = target_for(st, a, id, Perm::UsersInvite)?;
    if u.last_login != 0 || u.email.is_empty() || u.is_ldap() || !u.has_password() {
        return Err("Only a user who was invited by email and hasn't logged in yet can get a new invite".into());
    }
    let token = new_invite(st, id)?;
    a.audit(st, "user_invite", "", format!("{} again at {}", u.name, crate::idp::mail::mask(&u.email)));
    Ok((u, token))
}

fn new_invite(st: &AppState, id: i64) -> Res<String> {
    let token = format!("tthr_{}", auth::random_secret());
    st.db.put_reset_token(&auth::hash_token(&token), id, INVITE_SECS).map_err(internal)?;
    Ok(token)
}

fn target(st: &AppState, id: i64) -> Res<User> {
    st.db.user(id).map_err(internal)?.ok_or_else(|| "No such user".to_string())
}

/// A user the actor may do `p` to. Users they can't see are "no such user".
pub fn target_for(st: &AppState, a: &Actor, id: i64, p: Perm) -> Res<User> {
    let u = target(st, id)?;
    if !a.user.is_admin() {
        if !a.can(st, Perm::UsersView, On::User(&u)) && !a.can(st, p, On::User(&u)) {
            return Err("No such user".into());
        }
        a.need(st, p, On::User(&u))?;
    }
    Ok(u)
}

/// Refuse to leave the server without an enabled admin.
fn keep_an_admin(st: &AppState, u: &User) -> Res {
    if u.is_admin() && !u.disabled && st.db.other_admins(u.id).map_err(internal)? == 0 {
        return Err("This is the only admin; make another admin first".into());
    }
    Ok(())
}

pub fn set_role(st: &AppState, a: &Actor, id: i64, role: Role) -> Res {
    a.admin()?;
    let u = target(st, id)?;
    if u.role == role {
        return Ok(());
    }
    if role != Role::Admin {
        keep_an_admin(st, &u)?;
    }
    st.db.set_role(id, role).map_err(internal)?;
    a.audit(st, "user_role", "", format!("{} is now {}", u.name, role.as_str()));
    Ok(())
}

pub fn reset_password(st: &AppState, a: &Actor, id: i64, password: &str) -> Res {
    let u = target_for(st, a, id, Perm::UsersEditPassword)?;
    if let Some(p) = auth::password_problem(password) {
        return Err(p.into());
    }
    // They pick their own at the next login.
    st.db.set_password(id, &auth::hash_password(password), true).map_err(internal)?;
    // Signed out everywhere, as with force_logout: console sessions and
    // logged-in apps. Their API tokens for scripts stay.
    st.db.delete_web_sessions(id, None).map_err(internal)?;
    let apps = st.db.delete_user_device_tokens(id).map_err(internal)?;
    st.hub.drop_account(id, None);
    a.audit(st, "password_reset", "", format!("{} (signed out of {apps} apps)", u.name));
    crate::rendezvous::push_strategies(st);
    Ok(())
}

pub fn set_user_disabled(st: &AppState, a: &Actor, id: i64, disabled: bool) -> Res {
    let u = target_for(st, a, id, Perm::UsersEnableDisable)?;
    if disabled {
        if u.id == a.user.id {
            return Err("You can't disable yourself".into());
        }
        keep_an_admin(st, &u)?;
    }
    st.db.set_user_disabled(id, disabled).map_err(internal)?;
    if disabled {
        st.hub.drop_account(id, None);
    }
    a.audit(st, if disabled { "user_disable" } else { "user_enable" }, "", u.name.clone());
    Ok(())
}

pub fn delete_user(st: &AppState, a: &Actor, id: i64) -> Res {
    let u = target_for(st, a, id, Perm::UsersDelete)?;
    if u.id == a.user.id {
        return Err("You can't delete yourself".into());
    }
    keep_an_admin(st, &u)?;
    st.db.delete_user(id).map_err(internal)?;
    st.hub.drop_account(id, None);
    a.audit(st, "user_delete", "", u.name.clone());
    crate::rendezvous::push_strategies(st);
    Ok(())
}

/// Log a user out everywhere: console sessions, logged-in apps and live
/// app logins, as RustDesk's "force logout". Their tokens for scripts stay.
pub fn force_logout(st: &AppState, a: &Actor, id: i64) -> Res<usize> {
    let u = target_for(st, a, id, Perm::UsersForceLogout)?;
    if u.id == a.user.id {
        return Err("Use Log out on your own account page instead".into());
    }
    st.db.delete_web_sessions(id, None).map_err(internal)?;
    let apps = st.db.delete_user_device_tokens(id).map_err(internal)?;
    st.hub.drop_account(id, None);
    a.audit(st, "user_force_logout", "", format!("{} ({apps} apps)", u.name));
    crate::rendezvous::push_strategies(st);
    Ok(apps)
}

/// Require two-step verification for a user (or stop requiring it).
pub fn set_require_2fa(st: &AppState, a: &Actor, id: i64, on: bool) -> Res {
    let u = target_for(st, a, id, Perm::UsersManage2fa)?;
    if u.require_2fa == on {
        return Ok(());
    }
    st.db.set_require_2fa(id, on).map_err(internal)?;
    a.audit(st, if on { "2fa_required" } else { "2fa_not_required" }, "", u.name.clone());
    Ok(())
}

pub fn reset_2fa(st: &AppState, a: &Actor, id: i64) -> Res {
    let u = target_for(st, a, id, Perm::UsersManage2fa)?;
    st.db.set_totp(id, None, 0, &[]).map_err(internal)?;
    a.audit(st, "2fa_reset", "", u.name.clone());
    Ok(())
}

// --- tokens ----------------------------------------------------------------------

/// Make an API token for the actor. Returns the token (shown once).
pub fn create_api_token(st: &AppState, a: &Actor, name: &str, days: Option<i64>, scopes: Option<&str>) -> Res<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err("Give the token a name (up to 64 characters)".into());
    }
    if !st.throttle.allow(&format!("token:{}", a.user.id), 20, 3600, crate::now()) {
        return Err("Too many new tokens; try again later".into());
    }
    let expires = match days {
        Some(d) if !(1..=3650).contains(&d) => return Err("Expiry is 1 to 3650 days".into()),
        Some(d) => Some(crate::now() as i64 + d * 86_400),
        None => None,
    };
    let (token, hash) = auth::new_token(auth::API_PREFIX);
    let hint: String = token.chars().take(8).collect();
    let id = st.db.create_token(a.user.id, TokenKind::Api, name, &hash, &hint, expires, None).map_err(internal)?;
    if scopes.is_some() {
        st.db.set_token_scopes(id, scopes).map_err(internal)?;
    }
    a.audit(st, "token_create", "", format!("API token \"{name}\" ({})", crate::scopes::describe(scopes)));
    Ok(token)
}

/// Revoke one of the actor's tokens (API or signed-in device). Admins can
/// revoke anyone's.
pub fn revoke_token(st: &AppState, a: &Actor, id: i64) -> Res {
    let t = st.db.token(id).map_err(internal)?.filter(|t| t.user_id == a.user.id || a.user.is_admin()).ok_or("No such token")?;
    st.db.delete_token(id).map_err(internal)?;
    if t.kind == TokenKind::Device {
        // The device stops being managed by this account.
        if let Some(dev) = &t.device_id {
            if st.db.device(dev).ok().flatten().is_some_and(|d| d.owner == Some(t.user_id)) {
                let _ = st.db.set_device_owner(dev, None);
            }
        }
        st.hub.drop_account(t.user_id, Some(id));
        crate::rendezvous::push_strategies(st);
    }
    let what = match t.kind {
        TokenKind::Api => format!("API token \"{}\"", t.name),
        TokenKind::Device => format!("signed-in device \"{}\"", t.name),
    };
    a.audit(st, "token_revoke", t.device_id.as_deref().unwrap_or(""), what);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn force_logout_and_required_2fa() {
        let st = crate::test_state();
        let admin_id = st.db.create_user("boss", &auth::hash_password(&auth::random_password()), Role::Admin, false).unwrap();
        let ana_pw = auth::random_password();
        let uid = st.db.create_user("ana", &auth::hash_password(&ana_pw), Role::User, false).unwrap();
        let admin = st.db.user(admin_id).unwrap().unwrap();
        let a = Actor { user: &admin, ip: "127.0.0.1", via: "test" };

        // Two app logins and a script token; logging out removes only the app logins.
        for d in ["111", "222"] {
            st.db.create_token(uid, TokenKind::Device, d, &auth::hash_token(d), "", None, Some(d)).unwrap();
        }
        st.db.create_token(uid, TokenKind::Api, "ci", &auth::hash_token("ci"), "", None, None).unwrap();
        assert_eq!(force_logout(&st, &a, uid).unwrap(), 2);
        assert!(st.db.check_token(&auth::hash_token("111"), TokenKind::Device).unwrap().is_none());
        assert!(st.db.check_token(&auth::hash_token("ci"), TokenKind::Api).unwrap().is_some());
        assert!(force_logout(&st, &a, admin_id).is_err(), "not yourself");

        // Required two-step: the app login is refused until it's set up.
        set_require_2fa(&st, &a, uid, true).unwrap();
        assert!(st.db.user(uid).unwrap().unwrap().needs_2fa_setup());
        match crate::login::full(&st, "ana", &ana_pw, None, "127.0.0.1", "test") {
            crate::login::Outcome::Failed(m) => assert_eq!(m, crate::login::MUST_2FA),
            _ => panic!("the login should be refused"),
        }
        st.db.set_totp(uid, Some("JBSWY3DPEHPK3PXP"), 0, &[]).unwrap();
        assert!(!st.db.user(uid).unwrap().unwrap().needs_2fa_setup());
        set_require_2fa(&st, &a, uid, false).unwrap();
        assert!(!st.db.user(uid).unwrap().unwrap().require_2fa);
    }

    /// "Reset password" signs the user out of the console and of every app;
    /// tokens for scripts stay, as with "Log out everywhere".
    #[test]
    fn reset_password_ends_app_logins() {
        let st = crate::test_state();
        let admin_id = st.db.create_user("boss", &auth::hash_password(&auth::random_password()), Role::Admin, false).unwrap();
        let uid = st.db.create_user("ana", &auth::hash_password(&auth::random_password()), Role::User, false).unwrap();
        let admin = st.db.user(admin_id).unwrap().unwrap();
        let a = Actor { user: &admin, ip: "127.0.0.1", via: "test" };
        st.db.create_token(uid, TokenKind::Device, "laptop", &auth::hash_token("laptop"), "", None, Some("111")).unwrap();
        st.db.create_token(uid, TokenKind::Api, "ci", &auth::hash_token("ci"), "", None, None).unwrap();
        st.db.create_web_session("s1", uid, "c", "full", 600, "", None).unwrap();
        reset_password(&st, &a, uid, "a new temporary password").unwrap();
        assert!(st.db.web_session("s1", 600, 600).unwrap().is_none());
        assert!(st.db.check_token(&auth::hash_token("laptop"), TokenKind::Device).unwrap().is_none(), "the app is signed out");
        assert!(st.db.check_token(&auth::hash_token("ci"), TokenKind::Api).unwrap().is_some());
    }

    /// A device can't take the ID of a deleted device and with it that
    /// device's history.
    #[test]
    fn ids_with_history_stay_unused() {
        let st = crate::test_state();
        let uid = st.db.create_user("ana", &auth::hash_password(&auth::random_password()), Role::User, false).unwrap();
        let ana = st.db.user(uid).unwrap().unwrap();
        let a = Actor { user: &ana, ip: "127.0.0.1", via: "test" };
        let crate::db::RegisterOutcome::Ok(r) = st.db.register("u1", &auth::random_secret(), &[0; 32], "pc", "linux", "x", "0.1", "1.2.3.4").unwrap() else { panic!() };
        st.db.set_device_owner(&r.id, Some(uid)).unwrap();
        // Someone else's device, long gone, left its sessions in the log.
        st.audit(NewAudit { category: "conn", action: "start".into(), device_id: "555666777".into(), detail: "old session".into(), ..Default::default() });
        st.audit(NewAudit { category: "conn", action: "start".into(), peer_id: "555666888".into(), ..Default::default() });
        assert!(device_change_id(&st, &a, &r.id, "555666777").is_err());
        assert!(device_change_id(&st, &a, &r.id, "555666888").is_err());
        assert_eq!(device_change_id(&st, &a, &r.id, "555666999").unwrap(), "555666999");
        let rows = st.db.audit_rows(&crate::db::Scope::of(&ana), &crate::db::AuditFilter { limit: 100, ..Default::default() }).unwrap();
        assert!(rows.iter().all(|r| r.detail != "old session"));
    }

    #[test]
    fn log_retention() {
        let st = crate::test_state();
        let old = crate::now() as i64 - 40 * 86_400;
        {
            let c = st.db.0.lock().unwrap();
            c.execute("INSERT INTO audit (ts, category, action) VALUES (?1, 'conn', 'old')", [old]).unwrap();
        }
        st.audit(crate::db::NewAudit { category: "conn", action: "new".into(), ..Default::default() });
        assert_eq!(st.prune_logs(), 0, "keeps everything by default");
        st.db.set_setting("log_retention_days", Some("30")).unwrap();
        assert_eq!(st.log_retention_days(), 30);
        assert_eq!(st.prune_logs(), 1);
        assert_eq!(st.prune_logs(), 0);
    }

    #[test]
    fn invite_by_email() {
        let st = crate::test_state();
        let admin_id = st.db.create_user("boss", &auth::hash_password(&auth::random_password()), Role::Admin, false).unwrap();
        let admin = st.db.user(admin_id).unwrap().unwrap();
        let a = Actor { user: &admin, ip: "127.0.0.1", via: "test" };
        assert!(invite_user(&st, &a, "ana", "not an address", Role::User).is_err());
        let (id, token) = invite_user(&st, &a, "ana", "Ana@Example.com", Role::User).unwrap();
        let u = st.db.user(id).unwrap().unwrap();
        assert_eq!(u.email, "ana@example.com");
        assert!(!u.email_verified && !u.must_change && u.has_password());
        assert_eq!(st.db.reset_token_user(&auth::hash_token(&token)).unwrap(), Some(id));
        assert!(invite_user(&st, &a, "ana", "b@example.com", Role::User).is_err(), "name taken");
        // A new invite replaces the old link.
        let (_, t2) = reinvite_user(&st, &a, id).unwrap();
        assert_eq!(st.db.reset_token_user(&auth::hash_token(&token)).unwrap(), None);
        assert_eq!(st.db.reset_token_user(&auth::hash_token(&t2)).unwrap(), Some(id));
        // Not for someone who already logged in.
        assert!(reinvite_user(&st, &a, admin_id).is_err());
    }

    #[test]
    fn duplicate_strategy_names() {
        let st = crate::test_state();
        let admin_id = st.db.create_user("boss", &auth::hash_password(&auth::random_password()), Role::Admin, false).unwrap();
        let admin = st.db.user(admin_id).unwrap().unwrap();
        let a = Actor { user: &admin, ip: "127.0.0.1", via: "test" };
        let mut body = tether_proto::rendezvous::Strategy::default();
        body.max_fps = Some(15);
        let id = crate::policy::create_strategy(&st, &a, "Kiosk", &body).unwrap();
        let c1 = crate::policy::duplicate_strategy(&st, &a, id).unwrap();
        let c2 = crate::policy::duplicate_strategy(&st, &a, id).unwrap();
        let (r1, r2) = (st.db.strategy(c1).unwrap().unwrap(), st.db.strategy(c2).unwrap().unwrap());
        assert_eq!((r1.name.as_str(), r2.name.as_str()), ("Kiosk copy", "Kiosk copy 2"));
        assert_eq!(r1.body.max_fps, Some(15));
        assert_eq!(r1.body.name.as_deref(), Some("Kiosk copy"));
    }
}
