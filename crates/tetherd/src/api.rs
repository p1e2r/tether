//! The REST API under `/api/`, for scripts and other tools.
//!
//! Every call except `POST /api/login` needs `Authorization: Bearer tth_...`,
//! an API token made under My account in the console. A token can do what its
//! user can: admins see everything, other users their own devices and records.

use crate::{
    access::{BookRight, ShareTo, Target},
    actions::{self, Actor},
    adminroles::{self, On, Perm},
    policy,
    auth,
    db::{AuditFilter, Scope, TokenKind, User},
    login, Shared,
};
use axum::{
    extract::{ConnectInfo, FromRequestParts, Path, Query, State},
    http::{request::Parts, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/login", post(login_route))
        .route("/api/me", get(me))
        .route("/api/devices", get(devices))
        .route("/api/devices/{id}", get(device).post(update_device).delete(delete_device))
        .route("/api/users", get(users))
        .route("/api/sessions", get(sessions))
        .route("/api/sessions/{session}/kill", post(kill))
        .route("/api/audit", get(audit))
        .route("/api/audit/{id}/note", post(audit_note))
        .route("/api/devices/{id}/strategy", get(device_strategy))
        .route("/api/users/{id}", post(update_user))
        .route("/api/users/{id}/logout", post(force_logout))
        .route("/api/user-groups", get(user_groups).post(create_user_group))
        .route("/api/user-groups/{id}", get(user_group).post(update_user_group).delete(delete_user_group))
        .route("/api/user-groups/{id}/members", post(user_group_members))
        .route("/api/device-groups", get(device_groups).post(create_device_group))
        .route("/api/device-groups/{id}", get(device_group).post(update_device_group).delete(delete_device_group))
        .route("/api/device-groups/{id}/members", post(device_group_members))
        .route("/api/roles", get(roles).post(create_role))
        .route("/api/roles/{id}", get(role).post(update_role).delete(delete_role))
        .route("/api/rules", get(rules).post(create_rule))
        .route("/api/rules/{id}", axum::routing::delete(delete_rule))
        .route("/api/strategies", get(strategies).post(create_strategy))
        .route("/api/strategies/default", get(default_strategy).post(set_default_strategy))
        .route("/api/strategies/{id}", get(strategy).post(update_strategy).delete(delete_strategy))
        .route("/api/strategies/{id}/duplicate", post(duplicate_strategy))
        .route("/api/books", get(books).post(create_book))
        .route("/api/books/{id}", get(book).post(rename_book).delete(delete_book))
        .route("/api/books/{id}/entries", get(book).post(put_entry))
        .route("/api/books/{id}/entries/{peer}", axum::routing::delete(delete_entry))
        .route("/api/books/{id}/shares", get(book_shares).post(share_book))
        .route("/api/books/{id}/shares/{share}", axum::routing::delete(unshare_book))
        .route("/api/books/{id}/password", post(book_password))
        .route("/api/books/{id}/bin", get(book_bin).delete(empty_bin))
        .route("/api/books/{id}/bin/{peer}", post(restore_entry).delete(purge_entry))
        .route("/api/relays", get(relays_list).post(relay_create))
        .route("/api/relays/heartbeat", post(crate::relays::heartbeat))
        .route("/api/relays/builtin", post(relay_builtin))
        .route("/api/relays/{id}", get(relay_get).post(relay_update).delete(relay_delete))
        .route("/api/relays/{id}/key", post(relay_key))
        .route("/api/admin-roles", get(admin_roles).post(create_admin_role))
        .route("/api/admin-roles/{id}", get(admin_role).post(update_admin_role).delete(delete_admin_role))
        .route("/api/admin-roles/{id}/members", post(admin_role_members))
        .route("/api/custom-clients", get(cc_list).post(cc_create))
        .route("/api/custom-clients/{id}", get(cc_get).post(cc_update).delete(cc_delete))
        .route("/api/custom-clients/{id}/provision", get(cc_provision))
        .route("/api/custom-clients/{id}/download/{os}", get(cc_download))
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

/// The user behind a valid API token.
pub struct ApiUser {
    user: User,
    ip: String,
}

impl ApiUser {
    fn actor(&self) -> Actor<'_> {
        Actor { user: &self.user, ip: &self.ip, via: "api" }
    }
}

impl FromRequestParts<Shared> for ApiUser {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Response> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0).unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0)));
        let ip = crate::client_ip(&parts.headers, peer);
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::trim)
            .filter(|t| t.starts_with(auth::API_PREFIX));
        let Some(token) = token else {
            return Err(err(StatusCode::UNAUTHORIZED, "send an API token: Authorization: Bearer tth_..."));
        };
        match st.db.check_token(&auth::hash_token(token), TokenKind::Api) {
            Ok(Some((tok, user))) => {
                let write = !matches!(parts.method, axum::http::Method::GET | axum::http::Method::HEAD);
                if !crate::scopes::allows(tok.scopes.as_deref(), parts.uri.path(), write) {
                    return Err(err(StatusCode::FORBIDDEN, "this token's permissions don't include that"));
                }
                Ok(ApiUser { user, ip })
            }
            Ok(None) => Err(err(StatusCode::UNAUTHORIZED, "invalid, expired or revoked token")),
            Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        }
    }
}

fn refused(msg: String) -> Response {
    let code = if msg.starts_with("No such") || msg.contains("has ended") {
        StatusCode::NOT_FOUND
    } else if msg.starts_with("Only ") || msg.contains("read-only for you") {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::BAD_REQUEST
    };
    err(code, msg)
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
    #[serde(default)]
    code: Option<String>,
    /// A name for this login, shown under Signed-in devices.
    #[serde(default)]
    name: Option<String>,
}

/// `POST /api/login`: username, password and (with two-step verification) a
/// code. Returns a device-login token (`tthd_...`) for the app; it shows
/// under My account › Signed-in devices and can be revoked there.
async fn login_route(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<LoginBody>) -> Response {
    let ip = crate::client_ip(&headers, peer);
    if b.username.len() > 64 || b.password.len() > 256 {
        return err(StatusCode::UNAUTHORIZED, login::WRONG);
    }
    let name: String = b.name.as_deref().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("API login").chars().take(64).collect();
    let st2 = st.clone();
    let ip2 = ip.clone();
    let outcome = tokio::task::spawn_blocking(move || login::full(&st2, &b.username, &b.password, b.code.as_deref(), &ip2, "api")).await;
    let Ok(outcome) = outcome else { return err(StatusCode::INTERNAL_SERVER_ERROR, "login failed") };
    match outcome {
        login::Outcome::Ok(user) => {
            let (token, hash) = auth::new_token(auth::DEVICE_PREFIX);
            let hint: String = token.chars().take(9).collect();
            if let Err(e) = st.db.create_token(user.id, TokenKind::Device, &name, &hash, &hint, None, None) {
                return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            Json(json!({ "token": token, "user": user.name, "role": user.role })).into_response()
        }
        login::Outcome::NeedCode(_) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "two-step verification code needed", "need_code": true, "method": "totp" })),
        )
            .into_response(),
        login::Outcome::NeedEmailCode(u) => match crate::idp::send_code(&st, &u, "login", &u.email, &ip).await {
            Ok(()) => (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "a code was sent by email; send the login again with it",
                    "need_code": true,
                    "method": "email",
                    "to": crate::idp::mail::mask(&u.email),
                })),
            )
                .into_response(),
            Err(m) => err(StatusCode::SERVICE_UNAVAILABLE, m),
        },
        login::Outcome::Failed(m) => err(StatusCode::UNAUTHORIZED, m),
        login::Outcome::Locked => err(StatusCode::TOO_MANY_REQUESTS, login::LOCKED),
    }
}

async fn me(u: ApiUser) -> Response {
    Json(json!({ "id": u.user.id, "name": u.user.name, "role": u.user.role, "two_step": u.user.has_2fa() })).into_response()
}

/// A device with whether it's online and the account its app is logged in to.
fn device_json(d: &crate::db::Device, accounts: &std::collections::HashMap<String, Option<String>>) -> Value {
    let mut v = serde_json::to_value(d).unwrap_or_default();
    v["online"] = json!(accounts.contains_key(&d.id));
    v["account"] = json!(accounts.get(&d.id).cloned().flatten());
    v
}

async fn devices(State(st): State<Shared>, u: ApiUser) -> Response {
    let list = adminroles::visible_devices(&st, &u.user);
    let acc = st.hub.online_accounts();
    Json(Value::Array(list.iter().map(|d| device_json(d, &acc)).collect())).into_response()
}

async fn device(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>) -> Response {
    match actions::device(&st, &u.actor(), &id) {
        Ok(d) => Json(device_json(&d, &st.hub.online_accounts())).into_response(),
        Err(m) => refused(m),
    }
}

/// Device actions. Every field is optional. All of them are checked first
/// (permissions, and that names and IDs exist), so a refusal changes
/// nothing; then they're applied in this order: alias/note, names, owner,
/// disabled, group, strategy, new_id.
#[derive(Deserialize)]
struct DeviceUpdate {
    alias: Option<String>,
    note: Option<String>,
    /// A username; `""` removes the owner (admins only).
    owner: Option<String>,
    disabled: Option<bool>,
    new_id: Option<String>,
    /// Shown username and hostname; `""` goes back to what the device reports.
    username: Option<String>,
    hostname: Option<String>,
    /// Device group id (admins only).
    group: Option<i64>,
    /// The device's own strategy id; `null` takes it off (admins only).
    #[serde(default, deserialize_with = "some")]
    strategy: Option<Option<i64>>,
}

/// Tell a field set to `null` (`Some(None)`) from a field left out (`None`).
fn some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

async fn update_device(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>, Json(b): Json<DeviceUpdate>) -> Response {
    let a = u.actor();
    let mut id = id;
    let r: actions::Res = (|| {
        let d = actions::device(&st, &a, &id)?;
        check_device_update(&st, &a, &d, &b)?;
        if b.alias.is_some() || b.note.is_some() {
            actions::device_info(&st, &a, &id, b.alias.as_deref().unwrap_or(&d.alias), b.note.as_deref().unwrap_or(&d.note))?;
        }
        if b.username.is_some() || b.hostname.is_some() {
            actions::device_names(&st, &a, &id, b.username.as_deref(), b.hostname.as_deref())?;
        }
        if let Some(o) = &b.owner {
            actions::device_owner(&st, &a, &id, Some(o.as_str()).filter(|o| !o.is_empty()))?;
        }
        if let Some(dis) = b.disabled {
            actions::device_disabled(&st, &a, &id, dis)?;
        }
        if let Some(g) = b.group {
            policy::move_devices(&st, &a, std::slice::from_ref(&id), g)?;
        }
        if let Some(s) = b.strategy {
            policy::device_strategy(&st, &a, std::slice::from_ref(&id), s)?;
        }
        if let Some(n) = &b.new_id {
            id = actions::device_change_id(&st, &a, &id, n)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => device(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

/// What each change of a device update needs, checked before any is made.
fn check_device_update(st: &Shared, a: &actions::Actor, d: &crate::db::Device, b: &DeviceUpdate) -> actions::Res {
    let mine = a.user.is_admin() || d.owner == Some(a.user.id);
    let on = On::Device(d);
    if (b.alias.is_some() || b.note.is_some() || b.username.is_some() || b.hostname.is_some()) && !mine {
        a.need(st, Perm::DevicesEditInfo, on)?;
    }
    if [&b.username, &b.hostname].iter().any(|v| v.as_deref().is_some_and(|v| v.trim().chars().count() > 64)) {
        return Err("Names are up to 64 characters".into());
    }
    if let Some(o) = b.owner.as_deref().map(str::trim) {
        a.need(st, Perm::DevicesAssignToUser, on)?;
        if !o.is_empty() && st.db.user_by_name(o).map_err(|e| e.to_string())?.is_none() {
            return Err(format!("No user named {o}"));
        }
    }
    if b.disabled.is_some() && !mine {
        a.need(st, Perm::DevicesEnableDisable, on)?;
    }
    if let Some(g) = b.group {
        a.need(st, Perm::DevicesChangeGroup, On::Any)?;
        a.need(st, Perm::DevicesChangeGroup, on)?;
        policy::group_name(st, true, g)?;
    }
    if let Some(s) = b.strategy {
        a.need(st, Perm::DevicesChangeStrategy, On::Any)?;
        a.need(st, Perm::DevicesChangeStrategy, on)?;
        if let Some(s) = s {
            policy::strategy(st, s)?;
        }
    }
    if let Some(n) = &b.new_id {
        if !mine {
            return Err("Only admins and the device's owner can change its ID".into());
        }
        let new = crate::auth::validate_new_id(n).map_err(str::to_string)?;
        if new != d.id && st.db.exists(&new).map_err(|e| e.to_string())? {
            return Err("That ID is taken".into());
        }
    }
    Ok(())
}

async fn delete_device(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>) -> Response {
    match actions::device_delete(&st, &u.actor(), &id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn users(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = need_any(&st, &u, &[Perm::UsersView]) {
        return r;
    }
    let list = adminroles::visible_users(&st, &u.user);
    Json(
        list.iter()
            .map(|x| {
                let mut v = serde_json::to_value(x).unwrap_or_default();
                v["two_step"] = json!(x.has_2fa());
                v
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

/// Running sessions the token's user may see.
pub fn visible_sessions(st: &Shared, user: &User) -> Vec<crate::rendezvous::LiveSession> {
    let all = st.hub.live_sessions();
    if user.is_admin() {
        return all;
    }
    let mine: std::collections::HashSet<String> = st.db.devices(&Scope::of(user)).unwrap_or_default().into_iter().map(|d| d.id).collect();
    all.into_iter().filter(|l| mine.contains(&l.host_id) || l.user.as_deref() == Some(user.name.as_str())).collect()
}

async fn sessions(State(st): State<Shared>, u: ApiUser) -> Response {
    Json(visible_sessions(&st, &u.user)).into_response()
}

async fn kill(State(st): State<Shared>, u: ApiUser, Path(session): Path<String>) -> Response {
    match actions::kill_session(&st, &u.actor(), &session) {
        Ok(()) => Json(json!({ "killed": session })).into_response(),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct AuditQuery {
    category: Option<String>,
    q: Option<String>,
    device: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    /// Session type, or `not_logged_in`.
    kind: Option<String>,
    /// Only the last this many days.
    days: Option<i64>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn audit(State(st): State<Shared>, u: ApiUser, Query(q): Query<AuditQuery>) -> Response {
    let f = AuditFilter {
        category: q.category.filter(|c| !c.is_empty()),
        q: q.q,
        device: q.device,
        since: match (q.since, q.days.filter(|d| *d > 0)) {
            (s, Some(d)) => Some(s.unwrap_or(0).max(crate::now() as i64 - d.min(36_500) * 86_400)),
            (s, None) => s,
        },
        until: q.until,
        kind: q.kind.filter(|k| !k.is_empty()),
        limit: q.limit.unwrap_or(100).min(1000),
        offset: q.offset.unwrap_or(0),
    };
    match st.db.audit_rows(&adminroles::audit_scope(&st, &u.user), &f) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct NoteBody {
    note: String,
}

async fn audit_note(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<NoteBody>) -> Response {
    match actions::set_audit_note(&st, &u.actor(), id, &b.note) {
        Ok(()) => Json(json!({ "id": id, "note": b.note.trim() })).into_response(),
        Err(m) => refused(m),
    }
}

// --- round 4: groups, roles, access rules, strategies, address books ---------------

fn admin_only(u: &ApiUser) -> Result<(), Response> {
    if u.user.is_admin() {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, "Only admins can do that"))
    }
}

/// Full admins, or an admin role with any of `perms` (a read: view or edit).
fn need_any(st: &Shared, u: &ApiUser, perms: &[Perm]) -> Result<(), Response> {
    let g = adminroles::Grants::of(st, &u.user);
    if perms.iter().any(|p| g.can(*p, On::Any)) {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, adminroles::denied(perms[0])))
    }
}

fn done<T: serde::Serialize>(r: actions::Res<T>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(m) => refused(m),
    }
}

fn internal_err(e: anyhow::Error) -> Response {
    err(StatusCode::INTERNAL_SERVER_ERROR, actions::internal(e))
}

/// The effective strategy of a device (what the server sends it).
async fn device_strategy(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>) -> Response {
    let d = match actions::device(&st, &u.actor(), &id) {
        Ok(d) => d,
        Err(m) => return refused(m),
    };
    match st.db.effective_strategy(&d.id) {
        Ok(s) => Json(json!({ "name": s.name, "settings": policy::strategy_json(&s) })).into_response(),
        Err(e) => internal_err(e),
    }
}

#[derive(Deserialize)]
struct UserUpdate {
    /// User group id.
    group: Option<i64>,
    /// Require two-step verification.
    require_2fa: Option<bool>,
    /// Control role id (null: Default).
    #[serde(default, deserialize_with = "some")]
    control_role: Option<Option<i64>>,
    /// Strategy for the devices they own (null: none).
    #[serde(default, deserialize_with = "some")]
    strategy: Option<Option<i64>>,
}

async fn force_logout(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match actions::force_logout(&st, &u.actor(), id) {
        Ok(apps) => Json(json!({ "ok": true, "apps_logged_out": apps })).into_response(),
        Err(m) => refused(m),
    }
}

async fn update_user(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<UserUpdate>) -> Response {
    if let Some(g) = b.group {
        if let Err(m) = policy::move_users(&st, &u.actor(), &[id], g) {
            return refused(m);
        }
    }
    if let Some(on) = b.require_2fa {
        if let Err(m) = actions::set_require_2fa(&st, &u.actor(), id, on) {
            return refused(m);
        }
    }
    if let Some(r) = b.control_role {
        if let Err(m) = policy::set_users_role(&st, &u.actor(), &[id], r) {
            return refused(m);
        }
    }
    if let Some(s) = b.strategy {
        if let Err(m) = policy::user_strategy(&st, &u.actor(), &[id], s) {
            return refused(m);
        }
    }
    match actions::target_for(&st, &u.actor(), id, Perm::UsersView) {
        Ok(x) => Json(x).into_response(),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize, Default)]
struct GroupBody {
    name: Option<String>,
    note: Option<String>,
    /// User groups: members reach each other's devices.
    same_group: Option<bool>,
    /// Ignored since round 11 (each user's control role decides).
    #[serde(default, deserialize_with = "some")]
    member_role: Option<Option<i64>>,
    /// Strategy for the group's devices (`null`: none).
    #[serde(default, deserialize_with = "some")]
    strategy: Option<Option<i64>>,
}

/// A group with its members, as far as the caller may see them.
fn group_json(st: &Shared, viewer: &User, device: bool, id: i64) -> Response {
    if device {
        match st.db.device_group(id) {
            Ok(Some(g)) => {
                let members: Vec<String> = adminroles::visible_devices(st, viewer).into_iter().filter(|d| d.group.unwrap_or(-1) == id || (g.builtin && d.group.is_none())).map(|d| d.id).collect();
                let mut v = serde_json::to_value(&g).unwrap_or_default();
                v["members"] = json!(members);
                Json(v).into_response()
            }
            Ok(None) => err(StatusCode::NOT_FOUND, "No such group"),
            Err(e) => internal_err(e),
        }
    } else {
        match st.db.user_group(id) {
            Ok(Some(g)) => {
                let members: Vec<String> = adminroles::visible_users(st, viewer).into_iter().filter(|u| u.group.unwrap_or(-1) == id || (g.builtin && u.group.is_none())).map(|u| u.name).collect();
                let mut v = serde_json::to_value(&g).unwrap_or_default();
                v["members"] = json!(members);
                Json(v).into_response()
            }
            Ok(None) => err(StatusCode::NOT_FOUND, "No such group"),
            Err(e) => internal_err(e),
        }
    }
}

fn apply_group(st: &Shared, a: &Actor, device: bool, id: i64, b: &GroupBody) -> actions::Res {
    if b.name.is_some() || b.note.is_some() {
        let (name, note) = if device {
            let g = st.db.device_group(id).map_err(actions::internal)?.ok_or("No such group")?;
            (g.name, g.note)
        } else {
            let g = st.db.user_group(id).map_err(actions::internal)?.ok_or("No such group")?;
            (g.name, g.note)
        };
        policy::update_group(st, a, device, id, b.name.as_deref().unwrap_or(&name), b.note.as_deref().unwrap_or(&note))?;
    }
    if !device && (b.same_group.is_some() || b.member_role.is_some()) {
        let g = st.db.user_group(id).map_err(actions::internal)?.ok_or("No such group")?;
        policy::user_group_options(st, a, id, b.same_group.unwrap_or(g.same_group), b.member_role.unwrap_or(g.member_role))?;
    }
    if let Some(s) = b.strategy {
        policy::group_strategy(st, a, device, id, s)?;
    }
    Ok(())
}

fn group_read(st: &Shared, u: &ApiUser, device: bool) -> Result<(), Response> {
    if device {
        need_any(st, u, &[Perm::DeviceGroupsView, Perm::DeviceGroupsEdit, Perm::DeviceGroupsChangeStrategy])
    } else {
        need_any(st, u, &[Perm::UserGroupsView, Perm::UserGroupsEdit])
    }
}

async fn list_groups(st: Shared, u: ApiUser, device: bool) -> Response {
    if let Err(r) = group_read(&st, &u, device) {
        return r;
    }
    if device {
        st.db.device_groups().map(|v| Json(v).into_response()).unwrap_or_else(internal_err)
    } else {
        st.db.user_groups().map(|v| Json(v).into_response()).unwrap_or_else(internal_err)
    }
}

async fn create_group(st: Shared, u: ApiUser, device: bool, b: GroupBody) -> Response {
    let a = u.actor();
    let r = (|| {
        let id = policy::create_group(&st, &a, device, b.name.as_deref().unwrap_or(""), b.note.as_deref().unwrap_or(""))?;
        apply_group(&st, &a, device, id, &GroupBody { name: None, note: None, ..b })?;
        Ok(id)
    })();
    match r {
        Ok(id) => group_json(&st, &u.user, device, id),
        Err(m) => refused(m),
    }
}

async fn get_group(st: Shared, u: ApiUser, device: bool, id: i64) -> Response {
    if let Err(r) = group_read(&st, &u, device) {
        return r;
    }
    group_json(&st, &u.user, device, id)
}

async fn update_group(st: Shared, u: ApiUser, device: bool, id: i64, b: GroupBody) -> Response {
    match apply_group(&st, &u.actor(), device, id, &b) {
        Ok(()) => get_group(st, u, device, id).await,
        Err(m) => refused(m),
    }
}

async fn delete_group(st: Shared, u: ApiUser, device: bool, id: i64) -> Response {
    match policy::delete_group(&st, &u.actor(), device, id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn user_groups(State(st): State<Shared>, u: ApiUser) -> Response {
    list_groups(st, u, false).await
}
async fn create_user_group(State(st): State<Shared>, u: ApiUser, Json(b): Json<GroupBody>) -> Response {
    create_group(st, u, false, b).await
}
async fn user_group(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    get_group(st, u, false, id).await
}
async fn update_user_group(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<GroupBody>) -> Response {
    update_group(st, u, false, id, b).await
}
async fn delete_user_group(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    delete_group(st, u, false, id).await
}
async fn device_groups(State(st): State<Shared>, u: ApiUser) -> Response {
    list_groups(st, u, true).await
}
async fn create_device_group(State(st): State<Shared>, u: ApiUser, Json(b): Json<GroupBody>) -> Response {
    create_group(st, u, true, b).await
}
async fn device_group(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    get_group(st, u, true, id).await
}
async fn update_device_group(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<GroupBody>) -> Response {
    update_group(st, u, true, id, b).await
}
async fn delete_device_group(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    delete_group(st, u, true, id).await
}

#[derive(Deserialize)]
struct UserMembers {
    /// User ids, or names.
    users: Vec<Value>,
}

async fn user_group_members(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<UserMembers>) -> Response {
    let mut ids = Vec::new();
    for v in &b.users {
        let found = match v {
            Value::Number(n) => n.as_i64(),
            Value::String(name) => st.db.user_by_name(name).ok().flatten().map(|x| x.id),
            _ => None,
        };
        match found {
            Some(i) => ids.push(i),
            None => return err(StatusCode::NOT_FOUND, format!("No such user: {v}")),
        }
    }
    match policy::move_users(&st, &u.actor(), &ids, id) {
        Ok(n) => Json(json!({ "moved": n })).into_response(),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct DeviceMembers {
    devices: Vec<String>,
}

async fn device_group_members(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<DeviceMembers>) -> Response {
    let ids: Vec<String> = b.devices.iter().map(|d| tether_proto::id::normalize(d).unwrap_or_else(|| d.clone())).collect();
    match policy::move_devices(&st, &u.actor(), &ids, id) {
        Ok(n) => Json(json!({ "moved": n })).into_response(),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct RoleBody {
    name: Option<String>,
    /// Permission names to "client" (use the connected computer's setting),
    /// "enable" or "disable"; unnamed ones keep their state ("client" for a
    /// new role).
    #[serde(default)]
    states: std::collections::BTreeMap<String, String>,
    enabled: Option<bool>,
}

fn states_from(base: Option<&crate::store::Role>, m: &std::collections::BTreeMap<String, String>) -> actions::Res<(tether_proto::msg::Permissions, tether_proto::msg::Permissions)> {
    use crate::store::RoleState;
    let mut all = std::collections::BTreeMap::new();
    for (name, _, _) in tether_proto::msg::Permissions::ALL.fields() {
        if name != "view" {
            all.insert(name.to_string(), base.map(|r| r.state(name)).unwrap_or(RoleState::Client));
        }
    }
    for (k, v) in m {
        let st = RoleState::parse(v).ok_or_else(|| format!("\"{k}\" is client, enable or disable"))?;
        if !all.contains_key(k) {
            return Err(format!("Unknown permission \"{k}\" (known: {})", all.keys().cloned().collect::<Vec<_>>().join(", ")));
        }
        all.insert(k.clone(), st);
    }
    crate::store::Role::from_states(&all)
}

const ROLES_READ: &[Perm] = &[Perm::ControlRolesView, Perm::ControlRolesEdit];

async fn roles(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = need_any(&st, &u, ROLES_READ) {
        return r;
    }
    st.db.roles().map(|v| Json(v).into_response()).unwrap_or_else(internal_err)
}

async fn role(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    if let Err(r) = need_any(&st, &u, ROLES_READ) {
        return r;
    }
    done(policy::role(&st, id))
}

async fn create_role(State(st): State<Shared>, u: ApiUser, Json(b): Json<RoleBody>) -> Response {
    let r = states_from(None, &b.states).and_then(|(p, force)| policy::create_role(&st, &u.actor(), b.name.as_deref().unwrap_or(""), p, force, b.enabled.unwrap_or(true)));
    match r {
        Ok(id) => done(policy::role(&st, id)),
        Err(m) => refused(m),
    }
}

async fn update_role(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<RoleBody>) -> Response {
    let r = (|| {
        adminroles::need(&st, &u.user, Perm::ControlRolesEdit, On::Any)?;
        let old = policy::role(&st, id)?;
        let (p, force) = states_from(Some(&old), &b.states)?;
        policy::update_role(&st, &u.actor(), id, b.name.as_deref().unwrap_or(&old.name), p, force, b.enabled.unwrap_or(old.enabled))
    })();
    match r {
        Ok(()) => done(policy::role(&st, id)),
        Err(m) => refused(m),
    }
}

async fn delete_role(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::delete_role(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn rules(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = need_any(&st, &u, &[Perm::UserGroupsView, Perm::UserGroupsEdit]) {
        return r;
    }
    st.db.rules().map(|v| Json(v).into_response()).unwrap_or_else(internal_err)
}

#[derive(Deserialize)]
struct RuleBody {
    /// Whose members get access.
    user_group: i64,
    /// Reach this device group...
    device_group: Option<i64>,
    /// ...or the devices owned by this user group's members.
    target_user_group: Option<i64>,
    /// Ignored since round 11 (the user's control role decides).
    #[serde(default)]
    role: Option<i64>,
}

async fn create_rule(State(st): State<Shared>, u: ApiUser, Json(b): Json<RuleBody>) -> Response {
    let target = match (b.device_group, b.target_user_group) {
        (Some(g), None) => Target::DeviceGroup(g),
        (None, Some(g)) => Target::UserGroup(g),
        _ => return err(StatusCode::BAD_REQUEST, "give device_group or target_user_group"),
    };
    let role = b.role.or_else(|| st.db.reserved_role("default").ok().flatten().map(|r| r.id)).unwrap_or(0);
    match policy::put_rule(&st, &u.actor(), b.user_group, target, role) {
        Ok(id) => match st.db.rule(id) {
            Ok(Some(r)) => Json(r).into_response(),
            _ => Json(json!({ "id": id })).into_response(),
        },
        Err(m) => refused(m),
    }
}

async fn delete_rule(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::delete_rule(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

fn strategy_row_json(r: &crate::store::StrategyRow) -> Value {
    json!({ "id": r.id, "name": r.name, "enabled": r.enabled, "settings": policy::strategy_json(&r.body), "created": r.created, "updated": r.updated })
}

/// A strategy's settings from JSON. Each field is the `Strategy` field of
/// the same name; left out or `null` means "not set". On an update,
/// `permanent_password` left out keeps the stored one and `null` clears it.
fn strategy_from(v: &Value) -> actions::Res<(tether_proto::rendezvous::Strategy, bool)> {
    let mut s: tether_proto::rendezvous::Strategy = serde_json::from_value(v.clone()).map_err(|e| format!("Bad settings: {e}"))?;
    s.name = None;
    let keep_password = v.get("permanent_password").is_none();
    if s.permanent_password.as_deref() == Some("") {
        s.permanent_password = None;
    }
    Ok((s, keep_password))
}

#[derive(Deserialize)]
struct StrategyBody {
    name: Option<String>,
    settings: Option<Value>,
    enabled: Option<bool>,
}

const STRATEGIES_READ: &[Perm] = &[Perm::StrategiesView, Perm::StrategiesEdit];

async fn strategies(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = need_any(&st, &u, STRATEGIES_READ) {
        return r;
    }
    match st.db.strategies() {
        Ok(v) => Json(v.iter().map(strategy_row_json).collect::<Vec<_>>()).into_response(),
        Err(e) => internal_err(e),
    }
}

async fn strategy(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    if let Err(r) = need_any(&st, &u, STRATEGIES_READ) {
        return r;
    }
    match policy::strategy(&st, id) {
        Ok(r) => Json(strategy_row_json(&r)).into_response(),
        Err(m) => refused(m),
    }
}

async fn create_strategy(State(st): State<Shared>, u: ApiUser, Json(b): Json<StrategyBody>) -> Response {
    let r = strategy_from(b.settings.as_ref().unwrap_or(&json!({}))).and_then(|(s, _)| policy::create_strategy(&st, &u.actor(), b.name.as_deref().unwrap_or(""), &s));
    match r {
        Ok(id) => strategy(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn update_strategy(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<StrategyBody>) -> Response {
    let r = (|| {
        adminroles::need(&st, &u.user, Perm::StrategiesEdit, On::Any)?;
        let old = policy::strategy(&st, id)?;
        let (s, keep) = match &b.settings {
            Some(v) => strategy_from(v)?,
            None => (old.body.clone(), true),
        };
        if b.name.is_some() || b.settings.is_some() {
            policy::update_strategy(&st, &u.actor(), id, b.name.as_deref().unwrap_or(&old.name), &s, keep)?;
        }
        if let Some(on) = b.enabled {
            policy::set_strategy_enabled(&st, &u.actor(), id, on)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => strategy(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn duplicate_strategy(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::duplicate_strategy(&st, &u.actor(), id) {
        Ok(n) => strategy(State(st), u, Path(n)).await,
        Err(m) => refused(m),
    }
}

async fn delete_strategy(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::delete_strategy(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn default_strategy(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = need_any(&st, &u, STRATEGIES_READ) {
        return r;
    }
    st.db.default_strategy().map(|v| Json(json!({ "strategy": v })).into_response()).unwrap_or_else(internal_err)
}

#[derive(Deserialize)]
struct DefaultStrategyBody {
    strategy: Option<i64>,
}

async fn set_default_strategy(State(st): State<Shared>, u: ApiUser, Json(b): Json<DefaultStrategyBody>) -> Response {
    match policy::set_default_strategy(&st, &u.actor(), b.strategy) {
        Ok(()) => Json(json!({ "strategy": b.strategy })).into_response(),
        Err(m) => refused(m),
    }
}

fn book_json(st: &Shared, u: &User, id: i64) -> Response {
    match policy::book(st, u, id) {
        Ok((b, r)) => {
            let content = match st.db.book_content(id) {
                Ok(c) => c,
                Err(e) => return internal_err(e),
            };
            let mut v = serde_json::to_value(policy::info(&b, r)).unwrap_or_default();
            v["right"] = json!(format!("{r:?}").to_lowercase());
            v["tags"] = json!(content.tags);
            v["entries"] = json!(content.entries);
            Json(v).into_response()
        }
        Err(m) => refused(m),
    }
}

async fn books(State(st): State<Shared>, u: ApiUser) -> Response {
    match policy::books(&st, &u.user) {
        Ok(v) => Json(
            v.iter()
                .map(|(b, r)| {
                    let mut x = serde_json::to_value(policy::info(b, *r)).unwrap_or_default();
                    x["right"] = json!(format!("{r:?}").to_lowercase());
                    x["entries"] = json!(b.entries);
                    x
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct BookBody {
    name: String,
}

async fn create_book(State(st): State<Shared>, u: ApiUser, Json(b): Json<BookBody>) -> Response {
    match policy::create_book(&st, &u.actor(), &b.name) {
        Ok(id) => book_json(&st, &u.user, id),
        Err(m) => refused(m),
    }
}

async fn book(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    book_json(&st, &u.user, id)
}

async fn rename_book(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<BookBody>) -> Response {
    match policy::rename_book(&st, &u.actor(), id, &b.name) {
        Ok(()) => book_json(&st, &u.user, id),
        Err(m) => refused(m),
    }
}

async fn delete_book(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::delete_book(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn put_entry(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(e): Json<tether_proto::book::BookEntry>) -> Response {
    match policy::edit_book(&st, &u.actor(), id, &[tether_proto::book::BookOp::Upsert(e)]) {
        Ok(_) => book_json(&st, &u.user, id),
        Err(m) => refused(m),
    }
}

async fn delete_entry(State(st): State<Shared>, u: ApiUser, Path((id, peer)): Path<(i64, String)>) -> Response {
    match policy::edit_book(&st, &u.actor(), id, &[tether_proto::book::BookOp::Remove(peer)]) {
        Ok(_) => book_json(&st, &u.user, id),
        Err(m) => refused(m),
    }
}

async fn book_shares(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::book(&st, &u.user, id) {
        Ok(_) => st.db.book_shares(id).map(|v| Json(v).into_response()).unwrap_or_else(internal_err),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct ShareBody {
    /// A username...
    user: Option<String>,
    /// ...or a user group id...
    group: Option<i64>,
    /// ...or true for everyone.
    #[serde(default)]
    everyone: bool,
    #[serde(default)]
    write: bool,
    /// "read", "write" or "full" (wins over `write`).
    level: Option<String>,
}

#[derive(Deserialize)]
struct BookPassword {
    password: String,
}

async fn book_password(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<BookPassword>) -> Response {
    match policy::set_book_password(&st, &u.actor(), id, &b.password) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(m) => refused(m),
    }
}

async fn book_bin(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::book_bin(&st, &u.user, id) {
        Ok(v) => Json(v).into_response(),
        Err(m) => refused(m),
    }
}

async fn restore_entry(State(st): State<Shared>, u: ApiUser, Path((id, peer)): Path<(i64, String)>) -> Response {
    match policy::restore_entry(&st, &u.actor(), id, &peer) {
        Ok(()) => Json(json!({ "restored": peer })).into_response(),
        Err(m) => refused(m),
    }
}

async fn purge_entry(State(st): State<Shared>, u: ApiUser, Path((id, peer)): Path<(i64, String)>) -> Response {
    match policy::purge_bin(&st, &u.actor(), id, Some(&peer)) {
        Ok(n) => Json(json!({ "deleted": n })).into_response(),
        Err(m) => refused(m),
    }
}

async fn empty_bin(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match policy::purge_bin(&st, &u.actor(), id, None) {
        Ok(n) => Json(json!({ "deleted": n })).into_response(),
        Err(m) => refused(m),
    }
}

async fn share_book(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<ShareBody>) -> Response {
    let to = match (&b.user, b.group) {
        (None, None) if b.everyone => ShareTo::Everyone,
        (Some(name), None) => match st.db.user_by_name(name) {
            Ok(Some(x)) => ShareTo::User(x.id),
            Ok(None) => return err(StatusCode::NOT_FOUND, format!("No user named {name}")),
            Err(e) => return internal_err(e),
        },
        (None, Some(g)) => ShareTo::Group(g),
        _ => return err(StatusCode::BAD_REQUEST, "give user, group or everyone"),
    };
    let level = match b.level.as_deref() {
        Some("read") => BookRight::Read,
        Some("write") => BookRight::Write,
        Some("full") => BookRight::Manage,
        Some(_) => return err(StatusCode::BAD_REQUEST, "level is read, write or full"),
        None if b.write => BookRight::Write,
        None => BookRight::Read,
    };
    match policy::share_book(&st, &u.actor(), id, to, level) {
        Ok(()) => book_shares(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn unshare_book(State(st): State<Shared>, u: ApiUser, Path((id, share)): Path<(i64, i64)>) -> Response {
    match policy::unshare_book(&st, &u.actor(), id, share) {
        Ok(()) => Json(json!({ "deleted": share })).into_response(),
        Err(m) => refused(m),
    }
}

// --- round 6: relay nodes ----------------------------------------------------------

async fn relays_list(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let nodes: Vec<Value> = st.db.relays().unwrap_or_default().iter().map(|r| crate::relays::node_json(&st, r)).collect();
    Json(json!({ "builtin": crate::relays::builtin_status(&st), "relays": nodes })).into_response()
}

async fn relay_get(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    if let Err(r) = admin_only(&u) {
        return r;
    }
    match st.db.relay(id) {
        Ok(Some(r)) => Json(crate::relays::node_json(&st, &r)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "No such relay"),
        Err(e) => internal_err(e),
    }
}

/// Answer with the node and its key (shown once).
fn with_key(st: &Shared, headers: &HeaderMap, r: &crate::relays::RelayNode) -> Response {
    let mut v = crate::relays::node_json(st, r);
    let main = crate::idp::public_url(st).unwrap_or_else(|| crate::idp::web_base(st, headers));
    v["key"] = json!(r.key());
    v["env"] = json!(crate::relays::node_env(r, &main));
    Json(v).into_response()
}

async fn relay_create(State(st): State<Shared>, u: ApiUser, headers: HeaderMap, Json(b): Json<crate::relays::RelayInput>) -> Response {
    match crate::relays::add(&st, &u.actor(), &b) {
        Ok(r) => with_key(&st, &headers, &r),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct RelayPatch {
    name: Option<String>,
    url: Option<String>,
    region: Option<String>,
    /// Geo override, `lat, lon` (empty: look the address up).
    geo: Option<String>,
    enabled: Option<bool>,
    /// Bandwidth limits, Mbit/s (0: none).
    total_mbps: Option<u32>,
    session_mbps: Option<u32>,
}

async fn relay_update(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<RelayPatch>) -> Response {
    let old = match st.db.relay(id) {
        Ok(Some(r)) => r,
        Ok(None) => return err(StatusCode::NOT_FOUND, "No such relay"),
        Err(e) => return internal_err(e),
    };
    let i = crate::relays::RelayInput {
        name: b.name.unwrap_or(old.name),
        url: b.url.unwrap_or(old.url),
        region: b.region.unwrap_or(old.region),
        geo: b.geo.unwrap_or(old.geo),
        enabled: b.enabled,
        total_mbps: b.total_mbps,
        session_mbps: b.session_mbps,
    };
    match crate::relays::edit(&st, &u.actor(), id, &i) {
        Ok(()) => relay_get(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn relay_delete(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match crate::relays::remove(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn relay_key(State(st): State<Shared>, u: ApiUser, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    match crate::relays::new_key(&st, &u.actor(), id) {
        Ok(r) => with_key(&st, &headers, &r),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize)]
struct PoolBody {
    in_pool: Option<bool>,
    /// Bandwidth limits of this server's own relay, Mbit/s (0: none).
    total_mbps: Option<u32>,
    session_mbps: Option<u32>,
}

async fn relay_builtin(State(st): State<Shared>, u: ApiUser, Json(b): Json<PoolBody>) -> Response {
    let a = u.actor();
    let pool = match b.in_pool {
        Some(p) => crate::relays::set_pool(&st, &a, p),
        None => Ok(()),
    };
    let limits = || {
        let (t, s) = crate::relays::main_limits(&st);
        if b.total_mbps.is_none() && b.session_mbps.is_none() {
            return Ok(());
        }
        crate::relays::set_main_limits(&st, &a, b.total_mbps.unwrap_or(t), b.session_mbps.unwrap_or(s))
    };
    match pool.and_then(|_| limits()) {
        Ok(()) => Json(crate::relays::builtin_status(&st)).into_response(),
        Err(m) => refused(m),
    }
}

// --- custom clients -------------------------------------------------------------------

const CLIENTS_READ: &[Perm] = &[Perm::CustomClientsView, Perm::CustomClientsEdit];

async fn cc_list(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = need_any(&st, &u, CLIENTS_READ) {
        return r;
    }
    let v: Vec<Value> = st.db.custom_clients().unwrap_or_default().iter().map(|c| crate::custom::client_json(&st, c)).collect();
    Json(json!({ "key_fingerprint": crate::custom::fingerprint(&st), "custom_clients": v })).into_response()
}

fn cc_load(st: &Shared, u: &ApiUser, id: i64) -> Result<crate::custom::CustomClient, Response> {
    need_any(st, u, CLIENTS_READ)?;
    match st.db.custom_client(id) {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(err(StatusCode::NOT_FOUND, "No such custom client")),
        Err(e) => Err(internal_err(e)),
    }
}

async fn cc_get(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match cc_load(&st, &u, id) {
        Ok(c) => Json(crate::custom::client_json(&st, &c)).into_response(),
        Err(r) => r,
    }
}

async fn cc_create(State(st): State<Shared>, u: ApiUser, Json(b): Json<crate::custom::ClientInput>) -> Response {
    match crate::custom::save(&st, &u.actor(), None, &b) {
        Ok(id) => cc_get(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

/// The fields of a custom client update; a field left out keeps what is
/// stored, and `null` clears `relay`, `strategy` or `device_group`.
#[derive(Deserialize)]
struct ClientPatch {
    name: Option<String>,
    app_name: Option<String>,
    server: Option<String>,
    #[serde(default, deserialize_with = "present")]
    relay: Option<Option<i64>>,
    #[serde(default, deserialize_with = "present")]
    strategy: Option<Option<i64>>,
    #[serde(default, deserialize_with = "present")]
    device_group: Option<Option<i64>>,
    password: Option<String>,
    settings: Option<String>,
    direction: Option<String>,
    accent: Option<String>,
    logo_base64: Option<String>,
    overrides: Option<tether_proto::options::Options>,
    defaults: Option<tether_proto::options::Options>,
}

/// A field that was sent, even as `null` (`Some(None)`), as opposed to one
/// left out (`None`, from `#[serde(default)]`).
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// Only the fields sent change: the rest are filled in from what is stored
/// (`null` clears `relay`, `strategy` or `device_group`).
async fn cc_update(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(p): Json<ClientPatch>) -> Response {
    let cc = match cc_load(&st, &u, id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    // References to things deleted meanwhile aren't carried over.
    let relay = cc.relay.filter(|r| st.db.relay(*r).ok().flatten().is_some());
    let strategy = cc.strategy.filter(|s| st.db.strategy(*s).ok().flatten().is_some());
    let device_group = cc.device_group.filter(|g| st.db.device_group(*g).ok().flatten().is_some());
    // The password, logo and settings lists are kept when left out (`None`).
    let b = crate::custom::ClientInput {
        name: p.name.unwrap_or(cc.name),
        app_name: p.app_name.unwrap_or(cc.app_name),
        server: p.server.unwrap_or(cc.server),
        relay: p.relay.unwrap_or(relay),
        strategy: p.strategy.unwrap_or(strategy),
        device_group: p.device_group.unwrap_or(device_group),
        password: p.password,
        settings: Some(p.settings.unwrap_or_else(|| cc.settings.as_str().to_string())),
        direction: Some(p.direction.unwrap_or_else(|| cc.direction.as_str().to_string())),
        accent: p.accent.unwrap_or(cc.accent),
        logo_base64: p.logo_base64,
        logo: None,
        overrides: p.overrides,
        defaults: p.defaults,
    };
    match crate::custom::save(&st, &u.actor(), Some(id), &b) {
        Ok(id) => cc_get(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn cc_delete(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match crate::custom::remove(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(m) => refused(m),
    }
}

/// The signed provisioning file alone (`tether.cfg`).
async fn cc_provision(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    let c = match cc_load(&st, &u, id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    u.actor().audit(&st, "custom_client_download", "", format!("{} settings file", c.name));
    ([(axum::http::header::CONTENT_TYPE, "application/json")], crate::custom::signed_file(&st, &c)).into_response()
}

async fn cc_download(State(st): State<Shared>, u: ApiUser, Path((id, os)): Path<(i64, String)>) -> Response {
    let Some(t) = crate::custom::Target::parse(&os) else { return err(StatusCode::NOT_FOUND, "os is windows, macos-aarch64, macos-x86_64 or linux") };
    if !st.throttle.allow(&format!("cc-download-api:{}", u.actor().user.id), 60, 600, crate::now()) {
        return err(StatusCode::TOO_MANY_REQUESTS, "Too many downloads; wait a few minutes");
    }
    match crate::custom::download(&st, &u.actor(), id, t) {
        Ok((name, bytes)) => crate::web::attachment(&name, bytes),
        Err(m) => refused(m),
    }
}

// --- round 8: admin roles (full admins only) ------------------------------------------

/// A permission given by name (`users.view`) or by RustDesk's number (257).
fn perm_of(v: &Value) -> actions::Res<Perm> {
    let p = match v {
        Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()).and_then(Perm::from_id),
        Value::String(s) => Perm::from_name(s),
        _ => None,
    };
    p.ok_or_else(|| format!("Unknown permission {v}"))
}

#[derive(Deserialize, Default)]
struct AdminRoleBody {
    name: Option<String>,
    /// `global`, `individual` or `group`; fixed once made.
    #[serde(rename = "type")]
    kind: Option<String>,
    note: Option<String>,
    permissions: Option<Vec<Value>>,
    user_groups: Option<Vec<i64>>,
    device_groups: Option<Vec<i64>>,
    unassigned: Option<bool>,
}

fn admin_role_json(r: &adminroles::AdminRole) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or_default();
    v["type"] = json!(r.kind);
    v["permission_names"] = json!(r.perm_names());
    v
}

fn admin_role_input(b: &AdminRoleBody, old: Option<&adminroles::AdminRole>) -> actions::Res<adminroles::RoleInput> {
    let kind = match &b.kind {
        Some(k) => Some(adminroles::Kind::parse(k).ok_or("type is global, individual or group")?),
        None => None,
    };
    let permissions = match &b.permissions {
        Some(list) => list.iter().map(perm_of).collect::<actions::Res<Vec<_>>>()?,
        None => old.map(|o| o.permissions.iter().filter_map(|i| Perm::from_id(*i)).collect()).unwrap_or_default(),
    };
    Ok(adminroles::RoleInput {
        name: b.name.clone().or_else(|| old.map(|o| o.name.clone())).unwrap_or_default(),
        kind,
        note: b.note.clone().or_else(|| old.map(|o| o.note.clone())).unwrap_or_default(),
        permissions,
        unassigned: b.unassigned.or(old.map(|o| o.unassigned)).unwrap_or(false),
        user_groups: b.user_groups.clone().or_else(|| old.map(|o| o.user_groups.clone())).unwrap_or_default(),
        device_groups: b.device_groups.clone().or_else(|| old.map(|o| o.device_groups.clone())).unwrap_or_default(),
    })
}

async fn admin_roles(State(st): State<Shared>, u: ApiUser) -> Response {
    if let Err(r) = admin_only(&u) {
        return r;
    }
    match st.db.admin_roles() {
        Ok(v) => Json(v.iter().map(admin_role_json).collect::<Vec<_>>()).into_response(),
        Err(e) => internal_err(e),
    }
}

async fn admin_role(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    if let Err(r) = admin_only(&u) {
        return r;
    }
    match adminroles::role(&st, id) {
        Ok(r) => Json(admin_role_json(&r)).into_response(),
        Err(m) => refused(m),
    }
}

async fn create_admin_role(State(st): State<Shared>, u: ApiUser, Json(b): Json<AdminRoleBody>) -> Response {
    let r = admin_role_input(&b, None).and_then(|i| adminroles::create(&st, &u.actor(), &i));
    match r {
        Ok(id) => admin_role(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn update_admin_role(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<AdminRoleBody>) -> Response {
    let r = (|| {
        u.actor().admin()?;
        let old = adminroles::role(&st, id)?;
        let i = admin_role_input(&b, Some(&old))?;
        adminroles::update(&st, &u.actor(), id, &i)
    })();
    match r {
        Ok(()) => admin_role(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

async fn delete_admin_role(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>) -> Response {
    match adminroles::delete(&st, &u.actor(), id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

#[derive(Deserialize, Default)]
struct RoleMembers {
    /// User ids or names.
    #[serde(default)]
    add: Vec<Value>,
    #[serde(default)]
    remove: Vec<Value>,
}

async fn admin_role_members(State(st): State<Shared>, u: ApiUser, Path(id): Path<i64>, Json(b): Json<RoleMembers>) -> Response {
    let user_of = |v: &Value| -> actions::Res<i64> {
        let found = match v {
            Value::Number(n) => n.as_i64(),
            Value::String(name) => st.db.user_by_name(name).ok().flatten().map(|x| x.id),
            _ => None,
        };
        found.ok_or_else(|| format!("No such user: {v}"))
    };
    let r = (|| {
        for v in &b.add {
            adminroles::set_member(&st, &u.actor(), id, user_of(v)?, true)?;
        }
        for v in &b.remove {
            adminroles::set_member(&st, &u.actor(), id, user_of(v)?, false)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => admin_role(State(st), u, Path(id)).await,
        Err(m) => refused(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Role;

    async fn serve(st: &Shared) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes().with_state(st.clone());
        tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
        format!("http://{addr}")
    }

    fn api_token(st: &Shared, user: i64) -> String {
        let (t, h) = auth::new_token(auth::API_PREFIX);
        st.db.create_token(user, TokenKind::Api, "test", &h, "", None, None).unwrap();
        t
    }

    /// Updating a custom client changes only the fields sent.
    #[tokio::test]
    async fn custom_client_update_is_partial() {
        let st = crate::test_state();
        let boss = st.db.create_user("boss", "h", Role::Admin, false).unwrap();
        let s = st.db.create_strategy("Kiosk", &Default::default()).unwrap();
        let (base, t) = (serve(&st).await, api_token(&st, boss));
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let body = json!({ "name": "Staff", "app_name": "Acme", "server": "wss://a.example.com", "settings": "locked", "direction": "incoming", "accent": "#0b57d0", "strategy": s, "defaults": { "theme": "dark" } });
        let r: Value = http.post(format!("{base}/api/custom-clients")).bearer_auth(&t).json(&body).send().await.unwrap().json().await.unwrap();
        let id = r["id"].as_i64().unwrap();
        let r = http.post(format!("{base}/api/custom-clients/{id}")).bearer_auth(&t).json(&json!({ "app_name": "Acme 2" })).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let r: Value = r.json().await.unwrap();
        assert_eq!(r["app_name"], "Acme 2");
        assert_eq!((r["name"].as_str(), r["server"].as_str()), (Some("Staff"), Some("wss://a.example.com")));
        assert_eq!((r["settings"].as_str(), r["direction"].as_str(), r["accent"].as_str()), (Some("locked"), Some("incoming"), Some("#0b57d0")));
        assert_eq!(r["strategy"], json!(s));
        assert_eq!(r["defaults"]["theme"], "dark");
        // null takes a reference off.
        let r: Value = http.post(format!("{base}/api/custom-clients/{id}")).bearer_auth(&t).json(&json!({ "strategy": null })).send().await.unwrap().json().await.unwrap();
        assert_eq!(r["strategy"], Value::Null);
        assert_eq!(r["settings"], "locked");
        // A bad value is still refused, and nothing changes.
        let r = http.post(format!("{base}/api/custom-clients/{id}")).bearer_auth(&t).json(&json!({ "accent": "red" })).send().await.unwrap();
        assert_eq!(r.status(), 400);
    }

    /// A device update that asks for something the caller may not do
    /// changes nothing.
    #[tokio::test]
    async fn device_update_is_all_or_nothing() {
        let st = crate::test_state();
        let mk = |name: &str, role: Role| st.db.create_user(name, "h", role, false).unwrap();
        let (boss, ana) = (mk("boss", Role::Admin), mk("ana", Role::User));
        let boss_u = st.db.user(boss).unwrap().unwrap();
        let a = Actor { user: &boss_u, ip: "127.0.0.1", via: "test" };
        let r = adminroles::create(&st, &a, &adminroles::RoleInput { name: "Desk".into(), kind: Some(adminroles::Kind::Global), permissions: vec![Perm::DevicesView, Perm::DevicesEditInfo], ..Default::default() }).unwrap();
        adminroles::set_member(&st, &a, r, ana, true).unwrap();
        let crate::db::RegisterOutcome::Ok(d) = st.db.register("u1", &auth::random_secret(), &[0; 32], "pc", "linux", "x", "0.1", "1.2.3.4").unwrap() else { panic!() };
        let (base, t) = (serve(&st).await, api_token(&st, ana));
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("{base}/api/devices/{}", d.id);
        let r = http.post(&url).bearer_auth(&t).json(&json!({ "alias": "Front desk", "owner": "boss" })).send().await.unwrap();
        assert_eq!(r.status(), 403);
        let dev = st.db.device(&d.id).unwrap().unwrap();
        assert_eq!((dev.alias.as_str(), dev.owner), ("", None), "nothing was saved");
        let r = http.post(&url).bearer_auth(&t).json(&json!({ "alias": "Front desk", "group": 999 })).send().await.unwrap();
        assert_ne!(r.status(), 200);
        assert_eq!(st.db.device(&d.id).unwrap().unwrap().alias, "");
        let r = http.post(&url).bearer_auth(&t).json(&json!({ "alias": "Front desk" })).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(st.db.device(&d.id).unwrap().unwrap().alias, "Front desk");
    }

    /// A real HTTP round trip: an admin makes a group role over the API, and
    /// a user holding it sees exactly the users it covers.
    #[tokio::test]
    async fn admin_roles_over_http() {
        let st = crate::test_state();
        let mk = |name: &str, role: Role| st.db.create_user(name, &auth::hash_password(&auth::random_password()), role, false).unwrap();
        let (boss, ana, bob, _cy) = (mk("boss", Role::Admin), mk("ana", Role::User), mk("bob", Role::User), mk("cy", Role::User));
        let token = |user: i64, scopes: Option<&str>| {
            let (t, h) = auth::new_token(auth::API_PREFIX);
            let id = st.db.create_token(user, TokenKind::Api, "test", &h, "", None, None).unwrap();
            if scopes.is_some() {
                st.db.set_token_scopes(id, scopes).unwrap();
            }
            t
        };
        let (boss_t, ana_t) = (token(boss, None), token(ana, None));
        let (boss_users_only, boss_roles_read) = (token(boss, Some("users:r")), token(boss, Some("admin_roles:r")));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes().with_state(st.clone());
        tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = |p: &str| format!("http://{addr}{p}");
        let get = |p: &str, t: &str| http.get(url(p)).bearer_auth(t).send();
        let post = |p: &str, t: &str, b: Value| http.post(url(p)).bearer_auth(t).json(&b).send();

        // A user without roles can't list users, as before.
        assert_eq!(get("/api/users", &ana_t).await.unwrap().status(), 403);

        let a = Actor { user: &st.db.user(boss).unwrap().unwrap(), ip: "127.0.0.1", via: "test" };
        let sales = policy::create_group(&st, &a, false, "Sales", "").unwrap();
        policy::move_users(&st, &a, &[bob], sales).unwrap();

        // The type decides which permissions are allowed.
        let bad = post("/api/admin-roles", &boss_t, json!({ "name": "x", "type": "group", "permissions": ["users.change_group"] })).await.unwrap();
        assert_eq!(bad.status(), 400);
        let r = post("/api/admin-roles", &boss_t, json!({ "name": "Sales desk", "type": "group", "permissions": ["users.view", 264], "user_groups": [sales] })).await.unwrap();
        assert_eq!(r.status(), 200);
        let role: Value = r.json().await.unwrap();
        assert_eq!(role["type"], "group");
        assert_eq!(role["permissions"], json!([257, 264]));
        let id = role["id"].as_i64().unwrap();
        let r: Value = post(&format!("/api/admin-roles/{id}/members"), &boss_t, json!({ "add": ["ana"] })).await.unwrap().json().await.unwrap();
        assert_eq!(r["members"], json!([ana]));

        // Ana now sees the users in Sales, and nothing about roles themselves.
        let users: Value = get("/api/users", &ana_t).await.unwrap().json().await.unwrap();
        let names: Vec<&str> = users.as_array().unwrap().iter().filter_map(|u| u["name"].as_str()).collect();
        assert_eq!(names, ["bob"]);
        assert_eq!(get("/api/admin-roles", &ana_t).await.unwrap().status(), 403);
        assert_eq!(post(&format!("/api/users/{bob}"), &ana_t, json!({})).await.unwrap().status(), 200);
        assert_eq!(post(&format!("/api/users/{boss}"), &ana_t, json!({})).await.unwrap().status(), 404, "outside her role");

        // Token scopes: the admin roles area, read or read and write.
        assert_eq!(get("/api/admin-roles", &boss_users_only).await.unwrap().status(), 403);
        assert_eq!(get("/api/admin-roles", &boss_roles_read).await.unwrap().status(), 200);
        assert_eq!(post(&format!("/api/admin-roles/{id}"), &boss_roles_read, json!({ "note": "x" })).await.unwrap().status(), 403);

        // The type can't change; deleting takes the role away.
        assert_eq!(post(&format!("/api/admin-roles/{id}"), &boss_t, json!({ "type": "global" })).await.unwrap().status(), 400);
        assert_eq!(http.delete(url(&format!("/api/admin-roles/{id}"))).bearer_auth(&boss_t).send().await.unwrap().status(), 200);
        assert_eq!(get("/api/users", &ana_t).await.unwrap().status(), 403);

        let audit: Value = get("/api/audit?category=console", &boss_t).await.unwrap().json().await.unwrap();
        let acts: Vec<&str> = audit.as_array().unwrap().iter().filter_map(|r| r["action"].as_str()).collect();
        for want in ["admin_role_create", "admin_role_member_add", "admin_role_delete"] {
            assert!(acts.contains(&want), "{want} is in the audit log");
        }
    }
}
