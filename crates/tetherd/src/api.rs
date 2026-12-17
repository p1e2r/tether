//! The REST API under `/api/`, for scripts and other tools.
//!
//! Every call except `POST /api/login` needs `Authorization: Bearer tth_...`,
//! an API token made under My account in the console. A token can do what its
//! user can: admins see everything, other users their own devices and records.

use crate::{
    actions::{self, Actor},
    auth,
    db::{AuditFilter, Role, Scope, TokenKind, User},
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
            Ok(Some((_, user))) => Ok(ApiUser { user, ip }),
            Ok(None) => Err(err(StatusCode::UNAUTHORIZED, "invalid, expired or revoked token")),
            Err(e) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        }
    }
}

fn refused(msg: String) -> Response {
    let code = if msg.starts_with("No such") || msg.contains("has ended") {
        StatusCode::NOT_FOUND
    } else if msg.starts_with("Only admins") {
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
        login::Outcome::NeedCode(_) => {
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "two-step verification code needed", "need_code": true }))).into_response()
        }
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
    match st.db.devices(&Scope::of(&u.user)) {
        Ok(list) => {
            let acc = st.hub.online_accounts();
            Json(Value::Array(list.iter().map(|d| device_json(d, &acc)).collect())).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn device(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>) -> Response {
    match actions::device(&st, &u.actor(), &id) {
        Ok(d) => Json(device_json(&d, &st.hub.online_accounts())).into_response(),
        Err(m) => refused(m),
    }
}

/// Device actions. Every field is optional; the ones given are applied in
/// this order: alias/note, owner, disabled, new_id.
#[derive(Deserialize)]
struct DeviceUpdate {
    alias: Option<String>,
    note: Option<String>,
    /// A username; `""` removes the owner (admins only).
    owner: Option<String>,
    disabled: Option<bool>,
    new_id: Option<String>,
}

async fn update_device(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>, Json(b): Json<DeviceUpdate>) -> Response {
    let a = u.actor();
    let mut id = id;
    let r: actions::Res = (|| {
        let d = actions::device(&st, &a, &id)?;
        if b.alias.is_some() || b.note.is_some() {
            actions::device_info(&st, &a, &id, b.alias.as_deref().unwrap_or(&d.alias), b.note.as_deref().unwrap_or(&d.note))?;
        }
        if let Some(o) = &b.owner {
            actions::device_owner(&st, &a, &id, Some(o.as_str()).filter(|o| !o.is_empty()))?;
        }
        if let Some(dis) = b.disabled {
            actions::device_disabled(&st, &a, &id, dis)?;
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

async fn delete_device(State(st): State<Shared>, u: ApiUser, Path(id): Path<String>) -> Response {
    match actions::device_delete(&st, &u.actor(), &id) {
        Ok(()) => Json(json!({ "deleted": id })).into_response(),
        Err(m) => refused(m),
    }
}

async fn users(State(st): State<Shared>, u: ApiUser) -> Response {
    if u.user.role != Role::Admin {
        return err(StatusCode::FORBIDDEN, "Only admins can list users");
    }
    match st.db.users() {
        Ok(list) => Json(
            list.iter()
                .map(|x| {
                    let mut v = serde_json::to_value(x).unwrap_or_default();
                    v["two_step"] = json!(x.has_2fa());
                    v
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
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
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn audit(State(st): State<Shared>, u: ApiUser, Query(q): Query<AuditQuery>) -> Response {
    let f = AuditFilter {
        category: q.category.filter(|c| !c.is_empty()),
        q: q.q,
        device: q.device,
        since: q.since,
        until: q.until,
        limit: q.limit.unwrap_or(100).min(1000),
        offset: q.offset.unwrap_or(0),
    };
    match st.db.audit_rows(&Scope::of(&u.user), &f) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
