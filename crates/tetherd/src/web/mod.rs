//! The web console at `/`: log in (with two-step verification), devices,
//! users, groups, access rules and control roles, admin roles, strategies, address books,
//! live sessions, the audit log and your own account.
//!
//! Server-rendered HTML, a session cookie (HttpOnly, SameSite=Strict, Secure
//! over HTTPS) backed by a server-side session table, and a CSRF token in
//! every form. The only script is the console's small Rust module (built to
//! WebAssembly, served from `/web/assets/`), which asks before destructive
//! actions and copies values; everything works without it. The stylesheet is
//! Rust too (`style.rs`).

mod adminroles;
mod control;
mod custom;
mod identity;
mod pages;
mod relays;
mod settings;
mod sso;
mod style;
mod webclient;
pub mod view;
pub use custom::attachment;

use crate::{
    auth,
    db::{User, WebSession},
    Shared,
};
use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use std::{collections::HashMap, net::SocketAddr};

/// Console sessions end after this long without a request...
pub const IDLE_SECS: i64 = 12 * 3600;
/// ...and after this long in any case.
pub const MAX_AGE_SECS: i64 = 7 * 86_400;
/// Time to type the two-step code after the password.
const SECOND_STEP_SECS: i64 = 5 * 60;

const COOKIE: &str = "tether_session";
const LOGIN_CSRF_COOKIE: &str = "tether_login";

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/", get(|| async { Redirect::to("/devices") }))
        .route("/static/console.css", get(|| async { asset("text/css; charset=utf-8", style::css()) }))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/login", get(pages::login_form).post(pages::login_submit))
        .route("/login/2fa", get(pages::second_step_form).post(pages::second_step_submit))
        .route("/login/2fa/resend", post(pages::second_step_resend))
        .route("/login/forgot", get(sso::forgot_form).post(sso::forgot_submit))
        .route("/login/reset/{token}", get(sso::reset_form).post(sso::reset_submit))
        .route("/api/auth/providers", get(sso::providers_json))
        .route("/auth/{kind}/{slug}/start", get(sso::start))
        .route("/auth/{kind}/{slug}/callback", get(sso::callback))
        .route("/auth/device/{secret}", get(sso::device_page).post(sso::device_go))
        .route("/account/identities/link/{slug}", post(sso::link_start))
        .route("/account/identities/{id}/unlink", post(sso::unlink))
        .route("/settings", get(settings::general).post(settings::general_save))
        .route("/settings/retention", post(settings::retention_save))
        .route("/settings/twofa", post(settings::twofa_save))
        .route("/settings/alarms", post(settings::alarms_save))
        .route("/settings/books", post(settings::books_save))
        .route("/settings/sso", get(settings::sso))
        .route("/settings/sso/{id}", get(settings::sso_edit).post(settings::sso_save))
        .route("/settings/sso/{id}/delete", post(settings::sso_delete))
        .route("/settings/ldap", get(settings::ldap).post(settings::ldap_save))
        .route("/settings/ldap/test", post(settings::ldap_test))
        .route("/settings/email", get(settings::email).post(settings::email_save))
        .route("/settings/email/test", post(settings::email_test))
        .route("/settings/relays", get(relays::list).post(relays::create))
        .route("/settings/relays/builtin", post(relays::builtin))
        .route("/settings/relays/geo", post(relays::reload_geo))
        .route("/settings/relays/{id}", get(relays::edit).post(relays::save))
        .route("/settings/relays/{id}/{action}", post(relays::action))
        .route("/settings/clients", get(custom::list).post(custom::create))
        .route("/settings/clients/{id}", get(custom::edit).post(custom::save))
        .route("/settings/clients/{id}/delete", post(custom::delete))
        .route("/settings/clients/{id}/download/{os}", get(custom::download))
        .route("/settings/web", get(webclient::settings).post(webclient::settings_save))
        .route("/web", get(webclient::redirect))
        .route("/web/", get(webclient::index))
        .route("/web/assets/{file}", get(webclient::asset))
        .route("/logout", post(pages::logout))
        .route("/devices", get(pages::devices))
        .route("/devices/bulk", post(control::devices_bulk))
        .route("/devices/{id}", get(pages::device))
        .route("/devices/{id}/{action}", post(pages::device_action))
        .route("/users", get(pages::users).post(pages::user_create))
        .route("/users/bulk", post(control::users_bulk))
        .route("/users/invite", post(pages::user_invite))
        .route("/users/{id}", get(pages::user))
        .route("/users/{id}/{action}", post(pages::user_action))
        .route("/groups", get(control::groups).post(control::group_create))
        .route("/groups/{kind}/{id}", get(control::group))
        .route("/groups/{kind}/{id}/{action}", post(control::group_action))
        .route("/access", get(control::access))
        .route("/access/rules", post(control::rule_create))
        .route("/access/rules/{id}/delete", post(control::rule_delete))
        .route("/access/roles", post(control::role_create))
        .route("/access/roles/{id}/{action}", post(control::role_action))
        .route("/strategies", get(control::strategies).post(control::strategy_create))
        .route("/strategies/default", post(control::strategy_default))
        .route("/strategies/{id}", get(control::strategy))
        .route("/strategies/{id}/{action}", post(control::strategy_action))
        .route("/admin-roles", get(adminroles::list).post(adminroles::create))
        .route("/admin-roles/{id}", get(adminroles::edit))
        .route("/admin-roles/{id}/{action}", post(adminroles::action))
        .route("/books", get(control::books).post(control::book_create))
        .route("/books/{id}", get(control::book))
        .route("/books/{id}/{action}", post(control::book_action))
        .route("/sessions", get(pages::sessions))
        .route("/sessions/{session}/kill", post(pages::session_kill))
        .route("/audit", get(pages::audit))
        .route("/audit.csv", get(pages::audit_csv))
        .route("/audit/{id}/note", post(pages::audit_note))
        .route("/account", get(pages::account))
        .route("/account/password", get(pages::password_form).post(pages::password_submit))
        .route("/account/{action}", post(pages::account_action))
        .route("/account/tokens/{id}/revoke", post(pages::token_revoke))
}

fn asset(ctype: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ctype), (header::CACHE_CONTROL, "public, max-age=300")], body).into_response()
}

/// Read a cookie from the request.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

/// A `Set-Cookie` value: HttpOnly, SameSite=Strict, Secure over HTTPS.
/// `max_age` 0 deletes the cookie.
pub fn set_cookie(name: &str, value: &str, max_age: Option<i64>, https: bool, path: &str) -> HeaderValue {
    let mut s = format!("{name}={value}; Path={path}; HttpOnly; SameSite=Strict");
    if let Some(a) = max_age {
        s.push_str(&format!("; Max-Age={a}"));
    }
    if https {
        s.push_str("; Secure");
    }
    HeaderValue::from_str(&s).expect("cookie value")
}

pub fn ip_of(parts_headers: &HeaderMap, ext: &axum::http::Extensions) -> String {
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0).unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0)));
    crate::client_ip(parts_headers, peer)
}

/// A logged-in console user. Pages that take this redirect to the login page
/// when there's no valid session, and to the password page while the user
/// must still change their password.
pub struct Console {
    pub user: User,
    /// Hash of the session cookie (the key in the session table).
    pub sess: String,
    pub csrf: String,
    pub flash: Option<String>,
    pub ip: String,
    pub https: bool,
}

impl Console {
    pub fn actor(&self) -> crate::actions::Actor<'_> {
        crate::actions::Actor { user: &self.user, ip: &self.ip, via: "console" }
    }
}

/// The session behind the request's cookie, at any stage.
pub fn session_of(st: &Shared, headers: &HeaderMap, ttl: i64) -> Option<(String, WebSession)> {
    let raw = cookie(headers, COOKIE)?;
    let hash = auth::hash_token(raw);
    let s = st.db.web_session(&hash, ttl, MAX_AGE_SECS).ok()??;
    Some((hash, s))
}

impl FromRequestParts<Shared> for Console {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, st: &Shared) -> Result<Self, Response> {
        let to_login = || Redirect::to("/login").into_response();
        let Some((sess, s)) = session_of(st, &parts.headers, IDLE_SECS) else { return Err(to_login()) };
        if s.stage != "full" {
            return Err(to_login());
        }
        let Some(user) = st.db.user(s.user_id).ok().flatten().filter(|u| !u.disabled) else {
            let _ = st.db.delete_web_session(&sess);
            return Err(to_login());
        };
        let path = parts.uri.path();
        if user.must_change && path != "/account/password" && path != "/logout" {
            return Err(Redirect::to("/account/password").into_response());
        }
        // Two-step verification required by an admin: only its setup.
        if !user.must_change && user.needs_2fa_setup() && !matches!(path, "/account" | "/account/2fa-start" | "/account/2fa-confirm" | "/account/2fa-cancel" | "/logout") {
            return Err(Redirect::to("/account").into_response());
        }
        Ok(Console {
            user,
            sess,
            csrf: s.csrf,
            flash: s.flash,
            ip: ip_of(&parts.headers, &parts.extensions),
            https: crate::is_https(&parts.headers),
        })
    }
}

pub type Form = axum::Form<HashMap<String, String>>;

/// A form field, untrimmed; empty when missing. Callers check what they
/// need (a missing password is refused by the length checks in auth).
pub fn field<'a>(f: &'a HashMap<String, String>, k: &str) -> &'a str {
    f.get(k).map(String::as_str).unwrap_or_default()
}

/// Refuse a POST whose CSRF token doesn't match the session's.
pub fn check_csrf(c: &Console, f: &HashMap<String, String>) -> Result<(), Response> {
    if auth::csrf_ok(&c.csrf, f.get("csrf").map(String::as_str)) {
        Ok(())
    } else {
        Err(forbidden())
    }
}

pub fn forbidden() -> Response {
    let body = view::bare(
        "Refused",
        maud::html! {
            div.login {
                h1 { "That didn't work" }
                p.muted { "The form was out of date or didn't come from this console (CSRF check). Go back, reload the page and try again." }
                a.btn href="/" { "Back to the console" }
            }
        },
    );
    (StatusCode::FORBIDDEN, maud::Markup::into_string(body)).into_response()
}

/// Save a one-time message for the next page and go there.
pub fn flash_to(st: &Shared, c: &Console, ok: bool, text: &str, to: &str) -> Response {
    let _ = st.db.set_flash(&c.sess, Some(&format!("{}:{text}", if ok { "ok" } else { "err" })));
    Redirect::to(to).into_response()
}

/// Start a console session for `user` and set its cookie.
/// `after` says what a finished second step leads to (`device:<hash>`: an
/// app's browser sign-in, not a console session).
pub fn start_session(st: &Shared, user_id: i64, stage: &str, ttl: i64, ip: &str, https: bool, after: Option<&str>) -> anyhow::Result<HeaderValue> {
    let raw = auth::random_secret();
    let csrf = auth::random_secret();
    st.db.create_web_session(&auth::hash_token(&raw), user_id, &csrf, stage, ttl, ip, after)?;
    Ok(set_cookie(COOKIE, &raw, None, https, "/"))
}

pub fn clear_session_cookie(https: bool) -> HeaderValue {
    set_cookie(COOKIE, "", Some(0), https, "/")
}

pub fn login_csrf_cookie(value: &str, https: bool) -> HeaderValue {
    set_cookie(LOGIN_CSRF_COOKIE, value, Some(3600), https, "/login")
}

pub fn login_csrf(headers: &HeaderMap) -> Option<&str> {
    cookie(headers, LOGIN_CSRF_COOKIE)
}

/// The second-step session (password done, code still to type).
pub fn second_step(st: &Shared, headers: &HeaderMap) -> Option<(String, WebSession, User)> {
    let (hash, s) = session_of(st, headers, SECOND_STEP_SECS)?;
    if s.stage != "2fa" && s.stage != "email" {
        return None;
    }
    let user = st.db.user(s.user_id).ok().flatten().filter(|u| !u.disabled)?;
    Some((hash, s, user))
}

pub const SECOND_STEP_TTL: i64 = SECOND_STEP_SECS;
