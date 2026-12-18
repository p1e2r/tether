//! Single sign-on in the console: the provider buttons' start and callback,
//! the page an app's browser sign-in opens, linking and unlinking
//! identities under My account, and password reset by email.
//!
//! The session cookie is SameSite=Strict, so it isn't sent on the
//! provider's redirect back (a cross-site navigation). The callback
//! therefore answers with a small page that moves on by itself; the next
//! request is same-site and carries the new cookie. The sign-in's own
//! cookie (`tether_sso`, tying it to the browser that started it) is
//! SameSite=Lax, path `/auth`, for ten minutes.

use super::{
    check_csrf, field, flash_to,
    pages::{landing, login_extras, login_page},
    view::{self, icon, pretty_id, Flash},
    Console, Form,
};
use crate::{
    auth,
    db::NewAudit,
    idp::{self, flow, store::DeviceLogin},
    login, Shared,
};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use maud::{html, Markup};
use serde_json::json;
use std::{collections::HashMap, net::SocketAddr};

/// How long a password reset link works.
pub const RESET_SECS: i64 = 30 * 60;

const DEVICE_CSRF: &str = "tether_device";

/// Can people reset a forgotten password by email here?
pub fn forgot_available(st: &Shared) -> bool {
    idp::smtp_config(st).usable() && idp::public_url(st).is_some()
}

/// Fixed messages the login page shows for `?m=`.
pub fn login_message(key: &str) -> Option<&'static str> {
    match key {
        "expired" => Some("That sign-in took too long. Try again."),
        _ => None,
    }
}

fn browser_cookie(value: &str, max_age: i64, https: bool) -> HeaderValue {
    let mut s = format!("{}={value}; Path=/auth; HttpOnly; SameSite=Lax; Max-Age={max_age}", flow::BROWSER_COOKIE);
    if https {
        s.push_str("; Secure");
    }
    HeaderValue::from_str(&s).expect("cookie")
}

fn html_status(status: StatusCode, m: Markup) -> Response {
    let mut r = Html(m.into_string()).into_response();
    *r.status_mut() = status;
    r
}

/// The login page with an error, and a fresh login form token.
fn login_error(st: &Shared, headers: &HeaderMap, msg: &str) -> Response {
    let csrf = auth::random_secret();
    let mut r = html_status(StatusCode::UNAUTHORIZED, login_page(&login_extras(st), &csrf, "", Some(msg)));
    r.headers_mut().append(header::SET_COOKIE, super::login_csrf_cookie(&csrf, crate::is_https(headers)));
    r
}

/// A plain message page (no rail).
fn message(title: &str, ic: &str, ok: Option<bool>, text: &str, link: Option<(&str, &str)>) -> Markup {
    view::bare(
        title,
        html! {
            div.login {
                div.logo { (icon(ic)) }
                h1 { (title) }
                @match ok {
                    Some(ok) => { (view::banner(&Flash { ok, text: text.into() })) }
                    None => { p.muted { (text) } }
                }
                @if let Some((href, label)) = link { a.btn.wide href=(href) { (label) } }
            }
        },
    )
}

/// Send the browser to `url` with a page (after a POST, so the form's CSP
/// `form-action 'self'` doesn't block the redirect to the provider).
fn go_to_provider(url: &str, name: &str, cookie: HeaderValue) -> Response {
    let m = view::moving_on(
        "Signing in",
        url,
        html! {
            div.login {
                div.logo { (icon("login")) }
                h1 { "Going to " (name) }
                p.muted { "If nothing happens, " a href=(url) { "continue to " (name) } "." }
            }
        },
    );
    let mut r = Html(m.into_string()).into_response();
    r.headers_mut().append(header::SET_COOKIE, cookie);
    r
}

/// `GET /api/auth/providers`: the sign-in buttons (no secrets).
pub async fn providers_json(State(st): State<Shared>) -> Response {
    let list: Vec<_> = st
        .db
        .providers()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| json!({ "id": p.slug, "kind": p.kind, "name": p.name, "label": p.button(), "start": p.start_path() }))
        .collect();
    Json(json!({ "providers": list, "password_reset": forgot_available(&st) })).into_response()
}

/// `GET /auth/<kind>/<slug>/start`: a sign-in button.
pub async fn start(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((kind, slug)): Path<(String, String)>) -> Response {
    if let Some((_, s)) = super::session_of(&st, &headers, super::IDLE_SECS) {
        if s.stage == "full" {
            return Redirect::to("/").into_response();
        }
    }
    let Some(p) = st.db.provider_by_slug(&slug).ok().flatten().filter(|p| p.kind.as_str() == kind && p.enabled) else {
        return login_error(&st, &headers, "That sign-in option isn't available.");
    };
    let ip = crate::client_ip(&headers, peer);
    let base = idp::web_base(&st, &headers);
    match flow::start(&st, &p, &base, flow::Purpose::Login, &ip).await {
        Ok(s) => {
            let mut r = Redirect::to(&s.url).into_response();
            r.headers_mut().append(header::SET_COOKIE, browser_cookie(&s.browser, flow::STATE_SECS, crate::is_https(&headers)));
            r
        }
        Err(e) => {
            tracing::warn!("starting sign-in with {}: {e}", p.name);
            login_error(&st, &headers, &format!("Signing in with {} didn't start: {e}", p.name))
        }
    }
}

fn sso_failed(st: &Shared, ip: &str, provider: &str, who: &str, why: &str, place: &str) {
    st.audit(NewAudit {
        category: "console",
        action: "sso_failed".into(),
        user: who.into(),
        ip: ip.into(),
        detail: format!("{provider} ({place}): {why}"),
        ..Default::default()
    });
}

/// `GET /auth/<kind>/<slug>/callback`: the provider sends the browser back.
pub async fn callback(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((kind, slug)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip = crate::client_ip(&headers, peer);
    let https = crate::is_https(&headers);
    let browser = super::cookie(&headers, flow::BROWSER_COOKIE).map(str::to_string);
    let mut r = match flow::callback(&st, &kind, &slug, &q, browser.as_deref()).await {
        Err(f) => {
            let pname = f.provider.as_ref().map(|p| p.name.clone()).unwrap_or_else(|| slug.clone());
            let place = match f.state.as_ref().map(|s| s.purpose.as_str()) {
                Some("device") => "app",
                Some("link") => "link",
                _ => "console",
            };
            sso_failed(&st, &ip, &pname, "", &f.message, place);
            match f.state {
                Some(s) if s.purpose == "device" => {
                    if let Some(h) = &s.device {
                        let _ = st.db.finish_device_login(h, Err(&f.message));
                    }
                    html_status(StatusCode::BAD_REQUEST, message("Sign-in didn't work", "warning", Some(false), &f.message, None))
                }
                Some(s) if s.purpose == "link" => {
                    html_status(StatusCode::BAD_REQUEST, message("Linking didn't work", "warning", Some(false), &f.message, Some(("/account", "Back to My account"))))
                }
                _ => login_error(&st, &headers, &f.message),
            }
        }
        Ok(a) => finish(&st, &headers, &ip, https, a),
    };
    // The sign-in's cookie has done its job.
    r.headers_mut().append(header::SET_COOKIE, browser_cookie("", 0, https));
    r
}

fn finish(st: &Shared, headers: &HeaderMap, ip: &str, https: bool, a: flow::Answer) -> Response {
    let p = &a.provider;
    let who = if a.ext.email.is_empty() { a.ext.username.clone() } else { a.ext.email.clone() };
    match a.state.purpose.as_str() {
        "link" => {
            let user = a.state.user_id.and_then(|u| st.db.user(u).ok().flatten()).filter(|u| !u.disabled);
            let Some(user) = user else { return message("Linking didn't work", "warning", Some(false), "Your account isn't available.", None).into_string().into_response() };
            match flow::link(st, &user, p, &a.ext, ip) {
                Ok(()) => Html(view::moving_on("Linked", "/account?m=linked", html! { div.login { h1 { "Linked" } p { a href="/account" { "Back to My account" } } } }).into_string()).into_response(),
                Err(e) => {
                    sso_failed(st, ip, &p.name, &user.name, &e, "link");
                    html_status(StatusCode::BAD_REQUEST, message("Linking didn't work", "warning", Some(false), &e, Some(("/account", "Back to My account"))))
                }
            }
        }
        "device" => {
            let Some(hash) = a.state.device.clone() else { return message("Sign-in didn't work", "warning", Some(false), "This sign-in lost its way.", None).into_string().into_response() };
            let dl = st.db.device_login(&hash).ok().flatten().filter(|d| d.status == "pending" && d.provider == p.id);
            if dl.is_none() {
                return html_status(StatusCode::BAD_REQUEST, message("Sign-in didn't work", "warning", Some(false), "This app sign-in has expired or was cancelled. Start again in the app.", None));
            }
            let fail = |m: &str| {
                let _ = st.db.finish_device_login(&hash, Err(m));
                html_status(StatusCode::UNAUTHORIZED, message("Sign-in didn't work", "warning", Some(false), m, None))
            };
            let user = match flow::resolve(st, p, &a.ext, ip) {
                Ok(u) => u,
                Err(e) => {
                    sso_failed(st, ip, &p.name, &who, &e, "app");
                    return fail(&e);
                }
            };
            match login::external(st, user, ip, &flow::via(p, "app, through the browser")) {
                login::Outcome::Ok(u) => device_done(st, &hash, &u, https),
                login::Outcome::NeedCode(u) => second_step(st, &u, ip, https, Some(&format!("device:{hash}"))),
                login::Outcome::Failed(m) => fail(m),
                login::Outcome::Locked => fail(login::LOCKED),
                login::Outcome::NeedEmailCode(_) => fail("unexpected"),
            }
        }
        _ => {
            let user = match flow::resolve(st, p, &a.ext, ip) {
                Ok(u) => u,
                Err(e) => {
                    sso_failed(st, ip, &p.name, &who, &e, "console");
                    return login_error(st, headers, &e);
                }
            };
            match login::external(st, user, ip, &flow::via(p, "console")) {
                login::Outcome::Ok(u) => match super::start_session(st, u.id, "full", super::IDLE_SECS, ip, https, None) {
                    Ok(cookie) => {
                        let to = landing(&u);
                        let mut r = Html(view::moving_on("Signed in", to, html! { div.login { h1 { "Signed in" } p { a href=(to) { "Continue" } } } }).into_string()).into_response();
                        r.headers_mut().append(header::SET_COOKIE, cookie);
                        r
                    }
                    Err(e) => login_error(st, headers, &format!("server error: {e}")),
                },
                login::Outcome::NeedCode(u) => second_step(st, &u, ip, https, None),
                login::Outcome::Failed(m) => login_error(st, headers, m),
                login::Outcome::Locked => login_error(st, headers, login::LOCKED),
                login::Outcome::NeedEmailCode(_) => login_error(st, headers, "unexpected"),
            }
        }
    }
}

/// The authenticator step after a provider sign-in.
fn second_step(st: &Shared, u: &crate::db::User, ip: &str, https: bool, after: Option<&str>) -> Response {
    match super::start_session(st, u.id, "2fa", super::SECOND_STEP_TTL, ip, https, after) {
        Ok(cookie) => {
            let mut r = Html(view::moving_on("Two-step verification", "/login/2fa", html! { div.login { p { a href="/login/2fa" { "Continue" } } } }).into_string()).into_response();
            r.headers_mut().append(header::SET_COOKIE, cookie);
            r
        }
        Err(e) => message("Sign-in didn't work", "warning", Some(false), &format!("server error: {e}"), None).into_string().into_response(),
    }
}

/// An app's browser sign-in found its user: hand it to the app.
pub fn device_done(st: &Shared, hash: &str, u: &crate::db::User, https: bool) -> Response {
    let _ = https;
    let dl = st.db.device_login(hash).ok().flatten();
    if u.must_change && u.has_password() {
        let _ = st.db.finish_device_login(hash, Err(login::MUST_CHANGE));
        return html_status(StatusCode::UNAUTHORIZED, message("Change your password first", "lock", Some(false), login::MUST_CHANGE, Some(("/login", "Log in to the console"))));
    }
    if u.needs_2fa_setup() {
        let _ = st.db.finish_device_login(hash, Err(login::MUST_2FA));
        return html_status(StatusCode::UNAUTHORIZED, message("Set up two-step verification first", "shield", Some(false), login::MUST_2FA, Some(("/login", "Log in to the console"))));
    }
    match st.db.finish_device_login(hash, Ok(u.id)) {
        Ok(true) => {
            let (name, id) = dl.map(|d| (d.device_name, d.device_id)).unwrap_or_default();
            st.audit(NewAudit {
                category: "console",
                action: "sso_device_approved".into(),
                device_id: id.clone(),
                user: u.name.clone(),
                detail: format!("app sign-in approved in the browser for {name}"),
                ..Default::default()
            });
            message("You're signed in", "check", Some(true), &format!("The Tether app on {} ({}) is now signed in as {}. You can close this page.", if name.is_empty() { "the device" } else { &name }, pretty_id(&id), u.name), None)
                .into_string()
                .into_response()
        }
        _ => html_status(StatusCode::BAD_REQUEST, message("Sign-in didn't work", "warning", Some(false), "This app sign-in has expired or was cancelled. Start again in the app.", None)),
    }
}

fn device_page_markup(d: &DeviceLogin, provider: &str, csrf: &str) -> Markup {
    view::bare(
        "Sign in to the Tether app",
        html! {
            div.login {
                div.logo { (icon("devices")) }
                h1 { "Sign in to the Tether app" }
                p.muted { "The Tether app on this device asked to sign in to your account:" }
                dl.kv {
                    dt { "Device" } dd { (if d.device_name.is_empty() { "-" } else { &d.device_name }) }
                    dt { "ID" } dd.mono { (pretty_id(&d.device_id)) }
                }
                p.muted { "The app shows this code:" }
                p.devcode { (d.code) }
                div.banner.info role="note" {
                    (icon("warning"))
                    span { "Continue only if you started this sign-in in the app yourself and it shows the same code. If someone sent you this link, close this page: they'd get into your account." }
                }
                form method="post" {
                    input type="hidden" name="csrf" value=(csrf);
                    button.btn.wide type="submit" name="go" value="1" { (icon("login")) "Continue with " (provider) }
                    button.btn.text.wide type="submit" name="cancel" value="1" formnovalidate { "Cancel" }
                }
            }
        },
    )
}

/// `GET /auth/device/<secret>`: the page an app opens in the browser.
pub async fn device_page(State(st): State<Shared>, headers: HeaderMap, Path(secret): Path<String>) -> Response {
    let Some(d) = st.db.device_login(&auth::hash_token(&secret)).ok().flatten().filter(|d| d.status == "pending") else {
        return html_status(StatusCode::NOT_FOUND, message("Link expired", "warning", None, "This sign-in link has expired or was already used. Start again in the app.", None));
    };
    let pname = st.db.provider(d.provider).ok().flatten().map(|p| p.name).unwrap_or_default();
    let csrf = auth::random_secret();
    let mut r = Html(device_page_markup(&d, &pname, &csrf).into_string()).into_response();
    r.headers_mut().append(header::SET_COOKIE, super::set_cookie(DEVICE_CSRF, &csrf, Some(flow::DEVICE_SECS), crate::is_https(&headers), "/auth/device"));
    r
}

pub async fn device_go(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(secret): Path<String>, axum::Form(f): Form) -> Response {
    let expected = super::cookie(&headers, DEVICE_CSRF).unwrap_or("").to_string();
    if !auth::csrf_ok(&expected, f.get("csrf").map(String::as_str)) {
        return super::forbidden();
    }
    let hash = auth::hash_token(&secret);
    let Some(d) = st.db.device_login(&hash).ok().flatten().filter(|d| d.status == "pending") else {
        return html_status(StatusCode::NOT_FOUND, message("Link expired", "warning", None, "This sign-in link has expired or was already used. Start again in the app.", None));
    };
    if !field(&f, "cancel").is_empty() {
        let _ = st.db.finish_device_login(&hash, Err("Cancelled in the browser"));
        return message("Cancelled", "close", None, "Nobody was signed in. You can close this page.", None).into_string().into_response();
    }
    let Some(p) = st.db.provider(d.provider).ok().flatten().filter(|p| p.enabled) else {
        return html_status(StatusCode::BAD_REQUEST, message("Sign-in didn't work", "warning", Some(false), "That sign-in option isn't available any more.", None));
    };
    let ip = crate::client_ip(&headers, peer);
    let base = idp::web_base(&st, &headers);
    match flow::start(&st, &p, &base, flow::Purpose::Device(hash), &ip).await {
        Ok(s) => go_to_provider(&s.url, &p.name, browser_cookie(&s.browser, flow::STATE_SECS, crate::is_https(&headers))),
        Err(e) => html_status(StatusCode::BAD_GATEWAY, message("Sign-in didn't start", "warning", Some(false), &e, None)),
    }
}

/// `POST /account/identities/link/<slug>`: link an identity to me.
pub async fn link_start(State(st): State<Shared>, c: Console, headers: HeaderMap, Path(slug): Path<String>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let Some(p) = st.db.provider_by_slug(&slug).ok().flatten().filter(|p| p.enabled) else {
        return flash_to(&st, &c, false, "That sign-in option isn't available", "/account");
    };
    let base = idp::web_base(&st, &headers);
    match flow::start(&st, &p, &base, flow::Purpose::Link(c.user.id), &c.ip).await {
        Ok(s) => go_to_provider(&s.url, &p.name, browser_cookie(&s.browser, flow::STATE_SECS, c.https)),
        Err(e) => flash_to(&st, &c, false, &e, "/account"),
    }
}

/// `POST /account/identities/<id>/unlink`: mine, or (admins) anyone's.
pub async fn unlink(State(st): State<Shared>, c: Console, Path(id): Path<i64>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let Some(ident) = st.db.all_identities().unwrap_or_default().into_iter().find(|i| i.id == id) else {
        return flash_to(&st, &c, false, "No such linked account", "/account");
    };
    let mine = ident.user_id == c.user.id;
    if !mine && !c.user.is_admin() {
        return flash_to(&st, &c, false, "No such linked account", "/account");
    }
    let back = if mine { "/account".to_string() } else { format!("/users/{}", ident.user_id) };
    let Some(owner) = st.db.user(ident.user_id).ok().flatten() else { return flash_to(&st, &c, false, "No such user", &back) };
    if !flow::can_unlink(&st, &owner, ident.id) {
        let m = if mine {
            "This is your only way to sign in. Set a password or link another account first."
        } else {
            "This is the user's only way to sign in. Set a password for them first."
        };
        return flash_to(&st, &c, false, m, &back);
    }
    if !matches!(st.db.unlink_identity(owner.id, ident.id), Ok(true)) {
        return flash_to(&st, &c, false, "The server couldn't do that", &back);
    }
    let who = if ident.email.is_empty() { ident.name.clone() } else { ident.email.clone() };
    st.audit(NewAudit {
        category: "console",
        action: "sso_unlinked".into(),
        user: c.user.name.clone(),
        ip: c.ip.clone(),
        detail: format!("{} account {who} unlinked from {}", ident.provider_name, owner.name),
        ..Default::default()
    });
    flash_to(&st, &c, true, &format!("{} account unlinked", ident.provider_name), &back)
}

// --- forgotten passwords ---------------------------------------------------------------

fn forgot_page(csrf: &str, msg: Option<&Flash>, sent: bool) -> Markup {
    view::bare(
        "Forgot password",
        html! {
            div.login {
                div.logo { (icon("key")) }
                h1 { "Forgot your password?" }
                @if sent {
                    (view::banner(&Flash { ok: true, text: "If that account can reset its password by email, a link is on its way. It works once, for 30 minutes.".into() }))
                    p.muted { "No email? Check the spam folder, or ask your admin. Accounts from LDAP or single sign-on change their password there." }
                } @else {
                    p.muted { "Enter your username or your confirmed email address. We'll email you a link to choose a new password." }
                    @if let Some(m) = msg { (view::banner(m)) }
                    form method="post" action="/login/forgot" {
                        input type="hidden" name="csrf" value=(csrf);
                        div.field {
                            label for="w" { "Username or email" }
                            input #w type="text" name="who" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus maxlength="255";
                        }
                        button.btn.wide type="submit" { "Email me a link" }
                    }
                }
                p.foot { a href="/login" { "Back to log in" } }
            }
        },
    )
}

pub async fn forgot_form(State(st): State<Shared>, headers: HeaderMap) -> Response {
    if !forgot_available(&st) {
        return message("Forgot password", "key", None, "Resetting a password by email isn't set up on this server. Ask your admin to set a new one.", Some(("/login", "Back to log in"))).into_string().into_response();
    }
    let csrf = auth::random_secret();
    let mut r = Html(forgot_page(&csrf, None, false).into_string()).into_response();
    r.headers_mut().append(header::SET_COOKIE, super::login_csrf_cookie(&csrf, crate::is_https(&headers)));
    r
}

pub async fn forgot_submit(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, axum::Form(f): Form) -> Response {
    let expected = super::login_csrf(&headers).unwrap_or("").to_string();
    if !auth::csrf_ok(&expected, f.get("csrf").map(String::as_str)) {
        return super::forbidden();
    }
    let (Some(base), true) = (idp::public_url(&st), forgot_available(&st)) else { return Redirect::to("/login/forgot").into_response() };
    let ip = crate::client_ip(&headers, peer);
    if !st.throttle.allow(&format!("forgot-ip:{ip}"), 10, 3600, crate::now()) {
        return html_status(StatusCode::TOO_MANY_REQUESTS, forgot_page(&expected, Some(&Flash { ok: false, text: "Too many requests from your address. Try again in an hour.".into() }), false));
    }
    let who = field(&f, "who").trim().to_string();
    let user = if who.contains('@') {
        idp::mail::normalize_email(&who).and_then(|e| st.db.users_by_verified_email(&e).ok()).and_then(|v| if v.len() == 1 { v.into_iter().next() } else { None })
    } else if auth::valid_username(&who) {
        st.db.user_by_name(&who).ok().flatten()
    } else {
        None
    };
    let eligible = user.filter(|u| !u.disabled && u.has_password() && !u.is_ldap() && u.email_verified && !u.email.is_empty());
    match eligible {
        Some(u) if st.throttle.allow(&format!("forgot:{}", u.id), 3, 3600, crate::now()) => {
            let token = format!("tthr_{}", auth::random_secret());
            if st.db.put_reset_token(&auth::hash_token(&token), u.id, RESET_SECS).is_ok() {
                let link = format!("{base}/login/reset/{token}");
                let st2 = st.clone();
                // In the background, so the answer takes as long either way.
                tokio::spawn(async move {
                    let cfg = idp::smtp_config(&st2);
                    let body = format!(
                        "Hi {},\n\nSomeone (hopefully you) asked to reset your Tether password. Choose a new one here:\n\n    {link}\n\nThe link works once, for 30 minutes. If you didn't ask, ignore this email: your password stays the same.\n",
                        u.name
                    );
                    let r = idp::mail::send(&cfg, &u.email, "Reset your Tether password", &body).await;
                    st2.audit(NewAudit {
                        category: if r.is_ok() { "console" } else { "alarm" },
                        action: if r.is_ok() { "password_reset_sent".into() } else { "email_failed".into() },
                        user: u.name.clone(),
                        ip,
                        detail: match r {
                            Ok(()) => format!("reset link to {}", idp::mail::mask(&u.email)),
                            Err(e) => format!("reset link to {}: {e}", idp::mail::mask(&u.email)),
                        },
                        ..Default::default()
                    });
                });
            }
        }
        _ => {
            st.audit(NewAudit {
                category: "console",
                action: "password_reset_refused".into(),
                user: who.chars().take(64).collect(),
                ip,
                detail: "no account that can reset by email (or too many requests)".into(),
                ..Default::default()
            });
        }
    }
    Html(forgot_page(&expected, None, true).into_string()).into_response()
}

fn reset_page(csrf: &str, name: &str, invite: bool, msg: Option<&Flash>) -> Markup {
    let title = if invite { "Choose your password" } else { "Choose a new password" };
    view::bare(
        title,
        html! {
            div.login {
                div.logo { (icon("lock")) }
                h1 { (title) }
                @if invite { p.muted { "Welcome. Your username is " strong { (name) } ". At least 8 characters." } }
                @else { p.muted { "For " strong { (name) } ". At least 8 characters. Signs you out of the console everywhere." } }
                @if let Some(m) = msg { (view::banner(m)) }
                form method="post" {
                    input type="hidden" name="csrf" value=(csrf);
                    input type="text" name="username" value=(name) autocomplete="username" hidden;
                    div.field { label for="n1" { "New password" } input #n1 type="password" name="new" autocomplete="new-password" required minlength="8" autofocus; }
                    div.field { label for="n2" { "New password again" } input #n2 type="password" name="new2" autocomplete="new-password" required minlength="8"; }
                    button.btn.wide type="submit" { "Save the new password" }
                }
            }
        },
    )
}

fn reset_gone() -> Response {
    html_status(
        StatusCode::NOT_FOUND,
        message("Link expired", "warning", None, "This reset link has expired or was already used. Ask for a new one.", Some(("/login/forgot", "Ask for a new link"))),
    )
}

pub async fn reset_form(State(st): State<Shared>, headers: HeaderMap, Path(token): Path<String>) -> Response {
    let Some(u) = st.db.reset_token_user(&auth::hash_token(&token)).ok().flatten().and_then(|id| st.db.user(id).ok().flatten()) else { return reset_gone() };
    let csrf = auth::random_secret();
    let mut r = Html(reset_page(&csrf, &u.name, u.last_login == 0, None).into_string()).into_response();
    r.headers_mut().append(header::SET_COOKIE, super::login_csrf_cookie(&csrf, crate::is_https(&headers)));
    r
}

pub async fn reset_submit(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(token): Path<String>, axum::Form(f): Form) -> Response {
    let expected = super::login_csrf(&headers).unwrap_or("").to_string();
    if !auth::csrf_ok(&expected, f.get("csrf").map(String::as_str)) {
        return super::forbidden();
    }
    let hash = auth::hash_token(&token);
    let Some(u) = st.db.reset_token_user(&hash).ok().flatten().and_then(|id| st.db.user(id).ok().flatten()) else { return reset_gone() };
    let (new, new2) = (field(&f, "new").to_string(), field(&f, "new2").to_string());
    let problem = if new != new2 { Some("The two passwords don't match") } else { auth::password_problem(&new) };
    if let Some(p) = problem {
        return html_status(StatusCode::BAD_REQUEST, reset_page(&expected, &u.name, u.last_login == 0, Some(&Flash { ok: false, text: p.into() })));
    }
    // Used up now: a second try with the same link finds nothing.
    let Some(id) = st.db.take_reset_token(&hash).ok().flatten() else { return reset_gone() };
    if id != u.id || u.disabled || !u.has_password() || u.is_ldap() {
        return reset_gone();
    }
    let h = tokio::task::spawn_blocking(move || auth::hash_password(&new)).await.unwrap_or_default();
    if h.is_empty() || st.db.set_password(u.id, &h, false).is_err() {
        return html_status(StatusCode::INTERNAL_SERVER_ERROR, message("That didn't work", "warning", Some(false), "The server couldn't save it. Ask for a new link.", None));
    }
    // The link came by email, so the address is theirs (an invite starts unverified).
    if !u.email_verified && !u.email.is_empty() {
        let _ = st.db.set_user_email(u.id, &u.email, true);
    }
    let _ = st.db.delete_web_sessions(u.id, None);
    st.limiter.clear(&format!("user:{}", u.name.to_ascii_lowercase()));
    st.audit(NewAudit {
        category: "console",
        action: "password_reset".into(),
        user: u.name.clone(),
        ip: crate::client_ip(&headers, peer),
        detail: if u.last_login == 0 { "accepted an emailed invite".into() } else { "new password chosen with an emailed link".into() },
        ..Default::default()
    });
    let (head, text) = if u.last_login == 0 { ("You're all set", "Log in with your username and the password you chose.") } else { ("Password changed", "Log in with your new password. Two-step verification, if it's on, still applies.") };
    message(head, "check", Some(true), text, Some(("/login", "Log in"))).into_string().into_response()
}
