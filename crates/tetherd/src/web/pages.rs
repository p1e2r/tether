//! Console pages and the forms they post to.

use super::{
    check_csrf, field, flash_to,
    view::{self, datetime, duration, icon, icon_small, os_label, pretty_id, size, when, Flash, Frame, Nav},
    Console, Form,
};
use crate::{
    actions,
    adminroles::{self, Grants, On, Perm},
    auth,
    db::{AuditFilter, AuditRow, Device, Role, Scope, TokenKind},
    login, Shared,
};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use maud::{html, Markup, PreEscaped};
use std::{collections::HashMap, net::SocketAddr};

type Q = Query<HashMap<String, String>>;

/// Render a page in the frame, showing (and using up) the session's flash.
pub(super) fn page(st: &Shared, c: &Console, nav: Nav, title: &str, actions: Option<Markup>, body: Markup) -> Response {
    let flash = c.flash.as_deref().map(Flash::parse);
    if flash.is_some() {
        let _ = st.db.set_flash(&c.sess, None);
    }
    let m = view::frame(
        Frame { user: &c.user.name, menu: view::Menu::of(st, &c.user), csrf: &c.csrf, nav, title, flash, actions },
        body,
    );
    Html(m.into_string()).into_response()
}

/// A page shown right after a POST (one-time secrets), with an extra banner.
pub(super) fn page_with(st: &Shared, c: &Console, nav: Nav, title: &str, flash: Flash, body: Markup) -> Response {
    let _ = st;
    let m = view::frame(
        Frame { user: &c.user.name, menu: view::Menu::of(st, &c.user), csrf: &c.csrf, nav, title, flash: Some(flash), actions: None },
        body,
    );
    Html(m.into_string()).into_response()
}

pub(super) fn not_found(st: &Shared, c: &Console, nav: Nav, what: &str) -> Response {
    let body = html! { div.card { p { (what) } a.btn.tonal href="/" { "Back" } } };
    let mut r = page(st, c, nav, "Not found", None, body);
    *r.status_mut() = StatusCode::NOT_FOUND;
    r
}

// --- login ------------------------------------------------------------------------

/// What the login page offers besides the password form.
pub(super) struct LoginExtras {
    /// (label, start path)
    pub sso: Vec<(String, String)>,
    pub forgot: bool,
}

pub(super) fn login_extras(st: &Shared) -> LoginExtras {
    let sso = st
        .db
        .providers()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| (p.button(), p.start_path()))
        .collect();
    LoginExtras { sso, forgot: super::sso::forgot_available(st) }
}

pub(super) fn login_page(x: &LoginExtras, csrf: &str, username: &str, error: Option<&str>) -> Markup {
    view::bare(
        "Log in",
        html! {
            div.login {
                div.logo { (icon("logo")) }
                h1 { "Log in to Tether" }
                p.muted { "The web console of this Tether server." }
                @if let Some(e) = error { (view::banner(&Flash { ok: false, text: e.into() })) }
                form method="post" action="/login" {
                    input type="hidden" name="csrf" value=(csrf);
                    div.field {
                        label for="u" { "Username" }
                        input #u type="text" name="username" value=(username) autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus[username.is_empty()];
                    }
                    div.field {
                        label for="p" { "Password" }
                        input #p type="password" name="password" autocomplete="current-password" required autofocus[!username.is_empty()];
                    }
                    @if x.forgot { p.forgot { a href="/login/forgot" { "Forgot password?" } } }
                    button.btn.wide type="submit" { "Log in" }
                }
                @if !x.sso.is_empty() {
                    div.or { span { "or" } }
                    div.sso {
                        @for (label, href) in &x.sso {
                            a.btn.outlined.wide href=(href) { (icon("login")) (label) }
                        }
                    }
                }
                p.foot.small.muted { "Tether " (env!("CARGO_PKG_VERSION")) " · MIT licensed" }
            }
        },
    )
}

pub async fn login_form(State(st): State<Shared>, headers: HeaderMap, Query(q): Q) -> Response {
    if let Some((_, s)) = super::session_of(&st, &headers, super::IDLE_SECS) {
        if s.stage == "full" {
            return Redirect::to("/").into_response();
        }
    }
    let csrf = auth::random_secret();
    let https = crate::is_https(&headers);
    // A message from a sign-in that came back here (`?e=` is one of ours, by key).
    let msg = q.get("m").and_then(|k| super::sso::login_message(k));
    let mut r = Html(login_page(&login_extras(&st), &csrf, "", msg).into_string()).into_response();
    r.headers_mut().append(header::SET_COOKIE, super::login_csrf_cookie(&csrf, https));
    r
}

pub async fn login_submit(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, axum::Form(f): Form) -> Response {
    let https = crate::is_https(&headers);
    let ip = crate::client_ip(&headers, peer);
    let expected = super::login_csrf(&headers).unwrap_or("").to_string();
    if !auth::csrf_ok(&expected, f.get("csrf").map(String::as_str)) {
        return super::forbidden();
    }
    let username = field(&f, "username").trim().to_string();
    let password = field(&f, "password").to_string();
    let extras = login_extras(&st);
    let retry = |msg: &str| {
        let mut r = Html(login_page(&extras, &expected, &username, Some(msg)).into_string()).into_response();
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        r
    };
    if username.is_empty() || password.is_empty() || username.len() > 64 || password.len() > 256 {
        return retry(login::WRONG);
    }
    let (st2, u2, ip2) = (st.clone(), username.clone(), ip.clone());
    let outcome = match tokio::task::spawn_blocking(move || login::password(&st2, &u2, &password, &ip2, "console")).await {
        Ok(o) => o,
        Err(_) => return retry("The server couldn't check that; try again"),
    };
    let (user, stage, ttl, to) = match outcome {
        login::Outcome::Ok(u) => {
            let to = landing(&u);
            (u, "full", super::IDLE_SECS, to)
        }
        login::Outcome::NeedCode(u) => (u, "2fa", super::SECOND_STEP_TTL, "/login/2fa"),
        login::Outcome::NeedEmailCode(u) => {
            if let Err(m) = crate::idp::send_code(&st, &u, "login", &u.email, &ip).await {
                return retry(&m);
            }
            (u, "email", super::SECOND_STEP_TTL, "/login/2fa")
        }
        login::Outcome::Failed(m) => return retry(m),
        login::Outcome::Locked => return retry(login::LOCKED),
    };
    // A new session on every login (no fixation): drop the old cookie's session.
    if let Some((old, _)) = super::session_of(&st, &headers, 1) {
        let _ = st.db.delete_web_session(&old);
    }
    match super::start_session(&st, user.id, stage, ttl, &ip, https, None) {
        Ok(cookie) => {
            let mut r = Redirect::to(to).into_response();
            r.headers_mut().append(header::SET_COOKIE, cookie);
            r
        }
        Err(e) => retry(&format!("server error: {e}")),
    }
}

/// Where a finished login lands: the forced password change, else the devices.
pub(super) fn landing(u: &crate::db::User) -> &'static str {
    if u.must_change { "/account/password" } else { "/devices" }
}

/// The second step's page: the authenticator, or the emailed code (`email`).
fn second_step_page(csrf: &str, u: &crate::db::User, email: bool, msg: Option<&Flash>) -> Markup {
    view::bare(
        if email { "Check your email" } else { "Two-step verification" },
        html! {
            div.login {
                div.logo { (icon(if email { "mail" } else { "shield" })) }
                @if email {
                    h1 { "Check your email" }
                    p.muted { "Hi " (u.name) ". We sent a 6-digit code to " strong { (crate::idp::mail::mask(&u.email)) } ". It works once, for 10 minutes." }
                } @else {
                    h1 { "Two-step verification" }
                    p.muted { "Hi " (u.name) ". Enter the 6-digit code from your authenticator app, or one of your recovery codes." }
                }
                @if let Some(m) = msg { (view::banner(m)) }
                form method="post" action="/login/2fa" {
                    input type="hidden" name="csrf" value=(csrf);
                    div.field {
                        label for="c" { "Code" }
                        input.code #c type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength=(if email { "7" } else { "16" }) required autofocus;
                    }
                    button.btn.wide type="submit" { "Verify" }
                }
                @if email {
                    form.resend method="post" action="/login/2fa/resend" {
                        input type="hidden" name="csrf" value=(csrf);
                        button.btn.text.wide type="submit" { "Send a new code" }
                    }
                }
                p.foot { a href="/login" { "Use another account" } }
            }
        },
    )
}

fn err_flash(m: &str) -> Flash {
    Flash { ok: false, text: m.into() }
}

pub async fn second_step_form(State(st): State<Shared>, headers: HeaderMap) -> Response {
    match super::second_step(&st, &headers) {
        Some((_, s, u)) => Html(second_step_page(&s.csrf, &u, s.stage == "email", None).into_string()).into_response(),
        None => Redirect::to("/login").into_response(),
    }
}

pub async fn second_step_submit(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, axum::Form(f): Form) -> Response {
    let Some((hash, s, user)) = super::second_step(&st, &headers) else { return Redirect::to("/login").into_response() };
    if !auth::csrf_ok(&s.csrf, f.get("csrf").map(String::as_str)) {
        return super::forbidden();
    }
    let ip = crate::client_ip(&headers, peer);
    let https = crate::is_https(&headers);
    let code = field(&f, "code").to_string();
    let email = s.stage == "email";
    let via = match s.after.as_deref() {
        Some(a) if a.starts_with("device:") => "app, through the browser",
        _ => "console",
    };
    let outcome = if email { login::email_code(&st, &user, &code, &ip, via) } else { login::code(&st, &user, &code, &ip, via) };
    match outcome {
        login::Outcome::Ok(u) => {
            let _ = st.db.delete_web_session(&hash);
            if let Some(dev) = s.after.as_deref().and_then(|a| a.strip_prefix("device:")) {
                return super::sso::device_done(&st, dev, &u, https);
            }
            match super::start_session(&st, u.id, "full", super::IDLE_SECS, &ip, https, None) {
                Ok(cookie) => {
                    let mut r = Redirect::to(landing(&u)).into_response();
                    r.headers_mut().append(header::SET_COOKIE, cookie);
                    r
                }
                Err(_) => Redirect::to("/login").into_response(),
            }
        }
        login::Outcome::Locked => {
            let _ = st.db.delete_web_session(&hash);
            let mut r = Html(second_step_page(&s.csrf, &user, email, Some(&err_flash(login::LOCKED))).into_string()).into_response();
            *r.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            r
        }
        login::Outcome::Failed(m) => {
            let mut r = Html(second_step_page(&s.csrf, &user, email, Some(&err_flash(m))).into_string()).into_response();
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r
        }
        _ => {
            let mut r = Html(second_step_page(&s.csrf, &user, email, Some(&err_flash(login::WRONG_CODE))).into_string()).into_response();
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r
        }
    }
}

/// "Send a new code" on the emailed-code step.
pub async fn second_step_resend(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, axum::Form(f): Form) -> Response {
    let Some((_, s, user)) = super::second_step(&st, &headers) else { return Redirect::to("/login").into_response() };
    if !auth::csrf_ok(&s.csrf, f.get("csrf").map(String::as_str)) {
        return super::forbidden();
    }
    if s.stage != "email" {
        return Redirect::to("/login/2fa").into_response();
    }
    let ip = crate::client_ip(&headers, peer);
    let msg = match crate::idp::send_code(&st, &user, "login", &user.email, &ip).await {
        Ok(()) => Flash { ok: true, text: "A new code is on its way. Only the newest code works.".into() },
        Err(m) => err_flash(&m),
    };
    Html(second_step_page(&s.csrf, &user, true, Some(&msg)).into_string()).into_response()
}

pub async fn logout(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let _ = st.db.delete_web_session(&c.sess);
    st.audit(crate::db::NewAudit { category: "console", action: "logout".into(), user: c.user.name.clone(), ip: c.ip.clone(), detail: "console".into(), ..Default::default() });
    let mut r = Redirect::to("/login").into_response();
    r.headers_mut().append(header::SET_COOKIE, super::clear_session_cookie(c.https));
    r
}

// --- devices ------------------------------------------------------------------------

pub(super) fn device_name(d: &Device) -> String {
    if !d.alias.is_empty() {
        d.alias.clone()
    } else if !d.hostname.is_empty() {
        d.hostname.clone()
    } else {
        "-".into()
    }
}

/// Search text against a field: `%` matches any run of characters (as
/// RustDesk's console search); without it, the text may be anywhere.
fn search_match(pattern: &str, s: &str) -> bool {
    let s = s.to_lowercase();
    if !pattern.contains('%') {
        return s.contains(pattern);
    }
    let parts: Vec<&str> = pattern.split('%').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !s.starts_with(first) || s.len() < first.len() + last.len() || !s.ends_with(last) {
        return false;
    }
    let mut rest = &s[first.len()..s.len() - last.len()];
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    true
}

pub async fn devices(State(st): State<Shared>, c: Console, Query(q): Q) -> Response {
    let all = adminroles::visible_devices(&st, &c.user);
    let g = Grants::of(&st, &c.user);
    let (bulk_group, bulk_strategy) = (g.can(Perm::DevicesChangeGroup, On::Any), g.can(Perm::DevicesChangeStrategy, On::Any));
    let pick = bulk_group || bulk_strategy;
    let accounts = st.hub.online_accounts();
    let search = q.get("q").map(|s| s.trim().to_lowercase()).unwrap_or_default();
    let status = q.get("status").cloned().unwrap_or_default();
    let offline_days: i64 = q.get("offline_days").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0).clamp(0, 36_500);
    let now = crate::now() as i64;
    let (online, managed, disabled) = (
        all.iter().filter(|d| accounts.contains_key(&d.id)).count(),
        all.iter().filter(|d| d.owner.is_some()).count(),
        all.iter().filter(|d| d.disabled).count(),
    );
    let list: Vec<&Device> = all
        .iter()
        .filter(|d| {
            search.is_empty()
                || [&d.id, &d.hostname, &d.alias, &d.username, &d.last_ip, &d.note]
                    .iter()
                    .any(|s| search_match(&search, s))
                || d.owner_name.as_deref().is_some_and(|o| search_match(&search, o))
                || tether_proto::id::normalize(&search).is_some_and(|n| d.id == n)
        })
        .filter(|d| match status.as_str() {
            "online" => accounts.contains_key(&d.id),
            "offline" => !accounts.contains_key(&d.id),
            "disabled" => d.disabled,
            _ => true,
        })
        .filter(|d| offline_days <= 0 || (!accounts.contains_key(&d.id) && now - d.last_seen >= offline_days * 86400))
        .collect();
    let dgs = st.db.device_groups().unwrap_or_default();
    let default_dg = dgs.iter().find(|g| g.builtin).map(|g| g.id).unwrap_or(0);
    let dg_names: HashMap<i64, String> = dgs.into_iter().map(|g| (g.id, g.name)).collect();
    let body = html! {
        div.stats {
            div.stat { span.muted { "Devices" } b { (all.len()) } }
            div.stat { span.muted { "Online" } b { (online) } }
            div.stat { span.muted { "Managed" } b { (managed) } }
            div.stat { span.muted { "Disabled" } b { (disabled) } }
        }
        form.filters.compact method="get" action="/devices" {
            div.field.grow {
                label for="q" { "Search" }
                input #q type="search" name="q" value=(search) placeholder="ID, name, user, owner or IP; % matches anything";
            }
            div.field {
                label for="od" { "Offline for" }
                select #od name="offline_days" {
                    @for (v, l) in [(0, "Any time"), (1, "1 day or more"), (7, "7 days or more"), (30, "30 days or more"), (90, "90 days or more"), (180, "180 days or more"), (365, "A year or more")] {
                        option value=(v) selected[offline_days == v] { (l) }
                    }
                }
            }
            div.field {
                label for="s" { "Status" }
                select #s name="status" {
                    @for (v, l) in [("", "All"), ("online", "Online"), ("offline", "Offline"), ("disabled", "Disabled")] {
                        option value=(v) selected[status == v] { (l) }
                    }
                }
            }
            button.btn.tonal type="submit" { (icon("search")) "Filter" }
        }
        @if pick && !list.is_empty() { (super::control::devices_bulk_bar(&st, &c.csrf, bulk_group, bulk_strategy)) }
        div.table-wrap {
            @if list.is_empty() {
                div.empty {
                    @if all.is_empty() {
                        @if c.user.is_admin() || g.global(Perm::DevicesView) {
                            "No devices yet. Point a Tether app at this server (Settings › Network) and it shows up here."
                        } @else {
                            "No devices of yours yet. Log in to your account in the Tether app (Settings › Account) and that computer shows up here."
                        }
                    } @else { "No device matches." }
                }
            } @else {
                table {
                    thead { tr {
                        @if pick { th.pick { span.sr { "Tick" } } }
                        th { "ID" } th { "Name" } th { "OS" } th { "Owner" } th { "Group" } th { "IP address" } th { "Last online" } th { "Version" } th {}
                    } }
                    tbody {
                        @for d in &list {
                            @let on = accounts.contains_key(&d.id);
                            tr {
                                @if pick {
                                    td.pick {
                                        input type="checkbox" name="sel" value=(d.id) form="bulk" aria-label={ "Tick " (d.id) };
                                    }
                                }
                                td.mono {
                                    span class={ "dot" @if on { " on" } } title=(if on { "Online" } else { "Offline" }) {}
                                    a href={ "/devices/" (d.id) } { (pretty_id(&d.id)) }
                                }
                                td {
                                    (device_name(d))
                                    span.sub { (d.username) @if !d.username.is_empty() && !d.hostname.is_empty() { "@" } (d.hostname) }
                                }
                                td { (os_label(&d.os)) }
                                td {
                                    @match &d.owner_name { Some(o) => { span.chip.primary { (icon_small("person")) (o) } } None => { span.muted { "-" } } }
                                }
                                td { (dg_names.get(&d.group.unwrap_or(default_dg)).cloned().unwrap_or_default()) }
                                td.mono { (d.last_ip) }
                                td {
                                    @if d.disabled { span.chip.err { "Disabled" } }
                                    @else if on { span.chip.ok { "Online now" } }
                                    @else { (when(d.last_seen)) }
                                }
                                td.muted { (d.version) }
                                td.actions { a.btn.text.small href={ "/devices/" (d.id) } { "Manage" } }
                            }
                        }
                    }
                }
            }
        }
    };
    page(&st, &c, Nav::Devices, "Devices", None, body)
}

pub async fn device(State(st): State<Shared>, c: Console, Path(id): Path<String>) -> Response {
    let d = match actions::device(&st, &c.actor(), &id) {
        Ok(d) => d,
        Err(_) => return not_found(&st, &c, Nav::Devices, "There's no such device, or it isn't yours."),
    };
    let accounts = st.hub.online_accounts();
    let on = accounts.contains_key(&d.id);
    let account = accounts.get(&d.id).cloned().flatten();
    let g = Grants::of(&st, &c.user);
    let mine = c.user.is_admin() || d.owner == Some(c.user.id);
    let assign = g.can(Perm::DevicesAssignToUser, On::Device(&d));
    let edit_info = mine || g.can(Perm::DevicesEditInfo, On::Device(&d));
    let enable = mine || g.can(Perm::DevicesEnableDisable, On::Device(&d));
    let delete = g.can(Perm::DevicesDelete, On::Device(&d));
    let users = if assign { st.db.users().unwrap_or_default() } else { vec![] };
    let recent = st
        .db
        .audit_rows(&adminroles::audit_scope(&st, &c.user), &AuditFilter { device: Some(d.id.clone()), limit: 15, ..Default::default() })
        .unwrap_or_default();
    let base = format!("/devices/{}", d.id);
    let body = html! {
        p.crumb { a href="/devices" { (icon_small("arrow_back")) " All devices" } }
        div.cards {
            div.card {
                h2 { (device_name(&d)) }
                p {
                    span class={ "dot" @if on { " on" } } {}
                    @if d.disabled { span.chip.err { "Disabled" } } @else if on { "Online now" } @else { "Offline, last online " (when(d.last_seen)) }
                }
                dl.kv {
                    dt { "ID" } dd.mono { (pretty_id(&d.id)) }
                    dt { "Computer name" } dd { (d.hostname) }
                    dt { "System user" } dd { (d.username) }
                    dt { "OS" } dd { (os_label(&d.os)) }
                    dt { "App version" } dd { (d.version) }
                    dt { "IP address" } dd.mono { (d.last_ip) }
                    dt { "Owner" } dd { (d.owner_name.clone().unwrap_or_else(|| "-".into())) }
                    dt { "Logged in as" } dd { (account.unwrap_or_else(|| "-".into())) }
                    dt { "First seen" } dd { (datetime(d.created)) }
                    @if !d.note.is_empty() { dt { "Note" } dd { (d.note) } }
                }
            }
            @if edit_info { div.card {
                h3 { "Name and note" }
                form method="post" action={ (base) "/info" } {
                    (view::csrf(&c.csrf))
                    div.field { label for="alias" { "Name" } input #alias type="text" name="alias" value=(d.alias) maxlength="64" placeholder=(d.hostname); }
                    div.field { label for="note" { "Note" } textarea #note name="note" maxlength="500" { (d.note) } }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            } }
            @if edit_info { div.card {
                h3 { "Username and hostname" }
                p.muted { "What the console shows instead of what the device reports. Leave a box empty to show the reported one." }
                form method="post" action={ (base) "/names" } {
                    (view::csrf(&c.csrf))
                    div.field { label for="dun" { "Username" } input #dun type="text" name="username" maxlength="64" placeholder=(d.username); }
                    div.field { label for="dhn" { "Hostname" } input #dhn type="text" name="hostname" maxlength="64" placeholder=(d.hostname); }
                    div.row.end { button.btn.tonal type="submit" { "Save" } }
                }
            } }
            (super::control::device_cards(&st, &c, &d))
            @if mine { div.card {
                h3 { "Change ID" }
                p.muted { "6 to 16 letters, digits, - or _. The device gets its new ID at once if it's online; people need the new ID to connect." }
                form method="post" action={ (base) "/change-id" } data-confirm="Change this device's ID?" {
                    (view::csrf(&c.csrf))
                    div.field { label for="nid" { "New ID" } input #nid type="text" name="new_id" required minlength="6" maxlength="16" autocapitalize="none" spellcheck="false" placeholder=(d.id); }
                    div.row.end { button.btn.tonal type="submit" { (icon("id")) "Change ID" } }
                }
            } }
            @if assign {
                div.card {
                    h3 { "Owner" }
                    p.muted { "The user who manages this device and sees it in their console. Logging in in the app sets this too." }
                    form method="post" action={ (base) "/owner" } {
                        (view::csrf(&c.csrf))
                        div.field {
                            label for="owner" { "Owner" }
                            select #owner name="owner" {
                                option value="" selected[d.owner.is_none()] { "Nobody" }
                                @for u in &users { option value=(u.name) selected[d.owner == Some(u.id)] { (u.name) } }
                            }
                        }
                        div.row.end { button.btn.tonal type="submit" { "Assign" } }
                    }
                }
            }
            @if enable || delete { div.card {
                h3 { "Access" }
                @if !enable {} @else if d.disabled {
                    p.muted { "This device is disabled: it can't connect to the server, and nobody can reach it through the server." }
                    form method="post" action={ (base) "/enable" } { (view::csrf(&c.csrf)) button.btn.tonal type="submit" { (icon("check")) "Enable" } }
                } @else {
                    p.muted { "Disabling disconnects the device and keeps it off this server until it's enabled again." }
                    form method="post" action={ (base) "/disable" } data-confirm="Disable this device? It's disconnected now." { (view::csrf(&c.csrf)) button.btn.outlined type="submit" { (icon("block")) "Disable" } }
                }
                @if delete && d.disabled {
                    p.muted { "Deleting forgets the device. If it's still running Tether it comes back with a new ID." }
                    form method="post" action={ (base) "/delete" } data-confirm="Delete this device from the server?" { (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete" } }
                } @else if delete {
                    p.muted { "To delete this device, disable it first." }
                }
            } }
        }
        h3.section { "Recent activity" }
        (audit_table("all", &recent, &RowTools { csrf: &c.csrf, notes: false, live: &Default::default(), back: "/audit" }))
    };
    page(&st, &c, Nav::Devices, &format!("Device {}", pretty_id(&d.id)), None, body)
}

pub async fn device_action(State(st): State<Shared>, c: Console, Path((id, action)): Path<(String, String)>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let a = c.actor();
    let back = format!("/devices/{id}");
    let r = match action.as_str() {
        "info" => actions::device_info(&st, &a, &id, field(&f, "alias"), field(&f, "note")).map(|_| ("Saved".to_string(), back.clone())),
        "names" => actions::device_names(&st, &a, &id, Some(field(&f, "username")), Some(field(&f, "hostname"))).map(|_| ("Saved".to_string(), back.clone())),
        "owner" => actions::device_owner(&st, &a, &id, Some(field(&f, "owner")).filter(|o| !o.is_empty())).map(|_| ("Owner saved".into(), back.clone())),
        "change-id" => actions::device_change_id(&st, &a, &id, field(&f, "new_id")).map(|n| (format!("The ID is now {}", pretty_id(&n)), format!("/devices/{n}"))),
        "disable" => actions::device_disabled(&st, &a, &id, true).map(|_| ("Device disabled".into(), back.clone())),
        "enable" => actions::device_disabled(&st, &a, &id, false).map(|_| ("Device enabled".into(), back.clone())),
        "delete" => actions::device_delete(&st, &a, &id).map(|_| (format!("Deleted {}", pretty_id(&id)), "/devices".into())),
        _ => Err("Unknown action".into()),
    };
    match r {
        Ok((msg, to)) => flash_to(&st, &c, true, &msg, &to),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

// --- users ----------------------------------------------------------------------------

/// Users pages: full admins, and admin roles with `users.view`.
pub(super) fn users_view(st: &Shared, c: &Console) -> Option<Response> {
    (!adminroles::can(st, &c.user, Perm::UsersView, On::Any)).then(|| not_found(st, c, Nav::Users, "Only admins can manage users."))
}

/// The role and group fields of the add and invite forms. A role holder adds
/// users only, in the user groups their role covers.
fn new_user_fields(st: &Shared, g: &Grants, p: Perm, prefix: &str) -> Markup {
    let ugs = st.db.user_groups().unwrap_or_default();
    let allowed = g.user_groups_for(p);
    let groups: Vec<_> = ugs.iter().filter(|x| allowed.as_ref().is_none_or(|a| a.contains(&x.id))).collect();
    html! {
        div.field {
            label for={ (prefix) "r" } { "Role" }
            select id={ (prefix) "r" } name="role" {
                option value="user" { "User: their own devices" }
                @if g.admin() { option value="admin" { "Admin: everything" } }
            }
        }
        div.field {
            label for={ (prefix) "g" } { "User group" }
            select id={ (prefix) "g" } name="group" {
                @for x in &groups { option value=(x.id) selected[x.builtin] { (x.name) } }
            }
        }
    }
}

fn group_field(f: &HashMap<String, String>) -> Option<i64> {
    field(f, "group").trim().parse().ok()
}

pub async fn users(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = users_view(&st, &c) {
        return r;
    }
    let g = Grants::of(&st, &c.user);
    let list = adminroles::visible_users(&st, &c.user);
    let (add, invite, move_group) = (g.can(Perm::UsersCreate, On::Any), g.can(Perm::UsersInvite, On::Any), g.can(Perm::UsersChangeGroup, On::Any));
    let devices = st.db.devices(&Scope::All).unwrap_or_default();
    let ugs = st.db.user_groups().unwrap_or_default();
    let default_ug = ugs.iter().find(|g| g.builtin).map(|g| g.id).unwrap_or(0);
    let ug_names: HashMap<i64, String> = ugs.into_iter().map(|g| (g.id, g.name)).collect();
    let ids = st.db.all_identities().unwrap_or_default();
    let body = html! {
        @if add { div.card {
            h3 { "Add a user" }
            p.muted { "They log in with this password once and then choose their own." }
            form.form-grid method="post" action="/users" {
                (view::csrf(&c.csrf))
                div.field { label for="nu" { "Username" } input #nu type="text" name="username" required maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false"; }
                div.field { label for="np" { "First password" } input #np type="password" name="password" required minlength="8" autocomplete="new-password"; }
                (new_user_fields(&st, &g, Perm::UsersCreate, "n"))
                div.field { label { "\u{00a0}" } button.btn type="submit" { (icon("add")) "Add user" } }
            }
        } }
        @if invite { div.card {
            h3 { "Invite by email" }
            @if invites_possible(&st) {
                p.muted { "They get a link to choose their own password. It works once, for 7 days." }
                form.form-grid method="post" action="/users/invite" {
                    (view::csrf(&c.csrf))
                    div.field { label for="iu" { "Username" } input #iu type="text" name="username" required maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false"; }
                    div.field { label for="ie" { "Email" } input #ie type="email" name="email" required maxlength="255" autocomplete="off"; }
                    (new_user_fields(&st, &g, Perm::UsersInvite, "i"))
                    div.field { label { "\u{00a0}" } button.btn type="submit" { (icon("mail")) "Send invite" } }
                }
            } @else {
                @if g.admin() {
                    p.muted { "To invite people by email, set up email and the server's public address on " a href="/settings" { "Settings" } "." }
                } @else {
                    p.muted { "To invite people by email, an admin sets up email and the server's public address first." }
                }
            }
        } }
        @if move_group { (super::control::users_bulk_bar(&st, &c.csrf)) }
        div.table-wrap {
            table {
                thead { tr { @if move_group { th.pick { span.sr { "Tick" } } } th { "User" } th { "Sign-in" } th { "Group" } th { "Role" } th { "Two-step" } th { "Devices" } th { "Last login" } th { "Status" } th {} } }
                tbody {
                    @for u in &list {
                        tr {
                            @if move_group { td.pick { input type="checkbox" name="sel" value=(u.id) form="bulk" aria-label={ "Tick " (u.name) }; } }
                            td {
                                div.row {
                                    span.avatar { (u.name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default()) }
                                    a href={ "/users/" (u.id) } { (u.name) }
                                    @if u.id == c.user.id { span.small.muted { "(you)" } }
                                }
                            }
                            td { (super::identity::sign_in_chips(u, &ids)) }
                            td { (ug_names.get(&u.group.unwrap_or(default_ug)).cloned().unwrap_or_default()) }
                            td { @if u.is_admin() { span.chip.primary { "Admin" } } @else { span.chip { "User" } } }
                            td {
                                @if u.has_2fa() { span.chip.ok { (icon_small("shield")) "On" } }
                                @else if u.email_login && u.email_verified { span.chip.ok { (icon_small("mail")) "Email" } }
                                @else { span.muted { "Off" } }
                            }
                            td { (devices.iter().filter(|d| d.owner == Some(u.id)).count()) }
                            td { (when(u.last_login)) }
                            td {
                                @if u.disabled { span.chip.err { "Disabled" } }
                                @else if u.must_change { span.chip.warn { "Must change password" } }
                                @else { span.chip.ok { "Active" } }
                            }
                            td.actions { a.btn.text.small href={ "/users/" (u.id) } { "Manage" } }
                        }
                    }
                }
            }
        }
    };
    page(&st, &c, Nav::Users, "Users", None, body)
}

pub async fn user_create(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let role = Role::parse(field(&f, "role")).unwrap_or(Role::User);
    let group = group_field(&f);
    let (st2, name, pw) = (st.clone(), field(&f, "username").to_string(), field(&f, "password").to_string());
    let user = c.user.clone();
    let ip = c.ip.clone();
    let r = tokio::task::spawn_blocking(move || {
        let a = actions::Actor { user: &user, ip: &ip, via: "console" };
        actions::create_user_in(&st2, &a, &name, &pw, role, group).map(|_| name)
    })
    .await
    .unwrap_or_else(|_| Err("server error".into()));
    match r {
        Ok(name) => flash_to(&st, &c, true, &format!("Added {name}. They choose their own password at the first login."), "/users"),
        Err(e) => flash_to(&st, &c, false, &e, "/users"),
    }
}

/// Whether the server can email invites: mail is set up and it knows its public address.
pub(super) fn invites_possible(st: &Shared) -> bool {
    crate::idp::smtp_config(st).usable() && crate::idp::public_url(st).is_some()
}

/// Email an invite link; the failure, if any, is worded for the admin.
async fn send_invite(st: &Shared, name: &str, email: &str, token: &str, by: &str) -> Result<(), String> {
    let Some(base) = crate::idp::public_url(st) else { return Err("Set the server's public address under Settings first, so the link can point to it".into()) };
    let link = format!("{base}/login/reset/{token}");
    let body = format!(
        "Hi {name},\n\n{by} invited you to their Tether server. Choose your password here:\n\n    {link}\n\nYour username is {name}. The link works once, for 7 days.\n"
    );
    let r = crate::idp::mail::send(&crate::idp::smtp_config(st), email, "You're invited to Tether", &body).await;
    if let Err(e) = &r {
        st.audit(crate::db::NewAudit {
            category: "alarm",
            action: "email_failed".into(),
            user: name.into(),
            detail: format!("invite to {}: {e}", crate::idp::mail::mask(email)),
            ..Default::default()
        });
    }
    r.map_err(|e| format!("The user was added, but the email didn't go out ({e}). Send a new invite from their page."))
}

pub async fn user_invite(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    if !invites_possible(&st) {
        return flash_to(&st, &c, false, "Set up email and the public address under Settings to send invites", "/users");
    }
    let role = Role::parse(field(&f, "role")).unwrap_or(Role::User);
    let group = group_field(&f);
    let (st2, name, email) = (st.clone(), field(&f, "username").to_string(), field(&f, "email").to_string());
    let (user, ip) = (c.user.clone(), c.ip.clone());
    let r = tokio::task::spawn_blocking(move || {
        let a = actions::Actor { user: &user, ip: &ip, via: "console" };
        actions::invite_user_in(&st2, &a, &name, &email, role, group).map(|(_, t)| (name, email, t))
    })
    .await
    .unwrap_or_else(|_| Err("server error".into()));
    match r {
        Ok((name, email, token)) => match send_invite(&st, &name, &email, &token, &c.user.name).await {
            Ok(()) => flash_to(&st, &c, true, &format!("Invited {name}. The email asks them to choose a password within 7 days."), "/users"),
            Err(e) => flash_to(&st, &c, false, &e, "/users"),
        },
        Err(e) => flash_to(&st, &c, false, &e, "/users"),
    }
}

pub async fn user(State(st): State<Shared>, c: Console, Path(id): Path<i64>) -> Response {
    if let Some(r) = users_view(&st, &c) {
        return r;
    }
    let g = Grants::of(&st, &c.user);
    let Some(u) = st.db.user(id).ok().flatten().filter(|u| g.can(Perm::UsersView, On::User(u))) else {
        return not_found(&st, &c, Nav::Users, "There's no such user.");
    };
    let may = |p: Perm| g.can(p, On::User(&u));
    let devices: Vec<Device> = st.db.devices(&Scope::User { id: u.id, name: u.name.clone() }).unwrap_or_default();
    let tokens = st.db.tokens(u.id).unwrap_or_default();
    let base = format!("/users/{}", u.id);
    let me = u.id == c.user.id;
    let body = html! {
        p.crumb { a href="/users" { (icon_small("arrow_back")) " All users" } }
        div.cards {
            div.card {
                div.row { span.avatar { (u.name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default()) } h2 { (u.name) } }
                dl.kv {
                    dt { "Role" } dd { (if u.is_admin() { "Admin" } else { "User" }) }
                    dt { "Status" } dd { (if u.disabled { "Disabled" } else if u.must_change { "Must change password at next login" } else { "Active" }) }
                    dt { "Two-step" } dd { (if u.has_2fa() { "On" } else { "Off" }) @if u.require_2fa { " (required)" } }
                    dt { "Created" } dd { (datetime(u.created)) }
                    dt { "Last login" } dd { (datetime(u.last_login)) }
                    dt { "Devices" } dd { @if devices.is_empty() { "-" } @for d in &devices { a href={ "/devices/" (d.id) } { (pretty_id(&d.id)) } " " } }
                    dt { "Tokens" } dd { (tokens.iter().filter(|t| t.kind == TokenKind::Api).count()) " API, " (tokens.iter().filter(|t| t.kind == TokenKind::Device).count()) " signed-in devices" }
                }
            }
            @if g.admin() { div.card {
                h3 { "Role" }
                form method="post" action={ (base) "/role" } {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="r" { "Role" }
                        select #r name="role" {
                            option value="user" selected[!u.is_admin()] { "User: their own devices" }
                            option value="admin" selected[u.is_admin()] { "Admin: everything" }
                        }
                    }
                    div.row.end { button.btn.tonal type="submit" { "Save role" } }
                }
            } }
            @if !adminroles::roles_line(&st, u.id).is_empty() { div.card { h3 { "Admin roles" } p { (adminroles::roles_line(&st, u.id)) } @if g.admin() { p { a.btn.text.small href="/admin-roles" { "Manage admin roles" } } } } }
            @if may(Perm::UsersChangeGroup) { (super::control::user_group_card(&st, &c.csrf, u.id, u.group)) }
            @if may(Perm::UsersChangeControlRole) && !u.is_admin() { (super::control::user_role_card(&st, &c.csrf, u.id)) }
            @if may(Perm::UsersChangeStrategy) { (super::control::user_strategy_card(&st, &c.csrf, u.id)) }
            @if may(Perm::UsersEditEmail) { (super::identity::user_card(&st, &c, &u)) }
            @if may(Perm::UsersEditPassword) { div.card {
                h3 { (if u.has_password() { "Reset password" } else { "Set a password" }) }
                p.muted { "Signs them out of the console and of every app; they choose a new password at the next login. Their API tokens keep working." }
                form method="post" action={ (base) "/password" } {
                    (view::csrf(&c.csrf))
                    div.field { label for="rp" { "Temporary password" } input #rp type="password" name="password" required minlength="8" autocomplete="new-password"; }
                    div.row.end { button.btn.tonal type="submit" { (icon("key")) "Reset password" } }
                }
            } }
            div.card {
                h3 { "Account" }
                @if may(Perm::UsersInvite) && u.last_login == 0 && !u.email.is_empty() && !u.is_ldap() && u.has_password() && !me && invites_possible(&st) {
                    p.muted { "Not logged in yet. A new invite emails a fresh link to " (crate::idp::mail::mask(&u.email)) "; the old link stops working." }
                    form method="post" action={ (base) "/invite" } { (view::csrf(&c.csrf)) p { button.btn.tonal type="submit" { (icon("mail")) "Send a new invite" } } }
                }
                @if may(Perm::UsersManage2fa) { form method="post" action={ (base) "/require-2fa" } {
                    (view::csrf(&c.csrf))
                    input type="hidden" name="on" value=(if u.require_2fa { "0" } else { "1" });
                    @if u.require_2fa {
                        p.muted { "Two-step verification is required: they can't turn it off, and until it's set up the console shows only its setup and the app can't log in." }
                        p { button.btn.outlined type="submit" { (icon("shield")) "Stop requiring two-step" } }
                    } @else {
                        p.muted { "Require two-step verification: at their next console login they must set it up before anything else." }
                        p { button.btn.tonal type="submit" { (icon("shield")) "Require two-step" } }
                    }
                } }
                @if !me && may(Perm::UsersForceLogout) {
                    p.muted { "Log out ends their console sessions and logs out every Tether app signed in to their account. Their API tokens keep working." }
                    form method="post" action={ (base) "/logout" } data-confirm="Log this user out everywhere?" {
                        (view::csrf(&c.csrf)) p { button.btn.outlined type="submit" { (icon("logout")) "Log out everywhere" } }
                    }
                }
                @if u.has_2fa() && may(Perm::UsersManage2fa) {
                    p.muted { "If they lost their authenticator and recovery codes, turn two-step verification off; they can set it up again." }
                    form method="post" action={ (base) "/reset-2fa" } data-confirm="Turn off two-step verification for this user?" {
                        (view::csrf(&c.csrf)) button.btn.outlined type="submit" { (icon("shield")) "Reset two-step" }
                    }
                }
                @if !me {
                    @if !may(Perm::UsersEnableDisable) {} @else if u.disabled {
                        form method="post" action={ (base) "/enable" } { (view::csrf(&c.csrf)) p { button.btn.tonal type="submit" { (icon("check")) "Enable" } } }
                    } @else {
                        p.muted { "Disabling signs them out and stops their tokens and logged-in apps." }
                        form method="post" action={ (base) "/disable" } data-confirm="Disable this user?" { (view::csrf(&c.csrf)) p { button.btn.outlined type="submit" { (icon("block")) "Disable" } } }
                    }
                    @if may(Perm::UsersDelete) {
                        form method="post" action={ (base) "/delete" } data-confirm="Delete this user? Their devices stay, without an owner." {
                            (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete user" }
                        }
                    }
                } @else {
                    p.muted { "This is you. Another admin can disable or delete your account." }
                }
            }
        }
    };
    page(&st, &c, Nav::Users, &format!("User {}", u.name), None, body)
}

pub async fn user_action(State(st): State<Shared>, c: Console, Path((id, action)): Path<(i64, String)>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    if let Some(r) = super::identity::admin_user_action(&st, &c, id, &action, &f) {
        return r;
    }
    let back = format!("/users/{id}");
    if action == "invite" {
        let (st2, user, ip) = (st.clone(), c.user.clone(), c.ip.clone());
        let r = tokio::task::spawn_blocking(move || {
            let a = actions::Actor { user: &user, ip: &ip, via: "console" };
            actions::reinvite_user(&st2, &a, id)
        })
        .await
        .unwrap_or_else(|_| Err("server error".into()));
        return match r {
            Ok((u, token)) => match send_invite(&st, &u.name, &u.email, &token, &c.user.name).await {
                Ok(()) => flash_to(&st, &c, true, &format!("Sent a new invite to {}", crate::idp::mail::mask(&u.email)), &back),
                Err(e) => flash_to(&st, &c, false, &e, &back),
            },
            Err(e) => flash_to(&st, &c, false, &e, &back),
        };
    }
    let (st2, user, ip, f2) = (st.clone(), c.user.clone(), c.ip.clone(), f.clone());
    let r = tokio::task::spawn_blocking(move || {
        let a = actions::Actor { user: &user, ip: &ip, via: "console" };
        match action.as_str() {
            "role" => actions::set_role(&st2, &a, id, Role::parse(field(&f2, "role")).unwrap_or(Role::User)).map(|_| ("Role saved", false)),
            "password" => actions::reset_password(&st2, &a, id, field(&f2, "password")).map(|_| ("Password reset; they choose a new one at the next login", false)),
            "reset-2fa" => actions::reset_2fa(&st2, &a, id).map(|_| ("Two-step verification is off for this user", false)),
            "require-2fa" => {
                let on = field(&f2, "on") == "1";
                actions::set_require_2fa(&st2, &a, id, on).map(|_| (if on { "Two-step verification is now required" } else { "Two-step verification is no longer required" }, false))
            }
            "logout" => actions::force_logout(&st2, &a, id).map(|_| ("Logged out everywhere", false)),
            "disable" => actions::set_user_disabled(&st2, &a, id, true).map(|_| ("User disabled", false)),
            "enable" => actions::set_user_disabled(&st2, &a, id, false).map(|_| ("User enabled", false)),
            "delete" => actions::delete_user(&st2, &a, id).map(|_| ("User deleted", true)),
            _ => Err("Unknown action".into()),
        }
    })
    .await
    .unwrap_or_else(|_| Err("server error".into()));
    match r {
        Ok((msg, gone)) => flash_to(&st, &c, true, msg, if gone { "/users" } else { &back }),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

// --- sessions --------------------------------------------------------------------------

pub async fn sessions(State(st): State<Shared>, c: Console) -> Response {
    let list = crate::api::visible_sessions(&st, &c.user);
    let now = crate::now();
    let body = html! {
        p.muted { "Sessions running now. Disconnect closes one at once (the host's app ends it); the person can connect again unless you also disable the device or the user." }
        div.table-wrap {
            @if list.is_empty() {
                div.empty { "Nobody is connected right now." }
            } @else {
                table {
                    thead { tr { th { "Device" } th { "From" } th { "User" } th { "IP address" } th { "Type" } th { "Connected" } th {} } }
                    tbody {
                        @for l in &list {
                            tr {
                                td { a.mono href={ "/devices/" (l.host_id) } { (pretty_id(&l.host_id)) } span.sub { (l.host_name) } }
                                td {
                                    @match &l.controller_id { Some(id) => { span.mono { (pretty_id(id)) } span.sub { (l.controller_name) } } None => { (l.controller_name) } }
                                }
                                td { @match &l.user { Some(u) => { span.chip.primary { (icon_small("person")) (u) } } None => { span.muted { "-" } } } }
                                td.mono { (l.ip) }
                                td {
                                    span.chip { (l.kind) }
                                    @if l.direct { " " span.chip { "LAN" } }
                                    @else if !l.relay.is_empty() && l.relay != "This server" { " " span.chip title="Relay" { (icon_small("swap")) (l.relay) } }
                                }
                                td { span title=(datetime(l.started as i64)) { (duration((now - l.started) as i64)) } }
                                td.actions {
                                    form.inline method="post" action={ "/sessions/" (l.session) "/kill" } data-confirm="Disconnect this session now?" {
                                        (view::csrf(&c.csrf))
                                        button.btn.danger.small type="submit" { (icon("link_off")) "Disconnect" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    page(&st, &c, Nav::Sessions, "Sessions", None, body)
}

pub async fn session_kill(State(st): State<Shared>, c: Console, Path(session): Path<String>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    match actions::kill_session(&st, &c.actor(), &session) {
        Ok(()) => flash_to(&st, &c, true, "Disconnected. The session closes in a moment.", "/sessions"),
        Err(e) => flash_to(&st, &c, false, &e, "/sessions"),
    }
}

// --- audit log ---------------------------------------------------------------------------

const AUDIT_TABS: [(&str, &str, &str); 5] = [
    ("conn", "Connections", "sessions"),
    ("file", "Files", "folder"),
    ("tunnel", "Tunnels", "tunnel"),
    ("alarm", "Alarms", "alarm"),
    ("console", "Console", "history"),
];

const PAGE: usize = 100;

/// The Type filter of the connection and file logs: value, label.
const CONN_TYPES: [(&str, &str); 7] = [
    ("control", "Remote control"),
    ("view", "View"),
    ("file transfer", "File transfer"),
    ("tunnel", "TCP tunnel"),
    ("terminal", "Terminal"),
    ("camera", "View camera"),
    ("not_logged_in", "Not logged in"),
];
const FILE_TYPES: [(&str, &str); 2] = [("file transfer", "File manager"), ("clipboard", "Copy and paste")];
const DAYS: [(&str, &str); 5] = [("1", "Last day"), ("7", "Last 7 days"), ("30", "Last 30 days"), ("90", "Last 90 days"), ("365", "Last year")];

/// The Authentication column: how a session got in.
fn auth_text(a: &str) -> String {
    a.split(',')
        .filter(|p| !p.is_empty())
        .map(|p| match p {
            "one_time_password" => "One-time password",
            "permanent_password" => "Permanent password",
            "two_step" => "Two-step check",
            "trusted_device" => "Trusted device",
            "accepted" => "Accepted by click",
            "switch_sides" => "Switch sides",
            other => other,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn audit_filter(q: &HashMap<String, String>, limit: usize) -> (String, AuditFilter, usize) {
    let tab = q.get("tab").filter(|t| AUDIT_TABS.iter().any(|(k, _, _)| k == t)).cloned().unwrap_or_else(|| "conn".into());
    let page: usize = q.get("page").and_then(|p| p.parse().ok()).unwrap_or(0).min(1000);
    let f = AuditFilter {
        category: Some(tab.clone()),
        q: q.get("q").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        device: q.get("device").and_then(|d| tether_proto::id::normalize(d).or(Some(d.trim().to_string()))).filter(|s| !s.is_empty()),
        since: q.get("from").and_then(|d| view::parse_date(d)),
        until: q.get("to").and_then(|d| view::parse_date(d)).map(|t| t + 86_400),
        kind: q.get("type").filter(|t| CONN_TYPES.iter().chain(FILE_TYPES.iter()).any(|(k, _)| k == t)).cloned(),
        limit,
        offset: page * limit,
    };
    let mut f = f;
    if let Some(d) = q.get("days").and_then(|d| d.parse::<i64>().ok()).filter(|d| (1..=36_500).contains(d)) {
        let since = crate::now() as i64 - d * 86_400;
        f.since = Some(f.since.map_or(since, |s| s.max(since)));
    }
    (tab, f, page)
}

fn action_chip(r: &AuditRow) -> Markup {
    let class = match r.action.as_str() {
        "accepted" | "start" | "login" | "device_login" | "upload" | "download" | "open" => "chip ok",
        "rejected" | "denied" | "login_failed" | "login_locked" | "wrong_password" | "wrong_2fa_code" | "session_kill" | "device_delete" | "user_delete" | "no_answer" => "chip err",
        "ip_whitelist" => "chip err",
        a if a.starts_with("access_attempts") || a.starts_with("login_attempts") => "chip err",
        "end" | "offline" | "logout" => "chip",
        _ => "chip primary",
    };
    html! { span class=(class) { (r.action.replace('_', " ")) } }
}

fn who(r: &AuditRow) -> Markup {
    html! {
        @if r.peer_id.is_empty() { span.muted { "-" } }
        @else if tether_proto::id::valid(&r.peer_id) { span.mono { (pretty_id(&r.peer_id)) } }
        @else { (r.peer_id) }
    }
}

fn dev(r: &AuditRow) -> Markup {
    html! {
        @if r.device_id.is_empty() { span.muted { "-" } }
        @else { a.mono href={ "/devices/" (r.device_id) } { (pretty_id(&r.device_id)) } }
    }
}

fn dash(s: &str) -> Markup {
    html! { @if s.is_empty() { span.muted { "-" } } @else { (s) } }
}

/// What the audit table may offer per row: note editing and disconnecting.
struct RowTools<'a> {
    csrf: &'a str,
    /// May they write notes (any record they can see; the server checks each).
    notes: bool,
    /// Sessions still running.
    live: &'a std::collections::HashSet<String>,
    /// Back here after a form.
    back: &'a str,
}

fn note_cell(r: &AuditRow, t: &RowTools) -> Markup {
    html! {
        @if t.notes {
            form.inline-note method="post" action={ "/audit/" (r.id) "/note" } {
                input type="hidden" name="csrf" value=(t.csrf);
                input type="hidden" name="back" value=(t.back);
                input type="text" name="note" value=(r.note) maxlength="1000" placeholder="Add a note" aria-label="Note";
                button.btn.text.small type="submit" { "Save" }
            }
        } @else {
            (dash(&r.note))
        }
    }
}

/// The audit rows as a table, with the columns that matter for `tab`.
fn audit_table(tab: &str, rows: &[AuditRow], t: &RowTools) -> Markup {
    html! {
        div.table-wrap {
            @if rows.is_empty() {
                div.empty { "Nothing recorded yet." }
            } @else {
                table {
                    thead { tr {
                        th { "Time" }
                        @match tab {
                            "conn" => { th { "Event" } th { "Device" } th { "From" } th { "User" } th { "IP address" } th { "Authentication" } th { "Details" } th { "Duration" } th { "Note" } th {} }
                            "file" => { th { "Direction" } th { "Via" } th { "Device" } th { "From" } th { "User" } th { "Path" } th { "Size" } }
                            "tunnel" => { th { "Device" } th { "From" } th { "User" } th { "IP address" } th { "Target" } }
                            "alarm" => { th { "Alarm" } th { "Device" } th { "User" } th { "IP address" } th { "Details" } }
                            "console" => { th { "Action" } th { "User" } th { "IP address" } th { "Device" } th { "Details" } }
                            _ => { th { "Kind" } th { "Event" } th { "From" } th { "User" } th { "Details" } }
                        }
                    } }
                    tbody {
                        @for r in rows {
                            tr {
                                td { (when(r.ts)) }
                                @match tab {
                                    "conn" => {
                                        td { (action_chip(r)) } td { (dev(r)) } td { (who(r)) } td { (dash(&r.user)) } td.mono { (r.ip) }
                                        td { (dash(&auth_text(&r.auth))) }
                                        td.wrap { (r.detail) } td { @if let Some(s) = r.seconds { (duration(s)) } }
                                        td { (note_cell(r, t)) }
                                        td {
                                            @if r.action == "start" && !r.session.is_empty() && t.live.contains(&r.session) {
                                                form method="post" action={ "/sessions/" (r.session) "/kill" } {
                                                    input type="hidden" name="csrf" value=(t.csrf);
                                                    button.btn.text.small.danger type="submit" { "Disconnect" }
                                                }
                                            }
                                        }
                                    }
                                    "file" => {
                                        td { span class={ "chip" @if r.action == "upload" { " primary" } } { @if r.action == "upload" { "To device" } @else { "From device" } } }
                                        td { @if r.kind == "clipboard" { "Copy and paste" } @else { "File manager" } }
                                        td { (dev(r)) } td { (who(r)) } td { (dash(&r.user)) }
                                        td.wrap.mono { (r.detail) } td { @if let Some(s) = r.size { (size(s)) } }
                                    }
                                    "tunnel" => {
                                        td { (dev(r)) } td { (who(r)) } td { (dash(&r.user)) } td.mono { (r.ip) } td.mono { (r.detail) }
                                    }
                                    "alarm" => {
                                        td { (action_chip(r)) } td { (dev(r)) } td { (dash(&r.user)) } td.mono { (r.ip) } td.wrap { (r.detail) }
                                    }
                                    "console" => {
                                        td { (action_chip(r)) } td { (dash(&r.user)) } td.mono { (r.ip) } td { (dev(r)) } td.wrap { (r.detail) }
                                    }
                                    _ => {
                                        td { span.chip { (r.category) } } td { (action_chip(r)) } td { (who(r)) } td { (dash(&r.user)) } td.wrap { (r.detail) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Query string for the audit page with one parameter changed.
fn audit_link(q: &HashMap<String, String>, set: &[(&str, String)]) -> String {
    let mut m: Vec<(String, String)> = q.iter().filter(|(k, v)| !v.is_empty() && !set.iter().any(|(s, _)| s == k)).map(|(k, v)| (k.clone(), v.clone())).collect();
    for (k, v) in set {
        if !v.is_empty() {
            m.push((k.to_string(), v.clone()));
        }
    }
    m.sort();
    let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
    m.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

pub async fn audit(State(st): State<Shared>, c: Console, Query(q): Q) -> Response {
    let (tab, f, page_no) = audit_filter(&q, PAGE + 1);
    let scope = adminroles::audit_scope(&st, &c.user);
    let all = matches!(scope, Scope::All);
    let mut rows = st.db.audit_rows(&scope, &f).unwrap_or_default();
    let more = rows.len() > PAGE;
    rows.truncate(PAGE);
    let get = |k: &str| q.get(k).cloned().unwrap_or_default();
    let live: std::collections::HashSet<String> = st.hub.live_sessions().into_iter().map(|l| l.session).collect();
    let back = format!("/audit?{}", audit_link(&q, &[]));
    let g = adminroles::Grants::of(&st, &c.user);
    let tools = RowTools { csrf: &c.csrf, notes: g.global(adminroles::Perm::AuditsEdit) || g.can(adminroles::Perm::AuditsEdit, adminroles::On::Any), live: &live, back: &back };
    let types: &[(&str, &str)] = match tab.as_str() {
        "conn" => &CONN_TYPES,
        "file" => &FILE_TYPES,
        _ => &[],
    };
    let top = if tab == "file" { st.db.top_files(&scope, 30, 10).unwrap_or_default() } else { Vec::new() };
    let csv = format!("/audit.csv?{}", audit_link(&q, &[("tab", tab.clone()), ("page", String::new())]));
    let actions = html! { a.btn.tonal href=(csv) { (icon("download")) "Export CSV" } };
    let body = html! {
        nav.tabs {
            @for (k, label, ic) in AUDIT_TABS {
                a class={ @if tab == k { "on" } } href={ "/audit?" (audit_link(&q, &[("tab", k.to_string()), ("page", String::new())])) } { (icon_small(ic)) (label) }
            }
        }
        form.filters.compact method="get" action="/audit" {
            input type="hidden" name="tab" value=(tab);
            div.field.grow { label for="q" { "Search" } input #q type="search" name="q" value=(get("q")) placeholder="User, IP, path, details..."; }
            div.field { label for="d" { "Device" } input #d type="text" name="device" value=(get("device")) placeholder="ID"; }
            @if !types.is_empty() {
                div.field { label for="type" { "Type" } select #type name="type" {
                    option value="" { "All" }
                    @for (k, label) in types { option value=(k) selected[get("type") == *k] { (label) } }
                } }
            }
            div.field { label for="days" { "Period" } select #days name="days" {
                option value="" { "Any time" }
                @for (k, label) in DAYS { option value=(k) selected[get("days") == k] { (label) } }
            } }
            div.field { label for="from" { "From" } input #from type="date" name="from" value=(get("from")); }
            div.field { label for="to" { "To" } input #to type="date" name="to" value=(get("to")); }
            button.btn.tonal type="submit" { (icon("search")) "Filter" }
        }
        @if !top.is_empty() {
            details.card.top-files {
                summary { (icon_small("folder")) "Most copied files, last 30 days" }
                table {
                    thead { tr { th { "Path" } th { "Times" } th { "Total size" } } }
                    tbody { @for (p, n, b) in &top { tr { td.wrap.mono { (p) } td { (n) } td { (size(*b)) } } } }
                }
            }
        }
        (audit_table(&tab, &rows, &tools))
        div.row.end {
            @if page_no > 0 { a.btn.text href={ "/audit?" (audit_link(&q, &[("page", (page_no - 1).to_string())])) } { "Newer" } }
            @if more { a.btn.text href={ "/audit?" (audit_link(&q, &[("page", (page_no + 1).to_string())])) } { "Older" } }
        }
        p.small.muted { "Times are in UTC. " @if !all { "You see records about your own devices and your own account." } }
    };
    page(&st, &c, Nav::Audit, "Audit log", Some(actions), body)
}

pub async fn audit_note(State(st): State<Shared>, c: Console, Path(id): Path<i64>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    // Back to the same audit page (only a path on this server).
    let back = f.get("back").filter(|b| b.starts_with("/audit?") && !b.contains("//") && !b.contains('\\')).cloned().unwrap_or_else(|| "/audit".into());
    match actions::set_audit_note(&st, &c.actor(), id, f.get("note").map(String::as_str).unwrap_or("")) {
        Ok(()) => flash_to(&st, &c, true, "Note saved.", &back),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

/// One CSV field: quoted, and with a leading quote mark on anything a
/// spreadsheet would run as a formula.
fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub async fn audit_csv(State(st): State<Shared>, c: Console, Query(q): Q) -> Response {
    let (tab, mut f, _) = audit_filter(&q, 10_000);
    f.offset = 0;
    let rows = st.db.audit_rows(&adminroles::audit_scope(&st, &c.user), &f).unwrap_or_default();
    let mut out = String::from("time_utc,category,event,type,device,from,user,ip,session,authentication,details,seconds,bytes,note\r\n");
    for r in &rows {
        let cols = [
            datetime(r.ts),
            r.category.clone(),
            r.action.clone(),
            r.kind.clone(),
            r.device_id.clone(),
            r.peer_id.clone(),
            r.user.clone(),
            r.ip.clone(),
            r.session.clone(),
            auth_text(&r.auth),
            r.detail.clone(),
            r.seconds.map(|s| s.to_string()).unwrap_or_default(),
            r.size.map(|s| s.to_string()).unwrap_or_default(),
            r.note.clone(),
        ];
        out.push_str(&cols.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    let name = format!("attachment; filename=\"tether-audit-{tab}.csv\"");
    (
        [(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, name)],
        out,
    )
        .into_response()
}

// --- my account ------------------------------------------------------------------------------

fn password_card(c: &Console, forced: bool) -> Markup {
    html! {
        div.card {
            h3 { "Change password" }
            @if forced { p.muted { "Choose your own password before you go on. At least 8 characters." } }
            form method="post" action="/account/password" {
                (view::csrf(&c.csrf))
                div.field { label for="cur" { "Current password" } input #cur type="password" name="current" required autocomplete="current-password" autofocus[forced]; }
                div.field { label for="new" { "New password" } input #new type="password" name="new" required minlength="8" autocomplete="new-password"; }
                div.field { label for="new2" { "New password again" } input #new2 type="password" name="new2" required minlength="8" autocomplete="new-password"; }
                div.row.end { button.btn type="submit" { "Change password" } }
            }
        }
    }
}

pub async fn password_form(State(st): State<Shared>, c: Console) -> Response {
    let forced = c.user.must_change;
    let body = html! {
        @if forced {
            div.banner.info { (icon("key")) span { "Welcome, " (c.user.name) ". Your password was set by someone else, so please choose a new one now." } }
        }
        div.narrow { (password_card(&c, forced)) }
    };
    page(&st, &c, Nav::Account, "Change password", None, body)
}

pub async fn password_submit(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let back = if c.user.must_change { "/account/password" } else { "/account" };
    let (cur, new, new2) = (field(&f, "current").to_string(), field(&f, "new").to_string(), field(&f, "new2").to_string());
    if new != new2 {
        return flash_to(&st, &c, false, "The two new passwords don't match", back);
    }
    if let Some(p) = auth::password_problem(&new) {
        return flash_to(&st, &c, false, p, back);
    }
    if new == cur {
        return flash_to(&st, &c, false, "Choose a password different from the current one", back);
    }
    if login::locked(&st, &c.user.name, &c.ip) {
        return flash_to(&st, &c, false, login::LOCKED, back);
    }
    let user = c.user.clone();
    let ok = tokio::task::spawn_blocking(move || {
        if !auth::verify_password(&user.pw_hash, &cur) {
            return None;
        }
        Some(auth::hash_password(&new))
    })
    .await
    .ok()
    .flatten();
    let Some(h) = ok else {
        crate::login::failed(&st, &c.user.name, &c.ip, "wrong current password", "console password change");
        return flash_to(&st, &c, false, "The current password is wrong", back);
    };
    if st.db.set_password(c.user.id, &h, false).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", back);
    }
    // Sign out everywhere else.
    let _ = st.db.delete_web_sessions(c.user.id, Some(&c.sess));
    st.audit(crate::db::NewAudit { category: "console", action: "password_change".into(), user: c.user.name.clone(), ip: c.ip.clone(), detail: "console".into(), ..Default::default() });
    // The first admin's generated password isn't needed on disk any more.
    let initial = st.cfg.data_dir.join(crate::INITIAL_PASSWORD_FILE);
    if c.user.is_admin() && initial.exists() {
        let _ = std::fs::remove_file(&initial);
    }
    flash_to(&st, &c, true, "Password changed", if c.user.must_change { "/" } else { "/account" })
}

fn tokens_cards(c: &Console, tokens: &[crate::db::Token]) -> Markup {
    let api: Vec<_> = tokens.iter().filter(|t| t.kind == TokenKind::Api).collect();
    let devs: Vec<_> = tokens.iter().filter(|t| t.kind == TokenKind::Device).collect();
    let now = crate::now() as i64;
    let revoke = |id: i64, what: &str| {
        html! {
            form.inline method="post" action={ "/account/tokens/" (id) "/revoke" } data-confirm=(format!("Revoke this {what}?")) {
                (view::csrf(&c.csrf))
                button.btn.danger-text.small type="submit" { "Revoke" }
            }
        }
    };
    html! {
        div.card {
            h3 { "API tokens" }
            p.muted { "For scripts and tools using the REST API: send " code { "Authorization: Bearer tth_..." } ". A token can do what you can." }
            form.filters.compact method="post" action="/account/token" {
                (view::csrf(&c.csrf))
                div.field.grow { label for="tn" { "Name" } input #tn type="text" name="name" required maxlength="64" placeholder="e.g. backup script"; }
                div.field {
                    label for="te" { "Expires" }
                    select #te name="days" { option value="30" { "In 30 days" } option value="90" selected { "In 90 days" } option value="365" { "In a year" } option value="" { "Never" } }
                }
                button.btn.tonal type="submit" { (icon("add")) "New token" }
                details.grow {
                    summary { "Permissions (default: everything you can do)" }
                    div.form-grid {
                        @for (key, label) in crate::scopes::AREAS {
                            div.field {
                                label for={ "sc-" (key) } { (label) }
                                select id={ "sc-" (key) } name={ "scope_" (key) } {
                                    option value="rw" selected { "Read and write" }
                                    option value="r" { "Read only" }
                                    option value="none" { "No access" }
                                }
                            }
                        }
                    }
                }
            }
            @if api.is_empty() { p.muted { "No API tokens." } } @else {
                div.table-wrap { table {
                    thead { tr { th { "Name" } th { "Token" } th { "Created" } th { "Expires" } th { "Last used" } th {} } }
                    tbody { @for t in &api { tr {
                        td { (t.name) span.sub { (crate::scopes::describe(t.scopes.as_deref())) } }
                        td.mono { (t.hint) "…" }
                        td { (when(t.created)) }
                        td { @match t.expires { Some(e) if e <= now => { span.chip.err { "Expired" } } Some(e) => { span title=(datetime(e)) { (datetime(e).split(' ').next().unwrap_or("").to_string()) } } None => { "Never" } } }
                        td { (when(t.last_used)) }
                        td.actions { (revoke(t.id, "token")) }
                    } } }
                } }
            }
        }
        div.card {
            h3 { "Signed-in devices" }
            p.muted { "Tether apps logged in to your account (Settings › Account). Revoking logs the app out and stops managing that device." }
            @if devs.is_empty() { p.muted { "No apps are logged in." } } @else {
                div.table-wrap { table {
                    thead { tr { th { "Device" } th { "ID" } th { "Logged in" } th { "Last used" } th {} } }
                    tbody { @for t in &devs { tr {
                        td { (t.name) }
                        td { @match &t.device_id { Some(d) => { a.mono href={ "/devices/" (d) } { (pretty_id(d)) } } None => { span.muted { "-" } } } }
                        td { (when(t.created)) }
                        td { (when(t.last_used)) }
                        td.actions { (revoke(t.id, "login")) }
                    } } }
                } }
            }
        }
    }
}

fn two_step_card(st: &Shared, c: &Console) -> Markup {
    let pending = st.db.totp_pending(c.user.id).ok().flatten();
    html! {
        div.card {
            h3 { "Two-step verification" }
            @if c.user.has_2fa() {
                p { span.chip.ok { (icon_small("shield")) "On" } " " span.muted { (st.db.recovery_left(c.user.id).unwrap_or(0)) " recovery codes left" } }
                @if c.user.has_password() {
                    p.muted { "Logins ask for a code from your authenticator app. Enter your password to make new recovery codes or turn it off." }
                } @else {
                    p.muted { "Sign-ins ask for a code from your authenticator app. Enter a code from it to make new recovery codes or turn it off." }
                }
                form method="post" action="/account/2fa-off" {
                    (view::csrf(&c.csrf))
                    @if c.user.has_password() {
                        div.field { label for="pw2" { "Password" } input #pw2 type="password" name="password" required autocomplete="current-password"; }
                    } @else {
                        div.field { label for="pw2" { "Code from the app" } input.code #pw2 type="text" name="code" required inputmode="numeric" autocomplete="one-time-code" maxlength="16"; }
                    }
                    div.row {
                        button.btn.tonal type="submit" formaction="/account/recovery" { "New recovery codes" }
                        button.btn.outlined type="submit" { "Turn off" }
                    }
                }
            } @else if let Some(secret) = &pending {
                @let uri = auth::otpauth_uri("Tether", &c.user.name, secret);
                p.muted { "Scan this with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Aegis...), then type the code it shows." }
                div.row {
                    div.qr { (PreEscaped(auth::qr_svg(&uri))) }
                    div.grow1 {
                        p.small.muted { "Or type this key:" }
                        p.secret #totp-key { (secret.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join(" ")) }
                    }
                }
                form method="post" action="/account/2fa-confirm" {
                    (view::csrf(&c.csrf))
                    div.field { label for="tc" { "Code from the app" } input.code #tc type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus; }
                    div.row.end {
                        button.btn.text type="submit" formaction="/account/2fa-cancel" formnovalidate { "Cancel" }
                        button.btn type="submit" { "Turn on" }
                    }
                }
            } @else {
                p { span.chip { "Off" } }
                @if c.user.require_2fa {
                    p { strong { "Your admin requires two-step verification." } " Set it up to use the rest of the console and to log in from the app." }
                }
                p.muted { "Ask for a code from an authenticator app at every login, so a stolen password isn't enough." }
                form method="post" action="/account/2fa-start" { (view::csrf(&c.csrf)) button.btn type="submit" { (icon("shield")) "Set up" } }
            }
        }
    }
}

fn account_body(st: &Shared, c: &Console, extra: Option<Markup>) -> Markup {
    let tokens = st.db.tokens(c.user.id).unwrap_or_default();
    html! {
        @if let Some(e) = extra { (e) }
        div.cards {
            div.card {
                div.row { span.avatar { (c.user.name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default()) } h2 { (c.user.name) } }
                dl.kv {
                    dt { "Role" } dd { (if c.user.is_admin() { "Admin" } else { "User" }) }
                    @let roles = adminroles::roles_line(st, c.user.id);
                    @if !c.user.is_admin() && !roles.is_empty() { dt { "Admin roles" } dd { (roles) } }
                    dt { "Last login" } dd { (datetime(c.user.last_login)) }
                    dt { "Member since" } dd { (datetime(c.user.created)) }
                }
            }
            (two_step_card(st, c))
            @if c.user.has_password() && !c.user.is_ldap() { (password_card(c, false)) } @else { (super::identity::no_password_card(st, &c.user)) }
            (super::identity::account_cards(st, c))
        }
        (tokens_cards(c, &tokens))
    }
}

pub async fn account(State(st): State<Shared>, c: Console, Query(q): Q) -> Response {
    let body = account_body(&st, &c, None);
    if q.get("m").map(String::as_str) == Some("linked") && c.flash.is_none() {
        return page_with(&st, &c, Nav::Account, "My account", Flash { ok: true, text: "Account linked: you can sign in with it now".into() }, body);
    }
    page(&st, &c, Nav::Account, "My account", None, body)
}

fn codes_box(codes: &[String]) -> Markup {
    html! {
        div.card.outlined {
            h3 { "Your recovery codes" }
            p.muted { "Each works once, instead of a code from the app, if you lose your phone. Save them somewhere safe now: they aren't shown again." }
            div.codes #codes { @for c in codes { span { (c) } } }
            p { button.btn.tonal type="button" data-copy="codes" { (icon("copy")) "Copy" } }
        }
    }
}

pub async fn account_action(State(st): State<Shared>, c: Console, Path(action): Path<String>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let audit = |action: &str, detail: &str| {
        st.audit(crate::db::NewAudit { category: "console", action: action.into(), user: c.user.name.clone(), ip: c.ip.clone(), detail: detail.into(), ..Default::default() })
    };
    if let Some(r) = super::identity::account_action(&st, &c, &action, &f).await {
        return r;
    }
    let check_pw = |pw: String| {
        let h = c.user.pw_hash.clone();
        tokio::task::spawn_blocking(move || auth::verify_password(&h, &pw))
    };
    match action.as_str() {
        "2fa-start" => {
            if c.user.has_2fa() {
                return Redirect::to("/account").into_response();
            }
            let _ = st.db.set_totp_pending(c.user.id, Some(&auth::new_totp_secret()));
            Redirect::to("/account").into_response()
        }
        "2fa-cancel" => {
            let _ = st.db.set_totp_pending(c.user.id, None);
            Redirect::to("/account").into_response()
        }
        "2fa-confirm" => {
            let Some(secret) = st.db.totp_pending(c.user.id).ok().flatten() else { return Redirect::to("/account").into_response() };
            if crate::login::locked(&st, &c.user.name, &c.ip) {
                return flash_to(&st, &c, false, crate::login::LOCKED, "/account");
            }
            let Some(step) = auth::totp_verify(&secret, field(&f, "code"), crate::now(), 0) else {
                crate::login::failed(&st, &c.user.name, &c.ip, "wrong code while turning on two-step", "console");
                return flash_to(&st, &c, false, "That code didn't match. Check the phone's clock and try the next code.", "/account");
            };
            let codes = auth::new_recovery_codes();
            let hashes: Vec<String> = codes.iter().map(|c| auth::hash_token(&auth::normalize_recovery(c))).collect();
            if st.db.set_totp(c.user.id, Some(&secret), step as i64, &hashes).is_err() {
                return flash_to(&st, &c, false, "The server couldn't save it", "/account");
            }
            audit("2fa_enable", "console");
            let mut c2 = Console { user: st.db.user(c.user.id).ok().flatten().unwrap_or(c.user.clone()), ..c };
            c2.flash = None;
            let body = account_body(&st, &c2, Some(codes_box(&codes)));
            page_with(&st, &c2, Nav::Account, "My account", Flash { ok: true, text: "Two-step verification is on".into() }, body)
        }
        "2fa-off" | "recovery" => {
            if !c.user.has_2fa() {
                return Redirect::to("/account").into_response();
            }
            if action == "2fa-off" && c.user.require_2fa {
                return flash_to(&st, &c, false, "Your admin requires two-step verification, so it stays on", "/account");
            }
            if crate::login::locked(&st, &c.user.name, &c.ip) {
                return flash_to(&st, &c, false, crate::login::LOCKED, "/account");
            }
            let ok = if c.user.has_password() {
                check_pw(field(&f, "password").to_string()).await.unwrap_or(false)
            } else {
                // Single sign-on users have no password: a code from the app.
                crate::login::check_code(&st, &c.user, field(&f, "code"))
            };
            if !ok {
                crate::login::failed(&st, &c.user.name, &c.ip, "wrong password or code", "console two-step settings");
                return flash_to(&st, &c, false, if c.user.has_password() { "Wrong password" } else { "Wrong code" }, "/account");
            }
            if action == "2fa-off" {
                let _ = st.db.set_totp(c.user.id, None, 0, &[]);
                audit("2fa_disable", "console");
                return flash_to(&st, &c, true, "Two-step verification is off", "/account");
            }
            let codes = auth::new_recovery_codes();
            let hashes: Vec<String> = codes.iter().map(|c| auth::hash_token(&auth::normalize_recovery(c))).collect();
            let _ = st.db.replace_recovery_codes(c.user.id, &hashes);
            audit("recovery_codes_new", "console");
            let body = account_body(&st, &c, Some(codes_box(&codes)));
            page_with(&st, &c, Nav::Account, "My account", Flash { ok: true, text: "New recovery codes made; the old ones no longer work".into() }, body)
        }
        "token" => {
            let days = field(&f, "days").parse::<i64>().ok();
            // No permission fields (an old form): full access.
            let scopes = if crate::scopes::AREAS.iter().any(|(k, _)| f.contains_key(&format!("scope_{k}"))) {
                let m = crate::scopes::AREAS
                    .iter()
                    .map(|(k, _)| (*k, crate::scopes::Level::parse(f.get(&format!("scope_{k}")).map(String::as_str).unwrap_or("none"))))
                    .collect();
                crate::scopes::format(&m)
            } else {
                None
            };
            match actions::create_api_token(&st, &c.actor(), field(&f, "name"), days, scopes.as_deref()) {
                Ok(token) => {
                    let shown = html! {
                        div.card.outlined {
                            h3 { "Your new API token" }
                            p.muted { "Copy it now: it isn't shown again. Only its hash is kept on the server." }
                            p.secret #new-token { (token) }
                            p { button.btn.tonal type="button" data-copy="new-token" { (icon("copy")) "Copy" } }
                        }
                    };
                    let body = account_body(&st, &c, Some(shown));
                    page_with(&st, &c, Nav::Account, "My account", Flash { ok: true, text: "Token created".into() }, body)
                }
                Err(e) => flash_to(&st, &c, false, &e, "/account"),
            }
        }
        _ => flash_to(&st, &c, false, "Unknown action", "/account"),
    }
}

pub async fn token_revoke(State(st): State<Shared>, c: Console, Path(id): Path<i64>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    match actions::revoke_token(&st, &c.actor(), id) {
        Ok(()) => flash_to(&st, &c, true, "Revoked", "/account"),
        Err(e) => flash_to(&st, &c, false, &e, "/account"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::FromRequestParts;

    fn console(st: &Shared, id: i64) -> Console {
        Console { user: st.db.user(id).unwrap().unwrap(), sess: String::new(), csrf: "c".into(), flash: None, ip: "127.0.0.1".into(), https: false }
    }

    fn form(v: &[(&str, &str)]) -> HashMap<String, String> {
        v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn expires(st: &Shared) -> i64 {
        st.db.0.lock().unwrap().query_row("SELECT expires FROM web_sessions", [], |r| r.get(0)).unwrap()
    }

    /// The half-signed-in session (password done, code still to type) lasts
    /// five minutes, whatever pages are opened meanwhile.
    #[tokio::test]
    async fn second_step_sessions_end_after_five_minutes() {
        let st = crate::test_state();
        let uid = st.db.create_user("ana", "h", Role::User, false).unwrap();
        let cookie = super::super::start_session(&st, uid, "2fa", super::super::SECOND_STEP_TTL, "1.2.3.4", false, None).unwrap();
        let pair = cookie.to_str().unwrap().split(';').next().unwrap().to_string();
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, pair.parse().unwrap());
        let limit = crate::now() as i64 + super::super::SECOND_STEP_TTL;
        login_form(State(st.clone()), headers.clone(), Query(HashMap::new())).await;
        assert!(expires(&st) <= limit, "the login page doesn't stretch it");
        let (mut parts, _) = axum::http::Request::builder().uri("/devices").header(header::COOKIE, &pair).body(()).unwrap().into_parts();
        assert!(Console::from_request_parts(&mut parts, &st).await.is_err());
        assert!(expires(&st) <= limit, "nor does a console page");
        assert!(super::super::second_step(&st, &headers).is_some());
        // Six minutes in, it's over, even if it was pushed out somehow.
        st.db.0.lock().unwrap().execute("UPDATE web_sessions SET created=created-360, expires=expires+600", []).unwrap();
        assert!(super::super::second_step(&st, &headers).is_none());
    }

    /// While a user is locked out, their password can't be tried through
    /// the account forms either.
    #[tokio::test]
    async fn locked_accounts_cant_use_the_password_forms() {
        let st = crate::test_state();
        let pw = auth::random_password();
        let pw = pw.as_str();
        let uid = st.db.create_user("ana", &auth::hash_password(pw), Role::User, false).unwrap();
        for _ in 0..auth::USER_MAX_FAILS {
            login::failed(&st, "ana", "9.9.9.9", "test", "test");
        }
        assert!(login::locked(&st, "ana", "127.0.0.1"));
        let f = form(&[("csrf", "c"), ("current", pw), ("new", "a brand new password"), ("new2", "a brand new password")]);
        password_submit(State(st.clone()), console(&st, uid), axum::Form(f)).await;
        assert!(auth::verify_password(&st.db.user(uid).unwrap().unwrap().pw_hash, pw), "unchanged while locked");
        st.db.set_totp(uid, Some("JBSWY3DPEHPK3PXP"), 0, &[]).unwrap();
        account_action(State(st.clone()), console(&st, uid), Path("2fa-off".into()), axum::Form(form(&[("csrf", "c"), ("password", pw)]))).await;
        assert!(st.db.user(uid).unwrap().unwrap().has_2fa(), "still on while locked");
    }

    #[tokio::test]
    async fn huge_numbers_in_queries() {
        let st = crate::test_state();
        let uid = st.db.create_user("boss", "h", Role::Admin, false).unwrap();
        st.db.register("u1", &auth::random_secret(), &[0; 32], "pc", "linux", "x", "0.1", "1.2.3.4").unwrap();
        let q = HashMap::from([("offline_days".to_string(), i64::MAX.to_string())]);
        assert_eq!(devices(State(st.clone()), console(&st, uid), Query(q)).await.status(), 200);
        let q = HashMap::from([("from".to_string(), "99999999999999999-01-01".to_string()), ("to".to_string(), "-99999999999999999-01-01".to_string())]);
        assert_eq!(audit(State(st.clone()), console(&st, uid), Query(q)).await.status(), 200);
    }

    #[test]
    fn percent_search() {
        assert!(search_match("lap", "My-Laptop"));
        assert!(search_match("my%top", "my-laptop"));
        assert!(search_match("%top", "laptop"));
        assert!(!search_match("%top", "laptops"));
        assert!(search_match("l%p%p", "laptop-p"));
        assert!(!search_match("lap%", "my-laptop"));
        assert!(search_match("%", "anything"));
    }
    #[test]
    fn csv_escapes() {
        assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_field("=cmd()"), "\"'=cmd()\"");
        assert_eq!(csv_field("plain"), "\"plain\"");
            }
}
