//! Settings (admins): the console's public address, single sign-on
//! providers (OpenID Connect, GitHub), LDAP / Active Directory and email
//! (SMTP, the test email and the emailed login code policy).
//!
//! Secrets (client secrets, the LDAP bind password, the SMTP password) are
//! never shown back: their boxes are empty, say whether one is stored, and
//! keep the stored one when left empty.

use super::{
    check_csrf, field, flash_to,
    pages::{not_found, page},
    view::{self, icon, icon_small, Nav},
    Console, Form,
};
use crate::{
    db::NewAudit,
    idp::{
        self, ldap, mail, oidc,
        store::{Kind, Provider, ProviderInput},
    },
    Shared,
};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use maud::{html, Markup};
use std::collections::HashMap;

pub(super) fn admins(st: &Shared, c: &Console) -> Option<Response> {
    (!c.user.is_admin()).then(|| not_found(st, c, Nav::Settings, "Only admins can see this page."))
}

fn audit(st: &Shared, c: &Console, action: &str, detail: String) {
    st.audit(NewAudit { category: "console", action: action.into(), user: c.user.name.clone(), ip: c.ip.clone(), detail, ..Default::default() });
}

const TABS: [(&str, &str, &str); 7] = [
    ("/settings", "General", "settings"),
    ("/settings/sso", "Single sign-on", "login"),
    ("/settings/ldap", "LDAP", "users"),
    ("/settings/email", "Email", "mail"),
    ("/settings/relays", "Relays", "swap"),
    ("/settings/clients", "Custom clients", "download"),
    ("/settings/web", "Web client", "desktop"),
];

pub(super) fn tabs(on: &str) -> Markup {
    html! {
        nav.tabs {
            @for (href, label, ic) in TABS {
                a class={ @if href == on { "on" } } href=(href) { (icon_small(ic)) (label) }
            }
        }
    }
}

pub(super) fn on_off(on: bool) -> Markup {
    html! { @if on { span.chip.ok { "On" } } @else { span.chip { "Off" } } }
}

pub(super) fn checked(f: &HashMap<String, String>, k: &str) -> bool {
    !field(f, k).is_empty()
}

/// The stored secret's box: empty, saying whether one is stored.
fn secret_field(id: &str, name: &str, label: &str, set: bool, help: &str) -> Markup {
    html! {
        div.field {
            label for=(id) { (label) }
            input id=(id) type="password" name=(name) autocomplete="new-password" placeholder=(if set { "Stored. Leave empty to keep it" } else { "" });
            @if !help.is_empty() { span.help { (help) } }
        }
    }
}

// --- general --------------------------------------------------------------------------

pub async fn general(State(st): State<Shared>, c: Console, headers: HeaderMap) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let setting = idp::public_url_setting(&st);
    let effective = idp::public_url(&st);
    let providers = st.db.providers().unwrap_or_default();
    let ldap = idp::ldap_config(&st);
    let smtp = idp::smtp_config(&st);
    let body = html! {
        (tabs("/settings"))
        div.cards {
            div.card {
                h3 { "Public web address" }
                p.muted { "The address people open this console at. Emailed links (password resets) and sign-in redirects use it." }
                form method="post" action="/settings" {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="pu" { "Address" }
                        input #pu type="text" name="public_url" value=(setting) placeholder="https://remote.example.com" maxlength="200" spellcheck="false";
                        span.help {
                            @match (&effective, setting.is_empty()) {
                                (Some(e), true) => { "Empty: " code { (e) } " from TETHER_PUBLIC_URL is used." }
                                (None, _) => { "Empty: sign-in redirects use the address each request came to (" code { (idp::web_base(&st, &headers)) } " now), and password reset emails are off." }
                                _ => { "" }
                            }
                        }
                    }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Log retention" }
                p.muted { "How long the audit log keeps connections, file transfers, alarms and console actions. Older entries are deleted every hour." }
                form method="post" action="/settings/retention" {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="lr" { "Days to keep" }
                        input #lr type="number" name="days" min="0" max="3650" value=(st.log_retention_days());
                        span.help { "0 keeps everything." }
                    }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Alarm emails" }
                p.muted { "Who gets an email when the server raises an alarm: wrong passwords or codes on a device, an address outside a device's IP whitelist, or many failed logins. The same alarm is emailed at most once every 10 minutes. Email has to be set up under Email." }
                form method="post" action="/settings/alarms" {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="am" { "Send alarms to" }
                        input #am type="text" name="emails" value=(crate::alarms::recipients(&st).join(", ")) placeholder="security@example.com, admin@example.com";
                        span.help { "Addresses separated by commas. Empty sends none." }
                    }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Address books" }
                p.muted { "Users who aren't admins can share their shared address books with their own user group and the users in it. Tick this to let them share with other groups, other users and everyone too." }
                form method="post" action="/settings/books" {
                    (view::csrf(&c.csrf))
                    label.check { input type="checkbox" name="other_groups" value="1" checked[crate::policy::share_other_groups(&st)]; " Allow non-admins to share address books with other groups" }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Two-step verification expiry" }
                p.muted { "Apps stay logged in. For users with two-step verification (an authenticator or emailed codes), an app's login ends after this many days and the app logs in again, code included. Console sessions end within 7 days anyway." }
                form method="post" action="/settings/twofa" {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="tfa" { "Ask for the two-step code again after (days)" }
                        input #tfa type="number" name="days" min="0" max="3650" value=(crate::login::twofa_expiry_days(&st));
                        span.help { "0 never asks again. RustDesk's default is 180." }
                    }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Ways to sign in" }
                dl.kv {
                    dt { "Password" } dd { (on_off(true)) }
                    dt { "Single sign-on" } dd { @if providers.iter().any(|p| p.enabled) { span.chip.ok { (providers.iter().filter(|p| p.enabled).count()) " on" } } @else { span.chip { "None" } } }
                    dt { "LDAP" } dd { (on_off(ldap.enabled)) }
                    dt { "Email" } dd { (on_off(smtp.usable())) }
                    dt { "Emailed login codes" } dd { @if idp::email_login_required(&st) { span.chip.ok { "Everyone" } } @else { span.chip { "Users who turn them on" } } }
                }
            }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

/// A web address an admin typed: http(s), a host, nothing after it.
fn clean_public_url(s: &str) -> Result<String, &'static str> {
    let s = s.trim().trim_end_matches('/');
    if s.is_empty() {
        return Ok(String::new());
    }
    let u = reqwest::Url::parse(s).map_err(|_| "That isn't a web address (https://...)")?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err("The address starts with https:// (or http://)");
    }
    if u.query().is_some() || u.fragment().is_some() || !u.username().is_empty() {
        return Err("Just the address, without ?, # or a user name");
    }
    Ok(s.to_string())
}

pub async fn general_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let url = match clean_public_url(field(&f, "public_url")) {
        Ok(u) => u,
        Err(e) => return flash_to(&st, &c, false, e, "/settings"),
    };
    if idp::set_public_url(&st, &url).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings");
    }
    audit(&st, &c, "settings_changed", format!("public web address: {}", if url.is_empty() { "(not set)" } else { &url }));
    flash_to(&st, &c, true, "Saved", "/settings")
}

pub async fn retention_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let Ok(days) = field(&f, "days").trim().parse::<u32>() else {
        return flash_to(&st, &c, false, "Days is a whole number, 0 to keep everything", "/settings");
    };
    if days > 3650 {
        return flash_to(&st, &c, false, "Up to 3650 days (10 years)", "/settings");
    }
    let v = days.to_string();
    if st.db.set_setting("log_retention_days", Some(v.as_str()).filter(|_| days > 0)).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings");
    }
    audit(&st, &c, "settings_changed", if days == 0 { "log retention: keep everything".into() } else { format!("log retention: {days} days") });
    let gone = st.prune_logs();
    let msg = if gone > 0 { format!("Saved; {gone} older entries were deleted") } else { "Saved".into() };
    flash_to(&st, &c, true, &msg, "/settings")
}

pub async fn alarms_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let raw = field(&f, "emails");
    let mut list = Vec::new();
    for part in raw.split([',', ';', ' ', '\n']).map(str::trim).filter(|p| !p.is_empty()) {
        match crate::idp::mail::normalize_email(part) {
            Some(e) if !list.contains(&e) => list.push(e),
            Some(_) => {}
            None => return flash_to(&st, &c, false, &format!("{part} isn't an email address"), "/settings"),
        }
    }
    if list.len() > 20 {
        return flash_to(&st, &c, false, "Up to 20 addresses", "/settings");
    }
    let v = list.join(",");
    if st.db.set_setting(crate::alarms::MAIL_KEY, Some(v.as_str()).filter(|v| !v.is_empty())).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings");
    }
    audit(&st, &c, "settings_changed", if list.is_empty() { "alarm emails: off".into() } else { format!("alarm emails: {}", list.join(", ")) });
    let note = if !list.is_empty() && !crate::idp::smtp_config(&st).usable() { "Saved. Email isn't set up yet, so nothing is sent until it is." } else { "Saved" };
    flash_to(&st, &c, true, note, "/settings")
}

pub async fn books_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let on = field(&f, "other_groups") == "1";
    if st.db.set_setting(crate::policy::SHARE_OTHER_GROUPS, on.then_some("1")).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings");
    }
    audit(&st, &c, "settings_changed", format!("non-admins may share address books with other groups: {}", if on { "yes" } else { "no" }));
    flash_to(&st, &c, true, "Saved", "/settings")
}

pub async fn twofa_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let days = match field(&f, "days").trim().parse::<u32>() {
        Ok(d) if d <= 3650 => d,
        _ => return flash_to(&st, &c, false, "Days is a whole number from 0 (never) to 3650", "/settings"),
    };
    if crate::login::set_twofa_expiry_days(&st, days).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings");
    }
    audit(&st, &c, "settings_changed", if days == 0 { "two-step verification expiry: never".into() } else { format!("two-step verification expiry: {days} days") });
    let ended = crate::login::expire_device_logins(&st);
    let msg = if ended > 0 { format!("Saved; {ended} app login(s) older than that ended") } else { "Saved".into() };
    flash_to(&st, &c, true, &msg, "/settings")
}

// --- single sign-on ---------------------------------------------------------------------

pub async fn sso(State(st): State<Shared>, c: Console, headers: HeaderMap) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let base = idp::web_base(&st, &headers);
    let list = st.db.providers().unwrap_or_default();
    let ids = st.db.all_identities().unwrap_or_default();
    let body = html! {
        (tabs("/settings/sso"))
        p.muted { "Let people sign in with an OpenID Connect provider (Google, Microsoft Entra ID, Okta, Keycloak, Authentik...) or with GitHub. Each provider gets a button on the login page and in the apps." }
        div.row.actions {
            a.btn href="/settings/sso/new?kind=oidc" { (icon("add")) "Add OpenID Connect" }
            a.btn.tonal href="/settings/sso/new?kind=github" { (icon("add")) "Add GitHub" }
        }
        @if list.is_empty() {
            div.card { p.empty { "No sign-in providers yet." } }
        } @else {
            div.card.table { table {
                thead { tr { th { "Name" } th { "Type" } th { "Callback URL" } th { "Linked users" } th { "Status" } th {} } }
                tbody { @for p in &list { tr {
                    td { a href={ "/settings/sso/" (p.id) } { (p.name) } }
                    td { (p.kind.title()) }
                    td.mono.small { (base) (p.callback_path()) }
                    td { (ids.iter().filter(|i| i.provider == p.id).count()) }
                    td { (on_off(p.enabled)) }
                    td.actions { a.btn.text.small href={ "/settings/sso/" (p.id) } { (icon("edit")) "Edit" } }
                } } }
            } }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

fn provider_form(st: &Shared, c: &Console, base: &str, kind: Kind, p: Option<&Provider>) -> Markup {
    let groups = st.db.user_groups().unwrap_or_default();
    let v = |f: fn(&Provider) -> String| p.map(f).unwrap_or_default();
    let slug = v(|p| p.slug.clone());
    let action = match p {
        Some(p) => format!("/settings/sso/{}", p.id),
        None => format!("/settings/sso/new?kind={}", kind.as_str()),
    };
    let callback = format!("{base}/auth/{}/{}/callback", kind.as_str(), if slug.is_empty() { "<id>" } else { &slug });
    let github = kind == Kind::Github;
    html! {
        div.card.span {
            h3 { "Callback URL" }
            p.muted {
                @if github { "In GitHub: Settings › Developer settings › OAuth Apps › New OAuth App. Paste this as the Authorization callback URL." }
                @else { "Register Tether as a web application at the provider and paste this as its redirect (callback) URI." }
            }
            div.row {
                p.secret.grow1 #cb { (callback) }
                button.btn.tonal type="button" data-copy="cb" { (icon("copy")) "Copy" }
            }
            @if slug.is_empty() { p.small.muted { "<id> is the ID you choose below." } }
        }
        form.card.span method="post" action=(action) {
            (view::csrf(&c.csrf))
            div.form-grid {
                div.field {
                    label for="pn" { "Name" }
                    input #pn type="text" name="name" value=(v(|p| p.name.clone())) required maxlength="64" placeholder=(if github { "GitHub" } else { "Google" });
                    span.help { "Shown to people, and in the audit log." }
                }
                div.field {
                    label for="ps" { "ID in URLs" }
                    input #ps type="text" name="slug" value=(slug) required maxlength="32" pattern="[a-z0-9][a-z0-9-]*" placeholder=(if github { "github" } else { "google" }) spellcheck="false";
                    span.help { "Lowercase letters, digits and -. Changing it changes the callback URL." }
                }
                div.field {
                    label for="pl" { "Button text" }
                    input #pl type="text" name="label" value=(v(|p| p.label.clone())) maxlength="64" placeholder="Sign in with ...";
                }
                @if github {
                    div.field {
                        label for="pi" { "GitHub address" }
                        input #pi type="text" name="issuer" value=(v(|p| p.issuer.clone())) placeholder="https://github.com" maxlength="200" spellcheck="false";
                        span.help { "Empty: github.com. For GitHub Enterprise Server: https://github.example.com" }
                    }
                    div.field {
                        label for="pa" { "API address" }
                        input #pa type="text" name="api_base" value=(v(|p| p.api_base.clone())) placeholder="https://api.github.com" maxlength="200" spellcheck="false";
                        span.help { "Empty: api.github.com. Enterprise Server: https://github.example.com/api/v3" }
                    }
                    div.field {
                        label for="po" { "Only members of these organizations" }
                        input #po type="text" name="orgs" value=(p.map(|p| p.orgs.join(", ")).unwrap_or_default()) maxlength="500" placeholder="example-org";
                        span.help { "Comma-separated. Empty: any GitHub account. Asks for read:org." }
                    }
                } @else {
                    div.field {
                        label for="pi" { "Issuer URL" }
                        input #pi type="text" name="issuer" value=(v(|p| p.issuer.clone())) required placeholder="https://accounts.google.com" maxlength="200" spellcheck="false";
                        span.help { "Tether reads " code { "/.well-known/openid-configuration" } " under it." }
                    }
                    div.field {
                        label for="psc" { "Scopes" }
                        input #psc type="text" name="scopes" value=(v(|p| p.scopes.clone())) placeholder="openid email profile" maxlength="200";
                    }
                }
                div.field {
                    label for="pc" { "Client ID" }
                    input #pc type="text" name="client_id" value=(v(|p| p.client_id.clone())) required maxlength="255" spellcheck="false";
                }
                (secret_field("pk", "client_secret", "Client secret", p.is_some_and(|p| p.secret_set), "Kept on the server; never shown again."))
                div.field {
                    label for="pd" { "Only emails at these domains" }
                    input #pd type="text" name="domains" value=(p.map(|p| p.domains.join(", ")).unwrap_or_default()) maxlength="500" placeholder="example.com";
                    span.help { "Comma-separated. Needs an email the provider has verified. Empty: any." }
                }
                div.field {
                    label for="pg" { "User group for new users" }
                    select #pg name="default_group" {
                        @for g in &groups { option value=(g.id) selected[p.and_then(|p| p.default_group) == Some(g.id) || (p.and_then(|p| p.default_group).is_none() && g.builtin)] { (g.name) } }
                    }
                }
            }
            label.check { input type="checkbox" name="enabled" value="1" checked[p.is_none_or(|p| p.enabled)]; span { "On" span.sub { "Show the button and accept sign-ins." } } }
            label.check { input type="checkbox" name="auto_create" value="1" checked[p.is_some_and(|p| p.auto_create)]; span { "Make a Tether user at the first sign-in" span.sub { "Off: only people an admin added (or who linked this account under My account) can sign in." } } }
            label.check { input type="checkbox" name="link_email" value="1" checked[p.is_some_and(|p| p.link_email)]; span { "Link to the user with the same confirmed email" span.sub { "Only when the provider says the email is verified. Trust the provider with this: whoever controls an address there gets that user." } } }
            div.row.end {
                @if p.is_some() { a.btn.text href="/settings/sso" { "Back" } }
                button.btn type="submit" { (if p.is_some() { "Save" } else { "Add provider" }) }
            }
        }
    }
}

pub async fn sso_edit(State(st): State<Shared>, c: Console, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let base = idp::web_base(&st, &headers);
    if id == "new" {
        let kind = Kind::parse(q.get("kind").map(String::as_str).unwrap_or("oidc")).unwrap_or(Kind::Oidc);
        let body = html! { (tabs("/settings/sso")) div.cards { (provider_form(&st, &c, &base, kind, None)) } };
        return page(&st, &c, Nav::Settings, &format!("Add {}", kind.title()), None, body);
    }
    let Some(p) = id.parse::<i64>().ok().and_then(|id| st.db.provider(id).ok().flatten()) else { return not_found(&st, &c, Nav::Settings, "No such provider.") };
    let linked = st.db.all_identities().unwrap_or_default().into_iter().filter(|i| i.provider == p.id).count();
    let body = html! {
        (tabs("/settings/sso"))
        div.cards {
            (provider_form(&st, &c, &base, p.kind, Some(&p)))
            div.card {
                h3 { "Delete" }
                p.muted { "Unlinks it from " (linked) " user(s). Users who only signed in this way can't sign in until they get a password or another way." }
                form method="post" action={ "/settings/sso/" (p.id) "/delete" } data-confirm=(format!("Delete {}?", p.name)) {
                    (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete provider" }
                }
            }
        }
    };
    page(&st, &c, Nav::Settings, &p.name, None, body)
}

fn list(s: &str) -> Vec<String> {
    s.split([',', ' ', '\n']).map(str::trim).filter(|x| !x.is_empty()).map(|x| x.trim_start_matches('@').to_lowercase()).collect()
}

fn valid_slug(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

pub async fn sso_save(State(st): State<Shared>, c: Console, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let existing = if id == "new" {
        None
    } else {
        match id.parse::<i64>().ok().and_then(|id| st.db.provider(id).ok().flatten()) {
            Some(p) => Some(p),
            None => return not_found(&st, &c, Nav::Settings, "No such provider."),
        }
    };
    let kind = existing.as_ref().map(|p| p.kind).unwrap_or_else(|| Kind::parse(q.get("kind").map(String::as_str).unwrap_or("oidc")).unwrap_or(Kind::Oidc));
    let back = match &existing {
        Some(p) => format!("/settings/sso/{}", p.id),
        None => format!("/settings/sso/new?kind={}", kind.as_str()),
    };
    let secret = field(&f, "client_secret").trim();
    let groups = st.db.user_groups().unwrap_or_default();
    let group = field(&f, "default_group").parse::<i64>().ok().filter(|g| groups.iter().any(|x| x.id == *g && !x.builtin));
    let input = ProviderInput {
        slug: field(&f, "slug").trim().to_lowercase(),
        kind: Some(kind),
        name: field(&f, "name").trim().to_string(),
        label: field(&f, "label").trim().to_string(),
        enabled: checked(&f, "enabled"),
        issuer: field(&f, "issuer").trim().trim_end_matches('/').to_string(),
        api_base: field(&f, "api_base").trim().trim_end_matches('/').to_string(),
        client_id: field(&f, "client_id").trim().to_string(),
        client_secret: (!secret.is_empty()).then(|| secret.to_string()),
        scopes: field(&f, "scopes").trim().to_string(),
        domains: list(field(&f, "domains")),
        orgs: if kind == Kind::Github { list(field(&f, "orgs")) } else { vec![] },
        auto_create: checked(&f, "auto_create"),
        link_email: checked(&f, "link_email"),
        default_group: group,
    };
    let problem = if input.name.is_empty() || input.name.len() > 64 {
        Some("Give it a name")
    } else if !valid_slug(&input.slug) {
        Some("The ID is 1-32 lowercase letters, digits and -")
    } else if input.client_id.is_empty() {
        Some("Set the client ID")
    } else if existing.as_ref().is_none_or(|p| !p.secret_set) && input.client_secret.is_none() {
        Some("Set the client secret")
    } else if kind == Kind::Oidc && !oidc::url_ok(&input.issuer) {
        Some("The issuer URL starts with https:// (plain http only for localhost)")
    } else if kind == Kind::Github && [&input.issuer, &input.api_base].iter().any(|u| !u.is_empty() && !oidc::url_ok(u)) {
        Some("The GitHub addresses start with https:// (plain http only for localhost)")
    } else {
        None
    };
    if let Some(p) = problem {
        return flash_to(&st, &c, false, p, &back);
    }
    let r = match &existing {
        Some(p) => st.db.update_provider(p.id, &input).map(|_| p.id),
        None => st.db.create_provider(&input),
    };
    let id = match r {
        Ok(id) => id,
        Err(e) if e.to_string().contains("taken") => return flash_to(&st, &c, false, "Another provider has that ID", &back),
        Err(e) => return flash_to(&st, &c, false, &crate::actions::internal(e), &back),
    };
    oidc::forget(&st.idp, id);
    let mut detail = format!(
        "{} \"{}\" ({}): {}, auto-create {}, link by email {}",
        kind.title(),
        input.name,
        input.slug,
        if input.enabled { "on" } else { "off" },
        if input.auto_create { "on" } else { "off" },
        if input.link_email { "on" } else { "off" }
    );
    if input.client_secret.is_some() {
        detail.push_str(", client secret set");
    }
    audit(&st, &c, if existing.is_some() { "sso_provider_changed" } else { "sso_provider_created" }, detail);
    // Check an OpenID Connect provider's discovery document now, so a typo
    // shows here rather than at someone's login.
    let mut msg = (true, if existing.is_some() { "Saved".to_string() } else { "Provider added".to_string() });
    if kind == Kind::Oidc && input.enabled {
        if let Some(p) = st.db.provider(id).ok().flatten() {
            if let Err(e) = oidc::discover(&st.idp, &p, true).await {
                msg = (false, format!("Saved, but the provider's settings couldn't be read: {e}"));
            }
        }
    }
    flash_to(&st, &c, msg.0, &msg.1, &format!("/settings/sso/{id}"))
}

pub async fn sso_delete(State(st): State<Shared>, c: Console, Path(id): Path<i64>, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let Some(p) = st.db.provider(id).ok().flatten() else { return not_found(&st, &c, Nav::Settings, "No such provider.") };
    if st.db.delete_provider(id).is_err() {
        return flash_to(&st, &c, false, "The server couldn't delete it", &format!("/settings/sso/{id}"));
    }
    oidc::forget(&st.idp, id);
    audit(&st, &c, "sso_provider_deleted", format!("{} \"{}\" ({})", p.kind.title(), p.name, p.slug));
    flash_to(&st, &c, true, &format!("{} deleted", p.name), "/settings/sso")
}

// --- LDAP -----------------------------------------------------------------------------

pub async fn ldap(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let l = idp::ldap_config(&st);
    let ldap_users = st.db.users().unwrap_or_default().iter().filter(|u| u.is_ldap()).count();
    let body = html! {
        (tabs("/settings/ldap"))
        p.muted { "Users log in with their directory username and password in the normal form (console, apps, CLI). Tether looks the user up as the bind account, then checks the password by binding as them. Tether's own two-step verification still applies. Local users keep their Tether password: a local user wins when the same name is in the directory." }
        form.card.span method="post" action="/settings/ldap" {
            (view::csrf(&c.csrf))
            label.check { input type="checkbox" name="enabled" value="1" checked[l.enabled]; span { "LDAP sign-in is on" span.sub { (ldap_users) " LDAP user(s) in Tether." } } }
            h3.section { "Server" }
            div.form-grid {
                div.field {
                    label for="lu" { "Server address" }
                    input #lu type="text" name="url" value=(l.url) placeholder="ldaps://ldap.example.com:636" maxlength="200" spellcheck="false";
                    span.help { "ldap:// (port 389) or ldaps:// (TLS, port 636)" }
                }
                div.field {
                    label for="lt" { "Timeout (seconds)" }
                    input #lt type="number" name="timeout_secs" value=(l.timeout_secs) min="2" max="60";
                }
                div.field {
                    label for="lb" { "Bind DN" }
                    input #lb type="text" name="bind_dn" value=(l.bind_dn) placeholder="cn=tether,ou=services,dc=example,dc=com" maxlength="500" spellcheck="false";
                    span.help { "The service account that searches for users. Empty: anonymous search." }
                }
                (secret_field("lp", "bind_password", "Bind password", !l.bind_password.is_empty(), ""))
            }
            label.check { input type="checkbox" name="starttls" value="1" checked[l.starttls]; span { "StartTLS" span.sub { "Upgrade an ldap:// connection to TLS before sending passwords." } } }
            label.check { input type="checkbox" name="insecure" value="1" checked[l.insecure]; span { "Don't check the server's certificate" span.sub { "Testing only." } } }
            div.field {
                label for="lca" { "Extra CA certificate (PEM)" }
                textarea.mono #lca name="ca_pem" rows="3" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----" { (l.ca_pem) }
                span.help { "For a directory with its own certificate authority. Empty: the system's." }
            }
            h3.section { "Users" }
            div.form-grid {
                div.field {
                    label for="lbase" { "Search base" }
                    input #lbase type="text" name="base_dn" value=(l.base_dn) placeholder="ou=people,dc=example,dc=com" maxlength="500" spellcheck="false";
                }
                div.field {
                    label for="lsc" { "Search scope" }
                    select #lsc name="scope" {
                        option value="subtree" selected[l.scope != "one"] { "Subtree (the search base and everything under it)" }
                        option value="one" selected[l.scope == "one"] { "One level (only entries directly under the search base)" }
                    }
                }
                div.field {
                    label for="lf" { "Filter" }
                    input #lf type="text" name="filter" value=(l.filter) maxlength="500" spellcheck="false";
                    span.help { "{username} is replaced (escaped). Active Directory: " code { "(&(objectClass=user)(sAMAccountName={username}))" } }
                }
                div.field { label for="ln" { "Name attribute" } input #ln type="text" name="attr_name" value=(l.attr_name) placeholder="cn" maxlength="64"; }
                div.field { label for="le" { "Email attribute" } input #le type="text" name="attr_email" value=(l.attr_email) placeholder="mail" maxlength="64"; }
            }
            p.small.muted { "When LDAP sign-in is on, saving also tries the settings (connect, bind account, search base) and says if that fails; the settings are saved either way." }
            div.row.end { button.btn type="submit" { "Save" } }
        }
        form.card.span method="post" action="/settings/ldap/test" {
            (view::csrf(&c.csrf))
            h3 { "Test" }
            p.muted { "Connects with the saved settings, logs in as the bind account, and looks a user up (no password is checked)." }
            div.row.bottom {
                div.field.grow1 { label for="ltu" { "Username (optional)" } input #ltu type="text" name="username" maxlength="128" autocapitalize="none" spellcheck="false"; }
                button.btn.tonal type="submit" { "Test connection" }
            }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

pub async fn ldap_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let old = idp::ldap_config(&st);
    let pw = field(&f, "bind_password");
    let mut l = ldap::Config {
        enabled: checked(&f, "enabled"),
        url: field(&f, "url").trim().to_string(),
        starttls: checked(&f, "starttls"),
        insecure: checked(&f, "insecure"),
        ca_pem: field(&f, "ca_pem").trim().to_string(),
        bind_dn: field(&f, "bind_dn").trim().to_string(),
        bind_password: if pw.is_empty() { old.bind_password.clone() } else { pw.to_string() },
        base_dn: field(&f, "base_dn").trim().to_string(),
        scope: if field(&f, "scope") == "one" { "one".into() } else { "subtree".into() },
        filter: field(&f, "filter").trim().to_string(),
        attr_name: field(&f, "attr_name").trim().to_string(),
        attr_email: field(&f, "attr_email").trim().to_string(),
        timeout_secs: field(&f, "timeout_secs").parse().unwrap_or(8).clamp(2, 60),
    };
    if l.bind_dn.is_empty() {
        l.bind_password.clear();
    }
    if l.enabled {
        if let Some(p) = l.problem() {
            return flash_to(&st, &c, false, p, "/settings/ldap");
        }
    }
    let new_pw = if l.bind_dn.is_empty() { Some("") } else { (!pw.is_empty()).then_some(pw) };
    if idp::save_ldap(&st, &l, new_pw).is_err() {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings/ldap");
    }
    let mut detail = format!("{}: {} base {} ({})", if l.enabled { "on" } else { "off" }, l.url, l.base_dn, if l.scope == "one" { "one level" } else { "subtree" });
    if !pw.is_empty() {
        detail.push_str(", bind password set");
    }
    audit(&st, &c, "ldap_settings_changed", detail);
    // Try the new settings now, so a typo shows here rather than at someone's
    // login. They're saved either way (the directory may be down for a moment).
    if l.enabled {
        if let Err(e) = ldap::test(&l, "").await {
            return flash_to(&st, &c, false, &format!("Saved, but the settings didn't work: {e}"), "/settings/ldap");
        }
        return flash_to(&st, &c, true, "Saved and checked: connected, the bind account logged in and the search base exists", "/settings/ldap");
    }
    flash_to(&st, &c, true, "Saved", "/settings/ldap")
}

pub async fn ldap_test(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let l = idp::ldap_config(&st);
    match ldap::test(&l, field(&f, "username")).await {
        Ok(m) => flash_to(&st, &c, true, &m, "/settings/ldap"),
        Err(e) => flash_to(&st, &c, false, &format!("LDAP test failed: {e}"), "/settings/ldap"),
    }
}

// --- email -----------------------------------------------------------------------------

pub async fn email(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let m = idp::smtp_config(&st);
    let required = idp::email_login_required(&st);
    let without = st.db.users_without_codes().unwrap_or_default();
    let body = html! {
        (tabs("/settings/email"))
        div.cards {
            form.card.span method="post" action="/settings/email" {
                (view::csrf(&c.csrf))
                input type="hidden" name="what" value="smtp";
                h3 { "SMTP server" }
                p.muted { "For sign-in codes, confirming email addresses and password reset links." }
                label.check { input type="checkbox" name="enabled" value="1" checked[m.enabled]; span { "Send email" } }
                div.form-grid {
                    div.field { label for="mh" { "Server" } input #mh type="text" name="host" value=(m.host) placeholder="smtp.example.com" maxlength="200" spellcheck="false"; }
                    div.field { label for="mp" { "Port" } input #mp type="number" name="port" value=(m.port) min="1" max="65535"; }
                    div.field {
                        label for="ms" { "Security" }
                        select #ms name="security" {
                            option value="starttls" selected[m.security == "starttls"] { "STARTTLS (usually port 587)" }
                            option value="tls" selected[m.security == "tls"] { "TLS (usually port 465)" }
                            option value="none" selected[m.security == "none"] { "None (a local relay only)" }
                        }
                    }
                    div.field {
                        label for="mf" { "From" }
                        input #mf type="text" name="from" value=(m.from) placeholder="Tether <tether@example.com>" maxlength="200";
                    }
                    div.field {
                        label for="ma" { "Login" }
                        select #ma name="auth" {
                            option value="password" selected[!m.oauth()] { "Username and password" }
                            option value="m365" selected[m.oauth()] { "Microsoft 365 (OAuth 2.0)" }
                        }
                        span.help { "Microsoft 365: server smtp.office365.com, port 587, STARTTLS." }
                    }
                    div.field { label for="mu" { "Username" } input #mu type="text" name="username" value=(m.username) maxlength="200" autocomplete="off" spellcheck="false"; span.help { "Empty: no login. Microsoft 365: the mailbox that sends." } }
                    (secret_field("mw", "password", "Password", !m.password.is_empty(), "Not used with Microsoft 365."))
                }
                h3.section { "Microsoft 365" }
                p.small.muted { "For Login: Microsoft 365. An Entra ID app with the Office 365 Exchange Online application permission SMTP.SendAsApp (admin consent), allowed to send as the mailbox. Tether gets a token with the app's client ID and secret and logs in with XOAUTH2." }
                div.form-grid {
                    div.field { label for="mtn" { "Tenant ID" } input #mtn type="text" name="tenant_id" value=(m.tenant_id) placeholder="00000000-0000-0000-0000-000000000000" maxlength="100" spellcheck="false"; }
                    div.field { label for="mci" { "Client ID" } input #mci type="text" name="client_id" value=(m.client_id) placeholder="00000000-0000-0000-0000-000000000000" maxlength="200" spellcheck="false"; }
                    (secret_field("mcs", "client_secret", "Client secret", !m.client_secret.is_empty(), ""))
                }
                label.check { input type="checkbox" name="insecure" value="1" checked[m.insecure]; span { "Don't check the server's certificate" span.sub { "Testing only." } } }
                div.row.end { button.btn type="submit" { "Save" } }
            }
            form.card method="post" action="/settings/email/test" {
                (view::csrf(&c.csrf))
                h3 { "Send a test email" }
                p.muted { "With the saved settings." }
                div.field { label for="mt" { "To" } input #mt type="text" name="to" value=(c.user.email) placeholder="you@example.com" required maxlength="254"; }
                div.row.end { button.btn.tonal type="submit" { (icon("mail")) "Send" } }
            }
            form.card method="post" action="/settings/email" {
                (view::csrf(&c.csrf))
                input type="hidden" name="what" value="policy";
                h3 { "Emailed codes at login" }
                p.muted { "After the password, ask for a 6-digit code sent to the user's confirmed email. Users with an authenticator app use that instead. Users can turn this on for themselves under My account." }
                label.check { input type="checkbox" name="required" value="1" checked[required]; span { "Required for everyone" span.sub { "Covers local and LDAP passwords; single sign-on users are checked by their provider." } } }
                @if required && !without.is_empty() {
                    div.banner.err { (icon("warning")) span { "These users have neither an authenticator nor a confirmed email, so they can't log in with a password: " (without.join(", ")) } }
                } @else if !without.is_empty() {
                    p.small.muted { "Without an authenticator or a confirmed email (they couldn't log in if you turn this on): " (without.join(", ")) }
                }
                div.row.end { button.btn.tonal type="submit" { "Save" } }
            }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

pub async fn email_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    if field(&f, "what") == "policy" {
        let on = checked(&f, "required");
        if on && !idp::email_login_required(&st) {
            if !idp::smtp_config(&st).usable() {
                return flash_to(&st, &c, false, "Set up and save the SMTP server first", "/settings/email");
            }
            if !c.user.has_2fa() && !(c.user.email_verified && !c.user.email.is_empty()) {
                return flash_to(&st, &c, false, "Confirm your own email address (or turn on two-step verification) first, so you don't lock yourself out", "/settings/email");
            }
        }
        if idp::set_email_login_required(&st, on).is_err() {
            return flash_to(&st, &c, false, "The server couldn't save it", "/settings/email");
        }
        audit(&st, &c, "email_login_policy", if on { "emailed login codes required for everyone".into() } else { "emailed login codes only for users who turn them on".into() });
        return flash_to(&st, &c, true, "Saved", "/settings/email");
    }
    let old = idp::smtp_config(&st);
    let pw = field(&f, "password");
    let cs = field(&f, "client_secret").trim();
    let mut m = mail::SmtpConfig {
        enabled: checked(&f, "enabled"),
        host: field(&f, "host").trim().to_string(),
        port: field(&f, "port").parse().unwrap_or(587),
        security: field(&f, "security").to_string(),
        username: field(&f, "username").trim().to_string(),
        password: if pw.is_empty() { old.password.clone() } else { pw.to_string() },
        from: field(&f, "from").trim().to_string(),
        insecure: checked(&f, "insecure"),
        auth: if field(&f, "auth") == "m365" { "m365".into() } else { "password".into() },
        tenant_id: field(&f, "tenant_id").trim().to_string(),
        client_id: field(&f, "client_id").trim().to_string(),
        client_secret: if cs.is_empty() { old.client_secret.clone() } else { cs.to_string() },
    };
    if m.oauth() && m.host.is_empty() {
        m.host = mail::M365_HOST.into();
    }
    if m.username.is_empty() || m.oauth() {
        m.password.clear();
    }
    if m.enabled {
        if let Some(p) = m.problem() {
            return flash_to(&st, &c, false, p, "/settings/email");
        }
    }
    let new_pw = if m.username.is_empty() || m.oauth() { Some("") } else { (!pw.is_empty()).then_some(pw) };
    if idp::save_smtp(&st, &m, new_pw).is_err() || (!cs.is_empty() && idp::save_smtp_client_secret(&st, cs).is_err()) {
        return flash_to(&st, &c, false, "The server couldn't save it", "/settings/email");
    }
    let mut detail = format!("{}: {}:{} ({}), from {}", if m.enabled { "on" } else { "off" }, m.host, m.port, m.security, m.from);
    if m.oauth() {
        detail.push_str(&format!(", Microsoft 365 OAuth 2.0 (tenant {}, client {})", m.tenant_id, m.client_id));
    }
    if !pw.is_empty() && !m.oauth() {
        detail.push_str(", password set");
    }
    if !cs.is_empty() {
        detail.push_str(", client secret set");
    }
    audit(&st, &c, "smtp_settings_changed", detail);
    flash_to(&st, &c, true, "Saved", "/settings/email")
}

pub async fn email_test(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let Some(to) = mail::normalize_email(field(&f, "to")) else { return flash_to(&st, &c, false, "That email address isn't valid", "/settings/email") };
    if !st.throttle.allow(&format!("email-test:{}", c.user.id), 10, 600, crate::now()) {
        return flash_to(&st, &c, false, "Too many test emails. Wait a few minutes.", "/settings/email");
    }
    let cfg = idp::smtp_config(&st);
    let body = format!("Hi,\n\nThis is a test email from the Tether server, sent by {} from Settings › Email. Email works.\n", c.user.name);
    let r = mail::send(&cfg, &to, "Tether test email", &body).await;
    audit(&st, &c, "email_test", match &r {
        Ok(()) => format!("test email to {}", mail::mask(&to)),
        Err(e) => format!("test email to {} failed: {e}", mail::mask(&to)),
    });
    match r {
        Ok(()) => flash_to(&st, &c, true, &format!("Sent to {to}"), "/settings/email"),
        Err(e) => flash_to(&st, &c, false, &format!("Sending failed: {e}"), "/settings/email"),
    }
}
