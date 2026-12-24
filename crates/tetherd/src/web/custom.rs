//! Settings › Custom clients (admins): saved configurations of a branded,
//! pre-configured app, and their packages per system.

use super::{
    check_csrf, field, flash_to,
    pages::{not_found, page},
    settings::{admins, tabs},
    view::{self, datetime, icon, icon_small, Nav},
    Console, Form,
};
use crate::{
    custom::{self, ClientInput, CustomClient, SettingsMode, Target, SEEDS},
    Shared,
};
use axum::{
    body::Body,
    extract::{Multipart, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use maud::{html, Markup};
use std::collections::HashMap;

/// A round color swatch as an image (inline styles are blocked by the CSP).
fn swatch(hex: &str) -> Markup {
    let svg = format!("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 18 18'><circle cx='9' cy='9' r='9' fill='{hex}'/></svg>");
    let src = format!("data:image/svg+xml;base64,{}", B64.encode(svg));
    html! { img.swatch src=(src) alt=""; }
}

fn logo_img(png: &[u8]) -> Markup {
    html! { img.logo-preview src={ "data:image/png;base64," (B64.encode(png)) } alt="Logo"; }
}

/// The list of option keys, folded away.
pub fn option_keys() -> Markup {
    html! {
        details.field {
            summary { "Setting keys" }
            table.keys {
                @for k in tether_proto::options::KEYS {
                    tr { td { code { (k.name) } } td { (k.help) } }
                }
            }
        }
    }
}

fn form_fields(st: &Shared, headers: &HeaderMap, cc: Option<&CustomClient>) -> Markup {
    let relays = st.db.relays().unwrap_or_default();
    let strategies = st.db.strategies().unwrap_or_default();
    let groups = st.db.device_groups().unwrap_or_default();
    let server = cc.map(|c| c.server.clone()).unwrap_or_else(|| crate::base_url(st, headers));
    let accent = cc.map(|c| c.accent.as_str()).unwrap_or("");
    let seeded = SEEDS.iter().any(|(h, _)| *h == accent) || accent.is_empty();
    let mode = cc.map(|c| c.settings).unwrap_or(SettingsMode::Open);
    let dir = cc.map(|c| c.direction).unwrap_or_default();
    html! {
        div.form-grid {
            div.field {
                label for="cn" { "Configuration name" }
                input #cn type="text" name="name" required maxlength="64" value=[cc.map(|c| c.name.as_str())] placeholder="Support desk";
                span.help { "For you; the list below shows it." }
            }
            div.field {
                label for="ca" { "App name" }
                input #ca type="text" name="app_name" required maxlength="40" value=[cc.map(|c| c.app_name.as_str())] placeholder="Acme Remote";
                span.help { "Shown in the app's window and on Home." }
            }
            div.field {
                label for="cs" { "Server" }
                input #cs type="text" name="server" required maxlength="200" spellcheck="false" value=(server);
                span.help { "Where the app connects: this server's public address." }
            }
            div.field {
                label for="cr" { "Relay" }
                select #cr name="relay" {
                    option value="" { "Chosen per session (default)" }
                    @for r in &relays {
                        option value=(r.id) selected[cc.and_then(|c| c.relay) == Some(r.id)] { (r.name) @if !r.region.is_empty() { " (" (r.region) ")" } }
                    }
                }
                span.help { "Sessions to these computers go through this relay while it is online." }
            }
            div.field {
                label for="cst" { "Strategy" }
                select #cst name="strategy" {
                    option value="" { "None (the device group's or the default)" }
                    @for s in &strategies {
                        option value=(s.id) selected[cc.and_then(|c| c.strategy) == Some(s.id)] { (s.name) }
                    }
                }
            }
            div.field {
                label for="cg" { "Device group" }
                select #cg name="device_group" {
                    option value="" { "None" }
                    @for g in &groups {
                        option value=(g.id) selected[cc.and_then(|c| c.device_group) == Some(g.id)] { (g.name) }
                    }
                }
                span.help { "New computers join it (and the strategy) when they first start, unless you already placed them." }
            }
            div.field {
                label for="cp" { "Permanent password" }
                input #cp type="password" name="password" autocomplete="new-password" maxlength="128"
                    placeholder=(if cc.is_some_and(|c| c.password.is_some()) { "Set (leave empty to keep)" } else { "None: a one-time password per session" });
                span.help { "For unattended access: every computer that starts this app gets it. It is in the package, so share packages with care." }
                @if cc.is_some_and(|c| c.password.is_some()) {
                    label.check { input type="checkbox" name="remove_password" value="1"; span { "Remove the permanent password" } }
                }
            }
            div.field {
                label { "Settings in the app" }
                @for m in [SettingsMode::Open, SettingsMode::Locked, SettingsMode::Hidden] {
                    label.check { input type="radio" name="settings" value=(m.as_str()) checked[mode == m]; span { (m.label()) } }
                }
            }
            div.field {
                label { "Direction" }
                @for d in crate::custom::Direction::ALL {
                    label.check { input type="radio" name="direction" value=(d.as_str()) checked[dir == d]; span { (d.label()) } }
                }
                span.help { "Incoming only: a support app for customers, with just its ID and password. Outgoing only: an app for staff that nobody can connect to." }
            }
            div.field {
                label for="cc-overrides" { "Override settings" }
                textarea id="cc-overrides" name="overrides" rows="4" spellcheck="false" placeholder="hide-tray=Y\ndisable-change-id=Y" { (cc.map(|c| tether_proto::options::format(&c.overrides)).unwrap_or_default()) }
                span.help { "One key=value per line. The app keeps these and the user can't change them." }
            }
            div.field {
                label for="cc-defaults" { "Default settings" }
                textarea id="cc-defaults" name="defaults" rows="4" spellcheck="false" placeholder="theme=dark\npreset-device-group-name=Office" { (cc.map(|c| tether_proto::options::format(&c.defaults)).unwrap_or_default()) }
                span.help { "Used when the app is installed; the user can change them later. preset-… keys (user, strategy, device group, note, address book) are used by this server when a computer first joins, in either box." }
            }
            (option_keys())
        }
        div.field {
            label { "Accent color" }
            div.swatches {
                @for (hex, name) in SEEDS {
                    label { input type="radio" name="seed" value=(hex) checked[(accent.is_empty() && hex == SEEDS[0].0) || accent == hex]; (swatch(hex)) (name) }
                }
            }
            input type="text" name="accent" maxlength="7" spellcheck="false" placeholder="Or a hex color, like #0b57d0" value=[(!seeded).then_some(accent)];
            span.help { "The app builds its light and dark Material colors from it." }
        }
        div.field {
            label for="cl" { "Logo" }
            @if let Some(l) = cc.and_then(|c| c.logo.as_deref()) { (logo_img(l)) }
            input #cl type="file" name="logo" accept="image/png";
            span.help { "PNG, up to " (custom::MAX_LOGO / 1024) " KB; shown on Home in place of the app's name. Wide logos look best (about 4:1)." }
            @if cc.is_some_and(|c| c.logo.is_some()) {
                label.check { input type="checkbox" name="remove_logo" value="1"; span { "Remove the logo" } }
            }
        }
    }
}

fn downloads(st: &Shared, cc: &CustomClient) -> Markup {
    let dir = custom::client_dir(st);
    html! {
        div.downloads {
            @for t in Target::ALL {
                @let full = custom::release_file(&dir, t).is_some();
                a.btn.tonal href={ "/settings/clients/" (cc.id) "/download/" (t.slug()) } title=(if full { "The app with its settings" } else { "The settings file and instructions (no release files on this server)" }) {
                    (icon_small("download")) (t.label())
                }
            }
        }
    }
}

fn list_body(st: &Shared, c: &Console, headers: &HeaderMap) -> Markup {
    let clients = st.db.custom_clients().unwrap_or_default();
    let devices = st.db.custom_client_devices().unwrap_or_default();
    let dir = custom::client_dir(st);
    let have: Vec<Target> = Target::ALL.into_iter().filter(|t| custom::release_file(&dir, *t).is_some()).collect();
    html! {
        @if c.user.is_admin() { (tabs("/settings/clients")) }
        div.card {
            h3 { (icon("download")) "Custom clients" }
            p.muted {
                "A custom client is the Tether app with your name, colors, logo and settings: it connects to this server by itself, and can join a device group, "
                "get a strategy and a permanent password, and keep its settings locked or hidden. Its settings file is signed by this server, so the app takes no other server's settings."
            }
            div.table-wrap {
                @if clients.is_empty() {
                    div.empty { "No custom clients yet. Make one below." }
                } @else {
                    table {
                        thead { tr { th { "Name" } th { "App" } th { "Settings" } th { "Devices" } th { "Download" } th {} } }
                        tbody {
                            @for cc in &clients {
                                tr {
                                    td { a href={ "/settings/clients/" (cc.id) } { (cc.name) } span.sub { "changed " (view::ago(cc.updated)) } }
                                    td { (swatch(if cc.accent.is_empty() { SEEDS[0].0 } else { &cc.accent })) " " (cc.app_name) span.sub.mono { (cc.server) } }
                                    td {
                                        (cc.settings.label())
                                        @if cc.direction != crate::custom::Direction::Both { span.sub { (cc.direction.label()) } }
                                        @if cc.password.is_some() { span.sub { "permanent password" } }
                                    }
                                    td { (devices.get(&cc.id).copied().unwrap_or(0)) }
                                    td { (downloads(st, cc)) }
                                    td.actions {
                                        details.menu {
                                            summary.icon-btn title="More" aria-label="More" { "⋮" }
                                            div.pop {
                                                a href={ "/settings/clients/" (cc.id) } { (icon_small("edit")) "Change" }
                                                form method="post" action={ "/settings/clients/" (cc.id) "/delete" } data-confirm="Remove this custom client? Apps made from it keep working; new computers no longer join its group." {
                                                    (view::csrf(&c.csrf))
                                                    button.danger type="submit" { (icon_small("delete")) "Remove" }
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
        }
        div.cards.wide-first {
            div.card {
                h3 { (icon("add")) "New custom client" }
                form method="post" action="/settings/clients" enctype="multipart/form-data" {
                    (view::csrf(&c.csrf))
                    (form_fields(st, headers, None))
                    div.row.end { button.btn type="submit" { (icon("add")) "Save" } }
                }
            }
            div.card {
                h3 { (icon("key")) "Signing and packages" }
                dl.kv {
                    dt { "Signing key" } dd.mono { (custom::fingerprint(st)) }
                    dt { "Release files" } dd {
                        @if have.is_empty() { "None: downloads hold the settings file and instructions" }
                        @else { @for (i, t) in have.iter().enumerate() { @if i > 0 { ", " } (t.label()) } }
                    }
                    dt { "Folder" } dd.mono { (dir.display()) }
                }
                p.muted {
                    "To hand out the app itself, put the release files (" code { "tether-<version>-windows-x86_64.zip" } ", "
                    code { "-macos-aarch64.zip" } ", " code { "-macos-x86_64.zip" } ", " code { "-linux-x86_64.tar.gz" } ") from the releases page in this folder "
                    "(set " code { "TETHER_CLIENT_DIR" } " to use another). The server never downloads them itself."
                }
                p.muted { "Windows downloads include an installer that installs the app under its name and with these settings. On macOS the settings file goes inside the app, so a signed app must be signed again." }
            }
        }
    }
}

/// Custom client pages: full admins, `custom_clients.view` and
/// `custom_clients.edit` (changes need edit, checked by the actions).
fn clients_view(st: &Shared, c: &Console) -> Option<Response> {
    let ok = super::control::CUSTOM_CLIENTS.iter().any(|p| crate::adminroles::can(st, &c.user, *p, crate::adminroles::On::Any));
    (!ok).then(|| admins(st, c)).flatten()
}

pub async fn list(State(st): State<Shared>, c: Console, headers: HeaderMap) -> Response {
    if let Some(r) = clients_view(&st, &c) {
        return r;
    }
    let body = list_body(&st, &c, &headers);
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

pub async fn edit(State(st): State<Shared>, c: Console, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    if let Some(r) = clients_view(&st, &c) {
        return r;
    }
    let Some(cc) = st.db.custom_client(id).ok().flatten() else { return not_found(&st, &c, Nav::Settings, "No such custom client.") };
    let devices = st.db.custom_client_devices().unwrap_or_default().get(&id).copied().unwrap_or(0);
    let body = html! {
        @if c.user.is_admin() { (tabs("/settings/clients")) }
        @if cc.has_presets() && cc.saved_by.is_none() {
            div.banner.info { (icon("info")) span { "Its preset-… keys aren't used until it is saved again: they act with the permissions of whoever saved it last." } }
        }
        div.cards.wide-first {
            div.card {
                h3 { "Change " (cc.name) }
                form method="post" action={ "/settings/clients/" (cc.id) } enctype="multipart/form-data" {
                    (view::csrf(&c.csrf))
                    (form_fields(&st, &headers, Some(&cc)))
                    div.row.end { a.btn.text href="/settings/clients" { "Cancel" } button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { (icon("download")) "Download" }
                p.muted { "Apps already handed out keep the settings they were made with; download again after a change." }
                (downloads(&st, &cc))
                dl.kv {
                    dt { "Devices" } dd { (devices) }
                    dt { "Made" } dd { (datetime(cc.created)) }
                    dt { "Changed" } dd { (datetime(cc.updated)) }
                }
            }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

/// Read the multipart form: text fields and the logo.
async fn read_form(mut m: Multipart) -> Result<(HashMap<String, String>, Option<Vec<u8>>), String> {
    let mut f = HashMap::new();
    let mut logo = None;
    while let Some(field) = m.next_field().await.map_err(|_| "The form didn't arrive whole".to_string())? {
        let name = field.name().unwrap_or("").to_string();
        if name == "logo" {
            let b = field.bytes().await.map_err(|_| "The logo didn't arrive whole".to_string())?;
            if b.len() > custom::MAX_LOGO {
                return Err(format!("The logo is up to {} KB", custom::MAX_LOGO / 1024));
            }
            if !b.is_empty() {
                logo = Some(b.to_vec());
            }
        } else if f.len() < 32 {
            let v = field.text().await.map_err(|_| "The form didn't arrive whole".to_string())?;
            if v.len() <= 4096 {
                f.insert(name, v);
            }
        }
    }
    Ok((f, logo))
}

fn input(f: &HashMap<String, String>, logo: Option<Vec<u8>>, editing: bool) -> Result<ClientInput, String> {
    let opts = |k: &str, what: &str| tether_proto::options::parse(field(f, k)).map(Some).map_err(|e| format!("{what}: {e}"));
    let id = |k: &str| field(f, k).parse::<i64>().ok();
    let accent = if field(f, "accent").trim().is_empty() { field(f, "seed") } else { field(f, "accent") };
    let password = if field(f, "remove_password") == "1" {
        Some(String::new())
    } else if field(f, "password").is_empty() {
        if editing { None } else { Some(String::new()) }
    } else {
        Some(field(f, "password").to_string())
    };
    let logo = if logo.is_some() { logo } else if field(f, "remove_logo") == "1" { Some(Vec::new()) } else { None };
    Ok(ClientInput {
        overrides: opts("overrides", "Override settings")?,
        defaults: opts("defaults", "Default settings")?,
        name: field(f, "name").into(),
        app_name: field(f, "app_name").into(),
        server: field(f, "server").into(),
        relay: id("relay"),
        strategy: id("strategy"),
        device_group: id("device_group"),
        password,
        settings: Some(field(f, "settings").into()),
        direction: Some(field(f, "direction").into()),
        accent: if accent == SEEDS[0].0 { String::new() } else { accent.into() },
        logo_base64: None,
        logo,
    })
}

async fn save_form(st: Shared, c: Console, id: Option<i64>, m: Multipart) -> Response {
    if let Some(r) = clients_view(&st, &c) {
        return r;
    }
    let (f, logo) = match read_form(m).await {
        Ok(x) => x,
        Err(e) => return flash_to(&st, &c, false, &e, "/settings/clients"),
    };
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let back = match id {
        Some(id) => format!("/settings/clients/{id}"),
        None => "/settings/clients".into(),
    };
    let saved = input(&f, logo, id.is_some()).and_then(|i| custom::save(&st, &c.actor(), id, &i));
    match saved {
        Ok(_) => flash_to(&st, &c, true, "Saved. Download the package for each system below.", "/settings/clients"),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

pub async fn create(State(st): State<Shared>, c: Console, m: Multipart) -> Response {
    save_form(st, c, None, m).await
}

pub async fn save(State(st): State<Shared>, c: Console, Path(id): Path<i64>, m: Multipart) -> Response {
    save_form(st, c, Some(id), m).await
}

pub async fn delete(State(st): State<Shared>, c: Console, Path(id): Path<i64>, axum::Form(f): Form) -> Response {
    if let Some(r) = clients_view(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    match custom::remove(&st, &c.actor(), id) {
        Ok(()) => flash_to(&st, &c, true, "Removed", "/settings/clients"),
        Err(e) => flash_to(&st, &c, false, &e, "/settings/clients"),
    }
}

/// A package as a file download.
pub fn attachment(name: &str, bytes: Vec<u8>) -> Response {
    let ct = if name.ends_with(".zip") { "application/zip" } else { "application/gzip" };
    let mut r = Response::new(Body::from(bytes));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).collect();
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub async fn download(State(st): State<Shared>, c: Console, Path((id, os)): Path<(i64, String)>) -> Response {
    if let Some(r) = clients_view(&st, &c) {
        return r;
    }
    let Some(t) = Target::parse(&os) else { return (StatusCode::NOT_FOUND, "No such system").into_response() };
    if !st.throttle.allow(&format!("cc-download:{}", c.user.id), 60, 600, crate::now()) {
        return flash_to(&st, &c, false, "Too many downloads; wait a few minutes", "/settings/clients");
    }
    match custom::download(&st, &c.actor(), id, t) {
        Ok((name, bytes)) => attachment(&name, bytes),
        Err(e) => flash_to(&st, &c, false, &e, "/settings/clients"),
    }
}
