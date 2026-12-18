//! Settings › Relays (admins): this server's own relay and the relay nodes,
//! with their status, and adding, changing or removing nodes.

use super::{
    check_csrf, field, flash_to,
    pages::{not_found, page, page_with},
    settings::{admins, checked, tabs},
    view::{self, datetime, icon, icon_small, size, Flash, Nav},
    Console, Form,
};
use crate::{
    relays::{self, RelayInput, RelayNode},
    Shared,
};
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use maud::{html, Markup};
use std::sync::atomic::Ordering;

fn status(st: &Shared, r: &RelayNode) -> Markup {
    let h = st.relays.health(r.id).unwrap_or_default();
    let now = crate::now();
    html! {
        @if !r.enabled { span.chip { "Off" } }
        @else if h.online(now) { span.chip.ok { span.dot.on {} "Online" } }
        @else if h.stopping && now.saturating_sub(h.last) <= relays::STALE_SECS { span.chip.warn { "Stopping" } }
        @else if h.last == 0 { span.chip.warn { "Never reported" } }
        @else { span.chip.err { "Offline" } }
    }
}

/// Where a node is, as a line under its address.
fn place(st: &Shared, r: &RelayNode, ip: &str) -> Markup {
    html! {
        @match relays::locate_node(st, r, ip) {
            Some((p, from)) => span.sub { (crate::geo::format_point(p)) " (" (from) ")" },
            None => span.sub { "location unknown" },
        }
    }
}

/// The location database card.
fn geo_card(st: &Shared, c: &Console) -> Markup {
    let g = st.geo.status();
    html! {
        div.card {
            h3 { (icon("info")) "Location database" }
            dl.kv {
                dt { "File" } dd.mono { (g.path) }
                dt { "Status" } dd {
                    @if g.loaded { span.chip.ok { span.dot.on {} "Loaded" } " " (g.kind) ", built " (datetime(g.built as i64)) }
                    @else if let Some(e) = &g.error { span.chip.err { "Can't read it" } span.sub { (e) } }
                    @else { span.chip.warn { "No file" } }
                }
            }
            p.muted {
                "To send sessions through the nearest relay, put MaxMind's free GeoLite2 City database (" code { "GeoLite2-City.mmdb" } ") at that path, "
                "or set " code { "TETHER_GEOIP_FILE" } ". Sign up at maxmind.com to download it. A new file is picked up within a minute; Reload reads it now."
            }
            form method="post" action="/settings/relays/geo" {
                (view::csrf(&c.csrf))
                div.row.end { button.btn.tonal type="submit" { "Reload" } }
            }
        }
    }
}

fn uptime(started: u64) -> String {
    if started == 0 {
        return "-".into();
    }
    view::duration(crate::now().saturating_sub(started) as i64)
}

fn form_fields(r: Option<&RelayNode>) -> Markup {
    html! {
        div.form-grid {
            div.field {
                label for="rn" { "Name" }
                input #rn type="text" name="name" required maxlength="64" value=[r.map(|r| r.name.as_str())] placeholder="eu-west-1";
            }
            div.field {
                label for="ru" { "Public address" }
                input #ru type="text" name="url" required maxlength="200" spellcheck="false" value=[r.map(|r| r.url.as_str())] placeholder="wss://relay1.example.com";
                span.help { "Where apps reach it. wss:// behind HTTPS, ws:// on a local network." }
            }
            div.field {
                label for="rr" { "Region" }
                input #rr type="text" name="region" maxlength="64" value=[r.map(|r| r.region.as_str())] placeholder="Europe";
                span.help { "A label for you; shown in the list." }
            }
            div.field {
                label for="rw" { "Location (Geo override)" }
                input #rw type="text" name="geo" maxlength="64" spellcheck="false" value=[r.map(|r| r.geo.as_str())] placeholder="48.8566, 2.3522";
                span.help { "Latitude, longitude. Empty: looked up from its address in the location database." }
            }
            (limit_fields("rb", r.map(|r| (r.total_mbps, r.session_mbps)).unwrap_or((0, 0)), (false, false)))
        }
    }
}

/// Bandwidth limit boxes (Mbit/s, 0: none). `env`: the relay's environment
/// sets that one, so the box doesn't count.
fn limit_fields(id: &str, (total, session): (u32, u32), env: (bool, bool)) -> Markup {
    let (t, ss) = (format!("{id}t"), format!("{id}s"));
    html! {
        div.field {
            label for=(t) { "Bandwidth limit, total (Mbit/s)" }
            input id=(t) type="number" name="total_mbps" min="0" max=(crate::limits::MAX_MBPS) value=(total);
            span.help { @if env.0 { "TETHER_RELAY_TOTAL_MBPS is set there and wins." } @else { "Everything it relays together. 0: no limit." } }
        }
        div.field {
            label for=(ss) { "Bandwidth limit per session (Mbit/s)" }
            input id=(ss) type="number" name="session_mbps" min="0" max=(crate::limits::MAX_MBPS) value=(session);
            span.help { @if env.1 { "TETHER_RELAY_SESSION_MBPS is set there and wins." } @else { "Each session, both directions together. 0: no limit." } }
        }
    }
}

/// A Mbit/s box: empty is 0; anything else wrong is out of range, so the
/// form is refused with the reason.
fn mbps(f: &std::collections::HashMap<String, String>, k: &str) -> u32 {
    let v = field(f, k).trim();
    if v.is_empty() { 0 } else { crate::limits::parse_mbps(v).unwrap_or(u32::MAX) }
}

/// The key and the commands to start a node, shown once.
fn key_box(st: &Shared, headers: &HeaderMap, r: &RelayNode) -> Markup {
    let main = crate::idp::web_base(st, headers);
    let env = relays::node_env(r, &main);
    let compose = format!(
        "services:\n  relay:\n    image: ghcr.io/p1e2r/tetherd:latest\n    command: relay\n    restart: unless-stopped\n    ports:\n      - \"21800:21800\"\n    environment:\n      TETHER_RELAY_KEY: \"{}\"\n      TETHER_SERVER: \"{main}\"",
        r.key()
    );
    html! {
        div.card.outlined {
            h3 { (icon("key")) "Key for " (r.name) }
            p.muted { "Copy it now: it isn't shown again. Anyone with it can run a relay that takes this one's sessions, so keep it like a password. Make a new key if it leaks." }
            p.secret #relay-key { (r.key()) }
            p { button.btn.tonal type="button" data-copy="relay-key" { (icon("copy")) "Copy key" } }
            h3.section { "Start the relay" }
            p.muted { "On the relay's machine, with Docker. It listens on port 21800; point " code { (r.url) } " at it (a reverse proxy for wss://)." }
            pre.secret #relay-compose { (compose) }
            p { button.btn.tonal type="button" data-copy="relay-compose" { (icon("copy")) "Copy compose.yml" } }
            p.muted { "Or run the binary: " code { "tetherd relay" } " with" }
            pre.secret #relay-env { (env) }
        }
    }
}

fn list_body(st: &Shared, c: &Console, headers: &HeaderMap, shown: Option<Markup>) -> Markup {
    let nodes = st.db.relays().unwrap_or_default();
    let now = crate::now();
    let online = nodes.iter().filter(|r| r.enabled && st.relays.health(r.id).is_some_and(|h| h.online(now))).count();
    let pool = relays::builtin_in_pool(st);
    let b = &st.relay;
    html! {
        (tabs("/settings/relays"))
        @if let Some(s) = shown { (s) }
        div.stats {
            div.stat { b { (online) " / " (nodes.len()) } span { "relay nodes online" } }
            div.stat { b { (b.active.load(Ordering::Relaxed)) } span { "sessions on this server's relay" } }
            div.stat { b { (nodes.iter().filter_map(|r| st.relays.health(r.id)).filter(|h| h.online(now)).map(|h| h.active).sum::<u64>()) } span { "sessions on relay nodes" } }
        }
        div.card {
            h3 { (icon("swap")) "Relay nodes" }
            p.muted {
                "Relay nodes carry session traffic (end-to-end encrypted; a relay can't read it) closer to the computers. "
                "Each session goes through the node nearest the two computers (with a location database, below), else the least busy node. "
                "A node that stops reporting for " (relays::STALE_SECS) " seconds is skipped, and with no node online this server's own relay is used."
            }
            div.table-wrap {
                @if nodes.is_empty() {
                    div.empty { "No relay nodes yet. Every session goes through this server's own relay." }
                } @else {
                    table {
                        thead { tr { th { "Name" } th { "Address" } th { "Status" } th { "Sessions" } th { "Relayed" } th { "Last report" } th {} } }
                        tbody {
                            @for r in &nodes {
                                @let h = st.relays.health(r.id).unwrap_or_default();
                                tr {
                                    td { a href={ "/settings/relays/" (r.id) } { (r.name) } @if !r.region.is_empty() { span.sub { (r.region) } } }
                                    td.mono { (r.url) (place(st, r, &h.ip)) }
                                    td { (status(st, r)) }
                                    td { (h.active) span.sub { (h.total) " since it started" } }
                                    td { (size(h.bytes as i64)) span.sub { "up " (uptime(h.started)) } }
                                    td { @if h.last > 0 { span title=(datetime(h.last as i64)) { (view::ago(h.last as i64)) } span.sub.mono { (h.ip) } } @else { span.muted { "never" } } }
                                    td.actions {
                                        details.menu {
                                            summary.icon-btn title="More" aria-label="More" { "⋮" }
                                            div.pop {
                                                a href={ "/settings/relays/" (r.id) } { (icon_small("edit")) "Change" }
                                                form method="post" action={ "/settings/relays/" (r.id) "/" (if r.enabled { "off" } else { "on" }) } {
                                                    (view::csrf(&c.csrf))
                                                    button type="submit" { (icon_small(if r.enabled { "block" } else { "check" })) (if r.enabled { "Turn off" } else { "Turn on" }) }
                                                }
                                                form method="post" action={ "/settings/relays/" (r.id) "/key" } data-confirm="Make a new key? The relay stops working until it is started with the new one." {
                                                    (view::csrf(&c.csrf))
                                                    button type="submit" { (icon_small("key")) "New key" }
                                                }
                                                form method="post" action={ "/settings/relays/" (r.id) "/delete" } data-confirm="Remove this relay? Its key stops working." {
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
        div.cards {
            div.card {
                h3 { (icon("desktop")) "This server's relay" }
                dl.kv {
                    dt { "Address" } dd.mono { (crate::base_url(st, headers)) "/ws/relay" }
                    dt { "Status" } dd { span.chip.ok { span.dot.on {} "Online" } }
                    dt { "Sessions now" } dd { (b.active.load(Ordering::Relaxed)) }
                    dt { "Since it started" } dd { (b.total.load(Ordering::Relaxed)) " sessions, " (size(b.bytes.load(Ordering::Relaxed) as i64)) ", up " (uptime(b.started)) }
                    dt { "Bandwidth" } dd { "total " (crate::limits::show(b.limits.total_mbps())) ", per session " (crate::limits::show(b.limits.session_mbps())) }
                }
                form method="post" action="/settings/relays/builtin" {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="mg" { "Location (Geo override)" }
                        input #mg type="text" name="geo" maxlength="64" spellcheck="false" value=(relays::main_geo(st).map(crate::geo::format_point).unwrap_or_default()) placeholder="48.8566, 2.3522";
                        span.help { "Latitude, longitude, so it can be the nearest relay too. Empty: it's chosen by load only." }
                    }
                    div.form-grid { (limit_fields("mb", relays::main_limits(st), b.limits.env_set())) }
                    label.check {
                        input type="checkbox" name="pool" value="1" checked[pool];
                        span { "Also take sessions while relay nodes are online"
                            span.sub { "Off: only when no node is online (a fallback). On: it is one more relay to share the load." } }
                    }
                    div.row.end { button.btn.tonal type="submit" { "Save" } }
                }
            }
            (geo_card(st, c))
            div.card {
                h3 { (icon("add")) "Add a relay node" }
                form method="post" action="/settings/relays" {
                    (view::csrf(&c.csrf))
                    (form_fields(None))
                    div.row.end { button.btn type="submit" { (icon("add")) "Add relay" } }
                }
            }
        }
    }
}

pub async fn list(State(st): State<Shared>, c: Console, headers: HeaderMap) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let body = list_body(&st, &c, &headers, None);
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

fn input(f: &std::collections::HashMap<String, String>, enabled: Option<bool>) -> RelayInput {
    RelayInput {
        name: field(f, "name").into(),
        url: field(f, "url").into(),
        region: field(f, "region").into(),
        geo: field(f, "geo").into(),
        enabled,
        total_mbps: Some(mbps(f, "total_mbps")),
        session_mbps: Some(mbps(f, "session_mbps")),
    }
}

pub async fn create(State(st): State<Shared>, c: Console, headers: HeaderMap, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    match relays::add(&st, &c.actor(), &input(&f, None)) {
        Ok(r) => {
            let body = list_body(&st, &c, &headers, Some(key_box(&st, &headers, &r)));
            page_with(&st, &c, Nav::Settings, "Settings", Flash { ok: true, text: format!("Relay {} added. Start it with the key below.", r.name) }, body)
        }
        Err(e) => flash_to(&st, &c, false, &e, "/settings/relays"),
    }
}

pub async fn builtin(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let a = c.actor();
    let r = relays::set_pool(&st, &a, checked(&f, "pool"))
        .and_then(|_| relays::set_main_geo(&st, &a, field(&f, "geo")))
        .and_then(|_| relays::set_main_limits(&st, &a, mbps(&f, "total_mbps"), mbps(&f, "session_mbps")));
    match r {
        Ok(()) => flash_to(&st, &c, true, "Saved", "/settings/relays"),
        Err(e) => flash_to(&st, &c, false, &e, "/settings/relays"),
    }
}

/// `POST /settings/relays/geo`: read the location database again.
pub async fn reload_geo(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    match relays::reload_geo(&st, &c.actor()) {
        Ok(g) if g.loaded => flash_to(&st, &c, true, &format!("Location database loaded ({})", g.kind), "/settings/relays"),
        Ok(g) => flash_to(&st, &c, false, &g.error.unwrap_or_else(|| format!("No file at {}", g.path)), "/settings/relays"),
        Err(e) => flash_to(&st, &c, false, &e, "/settings/relays"),
    }
}

pub async fn edit(State(st): State<Shared>, c: Console, Path(id): Path<i64>) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let Some(r) = st.db.relay(id).ok().flatten() else { return not_found(&st, &c, Nav::Settings, "No such relay.") };
    let h = st.relays.health(r.id).unwrap_or_default();
    let body = html! {
        (tabs("/settings/relays"))
        div.cards {
            div.card {
                h3 { "Change " (r.name) }
                form method="post" action={ "/settings/relays/" (r.id) } {
                    (view::csrf(&c.csrf))
                    (form_fields(Some(&r)))
                    label.check { input type="checkbox" name="enabled" value="1" checked[r.enabled]; span { "On (takes sessions)" } }
                    div.row.end { a.btn.text href="/settings/relays" { "Cancel" } button.btn type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Status" }
                dl.kv {
                    dt { "Status" } dd { (status(&st, &r)) }
                    dt { "Last report" } dd { (if h.last > 0 { datetime(h.last as i64) } else { "never".into() }) }
                    dt { "Reports from" } dd.mono { @if h.ip.is_empty() { "-" } @else { (h.ip) } }
                    dt { "Location" } dd { (place(&st, &r, &h.ip)) }
                    dt { "Version" } dd { @if h.version.is_empty() { "-" } @else { (h.version) } }
                    dt { "Sessions now" } dd { (h.active) }
                    dt { "Since it started" } dd { (h.total) " sessions, " (size(h.bytes as i64)) ", up " (uptime(h.started)) }
                    dt { "Bandwidth it keeps" } dd {
                        @if h.last == 0 { "-" } @else { "total " (crate::limits::show(h.total_mbps)) ", per session " (crate::limits::show(h.session_mbps)) }
                        @if h.limits_env.0 || h.limits_env.1 { span.sub { "Partly set by its environment." } }
                    }
                    dt { "Added" } dd { (datetime(r.created)) }
                }
            }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

pub async fn action(State(st): State<Shared>, c: Console, headers: HeaderMap, Path((id, action)): Path<(i64, String)>, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let back = "/settings/relays";
    let a = c.actor();
    let r = match action.as_str() {
        "save" => relays::edit(&st, &a, id, &input(&f, Some(checked(&f, "enabled")))).map(|_| "Saved".to_string()),
        "on" => relays::set_enabled(&st, &a, id, true).map(|_| "Turned on".to_string()),
        "off" => relays::set_enabled(&st, &a, id, false).map(|_| "Turned off: new sessions skip it".to_string()),
        "delete" => relays::remove(&st, &a, id).map(|_| "Removed".to_string()),
        "key" => match relays::new_key(&st, &a, id) {
            Ok(r) => {
                let body = list_body(&st, &c, &headers, Some(key_box(&st, &headers, &r)));
                return page_with(&st, &c, Nav::Settings, "Settings", Flash { ok: true, text: format!("New key for {}. The old one no longer works.", r.name) }, body);
            }
            Err(e) => Err(e),
        },
        _ => Err("Unknown action".to_string()),
    };
    match r {
        Ok(m) => flash_to(&st, &c, true, &m, back),
        Err(e) => flash_to(&st, &c, false, &e, back),
    }
}

/// `POST /settings/relays/{id}`: save the edit form.
pub async fn save(st: State<Shared>, c: Console, headers: HeaderMap, Path(id): Path<i64>, f: Form) -> Response {
    action(st, c, headers, Path((id, "save".into())), f).await
}
