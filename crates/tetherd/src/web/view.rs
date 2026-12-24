//! HTML building blocks for the console: the page frame with its navigation
//! rail, icons, times and sizes. Pages are server-rendered with maud; the only
//! script is a small served file that asks before destructive actions.

use maud::{html, Markup, PreEscaped, DOCTYPE};

/// Navigation destinations.
#[derive(Clone, Copy, PartialEq)]
pub enum Nav {
    Devices,
    Sessions,
    Audit,
    Users,
    Groups,
    Access,
    Strategies,
    AdminRoles,
    Books,
    Web,
    Settings,
    Account,
}

/// Material Symbols (Rounded, Apache-2.0) drawn as inline SVG.
const ICONS: &[(&str, &str)] = &[
    ("account", include_str!("../../assets/icons/account.svg")),
    ("add", include_str!("../../assets/icons/add.svg")),
    ("alarm", include_str!("../../assets/icons/alarm.svg")),
    ("arrow_back", include_str!("../../assets/icons/arrow_back.svg")),
    ("audit", include_str!("../../assets/icons/audit.svg")),
    ("block", include_str!("../../assets/icons/block.svg")),
    ("check", include_str!("../../assets/icons/check.svg")),
    ("close", include_str!("../../assets/icons/close.svg")),
    ("contacts", include_str!("../../assets/icons/contacts.svg")),
    ("copy", include_str!("../../assets/icons/copy.svg")),
    ("delete", include_str!("../../assets/icons/delete.svg")),
    ("desktop", include_str!("../../assets/icons/desktop.svg")),
    ("devices", include_str!("../../assets/icons/devices.svg")),
    ("download", include_str!("../../assets/icons/download.svg")),
    ("edit", include_str!("../../assets/icons/edit.svg")),
    ("folder", include_str!("../../assets/icons/folder.svg")),
    ("group", include_str!("../../assets/icons/group.svg")),
    ("history", include_str!("../../assets/icons/history.svg")),
    ("id", include_str!("../../assets/icons/id.svg")),
    ("info", include_str!("../../assets/icons/info.svg")),
    ("key", include_str!("../../assets/icons/key.svg")),
    ("link", include_str!("../../assets/icons/link.svg")),
    ("link_off", include_str!("../../assets/icons/link_off.svg")),
    ("lock", include_str!("../../assets/icons/lock.svg")),
    ("login", include_str!("../../assets/icons/login.svg")),
    ("logo", include_str!("../../assets/icons/logo.svg")),
    ("logout", include_str!("../../assets/icons/logout.svg")),
    ("mail", include_str!("../../assets/icons/mail.svg")),
    ("person", include_str!("../../assets/icons/person.svg")),
    ("policy", include_str!("../../assets/icons/policy.svg")),
    ("search", include_str!("../../assets/icons/search.svg")),
    ("sessions", include_str!("../../assets/icons/sessions.svg")),
    ("settings", include_str!("../../assets/icons/settings.svg")),
    ("share", include_str!("../../assets/icons/share.svg")),
    ("shield", include_str!("../../assets/icons/shield.svg")),
    ("swap", include_str!("../../assets/icons/swap.svg")),
    ("tune", include_str!("../../assets/icons/tune.svg")),
    ("tunnel", include_str!("../../assets/icons/tunnel.svg")),
    ("users", include_str!("../../assets/icons/users.svg")),
    ("warning", include_str!("../../assets/icons/warning.svg")),
    ("workspaces", include_str!("../../assets/icons/workspaces.svg")),
];

pub fn icon(name: &str) -> Markup {
    let svg = ICONS.iter().find(|(n, _)| *n == name).map(|(_, s)| *s).unwrap_or("");
    PreEscaped(svg.replacen("<svg ", "<svg class=\"i\" ", 1))
}

pub fn icon_small(name: &str) -> Markup {
    let svg = ICONS.iter().find(|(n, _)| *n == name).map(|(_, s)| *s).unwrap_or("");
    PreEscaped(svg.replacen("<svg ", "<svg class=\"i s\" ", 1))
}

/// A message shown at the top of a page.
pub struct Flash {
    pub ok: bool,
    pub text: String,
}

impl Flash {
    /// Stored as "ok:text" or "err:text".
    pub fn parse(s: &str) -> Flash {
        match s.split_once(':') {
            Some(("ok", t)) => Flash { ok: true, text: t.into() },
            Some((_, t)) => Flash { ok: false, text: t.into() },
            None => Flash { ok: false, text: s.into() },
        }
    }
}

pub fn banner(f: &Flash) -> Markup {
    html! {
        div class={ "banner " (if f.ok { "ok" } else { "err" }) } role="status" {
            (icon(if f.ok { "check" } else { "warning" }))
            span { (f.text) }
        }
    }
}

pub fn head(title: &str) -> Markup {
    head_extra(title, html! {})
}

pub fn head_extra(title: &str, extra: Markup) -> Markup {
    html! {
        head {
            meta charset="utf-8";
            (extra)
            meta name="viewport" content="width=device-width, initial-scale=1";
            meta name="color-scheme" content="light dark";
            title { (title) " · Tether" }
            link rel="stylesheet" href=(asset_url("console.css", super::style::css()));
            script type="module" src="/web/assets/console.js" {}
        }
    }
}

/// Which console areas the rail shows: full admins see all; an admin role
/// adds the areas it covers.
#[derive(Clone, Copy, Default)]
pub struct Menu {
    pub admin: bool,
    pub users: bool,
    pub groups: bool,
    pub access: bool,
    pub strategies: bool,
    pub clients: bool,
}

impl Menu {
    pub fn of(st: &crate::AppState, u: &crate::db::User) -> Menu {
        use crate::adminroles::{Grants, On, Perm};
        let g = Grants::of(st, u);
        let has = |p: Perm| g.can(p, On::Any);
        let any = |ps: &[Perm]| ps.iter().any(|p| has(*p));
        use super::control::{CONTROL_ROLES, CUSTOM_CLIENTS, DEVICE_GROUPS, STRATEGIES, USER_GROUPS};
        Menu {
            admin: g.admin(),
            users: has(Perm::UsersView),
            groups: any(USER_GROUPS) || any(DEVICE_GROUPS),
            access: any(CONTROL_ROLES) || any(USER_GROUPS),
            strategies: any(STRATEGIES),
            clients: any(CUSTOM_CLIENTS),
        }
    }
}

/// The signed-in frame: navigation rail and the page.
pub struct Frame<'a> {
    pub user: &'a str,
    pub menu: Menu,
    pub csrf: &'a str,
    pub nav: Nav,
    pub title: &'a str,
    pub flash: Option<Flash>,
    /// Extra things at the right of the title row.
    pub actions: Option<Markup>,
}

pub fn frame(f: Frame, body: Markup) -> Markup {
    let dest = |n: Nav, href: &str, ic: &str, label: &str| {
        html! {
            a class={ "dest" @if f.nav == n { " on" } } href=(href) aria-current=[(f.nav == n).then_some("page")] {
                span.pill { (icon(ic)) }
                span.l { (label) }
            }
        }
    };
    let letter = f.user.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(f.title))
            body {
                div.app {
                    aside.rail {
                        a.logo href="/" title="Tether" { (icon("logo")) }
                        nav {
                            (dest(Nav::Devices, "/devices", "devices", "Devices"))
                            (dest(Nav::Sessions, "/sessions", "sessions", "Sessions"))
                            (dest(Nav::Audit, "/audit", "audit", "Audit log"))
                            @if f.menu.users { (dest(Nav::Users, "/users", "users", "Users")) }
                            @if f.menu.groups { (dest(Nav::Groups, "/groups", "workspaces", "Groups")) }
                            @if f.menu.access { (dest(Nav::Access, "/access", "policy", "Access")) }
                            @if f.menu.strategies { (dest(Nav::Strategies, "/strategies", "tune", "Strategies")) }
                            @if f.menu.admin { (dest(Nav::AdminRoles, "/admin-roles", "shield", "Admin roles")) }
                            (dest(Nav::Books, "/books", "contacts", "Address books"))
                            (dest(Nav::Web, "/web/", "desktop", "Web client"))
                            @if f.menu.admin { (dest(Nav::Settings, "/settings", "settings", "Settings")) }
                            @else if f.menu.clients { (dest(Nav::Settings, "/settings/clients", "download", "Custom clients")) }
                            (dest(Nav::Account, "/account", "account", "Account"))
                        }
                        div.spacer {}
                        form method="post" action="/logout" {
                            input type="hidden" name="csrf" value=(f.csrf);
                            button.icon-btn type="submit" title="Log out" aria-label="Log out" { (icon("logout")) }
                        }
                    }
                    main.main {
                        div.top {
                            h1 { (f.title) }
                            div.grow {}
                            @if let Some(a) = f.actions { (a) }
                            a.who href="/account" title="My account" {
                                span.avatar { (letter) }
                                span { (f.user) }
                            }
                        }
                        @if let Some(fl) = &f.flash { (banner(fl)) }
                        (body)
                    }
                }
            }
        }
    }
}

/// A page without the rail that moves on to `to` by itself (a sign-in
/// that came back from a provider: a same-site navigation, so the
/// SameSite=Strict session cookie goes along).
pub fn moving_on(title: &str, to: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head_extra(title, html! { meta http-equiv="refresh" content=(format!("0;url={to}")); }))
            body { div.center { (body) } }
        }
    }
}

/// A page without the rail (login, two-step verification).
pub fn bare(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(title))
            body { div.center { (body) } }
        }
    }
}

/// The hidden CSRF field every POST form carries.
pub fn csrf(token: &str) -> Markup {
    html! { input type="hidden" name="csrf" value=(token); }
}

// --- formatting --------------------------------------------------------------------

/// Unix seconds to (year, month, day, hour, minute) in UTC.
fn civil(ts: i64) -> (i64, u32, u32, u32, u32) {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Howard Hinnant's days-from-civil, inverted.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d, (secs / 3600) as u32, (secs / 60 % 60) as u32)
}

/// Days since 1970 for a date, the inverse of `civil` (for date filters).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `2026-12-17` to unix seconds at 00:00 UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400)
}

/// `2026-12-17 13:45 UTC`
pub fn datetime(ts: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    let (y, m, d, h, mi) = civil(ts);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02} UTC")
}

/// "just now", "5 min ago", "3 h ago", "2 days ago", then the date.
pub fn ago(ts: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    let s = crate::now() as i64 - ts;
    match s {
        i64::MIN..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", s / 60),
        3600..=86_399 => format!("{} h ago", s / 3600),
        86_400..=2_591_999 => {
            let d = s / 86_400;
            if d == 1 { "yesterday".into() } else { format!("{d} days ago") }
        }
        _ => {
            let (y, m, d, _, _) = civil(ts);
            format!("{y:04}-{m:02}-{d:02}")
        }
    }
}

/// A time as "5 min ago" with the exact time on hover.
pub fn when(ts: i64) -> Markup {
    html! { span title=(datetime(ts)) { (ago(ts)) } }
}

pub fn duration(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{} h {} min", s / 3600, s / 60 % 60)
    }
}

pub fn size(b: i64) -> String {
    let b = b.max(0) as f64;
    if b < 1024.0 {
        format!("{b} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", b / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB", b / 1024.0 / 1024.0 / 1024.0)
    }
}

/// `123456789` -> `123 456 789`.
pub fn pretty_id(id: &str) -> String {
    tether_proto::id::pretty(id)
}

pub fn os_label(os: &str) -> &str {
    match os {
        "linux" => "Linux",
        "macos" => "macOS",
        "windows" => "Windows",
        "" => "-",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates() {
        assert_eq!(datetime(0), "never");
        assert_eq!(datetime(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(parse_date("2023-11-14"), Some(1_699_920_000));
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2024-02-29").map(|t| datetime(t + 3600)), Some("2024-02-29 01:00 UTC".into()));
        assert!(parse_date("2024-13-01").is_none() && parse_date("x").is_none());
        assert!(parse_date("99999999999999999-01-01").is_none() && parse_date("-99999999999999999-12-31").is_none());
        assert_eq!(size(1536), "1.5 KB");
        assert_eq!(duration(3725), "1 h 2 min");
    }
}

/// `/static/<name>?v=<hash>`: a new URL whenever the file changes, so browsers
/// don't keep using an old copy after an upgrade (they may cache it a while).
fn asset_url(name: &str, body: &str) -> String {
    let h = crate::auth::hash_token(body);
    format!("/static/{name}?v={}", &h[..10])
}
