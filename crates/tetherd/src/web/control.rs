//! Console pages for round 4: groups, access (rules and control roles),
//! strategies and address books, plus the bulk moves on the Users and
//! Devices lists.

use super::{
    check_csrf, field, flash_to,
    pages::{device_name, not_found, page},
    view::{self, icon, icon_small, pretty_id, when, Nav},
    Console, Form,
};
use crate::{
    access::{BookRight, ShareTo, Target},
    actions::{Actor, Res},
    adminroles::{self, Grants, On, Perm},
    db::Scope,
    policy,
    store::{Role, RoleState, StrategyRow},
    Shared,
};
use axum::{
    extract::{Path, Query, State},
    response::Response,
};
use maud::{html, Markup};
use std::collections::HashMap;
use tether_proto::{
    book::{BookEntry, BookOp},
    msg::Permissions,
    rendezvous::Strategy,
};

/// A form with repeated fields (the ticked rows of a list).
pub type MultiForm = axum::Form<Vec<(String, String)>>;

/// A page for full admins and for admin roles with one of `perms`.
/// What opens each area's pages: its View permission, or any that changes
/// something there (the page is where the changes are made).
pub(super) const USER_GROUPS: &[Perm] = &[Perm::UserGroupsView, Perm::UserGroupsEdit];
pub(super) const DEVICE_GROUPS: &[Perm] = &[Perm::DeviceGroupsView, Perm::DeviceGroupsEdit, Perm::DeviceGroupsChangeStrategy];
pub(super) const CONTROL_ROLES: &[Perm] = &[Perm::ControlRolesView, Perm::ControlRolesEdit];
pub(super) const STRATEGIES: &[Perm] = &[Perm::StrategiesView, Perm::StrategiesEdit];
pub(super) const CUSTOM_CLIENTS: &[Perm] = &[Perm::CustomClientsView, Perm::CustomClientsEdit];

fn allowed(st: &Shared, c: &Console, nav: Nav, perms: &[Perm]) -> Option<Response> {
    let g = Grants::of(st, &c.user);
    (!perms.iter().any(|p| g.can(*p, On::Any))).then(|| not_found(st, c, nav, "Only admins can see this page."))
}

fn read_only(what: &str) -> Markup {
    html! { p.muted.narrow { (icon_small("info")) " Your admin role lets you see " (what) " but not change it." } }
}

/// Run an action off the async workers (actions hit SQLite and may push to
/// devices) and come back with a message.
async fn run<T: Send + 'static>(st: &Shared, c: &Console, f: impl FnOnce(&Shared, &Actor) -> Res<T> + Send + 'static) -> Res<T> {
    let (st2, user, ip) = (st.clone(), c.user.clone(), c.ip.clone());
    tokio::task::spawn_blocking(move || {
        let a = Actor { user: &user, ip: &ip, via: "console" };
        f(&st2, &a)
    })
    .await
    .unwrap_or_else(|_| Err("server error".into()))
}

fn done<T>(st: &Shared, c: &Console, r: Res<T>, ok: &str, to: &str, back: &str) -> Response {
    match r {
        Ok(_) => flash_to(st, c, true, ok, to),
        Err(e) => flash_to(st, c, false, &e, back),
    }
}

fn id_of(s: &str) -> Option<i64> {
    s.trim().parse().ok()
}

fn strategy_name(list: &[StrategyRow], id: Option<i64>) -> Markup {
    match id.and_then(|id| list.iter().find(|s| s.id == id)) {
        Some(s) => html! { a.chip.primary href={ "/strategies/" (s.id) } { (icon_small("tune")) (s.name) } },
        None => html! { span.muted { "-" } },
    }
}

fn strategy_select(name: &str, list: &[StrategyRow], current: Option<i64>, none: &str) -> Markup {
    html! {
        select id=(name) name=(name) {
            option value="" selected[current.is_none()] { (none) }
            @for s in list { option value=(s.id) selected[current == Some(s.id)] { (s.name) } }
        }
    }
}

// --- groups ----------------------------------------------------------------------

pub async fn groups(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = allowed(&st, &c, Nav::Groups, &[USER_GROUPS, DEVICE_GROUPS].concat()) {
        return r;
    }
    let gr = Grants::of(&st, &c.user);
    let sees = |ps: &[Perm]| ps.iter().any(|p| gr.can(*p, On::Any));
    let (see_u, see_d) = (sees(USER_GROUPS), sees(DEVICE_GROUPS));
    let (edit_u, edit_d) = (gr.can(Perm::UserGroupsEdit, On::Any), gr.can(Perm::DeviceGroupsEdit, On::Any));
    let ugs = st.db.user_groups().unwrap_or_default();
    let dgs = st.db.device_groups().unwrap_or_default();
    let strategies = st.db.strategies().unwrap_or_default();
    let body = html! {
        p.muted.narrow {
            "Every user is in one user group and every device in one device group; new ones start in Default. "
            "Access rules (under Access) say which user groups may reach which devices, and a strategy on a group "
            "sets the Tether settings of its devices."
        }
        div.cards {
            @if edit_u { div.card {
                h3 { "New user group" }
                form method="post" action="/groups" {
                    (view::csrf(&c.csrf))
                    input type="hidden" name="kind" value="user";
                    div.field { label for="ugn" { "Name" } input #ugn type="text" name="name" required maxlength="64" placeholder="Support"; }
                    div.field { label for="ugo" { "Note" } input #ugo type="text" name="note" maxlength="500"; }
                    div.row.end { button.btn type="submit" { (icon("add")) "Add user group" } }
                }
            } }
            @if edit_d { div.card {
                h3 { "New device group" }
                form method="post" action="/groups" {
                    (view::csrf(&c.csrf))
                    input type="hidden" name="kind" value="device";
                    div.field { label for="dgn" { "Name" } input #dgn type="text" name="name" required maxlength="64" placeholder="Servers"; }
                    div.field { label for="dgo" { "Note" } input #dgo type="text" name="note" maxlength="500"; }
                    div.row.end { button.btn type="submit" { (icon("add")) "Add device group" } }
                }
            } }
        }
        @if see_u {
        h3.section { "User groups" }
        div.table-wrap {
            table {
                thead { tr { th { "Name" } th { "Members" } th { "Each other's devices" } th { "Strategy for their devices" } th {} } }
                tbody {
                    @for g in &ugs {
                        tr {
                            td {
                                a href={ "/groups/user/" (g.id) } { (g.name) }
                                @if g.builtin { " " span.chip { "Default" } }
                                @if !g.note.is_empty() { span.sub { (g.note) } }
                            }
                            td { (g.members) }
                            td { @if g.same_group { span.chip.ok { "Yes" } } @else { span.muted { "No" } } }
                            td { (strategy_name(&strategies, g.strategy)) }
                            td.actions { a.btn.text.small href={ "/groups/user/" (g.id) } { "Manage" } }
                        }
                    }
                }
            }
        }
        }
        @if see_d {
        h3.section { "Device groups" }
        div.table-wrap {
            table {
                thead { tr { th { "Name" } th { "Devices" } th { "Strategy" } th {} } }
                tbody {
                    @for g in &dgs {
                        tr {
                            td {
                                a href={ "/groups/device/" (g.id) } { (g.name) }
                                @if g.builtin { " " span.chip { "Default" } }
                                @if !g.note.is_empty() { span.sub { (g.note) } }
                            }
                            td { (g.devices) }
                            td { (strategy_name(&strategies, g.strategy)) }
                            td.actions { a.btn.text.small href={ "/groups/device/" (g.id) } { "Manage" } }
                        }
                    }
                }
            }
        }
        }
    };
    page(&st, &c, Nav::Groups, "Groups", None, body)
}

pub async fn group_create(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let device = field(&f, "kind") == "device";
    let (name, note) = (field(&f, "name").to_string(), field(&f, "note").to_string());
    let r = run(&st, &c, move |st, a| policy::create_group(st, a, device, &name, &note)).await;
    match r {
        Ok(id) => flash_to(&st, &c, true, "Group added", &format!("/groups/{}/{id}", if device { "device" } else { "user" })),
        Err(e) => flash_to(&st, &c, false, &e, "/groups"),
    }
}

pub async fn group(State(st): State<Shared>, c: Console, Path((kind, id)): Path<(String, i64)>) -> Response {
    let device = kind == "device";
    if let Some(r) = allowed(&st, &c, Nav::Groups, if device { DEVICE_GROUPS } else { USER_GROUPS }) {
        return r;
    }
    let gr = Grants::of(&st, &c.user);
    let edit = gr.can(if device { Perm::DeviceGroupsEdit } else { Perm::UserGroupsEdit }, On::Any);
    let set_strategy = gr.can(if device { Perm::DeviceGroupsChangeStrategy } else { Perm::UserGroupsEdit }, On::Any);
    let strategies = st.db.strategies().unwrap_or_default();
    let base = format!("/groups/{kind}/{id}");
    let (name, note, builtin, strategy, count) = if device {
        match st.db.device_group(id).ok().flatten() {
            Some(g) => (g.name, g.note, g.builtin, g.strategy, g.devices),
            None => return not_found(&st, &c, Nav::Groups, "There's no such group."),
        }
    } else {
        match st.db.user_group(id).ok().flatten() {
            Some(g) => (g.name, g.note, g.builtin, g.strategy, g.members),
            None => return not_found(&st, &c, Nav::Groups, "There's no such group."),
        }
    };
    let ug = if device { None } else { st.db.user_group(id).ok().flatten() };
    let rules = st.db.rules().unwrap_or_default();
    let ugs = st.db.user_groups().unwrap_or_default();
    let ug_name = |i: i64| ugs.iter().find(|g| g.id == i).map(|g| g.name.clone()).unwrap_or_default();
    // Rules that mention this group, either side.
    let related: Vec<_> = rules
        .iter()
        .filter(|r| match (device, r.target()) {
            (true, Target::DeviceGroup(g)) => g == id,
            (false, Target::UserGroup(g)) => g == id || r.user_group == id,
            (false, _) => r.user_group == id,
            _ => false,
        })
        .collect();
    let body = html! {
        p.crumb { a href="/groups" { (icon_small("arrow_back")) " All groups" } }
        div.cards {
            div.card {
                h2 { (name) }
                p.muted { (if device { "Device group" } else { "User group" }) @if builtin { ", the default: everyone not put in another group" } }
                dl.kv {
                    dt { (if device { "Devices" } else { "Members" }) } dd { (count) }
                    dt { "Strategy" } dd { (strategy_name(&strategies, strategy)) }
                    @if let Some(g) = &ug { dt { "Each other's devices" } dd { @if g.same_group { "Yes" } @else { "No" } } }
                    @if !note.is_empty() { dt { "Note" } dd { (note) } }
                }
            }
            @if edit { div.card {
                h3 { "Name and note" }
                form method="post" action={ (base) "/info" } {
                    (view::csrf(&c.csrf))
                    div.field { label for="gn" { "Name" } input #gn type="text" name="name" value=(name) required maxlength="64"; }
                    div.field { label for="go" { "Note" } input #go type="text" name="note" value=(note) maxlength="500"; }
                    div.row.end { button.btn type="submit" { "Save" } }
                }
            } }
            @if let (true, Some(g)) = (edit, &ug) {
                div.card {
                    h3 { "Members reach each other's devices" }
                    p.muted { "When on, every member may connect to the devices the other members own, with their own control role." }
                    form method="post" action={ (base) "/options" } {
                        (view::csrf(&c.csrf))
                        label.check { input type="checkbox" name="same_group" value="1" checked[g.same_group]; span { "On" } }
                        div.row.end { button.btn.tonal type="submit" { "Save" } }
                    }
                }
            }
            @if set_strategy { div.card {
                h3 { "Strategy" }
                p.muted {
                    @if device { "Settings for the devices in this group. A device's own strategy wins over this, and this wins over the owner's user group and the server default." }
                    @else { "Settings for the devices this group's members own. A device group's strategy and a device's own strategy win over this." }
                }
                form method="post" action={ (base) "/strategy" } {
                    (view::csrf(&c.csrf))
                    div.field { label for="gs" { "Strategy" } (strategy_select("strategy", &strategies, strategy, "None")) }
                    div.row.end { button.btn.tonal type="submit" { "Assign" } }
                }
            } }
            div.card {
                h3 { "Access rules" }
                @if related.is_empty() { p.muted { "No access rule mentions this group." } }
                @else {
                    ul.explain {
                        @for r in &related {
                            li {
                                "\"" (ug_name(r.user_group)) "\" may reach "
                                @match r.target() {
                                    Target::DeviceGroup(_) => { "this group's devices" }
                                    Target::UserGroup(t) => { "the devices of \"" (ug_name(t)) "\"" }
                                }
                            }
                        }
                    }
                }
                a.btn.text.small href="/access" { "Edit on the Access page" }
            }
            @if !builtin && edit {
                div.card {
                    h3 { "Delete" }
                    p.muted { "Its members go back to the default group; access rules that mention it are removed." }
                    form method="post" action={ (base) "/delete" } data-confirm="Delete this group?" {
                        (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete group" }
                    }
                }
            }
        }
        h3.section { (if device { "Devices" } else { "Members" }) }
        p.muted { "Move " (if device { "devices" } else { "users" }) " between groups by ticking them on the " a href=(if device { "/devices" } else { "/users" }) { (if device { "Devices" } else { "Users" }) } " page, or on their own page." }
        (members(&st, &c.user, device, id, builtin))
    };
    page(&st, &c, Nav::Groups, &format!("{} {name}", if device { "Device group" } else { "User group" }), None, body)
}

/// A group's members, as far as the viewer may see them (`devices.view`, `users.view`).
fn members(st: &Shared, viewer: &crate::db::User, device: bool, id: i64, builtin: bool) -> Markup {
    let inside = |g: Option<i64>| g == Some(id) || (builtin && g.is_none());
    if device {
        let list: Vec<_> = adminroles::visible_devices(st, viewer).into_iter().filter(|d| inside(d.group)).collect();
        html! {
            div.table-wrap {
                @if list.is_empty() { div.empty { "No devices in this group." } }
                @else {
                    table {
                        thead { tr { th { "ID" } th { "Name" } th { "Owner" } th { "Last online" } } }
                        tbody { @for d in &list { tr {
                            td.mono { a href={ "/devices/" (d.id) } { (pretty_id(&d.id)) } }
                            td { (device_name(d)) }
                            td { (d.owner_name.clone().unwrap_or_else(|| "-".into())) }
                            td { (when(d.last_seen)) }
                        } } }
                    }
                }
            }
        }
    } else {
        let list: Vec<_> = adminroles::visible_users(st, viewer).into_iter().filter(|u| inside(u.group)).collect();
        html! {
            div.table-wrap {
                @if list.is_empty() { div.empty { "No users in this group." } }
                @else {
                    table {
                        thead { tr { th { "User" } th { "Role" } th { "Last login" } } }
                        tbody { @for u in &list { tr {
                            td { a href={ "/users/" (u.id) } { (u.name) } }
                            td { (if u.is_admin() { "Admin" } else { "User" }) }
                            td { (when(u.last_login)) }
                        } } }
                    }
                }
            }
        }
    }
}

pub async fn group_action(State(st): State<Shared>, c: Console, Path((kind, id, action)): Path<(String, i64, String)>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let device = kind == "device";
    let back = format!("/groups/{kind}/{id}");
    let f2 = f.clone();
    let action2 = action.clone();
    let r = run(&st, &c, move |st, a| match action2.as_str() {
        "info" => policy::update_group(st, a, device, id, field(&f2, "name"), field(&f2, "note")).map(|_| "Saved"),
        "options" => policy::user_group_options(st, a, id, field(&f2, "same_group") == "1", None).map(|_| "Saved"),
        "strategy" => policy::group_strategy(st, a, device, id, id_of(field(&f2, "strategy"))).map(|_| "Strategy assigned; online devices have it now"),
        "delete" => policy::delete_group(st, a, device, id).map(|_| "Group deleted"),
        _ => Err("Unknown action".into()),
    })
    .await;
    match r {
        Ok(msg) => flash_to(&st, &c, true, msg, if action == "delete" { "/groups" } else { &back }),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

/// Move the ticked users to a user group (from the Users list or a user's page).
pub async fn users_bulk(State(st): State<Shared>, c: Console, axum::Form(f): MultiForm) -> Response {
    let one: HashMap<String, String> = f.iter().cloned().collect();
    if let Err(r) = check_csrf(&c, &one) {
        return r;
    }
    let back = one.get("back").filter(|b| b.starts_with("/users")).cloned().unwrap_or_else(|| "/users".into());
    let ids: Vec<i64> = f.iter().filter(|(k, _)| k == "sel").filter_map(|(_, v)| v.parse().ok()).collect();
    if ids.is_empty() {
        return flash_to(&st, &c, false, "Tick the users to move first", &back);
    }
    let n = ids.len();
    let s = if n == 1 { "" } else { "s" };
    let r = match field(&one, "do") {
        "role" => {
            let role = id_of(field(&one, "control_role"));
            run(&st, &c, move |st, a| policy::set_users_role(st, a, &ids, role)).await.map(|_| format!("Control role set for {n} user{s}"))
        }
        "strategy" => {
            let strategy = id_of(field(&one, "strategy"));
            run(&st, &c, move |st, a| policy::user_strategy(st, a, &ids, strategy)).await.map(|_| format!("Strategy set for {n} user{s}"))
        }
        _ => match id_of(field(&one, "group")) {
            Some(group) => run(&st, &c, move |st, a| policy::move_users(st, a, &ids, group)).await.map(|_| format!("Moved {n} user{s}")),
            None => Err("Pick a group".into()),
        },
    };
    match r {
        Ok(m) => flash_to(&st, &c, true, &m, &back),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

/// Move the ticked devices to a device group or give them a strategy.
pub async fn devices_bulk(State(st): State<Shared>, c: Console, axum::Form(f): MultiForm) -> Response {
    let one: HashMap<String, String> = f.iter().cloned().collect();
    if let Err(r) = check_csrf(&c, &one) {
        return r;
    }
    let back = one.get("back").filter(|b| b.starts_with("/devices")).cloned().unwrap_or_else(|| "/devices".into());
    let ids: Vec<String> = f.iter().filter(|(k, _)| k == "sel").map(|(_, v)| v.clone()).collect();
    if ids.is_empty() {
        return flash_to(&st, &c, false, "Tick the devices first", &back);
    }
    let what = field(&one, "do").to_string();
    let n = ids.len();
    let r = match what.as_str() {
        "group" => match id_of(field(&one, "group")) {
            Some(g) => run(&st, &c, move |st, a| policy::move_devices(st, a, &ids, g)).await.map(|_| format!("Moved {n} device{}", if n == 1 { "" } else { "s" })),
            None => Err("Pick a group".into()),
        },
        "strategy" => {
            let s = id_of(field(&one, "strategy"));
            run(&st, &c, move |st, a| policy::device_strategy(st, a, &ids, s)).await.map(|_| format!("Strategy set on {n} device{}", if n == 1 { "" } else { "s" }))
        }
        _ => Err("Unknown action".into()),
    };
    match r {
        Ok(m) => flash_to(&st, &c, true, &m, &back),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

/// The bulk bar above the Users list.
pub fn users_bulk_bar(st: &Shared, csrf: &str) -> Markup {
    let ugs = st.db.user_groups().unwrap_or_default();
    let roles = st.db.roles().unwrap_or_default();
    let strategies = st.db.strategies().unwrap_or_default();
    html! {
        form #bulk .bulk method="post" action="/users/bulk" {
            (view::csrf(csrf))
            span.lbl { "Ticked users:" }
            label.sr for="bg" { "User group" }
            select #bg name="group" { @for g in &ugs { option value=(g.id) { (g.name) } } }
            button.btn.tonal.small type="submit" name="do" value="group" { (icon("group")) "Move to group" }
            label.sr for="br" { "Control role" }
            select #br name="control_role" {
                @for r in &roles {
                    @if r.reserved.as_deref() == Some("default") { option value="" { (r.name) } }
                    @else if r.reserved.is_none() { option value=(r.id) { (r.name) } }
                }
            }
            button.btn.tonal.small type="submit" name="do" value="role" { "Set control role" }
            label.sr for="strategy" { "Strategy" }
            (strategy_select("strategy", &strategies, None, "No strategy"))
            button.btn.tonal.small type="submit" name="do" value="strategy" { "Set strategy" }
        }
    }
}

/// The bulk bar above the Devices list (admins). One form, two buttons, so
/// the ticked rows go with either.
pub fn devices_bulk_bar(st: &Shared, csrf: &str, group: bool, strategy: bool) -> Markup {
    let dgs = st.db.device_groups().unwrap_or_default();
    let strategies = st.db.strategies().unwrap_or_default();
    html! {
        form #bulk .bulk method="post" action="/devices/bulk" {
            (view::csrf(csrf))
            span.lbl { "Ticked devices:" }
            @if group {
                label.sr for="bdg" { "Device group" }
                select #bdg name="group" { @for g in &dgs { option value=(g.id) { (g.name) } } }
                button.btn.tonal.small type="submit" name="do" value="group" { (icon("workspaces")) "Move to group" }
            }
            @if strategy {
                label.sr for="strategy" { "Strategy" }
                (strategy_select("strategy", &strategies, None, "No strategy of its own"))
                button.btn.tonal.small type="submit" name="do" value="strategy" { (icon("tune")) "Set strategy" }
            }
        }
    }
}

/// The Group card on a user's page.
pub fn user_group_card(st: &Shared, csrf: &str, user_id: i64, group: Option<i64>) -> Markup {
    let ugs = st.db.user_groups().unwrap_or_default();
    let current = group.or_else(|| ugs.iter().find(|g| g.builtin).map(|g| g.id));
    html! {
        div.card {
            h3 { "User group" }
            p.muted { "Decides which devices they may reach (Access) and the strategy for the devices they own." }
            form method="post" action="/users/bulk" {
                (view::csrf(csrf))
                input type="hidden" name="sel" value=(user_id);
                input type="hidden" name="back" value={ "/users/" (user_id) };
                div.field {
                    label for="ug" { "Group" }
                    select #ug name="group" { @for g in &ugs { option value=(g.id) selected[current == Some(g.id)] { (g.name) } } }
                }
                div.row.end { button.btn.tonal type="submit" { "Save group" } }
            }
        }
    }
}

/// The control role card on a user's page.
pub fn user_role_card(st: &Shared, csrf: &str, user_id: i64) -> Markup {
    let roles = st.db.roles().unwrap_or_default();
    let current = st.db.user_role(user_id).ok().flatten();
    html! {
        div.card {
            h3 { "Control role" }
            p.muted { "What they may do in a session on someone else's computer. Default is used when they have none, or theirs is off." }
            form method="post" action="/users/bulk" {
                (view::csrf(csrf))
                input type="hidden" name="sel" value=(user_id);
                input type="hidden" name="back" value={ "/users/" (user_id) };
                input type="hidden" name="do" value="role";
                div.field {
                    label for="ucr" { "Role" }
                    select #ucr name="control_role" {
                        @for r in &roles {
                            @if r.reserved.as_deref() == Some("default") { option value="" selected[current.is_none()] { (r.name) } }
                            @else if r.reserved.is_none() { option value=(r.id) selected[current == Some(r.id)] { (r.name) @if !r.enabled { " (off)" } } }
                        }
                    }
                }
                div.row.end { button.btn.tonal type="submit" { "Save role" } }
            }
        }
    }
}

/// The strategy card on a user's page: settings for the devices they own.
pub fn user_strategy_card(st: &Shared, csrf: &str, user_id: i64) -> Markup {
    let strategies = st.db.strategies().unwrap_or_default();
    let current = st.db.user_strategy(user_id).ok().flatten();
    html! {
        div.card {
            h3 { "Strategy" }
            p.muted { "Settings for the devices they own. A device's own strategy wins over this; this wins over the device group's, the user group's and the server default." }
            form method="post" action="/users/bulk" {
                (view::csrf(csrf))
                input type="hidden" name="sel" value=(user_id);
                input type="hidden" name="back" value={ "/users/" (user_id) };
                input type="hidden" name="do" value="strategy";
                div.field { label for="strategy" { "Strategy" } (strategy_select("strategy", &strategies, current, "None")) }
                div.row.end { button.btn.tonal type="submit" { "Assign" } }
            }
        }
    }
}

/// The Group and strategy cards on a device's page. Admins change them; the
/// owner sees the settings the server applies.
pub fn device_cards(st: &Shared, c: &Console, d: &crate::db::Device) -> Markup {
    let effective = st.db.effective_strategy(&d.id).unwrap_or_default();
    let dgs = st.db.device_groups().unwrap_or_default();
    let strategies = st.db.strategies().unwrap_or_default();
    let current = d.group.or_else(|| dgs.iter().find(|g| g.builtin).map(|g| g.id));
    let gname = dgs.iter().find(|g| Some(g.id) == current).map(|g| g.name.clone()).unwrap_or_default();
    let gr = Grants::of(st, &c.user);
    let (move_it, set_strategy) = (gr.can(Perm::DevicesChangeGroup, On::Device(d)), gr.can(Perm::DevicesChangeStrategy, On::Device(d)));
    html! {
        div.card {
            h3 { "Managed settings" }
            p.muted {
                "What the server sets on this device, from its strategy, its group's, its owner's group's and the server default."
            }
            @if effective.is_empty() { p { "Nothing: the device uses its own settings." } }
            @else { p { (policy::strategy_text(&effective)) } }
            @if !move_it { p.muted { "Group: " (gname) } }
        }
        @if move_it || set_strategy {
            div.card {
                h3 { "Group and strategy" }
                @if move_it { form method="post" action="/devices/bulk" {
                    (view::csrf(&c.csrf))
                    input type="hidden" name="do" value="group";
                    input type="hidden" name="sel" value=(d.id);
                    input type="hidden" name="back" value={ "/devices/" (d.id) };
                    div.field {
                        label for="dg" { "Device group" }
                        select #dg name="group" { @for g in &dgs { option value=(g.id) selected[current == Some(g.id)] { (g.name) } } }
                    }
                    div.row.end { button.btn.tonal type="submit" { "Move" } }
                } }
                @if set_strategy { form method="post" action="/devices/bulk" {
                    (view::csrf(&c.csrf))
                    input type="hidden" name="do" value="strategy";
                    input type="hidden" name="sel" value=(d.id);
                    input type="hidden" name="back" value={ "/devices/" (d.id) };
                    div.field { label for="ds" { "Its own strategy (wins over the groups')" } (strategy_select("strategy", &strategies, d.strategy, "None")) }
                    div.row.end { button.btn.tonal type="submit" { "Assign" } }
                } }
            }
        }
    }
}

// --- access: rules and control roles -----------------------------------------------

fn perm_checks(prefix: &str, p: &Permissions) -> Markup {
    html! {
        div.checks {
            @for (name, label, on) in p.fields() {
                label.check { input type="checkbox" name={ (prefix) (name) } value="1" checked[on]; span { (label) } }
            }
        }
    }
}

/// A control role's permissions as one line (read-only view).
fn role_line(r: &Role) -> String {
    let pick = |want: RoleState| -> Vec<&'static str> {
        r.perms.fields().into_iter().filter(|f| f.0 != "view" && r.state(f.0) == want).map(|f| f.1).collect()
    };
    let (on, off) = (pick(RoleState::Enable), pick(RoleState::Disable));
    let mut parts = Vec::new();
    if !on.is_empty() {
        parts.push(format!("Enable: {}", on.join(", ")));
    }
    if !off.is_empty() {
        parts.push(format!("Disable: {}", off.join(", ")));
    }
    if parts.is_empty() { "Everything follows the client's settings".into() } else { parts.join(". ") }
}

/// One select per permission: use client settings, enable or disable.
fn role_states(r: Option<&Role>) -> Markup {
    html! {
        div.states {
            @for (name, label, _) in Permissions::ALL.fields() {
                @if name != "view" {
                    @let now = r.map(|r| r.state(name)).unwrap_or(RoleState::Client);
                    div.field.inline {
                        label { (label) }
                        select name={ "s_" (name) } {
                            @for st in [RoleState::Client, RoleState::Enable, RoleState::Disable] {
                                option value=(format!("{st:?}").to_lowercase()) selected[st == now] { (st.label()) }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn perms_from_form(prefix: &str, f: &HashMap<String, String>) -> Permissions {
    let mut p = Permissions::NONE;
    for (name, _, _) in Permissions::NONE.fields() {
        p.set(name, field(f, &format!("{prefix}{name}")) == "1");
    }
    p
}

fn states_from_form(f: &HashMap<String, String>) -> Result<(Permissions, Permissions), String> {
    let mut states = std::collections::BTreeMap::new();
    for (name, _, _) in Permissions::NONE.fields() {
        if name == "view" {
            continue;
        }
        if let Some(st) = RoleState::parse(field(f, &format!("s_{name}"))) {
            states.insert(name.to_string(), st);
        }
    }
    Role::from_states(&states)
}

pub async fn access(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = allowed(&st, &c, Nav::Access, &[USER_GROUPS, CONTROL_ROLES].concat()) {
        return r;
    }
    let gr = Grants::of(&st, &c.user);
    let (edit_rules, edit_roles) = (gr.can(Perm::UserGroupsEdit, On::Any), gr.can(Perm::ControlRolesEdit, On::Any));
    let (see_rules, see_roles) = (edit_rules || gr.can(Perm::UserGroupsView, On::Any), edit_roles || gr.can(Perm::ControlRolesView, On::Any));
    let ugs = st.db.user_groups().unwrap_or_default();
    let dgs = st.db.device_groups().unwrap_or_default();
    let roles = st.db.roles().unwrap_or_default();
    let rules = st.db.rules().unwrap_or_default();
    let ug_name = |i: i64| ugs.iter().find(|g| g.id == i).map(|g| g.name.clone()).unwrap_or_else(|| "?".into());
    let dg_name = |i: i64| dgs.iter().find(|g| g.id == i).map(|g| g.name.clone()).unwrap_or_else(|| "?".into());
    let body = html! {
        div.card {
            h3 { "Who may connect to what" }
            p.muted { "The server checks every connection before the device hears of it:" }
            ol.explain {
                li { "Admins may reach every device, with full control. Owners have full control of their own devices." }
                li { "A user group can let its members reach each other's devices (on the group's page)." }
                li { "The rules below let a user group reach a device group, or the devices of another user group. Several matching rules add up." }
                li { "Anyone else logged in is refused on managed devices (ones with an owner or in a device group other than Default)." }
                li { "Someone not logged in is let through to the device's password unless its strategy requires a login." }
            }
            p.muted { "What a session may do then comes from the controller's control role (below): each permission follows the connected computer's own setting, or is turned on or off whatever it says." }
        }
        @if see_rules {
        h3.section { "Access rules" }
        @if !edit_rules { (read_only("the access rules")) }
        @if edit_rules { div.card {
            form.form-grid method="post" action="/access/rules" {
                (view::csrf(&c.csrf))
                div.field {
                    label for="rug" { "Members of user group" }
                    select #rug name="user_group" { @for g in &ugs { option value=(g.id) { (g.name) } } }
                }
                div.field {
                    label for="rt" { "May reach" }
                    select #rt name="target" {
                        optgroup label="Device groups" { @for g in &dgs { option value={ "d" (g.id) } { "Devices in " (g.name) } } }
                        optgroup label="User groups" { @for g in &ugs { option value={ "u" (g.id) } { "Devices owned by " (g.name) } } }
                    }
                }
                div.field { label { "\u{00a0}" } button.btn type="submit" { (icon("add")) "Add rule" } }
            }
        } }
        div.table-wrap {
            @if rules.is_empty() { div.empty { "No access rules yet: only admins, owners and same-group members reach managed devices." } }
            @else {
                table {
                    thead { tr { th { "Members of" } th { "May reach" } th { "Added" } th {} } }
                    tbody {
                        @for r in &rules {
                            tr {
                                td { span.chip.primary { (icon_small("group")) (ug_name(r.user_group)) } }
                                td {
                                    @match r.target() {
                                        Target::DeviceGroup(g) => { "Devices in " a href={ "/groups/device/" (g) } { (dg_name(g)) } }
                                        Target::UserGroup(g) => { "Devices owned by " a href={ "/groups/user/" (g) } { (ug_name(g)) } }
                                    }
                                }
                                td { (when(r.created)) }
                                td.actions {
                                    @if edit_rules {
                                        form.inline method="post" action={ "/access/rules/" (r.id) "/delete" } data-confirm="Remove this access rule?" {
                                            (view::csrf(&c.csrf)) button.btn.danger-text.small type="submit" { "Remove" }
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
        @if see_roles {
        h3.section { "Control roles" }
        p.muted {
            "What a controller may do once connected, as in RustDesk. Each user has one (on their page); \"Default\" is for everyone without one, "
            "or whose role is off, and \"Not Logged\" for people not logged in to this server. A role that is off leaves everything to the connected computer."
        }
        @if !edit_roles { (read_only("the control roles")) }
        div.cards {
            @for r in &roles {
                @if !edit_roles {
                    div.card {
                        h3 { (r.name) @if !r.enabled { " " span.chip { "Off" } } }
                        p { (role_line(r)) }
                    }
                } @else { div.card {
                    form method="post" action={ "/access/roles/" (r.id) "/save" } {
                        (view::csrf(&c.csrf))
                        @if r.reserved.is_some() {
                            h3 { (r.name) }
                            input type="hidden" name="name" value=(r.name);
                        } @else {
                            div.field { label for={ "rn" (r.id) } { "Name" } input id={ "rn" (r.id) } type="text" name="name" value=(r.name) required maxlength="64"; }
                        }
                        label.check { input type="checkbox" name="enabled" value="1" checked[r.enabled]; span { "On" } }
                        (role_states(Some(r)))
                        div.row.end { button.btn.tonal type="submit" { "Save" } }
                    }
                    @if r.reserved.is_none() {
                        form.row.end method="post" action={ "/access/roles/" (r.id) "/delete" } data-confirm="Delete this role?" {
                            (view::csrf(&c.csrf)) button.btn.danger-text.small type="submit" { (icon("delete")) "Delete role" }
                        }
                    }
                } }
            }
            @if edit_roles { div.card {
                h3 { "New role" }
                form method="post" action="/access/roles" {
                    (view::csrf(&c.csrf))
                    div.field { label for="nrn" { "Name" } input #nrn type="text" name="name" required maxlength="64" placeholder="Helpdesk"; }
                    input type="hidden" name="enabled" value="1";
                    (role_states(None))
                    div.row.end { button.btn type="submit" { (icon("add")) "Add role" } }
                }
            } }
        }
        }
    };
    page(&st, &c, Nav::Access, "Access", None, body)
}

pub async fn rule_create(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let t = field(&f, "target");
    let target = match (t.get(..1), t.get(1..).and_then(|x| x.parse().ok())) {
        (Some("d"), Some(g)) => Target::DeviceGroup(g),
        (Some("u"), Some(g)) => Target::UserGroup(g),
        _ => return flash_to(&st, &c, false, "Pick what they may reach", "/access"),
    };
    let Some(ug) = id_of(field(&f, "user_group")) else {
        return flash_to(&st, &c, false, "Pick a group", "/access");
    };
    let role = st.db.reserved_role("default").ok().flatten().map(|r| r.id).unwrap_or(0);
    let r = run(&st, &c, move |st, a| policy::put_rule(st, a, ug, target, role)).await;
    done(&st, &c, r, "Rule saved", "/access", "/access")
}

pub async fn rule_delete(State(st): State<Shared>, c: Console, Path(id): Path<i64>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let r = run(&st, &c, move |st, a| policy::delete_rule(st, a, id)).await;
    done(&st, &c, r, "Rule removed", "/access", "/access")
}

pub async fn role_create(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let (p, force) = match states_from_form(&f) {
        Ok(x) => x,
        Err(e) => return flash_to(&st, &c, false, &e, "/access"),
    };
    let on = field(&f, "enabled") == "1";
    let name = field(&f, "name").to_string();
    let r = run(&st, &c, move |st, a| policy::create_role(st, a, &name, p, force, on)).await;
    done(&st, &c, r, "Role added", "/access", "/access")
}

pub async fn role_action(State(st): State<Shared>, c: Console, Path((id, action)): Path<(i64, String)>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let states = states_from_form(&f);
    let on = field(&f, "enabled") == "1";
    let name = field(&f, "name").to_string();
    let r = run(&st, &c, move |st, a| match action.as_str() {
        "save" => states.and_then(|(p, force)| policy::update_role(st, a, id, &name, p, force, on)).map(|_| "Role saved"),
        "delete" => policy::delete_role(st, a, id).map(|_| "Role deleted"),
        _ => Err("Unknown action".into()),
    })
    .await;
    match r {
        Ok(m) => flash_to(&st, &c, true, m, "/access"),
        Err(e) => flash_to(&st, &c, false, &e, "/access"),
    }
}

// --- strategies ------------------------------------------------------------------

pub async fn strategies(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = allowed(&st, &c, Nav::Strategies, STRATEGIES) {
        return r;
    }
    let edit = adminroles::can(&st, &c.user, Perm::StrategiesEdit, On::Any);
    let list = st.db.strategies().unwrap_or_default();
    let default = st.db.default_strategy().ok().flatten();
    let ugs = st.db.user_groups().unwrap_or_default();
    let dgs = st.db.device_groups().unwrap_or_default();
    let devices = st.db.devices(&Scope::All).unwrap_or_default();
    let body = html! {
        p.muted.narrow {
            "A strategy sets Tether settings on devices from here, and the app shows them as managed by your organization. "
            "Settings left unset stay as each device has them. A device gets, in order of precedence: its own strategy, "
            "its device group's, its owner's user group's, then the server default. Changes reach online devices at once."
        }
        @if !edit { (read_only("the strategies")) }
        @if edit { div.cards {
            div.card {
                h3 { "New strategy" }
                form method="post" action="/strategies" {
                    (view::csrf(&c.csrf))
                    div.field { label for="sn" { "Name" } input #sn type="text" name="name" required maxlength="64" placeholder="Locked-down kiosks"; }
                    div.row.end { button.btn type="submit" { (icon("add")) "Add strategy" } }
                }
            }
            div.card {
                h3 { "Server default" }
                p.muted { "Applies to every device, under any group or device strategy." }
                form method="post" action="/strategies/default" {
                    (view::csrf(&c.csrf))
                    div.field { label for="ds" { "Strategy" } (strategy_select("strategy", &list, default, "None")) }
                    div.row.end { button.btn.tonal type="submit" { "Save" } }
                }
            }
        } }
        h3.section { "Strategies" }
        div.table-wrap {
            @if list.is_empty() { div.empty { "No strategies yet." } }
            @else {
                table {
                    thead { tr { th { "Name" } th { "Sets" } th { "Used by" } th { "Changed" } th {} } }
                    tbody {
                        @for s in &list {
                            @let uses = ugs.iter().filter(|g| g.strategy == Some(s.id)).count() + dgs.iter().filter(|g| g.strategy == Some(s.id)).count();
                            @let devs = devices.iter().filter(|d| d.strategy == Some(s.id)).count();
                            tr {
                                td { a href={ "/strategies/" (s.id) } { (s.name) } @if !s.enabled { " " span.chip.warn { "Off" } } }
                                td.wrap.muted { (policy::strategy_text(&s.body)) }
                                td {
                                    div.chips {
                                        @if default == Some(s.id) { span.chip.primary { "Server default" } }
                                        @if uses > 0 { span.chip { (uses) " group" @if uses != 1 { "s" } } }
                                        @if devs > 0 { span.chip { (devs) " device" @if devs != 1 { "s" } } }
                                        @if default != Some(s.id) && uses == 0 && devs == 0 { span.muted { "Nothing" } }
                                    }
                                }
                                td { (when(s.updated)) }
                                td.actions { a.btn.text.small href={ "/strategies/" (s.id) } { "Edit" } }
                            }
                        }
                    }
                }
            }
        }
    };
    page(&st, &c, Nav::Strategies, "Strategies", None, body)
}

pub async fn strategy_create(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let name = field(&f, "name").to_string();
    let r = run(&st, &c, move |st, a| policy::create_strategy(st, a, &name, &Strategy::default())).await;
    match r {
        Ok(id) => flash_to(&st, &c, true, "Strategy added; choose what it sets", &format!("/strategies/{id}")),
        Err(e) => flash_to(&st, &c, false, &e, "/strategies"),
    }
}

pub async fn strategy_default(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let id = id_of(field(&f, "strategy"));
    let r = run(&st, &c, move |st, a| policy::set_default_strategy(st, a, id)).await;
    done(&st, &c, r, "Server default saved", "/strategies", "/strategies")
}

fn tri(name: &str, label: &str, help: &str, v: Option<bool>, on: &str, off: &str) -> Markup {
    html! {
        div.field {
            label for=(name) { (label) }
            select id=(name) name=(name) {
                option value="" selected[v.is_none()] { "Not set (each device decides)" }
                option value="1" selected[v == Some(true)] { (on) }
                option value="0" selected[v == Some(false)] { (off) }
            }
            @if !help.is_empty() { span.help { (help) } }
        }
    }
}

fn num(name: &str, label: &str, help: &str, v: Option<u16>, min: u16, max: Option<u16>) -> Markup {
    html! {
        div.field {
            label for=(name) { (label) }
            input id=(name) type="number" name=(name) min=(min) max=[max] value=[v] placeholder="Not set";
            span.help { (help) }
        }
    }
}

pub async fn strategy(State(st): State<Shared>, c: Console, Path(id): Path<i64>) -> Response {
    if let Some(r) = allowed(&st, &c, Nav::Strategies, STRATEGIES) {
        return r;
    }
    let edit = adminroles::can(&st, &c.user, Perm::StrategiesEdit, On::Any);
    let Ok(s) = policy::strategy(&st, id) else { return not_found(&st, &c, Nav::Strategies, "There's no such strategy.") };
    let b = &s.body;
    let base = format!("/strategies/{id}");
    let ugs: Vec<_> = st.db.user_groups().unwrap_or_default().into_iter().filter(|g| g.strategy == Some(id)).collect();
    let dgs: Vec<_> = st.db.device_groups().unwrap_or_default().into_iter().filter(|g| g.strategy == Some(id)).collect();
    let devs: Vec<_> = st.db.devices(&Scope::All).unwrap_or_default().into_iter().filter(|d| d.strategy == Some(id)).collect();
    let is_default = st.db.default_strategy().ok().flatten() == Some(id);
    let perms = b.perms.unwrap_or(Permissions::ALL);
    let body = html! {
        p.crumb { a href="/strategies" { (icon_small("arrow_back")) " All strategies" } }
        @if !edit { (read_only("this strategy")) }
        form method="post" action={ (base) "/save" } {
            (view::csrf(&c.csrf))
            div.cards {
                div.card.span {
                    div.form-grid {
                        div.field { label for="n" { "Name" } input #n type="text" name="name" value=(s.name) required maxlength="64"; }
                        div.field {
                            label { "Used by" }
                            div.chips {
                                @if is_default { span.chip.primary { "Server default" } }
                                @for g in &ugs { a.chip href={ "/groups/user/" (g.id) } { (icon_small("group")) (g.name) } }
                                @for g in &dgs { a.chip href={ "/groups/device/" (g.id) } { (icon_small("workspaces")) (g.name) } }
                                @for d in &devs { a.chip href={ "/devices/" (d.id) } { (icon_small("desktop")) (pretty_id(&d.id)) } }
                                @if !is_default && ugs.is_empty() && dgs.is_empty() && devs.is_empty() { span.muted { "Nothing yet: assign it on a group's or device's page." } }
                            }
                        }
                    }
                }
                div.card {
                    h3 { "Incoming sessions" }
                    (tri("allow_incoming", "Incoming sessions", "Off refuses every incoming session, also on the LAN.", b.allow_incoming, "Allowed", "Refused"))
                    div.field {
                        label for="accept_mode" { "How sessions are accepted" }
                        select #accept_mode name="accept_mode" {
                            @for (v, l) in [("", "Not set (each device decides)"), ("password", "With the password"), ("approve", "By clicking Accept on the device"), ("both", "Either way")] {
                                option value=(v) selected[b.accept_mode.as_deref().unwrap_or("") == v] { (l) }
                            }
                        }
                    }
                    (tri("always_notify", "Ask on the device every time", "Someone at the device must click Accept even when the password was right.", b.always_notify, "Always ask", "Don't force"))
                    (tri("require_login", "Only logged-in controllers", "Refuse controllers that aren't logged in to this server (also direct LAN connections).", b.require_login, "Required", "Not required"))
                    (tri("allow_direct", "Direct LAN connections", "Off closes the device's LAN listener; sessions go through this server.", b.allow_direct, "Allowed", "Off"))
                    div.field {
                        label for="ip_whitelist_on" { "IP whitelist" }
                        select #ip_whitelist_on name="ip_whitelist_on" {
                            @for (v, l) in [("", "Not set (each device decides)"), ("1", "Only the addresses below"), ("0", "Off (anyone may connect)")] {
                                option value=(v) selected[match &b.ip_whitelist { None => v.is_empty(), Some(w) if w.is_empty() => v == "0", Some(_) => v == "1" }] { (l) }
                            }
                        }
                        textarea name="ip_whitelist" rows="3" placeholder="192.168.1.0/24" { (b.ip_whitelist.as_deref().unwrap_or(&[]).join("\n")) }
                        span.help { "One address or range a line, like 10.0.0.5 or 192.168.1.0/24. Others are refused, also on direct LAN connections." }
                    }
                }
                div.card {
                    h3 { "Passwords" }
                    div.field {
                        label for="pp" { "Permanent password" }
                        input #pp type="password" name="permanent_password" minlength="8" maxlength="128" autocomplete="new-password"
                            placeholder=(if b.permanent_password.is_some() { "Set (type to replace)" } else { "Not set" });
                        span.help { "Sent to the devices once; they keep only a verifier and never show it. Leave blank to keep." }
                    }
                    @if b.permanent_password.is_some() {
                        label.check style="margin-bottom: 12px" { input type="checkbox" name="clear_password" value="1"; span { "Remove the permanent password from this strategy" } }
                    }
                    (num("otp_length", "One-time password length", "4 to 16 characters; 0 turns one-time passwords off.", b.otp_length.map(u16::from), 0, Some(16)))
                    h3 { "Display" }
                    (num("max_quality", "Highest image quality", "10 to 100.", b.max_quality.map(u16::from), 10, Some(100)))
                    (num("max_fps", "Highest frame rate", "Frames a second, from 1. Without it the app allows up to 240; a higher or lower number here replaces that. Real frame rates above 60 depend on how fast the computer captures its screen and on the network.", b.max_fps, 1, None))
                }
                div.card {
                    h3 { "The app" }
                    (tri("lock_settings", "Lock settings", "The app's settings become read-only, marked as managed by your organization.", b.lock_settings, "Locked", "Not locked"))
                    (tri("record_incoming", "Record incoming sessions", "The device records every session it shares into its Recordings folder (the person there sees it), and the audit log notes each recording.", b.record_incoming, "Record", "Don't record"))
                    (tri("ask_for_note", "Ask for a note", "When a session the device started ends, the app asks for a note on it. Notes show in the audit log.", b.ask_for_note, "Ask", "Don't ask"))
                    (tri("allow_privacy", "Privacy mode", "Lets controllers blank the device's own screen while they work. Off takes the permission away whatever the role says.", b.allow_privacy, "Allowed", "Not allowed"))
                }
                div.card.span {
                    h3 { "What controllers may do" }
                    label.check {
                        input type="checkbox" name="limit_perms" value="1" checked[b.perms.is_some()];
                        span { "Limit permissions on these devices" span.sub { "Ticked boxes stay allowed; a control role can only narrow them further." } }
                    }
                    (perm_checks("p_", &perms))
                }
                div.card.span {
                    h3 { "Other settings" }
                    div.field {
                        label for="options" { "Settings the app keeps" }
                        textarea #options name="options" rows="4" spellcheck="false" placeholder="hide-tray=Y\nenable-check-update=N" { (b.options.as_ref().map(tether_proto::options::format).unwrap_or_default()) }
                        span.help { "One key=value per line, with the same keys as a custom client's override settings. The device's user can't change them while the strategy applies." }
                    }
                    (super::custom::option_keys())
                }
            }
            div.row.end { button.btn type="submit" { (icon("check")) "Save strategy" } }
        }
        h3.section { "Turn off, copy or delete" }
        @if s.enabled {
            p.muted { "Turning it off keeps where it's assigned, but devices stop getting its settings until you turn it on again." }
        } @else {
            p.muted { "This strategy is off: devices it's assigned to don't get its settings." }
        }
        div.row {
            form.inline method="post" action={ (base) "/enable" } {
                (view::csrf(&c.csrf))
                input type="hidden" name="on" value=(if s.enabled { "0" } else { "1" });
                @if s.enabled { button.btn.outlined type="submit" { (icon("block")) "Turn off" } }
                @else { button.btn.tonal type="submit" { (icon("check")) "Turn on" } }
            }
            form.inline method="post" action={ (base) "/duplicate" } {
                (view::csrf(&c.csrf)) button.btn.outlined type="submit" { (icon("copy")) "Duplicate" }
            }
            form.inline method="post" action={ (base) "/delete" } data-confirm="Delete this strategy? It's taken off everything it was assigned to." {
                (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete strategy" }
            }
        }
    };
    page(&st, &c, Nav::Strategies, &format!("Strategy {}", s.name), None, body)
}

fn strategy_from_form(f: &HashMap<String, String>) -> Res<(Strategy, bool)> {
    let tri = |k: &str| match field(f, k) {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    };
    fn num<T: std::str::FromStr>(f: &HashMap<String, String>, k: &str) -> Res<Option<T>> {
        let v = field(f, k).trim();
        if v.is_empty() {
            return Ok(None);
        }
        v.parse().map(Some).map_err(|_| format!("\"{v}\" isn't a number in range"))
    }
    let pw = field(f, "permanent_password");
    let clear = field(f, "clear_password") == "1";
    let s = Strategy {
        name: None,
        allow_incoming: tri("allow_incoming"),
        accept_mode: Some(field(f, "accept_mode").to_string()).filter(|m| !m.is_empty()),
        perms: (field(f, "limit_perms") == "1").then(|| perms_from_form("p_", f)),
        permanent_password: (!pw.is_empty()).then(|| pw.to_string()),
        otp_length: num(f, "otp_length")?,
        require_login: tri("require_login"),
        allow_direct: tri("allow_direct"),
        always_notify: tri("always_notify"),
        lock_settings: tri("lock_settings"),
        record_incoming: tri("record_incoming"),
        max_quality: num(f, "max_quality")?,
        max_fps: num(f, "max_fps")?,
        allow_privacy: tri("allow_privacy"),
        ask_for_note: tri("ask_for_note"),
        options: {
            let o = tether_proto::options::parse(field(f, "options")).map_err(|e| format!("Other settings: {e}"))?;
            if o.keys().any(|k| tether_proto::options::key(k).is_some_and(|k| k.preset)) {
                return Err("Other settings: preset-… keys belong in a custom client, not a strategy".into());
            }
            (!o.is_empty()).then_some(o)
        },
        ip_whitelist: match field(f, "ip_whitelist_on") {
            "1" => {
                let w = tether_proto::ipmatch::parse_list(field(f, "ip_whitelist").split(|c: char| c == '\n' || c == ',' || c == ' '))?;
                if w.is_empty() {
                    return Err("Add at least one address or range to the IP whitelist, or turn it off".into());
                }
                Some(w)
            }
            "0" => Some(Vec::new()),
            _ => None,
        },
    };
    Ok((s, !clear))
}

pub async fn strategy_action(State(st): State<Shared>, c: Console, Path((id, action)): Path<(i64, String)>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let back = format!("/strategies/{id}");
    let r = match action.as_str() {
        "save" => match strategy_from_form(&f) {
            Ok((s, keep)) => {
                let name = field(&f, "name").to_string();
                run(&st, &c, move |st, a| policy::update_strategy(st, a, id, &name, &s, keep)).await.map(|_| ("Saved; online devices have it now", back.clone()))
            }
            Err(e) => Err(e),
        },
        "enable" => {
            let on = field(&f, "on") == "1";
            run(&st, &c, move |st, a| policy::set_strategy_enabled(st, a, id, on)).await.map(|_| (if on { "Strategy on; online devices have it now" } else { "Strategy off; devices no longer get its settings" }, back.clone()))
        }
        "duplicate" => run(&st, &c, move |st, a| policy::duplicate_strategy(st, a, id)).await.map(|n| ("Copy made; it isn't assigned to anything yet", format!("/strategies/{n}"))),
        "delete" => run(&st, &c, move |st, a| policy::delete_strategy(st, a, id)).await.map(|_| ("Strategy deleted", "/strategies".to_string())),
        _ => Err("Unknown action".into()),
    };
    match r {
        Ok((m, to)) => flash_to(&st, &c, true, m, &to),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

// --- address books ---------------------------------------------------------------

fn right_chip(r: BookRight) -> Markup {
    match r {
        BookRight::Manage => html! { span.chip.primary { (r.label()) } },
        BookRight::Write => html! { span.chip.ok { (r.label()) } },
        BookRight::Read => html! { span.chip { (r.label()) } },
    }
}

pub async fn books(State(st): State<Shared>, c: Console) -> Response {
    let list = match policy::books(&st, &c.user) {
        Ok(l) => l,
        Err(e) => return flash_to(&st, &c, false, &e, "/devices"),
    };
    let body = html! {
        p.muted.narrow {
            "Address books keep the computers people connect to: ID, name, tags, a note and, if you like, a password the apps use to connect. "
            "Everyone has \"My address book\", which only they see. Shared address books can be shared with users, user groups or everyone: read only, read and write, or full control. "
            "The Tether app shows them when it's logged in to this server."
        }
        div.card {
            h3 { "New shared address book" }
            form.row method="post" action="/books" {
                (view::csrf(&c.csrf))
                div.field.grow1 { label for="bn" { "Name" } input #bn type="text" name="name" required maxlength="64" placeholder="Customers"; }
                button.btn type="submit" { (icon("add")) "Add" }
            }
        }
        div.table-wrap {
            table {
                thead { tr { th { "Name" } th { "Owner" } th { "Computers" } th { "You" } th {} } }
                tbody {
                    @for (b, r) in &list {
                        tr {
                            td { a href={ "/books/" (b.id) } { (b.name) } @if b.personal { span.sub { "Only you see this one" } } }
                            td { (b.owner_name.clone().unwrap_or_else(|| "(deleted user)".into())) }
                            td { (b.entries) }
                            td { (right_chip(*r)) }
                            td.actions { a.btn.text.small href={ "/books/" (b.id) } { "Open" } }
                        }
                    }
                }
            }
        }
    };
    page(&st, &c, Nav::Books, "Address books", None, body)
}

pub async fn book_create(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let name = field(&f, "name").to_string();
    let r = run(&st, &c, move |st, a| policy::create_book(st, a, &name)).await;
    match r {
        Ok(id) => flash_to(&st, &c, true, "Address book added", &format!("/books/{id}")),
        Err(e) => flash_to(&st, &c, false, &e, "/books"),
    }
}

/// A tag chip in its colour (the nearest one the console offers).
fn tag_chip(book: &tether_proto::book::Book, t: &str) -> Markup {
    match book.color(t) {
        Some(c) => html! { span class={ "chip tag-c" (tether_proto::book::nearest_color(c)) } { (t) } },
        None => html! { span.chip { (t) } },
    }
}

pub async fn book(State(st): State<Shared>, c: Console, Path(id): Path<i64>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Ok((b, right)) = policy::book(&st, &c.user, id) else { return not_found(&st, &c, Nav::Books, "There's no such address book, or it isn't shared with you.") };
    let content = st.db.book_content(id).unwrap_or_default();
    let shares = st.db.book_shares(id).unwrap_or_default();
    let write = right >= BookRight::Write;
    let manage = right == BookRight::Manage;
    let base = format!("/books/{id}");
    let (users, ugs) = if manage && !b.personal { (st.db.users().unwrap_or_default(), st.db.user_groups().unwrap_or_default()) } else { (vec![], vec![]) };
    let bin = if write { st.db.book_bin(id).unwrap_or_default() } else { vec![] };
    // "Import from the device list": the devices this account can see.
    let devices = if write { adminroles::visible_devices(&st, &c.user) } else { vec![] };
    let untagged = q.contains_key("untagged");
    let tag = q.get("tag").cloned().unwrap_or_default();
    let shown: Vec<&BookEntry> = content
        .entries
        .iter()
        .filter(|e| match tag.as_str() {
            _ if untagged => e.tags.is_empty(),
            "" => true,
            t => e.tags.iter().any(|x| x == t),
        })
        .collect();
    let body = html! {
        p.crumb { a href="/books" { (icon_small("arrow_back")) " All address books" } }
        div.row { (right_chip(right)) span.muted { "Owner: " (b.owner_name.clone().unwrap_or_else(|| "(deleted user)".into())) } }
        @if write {
            h3.section { "Add a computer" }
            div.card {
                form.form-grid method="post" action={ (base) "/entry" } {
                    (view::csrf(&c.csrf))
                    div.field {
                        label for="ei" { "ID" }
                        input #ei type="text" name="id" required maxlength="64" placeholder="123 456 789" list="book-devices";
                        @if !devices.is_empty() { span.help { "Start typing to pick from the device list." } }
                        datalist #book-devices { @for d in &devices { option value=(d.id) { (device_name(d)) } } }
                    }
                    div.field { label for="ea" { "Name" } input #ea type="text" name="alias" maxlength="64"; }
                    div.field { label for="et" { "Tags" } input #et type="text" name="tags" maxlength="400" placeholder="office, linux"; span.help { "Separate tags with commas." } }
                    div.field { label for="en" { "Note" } input #en type="text" name="note" maxlength="500"; }
                    div.field {
                        label for="ep" { "Password" }
                        input #ep type="password" name="password" maxlength="128" autocomplete="new-password";
                        span.help { "Optional. The apps use it to connect. Saving a computer again with this box empty keeps its password." }
                    }
                    label.check { input type="checkbox" name="clear_password" value="1"; " Remove the saved password" }
                    div.row.end { button.btn type="submit" { (icon("add")) "Save computer" } }
                }
            }
        }
        h3.section { "Computers" }
        @if !content.tags.is_empty() {
            div.chips.filter-chips {
                a class={ "chip" @if tag.is_empty() && !untagged { " primary" } } href=(base) { "All" }
                a class={ "chip" @if untagged { " primary" } } href={ (base) "?untagged=1" } { "Untagged" }
                @for t in &content.tags {
                    a class={ "chip" @if !untagged && tag == *t { " primary" } } href={ (base) "?tag=" (urlencode(t)) } { (t) }
                }
            }
        }
        div.table-wrap {
            @if shown.is_empty() { div.empty { @if content.entries.is_empty() { "No computers in this address book yet." } @else { "No computers with this tag." } } }
            @else {
                table {
                    thead { tr { th { "ID" } th { "Name" } th { "Tags" } th { "Note" } th { "Password" } @if write { th {} } } }
                    tbody {
                        @for e in &shown {
                            tr {
                                td.mono { (pretty_id(&e.id)) }
                                td { (if e.alias.is_empty() { "-" } else { &e.alias }) }
                                td { div.chips { @for t in &e.tags { (tag_chip(&content, t)) } } }
                                td.wrap.muted { (e.note) }
                                td { @if !e.password.is_empty() { span.chip { "Saved" } } @else if !content.password.is_empty() { span.muted { "Book's" } } @else { "-" } }
                                @if write {
                                    td.actions {
                                        form.inline method="post" action={ (base) "/remove" } data-confirm="Move this computer to the recycle bin?" {
                                            (view::csrf(&c.csrf))
                                            input type="hidden" name="peer" value=(e.id);
                                            button.btn.danger-text.small type="submit" { "Remove" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        @if write && !content.tags.is_empty() {
            h3.section { "Tags" }
            div.card {
                @for t in &content.tags {
                    form.row method="post" action={ (base) "/tag_color" } {
                        (view::csrf(&c.csrf))
                        input type="hidden" name="tag" value=(t);
                        span.grow1 { (tag_chip(&content, t)) }
                        select name="color" aria-label={ "Colour of " (t) } {
                            option value="" selected[content.color(t).is_none()] { "No colour" }
                            @for (i, (name, rgb)) in tether_proto::book::TAG_COLORS.iter().enumerate() {
                                option value=(rgb) selected[content.color(t).map(tether_proto::book::nearest_color) == Some(i)] { (name) }
                            }
                        }
                        button.btn.tonal.small type="submit" { "Set" }
                    }
                }
            }
        }
        @if write {
            h3.section { "Recycle bin" }
            div.card {
                p.muted { "Removed computers stay here for " (crate::store::BIN_DAYS) " days." }
                @if bin.is_empty() { p.muted { "The recycle bin is empty." } }
                @for e in &bin {
                    div.row {
                        span.mono { (pretty_id(&e.peer)) }
                        span.grow1 { (if e.alias.is_empty() { "" } else { &e.alias }) }
                        span.muted { "Removed " (when(e.deleted)) }
                        form.inline method="post" action={ (base) "/restore" } {
                            (view::csrf(&c.csrf)) input type="hidden" name="peer" value=(e.peer);
                            button.btn.text.small type="submit" { "Restore" }
                        }
                        form.inline method="post" action={ (base) "/purge" } data-confirm="Delete this computer for good?" {
                            (view::csrf(&c.csrf)) input type="hidden" name="peer" value=(e.peer);
                            button.btn.danger-text.small type="submit" { "Delete" }
                        }
                    }
                }
                @if !bin.is_empty() {
                    form method="post" action={ (base) "/purge" } data-confirm="Delete everything in the recycle bin for good?" {
                        (view::csrf(&c.csrf)) div.row.end { button.btn.danger-text type="submit" { (icon("delete")) "Empty recycle bin" } }
                    }
                }
            }
        }
        @if manage {
            h3.section { "Address book password" }
            div.card {
                p.muted { "The apps use it for any computer in this address book that has no password of its own. "
                    @if content.password.is_empty() { "No password is set." } @else { "A password is set." } }
                form.row method="post" action={ (base) "/password" } {
                    (view::csrf(&c.csrf))
                    div.field.grow1 { label for="bp" { "New password" } input #bp type="password" name="password" maxlength="128" autocomplete="new-password"; }
                    button.btn.tonal type="submit" { "Save" }
                }
                @if !content.password.is_empty() {
                    form method="post" action={ (base) "/password" } {
                        (view::csrf(&c.csrf)) input type="hidden" name="password" value="";
                        div.row.end { button.btn.danger-text type="submit" { "Remove password" } }
                    }
                }
            }
        }
        @if manage && !b.personal {
            h3.section { "Sharing" }
            div.cards {
                div.card {
                    h3 { "Share with" }
                    form method="post" action={ (base) "/share" } {
                        (view::csrf(&c.csrf))
                        div.field {
                            label for="sw" { "User or user group" }
                            select #sw name="to" {
                                option value="all" { "Everyone" }
                                optgroup label="User groups" { @for g in &ugs { option value={ "g" (g.id) } { (g.name) } } }
                                optgroup label="Users" { @for u in &users { @if u.id != b.owner { option value={ "u" (u.id) } { (u.name) } } } }
                            }
                        }
                        div.field {
                            label for="sr" { "Permission" }
                            select #sr name="level" {
                                option value="0" { (BookRight::Read.label()) }
                                option value="1" { (BookRight::Write.label()) }
                                option value="2" { (BookRight::Manage.label()) }
                            }
                            span.help { "A share to a user wins over one to their group, which wins over one to everyone." }
                        }
                        div.row.end { button.btn.tonal type="submit" { (icon("share")) "Share" } }
                    }
                }
                div.card {
                    h3 { "Shared with" }
                    @if shares.is_empty() { p.muted { "Nobody yet. Admins can always see and manage shared address books." } }
                    @for s in &shares {
                        div.row {
                            @match s.kind.as_str() { "group" => (icon_small("group")), "everyone" => (icon_small("users")), _ => (icon_small("person")) }
                            span.grow1 { (s.target_name.clone().unwrap_or_else(|| "(deleted)".into())) }
                            (right_chip(s.right()))
                            form.inline method="post" action={ (base) "/unshare" } {
                                (view::csrf(&c.csrf))
                                input type="hidden" name="share" value=(s.id);
                                button.btn.danger-text.small type="submit" { "Stop sharing" }
                            }
                        }
                    }
                }
                div.card {
                    h3 { "Rename" }
                    form method="post" action={ (base) "/rename" } {
                        (view::csrf(&c.csrf))
                        div.field { label for="rn" { "Name" } input #rn type="text" name="name" value=(b.name) required maxlength="64"; }
                        div.row.end { button.btn.tonal type="submit" { "Rename" } }
                    }
                    form method="post" action={ (base) "/delete" } data-confirm="Delete this address book for everyone it's shared with?" {
                        (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete address book" }
                    }
                }
            }
        }
    };
    page(&st, &c, Nav::Books, &b.name, None, body)
}

/// Percent-encode a query value.
fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

pub async fn book_action(State(st): State<Shared>, c: Console, Path((id, action)): Path<(i64, String)>, axum::Form(f): Form) -> Response {
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let back = format!("/books/{id}");
    let f2 = f.clone();
    let action2 = action.clone();
    let r = run(&st, &c, move |st, a| match action2.as_str() {
        "entry" => {
            // An empty password box keeps the one saved; the tick clears it.
            let id_in = tether_proto::book::entry_id(field(&f2, "id")).unwrap_or_default();
            let old = st.db.book_content(id).ok().and_then(|b| b.entry(&id_in).map(|e| e.password.clone())).unwrap_or_default();
            let pw = field(&f2, "password");
            let e = BookEntry {
                id: field(&f2, "id").to_string(),
                alias: field(&f2, "alias").to_string(),
                tags: field(&f2, "tags").split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect(),
                note: field(&f2, "note").to_string(),
                password: if f2.contains_key("clear_password") { String::new() } else if pw.is_empty() { old } else { pw.to_string() },
            };
            policy::edit_book(st, a, id, &[BookOp::Upsert(e)]).map(|_| "Computer saved")
        }
        "remove" => policy::edit_book(st, a, id, &[BookOp::Remove(field(&f2, "peer").to_string())]).map(|_| "Computer moved to the recycle bin"),
        "share" => {
            let to = field(&f2, "to");
            let target = match (to.get(..1), to.get(1..).and_then(|x| x.parse().ok())) {
                _ if to == "all" => ShareTo::Everyone,
                (Some("g"), Some(g)) => ShareTo::Group(g),
                (Some("u"), Some(u)) => ShareTo::User(u),
                _ => return Err("Pick who to share with".into()),
            };
            let level = BookRight::from_level(field(&f2, "level").parse().unwrap_or(if field(&f2, "write") == "1" { 1 } else { 0 }));
            policy::share_book(st, a, id, target, level).map(|_| "Shared")
        }
        "tag_color" => {
            let color = match field(&f2, "color") {
                "" => None,
                c => Some(c.parse::<u32>().map_err(|_| "Pick a colour".to_string())? & 0xff_ffff),
            };
            policy::edit_book(st, a, id, &[BookOp::SetTagColor { tag: field(&f2, "tag").to_string(), color }]).map(|_| "Tag colour saved")
        }
        "password" => policy::set_book_password(st, a, id, field(&f2, "password")).map(|_| "Address book password saved"),
        "restore" => policy::restore_entry(st, a, id, field(&f2, "peer")).map(|_| "Computer restored"),
        "purge" => {
            let peer = field(&f2, "peer");
            policy::purge_bin(st, a, id, Some(peer).filter(|p| !p.is_empty())).map(|_| "Deleted for good")
        }
        "unshare" => match id_of(field(&f2, "share")) {
            Some(s) => policy::unshare_book(st, a, id, s).map(|_| "No longer shared"),
            None => Err("No such share".into()),
        },
        "rename" => policy::rename_book(st, a, id, field(&f2, "name")).map(|_| "Renamed"),
        "delete" => policy::delete_book(st, a, id).map(|_| "Address book deleted"),
        _ => Err("Unknown action".into()),
    })
    .await;
    match r {
        Ok(m) => flash_to(&st, &c, true, m, if action == "delete" { "/books" } else { &back }),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(v: &[(&str, &str)]) -> HashMap<String, String> {
        v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// A role with an area's Edit permission but not its View can still
    /// open the pages it edits from.
    #[tokio::test]
    async fn edit_permissions_open_their_pages() {
        use crate::adminroles::{Kind, RoleInput};
        let st = crate::test_state();
        let mk = |name: &str, role: crate::db::Role| st.db.create_user(name, &crate::auth::hash_password(&crate::auth::random_password()), role, false).unwrap();
        let (boss, ana) = (mk("boss", crate::db::Role::Admin), mk("ana", crate::db::Role::User));
        let boss_u = st.db.user(boss).unwrap().unwrap();
        let a = Actor { user: &boss_u, ip: "127.0.0.1", via: "test" };
        let perms = vec![Perm::StrategiesEdit, Perm::DeviceGroupsEdit, Perm::UserGroupsEdit, Perm::CustomClientsEdit, Perm::ControlRolesEdit];
        let r = crate::adminroles::create(&st, &a, &RoleInput { name: "Editors".into(), kind: Some(Kind::Global), permissions: perms, ..Default::default() }).unwrap();
        crate::adminroles::set_member(&st, &a, r, ana, true).unwrap();
        let s = st.db.create_strategy("Kiosk", &Default::default()).unwrap();
        let (dg, ug) = (st.db.create_group(true, "Lab", "").unwrap(), st.db.create_group(false, "Staff", "").unwrap());
        let c = || Console { user: st.db.user(ana).unwrap().unwrap(), sess: String::new(), csrf: "c".into(), flash: None, ip: "127.0.0.1".into(), https: false };
        assert_eq!(strategies(State(st.clone()), c()).await.status(), 200);
        assert_eq!(strategy(State(st.clone()), c(), Path(s)).await.status(), 200);
        assert_eq!(groups(State(st.clone()), c()).await.status(), 200);
        assert_eq!(group(State(st.clone()), c(), Path(("device".into(), dg))).await.status(), 200);
        assert_eq!(group(State(st.clone()), c(), Path(("user".into(), ug))).await.status(), 200);
        assert_eq!(access(State(st.clone()), c()).await.status(), 200);
        assert_eq!(super::super::custom::list(State(st.clone()), c(), axum::http::HeaderMap::new()).await.status(), 200);
        let m = crate::web::view::Menu::of(&st, &c().user);
        assert!(m.strategies && m.groups && m.access && m.clients);
    }

    #[test]
    fn whitelist_from_form() {
        let (s, _) = strategy_from_form(&form(&[])).unwrap();
        assert_eq!(s.ip_whitelist, None);
        let (s, _) = strategy_from_form(&form(&[("ip_whitelist_on", "0"), ("ip_whitelist", "1.2.3.4")])).unwrap();
        assert_eq!(s.ip_whitelist, Some(vec![]));
        let (s, _) = strategy_from_form(&form(&[("ip_whitelist_on", "1"), ("ip_whitelist", "10.0.0.0/8\r\n 1.2.3.4, ::1")])).unwrap();
        assert_eq!(s.ip_whitelist.unwrap(), ["10.0.0.0/8", "1.2.3.4", "::1"]);
        assert!(strategy_from_form(&form(&[("ip_whitelist_on", "1"), ("ip_whitelist", "")])).is_err());
        assert!(strategy_from_form(&form(&[("ip_whitelist_on", "1"), ("ip_whitelist", "nope")])).is_err());
        assert!(crate::policy::check_strategy(&Strategy { ip_whitelist: Some(vec!["300.1.1.1".into()]), ..Default::default() }).is_err());
    }
}
