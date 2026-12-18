//! Admin roles page (full admins only): RustDesk Pro's console admin roles.
//! A role gives users who aren't admins part of the console, over everything
//! (global), over their own devices (individual) or over some groups (group).

use super::{
    check_csrf, field, flash_to,
    pages::{not_found, page},
    view::{self, icon, icon_small, Nav},
    Console,
};
use crate::{
    actions::Res,
    adminroles::{self, AdminRole, Kind, Perm, RoleInput, AREAS, PERMS},
    Shared,
};
use axum::{
    extract::{Path, State},
    response::Response,
};
use maud::{html, Markup};
use std::collections::HashMap;

type MultiForm = super::control::MultiForm;

fn admins(st: &Shared, c: &Console) -> Option<Response> {
    (!c.user.is_admin()).then(|| not_found(st, c, Nav::AdminRoles, "Only admins can see this page."))
}

fn kinds_text(p: &adminroles::PermInfo) -> String {
    p.kinds().iter().map(|k| k.as_str()).collect::<Vec<_>>().join(", ")
}

/// The permission boxes, by area. `kind`: only those valid for it (an
/// existing role); `None` shows all with their types (a new role).
fn perm_boxes(kind: Option<Kind>, on: &[u16]) -> Markup {
    html! {
        @for (area, prefix) in AREAS {
            @let list: Vec<_> = PERMS.iter().filter(|p| p.name.starts_with(prefix) && kind.is_none_or(|k| p.valid_for(k))).collect();
            @if !list.is_empty() {
                h3.section { (area) }
                div.checks {
                    @for p in list {
                        label.check {
                            input type="checkbox" name="perm" value=(p.id()) checked[on.contains(&p.id())];
                            span {
                                (p.label)
                                span.sub {
                                    (p.name)
                                    @if kind.is_none() { " · " (kinds_text(p)) }
                                    @if p.unused { " · nothing in Tether uses it yet" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Target groups of a group role.
fn target_boxes(st: &Shared, r: Option<&AdminRole>) -> Markup {
    let ugs = st.db.user_groups().unwrap_or_default();
    let dgs = st.db.device_groups().unwrap_or_default();
    let (ug_on, dg_on, unassigned) = match r {
        Some(r) => (r.user_groups.clone(), r.device_groups.clone(), r.unassigned),
        None => (vec![], vec![], false),
    };
    html! {
        h3.section { "Target user groups" }
        div.checks { @for g in &ugs { label.check { input type="checkbox" name="ug" value=(g.id) checked[ug_on.contains(&g.id)]; span { (g.name) } } } }
        h3.section { "Target device groups" }
        div.checks {
            @for g in &dgs { label.check { input type="checkbox" name="dg" value=(g.id) checked[dg_on.contains(&g.id)]; span { (g.name) } } }
            label.check {
                input type="checkbox" name="unassigned" value="1" checked[unassigned];
                span { "Devices in no group" span.sub { "Those in the default group" } }
            }
        }
    }
}

fn input_of(f: &[(String, String)]) -> RoleInput {
    let one = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let many = |k: &str| -> Vec<i64> { f.iter().filter(|(n, _)| n == k).filter_map(|(_, v)| v.trim().parse().ok()).collect() };
    RoleInput {
        name: one("name"),
        kind: Kind::parse(&one("kind")),
        note: one("note"),
        permissions: f.iter().filter(|(n, _)| n == "perm").filter_map(|(_, v)| v.trim().parse().ok()).filter_map(Perm::from_id).collect(),
        unassigned: one("unassigned") == "1",
        user_groups: many("ug"),
        device_groups: many("dg"),
    }
}

async fn run<T: Send + 'static>(st: &Shared, c: &Console, f: impl FnOnce(&Shared, &crate::actions::Actor) -> Res<T> + Send + 'static) -> Res<T> {
    let (st2, user, ip) = (st.clone(), c.user.clone(), c.ip.clone());
    tokio::task::spawn_blocking(move || {
        let a = crate::actions::Actor { user: &user, ip: &ip, via: "console" };
        f(&st2, &a)
    })
    .await
    .unwrap_or_else(|_| Err("server error".into()))
}

fn scope_text(st: &Shared, r: &AdminRole) -> String {
    match r.kind {
        Kind::Global => "Everything".into(),
        Kind::Individual => "Their own devices and records".into(),
        Kind::Group => {
            let ugs = st.db.user_groups().unwrap_or_default();
            let dgs = st.db.device_groups().unwrap_or_default();
            let mut parts: Vec<String> = r.user_groups.iter().filter_map(|g| ugs.iter().find(|x| x.id == *g)).map(|g| format!("users in {}", g.name)).collect();
            parts.extend(r.device_groups.iter().filter_map(|g| dgs.iter().find(|x| x.id == *g)).map(|g| format!("devices in {}", g.name)));
            if r.unassigned {
                parts.push("devices in no group".into());
            }
            if parts.is_empty() { "Nothing yet: pick target groups".into() } else { parts.join(", ") }
        }
    }
}

pub async fn list(State(st): State<Shared>, c: Console) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let roles = st.db.admin_roles().unwrap_or_default();
    let users = st.db.users().unwrap_or_default();
    let name_of = |id: i64| users.iter().find(|u| u.id == id).map(|u| u.name.clone()).unwrap_or_else(|| "?".into());
    let body = html! {
        p.muted.narrow {
            "An admin role lets users who aren't admins manage part of this server. A global role covers everything its permissions name, "
            "an individual role the holder's own devices and records, and a group role the users and devices in the groups it names. "
            "Admins always have every permission, and only admins manage admin roles, settings, sign-in and relays. "
            "Role holders can't manage admins or other role holders."
        }
        div.table-wrap {
            @if roles.is_empty() { div.empty { "No admin roles yet." } }
            @else {
                table {
                    thead { tr { th { "Role" } th { "Type" } th { "Over" } th { "Permissions" } th { "Members" } th {} } }
                    tbody {
                        @for r in &roles {
                            tr {
                                td { a href={ "/admin-roles/" (r.id) } { (r.name) } @if !r.note.is_empty() { span.sub { (r.note) } } }
                                td { span.chip { (r.kind.label()) } }
                                td { (scope_text(&st, r)) }
                                td { (r.permissions.len()) }
                                td { @if r.members.is_empty() { span.muted { "-" } } @for m in &r.members { span.chip.primary { (icon_small("person")) (name_of(*m)) } " " } }
                                td.actions { a.btn.text.small href={ "/admin-roles/" (r.id) } { "Manage" } }
                            }
                        }
                    }
                }
            }
        }
        div.card {
            h3 { "New admin role" }
            form method="post" action="/admin-roles" {
                (view::csrf(&c.csrf))
                div.form-grid {
                    div.field { label for="an" { "Name" } input #an type="text" name="name" required maxlength="64" placeholder="Helpdesk"; }
                    div.field {
                        label for="ak" { "Type" }
                        select #ak name="kind" {
                            option value="global" { "Global: everything" }
                            option value="individual" { "Individual: their own devices" }
                            option value="group" { "Group: the groups below" }
                        }
                        span.help { "Fixed once the role is made." }
                    }
                    div.field { label for="ao" { "Note" } input #ao type="text" name="note" maxlength="500"; }
                }
                p.muted { "Each permission lists the types it can be in; the server refuses the others." }
                (perm_boxes(None, &[]))
                p.muted { "For group roles:" }
                (target_boxes(&st, None))
                div.row.end { button.btn type="submit" { (icon("add")) "Add admin role" } }
            }
        }
    };
    page(&st, &c, Nav::AdminRoles, "Admin roles", None, body)
}

pub async fn create(State(st): State<Shared>, c: Console, axum::Form(f): MultiForm) -> Response {
    let one: HashMap<String, String> = f.iter().cloned().collect();
    if let Err(r) = check_csrf(&c, &one) {
        return r;
    }
    let i = input_of(&f);
    match run(&st, &c, move |st, a| adminroles::create(st, a, &i)).await {
        Ok(id) => flash_to(&st, &c, true, "Admin role added; now add its members", &format!("/admin-roles/{id}")),
        Err(e) => flash_to(&st, &c, false, &e, "/admin-roles"),
    }
}

pub async fn edit(State(st): State<Shared>, c: Console, Path(id): Path<i64>) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let Ok(r) = adminroles::role(&st, id) else { return not_found(&st, &c, Nav::AdminRoles, "There's no such admin role.") };
    let users = st.db.users().unwrap_or_default();
    let base = format!("/admin-roles/{id}");
    let members: Vec<_> = users.iter().filter(|u| r.members.contains(&u.id)).collect();
    let others: Vec<_> = users.iter().filter(|u| !r.members.contains(&u.id) && !u.is_admin()).collect();
    let body = html! {
        p.crumb { a href="/admin-roles" { (icon_small("arrow_back")) " All admin roles" } }
        div.cards {
            div.card {
                h2 { (r.name) }
                dl.kv {
                    dt { "Type" } dd { (r.kind.label()) }
                    dt { "Over" } dd { (scope_text(&st, &r)) }
                    dt { "Permissions" } dd { @if r.permissions.is_empty() { "None" } @else { (r.perm_names().join(", ")) } }
                }
            }
            div.card {
                h3 { "Members" }
                @if members.is_empty() { p.muted { "Nobody holds this role yet." } }
                @else {
                    table.compact { tbody { @for u in &members { tr {
                        td { a href={ "/users/" (u.id) } { (u.name) } }
                        td.actions {
                            form.inline method="post" action={ (base) "/remove" } {
                                (view::csrf(&c.csrf))
                                input type="hidden" name="user" value=(u.id);
                                button.btn.danger-text.small type="submit" { "Remove" }
                            }
                        }
                    } } } }
                }
                @if !others.is_empty() {
                    form method="post" action={ (base) "/add" } {
                        (view::csrf(&c.csrf))
                        div.field {
                            label for="am" { "Add a member" }
                            select #am name="user" { @for u in &others { option value=(u.id) { (u.name) } } }
                        }
                        div.row.end { button.btn.tonal type="submit" { (icon("add")) "Add" } }
                    }
                }
                p.muted.small { "Admins already have every permission, so they aren't listed." }
            }
        }
        div.card {
            h3 { "Change the role" }
            form method="post" action={ (base) "/save" } {
                (view::csrf(&c.csrf))
                div.form-grid {
                    div.field { label for="an" { "Name" } input #an type="text" name="name" value=(r.name) required maxlength="64"; }
                    div.field { label for="ao" { "Note" } input #ao type="text" name="note" value=(r.note) maxlength="500"; }
                }
                (perm_boxes(Some(r.kind), &r.permissions))
                @if r.kind == Kind::Group { (target_boxes(&st, Some(&r))) }
                div.row.end { button.btn type="submit" { "Save" } }
            }
        }
        div.card {
            h3 { "Delete" }
            p.muted { "Its members lose what it allowed at once." }
            form method="post" action={ (base) "/delete" } data-confirm="Delete this admin role?" {
                (view::csrf(&c.csrf)) button.btn.danger type="submit" { (icon("delete")) "Delete role" }
            }
        }
    };
    page(&st, &c, Nav::AdminRoles, &format!("Admin role {}", r.name), None, body)
}

pub async fn action(State(st): State<Shared>, c: Console, Path((id, action)): Path<(i64, String)>, axum::Form(f): MultiForm) -> Response {
    let one: HashMap<String, String> = f.iter().cloned().collect();
    if let Err(r) = check_csrf(&c, &one) {
        return r;
    }
    let back = format!("/admin-roles/{id}");
    let user: Option<i64> = field(&one, "user").trim().parse().ok();
    let i = input_of(&f);
    let r = run(&st, &c, move |st, a| match action.as_str() {
        "save" => adminroles::update(st, a, id, &RoleInput { kind: None, ..i }).map(|_| ("Saved", false)),
        "delete" => adminroles::delete(st, a, id).map(|_| ("Admin role deleted", true)),
        "add" => adminroles::set_member(st, a, id, user.ok_or("Pick a user")?, true).map(|_| ("Member added", false)),
        "remove" => adminroles::set_member(st, a, id, user.ok_or("Pick a user")?, false).map(|_| ("Member removed", false)),
        _ => Err("Unknown action".into()),
    })
    .await;
    match r {
        Ok((m, gone)) => flash_to(&st, &c, true, m, if gone { "/admin-roles" } else { &back }),
        Err(e) => flash_to(&st, &c, false, &e, &back),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth, db::Role};
    use axum::body::to_bytes;

    fn console(st: &Shared, id: i64) -> Console {
        Console { user: st.db.user(id).unwrap().unwrap(), sess: String::new(), csrf: "c".into(), flash: None, ip: "127.0.0.1".into(), https: false }
    }

    async fn text(r: Response) -> (u16, String) {
        let code = r.status().as_u16();
        let b = to_bytes(r.into_body(), 1 << 22).await.unwrap();
        (code, String::from_utf8_lossy(&b).into_owned())
    }

    #[tokio::test]
    async fn pages_follow_roles() {
        let st = crate::test_state();
        let mk = |name: &str, role: Role| st.db.create_user(name, &auth::hash_password(&auth::random_password()), role, false).unwrap();
        let (boss, ana) = (mk("boss", Role::Admin), mk("ana", Role::User));

        // Ana sees no Users page and no Admin roles page.
        let (code, _) = text(crate::web::pages::users(State(st.clone()), console(&st, ana)).await).await;
        assert_eq!(code, 404);
        let (code, _) = text(list(State(st.clone()), console(&st, ana)).await).await;
        assert_eq!(code, 404);

        // The admin makes a global role through the form and gives it to her.
        let form = vec![
            ("csrf".to_string(), "c".to_string()),
            ("name".into(), "Viewers".into()),
            ("kind".into(), "global".into()),
            ("perm".into(), "257".into()),
            ("perm".into(), "1537".into()),
        ];
        let r = create(State(st.clone()), console(&st, boss), axum::Form(form)).await;
        assert!(r.status().is_redirection());
        let id = st.db.admin_roles().unwrap()[0].id;
        let form = vec![("csrf".to_string(), "c".to_string()), ("user".into(), ana.to_string())];
        action(State(st.clone()), console(&st, boss), Path((id, "add".into())), axum::Form(form)).await;
        assert_eq!(st.db.admin_role(id).unwrap().unwrap().members, [ana]);
        let (code, body) = text(edit(State(st.clone()), console(&st, boss), Path(id)).await).await;
        assert_eq!(code, 200);
        assert!(body.contains("users.view") && body.contains("ana"));

        // Now the rail and the Users page are hers, read-only.
        let (code, body) = text(crate::web::pages::users(State(st.clone()), console(&st, ana)).await).await;
        assert_eq!(code, 200);
        assert!(body.contains("href=\"/users\"") && body.contains("href=\"/strategies\""));
        assert!(!body.contains("Add a user") && !body.contains("href=\"/admin-roles\""));
        // A wrong CSRF token is refused.
        let form = vec![("csrf".to_string(), "nope".to_string()), ("user".into(), ana.to_string())];
        let r = action(State(st.clone()), console(&st, boss), Path((id, "remove".into())), axum::Form(form)).await;
        assert_eq!(r.status().as_u16(), 403);
        assert_eq!(st.db.admin_role(id).unwrap().unwrap().members, [ana]);
    }
}
