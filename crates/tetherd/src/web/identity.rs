//! The identity parts of My account and of an admin's user page: email
//! address (set and confirm with an emailed code), emailed login codes,
//! how the user signs in, and the accounts linked at sign-in providers.

use super::{
    field, flash_to,
    view::{self, icon, icon_small, when},
    Console,
};
use crate::{
    auth,
    db::{NewAudit, User},
    idp::{self, flow, mail, store::CodeCheck},
    login, Shared,
};
use axum::response::Response;
use maud::{html, Markup};
use std::collections::HashMap;

/// "Password", "LDAP", "Google"...: how a user signs in (or was made).
pub fn source_label(st: &Shared, u: &User) -> String {
    match u.source.as_str() {
        "local" => "Password".into(),
        "ldap" => "LDAP".into(),
        s => match s.split_once(':') {
            Some((_, slug)) => st.db.provider_by_slug(slug).ok().flatten().map(|p| p.name).unwrap_or_else(|| slug.to_string()),
            None => s.to_string(),
        },
    }
}

/// A user's ways to sign in, as chips (users list).
pub fn sign_in_chips(u: &User, ids: &[idp::store::Identity]) -> Markup {
    html! {
        div.chips {
            @if u.is_ldap() { span.chip.primary { "LDAP" } }
            @else if u.has_password() { span.chip { "Password" } }
            @for i in ids.iter().filter(|i| i.user_id == u.id) { span.chip.primary { (icon_small("link")) (i.provider_name) } }
            @if !u.is_ldap() && !u.has_password() && !ids.iter().any(|i| i.user_id == u.id) { span.chip.err { "None" } }
        }
    }
}

fn email_state(u: &User) -> Markup {
    html! {
        @if u.email.is_empty() { span.muted { "None" } }
        @else {
            (u.email) " "
            @if u.email_verified { span.chip.ok { "Confirmed" } } @else { span.chip.warn { "Not confirmed" } }
        }
    }
}

/// My account: email, emailed codes and linked accounts.
pub fn account_cards(st: &Shared, c: &Console) -> Markup {
    let u = &c.user;
    let smtp = idp::smtp_config(st).usable();
    let required = idp::email_login_required(st);
    let ids = st.db.identities(u.id).unwrap_or_default();
    let providers: Vec<_> = st.db.providers().unwrap_or_default().into_iter().filter(|p| p.enabled).collect();
    html! {
        div.card {
            h3 { (icon("mail")) " Email" }
            dl.kv { dt { "Address" } dd { (email_state(u)) } }
            @if u.is_ldap() {
                p.muted { "Your address comes from the directory at each login." }
            } @else {
                @if !u.email.is_empty() && !u.email_verified {
                    @if smtp {
                        form method="post" action="/account/email-verify" {
                            (view::csrf(&c.csrf))
                            div.field { label for="ec" { "Code from the email" } input.code #ec type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
                            div.row.end {
                                button.btn.text type="submit" formaction="/account/email-resend" formnovalidate { "Send a new code" }
                                button.btn type="submit" { "Confirm" }
                            }
                        }
                    } @else {
                        p.small.muted { "This server can't send email yet, so the address can't be confirmed. An admin can confirm it on your user page." }
                    }
                }
                form method="post" action="/account/email" {
                    (view::csrf(&c.csrf))
                    div.field { label for="em" { (if u.email.is_empty() { "Email address" } else { "New email address" }) } input #em type="text" inputmode="email" spellcheck="false" name="email" maxlength="254" required autocomplete="email" placeholder="you@example.com"; }
                    @if u.has_password() {
                        div.field { label for="emp" { "Your password" } input #emp type="password" name="password" required autocomplete="current-password"; }
                    }
                    div.row.end { button.btn.tonal type="submit" { (if u.email.is_empty() { "Add" } else { "Change" }) } }
                }
                p.small.muted { "Used for password reset links and emailed login codes. We email a code to confirm it." }
            }
            @if u.has_password() || u.is_ldap() {
                h3.section { "Emailed code at login" }
                @if required {
                    p.muted { "Your admin asks for an emailed code at every password login (unless you use an authenticator app)." }
                } @else {
                    form method="post" action="/account/email-login" {
                        (view::csrf(&c.csrf))
                        label.check {
                            input type="checkbox" name="on" value="1" checked[u.email_login] disabled[!u.email_verified || !smtp];
                            span { "Ask for a code sent to my email after my password" span.sub { @if u.has_2fa() { "Your authenticator app is used instead while two-step verification is on." } @else if !u.email_verified { "Confirm your email address first." } @else if !smtp { "This server can't send email." } @else { "A second check, if you don't use an authenticator app." } } }
                        }
                        @if u.email_verified && smtp { div.row.end { button.btn.tonal type="submit" { "Save" } } }
                    }
                }
            }
        }
        div.card {
            h3 { (icon("link")) " Sign-in methods" }
            table.compact {
                tbody {
                    @if u.is_ldap() { tr { td { "LDAP" } td.muted { "Your directory password" } td {} } }
                    @else if u.has_password() { tr { td { "Password" } td.muted { "Tether password" } td {} } }
                    @for i in &ids {
                        tr {
                            td { (i.provider_name) }
                            td.muted { (if i.email.is_empty() { &i.name } else { &i.email }) div.small { "Last used " (when(i.last_used)) } }
                            td.actions {
                                @if flow::can_unlink(st, u, i.id) {
                                    form.inline method="post" action={ "/account/identities/" (i.id) "/unlink" } data-confirm=(format!("Unlink your {} account?", i.provider_name)) {
                                        (view::csrf(&c.csrf)) button.btn.text.small type="submit" { (icon_small("link_off")) "Unlink" }
                                    }
                                } @else {
                                    span.small.muted title="Your only way to sign in" { "Only way in" }
                                }
                            }
                        }
                    }
                }
            }
            @let unlinked: Vec<_> = providers.iter().filter(|p| !ids.iter().any(|i| i.provider == p.id)).collect();
            @if !unlinked.is_empty() {
                p.muted { "Link an account to sign in with it too:" }
                div.row {
                    @for p in &unlinked {
                        form.inline method="post" action={ "/account/identities/link/" (p.slug) } {
                            (view::csrf(&c.csrf)) button.btn.outlined.small type="submit" { (icon_small("login")) (p.name) }
                        }
                    }
                }
            }
        }
    }
}

/// The password card for users without a Tether password.
pub fn no_password_card(st: &Shared, u: &User) -> Markup {
    html! {
        div.card {
            h3 { "Password" }
            @if u.is_ldap() {
                p.muted { "You log in with your directory (LDAP) password. Change it where your organization manages it." }
            } @else {
                p.muted { "You sign in with " (source_label(st, u)) ", so you have no Tether password. Ask an admin if you need one (for the CLI or the API)." }
            }
        }
    }
}

fn audit(st: &Shared, c: &Console, action: &str, detail: String) {
    st.audit(NewAudit { category: "console", action: action.into(), user: c.user.name.clone(), ip: c.ip.clone(), detail, ..Default::default() });
}

/// Is `email` free (nobody else confirmed it)?
fn email_free(st: &Shared, user: i64, email: &str) -> bool {
    st.db.users_by_verified_email(email).map(|v| v.iter().all(|u| u.id == user)).unwrap_or(false)
}

/// My account's email forms.
pub async fn account_action(st: &Shared, c: &Console, action: &str, f: &HashMap<String, String>) -> Option<Response> {
    let u = &c.user;
    let r = match action {
        "email" => {
            if u.is_ldap() {
                return Some(flash_to(st, c, false, "Your address comes from the directory", "/account"));
            }
            let Some(email) = mail::normalize_email(field(f, "email")) else { return Some(flash_to(st, c, false, "That email address isn't valid", "/account")) };
            if u.has_password() {
                if login::locked(st, &u.name, &c.ip) {
                    return Some(flash_to(st, c, false, login::LOCKED, "/account"));
                }
                let (h, pw) = (u.pw_hash.clone(), field(f, "password").to_string());
                if !tokio::task::spawn_blocking(move || auth::verify_password(&h, &pw)).await.unwrap_or(false) {
                    login::failed(st, &u.name, &c.ip, "wrong password", "console email change");
                    return Some(flash_to(st, c, false, "Wrong password", "/account"));
                }
            }
            if !email_free(st, u.id, &email) {
                return Some(flash_to(st, c, false, "Another user already uses that address", "/account"));
            }
            if st.db.set_user_email(u.id, &email, false).is_err() {
                return Some(flash_to(st, c, false, "The server couldn't save it", "/account"));
            }
            // A new address isn't confirmed: emailed login codes wait for it.
            let _ = st.db.set_email_login(u.id, false);
            audit(st, c, "email_changed", format!("own address set to {} (not confirmed yet)", mail::mask(&email)));
            if !idp::smtp_config(st).usable() {
                return Some(flash_to(st, c, true, "Saved. This server can't send email, so it isn't confirmed yet.", "/account"));
            }
            let fresh = User { email: email.clone(), ..u.clone() };
            match idp::send_code(st, &fresh, "verify", &email, &c.ip).await {
                Ok(()) => flash_to(st, c, true, &format!("We sent a code to {email}. Type it below to confirm the address."), "/account"),
                Err(e) => flash_to(st, c, false, &format!("Saved, but: {e}"), "/account"),
            }
        }
        "email-resend" => {
            if u.email.is_empty() || u.email_verified {
                return Some(flash_to(st, c, false, "There's nothing to confirm", "/account"));
            }
            match idp::send_code(st, u, "verify", &u.email, &c.ip).await {
                Ok(()) => flash_to(st, c, true, "A new code is on its way. Only the newest code works.", "/account"),
                Err(e) => flash_to(st, c, false, &e, "/account"),
            }
        }
        "email-verify" => {
            if u.email.is_empty() || u.email_verified {
                return Some(flash_to(st, c, false, "There's nothing to confirm", "/account"));
            }
            if login::locked(st, &u.name, &c.ip) {
                return Some(flash_to(st, c, false, login::LOCKED, "/account"));
            }
            match st.db.check_email_code(u.id, "verify", field(f, "code")) {
                Ok(CodeCheck::Ok(to)) if to.eq_ignore_ascii_case(&u.email) => {
                    if !email_free(st, u.id, &u.email) {
                        return Some(flash_to(st, c, false, "Another user confirmed that address first", "/account"));
                    }
                    let _ = st.db.set_user_email(u.id, &u.email, true);
                    audit(st, c, "email_verified", format!("own address {} confirmed", mail::mask(&u.email)));
                    flash_to(st, c, true, "Email address confirmed", "/account")
                }
                Ok(CodeCheck::Missing) | Ok(CodeCheck::Ok(_)) => flash_to(st, c, false, "That code no longer works. Send a new one.", "/account"),
                _ => {
                    login::failed(st, &u.name, &c.ip, "wrong email confirmation code", "console");
                    flash_to(st, c, false, "Wrong code", "/account")
                }
            }
        }
        "email-login" => {
            let on = !field(f, "on").is_empty();
            if on && !(u.email_verified && idp::smtp_config(st).usable()) {
                return Some(flash_to(st, c, false, "Confirm your email address first (and the server must be able to send email)", "/account"));
            }
            let _ = st.db.set_email_login(u.id, on);
            audit(st, c, "email_login", if on { "emailed login codes turned on".into() } else { "emailed login codes turned off".into() });
            flash_to(st, c, true, if on { "Logins now ask for a code sent to your email" } else { "Emailed login codes are off" }, "/account")
        }
        _ => return None,
    };
    Some(r)
}

/// The admin's Sign-in card on a user's page.
pub fn user_card(st: &Shared, c: &Console, u: &User) -> Markup {
    let base = format!("/users/{}", u.id);
    let ids = st.db.identities(u.id).unwrap_or_default();
    html! {
        div.card {
            h3 { "Sign-in" }
            dl.kv {
                dt { "Made by" } dd { (source_label(st, u)) }
                dt { "Email" } dd { (email_state(u)) }
                dt { "Emailed codes" } dd { (if u.email_login || idp::email_login_required(st) { "At every password login" } else { "Off" }) }
            }
            @if !ids.is_empty() {
                h3.section { "Linked accounts" }
                table.compact { tbody { @for i in &ids { tr {
                    td { (i.provider_name) }
                    td.muted { (if i.email.is_empty() { &i.name } else { &i.email }) }
                    td.actions {
                        form.inline method="post" action={ "/account/identities/" (i.id) "/unlink" } data-confirm=(format!("Unlink this {} account?", i.provider_name)) {
                            (view::csrf(&c.csrf)) button.btn.text.small type="submit" { (icon_small("link_off")) "Unlink" }
                        }
                    }
                } } } }
            }
            form.gap method="post" action={ (base) "/email" } {
                (view::csrf(&c.csrf))
                div.field { label for="ue" { "Email address" } input #ue type="text" inputmode="email" spellcheck="false" name="email" value=(u.email) maxlength="254" placeholder="Empty: none"; span.help { (if c.user.is_admin() { "An address you set here counts as confirmed." } else { "A new address counts once they confirm it from their account page." }) } }
                label.check { input type="checkbox" name="email_login" value="1" checked[u.email_login]; span { "Emailed code after the password" } }
                div.row.end { button.btn.tonal type="submit" { "Save" } }
            }
        }
    }
}

/// The admin's forms from `user_card`.
pub fn admin_user_action(st: &Shared, c: &Console, id: i64, action: &str, f: &HashMap<String, String>) -> Option<Response> {
    if action != "email" {
        return None;
    }
    let back = format!("/users/{id}");
    let u = match crate::actions::target_for(st, &c.actor(), id, crate::adminroles::Perm::UsersEditEmail) {
        Ok(u) => u,
        Err(e) => return Some(flash_to(st, c, false, &e, if e.starts_with("No such") { "/users" } else { &back })),
    };
    let r = match action {
        "email" => {
            let raw = field(f, "email").trim();
            let email = if raw.is_empty() {
                String::new()
            } else {
                match mail::normalize_email(raw) {
                    Some(e) => e,
                    None => return Some(flash_to(st, c, false, "That email address isn't valid", &back)),
                }
            };
            if !email.is_empty() && !email_free(st, u.id, &email) {
                return Some(flash_to(st, c, false, "Another user already uses that address", &back));
            }
            let login_on = !field(f, "email_login").is_empty() && !email.is_empty();
            let changed = email != u.email;
            // A full admin's address counts as confirmed; anyone else's (an
            // admin role's) waits for the user to confirm it, so it can't
            // receive their reset links or login codes before that.
            let confirmed = if changed { !email.is_empty() && c.user.is_admin() } else { u.email_verified };
            let _ = st.db.set_user_email(u.id, &email, confirmed);
            if changed {
                // A reset link or invite sent to the old address stops working.
                let _ = st.db.delete_reset_tokens(u.id);
            }
            let _ = st.db.set_email_login(u.id, login_on);
            st.audit(NewAudit {
                category: "console",
                action: "email_changed".into(),
                user: c.user.name.clone(),
                ip: c.ip.clone(),
                detail: format!(
                    "{}: address {}{}, emailed login codes {}",
                    u.name,
                    if email.is_empty() { "removed".into() } else { mail::mask(&email) },
                    if changed && !email.is_empty() && !confirmed { " (to be confirmed by the user)" } else { "" },
                    if login_on { "on" } else { "off" }
                ),
                ..Default::default()
            });
            flash_to(st, c, true, "Saved", &back)
        }
        _ => return None,
    };
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        actions::Actor,
        adminroles::{self, Kind, Perm, RoleInput},
        db::Role,
    };

    fn console(st: &Shared, id: i64) -> Console {
        Console { user: st.db.user(id).unwrap().unwrap(), sess: String::new(), csrf: "c".into(), flash: None, ip: "127.0.0.1".into(), https: false }
    }

    fn form(v: &[(&str, &str)]) -> HashMap<String, String> {
        v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// An address someone else sets isn't the user's until they confirm it,
    /// so it can't receive their reset links or login codes.
    #[test]
    fn addresses_set_by_role_holders_start_unconfirmed() {
        let st = crate::test_state();
        let mk = |name: &str, role: Role| st.db.create_user(name, &auth::hash_password(&auth::random_password()), role, false).unwrap();
        let (boss, ana, bob) = (mk("boss", Role::Admin), mk("ana", Role::User), mk("bob", Role::User));
        let boss_u = st.db.user(boss).unwrap().unwrap();
        let a = Actor { user: &boss_u, ip: "127.0.0.1", via: "test" };
        let r = adminroles::create(&st, &a, &RoleInput { name: "Email desk".into(), kind: Some(Kind::Global), permissions: vec![Perm::UsersEditEmail], ..Default::default() }).unwrap();
        adminroles::set_member(&st, &a, r, ana, true).unwrap();
        st.db.set_user_email(bob, "bob@example.com", true).unwrap();
        st.db.put_reset_token("pending-link", bob, 600).unwrap();

        admin_user_action(&st, &console(&st, ana), bob, "email", &form(&[("email", "ana@example.com"), ("email_login", "1")])).unwrap();
        let u = st.db.user(bob).unwrap().unwrap();
        assert_eq!(u.email, "ana@example.com");
        assert!(!u.email_verified, "a role holder's address isn't confirmed");
        assert_eq!(st.db.reset_token_user("pending-link").unwrap(), None, "a reset link sent before the change stops working");
        assert!(st.db.users_by_verified_email("ana@example.com").unwrap().is_empty(), "nor does it link by email");

        // Saving again without changing the address keeps its state.
        st.db.set_user_email(bob, "ana@example.com", true).unwrap();
        admin_user_action(&st, &console(&st, ana), bob, "email", &form(&[("email", "ana@example.com")])).unwrap();
        assert!(st.db.user(bob).unwrap().unwrap().email_verified);

        // A full admin's address counts as confirmed, as before.
        admin_user_action(&st, &console(&st, boss), bob, "email", &form(&[("email", "bob@example.org")])).unwrap();
        let u = st.db.user(bob).unwrap().unwrap();
        assert!(u.email == "bob@example.org" && u.email_verified);
    }
}
