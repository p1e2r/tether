//! Logging in with a username, password and (when turned on) a second step,
//! shared by the console, `POST /api/login` and the app's login over the
//! rendezvous connection. Failed logins are counted per user and per IP
//! address; too many lock the user or address for a while and leave an
//! alarm in the audit log.

use crate::{
    auth::{self, IP_MAX_FAILS, USER_MAX_FAILS},
    db::{NewAudit, User},
    idp, AppState,
};

pub enum Outcome {
    Ok(User),
    /// The password was right; a code from the authenticator (or a recovery
    /// code) is still needed.
    NeedCode(User),
    /// The password was right; a code sent by email is still needed (the
    /// caller sends it).
    NeedEmailCode(User),
    Failed(&'static str),
    Locked,
}

pub const WRONG: &str = "Wrong username or password";
pub const WRONG_CODE: &str = "Wrong code";
pub const LOCKED: &str = "Too many failed logins. Try again in 15 minutes.";
pub const DIRECTORY_DOWN: &str = "The directory server couldn't check that. Try again later, or ask your admin.";
pub const NO_EMAIL: &str = "This server sends a code by email at login, but your account has no confirmed email address. Ask your admin.";

/// Is this user or address locked out right now?
pub fn locked(st: &AppState, username: &str, ip: &str) -> bool {
    let now = crate::now();
    st.limiter.locked(&format!("user:{}", username.to_ascii_lowercase()), USER_MAX_FAILS, now)
        || st.limiter.locked(&format!("ip:{ip}"), IP_MAX_FAILS, now)
}

/// Count a failed login, and raise an alarm when it locks the user or address.
pub fn failed(st: &AppState, username: &str, ip: &str, why: &str, via: &str) {
    let now = crate::now();
    let user_key = format!("user:{}", username.to_ascii_lowercase());
    st.audit(NewAudit {
        category: "console",
        action: "login_failed".into(),
        user: username.into(),
        ip: ip.into(),
        detail: format!("{why} ({via})"),
        ..Default::default()
    });
    if st.limiter.fail(&user_key, USER_MAX_FAILS, now) {
        st.audit(NewAudit {
            category: "alarm",
            action: "login_locked".into(),
            user: username.into(),
            ip: ip.into(),
            detail: format!("{USER_MAX_FAILS} failed logins for this user; locked for 15 minutes"),
            ..Default::default()
        });
    }
    if st.limiter.fail(&format!("ip:{ip}"), IP_MAX_FAILS, now) {
        st.audit(NewAudit {
            category: "alarm",
            action: "login_locked".into(),
            user: username.into(),
            ip: ip.into(),
            detail: format!("{IP_MAX_FAILS} failed logins from this address; locked for 15 minutes"),
            ..Default::default()
        });
    }
}

/// First step: username and password. Local users are checked against
/// their password hash; LDAP users (and, when LDAP may create users,
/// unknown usernames) against the directory. Users who only sign in with
/// single sign-on have no password and can't use this.
pub fn password(st: &AppState, username: &str, password: &str, ip: &str, via: &str) -> Outcome {
    let username = username.trim();
    if locked(st, username, ip) {
        return Outcome::Locked;
    }
    if password.is_empty() {
        failed(st, username, ip, "empty password", via);
        return Outcome::Failed(WRONG);
    }
    let user = st.db.user_by_name(username).ok().flatten();
    let user = match user {
        Some(u) if u.is_ldap() => {
            let cfg = idp::ldap_config(st);
            if !cfg.enabled {
                auth::burn_password_check(password);
                failed(st, &u.name, ip, "LDAP user, but LDAP sign-in is turned off", via);
                return Outcome::Failed(WRONG);
            }
            match ldap_check(st, &cfg, &u.name, password, ip, via) {
                Ok(dir) => {
                    ldap_sync(st, &u, &dir, ip);
                    st.db.user(u.id).ok().flatten().unwrap_or(u)
                }
                Err(o) => return o,
            }
        }
        Some(u) if u.has_password() => {
            if !auth::verify_password(&u.pw_hash, password) {
                failed(st, &u.name, ip, "wrong password", via);
                return Outcome::Failed(WRONG);
            }
            u
        }
        Some(u) => {
            auth::burn_password_check(password);
            failed(st, &u.name, ip, "no password (this user signs in with single sign-on)", via);
            return Outcome::Failed(WRONG);
        }
        None => {
            let cfg = idp::ldap_config(st);
            if !(cfg.enabled && auth::valid_username(username)) {
                auth::burn_password_check(password);
                failed(st, username, ip, "wrong password", via);
                return Outcome::Failed(WRONG);
            }
            let dir = match ldap_check(st, &cfg, username, password, ip, via) {
                Ok(d) => d,
                Err(o) => return o,
            };
            match ldap_create(st, username, &dir, ip) {
                Some(u) => u,
                None => return Outcome::Failed("Your account couldn't be made in Tether. Ask your admin."),
            }
        }
    };
    if user.disabled {
        failed(st, &user.name, ip, "account disabled", via);
        return Outcome::Failed("This account is disabled");
    }
    second_factor(st, user, ip, via)
}

/// After the password: the authenticator, an emailed code, or done.
fn second_factor(st: &AppState, user: User, ip: &str, via: &str) -> Outcome {
    if user.has_2fa() {
        return Outcome::NeedCode(user);
    }
    let required = idp::email_login_required(st);
    if user.email_login || required {
        if user.email_verified && !user.email.is_empty() {
            return Outcome::NeedEmailCode(user);
        }
        if required {
            failed(st, &user.name, ip, "an emailed code is required, but the account has no confirmed email address", via);
            return Outcome::Failed(NO_EMAIL);
        }
    }
    succeeded(st, &user, ip, via);
    Outcome::Ok(user)
}

/// Check the password against the directory. Wrong passwords count like
/// local ones; a directory that can't be reached doesn't.
#[allow(clippy::result_large_err)] // The refusal is the login's own answer.
fn ldap_check(st: &AppState, cfg: &idp::ldap::Config, username: &str, password: &str, ip: &str, via: &str) -> Result<idp::ldap::DirUser, Outcome> {
    let r = match tokio::runtime::Handle::try_current() {
        Ok(h) => h.block_on(idp::ldap::authenticate(cfg, username, password)),
        Err(_) => Err(idp::ldap::Fail::Server("no async runtime".into())),
    };
    match r {
        Ok(d) => Ok(d),
        Err(idp::ldap::Fail::Denied(why)) => {
            failed(st, username, ip, &format!("LDAP: {why}"), via);
            Err(Outcome::Failed(WRONG))
        }
        Err(idp::ldap::Fail::Server(e)) => {
            tracing::warn!("LDAP login of {username}: {e}");
            st.audit(NewAudit {
                category: "alarm",
                action: "ldap_error".into(),
                user: username.into(),
                ip: ip.into(),
                detail: format!("{e} ({via})"),
                ..Default::default()
            });
            Err(Outcome::Failed(DIRECTORY_DOWN))
        }
    }
}

/// A usable email from the directory, unless another user has confirmed it.
fn ldap_email(st: &AppState, user: Option<i64>, dir: &idp::ldap::DirUser) -> Option<String> {
    let e = idp::mail::normalize_email(&dir.email)?;
    let others = st.db.users_by_verified_email(&e).ok()?;
    others.iter().all(|o| Some(o.id) == user).then_some(e)
}

/// Make a user at their first LDAP login.
fn ldap_create(st: &AppState, username: &str, dir: &idp::ldap::DirUser, ip: &str) -> Option<User> {
    let email = ldap_email(st, None, dir);
    let id = match st.db.create_external_user(username, "ldap", email.as_deref().unwrap_or(""), email.is_some(), &dir.name, None) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("creating LDAP user {username}: {e:#}");
            return None;
        }
    };
    let u = st.db.user(id).ok().flatten()?;
    st.audit(NewAudit {
        category: "console",
        action: "user_created".into(),
        user: u.name.clone(),
        ip: ip.into(),
        detail: format!("from LDAP at first login ({}, {})", dir.dn, u.role.as_str()),
        ..Default::default()
    });
    Some(u)
}

/// Bring an LDAP user's name and email up to date.
fn ldap_sync(st: &AppState, u: &User, dir: &idp::ldap::DirUser, ip: &str) {
    let mut changes = Vec::new();
    if !dir.name.is_empty() && dir.name != u.display_name {
        let _ = st.db.set_display_name(u.id, &dir.name);
    }
    if let Some(e) = ldap_email(st, Some(u.id), dir) {
        if e != u.email || !u.email_verified {
            let _ = st.db.set_user_email(u.id, &e, true);
            changes.push(format!("email {}", idp::mail::mask(&e)));
        }
    }
    if !changes.is_empty() {
        st.audit(NewAudit { category: "console", action: "ldap_sync".into(), user: u.name.clone(), ip: ip.into(), detail: changes.join(", "), ..Default::default() });
    }
}

/// A sign-in through a provider (OIDC, GitHub) found `user`: the same
/// lockout, disabled-account and audit checks as a password login. The
/// authenticator still applies; emailed codes don't (the provider did the
/// checking).
pub fn external(st: &AppState, user: User, ip: &str, via: &str) -> Outcome {
    if locked(st, &user.name, ip) {
        return Outcome::Locked;
    }
    if user.disabled {
        failed(st, &user.name, ip, "account disabled", via);
        return Outcome::Failed("This account is disabled");
    }
    if user.has_2fa() {
        return Outcome::NeedCode(user);
    }
    succeeded(st, &user, ip, via);
    Outcome::Ok(user)
}

/// Second step by email: the code that was sent.
pub fn email_code(st: &AppState, user: &User, code: &str, ip: &str, via: &str) -> Outcome {
    if locked(st, &user.name, ip) {
        return Outcome::Locked;
    }
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    match st.db.check_email_code(user.id, "login", &code) {
        Ok(idp::store::CodeCheck::Ok(to)) if to.eq_ignore_ascii_case(&user.email) => {
            succeeded(st, user, ip, via);
            Outcome::Ok(user.clone())
        }
        Ok(idp::store::CodeCheck::Missing) => {
            failed(st, &user.name, ip, "no emailed code waiting (expired, used or too many tries)", via);
            Outcome::Failed(CODE_GONE)
        }
        _ => {
            failed(st, &user.name, ip, "wrong emailed code", via);
            Outcome::Failed(WRONG_CODE)
        }
    }
}

pub const CODE_GONE: &str = "That code no longer works. Send a new one.";

/// Second step: a 6-digit code from the authenticator, or a recovery code.
pub fn code(st: &AppState, user: &User, code: &str, ip: &str, via: &str) -> Outcome {
    if locked(st, &user.name, ip) {
        return Outcome::Locked;
    }
    if check_code(st, user, code) {
        succeeded(st, user, ip, via);
        return Outcome::Ok(user.clone());
    }
    failed(st, &user.name, ip, "wrong code", via);
    Outcome::Failed(WRONG_CODE)
}

/// Is `code` a fresh TOTP code or an unused recovery code of `user`? Uses it up.
pub fn check_code(st: &AppState, user: &User, code: &str) -> bool {
    let Some(secret) = &user.totp_secret else { return false };
    let code = code.trim();
    if let Some(step) = auth::totp_verify(secret, code, crate::now(), user.totp_last_step.max(0) as u64) {
        return st.db.use_totp_step(user.id, step as i64).unwrap_or(false);
    }
    let rc = auth::normalize_recovery(code);
    if rc.len() == 10 {
        let h = auth::hash_token(&rc);
        if st.db.use_recovery_code(user.id, &h).unwrap_or(false) {
            st.audit(NewAudit {
                category: "console",
                action: "recovery_code_used".into(),
                user: user.name.clone(),
                detail: format!("{} recovery codes left", st.db.recovery_left(user.id).unwrap_or(0)),
                ..Default::default()
            });
            return true;
        }
    }
    false
}

fn succeeded(st: &AppState, user: &User, ip: &str, via: &str) {
    st.limiter.clear(&format!("user:{}", user.name.to_ascii_lowercase()));
    let _ = st.db.touch_login(user.id);
    let detail = if user.is_ldap() { format!("{via}, LDAP") } else { via.to_string() };
    st.audit(NewAudit { category: "console", action: "login".into(), user: user.name.clone(), ip: ip.into(), detail, ..Default::default() });
}

/// Both steps at once (the API and the app send the code with the password).
///
/// A user who still has to change the password (a new user, or the first
/// admin) does that in the web console first: no token is handed out before.
pub fn full(st: &AppState, username: &str, pw: &str, code_in: Option<&str>, ip: &str, via: &str) -> Outcome {
    let code_in = code_in.map(str::trim).filter(|c| !c.is_empty());
    let done = match password(st, username, pw, ip, via) {
        Outcome::NeedCode(u) => match code_in {
            Some(c) => code(st, &u, c, ip, via),
            None => Outcome::NeedCode(u),
        },
        Outcome::NeedEmailCode(u) => match code_in {
            Some(c) => email_code(st, &u, c, ip, via),
            None => Outcome::NeedEmailCode(u),
        },
        other => other,
    };
    match done {
        Outcome::Ok(u) if u.must_change => Outcome::Failed(MUST_CHANGE),
        Outcome::Ok(u) if u.needs_2fa_setup() => Outcome::Failed(MUST_2FA),
        other => other,
    }
}

// --- two-step verification expiry ----------------------------------------------------

/// The setting: days after which an app's login has to pass the second step
/// again (RustDesk Pro's "2FA expiry"). Not set: 180; 0: never.
pub const TWOFA_EXPIRY_KEY: &str = "twofa_expiry_days";
pub const TWOFA_EXPIRY_DEFAULT: u32 = 180;

pub fn twofa_expiry_days(st: &AppState) -> u32 {
    st.db.setting(TWOFA_EXPIRY_KEY).ok().flatten().and_then(|v| v.trim().parse().ok()).unwrap_or(TWOFA_EXPIRY_DEFAULT)
}

pub fn set_twofa_expiry_days(st: &AppState, days: u32) -> anyhow::Result<()> {
    st.db.set_setting(TWOFA_EXPIRY_KEY, Some(&days.to_string()))
}

/// Does a password login of `user` ask for a second step now (an
/// authenticator, or an emailed code they or the admin turned on)?
pub fn has_second_step(st: &AppState, user: &User) -> bool {
    user.has_2fa() || ((user.email_login || idp::email_login_required(st)) && user.email_verified && !user.email.is_empty())
}

/// A login made at `created` is past an expiry of `days` days (0: never) at `now`.
pub fn second_step_expired(created: i64, now: i64, days: u32) -> bool {
    days > 0 && now.saturating_sub(created) >= days as i64 * 86_400
}

/// An app's login (device-login token) of a user with two-step verification
/// that is older than the expiry: the app has to log in again, code included.
pub fn device_login_expired(st: &AppState, tok: &crate::db::Token, user: &User) -> bool {
    tok.kind == crate::db::TokenKind::Device && has_second_step(st, user) && second_step_expired(tok.created, crate::now() as i64, twofa_expiry_days(st))
}

/// End an expired app login: delete the token, log the app out, audit it.
pub fn end_expired_device_login(st: &AppState, tok: &crate::db::Token, user: &User) {
    let _ = st.db.delete_token(tok.id);
    if let Some(dev) = &tok.device_id {
        if st.db.device(dev).ok().flatten().is_some_and(|d| d.owner == Some(tok.user_id)) {
            let _ = st.db.set_device_owner(dev, None);
        }
    }
    st.hub.drop_account(tok.user_id, Some(tok.id));
    st.audit(NewAudit {
        category: "console",
        action: "device_login_expired".into(),
        device_id: tok.device_id.clone().unwrap_or_default(),
        user: user.name.clone(),
        detail: format!("signed-in device \"{}\": two-step verification is asked again after {} days", tok.name, twofa_expiry_days(st)),
        ..Default::default()
    });
}

/// End every expired app login (run every hour, and at each app connection
/// through `bind_account`). Returns how many ended.
pub fn expire_device_logins(st: &AppState) -> usize {
    let days = twofa_expiry_days(st);
    if days == 0 {
        return 0;
    }
    let before = crate::now() as i64 - days as i64 * 86_400;
    let mut n = 0;
    for tok in st.db.device_tokens_created_before(before).unwrap_or_default() {
        let Some(user) = st.db.user(tok.user_id).ok().flatten() else { continue };
        if device_login_expired(st, &tok, &user) {
            end_expired_device_login(st, &tok, &user);
            n += 1;
        }
    }
    if n > 0 {
        crate::rendezvous::push_strategies(st);
    }
    n
}

pub const MUST_2FA: &str = "Your admin requires two-step verification: log in to the web console once and set it up first";
pub const MUST_CHANGE: &str = "Log in to the web console once and choose a new password first";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Role, TokenKind};

    #[test]
    fn second_step_expiry() {
        let day = 86_400;
        assert!(!second_step_expired(0, 179 * day, 180));
        assert!(second_step_expired(0, 180 * day, 180));
        assert!(!second_step_expired(0, 10_000 * day, 0), "0 is never");
        assert!(!second_step_expired(100, 50, 1), "a clock that went back isn't an expiry");

        let st = crate::test_state();
        assert_eq!(twofa_expiry_days(&st), 180, "180 days unless set");
        let ana = st.db.create_user("ana", &auth::hash_password(&auth::random_password()), Role::User, false).unwrap();
        let bob = st.db.create_user("bob", &auth::hash_password(&auth::random_password()), Role::User, false).unwrap();
        st.db.set_totp(ana, Some("JBSWY3DPEHPK3PXP"), 0, &[]).unwrap();
        for (u, raw) in [(ana, "ana-old"), (ana, "ana-new"), (bob, "bob-old")] {
            st.db.create_token(u, TokenKind::Device, raw, &auth::hash_token(raw), "", None, Some(raw)).unwrap();
        }
        st.db.create_token(ana, TokenKind::Api, "ci", &auth::hash_token("ana-ci"), "", None, None).unwrap();
        // Make the "old" logins and the API token 200 days old.
        let old = crate::now() as i64 - 200 * day;
        st.db.0.lock().unwrap().execute("UPDATE tokens SET created=?1 WHERE name IN ('ana-old','bob-old','ci')", [old]).unwrap();

        let (tok, user) = st.db.check_token(&auth::hash_token("ana-old"), TokenKind::Device).unwrap().unwrap();
        assert!(device_login_expired(&st, &tok, &user), "200 days old, with an authenticator");
        let (tok, user) = st.db.check_token(&auth::hash_token("bob-old"), TokenKind::Device).unwrap().unwrap();
        assert!(!device_login_expired(&st, &tok, &user), "no second step, nothing to ask again");
        // Turning it off keeps every login.
        set_twofa_expiry_days(&st, 0).unwrap();
        assert_eq!(expire_device_logins(&st), 0);
        set_twofa_expiry_days(&st, 365).unwrap();
        assert_eq!(expire_device_logins(&st), 0, "200 days is within 365");
        set_twofa_expiry_days(&st, 180).unwrap();
        assert_eq!(expire_device_logins(&st), 1);
        assert!(st.db.check_token(&auth::hash_token("ana-old"), TokenKind::Device).unwrap().is_none(), "ended");
        assert!(st.db.check_token(&auth::hash_token("ana-new"), TokenKind::Device).unwrap().is_some(), "a recent login stays");
        assert!(st.db.check_token(&auth::hash_token("bob-old"), TokenKind::Device).unwrap().is_some());
        assert!(st.db.check_token(&auth::hash_token("ana-ci"), TokenKind::Api).unwrap().is_some(), "API tokens have their own expiry");
        // An emailed code counts as a second step too.
        st.db.set_user_email(bob, "bob@example.com", true).unwrap();
        crate::idp::set_email_login_required(&st, true).unwrap();
        assert!(has_second_step(&st, &st.db.user(bob).unwrap().unwrap()));
        assert_eq!(expire_device_logins(&st), 1);
    }
}
