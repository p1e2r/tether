//! Logging in with a username, password and (when turned on) a second step,
//! shared by the console, `POST /api/login` and the app's login over the
//! rendezvous connection. Failed logins are counted per user and per IP
//! address; too many lock the user or address for a while and leave an
//! alarm in the audit log.

use crate::{
    auth::{self, IP_MAX_FAILS, USER_MAX_FAILS},
    db::{NewAudit, Role, User},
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
                    ldap_sync(st, &cfg, &u, &dir, ip);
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
            if !(cfg.enabled && cfg.auto_create && auth::valid_username(username)) {
                auth::burn_password_check(password);
                failed(st, username, ip, "wrong password", via);
                return Outcome::Failed(WRONG);
            }
            let dir = match ldap_check(st, &cfg, username, password, ip, via) {
                Ok(d) => d,
                Err(o) => return o,
            };
            match ldap_create(st, &cfg, username, &dir, ip) {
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

/// The Tether user group the directory's groups map to, if any.
fn ldap_group(st: &AppState, cfg: &idp::ldap::Config, dir: &idp::ldap::DirUser) -> Option<i64> {
    let groups = st.db.user_groups().ok()?;
    cfg.mappings().iter().filter(|(dn, _)| dir.in_group(dn)).find_map(|(_, name)| groups.iter().find(|g| g.name.eq_ignore_ascii_case(name)).map(|g| g.id))
}

/// A usable email from the directory, unless another user has confirmed it.
fn ldap_email(st: &AppState, user: Option<i64>, dir: &idp::ldap::DirUser) -> Option<String> {
    let e = idp::mail::normalize_email(&dir.email)?;
    let others = st.db.users_by_verified_email(&e).ok()?;
    others.iter().all(|o| Some(o.id) == user).then_some(e)
}

/// Make a user at their first LDAP login.
fn ldap_create(st: &AppState, cfg: &idp::ldap::Config, username: &str, dir: &idp::ldap::DirUser, ip: &str) -> Option<User> {
    let email = ldap_email(st, None, dir);
    let group = ldap_group(st, cfg, dir);
    let id = match st.db.create_external_user(username, "ldap", email.as_deref().unwrap_or(""), email.is_some(), &dir.name, group) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("creating LDAP user {username}: {e:#}");
            return None;
        }
    };
    if !cfg.admin_group.trim().is_empty() && dir.in_group(cfg.admin_group.trim()) {
        let _ = st.db.set_role(id, Role::Admin);
    }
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

/// Bring an LDAP user's name, email, role and group up to date.
fn ldap_sync(st: &AppState, cfg: &idp::ldap::Config, u: &User, dir: &idp::ldap::DirUser, ip: &str) {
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
    if !cfg.admin_group.trim().is_empty() {
        let role = if dir.in_group(cfg.admin_group.trim()) { Role::Admin } else { Role::User };
        // The directory can't take away the last admin.
        let keep = role == Role::User && u.role == Role::Admin && st.db.other_admins(u.id).unwrap_or(0) == 0;
        if role != u.role && !keep {
            let _ = st.db.set_role(u.id, role);
            changes.push(format!("role {}", role.as_str()));
        }
    }
    if let Some(g) = ldap_group(st, cfg, dir) {
        if Some(g) != u.group {
            let _ = st.db.set_users_group(&[u.id], Some(g));
            changes.push("user group from the directory".into());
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
        other => other,
    }
}

pub const MUST_CHANGE: &str = "Log in to the web console once and choose a new password first";
