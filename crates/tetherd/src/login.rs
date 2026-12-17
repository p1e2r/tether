//! Logging in with a username, password and (when turned on) a second step,
//! shared by the console, `POST /api/login` and the app's login over the
//! rendezvous connection. Failed logins are counted per user and per IP
//! address; too many lock the user or address for a while and leave an
//! alarm in the audit log.

use crate::{
    auth::{self, IP_MAX_FAILS, USER_MAX_FAILS},
    db::{NewAudit, User},
    AppState,
};

pub enum Outcome {
    Ok(User),
    /// The password was right; a code from the authenticator (or a recovery
    /// code) is still needed.
    NeedCode(User),
    Failed(&'static str),
    Locked,
}

pub const WRONG: &str = "Wrong username or password";
pub const WRONG_CODE: &str = "Wrong code";
pub const LOCKED: &str = "Too many failed logins. Try again in 15 minutes.";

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

/// First step: username and password.
pub fn password(st: &AppState, username: &str, password: &str, ip: &str, via: &str) -> Outcome {
    let username = username.trim();
    if locked(st, username, ip) {
        return Outcome::Locked;
    }
    let user = st.db.user_by_name(username).ok().flatten();
    let ok = match &user {
        Some(u) => auth::verify_password(&u.pw_hash, password),
        None => {
            auth::burn_password_check(password);
            false
        }
    };
    let user = match user {
        Some(u) if ok => u,
        _ => {
            failed(st, username, ip, "wrong password", via);
            return Outcome::Failed(WRONG);
        }
    };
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
    st.audit(NewAudit { category: "console", action: "login".into(), user: user.name.clone(), ip: ip.into(), detail: via.into(), ..Default::default() });
}

/// Both steps at once (the API and the app send the code with the password).
///
/// A user who still has to change the password (a new user, or the first
/// admin) does that in the web console first: no token is handed out before.
pub fn full(st: &AppState, username: &str, pw: &str, code_in: Option<&str>, ip: &str, via: &str) -> Outcome {
    let done = match password(st, username, pw, ip, via) {
        Outcome::NeedCode(u) => match code_in.map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => code(st, &u, c, ip, via),
            None => Outcome::NeedCode(u),
        },
        other => other,
    };
    match done {
        Outcome::Ok(u) if u.must_change => Outcome::Failed(MUST_CHANGE),
        other => other,
    }
}

pub const MUST_CHANGE: &str = "Log in to the web console once and choose a new password first";
