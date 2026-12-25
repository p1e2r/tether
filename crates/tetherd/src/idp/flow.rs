//! A sign-in through a provider, from the button to a Tether user:
//!
//! 1. `start` makes `state`, `nonce` and a PKCE verifier, keeps them (hashed
//!    `state` as the key) with a hash of a cookie set in the browser, and
//!    gives the provider's authorization URL.
//! 2. `callback` takes the state back exactly once, checks that the same
//!    browser came back, and has the provider's module exchange the code
//!    and check the answer (ID token signature, issuer, audience, expiry,
//!    nonce; or GitHub's API).
//! 3. `resolve` finds the user: by the identity stored for (provider,
//!    subject) first; then, only when the admin allows linking by email and
//!    the provider says the email is verified, by a user's confirmed email;
//!    then makes a user when the provider may.
//!
//! The apps sign in the same way through the browser ("device" sign-ins):
//! `start_device` makes a page for the browser and a poll ID for the app.

use super::{github, oidc, pkce_challenge, random_b64, store::{Kind, Provider, SsoState}, ExternalUser};
use crate::{auth, db::{NewAudit, User}, AppState};
use std::collections::HashMap;

/// How long a sign-in may take at the provider.
pub const STATE_SECS: i64 = 10 * 60;
/// How long an app's browser sign-in may take.
pub const DEVICE_SECS: i64 = 5 * 60;
/// The cookie that ties a sign-in to the browser that started it.
pub const BROWSER_COOKIE: &str = "tether_sso";

pub enum Purpose {
    Login,
    /// A signed-in user links an identity to their account.
    Link(i64),
    /// An app's browser sign-in (the device login's hash).
    Device(String),
}

impl Purpose {
    fn as_str(&self) -> &'static str {
        match self {
            Purpose::Login => "login",
            Purpose::Link(_) => "link",
            Purpose::Device(_) => "device",
        }
    }
}

pub struct Started {
    /// Where to send the browser.
    pub url: String,
    /// The browser cookie's value.
    pub browser: String,
}

/// Begin a sign-in with `p`. `base` is the server's web address
/// (`https://remote.example.com`), for the callback URL.
pub async fn start(st: &AppState, p: &Provider, base: &str, purpose: Purpose, ip: &str) -> Result<Started, String> {
    if !p.enabled {
        return Err(format!("Sign-in with {} is turned off", p.name));
    }
    if !st.throttle.allow(&format!("sso-start:{ip}"), 60, 600, crate::now()) {
        return Err("Too many sign-ins were started from your address. Wait a few minutes.".into());
    }
    let redirect_uri = format!("{}{}", base.trim_end_matches('/'), p.callback_path());
    let (state, nonce, verifier, browser) = (random_b64(), random_b64(), random_b64(), random_b64());
    let challenge = pkce_challenge(&verifier);
    let url = match p.kind {
        Kind::Oidc => oidc::authorize_url(&st.idp, p, &redirect_uri, &state, &nonce, &challenge).await?,
        Kind::Github => github::authorize_url(p, &redirect_uri, &state, &challenge)?,
    };
    let (user_id, device) = match &purpose {
        Purpose::Link(u) => (Some(*u), None),
        Purpose::Device(h) => (None, Some(h.clone())),
        Purpose::Login => (None, None),
    };
    let s = SsoState {
        provider: p.id,
        nonce,
        verifier,
        browser: auth::hash_token(&browser),
        purpose: purpose.as_str().into(),
        user_id,
        device,
        redirect_uri,
        ip: ip.into(),
    };
    st.db.put_sso_state(&auth::hash_token(&state), &s, STATE_SECS).map_err(|e| format!("server error: {e}"))?;
    Ok(Started { url, browser })
}

/// A provider answered and the answer checks out.
pub struct Answer {
    pub state: SsoState,
    pub provider: Provider,
    pub ext: ExternalUser,
}

/// A sign-in that didn't work, with what is known about it.
pub struct Failure {
    pub state: Option<SsoState>,
    pub provider: Option<Provider>,
    pub message: String,
}

impl Failure {
    fn new(state: Option<SsoState>, provider: Option<Provider>, message: impl Into<String>) -> Box<Self> {
        Box::new(Failure { state, provider, message: message.into() })
    }
}

/// Handle `/auth/<kind>/<slug>/callback?code=...&state=...`.
pub async fn callback(st: &AppState, kind: &str, slug: &str, q: &HashMap<String, String>, browser: Option<&str>) -> Result<Answer, Box<Failure>> {
    let raw_state = q.get("state").map(String::as_str).unwrap_or("");
    let state = if raw_state.is_empty() || raw_state.len() > 200 {
        None
    } else {
        st.db.take_sso_state(&auth::hash_token(raw_state)).ok().flatten()
    };
    let Some(state) = state else {
        return Err(Failure::new(None, None, "This sign-in has expired or was already used. Start again."));
    };
    let provider = st.db.provider(state.provider).ok().flatten().filter(|p| p.kind.as_str() == kind && p.slug.eq_ignore_ascii_case(slug));
    let Some(provider) = provider else {
        return Err(Failure::new(Some(state), None, "This sign-in doesn't belong to this provider. Start again."));
    };
    let same_browser = browser.is_some_and(|b| tether_proto::crypto::ct_eq(auth::hash_token(b).as_bytes(), state.browser.as_bytes()));
    if !same_browser {
        return Err(Failure::new(Some(state), Some(provider), "This sign-in was started in another browser (or its cookie is gone). Start again here."));
    }
    if !provider.enabled {
        let m = format!("Sign-in with {} is turned off", provider.name);
        return Err(Failure::new(Some(state), Some(provider), m));
    }
    if let Some(e) = q.get("error") {
        let detail = q.get("error_description").filter(|d| !d.is_empty()).unwrap_or(e);
        let detail: String = detail.chars().filter(|c| !c.is_control()).take(200).collect();
        let m = if e == "access_denied" { format!("{} didn't let you sign in ({detail}).", provider.name) } else { format!("{} said: {detail}", provider.name) };
        return Err(Failure::new(Some(state), Some(provider), m));
    }
    let code = q.get("code").map(String::as_str).unwrap_or("");
    if code.is_empty() || code.len() > 2048 {
        return Err(Failure::new(Some(state), Some(provider), "The provider sent no code back. Start again."));
    }
    let r = match provider.kind {
        Kind::Oidc => oidc::finish(&st.idp, &provider, code, &state.redirect_uri, &state.verifier, &state.nonce).await,
        Kind::Github => github::finish(&st.idp, &provider, code, &state.redirect_uri, &state.verifier).await,
    };
    match r {
        Ok(ext) if ext.subject.is_empty() => Err(Failure::new(Some(state), Some(provider), "The provider didn't say who you are.")),
        Ok(ext) => Ok(Answer { state, provider, ext }),
        Err(e) => {
            let m = format!("Signing in with {} didn't work: {e}", provider.name);
            Err(Failure::new(Some(state), Some(provider), m))
        }
    }
}

/// "Google" or "Google (OpenID Connect)" for the audit log.
pub fn via(p: &Provider, place: &str) -> String {
    format!("{place}, {} ({})", p.name, p.kind.title())
}

fn domain_check(p: &Provider, ext: &ExternalUser) -> Result<(), String> {
    if p.domains.is_empty() {
        return Ok(());
    }
    if ext.email.is_empty() || !ext.email_verified || !p.domain_ok(&ext.email) {
        return Err(format!("Only {} accounts with a confirmed email at {} can sign in here.", p.name, p.domains.join(", ")));
    }
    Ok(())
}

/// Find (or make) the Tether user for a provider's answer.
pub fn resolve(st: &AppState, p: &Provider, ext: &ExternalUser, ip: &str) -> Result<User, String> {
    domain_check(p, ext)?;
    let who = if ext.email.is_empty() { ext.username.clone() } else { ext.email.clone() };
    if let Some(id) = st.db.identity_by_subject(p.id, &ext.subject).map_err(|e| e.to_string())? {
        match st.db.user(id.user_id).map_err(|e| e.to_string())? {
            Some(u) => {
                let _ = st.db.touch_identity(id.id, &ext.email, if ext.username.is_empty() { &ext.name } else { &ext.username });
                return Ok(u);
            }
            // Left behind by a user deleted before deleting took its links
            // along: forget it and carry on as a first sign-in.
            None => {
                let _ = st.db.unlink_identity(id.user_id, id.id);
            }
        }
    }
    let email = super::mail::normalize_email(&ext.email);
    // Link to a user who confirmed the same email, only when the admin
    // allows it and the provider vouches for the address.
    if p.link_email && ext.email_verified {
        if let Some(e) = &email {
            let found = st.db.users_by_verified_email(e).map_err(|e| e.to_string())?;
            match found.as_slice() {
                [u] => {
                    if st.db.identities(u.id).unwrap_or_default().iter().any(|i| i.provider == p.id) {
                        return Err(format!("The Tether user with this email already has another {} account linked.", p.name));
                    }
                    st.db.link_identity(u.id, p.id, &ext.subject, e, &display(ext)).map_err(|e| e.to_string())?;
                    st.audit(NewAudit {
                        category: "console",
                        action: "sso_linked".into(),
                        user: u.name.clone(),
                        ip: ip.into(),
                        detail: format!("{} account {who} linked by its verified email", p.name),
                        ..Default::default()
                    });
                    return Ok(u.clone());
                }
                [] => {}
                _ => return Err("More than one Tether user has this email address. Ask your admin.".into()),
            }
        }
    }
    if !p.auto_create {
        return Err(format!(
            "No Tether user is linked to this {} account. Ask your admin to add you, or log in another way and link it under My account.",
            p.name
        ));
    }
    let name = super::new_username(st, &ext.username, &ext.email, &ext.name).map_err(|e| e.to_string())?;
    // Keep the address only when the provider vouches for it and nobody
    // else confirmed it; then it counts as confirmed here too.
    let email_ok = match (&email, ext.email_verified) {
        (Some(e), true) => st.db.users_by_verified_email(e).map(|v| v.is_empty()).unwrap_or(false),
        _ => false,
    };
    let id = st
        .db
        .create_external_user(&name, &p.source(), if email_ok { email.as_deref().unwrap_or("") } else { "" }, email_ok, &ext.name, p.default_group)
        .map_err(|e| e.to_string())?;
    st.db.link_identity(id, p.id, &ext.subject, &ext.email, &display(ext)).map_err(|e| e.to_string())?;
    st.audit(NewAudit {
        category: "console",
        action: "user_created".into(),
        user: name.clone(),
        ip: ip.into(),
        detail: format!("at first sign-in with {} ({who})", p.name),
        ..Default::default()
    });
    st.db.user(id).ok().flatten().ok_or_else(|| "the new user is gone".into())
}

fn display(ext: &ExternalUser) -> String {
    if !ext.username.is_empty() {
        ext.username.clone()
    } else {
        ext.name.clone()
    }
}

/// Link a provider's answer to a signed-in user (My account › Link).
pub fn link(st: &AppState, user: &User, p: &Provider, ext: &ExternalUser, ip: &str) -> Result<(), String> {
    domain_check(p, ext)?;
    if let Some(id) = st.db.identity_by_subject(p.id, &ext.subject).map_err(|e| e.to_string())? {
        return if id.user_id == user.id { Ok(()) } else { Err(format!("This {} account is already linked to another Tether user.", p.name)) };
    }
    if st.db.identities(user.id).unwrap_or_default().iter().any(|i| i.provider == p.id) {
        return Err(format!("You already have a {} account linked. Unlink it first.", p.name));
    }
    st.db.link_identity(user.id, p.id, &ext.subject, &ext.email, &display(ext)).map_err(|e| e.to_string())?;
    let who = if ext.email.is_empty() { ext.username.clone() } else { ext.email.clone() };
    st.audit(NewAudit {
        category: "console",
        action: "sso_linked".into(),
        user: user.name.clone(),
        ip: ip.into(),
        detail: format!("{} account {who}", p.name),
        ..Default::default()
    });
    Ok(())
}

/// Can `user` still sign in after losing the identity `identity`?
pub fn can_unlink(st: &AppState, user: &User, identity: i64) -> bool {
    if user.has_password() || user.is_ldap() {
        return true;
    }
    st.db.identities(user.id).unwrap_or_default().iter().any(|i| i.id != identity && st.db.provider(i.provider).ok().flatten().is_some_and(|p| p.enabled))
}

// --- the apps' browser sign-ins -----------------------------------------------------------

/// A code shown in the app and in the browser: `ABCD-EFGH` from letters
/// that can't be mixed up.
pub fn device_code() -> String {
    const A: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let r = tether_proto::crypto::random_bytes::<8>();
    let s: String = r.iter().map(|b| A[*b as usize % A.len()] as char).collect();
    format!("{}-{}", &s[..4], &s[4..])
}

pub struct DeviceStart {
    pub url: String,
    pub code: String,
    pub poll: String,
    pub expires_in: u32,
}

/// An app asks to sign in with a provider: a page for the browser and a
/// poll ID only this device can use.
pub fn start_device(st: &AppState, slug: &str, device_id: &str, device_name: &str, web_base: &str) -> Result<DeviceStart, String> {
    let p = st.db.provider_by_slug(slug).ok().flatten().filter(|p| p.enabled).ok_or("That sign-in provider isn't available")?;
    if !st.throttle.allow(&format!("sso-device:{device_id}"), 10, 600, crate::now()) {
        return Err("Too many sign-ins from this device. Wait a few minutes.".into());
    }
    let (secret, poll, code) = (random_b64(), random_b64(), device_code());
    st.db
        .create_device_login(&auth::hash_token(&secret), &auth::hash_token(&poll), device_id, device_name, &code, p.id, DEVICE_SECS)
        .map_err(|e| format!("server error: {e}"))?;
    st.audit(NewAudit {
        category: "console",
        action: "sso_device_started".into(),
        device_id: device_id.into(),
        detail: format!("app sign-in with {} started", p.name),
        ..Default::default()
    });
    Ok(DeviceStart { url: format!("{}/auth/device/{secret}", web_base.trim_end_matches('/')), code, poll, expires_in: DEVICE_SECS as u32 })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An account linked to a user that no longer exists (left by an older
    /// version) doesn't stop that person signing in again.
    #[test]
    fn leftover_links_dont_block_sign_in() {
        let st = crate::test_state();
        let input = crate::idp::store::ProviderInput { slug: "corp".into(), kind: Some(crate::idp::store::Kind::Oidc), name: "Corp".into(), enabled: true, issuer: "https://id.example.com".into(), client_id: "t".into(), auto_create: true, ..Default::default() };
        let p = st.db.provider(st.db.create_provider(&input).unwrap()).unwrap().unwrap();
        st.db.link_identity(999, p.id, "sub-1", "", "Old").unwrap();
        let ext = ExternalUser { subject: "sub-1".into(), username: "ana".into(), ..Default::default() };
        let u = resolve(&st, &p, &ext, "127.0.0.1").unwrap();
        assert_ne!(u.id, 999);
        assert_eq!(st.db.identity_by_subject(p.id, "sub-1").unwrap().unwrap().user_id, u.id);
    }

    #[test]
    fn device_codes() {
        let c = device_code();
        assert_eq!(c.len(), 9);
        assert_eq!(&c[4..5], "-");
        assert!(c.chars().filter(|c| *c != '-').all(|c| "BCDFGHJKLMNPQRSTVWXZ".contains(c)));
        assert_ne!(device_code(), device_code());
    }

    #[test]
    fn domains() {
        let mut p = crate::idp::tests::provider();
        let ext = |e: &str, v: bool| ExternalUser { subject: "1".into(), email: e.into(), email_verified: v, ..Default::default() };
        assert!(domain_check(&p, &ext("", false)).is_ok());
        p.domains = vec!["example.com".into()];
        assert!(domain_check(&p, &ext("a@example.com", true)).is_ok());
        assert!(domain_check(&p, &ext("a@EXAMPLE.com", true)).is_ok());
        assert!(domain_check(&p, &ext("a@example.com", false)).is_err());
        assert!(domain_check(&p, &ext("a@example.org", true)).is_err());
        assert!(domain_check(&p, &ext("a@sub.example.com", true)).is_err());
        assert!(domain_check(&p, &ext("", true)).is_err());
    }
}
