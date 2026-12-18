//! Identity (round 5): single sign-on with OpenID Connect and GitHub, LDAP /
//! Active Directory, and email (login codes, address verification and
//! password reset links).
//!
//! * `store`: the database side (providers, identities, flows, codes).
//! * `jws`, `oidc`, `github`: the sign-in protocols.
//! * `flow`: starting a sign-in and turning a provider's answer into a user.
//! * `ldap`, `mail`: the directory and SMTP.

pub mod flow;
pub mod github;
pub mod jws;
pub mod ldap;
pub mod mail;
pub mod oidc;
pub mod store;

use crate::{db::NewAudit, AppState};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex, time::Duration};

/// Shared state for outbound sign-in requests.
pub struct Runtime {
    pub http: reqwest::Client,
    oidc: Mutex<HashMap<i64, oidc::Cached>>,
}

impl Default for Runtime {
    fn default() -> Self {
        let http = reqwest::Client::builder()
            .user_agent(concat!("tetherd/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::limited(3))
            .build()
            .expect("http client");
        Runtime { http, oidc: Mutex::new(HashMap::new()) }
    }
}

/// Who a provider says signed in.
#[derive(Debug, Clone, Default)]
pub struct ExternalUser {
    /// Stable ID at the provider (OIDC `sub`, GitHub user ID).
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub name: String,
    /// A username the provider suggests (`preferred_username`, GitHub login).
    pub username: String,
}

/// 32 random bytes, base64url: `state`, `nonce`, PKCE verifiers, cookies.
pub fn random_b64() -> String {
    B64.encode(tether_proto::crypto::random_bytes::<32>())
}

/// RFC 7636 S256: base64url(SHA-256(verifier)).
pub fn pkce_challenge(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

// --- settings ---------------------------------------------------------------------------

const LDAP_KEY: &str = "ldap";
const LDAP_SECRET: &str = "ldap.bind_password";
const SMTP_KEY: &str = "smtp";
const SMTP_SECRET: &str = "smtp.password";
const SMTP_CLIENT_SECRET: &str = "smtp.client_secret";
const EMAIL_REQUIRED: &str = "email_login_required";
const PUBLIC_URL: &str = "public_url";

pub fn ldap_config(st: &AppState) -> ldap::Config {
    let mut c: ldap::Config = st.db.setting(LDAP_KEY).ok().flatten().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    c.bind_password = st.db.setting(LDAP_SECRET).ok().flatten().unwrap_or_default();
    c
}

/// Save LDAP settings; `password: None` keeps the stored bind password.
pub fn save_ldap(st: &AppState, c: &ldap::Config, password: Option<&str>) -> anyhow::Result<()> {
    st.db.set_setting(LDAP_KEY, Some(&serde_json::to_string(c)?))?;
    if let Some(p) = password {
        st.db.set_setting(LDAP_SECRET, Some(p).filter(|p| !p.is_empty()))?;
    }
    Ok(())
}

pub fn smtp_config(st: &AppState) -> mail::SmtpConfig {
    smtp_config_db(&st.db)
}

/// The SMTP settings straight from a database (`tetherd doctor`).
pub fn smtp_config_db(db: &crate::db::Db) -> mail::SmtpConfig {
    let mut c: mail::SmtpConfig = db.setting(SMTP_KEY).ok().flatten().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    c.password = db.setting(SMTP_SECRET).ok().flatten().unwrap_or_default();
    c.client_secret = db.setting(SMTP_CLIENT_SECRET).ok().flatten().unwrap_or_default();
    c
}

/// Save the Microsoft 365 app's client secret ("" removes it).
pub fn save_smtp_client_secret(st: &AppState, secret: &str) -> anyhow::Result<()> {
    st.db.set_setting(SMTP_CLIENT_SECRET, Some(secret).filter(|s| !s.is_empty()))
}

pub fn save_smtp(st: &AppState, c: &mail::SmtpConfig, password: Option<&str>) -> anyhow::Result<()> {
    st.db.set_setting(SMTP_KEY, Some(&serde_json::to_string(c)?))?;
    if let Some(p) = password {
        st.db.set_setting(SMTP_SECRET, Some(p).filter(|p| !p.is_empty()))?;
    }
    Ok(())
}

/// Everyone without an authenticator gets an emailed code at password login.
pub fn email_login_required(st: &AppState) -> bool {
    st.db.setting(EMAIL_REQUIRED).ok().flatten().as_deref() == Some("1")
}

pub fn set_email_login_required(st: &AppState, on: bool) -> anyhow::Result<()> {
    st.db.set_setting(EMAIL_REQUIRED, on.then_some("1"))
}

/// The console's own setting for its public address, if set.
pub fn public_url_setting(st: &AppState) -> String {
    public_url_setting_db(&st.db)
}

pub fn public_url_setting_db(db: &crate::db::Db) -> String {
    db.setting(PUBLIC_URL).ok().flatten().unwrap_or_default()
}

pub fn email_login_required_db(db: &crate::db::Db) -> bool {
    db.setting(EMAIL_REQUIRED).ok().flatten().as_deref() == Some("1")
}

pub fn set_public_url(st: &AppState, url: &str) -> anyhow::Result<()> {
    st.db.set_setting(PUBLIC_URL, Some(url.trim().trim_end_matches('/')).filter(|u| !u.is_empty()))
}

/// The console's address as people reach it (`https://remote.example.com`):
/// the setting, else `TETHER_PUBLIC_URL` turned into http(s). `None` when
/// neither is set; emailed links need it, because a request's Host header
/// can't be trusted for them.
pub fn public_url(st: &AppState) -> Option<String> {
    let s = public_url_setting(st);
    if !s.is_empty() {
        return Some(s);
    }
    let p = st.cfg.public_url.as_deref()?;
    let p = if let Some(r) = p.strip_prefix("wss://") {
        format!("https://{r}")
    } else if let Some(r) = p.strip_prefix("ws://") {
        format!("http://{r}")
    } else {
        p.to_string()
    };
    Some(p.trim_end_matches('/').to_string())
}

/// Base URL for sign-in redirects: the public address, else this request's.
pub fn web_base(st: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Some(u) = public_url(st) {
        return u;
    }
    let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    format!("{}://{host}", if crate::is_https(headers) { "https" } else { "http" })
}

/// Settings for the address the device page is opened at, from the URL the
/// app reached the server by (`ws://` becomes `http://`).
pub fn web_base_from_ws(st: &AppState, ws_base: &str) -> String {
    if let Some(u) = public_url(st) {
        return u;
    }
    if let Some(r) = ws_base.strip_prefix("wss://") {
        format!("https://{r}")
    } else if let Some(r) = ws_base.strip_prefix("ws://") {
        format!("http://{r}")
    } else {
        ws_base.to_string()
    }
}

// --- usernames ------------------------------------------------------------------------

/// A username for a new user: from the provider's suggestion, else the
/// email's local part, else the name; made valid and not taken.
pub fn new_username(st: &AppState, ext_username: &str, email: &str, name: &str) -> anyhow::Result<String> {
    let base = [ext_username, email.split('@').next().unwrap_or(""), name]
        .iter()
        .map(|s| clean_username(s))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "user".into());
    if !st.db.user_name_taken(&base)? {
        return Ok(base);
    }
    for n in 2..1000 {
        let suffix = format!("-{n}");
        let mut b = base.clone();
        b.truncate(32 - suffix.len());
        let cand = format!("{}{suffix}", b.trim_end_matches(['-', '.', '_']));
        if crate::auth::valid_username(&cand) && !st.db.user_name_taken(&cand)? {
            return Ok(cand);
        }
    }
    anyhow::bail!("no free username for {base}")
}

pub fn clean_username(s: &str) -> String {
    let mut out: String = s
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let mut out: String = out.chars().take(32).collect();
    while out.ends_with(['-', '.', '_']) {
        out.pop();
    }
    if crate::auth::valid_username(&out) { out } else { String::new() }
}

// --- emailed codes ---------------------------------------------------------------------

/// How long an emailed code works.
pub const CODE_SECS: i64 = 10 * 60;

/// Email a fresh code to `to`. Limited to 5 a user per 10 minutes and 30 an
/// address (IP) per hour. Audited.
pub async fn send_code(st: &AppState, user: &crate::db::User, purpose: &'static str, to: &str, ip: &str) -> Result<(), String> {
    let cfg = smtp_config(st);
    if !cfg.usable() {
        return Err("Email isn't set up on this server".into());
    }
    let now = crate::now();
    if !st.throttle.allow(&format!("email:{}", user.id), 5, 600, now) || !st.throttle.allow(&format!("email-ip:{ip}"), 30, 3600, now) {
        return Err("Too many codes were sent. Wait a few minutes and try again.".into());
    }
    let code = mail::new_code();
    st.db.put_email_code(user.id, purpose, to, &code, CODE_SECS).map_err(crate::actions::internal)?;
    let (subject, what) = match purpose {
        "login" => ("Your Tether sign-in code", "to finish signing in to Tether"),
        _ => ("Confirm your email address for Tether", "to confirm this email address in Tether"),
    };
    let body = format!(
        "Hi {},\n\nYour code {what} is:\n\n    {code}\n\nIt works once, for 10 minutes. If you didn't ask for it, someone may know your password: change it, or tell your Tether admin.\n",
        user.name
    );
    let r = mail::send(&cfg, to, subject, &body).await;
    st.audit(NewAudit {
        category: if r.is_ok() { "console" } else { "alarm" },
        action: if r.is_ok() { "email_code_sent".into() } else { "email_failed".into() },
        user: user.name.clone(),
        ip: ip.into(),
        detail: match &r {
            Ok(()) => format!("{purpose} code to {}", mail::mask(to)),
            Err(e) => format!("{purpose} code to {}: {e}", mail::mask(to)),
        },
        ..Default::default()
    });
    r.map_err(|e| {
        tracing::warn!("email to {}: {e}", mail::mask(to));
        "The email couldn't be sent. Try again later, or ask your admin.".to_string()
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub fn provider() -> store::Provider {
        store::Provider {
            id: 1,
            slug: "example".into(),
            kind: store::Kind::Oidc,
            name: "Example".into(),
            label: String::new(),
            enabled: true,
            issuer: "https://id.example.com".into(),
            api_base: String::new(),
            client_id: "tether".into(),
            client_secret: "s".into(),
            secret_set: true,
            scopes: String::new(),
            domains: vec![],
            orgs: vec![],
            auto_create: false,
            link_email: false,
            default_group: None,
            created: 0,
            updated: 0,
        }
    }

    #[test]
    fn usernames_and_pkce() {
        assert_eq!(clean_username("Jane Doe"), "jane-doe");
        assert_eq!(clean_username("  --x__"), "x");
        assert_eq!(clean_username("Ünïcode Ñame"), "n-code-ame");
        assert_eq!(clean_username("!!!"), "");
        assert_eq!(clean_username(&"a".repeat(50)).len(), 32);
        // RFC 7636 appendix B.
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_ne!(random_b64(), random_b64());
        assert_eq!(random_b64().len(), 43);
    }
}
