//! Email over SMTP: login codes, address verification codes, password reset
//! links and the admin's test email. Sent with `lettre` (rustls for TLS).
//!
//! Login: a username and password, or (Microsoft 365, which is turning off
//! passwords for SMTP) OAuth 2.0: the server gets an access token with the
//! client-credentials grant of an Entra ID app and logs in with XOAUTH2.

use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::{
        authentication::{Credentials, Mechanism},
        client::{Tls, TlsParameters},
    },
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Mutex, OnceLock},
    time::Duration,
};

/// SMTP settings. The password is kept apart and never shown back.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    /// `starttls` (port 587), `tls` (port 465) or `none` (local relay only).
    pub security: String,
    pub username: String,
    #[serde(skip)]
    pub password: String,
    /// `Tether <tether@example.com>` or just the address.
    pub from: String,
    /// Don't check the SMTP server's certificate (testing only).
    pub insecure: bool,
    /// `password` (username and password) or `m365` (Microsoft 365 OAuth 2.0:
    /// `username` is the mailbox that sends).
    pub auth: String,
    /// Microsoft 365: the Entra ID tenant (directory) ID and the app's client ID.
    pub tenant_id: String,
    pub client_id: String,
    /// Kept apart like the password.
    #[serde(skip)]
    pub client_secret: String,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        SmtpConfig {
            enabled: false,
            host: String::new(),
            port: 587,
            security: "starttls".into(),
            username: String::new(),
            password: String::new(),
            from: String::new(),
            insecure: false,
            auth: "password".into(),
            tenant_id: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
        }
    }
}

impl SmtpConfig {
    pub fn problem(&self) -> Option<&'static str> {
        if self.host.trim().is_empty() {
            return Some("Set the SMTP server");
        }
        if self.port == 0 {
            return Some("Set the SMTP port");
        }
        if !matches!(self.security.as_str(), "starttls" | "tls" | "none") {
            return Some("Pick how the connection is secured");
        }
        if self.from.trim().parse::<Mailbox>().is_err() {
            return Some("The sender address isn't valid");
        }
        if self.oauth() {
            if self.username.trim().parse::<Mailbox>().is_err() {
                return Some("Set the mailbox that sends (an email address) as the username");
            }
            if !valid_tenant(&self.tenant_id) {
                return Some("Set the tenant ID (a GUID, or a domain like example.onmicrosoft.com)");
            }
            if self.client_id.trim().is_empty() {
                return Some("Set the app's client ID");
            }
            if self.client_secret.is_empty() {
                return Some("Set the app's client secret");
            }
            if self.security == "none" {
                return Some("Microsoft 365 needs STARTTLS or TLS");
            }
            return None;
        }
        if !matches!(self.auth.as_str(), "password" | "") {
            return Some("Pick how to log in to the SMTP server");
        }
        if !self.username.is_empty() && self.password.is_empty() {
            return Some("Set the SMTP password");
        }
        None
    }

    /// Microsoft 365 OAuth 2.0 instead of a password.
    pub fn oauth(&self) -> bool {
        self.auth == "m365"
    }

    /// Ready to send.
    pub fn usable(&self) -> bool {
        self.enabled && self.problem().is_none()
    }
}

/// Lowercase, trimmed, and a plausible address (one @, a dot after it, no spaces).
pub fn normalize_email(s: &str) -> Option<String> {
    let s = s.trim().to_lowercase();
    let (local, domain) = s.split_once('@')?;
    let ok = !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && s.len() <= 254
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | ',' | ';'));
    (ok && s.parse::<Mailbox>().is_ok()).then_some(s)
}

/// `a•••@example.com`: enough to recognise an address without showing it.
pub fn mask(email: &str) -> String {
    match email.split_once('@') {
        Some((l, d)) => {
            let first: String = l.chars().take(1).collect();
            format!("{first}•••@{d}")
        }
        None => "•••".into(),
    }
}

/// A random 6-digit code.
pub fn new_code() -> String {
    let b = tether_proto::crypto::random_bytes::<8>();
    format!("{:06}", u64::from_le_bytes(b) % 1_000_000)
}

// --- Microsoft 365 OAuth 2.0 ---------------------------------------------------------

/// The scope for SMTP AUTH with app-only (client-credentials) tokens.
pub const M365_SCOPE: &str = "https://outlook.office365.com/.default";
pub const M365_HOST: &str = "smtp.office365.com";

/// A tenant ID that can go in the token URL: a GUID or a domain name
/// (letters, digits, `.` and `-` only).
pub fn valid_tenant(t: &str) -> bool {
    let t = t.trim();
    !t.is_empty() && t.len() <= 100 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') && !t.starts_with('.') && !t.contains("..")
}

/// The tenant's token endpoint.
pub fn m365_token_url(tenant: &str) -> String {
    format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", tenant.trim())
}

/// The client-credentials request's form fields.
pub fn m365_token_form(cfg: &SmtpConfig) -> Vec<(&'static str, String)> {
    vec![
        ("grant_type", "client_credentials".into()),
        ("client_id", cfg.client_id.trim().to_string()),
        ("client_secret", cfg.client_secret.clone()),
        ("scope", M365_SCOPE.into()),
    ]
}

/// An access token kept until shortly before it expires.
#[derive(Debug, Clone, Default)]
pub struct TokenCache {
    /// Which app and secret the token is for (a hash, never the secret).
    key: String,
    token: String,
    expires: u64,
}

/// Renew this long before the token expires.
const RENEW_EARLY_SECS: u64 = 300;

impl TokenCache {
    /// The cache key for a configuration.
    pub fn key_for(cfg: &SmtpConfig) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(format!("{}\n{}\n{}", cfg.tenant_id.trim(), cfg.client_id.trim(), cfg.client_secret).as_bytes()))
    }

    /// The cached token for `key`, if it is still good for a while at `now`.
    pub fn get(&self, key: &str, now: u64) -> Option<String> {
        (self.key == key && !self.token.is_empty() && now + RENEW_EARLY_SECS < self.expires).then(|| self.token.clone())
    }

    pub fn put(&mut self, key: &str, token: &str, expires_in: u64, now: u64) {
        *self = TokenCache { key: key.into(), token: token.into(), expires: now + expires_in };
    }

    pub fn clear(&mut self) {
        *self = TokenCache::default();
    }
}

fn token_cache() -> &'static Mutex<TokenCache> {
    static C: OnceLock<Mutex<TokenCache>> = OnceLock::new();
    C.get_or_init(Default::default)
}

fn oauth_http() -> &'static reqwest::Client {
    static H: OnceLock<reqwest::Client> = OnceLock::new();
    H.get_or_init(|| {
        reqwest::Client::builder()
            .user_agent(concat!("tetherd/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client")
    })
}

#[derive(Deserialize)]
struct TokenAnswer {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    expires_in: Option<serde_json::Value>,
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
}

/// Read the token endpoint's answer: the token and its lifetime in seconds.
pub fn parse_token_answer(ok: bool, body: &str) -> Result<(String, u64), String> {
    let a: TokenAnswer = serde_json::from_str(body).map_err(|_| "Microsoft's token answer wasn't JSON".to_string())?;
    if !ok || a.access_token.is_empty() {
        let d = a.error_description.lines().next().unwrap_or("").chars().take(300).collect::<String>();
        return Err(if a.error.is_empty() { "Microsoft gave no access token".into() } else { format!("Microsoft refused the token request: {} {d}", a.error).trim().to_string() });
    }
    // Some endpoints send expires_in as a string.
    let secs = match a.expires_in {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.parse().ok(),
        _ => None,
    }
    .unwrap_or(3600);
    Ok((a.access_token, secs))
}

/// An access token for the configured app, from the cache or Microsoft.
async fn m365_token(cfg: &SmtpConfig) -> Result<String, String> {
    let key = TokenCache::key_for(cfg);
    let now = crate::now();
    if let Some(t) = token_cache().lock().unwrap().get(&key, now) {
        return Ok(t);
    }
    let r = oauth_http()
        .post(m365_token_url(&cfg.tenant_id))
        .form(&m365_token_form(cfg))
        .send()
        .await
        .map_err(|e| format!("couldn't reach Microsoft's sign-in service: {e}"))?;
    let ok = r.status().is_success();
    let body = r.text().await.map_err(|e| format!("Microsoft's token answer was cut off: {e}"))?;
    let (token, secs) = parse_token_answer(ok, &body)?;
    token_cache().lock().unwrap().put(&key, &token, secs, now);
    Ok(token)
}

/// Send one plain-text email.
pub async fn send(cfg: &SmtpConfig, to: &str, subject: &str, body: &str) -> Result<(), String> {
    if let Some(p) = cfg.problem() {
        return Err(p.into());
    }
    let from: Mailbox = cfg.from.trim().parse().map_err(|_| "the sender address isn't valid".to_string())?;
    let to: Mailbox = to.trim().parse().map_err(|_| "the address isn't valid".to_string())?;
    let msg = Message::builder()
        .from(from)
        .to(to)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .map_err(|e| format!("couldn't build the email: {e}"))?;
    let host = cfg.host.trim();
    let tls = || {
        TlsParameters::builder(host.to_string())
            .dangerous_accept_invalid_certs(cfg.insecure)
            .build_rustls()
            .map_err(|e| format!("TLS setup failed: {e}"))
    };
    let mut b = match cfg.security.as_str() {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).tls(Tls::Wrapper(tls()?)),
        "starttls" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).tls(Tls::Required(tls()?)),
        _ => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
    }
    .port(cfg.port)
    .timeout(Some(Duration::from_secs(20)));
    if cfg.oauth() {
        let token = m365_token(cfg).await?;
        b = b.credentials(Credentials::new(cfg.username.trim().to_string(), token)).authentication(vec![Mechanism::Xoauth2]);
    } else if !cfg.username.is_empty() {
        b = b.credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()));
    }
    let r = b.build().send(msg).await.map(|_| ()).map_err(|e| format!("the SMTP server didn't take the email: {e}"));
    if r.is_err() && cfg.oauth() {
        // The token may have been revoked or its app changed: get a new one next time.
        token_cache().lock().unwrap().clear();
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_and_codes() {
        assert_eq!(normalize_email(" Alice@Example.COM ").as_deref(), Some("alice@example.com"));
        for bad in ["", "alice", "alice@", "@example.com", "a@b", "a b@example.com", "a@example.com>", "a@@example.com", "a@.example.com"] {
            assert!(normalize_email(bad).is_none(), "{bad}");
        }
        assert_eq!(mask("alice@example.com"), "a•••@example.com");
        for _ in 0..50 {
            let c = new_code();
            assert!(c.len() == 6 && c.chars().all(|c| c.is_ascii_digit()));
        }
        let mut c = SmtpConfig { host: "127.0.0.1".into(), port: 2525, security: "none".into(), from: "Tether <tether@example.com>".into(), ..Default::default() };
        assert!(c.problem().is_none());
        c.enabled = true;
        assert!(c.usable());
        c.username = "user".into();
        assert!(!c.usable(), "a username needs a password");
        c.password = "smtp-secret-pw".into();
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("smtp-secret-pw") && !json.contains("\"password\":"), "{json}");
        // Settings saved before OAuth existed read as password logins.
        let old: SmtpConfig = serde_json::from_str(r#"{"enabled":true,"host":"h","port":587,"security":"starttls","from":"a@example.com"}"#).unwrap();
        assert!(!old.oauth() && old.auth == "password");
    }

    #[test]
    fn microsoft_365_oauth() {
        let mut c = SmtpConfig {
            enabled: true,
            host: M365_HOST.into(),
            port: 587,
            security: "starttls".into(),
            from: "Tether <tether@contoso.com>".into(),
            auth: "m365".into(),
            username: "tether@contoso.com".into(),
            tenant_id: "72f988bf-86f1-41af-91ab-2d7cd011db47".into(),
            client_id: "00000000-1111-2222-3333-444444444444".into(),
            client_secret: "s3cr&t=x".into(),
            ..Default::default()
        };
        assert!(c.problem().is_none(), "{:?}", c.problem());
        assert!(c.usable(), "no password needed");
        // The secret never goes into the stored JSON.
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("s3cr&t") && !json.contains("client_secret"), "{json}");
        assert_eq!(m365_token_url(&c.tenant_id), "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/oauth2/v2.0/token");
        let form = m365_token_form(&c);
        assert_eq!(form[0], ("grant_type", "client_credentials".to_string()));
        assert_eq!(form[1].1, c.client_id);
        assert_eq!(form[2], ("client_secret", "s3cr&t=x".to_string()));
        assert_eq!(form[3], ("scope", "https://outlook.office365.com/.default".to_string()));
        // reqwest encodes it as a form body.
        let body = reqwest::Client::new().post("https://x.invalid/").form(&form).build().unwrap().body().unwrap().as_bytes().unwrap().to_vec();
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "grant_type=client_credentials&client_id=00000000-1111-2222-3333-444444444444&client_secret=s3cr%26t%3Dx&scope=https%3A%2F%2Foutlook.office365.com%2F.default"
        );
        // What can't be used.
        for t in ["", "a/b", "x?y", "..", "a..b", "évil", ".x"] {
            assert!(!valid_tenant(t), "{t}");
        }
        assert!(valid_tenant("contoso.onmicrosoft.com"));
        c.tenant_id = "a/../b".into();
        assert!(c.problem().is_some());
        c.tenant_id = "contoso.onmicrosoft.com".into();
        c.client_secret.clear();
        assert!(c.problem().is_some(), "needs the secret");
        c.client_secret = "x".into();
        c.username = "not an address".into();
        assert!(c.problem().is_some(), "the mailbox is an address");
        c.username = "tether@contoso.com".into();
        c.security = "none".into();
        assert!(c.problem().is_some());
        c.security = "starttls".into();
        c.auth = "kerberos".into();
        assert!(c.problem().is_some());
    }

    #[test]
    fn token_answers_and_cache() {
        assert_eq!(parse_token_answer(true, r#"{"token_type":"Bearer","expires_in":3599,"access_token":"eyJ0"}"#).unwrap(), ("eyJ0".to_string(), 3599));
        assert_eq!(parse_token_answer(true, r#"{"expires_in":"1800","access_token":"t"}"#).unwrap().1, 1800);
        assert_eq!(parse_token_answer(true, r#"{"access_token":"t"}"#).unwrap().1, 3600, "an hour when not said");
        let e = parse_token_answer(false, r#"{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}"#).unwrap_err();
        assert!(e.contains("invalid_client") && e.contains("AADSTS7000215") && !e.contains("Trace"), "{e}");
        assert!(parse_token_answer(true, "<html>").is_err());
        assert!(parse_token_answer(true, "{}").is_err());

        let a = SmtpConfig { tenant_id: "t".into(), client_id: "c".into(), client_secret: "s1".into(), ..Default::default() };
        let b = SmtpConfig { client_secret: "s2".into(), ..a.clone() };
        let (ka, kb) = (TokenCache::key_for(&a), TokenCache::key_for(&b));
        assert_ne!(ka, kb, "a new secret gets a new token");
        assert!(!ka.contains("s1"));
        let mut c = TokenCache::default();
        assert!(c.get(&ka, 1000).is_none());
        c.put(&ka, "tok", 3600, 1000);
        assert_eq!(c.get(&ka, 1000).as_deref(), Some("tok"));
        assert_eq!(c.get(&ka, 1000 + 3600 - 301).as_deref(), Some("tok"));
        assert!(c.get(&ka, 1000 + 3600 - 300).is_none(), "renewed 5 minutes before it expires");
        assert!(c.get(&kb, 1000).is_none(), "another app's token isn't used");
        c.clear();
        assert!(c.get(&ka, 1000).is_none());
    }
}
