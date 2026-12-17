//! Email over SMTP: login codes, address verification codes, password reset
//! links and the admin's test email. Sent with `lettre` (rustls for TLS).

use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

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
        if !self.username.is_empty() && self.password.is_empty() {
            return Some("Set the SMTP password");
        }
        None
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
    if !cfg.username.is_empty() {
        b = b.credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()));
    }
    b.build().send(msg).await.map(|_| ()).map_err(|e| format!("the SMTP server didn't take the email: {e}"))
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
        assert!(!json.contains("smtp-secret-pw") && !json.contains("\"password\""), "{json}");
    }
}
