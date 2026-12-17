//! LDAP / Active Directory sign-in. Users log in with the normal username
//! and password form; the server looks the user up as the bind (service)
//! account, then binds as the user's DN with the password they typed.
//!
//! The username goes into the search filter escaped as RFC 4515 says, so
//! `*)(uid=*` can't widen the search; an empty password is refused before
//! anything is sent (an empty simple bind is an "unauthenticated bind" that
//! many servers accept).

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

/// The LDAP settings an admin makes. The bind password is kept apart (it
/// isn't part of this struct's JSON) and never shown back.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    /// `ldap://host:389` or `ldaps://host:636`.
    pub url: String,
    /// Upgrade an ldap:// connection with StartTLS.
    pub starttls: bool,
    /// Don't check the server's certificate (testing only).
    pub insecure: bool,
    /// Extra CA certificates (PEM) for ldaps:// or StartTLS.
    pub ca_pem: String,
    /// The service account that searches for users ("" for an anonymous search).
    pub bind_dn: String,
    #[serde(skip)]
    pub bind_password: String,
    /// Where users are searched for.
    pub base_dn: String,
    /// `{username}` is replaced by the (escaped) username.
    pub filter: String,
    /// Attributes for the full name and the email address.
    pub attr_name: String,
    pub attr_email: String,
    /// Where groups are searched for (by `member`, `uniqueMember` or
    /// `memberUid`); "" uses the user's `memberOf` only.
    pub group_base: String,
    /// LDAP group DN → Tether user group name, one per line as `DN = name`.
    pub group_map: String,
    /// Members of this group are Tether admins; others are users. "" leaves
    /// roles alone.
    pub admin_group: String,
    /// Make a Tether user at the first LDAP login.
    pub auto_create: bool,
    pub timeout_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: false,
            url: String::new(),
            starttls: false,
            insecure: false,
            ca_pem: String::new(),
            bind_dn: String::new(),
            bind_password: String::new(),
            base_dn: String::new(),
            filter: "(&(objectClass=person)(uid={username}))".into(),
            attr_name: "cn".into(),
            attr_email: "mail".into(),
            group_base: String::new(),
            group_map: String::new(),
            admin_group: String::new(),
            auto_create: true,
            timeout_secs: 8,
        }
    }
}

impl Config {
    /// `(group DN, Tether group name)` pairs from `group_map`.
    pub fn mappings(&self) -> Vec<(String, String)> {
        self.group_map
            .lines()
            .filter_map(|l| {
                let (dn, name) = l.rsplit_once('=').filter(|(dn, _)| dn.contains('='))?;
                let (dn, name) = (dn.trim(), name.trim());
                (!dn.is_empty() && !name.is_empty()).then(|| (dn.to_string(), name.to_string()))
            })
            .collect()
    }

    /// A problem that stops these settings from working, if any.
    pub fn problem(&self) -> Option<&'static str> {
        let u = self.url.trim().to_ascii_lowercase();
        if !u.starts_with("ldap://") && !u.starts_with("ldaps://") {
            return Some("The server address starts with ldap:// or ldaps://");
        }
        if u.starts_with("ldaps://") && self.starttls {
            return Some("StartTLS is for ldap:// addresses; ldaps:// is TLS already");
        }
        if self.base_dn.trim().is_empty() {
            return Some("Set where users are searched for (the search base)");
        }
        if !self.filter.contains("{username}") {
            return Some("The filter must contain {username}");
        }
        if !self.bind_dn.trim().is_empty() && self.bind_password.is_empty() {
            return Some("Set the bind account's password");
        }
        None
    }
}

/// RFC 4515 escaping of a value inside a search filter.
pub fn escape_filter(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

/// The filter for `username`.
pub fn user_filter(template: &str, username: &str) -> String {
    template.replace("{username}", &escape_filter(username))
}

/// DNs compare without case and spaces around commas and `=`.
pub fn dn_eq(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.split(',').map(|p| p.split('=').map(|x| x.trim().to_lowercase()).collect::<Vec<_>>().join("=")).collect::<Vec<_>>().join(",");
    norm(a) == norm(b)
}

/// A user the directory vouched for.
#[derive(Debug, Clone, Default)]
pub struct DirUser {
    pub dn: String,
    pub name: String,
    pub email: String,
    /// DNs of the groups the user is in.
    pub groups: Vec<String>,
}

impl DirUser {
    pub fn in_group(&self, dn: &str) -> bool {
        self.groups.iter().any(|g| dn_eq(g, dn))
    }
}

#[derive(Debug)]
pub enum Fail {
    /// Wrong password, no such user, or more than one match.
    Denied(&'static str),
    /// The directory couldn't be reached or the settings are wrong.
    Server(String),
}

fn tls_config(cfg: &Config) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
    if cfg.ca_pem.trim().is_empty() {
        return Ok(None);
    }
    use rustls_pki_types::{pem::PemObject, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(cfg.ca_pem.as_bytes()) {
        let c = c.map_err(|_| "the CA certificate isn't valid PEM".to_string())?;
        roots.add(c).map_err(|e| format!("the CA certificate can't be used: {e}"))?;
    }
    if roots.is_empty() {
        return Err("no certificate found in the CA certificate box".into());
    }
    // ring, as ldap3 itself uses (aws-lc-rs would need a C toolchain).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let c = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Some(Arc::new(c)))
}

async fn connect(cfg: &Config) -> Result<ldap3::Ldap, Fail> {
    let t = Duration::from_secs(cfg.timeout_secs.clamp(2, 60));
    let mut s = LdapConnSettings::new().set_conn_timeout(t).set_starttls(cfg.starttls).set_no_tls_verify(cfg.insecure);
    if let Some(c) = tls_config(cfg).map_err(Fail::Server)? {
        s = s.set_config(c);
    }
    let (conn, ldap) = LdapConnAsync::with_settings(s, cfg.url.trim()).await.map_err(|e| Fail::Server(format!("couldn't connect to the LDAP server: {e}")))?;
    ldap3::drive!(conn);
    Ok(ldap)
}

fn first(e: &SearchEntry, attr: &str) -> String {
    if attr.is_empty() {
        return String::new();
    }
    e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(attr)).and_then(|(_, v)| v.first().cloned()).unwrap_or_default()
}

/// Look the user up and check the password.
pub async fn authenticate(cfg: &Config, username: &str, password: &str) -> Result<DirUser, Fail> {
    if password.is_empty() {
        return Err(Fail::Denied("empty password"));
    }
    if username.is_empty() || username.len() > 128 || username.chars().any(char::is_control) {
        return Err(Fail::Denied("invalid username"));
    }
    if let Some(p) = cfg.problem() {
        return Err(Fail::Server(p.into()));
    }
    let t = Duration::from_secs(cfg.timeout_secs.clamp(2, 60));
    let mut ldap = connect(cfg).await?;
    let server = |what: &str, e: ldap3::LdapError| Fail::Server(format!("{what}: {e}"));
    if !cfg.bind_dn.trim().is_empty() {
        ldap.with_timeout(t)
            .simple_bind(cfg.bind_dn.trim(), &cfg.bind_password)
            .await
            .and_then(|r| r.success())
            .map_err(|e| server("the bind account couldn't log in", e))?;
    }
    let filter = user_filter(&cfg.filter, username);
    let mut attrs = vec!["memberOf".to_string()];
    for a in [&cfg.attr_name, &cfg.attr_email] {
        if !a.trim().is_empty() {
            attrs.push(a.trim().to_string());
        }
    }
    let (rs, _) = ldap
        .with_timeout(t)
        .search(cfg.base_dn.trim(), Scope::Subtree, &filter, attrs)
        .await
        .and_then(|r| r.success())
        .map_err(|e| server("the user search failed", e))?;
    let entries: Vec<SearchEntry> = rs.into_iter().map(SearchEntry::construct).collect();
    let entry = match entries.len() {
        0 => {
            let _ = ldap.unbind().await;
            return Err(Fail::Denied("no such user in the directory"));
        }
        1 => entries.into_iter().next().unwrap_or_else(|| unreachable!()),
        _ => {
            let _ = ldap.unbind().await;
            return Err(Fail::Denied("more than one directory entry matches"));
        }
    };
    let mut groups: Vec<String> = entry.attrs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("memberOf")).flat_map(|(_, v)| v.clone()).collect();
    if !cfg.group_base.trim().is_empty() {
        let dn = escape_filter(&entry.dn);
        let gf = format!("(|(member={dn})(uniqueMember={dn})(memberUid={}))", escape_filter(username));
        if let Ok(r) = ldap.with_timeout(t).search(cfg.group_base.trim(), Scope::Subtree, &gf, vec!["1.1"]).await.and_then(|r| r.success()) {
            groups.extend(r.0.into_iter().map(|e| SearchEntry::construct(e).dn));
        }
    }
    // Now the password: bind as the user.
    let ok = ldap.with_timeout(t).simple_bind(&entry.dn, password).await;
    let _ = ldap.unbind().await;
    match ok {
        Ok(r) if r.rc == 0 => {}
        Ok(r) if r.rc == 49 => return Err(Fail::Denied("wrong password")),
        Ok(r) => return Err(Fail::Denied(if r.rc == 53 { "the directory refused the login (account locked or disabled?)" } else { "the directory refused the login" })),
        Err(e) => return Err(server("the directory didn't answer the login", e)),
    }
    Ok(DirUser { name: first(&entry, &cfg.attr_name), email: first(&entry, &cfg.attr_email), dn: entry.dn, groups })
}

/// Try the bind account and the search base (Settings › LDAP › Test).
/// With a username, look that user up too (without their password).
pub async fn test(cfg: &Config, username: &str) -> Result<String, String> {
    if let Some(p) = cfg.problem() {
        return Err(p.into());
    }
    let t = Duration::from_secs(cfg.timeout_secs.clamp(2, 60));
    let mut ldap = connect(cfg).await.map_err(|f| match f {
        Fail::Server(s) => s,
        Fail::Denied(d) => d.into(),
    })?;
    if !cfg.bind_dn.trim().is_empty() {
        ldap.with_timeout(t).simple_bind(cfg.bind_dn.trim(), &cfg.bind_password).await.and_then(|r| r.success()).map_err(|e| format!("the bind account couldn't log in: {e}"))?;
    }
    let r = if username.trim().is_empty() {
        ldap.with_timeout(t)
            .search(cfg.base_dn.trim(), Scope::Base, "(objectClass=*)", vec!["1.1"])
            .await
            .and_then(|r| r.success())
            .map(|_| "Connected, the bind account logged in and the search base exists.".to_string())
            .map_err(|e| format!("the search base can't be read: {e}"))
    } else {
        let filter = user_filter(&cfg.filter, username.trim());
        ldap.with_timeout(t)
            .search(cfg.base_dn.trim(), Scope::Subtree, &filter, vec!["1.1"])
            .await
            .and_then(|r| r.success())
            .map(|(rs, _)| match rs.len() {
                0 => format!("Connected, but no entry matches {filter}"),
                1 => format!("Connected and found {}", SearchEntry::construct(rs.into_iter().next().unwrap_or_else(|| unreachable!())).dn),
                n => format!("Connected, but {n} entries match {filter}; logins need exactly one"),
            })
            .map_err(|e| format!("the user search failed: {e}"))
    };
    let _ = ldap.unbind().await;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_escaping() {
        assert_eq!(escape_filter("alice"), "alice");
        assert_eq!(escape_filter("*"), "\\2a");
        assert_eq!(escape_filter("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter("a\\b"), "a\\5cb");
        assert_eq!(escape_filter("a\0b"), "a\\00b");
        assert_eq!(escape_filter("Jürgen"), "Jürgen", "UTF-8 is fine as is");
        let f = user_filter("(&(objectClass=person)(uid={username}))", "*)(|(uid=*");
        assert_eq!(f, "(&(objectClass=person)(uid=\\2a\\29\\28|\\28uid=\\2a))");
        // No unescaped parenthesis or star from the input survives.
        let inner = &f["(&(objectClass=person)(uid=".len()..f.len() - 2];
        assert!(!inner.contains(['(', ')', '*']));
        assert_eq!(user_filter("(sAMAccountName={username})", "bob"), "(sAMAccountName=bob)");
    }

    #[test]
    fn settings_checks() {
        let mut c = Config { url: "ldap://127.0.0.1:3389".into(), base_dn: "dc=example,dc=com".into(), ..Default::default() };
        assert!(c.problem().is_none());
        c.bind_dn = "cn=admin,dc=example,dc=com".into();
        assert!(c.problem().is_some(), "bind DN without a password");
        c.bind_password = "pw".into();
        assert!(c.problem().is_none());
        c.url = "http://x".into();
        assert!(c.problem().is_some());
        c.url = "ldaps://x".into();
        c.starttls = true;
        assert!(c.problem().is_some());
        c.starttls = false;
        c.filter = "(uid=*)".into();
        assert!(c.problem().is_some());
        // The bind password never goes into the stored JSON.
        let json = serde_json::to_string(&Config { bind_password: "hunter2-secret".into(), ..Default::default() }).unwrap();
        assert!(!json.contains("hunter2-secret") && !json.contains("bind_password"), "{json}");
    }

    #[test]
    fn group_mappings_and_dns() {
        let c = Config { group_map: "cn=support,ou=groups,dc=example,dc=com = Support\n\nbad line\ncn=ops,dc=example,dc=com=Ops team".into(), ..Default::default() };
        assert_eq!(
            c.mappings(),
            vec![("cn=support,ou=groups,dc=example,dc=com".into(), "Support".into()), ("cn=ops,dc=example,dc=com".into(), "Ops team".into())]
        );
        assert!(dn_eq("CN=Support, OU=Groups,DC=example,DC=com", "cn=support,ou=groups,dc=example,dc=com"));
        assert!(!dn_eq("cn=support,dc=example,dc=com", "cn=sales,dc=example,dc=com"));
        let u = DirUser { groups: vec!["cn=Admins,dc=example,dc=com".into()], ..Default::default() };
        assert!(u.in_group("cn=admins, dc=example, dc=com"));
    }

    #[tokio::test]
    async fn empty_password_is_refused_before_connecting() {
        // The address isn't reachable: an empty password must fail before any network use.
        let c = Config { url: "ldap://192.0.2.1:389".into(), base_dn: "dc=x".into(), ..Default::default() };
        assert!(matches!(authenticate(&c, "alice", &String::new()).await, Err(Fail::Denied("empty password"))));
    }
}
