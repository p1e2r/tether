//! GitHub sign-in (OAuth 2, not OpenID Connect): the web flow with `state`
//! and PKCE, then `/user`, `/user/emails` and (to limit sign-in to members
//! of some organizations) `/user/orgs`. The web and API addresses can be
//! changed for GitHub Enterprise Server.

use super::{oidc::url_ok, ExternalUser, Runtime};
use crate::idp::store::Provider;
use serde::Deserialize;

pub const WEB: &str = "https://github.com";
pub const API: &str = "https://api.github.com";

pub fn web_base(p: &Provider) -> String {
    let w = p.issuer.trim().trim_end_matches('/');
    if w.is_empty() { WEB.into() } else { w.into() }
}

pub fn api_base(p: &Provider) -> String {
    let a = p.api_base.trim().trim_end_matches('/');
    if a.is_empty() { API.into() } else { a.into() }
}

pub fn scopes(p: &Provider) -> String {
    let mut s: Vec<String> = p.scopes.split([' ', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect();
    for need in ["read:user", "user:email"] {
        if !s.iter().any(|x| x == need) {
            s.push(need.into());
        }
    }
    if !p.orgs.is_empty() && !s.iter().any(|x| x == "read:org") {
        s.push("read:org".into());
    }
    s.join(" ")
}

pub fn authorize_url(p: &Provider, redirect_uri: &str, state: &str, challenge: &str) -> Result<String, String> {
    let base = web_base(p);
    if !url_ok(&base) {
        return Err("the GitHub address must use https".into());
    }
    let mut u = reqwest::Url::parse(&format!("{base}/login/oauth/authorize")).map_err(|_| "the GitHub address isn't a URL".to_string())?;
    u.query_pairs_mut()
        .append_pair("client_id", &p.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scopes(p))
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("allow_signup", "false");
    Ok(u.to_string())
}

#[derive(Deserialize)]
struct Token {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct GhUser {
    id: u64,
    login: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct GhEmail {
    email: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    verified: bool,
}

#[derive(Deserialize)]
struct GhOrg {
    login: String,
}

async fn api<T: serde::de::DeserializeOwned>(rt: &Runtime, p: &Provider, token: &str, path: &str) -> Result<T, String> {
    let url = format!("{}{path}", api_base(p));
    if !url_ok(&url) {
        return Err("the GitHub API address must use https".into());
    }
    let r = rt
        .http
        .get(&url)
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .send()
        .await
        .map_err(|e| format!("couldn't reach the GitHub API: {}", e.without_url()))?;
    if !r.status().is_success() {
        return Err(format!("the GitHub API answered {} for {path}", r.status()));
    }
    r.json().await.map_err(|e| format!("the GitHub API's answer for {path} isn't valid JSON: {}", e.without_url()))
}

/// Exchange the code and find out who signed in (and check their
/// organizations when the provider asks for that).
pub async fn finish(rt: &Runtime, p: &Provider, code: &str, redirect_uri: &str, verifier: &str) -> Result<ExternalUser, String> {
    let url = format!("{}/login/oauth/access_token", web_base(p));
    if !url_ok(&url) {
        return Err("the GitHub address must use https".into());
    }
    let r = rt
        .http
        .post(&url)
        .header("accept", "application/json")
        .form(&[
            ("client_id", p.client_id.as_str()),
            ("client_secret", p.client_secret.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| format!("couldn't reach GitHub: {}", e.without_url()))?;
    let status = r.status();
    let t: Token = r.json().await.map_err(|_| format!("GitHub answered {status} without JSON"))?;
    if let Some(e) = t.error {
        return Err(format!("GitHub refused the code: {e}{}", t.error_description.map(|d| format!(" ({d})")).unwrap_or_default()));
    }
    let token = t.access_token.ok_or("GitHub sent no access token")?;
    let u: GhUser = api(rt, p, &token, "/user").await?;
    let emails: Vec<GhEmail> = api(rt, p, &token, "/user/emails").await.unwrap_or_default();
    let primary = emails.iter().find(|e| e.primary && e.verified).or_else(|| emails.iter().find(|e| e.verified));
    if !p.orgs.is_empty() {
        let mut member = false;
        for page in 1..=10 {
            let orgs: Vec<GhOrg> = api(rt, p, &token, &format!("/user/orgs?per_page=100&page={page}")).await?;
            if orgs.iter().any(|o| p.orgs.iter().any(|w| w.eq_ignore_ascii_case(&o.login))) {
                member = true;
                break;
            }
            if orgs.len() < 100 {
                break;
            }
        }
        if !member {
            return Err(format!("{} isn't a member of {} on GitHub (or didn't let Tether see it)", u.login, p.orgs.join(", ")));
        }
    }
    Ok(ExternalUser {
        subject: u.id.to_string(),
        email: primary.map(|e| e.email.clone()).unwrap_or_default(),
        email_verified: primary.is_some(),
        name: u.name.unwrap_or_default(),
        username: u.login,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn github_scopes_and_urls() {
        let mut p = crate::idp::tests::provider();
        p.kind = crate::idp::store::Kind::Github;
        p.issuer = String::new();
        assert_eq!(scopes(&p), "read:user user:email");
        p.orgs = vec!["example-org".into()];
        assert_eq!(scopes(&p), "read:user user:email read:org");
        let u = authorize_url(&p, "https://t.example.com/auth/github/gh/callback", "st", "ch").unwrap();
        assert!(u.starts_with("https://github.com/login/oauth/authorize?client_id=tether&"), "{u}");
        assert!(u.contains("state=st") && u.contains("code_challenge_method=S256") && u.contains("read%3Aorg"));
        assert_eq!(api_base(&p), API);
        p.issuer = "https://ghe.example.com/".into();
        p.api_base = "https://ghe.example.com/api/v3".into();
        assert_eq!(web_base(&p), "https://ghe.example.com");
        assert_eq!(api_base(&p), "https://ghe.example.com/api/v3");
        p.issuer = "http://ghe.example.com".into();
        assert!(authorize_url(&p, "x", "y", "z").is_err(), "plain http refused");
    }
}
