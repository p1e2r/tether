//! Generic OpenID Connect: discovery (`/.well-known/openid-configuration`),
//! the authorization code flow with PKCE, `state` and `nonce`, the token
//! exchange and the ID token check (signature against the provider's JWKS,
//! then issuer, audience, expiry and nonce).

use super::{jws, ExternalUser, Runtime};
use crate::idp::store::Provider;
use serde::Deserialize;
use std::time::Duration;

/// How long discovery documents and keys are kept before fetching again.
const CACHE_SECS: u64 = 3600;
/// Fetch the keys again at most this often when a token names an unknown key.
const REFETCH_SECS: u64 = 60;

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Clone)]
pub(super) struct Cached {
    /// The issuer this was fetched for (an admin may change it).
    issuer: String,
    disc: Discovery,
    jwks: jws::JwkSet,
    fetched: u64,
    jwks_fetched: u64,
}

fn http_err(what: &str, e: reqwest::Error) -> String {
    let e = e.without_url();
    format!("couldn't reach the provider's {what}: {e}")
}

/// Only http(s) URLs; plain http only for a loopback address (testing).
pub fn url_ok(u: &str) -> bool {
    match reqwest::Url::parse(u) {
        Ok(u) if u.scheme() == "https" => u.host().is_some(),
        Ok(u) if u.scheme() == "http" => matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    }
}

async fn get_json<T: serde::de::DeserializeOwned>(rt: &Runtime, url: &str, what: &str) -> Result<T, String> {
    if !url_ok(url) {
        return Err(format!("the provider's {what} address must use https"));
    }
    let r = rt.http.get(url).header("accept", "application/json").send().await.map_err(|e| http_err(what, e))?;
    if !r.status().is_success() {
        return Err(format!("the provider's {what} answered {}", r.status()));
    }
    r.json::<T>().await.map_err(|e| format!("the provider's {what} isn't valid JSON: {}", e.without_url()))
}

/// The discovery document and keys, from the cache when fresh.
pub async fn discover(rt: &Runtime, p: &Provider, force_keys: bool) -> Result<(Discovery, jws::JwkSet), String> {
    let now = crate::now();
    let issuer = p.issuer.trim().to_string();
    let cached = rt.oidc.lock().unwrap().get(&p.id).cloned().filter(|c| c.issuer == issuer && now.saturating_sub(c.fetched) < CACHE_SECS);
    if let Some(c) = &cached {
        if !force_keys || now.saturating_sub(c.jwks_fetched) < REFETCH_SECS {
            return Ok((c.disc.clone(), c.jwks.clone()));
        }
    }
    let disc = match cached.as_ref() {
        Some(c) => c.disc.clone(),
        None => {
            let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
            let d: Discovery = get_json(rt, &url, "discovery document").await?;
            // OpenID Connect Discovery 4.3: the issuer must be the one asked for.
            if d.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
                return Err(format!("the discovery document is for another issuer ({})", d.issuer));
            }
            for (what, u) in [("authorization endpoint", &d.authorization_endpoint), ("token endpoint", &d.token_endpoint), ("keys (jwks_uri)", &d.jwks_uri)] {
                if !url_ok(u) {
                    return Err(format!("the provider's {what} must use https"));
                }
            }
            d
        }
    };
    let jwks: jws::JwkSet = get_json(rt, &disc.jwks_uri, "keys (JWKS)").await?;
    let fetched = cached.as_ref().map(|c| c.fetched).unwrap_or(now);
    rt.oidc.lock().unwrap().insert(p.id, Cached { issuer, disc: disc.clone(), jwks: jwks.clone(), fetched, jwks_fetched: now });
    Ok((disc, jwks))
}

/// Forget a provider's cached discovery (its settings changed).
pub fn forget(rt: &Runtime, id: i64) {
    rt.oidc.lock().unwrap().remove(&id);
}

/// Scopes to ask for: the admin's, always with `openid`.
pub fn scopes(p: &Provider) -> String {
    let mut s: Vec<&str> = p.scopes.split([' ', ',']).filter(|s| !s.is_empty()).collect();
    if s.is_empty() {
        s = vec!["openid", "email", "profile"];
    }
    if !s.contains(&"openid") {
        s.insert(0, "openid");
    }
    s.join(" ")
}

pub async fn authorize_url(rt: &Runtime, p: &Provider, redirect_uri: &str, state: &str, nonce: &str, challenge: &str) -> Result<String, String> {
    let (d, _) = discover(rt, p, false).await?;
    let mut u = reqwest::Url::parse(&d.authorization_endpoint).map_err(|_| "the provider's authorization endpoint isn't a URL".to_string())?;
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &p.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scopes(p))
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(u.to_string())
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// Exchange the code, check the ID token and return who signed in.
pub async fn finish(rt: &Runtime, p: &Provider, code: &str, redirect_uri: &str, verifier: &str, nonce: &str) -> Result<ExternalUser, String> {
    let (d, _) = discover(rt, p, false).await?;
    let mut form = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect_uri), ("code_verifier", verifier)];
    let methods = d.token_endpoint_auth_methods_supported.clone().unwrap_or_default();
    let basic = !p.client_secret.is_empty() && (methods.is_empty() || methods.iter().any(|m| m == "client_secret_basic"));
    if !basic {
        form.push(("client_id", &p.client_id));
        if !p.client_secret.is_empty() {
            form.push(("client_secret", &p.client_secret));
        }
    }
    let mut req = rt.http.post(&d.token_endpoint).header("accept", "application/json").form(&form).timeout(Duration::from_secs(15));
    if basic {
        // RFC 6749 2.3.1: form-encode the ID and secret before Basic.
        req = req.basic_auth(form_encode(&p.client_id), Some(form_encode(&p.client_secret)));
    }
    let r = req.send().await.map_err(|e| http_err("token endpoint", e))?;
    let status = r.status();
    let t: TokenResponse = r.json().await.map_err(|e| format!("the provider's token endpoint answered {status} without JSON: {}", e.without_url()))?;
    if let Some(e) = t.error {
        return Err(format!("the provider refused the code: {e}{}", t.error_description.map(|d| format!(" ({d})")).unwrap_or_default()));
    }
    if !status.is_success() {
        return Err(format!("the provider's token endpoint answered {status}"));
    }
    let id_token = t.id_token.ok_or("the provider sent no ID token (is the openid scope allowed?)")?;
    let (_, keys) = discover(rt, p, false).await?;
    let claims = match jws::verify(&id_token, &keys) {
        Err(jws::Error::UnknownKey) => {
            // The provider may have rotated its keys since they were cached.
            let (_, keys) = discover(rt, p, true).await?;
            jws::verify(&id_token, &keys)
        }
        other => other,
    }
    .map_err(|e| e.to_string())?;
    let id = jws::validate(&claims, &jws::Expect { issuer: &d.issuer, client_id: &p.client_id, nonce, now: crate::now() }).map_err(|e| e.to_string())?;
    let mut user = ExternalUser {
        subject: id.sub.clone(),
        email: id.email.clone().unwrap_or_default(),
        email_verified: id.email_verified,
        name: id.name.clone().unwrap_or_default(),
        username: id.preferred_username.clone().unwrap_or_default(),
    };
    // Some providers put the email only in the userinfo answer.
    if user.email.is_empty() {
        if let (Some(ui), Some(at)) = (&d.userinfo_endpoint, &t.access_token) {
            if url_ok(ui) {
                if let Ok(r) = rt.http.get(ui).bearer_auth(at).header("accept", "application/json").send().await {
                    if let Ok(v) = r.json::<serde_json::Value>().await {
                        // The answer must be about the same person (Core 5.3.2).
                        if v.get("sub").and_then(|s| s.as_str()) == Some(id.sub.as_str()) {
                            if let Some(e) = v.get("email").and_then(|e| e.as_str()) {
                                user.email = e.chars().take(255).collect();
                                user.email_verified = jws::truthy(v.get("email_verified"));
                            }
                            if user.name.is_empty() {
                                user.name = v.get("name").and_then(|e| e.as_str()).unwrap_or("").chars().take(128).collect();
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(user)
}

/// `application/x-www-form-urlencoded` encoding of one value.
pub fn form_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => (b as char).to_string(),
            b' ' => "+".to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn urls_and_scopes() {
        assert!(url_ok("https://accounts.example.com/x"));
        assert!(url_ok("http://127.0.0.1:9000/x") && url_ok("http://localhost/x"));
        assert!(!url_ok("http://id.example.com/x"), "plain http only on loopback");
        assert!(!url_ok("file:///etc/passwd") && !url_ok("javascript:alert(1)") && !url_ok("nonsense"));
        let mut p = crate::idp::tests::provider();
        assert_eq!(scopes(&p), "openid email profile");
        p.scopes = "email profile groups".into();
        assert_eq!(scopes(&p), "openid email profile groups");
        assert_eq!(form_encode("a b:c/d~"), "a+b%3Ac%2Fd%7E");
    }
}
