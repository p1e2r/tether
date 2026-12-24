//! ID tokens (JWT / JWS compact form): check the signature against the
//! provider's published keys (JWKS) and the claims against what this sign-in
//! expects. Signatures are checked with `ring`.
//!
//! Accepted algorithms: RS256/384/512, PS256/384/512, ES256, ES384 and EdDSA
//! (Ed25519). `none` and the HMAC ones (HS*) are refused.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;
use std::fmt;

/// Clock difference allowed between this server and the provider.
pub const LEEWAY: u64 = 120;

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct JwkSet {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Malformed(&'static str),
    Algorithm(String),
    /// No published key has the token's key ID (the keys may have rotated).
    UnknownKey,
    BadSignature,
    Issuer,
    Audience,
    Expired,
    NotYetValid,
    Nonce,
    Subject,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(w) => write!(f, "the ID token is malformed ({w})"),
            Error::Algorithm(a) => write!(f, "the ID token uses an algorithm that isn't accepted ({a})"),
            Error::UnknownKey => write!(f, "the ID token was signed with a key the provider doesn't publish"),
            Error::BadSignature => write!(f, "the ID token's signature is wrong"),
            Error::Issuer => write!(f, "the ID token comes from another issuer"),
            Error::Audience => write!(f, "the ID token is for another client"),
            Error::Expired => write!(f, "the ID token has expired"),
            Error::NotYetValid => write!(f, "the ID token isn't valid yet"),
            Error::Nonce => write!(f, "the ID token's nonce doesn't match this sign-in"),
            Error::Subject => write!(f, "the ID token has no subject"),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

fn b64(s: &str) -> Result<Vec<u8>, Error> {
    B64.decode(s.trim_end_matches('=')).map_err(|_| Error::Malformed("base64"))
}

/// The key type and verification algorithm for a JWS `alg`.
fn algorithm(alg: &str) -> Result<(&'static str, Algo), Error> {
    Ok(match alg {
        "RS256" => ("RSA", Algo::Rsa(&signature::RSA_PKCS1_2048_8192_SHA256)),
        "RS384" => ("RSA", Algo::Rsa(&signature::RSA_PKCS1_2048_8192_SHA384)),
        "RS512" => ("RSA", Algo::Rsa(&signature::RSA_PKCS1_2048_8192_SHA512)),
        "PS256" => ("RSA", Algo::Rsa(&signature::RSA_PSS_2048_8192_SHA256)),
        "PS384" => ("RSA", Algo::Rsa(&signature::RSA_PSS_2048_8192_SHA384)),
        "PS512" => ("RSA", Algo::Rsa(&signature::RSA_PSS_2048_8192_SHA512)),
        "ES256" => ("EC", Algo::Ec(&signature::ECDSA_P256_SHA256_FIXED, "P-256", 32)),
        "ES384" => ("EC", Algo::Ec(&signature::ECDSA_P384_SHA384_FIXED, "P-384", 48)),
        "EdDSA" => ("OKP", Algo::Ed),
        other => return Err(Error::Algorithm(other.chars().take(16).collect())),
    })
}

enum Algo {
    Rsa(&'static signature::RsaParameters),
    Ec(&'static signature::EcdsaVerificationAlgorithm, &'static str, usize),
    Ed,
}

fn verify_with(k: &Jwk, algo: &Algo, msg: &[u8], sig: &[u8]) -> bool {
    let r = match algo {
        Algo::Rsa(p) => {
            let (Some(n), Some(e)) = (k.n.as_deref(), k.e.as_deref()) else { return false };
            let (Ok(n), Ok(e)) = (b64(n), b64(e)) else { return false };
            RsaPublicKeyComponents { n: &n, e: &e }.verify(p, msg, sig)
        }
        Algo::Ec(a, crv, len) => {
            if k.crv.as_deref() != Some(crv) {
                return false;
            }
            let (Some(x), Some(y)) = (k.x.as_deref(), k.y.as_deref()) else { return false };
            let (Ok(x), Ok(y)) = (b64(x), b64(y)) else { return false };
            if x.len() != *len || y.len() != *len {
                return false;
            }
            let mut point = vec![4u8];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(*a, point).verify(msg, sig)
        }
        Algo::Ed => {
            if k.crv.as_deref() != Some("Ed25519") {
                return false;
            }
            let Some(Ok(x)) = k.x.as_deref().map(b64) else { return false };
            UnparsedPublicKey::new(&signature::ED25519, x).verify(msg, sig)
        }
    };
    r.is_ok()
}

/// Check a compact JWS against `keys` and return its claims.
pub fn verify(token: &str, keys: &JwkSet) -> Result<Value, Error> {
    let token = token.trim();
    if token.len() > 64 * 1024 {
        return Err(Error::Malformed("too long"));
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(Error::Malformed("not three parts"));
    };
    let header: Header = serde_json::from_slice(&b64(h)?).map_err(|_| Error::Malformed("header"))?;
    let (kty, algo) = algorithm(&header.alg)?;
    let sig = b64(s)?;
    let msg = &token.as_bytes()[..h.len() + 1 + p.len()];
    let usable = |k: &&Jwk| {
        k.kty == kty && k.alg.as_deref().is_none_or(|a| a == header.alg) && k.use_.as_deref().is_none_or(|u| u == "sig")
    };
    let candidates: Vec<&Jwk> = match &header.kid {
        Some(kid) => keys.keys.iter().filter(|k| k.kid.as_deref() == Some(kid.as_str())).filter(usable).collect(),
        None => keys.keys.iter().filter(usable).collect(),
    };
    if candidates.is_empty() {
        return Err(Error::UnknownKey);
    }
    if !candidates.iter().any(|k| verify_with(k, &algo, msg, &sig)) {
        return Err(Error::BadSignature);
    }
    let claims: Value = serde_json::from_slice(&b64(p)?).map_err(|_| Error::Malformed("claims"))?;
    if !claims.is_object() {
        return Err(Error::Malformed("claims"));
    }
    Ok(claims)
}

/// What a sign-in expects of its ID token.
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: u64,
}

/// The claims Tether uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IdClaims {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
}

fn num(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
}

/// `email_verified` may be a boolean or (some providers) the string "true".
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn text(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(|s| s.chars().take(255).collect())
}

/// OpenID Connect Core 3.1.3.7: issuer, audience (and `azp` with several
/// audiences), expiry, not-before, issued-at, nonce and subject.
pub fn validate(claims: &Value, e: &Expect) -> Result<IdClaims, Error> {
    if claims.get("iss").and_then(Value::as_str) != Some(e.issuer) {
        return Err(Error::Issuer);
    }
    let auds: Vec<&str> = match claims.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if !auds.contains(&e.client_id) {
        return Err(Error::Audience);
    }
    if auds.len() > 1 && claims.get("azp").and_then(Value::as_str) != Some(e.client_id) {
        return Err(Error::Audience);
    }
    let exp = claims.get("exp").and_then(num).ok_or(Error::Malformed("no exp"))?;
    if exp.saturating_add(LEEWAY) <= e.now {
        return Err(Error::Expired);
    }
    if let Some(nbf) = claims.get("nbf").and_then(num) {
        if nbf > e.now.saturating_add(LEEWAY) {
            return Err(Error::NotYetValid);
        }
    }
    if let Some(iat) = claims.get("iat").and_then(num) {
        if iat > e.now.saturating_add(LEEWAY) {
            return Err(Error::NotYetValid);
        }
    }
    let nonce = claims.get("nonce").and_then(Value::as_str).unwrap_or("");
    if e.nonce.is_empty() || !tether_proto::crypto::ct_eq(nonce.as_bytes(), e.nonce.as_bytes()) {
        return Err(Error::Nonce);
    }
    let sub = claims.get("sub").and_then(Value::as_str).unwrap_or("");
    if sub.is_empty() || sub.len() > 255 {
        return Err(Error::Subject);
    }
    Ok(IdClaims {
        sub: sub.to_string(),
        email: text(claims, "email"),
        email_verified: truthy(claims.get("email_verified")),
        name: text(claims, "name"),
        preferred_username: text(claims, "preferred_username"),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair},
    };
    use serde_json::json;

    pub fn rsa_key() -> RsaKeyPair {
        let b64: String = include_str!("../../testdata/test-rsa-key.b64").lines().filter(|l| !l.starts_with('#')).collect();
        let der = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        RsaKeyPair::from_der(&der).unwrap()
    }

    pub fn rsa_jwk(k: &RsaKeyPair, kid: &str) -> Value {
        let p: ring::rsa::PublicKeyComponents<Vec<u8>> = k.public().into();
        json!({
            "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": B64.encode(&p.n),
            "e": B64.encode(&p.e),
        })
    }

    pub fn sign_rs256(k: &RsaKeyPair, kid: &str, claims: &Value) -> String {
        let h = B64.encode(json!({"alg": "RS256", "kid": kid, "typ": "JWT"}).to_string());
        let p = B64.encode(claims.to_string());
        let input = format!("{h}.{p}");
        let mut sig = vec![0; k.public().modulus_len()];
        k.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
        format!("{input}.{}", B64.encode(sig))
    }

    fn keys(v: Vec<Value>) -> JwkSet {
        serde_json::from_value(json!({ "keys": v })).unwrap()
    }

    fn claims(now: u64) -> Value {
        json!({
            "iss": "https://id.example.com", "aud": "tether", "sub": "user-1", "nonce": "n0nce",
            "exp": now + 300, "iat": now, "email": "alice@example.com", "email_verified": true, "name": "Alice",
        })
    }

    fn expect(now: u64) -> Expect<'static> {
        Expect { issuer: "https://id.example.com", client_id: "tether", nonce: "n0nce", now }
    }

    #[test]
    fn huge_times_dont_overflow() {
        let now = 1_800_000_000;
        let mut c = claims(now);
        c["exp"] = json!(u64::MAX);
        c["nbf"] = json!(u64::MAX);
        assert!(matches!(validate(&c, &expect(now)), Err(Error::NotYetValid)));
        c["nbf"] = json!(0);
        c["iat"] = json!(now);
        assert!(validate(&c, &expect(now)).is_ok());
        assert!(matches!(validate(&claims(now), &expect(u64::MAX)), Err(Error::Expired)));
    }

    #[test]
    fn rs256_good_token() {
        let k = rsa_key();
        let now = 1_800_000_000;
        let t = sign_rs256(&k, "k1", &claims(now));
        let c = verify(&t, &keys(vec![rsa_jwk(&k, "k1")])).unwrap();
        let id = validate(&c, &expect(now)).unwrap();
        assert_eq!(id.sub, "user-1");
        assert_eq!(id.email.as_deref(), Some("alice@example.com"));
        assert!(id.email_verified);
        // A key without kid, alg or use is also tried.
        let mut bare = rsa_jwk(&k, "k1");
        for f in ["kid", "alg", "use"] {
            bare.as_object_mut().unwrap().remove(f);
        }
        let t2 = {
            let h = B64.encode(json!({"alg": "RS256"}).to_string());
            let p = B64.encode(claims(now).to_string());
            let input = format!("{h}.{p}");
            let mut sig = vec![0; k.public().modulus_len()];
            k.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
            format!("{input}.{}", B64.encode(sig))
        };
        assert!(verify(&t2, &keys(vec![bare])).is_ok());
    }

    #[test]
    fn es256_and_eddsa() {
        let rng = SystemRandom::new();
        let now = 1_800_000_000;
        let pk8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let k = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap();
        let pubk = k.public_key().as_ref();
        let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "e1", "x": B64.encode(&pubk[1..33]), "y": B64.encode(&pubk[33..65])});
        let h = B64.encode(json!({"alg": "ES256", "kid": "e1"}).to_string());
        let p = B64.encode(claims(now).to_string());
        let input = format!("{h}.{p}");
        let sig = k.sign(&rng, input.as_bytes()).unwrap();
        let t = format!("{input}.{}", B64.encode(sig.as_ref()));
        assert!(validate(&verify(&t, &keys(vec![jwk.clone()])).unwrap(), &expect(now)).is_ok());
        // The wrong curve is refused.
        let mut wrong = jwk.clone();
        wrong["crv"] = json!("P-384");
        assert_eq!(verify(&t, &keys(vec![wrong])), Err(Error::BadSignature));

        let pk8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let k = Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap();
        let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "d1", "x": B64.encode(k.public_key().as_ref())});
        let h = B64.encode(json!({"alg": "EdDSA", "kid": "d1"}).to_string());
        let input = format!("{h}.{p}");
        let t = format!("{input}.{}", B64.encode(k.sign(input.as_bytes()).as_ref()));
        assert!(verify(&t, &keys(vec![jwk])).is_ok());
    }

    #[test]
    fn rejections() {
        let k = rsa_key();
        let now = 1_800_000_000;
        let ks = keys(vec![rsa_jwk(&k, "k1")]);
        let t = sign_rs256(&k, "k1", &claims(now));

        // Bad signature: change one claim after signing.
        let mut parts: Vec<String> = t.split('.').map(str::to_string).collect();
        let mut c = claims(now);
        c["sub"] = json!("admin");
        parts[1] = B64.encode(c.to_string());
        assert_eq!(verify(&parts.join("."), &ks), Err(Error::BadSignature));
        // Signature cut off.
        assert_eq!(verify(&format!("{}.{}.", parts[0], parts[1]), &ks), Err(Error::BadSignature));
        // Signed with another key that has the same kid.
        let other = {
            let rng = SystemRandom::new();
            let pk8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap()
        };
        let h = B64.encode(json!({"alg": "ES256", "kid": "k1"}).to_string());
        let input = format!("{h}.{}", B64.encode(claims(now).to_string()));
        let sig = other.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        assert_eq!(verify(&format!("{input}.{}", B64.encode(sig.as_ref())), &ks), Err(Error::UnknownKey), "no EC key with that kid");
        // Unknown kid (rotated keys).
        assert_eq!(verify(&sign_rs256(&k, "k2", &claims(now)), &ks), Err(Error::UnknownKey));
        // alg none and HS256 are refused.
        for alg in ["none", "HS256"] {
            let h = B64.encode(json!({"alg": alg, "kid": "k1"}).to_string());
            let t = format!("{h}.{}.", B64.encode(claims(now).to_string()));
            assert!(matches!(verify(&t, &ks), Err(Error::Algorithm(_))), "{alg}");
        }
        assert!(matches!(verify("a.b", &ks), Err(Error::Malformed(_))));
        assert!(matches!(verify("!!.??.**", &ks), Err(Error::Malformed(_))));

        // Claims.
        let check = |f: &dyn Fn(&mut Value), e: Expect| {
            let mut c = claims(now);
            f(&mut c);
            validate(&verify(&sign_rs256(&k, "k1", &c), &ks).unwrap(), &e)
        };
        assert!(check(&|_| {}, expect(now)).is_ok());
        assert_eq!(check(&|c| c["iss"] = json!("https://evil.example.com"), expect(now)), Err(Error::Issuer));
        assert_eq!(check(&|c| c["aud"] = json!("someone-else"), expect(now)), Err(Error::Audience));
        assert_eq!(check(&|c| c["aud"] = json!(["tether", "other"]), expect(now)), Err(Error::Audience), "several audiences need azp");
        assert!(check(&|c| { c["aud"] = json!(["tether", "other"]); c["azp"] = json!("tether"); }, expect(now)).is_ok());
        assert_eq!(check(&|c| c["exp"] = json!(now - LEEWAY - 1), expect(now)), Err(Error::Expired));
        assert!(check(&|c| c["exp"] = json!(now - 10), expect(now)).is_ok(), "small clock skew is fine");
        assert_eq!(check(&|c| c["nbf"] = json!(now + 3600), expect(now)), Err(Error::NotYetValid));
        assert_eq!(check(&|c| c["iat"] = json!(now + 3600), expect(now)), Err(Error::NotYetValid));
        assert_eq!(check(&|c| c["nonce"] = json!("other"), expect(now)), Err(Error::Nonce));
        assert_eq!(check(&|c| { c.as_object_mut().unwrap().remove("nonce"); }, expect(now)), Err(Error::Nonce));
        assert_eq!(check(&|c| c["sub"] = json!(""), expect(now)), Err(Error::Subject));
        assert!(matches!(check(&|c| { c.as_object_mut().unwrap().remove("exp"); }, expect(now)), Err(Error::Malformed(_))));
        let e = Expect { nonce: "", ..expect(now) };
        assert_eq!(check(&|_| {}, e), Err(Error::Nonce), "an empty expected nonce never matches");
        // email_verified as a string; unverified by default.
        let id = check(&|c| c["email_verified"] = json!("true"), expect(now)).unwrap();
        assert!(id.email_verified);
        let id = check(&|c| { c.as_object_mut().unwrap().remove("email_verified"); }, expect(now)).unwrap();
        assert!(!id.email_verified);
    }
}
