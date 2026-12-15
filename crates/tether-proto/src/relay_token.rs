//! Relay admission tokens. The main server and every relay server share a
//! secret; a token is `expiry.session.hmac` so standalone relays (distributed
//! relay servers) can admit peers without a database.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;

fn mac(secret: &str, session: &str, expiry: u64) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("hmac");
    m.update(session.as_bytes());
    m.update(b".");
    m.update(expiry.to_string().as_bytes());
    B64.encode(m.finalize().into_bytes())
}

pub fn issue(secret: &str, session: &str, now: u64, ttl: u64) -> String {
    let exp = now + ttl;
    format!("{exp}.{session}.{}", mac(secret, session, exp))
}

/// Returns the session id when valid.
pub fn verify(secret: &str, token: &str, now: u64) -> Option<String> {
    let mut parts = token.splitn(3, '.');
    let exp: u64 = parts.next()?.parse().ok()?;
    let session = parts.next()?;
    let sig = parts.next()?;
    if exp < now {
        return None;
    }
    let want = mac(secret, session, exp);
    crate::crypto::ct_eq(want.as_bytes(), sig.as_bytes()).then(|| session.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn token() {
        let t = super::issue("s3cret", "abc", 100, 60);
        assert_eq!(super::verify("s3cret", &t, 120).as_deref(), Some("abc"));
        assert!(super::verify("s3cret", &t, 200).is_none());
        assert!(super::verify("other", &t, 120).is_none());
    }
}
