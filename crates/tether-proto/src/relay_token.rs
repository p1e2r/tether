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

/// A token for the relay `relay` (`main` is the server's own relay, `r<id>`
/// a relay node). The relay checks that it is the one named, so a token for
/// one relay is refused by every other, even when they share a secret.
pub fn issue_for(secret: &str, relay: &str, session: &str, now: u64, ttl: u64) -> String {
    issue(secret, &format!("{relay}/{session}"), now, ttl)
}

/// The session (with its `:h` / `:c` role) when the token is valid and
/// meant for the relay `relay`.
pub fn verify_for(secret: &str, relay: &str, token: &str, now: u64) -> Option<String> {
    let s = verify(secret, token, now)?;
    let (r, session) = s.split_once('/')?;
    (r == relay && !session.is_empty()).then(|| session.to_string())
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

    #[test]
    fn bound_to_relay() {
        let t = super::issue_for("k", "r3", "abc:h", 100, 60);
        assert_eq!(super::verify_for("k", "r3", &t, 120).as_deref(), Some("abc:h"));
        // Another relay with the same secret refuses it.
        assert!(super::verify_for("k", "r4", &t, 120).is_none());
        assert!(super::verify_for("k", "main", &t, 120).is_none());
        // Expired, or signed with another relay's secret.
        assert!(super::verify_for("k", "r3", &t, 161).is_none());
        assert!(super::verify_for("k2", "r3", &t, 120).is_none());
        // A plain (unbound) token isn't accepted as a bound one.
        assert!(super::verify_for("k", "r3", &super::issue("k", "abc:h", 100, 60), 120).is_none());
        // The relay id can't be smuggled through the session part.
        let forged = super::issue("k", "r3/x/y", 100, 60);
        assert_eq!(super::verify_for("k", "r3", &forged, 120).as_deref(), Some("x/y"));
    }
}
