//! Accounts: password hashing, two-step verification (TOTP), recovery codes,
//! API and device-login tokens, CSRF checks and the login rate limit.
//!
//! Nothing here touches the database; `login.rs` puts the pieces together.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
use tether_proto::crypto::ct_eq;

// --- passwords -----------------------------------------------------------------

/// Shortest password the console and API accept.
pub const MIN_PASSWORD: usize = 8;

/// Argon2id (the crate's defaults: 19 MiB, 2 passes, 1 lane) in PHC format.
pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).expect("argon2 hash").to_string()
}

pub fn verify_password(phc: &str, password: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(h) => Argon2::default().verify_password(password.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Spend the same time as a real check when the user doesn't exist, so the
/// answer's timing doesn't tell whether a username is taken.
pub fn burn_password_check(password: &str) {
    use std::sync::OnceLock;
    static DUMMY: OnceLock<String> = OnceLock::new();
    let h = DUMMY.get_or_init(|| hash_password("tether-dummy-password"));
    let _ = verify_password(h, password);
}

/// A random password for the first admin: 20 characters, no look-alikes.
pub fn random_password() -> String {
    tether_proto::crypto::random_password(20)
}

pub fn password_problem(pw: &str) -> Option<&'static str> {
    if pw.chars().count() < MIN_PASSWORD {
        Some("Use at least 8 characters")
    } else if pw.len() > 256 {
        Some("That password is too long")
    } else {
        None
    }
}

/// Usernames: 1-32 of letters, digits, `.`, `_`, `-`, starting with a letter or digit.
pub fn valid_username(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

// --- TOTP (RFC 6238) -------------------------------------------------------------

pub const TOTP_STEP: u64 = 30;

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding (what authenticator apps expect).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for ch in s.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let v = B32.iter().position(|&b| b as char == ch.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// A new TOTP secret (160 bits), base32.
pub fn new_totp_secret() -> String {
    base32_encode(&tether_proto::crypto::random_bytes::<20>())
}

/// The 6-digit code for one time step.
pub fn totp_code(secret: &[u8], step: u64) -> u32 {
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).expect("hmac");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 1_000_000
}

/// Check a code against the current step and one step either side (clock
/// drift). Returns the matching step, which must be newer than `last_step`
/// (the step of the last code accepted), so a code works only once.
pub fn totp_verify(secret_b32: &str, code: &str, now: u64, last_step: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let secret = base32_decode(secret_b32)?;
    let now_step = now / TOTP_STEP;
    let mut found = None;
    // Check every candidate (no early exit) so timing doesn't leak which one matched.
    for step in [now_step.saturating_sub(1), now_step, now_step + 1] {
        let ok = ct_eq(&totp_code(&secret, step).to_be_bytes(), &want.to_be_bytes());
        if ok && step > last_step && found.is_none() {
            found = Some(step);
        }
    }
    found
}

/// `otpauth://` link for the QR code.
pub fn otpauth_uri(issuer: &str, user: &str, secret_b32: &str) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
            .collect::<String>()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits=6&period={TOTP_STEP}",
        enc(issuer),
        enc(user),
        enc(issuer)
    )
}

/// The QR code of `data` as an SVG document.
pub fn qr_svg(data: &str) -> String {
    use qrcode::{render::svg, EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M).expect("qr");
    let svg = code.render::<svg::Color>().min_dimensions(200, 200).quiet_zone(true).dark_color(svg::Color("#000000")).light_color(svg::Color("#ffffff")).build();
    // Drop the XML declaration so it can sit inside an HTML page.
    match svg.find("<svg") {
        Some(i) => svg[i..].to_string(),
        None => svg,
    }
}

/// Ten one-time recovery codes like `k7f3m-9q2xa`.
pub fn new_recovery_codes() -> Vec<String> {
    (0..10)
        .map(|_| {
            let s = tether_proto::crypto::random_password(10);
            format!("{}-{}", &s[..5], &s[5..])
        })
        .collect()
}

/// Recovery codes are compared without the dash and case-insensitively.
pub fn normalize_recovery(code: &str) -> String {
    code.trim().chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

// --- tokens ----------------------------------------------------------------------

/// Prefix of API tokens.
pub const API_PREFIX: &str = "tth_";
/// Prefix of device-login tokens (the app's account login).
pub const DEVICE_PREFIX: &str = "tthd_";

/// SHA-256 of a token, hex. Tokens are long random strings, so a plain hash
/// is enough (no salt or slow hash needed); only the hash is stored.
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A new token with `prefix`: returns (token, hash).
pub fn new_token(prefix: &str) -> (String, String) {
    let t = format!("{prefix}{}", tether_proto::crypto::random_token());
    let h = hash_token(&t);
    (t, h)
}

/// Random value for session cookies and CSRF tokens.
pub fn random_secret() -> String {
    tether_proto::crypto::random_token()
}

/// The CSRF token sent with a form matches the session's.
pub fn csrf_ok(expected: &str, given: Option<&str>) -> bool {
    match given {
        Some(g) => !expected.is_empty() && ct_eq(expected.as_bytes(), g.as_bytes()),
        None => false,
    }
}

// --- login rate limit --------------------------------------------------------------

/// Failed logins per user before that user is locked for a while.
pub const USER_MAX_FAILS: usize = 5;
/// Failed logins per IP address (any users) before that address is locked.
pub const IP_MAX_FAILS: usize = 20;
/// The window failures are counted in, and how long a lock lasts.
pub const LOCK_SECS: u64 = 15 * 60;

/// Counts failed logins by key (`user:name`, `ip:address`) in a sliding window.
#[derive(Default)]
pub struct Limiter {
    fails: Mutex<HashMap<String, Vec<u64>>>,
}

impl Limiter {
    fn recent(v: &mut Vec<u64>, now: u64) {
        v.retain(|t| now.saturating_sub(*t) < LOCK_SECS);
    }

    /// The key has reached `max` failures in the window.
    pub fn locked(&self, key: &str, max: usize, now: u64) -> bool {
        let mut m = self.fails.lock().unwrap();
        match m.get_mut(key) {
            Some(v) => {
                Self::recent(v, now);
                v.len() >= max
            }
            None => false,
        }
    }

    /// Record a failure; returns true when this one locks the key.
    pub fn fail(&self, key: &str, max: usize, now: u64) -> bool {
        let mut m = self.fails.lock().unwrap();
        if m.len() > 10_000 {
            // Don't let random usernames grow the map forever.
            m.retain(|_, v| {
                Self::recent(v, now);
                !v.is_empty()
            });
        }
        let v = m.entry(key.to_string()).or_default();
        Self::recent(v, now);
        v.push(now);
        v.len() == max
    }

    pub fn clear(&self, key: &str) {
        self.fails.lock().unwrap().remove(key);
    }
}

/// A generic small rate limit: at most `max` events per `window` seconds per key.
#[derive(Default)]
pub struct Throttle {
    hits: Mutex<HashMap<String, Vec<u64>>>,
}

impl Throttle {
    /// Count an event; false when the key is over its limit (the event isn't counted).
    pub fn allow(&self, key: &str, max: usize, window: u64, now: u64) -> bool {
        let mut m = self.hits.lock().unwrap();
        if m.len() > 10_000 {
            m.retain(|_, v| v.iter().any(|t| now.saturating_sub(*t) < window));
        }
        let v = m.entry(key.to_string()).or_default();
        v.retain(|t| now.saturating_sub(*t) < window);
        if v.len() >= max {
            return false;
        }
        v.push(now);
        true
    }
}

/// Check a new device ID asked for by a device or an admin.
/// Same rules as `tether_proto::id::normalize`; returns the normalized ID.
pub fn validate_new_id(input: &str) -> Result<String, &'static str> {
    let id = tether_proto::id::normalize(input).ok_or("An ID is 6 to 16 letters, digits, - or _, starting with a letter or digit")?;
    if id.len() == 9 && id.chars().all(|c| c.is_ascii_digit()) && id.starts_with('0') {
        // Random IDs never start with 0; keep it that way so they can't clash oddly.
        return Err("A 9-digit ID can't start with 0");
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("correct horse");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&h, "correct horse"));
        assert!(!verify_password(&h, "correct horsE"));
        assert!(!verify_password("not a hash", "x"));
        // Same password, different salt.
        assert_ne!(h, hash_password("correct horse"));
        assert!(password_problem("short").is_some());
        assert!(password_problem("long enough").is_none());
        assert!(valid_username("admin") && valid_username("j.doe-2"));
        assert!(!valid_username("") && !valid_username("-x") && !valid_username("a b"));
    }

    #[test]
    fn base32_roundtrip() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("MZXW6YTBOI").unwrap(), b"foobar");
        let s = new_totp_secret();
        assert_eq!(s.len(), 32);
        assert_eq!(base32_decode(&s).unwrap().len(), 20);
    }

    #[test]
    fn totp_rfc6238_vectors() {
        // RFC 6238 appendix B, SHA1, secret "12345678901234567890" (8 digits there; last 6 here).
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59 / 30), 287082);
        assert_eq!(totp_code(secret, 1111111109 / 30), 81804);
        assert_eq!(totp_code(secret, 1234567890 / 30), 5924);
        assert_eq!(totp_code(secret, 2000000000 / 30), 279037);
    }

    #[test]
    fn totp_verify_and_replay() {
        let secret = new_totp_secret();
        let raw = base32_decode(&secret).unwrap();
        let now = 1_700_000_000u64;
        let code = format!("{:06}", totp_code(&raw, now / 30));
        let step = totp_verify(&secret, &code, now, 0).expect("valid code");
        assert_eq!(step, now / 30);
        // The same code again (last step recorded) is refused.
        assert!(totp_verify(&secret, &code, now, step).is_none());
        // The next code still works.
        let next = format!("{:06}", totp_code(&raw, now / 30 + 1));
        assert_eq!(totp_verify(&secret, &next, now + 30, step), Some(now / 30 + 1));
        // One step of clock drift is allowed, two isn't.
        let old = format!("{:06}", totp_code(&raw, now / 30 - 1));
        assert!(totp_verify(&secret, &old, now, 0).is_some());
        let older = format!("{:06}", totp_code(&raw, now / 30 - 2));
        assert!(totp_verify(&secret, &older, now, 0).is_none());
        assert!(totp_verify(&secret, "12345", now, 0).is_none());
        assert!(totp_verify(&secret, "abcdef", now, 0).is_none());
        assert!(otpauth_uri("Tether", "a b", &secret).starts_with("otpauth://totp/Tether:a%20b?secret="));
        assert!(qr_svg("otpauth://totp/x").contains("<svg"));
    }

    #[test]
    fn tokens_and_recovery() {
        let (t, h) = new_token(API_PREFIX);
        assert!(t.starts_with("tth_") && t.len() > 40);
        assert_eq!(hash_token(&t), h);
        assert_eq!(h.len(), 64);
        assert_ne!(hash_token("tth_a"), hash_token("tth_b"));
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(normalize_recovery(&codes[0].to_uppercase()), codes[0].replace('-', ""));
    }

    #[test]
    fn csrf() {
        assert!(csrf_ok("abc", Some("abc")));
        assert!(!csrf_ok("abc", Some("abd")));
        assert!(!csrf_ok("abc", None));
        assert!(!csrf_ok("", Some("")));
    }

    #[test]
    fn new_ids() {
        assert_eq!(validate_new_id("Office-PC").as_deref(), Ok("office-pc"));
        assert_eq!(validate_new_id("123 456 789").as_deref(), Ok("123456789"));
        assert!(validate_new_id("012345678").is_err());
        assert!(validate_new_id("abc").is_err());
        assert!(validate_new_id("a".repeat(17).as_str()).is_err());
        assert!(validate_new_id("-office").is_err());
        assert!(validate_new_id("off ice!").is_err());
    }

    #[test]
    fn login_limit() {
        let l = Limiter::default();
        let now = 1000;
        for i in 0..USER_MAX_FAILS {
            assert!(!l.locked("user:bob", USER_MAX_FAILS, now));
            let locks = l.fail("user:bob", USER_MAX_FAILS, now + i as u64);
            assert_eq!(locks, i + 1 == USER_MAX_FAILS);
        }
        assert!(l.locked("user:bob", USER_MAX_FAILS, now + 10));
        assert!(!l.locked("user:alice", USER_MAX_FAILS, now + 10));
        // The lock ends when the failures leave the window.
        assert!(!l.locked("user:bob", USER_MAX_FAILS, now + LOCK_SECS + 10));
        l.fail("user:carl", USER_MAX_FAILS, now);
        l.clear("user:carl");
        assert!(!l.locked("user:carl", 1, now));

        let t = Throttle::default();
        assert!(t.allow("k", 2, 60, 0) && t.allow("k", 2, 60, 1));
        assert!(!t.allow("k", 2, 60, 2));
        assert!(t.allow("k", 2, 60, 61));
    }
}
