//! Time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 s), as
//! authenticator apps make them: the server's console logins and the app's
//! two-step check for incoming sessions.

use crate::crypto::ct_eq;
use hmac::{Hmac, Mac};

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
    base32_encode(&crate::crypto::random_bytes::<20>())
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


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_round_trip() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw 6ytb-oi").unwrap(), b"foobar");
        assert_eq!(base32_decode(&new_totp_secret()).unwrap().len(), 20);
    }

    #[test]
    fn rfc6238() {
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59 / 30), 287082);
        assert_eq!(totp_code(secret, 2000000000 / 30), 279037);
        let s = base32_encode(secret);
        assert_eq!(totp_verify(&s, "287 082", 59, 0), Some(1));
        assert!(totp_verify(&s, "287082", 59, 1).is_none(), "used once");
    }
}
