//! Static device keys, fingerprints and password proofs.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// A device's long-term X25519 key pair (Noise static key).
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub public: Vec<u8>,
    pub private: Vec<u8>,
}

impl KeyPair {
    pub fn generate() -> Self {
        let builder = snow::Builder::new(NOISE_PATTERN.parse().expect("pattern"));
        let kp = builder.generate_keypair().expect("keypair");
        KeyPair { public: kp.public, private: kp.private }
    }
    pub fn public_b64(&self) -> String {
        B64.encode(&self.public)
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair({})", fingerprint(&self.public))
    }
}

/// Short human-checkable fingerprint of a public key, e.g. `3f9a-12bc-77de-0a41`.
pub fn fingerprint(public: &[u8]) -> String {
    let h = Sha256::digest(public);
    let hx = hex::encode(&h[..8]);
    format!("{}-{}-{}-{}", &hx[0..4], &hx[4..8], &hx[8..12], &hx[12..16])
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut rng = rand::thread_rng();
    std::array::from_fn(|_| rng.gen())
}

/// Random secret as URL-safe base64 (tokens, device secrets).
pub fn random_token() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

/// One-time passwords: 6 chars from an unambiguous alphabet.
pub fn random_password(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| ALPHABET[(rng.next_u32() as usize) % ALPHABET.len()] as char)
        .collect()
}

/// A one-time password of digits only.
pub fn random_digits(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len).map(|_| char::from(b'0' + (rng.next_u32() % 10) as u8)).collect()
}

/// Password verifier stored by the host: SHA-256(salt || password).
/// Never leaves the host. Brute force is throttled by the host itself.
pub fn password_verifier(salt: &[u8], password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(password.as_bytes());
    h.finalize().into()
}

/// Proof that the controller knows the password, bound to this exact Noise
/// session (handshake hash), so it cannot be replayed on another session.
pub fn password_proof(verifier: &[u8; 32], handshake_hash: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(verifier).expect("hmac");
    mac.update(b"tether-auth-v1");
    mac.update(handshake_hash);
    mac.finalize().into_bytes().into()
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proof_roundtrip() {
        let salt = random_bytes::<16>();
        let pw = random_password(8);
        let v = password_verifier(&salt, &pw);
        let p1 = password_proof(&v, b"hh");
        let p2 = password_proof(&password_verifier(&salt, &pw), b"hh");
        assert!(ct_eq(&p1, &p2));
        assert!(!ct_eq(&p1, &password_proof(&v, b"other")));
        assert_eq!(fingerprint(&KeyPair::generate().public).len(), 19);
    }
}
