//! Client provisioning config, produced by the server's custom client
//! generator. A client picks it up from (in order):
//! 1. a build-time constant (`TETHER_BUILTIN_CONFIG` env var at compile time),
//! 2. `tether.cfg` next to the executable (in a macOS app,
//!    `Contents/Resources/tether.cfg`), signed by the server ([`SignedProvision`]),
//! 3. the executable's file name: `tether--<base64url config>.exe`-style
//!    names or `tether-host=example.com.exe`.
//!
//! Only a signed file (or a build-time config) brings settings; an unsigned
//! config or a file name can only point the app at a server.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProvisionConfig {
    /// e.g. `wss://remote.example.com`.
    pub server: Option<String>,
    /// Branding.
    pub app_name: Option<String>,
    /// Hex accent color like `#ff5a1f`.
    pub accent: Option<String>,
    /// Device joins this device group on first register.
    pub device_group: Option<String>,
    /// Enrollment token: binds the device to the issuing account/group.
    pub enroll_token: Option<String>,
    /// Pre-set permanent password (unattended access).
    pub permanent_password: Option<String>,
    /// Incoming only: others connect to it, it can't connect out (no
    /// connect box or peer list).
    pub host_only: bool,
    /// Outgoing only: it connects out, nobody can connect to it.
    pub outgoing_only: bool,
    /// Settings can be seen but not changed.
    pub lock_settings: bool,
    /// No Settings page at all.
    pub hide_settings: bool,
    /// The strategy the server gives devices of this client (its name, shown
    /// in the app; the server applies it).
    pub strategy: Option<String>,
    /// A PNG shown on Home in place of the app's name, as base64.
    pub logo_png: Option<String>,
    /// The name of the custom client on the server.
    pub client: Option<String>,
    /// Unix seconds when the server made it.
    pub issued: u64,
    /// RustDesk's "override settings" ([`crate::options`]): set at every
    /// start; the user can't change them.
    #[serde(skip_serializing_if = "crate::options::Options::is_empty")]
    pub overrides: crate::options::Options,
    /// RustDesk's "default settings": set when the app first takes this
    /// configuration; the user can change them.
    #[serde(skip_serializing_if = "crate::options::Options::is_empty")]
    pub defaults: crate::options::Options,
}

/// What signatures cover: a fixed prefix, then the config's JSON.
const SIGN_CONTEXT: &[u8] = b"tether-provision-v1\n";

/// The provisioning file a server signs: the config's JSON (base64url), the
/// server's Ed25519 public key and the signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedProvision {
    pub v: u32,
    pub config: String,
    pub key: String,
    pub sig: String,
}

impl SignedProvision {
    /// Sign `cfg` with the server's key; the file's text.
    pub fn sign(cfg: &ProvisionConfig, key: &ed25519_dalek::SigningKey) -> String {
        use ed25519_dalek::Signer;
        let json = serde_json::to_vec(cfg).expect("json");
        let mut msg = SIGN_CONTEXT.to_vec();
        msg.extend_from_slice(&json);
        let sig = key.sign(&msg);
        let f = SignedProvision { v: 1, config: B64.encode(&json), key: B64.encode(key.verifying_key().as_bytes()), sig: B64.encode(sig.to_bytes()) };
        serde_json::to_string_pretty(&f).expect("json") + "\n"
    }

    /// Check a file's signature: the config and the key that signed it.
    /// Whether that key is the right server's is for the caller to decide.
    pub fn open(text: &str) -> Result<(ProvisionConfig, [u8; 32]), String> {
        let f: SignedProvision = serde_json::from_str(text.trim()).map_err(|_| "not a signed provisioning file".to_string())?;
        if f.v != 1 {
            return Err(format!("provisioning file version {} isn't supported", f.v));
        }
        let key: [u8; 32] = B64.decode(&f.key).ok().and_then(|k| k.try_into().ok()).ok_or("bad key")?;
        let sig: [u8; 64] = B64.decode(&f.sig).ok().and_then(|k| k.try_into().ok()).ok_or("bad signature")?;
        let json = B64.decode(&f.config).map_err(|_| "bad config")?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| "bad key")?;
        let mut msg = SIGN_CONTEXT.to_vec();
        msg.extend_from_slice(&json);
        vk.verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| "the signature doesn't match".to_string())?;
        let cfg = serde_json::from_slice(&json).map_err(|e| format!("bad config: {e}"))?;
        Ok((cfg, key))
    }
}

/// A short fingerprint of a server's provisioning key, to compare by eye.
pub fn key_fingerprint(key: &[u8]) -> String {
    crate::crypto::fingerprint(key)
}

impl ProvisionConfig {
    pub fn to_code(&self) -> String {
        B64.encode(serde_json::to_vec(self).expect("json"))
    }
    pub fn from_code(code: &str) -> Option<Self> {
        let raw = B64.decode(code.trim()).ok()?;
        serde_json::from_slice(&raw).ok()
    }
    /// Parse provisioning info encoded in an executable name.
    pub fn from_exe_name(name: &str) -> Option<Self> {
        let stem = name.rsplit(['/', '\\']).next()?;
        let stem = stem.strip_suffix(".exe").unwrap_or(stem);
        if let Some((_, code)) = stem.split_once("--") {
            let code = code.split(" (").next()?; // "tether--CODE (1).exe" from browsers
            return Self::from_code(code);
        }
        if let Some((_, host)) = stem.split_once("-host=") {
            let host = host.split(" (").next()?;
            let server = if host.contains("://") { host.to_string() } else { format!("wss://{host}") };
            return Some(ProvisionConfig { server: Some(server), ..Default::default() });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_files() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let c = ProvisionConfig { server: Some("wss://r.example.com".into()), app_name: Some("Acme Remote".into()), accent: Some("#0b57d0".into()), lock_settings: true, ..Default::default() };
        let text = SignedProvision::sign(&c, &key);
        // Good.
        let (got, k) = SignedProvision::open(&text).unwrap();
        assert_eq!(got, c);
        assert_eq!(k, *key.verifying_key().as_bytes());
        // Tampered config: the signature no longer matches.
        let mut f: SignedProvision = serde_json::from_str(&text).unwrap();
        let mut evil = c.clone();
        evil.server = Some("wss://evil.example.com".into());
        f.config = B64.encode(serde_json::to_vec(&evil).unwrap());
        assert!(SignedProvision::open(&serde_json::to_string(&f).unwrap()).is_err());
        // Signed by another key but claiming the first one.
        let mut f: SignedProvision = serde_json::from_str(&SignedProvision::sign(&evil, &other)).unwrap();
        f.key = B64.encode(key.verifying_key().as_bytes());
        assert!(SignedProvision::open(&serde_json::to_string(&f).unwrap()).is_err());
        // Signed by another key, honestly: opens, but names that other key
        // (the app compares it with the key it trusts).
        let (_, k2) = SignedProvision::open(&SignedProvision::sign(&evil, &other)).unwrap();
        assert_ne!(k2, k);
        assert!(SignedProvision::open("{}").is_err() && SignedProvision::open("garbage").is_err());
        // Old configs without the new fields still read.
        let old: ProvisionConfig = serde_json::from_str(r#"{"server":"wss://x"}"#).unwrap();
        assert_eq!(old.server.as_deref(), Some("wss://x"));
    }
    #[test]
    fn codes() {
        let c = ProvisionConfig { server: Some("wss://x.y".into()), host_only: true, ..Default::default() };
        assert_eq!(ProvisionConfig::from_code(&c.to_code()), Some(c.clone()));
        assert_eq!(ProvisionConfig::from_exe_name(&format!("C:\\dl\\tether--{} (1).exe", c.to_code())), Some(c));
        assert_eq!(
            ProvisionConfig::from_exe_name("tether-host=r.example.com.exe").unwrap().server.as_deref(),
            Some("wss://r.example.com")
        );
    }
}
