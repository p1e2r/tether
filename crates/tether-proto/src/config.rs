//! Client provisioning config, produced by the server's custom client
//! generator. A client picks it up from (in order):
//! 1. a build-time constant (`TETHER_BUILTIN_CONFIG` env var at compile time),
//! 2. `tether.cfg` next to the executable,
//! 3. the executable's file name: `tether--<base64url config>.exe`-style
//!    names or `tether-host=example.com.exe`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// Host-only build: no outgoing connections UI.
    pub host_only: bool,
    /// Hide settings in the UI.
    pub lock_settings: bool,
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
