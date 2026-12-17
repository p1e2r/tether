//! Local device config, stored as JSON in the user's config directory.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};
use tether_proto::{config::ProvisionConfig, crypto};

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    /// Base URL of the server, e.g. `ws://192.168.1.10:21800` or `wss://remote.example.com`.
    pub server: String,
    pub uuid: String,
    pub secret: String,
    pub keypair: crypto::KeyPair,
    /// Salt for password verifiers (sent in every challenge).
    pub salt: Vec<u8>,
    /// Verifier of the permanent password (unattended access), if set.
    #[serde(default)]
    pub permanent: Option<Vec<u8>>,
    /// Pinned host keys by ID (trust on first use).
    #[serde(default)]
    pub known_hosts: BTreeMap<String, String>,
    #[serde(default)]
    pub recent: Vec<String>,
    /// Last ID the server gave us (shown while offline).
    #[serde(default)]
    pub last_id: Option<String>,
    #[serde(default)]
    pub provision: ProvisionConfig,
    /// How incoming sessions get in.
    #[serde(default)]
    pub accept: Accept,
    /// Light, dark, or follow the system.
    #[serde(default)]
    pub theme: ThemePref,
    /// What we know about computers we connected to, by ID.
    #[serde(default)]
    pub peers: BTreeMap<String, Peer>,
    /// The address book: IDs (or IP addresses) in the order they were added.
    #[serde(default)]
    pub book: Vec<String>,
    /// Address book tags, in the order they were made.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Image quality new sessions start with.
    #[serde(default)]
    pub quality: Quality,
    /// Let computers on the local network connect by IP address, without the server.
    #[serde(default)]
    pub direct_access: bool,
    #[serde(default = "default_direct_port")]
    pub direct_port: u16,
    /// Answer "who's there?" from other tether apps on the local network.
    #[serde(default = "yes")]
    pub lan_discovery: bool,
    /// Device-login token for an account on the server (`tether login`).
    #[serde(default)]
    pub account_token: Option<String>,
    /// The account name it belongs to, shown while offline.
    #[serde(default)]
    pub account: Option<String>,
}

fn default_direct_port() -> u16 {
    tether_proto::DEFAULT_DIRECT_PORT
}

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Quality {
    /// Lower quality, quicker to react.
    Fast,
    #[default]
    Balanced,
    Best,
}

impl Quality {
    pub const ALL: [Quality; 3] = [Quality::Best, Quality::Balanced, Quality::Fast];
    /// JPEG quality and frames per second.
    pub fn preset(self) -> (u8, u8) {
        match self {
            Quality::Fast => (35, 20),
            Quality::Balanced => (70, 30),
            Quality::Best => (90, 30),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Quality::Best => "Good image quality",
            Quality::Balanced => "Balanced",
            Quality::Fast => "Optimize reaction time",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePref {
    #[default]
    System,
    Light,
    Dark,
}

/// A computer shown on the home screen.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Peer {
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub favorite: bool,
    /// Unix seconds of the last connection.
    #[serde(default)]
    pub last: u64,
    /// Network cards' MAC addresses, for Wake-on-LAN.
    #[serde(default)]
    pub macs: Vec<String>,
    /// Last address seen on the local network.
    #[serde(default)]
    pub lan_ip: String,
    /// Address book tags on this computer.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// How an incoming session is let in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Accept {
    /// Only with the one-time or permanent password.
    Password,
    /// Only when the person here clicks Accept.
    Click,
    /// Either one.
    #[default]
    Both,
}

pub fn dir() -> PathBuf {
    if let Ok(d) = std::env::var("TETHER_CONFIG_DIR") {
        return PathBuf::from(d);
    }
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("tether")
}

fn path() -> PathBuf {
    dir().join("config.json")
}

/// Provisioning from the custom client generator: built-in, file, or exe name.
fn provision() -> ProvisionConfig {
    if let Some(code) = option_env!("TETHER_BUILTIN_CONFIG") {
        if let Some(c) = ProvisionConfig::from_code(code) {
            return c;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Ok(s) = std::fs::read_to_string(dir.join("tether.cfg")) {
                if let Some(c) = ProvisionConfig::from_code(&s).or_else(|| serde_json::from_str(&s).ok()) {
                    return c;
                }
            }
        }
        if let Some(c) = ProvisionConfig::from_exe_name(&exe.to_string_lossy()) {
            return c;
        }
    }
    ProvisionConfig::default()
}

impl Config {
    pub fn load() -> Result<Self> {
        let prov = provision();
        let mut cfg = match std::fs::read_to_string(path()) {
            Ok(s) => serde_json::from_str::<Config>(&s)?,
            Err(_) => Config {
                server: std::env::var("TETHER_SERVER").unwrap_or_else(|_| format!("ws://127.0.0.1:{}", tether_proto::DEFAULT_HTTP_PORT)),
                uuid: uuid::Uuid::new_v4().to_string(),
                secret: crypto::random_token(),
                keypair: crypto::KeyPair::generate(),
                salt: crypto::random_bytes::<16>().to_vec(),
                permanent: None,
                known_hosts: BTreeMap::new(),
                recent: Vec::new(),
                theme: ThemePref::default(),
                peers: BTreeMap::new(),
                book: Vec::new(),
                tags: Vec::new(),
                quality: Quality::default(),
                last_id: None,
                provision: ProvisionConfig::default(),
                accept: Accept::default(),
                direct_access: false,
                direct_port: tether_proto::DEFAULT_DIRECT_PORT,
                lan_discovery: true,
                account_token: None,
                account: None,
            },
        };
        if prov != ProvisionConfig::default() && prov != cfg.provision {
            if let Some(s) = &prov.server {
                cfg.server = s.clone();
            }
            if let Some(pw) = &prov.permanent_password {
                cfg.set_permanent(Some(pw));
            }
            cfg.provision = prov;
        }
        if let Ok(s) = std::env::var("TETHER_SERVER") {
            cfg.server = s;
        }
        cfg.save()?;
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        std::fs::create_dir_all(dir())?;
        let p = path();
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(tmp, p)?;
        Ok(())
    }

    pub fn set_permanent(&mut self, pw: Option<&str>) {
        self.permanent = pw.filter(|p| !p.is_empty()).map(|p| crypto::password_verifier(&self.salt, p).to_vec());
    }

    pub fn remember_peer(&mut self, id: &str, info: Option<&tether_proto::msg::HostInfo>) {
        let p = self.peers.entry(id.to_string()).or_default();
        if let Some(i) = info {
            p.hostname = i.hostname.clone();
            p.username = i.username.clone();
            p.os = i.os.clone();
        }
        p.last = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    }

    /// Put a computer in the address book (no-op if it's there already).
    pub fn book_add(&mut self, id: &str, alias: Option<&str>, tags: &[String]) {
        if !self.book.iter().any(|b| b == id) {
            self.book.push(id.to_string());
        }
        let p = self.peers.entry(id.to_string()).or_default();
        if let Some(a) = alias {
            p.alias = a.to_string();
        }
        for t in tags {
            if !self.tags.contains(t) {
                self.tags.push(t.clone());
            }
            if !p.tags.contains(t) {
                p.tags.push(t.clone());
            }
        }
    }

    /// Take a computer out of the address book. Its history stays.
    pub fn book_remove(&mut self, id: &str) {
        self.book.retain(|b| b != id);
        if let Some(p) = self.peers.get_mut(id) {
            p.tags.clear();
        }
    }

    pub fn tag_rename(&mut self, old: &str, new: &str) {
        let new = new.trim();
        if new.is_empty() || old == new {
            return;
        }
        if self.tags.iter().any(|t| t == new) {
            self.tags.retain(|t| t != old);
        } else if let Some(t) = self.tags.iter_mut().find(|t| *t == old) {
            *t = new.to_string();
        }
        for p in self.peers.values_mut() {
            if p.tags.iter().any(|t| t == old) {
                p.tags.retain(|t| t != old);
                if !p.tags.iter().any(|t| t == new) {
                    p.tags.push(new.to_string());
                }
            }
        }
    }

    pub fn tag_remove(&mut self, tag: &str) {
        self.tags.retain(|t| t != tag);
        for p in self.peers.values_mut() {
            p.tags.retain(|t| t != tag);
        }
    }

    pub fn add_recent(&mut self, id: &str) {
        self.recent.retain(|r| r != id);
        self.recent.insert(0, id.to_string());
        self.recent.truncate(12);
    }

    /// Normalised server base URL (`ws://` or `wss://`, no trailing slash).
    pub fn server_base(&self) -> String {
        let s = self.server.trim().trim_end_matches('/');
        if s.starts_with("ws://") || s.starts_with("wss://") {
            s.to_string()
        } else if let Some(r) = s.strip_prefix("https://") {
            format!("wss://{r}")
        } else if let Some(r) = s.strip_prefix("http://") {
            format!("ws://{r}")
        } else if s.contains(':') {
            format!("ws://{s}")
        } else {
            format!("wss://{s}")
        }
    }
}

#[cfg(test)]
mod book_tests {
    use super::*;

    fn cfg() -> Config {
        serde_json::from_value(serde_json::json!({
            "server": "ws://x", "uuid": "u", "secret": "s",
            "keypair": crypto::KeyPair::generate(), "salt": [1, 2]
        }))
        .unwrap()
    }

    #[test]
    fn book_and_tags() {
        let mut c = cfg();
        c.book_add("123456789", Some("Office"), &["work".into()]);
        c.book_add("192.168.1.5", None, &["work".into(), "home".into()]);
        c.book_add("123456789", None, &[]);
        assert_eq!(c.book, ["123456789", "192.168.1.5"]);
        assert_eq!(c.tags, ["work", "home"]);
        assert_eq!(c.peers["123456789"].alias, "Office");

        c.tag_rename("work", "office");
        assert_eq!(c.tags, ["office", "home"]);
        assert_eq!(c.peers["192.168.1.5"].tags, ["home", "office"]);
        // Renaming onto an existing tag merges them.
        c.tag_rename("office", "home");
        assert_eq!(c.tags, ["home"]);
        assert_eq!(c.peers["192.168.1.5"].tags, ["home"]);
        assert_eq!(c.peers["123456789"].tags, ["home"]);

        c.tag_remove("home");
        assert!(c.tags.is_empty() && c.peers["123456789"].tags.is_empty());
        c.book_remove("123456789");
        assert_eq!(c.book, ["192.168.1.5"]);
        assert_eq!(c.peers["123456789"].alias, "Office");
    }
}
