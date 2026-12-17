//! Same-network helpers: discovery datagrams and Wake-on-LAN packets.
//!
//! Discovery is a UDP broadcast to [`crate::LAN_DISCOVERY_PORT`]. Every
//! datagram starts with [`MAGIC`] so stray traffic is ignored. Replies tell
//! the asker which computers are here and whether they take direct
//! connections on [`crate::DEFAULT_DIRECT_PORT`].

use serde::{Deserialize, Serialize};

pub const MAGIC: &[u8; 6] = b"TTHR1\0";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LanMsg {
    /// "Who's here?"
    Ping { nonce: u64 },
    /// "I'm here."
    Pong {
        nonce: u64,
        /// ID from the server, if this computer has one.
        id: Option<String>,
        hostname: String,
        os: String,
        username: String,
        /// Hardware addresses, for Wake-on-LAN later.
        macs: Vec<[u8; 6]>,
        /// Port for direct connections, if they're allowed.
        direct_port: Option<u16>,
        /// Static Noise key, so the asker can pin it.
        pubkey: Vec<u8>,
    },
}

pub fn encode(m: &LanMsg) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.extend(crate::encode(m).unwrap_or_default());
    v
}

pub fn decode(b: &[u8]) -> Option<LanMsg> {
    let rest = b.strip_prefix(MAGIC.as_slice())?;
    crate::decode(rest).ok()
}

/// A Wake-on-LAN "magic packet": six 0xff bytes, then the MAC 16 times.
pub fn magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut p = [0xffu8; 102];
    for i in 0..16 {
        p[6 + i * 6..12 + i * 6].copy_from_slice(&mac);
    }
    p
}

/// Parse `aa:bb:cc:dd:ee:ff` (or with `-`).
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

pub fn format_mac(m: [u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let m = LanMsg::Pong {
            nonce: 7,
            id: Some("123456789".into()),
            hostname: "box".into(),
            os: "linux".into(),
            username: "me".into(),
            macs: vec![[1, 2, 3, 4, 5, 6]],
            direct_port: Some(21801),
            pubkey: vec![9; 32],
        };
        assert_eq!(decode(&encode(&m)), Some(m));
        assert_eq!(decode(b"garbage"), None);
    }

    #[test]
    fn wol() {
        let mac = parse_mac("AA:bb:cc:dd:ee:01").unwrap();
        assert_eq!(format_mac(mac), "aa:bb:cc:dd:ee:01");
        let p = magic_packet(mac);
        assert!(p[..6].iter().all(|&b| b == 0xff));
        assert_eq!(&p[96..102], &mac);
        assert!(parse_mac("aa:bb").is_none());
        assert!(parse_mac("zz:bb:cc:dd:ee:ff").is_none());
    }
}
