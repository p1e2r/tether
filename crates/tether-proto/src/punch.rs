//! Pieces of NAT hole punching shared by the server and the app.
//!
//! The server answers STUN binding requests (RFC 8489) on a UDP port, so a
//! device learns the public address and port its router gives its UDP
//! socket. The two sides of a session swap those addresses through the
//! server, send each other small "punch" packets until one gets through,
//! and then run QUIC over the opened path. The session itself is still the
//! end-to-end Noise channel, so a punched path is no less private than the
//! relay; if no path opens in a few seconds the session uses the relay.

use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// A STUN binding request with this transaction ID.
pub fn stun_request(txid: &[u8; 12]) -> Vec<u8> {
    let mut b = Vec::with_capacity(20);
    b.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    b.extend_from_slice(txid);
    b
}

/// If `b` is a binding request, its transaction ID.
pub fn parse_stun_request(b: &[u8]) -> Option<[u8; 12]> {
    if b.len() < 20 || u16::from_be_bytes([b[0], b[1]]) != BINDING_REQUEST || u32::from_be_bytes([b[4], b[5], b[6], b[7]]) != MAGIC_COOKIE {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if b.len() < 20 + len {
        return None;
    }
    b[8..20].try_into().ok()
}

/// The answer to a binding request: `addr` is where it came from.
pub fn stun_response(txid: &[u8; 12], addr: SocketAddr) -> Vec<u8> {
    let mut attr = Vec::with_capacity(20);
    let port = addr.port() ^ (MAGIC_COOKIE >> 16) as u16;
    match addr.ip() {
        IpAddr::V4(ip) => {
            attr.extend_from_slice(&[0, 1]);
            attr.extend_from_slice(&port.to_be_bytes());
            let x = u32::from(ip) ^ MAGIC_COOKIE;
            attr.extend_from_slice(&x.to_be_bytes());
        }
        IpAddr::V6(ip) => {
            attr.extend_from_slice(&[0, 2]);
            attr.extend_from_slice(&port.to_be_bytes());
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            key[4..].copy_from_slice(txid);
            for (o, k) in ip.octets().iter().zip(key) {
                attr.push(o ^ k);
            }
        }
    }
    let mut b = Vec::with_capacity(20 + 4 + attr.len());
    b.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    b.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    b.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    b.extend_from_slice(txid);
    b.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    b.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    b.extend_from_slice(&attr);
    b
}

/// The mapped address in a binding response for `txid`.
pub fn parse_stun_response(b: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if b.len() < 20 || u16::from_be_bytes([b[0], b[1]]) != BINDING_SUCCESS || u32::from_be_bytes([b[4], b[5], b[6], b[7]]) != MAGIC_COOKIE || &b[8..20] != txid {
        return None;
    }
    let len = (u16::from_be_bytes([b[2], b[3]]) as usize).min(b.len() - 20);
    let mut rest = &b[20..20 + len];
    let mut plain = None;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let alen = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let Some(v) = rest.get(4..4 + alen) else { break };
        match kind {
            ATTR_XOR_MAPPED_ADDRESS => return decode_addr(v, Some(txid)),
            ATTR_MAPPED_ADDRESS => plain = decode_addr(v, None),
            _ => {}
        }
        // Attributes are padded to four bytes.
        let next = (4 + alen + 3) & !3;
        rest = rest.get(next..).unwrap_or(&[]);
    }
    plain
}

fn decode_addr(v: &[u8], xor: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if xor.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    let ip = match v[1] {
        1 => {
            let mut x = u32::from_be_bytes(v.get(4..8)?.try_into().ok()?);
            if xor.is_some() {
                x ^= MAGIC_COOKIE;
            }
            IpAddr::V4(Ipv4Addr::from(x))
        }
        2 => {
            let mut o: [u8; 16] = v.get(4..20)?.try_into().ok()?;
            if let Some(txid) = xor {
                let mut key = [0u8; 16];
                key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                key[4..].copy_from_slice(txid);
                for (b, k) in o.iter_mut().zip(key) {
                    *b ^= k;
                }
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// First bytes of a punch packet.
const PUNCH_MAGIC: &[u8; 4] = b"TPUN";
pub const PUNCH_PING: u8 = 1;
pub const PUNCH_PONG: u8 = 2;

/// The session's tag in punch packets (not the session ID itself).
pub fn punch_tag(session: &str) -> [u8; 16] {
    let h = Sha256::new().chain_update(b"tether punch\0").chain_update(session.as_bytes()).finalize();
    h[..16].try_into().unwrap()
}

pub fn punch_packet(kind: u8, tag: &[u8; 16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(21);
    b.extend_from_slice(PUNCH_MAGIC);
    b.push(kind);
    b.extend_from_slice(tag);
    b
}

/// The kind of a punch packet for this session (`PUNCH_PING` or `PUNCH_PONG`).
pub fn parse_punch(b: &[u8], tag: &[u8; 16]) -> Option<u8> {
    (b.len() == 21 && &b[..4] == PUNCH_MAGIC && &b[5..] == tag && matches!(b[4], PUNCH_PING | PUNCH_PONG)).then(|| b[4])
}

/// Addresses worth trying from a list a peer sent: parsed, no duplicates,
/// no wildcard, broadcast or multicast addresses, at most 8.
pub fn clean_candidates(addrs: &[String]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for a in addrs {
        let Ok(s) = a.parse::<SocketAddr>() else { continue };
        let bad = s.port() == 0
            || s.ip().is_unspecified()
            || s.ip().is_multicast()
            || matches!(s.ip(), IpAddr::V4(v) if v.is_broadcast());
        if !bad && !out.contains(&s) {
            out.push(s);
        }
        if out.len() == 8 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_round_trip() {
        let txid = [7u8; 12];
        let req = stun_request(&txid);
        assert_eq!(parse_stun_request(&req), Some(txid));
        for addr in ["203.0.113.9:40123", "[2001:db8::42]:5000"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let resp = stun_response(&txid, addr);
            assert_eq!(parse_stun_response(&resp, &txid), Some(addr));
            assert_eq!(parse_stun_response(&resp, &[8u8; 12]), None);
            assert_eq!(parse_stun_request(&resp), None);
        }
    }

    #[test]
    fn stun_known_vector() {
        // RFC 5769 section 2.2: IPv4 response, mapped address 192.0.2.1:32853.
        let txid: [u8; 12] = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
        let resp = hex::decode(concat!(
            "0101003c2112a442b7e7a701bc34d686fa87dfae",
            "8022000b7465737420766563746f7220",
            "002000080001a147e112a643",
            "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7",
            "80280004c07d4c96"
        ))
        .unwrap();
        assert_eq!(parse_stun_response(&resp, &txid), Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn punch_packets() {
        let tag = punch_tag("abc");
        assert_ne!(tag, punch_tag("abd"));
        assert_eq!(parse_punch(&punch_packet(PUNCH_PING, &tag), &tag), Some(PUNCH_PING));
        assert_eq!(parse_punch(&punch_packet(PUNCH_PONG, &tag), &punch_tag("x")), None);
        assert_eq!(parse_punch(b"TPUN", &tag), None);
    }

    #[test]
    fn candidates() {
        let got = clean_candidates(&["1.2.3.4:5".into(), "1.2.3.4:5".into(), "0.0.0.0:9".into(), "nope".into(), "255.255.255.255:1".into(), "10.0.0.2:0".into(), "[::1]:7".into()]);
        assert_eq!(got, vec!["1.2.3.4:5".parse::<SocketAddr>().unwrap(), "[::1]:7".parse().unwrap()]);
    }
}
