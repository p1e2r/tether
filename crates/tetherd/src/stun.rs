//! A small STUN server for hole punching: it answers binding requests with
//! the address and port a request came from, nothing else. Devices use it
//! to learn the public address of the UDP socket they punch from (see
//! `tether_proto::punch`).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
};
use tether_proto::punch;
use tokio::net::UdpSocket;
use tracing::{info, warn};

/// How long an address that asked counts as recently seen.
const SEEN_SECS: u64 = 120;
const SEEN_MAX: usize = 100_000;

/// Addresses this STUN port answered lately. A device behind IPv4 may talk
/// to the rendezvous over IPv6 (or the other way round); the public address
/// it punches from is then one that asked here, not its rendezvous address.
#[derive(Default)]
pub struct Seen(Mutex<HashMap<IpAddr, u64>>);

impl Seen {
    pub fn saw(&self, ip: IpAddr, now: u64) {
        let mut m = self.0.lock().unwrap();
        if m.len() >= SEEN_MAX {
            m.retain(|_, t| now.saturating_sub(*t) < SEEN_SECS);
            if m.len() >= SEEN_MAX {
                return;
            }
        }
        m.insert(canonical(ip), now);
    }

    pub fn recent(&self, ip: IpAddr, now: u64) -> bool {
        self.0.lock().unwrap().get(&canonical(ip)).is_some_and(|t| now.saturating_sub(*t) < SEEN_SECS)
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Answer binding requests on `bind` until the process ends; the addresses
/// answered go in `seen`.
pub async fn serve(bind: SocketAddr, blocklist: std::sync::Arc<crate::limits::Blocklist>, seen: std::sync::Arc<Seen>) {
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => {
            warn!("STUN: can't listen on UDP {bind}: {e} (hole punching won't work)");
            return;
        }
    };
    info!("STUN for hole punching on UDP {bind}");
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(r) => r,
            // A port-unreachable answer to an earlier send (Windows reports those here).
            Err(_) => continue,
        };
        if blocklist.blocked(&from.to_string()) {
            continue;
        }
        if let Some(txid) = punch::parse_stun_request(&buf[..n]) {
            seen.saw(from.ip(), crate::now());
            let _ = sock.send_to(&punch::stun_response(&txid, from), from).await;
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn answers_binding_requests() {
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        drop(srv);
        let seen = std::sync::Arc::new(super::Seen::default());
        tokio::spawn(super::serve(addr, Default::default(), seen.clone()));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let txid = [3u8; 12];
        probe.send_to(&tether_proto::punch::stun_request(&txid), addr).await.unwrap();
        let mut buf = [0u8; 200];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), probe.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(tether_proto::punch::parse_stun_response(&buf[..n], &txid), Some(probe.local_addr().unwrap()));
        assert!(seen.recent("127.0.0.1".parse().unwrap(), crate::now()));
        assert!(!seen.recent("127.0.0.1".parse().unwrap(), crate::now() + 200));
    }

    #[tokio::test]
    async fn blocklisted_addresses_get_no_answer() {
        let dir = std::env::temp_dir().join(format!("tetherd-stun-{}", tether_proto::crypto::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("block.txt"), "127.0.0.0/8\n").unwrap();
        let list = std::sync::Arc::new(crate::limits::Blocklist::new(Some(dir.join("block.txt"))));
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        drop(srv);
        tokio::spawn(super::serve(addr, list, Default::default()));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        probe.send_to(&tether_proto::punch::stun_request(&[4u8; 12]), addr).await.unwrap();
        let mut buf = [0u8; 200];
        assert!(tokio::time::timeout(std::time::Duration::from_millis(500), probe.recv_from(&mut buf)).await.is_err(), "no answer");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
