//! A small STUN server for hole punching: it answers binding requests with
//! the address and port a request came from, nothing else. Devices use it
//! to learn the public address of the UDP socket they punch from (see
//! `tether_proto::punch`).

use std::net::SocketAddr;
use tether_proto::punch;
use tokio::net::UdpSocket;
use tracing::{info, warn};

/// Answer binding requests on `bind` until the process ends.
pub async fn serve(bind: SocketAddr, blocklist: std::sync::Arc<crate::limits::Blocklist>) {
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
        tokio::spawn(super::serve(addr, Default::default()));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let txid = [3u8; 12];
        probe.send_to(&tether_proto::punch::stun_request(&txid), addr).await.unwrap();
        let mut buf = [0u8; 200];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), probe.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(tether_proto::punch::parse_stun_response(&buf[..n], &txid), Some(probe.local_addr().unwrap()));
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
        tokio::spawn(super::serve(addr, list));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        probe.send_to(&tether_proto::punch::stun_request(&[4u8; 12]), addr).await.unwrap();
        let mut buf = [0u8; 200];
        assert!(tokio::time::timeout(std::time::Duration::from_millis(500), probe.recv_from(&mut buf)).await.is_err(), "no answer");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
