//! Finding tether computers on the local network, and waking them up.

use crate::core::CoreRef;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tether_proto::lan::{self, LanMsg};
use tokio::net::UdpSocket;
use tracing::{info, warn};

/// A computer that answered on the local network.
#[derive(Clone, Debug)]
pub struct Found {
    pub ip: std::net::IpAddr,
    pub id: Option<String>,
    pub hostname: String,
    pub os: String,
    /// Login name on that computer, shown as login@hostname.
    pub login: String,
    pub macs: Vec<String>,
    /// Set when that computer accepts direct connections.
    pub direct_port: Option<u16>,
}

impl Found {
    /// What to type to reach it: the direct address when it allows that, else its ID.
    pub fn target(&self) -> Option<String> {
        match (self.direct_port, &self.id) {
            (Some(p), _) if p == tether_proto::DEFAULT_DIRECT_PORT => Some(self.ip.to_string()),
            (Some(p), _) => Some(SocketAddr::new(self.ip, p).to_string()),
            (None, Some(id)) => Some(id.clone()),
            (None, None) => None,
        }
    }
}

/// Hardware addresses of this computer's network cards.
pub fn own_macs() -> Vec<[u8; 6]> {
    let mut out: Vec<[u8; 6]> = Vec::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if i.is_loopback() {
            continue;
        }
        if let Some(m) = i.mac_addr().filter(|m| !m.is_zero()) {
            if !out.contains(&m.octets()) {
                out.push(m.octets());
            }
        }
    }
    out
}

/// Every IPv4 broadcast address worth trying.
fn broadcasts() -> Vec<Ipv4Addr> {
    let mut out = vec![Ipv4Addr::BROADCAST];
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(a) = &i.addr {
            if a.is_loopback() {
                continue;
            }
            let b = a.broadcast.unwrap_or_else(|| Ipv4Addr::from(u32::from(a.ip) | !u32::from(a.netmask)));
            if !out.contains(&b) {
                out.push(b);
            }
        }
    }
    out
}

fn udp_socket(port: u16) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_broadcast(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

/// Answer discovery pings while `lan_discovery` is on.
pub async fn responder(core: CoreRef) {
    loop {
        if !core.cfg().lan_discovery {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        let sock = match udp_socket(tether_proto::LAN_DISCOVERY_PORT) {
            Ok(s) => s,
            Err(e) => {
                warn!("LAN discovery: can't listen on port {}: {e}", tether_proto::LAN_DISCOVERY_PORT);
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
        };
        info!("answering LAN discovery");
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                r = sock.recv_from(&mut buf) => {
                    let Ok((n, from)) = r else { continue };
                    if let Some(LanMsg::Ping { nonce }) = lan::decode(&buf[..n]) {
                        let pong = pong(&core, nonce);
                        let _ = sock.send_to(&lan::encode(&pong), from).await;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(2)) => {
                    if !core.cfg().lan_discovery { break; }
                }
            }
        }
    }
}

fn pong(core: &CoreRef, nonce: u64) -> LanMsg {
    let cfg = core.cfg();
    let id = core.state.lock().unwrap().id.clone();
    LanMsg::Pong {
        nonce,
        id,
        hostname: whoami::fallible::hostname().unwrap_or_default(),
        os: std::env::consts::OS.into(),
        username: whoami::username(),
        macs: own_macs(),
        direct_port: cfg.direct_access.then_some(cfg.direct_port),
        pubkey: cfg.keypair.public.clone(),
    }
}

/// Ask the local network who's there, for `wait`.
pub async fn discover(core: &CoreRef, wait: Duration) -> Vec<Found> {
    let me = core.cfg().keypair.public.clone();
    let Ok(sock) = udp_socket(0) else { return vec![] };
    let nonce: u64 = rand::random();
    let ping = lan::encode(&LanMsg::Ping { nonce });
    for b in broadcasts() {
        let _ = sock.send_to(&ping, SocketAddrV4::new(b, tether_proto::LAN_DISCOVERY_PORT)).await;
    }
    let mut found: HashMap<Vec<u8>, Found> = HashMap::new();
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
        let Some(LanMsg::Pong { nonce: got, id, hostname, os, username: login, macs, direct_port, pubkey }) = lan::decode(&buf[..n]) else {
            continue;
        };
        if got != nonce || pubkey == me {
            continue;
        }
        found.insert(
            pubkey,
            Found { ip: from.ip(), id, hostname, os, login, macs: macs.into_iter().map(lan::format_mac).collect(), direct_port },
        );
    }
    let mut v: Vec<Found> = found.into_values().collect();
    v.sort_by(|a, b| a.hostname.to_lowercase().cmp(&b.hostname.to_lowercase()));
    v
}

/// Send Wake-on-LAN magic packets for these MAC addresses.
pub async fn wake(macs: &[String], last_ip: Option<Ipv4Addr>) -> std::io::Result<usize> {
    let sock = udp_socket(0)?;
    let mut targets = broadcasts();
    if let Some(ip) = last_ip {
        // The /24 broadcast of where the computer was last seen helps across routers that allow it.
        let o = ip.octets();
        let b = Ipv4Addr::new(o[0], o[1], o[2], 255);
        if !targets.contains(&b) {
            targets.push(b);
        }
    }
    let mut sent = 0;
    for m in macs.iter().filter_map(|m| lan::parse_mac(m)) {
        let pkt = lan::magic_packet(m);
        for b in &targets {
            for port in [9, 7] {
                if sock.send_to(&pkt, SocketAddrV4::new(*b, port)).await.is_ok() {
                    sent += 1;
                }
            }
        }
    }
    Ok(sent)
}
