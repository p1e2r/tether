//! Direct connections through routers (NAT hole punching), as RustDesk
//! does: both sides learn the public address of a UDP socket from the
//! server's STUN port, swap their addresses through the server, and send
//! each other small packets until one gets through. Over the opened path
//! they run QUIC, and inside that the usual end-to-end Noise session. When
//! no path opens within a few seconds the session goes through the relay.

use crate::core::CoreRef;
use anyhow::{anyhow, Context, Result};
use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskCx, Poll},
    time::Duration,
};
use tether_proto::{punch, rendezvous::ToServer, transport};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::mpsc,
    time::Instant,
};
use tracing::{debug, info};

/// How long the two sides send punch packets before giving up.
const PUNCH_TIME: Duration = Duration::from_secs(3);
/// How long to wait for the other side's addresses.
const ADDRS_TIME: Duration = Duration::from_secs(4);
const ALPN: &[u8] = b"tether/1";
/// The host punches toward at most this many of the controller's addresses.
const HOST_MAX_PEERS: usize = 4;
/// Punch packets sent in all, at most, by one side in one try.
const MAX_PUNCHES: usize = 400;

/// A UDP socket ready to punch from, and the addresses to give the other side.
struct Prepared {
    sock: UdpSocket,
    addrs: Vec<String>,
}

/// Bind a socket and ask the server's STUN port for its public address.
/// The local addresses go along too, for two computers behind one router.
async fn prepare(stun: &str) -> Result<Prepared> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let port = sock.local_addr()?.port();
    let mut addrs = Vec::new();
    match public_addr(&sock, stun).await {
        Ok(a) => addrs.push(a.to_string()),
        Err(e) => debug!("STUN at {stun}: {e:#}"),
    }
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(a) = &i.addr {
            if !a.ip.is_loopback() && !a.ip.is_link_local() {
                let s = SocketAddr::new(IpAddr::V4(a.ip), port).to_string();
                if !addrs.contains(&s) {
                    addrs.push(s);
                }
            }
        }
    }
    Ok(Prepared { sock, addrs })
}

async fn public_addr(sock: &UdpSocket, stun: &str) -> Result<SocketAddr> {
    let server = tokio::net::lookup_host(stun).await?.find(|a| a.is_ipv4()).ok_or_else(|| anyhow!("no IPv4 address"))?;
    let txid: [u8; 12] = rand::random();
    let req = punch::stun_request(&txid);
    let mut buf = [0u8; 600];
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut resend = tokio::time::interval(Duration::from_millis(300));
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => anyhow::bail!("no answer"),
            _ = resend.tick() => { let _ = sock.send_to(&req, server).await; }
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                if from == server {
                    if let Some(a) = punch::parse_stun_response(&buf[..n], &txid) {
                        return Ok(a);
                    }
                }
            }
        }
    }
}

/// Send punch packets to every address of the other side until a path
/// opens. The host stops at the first packet that reaches it from the other
/// side (a punch packet, or already QUIC); the controller at the first
/// packet of the host's that reaches it.
async fn punch_through(sock: &UdpSocket, peers: &[SocketAddr], tag: &[u8; 16], host: bool) -> Option<SocketAddr> {
    let ping = punch::punch_packet(punch::PUNCH_PING, tag);
    let pong = punch::punch_packet(punch::PUNCH_PONG, tag);
    let deadline = Instant::now() + PUNCH_TIME;
    let mut every = tokio::time::interval(Duration::from_millis(60));
    let mut buf = [0u8; 1500];
    let mut sent = 0;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return None,
            _ = every.tick(), if sent < MAX_PUNCHES => {
                for p in peers {
                    let _ = sock.send_to(&ping, p).await;
                    sent += 1;
                }
            }
            r = sock.recv_from(&mut buf) => {
                // Errors here are port-unreachable answers to earlier sends.
                let Ok((n, from)) = r else { continue };
                match punch::parse_punch(&buf[..n], tag) {
                    Some(kind) => {
                        if kind == punch::PUNCH_PING {
                            for _ in 0..2 {
                                let _ = sock.send_to(&pong, from).await;
                            }
                        }
                        return Some(from);
                    }
                    // The controller already started QUIC from one of its addresses.
                    None if host && peers.iter().any(|p| p.ip() == from.ip()) => return Some(from),
                    None => {}
                }
            }
        }
    }
}

/// The controller's side, right after the server says the host accepted:
/// a punched QUIC path to the host, or `None` (then use the relay).
pub async fn controller(core: &CoreRef, session: &str) -> Option<(transport::FrameSink, transport::FrameStream)> {
    let to_server = core.to_server.lock().unwrap().clone()?;
    let Some(stun) = core.stun_target() else {
        let _ = to_server.send(ToServer::Punch { session: session.to_string(), addrs: vec![] });
        return None;
    };
    let started = Instant::now();
    let prep = match prepare(&stun).await {
        Ok(p) => p,
        Err(e) => {
            debug!("hole punching: {e:#}");
            let _ = to_server.send(ToServer::Punch { session: session.to_string(), addrs: vec![] });
            return None;
        }
    };
    let _ = to_server.send(ToServer::Punch { session: session.to_string(), addrs: prep.addrs.clone() });
    let peers = punch::clean_candidates(&core.punch_wait(session, ADDRS_TIME).await?);
    if peers.is_empty() {
        return None;
    }
    let tag = punch::punch_tag(session);
    let Some(to) = punch_through(&prep.sock, &peers, &tag, false).await else {
        info!("no direct path to the other computer, using the relay");
        return None;
    };
    match tokio::time::timeout(Duration::from_secs(4), quic_connect(prep.sock, to)).await {
        Ok(Ok(io)) => {
            info!("direct path to {to} (hole punching, {} ms)", started.elapsed().as_millis());
            Some(transport::io_frames(io))
        }
        Ok(Err(e)) => {
            info!("direct path to {to} failed: {e:#}; using the relay");
            None
        }
        Err(_) => {
            info!("direct path to {to} timed out; using the relay");
            None
        }
    }
}

/// The host's side, while it also waits on the relay: tell the controller
/// where this computer can be reached and accept its QUIC connection.
/// The controller's addresses the host punches toward: only the public
/// address the server saw it connect from, and local network addresses
/// (two computers behind one router), a few at most.
fn host_peers(addrs: &[String], controller_ip: &str) -> Vec<SocketAddr> {
    let seen: Option<IpAddr> = controller_ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let local = |ip: IpAddr| match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80 || a.segments()[0] & 0xfe00 == 0xfc00,
    };
    punch::clean_candidates(addrs)
        .into_iter()
        .filter(|a| {
            let ip = a.ip().to_canonical();
            Some(ip) == seen || local(ip)
        })
        .take(HOST_MAX_PEERS)
        .collect()
}

pub async fn host(core: &CoreRef, to_server: &mpsc::UnboundedSender<ToServer>, session: &str, controller_ip: &str) -> Option<(transport::FrameSink, transport::FrameStream)> {
    let say = |addrs: Vec<String>| {
        let _ = to_server.send(ToServer::Punch { session: session.to_string(), addrs });
    };
    // Off here or no STUN on the server: say so at once, so the other side
    // doesn't wait for our addresses.
    let Some(stun) = core.stun_target() else {
        say(vec![]);
        return None;
    };
    let prep = match prepare(&stun).await {
        Ok(p) => p,
        Err(e) => {
            debug!("hole punching: {e:#}");
            say(vec![]);
            return None;
        }
    };
    say(prep.addrs.clone());
    let peers = host_peers(&core.punch_wait(session, ADDRS_TIME).await?, controller_ip);
    if peers.is_empty() {
        return None;
    }
    let tag = punch::punch_tag(session);
    let from = punch_through(&prep.sock, &peers, &tag, true).await?;
    match tokio::time::timeout(Duration::from_secs(6), quic_accept(prep.sock)).await {
        Ok(Ok(io)) => {
            info!("direct path from {from} (hole punching)");
            Some(transport::io_frames(io))
        }
        Ok(Err(e)) => {
            debug!("direct path from {from}: {e:#}");
            None
        }
        Err(_) => None,
    }
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(4)));
    t.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap()));
    // Screen frames come in bursts: room for a few of them in flight.
    t.stream_receive_window(quinn::VarInt::from_u32(8 << 20));
    t.receive_window(quinn::VarInt::from_u32(16 << 20));
    t.send_window(16 << 20);
    t.max_concurrent_uni_streams(0u32.into());
    t.max_concurrent_bidi_streams(1u32.into());
    Arc::new(t)
}

// ring has no post-quantum key exchange; the session inside is Noise anyway.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn quic_accept(sock: UdpSocket) -> Result<QuicIo> {
    // A throwaway certificate: QUIC needs one, but who is on the other end
    // is checked by the Noise handshake inside, with the keys the server
    // pinned for this session.
    let cert = rcgen::generate_simple_self_signed(vec!["tether".into()])?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?));
    cfg.transport_config(transport_config());
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime"))?;
    let ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(cfg), sock.into_std()?, runtime)?;
    let incoming = ep.accept().await.ok_or_else(|| anyhow!("closed"))?;
    let conn = incoming.await.context("QUIC handshake")?;
    let (send, recv) = conn.accept_bi().await?;
    Ok(QuicIo { _ep: ep, _conn: conn, send, recv })
}

async fn quic_connect(sock: UdpSocket, to: SocketAddr) -> Result<QuicIo> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoiseChecksPeer(provider())))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    cfg.transport_config(transport_config());
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime"))?;
    let mut ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, sock.into_std()?, runtime)?;
    ep.set_default_client_config(cfg);
    let conn = ep.connect(to, "tether")?.await.context("QUIC handshake")?;
    let (send, recv) = conn.open_bi().await?;
    Ok(QuicIo { _ep: ep, _conn: conn, send, recv })
}

/// The host's QUIC certificate is a throwaway one (see `quic_accept`): the
/// Noise handshake on top checks the host's pinned key instead. The TLS
/// handshake signature is still checked against that certificate.
#[derive(Debug)]
struct NoiseChecksPeer(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoiseChecksPeer {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// One QUIC stream as a byte stream; it keeps its endpoint and connection alive.
struct QuicIo {
    _ep: quinn::Endpoint,
    _conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf).map_err(std::io::Error::other)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl Drop for QuicIo {
    /// Dropping the last handle would close the connection at once and
    /// throw away whatever is still unsent, such as a "no" to a session.
    /// So the stream is finished and the connection kept for a moment,
    /// until the other side closes it or three seconds pass.
    fn drop(&mut self) {
        let _ = self.send.finish();
        let (ep, conn) = (self._ep.clone(), self._conn.clone());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
                conn.close(0u32.into(), b"");
                let _ = tokio::time::timeout(Duration::from_secs(1), ep.wait_idle()).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two sockets on this machine punch to each other and talk over QUIC.
    #[tokio::test]
    async fn punch_and_quic_on_loopback() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let tag = punch::punch_tag("s1");
        let (pa, pb) = ([ba], [aa]);
        let (got_a, got_b) = tokio::join!(punch_through(&a, &pa, &tag, true), punch_through(&b, &pb, &tag, false));
        assert_eq!(got_a, Some(ba));
        assert_eq!(got_b, Some(aa));
        let host = tokio::spawn(quic_accept(a));
        let mut ctl = quic_connect(b, aa).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The host sees the stream once the controller sends on it.
        ctl.write_all(b"hello").await.unwrap();
        let mut host = host.await.unwrap().unwrap();
        let mut buf = [0u8; 5];
        host.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        host.write_all(b"back!").await.unwrap();
        ctl.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"back!");
    }

    #[test]
    fn the_host_punches_only_toward_the_controller() {
        let addrs: Vec<String> = ["203.0.113.5:4000", "198.51.100.9:53", "192.168.1.7:4000", "10.0.0.3:4001", "8.8.8.8:53", "172.20.1.1:1", "169.254.1.1:2", "10.9.9.9:3"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let got: Vec<String> = host_peers(&addrs, "203.0.113.5").iter().map(|a| a.to_string()).collect();
        assert_eq!(got, ["203.0.113.5:4000", "192.168.1.7:4000", "10.0.0.3:4001", "172.20.1.1:1"]);
        // The server's view of the address may be IPv4 in IPv6.
        assert_eq!(host_peers(&addrs[..2], "::ffff:203.0.113.5").len(), 1);
        // Without the controller's address, only local ones.
        assert!(host_peers(&addrs[..2], "").is_empty());
    }

    #[tokio::test]
    async fn punches_stop_after_a_few() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = sink.local_addr().unwrap();
        let peers = vec![to; 8];
        assert_eq!(punch_through(&a, &peers, &punch::punch_tag("x"), false).await, None);
        let mut n = 0;
        let mut buf = [0u8; 64];
        while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(50), sink.recv_from(&mut buf)).await {
            n += 1;
        }
        assert!(n <= MAX_PUNCHES, "{n} punch packets");
    }

    #[tokio::test]
    async fn no_path_times_out() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Nobody listens there.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let t = std::time::Instant::now();
        assert_eq!(punch_through(&a, &[dead], &punch::punch_tag("x"), false).await, None);
        assert!(t.elapsed() >= PUNCH_TIME - Duration::from_millis(100));
    }
}
