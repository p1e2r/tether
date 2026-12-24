//! Async frame transports and the encrypted session on top of them.

use crate::crypto::KeyPair;
use crate::msg::Msg;
use crate::secure::{Decryptor, Encryptor, Handshake};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use std::pin::Pin;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub type FrameSink = Pin<Box<dyn Sink<Vec<u8>, Error = anyhow::Error> + Send>>;
pub type FrameStream = Pin<Box<dyn Stream<Item = Result<Vec<u8>>> + Send>>;

/// Connect a WebSocket and expose binary frames. Goes through the proxy set
/// with [`set_proxy`], if any.
pub async fn ws_connect(url: &str) -> Result<(FrameSink, FrameStream)> {
    let proxy = PROXY.read().unwrap().clone();
    let connect = async {
        match proxy {
            None => tokio_tungstenite::connect_async(url).await.map(|(ws, _)| ws).with_context(|| format!("websocket connect to {url}")),
            Some(p) => {
                let (host, port) = ws_target(url)?;
                let tcp = p.connect(&host, port).await?;
                tokio_tungstenite::client_async_tls(url, tcp).await.map(|(ws, _)| ws).with_context(|| format!("websocket connect to {url} through the proxy"))
            }
        }
    };
    let ws = tokio::time::timeout(Duration::from_secs(15), connect).await.context("websocket connect timed out")??;
    let (sink, stream) = ws.split();
    let sink = AnyErr(sink).with(|b: Vec<u8>| async move { Ok::<_, anyhow::Error>(WsMsg::Binary(b.into())) });
    let stream = stream.filter_map(|m| async move {
        match m {
            Ok(WsMsg::Binary(b)) => Some(Ok(b.to_vec())),
            Ok(WsMsg::Close(_)) => Some(Err(anyhow!("closed"))),
            Ok(_) => None,
            Err(e) => Some(Err(e.into())),
        }
    });
    Ok((Box::pin(sink), Box::pin(stream)))
}

// --- proxy ---------------------------------------------------------------------

static PROXY: std::sync::RwLock<Option<Proxy>> = std::sync::RwLock::new(None);

/// Send WebSocket connections (to the server and relays) through this proxy,
/// or connect straight when `None`.
pub fn set_proxy(p: Option<Proxy>) {
    *PROXY.write().unwrap() = p;
}

/// A TCP stream to `host:port`, through the proxy when one is set (the
/// update check uses this, like the server connection).
pub async fn tcp_connect(host: &str, port: u16) -> Result<TcpStream> {
    let proxy = PROXY.read().unwrap().clone();
    let s = match proxy {
        Some(p) => p.connect(host, port).await?,
        None => TcpStream::connect((host, port)).await.with_context(|| format!("couldn't reach {host}:{port}"))?,
    };
    let _ = s.set_nodelay(true);
    Ok(s)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    Http,
}

/// A SOCKS5 or HTTP (CONNECT) proxy, with an optional user name and password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    /// `host:port`
    pub addr: String,
    pub user: String,
    pub pass: String,
}

/// Host and port a ws:// or wss:// address points at.
fn ws_target(url: &str) -> Result<(String, u16)> {
    let (scheme, rest) = url.split_once("://").context("not a websocket address")?;
    let default = match scheme {
        "ws" => 80,
        "wss" => 443,
        _ => bail!("not a websocket address"),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').context("bad address")?;
        let port = after.strip_prefix(':').map(str::parse).transpose()?.unwrap_or(default);
        return Ok((h.to_string(), port));
    }
    Ok(match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().context("bad port")?),
        None => (authority.to_string(), default),
    })
}

impl Proxy {
    /// A TCP stream to `host:port` through the proxy.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = TcpStream::connect(self.addr.as_str()).await.with_context(|| format!("couldn't reach the proxy at {}", self.addr))?;
        let _ = s.set_nodelay(true);
        match self.kind {
            ProxyKind::Socks5 => {
                // RFC 1928, with RFC 1929 user name and password when given.
                let auth = !self.user.is_empty();
                s.write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await?;
                if r[0] != 5 {
                    bail!("the proxy doesn't speak SOCKS5");
                }
                match r[1] {
                    0 => {}
                    2 if auth => {
                        if self.user.len() > 255 || self.pass.len() > 255 {
                            bail!("proxy user name or password too long");
                        }
                        let mut m = vec![1, self.user.len() as u8];
                        m.extend_from_slice(self.user.as_bytes());
                        m.push(self.pass.len() as u8);
                        m.extend_from_slice(self.pass.as_bytes());
                        s.write_all(&m).await?;
                        s.read_exact(&mut r).await?;
                        if r[1] != 0 {
                            bail!("the proxy refused the user name or password");
                        }
                    }
                    _ => bail!("the proxy wants a user name and password"),
                }
                if host.len() > 255 {
                    bail!("address too long");
                }
                // Let the proxy look the name up (like socks5h).
                let mut m = vec![5, 1, 0, 3, host.len() as u8];
                m.extend_from_slice(host.as_bytes());
                m.extend_from_slice(&port.to_be_bytes());
                s.write_all(&m).await?;
                let mut head = [0u8; 4];
                s.read_exact(&mut head).await?;
                if head[1] != 0 {
                    bail!("the proxy couldn't connect (SOCKS5 error {})", head[1]);
                }
                let skip = match head[3] {
                    1 => 4,
                    4 => 16,
                    3 => s.read_u8().await? as usize,
                    _ => bail!("bad SOCKS5 answer"),
                };
                let mut rest = vec![0u8; skip + 2];
                s.read_exact(&mut rest).await?;
            }
            ProxyKind::Http => {
                use base64::Engine;
                let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
                let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
                if !self.user.is_empty() {
                    let cred = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", self.user, self.pass));
                    req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
                }
                req.push_str("\r\n");
                s.write_all(req.as_bytes()).await?;
                // Read the answer's head one byte at a time, so nothing past it is taken.
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    if head.len() > 8192 {
                        bail!("the proxy's answer is too long");
                    }
                    head.push(s.read_u8().await?);
                }
                let line = String::from_utf8_lossy(&head);
                let code = line.split_whitespace().nth(1).unwrap_or("");
                match code {
                    "200" => {}
                    "407" => bail!("the proxy wants a user name and password"),
                    _ => bail!("the proxy couldn't connect (HTTP {code})"),
                }
            }
        }
        Ok(s)
    }
}

/// Length-delimited frames over a raw TCP stream (direct connections).
pub fn tcp_frames(tcp: TcpStream) -> (FrameSink, FrameStream) {
    let _ = tcp.set_nodelay(true);
    io_frames(tcp)
}

/// Length-delimited frames over any byte stream (TCP, a QUIC stream).
pub fn io_frames<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static>(io: T) -> (FrameSink, FrameStream) {
    let codec = LengthDelimitedCodec::builder().max_frame_length(1 << 20).new_codec();
    let (sink, stream) = Framed::new(io, codec).split();
    let sink = AnyErr(sink).with(|b: Vec<u8>| async move { Ok::<_, anyhow::Error>(bytes::Bytes::from(b)) });
    let stream = stream.map(|r| r.map(|b| b.to_vec()).map_err(anyhow::Error::from));
    (Box::pin(sink), Box::pin(stream))
}

/// Turns a sink's errors into `anyhow::Error`, every time. `sink_map_err`
/// panics if the sink is used again after its first error, which happens
/// when several senders share a session that just closed.
struct AnyErr<S>(S);

impl<S, I, E> Sink<I> for AnyErr<S>
where
    S: Sink<I, Error = E> + Unpin,
    E: Into<anyhow::Error>,
{
    type Error = anyhow::Error;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        Pin::new(&mut self.0).poll_ready(cx).map_err(Into::into)
    }
    fn start_send(mut self: Pin<&mut Self>, item: I) -> Result<()> {
        Pin::new(&mut self.0).start_send(item).map_err(Into::into)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx).map_err(Into::into)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<()>> {
        Pin::new(&mut self.0).poll_close(cx).map_err(Into::into)
    }
}

/// Sending half of an encrypted session.
pub struct SecureSink {
    sink: FrameSink,
    enc: Encryptor,
}

impl SecureSink {
    pub async fn send(&mut self, msg: &Msg) -> Result<()> {
        let pt = crate::encode(msg)?;
        for f in self.enc.seal(&pt)? {
            self.sink.feed(f).await?;
        }
        self.sink.flush().await
    }
    pub async fn close(&mut self) {
        let _ = self.sink.close().await;
    }
}

/// Receiving half of an encrypted session.
pub struct SecureStream {
    stream: FrameStream,
    dec: Decryptor,
}

impl SecureStream {
    /// The largest message to accept, see [`Decryptor::set_max_message`].
    pub fn set_max_message(&mut self, max: usize) {
        self.dec.set_max_message(max);
    }

    /// `Ok(None)` when the peer closed.
    pub async fn recv(&mut self) -> Result<Option<Msg>> {
        loop {
            let Some(frame) = self.stream.next().await else { return Ok(None) };
            let frame = match frame {
                Ok(f) => f,
                Err(e) if e.to_string() == "closed" => return Ok(None),
                Err(e) => return Err(e),
            };
            if let Some(pt) = self.dec.open(&frame)? {
                return Ok(Some(crate::decode(&pt)?));
            }
        }
    }
}

pub struct Established {
    pub tx: SecureSink,
    pub rx: SecureStream,
    pub remote_key: Vec<u8>,
    pub handshake_hash: Vec<u8>,
}

/// Run the Noise handshake. `expect_remote` pins the peer's static key.
pub async fn handshake(
    mut sink: FrameSink,
    mut stream: FrameStream,
    kp: &KeyPair,
    initiator: bool,
    expect_remote: Option<&[u8]>,
) -> Result<Established> {
    let mut hs = if initiator { Handshake::initiator(kp)? } else { Handshake::responder(kp)? };
    let fut = async {
        while !hs.is_finished() {
            if hs.is_my_turn() {
                sink.send(hs.write()?).await?;
            } else {
                let f = stream.next().await.ok_or_else(|| anyhow!("closed during handshake"))??;
                hs.read(&f)?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(20), fut).await.context("handshake timed out")??;
    let (enc, dec, remote_key, handshake_hash) = hs.finish()?;
    if let Some(want) = expect_remote {
        if !crate::crypto::ct_eq(want, &remote_key) {
            bail!(
                "peer key mismatch: expected {}, got {}",
                crate::crypto::fingerprint(want),
                crate::crypto::fingerprint(&remote_key)
            );
        }
    }
    Ok(Established {
        tx: SecureSink { sink, enc },
        rx: SecureStream { stream, dec },
        remote_key,
        handshake_hash,
    })
}

/// Simple postcard-over-websocket helper for the rendezvous link.
pub async fn send_plain<T: serde::Serialize>(sink: &mut FrameSink, v: &T) -> Result<()> {
    sink.send(crate::encode(v)?).await
}

pub async fn recv_plain<T: serde::de::DeserializeOwned>(stream: &mut FrameStream) -> Result<Option<T>> {
    match stream.next().await {
        None => Ok(None),
        Some(Err(e)) if e.to_string() == "closed" => Ok(None),
        Some(Err(e)) => Err(e),
        Some(Ok(b)) => Ok(Some(crate::decode(&b)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn websocket_targets() {
        assert_eq!(ws_target("wss://example.com/ws/rendezvous").unwrap(), ("example.com".into(), 443));
        assert_eq!(ws_target("ws://10.0.0.2:21800/ws?t=x").unwrap(), ("10.0.0.2".into(), 21800));
        assert_eq!(ws_target("ws://[::1]:9/x").unwrap(), ("::1".into(), 9));
        assert!(ws_target("http://x").is_err());
    }

    /// A tiny SOCKS5 or HTTP CONNECT proxy for one connection, which checks
    /// the credentials and pipes to the target.
    async fn one_proxy(kind: ProxyKind) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let (host, port) = match kind {
                ProxyKind::Socks5 => {
                    let mut b = [0u8; 4];
                    c.read_exact(&mut b).await.unwrap();
                    assert_eq!(b, [5, 2, 0, 2]);
                    c.write_all(&[5, 2]).await.unwrap();
                    let mut v = [0u8; 2];
                    c.read_exact(&mut v).await.unwrap();
                    let mut u = vec![0; v[1] as usize];
                    c.read_exact(&mut u).await.unwrap();
                    let pl = c.read_u8().await.unwrap();
                    let mut p = vec![0; pl as usize];
                    c.read_exact(&mut p).await.unwrap();
                    assert_eq!((&u[..], &p[..]), (&b"me"[..], &b"secret"[..]));
                    c.write_all(&[1, 0]).await.unwrap();
                    let mut h = [0u8; 5];
                    c.read_exact(&mut h).await.unwrap();
                    assert_eq!(&h[..4], &[5, 1, 0, 3]);
                    let mut name = vec![0; h[4] as usize];
                    c.read_exact(&mut name).await.unwrap();
                    let port = c.read_u16().await.unwrap();
                    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    (String::from_utf8(name).unwrap(), port)
                }
                ProxyKind::Http => {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(c.read_u8().await.unwrap());
                    }
                    let head = String::from_utf8(head).unwrap();
                    assert!(head.contains("Proxy-Authorization: Basic bWU6c2VjcmV0"), "{head}");
                    let target = head.split_whitespace().nth(1).unwrap().to_string();
                    c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                    let (h, p) = target.rsplit_once(':').unwrap();
                    (h.to_string(), p.parse().unwrap())
                }
            };
            let mut t = TcpStream::connect((host.as_str(), port)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut t).await;
        });
        addr
    }

    #[tokio::test]
    async fn websocket_through_proxies() {
        // A WebSocket server that echoes one frame.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
                    if let Some(Ok(m)) = ws.next().await {
                        ws.send(m).await.unwrap();
                    }
                });
            }
        });
        for kind in [ProxyKind::Socks5, ProxyKind::Http] {
            let addr = one_proxy(kind).await;
            set_proxy(Some(Proxy { kind, addr, user: "me".into(), pass: "secret".into() }));
            let (mut tx, mut rx) = ws_connect(&format!("ws://localhost:{port}/ws")).await.unwrap();
            tx.send(b"hello".to_vec()).await.unwrap();
            assert_eq!(rx.next().await.unwrap().unwrap(), b"hello");
        }
        set_proxy(None);
    }

    #[tokio::test]
    async fn tcp_session() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let hk = KeyPair::generate();
        let hk2 = hk.clone();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (a, b) = tcp_frames(s);
            let mut e = handshake(a, b, &hk2, false, None).await.unwrap();
            let m = e.rx.recv().await.unwrap().unwrap();
            e.tx.send(&m).await.unwrap();
        });
        let (a, b) = tcp_frames(TcpStream::connect(addr).await.unwrap());
        let ck = KeyPair::generate();
        let mut e = handshake(a, b, &ck, true, Some(&hk.public)).await.unwrap();
        e.tx.send(&Msg::Chat("x".repeat(300_000))).await.unwrap();
        match e.rx.recv().await.unwrap().unwrap() {
            Msg::Chat(s) => assert_eq!(s.len(), 300_000),
            _ => panic!(),
        }
        server.await.unwrap();
    }
}
