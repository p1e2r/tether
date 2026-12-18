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

/// Connect a WebSocket and expose binary frames.
pub async fn ws_connect(url: &str) -> Result<(FrameSink, FrameStream)> {
    let (ws, _) = tokio::time::timeout(Duration::from_secs(15), tokio_tungstenite::connect_async(url))
        .await
        .context("websocket connect timed out")?
        .with_context(|| format!("websocket connect to {url}"))?;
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
