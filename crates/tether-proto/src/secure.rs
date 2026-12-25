//! End-to-end encrypted channel (sans-io). Noise_XX gives mutual
//! authentication with static keys: the controller pins the host key it got
//! from the server, and the host learns the controller key for logging.
//!
//! After the handshake every frame is one Noise transport message carrying
//! `[flag][chunk]`; large messages are split into several frames
//! (flag 1 = more follows, 0 = last).

use crate::crypto::{KeyPair, NOISE_PATTERN};
use anyhow::{anyhow, bail, Result};
use std::sync::Arc;

const MAX_NOISE: usize = 65535;
const TAG: usize = 16;
const CHUNK: usize = MAX_NOISE - TAG - 1;
/// The largest message once the peer is trusted.
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// A limit for messages from a peer that hasn't authenticated yet (its
/// hello, password proof and the like are far smaller).
pub const PRE_AUTH_MAX_MESSAGE: usize = 1024 * 1024;

pub struct Handshake {
    hs: snow::HandshakeState,
}

impl Handshake {
    pub fn initiator(kp: &KeyPair) -> Result<Self> {
        let hs = snow::Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(&kp.private)?
            .build_initiator()?;
        Ok(Self { hs })
    }
    pub fn responder(kp: &KeyPair) -> Result<Self> {
        let hs = snow::Builder::new(NOISE_PATTERN.parse()?)
            .local_private_key(&kp.private)?
            .build_responder()?;
        Ok(Self { hs })
    }
    pub fn is_finished(&self) -> bool {
        self.hs.is_handshake_finished()
    }
    pub fn is_my_turn(&self) -> bool {
        self.hs.is_my_turn()
    }
    pub fn write(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_NOISE];
        let n = self.hs.write_message(&[], &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
    pub fn read(&mut self, frame: &[u8]) -> Result<()> {
        let mut buf = vec![0u8; MAX_NOISE];
        self.hs.read_message(frame, &mut buf)?;
        Ok(())
    }
    /// Finish: returns the cipher halves, the peer's static key and the
    /// handshake hash (used to bind password proofs to this session).
    pub fn finish(self) -> Result<(Encryptor, Decryptor, Vec<u8>, Vec<u8>)> {
        if !self.hs.is_handshake_finished() {
            bail!("handshake not finished");
        }
        let remote = self.hs.get_remote_static().ok_or_else(|| anyhow!("no remote key"))?.to_vec();
        let hash = self.hs.get_handshake_hash().to_vec();
        let st = Arc::new(self.hs.into_stateless_transport_mode()?);
        Ok((Encryptor { st: st.clone(), nonce: 0 }, Decryptor { st, nonce: 0, buf: Vec::new(), max: MAX_MESSAGE }, remote, hash))
    }
}

pub struct Encryptor {
    st: Arc<snow::StatelessTransportState>,
    nonce: u64,
}

impl Encryptor {
    /// Encrypt one logical message into one or more frames.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut frames = Vec::with_capacity(plaintext.len() / CHUNK + 1);
        let mut chunks = plaintext.chunks(CHUNK).peekable();
        if plaintext.is_empty() {
            frames.push(self.seal_chunk(&[], false)?);
        }
        while let Some(c) = chunks.next() {
            let more = chunks.peek().is_some();
            frames.push(self.seal_chunk(c, more)?);
        }
        Ok(frames)
    }
    fn seal_chunk(&mut self, chunk: &[u8], more: bool) -> Result<Vec<u8>> {
        let mut pt = Vec::with_capacity(chunk.len() + 1);
        pt.push(more as u8);
        pt.extend_from_slice(chunk);
        let mut out = vec![0u8; pt.len() + TAG];
        let n = self.st.write_message(self.nonce, &pt, &mut out)?;
        self.nonce += 1;
        out.truncate(n);
        Ok(out)
    }
}

pub struct Decryptor {
    st: Arc<snow::StatelessTransportState>,
    nonce: u64,
    buf: Vec<u8>,
    max: usize,
}

impl Decryptor {
    /// The largest message `open` puts together from chunks (default
    /// [`MAX_MESSAGE`]). A receiver sets [`PRE_AUTH_MAX_MESSAGE`] until the
    /// peer has authenticated, so it can't make it buffer much before then.
    /// Only the receiving side changes; the frames on the wire are the same.
    pub fn set_max_message(&mut self, max: usize) {
        self.max = max.min(MAX_MESSAGE);
    }

    /// Feed one frame; returns a complete message when the last chunk arrives.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut out = vec![0u8; frame.len()];
        let n = self.st.read_message(self.nonce, frame, &mut out)?;
        self.nonce += 1;
        if n == 0 {
            bail!("empty frame");
        }
        let more = out[0] == 1;
        if self.buf.len() + (n - 1) > self.max {
            bail!("message too large");
        }
        self.buf.extend_from_slice(&out[1..n]);
        if more {
            Ok(None)
        } else {
            Ok(Some(std::mem::take(&mut self.buf)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handshake_and_chunking() {
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        let mut i = Handshake::initiator(&a).unwrap();
        let mut r = Handshake::responder(&b).unwrap();
        r.read(&i.write().unwrap()).unwrap();
        i.read(&r.write().unwrap()).unwrap();
        r.read(&i.write().unwrap()).unwrap();
        let (mut ie, _id, ir, ih) = i.finish().unwrap();
        let (_re, mut rd, rr, rh) = r.finish().unwrap();
        assert_eq!(ir, b.public);
        assert_eq!(rr, a.public);
        assert_eq!(ih, rh);
        let big: Vec<u8> = (0..200_000u32).map(|x| x as u8).collect();
        let frames = ie.seal(&big).unwrap();
        assert!(frames.len() > 1);
        let mut got = None;
        for f in frames {
            got = rd.open(&f).unwrap();
        }
        assert_eq!(got.unwrap(), big);
        let f = ie.seal(b"").unwrap();
        assert_eq!(rd.open(&f[0]).unwrap().unwrap(), Vec::<u8>::new());
    }

    fn pair() -> (Encryptor, Decryptor) {
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        let mut i = Handshake::initiator(&a).unwrap();
        let mut r = Handshake::responder(&b).unwrap();
        r.read(&i.write().unwrap()).unwrap();
        i.read(&r.write().unwrap()).unwrap();
        r.read(&i.write().unwrap()).unwrap();
        let (ie, _, _, _) = i.finish().unwrap();
        let (_, rd, _, _) = r.finish().unwrap();
        (ie, rd)
    }

    #[test]
    fn smaller_limit_before_authentication() {
        let (mut ie, mut rd) = pair();
        rd.set_max_message(PRE_AUTH_MAX_MESSAGE);
        // A message just under the limit still goes through.
        let ok = vec![7u8; PRE_AUTH_MAX_MESSAGE];
        let mut got = None;
        for f in ie.seal(&ok).unwrap() {
            got = rd.open(&f).unwrap();
        }
        assert_eq!(got.unwrap().len(), PRE_AUTH_MAX_MESSAGE);
        // A bigger one is refused before it is all buffered.
        let big = vec![7u8; 2 * PRE_AUTH_MAX_MESSAGE];
        let frames = ie.seal(&big).unwrap();
        let mut refused_at = None;
        for (n, f) in frames.iter().enumerate() {
            if rd.open(f).is_err() {
                refused_at = Some(n);
                break;
            }
        }
        let n = refused_at.expect("a 2 MiB message was put together");
        assert!(n * CHUNK <= PRE_AUTH_MAX_MESSAGE + CHUNK);
        // After authentication the receiver raises it again.
        let (mut ie, mut rd) = pair();
        rd.set_max_message(PRE_AUTH_MAX_MESSAGE);
        rd.set_max_message(MAX_MESSAGE);
        let mut got = None;
        for f in ie.seal(&big).unwrap() {
            got = rd.open(&f).unwrap();
        }
        assert_eq!(got.unwrap().len(), big.len());
    }
}
