//! Shared protocol for Tether, an MIT-licensed self-hosted remote desktop.
//!
//! Layers:
//! * [`rendezvous`]: plaintext (TLS-protected) messages between devices and the
//!   server over `/ws/rendezvous`. The server brokers sessions, enforces access
//!   control and collects audit events.
//! * [`crypto`] + [`secure`]: end-to-end Noise_XX channel between the two peers.
//!   Relays only ever see ciphertext.
//! * [`msg`]: session messages exchanged inside the encrypted channel.
//! * [`transport`] (feature `net`): byte-frame transports (WebSocket, TCP).

pub mod book;
pub mod config;
pub mod crypto;
pub mod id;
pub mod ipmatch;
pub mod lan;
pub mod msg;
pub mod options;
pub mod punch;
pub mod relay_token;
pub mod rendezvous;
pub mod secure;
pub mod totp;
#[cfg(feature = "net")]
pub mod transport;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_HTTP_PORT: u16 = 21800;
pub const DEFAULT_DIRECT_PORT: u16 = 21801;
pub const LAN_DISCOVERY_PORT: u16 = 21802;

/// Serialize with postcard.
pub fn encode<T: serde::Serialize>(v: &T) -> anyhow::Result<Vec<u8>> {
    Ok(postcard::to_allocvec(v)?)
}

/// Deserialize with postcard.
pub fn decode<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) -> anyhow::Result<T> {
    Ok(postcard::from_bytes(b)?)
}
