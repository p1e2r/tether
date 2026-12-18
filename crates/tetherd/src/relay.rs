//! Relay: pairs the host and controller WebSockets of one session and copies
//! frames between them. Frames are Noise ciphertext; the relay can't read them.
//!
//! The same code runs as the main server's own relay (relay id `main`) and in
//! a relay node (`tetherd relay`, relay id `r<n>`). A token names the relay it
//! is for, so it only opens a pipe on that relay.

use crate::{
    limits::{Bucket, Limits},
    Shared,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::oneshot;
use tracing::{debug, info};

/// Sides waiting for their peer, at most this many at once (each holds a
/// socket for up to a minute; tokens are signed, so this only stops floods
/// of copies of real tokens).
const MAX_WAITING: usize = 10_000;

pub struct Relay {
    waiting: Mutex<HashMap<String, (char, oneshot::Sender<WebSocket>)>>,
    /// Pipes running now.
    pub active: AtomicU64,
    /// Pipes since the relay started.
    pub total: AtomicU64,
    /// Bytes relayed since the relay started (both directions).
    pub bytes: AtomicU64,
    /// Unix seconds when it started.
    pub started: u64,
    /// Bandwidth limits (total and per session).
    pub limits: Limits,
}

impl Default for Relay {
    fn default() -> Self {
        Relay::with_limits(Limits::default())
    }
}

impl Relay {
    pub fn with_limits(limits: Limits) -> Self {
        Relay { waiting: Mutex::default(), active: AtomicU64::new(0), total: AtomicU64::new(0), bytes: AtomicU64::new(0), started: crate::now(), limits }
    }

    /// With the bandwidth limits of `TETHER_RELAY_TOTAL_MBPS` and `TETHER_RELAY_SESSION_MBPS`.
    pub fn from_env() -> Self {
        Relay::with_limits(Limits::from_env())
    }
}

#[derive(Deserialize)]
pub struct RelayQuery {
    t: String,
}

/// `/ws/relay` on the main server: its own relay, id `main`.
pub async fn ws_handler(ws: WebSocketUpgrade, State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<RelayQuery>) -> Response {
    let ip = crate::client_ip(&headers, peer);
    if st.blocklist.blocked(&ip) {
        debug!("relay: refused {ip} (blocklist)");
        return StatusCode::FORBIDDEN.into_response();
    }
    upgrade(ws, st.relay.clone(), &st.cfg.relay_secret, "main", &q.t)
}

/// Check the token (signed with `secret`, for relay `relay_id`) and pair the socket.
pub fn upgrade(ws: WebSocketUpgrade, relay: Arc<Relay>, secret: &str, relay_id: &str, token: &str) -> Response {
    let Some(sr) = tether_proto::relay_token::verify_for(secret, relay_id, token, crate::now()) else {
        return (StatusCode::FORBIDDEN, "bad or expired relay token").into_response();
    };
    let Some((session, role)) = sr.rsplit_once(':') else {
        return (StatusCode::FORBIDDEN, "bad token").into_response();
    };
    let role = match role {
        "h" => 'h',
        "c" => 'c',
        _ => return (StatusCode::FORBIDDEN, "bad role").into_response(),
    };
    let session = session.to_string();
    ws.max_message_size(1 << 20).max_frame_size(1 << 20).on_upgrade(move |sock| join(relay, session, role, sock))
}

async fn join(relay: Arc<Relay>, session: String, role: char, sock: WebSocket) {
    let peer = {
        let mut w = relay.waiting.lock().unwrap();
        if w.len() >= MAX_WAITING && !w.contains_key(&session) {
            return;
        }
        match w.remove(&session) {
            Some((r, tx)) if r != role => Some(tx),
            Some(other) => {
                // Same role twice: keep the first, drop this one.
                w.insert(session.clone(), other);
                return;
            }
            None => None,
        }
    };
    match peer {
        Some(tx) => {
            // Hand our socket to the waiting side, which runs the pipe.
            let _ = tx.send(sock);
        }
        None => {
            let (tx, rx) = oneshot::channel();
            relay.waiting.lock().unwrap().insert(session.clone(), (role, tx));
            match tokio::time::timeout(Duration::from_secs(60), rx).await {
                Ok(Ok(other)) => {
                    info!("relay {}: paired", &session[..8.min(session.len())]);
                    relay.active.fetch_add(1, Ordering::Relaxed);
                    relay.total.fetch_add(1, Ordering::Relaxed);
                    let (up, down) = pipe(sock, other, &relay.bytes, &relay.limits).await;
                    relay.active.fetch_sub(1, Ordering::Relaxed);
                    info!("relay {}: closed ({up} / {down} bytes)", &session[..8.min(session.len())]);
                }
                _ => {
                    relay.waiting.lock().unwrap().remove(&session);
                    debug!("relay {session}: peer never arrived");
                }
            }
        }
    }
}

async fn pipe(a: WebSocket, b: WebSocket, total: &AtomicU64, limits: &Limits) -> (u64, u64) {
    let (mut a_tx, mut a_rx) = a.split();
    let (mut b_tx, mut b_rx) = b.split();
    // The session's own limit covers both directions.
    let session = Bucket::default();
    let session = &session;
    let ab = async {
        let mut n = 0u64;
        while let Some(Ok(m)) = a_rx.next().await {
            match m {
                Message::Binary(d) => {
                    n += d.len() as u64;
                    total.fetch_add(d.len() as u64, Ordering::Relaxed);
                    limits.wait(session, d.len() as u64).await;
                    if b_tx.send(Message::Binary(d)).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = b_tx.close().await;
        n
    };
    let ba = async {
        let mut n = 0u64;
        while let Some(Ok(m)) = b_rx.next().await {
            match m {
                Message::Binary(d) => {
                    n += d.len() as u64;
                    total.fetch_add(d.len() as u64, Ordering::Relaxed);
                    limits.wait(session, d.len() as u64).await;
                    if a_tx.send(Message::Binary(d)).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = a_tx.close().await;
        n
    };
    // When one direction ends, the other's sink was closed, which ends it too.
    tokio::select! {
        r = async { tokio::join!(ab, ba) } => r,
    }
}
