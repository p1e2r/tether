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
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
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

/// A side waiting for its peer.
struct Waiting {
    role: char,
    /// Which arrival this is, so a timed-out side removes only its own entry.
    id: u64,
    tx: oneshot::Sender<WebSocket>,
}

pub struct Relay {
    waiting: Mutex<HashMap<String, Waiting>>,
    next_wait: AtomicU64,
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
        Relay { waiting: Mutex::default(), next_wait: AtomicU64::new(0), active: AtomicU64::new(0), total: AtomicU64::new(0), bytes: AtomicU64::new(0), started: crate::now(), limits }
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

/// What a newly arrived side does.
enum Step {
    /// Its peer is waiting: hand it this socket.
    Hand(oneshot::Sender<WebSocket>),
    /// Wait for the peer (our entry has this id).
    Wait(u64, oneshot::Receiver<WebSocket>),
    /// Same role twice, or too many waiting: drop this socket.
    Drop,
}

async fn join(relay: Arc<Relay>, session: String, role: char, mut sock: WebSocket) {
    let short = session[..8.min(session.len())].to_string();
    loop {
        // The check for a waiting peer and our own entry happen under one
        // lock, so two sides arriving at once always pair.
        let step = {
            let mut w = relay.waiting.lock().unwrap();
            match w.remove(&session) {
                Some(Waiting { role: r, tx, .. }) if r != role => Step::Hand(tx),
                Some(other) => {
                    // Same role twice: keep the first, drop this one.
                    w.insert(session.clone(), other);
                    Step::Drop
                }
                None if w.len() >= MAX_WAITING => Step::Drop,
                None => {
                    let id = relay.next_wait.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = oneshot::channel();
                    w.insert(session.clone(), Waiting { role, id, tx });
                    Step::Wait(id, rx)
                }
            }
        };
        match step {
            Step::Drop => return,
            Step::Hand(tx) => match tx.send(sock) {
                // The waiting side runs the pipe.
                Ok(()) => return,
                // It gave up just now: wait for a peer ourselves.
                Err(s) => sock = s,
            },
            Step::Wait(id, mut rx) => {
                let other = match tokio::time::timeout(Duration::from_secs(60), &mut rx).await {
                    Ok(Ok(other)) => other,
                    _ => {
                        // Remove our entry only if it is still ours; a peer
                        // may have taken it a moment ago.
                        {
                            let mut w = relay.waiting.lock().unwrap();
                            if w.get(&session).is_some_and(|e| e.id == id) {
                                w.remove(&session);
                            }
                        }
                        match rx.try_recv() {
                            Ok(other) => other,
                            Err(_) => {
                                debug!("relay {short}: peer never arrived");
                                return;
                            }
                        }
                    }
                };
                info!("relay {short}: paired");
                relay.active.fetch_add(1, Ordering::Relaxed);
                relay.total.fetch_add(1, Ordering::Relaxed);
                let (up, down) = pipe(sock, other, &relay.bytes, &relay.limits).await;
                relay.active.fetch_sub(1, Ordering::Relaxed);
                info!("relay {short}: closed ({up} / {down} bytes)");
                return;
            }
        }
    }
}

/// A side that ends the pipe when it has sent nothing (not even an answer
/// to a ping) for this long.
#[cfg(not(test))]
const IDLE: Duration = Duration::from_secs(120);
#[cfg(test)]
const IDLE: Duration = Duration::from_secs(2);
/// How often each side is pinged; WebSocket clients answer on their own.
#[cfg(not(test))]
const PING_EVERY: Duration = Duration::from_secs(30);
#[cfg(test)]
const PING_EVERY: Duration = Duration::from_millis(400);

async fn pipe(a: WebSocket, b: WebSocket, total: &AtomicU64, limits: &Limits) -> (u64, u64) {
    let (mut a_tx, mut a_rx) = a.split();
    let (mut b_tx, mut b_rx) = b.split();
    // The session's own limit covers both directions.
    let session = Bucket::default();
    let (up, down) = (AtomicU64::new(0), AtomicU64::new(0));
    {
        let ab = forward(&mut a_rx, &mut b_tx, &up, total, limits, &session);
        let ba = forward(&mut b_rx, &mut a_tx, &down, total, limits, &session);
        // When either direction ends (closed, an error, or its side went
        // quiet), the whole pipe ends.
        tokio::select! {
            _ = ab => {}
            _ = ba => {}
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(a_tx.close(), b_tx.close());
    })
    .await;
    (up.into_inner(), down.into_inner())
}

/// Copy frames from `rx` to `tx` and ping `tx`'s side. Ends when `rx`'s side
/// closes or sends nothing for [`IDLE`] (its answers to the other
/// direction's pings count).
async fn forward(
    rx: &mut SplitStream<WebSocket>,
    tx: &mut SplitSink<WebSocket, Message>,
    n: &AtomicU64,
    total: &AtomicU64,
    limits: &Limits,
    session: &Bucket,
) {
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last = tokio::time::Instant::now();
    loop {
        tokio::select! {
            m = rx.next() => {
                let Some(Ok(m)) = m else { return };
                last = tokio::time::Instant::now();
                match m {
                    Message::Binary(d) => {
                        n.fetch_add(d.len() as u64, Ordering::Relaxed);
                        total.fetch_add(d.len() as u64, Ordering::Relaxed);
                        limits.wait(session, d.len() as u64).await;
                        if tx.send(Message::Binary(d)).await.is_err() {
                            return;
                        }
                    }
                    Message::Close(_) => return,
                    _ => {}
                }
            }
            _ = ping.tick() => {
                if tx.send(Message::Ping(Default::default())).await.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep_until(last + IDLE) => return,
        }
    }
}

#[cfg(test)]
mod tests_support {
    use super::*;
    use std::time::Instant;
    use tether_proto::transport::{ws_connect, FrameSink, FrameStream};

    pub async fn server() -> (crate::Shared, SocketAddr) {
        let st = crate::test_state();
        let app = axum::Router::new().route("/ws/relay", axum::routing::get(ws_handler)).with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
        (st, addr)
    }

    pub async fn side(st: &crate::Shared, addr: SocketAddr, session: &str, role: &str) -> (FrameSink, FrameStream) {
        let t = tether_proto::relay_token::issue_for(&st.cfg.relay_secret, "main", &format!("{session}:{role}"), crate::now(), 120);
        ws_connect(&format!("ws://{addr}/ws/relay?t={t}")).await.unwrap()
    }

    pub async fn active_becomes(st: &crate::Shared, n: u64, within: Duration) -> bool {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if st.relay.active.load(Ordering::Relaxed) == n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        st.relay.active.load(Ordering::Relaxed) == n
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::*;
    use super::*;

    /// One side leaves and the other never answers the close: the pipe still ends.
    #[tokio::test]
    async fn one_side_gone_ends_the_pipe() {
        let (st, addr) = server().await;
        let h = side(&st, addr, "session-one-side", "h").await;
        let _c = side(&st, addr, "session-one-side", "c").await;
        assert!(active_becomes(&st, 1, Duration::from_secs(3)).await, "paired");
        drop(h);
        assert!(active_becomes(&st, 0, Duration::from_secs(3)).await, "the pipe lives on after one side left");
    }

    /// Neither side sends nor answers pings: the pipe ends after the idle time.
    #[tokio::test]
    async fn dead_sides_time_out() {
        let (st, addr) = server().await;
        let _h = side(&st, addr, "session-dead-sides", "h").await;
        let _c = side(&st, addr, "session-dead-sides", "c").await;
        assert!(active_becomes(&st, 1, Duration::from_secs(3)).await, "paired");
        assert!(active_becomes(&st, 0, Duration::from_secs(10)).await, "a dead pipe never ends");
    }

    /// Two live apps (reading, so they answer pings) that say nothing for a
    /// while stay connected, and data still goes through.
    #[tokio::test]
    async fn quiet_live_sides_stay() {
        let (st, addr) = server().await;
        let (mut hs, mut hr) = side(&st, addr, "session-quiet-live", "h").await;
        let (cs, mut cr) = side(&st, addr, "session-quiet-live", "c").await;
        assert!(active_becomes(&st, 1, Duration::from_secs(3)).await, "paired");
        let got = tokio::spawn(async move { cr.next().await.map(|r| r.unwrap()) });
        let hold = tokio::spawn(async move { while let Some(Ok(_)) = hr.next().await {} });
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(st.relay.active.load(Ordering::Relaxed), 1, "a quiet live session was cut");
        hs.send(b"hello".to_vec()).await.unwrap();
        assert_eq!(tokio::time::timeout(Duration::from_secs(3), got).await.unwrap().unwrap(), Some(b"hello".to_vec()));
        drop((hs, cs));
        hold.abort();
    }
}

#[cfg(test)]
mod pairing_tests {
    use super::tests_support::*;
    use super::*;

    /// Both sides of many sessions arriving at the same moment all pair.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn simultaneous_arrivals_pair() {
        let (st, addr) = server().await;
        let n = 60;
        let mut joins = Vec::new();
        for i in 0..n {
            for role in ["h", "c"] {
                let st = st.clone();
                joins.push(tokio::spawn(async move { side(&st, addr, &format!("session-race-{i:04}"), role).await }));
            }
        }
        let mut socks = Vec::new();
        for j in joins {
            socks.push(j.await.unwrap());
        }
        assert!(active_becomes(&st, n, Duration::from_secs(5)).await, "only {} of {n} paired", st.relay.active.load(Ordering::Relaxed));
        drop(socks);
    }
}
