//! Rendezvous: devices keep a WebSocket open here; controllers ask for a
//! session and the server tells the host to meet them on the relay.

use crate::{db::RegisterOutcome, Shared};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::HeaderMap,
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};
use tether_proto::{
    msg::Permissions,
    relay_token,
    rendezvous::{ConnectResult, Controller, FromServer, RelayInfo, Strategy, ToServer},
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const RELAY_TTL: u64 = 120;
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

struct Online {
    conn: u64,
    tx: mpsc::UnboundedSender<FromServer>,
    pubkey: Vec<u8>,
    direct_addrs: Vec<String>,
    ip: String,
}

struct Pending {
    ctl: mpsc::UnboundedSender<FromServer>,
    req: u32,
    relay: RelayInfo,
    host_id: String,
}

#[derive(Default)]
pub struct Hub {
    online: Mutex<HashMap<String, Online>>,
    pending: Mutex<HashMap<String, Pending>>,
    next_conn: AtomicU64,
}

impl Hub {
    pub fn online_count(&self) -> usize {
        self.online.lock().unwrap().len()
    }
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = crate::client_ip(&headers, peer);
    let base = crate::base_url(&st, &headers);
    ws.max_message_size(1 << 20).on_upgrade(move |sock| async move {
        if let Err(e) = handle(st, sock, ip, base).await {
            debug!("rendezvous connection ended: {e:#}");
        }
    })
}

/// Per-connection identity once registered.
struct Me {
    id: Option<String>,
    pubkey: Option<Vec<u8>>,
    name: String,
}

async fn handle(st: Shared, sock: WebSocket, ip: String, base: String) -> anyhow::Result<()> {
    let conn = st.hub.next_conn.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = sock.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<FromServer>();
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let Ok(b) = tether_proto::encode(&m) else { continue };
            if sink.send(Message::Binary(b.into())).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let mut me = Me { id: None, pubkey: None, name: String::new() };
    let result = async {
        loop {
            let msg = match tokio::time::timeout(Duration::from_secs(90), stream.next()).await {
                Err(_) => anyhow::bail!("idle timeout"),
                Ok(None) => break,
                Ok(Some(m)) => m?,
            };
            let bytes = match msg {
                Message::Binary(b) => b,
                Message::Close(_) => break,
                _ => continue,
            };
            let m: ToServer = match tether_proto::decode(&bytes) {
                Ok(m) => m,
                Err(e) => {
                    let _ = tx.send(FromServer::Error(format!("bad message: {e}")));
                    continue;
                }
            };
            on_message(&st, conn, &tx, &mut me, &ip, &base, m)?;
        }
        Ok(())
    }
    .await;

    if let Some(id) = &me.id {
        let mut online = st.hub.online.lock().unwrap();
        if online.get(id).is_some_and(|o| o.conn == conn) {
            online.remove(id);
            info!("device {id} offline");
        }
    }
    drop(tx);
    let _ = writer.await;
    result
}

fn on_message(
    st: &Shared,
    conn: u64,
    tx: &mpsc::UnboundedSender<FromServer>,
    me: &mut Me,
    ip: &str,
    base: &str,
    m: ToServer,
) -> anyhow::Result<()> {
    match m {
        ToServer::Register { uuid, secret, pubkey, hostname, os, username, version, direct_addrs, account_token: _ } => {
            if uuid.is_empty() || uuid.len() > 64 || secret.len() < 16 || pubkey.len() != 32 {
                let _ = tx.send(FromServer::Error("invalid registration".into()));
                return Ok(());
            }
            match st.db.register(&uuid, &secret, &pubkey, &hostname, &os, &username, &version, ip)? {
                RegisterOutcome::BadSecret => {
                    warn!("register with wrong secret for uuid {uuid} from {ip}");
                    let _ = tx.send(FromServer::Error("device secret mismatch".into()));
                }
                RegisterOutcome::Ok(dev) => {
                    info!("device {} online ({hostname}, {os}) from {ip}", dev.id);
                    me.id = Some(dev.id.clone());
                    me.pubkey = Some(pubkey.clone());
                    me.name = hostname;
                    let old = st.hub.online.lock().unwrap().insert(
                        dev.id.clone(),
                        Online { conn, tx: tx.clone(), pubkey, direct_addrs, ip: ip.to_string() },
                    );
                    if let Some(old) = old {
                        let _ = old.tx.send(FromServer::Error("replaced by a newer connection".into()));
                    }
                    let _ = tx.send(FromServer::Registered {
                        id: dev.id,
                        strategy: Strategy::default(),
                        account: None,
                        server_version: env!("CARGO_PKG_VERSION").into(),
                    });
                }
            }
        }
        ToServer::Hello { name, .. } => {
            me.name = name;
            let _ = tx.send(FromServer::HelloOk { account: None });
        }
        ToServer::Ping(n) => {
            let _ = tx.send(FromServer::Pong(n));
        }
        ToServer::Connect { req, target, kind } => {
            let Some(target) = tether_proto::id::normalize(&target) else {
                let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::NotFound });
                return Ok(());
            };
            if me.id.as_deref() == Some(target.as_str()) {
                let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::Denied("that is this device".into()) });
                return Ok(());
            }
            let online = st.hub.online.lock().unwrap();
            let Some(host) = online.get(&target) else {
                drop(online);
                let result = if st.db.exists(&target)? { ConnectResult::Offline } else { ConnectResult::NotFound };
                let _ = tx.send(FromServer::ConnectResult { req, result });
                return Ok(());
            };
            let session = tether_proto::crypto::random_token();
            let now = crate::now();
            let url = format!("{base}/ws/relay");
            let host_relay =
                RelayInfo { url: url.clone(), token: relay_token::issue(&st.cfg.relay_secret, &format!("{session}:h"), now, RELAY_TTL) };
            let ctl_relay = RelayInfo { url, token: relay_token::issue(&st.cfg.relay_secret, &format!("{session}:c"), now, RELAY_TTL) };
            let _ = host.tx.send(FromServer::Incoming {
                session: session.clone(),
                relay: host_relay,
                controller: Controller { id: me.id.clone(), name: me.name.clone(), user: None, ip: ip.to_string() },
                kind,
                perms: Permissions::ALL,
                preauthorized: false,
                controller_pubkey: me.pubkey.clone(),
            });
            drop(online);
            info!("session {}: {:?} -> {target} ({kind:?})", &session[..8], me.id);
            st.hub.pending.lock().unwrap().insert(session.clone(), Pending { ctl: tx.clone(), req, relay: ctl_relay, host_id: target });
            let st2 = st.clone();
            tokio::spawn(async move {
                tokio::time::sleep(ACCEPT_TIMEOUT).await;
                if let Some(p) = st2.hub.pending.lock().unwrap().remove(&session) {
                    let _ = p.ctl.send(FromServer::ConnectResult { req: p.req, result: ConnectResult::Denied("the device did not answer".into()) });
                }
            });
        }
        ToServer::Accepted { session } => {
            let Some(p) = take_pending(st, &session, me) else { return Ok(()) };
            let online = st.hub.online.lock().unwrap();
            let (pubkey, direct_addrs, host_ip) = match online.get(&p.host_id) {
                Some(h) => (h.pubkey.clone(), h.direct_addrs.clone(), Some(h.ip.clone())),
                None => return Ok(()),
            };
            let _ = p.ctl.send(FromServer::ConnectResult {
                req: p.req,
                result: ConnectResult::Ok { session, relay: p.relay, pubkey, direct_addrs, host_public_ip: host_ip },
            });
        }
        ToServer::Rejected { session, reason } => {
            if let Some(p) = take_pending(st, &session, me) {
                let _ = p.ctl.send(FromServer::ConnectResult { req: p.req, result: ConnectResult::Denied(reason) });
            }
        }
        ToServer::Audit(ev) => {
            debug!("audit from {:?}: {ev:?}", me.id);
        }
        ToServer::ChangeId { .. } | ToServer::SetAccount { .. } => {
            let _ = tx.send(FromServer::Error("not available yet".into()));
        }
    }
    Ok(())
}

/// Only the host the session was meant for can answer it.
fn take_pending(st: &Shared, session: &str, me: &Me) -> Option<Pending> {
    let mut pending = st.hub.pending.lock().unwrap();
    match pending.get(session) {
        Some(p) if me.id.as_deref() == Some(p.host_id.as_str()) => pending.remove(session),
        _ => None,
    }
}
