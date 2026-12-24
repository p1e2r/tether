//! Rendezvous: devices keep a WebSocket open here; controllers ask for a
//! session and the server tells the host to meet them on the relay.
//!
//! The same connection carries the account features: logging the app in to
//! an account (the device is then managed by that user), changing the
//! device's ID, and the audit events the host reports.

use crate::{
    access::{self, Decision},
    actions::Actor,
    auth,
    db::{NewAudit, RegisterOutcome, TokenKind},
    login, policy, AppState, Shared,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tether_proto::{
    book::BookReply,
    msg::{Permissions, SessionKind},
    relay_token,
    rendezvous::{AuditEvent, ConnectResult, Controller, FromServer, LoginResult, RelayInfo, SsoBegin, SsoButton, Strategy, ToServer},
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const RELAY_TTL: u64 = 120;
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Messages queued for one connection; a client that lets more pile up
/// (it doesn't read them) is dropped.
const OUTBOX: usize = 256;
/// Direct (LAN) addresses kept from a device's registration.
const MAX_DIRECT_ADDRS: usize = 16;
/// Device and app names, in characters.
const MAX_NAME: usize = 128;
/// New devices registered from one address, per [`NEW_DEVICES_WINDOW`].
const NEW_DEVICES_PER_IP: usize = 100;
const NEW_DEVICES_WINDOW: u64 = 600;
/// Session requests per connection per minute, and per address per
/// [`CONNECTS_WINDOW`] (each refused one is an audit entry).
const CONNECTS_PER_CONN: usize = 20;
const CONNECTS_PER_IP: usize = 200;
const CONNECTS_WINDOW: u64 = 600;
/// Session requests waiting for one device's answer at once, and in all.
const MAX_PENDING_PER_TARGET: usize = 8;
const MAX_PENDING: usize = 50_000;
/// Online-status questions per connection per minute (the app asks every 30 s).
const QUERIES_PER_MINUTE: usize = 30;
/// Running sessions one device can have listed, and in all.
const MAX_LIVE_PER_HOST: usize = 64;
const MAX_LIVE: usize = 10_000;
/// Hole-punching addresses passed on per side.
const MAX_PUNCH_ADDRS: usize = 8;

/// The queue of messages to one connection. Bounded: when it is full the
/// connection is told to end (see `handle`).
#[derive(Clone)]
pub struct Outbox {
    tx: mpsc::Sender<FromServer>,
    full: Arc<tokio::sync::Notify>,
}

impl Outbox {
    fn new() -> (Self, mpsc::Receiver<FromServer>) {
        let (tx, rx) = mpsc::channel(OUTBOX);
        (Outbox { tx, full: Arc::default() }, rx)
    }

    /// Queue a message; false if the connection is gone or its queue is full
    /// (then the connection ends).
    fn send(&self, m: FromServer) -> bool {
        match self.tx.try_send(m) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.full.notify_one();
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    fn same_channel(&self, other: &Outbox) -> bool {
        self.tx.same_channel(&other.tx)
    }
}

/// The account a connection is logged in to (through a device-login token).
#[derive(Debug, Clone)]
pub struct Account {
    pub user_id: i64,
    pub name: String,
    pub token_id: i64,
}

/// Things the console asks a device's connection to do.
pub enum Ctl {
    /// An admin gave the device a new ID.
    Renamed(String),
    /// The account changed (token revoked, user disabled or deleted).
    Account(Option<Account>),
    /// The device was disabled or deleted.
    Disconnect(String),
}

struct Online {
    conn: u64,
    tx: Outbox,
    ctl: mpsc::UnboundedSender<Ctl>,
    pubkey: Vec<u8>,
    direct_addrs: Vec<String>,
    ip: String,
    account: Option<Account>,
    /// The strategy last sent to it (to push only real changes).
    strategy: Strategy,
}

/// Who asked for a session, kept until the host answers.
#[derive(Clone)]
struct Asker {
    controller: Controller,
    kind: SessionKind,
    /// Why access control let them in, for the audit log.
    why: String,
    /// The relay the session was sent through.
    relay: String,
}

struct Pending {
    ctl: Outbox,
    req: u32,
    relay: RelayInfo,
    host_id: String,
    asker: Asker,
    /// The asker's app takes part in hole punching (it asked `PunchInfo`).
    ctl_punch: bool,
}

/// A session that is running (the host reported its start).
#[derive(Debug, Clone, Serialize)]
pub struct LiveSession {
    pub session: String,
    pub host_id: String,
    pub host_name: String,
    pub controller_id: Option<String>,
    pub controller_name: String,
    /// The controller's account, if it was logged in.
    pub user: Option<String>,
    pub ip: String,
    pub kind: String,
    /// Straight over the local network, not through this server's relay.
    pub direct: bool,
    /// The relay it was sent through ("This server" or a relay node's name).
    pub relay: String,
    pub started: u64,
}

#[derive(Default)]
pub struct Hub {
    online: Mutex<HashMap<String, Online>>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Sessions the host accepted, until it reports the start (or a while passes).
    accepted: Mutex<HashMap<String, AcceptedSession>>,
    live: Mutex<HashMap<String, LiveSession>>,
    /// Accepted sessions whose two sides may swap addresses for hole punching.
    punch: Mutex<HashMap<String, PunchPair>>,
    next_conn: AtomicU64,
    /// Addresses the STUN port answered lately (see `stun::Seen`).
    pub stun_seen: Arc<crate::stun::Seen>,
}

/// A session its host accepted, until the host reports that it started.
struct AcceptedSession {
    asker: Asker,
    /// The device that accepted it: only it may report the start.
    host_id: String,
    at: u64,
}

/// The two sides of a session, for passing on `Punch` messages once each.
struct PunchPair {
    host: Outbox,
    ctl: Outbox,
    /// Older apps don't know the `Punch` message: never sent to them.
    host_punch: bool,
    ctl_punch: bool,
    host_sent: bool,
    ctl_sent: bool,
    at: u64,
    /// Each side's address as the rendezvous sees it.
    host_ip: String,
    ctl_ip: String,
}

/// How long after the host accepts the two sides may swap addresses.
const PUNCH_WINDOW: u64 = 60;

pub fn kind_name(k: SessionKind) -> &'static str {
    match k {
        SessionKind::Control => "control",
        SessionKind::View => "view",
        SessionKind::FileTransfer => "file transfer",
        SessionKind::Tunnel => "tunnel",
        SessionKind::Terminal => "terminal",
        SessionKind::Camera => "camera",
    }
}

impl Hub {
    pub fn online_count(&self) -> usize {
        self.online.lock().unwrap().len()
    }

    pub fn is_online(&self, id: &str) -> bool {
        self.online.lock().unwrap().contains_key(id)
    }

    /// The account each online device is logged in to.
    pub fn online_accounts(&self) -> HashMap<String, Option<String>> {
        self.online.lock().unwrap().iter().map(|(id, o)| (id.clone(), o.account.as_ref().map(|a| a.name.clone()))).collect()
    }

    pub fn live_sessions(&self) -> Vec<LiveSession> {
        let mut v: Vec<LiveSession> = self.live.lock().unwrap().values().cloned().collect();
        v.sort_by(|a, b| b.started.cmp(&a.started));
        v
    }

    pub fn live_session(&self, session: &str) -> Option<LiveSession> {
        self.live.lock().unwrap().get(session).cloned()
    }

    /// Ask the host to end a session. False if the host isn't connected.
    pub fn kill(&self, session: &str) -> bool {
        let Some(l) = self.live_session(session) else { return false };
        let online = self.online.lock().unwrap();
        match online.get(&l.host_id) {
            Some(h) => h.tx.send(FromServer::Kill { session: session.to_string() }),
            None => false,
        }
    }

    /// A device got a new ID (from the console): move it and tell it.
    pub fn renamed(&self, old: &str, new: &str) {
        let mut online = self.online.lock().unwrap();
        if let Some(o) = online.remove(old) {
            let _ = o.ctl.send(Ctl::Renamed(new.to_string()));
            online.insert(new.to_string(), o);
        }
        drop(online);
        for l in self.live.lock().unwrap().values_mut() {
            if l.host_id == old {
                l.host_id = new.to_string();
            }
        }
    }

    pub fn disconnect(&self, id: &str, reason: &str) {
        if let Some(o) = self.online.lock().unwrap().get(id) {
            let _ = o.ctl.send(Ctl::Disconnect(reason.to_string()));
        }
    }

    /// Tell the apps logged in as these users that their address books
    /// changed (`book` None: which books they can see changed).
    pub fn books_changed(&self, users: &[i64], book: Option<i64>) {
        for o in self.online.lock().unwrap().values() {
            if o.account.as_ref().is_some_and(|a| users.contains(&a.user_id)) {
                let _ = o.tx.send(FromServer::BooksChanged { book });
            }
        }
    }

    /// Log out devices using a token (it was revoked), or any token of a user
    /// (`token` None: the user was disabled or deleted).
    pub fn drop_account(&self, user_id: i64, token: Option<i64>) {
        for o in self.online.lock().unwrap().values() {
            if let Some(a) = &o.account {
                if a.user_id == user_id && token.is_none_or(|t| t == a.token_id) {
                    let _ = o.ctl.send(Ctl::Account(None));
                }
            }
        }
    }
}

/// Send every online device its effective strategy if it changed. Called
/// after anything that can change one (strategies, groups, owners, logins).
pub fn push_strategies(st: &AppState) {
    let ids: Vec<String> = st.hub.online.lock().unwrap().keys().cloned().collect();
    let mut fresh = Vec::with_capacity(ids.len());
    for id in ids {
        match st.db.effective_strategy(&id) {
            Ok(s) => fresh.push((id, s)),
            Err(e) => warn!("strategy for {id}: {e:#}"),
        }
    }
    let mut online = st.hub.online.lock().unwrap();
    for (id, s) in fresh {
        if let Some(o) = online.get_mut(&id) {
            if o.strategy != s {
                debug!("strategy for {id} changed");
                o.strategy = s.clone();
                let _ = o.tx.send(FromServer::StrategyUpdate(s));
            }
        }
    }
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = crate::client_ip(&headers, peer);
    if st.blocklist.blocked(&ip) {
        debug!("rendezvous: refused {ip} (blocklist)");
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }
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
    account: Option<Account>,
    /// A browser at `/web/` (`WebHello`): it may only connect out.
    web: bool,
    /// The app asked `PunchInfo`, so it understands `Punch` messages.
    punch: bool,
}

enum Flow {
    Continue,
    /// Close the connection (after the messages already queued).
    Close,
}

async fn handle(st: Shared, sock: WebSocket, ip: String, base: String) -> anyhow::Result<()> {
    let conn = st.hub.next_conn.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = sock.split();
    let (tx, mut rx) = Outbox::new();
    let full = tx.full.clone();
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Ctl>();
    // Told when the connection ends: other connections may still hold a copy
    // of `tx` for a while (a pending session), so don't wait for them.
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    let mut writer = tokio::spawn(async move {
        loop {
            let m = tokio::select! {
                m = rx.recv() => match m {
                    Some(m) => m,
                    None => break,
                },
                _ = &mut done_rx => {
                    // Send what is queued, then close.
                    rx.close();
                    while let Ok(m) = rx.try_recv() {
                        let Ok(b) = tether_proto::encode(&m) else { continue };
                        if sink.send(Message::Binary(b.into())).await.is_err() {
                            break;
                        }
                    }
                    break;
                }
            };
            let Ok(b) = tether_proto::encode(&m) else { continue };
            if sink.send(Message::Binary(b.into())).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
    let stalled = std::sync::atomic::AtomicBool::new(false);
    let result = async {
        loop {
            let msg = tokio::select! {
                m = tokio::time::timeout(Duration::from_secs(90), stream.next()) => match m {
                    Err(_) => anyhow::bail!("idle timeout"),
                    Ok(None) => break,
                    Ok(Some(m)) => m?,
                },
                Some(c) = ctl_rx.recv() => {
                    if let Flow::Close = on_ctl(&tx, &mut me, c) {
                        break;
                    }
                    continue;
                }
                _ = full.notified() => {
                    stalled.store(true, Ordering::Relaxed);
                    anyhow::bail!("it doesn't read its messages");
                }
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
            if let Flow::Close = on_message(&st, conn, &tx, &ctl_tx, &mut me, &ip, &base, m)? {
                break;
            }
        }
        Ok(())
    }
    .await;

    if let Some(id) = &me.id {
        went_offline(&st, conn, id);
    }
    drop(tx);
    let _ = done_tx.send(());
    // A client that stopped reading gets no more time.
    if stalled.load(Ordering::Relaxed) || tokio::time::timeout(Duration::from_secs(10), &mut writer).await.is_err() {
        writer.abort();
    }
    result
}

/// The device `id` on connection `conn` is gone (unless a newer connection
/// took its place).
fn went_offline(st: &Shared, conn: u64, id: &str) {
    let mut online = st.hub.online.lock().unwrap();
    if online.get(id).is_some_and(|o| o.conn == conn) {
        online.remove(id);
        info!("device {id} offline");
        drop(online);
        // Sessions it hosted can't be reported or ended from here any more.
        st.hub.live.lock().unwrap().retain(|_, l| l.host_id != *id);
        let _ = st.db.touch_device(id);
    }
}

fn on_ctl(tx: &Outbox, me: &mut Me, c: Ctl) -> Flow {
    match c {
        Ctl::Renamed(id) => {
            me.id = Some(id.clone());
            let _ = tx.send(FromServer::IdChanged { id });
        }
        Ctl::Account(a) => {
            let account = a.as_ref().map(|a| a.name.clone());
            me.account = a;
            let _ = tx.send(FromServer::Account { account });
        }
        Ctl::Disconnect(reason) => {
            let _ = tx.send(FromServer::Error(reason));
            return Flow::Close;
        }
    }
    Flow::Continue
}

/// Who presents a device-login token.
#[derive(Clone, Copy)]
enum Presenter<'a> {
    /// A connection registered as this device.
    Device(&'a str),
    /// A connection that only said `Hello`, from this address.
    Hello(&'a str),
}

/// Look up a device-login token and bind the device to its account.
fn bind_account(st: &Shared, who: Presenter, token: &str) -> Option<Account> {
    let (tok, user) = st.db.check_token(&auth::hash_token(token), TokenKind::Device).ok()??;
    if crate::login::device_login_expired(st, &tok, &user) {
        crate::login::end_expired_device_login(st, &tok, &user);
        return None;
    }
    let device_id = match who {
        Presenter::Device(d) => Some(d),
        Presenter::Hello(ip) => {
            // A login made in the app belongs to the device it was made on.
            // Another app process on that computer (it says Hello while the
            // host process is registered) may use it: it comes from the
            // same address as that device's own connection.
            if let Some(dev) = tok.device_id.as_deref() {
                let here = st.hub.online.lock().unwrap().get(dev).is_some_and(|o| o.ip == ip);
                if !here {
                    debug!("device login of {dev} presented by another connection from {ip}: refused");
                    return None;
                }
            }
            None
        }
    };
    if let Some(dev) = device_id {
        // A login belongs to the device it was made on.
        if tok.device_id.as_deref().is_some_and(|d| d != dev) {
            return None;
        }
        if tok.device_id.is_none() {
            let _ = st.db.set_token_device(tok.id, dev);
        }
        let _ = st.db.set_device_owner(dev, Some(user.id));
    }
    Some(Account { user_id: user.id, name: user.name, token_id: tok.id })
}

fn set_online_account(st: &Shared, me: &Me) {
    if let Some(id) = &me.id {
        if let Some(o) = st.hub.online.lock().unwrap().get_mut(id) {
            o.account = me.account.clone();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn on_message(
    st: &Shared,
    conn: u64,
    tx: &Outbox,
    ctl: &mpsc::UnboundedSender<Ctl>,
    me: &mut Me,
    ip: &str,
    base: &str,
    m: ToServer,
) -> anyhow::Result<Flow> {
    if me.web && !matches!(m, ToServer::Ping(_) | ToServer::Connect { .. }) {
        let _ = tx.send(FromServer::Error("not for a web browser's connection".into()));
        return Ok(Flow::Close);
    }
    match m {
        ToServer::Register { uuid, secret, pubkey, hostname, os, username, version, direct_addrs, account_token } => {
            if uuid.is_empty() || uuid.len() > 64 || secret.len() < 16 || secret.len() > 256 || pubkey.len() != 32 {
                let _ = tx.send(FromServer::Error("invalid registration".into()));
                return Ok(Flow::Close);
            }
            // Each new uuid is a new device row: limited per address.
            if !st.db.uuid_known(&uuid)? && !st.throttle.allow(&format!("new-device:{ip}"), NEW_DEVICES_PER_IP, NEW_DEVICES_WINDOW, crate::now()) {
                warn!("too many new devices from {ip}: registration refused");
                let _ = tx.send(FromServer::Error("Too many new devices from this address; try again in a few minutes".into()));
                return Ok(Flow::Close);
            }
            let hostname = cut(&hostname, MAX_NAME);
            let direct_addrs = clean_direct_addrs(direct_addrs);
            match st.db.register(&uuid, &secret, &pubkey, &hostname, &os, &username, &version, ip)? {
                RegisterOutcome::BadSecret => {
                    warn!("register with wrong secret for uuid {uuid} from {ip}");
                    let _ = tx.send(FromServer::Error("device secret mismatch".into()));
                }
                RegisterOutcome::Ok(dev) if dev.disabled => {
                    info!("disabled device {} tried to register from {ip}", dev.id);
                    let _ = tx.send(FromServer::Error("this device is disabled on the server".into()));
                    return Ok(Flow::Close);
                }
                RegisterOutcome::Ok(dev) => {
                    info!("device {} online ({hostname}, {}) from {ip}", dev.id, cut(&os, 32));
                    // Registering again as another device: the first one is
                    // no longer online on this connection.
                    if let Some(prev) = me.id.as_deref().filter(|p| *p != dev.id) {
                        went_offline(st, conn, prev);
                    }
                    me.id = Some(dev.id.clone());
                    me.pubkey = Some(pubkey.clone());
                    me.name = hostname;
                    me.account = account_token.as_deref().and_then(|t| bind_account(st, Presenter::Device(&dev.id), t));
                    let strategy = st.db.effective_strategy(&dev.id).unwrap_or_default();
                    let old = st.hub.online.lock().unwrap().insert(
                        dev.id.clone(),
                        Online {
                            conn,
                            tx: tx.clone(),
                            ctl: ctl.clone(),
                            pubkey,
                            direct_addrs,
                            ip: ip.to_string(),
                            account: me.account.clone(),
                            strategy: strategy.clone(),
                        },
                    );
                    if let Some(old) = old.filter(|o| o.conn != conn) {
                        let _ = old.tx.send(FromServer::Error("replaced by a newer connection".into()));
                    }
                    let _ = tx.send(FromServer::Registered {
                        id: dev.id,
                        strategy,
                        account: me.account.as_ref().map(|a| a.name.clone()),
                        server_version: env!("CARGO_PKG_VERSION").into(),
                    });
                }
            }
        }
        ToServer::Hello { name, account_token } => {
            me.name = cut(&name, MAX_NAME);
            let who = match me.id.as_deref() {
                Some(id) => Presenter::Device(id),
                None => Presenter::Hello(ip),
            };
            me.account = account_token.as_deref().and_then(|t| bind_account(st, who, t));
            let _ = tx.send(FromServer::HelloOk { account: me.account.as_ref().map(|a| a.name.clone()) });
        }
        ToServer::WebHello { ticket, pubkey } => {
            // Only as a connection's first and only hello.
            if me.id.is_some() || !me.name.is_empty() || pubkey.len() != 32 || ticket.len() > 128 {
                let _ = tx.send(FromServer::Error("invalid web hello".into()));
                return Ok(Flow::Close);
            }
            match crate::webclient::redeem(st, &ticket) {
                Ok(account) => {
                    me.web = true;
                    me.name = "Web browser".into();
                    me.pubkey = Some(pubkey);
                    me.account = account;
                    let _ = tx.send(FromServer::HelloOk { account: me.account.as_ref().map(|a| a.name.clone()) });
                }
                Err(e) => {
                    let _ = tx.send(FromServer::Error(e));
                    return Ok(Flow::Close);
                }
            }
        }
        ToServer::Ping(n) => {
            let _ = tx.send(FromServer::Pong(n));
        }
        ToServer::Connect { req, target, kind } if !connect_allowed(st, conn, me, ip) => {
            let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::Denied("Too many attempts from this address; wait a few minutes".into()) });
            let _ = (target, kind);
        }
        ToServer::Connect { req, target, kind } => connect(st, tx, me, ip, base, req, target, kind)?,
        ToServer::Accepted { session } => {
            let Some(p) = take_pending(st, &session, me) else { return Ok(Flow::Continue) };
            let online = st.hub.online.lock().unwrap();
            let (pubkey, direct_addrs, host_ip) = match online.get(&p.host_id) {
                // TETHER_ALWAYS_USE_RELAY: no addresses for a direct path.
                Some(h) if st.cfg.always_relay => (h.pubkey.clone(), vec![], None),
                Some(h) => (h.pubkey.clone(), h.direct_addrs.clone(), Some(h.ip.clone())),
                None => return Ok(Flow::Continue),
            };
            drop(online);
            let why = if p.asker.why.is_empty() { String::new() } else { format!("allowed: {}", p.asker.why) };
            conn_audit(st, "accepted", &p.host_id, &p.asker, &session, &why);
            {
                let now = crate::now();
                let mut acc = st.hub.accepted.lock().unwrap();
                acc.retain(|_, a| now.saturating_sub(a.at) < 600);
                acc.insert(session.clone(), AcceptedSession { asker: p.asker.clone(), host_id: p.host_id.clone(), at: now });
            }
            {
                let now = crate::now();
                let mut punch = st.hub.punch.lock().unwrap();
                punch.retain(|_, p| now.saturating_sub(p.at) < PUNCH_WINDOW);
                if st.cfg.always_relay {
                    // TETHER_ALWAYS_USE_RELAY: tell both sides not to wait for addresses.
                    if me.punch {
                        let _ = tx.send(FromServer::Punch { session: session.clone(), addrs: vec![] });
                    }
                    if p.ctl_punch {
                        let _ = p.ctl.send(FromServer::Punch { session: session.clone(), addrs: vec![] });
                    }
                } else if me.punch && p.ctl_punch {
                    punch.insert(
                        session.clone(),
                        PunchPair {
                            host: tx.clone(),
                            ctl: p.ctl.clone(),
                            host_punch: true,
                            ctl_punch: true,
                            host_sent: false,
                            ctl_sent: false,
                            at: now,
                            host_ip: ip.to_string(),
                            ctl_ip: p.asker.controller.ip.clone(),
                        },
                    );
                } else if me.punch {
                    // An older controller: tell the host not to wait for it.
                    let _ = tx.send(FromServer::Punch { session: session.clone(), addrs: vec![] });
                } else if p.ctl_punch {
                    // An older host, or one with punching off that never asked.
                    let _ = p.ctl.send(FromServer::Punch { session: session.clone(), addrs: vec![] });
                }
            }
            let _ = p.ctl.send(FromServer::ConnectResult {
                req: p.req,
                result: ConnectResult::Ok { session, relay: p.relay, pubkey, direct_addrs, host_public_ip: host_ip },
            });
        }
        ToServer::PunchInfo { req } => {
            me.punch = true;
            let stun = if st.cfg.always_relay { None } else { st.cfg.stun_public.clone() };
            let _ = tx.send(FromServer::PunchInfo { req, stun });
        }
        ToServer::Punch { session, addrs } => pass_punch(st, tx, session, addrs),
        ToServer::QueryOnline { ids } => {
            if !st.throttle.allow(&format!("query-online:{conn}"), QUERIES_PER_MINUTE, 60, crate::now()) {
                return Ok(Flow::Continue);
            }
            // Registered devices only, so the list can't be read anonymously.
            let online = st.hub.online.lock().unwrap();
            let ids = if me.id.is_none() { Vec::new() } else { ids.into_iter().take(200).filter(|id| online.contains_key(id)).collect() };
            let _ = tx.send(FromServer::Online { ids });
        }
        ToServer::Rejected { session, reason } => {
            if let Some(p) = take_pending(st, &session, me) {
                conn_audit(st, "rejected", &p.host_id, &p.asker, &session, &reason);
                let _ = p.ctl.send(FromServer::ConnectResult { req: p.req, result: ConnectResult::Denied(reason) });
            }
        }
        ToServer::Audit(ev) => {
            let Some(id) = me.id.clone() else { return Ok(Flow::Continue) };
            // A device can't flood the log.
            if !st.throttle.allow(&format!("audit:{conn}"), 300, 60, crate::now()) {
                debug!("audit from {id}: over the limit, dropped");
                return Ok(Flow::Continue);
            }
            match ev {
                AuditEvent::Note { session, note } => controller_note(st, &id, me, ip, &session, &note),
                ev => host_audit(st, &id, &me.name, ev),
            }
        }
        ToServer::ChangeId { new_id } => change_id(st, tx, me, ip, &new_id),
        ToServer::SetAccount { account_token } => {
            let Some(id) = me.id.clone() else {
                let _ = tx.send(FromServer::Account { account: None });
                return Ok(Flow::Continue);
            };
            match account_token {
                Some(t) => {
                    me.account = bind_account(st, Presenter::Device(&id), &t);
                }
                None => {
                    // Log out: forget the login token and let the device go.
                    if let Some(a) = me.account.take() {
                        let _ = st.db.delete_token(a.token_id);
                        if st.db.device(&id).ok().flatten().is_some_and(|d| d.owner == Some(a.user_id)) {
                            let _ = st.db.set_device_owner(&id, None);
                        }
                        st.audit(NewAudit { category: "console", action: "logout".into(), device_id: id.clone(), user: a.name, ip: ip.into(), detail: "app".into(), ..Default::default() });
                    }
                }
            }
            set_online_account(st, me);
            let _ = tx.send(FromServer::Account { account: me.account.as_ref().map(|a| a.name.clone()) });
            // The owner decides the user group's strategy.
            push_strategies(st);
        }
        ToServer::Login { req, username, password, code } => {
            let result = app_login(st, me, ip, &username, &password, code.as_deref());
            set_online_account(st, me);
            let _ = tx.send(FromServer::LoginResult { req, result });
            push_strategies(st);
        }
        ToServer::SsoProviders { req } => {
            let _ = tx.send(FromServer::SsoProviders { req, providers: sso_buttons(st) });
        }
        ToServer::SsoStart { req, provider } => {
            let result = match &me.id {
                None => Err("Sign-in through the browser needs this device to be registered with the server".to_string()),
                Some(id) => {
                    let web = crate::idp::web_base_from_ws(st, base);
                    crate::idp::flow::start_device(st, &provider, id, &me.name, &web)
                        .map(|d| SsoBegin { url: d.url, code: d.code, poll: d.poll, expires_in: d.expires_in })
                }
            };
            let _ = tx.send(FromServer::SsoStarted { req, result });
        }
        ToServer::Assign { req, assign } => {
            let result = match me.id.clone() {
                None => Err("this computer isn't registered with the server yet".to_string()),
                Some(id) if !st.throttle.allow(&format!("assign:{id}"), 10, 600, crate::now()) => {
                    let _ = id;
                    Err("too many tries, wait a few minutes".to_string())
                }
                Some(id) => crate::assign::assign(st, ip, &id, &assign),
            };
            let _ = tx.send(FromServer::Assigned { req, result });
        }
        ToServer::Enroll { token } => {
            let Some(id) = me.id.clone() else { return Ok(Flow::Continue) };
            if st.throttle.allow(&format!("enroll:{id}"), 5, 600, crate::now()) {
                crate::custom::enroll(st, &id, &token);
            }
        }
        ToServer::SsoPoll { req, poll } => {
            let result = sso_poll(st, me, ip, &poll);
            if matches!(result, Some(LoginResult::Ok { .. })) {
                set_online_account(st, me);
                push_strategies(st);
            }
            let _ = tx.send(FromServer::SsoPolled { req, result });
        }
        ToServer::BookList { req } => {
            let reply = match account_user(st, me) {
                Err(e) => BookReply::Failed(e),
                Ok(u) => match policy::books(st, &u) {
                    Ok(v) => BookReply::List(v.iter().map(|(b, r)| policy::info(b, *r)).collect()),
                    Err(e) => BookReply::Failed(e),
                },
            };
            let _ = tx.send(FromServer::BookReply { req, reply });
        }
        ToServer::BookGet { req, book } => {
            let reply = match account_user(st, me).and_then(|u| policy::book(st, &u, book)) {
                Err(e) => BookReply::Failed(e),
                Ok((b, r)) => match st.db.book_content(book) {
                    Ok(content) => BookReply::Book { info: policy::info(&b, r), book: content },
                    Err(e) => BookReply::Failed(crate::actions::internal(e)),
                },
            };
            let _ = tx.send(FromServer::BookReply { req, reply });
        }
        ToServer::BookEdit { req, book, ops } => {
            let reply = match account_user(st, me) {
                Err(e) => BookReply::Failed(e),
                Ok(u) => {
                    let a = Actor { user: &u, ip, via: "app" };
                    match policy::edit_book(st, &a, book, &ops) {
                        Ok((info, book)) => BookReply::Book { info, book },
                        Err(e) => BookReply::Failed(e),
                    }
                }
            };
            let _ = tx.send(FromServer::BookReply { req, reply });
        }
    }
    Ok(Flow::Continue)
}

/// The account this connection is logged in to, freshly loaded.
fn account_user(st: &Shared, me: &Me) -> Result<crate::db::User, String> {
    let a = me.account.as_ref().ok_or("Log in to this server to use its address books")?;
    match st.db.user(a.user_id) {
        Ok(Some(u)) if !u.disabled => Ok(u),
        _ => Err("Your account isn't available any more".into()),
    }
}

/// The app logs in to an account: on success the device is bound to it.
fn app_login(st: &Shared, me: &mut Me, ip: &str, username: &str, password: &str, code: Option<&str>) -> LoginResult {
    if me.id.is_none() {
        return LoginResult::Failed("this device isn't registered with the server yet".into());
    }
    if username.len() > 64 || password.len() > 256 {
        return LoginResult::Failed(login::WRONG.into());
    }
    // Argon2 takes a moment of CPU: keep it off the async worker's hot path.
    let outcome = tokio::task::block_in_place(|| login::full(st, username, password, code, ip, "app"));
    match outcome {
        login::Outcome::Ok(user) => device_bound(st, me, ip, &user, "the app logged in; device bound to the account"),
        login::Outcome::NeedCode(_) => LoginResult::NeedCode,
        login::Outcome::NeedEmailCode(user) => {
            let sent = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(crate::idp::send_code(st, &user, "login", &user.email, ip)));
            match sent {
                Ok(()) => LoginResult::NeedEmailCode { to: crate::idp::mail::mask(&user.email) },
                Err(m) => LoginResult::Failed(m),
            }
        }
        login::Outcome::Failed(m) => LoginResult::Failed(m.into()),
        login::Outcome::Locked => LoginResult::Failed(login::LOCKED.into()),
    }
}

/// A login on this device worked: make its device-login token and bind
/// the device to the account.
fn device_bound(st: &Shared, me: &mut Me, ip: &str, user: &crate::db::User, detail: &str) -> LoginResult {
    let Some(id) = me.id.clone() else { return LoginResult::Failed("this device isn't registered with the server yet".into()) };
    // One login per device: an earlier one on this device is replaced.
    let _ = st.db.delete_device_tokens(&id);
    let (token, hash) = auth::new_token(auth::DEVICE_PREFIX);
    let hint: String = token.chars().take(9).collect();
    let name = if me.name.is_empty() { id.clone() } else { me.name.clone() };
    let token_id = match st.db.create_token(user.id, TokenKind::Device, &name, &hash, &hint, None, Some(&id)) {
        Ok(t) => t,
        Err(e) => return LoginResult::Failed(format!("server error: {e}")),
    };
    let _ = st.db.set_device_owner(&id, Some(user.id));
    me.account = Some(Account { user_id: user.id, name: user.name.clone(), token_id });
    st.audit(NewAudit {
        category: "console",
        action: "device_login".into(),
        device_id: id,
        user: user.name.clone(),
        ip: ip.into(),
        detail: detail.into(),
        ..Default::default()
    });
    LoginResult::Ok { token, account: user.name.clone() }
}

/// The single sign-on buttons.
fn sso_buttons(st: &Shared) -> Vec<SsoButton> {
    st.db
        .providers()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| SsoButton { id: p.slug.clone(), label: p.button(), kind: p.kind.as_str().into() })
        .collect()
}

/// The browser sign-in this device started: still waiting, or its result.
fn sso_poll(st: &Shared, me: &mut Me, ip: &str, poll: &str) -> Option<LoginResult> {
    let Some(id) = me.id.clone() else { return Some(LoginResult::Failed("this device isn't registered with the server yet".into())) };
    let d = match st.db.poll_device_login(&auth::hash_token(poll), &id) {
        Ok(Some(d)) => d,
        Ok(None) => return Some(LoginResult::Failed("This sign-in has ended. Start again.".into())),
        Err(e) => return Some(LoginResult::Failed(format!("server error: {e}"))),
    };
    match d.status.as_str() {
        "pending" => None,
        "done" => {
            // Checked again now: the account may have been disabled since.
            let user = d.user_id.and_then(|u| st.db.user(u).ok().flatten());
            match user {
                Some(u) if !u.disabled => {
                    let pname = st.db.provider(d.provider).ok().flatten().map(|p| p.name).unwrap_or_default();
                    Some(device_bound(st, me, ip, &u, &format!("the app signed in with {pname} through the browser; device bound to the account")))
                }
                _ => Some(LoginResult::Failed("This account is disabled".into())),
            }
        }
        _ => Some(LoginResult::Failed(if d.error.is_empty() { "The sign-in didn't work".into() } else { d.error })),
    }
}

fn change_id(st: &Shared, tx: &Outbox, me: &mut Me, ip: &str, new_id: &str) {
    let fail = |m: &str| {
        let _ = tx.send(FromServer::ChangeIdFailed(m.into()));
    };
    let Some(old) = me.id.clone() else { return fail("this device isn't registered yet") };
    let now = crate::now();
    if !st.throttle.allow(&format!("changeid:{old}"), 5, 3600, now) || !st.throttle.allow(&format!("changeid-ip:{ip}"), 20, 3600, now) {
        return fail("Too many ID changes. Try again in an hour.");
    }
    let new = match auth::validate_new_id(new_id) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    if new == old {
        let _ = tx.send(FromServer::IdChanged { id: new });
        return;
    }
    if let Err(e) = st.db.change_device_id(&old, &new) {
        let msg = e.to_string();
        return fail(if msg.contains("taken") { "That ID is taken" } else { "The server couldn't change the ID" });
    }
    {
        let mut online = st.hub.online.lock().unwrap();
        if let Some(o) = online.remove(&old) {
            online.insert(new.clone(), o);
        }
    }
    for l in st.hub.live.lock().unwrap().values_mut() {
        if l.host_id == old {
            l.host_id = new.clone();
        }
    }
    info!("device {old} is now {new}");
    st.audit(NewAudit {
        category: "console",
        action: "id_change".into(),
        device_id: new.clone(),
        user: me.account.as_ref().map(|a| a.name.clone()).unwrap_or_default(),
        ip: ip.into(),
        detail: format!("{old} → {new} (from the device)"),
        ..Default::default()
    });
    me.id = Some(new.clone());
    let _ = tx.send(FromServer::IdChanged { id: new });
}

/// Session requests are limited per connection and per address (a web
/// browser's more tightly).
fn connect_allowed(st: &Shared, conn: u64, me: &Me, ip: &str) -> bool {
    let now = crate::now();
    if me.web {
        return st.throttle.allow(&format!("web-connect:{ip}"), 30, 600, now);
    }
    st.throttle.allow(&format!("connect:{conn}"), CONNECTS_PER_CONN, 60, now) && st.throttle.allow(&format!("connect-ip:{ip}"), CONNECTS_PER_IP, CONNECTS_WINDOW, now)
}

#[allow(clippy::too_many_arguments)]
fn connect(st: &Shared, tx: &Outbox, me: &Me, ip: &str, base: &str, req: u32, target: String, kind: SessionKind) -> anyhow::Result<()> {
    let mut asker = Asker {
        controller: Controller { id: me.id.clone(), name: me.name.clone(), user: me.account.as_ref().map(|a| a.name.clone()), ip: ip.to_string() },
        kind,
        why: String::new(),
        relay: String::new(),
    };
    let Some(target) = tether_proto::id::normalize(&target) else {
        let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::NotFound });
        return Ok(());
    };
    let deny = |why: &str| {
        conn_audit(st, "denied", &target, &asker, "", why);
        let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::Denied(why.into()) });
    };
    if me.id.as_deref() == Some(target.as_str()) {
        deny("that is this device");
        return Ok(());
    }
    // Access control: the server decides who may reach the device and with
    // which control role, before the device hears of it.
    let Some(facts) = st.db.access_facts(me.account.as_ref().map(|a| a.user_id), &target)? else {
        let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::NotFound });
        return Ok(());
    };
    // As in RustDesk Pro, the devices of a disabled user take no sessions.
    if let Some(owner) = facts.dev.owner {
        if st.db.user(owner)?.is_some_and(|u| u.disabled) {
            deny("that computer's user is disabled on the server");
            return Ok(());
        }
    }
    // A custom client set to one direction.
    if let Some(mine) = me.id.as_deref() {
        if st.db.device_direction(mine)? == crate::custom::Direction::Incoming {
            deny("this app only takes incoming sessions");
            return Ok(());
        }
    }
    if st.db.device_direction(&target)? == crate::custom::Direction::Outgoing {
        deny("that computer doesn't take incoming sessions");
        return Ok(());
    }
    let strategy = st.db.effective_strategy(&target)?;
    let decision =
        access::decide(facts.who.as_ref(), &facts.dev, strategy.require_login == Some(true), strategy.allow_incoming != Some(false), &facts.grants);
    let (granted_perms, _granted, why) = match decision {
        Decision::Deny(why) => {
            deny(&why);
            return Ok(());
        }
        Decision::Allow { perms, granted, why } => (perms, granted, why),
    };
    // The controller's control role: admins and owners get everything,
    // anyone else their role (Default, or Not Logged).
    let full = facts.who.as_ref().is_some_and(|w| w.admin || facts.dev.owner == Some(w.user_id));
    let (role_perms, force) = if full { (Permissions::ALL, Permissions::NONE) } else { st.db.control_role(facts.who.as_ref().map(|w| w.user_id))? };
    let role = granted_perms.intersect(role_perms);
    if let Some(why) = access::kind_refused(kind, role) {
        deny(why);
        return Ok(());
    }
    asker.why = why;
    // The device applies its strategy's permissions too; sending them
    // intersected keeps an old device honest.
    let mut perms = role.intersect(strategy.perms.unwrap_or(Permissions::ALL));
    if strategy.allow_privacy == Some(false) {
        perms.privacy = false;
    }
    let host = st.hub.online.lock().unwrap().get(&target).map(|h| (h.tx.clone(), h.ip.clone()));
    let Some((host_tx, host_ip)) = host else {
        conn_audit(st, "offline", &target, &asker, "", "");
        let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::Offline });
        return Ok(());
    };
    let session = tether_proto::crypto::random_token();
    let now = crate::now();
    // The relay nearest the host (or the least busy), else this server's own.
    let preferred = st.db.device_relay(&target).ok().flatten();
    let relay = crate::relays::pick(st, base, &host_ip, ip, preferred);
    let url = format!("{}/ws/relay", relay.base);
    let host_relay = RelayInfo { url: url.clone(), token: relay_token::issue_for(&relay.secret, &relay.token_id, &format!("{session}:h"), now, RELAY_TTL) };
    let ctl_relay = RelayInfo { url, token: relay_token::issue_for(&relay.secret, &relay.token_id, &format!("{session}:c"), now, RELAY_TTL) };
    asker.relay = relay.name.clone();
    let incoming = FromServer::Incoming {
        session: session.clone(),
        relay: host_relay,
        controller: asker.controller.clone(),
        kind,
        perms,
        controller_pubkey: me.pubkey.clone(),
        force: force.intersect(perms),
    };
    // Waiting for the host's answer, recorded before the host hears of it
    // so its answer always finds it. A few at a time per device.
    {
        let mut pending = st.hub.pending.lock().unwrap();
        if pending.len() >= MAX_PENDING || pending.values().filter(|p| p.host_id == target).count() >= MAX_PENDING_PER_TARGET {
            drop(pending);
            let _ = tx.send(FromServer::ConnectResult { req, result: ConnectResult::Denied("that computer has too many session requests waiting; try again in a moment".into()) });
            return Ok(());
        }
        pending.insert(session.clone(), Pending { ctl: tx.clone(), req, relay: ctl_relay, host_id: target.clone(), asker, ctl_punch: me.punch });
    }
    if !host_tx.send(incoming) {
        // Its connection just ended (or stopped reading).
        if let Some(p) = st.hub.pending.lock().unwrap().remove(&session) {
            let _ = p.ctl.send(FromServer::ConnectResult { req, result: ConnectResult::Offline });
        }
        return Ok(());
    }
    info!("session {}: {:?} -> {target} ({kind:?}) via relay {}", &session[..8], me.id, relay.name);
    let st2 = st.clone();
    tokio::spawn(async move {
        tokio::time::sleep(ACCEPT_TIMEOUT).await;
        if let Some(p) = st2.hub.pending.lock().unwrap().remove(&session) {
            conn_audit(&st2, "no_answer", &p.host_id, &p.asker, &session, "the device did not answer");
            let _ = p.ctl.send(FromServer::ConnectResult { req: p.req, result: ConnectResult::Denied("the device did not answer".into()) });
        }
    });
    Ok(())
}

/// A connection event the server saw itself.
fn conn_audit(st: &Shared, action: &str, host: &str, a: &Asker, session: &str, detail: &str) {
    st.audit(NewAudit {
        category: "conn",
        action: action.into(),
        device_id: host.into(),
        peer_id: a.controller.id.clone().unwrap_or_else(|| a.controller.name.clone()),
        user: a.controller.user.clone().unwrap_or_default(),
        ip: a.controller.ip.clone(),
        session: session.into(),
        detail: if detail.is_empty() { kind_name(a.kind).to_string() } else { format!("{}: {detail}", kind_name(a.kind)) },
        kind: kind_name(a.kind).into(),
        ..Default::default()
    });
}

/// An event the host reported about one of its sessions.
/// A controller's note on a session it ran: written to the audit log on the
/// host's side of that session.
fn controller_note(st: &Shared, my_id: &str, me: &Me, ip: &str, session: &str, note: &str) {
    let note = note.trim();
    if note.is_empty() || session.is_empty() {
        return;
    }
    let Ok(Some(host)) = st.db.session_host(session, my_id, 7) else {
        debug!("note from {my_id} for a session it didn't run: dropped");
        return;
    };
    st.audit(NewAudit {
        category: "conn",
        action: "note".into(),
        device_id: host,
        peer_id: my_id.into(),
        user: me.account.as_ref().map(|a| a.name.clone()).unwrap_or_default(),
        ip: ip.into(),
        session: session.into(),
        detail: cut(note, 500),
        ..Default::default()
    });
}

fn host_audit(st: &Shared, host_id: &str, host_name: &str, ev: AuditEvent) {
    let live = |session: &str| st.hub.live.lock().unwrap().get(session).filter(|l| l.host_id == host_id).cloned();
    match ev {
        AuditEvent::SessionStart { session, peer_id, peer_name, peer_user, kind, direct, auth } => {
            // Only the device that accepted a session reports its start.
            let asked = {
                let mut acc = st.hub.accepted.lock().unwrap();
                match acc.get(&session) {
                    Some(a) if a.host_id == host_id => acc.remove(&session).map(|a| a.asker),
                    Some(_) => {
                        debug!("session start from {host_id} for another device's session: dropped");
                        return;
                    }
                    None => None,
                }
            };
            if asked.is_none() {
                // Not through this server: a direct LAN session the host
                // names itself, or one it already reported.
                let own = st.hub.live.lock().unwrap().get(&session).is_some_and(|l| l.host_id == host_id);
                let lan = direct && session.starts_with("direct-") && session.len() <= 64;
                if !own && !lan {
                    debug!("session start from {host_id} for a session the server doesn't know: dropped");
                    return;
                }
            }
            let ip = asked.as_ref().map(|a| a.controller.ip.clone()).unwrap_or_else(|| if direct { peer_name.clone() } else { String::new() });
            // The server's own record of who logged in wins over the host's report.
            let user = asked.as_ref().and_then(|a| a.controller.user.clone()).or(peer_user);
            let l = LiveSession {
                session: session.clone(),
                host_id: host_id.into(),
                host_name: host_name.into(),
                controller_id: peer_id.clone(),
                controller_name: peer_name.clone(),
                user: user.clone(),
                ip: ip.clone(),
                kind: kind_name(kind).into(),
                direct,
                relay: if direct { String::new() } else { asked.as_ref().map(|a| a.relay.clone()).unwrap_or_default() },
                started: crate::now(),
            };
            {
                let mut live = st.hub.live.lock().unwrap();
                match live.get(&session) {
                    // Another device's running session: never overwritten.
                    Some(other) if other.host_id != host_id => {
                        debug!("session start from {host_id} for another device's running session: dropped");
                        return;
                    }
                    Some(_) => {
                        live.insert(session.clone(), l);
                    }
                    None => {
                        let mine = live.values().filter(|l| l.host_id == host_id).count();
                        if live.len() < MAX_LIVE && mine < MAX_LIVE_PER_HOST {
                            live.insert(session.clone(), l);
                        }
                    }
                }
            }
            st.audit(NewAudit {
                category: "conn",
                action: "start".into(),
                device_id: host_id.into(),
                peer_id: peer_id.unwrap_or_else(|| peer_name.clone()),
                user: user.unwrap_or_default(),
                ip,
                session,
                detail: match (&asked, direct) {
                    (_, true) => format!("{}, direct (LAN)", kind_name(kind)),
                    (Some(a), false) if !a.relay.is_empty() && a.relay != "This server" => format!("{}, relay {}", kind_name(kind), a.relay),
                    _ => kind_name(kind).to_string(),
                },
                auth: auth.split(',').map(str::trim).filter(|a| !a.is_empty()).take(6).collect::<Vec<_>>().join(","),
                kind: kind_name(kind).into(),
                ..Default::default()
            });
        }
        AuditEvent::SessionEnd { session, seconds } => {
            let l = {
                let mut live = st.hub.live.lock().unwrap();
                match live.get(&session) {
                    Some(l) if l.host_id == host_id => live.remove(&session),
                    _ => None,
                }
            };
            st.audit(NewAudit {
                category: "conn",
                action: "end".into(),
                device_id: host_id.into(),
                peer_id: l.as_ref().map(|l| l.controller_id.clone().unwrap_or_else(|| l.controller_name.clone())).unwrap_or_default(),
                user: l.as_ref().and_then(|l| l.user.clone()).unwrap_or_default(),
                ip: l.as_ref().map(|l| l.ip.clone()).unwrap_or_default(),
                detail: l.as_ref().map(|l| l.kind.clone()).unwrap_or_default(),
                kind: l.as_ref().map(|l| l.kind.clone()).unwrap_or_default(),
                session,
                seconds: Some(seconds as i64),
                ..Default::default()
            });
        }
        AuditEvent::File { session, path, size, upload, clipboard } => {
            let l = live(&session);
            st.audit(NewAudit {
                category: "file",
                action: if upload { "upload" } else { "download" }.into(),
                device_id: host_id.into(),
                peer_id: l.as_ref().map(|l| l.controller_id.clone().unwrap_or_else(|| l.controller_name.clone())).unwrap_or_default(),
                user: l.as_ref().and_then(|l| l.user.clone()).unwrap_or_default(),
                ip: l.as_ref().map(|l| l.ip.clone()).unwrap_or_default(),
                session,
                detail: path,
                size: Some(size as i64),
                kind: if clipboard { "clipboard" } else { "file transfer" }.into(),
                ..Default::default()
            });
        }
        AuditEvent::Alarm { kind, detail } => {
            st.audit(NewAudit { category: "alarm", action: kind, device_id: host_id.into(), detail, ..Default::default() });
        }
        AuditEvent::Recording { session, file, seconds, start } => {
            let l = live(&session);
            st.audit(NewAudit {
                category: "conn",
                action: if start { "recording_start" } else { "recording_end" }.into(),
                device_id: host_id.into(),
                peer_id: l.as_ref().map(|l| l.controller_id.clone().unwrap_or_else(|| l.controller_name.clone())).unwrap_or_default(),
                user: l.as_ref().and_then(|l| l.user.clone()).unwrap_or_default(),
                ip: l.as_ref().map(|l| l.ip.clone()).unwrap_or_default(),
                session,
                detail: cut(&file, 200),
                kind: l.as_ref().map(|l| l.kind.clone()).unwrap_or_default(),
                seconds: (!start).then_some(seconds as i64),
                ..Default::default()
            });
        }
        AuditEvent::Action { session, action, error } => {
            let l = live(&session);
            let action: String = action.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(32).collect();
            st.audit(NewAudit {
                category: "conn",
                action: if action.is_empty() { "action".into() } else { action },
                device_id: host_id.into(),
                peer_id: l.as_ref().map(|l| l.controller_id.clone().unwrap_or_else(|| l.controller_name.clone())).unwrap_or_default(),
                user: l.as_ref().and_then(|l| l.user.clone()).unwrap_or_default(),
                ip: l.as_ref().map(|l| l.ip.clone()).unwrap_or_default(),
                session,
                detail: error.map(|e| format!("failed: {}", cut(&e, 200))).unwrap_or_default(),
                kind: l.as_ref().map(|l| l.kind.clone()).unwrap_or_default(),
                ..Default::default()
            });
        }
        // Notes come from the controller (`controller_note`).
        AuditEvent::Note { .. } => {}
        AuditEvent::Tunnel { session, host, port } => {
            let l = live(&session);
            st.audit(NewAudit {
                category: "tunnel",
                action: "open".into(),
                device_id: host_id.into(),
                peer_id: l.as_ref().map(|l| l.controller_id.clone().unwrap_or_else(|| l.controller_name.clone())).unwrap_or_default(),
                user: l.as_ref().and_then(|l| l.user.clone()).unwrap_or_default(),
                ip: l.as_ref().map(|l| l.ip.clone()).unwrap_or_default(),
                session,
                detail: format!("{host}:{port}"),
                kind: "tunnel".into(),
                ..Default::default()
            });
        }
    }
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// A device's direct (LAN) addresses: socket addresses only, a few of them.
fn clean_direct_addrs(addrs: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in addrs {
        if out.len() >= MAX_DIRECT_ADDRS {
            break;
        }
        if a.len() > 64 {
            continue;
        }
        let Ok(sa) = a.trim().parse::<SocketAddr>() else { continue };
        if sa.port() == 0 || sa.ip().is_unspecified() || sa.ip().is_multicast() {
            continue;
        }
        let s = sa.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// Pass one side's punch addresses to the other side of the session, once
/// per side, within a minute of the host accepting it.
fn pass_punch(st: &Shared, tx: &Outbox, session: String, addrs: Vec<String>) {
    let now = crate::now();
    let mut punch = st.hub.punch.lock().unwrap();
    let Some(p) = punch.get_mut(&session).filter(|p| now.saturating_sub(p.at) < PUNCH_WINDOW) else { return };
    let (to, from_ip, other_ip) = if tx.same_channel(&p.host) && !p.host_sent {
        p.host_sent = true;
        (p.ctl_punch.then(|| p.ctl.clone()), p.host_ip.clone(), p.ctl_ip.clone())
    } else if tx.same_channel(&p.ctl) && !p.ctl_sent {
        p.ctl_sent = true;
        (p.host_punch.then(|| p.host.clone()), p.ctl_ip.clone(), p.host_ip.clone())
    } else {
        return;
    };
    if p.host_sent && p.ctl_sent {
        punch.remove(&session);
    }
    drop(punch);
    if let Some(to) = to {
        let addrs = punch_addrs(addrs, &from_ip, &other_ip, |ip| st.hub.stun_seen.recent(ip, now));
        let _ = to.send(FromServer::Punch { session, addrs });
    }
}

/// The punch addresses worth passing on from a side whose rendezvous
/// address is `from_ip` (the other side's is `other_ip`): its own public
/// address, one our STUN port answered lately (a device on IPv4 may reach
/// the rendezvous over IPv6), and local network addresses only when both
/// sides are behind the same public address. The other side sends punch
/// packets to these, so nothing else is passed on.
fn punch_addrs(addrs: Vec<String>, from_ip: &str, other_ip: &str, stun_seen: impl Fn(IpAddr) -> bool) -> Vec<String> {
    use tether_proto::ipmatch::parse_ip;
    let from = parse_ip(from_ip);
    let same_site = from.is_some() && from == parse_ip(other_ip);
    let mut out: Vec<String> = Vec::new();
    for a in addrs {
        if out.len() >= MAX_PUNCH_ADDRS {
            break;
        }
        if a.len() > 64 {
            continue;
        }
        let Ok(sa) = a.trim().parse::<SocketAddr>() else { continue };
        let Some(ip) = parse_ip(&sa.ip().to_string()) else { continue };
        if sa.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
            continue;
        }
        let ok = Some(ip) == from || (same_site && is_local_network(ip)) || (!is_local_network(ip) && stun_seen(ip));
        let s = SocketAddr::new(ip, sa.port()).to_string();
        if ok && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// A private or local network address (RFC 1918, shared address space,
/// IPv6 unique local).
fn is_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Only the host the session was meant for can answer it.
fn take_pending(st: &Shared, session: &str, me: &Me) -> Option<Pending> {
    let mut pending = st.hub.pending.lock().unwrap();
    match pending.get(session) {
        Some(p) if me.id.as_deref() == Some(p.host_id.as_str()) => pending.remove(session),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tether_proto::{msg::SessionKind, rendezvous::Controller};
    fn accepted_entry(host: &str, asker: Asker, at: u64) -> AcceptedSession {
        AcceptedSession { asker, host_id: host.into(), at }
    }

    /// A host asks for the STUN port, then accepts a session from a
    /// controller that punches too: what each side hears.
    fn accept(always_relay: bool) -> (Vec<FromServer>, Vec<FromServer>) {
        let st = crate::test_state_with(|c| {
            c.always_relay = always_relay;
            c.stun_public = Some(":21800".into());
        });
        let (htx, mut hrx) = Outbox::new();
        let (hctl, _hctl_rx) = mpsc::unbounded_channel();
        let (ctx, mut crx) = Outbox::new();
        st.hub.online.lock().unwrap().insert(
            "111".into(),
            Online { conn: 1, tx: htx.clone(), ctl: hctl.clone(), pubkey: vec![1; 32], direct_addrs: vec!["192.168.1.5:21801".into()], ip: "203.0.113.5".into(), account: None, strategy: Strategy::default() },
        );
        let asker = Asker { controller: Controller { id: Some("222".into()), name: "ctl".into(), user: None, ip: "198.51.100.2".into() }, kind: SessionKind::Control, why: String::new(), relay: "This server".into() };
        st.hub.pending.lock().unwrap().insert("s1".into(), Pending { ctl: ctx, req: 7, relay: RelayInfo { url: "ws://x".into(), token: "t".into() }, host_id: "111".into(), asker, ctl_punch: true });
        let mut me = Me { id: Some("111".into()), pubkey: None, name: "host".into(), account: None, web: false, punch: false };
        on_message(&st, 1, &htx, &hctl, &mut me, "203.0.113.5", "ws://x", ToServer::PunchInfo { req: 1 }).unwrap();
        on_message(&st, 1, &htx, &hctl, &mut me, "203.0.113.5", "ws://x", ToServer::Accepted { session: "s1".into() }).unwrap();
        let (mut h, mut c) = (vec![], vec![]);
        while let Ok(m) = hrx.try_recv() {
            h.push(m);
        }
        while let Ok(m) = crx.try_recv() {
            c.push(m);
        }
        (h, c)
    }

    /// Register a device on its own connection; returns its ID and channels.
    fn register(st: &Shared, conn: u64, uuid: &str, ip: &str) -> (String, Outbox, mpsc::Receiver<FromServer>, Me) {
        let (tx, mut rx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        on_message(st, conn, &tx, &ctl, &mut me, ip, "ws://x", reg_msg(uuid, vec![], "pc".into())).unwrap();
        let id = loop {
            match rx.try_recv() {
                Ok(FromServer::Registered { id, .. }) => break id,
                Ok(_) => continue,
                Err(e) => panic!("not registered: {e:?}"),
            }
        };
        (id, tx, rx, me)
    }

    fn reg_msg(uuid: &str, direct_addrs: Vec<String>, hostname: String) -> ToServer {
        ToServer::Register {
            uuid: uuid.into(),
            secret: "0123456789abcdef0123".into(),
            pubkey: vec![3; 32],
            hostname,
            os: "linux".into(),
            username: "u".into(),
            version: "0.1.2".into(),
            direct_addrs,
            account_token: None,
        }
    }

    fn drain(rx: &mut mpsc::Receiver<FromServer>) -> Vec<FromServer> {
        let mut v = vec![];
        while let Ok(m) = rx.try_recv() {
            v.push(m);
        }
        v
    }

    #[test]
    fn register_caps_and_replaces() {
        let st = crate::test_state();
        let (tx, mut rx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        let addrs: Vec<String> = (0..500).map(|i| format!("10.0.{}.{}:21801", i / 250, i % 250)).chain(std::iter::once("x".repeat(10_000))).collect();
        on_message(&st, 1, &tx, &ctl, &mut me, "203.0.113.5", "ws://x", reg_msg("uuid-a", addrs, "h".repeat(100_000))).unwrap();
        let first = me.id.clone().unwrap();
        {
            let online = st.hub.online.lock().unwrap();
            let o = online.get(&first).unwrap();
            assert!(o.direct_addrs.len() <= MAX_DIRECT_ADDRS, "{} direct addresses kept", o.direct_addrs.len());
            assert!(o.direct_addrs.iter().all(|a| a.parse::<SocketAddr>().is_ok()));
        }
        assert!(me.name.chars().count() <= MAX_NAME, "name of {} bytes kept", me.name.len());
        // A second Register on the same connection, as another device: the
        // first one is no longer listed as online.
        on_message(&st, 1, &tx, &ctl, &mut me, "203.0.113.5", "ws://x", reg_msg("uuid-b", vec![], "pc".into())).unwrap();
        let second = me.id.clone().unwrap();
        assert_ne!(first, second);
        assert!(!st.hub.is_online(&first), "the first registration stays online forever");
        assert!(st.hub.is_online(&second));
        // Hello's name is capped too.
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        on_message(&st, 2, &tx, &ctl, &mut me, "203.0.113.6", "ws://x", ToServer::Hello { name: "é".repeat(50_000), account_token: None }).unwrap();
        assert!(me.name.chars().count() <= MAX_NAME && me.name.chars().all(|c| c == 'é'));
        let _ = drain(&mut rx);
    }

    #[test]
    fn new_devices_per_address_are_limited() {
        let st = crate::test_state();
        let (tx, mut rx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        let mut made = 0;
        for i in 0..200 {
            let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
            on_message(&st, 100 + i, &tx, &ctl, &mut me, "203.0.113.7", "ws://x", reg_msg(&format!("uuid-{i}"), vec![], "pc".into())).unwrap();
            if me.id.is_some() {
                made += 1;
            }
        }
        assert!(made <= NEW_DEVICES_PER_IP, "{made} devices made from one address");
        // A known device still registers from that address.
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        on_message(&st, 999, &tx, &ctl, &mut me, "203.0.113.7", "ws://x", reg_msg("uuid-0", vec![], "pc".into())).unwrap();
        assert!(me.id.is_some());
        let _ = drain(&mut rx);
    }

    #[test]
    fn reply_queue_is_bounded() {
        let st = crate::test_state();
        let (tx, rx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        // A client that sends but never reads.
        for n in 0..5_000 {
            let _ = on_message(&st, 1, &tx, &ctl, &mut me, "203.0.113.5", "ws://x", ToServer::Ping(n));
        }
        assert!(rx.len() <= OUTBOX, "{} replies queued", rx.len());
        // The connection is told to end.
        assert!(futures_util::FutureExt::now_or_never(tx.full.notified()).is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_is_throttled() {
        let st = crate::test_state();
        let (host, _htx, mut hrx, _hme) = register(&st, 1, "uuid-host", "203.0.113.5");
        let (tx, mut rx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        let mut me = Me { id: None, pubkey: Some(vec![4; 32]), name: "ctl".into(), account: None, web: false, punch: false };
        for req in 0..100 {
            on_message(&st, 2, &tx, &ctl, &mut me, "198.51.100.2", "ws://x", ToServer::Connect { req, target: host.clone(), kind: SessionKind::Control }).unwrap();
        }
        let incoming: Vec<String> = drain(&mut hrx).into_iter().filter_map(|m| if let FromServer::Incoming { session, .. } = m { Some(session) } else { None }).collect();
        assert!(incoming.len() <= MAX_PENDING_PER_TARGET, "{} session requests reached the host", incoming.len());
        assert!(!incoming.is_empty());
        // Each one the host heard of is waiting for its answer.
        let pending = st.hub.pending.lock().unwrap();
        assert!(incoming.iter().all(|s| pending.contains_key(s)));
        drop(pending);
        let _ = drain(&mut rx);
        // Offline targets: each refused Connect is an audit row; bounded too.
        st.db.prune_audit(i64::MAX).unwrap();
        let (tx, mut rx) = Outbox::new();
        st.hub.online.lock().unwrap().clear();
        for conn in 0..20u64 {
            for req in 0..50 {
                on_message(&st, 100 + conn, &tx, &ctl, &mut me, "198.51.100.4", "ws://x", ToServer::Connect { req, target: host.clone(), kind: SessionKind::Control }).unwrap();
            }
        }
        let rows = st.db.prune_audit(i64::MAX).unwrap();
        assert!(rows <= CONNECTS_PER_IP, "{rows} audit rows from one address");
        let _ = drain(&mut rx);
    }

    #[test]
    fn punch_addresses_are_limited() {
        let st = crate::test_state();
        let (htx, mut hrx) = Outbox::new();
        let (ctx, _crx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        st.hub.punch.lock().unwrap().insert("s1".into(), PunchPair { host: htx, ctl: ctx.clone(), host_punch: true, ctl_punch: true, host_sent: false, ctl_sent: false, at: crate::now(), host_ip: "203.0.113.5".into(), ctl_ip: "198.51.100.2".into() });
        let mut me = Me { id: Some("222".into()), pubkey: None, name: "ctl".into(), account: None, web: false, punch: true };
        let addrs = vec!["192.0.2.80:80".into(), "198.51.100.2:40000".into(), "192.168.1.9:40000".into()];
        on_message(&st, 2, &ctx, &ctl, &mut me, "198.51.100.2", "ws://x", ToServer::Punch { session: "s1".into(), addrs }).unwrap();
        match &drain(&mut hrx)[..] {
            [FromServer::Punch { addrs, .. }] => assert_eq!(addrs, &vec!["198.51.100.2:40000".to_string()]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn punch_address_rules() {
        let none = |_: IpAddr| false;
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Different sites: only the sender's own public address.
        assert_eq!(punch_addrs(v(&["198.51.100.2:5", "192.168.1.9:5", "192.0.2.80:80"]), "198.51.100.2", "203.0.113.5", none), v(&["198.51.100.2:5"]));
        // Same public address: the local network addresses too.
        assert_eq!(punch_addrs(v(&["198.51.100.2:5", "192.168.1.9:5", "10.0.0.3:5", "192.0.2.80:80"]), "198.51.100.2", "198.51.100.2", none), v(&["198.51.100.2:5", "192.168.1.9:5", "10.0.0.3:5"]));
        // On the rendezvous over IPv6, punching from IPv4: the address our STUN port answered.
        let seen = |ip: IpAddr| ip == "192.0.2.44".parse::<IpAddr>().unwrap();
        assert_eq!(punch_addrs(v(&["192.0.2.44:7", "192.0.2.45:7"]), "2001:db8::5", "203.0.113.5", seen), v(&["192.0.2.44:7"]));
        // Junk, wildcards, loopback, too many.
        assert!(punch_addrs(v(&["0.0.0.0:5", "127.0.0.1:5", "224.0.0.1:5", "x", "198.51.100.2:0"]), "198.51.100.2", "198.51.100.2", none).is_empty());
        let many: Vec<String> = (1..100).map(|p| format!("198.51.100.2:{p}")).collect();
        assert_eq!(punch_addrs(many, "198.51.100.2", "203.0.113.5", none).len(), MAX_PUNCH_ADDRS);
    }

    #[test]
    fn session_start_only_from_its_host() {
        let st = crate::test_state();
        let asker = Asker { controller: Controller { id: Some("222".into()), name: "ctl".into(), user: None, ip: "198.51.100.2".into() }, kind: SessionKind::Control, why: String::new(), relay: "This server".into() };
        st.hub.accepted.lock().unwrap().insert("s1".into(), accepted_entry("111", asker, crate::now()));
        let start = |s: &str, direct: bool| AuditEvent::SessionStart { session: s.into(), peer_id: Some("222".into()), peer_name: "ctl".into(), peer_user: None, kind: SessionKind::Control, direct, auth: String::new() };
        // Another device claims the session.
        host_audit(&st, "999", "other", start("s1", false));
        assert!(st.hub.live_session("s1").is_none(), "another device took over the session");
        // Its host reports it.
        host_audit(&st, "111", "host", start("s1", false));
        assert_eq!(st.hub.live_session("s1").unwrap().host_id, "111");
        // Nobody else can overwrite a running session.
        host_audit(&st, "999", "other", start("s1", false));
        assert_eq!(st.hub.live_session("s1").unwrap().host_id, "111");
        // A direct LAN session the host reports itself.
        host_audit(&st, "111", "host", start("direct-abcdef0123", true));
        assert_eq!(st.hub.live_session("direct-abcdef0123").unwrap().host_id, "111");
        host_audit(&st, "999", "other", start("direct-abcdef0123", true));
        assert_eq!(st.hub.live_session("direct-abcdef0123").unwrap().host_id, "111");
        // A made-up session that isn't direct.
        host_audit(&st, "999", "other", start("made-up", false));
        assert!(st.hub.live_session("made-up").is_none());
        // One device can't fill the list.
        for i in 0..(MAX_LIVE_PER_HOST + 50) {
            host_audit(&st, "999", "other", start(&format!("direct-{i:010}"), true));
        }
        assert_eq!(st.hub.live_sessions().iter().filter(|l| l.host_id == "999").count(), MAX_LIVE_PER_HOST);
    }

    #[test]
    fn hello_refuses_another_devices_login() {
        let st = crate::test_state();
        let uid = st.db.create_user("ana", "x", crate::db::Role::User, false).unwrap();
        let (dev, _tx, _rx, _me) = register(&st, 1, "uuid-ana", "203.0.113.5");
        st.db.create_token(uid, TokenKind::Device, "pc", &auth::hash_token("tthd_ana"), "", None, Some(&dev)).unwrap();
        let (tx, _rx2) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        // From somewhere else: the login stays on its device.
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        on_message(&st, 2, &tx, &ctl, &mut me, "198.51.100.9", "ws://x", ToServer::Hello { name: "x".into(), account_token: Some("tthd_ana".into()) }).unwrap();
        assert!(me.account.is_none(), "a device's login worked on another connection");
        // From the same computer (another app process next to the host).
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        on_message(&st, 3, &tx, &ctl, &mut me, "203.0.113.5", "ws://x", ToServer::Hello { name: "x".into(), account_token: Some("tthd_ana".into()) }).unwrap();
        assert_eq!(me.account.as_ref().map(|a| a.name.as_str()), Some("ana"));
        // A login made outside the app (POST /api/login) isn't tied to a device.
        st.db.create_token(uid, TokenKind::Device, "api", &auth::hash_token("tthd_api"), "", None, None).unwrap();
        let mut me = Me { id: None, pubkey: None, name: String::new(), account: None, web: false, punch: false };
        on_message(&st, 4, &tx, &ctl, &mut me, "198.51.100.9", "ws://x", ToServer::Hello { name: "x".into(), account_token: Some("tthd_api".into()) }).unwrap();
        assert!(me.account.is_some());
    }

    #[test]
    fn query_online_is_throttled() {
        let st = crate::test_state();
        let (tx, mut rx) = Outbox::new();
        let (ctl, _ctl_rx) = mpsc::unbounded_channel();
        let mut me = Me { id: Some("222".into()), pubkey: None, name: "x".into(), account: None, web: false, punch: false };
        for _ in 0..1_000 {
            on_message(&st, 2, &tx, &ctl, &mut me, "198.51.100.2", "ws://x", ToServer::QueryOnline { ids: vec!["111".into()] }).unwrap();
        }
        let answered = drain(&mut rx).len();
        assert!(answered <= QUERIES_PER_MINUTE, "{answered} answered");
    }

    #[test]
    fn online_dots() {
        let st = crate::test_state_with(|_| {});
        let (htx, mut hrx) = Outbox::new();
        let (hctl, _hctl_rx) = mpsc::unbounded_channel();
        st.hub.online.lock().unwrap().insert(
            "111".into(),
            Online { conn: 1, tx: htx.clone(), ctl: hctl.clone(), pubkey: vec![1; 32], direct_addrs: vec![], ip: "203.0.113.5".into(), account: None, strategy: Strategy::default() },
        );
        let ask = || ToServer::QueryOnline { ids: vec!["111".into(), "333".into()] };
        // Not registered yet: nothing.
        let mut me = Me { id: None, pubkey: None, name: "x".into(), account: None, web: false, punch: false };
        on_message(&st, 2, &htx, &hctl, &mut me, "198.51.100.2", "ws://x", ask()).unwrap();
        assert!(matches!(hrx.try_recv(), Ok(FromServer::Online { ids }) if ids.is_empty()));
        me.id = Some("222".into());
        on_message(&st, 2, &htx, &hctl, &mut me, "198.51.100.2", "ws://x", ask()).unwrap();
        assert!(matches!(hrx.try_recv(), Ok(FromServer::Online { ids }) if ids == vec!["111".to_string()]));
    }

    #[test]
    fn always_use_relay() {
        // Normally: the STUN port, the host's addresses, and a punch pair.
        let (h, c) = accept(false);
        assert!(matches!(&h[0], FromServer::PunchInfo { stun: Some(s), .. } if s == ":21800"));
        assert_eq!(h.len(), 1, "the host waits for the controller's addresses");
        match &c[..] {
            [FromServer::ConnectResult { result: ConnectResult::Ok { direct_addrs, host_public_ip, .. }, .. }] => {
                assert_eq!(direct_addrs, &vec!["192.168.1.5:21801".to_string()]);
                assert_eq!(host_public_ip.as_deref(), Some("203.0.113.5"));
            }
            other => panic!("{other:?}"),
        }
        // TETHER_ALWAYS_USE_RELAY: no STUN port, no addresses, and both sides told not to wait.
        let (h, c) = accept(true);
        assert!(matches!(&h[0], FromServer::PunchInfo { stun: None, .. }));
        assert!(matches!(&h[1], FromServer::Punch { addrs, .. } if addrs.is_empty()));
        assert!(matches!(&c[0], FromServer::Punch { addrs, .. } if addrs.is_empty()));
        match &c[1] {
            FromServer::ConnectResult { result: ConnectResult::Ok { direct_addrs, host_public_ip, relay, .. }, .. } => {
                assert!(direct_addrs.is_empty() && host_public_ip.is_none());
                assert_eq!(relay.url, "ws://x", "the relay is still there");
            }
            other => panic!("{other:?}"),
        }
    }
}
