//! Background engine: keeps the rendezvous link up, answers incoming
//! sessions and brokers outgoing ones. Shared by the GUI and headless modes.

use crate::config::Config;
use anyhow::{anyhow, Result};
use std::{
    collections::HashMap,
    sync::{atomic::{AtomicBool, AtomicU32, Ordering}, Arc, Mutex},
    time::Duration,
};
use tether_proto::{
    book::BookReply,
    crypto,
    msg::SessionKind,
    rendezvous::{AuditEvent, ConnectResult, FromServer, LoginResult, Strategy, ToServer},
    transport::{self, FrameSink},
};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

#[derive(Clone, Debug, PartialEq)]
pub enum Link {
    Connecting,
    Online,
    Offline(String),
}

/// A session where someone is controlling this computer.
#[derive(Clone, Debug)]
pub struct Incoming {
    pub session: String,
    pub who: String,
    /// The controller's account on the server, if its app is logged in.
    pub user: Option<String>,
    pub kind: SessionKind,
    pub cancel: Arc<tokio::sync::Notify>,
    /// Messages for the controller (chat replies from the person here).
    pub to_peer: mpsc::UnboundedSender<tether_proto::msg::Msg>,
    pub chat: Vec<ChatLine>,
    /// What this session may do right now; the person here can change it.
    pub perms: Arc<Mutex<tether_proto::msg::Permissions>>,
    /// What the session could do at most (set when it started).
    pub allowed: tether_proto::msg::Permissions,
    pub started: std::time::Instant,
    /// Privacy mode is on for this session.
    pub privacy: bool,
    /// The controller blocked the mouse and keyboard here.
    pub blocked: bool,
    /// The controller records this session.
    pub recording: bool,
    /// This computer records this session (its strategy asks it to).
    pub host_recording: bool,
    pub call: Call,
}

/// A voice call in an incoming session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Call {
    #[default]
    None,
    /// The controller asks; the person here can answer or decline.
    Ringing,
    On,
}

#[derive(Clone, Debug)]
pub struct ChatLine {
    /// Written by the person at this computer.
    pub mine: bool,
    pub text: String,
}

/// Someone without a password asks the person here to let them in.
#[derive(Clone)]
pub struct Ask {
    pub session: String,
    pub who: String,
    /// The controller's account on the server, if its app is logged in.
    pub user: Option<String>,
    pub kind: SessionKind,
    pub answer: Arc<Mutex<Option<oneshot::Sender<bool>>>>,
}

impl Incoming {
    pub fn disconnect(&self) {
        self.cancel.notify_one();
    }
}

impl Core {
    /// Answer an accept prompt.
    /// Change what an incoming session may do, and tell the other side.
    pub fn set_perms(&self, session: &str, p: tether_proto::msg::Permissions) {
        let st = self.state.lock().unwrap();
        if let Some(i) = st.incoming.iter().find(|i| i.session == session) {
            let p = p.intersect(i.allowed);
            *i.perms.lock().unwrap() = p;
            let _ = i.to_peer.send(tether_proto::msg::Msg::Perms(p));
        }
        drop(st);
        self.changed();
    }

    pub fn answer(&self, session: &str, yes: bool) {
        let mut st = self.state.lock().unwrap();
        if let Some(pos) = st.asks.iter().position(|a| a.session == session) {
            let a = st.asks.remove(pos);
            let tx = a.answer.lock().unwrap().take();
            if let Some(tx) = tx {
                let _ = tx.send(yes);
            }
        }
        drop(st);
        self.changed();
    }

    /// Chat line in an incoming session, written by the person here.
    /// Answer (true) or decline (false) a voice call, or hang up (false
    /// while it is on).
    pub fn incoming_call(&self, session: &str, on: bool) {
        let mut st = self.state.lock().unwrap();
        if let Some(i) = st.incoming.iter_mut().find(|i| i.session == session) {
            let error = (!on && i.call == Call::Ringing).then(|| "the other person declined the call".to_string());
            let _ = i.to_peer.send(tether_proto::msg::Msg::VoiceState { on, error });
            if !on {
                i.call = Call::None;
            }
        }
        drop(st);
        self.changed();
    }

    pub fn incoming_chat(&self, session: &str, text: String) {
        let mut st = self.state.lock().unwrap();
        if let Some(i) = st.incoming.iter_mut().find(|i| i.session == session) {
            if i.to_peer.send(tether_proto::msg::Msg::Chat(text.clone())).is_ok() {
                i.chat.push(ChatLine { mine: true, text });
            }
        }
        drop(st);
        self.changed();
    }
}

pub struct State {
    pub cfg: Config,
    pub link: Link,
    pub id: Option<String>,
    pub otp: String,
    pub incoming: Vec<Incoming>,
    /// Accept prompts waiting for the person here.
    pub asks: Vec<Ask>,
    /// Failed password attempts in the current minute (brute-force guard).
    pub failures: Vec<std::time::Instant>,
    /// The account the server says this device is logged in to.
    pub account: Option<String>,
    /// The server's address books, while logged in.
    pub books: crate::books::Books,
    /// One-time passwords handed out by "Switch sides", good for one session
    /// from the given ID for a short while.
    pub switch_tokens: Vec<SwitchToken>,
    /// Sessions to open because a controller asked to switch sides:
    /// (its ID, the token to use as the password).
    pub switch_out: Vec<(String, String)>,
    /// Computers the server last said are online (the dots on peer cards).
    pub online: std::collections::HashSet<String>,
}

pub struct SwitchToken {
    pub token: String,
    /// The computer that may use it (the one being controlled).
    pub from: Option<String>,
    pub at: std::time::Instant,
}

/// How long the other computer has to connect back after "Switch sides".
pub const SWITCH_SECONDS: u64 = 30;

pub struct Core {
    pub state: Mutex<State>,
    pub(crate) to_server: Mutex<Option<mpsc::UnboundedSender<ToServer>>>,
    pending: Mutex<HashMap<u32, oneshot::Sender<ConnectResult>>>,
    logins: Mutex<HashMap<u32, oneshot::Sender<LoginResult>>>,
    /// Waiting for the answer to a change of ID.
    id_change: Mutex<Option<oneshot::Sender<Result<String, String>>>>,
    /// Waiting for the answer to a log out.
    account_wait: Mutex<Option<oneshot::Sender<Option<String>>>>,
    pub(crate) next_req: AtomicU32,
    /// Address book requests waiting for the server.
    pub(crate) book_reqs: Mutex<HashMap<u32, oneshot::Sender<BookReply>>>,
    /// Single sign-on requests waiting for the server.
    pub(crate) sso_reqs: Mutex<HashMap<u32, oneshot::Sender<FromServer>>>,
    pub(crate) books_loading: AtomicBool,
    pub(crate) books_again: AtomicBool,
    pub rt: tokio::runtime::Handle,
    /// Called when state changes (GUI repaint).
    pub notify: Mutex<Option<Box<dyn Fn() + Send>>>,
    reconnect: tokio::sync::Notify,
    /// A window is open, so someone can answer accept prompts.
    pub ui: std::sync::atomic::AtomicBool,
    /// This process shares the screen (it holds the host lock). Otherwise
    /// another one does (the service, say) and this one only connects out.
    pub host_mode: bool,
    /// The server's STUN port for hole punching (`PunchInfo`), for the
    /// current server connection. `None`: not known, or the server has none.
    stun: Mutex<Option<String>>,
    /// The other side's punch addresses, by session: arrived, or awaited.
    punches: Mutex<HashMap<String, PunchSlot>>,
}

enum PunchSlot {
    Arrived(Vec<String>, std::time::Instant),
    Waiting(oneshot::Sender<Vec<String>>),
}

pub type CoreRef = Arc<Core>;

impl Core {
    pub fn start(cfg: Config, rt: tokio::runtime::Handle) -> CoreRef {
        Self::start_as(cfg, rt, true)
    }

    /// `host`: register as this computer and answer incoming sessions; else
    /// only connect out (another process on this computer is the host).
    pub fn start_as(cfg: Config, rt: tokio::runtime::Handle, host: bool) -> CoreRef {
        transport::set_proxy(cfg.proxy());
        let core = Arc::new(Core {
            state: Mutex::new(State {
                id: cfg.last_id.clone(),
                account: cfg.account.clone(),
                link: Link::Connecting,
                otp: otp(&cfg),
                cfg,
                incoming: Vec::new(),
                asks: Vec::new(),
                failures: Vec::new(),
                books: Default::default(),
                switch_tokens: Vec::new(),
                switch_out: Vec::new(),
                online: Default::default(),
            }),
            to_server: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            logins: Mutex::new(HashMap::new()),
            id_change: Mutex::new(None),
            account_wait: Mutex::new(None),
            next_req: AtomicU32::new(1),
            book_reqs: Mutex::new(HashMap::new()),
            sso_reqs: Mutex::new(HashMap::new()),
            books_loading: AtomicBool::new(false),
            books_again: AtomicBool::new(false),
            stun: Mutex::new(None),
            punches: Mutex::new(HashMap::new()),
            rt: rt.clone(),
            notify: Mutex::new(None),
            reconnect: tokio::sync::Notify::new(),
            ui: std::sync::atomic::AtomicBool::new(false),
            host_mode: host,
        });
        let c = core.clone();
        rt.spawn(async move { c.rendezvous_loop().await });
        if !host {
            return core;
        }
        // Direct sessions report to the server whenever it is reachable.
        let (direct_tx, mut direct_rx) = mpsc::unbounded_channel::<ToServer>();
        let c = core.clone();
        rt.spawn(async move {
            while let Some(m) = direct_rx.recv().await {
                c.send(m);
            }
        });
        rt.spawn(crate::host::direct_listener(core.clone(), direct_tx));
        rt.spawn(crate::lan::responder(core.clone()));
        core
    }

    pub fn changed(&self) {
        if let Some(f) = self.notify.lock().unwrap().as_ref() {
            f();
        }
    }

    pub fn cfg(&self) -> Config {
        self.state.lock().unwrap().cfg.clone()
    }

    pub fn update_cfg(&self, f: impl FnOnce(&mut Config)) {
        let mut st = self.state.lock().unwrap();
        let old = (st.cfg.otp_length(), st.cfg.otp_digits);
        let old_proxy = st.cfg.proxy();
        f(&mut st.cfg);
        st.cfg.apply_fixed_options();
        let new_proxy = st.cfg.proxy();
        if new_proxy != old_proxy {
            transport::set_proxy(new_proxy);
            self.reconnect.notify_waiters();
        }
        // A new length or kind of one-time password takes effect at once.
        if (st.cfg.otp_length(), st.cfg.otp_digits) != old {
            st.otp = otp(&st.cfg);
        }
        if let Err(e) = st.cfg.save() {
            warn!("saving config: {e:#}");
        }
        drop(st);
        self.changed();
    }

    /// Reconnect to the (possibly changed) server.
    pub fn reconnect(&self) {
        self.reconnect.notify_waiters();
    }

    pub fn new_otp(&self) {
        let mut st = self.state.lock().unwrap();
        st.otp = otp(&st.cfg);
        drop(st);
        self.changed();
    }

    /// Settings from the server's strategy (sent at registration and pushed
    /// whenever an admin changes them).
    fn apply_strategy(&self, s: Strategy) {
        let mut st = self.state.lock().unwrap();
        let old = (st.cfg.otp_length(), st.cfg.otp_digits);
        let old_proxy = st.cfg.proxy();
        if !st.cfg.apply_strategy(s) {
            return;
        }
        let new_proxy = st.cfg.proxy();
        if new_proxy != old_proxy {
            transport::set_proxy(new_proxy);
            self.reconnect.notify_waiters();
        }
        info!("settings from the server: {}", if st.cfg.is_managed() { "managed by your organization" } else { "none" });
        if let Err(e) = st.cfg.save() {
            warn!("saving config: {e:#}");
        }
        if (st.cfg.otp_length(), st.cfg.otp_digits) != old {
            st.otp = otp(&st.cfg);
        }
        drop(st);
        self.changed();
    }

    /// Recent, favorite and address book computers, for the online dots.
    fn known_ids(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let mut ids: Vec<String> = st.cfg.recent.iter().cloned().collect();
        ids.extend(st.cfg.peers.keys().cloned());
        ids.extend(st.books.content.values().flat_map(|b| b.entries.iter().map(|e| e.id.clone())));
        ids.retain(|i| !i.contains('.') && !i.contains(':'));
        ids.sort();
        ids.dedup();
        ids.truncate(200);
        ids
    }

    /// Ask now (after a new connection), not at the next ping.
    pub fn query_online(&self) {
        let ids = self.known_ids();
        if !ids.is_empty() {
            self.send(ToServer::QueryOnline { ids });
        }
    }

    pub fn send(&self, m: ToServer) {
        if let Some(tx) = self.to_server.lock().unwrap().as_ref() {
            let _ = tx.send(m);
        }
    }

    /// Ask the server for a session with `target`.
    /// Where to send STUN requests (`host:port`), if this server helps with
    /// hole punching and this computer may punch.
    pub fn stun_target(&self) -> Option<String> {
        let cfg = self.cfg();
        if !cfg.punch_on() {
            return None;
        }
        let stun = self.stun.lock().unwrap().clone()?;
        match stun.strip_prefix(':') {
            // The same host as the server address.
            Some(port) => {
                let base = cfg.server_base();
                let rest = base.split_once("://").map(|(_, r)| r).unwrap_or(&base);
                let authority = rest.split(['/', '?']).next().unwrap_or(rest);
                (!authority.is_empty()).then(|| format!("{}:{port}", host_of(authority)))
            }
            None => Some(stun),
        }
    }

    /// The other side's punch addresses for `session`, waiting up to `wait`.
    pub async fn punch_wait(&self, session: &str, wait: Duration) -> Option<Vec<String>> {
        let rx = {
            let mut p = self.punches.lock().unwrap();
            if let Some(PunchSlot::Arrived(..)) = p.get(session) {
                let Some(PunchSlot::Arrived(a, _)) = p.remove(session) else { unreachable!() };
                return Some(a);
            }
            let (tx, rx) = oneshot::channel();
            p.insert(session.to_string(), PunchSlot::Waiting(tx));
            rx
        };
        let got = tokio::time::timeout(wait, rx).await.ok().and_then(|r| r.ok());
        if got.is_none() {
            self.punches.lock().unwrap().remove(session);
        }
        got
    }

    fn punch_arrived(&self, session: String, addrs: Vec<String>) {
        let mut p = self.punches.lock().unwrap();
        p.retain(|_, s| !matches!(s, PunchSlot::Arrived(_, t) if t.elapsed() > Duration::from_secs(60)));
        match p.remove(&session) {
            Some(PunchSlot::Waiting(tx)) => {
                let _ = tx.send(addrs);
            }
            _ => {
                p.insert(session, PunchSlot::Arrived(addrs, std::time::Instant::now()));
            }
        }
    }

    pub async fn request(&self, target: &str, kind: SessionKind) -> Result<ConnectResult> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(req, tx);
        let sent = match self.to_server.lock().unwrap().as_ref() {
            Some(s) => s.send(ToServer::Connect { req, target: target.to_string(), kind }).is_ok(),
            None => false,
        };
        if !sent {
            self.pending.lock().unwrap().remove(&req);
            return Err(anyhow!("not connected to the server"));
        }
        match tokio::time::timeout(Duration::from_secs(40), rx).await {
            Ok(Ok(r)) => Ok(r),
            _ => {
                self.pending.lock().unwrap().remove(&req);
                Err(anyhow!("the server did not answer"))
            }
        }
    }

    /// Log this device in to an account on the server. On success the
    /// device-login token is kept in the config and sent on every connect.
    pub async fn login(self: &Arc<Self>, username: &str, password: &str, code: Option<&str>) -> Result<LoginResult> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.logins.lock().unwrap().insert(req, tx);
        let sent = match self.to_server.lock().unwrap().as_ref() {
            Some(s) => s
                .send(ToServer::Login {
                    req,
                    username: username.to_string(),
                    password: password.to_string(),
                    code: code.map(str::to_string).filter(|c| !c.trim().is_empty()),
                })
                .is_ok(),
            None => false,
        };
        if !sent {
            self.logins.lock().unwrap().remove(&req);
            return Err(anyhow!("not connected to the server"));
        }
        let r = match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(r)) => r,
            _ => {
                self.logins.lock().unwrap().remove(&req);
                return Err(anyhow!("the server did not answer"));
            }
        };
        self.logged_in(&r);
        Ok(r)
    }

    /// Keep a new login's token (password or single sign-on).
    pub(crate) fn logged_in(self: &Arc<Self>, r: &LoginResult) {
        if let LoginResult::Ok { token, account } = r {
            info!("logged in as {account}");
            self.state.lock().unwrap().account = Some(account.clone());
            self.update_cfg(|c| {
                c.account_token = Some(token.clone());
                c.account = Some(account.clone());
            });
            self.refresh_books();
        }
    }

    /// Log out: the server revokes the device-login token. The local token is
    /// forgotten even when the server can't be reached.
    pub async fn logout(&self) -> Result<()> {
        let had = self.cfg().account_token.is_some();
        self.forget_account();
        if !had {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        *self.account_wait.lock().unwrap() = Some(tx);
        let sent = match self.to_server.lock().unwrap().as_ref() {
            Some(s) => s.send(ToServer::SetAccount { account_token: None }).is_ok(),
            None => false,
        };
        if !sent {
            self.account_wait.lock().unwrap().take();
            return Err(anyhow!("logged out here, but the server could not be told (not connected)"));
        }
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(anyhow!("logged out here, but the server did not answer")),
        }
    }

    fn forget_account(&self) {
        self.state.lock().unwrap().account = None;
        self.clear_books();
        self.update_cfg(|c| {
            c.account_token = None;
            c.account = None;
        });
    }

    /// Ask the server for a new ID for this device. Returns the new ID.
    pub async fn change_id(&self, new_id: &str) -> Result<String> {
        let Some(new_id) = tether_proto::id::normalize(new_id) else {
            return Err(anyhow!("an ID has 6 to 16 letters, digits, - or _"));
        };
        let (tx, rx) = oneshot::channel();
        *self.id_change.lock().unwrap() = Some(tx);
        let sent = match self.to_server.lock().unwrap().as_ref() {
            Some(s) => s.send(ToServer::ChangeId { new_id }).is_ok(),
            None => false,
        };
        if !sent {
            self.id_change.lock().unwrap().take();
            return Err(anyhow!("not connected to the server"));
        }
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(Ok(id))) => Ok(id),
            Ok(Ok(Err(e))) => Err(anyhow!(e)),
            _ => {
                self.id_change.lock().unwrap().take();
                Err(anyhow!("the server did not answer"))
            }
        }
    }

    /// The server (an admin in the web console) ended an incoming session.
    fn kill(&self, session: &str, to_server: &mpsc::UnboundedSender<ToServer>) {
        let mut st = self.state.lock().unwrap();
        let mut found = None;
        if let Some(i) = st.incoming.iter().find(|i| i.session == session) {
            i.disconnect();
            found = Some(i.who.clone());
        }
        if let Some(pos) = st.asks.iter().position(|a| a.session == session) {
            let a = st.asks.remove(pos);
            if let Some(tx) = a.answer.lock().unwrap().take() {
                let _ = tx.send(false);
            }
            found = Some(a.who);
        }
        drop(st);
        if let Some(who) = found {
            info!("the server ended the session from {who}");
            let _ = to_server.send(ToServer::Audit(AuditEvent::Alarm {
                kind: "session_killed".into(),
                detail: format!("session {session} from {who} closed on the server's request"),
            }));
        }
        self.changed();
    }

    fn set_account(self: &Arc<Self>, account: Option<String>) {
        let mut st = self.state.lock().unwrap();
        let changed = st.account != account;
        let logged_in = account.is_some();
        st.account = account.clone();
        if account.is_none() && st.cfg.account_token.is_some() {
            // The token was revoked or isn't valid on this server any more.
            st.cfg.account_token = None;
        }
        if st.cfg.account != account {
            st.cfg.account = account;
            let _ = st.cfg.save();
        }
        drop(st);
        if logged_in {
            self.refresh_books();
        } else {
            self.clear_books();
        }
        if changed {
            self.changed();
        }
    }

    fn set_link(&self, l: Link) {
        self.state.lock().unwrap().link = l;
        self.changed();
    }

    async fn rendezvous_loop(self: Arc<Self>) {
        let mut backoff = 1u64;
        loop {
            self.set_link(Link::Connecting);
            let started = std::time::Instant::now();
            let err = match self.clone().rendezvous_once().await {
                Ok(()) => "disconnected".to_string(),
                Err(e) => format!("{e:#}"),
            };
            *self.to_server.lock().unwrap() = None;
            for (_, tx) in self.pending.lock().unwrap().drain() {
                let _ = tx.send(ConnectResult::Denied("lost the server connection".into()));
            }
            self.book_reqs.lock().unwrap().clear();
            self.sso_reqs.lock().unwrap().clear();
            for (_, tx) in self.logins.lock().unwrap().drain() {
                let _ = tx.send(LoginResult::Failed("lost the server connection".into()));
            }
            if let Some(tx) = self.id_change.lock().unwrap().take() {
                let _ = tx.send(Err("lost the server connection".into()));
            }
            warn!("rendezvous: {err}");
            self.set_link(Link::Offline(err));
            if started.elapsed() > Duration::from_secs(30) {
                backoff = 1;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(backoff)) => {}
                _ = self.reconnect.notified() => {}
            }
            backoff = (backoff * 2).min(30);
        }
    }

    async fn rendezvous_once(self: Arc<Self>) -> Result<()> {
        let cfg = self.cfg();
        let url = format!("{}/ws/rendezvous", cfg.server_base());
        let (mut sink, mut stream) = tokio::select! {
            r = transport::ws_connect(&url) => r?,
            _ = self.reconnect.notified() => return Ok(()),
        };
        let reg = if !self.host_mode {
            ToServer::Hello { account_token: cfg.account_token.clone(), name: cfg.device_name() }
        } else { ToServer::Register {
            uuid: cfg.uuid.clone(),
            secret: cfg.secret.clone(),
            pubkey: cfg.keypair.public.clone(),
            hostname: cfg.device_name(),
            os: std::env::consts::OS.to_string(),
            username: cfg.device_username(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            direct_addrs: vec![],
            account_token: cfg.account_token.clone(),
        } };
        transport::send_plain(&mut sink, &reg).await?;

        let (tx, mut rx) = mpsc::unbounded_channel::<ToServer>();
        *self.to_server.lock().unwrap() = Some(tx.clone());
        *self.stun.lock().unwrap() = None;
        let me = self.clone();
        let writer = tokio::spawn(async move {
            let mut sink: FrameSink = sink;
            let mut ping = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    m = rx.recv() => match m {
                        Some(m) => if transport::send_plain(&mut sink, &m).await.is_err() { break },
                        None => break,
                    },
                    _ = ping.tick() => {
                        if transport::send_plain(&mut sink, &ToServer::Ping(0)).await.is_err() {
                            break;
                        }
                        let ids = me.known_ids();
                        if !ids.is_empty() && transport::send_plain(&mut sink, &ToServer::QueryOnline { ids }).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let res = loop {
            let m = tokio::select! {
                m = tokio::time::timeout(Duration::from_secs(75), transport::recv_plain::<FromServer>(&mut stream)) => m,
                _ = self.reconnect.notified() => break Ok(()),
            };
            let m = match m {
                Err(_) => break Err(anyhow!("server stopped answering")),
                Ok(Err(e)) => break Err(e),
                Ok(Ok(None)) => break Ok(()),
                Ok(Ok(Some(m))) => m,
            };
            match m {
                FromServer::Registered { id, account, strategy, .. } => {
                    self.apply_strategy(strategy);
                    info!("online as {}", tether_proto::id::pretty(&id));
                    if let Some(a) = &account {
                        info!("logged in as {a}");
                    }
                    self.set_account(account);
                    self.query_online();
                    let _ = tx.send(ToServer::PunchInfo { req: 0 });
                    // A custom client: tell the server which one, so it files this computer
                    // in its device group and strategy.
                    if let Some(t) = self.cfg().provision.enroll_token.clone().filter(|t| !t.is_empty()) {
                        let _ = tx.send(ToServer::Enroll { token: t });
                    }
                    {
                        let mut st = self.state.lock().unwrap();
                        st.id = Some(id.clone());
                        st.link = Link::Online;
                        if st.cfg.last_id.as_deref() != Some(&id) {
                            st.cfg.last_id = Some(id);
                            let _ = st.cfg.save();
                        }
                    }
                    self.changed();
                }
                FromServer::ConnectResult { req, result } => {
                    if let Some(tx) = self.pending.lock().unwrap().remove(&req) {
                        let _ = tx.send(result);
                    }
                }
                FromServer::Incoming { session, relay, controller, kind, perms, controller_pubkey, force } => {
                    let core = self.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        crate::host::run(core, tx, session, relay, controller, kind, perms, force, controller_pubkey).await;
                    });
                }
                FromServer::StrategyUpdate(s) => self.apply_strategy(s),
                FromServer::BookReply { req, reply } => self.book_reply(req, reply),
                FromServer::BooksChanged { .. } => self.refresh_books(),
                FromServer::Online { ids } => {
                    self.state.lock().unwrap().online = ids.into_iter().collect();
                    self.changed();
                }
                FromServer::Error(e) => {
                    warn!("server: {e}");
                    if e.contains("secret mismatch") || e.contains("replaced") {
                        break Err(anyhow!(e));
                    }
                }
                FromServer::IdChanged { id } => {
                    info!("ID changed to {}", tether_proto::id::pretty(&id));
                    {
                        let mut st = self.state.lock().unwrap();
                        st.id = Some(id.clone());
                        st.cfg.last_id = Some(id.clone());
                        let _ = st.cfg.save();
                    }
                    if let Some(w) = self.id_change.lock().unwrap().take() {
                        let _ = w.send(Ok(id));
                    }
                    self.changed();
                }
                FromServer::ChangeIdFailed(e) => {
                    warn!("change of ID refused: {e}");
                    if let Some(w) = self.id_change.lock().unwrap().take() {
                        let _ = w.send(Err(e));
                    }
                }
                FromServer::LoginResult { req, result } => {
                    if let Some(tx) = self.logins.lock().unwrap().remove(&req) {
                        let _ = tx.send(result);
                    }
                }
                FromServer::Account { account } => {
                    self.set_account(account.clone());
                    if let Some(w) = self.account_wait.lock().unwrap().take() {
                        let _ = w.send(account);
                    }
                }
                FromServer::Kill { session } => self.kill(&session, &tx),
                m @ (FromServer::SsoProviders { .. } | FromServer::SsoStarted { .. } | FromServer::SsoPolled { .. } | FromServer::Assigned { .. }) => {
                    let req = match &m {
                        FromServer::SsoProviders { req, .. } | FromServer::SsoStarted { req, .. } | FromServer::SsoPolled { req, .. } | FromServer::Assigned { req, .. } => *req,
                        _ => unreachable!(),
                    };
                    self.sso_answer(req, m);
                }
                FromServer::HelloOk { account } => {
                    let _ = tx.send(ToServer::PunchInfo { req: 0 });
                    self.set_account(account);
                    self.set_link(Link::Online);
                }
                FromServer::Pong(_) => {}
                FromServer::PunchInfo { stun, .. } => *self.stun.lock().unwrap() = stun,
                FromServer::Punch { session, addrs } => self.punch_arrived(session, addrs),
            }
        };
        writer.abort();
        res
    }
}

/// The host part of `host:port`, `[v6]:port` or a bare host.
fn host_of(authority: &str) -> &str {
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    if authority.starts_with('[') {
        return authority.split_inclusive(']').next().unwrap_or(authority);
    }
    authority.split(':').next().unwrap_or(authority)
}

/// A new one-time password (empty when they're turned off).
fn otp(cfg: &Config) -> String {
    let len = cfg.otp_length();
    if len == 0 {
        String::new()
    } else if cfg.otp_digits {
        crypto::random_digits(len)
    } else {
        crypto::random_password(len)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn host_of() {
        assert_eq!(super::host_of("example.com:21800"), "example.com");
        assert_eq!(super::host_of("example.com"), "example.com");
        assert_eq!(super::host_of("[2001:db8::1]:443"), "[2001:db8::1]");
        assert_eq!(super::host_of("10.0.0.5"), "10.0.0.5");
    }
}
