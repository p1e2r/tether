//! Background engine: keeps the rendezvous link up, answers incoming
//! sessions and brokers outgoing ones. Shared by the GUI and headless modes.

use crate::config::Config;
use anyhow::{anyhow, Result};
use std::{
    collections::HashMap,
    sync::{atomic::{AtomicU32, Ordering}, Arc, Mutex},
    time::Duration,
};
use tether_proto::{
    crypto,
    msg::SessionKind,
    rendezvous::{ConnectResult, FromServer, ToServer},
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
}

pub struct Core {
    pub state: Mutex<State>,
    to_server: Mutex<Option<mpsc::UnboundedSender<ToServer>>>,
    pending: Mutex<HashMap<u32, oneshot::Sender<ConnectResult>>>,
    next_req: AtomicU32,
    pub rt: tokio::runtime::Handle,
    /// Called when state changes (GUI repaint).
    pub notify: Mutex<Option<Box<dyn Fn() + Send>>>,
    reconnect: tokio::sync::Notify,
    /// A window is open, so someone can answer accept prompts.
    pub ui: std::sync::atomic::AtomicBool,
}

pub type CoreRef = Arc<Core>;

impl Core {
    pub fn start(cfg: Config, rt: tokio::runtime::Handle) -> CoreRef {
        let core = Arc::new(Core {
            state: Mutex::new(State {
                id: cfg.last_id.clone(),
                cfg,
                link: Link::Connecting,
                otp: crypto::random_password(6),
                incoming: Vec::new(),
                asks: Vec::new(),
                failures: Vec::new(),
            }),
            to_server: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            next_req: AtomicU32::new(1),
            rt: rt.clone(),
            notify: Mutex::new(None),
            reconnect: tokio::sync::Notify::new(),
            ui: std::sync::atomic::AtomicBool::new(false),
        });
        let c = core.clone();
        rt.spawn(async move { c.rendezvous_loop().await });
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
        f(&mut st.cfg);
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
        self.state.lock().unwrap().otp = crypto::random_password(6);
        self.changed();
    }

    pub fn send(&self, m: ToServer) {
        if let Some(tx) = self.to_server.lock().unwrap().as_ref() {
            let _ = tx.send(m);
        }
    }

    /// Ask the server for a session with `target`.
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
        let reg = ToServer::Register {
            uuid: cfg.uuid.clone(),
            secret: cfg.secret.clone(),
            pubkey: cfg.keypair.public.clone(),
            hostname: whoami::fallible::hostname().unwrap_or_else(|_| "computer".into()),
            os: std::env::consts::OS.to_string(),
            username: whoami::username(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            direct_addrs: vec![],
            account_token: None,
        };
        transport::send_plain(&mut sink, &reg).await?;

        let (tx, mut rx) = mpsc::unbounded_channel::<ToServer>();
        *self.to_server.lock().unwrap() = Some(tx.clone());
        let writer = tokio::spawn(async move {
            let mut sink: FrameSink = sink;
            let mut ping = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    m = rx.recv() => match m {
                        Some(m) => if transport::send_plain(&mut sink, &m).await.is_err() { break },
                        None => break,
                    },
                    _ = ping.tick() => if transport::send_plain(&mut sink, &ToServer::Ping(0)).await.is_err() { break },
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
                FromServer::Registered { id, .. } => {
                    info!("online as {}", tether_proto::id::pretty(&id));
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
                FromServer::Incoming { session, relay, controller, kind, perms, preauthorized: _, controller_pubkey } => {
                    let core = self.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        crate::host::run(core, tx, session, relay, controller, kind, perms, controller_pubkey).await;
                    });
                }
                FromServer::Error(e) => {
                    warn!("server: {e}");
                    if e.contains("secret mismatch") || e.contains("replaced") {
                        break Err(anyhow!(e));
                    }
                }
                FromServer::IdChanged { id } => {
                    self.state.lock().unwrap().id = Some(id);
                    self.changed();
                }
                FromServer::HelloOk { .. } | FromServer::Pong(_) | FromServer::StrategyUpdate(_) | FromServer::Kill { .. } => {}
            }
        };
        writer.abort();
        res
    }
}
