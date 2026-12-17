//! Distributed relay servers.
//!
//! A relay node is the same `tetherd` binary started as `tetherd relay` (or
//! with `TETHER_MODE=relay`). It serves only `/ws/relay` and `/api/health`,
//! keeps no database and admits a socket only with a token the main server
//! signed for that node: each node has its own secret, made when an admin adds
//! it under Settings › Relays and shown once as the node's key
//! (`TETHER_RELAY_KEY=<id>.<secret>`). Tokens name the relay they are for
//! (`r<id>`; the main server's own relay is `main`) and expire as before.
//!
//! Nodes send a signed heartbeat to the main server every 10 seconds with
//! their load. For each session the main server picks a node: one whose
//! networks (IP prefixes) hold the host's address, else the controller's,
//! else the least busy one, taking turns on ties. A node that misses its
//! heartbeats for 30 seconds, says it is stopping, or is turned off is
//! skipped. With no node online the main server's own relay carries the
//! session, as before.

use crate::{db::Db, Shared};
use anyhow::{bail, Result};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Query, State, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tracing::{info, warn};

/// How often a node reports.
pub const HEARTBEAT_SECS: u64 = 10;
/// A node that hasn't reported for this long is offline.
pub const STALE_SECS: u64 = 30;
/// Most networks per relay, and longest list text.
const MAX_NETWORKS: usize = 64;

pub fn migrate(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS relays (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT UNIQUE NOT NULL COLLATE NOCASE,
           url TEXT NOT NULL,
           region TEXT NOT NULL DEFAULT '',
           networks TEXT NOT NULL DEFAULT '',
           secret TEXT NOT NULL,
           enabled INTEGER NOT NULL DEFAULT 1,
           created INTEGER NOT NULL
         );",
    )?;
    Ok(())
}

/// A relay node as the admin set it up.
#[derive(Debug, Clone, Serialize)]
pub struct RelayNode {
    pub id: i64,
    pub name: String,
    /// Its public address, `wss://relay1.example.com` (or `ws://` on a LAN).
    pub url: String,
    pub region: String,
    /// IP prefixes it serves first, as typed (`10.1.0.0/16, 2001:db8::/32`).
    pub networks: String,
    #[serde(skip)]
    pub secret: String,
    pub enabled: bool,
    pub created: i64,
}

impl RelayNode {
    /// The id used in its tokens.
    pub fn token_id(&self) -> String {
        format!("r{}", self.id)
    }
    /// The key its `TETHER_RELAY_KEY` holds.
    pub fn key(&self) -> String {
        format!("{}.{}", self.id, self.secret)
    }
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<RelayNode> {
    Ok(RelayNode {
        id: r.get(0)?,
        name: r.get(1)?,
        url: r.get(2)?,
        region: r.get(3)?,
        networks: r.get(4)?,
        secret: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        created: r.get(7)?,
    })
}

const COLS: &str = "id, name, url, region, networks, secret, enabled, created";

/// What an admin fills in.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RelayInput {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub networks: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

impl RelayInput {
    /// Check and tidy the fields.
    pub fn clean(&self) -> Result<RelayInput, String> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err("A relay needs a name (up to 64 characters)".into());
        }
        let url = clean_url(&self.url)?;
        let region = self.region.trim();
        if region.chars().count() > 64 {
            return Err("The region is up to 64 characters".into());
        }
        let nets = parse_networks(&self.networks)?;
        Ok(RelayInput {
            name: name.into(),
            url,
            region: region.into(),
            networks: nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "),
            enabled: self.enabled,
        })
    }
}

/// `wss://host[:port]` (or `ws://`, or http(s):// turned into ws(s)://), no path.
pub fn clean_url(s: &str) -> Result<String, String> {
    let s = s.trim().trim_end_matches('/');
    let s = if let Some(r) = s.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = s.strip_prefix("http://") {
        format!("ws://{r}")
    } else {
        s.to_string()
    };
    let u = reqwest::Url::parse(&s).map_err(|_| "The address looks like wss://relay1.example.com".to_string())?;
    if !matches!(u.scheme(), "ws" | "wss") || u.host_str().is_none() {
        return Err("The address starts with wss:// (or ws://)".into());
    }
    if u.query().is_some() || u.fragment().is_some() || !u.username().is_empty() || u.path() != "/" && !u.path().is_empty() {
        return Err("Just the relay's address, without a path, ? or #".into());
    }
    Ok(s.trim_end_matches('/').to_string())
}

impl Db {
    pub fn relays(&self) -> Result<Vec<RelayNode>> {
        let c = self.0.lock().unwrap();
        let mut stmt = c.prepare(&format!("SELECT {COLS} FROM relays ORDER BY name"))?;
        let rows = stmt.query_map([], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn relay(&self, id: i64) -> Result<Option<RelayNode>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {COLS} FROM relays WHERE id=?1"), [id], row).optional()?)
    }

    pub fn create_relay(&self, i: &RelayInput) -> Result<RelayNode> {
        let id = {
            let c = self.0.lock().unwrap();
            let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM relays WHERE name=?1)", [&i.name], |r| r.get(0))?;
            if taken {
                bail!("There is a relay called {} already", i.name);
            }
            c.execute(
                "INSERT INTO relays (name, url, region, networks, secret, enabled, created) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![i.name, i.url, i.region, i.networks, tether_proto::crypto::random_token(), i.enabled.unwrap_or(true), crate::now() as i64],
            )?;
            c.last_insert_rowid()
        };
        Ok(self.relay(id)?.expect("just made"))
    }

    pub fn update_relay(&self, id: i64, i: &RelayInput) -> Result<()> {
        let c = self.0.lock().unwrap();
        let taken: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM relays WHERE name=?1 AND id<>?2)", params![i.name, id], |r| r.get(0))?;
        if taken {
            bail!("There is a relay called {} already", i.name);
        }
        let n = c.execute(
            "UPDATE relays SET name=?2, url=?3, region=?4, networks=?5, enabled=COALESCE(?6, enabled) WHERE id=?1",
            params![id, i.name, i.url, i.region, i.networks, i.enabled],
        )?;
        if n == 0 {
            bail!("No such relay");
        }
        Ok(())
    }

    pub fn set_relay_enabled(&self, id: i64, on: bool) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("UPDATE relays SET enabled=?2 WHERE id=?1", params![id, on])? > 0)
    }

    /// A new secret; the old key stops working at once.
    pub fn rotate_relay_secret(&self, id: i64) -> Result<Option<RelayNode>> {
        {
            let c = self.0.lock().unwrap();
            if c.execute("UPDATE relays SET secret=?2 WHERE id=?1", params![id, tether_proto::crypto::random_token()])? == 0 {
                return Ok(None);
            }
        }
        self.relay(id)
    }

    /// The relay a device's custom client asks for, if any.
    pub fn device_relay(&self, _device: &str) -> Result<Option<i64>> {
        Ok(None)
    }

    pub fn delete_relay(&self, id: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM relays WHERE id=?1", [id])? > 0)
    }
}

// --- networks ------------------------------------------------------------------------

/// An IP prefix like `10.1.0.0/16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    bits: u8,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let (a, b) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match b {
            Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= max)?,
            None => max,
        };
        Some(Net { addr: mask(addr, bits), bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match (self.addr, ip) {
            // An IPv4 address seen as ::ffff:a.b.c.d.
            (IpAddr::V4(_), IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => return false,
            },
            (_, ip) => ip,
        };
        self.addr.is_ipv4() == ip.is_ipv4() && mask(ip, self.bits) == self.addr
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

fn mask(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
            IpAddr::V4((u32::from(v) & m).into())
        }
        IpAddr::V6(v) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits as u32) };
            IpAddr::V6((u128::from(v) & m).into())
        }
    }
}

/// Prefixes separated by commas, spaces or new lines.
pub fn parse_networks(s: &str) -> Result<Vec<Net>, String> {
    let mut out = Vec::new();
    for part in s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()) {
        let n = Net::parse(part).ok_or_else(|| format!("{part} isn't an IP prefix like 10.1.0.0/16"))?;
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.len() > MAX_NETWORKS {
        return Err(format!("Up to {MAX_NETWORKS} networks per relay"));
    }
    Ok(out)
}

// --- choosing a relay ---------------------------------------------------------------

/// A relay that can take a session (`key` 0 is the main server's own).
#[derive(Debug, Clone)]
pub struct Candidate {
    pub key: i64,
    pub networks: Vec<Net>,
    /// Sessions on it now (and handed to it since its last report).
    pub load: u64,
}

/// Pick a relay for a session between `host` and `ctl` (their addresses as
/// the server sees them). `preferred` is a relay the host's custom client
/// asks for. `turn` breaks ties so equal relays take turns.
///
/// Order: the preferred one, then relays whose networks hold the host, then
/// those that hold the controller, then all of them; least busy first.
pub fn choose(cands: &[Candidate], host: Option<IpAddr>, ctl: Option<IpAddr>, preferred: Option<i64>, turn: usize) -> Option<i64> {
    if let Some(p) = preferred {
        if cands.iter().any(|c| c.key == p) {
            return Some(p);
        }
    }
    let near = |ip: Option<IpAddr>| -> Vec<&Candidate> {
        match ip {
            Some(ip) => cands.iter().filter(|c| c.networks.iter().any(|n| n.contains(ip))).collect(),
            None => Vec::new(),
        }
    };
    let mut pool = near(host);
    if pool.is_empty() {
        pool = near(ctl);
    }
    if pool.is_empty() {
        pool = cands.iter().collect();
    }
    let least = pool.iter().map(|c| c.load).min()?;
    let tied: Vec<&&Candidate> = pool.iter().filter(|c| c.load == least).collect();
    Some(tied[turn % tied.len()].key)
}

/// What a relay node last reported.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Health {
    /// Unix seconds of the last heartbeat.
    pub last: u64,
    pub active: u64,
    pub total: u64,
    pub bytes: u64,
    pub started: u64,
    pub version: String,
    pub stopping: bool,
    /// Where the heartbeat came from.
    pub ip: String,
    /// Sessions handed to it since that heartbeat.
    #[serde(skip)]
    pub handed: u64,
}

impl Health {
    pub fn online(&self, now: u64) -> bool {
        self.last > 0 && !self.stopping && now.saturating_sub(self.last) <= STALE_SECS
    }
}

#[derive(Default)]
pub struct Registry {
    health: Mutex<HashMap<i64, Health>>,
    turn: AtomicUsize,
}

impl Registry {
    pub fn health(&self, id: i64) -> Option<Health> {
        self.health.lock().unwrap().get(&id).cloned()
    }
    pub fn forget(&self, id: i64) {
        self.health.lock().unwrap().remove(&id);
    }
}

/// The relay a session goes through.
#[derive(Debug, Clone)]
pub struct Picked {
    /// Token id: `main` or `r<n>`.
    pub token_id: String,
    /// Shown in the console and the audit log.
    pub name: String,
    /// `ws(s)://...` without `/ws/relay`.
    pub base: String,
    pub secret: String,
}

pub const SETTING_POOL: &str = "relay_builtin_pool";

/// The main server's own relay takes sessions even while nodes are online.
pub fn builtin_in_pool(st: &Shared) -> bool {
    st.db.setting(SETTING_POOL).ok().flatten().as_deref() == Some("1")
}

/// Choose the relay for a new session. `base` is the main server's own
/// address (for its built-in relay).
pub fn pick(st: &Shared, base: &str, host_ip: &str, ctl_ip: &str, preferred: Option<i64>) -> Picked {
    let builtin = || Picked { token_id: "main".into(), name: "This server".into(), base: base.to_string(), secret: st.cfg.relay_secret.clone() };
    let nodes: Vec<RelayNode> = st.db.relays().unwrap_or_default().into_iter().filter(|r| r.enabled).collect();
    if nodes.is_empty() {
        return builtin();
    }
    let now = crate::now();
    let mut health = st.relays.health.lock().unwrap();
    let mut cands: Vec<Candidate> = nodes
        .iter()
        .filter_map(|r| {
            let h = health.get(&r.id).filter(|h| h.online(now))?;
            Some(Candidate { key: r.id, networks: parse_networks(&r.networks).unwrap_or_default(), load: h.active + h.handed })
        })
        .collect();
    if cands.is_empty() {
        return builtin();
    }
    if builtin_in_pool(st) {
        cands.push(Candidate { key: 0, networks: Vec::new(), load: st.relay.active.load(Ordering::Relaxed) });
    }
    let turn = st.relays.turn.fetch_add(1, Ordering::Relaxed);
    let chosen = choose(&cands, host_ip.parse().ok(), ctl_ip.parse().ok(), preferred, turn);
    match chosen.and_then(|k| nodes.iter().find(|r| r.id == k)) {
        Some(r) => {
            if let Some(h) = health.get_mut(&r.id) {
                h.handed += 1;
            }
            Picked { token_id: r.token_id(), name: r.name.clone(), base: r.url.clone(), secret: r.secret.clone() }
        }
        None => builtin(),
    }
}

// --- heartbeats ------------------------------------------------------------------

/// A relay node's report, signed with its secret (`x-tether-relay: <id>.<hex hmac of the body>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Heartbeat {
    pub ts: u64,
    pub active: u64,
    pub total: u64,
    pub bytes: u64,
    pub started: u64,
    #[serde(default)]
    pub version: String,
    /// The node is shutting down: send no new sessions.
    #[serde(default)]
    pub stopping: bool,
}

fn sign(secret: &str, body: &[u8]) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("hmac");
    m.update(b"tether-relay-heartbeat-v1\n");
    m.update(body);
    hex::encode(m.finalize().into_bytes())
}

/// `POST /api/relays/heartbeat` from a relay node.
pub async fn heartbeat(State(st): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let ip = crate::client_ip(&headers, peer);
    let bad = |m: &str| (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": m }))).into_response();
    if !st.throttle.allow(&format!("relay-hb:{ip}"), 60, 60, crate::now()) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({ "error": "too many heartbeats" }))).into_response();
    }
    let Some((id, mac)) = headers.get("x-tether-relay").and_then(|v| v.to_str().ok()).and_then(|v| v.split_once('.')) else {
        return bad("missing x-tether-relay");
    };
    let Ok(id) = id.parse::<i64>() else { return bad("bad relay id") };
    let Some(node) = st.db.relay(id).ok().flatten() else { return bad("unknown relay or wrong key") };
    if !tether_proto::crypto::ct_eq(sign(&node.secret, &body).as_bytes(), mac.as_bytes()) {
        warn!("relay heartbeat for {} from {ip} with a wrong key", node.name);
        return bad("unknown relay or wrong key");
    }
    let Ok(hb) = serde_json::from_slice::<Heartbeat>(&body) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "bad heartbeat" }))).into_response();
    };
    let now = crate::now();
    if hb.ts.abs_diff(now) > 120 {
        return bad("the relay's clock is off by more than 2 minutes");
    }
    let mut health = st.relays.health.lock().unwrap();
    let prev = health.get(&id).cloned().unwrap_or_default();
    // A replayed or reordered heartbeat changes nothing.
    if hb.ts < prev.last {
        return Json(serde_json::json!({ "ok": true, "name": node.name })).into_response();
    }
    if !prev.online(now) && !hb.stopping {
        info!("relay {} online from {ip}", node.name);
    }
    if hb.stopping && !prev.stopping {
        info!("relay {} is stopping", node.name);
    }
    health.insert(
        id,
        Health {
            last: hb.ts.max(prev.last),
            active: hb.active,
            total: hb.total,
            bytes: hb.bytes,
            started: hb.started,
            version: hb.version.chars().take(32).collect(),
            stopping: hb.stopping,
            ip,
            handed: 0,
        },
    );
    Json(serde_json::json!({ "ok": true, "name": node.name, "enabled": node.enabled })).into_response()
}

// --- relay node mode -------------------------------------------------------------

struct Node {
    relay: Arc<crate::relay::Relay>,
    id: String,
    secret: String,
}

#[derive(Deserialize)]
struct Tok {
    t: String,
}

/// `tetherd relay`: only the relay, admitting tokens the main server signed
/// for this node, and a heartbeat to the main server.
pub async fn run_node() -> Result<()> {
    let key = std::env::var("TETHER_RELAY_KEY").unwrap_or_default();
    let Some((id, secret)) = key.trim().split_once('.').filter(|(i, s)| i.parse::<i64>().is_ok() && s.len() >= 16) else {
        bail!("set TETHER_RELAY_KEY to the key the console showed when you added this relay (Settings › Relays)");
    };
    let server = std::env::var("TETHER_SERVER").unwrap_or_default();
    let server = server.trim().trim_end_matches('/');
    let server = if let Some(r) = server.strip_prefix("wss://") {
        format!("https://{r}")
    } else if let Some(r) = server.strip_prefix("ws://") {
        format!("http://{r}")
    } else {
        server.to_string()
    };
    if !server.starts_with("http://") && !server.starts_with("https://") {
        bail!("set TETHER_SERVER to the main server's address, for example https://remote.example.com");
    }
    let bind: SocketAddr =
        std::env::var("TETHER_BIND").unwrap_or_else(|_| format!("0.0.0.0:{}", tether_proto::DEFAULT_HTTP_PORT)).parse()?;
    let node = Arc::new(Node { relay: Arc::new(crate::relay::Relay::default()), id: format!("r{id}"), secret: secret.to_string() });
    let app = Router::new()
        .route("/api/health", get(|| async { "ok" }))
        .route(
            "/ws/relay",
            get(|ws: WebSocketUpgrade, State(n): State<Arc<Node>>, Query(q): Query<Tok>| async move {
                crate::relay::upgrade(ws, n.relay.clone(), &n.secret, &n.id, &q.t)
            }),
        )
        .with_state(node.clone());
    let listener = tokio::net::TcpListener::bind(bind).await?;
    info!("tetherd {} relay node {} listening on {bind}, reporting to {server}", env!("CARGO_PKG_VERSION"), node.id);
    let hb_url = format!("{server}/api/relays/heartbeat");
    let client = reqwest::Client::builder().timeout(Duration::from_secs(8)).build()?;
    let (id_s, secret_s) = (id.to_string(), secret.to_string());
    let send = {
        let node = node.clone();
        let client = client.clone();
        let hb_url = hb_url.clone();
        move |stopping: bool| {
            let r = &node.relay;
            let hb = Heartbeat {
                ts: crate::now(),
                active: r.active.load(Ordering::Relaxed),
                total: r.total.load(Ordering::Relaxed),
                bytes: r.bytes.load(Ordering::Relaxed),
                started: r.started,
                version: env!("CARGO_PKG_VERSION").into(),
                stopping,
            };
            let body = serde_json::to_vec(&hb).expect("json");
            let mac = sign(&secret_s, &body);
            client
                .post(&hb_url)
                .header("content-type", "application/json")
                .header("x-tether-relay", format!("{id_s}.{mac}"))
                .body(body)
                .send()
        }
    };
    let send2 = send.clone();
    tokio::spawn(async move {
        let mut ok = None::<bool>;
        loop {
            let res = send2(false).await;
            let good = match res {
                Ok(r) if r.status().is_success() => true,
                Ok(r) => {
                    let code = r.status();
                    let text = r.text().await.unwrap_or_default();
                    if ok != Some(false) {
                        warn!("the main server refused this relay's heartbeat ({code}): {text}");
                    }
                    false
                }
                Err(e) => {
                    if ok != Some(false) {
                        warn!("can't reach the main server at {hb_url}: {e}");
                    }
                    false
                }
            };
            if good && ok != Some(true) {
                info!("reporting to the main server");
            }
            ok = Some(good);
            tokio::time::sleep(Duration::from_secs(HEARTBEAT_SECS)).await;
        }
    });
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            info!("stopping: telling the main server");
            let _ = tokio::time::timeout(Duration::from_secs(3), send(true)).await;
        })
        .await?;
    Ok(())
}

/// Ctrl+C or SIGTERM (`docker stop`).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(t) => t,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

// --- changes from the console and the API (admins, audited) ------------------------

fn admin(a: &crate::actions::Actor) -> Result<(), String> {
    if a.user.is_admin() {
        Ok(())
    } else {
        Err("Only admins can do that".into())
    }
}

/// Add a relay node; the answer holds its secret (shown once).
pub fn add(st: &Shared, a: &crate::actions::Actor, i: &RelayInput) -> Result<RelayNode, String> {
    admin(a)?;
    let i = i.clean()?;
    let r = st.db.create_relay(&i).map_err(|e| e.to_string())?;
    a.audit(st, "relay_add", "", format!("{} ({})", r.name, r.url));
    Ok(r)
}

pub fn edit(st: &Shared, a: &crate::actions::Actor, id: i64, i: &RelayInput) -> Result<(), String> {
    admin(a)?;
    let i = i.clean()?;
    st.db.update_relay(id, &i).map_err(|e| e.to_string())?;
    let state = match i.enabled {
        Some(true) => ", turned on",
        Some(false) => ", turned off",
        None => "",
    };
    a.audit(st, "relay_change", "", format!("{} ({}){state}", i.name, i.url));
    Ok(())
}

pub fn set_enabled(st: &Shared, a: &crate::actions::Actor, id: i64, on: bool) -> Result<(), String> {
    admin(a)?;
    let r = st.db.relay(id).map_err(|e| e.to_string())?.ok_or("No such relay")?;
    st.db.set_relay_enabled(id, on).map_err(|e| e.to_string())?;
    a.audit(st, "relay_change", "", format!("{} turned {}", r.name, if on { "on" } else { "off" }));
    Ok(())
}

/// A new key for a node; the old one stops working at once.
pub fn new_key(st: &Shared, a: &crate::actions::Actor, id: i64) -> Result<RelayNode, String> {
    admin(a)?;
    let r = st.db.rotate_relay_secret(id).map_err(|e| e.to_string())?.ok_or("No such relay")?;
    st.relays.forget(id);
    a.audit(st, "relay_key", "", format!("new key for {}", r.name));
    Ok(r)
}

pub fn remove(st: &Shared, a: &crate::actions::Actor, id: i64) -> Result<(), String> {
    admin(a)?;
    let r = st.db.relay(id).map_err(|e| e.to_string())?.ok_or("No such relay")?;
    st.db.delete_relay(id).map_err(|e| e.to_string())?;
    st.relays.forget(id);
    a.audit(st, "relay_delete", "", r.name);
    Ok(())
}

pub fn set_pool(st: &Shared, a: &crate::actions::Actor, on: bool) -> Result<(), String> {
    admin(a)?;
    st.db.set_setting(SETTING_POOL, on.then_some("1")).map_err(|e| e.to_string())?;
    a.audit(st, "settings_changed", "", format!("this server's relay {}", if on { "takes sessions while relay nodes are online" } else { "only when no relay node is online" }));
    Ok(())
}

/// The environment a node needs, for the console and the API.
pub fn node_env(r: &RelayNode, main: &str) -> String {
    format!("TETHER_RELAY_KEY={}\nTETHER_SERVER={main}", r.key())
}

/// Status of the main server's own relay, for the console and the API.
pub fn builtin_status(st: &Shared) -> serde_json::Value {
    serde_json::json!({
        "active": st.relay.active.load(Ordering::Relaxed),
        "total": st.relay.total.load(Ordering::Relaxed),
        "bytes": st.relay.bytes.load(Ordering::Relaxed),
        "started": st.relay.started,
        "in_pool": builtin_in_pool(st),
    })
}

/// A relay node with its status, for the API.
pub fn node_json(st: &Shared, r: &RelayNode) -> serde_json::Value {
    let h = st.relays.health(r.id).unwrap_or_default();
    let now = crate::now();
    serde_json::json!({
        "id": r.id,
        "name": r.name,
        "url": r.url,
        "region": r.region,
        "networks": r.networks,
        "enabled": r.enabled,
        "created": r.created,
        "online": r.enabled && h.online(now),
        "stopping": h.stopping,
        "last_heartbeat": h.last,
        "active": h.active,
        "total": h.total,
        "bytes": h.bytes,
        "started": h.started,
        "version": h.version,
        "ip": h.ip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(key: i64, nets: &str, load: u64) -> Candidate {
        Candidate { key, networks: parse_networks(nets).unwrap(), load }
    }
    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn networks() {
        let n = Net::parse("10.1.2.3/16").unwrap();
        assert_eq!(n.to_string(), "10.1.0.0/16");
        assert!(n.contains("10.1.200.9".parse().unwrap()));
        assert!(!n.contains("10.2.0.1".parse().unwrap()));
        assert!(n.contains("::ffff:10.1.0.5".parse().unwrap()));
        let v6 = Net::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!v6.contains("10.1.0.5".parse().unwrap()));
        assert_eq!(Net::parse("192.168.1.7").unwrap().to_string(), "192.168.1.7/32");
        assert!(Net::parse("10.0.0.0/33").is_none() && Net::parse("nope").is_none());
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert_eq!(parse_networks("10.0.0.0/8,\n 192.168.0.0/16 10.0.0.0/8").unwrap().len(), 2);
        assert!(parse_networks("10.0.0.0/8, bad").is_err());
    }

    #[test]
    fn choose_near_then_least_busy() {
        let cands = [c(1, "10.1.0.0/16", 5), c(2, "10.2.0.0/16", 0), c(3, "", 1)];
        // The host's network wins even when busier.
        assert_eq!(choose(&cands, ip("10.1.4.4"), ip("10.2.0.1"), None, 0), Some(1));
        // Then the controller's.
        assert_eq!(choose(&cands, ip("8.8.8.8"), ip("10.2.0.1"), None, 0), Some(2));
        // Then the least busy of all.
        assert_eq!(choose(&cands, ip("8.8.8.8"), ip("9.9.9.9"), None, 0), Some(2));
        assert_eq!(choose(&cands, None, None, None, 7), Some(2));
        // A preferred relay that is there wins; one that isn't is ignored.
        assert_eq!(choose(&cands, ip("10.1.4.4"), None, Some(3), 0), Some(3));
        assert_eq!(choose(&cands, ip("10.1.4.4"), None, Some(9), 0), Some(1));
        assert_eq!(choose(&[], None, None, None, 0), None);
    }

    #[test]
    fn ties_take_turns() {
        let cands = [c(1, "", 2), c(2, "", 2), c(3, "", 4)];
        let picks: Vec<_> = (0..4).map(|t| choose(&cands, None, None, None, t).unwrap()).collect();
        assert_eq!(picks, vec![1, 2, 1, 2]);
    }

    #[test]
    fn failover_skips_offline() {
        let now = 1_000;
        let live = Health { last: now - 5, ..Default::default() };
        let stale = Health { last: now - STALE_SECS - 1, ..Default::default() };
        let stopping = Health { last: now, stopping: true, ..Default::default() };
        assert!(live.online(now));
        assert!(!stale.online(now) && !stopping.online(now) && !Health::default().online(now));
    }

    #[test]
    fn urls() {
        assert_eq!(clean_url("https://relay1.example.com/").unwrap(), "wss://relay1.example.com");
        assert_eq!(clean_url("ws://10.0.0.5:21900").unwrap(), "ws://10.0.0.5:21900");
        assert!(clean_url("wss://x.example.com/path").is_err());
        assert!(clean_url("ftp://x").is_err());
    }

    #[test]
    fn heartbeat_signature() {
        let a = sign("secret-one", b"{}");
        assert_eq!(a, sign("secret-one", b"{}"));
        assert_ne!(a, sign("secret-two", b"{}"));
        assert_ne!(a, sign("secret-one", b"{ }"));
    }

    #[test]
    fn store() {
        let db = Db::memory();
        let i = RelayInput { name: "eu-1".into(), url: "wss://eu1.example.com".into(), region: "Europe".into(), networks: "10.0.0.0/8".into(), enabled: None };
        let r = db.create_relay(&i.clean().unwrap()).unwrap();
        assert!(r.enabled && r.secret.len() >= 32);
        assert!(db.create_relay(&i).is_err());
        let key = r.key();
        let r2 = db.rotate_relay_secret(r.id).unwrap().unwrap();
        assert_ne!(r2.key(), key);
        assert!(db.set_relay_enabled(r.id, false).unwrap());
        assert!(!db.relay(r.id).unwrap().unwrap().enabled);
        assert!(db.delete_relay(r.id).unwrap());
        assert!(db.relays().unwrap().is_empty());
    }
}
