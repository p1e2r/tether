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
//! their load. For each session the main server picks a node, as RustDesk
//! Server Pro does: with a location database (see [`crate::geo`]) the one
//! nearest the two computers, else the least busy one, taking turns on ties.
//! A node's place is its Geo override if the admin typed one, else where the
//! database puts its address. A node that misses its
//! heartbeats for 30 seconds, says it is stopping, or is turned off is
//! skipped. With no node online the main server's own relay carries the
//! session, as before.

use crate::{
    db::Db,
    geo::{distance_km, Point},
    Shared,
};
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
/// Relays this much farther than the nearest still count as near, so load
/// can choose between them.
pub const NEAR_KM: f64 = 200.0;
/// The Geo override of the main server's own relay.
pub const SETTING_MAIN_GEO: &str = "relay_main_geo";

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
    // Round 8: networks gave way to a Geo override (`lat, lon`).
    let has_geo: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('relays') WHERE name='geo')", [], |r| r.get(0))?;
    if !has_geo {
        c.execute_batch("ALTER TABLE relays ADD COLUMN geo TEXT NOT NULL DEFAULT '';")?;
    }
    // Round 11: bandwidth limits, Mbit/s (0: none).
    crate::db::add_column(c, "relays", "total_mbps", "INTEGER NOT NULL DEFAULT 0")?;
    crate::db::add_column(c, "relays", "session_mbps", "INTEGER NOT NULL DEFAULT 0")?;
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
    /// Its Geo override, `lat, lon`, or empty to look its address up.
    pub geo: String,
    #[serde(skip)]
    pub secret: String,
    pub enabled: bool,
    pub created: i64,
    /// Bandwidth limits it is told to keep, Mbit/s (0: none).
    pub total_mbps: u32,
    pub session_mbps: u32,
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
        geo: r.get(4)?,
        secret: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        created: r.get(7)?,
        total_mbps: r.get(8)?,
        session_mbps: r.get(9)?,
    })
}

const COLS: &str = "id, name, url, region, geo, secret, enabled, created, total_mbps, session_mbps";

/// What an admin fills in.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RelayInput {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub region: String,
    /// Geo override: `lat, lon`.
    #[serde(default)]
    pub geo: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Bandwidth limits, Mbit/s (0: none; not given: unchanged, 0 for a new relay).
    #[serde(default)]
    pub total_mbps: Option<u32>,
    #[serde(default)]
    pub session_mbps: Option<u32>,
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
        let geo = crate::geo::parse_point(&self.geo)?;
        if [self.total_mbps, self.session_mbps].iter().flatten().any(|m| *m > crate::limits::MAX_MBPS) {
            return Err(format!("Bandwidth limits are up to {} Mbit/s (0: no limit)", crate::limits::MAX_MBPS));
        }
        Ok(RelayInput {
            name: name.into(),
            url,
            region: region.into(),
            geo: geo.map(crate::geo::format_point).unwrap_or_default(),
            enabled: self.enabled,
            total_mbps: self.total_mbps,
            session_mbps: self.session_mbps,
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
                "INSERT INTO relays (name, url, region, geo, secret, enabled, created, total_mbps, session_mbps) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    i.name,
                    i.url,
                    i.region,
                    i.geo,
                    tether_proto::crypto::random_token(),
                    i.enabled.unwrap_or(true),
                    crate::now() as i64,
                    i.total_mbps.unwrap_or(0),
                    i.session_mbps.unwrap_or(0)
                ],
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
            "UPDATE relays SET name=?2, url=?3, region=?4, geo=?5, enabled=COALESCE(?6, enabled), total_mbps=COALESCE(?7, total_mbps), session_mbps=COALESCE(?8, session_mbps) WHERE id=?1",
            params![id, i.name, i.url, i.region, i.geo, i.enabled, i.total_mbps, i.session_mbps],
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

    pub fn delete_relay(&self, id: i64) -> Result<bool> {
        let c = self.0.lock().unwrap();
        Ok(c.execute("DELETE FROM relays WHERE id=?1", [id])? > 0)
    }
}

// --- choosing a relay ---------------------------------------------------------------

/// A relay that can take a session (`key` 0 is the main server's own).
#[derive(Debug, Clone)]
pub struct Candidate {
    pub key: i64,
    /// Where it is, if known.
    pub loc: Option<Point>,
    /// Sessions on it now (and handed to it since its last report).
    pub load: u64,
}

/// Pick a relay for a session between computers at `host` and `ctl` (where
/// the location database puts them). `preferred` is a relay the host's
/// custom client asks for. `turn` breaks ties so equal relays take turns.
///
/// Order: the preferred one; else, when a computer's place and some relays'
/// places are known, the relays nearest the two computers together (within
/// [`NEAR_KM`] of the nearest); else all. Least busy first among those.
pub fn choose(cands: &[Candidate], host: Option<Point>, ctl: Option<Point>, preferred: Option<i64>, turn: usize) -> Option<i64> {
    if let Some(p) = preferred {
        if cands.iter().any(|c| c.key == p) {
            return Some(p);
        }
    }
    let ends: Vec<Point> = [host, ctl].into_iter().flatten().collect();
    let mut pool: Vec<&Candidate> = cands.iter().collect();
    if !ends.is_empty() {
        let far = |c: &Candidate| c.loc.map(|l| ends.iter().map(|e| distance_km(l, *e)).sum::<f64>());
        let best = cands.iter().filter_map(far).fold(f64::INFINITY, f64::min);
        if best.is_finite() {
            let limit = best + NEAR_KM * ends.len() as f64;
            pool = cands.iter().filter(|c| far(c).is_some_and(|d| d <= limit)).collect();
        }
    }
    let least = pool.iter().map(|c| c.load).min()?;
    let tied: Vec<&&Candidate> = pool.iter().filter(|c| c.load == least).collect();
    Some(tied[turn % tied.len()].key)
}

/// Where a relay is: its Geo override, else where the database puts its
/// address (the host in its URL if that's an IP, else where its heartbeats
/// come from). Says which it was.
pub fn locate_node(st: &Shared, r: &RelayNode, heartbeat_ip: &str) -> Option<(Point, &'static str)> {
    if let Ok(Some(p)) = crate::geo::parse_point(&r.geo) {
        return Some((p, "set"));
    }
    let url_ip = reqwest::Url::parse(&r.url).ok().and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string())).and_then(|h| h.parse::<IpAddr>().ok());
    for ip in [url_ip, heartbeat_ip.parse().ok()].into_iter().flatten() {
        if let Some(p) = st.geo.locate(ip) {
            return Some((p, "looked up"));
        }
    }
    None
}

/// The main server's own relay's place (its Geo override only).
pub fn main_geo(st: &Shared) -> Option<Point> {
    st.db.setting(SETTING_MAIN_GEO).ok().flatten().and_then(|s| crate::geo::parse_point(&s).ok().flatten())
}

/// What a relay node last reported.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Health {
    /// Unix seconds of the last heartbeat, by this server's clock.
    pub last: u64,
    /// The time the relay wrote in that heartbeat (its own clock), to
    /// tell a replayed or reordered heartbeat from a new one.
    #[serde(skip)]
    pub ts: u64,
    pub active: u64,
    pub total: u64,
    pub bytes: u64,
    pub started: u64,
    pub version: String,
    pub stopping: bool,
    /// Where the heartbeat came from.
    pub ip: String,
    /// The bandwidth limits it keeps now (Mbit/s, 0: none) and whether its
    /// environment sets them (then the console's don't apply).
    pub total_mbps: u32,
    pub session_mbps: u32,
    pub limits_env: (bool, bool),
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
            Some(Candidate { key: r.id, loc: locate_node(st, r, &h.ip).map(|l| l.0), load: h.active + h.handed })
        })
        .collect();
    if cands.is_empty() {
        return builtin();
    }
    if builtin_in_pool(st) {
        cands.push(Candidate { key: 0, loc: main_geo(st), load: st.relay.active.load(Ordering::Relaxed) });
    }
    let turn = st.relays.turn.fetch_add(1, Ordering::Relaxed);
    let place = |ip: &str| ip.parse().ok().and_then(|ip| st.geo.locate(ip));
    let chosen = choose(&cands, place(host_ip), place(ctl_ip), preferred, turn);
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
    /// The bandwidth limits it keeps now (Mbit/s, 0: none).
    #[serde(default)]
    pub total_mbps: u32,
    #[serde(default)]
    pub session_mbps: u32,
    /// Its environment sets the total / per-session limit.
    #[serde(default)]
    pub limits_env: (bool, bool),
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
    let too_many = || (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({ "error": "too many heartbeats" }))).into_response();
    // Failed heartbeats are limited per address; they don't count against a
    // real relay's own limit below.
    let bad = |m: &str| {
        if !st.throttle.allow(&format!("relay-hb-bad:{ip}"), 60, 60, crate::now()) {
            return too_many();
        }
        (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": m }))).into_response()
    };
    let Some((id, mac)) = headers.get("x-tether-relay").and_then(|v| v.to_str().ok()).and_then(|v| v.split_once('.')) else {
        return bad("missing x-tether-relay");
    };
    let Ok(id) = id.parse::<i64>() else { return bad("bad relay id") };
    let Some(node) = st.db.relay(id).ok().flatten() else { return bad("unknown relay or wrong key") };
    if !tether_proto::crypto::ct_eq(sign(&node.secret, &body).as_bytes(), mac.as_bytes()) {
        warn!("relay heartbeat for {} from {ip} with a wrong key", node.name);
        return bad("unknown relay or wrong key");
    }
    if !st.throttle.allow(&format!("relay-hb:{id}"), 60, 60, crate::now()) {
        return too_many();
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
    // A replayed or reordered heartbeat changes nothing (one with the same
    // time only when it says the node is stopping).
    if hb.ts < prev.ts || (hb.ts == prev.ts && !(hb.stopping && !prev.stopping)) {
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
            // Liveness by this server's clock: a relay whose clock runs
            // ahead doesn't look online after its heartbeats stop.
            last: now,
            ts: hb.ts,
            active: hb.active,
            total: hb.total,
            bytes: hb.bytes,
            started: hb.started,
            version: hb.version.chars().take(32).collect(),
            stopping: hb.stopping,
            ip,
            total_mbps: hb.total_mbps,
            session_mbps: hb.session_mbps,
            limits_env: hb.limits_env,
            handed: 0,
        },
    );
    Json(serde_json::json!({ "ok": true, "name": node.name, "enabled": node.enabled, "total_mbps": node.total_mbps, "session_mbps": node.session_mbps })).into_response()
}

// --- relay node mode -------------------------------------------------------------

struct Node {
    relay: Arc<crate::relay::Relay>,
    id: String,
    secret: String,
    blocklist: Arc<crate::limits::Blocklist>,
}

/// The limits in the main server's answer to a heartbeat.
#[derive(Deserialize)]
struct HeartbeatAnswer {
    total_mbps: Option<u32>,
    session_mbps: Option<u32>,
}

/// Apply the main server's limits (an older main server sends none: no limit
/// from the console).
fn apply_answer(relay: &crate::relay::Relay, body: &str) {
    if let Ok(a) = serde_json::from_str::<HeartbeatAnswer>(body) {
        let (t, s) = (a.total_mbps.unwrap_or(0).min(crate::limits::MAX_MBPS), a.session_mbps.unwrap_or(0).min(crate::limits::MAX_MBPS));
        let before = (relay.limits.total_mbps(), relay.limits.session_mbps());
        relay.limits.set_configured(t, s);
        let after = (relay.limits.total_mbps(), relay.limits.session_mbps());
        if before != after {
            info!("bandwidth limits: total {}, per session {}", crate::limits::show(after.0), crate::limits::show(after.1));
        }
    }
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
    let node = Arc::new(Node {
        relay: Arc::new(crate::relay::Relay::from_env()),
        id: format!("r{id}"),
        secret: secret.to_string(),
        blocklist: Arc::new(crate::limits::Blocklist::from_env()),
    });
    tokio::spawn(node.blocklist.clone().watch());
    let app = Router::new()
        .route("/api/health", get(|| async { "ok" }))
        .route(
            "/ws/relay",
            get(|ws: WebSocketUpgrade, State(n): State<Arc<Node>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<Tok>| async move {
                if n.blocklist.blocked(&crate::client_ip(&headers, peer)) {
                    return StatusCode::FORBIDDEN.into_response();
                }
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
                total_mbps: r.limits.total_mbps(),
                session_mbps: r.limits.session_mbps(),
                limits_env: r.limits.env_set(),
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
    let relay2 = node.relay.clone();
    tokio::spawn(async move {
        let mut ok = None::<bool>;
        loop {
            let res = send2(false).await;
            let good = match res {
                Ok(r) if r.status().is_success() => {
                    apply_answer(&relay2, &r.text().await.unwrap_or_default());
                    true
                }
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

pub const SETTING_MAIN_TOTAL_MBPS: &str = "relay_main_total_mbps";
pub const SETTING_MAIN_SESSION_MBPS: &str = "relay_main_session_mbps";

/// The console's bandwidth limits for this server's own relay (total, per session).
pub fn main_limits(st: &Shared) -> (u32, u32) {
    let get = |k| st.db.setting(k).ok().flatten().and_then(|v| crate::limits::parse_mbps(&v)).unwrap_or(0);
    (get(SETTING_MAIN_TOTAL_MBPS), get(SETTING_MAIN_SESSION_MBPS))
}

/// Give this server's own relay the console's limits (the environment wins).
pub fn apply_main_limits(st: &Shared) {
    let (t, s) = main_limits(st);
    st.relay.limits.set_configured(t, s);
}

/// Set this server's own relay's bandwidth limits (Mbit/s, 0: none).
pub fn set_main_limits(st: &Shared, a: &crate::actions::Actor, total: u32, session: u32) -> Result<(), String> {
    admin(a)?;
    if total > crate::limits::MAX_MBPS || session > crate::limits::MAX_MBPS {
        return Err(format!("Bandwidth limits are up to {} Mbit/s (0: no limit)", crate::limits::MAX_MBPS));
    }
    if (total, session) == main_limits(st) {
        return Ok(());
    }
    let v = |m: u32| (m > 0).then(|| m.to_string());
    st.db.set_setting(SETTING_MAIN_TOTAL_MBPS, v(total).as_deref()).map_err(|e| e.to_string())?;
    st.db.set_setting(SETTING_MAIN_SESSION_MBPS, v(session).as_deref()).map_err(|e| e.to_string())?;
    apply_main_limits(st);
    a.audit(st, "settings_changed", "", format!("this server's relay bandwidth: total {}, per session {}", crate::limits::show(total), crate::limits::show(session)));
    Ok(())
}

/// The environment a node needs, for the console and the API.
/// Set where this server's own relay is (`lat, lon`; empty: unknown).
pub fn set_main_geo(st: &Shared, a: &crate::actions::Actor, geo: &str) -> Result<(), String> {
    admin(a)?;
    let p = crate::geo::parse_point(geo)?;
    if p == main_geo(st) {
        return Ok(());
    }
    st.db.set_setting(SETTING_MAIN_GEO, p.map(crate::geo::format_point).as_deref()).map_err(|e| e.to_string())?;
    a.audit(st, "settings_changed", "", match p {
        Some(p) => format!("this server's relay is at {}", crate::geo::format_point(p)),
        None => "this server's relay location cleared".into(),
    });
    Ok(())
}

/// Read the location database again (Settings › Relays › Reload).
pub fn reload_geo(st: &Shared, a: &crate::actions::Actor) -> Result<crate::geo::Status, String> {
    admin(a)?;
    let s = st.geo.reload();
    a.audit(st, "settings_changed", "", format!("location database reloaded ({})", if s.loaded { "loaded" } else { "none" }));
    Ok(s)
}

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
        "geo": main_geo(st).map(crate::geo::format_point).unwrap_or_default(),
        "total_mbps": st.relay.limits.total_mbps(),
        "session_mbps": st.relay.limits.session_mbps(),
        "limits_from_env": st.relay.limits.env_set(),
    })
}

/// A relay node with its status, for the API.
pub fn node_json(st: &Shared, r: &RelayNode) -> serde_json::Value {
    let h = st.relays.health(r.id).unwrap_or_default();
    let now = crate::now();
    let loc = locate_node(st, r, &h.ip);
    serde_json::json!({
        "id": r.id,
        "name": r.name,
        "url": r.url,
        "region": r.region,
        "geo": r.geo,
        "location": loc.map(|l| crate::geo::format_point(l.0)),
        "location_from": loc.map(|l| l.1),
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
        "total_mbps": r.total_mbps,
        "session_mbps": r.session_mbps,
        "keeps_total_mbps": h.total_mbps,
        "keeps_session_mbps": h.session_mbps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(key: i64, loc: Option<Point>, load: u64) -> Candidate {
        Candidate { key, loc, load }
    }
    const PARIS: Point = (48.8566, 2.3522);
    const LONDON: Point = (51.5074, -0.1278);
    const JAKARTA: Point = (-6.2088, 106.8456);
    const SINGAPORE: Point = (1.3521, 103.8198);
    const TOKYO: Point = (35.6762, 139.6503);

    #[test]
    fn nearest_then_least_busy() {
        let cands = [c(1, Some(PARIS), 5), c(2, Some(SINGAPORE), 3), c(3, None, 0), c(4, Some(LONDON), 1)];
        // Both computers in Asia: the Singapore relay, though busier than
        // the one with no known place.
        assert_eq!(choose(&cands, Some(JAKARTA), Some(TOKYO), None, 0), Some(2));
        // Both in Europe: Paris and London are both near, London is less busy.
        assert_eq!(choose(&cands, Some(PARIS), Some(LONDON), None, 0), Some(4));
        // Only one computer's place is known: nearest to it.
        assert_eq!(choose(&cands, None, Some(JAKARTA), None, 0), Some(2));
        // Jakarta to Paris: Paris and Singapore are about as far in total, so
        // both count as near and the less busy one wins; London is farther.
        assert_eq!(choose(&cands, Some(JAKARTA), Some(PARIS), None, 0), Some(2));
        // No places known: least busy of all.
        assert_eq!(choose(&cands, None, None, None, 7), Some(3));
        // No relay's place known: least busy.
        let blind = [c(1, None, 4), c(2, None, 2)];
        assert_eq!(choose(&blind, Some(JAKARTA), Some(TOKYO), None, 0), Some(2));
        // A preferred relay that is there wins; one that isn't is ignored.
        assert_eq!(choose(&cands, Some(JAKARTA), None, Some(1), 0), Some(1));
        assert_eq!(choose(&cands, Some(JAKARTA), None, Some(9), 0), Some(2));
        assert_eq!(choose(&[], None, None, None, 0), None);
    }

    /// With a real City database (`TETHER_TEST_GEOIP=<path>`, for instance
    /// MaxMind's GeoIP2-City-Test.mmdb), a session goes through the relay
    /// nearest the computers' addresses. Skipped without one.
    #[test]
    fn pick_by_database() {
        let Ok(path) = std::env::var("TETHER_TEST_GEOIP") else { return };
        let mut st = crate::test_state();
        Arc::get_mut(&mut st).unwrap().geo = crate::geo::Geo::open(path.into());
        assert!(st.geo.available());
        // In the test database 214.0.0.0/24 is Singapore, 214.0.1.0/24 Melbourne.
        let sg = st.db.create_relay(&RelayInput { name: "sg".into(), url: "ws://214.0.0.1:21800".into(), ..Default::default() }.clean().unwrap()).unwrap();
        let au = st.db.create_relay(&RelayInput { name: "au".into(), url: "wss://relay-au.example.com".into(), ..Default::default() }.clean().unwrap()).unwrap();
        let far = st.db.create_relay(&RelayInput { name: "paris".into(), url: "wss://relay-fr.example.com".into(), geo: "48.8566, 2.3522".into(), ..Default::default() }.clean().unwrap()).unwrap();
        {
            let mut h = st.relays.health.lock().unwrap();
            let now = crate::now();
            h.insert(sg.id, Health { last: now, ..Default::default() });
            // Its heartbeats come from Melbourne.
            h.insert(au.id, Health { last: now, ip: "214.0.1.9".into(), ..Default::default() });
            h.insert(far.id, Health { last: now, ..Default::default() });
        }
        assert_eq!(locate_node(&st, &sg, "").map(|l| l.1), Some("looked up"));
        assert_eq!(locate_node(&st, &far, "").map(|l| l.1), Some("set"));
        assert_eq!(pick(&st, "ws://main", "214.0.0.7", "214.0.0.8", None).name, "sg");
        assert_eq!(pick(&st, "ws://main", "214.0.1.7", "214.0.1.8", None).name, "au");
        // Unknown addresses: least busy (all idle: they take turns).
        let names: std::collections::HashSet<String> = (0..6).map(|_| pick(&st, "ws://main", "10.0.0.1", "10.0.0.2", None).name).collect();
        assert!(names.len() >= 2, "{names:?}");
    }

    #[test]
    fn ties_take_turns() {
        let cands = [c(1, None, 2), c(2, None, 2), c(3, None, 4)];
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

    async fn beat(st: &Shared, node: &RelayNode, ip: &str, ts: u64, good: bool) -> StatusCode {
        let body = serde_json::to_vec(&serde_json::json!({ "ts": ts, "active": 0, "total": 0, "bytes": 0, "started": 1 })).unwrap();
        let mac = if good { sign(&node.secret, &body) } else { "0".repeat(64) };
        let mut headers = HeaderMap::new();
        headers.insert("x-tether-relay", format!("{}.{mac}", node.id).parse().unwrap());
        let peer: SocketAddr = format!("{ip}:4000").parse().unwrap();
        heartbeat(State(st.clone()), ConnectInfo(peer), headers, Bytes::from(body)).await.status()
    }

    #[tokio::test]
    async fn heartbeats() {
        let st = crate::test_state();
        let node = st.db.create_relay(&RelayInput { name: "eu".into(), url: "wss://eu.example.com".into(), ..Default::default() }.clean().unwrap()).unwrap();
        // Bad heartbeats from the relay's address don't use up its own.
        for i in 0..100 {
            let want = if i < 60 { StatusCode::UNAUTHORIZED } else { StatusCode::TOO_MANY_REQUESTS };
            assert_eq!(beat(&st, &node, "198.51.100.7", crate::now(), false).await, want);
        }
        assert_eq!(beat(&st, &node, "198.51.100.7", crate::now(), true).await, StatusCode::OK);
        // A clock a little ahead: still online by the server's own clock,
        // so it goes stale when the heartbeats stop.
        let now = crate::now();
        assert_eq!(beat(&st, &node, "198.51.100.7", now + 100, true).await, StatusCode::OK);
        let h = st.relays.health(node.id).unwrap();
        assert!(h.last <= crate::now(), "liveness from the relay's clock: {} > {}", h.last, crate::now());
        assert!(!h.online(crate::now() + STALE_SECS + 1));
        // Its next heartbeat (clock still ahead) isn't taken for a replay.
        assert_eq!(beat(&st, &node, "198.51.100.7", now + 105, true).await, StatusCode::OK);
        // A replay of an older one, or of the last one, changes nothing.
        st.relays.health.lock().unwrap().get_mut(&node.id).unwrap().last = 5;
        assert_eq!(beat(&st, &node, "198.51.100.7", now + 50, true).await, StatusCode::OK);
        assert_eq!(beat(&st, &node, "198.51.100.7", now + 105, true).await, StatusCode::OK);
        assert_eq!(st.relays.health(node.id).unwrap().last, 5, "a replay kept the relay online");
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
    fn node_takes_limits_from_the_answer() {
        let r = crate::relay::Relay::with_limits(crate::limits::Limits::new(None, Some(7)));
        apply_answer(&r, r#"{"ok":true,"name":"eu","enabled":true,"total_mbps":300,"session_mbps":50}"#);
        assert_eq!((r.limits.total_mbps(), r.limits.session_mbps()), (300, 7), "its environment wins");
        apply_answer(&r, r#"{"ok":true,"name":"eu","enabled":true}"#);
        assert_eq!(r.limits.total_mbps(), 0, "an older main server: no limit");
        // Older nodes' heartbeats (no limits) still read.
        let hb: Heartbeat = serde_json::from_str(r#"{"ts":1,"active":0,"total":0,"bytes":0,"started":1}"#).unwrap();
        assert_eq!((hb.total_mbps, hb.limits_env), (0, (false, false)));
    }

    #[test]
    fn main_relay_limits() {
        let st = crate::test_state();
        let admin = st.db.create_user("boss", "x", crate::db::Role::Admin, false).unwrap();
        let admin = st.db.user(admin).unwrap().unwrap();
        let a = crate::actions::Actor { user: &admin, ip: "127.0.0.1", via: "test" };
        assert_eq!(main_limits(&st), (0, 0));
        set_main_limits(&st, &a, 1000, 25).unwrap();
        assert_eq!(main_limits(&st), (1000, 25));
        assert_eq!((st.relay.limits.total_mbps(), st.relay.limits.session_mbps()), (1000, 25), "applied at once");
        assert!(set_main_limits(&st, &a, crate::limits::MAX_MBPS + 1, 0).is_err());
        set_main_limits(&st, &a, 0, 0).unwrap();
        assert_eq!(st.relay.limits.total_mbps(), 0);
    }

    #[test]
    fn store() {
        let db = Db::memory();
        let i = RelayInput { name: "eu-1".into(), url: "wss://eu1.example.com".into(), region: "Europe".into(), geo: " 48.85661 2.35222".into(), enabled: None, total_mbps: Some(500), session_mbps: None };
        let r = db.create_relay(&i.clean().unwrap()).unwrap();
        assert!(r.enabled && r.secret.len() >= 32);
        assert_eq!(r.geo, "48.8566, 2.3522");
        assert!(RelayInput { geo: "somewhere".into(), ..i.clone() }.clean().is_err());
        assert!(db.create_relay(&i).is_err());
        let key = r.key();
        let r2 = db.rotate_relay_secret(r.id).unwrap().unwrap();
        assert_ne!(r2.key(), key);
        assert!(db.set_relay_enabled(r.id, false).unwrap());
        assert!(!db.relay(r.id).unwrap().unwrap().enabled);
        // Bandwidth limits: set at creation, kept when an edit doesn't name them.
        assert_eq!((r.total_mbps, r.session_mbps), (500, 0));
        db.update_relay(r.id, &RelayInput { session_mbps: Some(20), total_mbps: None, ..i.clone() }).unwrap();
        let r3 = db.relay(r.id).unwrap().unwrap();
        assert_eq!((r3.total_mbps, r3.session_mbps), (500, 20));
        assert!(RelayInput { total_mbps: Some(crate::limits::MAX_MBPS + 1), ..i.clone() }.clean().is_err());
        assert!(db.delete_relay(r.id).unwrap());
        assert!(db.relays().unwrap().is_empty());
    }
}
