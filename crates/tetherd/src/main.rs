//! tetherd: the Tether server.
//!
//! One HTTP port serves everything, so it works behind a reverse proxy or a
//! Cloudflare tunnel:
//! * `GET  /`               the web console (devices, users, sessions, audit log)
//! * `GET  /api/health`     health check
//! * `/api/...`             REST API (`Authorization: Bearer tth_...`), see README
//! * `WS   /ws/rendezvous`  devices register and request sessions
//! * `WS   /ws/relay?t=..`  relay for end-to-end encrypted session traffic
//!
//! `tetherd relay` (or `TETHER_MODE=relay`) runs a relay node instead: only
//! `/ws/relay` and `/api/health`, see `relays`.

mod access;
mod actions;
mod adminroles;
mod alarms;
mod api;
mod assign;
mod auth;
mod cli;
mod db;
mod geo;
mod stun;
mod idp;
mod limits;
mod login;
mod policy;
mod relay;
mod relays;
mod custom;
mod rendezvous;
mod scopes;
mod store;
mod web;
mod webclient;

use axum::{
    extract::Request,
    http::{header, HeaderValue},
    middleware::Next,
    response::Response,
    routing::get,
    Router,
};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tracing::{error, info, warn};

pub struct Config {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    /// Public base URL clients should use for the relay, e.g. `wss://remote.example.com`.
    /// When unset it is derived from each request's Host header.
    pub public_url: Option<String>,
    pub relay_secret: String,
    /// UDP address of the STUN port for hole punching (`None`: off).
    pub stun_bind: Option<SocketAddr>,
    /// What devices are told about the STUN port: `host:port`, or `:port`
    /// for the host they reached the server at.
    pub stun_public: Option<String>,
    /// `TETHER_ALWAYS_USE_RELAY`: never help devices connect directly.
    pub always_relay: bool,
}

pub struct AppState {
    pub cfg: Config,
    pub db: db::Db,
    pub hub: rendezvous::Hub,
    pub relay: Arc<relay::Relay>,
    /// Relay nodes' health (distributed relays).
    pub relays: relays::Registry,
    /// The location database, for choosing the nearest relay.
    pub geo: geo::Geo,
    /// Failed logins, per user and per IP address.
    pub limiter: auth::Limiter,
    /// Small rate limits (ID changes, audit events, token creation).
    pub throttle: auth::Throttle,
    /// Sign-in providers: HTTP client and discovery cache.
    pub idp: idp::Runtime,
    /// Signs custom clients' provisioning files (`<data>/provision_key`).
    pub provision_key: ed25519_dalek::SigningKey,
    /// Tickets for the browser client at `/web/`.
    pub web: webclient::Tickets,
    /// `TETHER_BLOCKLIST`: addresses refused by the rendezvous, relay and STUN.
    pub blocklist: Arc<limits::Blocklist>,
    /// Alarm counters and when each alarm was last emailed.
    pub alarms: alarms::Alarms,
}

impl AppState {
    /// Write an audit record; a failure is logged, never fatal.
    /// Days the audit log is kept (0: forever), as RustDesk Pro's log
    /// retention.
    pub fn log_retention_days(&self) -> u32 {
        self.db.setting("log_retention_days").ok().flatten().and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    /// Drop audit entries past the retention period.
    pub fn prune_logs(&self) -> usize {
        let days = self.log_retention_days();
        if days == 0 {
            return 0;
        }
        let before = now() as i64 - days as i64 * 86_400;
        match self.db.prune_audit(before) {
            Ok(n) => n,
            Err(e) => {
                error!("log retention: {e:#}");
                0
            }
        }
    }

    pub fn audit(&self, a: db::NewAudit) {
        let raised = self.alarms.derive(&a, now());
        for a in std::iter::once(a).chain(raised) {
            if a.category == "alarm" {
                alarms::mail(self, &a);
            }
            if let Err(e) = self.db.audit(a) {
                error!("audit log: {e:#}");
            }
        }
    }
}

pub type Shared = Arc<AppState>;

/// A server state for unit tests: an in-memory database, a scratch data folder.
#[cfg(test)]
pub fn test_state() -> Shared {
    test_state_with(|_| {})
}

/// [`test_state`] with some settings changed.
#[cfg(test)]
pub fn test_state_with(change: impl FnOnce(&mut Config)) -> Shared {
    let data_dir = std::env::temp_dir().join(format!("tetherd-test-{}", tether_proto::crypto::random_token()));
    let mut cfg = Config { bind: SocketAddr::from(([127, 0, 0, 1], 0)), data_dir, public_url: None, relay_secret: "test".into(), stun_bind: None, stun_public: None, always_relay: false };
    change(&mut cfg);
    Arc::new(AppState {
        cfg,
        db: db::Db::open(std::path::Path::new(":memory:")).unwrap(),
        hub: rendezvous::Hub::default(),
        relay: Arc::new(relay::Relay::default()),
        relays: relays::Registry::default(),
        geo: geo::Geo::default(),
        limiter: auth::Limiter::default(),
        throttle: auth::Throttle::default(),
        alarms: Default::default(),
        idp: idp::Runtime::default(),
        provision_key: ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        web: webclient::Tickets::default(),
        blocklist: Arc::new(limits::Blocklist::default()),
    })
}

fn load_config() -> anyhow::Result<Config> {
    let data_dir = PathBuf::from(std::env::var("TETHER_DATA").unwrap_or_else(|_| "./data".into()));
    std::fs::create_dir_all(&data_dir)?;
    let bind = std::env::var("TETHER_BIND").unwrap_or_else(|_| format!("0.0.0.0:{}", tether_proto::DEFAULT_HTTP_PORT));
    let relay_secret = match std::env::var("TETHER_RELAY_SECRET") {
        Ok(s) if !s.is_empty() => s,
        _ => {
            let p = data_dir.join("relay_secret");
            match std::fs::read_to_string(&p) {
                Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    let s = tether_proto::crypto::random_token();
                    write_private(&p, &s)?;
                    s
                }
            }
        }
    };
    let bind: SocketAddr = bind.parse()?;
    // Hole punching: STUN on the same port number over UDP, unless set
    // otherwise (`TETHER_STUN_BIND`, or `off`).
    let stun_bind = match std::env::var("TETHER_STUN_BIND").ok().filter(|s| !s.is_empty()) {
        Some(s) if s.eq_ignore_ascii_case("off") => None,
        Some(s) => Some(s.parse().map_err(|_| anyhow::anyhow!("TETHER_STUN_BIND: {s:?} isn't an address like 0.0.0.0:21800"))?),
        None => Some(bind),
    };
    let stun_public = stun_bind.map(|b| {
        std::env::var("TETHER_STUN_ADDR").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| format!(":{}", b.port()))
    });
    Ok(Config {
        bind,
        data_dir,
        public_url: std::env::var("TETHER_PUBLIC_URL").ok().filter(|s| !s.is_empty()).map(|s| s.trim_end_matches('/').to_string()),
        relay_secret,
        stun_bind,
        stun_public,
        always_relay: limits::always_use_relay_env(),
    })
}

/// Write a file only its owner can read (mode 0600 on Unix).
fn write_private(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(contents.as_bytes())?;
        // An existing file keeps its old mode with `open`; set it again.
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)
    }
}

pub const INITIAL_PASSWORD_FILE: &str = "initial_admin_password";

/// First start: make the `admin` user. Its password comes from
/// `TETHER_ADMIN_PASSWORD`, or is random and goes to the log once and to
/// `<data>/initial_admin_password`. It must be changed at the first login.
fn first_admin(st: &AppState) -> anyhow::Result<()> {
    if st.db.user_count()? > 0 {
        return Ok(());
    }
    let from_env = std::env::var("TETHER_ADMIN_PASSWORD").ok().filter(|p| !p.is_empty());
    if let Some(p) = &from_env {
        if let Some(problem) = auth::password_problem(p) {
            anyhow::bail!("TETHER_ADMIN_PASSWORD: {problem}");
        }
    }
    let password = from_env.clone().unwrap_or_else(auth::random_password);
    st.db.create_user("admin", &auth::hash_password(&password), db::Role::Admin, true)?;
    st.audit(db::NewAudit { category: "console", action: "user_create".into(), user: "admin".into(), detail: "first admin, made at first start".into(), ..Default::default() });
    if from_env.is_some() {
        info!("created the web console user \"admin\" with the password from TETHER_ADMIN_PASSWORD; it must be changed at the first login");
    } else {
        let path = st.cfg.data_dir.join(INITIAL_PASSWORD_FILE);
        write_private(&path, &format!("{password}\n"))?;
        warn!(
            "created the web console user \"admin\" with the password {password} (also saved in {}). \
             Log in at the server's address and change it; this is shown only once.",
            path.display()
        );
    }
    Ok(())
}

/// Security headers on every answer.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: &'static str, v: &'static str| {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        // `connect-src 'self'`: the console's script fetches its own WebAssembly module.
        "default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    set(h, "x-frame-options", "DENY");
    set(h, "x-content-type-options", "nosniff");
    set(h, "referrer-policy", "same-origin");
    set(h, "cross-origin-opener-policy", "same-origin");
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let mode = std::env::args().nth(1).or_else(|| std::env::var("TETHER_MODE").ok()).unwrap_or_default();
    match mode.as_str() {
        "relay" => return relays::run_node().await,
        "" | "server" => {}
        "-h" | "--help" | "help" => {
            println!("tetherd {}\n\n{}", env!("CARGO_PKG_VERSION"), cli::HELP);
            return Ok(());
        }
        c if cli::is_command(c) => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            let code = tokio::task::spawn_blocking(move || cli::run(&mode, &args)).await??;
            std::process::exit(code);
        }
        other => anyhow::bail!("unknown command {other:?}; see `tetherd help`"),
    }
    let cfg = load_config()?;
    let db = db::Db::open(&cfg.data_dir.join("tether.db"))?;
    // The database holds password hashes and session data: owner only.
    #[cfg(unix)]
    for f in ["tether.db", "tether.db-wal", "tether.db-shm"] {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(cfg.data_dir.join(f), std::fs::Permissions::from_mode(0o600));
    }
    let bind = cfg.bind;
    let provision_key = custom::load_key(&cfg.data_dir)?;
    let geo = geo::Geo::open(geo::Geo::path_for(&cfg.data_dir));
    let st: Shared = Arc::new(AppState {
        cfg,
        db,
        hub: rendezvous::Hub::default(),
        relay: Arc::new(relay::Relay::from_env()),
        relays: relays::Registry::default(),
        geo,
        limiter: auth::Limiter::default(),
        throttle: auth::Throttle::default(),
        alarms: Default::default(),
        idp: idp::Runtime::default(),
        provision_key,
        web: webclient::Tickets::default(),
        blocklist: Arc::new(limits::Blocklist::from_env()),
    });
    first_admin(&st)?;
    relays::apply_main_limits(&st);
    if st.cfg.always_relay {
        info!("TETHER_ALWAYS_USE_RELAY: every session goes through a relay (no direct or hole-punched connections)");
    }
    tokio::spawn(st.blocklist.clone().watch());
    // Read TETHER_TRUSTED_PROXIES now, so a mistake in it shows at start.
    let _ = trusted_proxies();
    let pruner = st.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            every.tick().await;
            let n = pruner.prune_logs();
            if n > 0 {
                info!("log retention: removed {n} old audit entries");
            }
            let n = login::expire_device_logins(&pruner);
            if n > 0 {
                info!("two-step verification expiry: {n} app login(s) ended");
            }
        }
    });
    let watcher = st.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
        every.tick().await;
        loop {
            every.tick().await;
            watcher.geo.reload_if_changed();
        }
    });
    if let Some(b) = st.cfg.stun_bind {
        tokio::spawn(stun::serve(b, st.blocklist.clone(), st.hub.stun_seen.clone()));
    }
    let app = Router::new()
        .route("/api/health", get(|| async { "ok" }))
        .route("/ws/rendezvous", get(rendezvous::ws_handler))
        .route("/ws/relay", get(relay::ws_handler))
        .merge(api::routes())
        .merge(web::routes())
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(st);
    info!("tetherd {} listening on {bind}", env!("CARGO_PKG_VERSION"));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(relays::shutdown_signal())
        .await?;
    Ok(())
}

/// Proxies whose forwarding headers are believed (`TETHER_TRUSTED_PROXIES`:
/// addresses and ranges, comma-separated). Unset: this computer only
/// (127.0.0.0/8 and ::1), so a reverse proxy or cloudflared on the same
/// machine works without setting anything.
pub struct TrustedProxies(Vec<(std::net::IpAddr, u8)>);

impl TrustedProxies {
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        let v = v.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("127.0.0.0/8,::1");
        let mut out = Vec::new();
        for e in v.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            if e.eq_ignore_ascii_case("none") {
                continue;
            }
            out.push(tether_proto::ipmatch::parse_entry(e)?);
        }
        Ok(TrustedProxies(out))
    }

    pub fn trusts(&self, ip: std::net::IpAddr) -> bool {
        let Some(ip) = tether_proto::ipmatch::parse_ip(&ip.to_string()) else { return false };
        self.0.iter().any(|(net, bits)| tether_proto::ipmatch::contains(*net, *bits, ip))
    }
}

static TRUSTED_PROXIES: std::sync::OnceLock<TrustedProxies> = std::sync::OnceLock::new();

/// `TETHER_TRUSTED_PROXIES`, read once. A bad entry is logged and the
/// default (this computer only) is used.
pub fn trusted_proxies() -> &'static TrustedProxies {
    TRUSTED_PROXIES.get_or_init(|| {
        let v = std::env::var("TETHER_TRUSTED_PROXIES").ok();
        TrustedProxies::parse(v.as_deref()).unwrap_or_else(|e| {
            error!("TETHER_TRUSTED_PROXIES: {e}; trusting only this computer's own proxies");
            TrustedProxies::parse(None).expect("default")
        })
    })
}

/// The client's IP address: the TCP peer, or, when the peer is a trusted
/// proxy (`TETHER_TRUSTED_PROXIES`), the address the proxy reports.
pub fn client_ip(headers: &axum::http::HeaderMap, peer: SocketAddr) -> String {
    client_ip_with(trusted_proxies(), headers, peer)
}

/// [`client_ip`] with a given list of trusted proxies. From a trusted proxy:
/// `CF-Connecting-IP`, else `X-Real-IP`, else the right-most
/// `X-Forwarded-For` entry that isn't itself a trusted proxy (entries to its
/// left were written by the client and can't be believed). Headers that
/// aren't an IP address are ignored.
pub fn client_ip_with(trusted: &TrustedProxies, headers: &axum::http::HeaderMap, peer: SocketAddr) -> String {
    let peer_ip = tether_proto::ipmatch::parse_ip(&peer.ip().to_string()).unwrap_or(peer.ip());
    if !trusted.trusts(peer_ip) {
        return peer_ip.to_string();
    }
    let header_ip = |name: &str| {
        headers.get(name).and_then(|v| v.to_str().ok()).and_then(tether_proto::ipmatch::parse_ip).map(|ip| ip.to_string())
    };
    for h in ["cf-connecting-ip", "x-real-ip"] {
        if let Some(ip) = header_ip(h) {
            return ip;
        }
    }
    // Several X-Forwarded-For headers count as one list, in order.
    let hops: Vec<&str> = headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).collect();
    for hop in hops.iter().rev() {
        let Some(ip) = tether_proto::ipmatch::parse_ip(hop) else { break };
        if !trusted.trusts(ip) {
            return ip.to_string();
        }
    }
    peer_ip.to_string()
}

/// The request came over HTTPS (directly or through a proxy that says so).
pub fn is_https(headers: &axum::http::HeaderMap) -> bool {
    headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).is_some_and(|p| p.eq_ignore_ascii_case("https"))
        || headers.get("cf-visitor").and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("https"))
}

/// Base URL (ws:// or wss://) for this request.
pub fn base_url(st: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Some(u) = &st.cfg.public_url {
        return u.clone();
    }
    let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let https = is_https(headers) || headers.contains_key("cf-visitor");
    format!("{}://{host}", if https { "wss" } else { "ws" })
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[cfg(test)]
mod client_ip_tests {
    use super::*;
    use axum::http::HeaderMap;

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.insert(*k, v.parse().unwrap());
        }
        m
    }

    #[test]
    fn headers_from_anyone_are_ignored() {
        let peer: SocketAddr = "203.0.113.9:5555".parse().unwrap();
        for hdr in ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] {
            assert_eq!(client_ip(&h(&[(hdr, "1.2.3.4")]), peer), "203.0.113.9", "{hdr} believed from a client");
        }
        assert_eq!(client_ip(&HeaderMap::new(), peer), "203.0.113.9");
    }

    #[test]
    fn a_local_proxy_is_believed() {
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        assert_eq!(client_ip(&h(&[("cf-connecting-ip", "198.51.100.1"), ("x-real-ip", "198.51.100.2")]), peer), "198.51.100.1");
        assert_eq!(client_ip(&h(&[("x-real-ip", "198.51.100.2")]), peer), "198.51.100.2");
        // The proxy adds the address it saw at the end; earlier entries came from the client.
        assert_eq!(client_ip(&h(&[("x-forwarded-for", "1.2.3.4, 198.51.100.3")]), peer), "198.51.100.3");
        assert_eq!(client_ip(&h(&[]), peer), "127.0.0.1");
        let v6: SocketAddr = "[::1]:40000".parse().unwrap();
        assert_eq!(client_ip(&h(&[("x-real-ip", "198.51.100.2")]), v6), "198.51.100.2");
        // Junk in a header: ignored.
        assert_eq!(client_ip(&h(&[("x-real-ip", "not an address")]), peer), "127.0.0.1");
    }

    #[test]
    fn trusted_proxies_setting() {
        let t = TrustedProxies::parse(Some("10.0.0.0/8, 192.0.2.7")).unwrap();
        let from = |ip: &str| -> SocketAddr { format!("{ip}:4000").parse().unwrap() };
        let xff = h(&[("x-forwarded-for", "6.6.6.6, 198.51.100.5, 10.1.1.1")]);
        // A chain of two trusted proxies: the first untrusted hop from the right.
        assert_eq!(client_ip_with(&t, &xff, from("192.0.2.7")), "198.51.100.5");
        assert_eq!(client_ip_with(&t, &xff, from("10.9.9.9")), "198.51.100.5");
        // Setting it replaces the default: this computer isn't trusted any more.
        assert_eq!(client_ip_with(&t, &xff, from("127.0.0.1")), "127.0.0.1");
        assert_eq!(client_ip_with(&t, &xff, from("198.51.100.99")), "198.51.100.99");
        // A dual-stack socket's IPv4-mapped peer counts as the IPv4 address.
        assert_eq!(client_ip_with(&t, &xff, "[::ffff:192.0.2.7]:4000".parse().unwrap()), "198.51.100.5");
        assert_eq!(client_ip_with(&TrustedProxies::parse(Some("none")).unwrap(), &xff, from("127.0.0.1")), "127.0.0.1");
        assert!(TrustedProxies::parse(Some("10.0.0.0/8, proxy.example.com")).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CSP directive's sources, falling back to `default-src` as browsers do.
    fn sources<'a>(csp: &'a str, name: &str) -> Vec<&'a str> {
        let find = |n: &str| csp.split(';').map(str::trim).find(|d| d.split_whitespace().next() == Some(n)).map(|d| d.split_whitespace().skip(1).collect::<Vec<_>>());
        find(name).or_else(|| find("default-src")).unwrap_or_default()
    }

    /// Every console page loads `console.js`, which fetch()es its WebAssembly
    /// module and compiles it: the page's policy has to allow both.
    #[tokio::test]
    async fn console_pages_allow_their_script_to_load() {
        let st = test_state();
        let app = Router::new().merge(web::routes()).layer(axum::middleware::from_fn(security_headers)).with_state(st);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let r = http.get(format!("http://{addr}/login")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let csp = r.headers().get("content-security-policy").unwrap().to_str().unwrap().to_string();
        let body = r.text().await.unwrap();
        assert!(body.contains("src=\"/web/assets/console.js\""), "the page loads the console script");
        let script = sources(&csp, "script-src");
        assert!(script.contains(&"'self'") && script.contains(&"'wasm-unsafe-eval'"), "{csp}");
        assert!(sources(&csp, "connect-src").contains(&"'self'"), "console.js fetches /web/assets/tether_console_bg.wasm: {csp}");
    }
}
