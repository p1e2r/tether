//! tetherd: the Tether server.
//!
//! One HTTP port serves everything, so it works behind a reverse proxy or a
//! Cloudflare tunnel:
//! * `GET  /`               status page
//! * `GET  /api/health`     health check
//! * `WS   /ws/rendezvous`  devices register and request sessions
//! * `WS   /ws/relay?t=..`  relay for end-to-end encrypted session traffic

mod db;
mod relay;
mod rendezvous;

use axum::{routing::get, Router};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tracing::info;

pub struct Config {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    /// Public base URL clients should use for the relay, e.g. `wss://remote.example.com`.
    /// When unset it is derived from each request's Host header.
    pub public_url: Option<String>,
    pub relay_secret: String,
}

pub struct AppState {
    pub cfg: Config,
    pub db: db::Db,
    pub hub: rendezvous::Hub,
    pub relay: relay::Relay,
}

pub type Shared = Arc<AppState>;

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
                    std::fs::write(&p, &s)?;
                    s
                }
            }
        }
    };
    Ok(Config {
        bind: bind.parse()?,
        data_dir,
        public_url: std::env::var("TETHER_PUBLIC_URL").ok().filter(|s| !s.is_empty()).map(|s| s.trim_end_matches('/').to_string()),
        relay_secret,
    })
}

async fn index(axum::extract::State(st): axum::extract::State<Shared>) -> axum::response::Html<String> {
    let online = st.hub.online_count();
    axum::response::Html(format!(
        "<!doctype html><meta charset=utf-8><title>Tether server</title>\
         <body style=\"font:15px system-ui;background:#111;color:#ddd;display:grid;place-items:center;height:90vh\">\
         <div><h2 style=\"font-weight:600\">Tether server {}</h2><p>{online} device(s) online.</p>\
         <p style=\"color:#888\">Point your Tether clients at this address.</p></div>",
        env!("CARGO_PKG_VERSION")
    ))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cfg = load_config()?;
    let db = db::Db::open(&cfg.data_dir.join("tether.db"))?;
    let bind = cfg.bind;
    let st: Shared = Arc::new(AppState { cfg, db, hub: rendezvous::Hub::default(), relay: relay::Relay::default() });
    let app = Router::new()
        .route("/", get(index))
        .route("/api/health", get(|| async { "ok" }))
        .route("/ws/rendezvous", get(rendezvous::ws_handler))
        .route("/ws/relay", get(relay::ws_handler))
        .with_state(st);
    info!("tetherd {} listening on {bind}", env!("CARGO_PKG_VERSION"));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// Client IP, honouring proxy headers (Cloudflare, nginx).
pub fn client_ip(headers: &axum::http::HeaderMap, peer: SocketAddr) -> String {
    for h in ["cf-connecting-ip", "x-real-ip"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            return v.trim().to_string();
        }
    }
    if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = v.split(',').next() {
            return first.trim().to_string();
        }
    }
    peer.ip().to_string()
}

/// Base URL (ws:// or wss://) for this request.
pub fn base_url(st: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Some(u) = &st.cfg.public_url {
        return u.clone();
    }
    let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
        || headers.contains_key("cf-visitor");
    format!("{}://{host}", if https { "wss" } else { "ws" })
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}
