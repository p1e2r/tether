//! Relay: pairs the host and controller WebSockets of one session and copies
//! frames between them. Frames are Noise ciphertext; the relay can't read them.

use crate::Shared;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::sync::oneshot;
use tracing::{debug, info};

#[derive(Default)]
pub struct Relay {
    waiting: Mutex<HashMap<String, (char, oneshot::Sender<WebSocket>)>>,
}

#[derive(Deserialize)]
pub struct RelayQuery {
    t: String,
}

pub async fn ws_handler(ws: WebSocketUpgrade, State(st): State<Shared>, Query(q): Query<RelayQuery>) -> Response {
    let Some(sr) = tether_proto::relay_token::verify(&st.cfg.relay_secret, &q.t, crate::now()) else {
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
    ws.max_message_size(1 << 20).max_frame_size(1 << 20).on_upgrade(move |sock| join(st, session, role, sock))
}

async fn join(st: Shared, session: String, role: char, sock: WebSocket) {
    let peer = {
        let mut w = st.relay.waiting.lock().unwrap();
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
            st.relay.waiting.lock().unwrap().insert(session.clone(), (role, tx));
            match tokio::time::timeout(Duration::from_secs(60), rx).await {
                Ok(Ok(other)) => {
                    info!("relay {}: paired", &session[..8.min(session.len())]);
                    let (up, down) = pipe(sock, other).await;
                    info!("relay {}: closed ({up} / {down} bytes)", &session[..8.min(session.len())]);
                }
                _ => {
                    st.relay.waiting.lock().unwrap().remove(&session);
                    debug!("relay {session}: peer never arrived");
                }
            }
        }
    }
}

async fn pipe(a: WebSocket, b: WebSocket) -> (u64, u64) {
    let (mut a_tx, mut a_rx) = a.split();
    let (mut b_tx, mut b_rx) = b.split();
    let ab = async {
        let mut n = 0u64;
        while let Some(Ok(m)) = a_rx.next().await {
            match m {
                Message::Binary(d) => {
                    n += d.len() as u64;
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
