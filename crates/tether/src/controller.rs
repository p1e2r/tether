//! Controller side: connect to another computer and show its screen.

use crate::core::CoreRef;
use anyhow::{anyhow, bail, Result};
use std::time::Duration;
use tether_proto::{
    crypto,
    msg::{DisplayInfo, HostInfo, Msg, Permissions, SessionKind},
    rendezvous::ConnectResult,
    transport,
};
use tokio::sync::mpsc;
use tracing::info;

/// A decoded rectangle of the remote screen (RGBA).
pub struct Patch {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
    pub rgba: Vec<u8>,
}

pub enum Event {
    Status(String),
    Connected { displays: Vec<DisplayInfo>, perms: Permissions, info: Option<HostInfo>, fingerprint: String, key_changed: bool },
    /// A new frame; `size` is the full remote display size.
    Frame { size: (usize, usize), full: bool, patches: Vec<Patch> },
    Cursor { x: i32, y: i32 },
    /// The other computer's clipboard changed (already applied locally when syncing).
    Clipboard(String),
    Chat(String),
    Closed(String),
}

pub struct Handle {
    pub to_host: mpsc::UnboundedSender<Msg>,
    pub events: std::sync::mpsc::Receiver<Event>,
}

/// Start a session in the background. `repaint` is called after each event.
/// `sync_clipboard` links this computer's clipboard to the other one's.
pub fn start(
    core: CoreRef,
    target: String,
    password: String,
    kind: SessionKind,
    sync_clipboard: bool,
    repaint: impl Fn() + Send + Sync + 'static,
) -> Handle {
    let (to_host, cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, events) = std::sync::mpsc::channel();
    let rt = core.rt.clone();
    rt.spawn(async move {
        let emit = |e: Event| {
            let _ = ev_tx.send(e);
            repaint();
        };
        let reason = match run(&core, &target, &password, kind, sync_clipboard, cmd_rx, &emit).await {
            Ok(r) => r,
            Err(e) => format!("{e:#}"),
        };
        emit(Event::Closed(reason));
    });
    Handle { to_host, events }
}

async fn run(
    core: &CoreRef,
    target: &str,
    password: &str,
    kind: SessionKind,
    sync_clipboard: bool,
    mut cmd_rx: mpsc::UnboundedReceiver<Msg>,
    emit: &(impl Fn(Event) + Sync),
) -> Result<String> {
    let target = tether_proto::id::normalize(target).ok_or_else(|| anyhow!("that doesn't look like an ID"))?;
    emit(Event::Status("Asking the server…".into()));
    let (relay, pubkey) = match core.request(&target, kind).await? {
        ConnectResult::Ok { relay, pubkey, .. } => (relay, pubkey),
        ConnectResult::Offline => bail!("that computer is offline"),
        ConnectResult::NotFound => bail!("no computer has that ID"),
        ConnectResult::Denied(r) => bail!("{r}"),
    };
    // Trust on first use: remember the host key, warn if it changes.
    let fp = crypto::fingerprint(&pubkey);
    let mut key_changed = false;
    core.update_cfg(|c| {
        let b64 = hex_encode(&pubkey);
        if let Some(old) = c.known_hosts.get(&target) {
            key_changed = *old != b64;
        }
        c.known_hosts.insert(target.clone(), b64);
        c.add_recent(&target);
    });

    emit(Event::Status("Connecting…".into()));
    let cfg = core.cfg();
    let (sink, stream) = transport::ws_connect(&format!("{}?t={}", relay.url, relay.token)).await?;
    let mut e = transport::handshake(sink, stream, &cfg.keypair, true, Some(&pubkey)).await?;
    let my_id = core.state.lock().unwrap().id.clone();
    e.tx.send(&Msg::Hello {
        kind,
        name: whoami::fallible::hostname().unwrap_or_else(|_| "computer".into()),
        from_id: my_id,
        user: None,
        version: env!("CARGO_PKG_VERSION").into(),
    })
    .await?;
    let Some(Msg::Challenge { salt, .. }) = recv(&mut e.rx, 20).await? else { bail!("the other side hung up") };
    let proof = crypto::password_proof(&crypto::password_verifier(&salt, password.trim()), &e.handshake_hash);
    e.tx.send(&Msg::Auth { proof: Some(proof.to_vec()), ask_approval: false }).await?;
    let Some(Msg::AuthResult { ok, reason, perms, displays, info: host_info }) = recv(&mut e.rx, 130).await? else {
        bail!("the other side hung up")
    };
    if !ok {
        bail!("{}", reason.unwrap_or_else(|| "access denied".into()));
    }
    info!("connected to {target}");
    emit(Event::Connected { displays, perms, info: host_info, fingerprint: fp, key_changed });

    let mut tx = e.tx;
    let mut rx = e.rx;
    let sync_clipboard = sync_clipboard && perms.clipboard;
    let mut clip = sync_clipboard.then(crate::clipboard::subscribe);
    if sync_clipboard {
        // What you copied before connecting is ready to paste over there.
        if let Some(t) = tokio::task::spawn_blocking(crate::clipboard::current).await? {
            tx.send(&Msg::Clipboard(t)).await?;
        }
    }
    loop {
        tokio::select! {
            Some(t) = async { match clip.as_mut() { Some(c) => c.rx.recv().await, None => std::future::pending().await } } => {
                tx.send(&Msg::Clipboard(t)).await?
            }
            m = rx.recv() => {
                let Some(m) = m? else { return Ok("the other side closed the session".into()) };
                match m {
                    Msg::Frame { seq, width, height, full, tiles, .. } => {
                        let patches = tokio::task::spawn_blocking(move || decode_tiles(tiles)).await?;
                        tx.send(&Msg::FrameAck { seq }).await?;
                        emit(Event::Frame { size: (width as usize, height as usize), full, patches });
                    }
                    Msg::Cursor { x, y, .. } => emit(Event::Cursor { x, y }),
                    Msg::Clipboard(t) => {
                        if sync_clipboard {
                            crate::clipboard::set(t.clone());
                        }
                        emit(Event::Clipboard(t));
                    }
                    Msg::Chat(t) => emit(Event::Chat(t)),
                    Msg::Bye(r) => return Ok(r),
                    Msg::Ping(n) => tx.send(&Msg::Pong(n)).await?,
                    _ => {}
                }
            }
            c = cmd_rx.recv() => match c {
                Some(Msg::Bye(r)) => {
                    let _ = tx.send(&Msg::Bye(r)).await;
                    tx.close().await;
                    return Ok("disconnected".into());
                }
                Some(m) => tx.send(&m).await?,
                None => {
                    let _ = tx.send(&Msg::Bye("closed".into())).await;
                    return Ok("disconnected".into());
                }
            }
        }
    }
}

fn decode_tiles(tiles: Vec<tether_proto::msg::Tile>) -> Vec<Patch> {
    tiles
        .into_iter()
        .filter_map(|t| {
            let img = image::load_from_memory_with_format(&t.jpeg, image::ImageFormat::Jpeg).ok()?.to_rgba8();
            Some(Patch { x: t.x as usize, y: t.y as usize, w: img.width() as usize, h: img.height() as usize, rgba: img.into_raw() })
        })
        .collect()
}

async fn recv(rx: &mut transport::SecureStream, secs: u64) -> Result<Option<Msg>> {
    tokio::time::timeout(Duration::from_secs(secs), rx.recv()).await.map_err(|_| anyhow!("timed out"))?
}

fn hex_encode(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}
