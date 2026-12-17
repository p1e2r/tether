//! Host side of a session: someone is connecting to this computer.

use crate::{capture, config::Accept, core::CoreRef, input::Injector};
use anyhow::{anyhow, bail, Result};
use std::{sync::atomic::Ordering, time::{Duration, Instant}};
use tether_proto::{
    crypto,
    msg::{HostInfo, Msg, Permissions, SessionKind},
    rendezvous::{AuditEvent, Controller, RelayInfo, ToServer},
    transport,
};
use tokio::sync::mpsc;
use tracing::{info, warn};

const MAX_FAILURES_PER_MINUTE: usize = 5;
/// How long an accept prompt waits for an answer.
const ASK_SECONDS: u64 = 60;
const MAX_TRIES: u32 = 3;

fn locked_out(core: &CoreRef) -> bool {
    let mut st = core.state.lock().unwrap();
    st.failures.retain(|t| t.elapsed() < Duration::from_secs(60));
    st.failures.len() >= MAX_FAILURES_PER_MINUTE
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    core: CoreRef,
    to_server: mpsc::UnboundedSender<ToServer>,
    session: String,
    relay: RelayInfo,
    controller: Controller,
    kind: SessionKind,
    server_perms: Permissions,
    controller_pubkey: Option<Vec<u8>>,
) {
    let who = controller.id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| controller.ip.clone());
    if locked_out(&core) {
        let _ = to_server.send(ToServer::Rejected { session, reason: "too many wrong passwords, try again in a minute".into() });
        return;
    }
    let _ = to_server.send(ToServer::Accepted { session: session.clone() });
    let started = Instant::now();
    let joined = async {
        let (sink, stream) = transport::ws_connect(&format!("{}?t={}", relay.url, relay.token)).await?;
        let e = transport::handshake(sink, stream, &core.cfg().keypair, false, controller_pubkey.as_deref()).await?;
        serve(&core, &to_server, &session, &controller, Some(kind), server_perms, e, false).await
    };
    match joined.await {
        Ok(true) => {
            let _ = to_server.send(ToServer::Audit(AuditEvent::SessionEnd { session: session.clone(), seconds: started.elapsed().as_secs() }));
            // A one-time password is only good for one session.
            core.new_otp();
            info!("session from {who} ended");
        }
        Ok(false) => {}
        Err(e) => warn!("incoming session from {who}: {e:#}"),
    }
    core.state.lock().unwrap().incoming.retain(|i| i.session != session);
    core.changed();
}

/// Returns Ok(true) when the session was authenticated.
#[allow(clippy::too_many_arguments)]
async fn serve(
    core: &CoreRef,
    to_server: &mpsc::UnboundedSender<ToServer>,
    session: &str,
    controller: &Controller,
    expected: Option<SessionKind>,
    server_perms: Permissions,
    mut e: transport::Established,
    direct: bool,
) -> Result<bool> {
    let cfg = core.cfg();
    let Some(Msg::Hello { kind, name, from_id, .. }) = recv_timeout(&mut e.rx, 15).await? else {
        bail!("expected hello");
    };
    if expected.is_some_and(|k| k != kind) {
        bail!("session kind mismatch");
    }
    let who = format!("{name}{}", from_id.as_deref().map(|i| format!(" ({})", tether_proto::id::pretty(i))).unwrap_or_default());
    let pw_allowed = cfg.accept != Accept::Click;
    let ask_allowed = cfg.accept != Accept::Password && core.ui.load(Ordering::Relaxed);
    e.tx.send(&Msg::Challenge { salt: cfg.salt.clone(), password: pw_allowed, approval: ask_allowed, preauthorized: false }).await?;
    let refuse = |reason: &str| Msg::AuthResult { ok: false, reason: Some(reason.into()), perms: Permissions::NONE, displays: vec![], info: None };
    let hash = e.handshake_hash;
    let check = |p: &[u8]| {
        let otp = core.state.lock().unwrap().otp.clone();
        let otp_ok = !otp.is_empty()
            && crypto::ct_eq(p, &crypto::password_proof(&crypto::password_verifier(&cfg.salt, &otp), &hash));
        let perm_ok = cfg.permanent.as_deref().is_some_and(|v| {
            <[u8; 32]>::try_from(v).is_ok_and(|v| crypto::ct_eq(p, &crypto::password_proof(&v, &hash)))
        });
        otp_ok || perm_ok
    };
    // The person here may be asked to click Accept while the other side can
    // also type a password; whichever comes first lets them in.
    let mut asking: Option<tokio::sync::oneshot::Receiver<bool>> = None;
    let mut tries = 0;
    let ask_deadline = tokio::time::sleep(Duration::from_secs(ASK_SECONDS));
    tokio::pin!(ask_deadline);
    let end_ask = |core: &CoreRef| {
        core.state.lock().unwrap().asks.retain(|a| a.session != session);
        core.changed();
    };
    let admitted = loop {
        tokio::select! {
            a = async { asking.as_mut().unwrap().await }, if asking.is_some() => {
                asking = None;
                end_ask(core);
                if a.unwrap_or(false) {
                    info!("{who} was accepted");
                    break true;
                }
                info!("{who} was not let in");
                let _ = e.tx.send(&refuse("the other person didn't accept")).await;
                break false;
            }
            _ = &mut ask_deadline, if asking.is_some() => {
                asking = None;
                end_ask(core);
                let _ = e.tx.send(&refuse("the other person didn't answer")).await;
                break false;
            }
            _ = tokio::time::sleep(Duration::from_secs(150)) => {
                let _ = e.tx.send(&refuse("took too long")).await;
                break false;
            }
            m = e.rx.recv() => {
                let Ok(Some(Msg::Auth { proof, ask_approval })) = m else { break false };
                if let Some(p) = proof.filter(|_| pw_allowed) {
                    if check(&p) {
                        break true;
                    }
                    tries += 1;
                    core.state.lock().unwrap().failures.push(Instant::now());
                    let _ = to_server.send(ToServer::Audit(AuditEvent::Alarm {
                        kind: "wrong_password".into(),
                        detail: format!("from {} ({})", from_id.as_deref().unwrap_or("?"), controller.ip),
                    }));
                    if tries >= MAX_TRIES || locked_out(core) {
                        e.tx.send(&refuse("too many wrong passwords")).await?;
                        break false;
                    }
                    e.tx.send(&refuse("wrong password")).await?;
                } else if ask_approval && ask_allowed && asking.is_none() {
                    info!("{who} asks to connect ({kind:?})");
                    let (atx, arx) = tokio::sync::oneshot::channel();
                    core.state.lock().unwrap().asks.push(crate::core::Ask {
                        session: session.to_string(),
                        who: who.clone(),
                        user: controller.user.clone(),
                        kind,
                        answer: std::sync::Arc::new(std::sync::Mutex::new(Some(atx))),
                    });
                    core.changed();
                    asking = Some(arx);
                    ask_deadline.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(ASK_SECONDS));
                } else if !pw_allowed || !ask_approval {
                    e.tx.send(&refuse(if pw_allowed { "a password is needed" } else { "nobody is at that computer to accept" })).await?;
                    break false;
                }
            }
        }
    };
    if asking.is_some() {
        end_ask(core);
    }
    if !admitted {
        return Ok(false);
    }

    let perms = Permissions::ALL.intersect(server_perms).for_kind(kind);
    let displays = capture::displays();
    let cfg_id = core.state.lock().unwrap().id.clone().unwrap_or_default();
    e.tx.send(&Msg::AuthResult {
        ok: true,
        reason: None,
        perms,
        displays,
        info: Some(HostInfo {
            id: cfg_id,
            hostname: whoami::fallible::hostname().unwrap_or_default(),
            os: std::env::consts::OS.into(),
            username: whoami::username(),
            version: env!("CARGO_PKG_VERSION").into(),
        }),
    })
    .await?;
    info!("{who} connected ({kind:?})");
    let cancel = std::sync::Arc::new(tokio::sync::Notify::new());
    let (peer_tx, mut peer_rx) = mpsc::unbounded_channel::<Msg>();
    let live = std::sync::Arc::new(std::sync::Mutex::new(perms));
    {
        let mut st = core.state.lock().unwrap();
        st.incoming.push(crate::core::Incoming {
            session: session.to_string(),
            who: who.clone(),
            user: controller.user.clone(),
            kind,
            cancel: cancel.clone(),
            to_peer: peer_tx,
            chat: Vec::new(),
            perms: live.clone(),
            allowed: perms,
            started: std::time::Instant::now(),
        });
    }
    core.changed();
    let _ = to_server.send(ToServer::Audit(AuditEvent::SessionStart {
        session: session.to_string(),
        peer_id: from_id.clone(),
        peer_name: name.clone(),
        peer_user: controller.user.clone(),
        kind,
        direct,
    }));

    // Media + input.
    let ctl = capture::Control::new();
    let (frame_tx, mut frame_rx) = mpsc::channel::<Msg>(2);
    let capture_thread = perms.view.then(|| capture::spawn(ctl.clone(), frame_tx));
    let injector = perms.input.then(|| Injector::spawn(ctl.clone()));
    let mut clip = perms.clipboard.then(crate::clipboard::subscribe);
    // File manager replies and outgoing file data, produced on blocking threads.
    let (fs_tx, mut fs_rx) = mpsc::channel::<Msg>(16);
    let mut downloads: std::collections::HashMap<u32, std::sync::Arc<crate::files::Progress>> = Default::default();
    let mut uploads = crate::files::Receiver::default();
    let mut upload_failed = std::collections::HashSet::<u32>::new();
    let (mut tunnels, mut tunnel_rx) = crate::tunnel::Tunnels::new();

    let mut tx = e.tx;
    let mut rx = e.rx;
    let result: Result<()> = async {
        loop {
            tokio::select! {
                _ = cancel.notified() => break,
                Some(m) = peer_rx.recv() => tx.send(&m).await?,
                Some(m) = fs_rx.recv() => {
                    if let Msg::TransferDone { xfer, error } = &m {
                        downloads.remove(xfer);
                        if let Some(e) = error { info!("download {xfer} by {who} failed: {e}") }
                    }
                    tx.send(&m).await?
                }
                Some(t) = async { match clip.as_mut() { Some(c) => c.rx.recv().await, None => std::future::pending().await } } => {
                    if live.lock().unwrap().clipboard { tx.send(&Msg::Clipboard(t)).await? }
                }
                Some(ev) = tunnel_rx.recv() => {
                    use crate::tunnel::Ev;
                    match ev {
                        Ev::Connected { id, stream } => {
                            if live.lock().unwrap().tunnel {
                                tunnels.attach(id, stream);
                                tx.send(&Msg::TunnelOpened { id }).await?;
                            } else {
                                tx.send(&Msg::TunnelClose { id }).await?;
                            }
                        }
                        Ev::Failed { id, error } => {
                            info!("tunnel {id} for {who} failed: {error}");
                            tx.send(&Msg::TunnelClose { id }).await?;
                        }
                        Ev::Data { id, data } => tx.send(&Msg::TunnelData { id, data }).await?,
                        Ev::Closed { id } => if tunnels.close(id) { tx.send(&Msg::TunnelClose { id }).await? },
                        Ev::Incoming { .. } => {}
                    }
                }
                f = frame_rx.recv() => match f {
                    Some(f) => tx.send(&f).await?,
                    None => if perms.view { bail!("capture stopped") },
                },
                m = rx.recv() => {
                    let Some(m) = m? else { break };
                    let perms = *live.lock().unwrap();
                    if !perms.tunnel && !tunnels.is_empty() {
                        // The person here turned tunnels off.
                        for id in tunnels.close_all() {
                            tx.send(&Msg::TunnelClose { id }).await?;
                        }
                    }
                    match m {
                        Msg::FrameAck { .. } => ctl.ack(),
                        Msg::SelectDisplay(i) => {
                            ctl.display.store(i as u32, Ordering::Relaxed);
                            ctl.force_full.store(true, Ordering::Release);
                        }
                        Msg::SetQuality { quality, fps } => {
                            ctl.quality.store(quality as u32, Ordering::Relaxed);
                            ctl.fps.store(fps as u32, Ordering::Relaxed);
                        }
                        Msg::Refresh => ctl.force_full.store(true, Ordering::Release),
                        m @ (Msg::MouseMove { .. } | Msg::MouseButton { .. } | Msg::Scroll { .. } | Msg::Key { .. } | Msg::Text(_)) => {
                            if perms.input { if let Some(inj) = &injector { inj.send(m) } }
                        }
                        Msg::Action(a) => if perms.actions { if let Some(inj) = &injector { inj.send(Msg::Action(a)) } },
                        Msg::Clipboard(t) => if perms.clipboard { crate::clipboard::set(t) },
                        Msg::Chat(t) => if perms.chat {
                            info!("chat from {who}: {t}");
                            let mut st = core.state.lock().unwrap();
                            if let Some(i) = st.incoming.iter_mut().find(|i| i.session == session) {
                                i.chat.push(crate::core::ChatLine { mine: false, text: t });
                            }
                            drop(st);
                            core.changed();
                        },
                        m @ (Msg::Roots { .. } | Msg::ListDir { .. } | Msg::Mkdir { .. } | Msg::Remove { .. } | Msg::Rename { .. })
                            if perms.file_transfer =>
                        {
                            if matches!(m, Msg::Remove { .. } | Msg::Rename { .. } | Msg::Mkdir { .. }) {
                                info!("{who}: {m:?}");
                            }
                            let fs_tx = fs_tx.clone();
                            tokio::task::spawn_blocking(move || {
                                if let Some(r) = crate::files::handle_request(&m) {
                                    let _ = fs_tx.blocking_send(r);
                                }
                            });
                        }
                        Msg::Download { xfer, path } if perms.file_transfer => {
                            info!("{who} downloads {path}");
                            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                            let _ = to_server.send(ToServer::Audit(AuditEvent::File { session: session.to_string(), path: path.clone(), size, upload: false }));
                            let progress = std::sync::Arc::new(crate::files::Progress::default());
                            downloads.insert(xfer, progress.clone());
                            let fs_tx = fs_tx.clone();
                            tokio::task::spawn_blocking(move || crate::files::send_tree(xfer, std::path::Path::new(&path), &fs_tx, &progress));
                        }
                        Msg::FileCancel { xfer } => {
                            if let Some(p) = downloads.get(&xfer) { p.cancel.store(true, Ordering::Relaxed) }
                            uploads.cancel(xfer);
                        }
                        Msg::Upload { xfer, dir } if perms.file_transfer => {
                            info!("{who} uploads into {dir}");
                            uploads.expect(xfer, std::path::PathBuf::from(dir), None);
                        }
                        m @ (Msg::FileStart { .. } | Msg::FileChunk { .. } | Msg::FileEnd { .. } | Msg::TransferDone { .. }) => {
                            let start = match &m { Msg::FileStart { path, size, .. } => Some((path.clone(), *size)), _ => None };
                            if let Some((xfer, r)) = uploads.handle(m) {
                                if let Some((path, size)) = start {
                                    let _ = to_server.send(ToServer::Audit(AuditEvent::File { session: session.to_string(), path, size, upload: true }));
                                }
                                match r {
                                    crate::files::Received::Done { error, .. } => {
                                        upload_failed.remove(&xfer);
                                        tx.send(&Msg::TransferDone { xfer, error }).await?;
                                    }
                                    crate::files::Received::Progress => {
                                        if let Some(e) = uploads.error(xfer) {
                                            if upload_failed.insert(xfer) {
                                                tx.send(&Msg::FileError { xfer, msg: e.to_string() }).await?;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Msg::TunnelOpen { id, host, port } if perms.tunnel => {
                            info!("{who} opens a tunnel to {host}:{port}");
                            let _ = to_server.send(ToServer::Audit(AuditEvent::Tunnel { session: session.to_string(), host: host.clone(), port }));
                            crate::tunnel::connect(id, host, port, tunnels.ev_tx.clone());
                        }
                        Msg::TunnelOpen { id, .. } => tx.send(&Msg::TunnelClose { id }).await?,
                        Msg::TunnelData { id, data } if perms.tunnel => tunnels.data(id, data),
                        Msg::TunnelClose { id } => {
                            tunnels.close(id);
                        }
                        Msg::Ping(n) => tx.send(&Msg::Pong(n)).await?,
                        Msg::Bye(_) => break,
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    ctl.stop.store(true, Ordering::Release);
    drop(frame_rx);
    let _ = tx.send(&Msg::Bye("session ended".into())).await;
    tx.close().await;
    if let Some(t) = capture_thread {
        let _ = tokio::task::spawn_blocking(move || t.join()).await;
    }
    result.map(|_| true).or_else(|e| if e.to_string().contains("closed") { Ok(true) } else { Err(e) })
}

/// Someone on the local network connected straight to this computer.
pub async fn run_direct(core: CoreRef, to_server: mpsc::UnboundedSender<ToServer>, tcp: tokio::net::TcpStream, peer: std::net::SocketAddr) {
    if locked_out(&core) {
        return;
    }
    let session = format!("direct-{}", &crypto::random_token()[..10]);
    let controller = Controller { id: None, name: peer.ip().to_string(), user: None, ip: peer.ip().to_string() };
    let started = Instant::now();
    let res = async {
        let (sink, stream) = transport::tcp_frames(tcp);
        let e = transport::handshake(sink, stream, &core.cfg().keypair, false, None).await?;
        serve(&core, &to_server, &session, &controller, None, Permissions::ALL, e, true).await
    };
    match res.await {
        Ok(true) => {
            let _ = to_server.send(ToServer::Audit(AuditEvent::SessionEnd { session: session.clone(), seconds: started.elapsed().as_secs() }));
            core.new_otp();
            info!("direct session from {peer} ended");
        }
        Ok(false) => {}
        Err(e) => warn!("direct session from {peer}: {e:#}"),
    }
    core.state.lock().unwrap().incoming.retain(|i| i.session != session);
    core.changed();
}

/// Accept direct connections on the local network while `direct_access` is on.
pub async fn direct_listener(core: CoreRef, to_server: mpsc::UnboundedSender<ToServer>) {
    loop {
        let cfg = core.cfg();
        if !cfg.direct_access {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        let port = cfg.direct_port;
        let listener = match bind_dual(port).await {
            Ok(l) => l,
            Err(e) => {
                warn!("direct access: can't listen on port {port}: {e}");
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
        };
        info!("direct access on port {port}");
        loop {
            tokio::select! {
                a = listener.accept() => match a {
                    Ok((tcp, peer)) => { tokio::spawn(run_direct(core.clone(), to_server.clone(), tcp, peer)); }
                    Err(e) => { warn!("direct access: {e}"); tokio::time::sleep(Duration::from_millis(200)).await; }
                },
                _ = tokio::time::sleep(Duration::from_secs(2)) => {
                    let c = core.cfg();
                    if !c.direct_access || c.direct_port != port { break; }
                }
            }
        }
        info!("direct access off");
    }
}

/// Listen on IPv6 and IPv4 where the system allows both on one socket.
async fn bind_dual(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let v6 = (|| {
        let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        s.set_only_v6(false)?;
        s.set_reuse_address(true)?;
        s.bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
        s.listen(32)?;
        Ok::<_, std::io::Error>(s)
    })();
    let s = match v6 {
        Ok(s) => s,
        Err(_) => {
            let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            s.set_reuse_address(true)?;
            s.bind(&std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)).into())?;
            s.listen(32)?;
            s
        }
    };
    s.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(s.into())
}

async fn recv_timeout(rx: &mut transport::SecureStream, secs: u64) -> Result<Option<Msg>> {
    tokio::time::timeout(Duration::from_secs(secs), rx.recv()).await.map_err(|_| anyhow!("peer timed out"))?
}
