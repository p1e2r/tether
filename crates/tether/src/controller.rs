//! Controller side: connect to another computer and show its screen.

use crate::core::CoreRef;
use anyhow::{anyhow, bail, Result};
use crate::files::{self, Progress, Received};
use crate::tunnel::{self, Ev as TunnelEv, Forward, Tunnels};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};
use tether_proto::{
    crypto,
    msg::{DisplayInfo, HostInfo, Msg, Permissions, RemoteAction, SessionKind, VideoCodec},
    rendezvous::ConnectResult,
    transport,
};
use tokio::sync::mpsc;
use tracing::{info, warn};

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
    Connected { displays: Vec<DisplayInfo>, perms: Permissions, info: Option<HostInfo>, fingerprint: String, key_changed: bool, session: Option<String> },
    /// A new frame; `size` is the full remote display size.
    Frame { size: (usize, usize), full: bool, patches: Vec<Patch>, bytes: usize },
    /// Round trip time to the other computer, in milliseconds.
    Delay(u32),
    Cursor { x: i32, y: i32 },
    /// The other computer's clipboard changed (already applied locally when syncing).
    Clipboard(String),
    Chat(String),
    /// File manager answer: RootsList, DirEntries, FsOk or FsError.
    Fs(Msg),
    /// A transfer moved on or finished.
    Transfer { xfer: u32, file: String, bytes: u64, done: bool, error: Option<String> },
    /// The other computer wants a password. `waiting` means the person there
    /// was also asked to click Accept. `error` is set after a wrong try.
    NeedPassword { waiting: bool, error: Option<String> },
    /// The right password went in, and the other computer also wants a code
    /// from an authenticator app. `error` is set after a wrong code.
    NeedCode { error: Option<String> },
    /// The other computer (Linux, no desktop running) wants a Linux account
    /// to sign in to and start a desktop. Send "user\npassword" on
    /// `Handle::password`.
    NeedLinuxLogin { error: Option<String> },
    /// The person at the other computer changed what this session may do.
    Perms(Permissions),
    /// A port forward started listening (`bound` is the local port) or failed.
    Forward { fwd: Forward, bound: Option<u16>, error: Option<String> },
    /// Connections open through tunnels right now.
    Tunnels(usize),
    /// This side started or stopped recording (`file` is where it went),
    /// or couldn't.
    Recording { on: bool, file: Option<PathBuf>, error: Option<String> },
    /// The other computer records this session itself.
    HostRecording(bool),
    /// The other computer's sound plays here now, or not (and why).
    Sound { on: bool, error: Option<String> },
    /// A voice call is on now, or ended (`error` says why it couldn't
    /// start, or, while on, why this microphone isn't used).
    Voice { on: bool, error: Option<String> },
    /// Privacy mode on the other computer is on or off now (or why not).
    Privacy { on: bool, error: Option<String> },
    /// The sizes a display of the other computer can switch to, and its size now.
    Resolutions { display: u8, current: (u32, u32), list: Vec<(u32, u32)> },
    /// The pointer or the window in front moved to this display over there.
    FollowDisplay(u8),
    /// An action (lock, restart, Ctrl+Alt+Del) ran over there, or why not.
    ActionDone { action: RemoteAction, error: Option<String> },
    /// Terminal sessions: what the shell over there printed.
    Term(Vec<u8>),
    /// The shell over there ended, or couldn't start (why).
    TermExit { code: Option<i32>, error: Option<String> },
    /// A document from the other computer's remote printer was printed here
    /// (and kept at `file`), or why not.
    Printed { file: Option<PathBuf>, error: Option<String> },
    Closed(String),
}

/// File transfer commands from the UI.
pub enum FileCmd {
    /// Copy `remote` (file or folder on the other computer) into `local_dir`.
    Download { xfer: u32, remote: String, local_dir: PathBuf },
    /// Copy `local` (file or folder here) into `remote_dir` on the other computer.
    Upload { xfer: u32, local: PathBuf, remote_dir: String },
    Cancel(u32),
}

/// Port forwarding commands from the UI.
pub enum TunnelCmd {
    Add(Forward),
    /// Stop listening on this local port (connections already open stay).
    Remove(u16),
}

/// Where the password being tried came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tried {
    /// Given when the session started.
    Given,
    /// Remembered for this computer.
    Saved,
    /// The default connection password.
    Default,
    /// Typed in the password box.
    Typed { remember: bool },
}

pub struct Handle {
    pub to_host: mpsc::UnboundedSender<Msg>,
    /// Passwords typed after `Event::NeedPassword`, and whether to
    /// remember them for this computer.
    pub password: mpsc::UnboundedSender<(String, bool)>,
    pub files: mpsc::UnboundedSender<FileCmd>,
    pub tunnels: mpsc::UnboundedSender<TunnelCmd>,
    /// Start (true) or stop recording this session.
    pub record: mpsc::UnboundedSender<bool>,
    /// Clipboard sharing in this session (on by default when syncing).
    pub clipboard: Arc<std::sync::atomic::AtomicBool>,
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
    let (files, file_rx) = mpsc::unbounded_channel();
    let (tunnels, tun_rx) = mpsc::unbounded_channel();
    let (password_tx, pw_rx) = mpsc::unbounded_channel();
    let (record, rec_rx) = mpsc::unbounded_channel();
    let (ev_tx, events) = std::sync::mpsc::channel();
    let clipboard = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let clip_on = clipboard.clone();
    let rt = core.rt.clone();
    rt.spawn(async move {
        let emit = |e: Event| {
            let _ = ev_tx.send(e);
            repaint();
        };
        let reason = match run(&core, &target, &password, kind, sync_clipboard, &clip_on, cmd_rx, file_rx, tun_rx, pw_rx, rec_rx, &emit).await {
            Ok(r) => r,
            Err(e) => format!("{e:#}"),
        };
        emit(Event::Closed(reason));
    });
    Handle { to_host, password: password_tx, files, tunnels, record, clipboard, events }
}

async fn run(
    core: &CoreRef,
    target: &str,
    password: &str,
    kind: SessionKind,
    sync_clipboard: bool,
    clip_on: &std::sync::atomic::AtomicBool,
    mut cmd_rx: mpsc::UnboundedReceiver<Msg>,
    mut file_rx: mpsc::UnboundedReceiver<FileCmd>,
    mut tun_rx: mpsc::UnboundedReceiver<TunnelCmd>,
    mut pw_rx: mpsc::UnboundedReceiver<(String, bool)>,
    mut rec_rx: mpsc::UnboundedReceiver<bool>,
    emit: &(impl Fn(Event) + Sync),
) -> Result<String> {
    let cfg = core.cfg();
    if !cfg.outgoing_allowed() {
        anyhow::bail!("This app only takes incoming sessions");
    }
    let mut server_session = None;
    let (mut e, target, fp, key, host_key) = if let Some(addr) = parse_direct(target) {
        // An IP address: go straight to the computer on the local network.
        emit(Event::Status("Connecting directly…".into()));
        let tcp = tokio::time::timeout(Duration::from_secs(6), tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("{addr} didn't answer. Direct access may be off on that computer"))?
            .map_err(|err| anyhow!("can't reach {addr}: {err}"))?;
        let (sink, stream) = transport::tcp_frames(tcp);
        let e = transport::handshake(sink, stream, &cfg.keypair, true, None).await?;
        let label = if addr.port() == tether_proto::DEFAULT_DIRECT_PORT { addr.ip().to_string() } else { addr.to_string() };
        let (fp, key) = check_key(core, &label, &e.remote_key);
        let remote_key = e.remote_key.clone();
        (e, label, fp, key, remote_key)
    } else {
        let target = tether_proto::id::normalize(target).ok_or_else(|| anyhow!("that doesn't look like an ID or an IP address"))?;
        emit(Event::Status("Asking the server…".into()));
        let (relay, pubkey) = match core.request(&target, kind).await? {
            ConnectResult::Ok { session, relay, pubkey, .. } => {
                server_session = Some(session);
                (relay, pubkey)
            }
            ConnectResult::Offline => bail!("that computer is offline"),
            ConnectResult::NotFound => bail!("no computer has that ID"),
            ConnectResult::Denied(r) => bail!("{r}"),
        };
        let (fp, key) = check_key(core, &target, &pubkey);
        emit(Event::Status("Connecting…".into()));
        // A direct path through the routers first, then the relay.
        let session = server_session.clone().unwrap_or_default();
        let direct = match crate::punch::controller(core, &session).await {
            Some((sink, stream)) => match tokio::time::timeout(Duration::from_secs(8), transport::handshake(sink, stream, &cfg.keypair, true, Some(&pubkey))).await {
                Ok(Ok(e)) => Some(e),
                Ok(Err(err)) => {
                    info!("direct path: {err:#}; using the relay");
                    None
                }
                Err(_) => None,
            },
            None => None,
        };
        let e = match direct {
            Some(e) => e,
            None => {
                let (sink, stream) = transport::ws_connect(&format!("{}?t={}", relay.url, relay.token)).await?;
                transport::handshake(sink, stream, &cfg.keypair, true, Some(&pubkey)).await?
            }
        };
        (e, target, fp, key, pubkey)
    };
    let key_changed = key == KeyState::Changed;
    let my_id = core.state.lock().unwrap().id.clone();
    e.tx.send(&Msg::Hello {
        kind,
        name: whoami::fallible::hostname().unwrap_or_else(|_| "computer".into()),
        from_id: my_id,
        user: None,
        version: env!("CARGO_PKG_VERSION").into(),
    })
    .await?;
    let (salt, pw_ok, approval) = match recv(&mut e.rx, 20).await? {
        Some(Msg::Challenge { salt, password, approval }) => (salt, password, approval),
        // Refused before any password (its managed settings, say).
        Some(Msg::AuthResult { ok: false, reason, .. }) => bail!("{}", reason.unwrap_or_else(|| "access denied".into())),
        _ => bail!("the other side hung up"),
    };
    let hash = e.handshake_hash;
    let proof = |v: &[u8; 32]| Msg::Auth { proof: Some(crypto::password_proof(v, &hash).to_vec()), ask_approval: false };
    let verifier = |pw: &str| crypto::password_verifier(&salt, pw.trim());
    // The password to try first: the one given, else the one remembered
    // for this computer (its verifier for this salt, never the password
    // itself), else the default connection password. Only one goes without
    // asking, so a wrong one costs a single try.
    // A remembered or default password only goes to a computer whose key
    // is the one seen before; when the key changed, nothing goes without
    // the person here typing it.
    let pw = password.trim();
    let saved = cfg.peers.get(&target).and_then(|p| p.saved_pw.as_ref()).filter(|s| s.salt == salt).and_then(|s| <[u8; 32]>::try_from(s.verifier.as_slice()).ok());
    let mut trying = match first_try(key, !pw.is_empty(), saved.is_some(), !cfg.default_password.trim().is_empty()) {
        Some(Tried::Given) => Some((verifier(pw), Tried::Given)),
        Some(Tried::Saved) => saved.map(|v| (v, Tried::Saved)),
        Some(Tried::Default) => Some((verifier(&cfg.default_password), Tried::Default)),
        _ => None,
    };
    if let (Some((v, _)), true) = (&trying, pw_ok) {
        e.tx.send(&proof(v)).await?;
    } else {
        trying = None;
        if approval {
            e.tx.send(&Msg::Auth { proof: None, ask_approval: true }).await?;
            emit(Event::Status("Waiting for the other person to accept…".into()));
        } else if !pw_ok {
            bail!("that computer only lets people in when someone there clicks Accept, and nobody is there");
        }
        if pw_ok {
            emit(Event::NeedPassword { waiting: approval, error: key_changed.then(|| KEY_CHANGED.into()) });
        }
    }
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(130);
    let mut want_code = false;
    let mut want_login = false;
    let (mut perms, displays, host_info) = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => bail!("the other computer did not answer"),
            Some((p, remember)) = pw_rx.recv(), if pw_ok || want_login => {
                if want_login {
                    let (user, password) = p.split_once('\n').unwrap_or((p.as_str(), ""));
                    e.tx.send(&Msg::LinuxLogin { user: user.trim().to_string(), password: password.to_string() }).await?;
                    emit(Event::Status("Starting the desktop on the other computer…".into()));
                    deadline = tokio::time::Instant::now() + Duration::from_secs(150);
                    continue;
                }
                if want_code {
                    // Here the box held a code and the tick means "trust this device".
                    e.tx.send(&Msg::TwoFactorCode { code: p.trim().to_string(), trust: remember }).await?;
                    deadline = tokio::time::Instant::now() + Duration::from_secs(150);
                    continue;
                }
                let v = verifier(&p);
                e.tx.send(&proof(&v)).await?;
                trying = Some((v, Tried::Typed { remember }));
                deadline = tokio::time::Instant::now() + Duration::from_secs(130);
            }
            m = e.rx.recv() => match m? {
                Some(Msg::AuthResult { ok: true, perms, displays, info, .. }) => break (perms, displays, info),
                Some(Msg::LinuxLoginNeeded { error }) => {
                    want_login = true;
                    deadline = tokio::time::Instant::now() + Duration::from_secs(150);
                    emit(Event::NeedLinuxLogin { error });
                }
                Some(Msg::TwoFactor { wrong }) => {
                    want_code = true;
                    deadline = tokio::time::Instant::now() + Duration::from_secs(150);
                    emit(Event::NeedCode { error: wrong.then(|| "Wrong code".into()) });
                }
                Some(Msg::AuthResult { ok: false, reason, .. }) => {
                    let reason = reason.unwrap_or_else(|| "access denied".into());
                    // The host keeps the door open for another try.
                    if reason == "wrong password" && pw_ok {
                        // A remembered password that no longer works is forgotten.
                        let tried = trying.take().map(|(_, t)| t);
                        if tried == Some(Tried::Saved) {
                            core.update_cfg(|c| if let Some(p) = c.peers.get_mut(&target) { p.saved_pw = None });
                        }
                        let typed = matches!(tried, Some(Tried::Given | Tried::Typed { .. }));
                        emit(Event::NeedPassword { waiting: approval, error: typed.then(|| "Wrong password".into()) });
                    } else {
                        bail!("{reason}");
                    }
                }
                Some(_) => {}
                None => bail!("the other side hung up"),
            },
        }
    };
    info!("connected to {target}");
    let remember = matches!(trying, Some((_, Tried::Typed { remember: true })));
    let verifier_used = trying.map(|(v, _)| v);
    core.update_cfg(|c| {
        // Only a key that got in is remembered for next time.
        c.known_hosts.insert(target.clone(), hex_encode(&host_key));
        c.remember_peer(&target, host_info.as_ref());
        if let (true, Some(v), Some(p)) = (remember, verifier_used, c.peers.get_mut(&target)) {
            p.saved_pw = Some(crate::config::SavedPassword { salt: salt.clone(), verifier: v.to_vec() });
        }
    });
    emit(Event::Connected { displays, perms, info: host_info, fingerprint: fp, key_changed, session: server_session });

    let mut tx = e.tx;
    let mut rx = e.rx;
    // Clipboard sharing as picked here, while the other computer allows it
    // (`perms` follows what the person there changes in the session).
    let mut clip = sync_clipboard.then(crate::clipboard::subscribe);
    if sync_clipboard && perms.clipboard {
        // What you copied before connecting is ready to paste over there.
        if let Some(t) = tokio::task::spawn_blocking(crate::clipboard::current).await? {
            tx.send(&Msg::Clipboard(t)).await?;
        }
    }
    let mut downloads = files::Receiver::default();
    // Transfers in flight, for progress and cancel.
    let mut active: HashMap<u32, Arc<Progress>> = HashMap::new();
    let mut uploads: HashMap<u32, Arc<Progress>> = HashMap::new();
    let (up_tx, mut up_rx) = mpsc::channel::<Msg>(16);
    // Copied files: ours going over (to stop on an error) and theirs coming
    // here, with the folder they go to.
    let mut clip_out: HashMap<u32, Arc<Progress>> = HashMap::new();
    let mut clip_in: HashMap<u32, std::path::PathBuf> = HashMap::new();
    let mut clip_image = crate::clipboard::ImageParts::default();
    let mut clip_xfer = 0x8000_0000u32;
    let (mut tunnels, mut tunnel_rx) = Tunnels::new();
    let next_tunnel = Arc::new(AtomicU32::new(1));
    let mut listeners = Listeners::default();
    let mut tick = tokio::time::interval(Duration::from_millis(300));
    let screen = matches!(kind, SessionKind::Control | SessionKind::View | SessionKind::Camera);
    // Delay checks for the quality monitor.
    let mut ping = tokio::time::interval(Duration::from_secs(2));
    let started = std::time::Instant::now();
    // Sound from the other computer: on unless muted.
    let mut playback: Option<crate::audio::Playback> = None;
    if screen && perms.audio {
        tx.send(&Msg::AudioOn(true)).await?;
        match tokio::task::spawn_blocking(crate::audio::Playback::start).await? {
            Ok(p) => {
                playback = Some(p);
                emit(Event::Sound { on: true, error: None });
            }
            Err(err) => {
                info!("can't play the other computer's sound: {err:#}");
                tx.send(&Msg::AudioOn(false)).await?;
                emit(Event::Sound { on: false, error: Some(format!("{err:#}")) });
            }
        }
    }
    // A voice call: this microphone out, the other side's voice here.
    let (voice_tx, mut voice_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    let mut voice: Option<crate::audio::Voice> = None;
    let mut rec: Option<crate::recording::Recorder> = None;
    let mut asked_full = std::time::Instant::now();
    // The screen as H.264 unless JPEG tiles were chosen; recordings hold
    // JPEG tiles, so recording switches back to them.
    let mut want_codec = cfg.codec.codec();
    if screen && want_codec != VideoCodec::Jpeg {
        tx.send(&Msg::SetCodec(want_codec)).await?;
    }
    let mut h264: Option<crate::video::Decoder> = None;
    let mut asked_key = std::time::Instant::now() - Duration::from_secs(10);
    let report = |xfer: u32, p: &Progress, done: bool, error: Option<String>| Event::Transfer {
        xfer,
        file: p.file.lock().unwrap().clone(),
        bytes: p.bytes.load(Ordering::Relaxed),
        done,
        error,
    };
    loop {
        tokio::select! {
            _ = tick.tick(), if !active.is_empty() => {
                for (x, p) in &active {
                    emit(report(*x, p, false, None));
                }
            }
            Some(m) = up_rx.recv() => {
                // A codec picked in the session: remembered for after a
                // recording, which keeps JPEG tiles until it stops.
                if let Msg::SetCodec(c) = m {
                    want_codec = c;
                    if rec.is_none() {
                        tx.send(&m).await?;
                    }
                } else {
                    if let Msg::TransferDone { xfer, .. } = &m {
                        clip_out.remove(xfer);
                    }
                    tx.send(&m).await?;
                }
            }
            Some(p) = voice_rx.recv() => if voice.is_some() { tx.send(&Msg::Voice(p)).await? },
            Some(on) = rec_rx.recv() => {
                if on && rec.is_none() {
                    let r = if !perms.recording {
                        Err(anyhow!("recording isn't allowed in this session"))
                    } else {
                        crate::recording::Recorder::create(&crate::recording::dir(), &target, false)
                    };
                    match r {
                        Ok(r) => {
                            info!("recording to {}", r.path().display());
                            tx.send(&Msg::Recording { on: true, file: r.file_name(), seconds: 0 }).await?;
                            if want_codec != VideoCodec::Jpeg {
                                tx.send(&Msg::SetCodec(VideoCodec::Jpeg)).await?;
                            }
                            // The recording starts with a full picture.
                            tx.send(&Msg::Refresh).await?;
                            asked_full = std::time::Instant::now();
                            emit(Event::Recording { on: true, file: Some(r.path().to_path_buf()), error: None });
                            rec = Some(r);
                        }
                        Err(err) => emit(Event::Recording { on: false, file: None, error: Some(format!("{err:#}")) }),
                    }
                } else if !on {
                    if let Some(r) = rec.take() {
                        let (file, seconds) = stop_recording(r);
                        tx.send(&Msg::Recording { on: false, file: file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), seconds }).await?;
                        if want_codec != VideoCodec::Jpeg {
                            tx.send(&Msg::SetCodec(want_codec)).await?;
                        }
                        emit(Event::Recording { on: false, file: Some(file), error: None });
                    }
                }
            }
            Some(c) = tun_rx.recv() => match c {
                TunnelCmd::Add(fwd) => {
                    let r = if !perms.tunnel {
                        Err("the other computer doesn't allow tunnels".to_string())
                    } else if listeners.0.contains_key(&fwd.local_port) && fwd.local_port != 0 {
                        Err(format!("port {} is already forwarded", fwd.local_port))
                    } else {
                        tunnel::listen(fwd.clone(), next_tunnel.clone(), tunnels.ev_tx.clone()).await.map_err(|e| e.to_string())
                    };
                    match r {
                        Ok((addr, h)) => {
                            info!("forwarding 127.0.0.1:{} to {}:{} on {target}", addr.port(), fwd.host, fwd.port);
                            listeners.0.insert(addr.port(), h);
                            emit(Event::Forward { fwd, bound: Some(addr.port()), error: None });
                        }
                        Err(error) => emit(Event::Forward { fwd, bound: None, error: Some(error) }),
                    }
                }
                TunnelCmd::Remove(port) => {
                    if let Some(h) = listeners.0.remove(&port) {
                        h.abort();
                    }
                }
            },
            Some(ev) = tunnel_rx.recv() => {
                match ev {
                    TunnelEv::Incoming { id, stream, host, port } => {
                        tunnels.wait(id, stream);
                        tx.send(&Msg::TunnelOpen { id, host, port }).await?;
                    }
                    TunnelEv::Data { id, data } => tx.send(&Msg::TunnelData { id, data }).await?,
                    TunnelEv::Closed { id } => if tunnels.close(id) { tx.send(&Msg::TunnelClose { id }).await? },
                    TunnelEv::Connected { .. } | TunnelEv::Failed { .. } => {}
                }
                emit(Event::Tunnels(tunnels.count()));
            }
            Some(c) = file_rx.recv() => match c {
                FileCmd::Download { xfer, remote, local_dir } => {
                    let p = Arc::new(Progress::default());
                    downloads.expect(xfer, local_dir, Some(p.clone()));
                    active.insert(xfer, p);
                    tx.send(&Msg::Download { xfer, path: remote }).await?;
                }
                FileCmd::Upload { xfer, local, remote_dir } => {
                    let p = Arc::new(Progress::default());
                    active.insert(xfer, p.clone());
                    uploads.insert(xfer, p.clone());
                    tx.send(&Msg::Upload { xfer, dir: remote_dir }).await?;
                    let up_tx = up_tx.clone();
                    tokio::task::spawn_blocking(move || files::send_tree(xfer, &local, &up_tx, &p));
                }
                FileCmd::Cancel(xfer) => {
                    if let Some(p) = uploads.get(&xfer) {
                        p.cancel.store(true, Ordering::Relaxed);
                    } else if downloads.is_expected(xfer) {
                        tx.send(&Msg::FileCancel { xfer }).await?;
                        downloads.cancel(xfer);
                        if let Some(p) = active.remove(&xfer) {
                            emit(report(xfer, &p, true, Some("cancelled".into())));
                        }
                    }
                }
            },
            Some(c) = async { match clip.as_mut() { Some(c) => c.rx.recv().await, None => std::future::pending().await } } => {
                use crate::clipboard::Content;
                let clip_files = perms.clipboard && perms.file_transfer;
                if perms.clipboard && clip_on.load(Ordering::Relaxed) {
                    match c {
                        Content::Text(t) => tx.send(&Msg::Clipboard(t)).await?,
                        Content::Image(png) => {
                            let n = png.len().div_ceil(crate::clipboard::IMAGE_CHUNK);
                            for (i, part) in png.chunks(crate::clipboard::IMAGE_CHUNK).enumerate() {
                                tx.send(&Msg::ClipboardImage { png: part.to_vec(), more: i + 1 < n }).await?;
                            }
                        }
                        Content::Files(paths) if clip_files => {
                            let size = tokio::task::spawn_blocking({
                                let paths = paths.clone();
                                move || crate::clipboard::files_size(&paths, crate::clipboard::MAX_FILES)
                            }).await?;
                            if size > crate::clipboard::MAX_FILES {
                                info!("copied files are too big to send");
                            } else {
                                // Only the newest copy is worth finishing.
                                for p in clip_out.values() { p.cancel.store(true, Ordering::Relaxed) }
                                clip_xfer = clip_xfer.wrapping_add(1).max(0x8000_0001);
                                let xfer = clip_xfer;
                                let p = Arc::new(Progress::default());
                                clip_out.insert(xfer, p.clone());
                                tx.send(&Msg::ClipboardFiles { xfer }).await?;
                                let up_tx = up_tx.clone();
                                tokio::task::spawn_blocking(move || files::send_many(xfer, &paths, &up_tx, &p));
                            }
                        }
                        Content::Files(_) => {}
                    }
                }
            }
            _ = ping.tick(), if screen => {
                let n = started.elapsed().as_millis() as u64;
                tx.send(&Msg::Ping(n)).await?;
            }
            m = rx.recv() => {
                let Some(m) = m? else { return Ok("the other side closed the session".into()) };
                match m {
                    Msg::Frame { seq, width, height, full, tiles, .. } => {
                        // The size comes from the other computer, so cap it before
                        // the window allocates a buffer of width * height pixels.
                        if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
                            tx.send(&Msg::FrameAck { seq }).await?;
                            continue;
                        }
                        if let Some(r) = rec.as_mut() {
                            r.frame(width, height, full, &tiles);
                            if r.wants_full() && asked_full.elapsed() > Duration::from_secs(5) {
                                tx.send(&Msg::Refresh).await?;
                                asked_full = std::time::Instant::now();
                            }
                        }
                        let bytes = tiles.iter().map(|t| t.jpeg.len()).sum();
                        let patches = tokio::task::spawn_blocking(move || decode_tiles(tiles, width, height)).await?;
                        tx.send(&Msg::FrameAck { seq }).await?;
                        emit(Event::Frame { size: (width as usize, height as usize), full, patches, bytes });
                    }
                    Msg::Video { seq, width, height, codec: VideoCodec::H264, key, data, .. } => {
                        if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) || rec.is_some() {
                            tx.send(&Msg::FrameAck { seq }).await?;
                            continue;
                        }
                        if h264.is_none() && !key {
                            // Joined mid-stream (or after an error): wait for a key frame.
                            tx.send(&Msg::FrameAck { seq }).await?;
                            if asked_key.elapsed() > Duration::from_secs(1) {
                                tx.send(&Msg::Refresh).await?;
                                asked_key = std::time::Instant::now();
                            }
                            continue;
                        }
                        let dec = match h264.take() {
                            Some(d) => d,
                            None => match crate::video::Decoder::new() {
                                Ok(d) => d,
                                Err(err) => {
                                    // Can't decode here: ask for JPEG tiles.
                                    warn!("{err:#}");
                                    tx.send(&Msg::SetCodec(VideoCodec::Jpeg)).await?;
                                    tx.send(&Msg::FrameAck { seq }).await?;
                                    continue;
                                }
                            },
                        };
                        let bytes = data.len();
                        let (w, h) = (width as usize, height as usize);
                        let (dec, out) = tokio::task::spawn_blocking(move || {
                            let mut dec = dec;
                            let out = dec.decode(&data, w, h);
                            (dec, out)
                        })
                        .await?;
                        tx.send(&Msg::FrameAck { seq }).await?;
                        match out {
                            Ok(Some(rgba)) => {
                                h264 = Some(dec);
                                emit(Event::Frame { size: (w, h), full: true, patches: vec![Patch { x: 0, y: 0, w, h, rgba }], bytes });
                            }
                            Ok(None) => h264 = Some(dec),
                            Err(err) => {
                                warn!("{err:#}");
                                tx.send(&Msg::Refresh).await?;
                                asked_key = std::time::Instant::now();
                            }
                        }
                    }
                    Msg::Cursor { x, y, .. } => emit(Event::Cursor { x, y }),
                    Msg::Clipboard(t) => {
                        if sync_clipboard && perms.clipboard && clip_on.load(Ordering::Relaxed) {
                            crate::clipboard::set(t.clone());
                        }
                        emit(Event::Clipboard(t));
                    }
                    Msg::ClipboardImage { png, more } => {
                        if let Some(png) = clip_image.push(png, more) {
                            if sync_clipboard && perms.clipboard && clip_on.load(Ordering::Relaxed) {
                                crate::clipboard::set_content(crate::clipboard::Content::Image(png));
                            }
                        }
                    }
                    Msg::ClipboardFiles { xfer } => {
                        if sync_clipboard && perms.clipboard && perms.file_transfer && clip_on.load(Ordering::Relaxed) {
                            match crate::clipboard::new_files_dir() {
                                Ok(dir) => {
                                    for old in clip_in.drain().map(|(x, _)| x).collect::<Vec<_>>() { downloads.cancel(old) }
                                    downloads.expect(xfer, dir.clone(), None);
                                    clip_in.insert(xfer, dir);
                                }
                                Err(e) => warn!("no folder for copied files: {e}"),
                            }
                        }
                    }
                    Msg::Chat(t) => emit(Event::Chat(t)),
                    Msg::TermData(d) => emit(Event::Term(d)),
                    Msg::TermExit { code, error } => emit(Event::TermExit { code, error }),
                    // Only in a session controlling that computer, while its
                    // remote printer is on for this session.
                    Msg::PrintJob { name, data } if print_allowed(kind, &perms) => match tokio::task::spawn_blocking(move || crate::printer::print(&name, &data)).await? {
                        Ok(f) => emit(Event::Printed { file: Some(f), error: None }),
                        Err(e) => emit(Event::Printed { file: None, error: Some(format!("{e:#}")) }),
                    },
                    Msg::PrintJob { data, .. } => warn!("dropped a print job ({} KB) the remote printer isn't on for", data.len() >> 10),
                    Msg::Perms(p) => {
                        perms = p;
                        if !p.recording {
                            // The other computer took recording away: this side stops.
                            if let Some(r) = rec.take() {
                                let (file, seconds) = stop_recording(r);
                                tx.send(&Msg::Recording { on: false, file: file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), seconds }).await?;
                                if want_codec != VideoCodec::Jpeg {
                                    tx.send(&Msg::SetCodec(want_codec)).await?;
                                }
                                emit(Event::Recording { on: false, file: Some(file), error: None });
                            }
                        }
                        emit(Event::Perms(p));
                    }
                    m @ (Msg::RootsList { .. } | Msg::DirEntries { .. } | Msg::FsOk { .. } | Msg::FsError { .. }) => emit(Event::Fs(m)),
                    Msg::FileError { xfer, msg } => {
                        // The other side can't take the rest of an upload.
                        if let Some(p) = uploads.get(&xfer).or(clip_out.get(&xfer)) {
                            p.cancel.store(true, Ordering::Relaxed);
                        }
                        if let Some(p) = active.get(&xfer) {
                            emit(report(xfer, p, false, Some(msg)));
                        }
                    }
                    Msg::TransferDone { xfer, error } if uploads.contains_key(&xfer) => {
                        uploads.remove(&xfer);
                        if let Some(p) = active.remove(&xfer) {
                            emit(report(xfer, &p, true, error));
                        }
                    }
                    m @ (Msg::FileStart { .. } | Msg::FileChunk { .. } | Msg::FileEnd { .. } | Msg::TransferDone { .. }) => {
                        if let Some((xfer, Received::Done { error, .. })) = downloads.handle(m) {
                            if let Some(dir) = clip_in.remove(&xfer) {
                                match error {
                                    Some(e) => info!("copied files from the other side failed: {e}"),
                                    None => crate::clipboard::set_content(crate::clipboard::Content::Files(crate::clipboard::files_in(&dir))),
                                }
                            } else if let Some(p) = active.remove(&xfer) {
                                emit(report(xfer, &p, true, error));
                            }
                        }
                    }
                    Msg::TunnelOpened { id } => {
                        tunnels.opened(id);
                        emit(Event::Tunnels(tunnels.count()));
                    }
                    Msg::TunnelData { id, data } => {
                        if !tunnels.data(id, data).await {
                            tx.send(&Msg::TunnelClose { id }).await?;
                            emit(Event::Tunnels(tunnels.count()));
                        }
                    }
                    Msg::TunnelClose { id } => {
                        tunnels.close(id);
                        emit(Event::Tunnels(tunnels.count()));
                    }
                    Msg::Audio { data, .. } => {
                        if let Some(r) = rec.as_mut() {
                            r.audio(&data);
                        }
                        if let Some(p) = &playback {
                            p.push(data);
                        }
                    }
                    Msg::AudioUnavailable(why) => {
                        playback = None;
                        emit(Event::Sound { on: false, error: Some(why) });
                    }
                    Msg::VoiceState { on: true, .. } => {
                        if voice.is_none() {
                            let t = voice_tx.clone();
                            match tokio::task::spawn_blocking(move || crate::audio::Voice::start(t)).await? {
                                Ok((v, why)) => {
                                    voice = Some(v);
                                    emit(Event::Voice { on: true, error: why.map(|w| format!("the call can't use your microphone: {w}")) });
                                }
                                Err(err) => {
                                    tx.send(&Msg::VoiceCall(false)).await?;
                                    emit(Event::Voice { on: false, error: Some(format!("can't play the call here: {err:#}")) });
                                }
                            }
                        }
                    }
                    Msg::VoiceState { on: false, error } => {
                        voice = None;
                        emit(Event::Voice { on: false, error });
                    }
                    Msg::Voice(d) => if let Some(v) = &voice { v.push(d) },
                    Msg::HostRecording(on) => emit(Event::HostRecording(on)),
                    Msg::PrivacyState { on, error } => emit(Event::Privacy { on, error }),
                    Msg::Resolutions { display, current, list } => emit(Event::Resolutions { display, current, list }),
                    Msg::FollowDisplay(d) => emit(Event::FollowDisplay(d)),
                    Msg::ActionDone { action, error } => emit(Event::ActionDone { action, error }),
                    Msg::Bye(r) => {
                        if let Some(r) = rec.take() {
                            let (file, _) = stop_recording(r);
                            emit(Event::Recording { on: false, file: Some(file), error: None });
                        }
                        return Ok(r);
                    }
                    Msg::Ping(n) => tx.send(&Msg::Pong(n)).await?,
                    Msg::Pong(n) => {
                        let now = started.elapsed().as_millis() as u64;
                        emit(Event::Delay(now.saturating_sub(n).min(u32::MAX as u64) as u32));
                    }
                    _ => {}
                }
            }
            c = cmd_rx.recv() => match c {
                Some(Msg::Bye(r)) => {
                    if let Some(rc) = rec.take() {
                        let (file, seconds) = stop_recording(rc);
                        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        let _ = tx.send(&Msg::Recording { on: false, file: name, seconds }).await;
                        emit(Event::Recording { on: false, file: Some(file), error: None });
                    }
                    let _ = tx.send(&Msg::Bye(r)).await;
                    tx.close().await;
                    return Ok("disconnected".into());
                }
                Some(Msg::VoiceCall(false)) => {
                    voice = None;
                    tx.send(&Msg::VoiceCall(false)).await?;
                    emit(Event::Voice { on: false, error: None });
                }
                Some(Msg::AudioOn(on)) => {
                    if on && playback.is_none() {
                        match tokio::task::spawn_blocking(crate::audio::Playback::start).await? {
                            Ok(p) => {
                                playback = Some(p);
                                tx.send(&Msg::AudioOn(true)).await?;
                                emit(Event::Sound { on: true, error: None });
                            }
                            Err(err) => emit(Event::Sound { on: false, error: Some(format!("{err:#}")) }),
                        }
                    } else if !on {
                        playback = None;
                        tx.send(&Msg::AudioOn(false)).await?;
                        emit(Event::Sound { on: false, error: None });
                    }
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

/// Close a recording; returns its file and length in seconds.
fn stop_recording(r: crate::recording::Recorder) -> (PathBuf, u64) {
    let (file, took) = r.finish();
    info!("recording saved: {} ({} s)", file.display(), took.as_secs());
    (file, took.as_secs())
}

/// Port forward listeners; they stop when the session ends.
#[derive(Default)]
struct Listeners(HashMap<u16, tokio::task::AbortHandle>);

impl Drop for Listeners {
    fn drop(&mut self) {
        for h in self.0.values() {
            h.abort();
        }
    }
}

/// An IP address, with or without a port, means a direct connection.
pub fn parse_direct(target: &str) -> Option<std::net::SocketAddr> {
    let t = target.trim();
    if let Ok(a) = t.parse::<std::net::SocketAddr>() {
        return Some(a);
    }
    let ip = t.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().ok()?;
    Some(std::net::SocketAddr::new(ip, tether_proto::DEFAULT_DIRECT_PORT))
}

/// What this side knows of a computer's key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum KeyState {
    /// The key seen at the last sign-in there.
    Known,
    /// Never signed in there before.
    New,
    /// Another key than at the last sign-in.
    Changed,
}

/// Shown when the other computer's key isn't the one from last time.
const KEY_CHANGED: &str = "This computer's key changed since last time. If it wasn't reinstalled, disconnect.";

/// Trust on first use: how `key` compares with the one remembered for
/// `label`. Nothing is saved here: the key is remembered once a sign-in
/// with it worked.
fn check_key(core: &CoreRef, label: &str, key: &[u8]) -> (String, KeyState) {
    let state = key_state(&core.cfg().known_hosts, label, key);
    core.update_cfg(|c| c.add_recent(label));
    (crypto::fingerprint(key), state)
}

fn key_state(known: &std::collections::BTreeMap<String, String>, label: &str, key: &[u8]) -> KeyState {
    match known.get(label) {
        None => KeyState::New,
        Some(old) if *old == hex_encode(key) => KeyState::Known,
        Some(_) => KeyState::Changed,
    }
}

/// Which password goes first without asking: the one given for this
/// session (not when the key changed), else the one remembered for this
/// computer, else the default password, both only to a known key.
fn first_try(key: KeyState, given: bool, saved: bool, default: bool) -> Option<Tried> {
    match key {
        KeyState::Changed => None,
        _ if given => Some(Tried::Given),
        KeyState::Known if saved => Some(Tried::Saved),
        KeyState::Known if default => Some(Tried::Default),
        _ => None,
    }
}

/// Print jobs come in only in Control sessions, while the other computer
/// says its remote printer is on for this session.
fn print_allowed(kind: SessionKind, perms: &Permissions) -> bool {
    kind == SessionKind::Control && perms.printer
}

/// Largest screen side we accept from a host (16K is above any real display).
const MAX_SIDE: u32 = 16384;

/// Width and height from a JPEG's frame header (SOFn), read without decoding.
pub(crate) fn jpeg_size(j: &[u8]) -> Option<(u32, u32)> {
    if j.get(..2)? != [0xFF, 0xD8] {
        return None;
    }
    let mut i = 2;
    loop {
        if *j.get(i)? != 0xFF {
            return None;
        }
        // Fill bytes before a marker.
        while *j.get(i + 1)? == 0xFF {
            i += 1;
        }
        let m = *j.get(i + 1)?;
        i += 2;
        match m {
            0x01 | 0xD0..=0xD7 => continue,
            // Scan data or the end before any frame header.
            0xD9 | 0xDA => return None,
            _ => {}
        }
        let len = u16::from_be_bytes([*j.get(i)?, *j.get(i + 1)?]) as usize;
        if len < 2 {
            return None;
        }
        if matches!(m, 0xC0..=0xCF) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            let h = u16::from_be_bytes([*j.get(i + 3)?, *j.get(i + 4)?]);
            let w = u16::from_be_bytes([*j.get(i + 5)?, *j.get(i + 6)?]);
            return Some((w as u32, h as u32));
        }
        i += len;
    }
}

/// The tiles of a `width` x `height` frame worth decoding: each JPEG's own
/// header must give the tile's size, the tile must lie inside the frame, and
/// all of them together cover at most twice the frame. The rest is dropped
/// before any decoding, so a frame can't make this side decode (and keep)
/// more than about two screens of pixels.
pub(crate) fn tiles_to_decode<T>(tiles: Vec<T>, width: u32, height: u32, rect: impl Fn(&T) -> (u32, u32, u32, u32, &[u8])) -> Vec<T> {
    let mut budget = 2 * width as u64 * height as u64;
    tiles
        .into_iter()
        .filter(|t| {
            let (x, y, w, h, jpeg) = rect(t);
            let px = w as u64 * h as u64;
            let ok = w > 0 && h > 0 && x + w <= width && y + h <= height && px <= budget && jpeg_size(jpeg) == Some((w, h));
            if ok {
                budget -= px;
            }
            ok
        })
        .collect()
}

/// Decode one tile known to be `w` x `h`; anything else is dropped.
pub(crate) fn decode_jpeg(jpeg: &[u8], w: u32, h: u32) -> Option<image::RgbaImage> {
    let img = image::load_from_memory_with_format(jpeg, image::ImageFormat::Jpeg).ok()?.to_rgba8();
    (img.dimensions() == (w, h)).then_some(img)
}

pub(crate) fn decode_tiles(tiles: Vec<tether_proto::msg::Tile>, width: u32, height: u32) -> Vec<Patch> {
    use rayon::prelude::*;
    tiles_to_decode(tiles, width, height, |t| (t.x as u32, t.y as u32, t.w as u32, t.h as u32, &t.jpeg))
        .into_par_iter()
        .filter_map(|t| {
            let img = decode_jpeg(&t.jpeg, t.w as u32, t.h as u32)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tether_proto::msg::Tile;

    /// A real 8x8 JPEG whose header is changed to claim `w` x `h`.
    fn lying_jpeg(w: u16, h: u16) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(8, 8, image::Rgba([10, 200, 30, 255]));
        let mut j = Vec::new();
        jpeg_encoder::Encoder::new(&mut j, 80).encode(img.as_raw(), 8, 8, jpeg_encoder::ColorType::Rgba).unwrap();
        let sof = j.windows(2).position(|m| m == [0xFF, 0xC0]).unwrap();
        j[sof + 5..sof + 7].copy_from_slice(&h.to_be_bytes());
        j[sof + 7..sof + 9].copy_from_slice(&w.to_be_bytes());
        j
    }

    fn good_jpeg(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(w, h, image::Rgba([90, 20, 30, 255]));
        let mut j = Vec::new();
        jpeg_encoder::Encoder::new(&mut j, 80).encode(img.as_raw(), w as u16, h as u16, jpeg_encoder::ColorType::Rgba).unwrap();
        j
    }

    #[test]
    fn jpeg_size_reads_the_frame_header() {
        assert_eq!(jpeg_size(&good_jpeg(40, 24)), Some((40, 24)));
        assert_eq!(jpeg_size(&lying_jpeg(8192, 8192)), Some((8192, 8192)));
        assert_eq!(jpeg_size(b"not a jpeg"), None);
        assert_eq!(jpeg_size(&good_jpeg(40, 24)[..4]), None);
    }

    #[test]
    fn tiles_lying_about_their_size_are_not_decoded() {
        // The image crate decodes such a file leniently, at the size claimed
        // (hundreds of MB for one small tile), so it must not get that far.
        let t = std::time::Instant::now();
        let tiles = vec![Tile { x: 0, y: 0, w: 8, h: 8, jpeg: lying_jpeg(8192, 8192) }];
        assert!(decode_tiles(tiles, 1920, 1080).is_empty());
        assert!(t.elapsed() < Duration::from_secs(2));
        // A tile whose header matches but that says it is bigger than it is.
        let tiles = vec![Tile { x: 0, y: 0, w: 8192, h: 8192, jpeg: lying_jpeg(8192, 8192) }];
        assert!(decode_tiles(tiles, 1920, 1080).is_empty(), "outside the frame");
    }

    #[test]
    fn tiles_outside_the_frame_or_over_budget_are_dropped() {
        let ok = |x, y| Tile { x, y, w: 16, h: 16, jpeg: good_jpeg(16, 16) };
        let p = decode_tiles(vec![ok(0, 0), ok(16, 16), ok(40, 0)], 48, 32);
        assert_eq!(p.iter().map(|p| (p.x, p.y, p.w, p.h)).collect::<Vec<_>>(), vec![(0, 0, 16, 16), (16, 16, 16, 16)]);
        // A 32x32 frame takes at most 2 x 1024 pixels of tiles: 8 of 16x16.
        let many: Vec<Tile> = (0..20).map(|_| ok(0, 0)).collect();
        assert_eq!(decode_tiles(many, 32, 32).len(), 8);
    }

    #[test]
    fn a_changed_or_new_key_gets_no_saved_or_default_password() {
        use KeyState::*;
        // A key seen before: the given password, else the saved, else the default.
        assert_eq!(first_try(Known, true, true, true), Some(Tried::Given));
        assert_eq!(first_try(Known, false, true, true), Some(Tried::Saved));
        assert_eq!(first_try(Known, false, false, true), Some(Tried::Default));
        // Never signed in there: only what was given for this session.
        assert_eq!(first_try(New, true, true, true), Some(Tried::Given));
        assert_eq!(first_try(New, false, true, true), None);
        assert_eq!(first_try(New, false, false, true), None);
        // The key changed: nothing goes without the person typing it.
        assert_eq!(first_try(Changed, true, true, true), None);
        assert_eq!(first_try(Changed, false, false, true), None);
    }

    #[test]
    fn key_state_compares_without_saving() {
        let mut known = std::collections::BTreeMap::new();
        assert_eq!(key_state(&known, "10.0.0.2", &[1, 2]), KeyState::New);
        known.insert("10.0.0.2".to_string(), hex_encode(&[1, 2]));
        assert_eq!(key_state(&known, "10.0.0.2", &[1, 2]), KeyState::Known);
        assert_eq!(key_state(&known, "10.0.0.2", &[9, 9]), KeyState::Changed);
        assert_eq!(known.len(), 1);
    }

    #[test]
    fn print_jobs_only_while_the_remote_printer_is_on_in_control_sessions() {
        let on = Permissions { printer: true, ..Permissions::NONE };
        assert!(print_allowed(SessionKind::Control, &on));
        assert!(!print_allowed(SessionKind::Control, &Permissions::NONE));
        assert!(!print_allowed(SessionKind::View, &on));
        assert!(!print_allowed(SessionKind::FileTransfer, &on));
    }
}
