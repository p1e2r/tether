//! Host side of a session: someone is connecting to this computer.

use crate::{audio, capture, config::Accept, core::CoreRef, input::Injector, privacy, recording};
use anyhow::{anyhow, bail, Result};
use std::{sync::atomic::Ordering, time::{Duration, Instant}};
use tether_proto::{
    crypto,
    msg::{HostInfo, Msg, Permissions, RemoteAction, SessionKind},
    rendezvous::{AuditEvent, Controller, RelayInfo, ToServer},
    transport,
};
use tokio::sync::mpsc;
use tracing::{info, warn};

const MAX_FAILURES_PER_MINUTE: usize = 5;
/// How long an accept prompt waits for an answer.
const ASK_SECONDS: u64 = 60;
const MAX_TRIES: u32 = 3;
const NO_FILES: &str = "file transfer isn't allowed in this session";

/// A session kind whose main permission is off is refused up front.
fn kind_refused(kind: SessionKind, p: Permissions) -> Option<&'static str> {
    match kind {
        SessionKind::Control | SessionKind::View if !p.view => Some("seeing the screen isn't allowed on this computer"),
        SessionKind::FileTransfer if !p.file_transfer => Some("file transfer isn't allowed on this computer"),
        SessionKind::Tunnel if !p.tunnel => Some("TCP tunnels aren't allowed on this computer"),
        SessionKind::Terminal if !p.terminal => Some("the terminal isn't allowed on this computer"),
        SessionKind::Camera if !p.camera => Some("the camera isn't allowed on this computer"),
        _ => None,
    }
}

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
    force: Permissions,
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
        let keypair = core.cfg().keypair;
        let pinned = controller_pubkey.as_deref();
        // The controller comes over the relay, or over a direct path
        // through the routers when one opens: whichever it starts on.
        let relayed = async {
            let (sink, stream) = transport::ws_connect(&format!("{}?t={}", relay.url, relay.token)).await?;
            transport::handshake(sink, stream, &keypair, false, pinned).await
        };
        let punched = async {
            let (sink, stream) = crate::punch::host(&core, &to_server, &session, &controller.ip).await.ok_or_else(|| anyhow!("no direct path"))?;
            transport::handshake(sink, stream, &keypair, false, pinned).await
        };
        let (e, direct) = first_ok(relayed, punched).await?;
        serve(&core, &to_server, &session, &controller, Some(kind), (server_perms, force), e, direct).await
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

/// The first of two ways in that works: `(relayed, false)` or `(punched,
/// true)`. The relay's error wins when neither does.
async fn first_ok<T>(relayed: impl std::future::Future<Output = Result<T>>, punched: impl std::future::Future<Output = Result<T>>) -> Result<(T, bool)> {
    tokio::pin!(relayed);
    tokio::pin!(punched);
    let (mut relay_done, mut punch_done) = (false, false);
    let mut relay_err = None;
    loop {
        tokio::select! {
            r = &mut relayed, if !relay_done => match r {
                Ok(e) => return Ok((e, false)),
                Err(e) => { relay_done = true; relay_err = Some(e); }
            },
            r = &mut punched, if !punch_done => match r {
                Ok(e) => return Ok((e, true)),
                Err(_) => punch_done = true,
            },
        }
        if relay_done && punch_done {
            return Err(relay_err.unwrap_or_else(|| anyhow!("no way in")));
        }
    }
}

/// Returns Ok(true) when the session was authenticated.
#[allow(clippy::too_many_arguments)]
async fn serve(
    core: &CoreRef,
    to_server: &mpsc::UnboundedSender<ToServer>,
    session: &str,
    controller: &Controller,
    expected: Option<SessionKind>,
    (server_perms, force): (Permissions, Permissions),
    mut e: transport::Established,
    direct: bool,
) -> Result<bool> {
    let cfg = core.cfg();
    // Small messages only until the controller is let in.
    e.rx.set_max_message(tether_proto::secure::PRE_AUTH_MAX_MESSAGE);
    let Some(Msg::Hello { kind, name, from_id, .. }) = recv_timeout(&mut e.rx, 15).await? else {
        bail!("expected hello");
    };
    if expected.is_some_and(|k| k != kind) {
        bail!("session kind mismatch");
    }
    let who = format!("{name}{}", from_id.as_deref().map(|i| format!(" ({})", tether_proto::id::pretty(i))).unwrap_or_default());
    let refuse = |reason: &str| Msg::AuthResult { ok: false, reason: Some(reason.into()), perms: Permissions::NONE, displays: vec![], info: None };
    // What the session may do: this computer's own permission settings plus
    // what the control role turns on, then capped by the control role, the
    // managed settings and the kind of session.
    let perms = cfg.local_perms().union(force).intersect(server_perms).intersect(cfg.host_perms()).for_kind(kind);
    let refused = if !cfg.incoming_allowed() {
        Some("this computer doesn't accept incoming sessions (managed by its organization)")
    } else if !cfg.ip_allowed(&controller.ip) {
        Some("your IP address isn't on this computer's whitelist")
    } else if cfg.require_login() && controller.user.is_none() {
        Some("this computer only lets in people logged in to its server")
    } else if cfg.only_window_open && !core.ui.load(Ordering::Relaxed) {
        Some("this computer only lets people in while its Tether window is open")
    } else {
        kind_refused(kind, perms)
    };
    if let Some(r) = refused {
        info!("refused {who}: {r}");
        if cfg.incoming_allowed() && !cfg.ip_allowed(&controller.ip) {
            // RustDesk's "access outside the IP whitelist" alarm.
            let _ = to_server.send(ToServer::Audit(AuditEvent::Alarm {
                kind: "ip_whitelist".into(),
                detail: format!("from {} ({})", from_id.as_deref().unwrap_or("?"), controller.ip),
            }));
        }
        e.tx.send(&refuse(r)).await?;
        return Ok(false);
    }
    let accept = cfg.accept_mode();
    let can_ask = core.ui.load(Ordering::Relaxed);
    // The strategy can ask for a click here even after the right password.
    let notify = cfg.always_notify();
    let pw_allowed = accept != Accept::Click;
    // Asking alone (no password) is only for the modes that allow a click.
    let ask_allowed = accept != Accept::Password && can_ask;
    // After "Switch sides" here, the other computer connects back with a
    // one-time token instead of a password.
    let switching = {
        let mut st = core.state.lock().unwrap();
        st.switch_tokens.retain(|t| t.at.elapsed() < Duration::from_secs(crate::core::SWITCH_SECONDS));
        st.switch_tokens.iter().any(|t| t.from.is_none() || t.from == from_id)
    };
    e.tx.send(&Msg::Challenge { salt: cfg.salt.clone(), password: pw_allowed || switching, approval: ask_allowed }).await?;
    let hash = e.handshake_hash;
    let switch_check = |p: &[u8]| {
        let mut st = core.state.lock().unwrap();
        let found = st.switch_tokens.iter().position(|t| {
            (t.from.is_none() || t.from == from_id)
                && crypto::ct_eq(p, &crypto::password_proof(&crypto::password_verifier(&cfg.salt, &t.token), &hash))
        });
        // Good for one session only.
        found.map(|i| st.switch_tokens.remove(i)).is_some()
    };
    let check = |p: &[u8]| {
        let otp = core.state.lock().unwrap().otp.clone();
        // "Password verification method": the one-time password, the
        // permanent one, or both. A permanent password set by the
        // organization always counts.
        let otp_ok = !otp.is_empty()
            && cfg.verify.one_time()
            && crypto::ct_eq(p, &crypto::password_proof(&crypto::password_verifier(&cfg.salt, &otp), &hash));
        let perm_ok = (cfg.verify.permanent() || cfg.permanent_managed) && cfg.permanent.as_deref().is_some_and(|v| {
            <[u8; 32]>::try_from(v).is_ok_and(|v| crypto::ct_eq(p, &crypto::password_proof(&v, &hash)))
        });
        if otp_ok {
            Some("one_time_password")
        } else if perm_ok {
            Some("permanent_password")
        } else {
            None
        }
    };
    // The person here may be asked to click Accept while the other side can
    // also type a password; whichever comes first lets them in.
    let mut asking: Option<tokio::sync::oneshot::Receiver<bool>> = None;
    let mut tries = 0;
    // How the session got in, for the audit log's Authentication column.
    let mut how: Vec<&'static str> = Vec::new();
    let ask_deadline = tokio::time::sleep(Duration::from_secs(ASK_SECONDS));
    tokio::pin!(ask_deadline);
    let end_ask = |core: &CoreRef| {
        core.state.lock().unwrap().asks.retain(|a| a.session != session);
        core.changed();
    };
    let start_ask = |core: &CoreRef| {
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
        arx
    };
    let admitted = loop {
        tokio::select! {
            a = async { asking.as_mut().unwrap().await }, if asking.is_some() => {
                asking = None;
                end_ask(core);
                if a.unwrap_or(false) {
                    info!("{who} was accepted");
                    how.push("accepted");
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
                if switching && proof.as_deref().is_some_and(|p| switch_check(p)) {
                    info!("{who} connected back after switching sides");
                    how.push("switch_sides");
                    break true;
                }
                if let Some(p) = proof.filter(|_| pw_allowed) {
                    if let Some(method) = check(&p) {
                        how.push(method);
                        // The two-step check, unless this device is trusted.
                        if cfg.two_factor.is_some() {
                            if cfg.is_trusted(&e.remote_key, recording::now_unix()) {
                                how.push("trusted_device");
                            } else if two_factor(core, &mut e.tx, &mut e.rx, &e.remote_key, &name, from_id.as_deref(), &who, &to_server, &controller.ip).await? {
                                how.push("two_step");
                            } else {
                                break false;
                            }
                        }
                        if !notify {
                            break true;
                        }
                        // Right password, and someone here must still click Accept.
                        if asking.is_none() {
                            if !can_ask {
                                e.tx.send(&refuse("nobody is at that computer to accept")).await?;
                                break false;
                            }
                            asking = Some(start_ask(core));
                            ask_deadline.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(ASK_SECONDS));
                        }
                        continue;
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
                    asking = Some(start_ask(core));
                    ask_deadline.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(ASK_SECONDS));
                } else if asking.is_some() {
                    // Already asked; wait for the answer.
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
    e.rx.set_max_message(tether_proto::secure::MAX_MESSAGE);
    // Linux headless: no desktop to share, so the person connecting signs in
    // to an account here and its desktop starts on a virtual display.
    // The system service follows the display in front: the login screen
    // before anyone signs in, then their desktop.
    // A virtual desktop started for a session stops once no session shares it.
    #[cfg(target_os = "linux")]
    let mut _desktop: Option<crate::headless::InUse> = None;
    #[cfg(target_os = "linux")]
    if matches!(kind, SessionKind::Control | SessionKind::View) {
        tokio::task::spawn_blocking(crate::headless::follow_x).await?;
        _desktop = crate::headless::share_current();
    }
    #[cfg(target_os = "linux")]
    if _desktop.is_none() && matches!(kind, SessionKind::Control | SessionKind::View) && crate::headless::allowed(&cfg) && crate::headless::no_desktop() {
        let mut error = None;
        let mut started = false;
        for _ in 0..MAX_TRIES {
            e.tx.send(&Msg::LinuxLoginNeeded { error: error.take() }).await?;
            let Some(Msg::LinuxLogin { user, password }) = recv_timeout(&mut e.rx, 120).await? else {
                e.tx.send(&refuse("no Linux account was given")).await?;
                return Ok(false);
            };
            let who_signs = user.clone();
            match tokio::task::spawn_blocking(move || crate::headless::login(&user, &password)).await? {
                Ok(desk) => {
                    info!("{who} signed in to {who_signs} on {}", desk.display);
                    // The whole host shares this display while it runs.
                    std::env::set_var("XAUTHORITY", &desk.auth);
                    std::env::set_var("DISPLAY", &desk.display);
                    _desktop = Some(desk.in_use);
                    how.push("linux_login");
                    started = true;
                    break;
                }
                Err(err) => {
                    info!("{who}: Linux sign-in to {who_signs} failed: {err}");
                    core.state.lock().unwrap().failures.push(Instant::now());
                    error = Some(err.to_string());
                }
            }
        }
        if !started {
            e.tx.send(&refuse("couldn't sign in to that Linux account")).await?;
            return Ok(false);
        }
    }

    let displays = if kind == SessionKind::Camera { tokio::task::spawn_blocking(crate::camera::list).await? } else if wayland_screen() { Vec::new() } else { capture::displays() };
    if kind == SessionKind::Camera && displays.is_empty() {
        info!("refused {who}: no camera");
        e.tx.send(&refuse("this computer has no camera")).await?;
        return Ok(false);
    }
    // On Wayland the desktop portal shares the screen (and the mouse and
    // keyboard), after asking the person here once.
    #[cfg(target_os = "linux")]
    let mut portal: Option<std::sync::Arc<crate::wayland::Portal>> = None;
    #[cfg(target_os = "linux")]
    let displays = if (perms.view || perms.input) && crate::wayland::active() {
        let (want_input, token) = (perms.input, cfg.wayland_token.clone());
        match tokio::task::spawn_blocking(move || crate::wayland::Portal::start(want_input, token)).await? {
            Ok((p, token)) => {
                if token.is_some() && token != cfg.wayland_token {
                    core.update_cfg(|c| c.wayland_token = token);
                }
                let d = p.displays();
                portal = Some(p);
                d
            }
            Err(err) => {
                let reason = format!("{err:#}");
                info!("refused {who}: {reason}");
                e.tx.send(&refuse(&reason)).await?;
                return Ok(false);
            }
        }
    } else {
        displays
    };
    let cfg_id = core.state.lock().unwrap().id.clone().unwrap_or_default();
    e.tx.send(&Msg::AuthResult {
        ok: true,
        reason: None,
        perms,
        displays,
        info: Some(HostInfo {
            id: cfg_id,
            hostname: core.cfg().device_name(),
            os: std::env::consts::OS.into(),
            username: core.cfg().device_username(),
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
            privacy: false,
            blocked: false,
            recording: false,
            host_recording: false,
            call: Default::default(),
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
        auth: how.join(","),
    }));

    // Media + input.
    let ctl = capture::Control::new();
    let (max_q, max_fps) = cfg.quality_cap();
    ctl.quality.fetch_min(max_q as u32, Ordering::Relaxed);
    ctl.fps.fetch_min(max_fps as u32, Ordering::Relaxed);
    let mut told_input = false;
    let (frame_tx, mut frame_rx) = mpsc::channel::<Msg>(2);
    #[cfg(target_os = "linux")]
    let wayland_capture = portal.clone().filter(|_| perms.view);
    #[cfg(not(target_os = "linux"))]
    let wayland_capture: Option<()> = None;
    let capture_thread = if let Some(p) = wayland_capture {
        ctl.display.store(0, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        let t = crate::wayland::spawn_capture(p, ctl.clone(), frame_tx);
        #[cfg(not(target_os = "linux"))]
        let t = {
            let () = p;
            capture::spawn(ctl.clone(), frame_tx)
        };
        Some(t)
    } else if perms.view {
        Some(capture::spawn(ctl.clone(), frame_tx))
    } else if perms.camera {
        ctl.display.store(0, Ordering::Relaxed);
        Some(crate::camera::spawn(ctl.clone(), frame_tx))
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let injector = perms.input.then(|| Injector::spawn(ctl.clone(), portal.clone().filter(|p| p.input)));
    #[cfg(not(target_os = "linux"))]
    let injector = perms.input.then(|| Injector::spawn(ctl.clone()));
    let mut clip = perms.clipboard.then(crate::clipboard::subscribe);
    // File manager replies and outgoing file data, produced on blocking threads.
    let (fs_tx, mut fs_rx) = mpsc::channel::<Msg>(16);
    let mut downloads: std::collections::HashMap<u32, std::sync::Arc<crate::files::Progress>> = Default::default();
    let mut uploads = crate::files::Receiver::default();
    let mut upload_failed = std::collections::HashSet::<u32>::new();
    // Copied files from the controller being written, and where they go.
    let mut clip_in = std::collections::HashMap::<u32, std::path::PathBuf>::new();
    let mut clip_image = crate::clipboard::ImageParts::default();
    // Our own transfer numbers for copied files sent the other way; the
    // controller numbers its own from 1.
    let mut clip_xfer = 0xC000_0000u32;
    let (mut tunnels, mut tunnel_rx) = crate::tunnel::Tunnels::new();
    // A Terminal session's shell, started when the controller says its size.
    let (term_tx, mut term_rx) = mpsc::channel::<crate::term::Ev>(64);
    let mut shell: Option<crate::term::Shell> = None;
    // Show something about this session in the connection window.
    let flag = |f: &dyn Fn(&mut crate::core::Incoming)| {
        if let Some(i) = core.state.lock().unwrap().incoming.iter_mut().find(|i| i.session == session) {
            f(i);
        }
        core.changed();
    };
    let audit = |ev: AuditEvent| {
        let _ = to_server.send(ToServer::Audit(ev));
    };
    // The controller records the session: its file name and since when.
    let mut ctl_rec: Option<(String, Instant)> = None;
    // This computer records the session itself when its strategy says so.
    let mut rec = None;
    if cfg.record_incoming() && perms.view {
        // Named after the other computer's ID (or name), shown as `who` inside.
        let label = from_id.clone().unwrap_or_else(|| name.clone());
        match recording::Recorder::create_named(&recording::dir(), &label, &who, true) {
            Ok(r) => {
                info!("recording the session with {who} to {}", r.path().display());
                audit(AuditEvent::Recording { session: session.to_string(), file: r.file_name(), seconds: 0, start: true });
                flag(&|i| i.host_recording = true);
                rec = Some(r);
            }
            Err(err) => warn!("can't record the session with {who}: {err:#}"),
        }
    }
    let mut tx = e.tx;
    if rec.is_some() {
        tx.send(&Msg::HostRecording(true)).await?;
    }
    // Sound: captured while the controller listens or this computer records.
    let (audio_tx, mut audio_rx) = mpsc::channel::<Vec<u8>>(32);
    let mut audio_cap: Option<audio::Capture> = None;
    let mut audio_failed = false;
    let mut want_audio = false;
    let mut audio_seq = 0u32;
    let mut privacy_on: Option<privacy::Guard> = None;
    let mut blocked: Option<crate::blockinput::Guard> = None;
    // A voice call: this microphone out, the controller's voice played here.
    let (voice_tx, mut voice_rx) = mpsc::channel::<Vec<u8>>(32);
    let mut voice: Option<audio::Voice> = None;
    // Results of actions run on a blocking thread.
    let (act_tx, mut act_rx) = mpsc::unbounded_channel::<(RemoteAction, Option<String>)>();
    macro_rules! update_audio {
        () => {{
            let need = live.lock().unwrap().audio && (want_audio || rec.is_some());
            if need && audio_cap.is_none() && !audio_failed {
                let t = audio_tx.clone();
                match tokio::task::spawn_blocking(move || audio::Capture::start(t)).await? {
                    Ok(c) => audio_cap = Some(c),
                    Err(err) => {
                        audio_failed = true;
                        info!("no sound for {who}: {err:#}");
                        if want_audio {
                            tx.send(&Msg::AudioUnavailable(format!("{err:#}"))).await?;
                        }
                    }
                }
            } else if !need && audio_cap.is_some() {
                audio_cap = None;
            }
        }};
    }

    // Which display the pointer or the window in front is on, when the
    // controller follows them.
    let (follow_tx, mut follow_rx) = mpsc::channel::<u8>(4);
    let follow = (kind == SessionKind::Control && perms.view).then(|| crate::follow::Follow::spawn(follow_tx));
    let mut rx = e.rx;
    // Displays whose size the person connected changed: their size before.
    let mut resized: std::collections::HashMap<u8, (u32, u32)> = std::collections::HashMap::new();
    let result: Result<()> = async {
        update_audio!();
        if kind == SessionKind::Control && perms.input {
            let all = tokio::task::spawn_blocking(|| (0..capture::displays().len()).filter_map(|i| crate::resolution::modes(i).map(|m| (i, m))).collect::<Vec<_>>()).await?;
            for (i, m) in all {
                if m.list.len() > 1 {
                    tx.send(&Msg::Resolutions { display: i as u8, current: m.current, list: m.list }).await?;
                }
            }
        }
        // "Auto disconnect after inactivity": nothing from the other side
        // (mouse, keys, files, chat) for this long closes the session.
        let idle = (cfg.idle_minutes > 0).then(|| Duration::from_secs(u64::from(cfg.idle_minutes) * 60));
        let mut last_active = tokio::time::Instant::now();
        let mut idle_check = tokio::time::interval(Duration::from_secs(15));
        // The remote printer (Windows hosts): jobs printed here go to the controller.
        let printing = cfg!(windows) && kind == SessionKind::Control && perms.printer;
        if printing {
            static INSTALLED: std::sync::Once = std::sync::Once::new();
            INSTALLED.call_once(|| {
                std::thread::spawn(|| {
                    if let Err(e) = crate::printer::install() {
                        warn!("remote printer: {e:#}");
                    }
                });
            });
        }
        let mut print_check = tokio::time::interval(Duration::from_secs(1));
        let mut print_seen = None;
        loop {
            tokio::select! {
                _ = cancel.notified() => break,
                _ = print_check.tick(), if printing => {
                    if live.lock().unwrap().printer {
                        let mut seen = print_seen.take();
                        let (job, seen) = tokio::task::spawn_blocking(move || (crate::printer::take_job(&mut seen), seen)).await?;
                        print_seen = seen;
                        match job {
                            Some(Ok(data)) => {
                                info!("sending a print job ({} KB) to {who}", data.len() >> 10);
                                audit(AuditEvent::Action { session: session.to_string(), action: "remote_print".into(), error: None });
                                tx.send(&Msg::PrintJob { name: "Print".into(), data }).await?;
                            }
                            Some(Err(e)) => warn!("remote printer: {e:#}"),
                            None => {}
                        }
                    }
                }
                _ = idle_check.tick(), if idle.is_some() => {
                    if idle.is_some_and(|d| last_active.elapsed() >= d) {
                        info!("closing the session with {who}: no activity for {} minutes", cfg.idle_minutes);
                        let _ = tx.send(&Msg::Bye(format!("closed after {} minutes without activity", cfg.idle_minutes))).await;
                        break;
                    }
                }
                Some(mut m) = peer_rx.recv() => {
                    // The person here changed what the session may do.
                    if let Msg::Perms(p) = &m {
                        if !p.input {
                            // Keys and buttons held over there would stay down here.
                            if let Some(inj) = &injector { inj.release_all() }
                        }
                        if !p.recording {
                            if let Some((file, at)) = ctl_rec.take() {
                                info!("recording by {who} isn't allowed any more ({file})");
                                audit(AuditEvent::Recording { session: session.to_string(), file: format!("{file} (on the controller)"), seconds: at.elapsed().as_secs(), start: false });
                                flag(&|i| i.recording = false);
                            }
                        }
                    }
                    // The person here answered or ended a voice call.
                    if let Msg::VoiceState { on, .. } = m {
                        if on && voice.is_none() {
                            let t = voice_tx.clone();
                            match tokio::task::spawn_blocking(move || audio::Voice::start(t)).await? {
                                Ok((v, why)) => {
                                    if let Some(w) = why {
                                        info!("voice call with {who} without this microphone: {w}");
                                    }
                                    voice = Some(v);
                                    flag(&|i| i.call = crate::core::Call::On);
                                    audit(AuditEvent::Action { session: session.to_string(), action: "voice_call".into(), error: None });
                                    info!("voice call with {who}");
                                }
                                Err(err) => {
                                    flag(&|i| i.call = crate::core::Call::None);
                                    m = Msg::VoiceState { on: false, error: Some(format!("the other computer can't play sound: {err:#}")) };
                                }
                            }
                        } else if !on {
                            voice = None;
                            flag(&|i| i.call = crate::core::Call::None);
                        }
                    }
                    tx.send(&m).await?
                }
                Some(p) = voice_rx.recv() => if voice.is_some() { tx.send(&Msg::Voice(p)).await? },
                Some(ev) = term_rx.recv() => match ev {
                    crate::term::Ev::Data(d) => tx.send(&Msg::TermData(d)).await?,
                    crate::term::Ev::Exit(code) => {
                        info!("the terminal for {who} ended ({code:?})");
                        shell = None;
                        tx.send(&Msg::TermExit { code, error: None }).await?;
                    }
                },
                Some(m) = fs_rx.recv() => {
                    if let Msg::TransferDone { xfer, error } = &m {
                        downloads.remove(xfer);
                        if let Some(e) = error { info!("download {xfer} by {who} failed: {e}") }
                    }
                    tx.send(&m).await?
                }
                Some(c) = async { match clip.as_mut() { Some(c) => c.rx.recv().await, None => std::future::pending().await } } => {
                    use crate::clipboard::Content;
                    let perms = *live.lock().unwrap();
                    if perms.clipboard {
                        match c {
                            Content::Text(t) => tx.send(&Msg::Clipboard(t)).await?,
                            Content::Image(png) => {
                                let n = png.len().div_ceil(crate::clipboard::IMAGE_CHUNK);
                                for (i, part) in png.chunks(crate::clipboard::IMAGE_CHUNK).enumerate() {
                                    tx.send(&Msg::ClipboardImage { png: part.to_vec(), more: i + 1 < n }).await?;
                                }
                            }
                            Content::Files(paths) if perms.file_transfer => {
                                let size = tokio::task::spawn_blocking({
                                    let paths = paths.clone();
                                    move || crate::clipboard::files_size(&paths, crate::clipboard::MAX_FILES)
                                }).await?;
                                if size > crate::clipboard::MAX_FILES {
                                    info!("copied files are too big to send to {who}");
                                } else {
                                    clip_xfer = clip_xfer.wrapping_add(1).max(0xC000_0001);
                                    let xfer = clip_xfer;
                                    for p in &paths {
                                        let _ = to_server.send(ToServer::Audit(AuditEvent::File { session: session.to_string(), path: p.display().to_string(), size, upload: false, clipboard: true }));
                                    }
                                    tx.send(&Msg::ClipboardFiles { xfer }).await?;
                                    let progress = std::sync::Arc::new(crate::files::Progress::default());
                                    downloads.insert(xfer, progress.clone());
                                    let fs_tx = fs_tx.clone();
                                    tokio::task::spawn_blocking(move || crate::files::send_many(xfer, &paths, &fs_tx, &progress));
                                }
                            }
                            Content::Files(_) => {}
                        }
                    }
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
                Some(p) = audio_rx.recv() => {
                    if let Some(r) = rec.as_mut() {
                        r.audio(&p);
                    }
                    if want_audio && live.lock().unwrap().audio {
                        audio_seq = audio_seq.wrapping_add(1);
                        tx.send(&Msg::Audio { seq: audio_seq, data: p }).await?;
                    }
                }
                Some(d) = follow_rx.recv() => tx.send(&Msg::FollowDisplay(d)).await?,
                Some((action, error)) = act_rx.recv() => {
                    audit(AuditEvent::Action { session: session.to_string(), action: crate::actions::name(action).into(), error: error.clone() });
                    tx.send(&Msg::ActionDone { action, error }).await?;
                }
                // Only while capturing: a closed channel is always ready and
                // would spin this loop (file transfer, tunnel and terminal sessions).
                f = frame_rx.recv(), if capture_thread.is_some() => match f {
                    Some(f) => {
                        if let (Some(r), Msg::Frame { width, height, full, tiles, .. }) = (rec.as_mut(), &f) {
                            r.frame(*width, *height, *full, tiles);
                            if r.wants_full() {
                                ctl.force_full.store(true, Ordering::Release);
                            }
                        }
                        tx.send(&f).await?
                    }
                    None => if perms.view || perms.camera { bail!("capture stopped") },
                },
                m = rx.recv() => {
                    let Some(m) = m? else { break };
                    let perms = *live.lock().unwrap();
                    if !perms.privacy && privacy_on.take().is_some() {
                        // The person here turned privacy mode off.
                        flag(&|i| i.privacy = false);
                        tx.send(&Msg::PrivacyState { on: false, error: Some("the person at that computer turned privacy mode off".into()) }).await?;
                    }
                    if (!perms.block_input || !perms.input) && blocked.take().is_some() {
                        // The person here took the permission away.
                        flag(&|i| i.blocked = false);
                        tx.send(&Msg::ActionDone { action: RemoteAction::BlockInputOff, error: Some("the person at that computer unblocked their mouse and keyboard".into()) }).await?;
                    }
                    if !perms.terminal && shell.take().is_some() {
                        // The person here turned the terminal off.
                        tx.send(&Msg::TermExit { code: None, error: Some("the person at that computer turned the terminal off".into()) }).await?;
                    }
                    if !perms.tunnel && !tunnels.is_empty() {
                        // The person here turned tunnels off.
                        for id in tunnels.close_all() {
                            tx.send(&Msg::TunnelClose { id }).await?;
                        }
                    }
                    if !matches!(m, Msg::FrameAck { .. } | Msg::Ping(_) | Msg::Pong(_)) {
                        last_active = tokio::time::Instant::now();
                    }
                    match m {
                        Msg::FrameAck { .. } => ctl.ack(),
                        Msg::SelectDisplay(i) => {
                            ctl.display.store(i as u32, Ordering::Relaxed);
                            ctl.force_full.store(true, Ordering::Release);
                        }
                        Msg::SetQuality { quality, fps } => {
                            ctl.quality.store(quality.min(max_q) as u32, Ordering::Relaxed);
                            ctl.fps.store(fps.min(max_fps) as u32, Ordering::Relaxed);
                        }
                        Msg::Refresh => ctl.force_full.store(true, Ordering::Release),
                        Msg::SetFollow { cursor, window } => if let Some(f) = &follow { f.set(cursor, window) },
                        Msg::SetResolution { display, width, height } if kind == SessionKind::Control && perms.input => {
                            let i = display as usize;
                            let r = tokio::task::spawn_blocking(move || {
                                let before = crate::resolution::modes(i).map(|m| m.current);
                                crate::resolution::set(i, width, height).map(|_| (before, crate::resolution::modes(i)))
                            })
                            .await?;
                            match r {
                                Ok((before, now)) => {
                                    info!("{who} set display {} to {width}x{height}", i + 1);
                                    if let Some(b) = before {
                                        resized.entry(display).or_insert(b);
                                    }
                                    ctl.relist.store(true, Ordering::Release);
                                    ctl.force_full.store(true, Ordering::Release);
                                    if let Some(m) = now {
                                        tx.send(&Msg::Resolutions { display, current: m.current, list: m.list }).await?;
                                    }
                                }
                                Err(e) => {
                                    warn!("{who}: changing display {} to {width}x{height}: {e:#}", i + 1);
                                    if let Some(m) = tokio::task::spawn_blocking(move || crate::resolution::modes(i)).await? {
                                        tx.send(&Msg::Resolutions { display, current: m.current, list: m.list }).await?;
                                    }
                                }
                            }
                        }
                        // A recording here keeps JPEG tiles, which is what
                        // the recording file holds.
                        Msg::SetCodec(c) => ctl.set_codec(if rec.is_some() { tether_proto::msg::VideoCodec::Jpeg } else { c }),
                        m @ (Msg::MouseMove { .. } | Msg::MouseButton { .. } | Msg::Scroll { .. } | Msg::Key { .. } | Msg::Text(_)) => {
                            if perms.input {
                                if let Some(inj) = &injector { inj.send(m) }
                            } else if !told_input {
                                told_input = true;
                                info!("{who}: mouse and keyboard aren't allowed in this session; input ignored");
                            }
                        }
                        Msg::Action(a @ (RemoteAction::PrivacyOn | RemoteAction::PrivacyOff)) => {
                            let on = a == RemoteAction::PrivacyOn;
                            let error = if !on {
                                privacy_on = None;
                                None
                            } else if !perms.privacy {
                                Some("privacy mode isn't allowed on that computer".to_string())
                            } else if privacy_on.is_some() {
                                None
                            } else {
                                match tokio::task::spawn_blocking(privacy::enable).await? {
                                    Ok(g) => {
                                        privacy_on = Some(g);
                                        None
                                    }
                                    Err(err) => Some(format!("{err:#}")),
                                }
                            };
                            let now = privacy_on.is_some();
                            info!("{who}: privacy mode {}{}", if now { "on" } else { "off" }, error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default());
                            audit(AuditEvent::Action { session: session.to_string(), action: crate::actions::name(a).into(), error: error.clone() });
                            flag(&|i| i.privacy = now);
                            ctl.force_full.store(true, Ordering::Release);
                            tx.send(&Msg::PrivacyState { on: now, error }).await?;
                        }
                        Msg::Action(a @ (RemoteAction::BlockInputOn | RemoteAction::BlockInputOff)) => {
                            let on = a == RemoteAction::BlockInputOn;
                            let error = if !on {
                                blocked = None;
                                None
                            } else if !perms.block_input || !perms.input || kind != SessionKind::Control {
                                Some("blocking the mouse and keyboard isn't allowed on that computer".to_string())
                            } else if blocked.is_some() {
                                None
                            } else {
                                match tokio::task::spawn_blocking(crate::blockinput::enable).await? {
                                    Ok(g) => {
                                        blocked = Some(g);
                                        None
                                    }
                                    Err(err) => Some(format!("{err:#}")),
                                }
                            };
                            let now = blocked.is_some();
                            info!("{who}: user input {}{}", if now { "blocked" } else { "unblocked" }, error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default());
                            audit(AuditEvent::Action { session: session.to_string(), action: crate::actions::name(a).into(), error: error.clone() });
                            flag(&|i| i.blocked = now);
                            let state = if now { RemoteAction::BlockInputOn } else { RemoteAction::BlockInputOff };
                            tx.send(&Msg::ActionDone { action: state, error }).await?;
                        }
                        Msg::Action(a) => {
                            let allowed = match a {
                                RemoteAction::CtrlAltDel => perms.input,
                                RemoteAction::LockScreen => perms.input || perms.actions,
                                RemoteAction::Elevate => perms.input && kind == SessionKind::Control,
                                _ => perms.actions,
                            };
                            if !allowed {
                                tx.send(&Msg::ActionDone { action: a, error: Some("that isn't allowed in this session".into()) }).await?;
                            } else if a == RemoteAction::CtrlAltDel && !crate::actions::ctrl_alt_del_is_sas() {
                                // Typed as keys where there is no system service to do it for real.
                                if let Some(inj) = &injector { inj.send(Msg::Action(a)) }
                                let _ = act_tx.send((a, None));
                            } else {
                                info!("{who} asks: {}", crate::actions::name(a));
                                let t = act_tx.clone();
                                tokio::task::spawn_blocking(move || {
                                    let r = crate::actions::run(a);
                                    let _ = t.send((a, r.err().map(|e| format!("{e:#}"))));
                                });
                            }
                        }
                        Msg::SwitchSides(token) => {
                            // The controller wants to be controlled: open a
                            // session to it from here, with its token.
                            let error = if !perms.input {
                                Some("switching sides needs control of this computer")
                            } else if !core.ui.load(Ordering::Relaxed) {
                                Some("nobody is at the other computer to see the switched session")
                            } else if from_id.is_none() {
                                Some("this session came straight over the network, without an ID to connect back to")
                            } else if token.len() < 16 || token.len() > 128 {
                                Some("that switch request isn't valid")
                            } else {
                                None
                            };
                            match error {
                                Some(e) => tx.send(&Msg::ActionDone { action: RemoteAction::SwitchSides, error: Some(e.into()) }).await?,
                                None => {
                                    info!("{who} asks to switch sides");
                                    audit(AuditEvent::Action { session: session.to_string(), action: "switch_sides".into(), error: None });
                                    core.state.lock().unwrap().switch_out.push((from_id.clone().unwrap_or_default(), token));
                                    core.changed();
                                }
                            }
                        }
                        Msg::VoiceCall(true) => {
                            let error = if !perms.audio || kind != SessionKind::Control {
                                Some("voice calls aren't allowed in this session")
                            } else if !core.ui.load(Ordering::Relaxed) {
                                Some("nobody is at that computer to answer")
                            } else {
                                None
                            };
                            match error {
                                Some(e) => tx.send(&Msg::VoiceState { on: false, error: Some(e.into()) }).await?,
                                None if voice.is_none() => {
                                    info!("{who} asks for a voice call");
                                    flag(&|i| i.call = crate::core::Call::Ringing);
                                }
                                None => {}
                            }
                        }
                        Msg::VoiceCall(false) => {
                            if voice.take().is_some() {
                                info!("{who} ended the voice call");
                            }
                            flag(&|i| i.call = crate::core::Call::None);
                        }
                        Msg::Voice(d) => if let Some(v) = &voice { v.push(d) },
                        Msg::AudioOn(on) => {
                            want_audio = on;
                            if on {
                                // Ask again after a failure: the sound server may be back.
                                audio_failed = false;
                            }
                            update_audio!();
                        }
                        Msg::Recording { on, file, seconds } => {
                            if on && perms.recording && ctl_rec.is_none() {
                                info!("{who} started recording this session ({file})");
                                audit(AuditEvent::Recording { session: session.to_string(), file: format!("{file} (on the controller)"), seconds, start: true });
                                flag(&|i| i.recording = true);
                                ctl_rec = Some((file, Instant::now()));
                            } else if !on && ctl_rec.take().is_some() {
                                info!("{who} stopped recording this session ({file})");
                                audit(AuditEvent::Recording { session: session.to_string(), file: format!("{file} (on the controller)"), seconds, start: false });
                                flag(&|i| i.recording = false);
                            }
                        }
                        Msg::Clipboard(t) => if perms.clipboard { crate::clipboard::set(t) },
                        Msg::ClipboardImage { png, more } => {
                            if let Some(png) = clip_image.push(png, more) {
                                if perms.clipboard { crate::clipboard::set_content(crate::clipboard::Content::Image(png)) }
                            }
                        }
                        Msg::ClipboardFiles { xfer } if perms.clipboard && perms.file_transfer => {
                            match crate::clipboard::new_files_dir() {
                                Ok(dir) => {
                                    info!("{who} copied files; writing them to {}", dir.display());
                                    // Only the newest copy counts.
                                    for old in clip_in.drain().map(|(x, _)| x).collect::<Vec<_>>() { uploads.cancel(old) }
                                    uploads.expect(xfer, dir.clone(), None);
                                    clip_in.insert(xfer, dir);
                                }
                                Err(e) => warn!("no folder for copied files: {e}"),
                            }
                        }
                        Msg::ClipboardFiles { .. } => {}
                        Msg::Chat(t) => if perms.chat() {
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
                            let _ = to_server.send(ToServer::Audit(AuditEvent::File { session: session.to_string(), path: path.clone(), size, upload: false, clipboard: false }));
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
                        // File transfer is off for this session: say so rather than go quiet.
                        Msg::Roots { req } | Msg::ListDir { req, .. } | Msg::Mkdir { req, .. } | Msg::Remove { req, .. } | Msg::Rename { req, .. } => {
                            tx.send(&Msg::FsError { req, msg: NO_FILES.into() }).await?;
                        }
                        Msg::Download { xfer, .. } | Msg::Upload { xfer, .. } => {
                            tx.send(&Msg::TransferDone { xfer, error: Some(NO_FILES.into()) }).await?;
                        }
                        m @ (Msg::FileStart { .. } | Msg::FileChunk { .. } | Msg::FileEnd { .. } | Msg::TransferDone { .. }) => {
                            let start = match &m { Msg::FileStart { xfer, path, size, .. } => Some((path.clone(), *size, clip_in.contains_key(xfer))), _ => None };
                            if let Some((xfer, r)) = uploads.handle(m) {
                                if let Some((path, size, clipboard)) = start {
                                    let _ = to_server.send(ToServer::Audit(AuditEvent::File { session: session.to_string(), path, size, upload: true, clipboard }));
                                }
                                match r {
                                    crate::files::Received::Done { files, bytes, error } => {
                                        upload_failed.remove(&xfer);
                                        info!("received {files} files ({bytes} bytes) from {who}");
                                        if let Some(dir) = clip_in.remove(&xfer) {
                                            match error {
                                                Some(e) => info!("copied files from {who} failed: {e}"),
                                                None => crate::clipboard::set_content(crate::clipboard::Content::Files(crate::clipboard::files_in(&dir))),
                                            }
                                        } else {
                                            tx.send(&Msg::TransferDone { xfer, error }).await?;
                                        }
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
                        Msg::TunnelData { id, data } if perms.tunnel => {
                            if !tunnels.data(id, data).await {
                                tx.send(&Msg::TunnelClose { id }).await?;
                            }
                        }
                        Msg::TunnelClose { id } => {
                            tunnels.close(id);
                        }
                        Msg::TermSize { cols, rows } if kind == SessionKind::Terminal && perms.terminal => match &shell {
                            Some(sh) => sh.resize(cols, rows),
                            None => {
                                let t = term_tx.clone();
                                match tokio::task::spawn_blocking(move || crate::term::Shell::spawn(cols, rows, t)).await? {
                                    Ok(sh) => {
                                        info!("{who} opened a terminal");
                                        shell = Some(sh);
                                    }
                                    Err(err) => tx.send(&Msg::TermExit { code: None, error: Some(format!("{err:#}")) }).await?,
                                }
                            }
                        },
                        Msg::TermData(d) if perms.terminal => {
                            if let Some(sh) = shell.as_mut() {
                                if let Err(err) = sh.write(&d) {
                                    info!("terminal for {who}: {err:#}");
                                }
                            }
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
    drop(audio_cap);
    drop(privacy_on);
    drop(blocked);
    if let Some((file, at)) = ctl_rec.take() {
        // The session ended while the controller still recorded it.
        audit(AuditEvent::Recording { session: session.to_string(), file: format!("{file} (on the controller)"), seconds: at.elapsed().as_secs(), start: false });
    }
    if let Some(r) = rec {
        let name = r.file_name();
        let (path, took) = r.finish();
        info!("recording saved: {}", path.display());
        audit(AuditEvent::Recording { session: session.to_string(), file: name, seconds: took.as_secs(), start: false });
    }
    if !resized.is_empty() {
        // Put back the sizes the session changed.
        let _ = tokio::task::spawn_blocking(move || {
            for (d, (w, h)) in resized {
                match crate::resolution::set(d as usize, w, h) {
                    Ok(()) => info!("display {} back to {w}x{h}", d + 1),
                    Err(e) => warn!("putting display {} back to {w}x{h}: {e:#}", d + 1),
                }
            }
        })
        .await;
    }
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
        serve(&core, &to_server, &session, &controller, None, (Permissions::ALL, Permissions::NONE), e, true).await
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
        if !cfg.direct_on() {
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
                    if !c.direct_on() || c.direct_port != port { break; }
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

/// Ask for a code from the authenticator app after the right password.
/// True once a code matches; false after too many wrong ones or a hang-up.
async fn two_factor(
    core: &CoreRef,
    tx: &mut transport::SecureSink,
    rx: &mut transport::SecureStream,
    key: &[u8],
    name: &str,
    from_id: Option<&str>,
    who: &str,
    to_server: &mpsc::UnboundedSender<ToServer>,
    ip: &str,
) -> Result<bool> {
    let mut wrong = false;
    for _ in 0..MAX_TRIES {
        tx.send(&Msg::TwoFactor { wrong }).await?;
        let Some(Msg::TwoFactorCode { code, trust }) = recv_timeout(rx, 150).await? else {
            return Ok(false);
        };
        let cfg = core.cfg();
        let Some(secret) = cfg.two_factor.as_deref() else { return Ok(true) };
        let now = recording::now_unix();
        if let Some(step) = tether_proto::totp::totp_verify(secret, &code, now, cfg.two_factor_step) {
            core.update_cfg(|c| {
                c.two_factor_step = step;
                if trust {
                    c.trust(key, name, from_id, now);
                }
            });
            info!("{who} passed the two-step check{}", if trust { " and is trusted now" } else { "" });
            return Ok(true);
        }
        wrong = true;
        core.state.lock().unwrap().failures.push(Instant::now());
        let _ = to_server.send(ToServer::Audit(AuditEvent::Alarm {
            kind: "wrong_2fa_code".into(),
            detail: format!("from {} ({ip})", from_id.unwrap_or("?")),
        }));
        if locked_out(core) {
            break;
        }
    }
    let refuse = Msg::AuthResult { ok: false, reason: Some("too many wrong codes".into()), perms: Permissions::NONE, displays: vec![], info: None };
    tx.send(&refuse).await?;
    Ok(false)
}

async fn recv_timeout(rx: &mut transport::SecureStream, secs: u64) -> Result<Option<Msg>> {
    tokio::time::timeout(Duration::from_secs(secs), rx.recv()).await.map_err(|_| anyhow!("peer timed out"))?
}

/// Whether this computer's screen is shared through the Wayland portal.
fn wayland_screen() -> bool {
    #[cfg(target_os = "linux")]
    return crate::wayland::active();
    #[cfg(not(target_os = "linux"))]
    false
}
