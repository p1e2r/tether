//! One web session as a state machine without I/O: the browser glue feeds it
//! what the two WebSockets deliver and does what it asks (send, open, draw).
//! The same steps as the app's controller: the server's rendezvous, the
//! relay, the Noise_XX handshake with the host's key, the password proof.

use tether_proto::{
    crypto::{self, KeyPair},
    msg::{DisplayInfo, HostInfo, Msg, Permissions, SessionKind, Tile},
    rendezvous::{ConnectResult, FromServer, ToServer},
    secure::{Decryptor, Encryptor, Handshake},
};

/// What the user asked for.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The ticket that came with the `/web/` page.
    pub ticket: String,
    /// The computer's ID (spaces allowed).
    pub target: String,
    pub password: String,
    /// Watch only: no mouse or keyboard.
    pub view_only: bool,
    /// The host key remembered for this ID (first use pins it).
    pub pinned: Option<Vec<u8>>,
}

/// What the browser should do.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    SendRendezvous(Vec<u8>),
    CloseRendezvous,
    /// Open the relay WebSocket at this URL (token included).
    OpenRelay(String),
    SendRelay(Vec<u8>),
    /// A line for the status bar.
    Status(String),
    /// The host takes a password and none (or a wrong one) was given.
    NeedPassword {
        error: Option<String>,
    },
    /// The password was right and the host also wants a code from its
    /// authenticator app (two-step check).
    NeedCode {
        error: Option<String>,
    },
    /// Remember this host key for this ID.
    Pin {
        id: String,
        key: Vec<u8>,
    },
    Connected {
        name: String,
        os: String,
        perms: Permissions,
        fingerprint: String,
        displays: Vec<DisplayInfo>,
    },
    /// Draw these tiles, then call `frame_drawn(seq)`.
    Frame {
        seq: u32,
        width: u32,
        height: u32,
        full: bool,
        tiles: Vec<Tile>,
    },
    /// The host's clipboard text.
    Clipboard(String),
    /// A chat line from the person at the other computer.
    Chat(String),
    /// A file browser answer or a piece of a download: `RootsList`,
    /// `DirEntries`, `FsOk`, `FsError`, `FileStart`, `FileChunk`, `FileEnd`,
    /// `FileError` or `TransferDone`.
    Files(Msg),
    Perms(Permissions),
    /// The session is over (closes both sockets).
    Closed(String),
}

enum Stage {
    /// Waiting for the rendezvous socket to open.
    Start,
    /// WebHello sent.
    Hello,
    /// Connect sent.
    Asking,
    /// Waiting for the relay socket.
    RelayOpening {
        pubkey: Vec<u8>,
    },
    Handshaking {
        hs: Box<Handshake>,
        pubkey: Vec<u8>,
    },
    /// Msg::Hello sent; waiting for the challenge.
    Challenged,
    /// Proof sent or approval asked.
    Authenticating,
    Live,
    Done,
}

/// Largest screen side accepted from the host (pixels).
pub const MAX_SIDE: u32 = 16_384;

pub struct Session {
    opts: Options,
    keys: KeyPair,
    target: String,
    stage: Stage,
    enc: Option<Encryptor>,
    dec: Option<Decryptor>,
    hash: Vec<u8>,
    salt: Vec<u8>,
    pw_ok: bool,
    /// The host asked for a two-step code: what's typed next is the code.
    want_code: bool,
    perms: Permissions,
    host_os: String,
    displays: Vec<DisplayInfo>,
    display: u8,
}

fn out_rv(m: &ToServer) -> Action {
    Action::SendRendezvous(tether_proto::encode(m).unwrap_or_default())
}

impl Session {
    pub fn new(opts: Options) -> Self {
        Self::with_keys(opts, KeyPair::generate())
    }

    pub fn with_keys(opts: Options, keys: KeyPair) -> Self {
        let target = tether_proto::id::normalize(&opts.target).unwrap_or_default();
        Session {
            opts,
            keys,
            target,
            stage: Stage::Start,
            enc: None,
            dec: None,
            hash: Vec::new(),
            salt: Vec::new(),
            pw_ok: false,
            want_code: false,
            perms: Permissions::NONE,
            host_os: String::new(),
            displays: Vec::new(),
            display: 0,
        }
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn live(&self) -> bool {
        matches!(self.stage, Stage::Live)
    }

    pub fn done(&self) -> bool {
        matches!(self.stage, Stage::Done)
    }

    pub fn perms(&self) -> Permissions {
        self.perms
    }

    pub fn host_os(&self) -> &str {
        &self.host_os
    }

    /// The other computer's screens, as it reported them.
    pub fn displays(&self) -> &[DisplayInfo] {
        &self.displays
    }

    /// The screen being shown (an index into `displays`).
    pub fn display(&self) -> u8 {
        self.display
    }

    /// Show another of the other computer's screens.
    pub fn select_display(&mut self, i: u8) -> Vec<Action> {
        if !self.live()
            || (!self.displays.is_empty() && !self.displays.iter().any(|d| d.index == i))
        {
            return vec![];
        }
        self.display = i;
        self.seal(&Msg::SelectDisplay(i)).unwrap_or_default()
    }

    pub fn view_only(&self) -> bool {
        self.opts.view_only
    }

    /// Mouse and keyboard on or off (the toolbar's switch).
    pub fn set_view_only(&mut self, v: bool) {
        self.opts.view_only = v;
    }

    fn fail(&mut self, why: impl Into<String>) -> Vec<Action> {
        let was_live = self.live();
        let mut out = Vec::new();
        if was_live {
            if let Some(b) = self.seal(&Msg::Bye("closed in the browser".into())) {
                out.extend(b);
            }
        }
        self.stage = Stage::Done;
        out.push(Action::Closed(why.into()));
        out
    }

    /// The rendezvous socket is open.
    pub fn rendezvous_open(&mut self) -> Vec<Action> {
        if self.target.is_empty() {
            return self.fail("That isn't a computer's ID: it has 9 digits or more");
        }
        self.stage = Stage::Hello;
        vec![
            Action::Status("Asking the server…".into()),
            out_rv(&ToServer::WebHello {
                ticket: self.opts.ticket.clone(),
                pubkey: self.keys.public.clone(),
            }),
        ]
    }

    pub fn rendezvous_message(&mut self, b: &[u8]) -> Vec<Action> {
        let Ok(m) = tether_proto::decode::<FromServer>(b) else {
            return vec![];
        };
        match (m, &self.stage) {
            (FromServer::HelloOk { .. }, Stage::Hello) => {
                self.stage = Stage::Asking;
                let kind = if self.opts.view_only {
                    SessionKind::View
                } else {
                    SessionKind::Control
                };
                vec![out_rv(&ToServer::Connect {
                    req: 1,
                    target: self.target.clone(),
                    kind,
                })]
            }
            (FromServer::ConnectResult { req: 1, result }, Stage::Asking) => match result {
                ConnectResult::Ok { relay, pubkey, .. } => {
                    if let Some(old) = &self.opts.pinned {
                        if !crypto::ct_eq(old, &pubkey) {
                            return self.fail(format!(
                                "This computer's key changed since you last connected (it was {}, now {}). If it was reinstalled, forget the old key and connect again.",
                                crypto::fingerprint(old),
                                crypto::fingerprint(&pubkey)
                            ));
                        }
                    }
                    let sep = if relay.url.contains('?') { '&' } else { '?' };
                    let url = format!("{}{sep}t={}", relay.url, relay.token);
                    self.stage = Stage::RelayOpening { pubkey };
                    vec![
                        Action::CloseRendezvous,
                        Action::Status("Connecting…".into()),
                        Action::OpenRelay(url),
                    ]
                }
                ConnectResult::Offline => self.fail("That computer is offline"),
                ConnectResult::NotFound => self.fail("No computer has that ID"),
                ConnectResult::Denied(r) => self.fail(r),
            },
            (FromServer::Error(e), _) => self.fail(e),
            _ => vec![],
        }
    }

    pub fn relay_open(&mut self) -> Vec<Action> {
        let Stage::RelayOpening { pubkey } = std::mem::replace(&mut self.stage, Stage::Done) else {
            return vec![];
        };
        let mut hs = match Handshake::initiator(&self.keys) {
            Ok(h) => h,
            Err(e) => return self.fail(format!("encryption: {e}")),
        };
        match hs.write() {
            Ok(first) => {
                self.stage = Stage::Handshaking {
                    hs: Box::new(hs),
                    pubkey,
                };
                vec![Action::SendRelay(first)]
            }
            Err(e) => self.fail(format!("encryption: {e}")),
        }
    }

    fn seal(&mut self, m: &Msg) -> Option<Vec<Action>> {
        let enc = self.enc.as_mut()?;
        let pt = tether_proto::encode(m).ok()?;
        let frames = enc.seal(&pt).ok()?;
        Some(frames.into_iter().map(Action::SendRelay).collect())
    }

    pub fn relay_message(&mut self, b: &[u8]) -> Vec<Action> {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Handshaking { mut hs, pubkey } => {
                if let Err(e) = hs.read(b) {
                    return self.fail(format!("encryption: {e}"));
                }
                let mut out = Vec::new();
                while !hs.is_finished() && hs.is_my_turn() {
                    match hs.write() {
                        Ok(f) => out.push(Action::SendRelay(f)),
                        Err(e) => return self.fail(format!("encryption: {e}")),
                    }
                }
                if !hs.is_finished() {
                    self.stage = Stage::Handshaking { hs, pubkey };
                    return out;
                }
                let (enc, dec, remote, hash) = match hs.finish() {
                    Ok(x) => x,
                    Err(e) => return self.fail(format!("encryption: {e}")),
                };
                if !crypto::ct_eq(&remote, &pubkey) {
                    return self.fail("The computer's key isn't the one the server gave: stopped");
                }
                self.enc = Some(enc);
                self.dec = Some(dec);
                self.hash = hash;
                self.stage = Stage::Challenged;
                let kind = if self.opts.view_only {
                    SessionKind::View
                } else {
                    SessionKind::Control
                };
                let hello = Msg::Hello {
                    kind,
                    name: "Web browser".into(),
                    from_id: None,
                    user: None,
                    version: env!("CARGO_PKG_VERSION").into(),
                };
                out.extend(self.seal(&hello).unwrap_or_default());
                out.push(Action::Pin {
                    id: self.target.clone(),
                    key: pubkey,
                });
                out
            }
            Stage::Done => vec![],
            stage => {
                self.stage = stage;
                let Some(dec) = self.dec.as_mut() else {
                    return vec![];
                };
                match dec.open(b) {
                    Ok(Some(pt)) => match tether_proto::decode::<Msg>(&pt) {
                        Ok(m) => self.on_msg(m),
                        Err(_) => self.fail("The other computer sent something this browser doesn't understand (update Tether there?)"),
                    },
                    Ok(None) => vec![],
                    Err(_) => self.fail("The connection was tampered with: stopped"),
                }
            }
        }
    }

    fn proof(&self, pw: &str) -> Msg {
        Msg::Auth {
            proof: Some(
                crypto::password_proof(
                    &crypto::password_verifier(&self.salt, pw.trim()),
                    &self.hash,
                )
                .to_vec(),
            ),
            ask_approval: false,
        }
    }

    fn on_msg(&mut self, m: Msg) -> Vec<Action> {
        let mut out = Vec::new();
        match (m, &self.stage) {
            (
                Msg::Challenge {
                    salt,
                    password,
                    approval,
                },
                Stage::Challenged,
            ) => {
                self.salt = salt;
                self.pw_ok = password;
                self.stage = Stage::Authenticating;
                let pw = self.opts.password.trim().to_string();
                if !pw.is_empty() && password {
                    out.extend(self.seal(&self.proof(&pw)).unwrap_or_default());
                } else {
                    if approval {
                        out.extend(
                            self.seal(&Msg::Auth {
                                proof: None,
                                ask_approval: true,
                            })
                            .unwrap_or_default(),
                        );
                        out.push(Action::Status(
                            "Waiting for the person there to accept…".into(),
                        ));
                    } else if !password {
                        return self.fail("That computer only lets people in when someone there clicks Accept, and nobody is there");
                    }
                    if password {
                        out.push(Action::NeedPassword { error: None });
                    }
                }
            }
            (
                Msg::AuthResult {
                    ok: true,
                    perms,
                    info,
                    displays,
                    ..
                },
                Stage::Authenticating | Stage::Challenged,
            ) => {
                self.stage = Stage::Live;
                self.perms = perms;
                self.displays = displays.into_iter().take(16).collect();
                self.display = self
                    .displays
                    .iter()
                    .find(|d| d.primary)
                    .or(self.displays.first())
                    .map(|d| d.index)
                    .unwrap_or(0);
                let info: HostInfo = info.unwrap_or(HostInfo {
                    id: self.target.clone(),
                    hostname: String::new(),
                    os: String::new(),
                    username: String::new(),
                    version: String::new(),
                });
                self.host_os = info.os.clone();
                let name = if info.hostname.is_empty() {
                    tether_proto::id::pretty(&self.target)
                } else {
                    info.hostname
                };
                let fp = self
                    .opts
                    .pinned
                    .as_deref()
                    .map(crypto::fingerprint)
                    .unwrap_or_default();
                out.push(Action::Connected {
                    name,
                    os: info.os,
                    perms,
                    fingerprint: fp,
                    displays: self.displays.clone(),
                });
            }
            (Msg::TwoFactor { wrong }, Stage::Authenticating) => {
                self.want_code = true;
                out.push(Action::NeedCode {
                    error: wrong.then(|| "Wrong code".into()),
                });
            }
            (
                Msg::AuthResult {
                    ok: false, reason, ..
                },
                _,
            ) => {
                let reason = reason.unwrap_or_else(|| "access denied".into());
                if reason == "wrong password" && self.pw_ok {
                    out.push(Action::NeedPassword {
                        error: Some("Wrong password".into()),
                    });
                } else {
                    return self.fail(reason);
                }
            }
            (
                Msg::Frame {
                    seq,
                    width,
                    height,
                    full,
                    tiles,
                    ..
                },
                Stage::Live,
            ) => {
                if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
                    out.extend(self.seal(&Msg::FrameAck { seq }).unwrap_or_default());
                } else {
                    out.push(Action::Frame {
                        seq,
                        width,
                        height,
                        full,
                        tiles,
                    });
                }
            }
            (Msg::Clipboard(t), Stage::Live) if self.perms.clipboard && !self.opts.view_only => {
                out.push(Action::Clipboard(t))
            }
            (Msg::Clipboard(_), Stage::Live) => {}
            (Msg::Chat(t), Stage::Live) => out.push(Action::Chat(t)),
            (
                m @ (Msg::RootsList { .. }
                | Msg::DirEntries { .. }
                | Msg::FsOk { .. }
                | Msg::FsError { .. }
                | Msg::FileStart { .. }
                | Msg::FileChunk { .. }
                | Msg::FileEnd { .. }
                | Msg::FileError { .. }
                | Msg::TransferDone { .. }),
                Stage::Live,
            ) => out.push(Action::Files(m)),
            (Msg::Perms(p), Stage::Live) => {
                self.perms = p;
                out.push(Action::Perms(p));
            }
            (Msg::Ping(n), _) => out.extend(self.seal(&Msg::Pong(n)).unwrap_or_default()),
            (Msg::Bye(why), _) => {
                self.stage = Stage::Done;
                out.push(Action::Closed(if why.is_empty() {
                    "The other computer ended the session".into()
                } else {
                    format!("The other computer ended the session: {why}")
                }));
            }
            (Msg::ActionDone { error: Some(e), .. }, _) => out.push(Action::Status(e)),
            _ => {}
        }
        out
    }

    /// A password typed after the host asked for one.
    pub fn password(&mut self, pw: &str) -> Vec<Action> {
        if !matches!(self.stage, Stage::Authenticating) || !self.pw_ok || pw.trim().is_empty() {
            return vec![];
        }
        if self.want_code {
            // This browser isn't asked to be trusted: it keeps no device key.
            return self
                .seal(&Msg::TwoFactorCode {
                    code: pw.trim().to_string(),
                    trust: false,
                })
                .unwrap_or_default();
        }
        self.seal(&self.proof(pw)).unwrap_or_default()
    }

    /// The browser drew frame `seq`: ask for the next one.
    pub fn frame_drawn(&mut self, seq: u32) -> Vec<Action> {
        if !self.live() {
            return vec![];
        }
        self.seal(&Msg::FrameAck { seq }).unwrap_or_default()
    }

    /// Mouse, keyboard, clipboard and actions. Dropped while watching only or
    /// when the host doesn't allow them.
    pub fn input(&mut self, m: Msg) -> Vec<Action> {
        if !self.live() {
            return vec![];
        }
        let allowed = match &m {
            Msg::MouseMove { .. }
            | Msg::MouseButton { .. }
            | Msg::Scroll { .. }
            | Msg::Key { .. }
            | Msg::Text(_) => !self.opts.view_only && self.perms.input,
            Msg::Clipboard(_) => !self.opts.view_only && self.perms.clipboard,
            Msg::Action(_) => !self.opts.view_only && self.perms.actions,
            Msg::Chat(_) => self.perms.chat(),
            Msg::Roots { .. }
            | Msg::ListDir { .. }
            | Msg::Mkdir { .. }
            | Msg::Download { .. }
            | Msg::Upload { .. }
            | Msg::FileStart { .. }
            | Msg::FileChunk { .. }
            | Msg::FileEnd { .. }
            | Msg::FileCancel { .. }
            | Msg::TransferDone { .. } => self.perms.file_transfer,
            Msg::Refresh | Msg::SetQuality { .. } => true,
            _ => false,
        };
        if !allowed {
            return vec![];
        }
        self.seal(&m).unwrap_or_default()
    }

    /// The user closed the session.
    pub fn disconnect(&mut self) -> Vec<Action> {
        if self.done() {
            return vec![];
        }
        self.fail("Disconnected")
    }

    /// A socket closed on its own.
    pub fn socket_closed(&mut self, relay: bool) -> Vec<Action> {
        match (&self.stage, relay) {
            (Stage::Done, _) => vec![],
            // The rendezvous socket is closed on purpose once the relay is known.
            (
                Stage::RelayOpening { .. }
                | Stage::Handshaking { .. }
                | Stage::Challenged
                | Stage::Authenticating
                | Stage::Live,
                false,
            ) => vec![],
            (Stage::Live, true) => self.fail("The connection closed"),
            (_, true) => self.fail("The relay closed the connection"),
            (_, false) => self
                .fail("The server closed the connection (is web access allowed? sign in again?)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tether_proto::rendezvous::RelayInfo;

    fn session(pw: &str, pinned: Option<Vec<u8>>) -> Session {
        Session::new(Options {
            ticket: "tk".into(),
            target: "123 456 789".into(),
            password: pw.into(),
            view_only: false,
            pinned,
        })
    }

    fn rv(a: &[Action]) -> ToServer {
        let b = a
            .iter()
            .find_map(|a| {
                if let Action::SendRendezvous(b) = a {
                    Some(b.clone())
                } else {
                    None
                }
            })
            .unwrap();
        tether_proto::decode(&b).unwrap()
    }

    fn relay_frames(a: &[Action]) -> Vec<Vec<u8>> {
        a.iter()
            .filter_map(|a| {
                if let Action::SendRelay(b) = a {
                    Some(b.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// A fake host: the responder side of the session.
    struct Host {
        keys: KeyPair,
        hs: Option<Handshake>,
        enc: Option<Encryptor>,
        dec: Option<Decryptor>,
        hash: Vec<u8>,
    }
    impl Host {
        fn new() -> Self {
            let keys = KeyPair::generate();
            Host {
                hs: Some(Handshake::responder(&keys).unwrap()),
                keys,
                enc: None,
                dec: None,
                hash: vec![],
            }
        }
        /// Feed a frame; returns frames to send back.
        fn feed(&mut self, f: &[u8]) -> (Vec<Vec<u8>>, Option<Msg>) {
            if let Some(hs) = self.hs.as_mut() {
                hs.read(f).unwrap();
                let mut out = vec![];
                while !hs.is_finished() && hs.is_my_turn() {
                    out.push(hs.write().unwrap());
                }
                if hs.is_finished() {
                    let (e, d, _r, h) = self.hs.take().unwrap().finish().unwrap();
                    self.enc = Some(e);
                    self.dec = Some(d);
                    self.hash = h;
                }
                return (out, None);
            }
            let pt = self.dec.as_mut().unwrap().open(f).unwrap();
            (vec![], pt.map(|p| tether_proto::decode(&p).unwrap()))
        }
        fn send(&mut self, m: &Msg) -> Vec<Vec<u8>> {
            self.enc
                .as_mut()
                .unwrap()
                .seal(&tether_proto::encode(m).unwrap())
                .unwrap()
        }
    }

    /// Run the session up to the host's challenge; returns the session, the host and what the session sent last.
    fn to_challenge(s: &mut Session, host: &mut Host, host_key: Vec<u8>) -> Vec<Action> {
        let a = s.rendezvous_open();
        assert!(matches!(rv(&a), ToServer::WebHello { ref ticket, .. } if ticket == "tk"));
        let a = s.rendezvous_message(
            &tether_proto::encode(&FromServer::HelloOk { account: None }).unwrap(),
        );
        assert!(
            matches!(rv(&a), ToServer::Connect { req: 1, ref target, kind: SessionKind::Control } if target == "123456789")
        );
        let ok = FromServer::ConnectResult {
            req: 1,
            result: ConnectResult::Ok {
                session: "s".into(),
                relay: RelayInfo {
                    url: "wss://r.example.com/ws/relay".into(),
                    token: "T".into(),
                },
                pubkey: host_key,
                direct_addrs: vec![],
                host_public_ip: None,
            },
        };
        let a = s.rendezvous_message(&tether_proto::encode(&ok).unwrap());
        assert!(
            a.contains(&Action::OpenRelay(
                "wss://r.example.com/ws/relay?t=T".into()
            )) && a.contains(&Action::CloseRendezvous)
        );
        // Rendezvous closing now is expected.
        assert!(s.socket_closed(false).is_empty());
        let mut pending = relay_frames(&s.relay_open());
        let mut last = vec![];
        for _ in 0..4 {
            let mut next = vec![];
            for f in pending.drain(..) {
                let (back, _) = host.feed(&f);
                for b in back {
                    last = s.relay_message(&b);
                    next.extend(relay_frames(&last));
                }
            }
            if host.hs.is_none() {
                // The session's last handshake frame and its Hello.
                for f in next {
                    let (_, m) = host.feed(&f);
                    if let Some(m) = m {
                        assert!(
                            matches!(m, Msg::Hello { name, kind: SessionKind::Control, .. } if name == "Web browser")
                        );
                    }
                }
                break;
            }
            pending = next;
        }
        last
    }

    #[test]
    fn full_session() {
        let mut host = Host::new();
        let key = host.keys.public.clone();
        // Random test values, so no fixed password or salt sits in the code.
        let pw = crypto::random_password(8);
        let salt = crypto::random_bytes::<16>().to_vec();
        let mut s = session(&pw, None);
        let a = to_challenge(&mut s, &mut host, key.clone());
        assert!(a.contains(&Action::Pin {
            id: "123456789".into(),
            key: key.clone()
        }));
        // Challenge: the password proof goes out at once.
        let mut proof = None;
        for f in host.send(&Msg::Challenge {
            salt: salt.clone(),
            password: true,
            approval: false,
        }) {
            for f in relay_frames(&s.relay_message(&f)) {
                if let (_, Some(Msg::Auth { proof: p, .. })) = host.feed(&f) {
                    proof = p;
                }
            }
        }
        let want = crypto::password_proof(&crypto::password_verifier(&salt, &pw), &host.hash);
        assert_eq!(proof.unwrap(), want.to_vec());
        // Accepted.
        let mut got = vec![];
        for f in host.send(&Msg::AuthResult {
            ok: true,
            reason: None,
            perms: Permissions::ALL,
            displays: vec![],
            info: None,
        }) {
            got.extend(s.relay_message(&f));
        }
        assert!(matches!(&got[0], Action::Connected { .. }) && s.live());
        // A frame, drawn, acknowledged.
        let mut got = vec![];
        for f in host.send(&Msg::Frame {
            seq: 7,
            display: 0,
            width: 640,
            height: 480,
            full: true,
            tiles: vec![],
        }) {
            got.extend(s.relay_message(&f));
        }
        assert!(matches!(
            got[0],
            Action::Frame {
                seq: 7,
                width: 640,
                ..
            }
        ));
        let ack = relay_frames(&s.frame_drawn(7));
        assert!(matches!(
            host.feed(&ack[0]).1,
            Some(Msg::FrameAck { seq: 7 })
        ));
        // Input goes out; not while watching only.
        let k = relay_frames(&s.input(Msg::Key {
            key: tether_proto::msg::Key::Enter,
            down: true,
        }));
        assert!(matches!(
            host.feed(&k[0]).1,
            Some(Msg::Key { down: true, .. })
        ));
        s.set_view_only(true);
        assert!(s.input(Msg::MouseMove { x: 1, y: 1 }).is_empty());
        assert!(s
            .input(Msg::Action(tether_proto::msg::RemoteAction::CtrlAltDel))
            .is_empty());
        let r = relay_frames(&s.input(Msg::Refresh));
        assert!(matches!(host.feed(&r[0]).1, Some(Msg::Refresh)));
        // Disconnect says goodbye.
        let a = s.disconnect();
        assert!(matches!(
            host.feed(&relay_frames(&a)[0]).1,
            Some(Msg::Bye(_))
        ));
        assert!(s.done() && matches!(a.last(), Some(Action::Closed(_))));
    }

    /// A live session with `perms` and two screens (the second is primary).
    fn live(perms: Permissions) -> (Session, Host) {
        let mut host = Host::new();
        let key = host.keys.public.clone();
        let mut s = session(&crypto::random_password(8), None);
        to_challenge(&mut s, &mut host, key);
        let salt = crypto::random_bytes::<16>().to_vec();
        for f in host.send(&Msg::Challenge {
            salt,
            password: true,
            approval: false,
        }) {
            for f in relay_frames(&s.relay_message(&f)) {
                host.feed(&f);
            }
        }
        let displays = vec![
            DisplayInfo {
                index: 0,
                name: "Left".into(),
                width: 1280,
                height: 720,
                primary: false,
            },
            DisplayInfo {
                index: 1,
                name: "Main".into(),
                width: 1920,
                height: 1080,
                primary: true,
            },
        ];
        let mut got = vec![];
        for f in host.send(&Msg::AuthResult {
            ok: true,
            reason: None,
            perms,
            displays,
            info: None,
        }) {
            got.extend(s.relay_message(&f));
        }
        assert!(matches!(&got[0], Action::Connected { displays, .. } if displays.len() == 2));
        (s, host)
    }

    fn sent(host: &mut Host, a: &[Action]) -> Vec<Msg> {
        relay_frames(a)
            .iter()
            .filter_map(|f| host.feed(f).1)
            .collect()
    }

    #[test]
    fn screens_chat_and_files() {
        let (mut s, mut host) = live(Permissions::ALL);
        // The primary screen is the one shown first; switching asks the host.
        assert_eq!(s.display(), 1);
        let a = s.select_display(0);
        assert!(matches!(sent(&mut host, &a)[..], [Msg::SelectDisplay(0)]));
        assert_eq!(s.display(), 0);
        assert!(s.select_display(5).is_empty());
        // Chat both ways.
        let a = s.input(Msg::Chat("hi".into()));
        assert!(matches!(&sent(&mut host, &a)[..], [Msg::Chat(t)] if t == "hi"));
        let mut got = vec![];
        for f in host.send(&Msg::Chat("hello".into())) {
            got.extend(s.relay_message(&f));
        }
        assert_eq!(got, vec![Action::Chat("hello".into())]);
        // The host's clipboard comes back.
        let mut got = vec![];
        for f in host.send(&Msg::Clipboard("copied".into())) {
            got.extend(s.relay_message(&f));
        }
        assert_eq!(got, vec![Action::Clipboard("copied".into())]);
        // File browsing and transfers pass through.
        let a = s.input(Msg::ListDir {
            req: 3,
            path: "/tmp".into(),
        });
        assert!(matches!(
            sent(&mut host, &a)[..],
            [Msg::ListDir { req: 3, .. }]
        ));
        let a = s.input(Msg::Upload {
            xfer: 1,
            dir: "/tmp".into(),
        });
        assert!(matches!(
            sent(&mut host, &a)[..],
            [Msg::Upload { xfer: 1, .. }]
        ));
        for m in [
            Msg::DirEntries {
                req: 3,
                path: "/tmp".into(),
                entries: vec![],
            },
            Msg::FileStart {
                xfer: 2,
                path: "a.txt".into(),
                size: 1,
            },
            Msg::TransferDone {
                xfer: 2,
                error: None,
            },
        ] {
            let mut got = vec![];
            for f in host.send(&m) {
                got.extend(s.relay_message(&f));
            }
            assert!(matches!(got[..], [Action::Files(_)]), "{m:?}");
        }
        // Deleting and renaming on the other computer aren't offered here.
        assert!(s
            .input(Msg::Remove {
                req: 4,
                path: "/tmp/a".into()
            })
            .is_empty());
        assert!(s
            .input(Msg::Rename {
                req: 5,
                from: "a".into(),
                to: "b".into()
            })
            .is_empty());
    }

    #[test]
    fn chat_and_files_follow_the_hosts_permissions() {
        let (mut s, _host) = live(Permissions {
            view: false,
            file_transfer: false,
            ..Permissions::ALL
        });
        assert!(s.input(Msg::Chat("hi".into())).is_empty());
        assert!(s.input(Msg::Roots { req: 1 }).is_empty());
        assert!(s
            .input(Msg::Download {
                xfer: 1,
                path: "/etc/hosts".into()
            })
            .is_empty());
        // Watching only still allows chat and files when the host does.
        let (mut s, mut host) = live(Permissions::ALL);
        s.set_view_only(true);
        assert!(matches!(
            sent(&mut host, &s.input(Msg::Chat("x".into())))[..],
            [Msg::Chat(_)]
        ));
        assert!(matches!(
            sent(&mut host, &s.input(Msg::Roots { req: 1 }))[..],
            [Msg::Roots { req: 1 }]
        ));
    }

    #[test]
    fn asks_for_password_and_retries() {
        let mut host = Host::new();
        let key = host.keys.public.clone();
        let mut s = session("", None);
        to_challenge(&mut s, &mut host, key);
        let mut got = vec![];
        for f in host.send(&Msg::Challenge {
            salt: b"s".to_vec(),
            password: true,
            approval: true,
        }) {
            got.extend(s.relay_message(&f));
        }
        assert!(got.contains(&Action::NeedPassword { error: None }));
        // The approval request went out too.
        let asked = relay_frames(&got).iter().any(|f| {
            matches!(
                host.feed(f).1,
                Some(Msg::Auth {
                    ask_approval: true,
                    ..
                })
            )
        });
        assert!(asked);
        let mut got = vec![];
        for f in host.send(&Msg::AuthResult {
            ok: false,
            reason: Some("wrong password".into()),
            perms: Permissions::NONE,
            displays: vec![],
            info: None,
        }) {
            got.extend(s.relay_message(&f));
        }
        assert_eq!(
            got,
            vec![Action::NeedPassword {
                error: Some("Wrong password".into())
            }]
        );
        assert_eq!(
            relay_frames(&s.password(&crypto::random_password(8))).len(),
            1
        );
    }

    #[test]
    fn two_step_code_after_the_password() {
        let mut host = Host::new();
        let key = host.keys.public.clone();
        let mut s = session("right", None);
        to_challenge(&mut s, &mut host, key);
        for f in host.send(&Msg::Challenge {
            salt: b"s".to_vec(),
            password: true,
            approval: false,
        }) {
            // The proof of the given password.
            for f in relay_frames(&s.relay_message(&f)) {
                assert!(matches!(host.feed(&f).1, Some(Msg::Auth { proof: Some(_), .. })));
            }
        }
        let mut got = vec![];
        for f in host.send(&Msg::TwoFactor { wrong: false }) {
            got.extend(s.relay_message(&f));
        }
        assert_eq!(got, vec![Action::NeedCode { error: None }]);
        // What's typed now goes as the code, not as a password.
        let code = crypto::random_digits(6);
        let frames = relay_frames(&s.password(&format!(" {code} ")));
        assert_eq!(frames.len(), 1);
        assert_eq!(
            host.feed(&frames[0]).1,
            Some(Msg::TwoFactorCode {
                code,
                trust: false
            })
        );
    }

    #[test]
    fn pinned_key_must_match() {
        let host = Host::new();
        let mut s = session("x", Some(vec![1; 32]));
        s.rendezvous_open();
        s.rendezvous_message(
            &tether_proto::encode(&FromServer::HelloOk { account: None }).unwrap(),
        );
        let ok = FromServer::ConnectResult {
            req: 1,
            result: ConnectResult::Ok {
                session: "s".into(),
                relay: RelayInfo {
                    url: "ws://r/ws/relay".into(),
                    token: "T".into(),
                },
                pubkey: host.keys.public.clone(),
                direct_addrs: vec![],
                host_public_ip: None,
            },
        };
        let a = s.rendezvous_message(&tether_proto::encode(&ok).unwrap());
        assert!(matches!(a.last(), Some(Action::Closed(m)) if m.contains("key changed")));
        assert!(s.done());
    }

    #[test]
    fn host_with_another_key_is_refused() {
        // The server says key A, but the relay leads to a host with key B.
        let mut host = Host::new();
        let other = KeyPair::generate().public;
        let mut s = session("x", None);
        s.rendezvous_open();
        s.rendezvous_message(
            &tether_proto::encode(&FromServer::HelloOk { account: None }).unwrap(),
        );
        let ok = FromServer::ConnectResult {
            req: 1,
            result: ConnectResult::Ok {
                session: "s".into(),
                relay: RelayInfo {
                    url: "ws://r/ws/relay".into(),
                    token: "T".into(),
                },
                pubkey: other,
                direct_addrs: vec![],
                host_public_ip: None,
            },
        };
        s.rendezvous_message(&tether_proto::encode(&ok).unwrap());
        let first = relay_frames(&s.relay_open());
        let (back, _) = host.feed(&first[0]);
        let a = s.relay_message(&back[0]);
        assert!(matches!(a.last(), Some(Action::Closed(m)) if m.contains("isn't the one")));
    }

    #[test]
    fn refusals_and_bad_ids() {
        let mut s = session("", None);
        s.opts.target = "12".into();
        let mut s2 = Session::new(Options {
            target: "12".into(),
            ..Default::default()
        });
        assert!(matches!(
            s2.rendezvous_open().last(),
            Some(Action::Closed(_))
        ));
        s.rendezvous_open();
        let a = s.rendezvous_message(
            &tether_proto::encode(&FromServer::Error("web access is off".into())).unwrap(),
        );
        assert_eq!(a.last(), Some(&Action::Closed("web access is off".into())));
        let mut s = session("", None);
        s.rendezvous_open();
        s.rendezvous_message(
            &tether_proto::encode(&FromServer::HelloOk {
                account: Some("ann".into()),
            })
            .unwrap(),
        );
        let a = s.rendezvous_message(
            &tether_proto::encode(&FromServer::ConnectResult {
                req: 1,
                result: ConnectResult::Denied("not allowed".into()),
            })
            .unwrap(),
        );
        assert_eq!(a.last(), Some(&Action::Closed("not allowed".into())));
    }
}
