//! Device <-> server messages on `/ws/rendezvous` (binary WebSocket frames,
//! postcard encoded). TLS (wss) protects these on the wire; the server reads
//! them. Session content never goes through here.

use crate::{
    book::{BookOp, BookReply},
    msg::{Permissions, SessionKind},
};
use serde::{Deserialize, Serialize};

/// Settings an admin pushes to devices ("strategies" / centralized settings).
/// Every field is optional: `None` means "leave the local setting alone".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Strategy {
    pub name: Option<String>,
    /// Allow incoming sessions at all.
    pub allow_incoming: Option<bool>,
    /// Accept: "password", "approve", "both".
    pub accept_mode: Option<String>,
    /// Permissions granted to controllers (intersected with the control role).
    pub perms: Option<Permissions>,
    /// Force a permanent password (verifier is set on the device, never sent back).
    pub permanent_password: Option<String>,
    /// One-time password length (0 disables one-time passwords).
    pub otp_length: Option<u8>,
    /// Only controllers that are logged in to this server may connect.
    pub require_login: Option<bool>,
    /// Allow direct LAN/IP connections (else relay only).
    pub allow_direct: Option<bool>,
    /// Show the connection prompt even with a valid password.
    pub always_notify: Option<bool>,
    /// Hide the settings page for end users.
    pub lock_settings: Option<bool>,
    /// Record incoming sessions on the host side.
    pub record_incoming: Option<bool>,
    /// Max JPEG quality / fps. A max_fps replaces the app's own ceiling
    /// (240), higher or lower.
    pub max_quality: Option<u8>,
    pub max_fps: Option<u16>,
    /// Let controllers turn on privacy mode (blank this computer's screen).
    pub allow_privacy: Option<bool>,
    /// Only these addresses and ranges may connect (empty list: everyone).
    #[serde(default)]
    pub ip_whitelist: Option<Vec<String>>,
    /// Ask the controller for a note when its session ends.
    #[serde(default)]
    pub ask_for_note: Option<bool>,
    /// RustDesk's option keys ([`crate::options`]), between a custom
    /// client's overrides and the user's own choice.
    #[serde(default)]
    pub options: Option<crate::options::Options>,
}

impl Strategy {
    /// Nothing is set.
    pub fn is_empty(&self) -> bool {
        *self == Strategy { name: self.name.clone(), ..Default::default() }
    }

    /// Layer `top` over `self` (top wins where set).
    pub fn merge(&self, top: &Strategy) -> Strategy {
        macro_rules! m { ($($f:ident),*) => { Strategy { $($f: top.$f.clone().or_else(|| self.$f.clone()),)* } } }
        let mut s = m!(name, allow_incoming, accept_mode, perms, permanent_password, otp_length, require_login,
           allow_direct, always_notify, lock_settings, record_incoming, max_quality, max_fps, allow_privacy, ip_whitelist, ask_for_note, options);
        // Options merge key by key.
        if let (Some(low), Some(high)) = (&self.options, &top.options) {
            let mut o = low.clone();
            o.extend(high.iter().map(|(k, v)| (k.clone(), v.clone())));
            s.options = Some(o);
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    pub url: String,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuditEvent {
    /// Session established (host side reports).
    SessionStart { session: String, peer_id: Option<String>, peer_name: String, peer_user: Option<String>, kind: SessionKind, direct: bool,
        /// How it got in, comma-separated: one_time_password,
        /// permanent_password, two_step, trusted_device, accepted,
        /// switch_sides (added in round 11).
        auth: String },
    SessionEnd { session: String, seconds: u64 },
    /// File transfer on the host (`upload` = controller -> host).
    /// `clipboard`: copied and pasted rather than sent with the file
    /// manager (added in round 11).
    File { session: String, path: String, size: u64, upload: bool, clipboard: bool },
    /// Failed password attempts, lockouts, etc.
    Alarm { kind: String, detail: String },
    /// The controller opened a TCP tunnel to `host:port` as seen from the host.
    Tunnel { session: String, host: String, port: u16 },
    /// A recording of a session started (`start`) or stopped, on the device
    /// that reports it (host or controller). `file` is its file name.
    Recording { session: String, file: String, seconds: u64, start: bool },
    /// The controller locked, restarted or pressed Ctrl+Alt+Del on the host,
    /// or turned privacy mode on or off (`action`: lock, restart,
    /// ctrl_alt_del, privacy_on, privacy_off; `error` if it failed).
    Action { session: String, action: String, error: Option<String> },
    /// The controller's note on a relay session it ran (sent by the
    /// controller, during or after the session).
    Note { session: String, note: String },
}

/// Device -> server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ToServer {
    /// First message. `uuid` + `secret` identify the device; the server
    /// assigns or returns its ID. A controller-only client (web client)
    /// sends `Hello` instead.
    Register {
        uuid: String,
        secret: String,
        pubkey: Vec<u8>,
        hostname: String,
        os: String,
        username: String,
        version: String,
        /// LAN addresses where the direct listener is reachable.
        direct_addrs: Vec<String>,
        /// API token of the logged-in account, if any.
        account_token: Option<String>,
    },
    /// Controller-only connection.
    Hello { account_token: Option<String>, name: String },
    Ping(u64),
    /// Controller asks to reach `target`.
    Connect { req: u32, target: String, kind: SessionKind },
    /// Host accepts the server's `Incoming` and is joining the relay.
    Accepted { session: String },
    /// Host declines.
    Rejected { session: String, reason: String },
    Audit(AuditEvent),
    /// The "change ID" feature (needs an account or admin strategy permitting it).
    ChangeId { new_id: String },
    /// Update account token after login/logout on the device. `None` logs
    /// out: the server unbinds the device and revokes the token it used.
    SetAccount { account_token: Option<String> },
    /// Log in to an account on this server from the app. On success the
    /// server answers `LoginResult::Ok` with a new device-login token and
    /// binds this device to the account (registered devices only).
    Login { req: u32, username: String, password: String, code: Option<String> },
    /// The address books the logged-in account can read (answer: `BookReply::List`).
    BookList { req: u32 },
    /// One address book's tags and entries (answer: `BookReply::Book`).
    BookGet { req: u32, book: i64 },
    /// Change an address book the account may write to (answer: the
    /// changed `BookReply::Book`, or `Failed`).
    BookEdit { req: u32, book: i64, ops: Vec<BookOp> },
    /// The single sign-on buttons this server offers (answer: `SsoProviders`).
    SsoProviders { req: u32 },
    /// Sign in with a provider through the browser (registered devices only;
    /// answer: `SsoStarted`). The app opens the URL; the person checks that
    /// the browser shows the same code, signs in at the provider, and the
    /// app asks with `SsoPoll` until it's done.
    SsoStart { req: u32, provider: String },
    /// How is the browser sign-in going? (answer: `SsoPolled`).
    SsoPoll { req: u32, poll: String },
    /// The device started with a custom client's provisioning file: its
    /// enrollment token, so the server files it under that client (device
    /// group, strategy, relay). Registered devices only; sent after `Registered`.
    Enroll { token: String },
    /// Controller-only connection from the web client in a browser: `ticket`
    /// comes with the `/web/` page (bound to the console session, or
    /// anonymous where the admin allows it); `pubkey` is the browser's
    /// session key, which the host checks in the Noise handshake.
    WebHello { ticket: String, pubkey: Vec<u8> },
    /// `tether assign`: file this registered device under a user, strategy,
    /// device group and address book with an admin's API token (answer: `Assigned`).
    Assign { req: u32, assign: Assign },
    /// Where is the server's STUN port, for hole punching? (answer: `PunchInfo`).
    PunchInfo { req: u32 },
    /// This side's addresses for a direct path in `session`: the public one
    /// STUN gave and the local ones, of the UDP socket it will punch from.
    /// Empty: no direct path from this side (turned off, or no answer from STUN).
    Punch { session: String, addrs: Vec<String> },
    /// Which of these computers are online now (as RustDesk's online dots
    /// on recent, favorite and address book computers). At most 200 IDs.
    QueryOnline { ids: Vec<String> },
}

/// What `tether assign` asks for (names, as in the console).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Assign {
    pub token: String,
    pub user: Option<String>,
    pub strategy: Option<String>,
    pub device_group: Option<String>,
    pub book: Option<String>,
    pub book_tag: Vec<String>,
    pub book_alias: Option<String>,
    pub note: Option<String>,
}

/// A single sign-on button.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SsoButton {
    /// The provider's ID (for `SsoStart`).
    pub id: String,
    /// "Sign in with Google".
    pub label: String,
    /// `oidc` or `github`.
    pub kind: String,
}

/// A browser sign-in the server started for this device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SsoBegin {
    /// The page to open in the browser.
    pub url: String,
    /// Shown in the app and on that page, to compare.
    pub code: String,
    /// For `SsoPoll`.
    pub poll: String,
    pub expires_in: u32,
}

/// Answer to `ToServer::Login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LoginResult {
    /// Logged in. `token` is the device-login token to send as
    /// `account_token` from now on.
    Ok { token: String, account: String },
    /// The password was right but the account has two-step verification:
    /// send the same login again with `code` (an authenticator or recovery code).
    NeedCode,
    Failed(String),
    /// The password was right and a code was emailed (to the masked address
    /// `to`): send the same login again with that code.
    NeedEmailCode { to: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConnectResult {
    Ok {
        session: String,
        relay: RelayInfo,
        /// Expected Noise static key of the host (pinning).
        pubkey: Vec<u8>,
        /// Host LAN/public addresses to try for a direct TCP connection first.
        direct_addrs: Vec<String>,
        /// Public IP of the host as seen by the server.
        host_public_ip: Option<String>,
    },
    Offline,
    NotFound,
    Denied(String),
}

/// Info about the controller, sent to the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Controller {
    pub id: Option<String>,
    pub name: String,
    pub user: Option<String>,
    pub ip: String,
}

/// Server -> device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FromServer {
    Registered {
        id: String,
        /// Effective strategy for this device.
        strategy: Strategy,
        /// Account name the device is bound to, if any.
        account: Option<String>,
        server_version: String,
    },
    HelloOk { account: Option<String> },
    Pong(u64),
    ConnectResult { req: u32, result: ConnectResult },
    /// Someone wants to connect to this host.
    Incoming {
        session: String,
        relay: RelayInfo,
        controller: Controller,
        kind: SessionKind,
        /// Control-role permissions from the server; host intersects.
        perms: Permissions,
        /// Controller's public key so the host can check it in the Noise handshake.
        controller_pubkey: Option<Vec<u8>>,
        /// What the controller's control role turns on whatever this
        /// computer's own permission settings say ("Enable" in the role).
        /// `perms` still caps it. Added in round 11.
        force: Permissions,
    },
    StrategyUpdate(Strategy),
    /// Admin closed a session from the console.
    Kill { session: String },
    IdChanged { id: String },
    Error(String),
    /// Answer to `ToServer::Login`.
    LoginResult { req: u32, result: LoginResult },
    /// The account this device is bound to changed (log in or out, the token
    /// was revoked, or an admin changed the owner from the console).
    Account { account: Option<String> },
    /// `ToServer::ChangeId` was refused.
    ChangeIdFailed(String),
    /// Answer to `BookList`, `BookGet` or `BookEdit`.
    BookReply { req: u32, reply: BookReply },
    /// An address book this account can read changed (`Some(id)`), or the
    /// list of books did (`None`: one was shared, unshared, made or deleted).
    BooksChanged { book: Option<i64> },
    SsoProviders { req: u32, providers: Vec<SsoButton> },
    SsoStarted { req: u32, result: Result<SsoBegin, String> },
    /// `None`: still waiting for the browser.
    SsoPolled { req: u32, result: Option<LoginResult> },
    /// Answer to `Assign`: what was assigned, or why not.
    Assigned { req: u32, result: Result<String, String> },
    /// Answer to `PunchInfo`: `host:port` of the server's STUN port, or
    /// `:port` for the host the device reached the server at. `None`: the
    /// server doesn't help with hole punching.
    PunchInfo { req: u32, stun: Option<String> },
    /// The other side's addresses for a direct path in `session` (see `ToServer::Punch`).
    Punch { session: String, addrs: Vec<String> },
    /// The IDs from a `QueryOnline` that are online.
    Online { ids: Vec<String> },
}
