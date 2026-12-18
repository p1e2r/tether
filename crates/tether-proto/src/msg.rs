//! Messages exchanged between controller and host inside the encrypted channel.

use serde::{Deserialize, Serialize};

/// What the controller wants to do in this session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionKind {
    /// Screen + input.
    Control,
    /// Screen only.
    View,
    /// File manager only.
    FileTransfer,
    /// TCP port forwarding only.
    Tunnel,
    /// A command line (shell) on the host, as in RustDesk's Terminal.
    Terminal,
    /// The host's camera instead of its screen (RustDesk's View camera).
    Camera,
}

/// What the controller may do. The host intersects its own settings, the
/// server-assigned control role and the device strategy to produce this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub view: bool,
    pub input: bool,
    pub clipboard: bool,
    pub file_transfer: bool,
    pub tunnel: bool,
    pub audio: bool,
    pub actions: bool,
    pub recording: bool,
    /// Blank the host's own screen while the session goes on (privacy mode).
    /// Added in round 6; settings saved before it read as off.
    #[serde(default)]
    pub privacy: bool,
    /// Open a command line on the host (Terminal sessions). Added in round
    /// 9; settings saved before it follow `input`.
    #[serde(default)]
    pub terminal: bool,
    /// See the host's camera (View camera sessions). Added in round 9;
    /// settings saved before it follow `view`.
    #[serde(default)]
    pub camera: bool,
    /// Block the host's own mouse and keyboard while the session goes on.
    /// Added in round 11; settings saved before it follow `input`.
    #[serde(default)]
    pub block_input: bool,
    /// Change this computer's settings from the session (RustDesk's remote
    /// configuration modification). Added in round 11.
    #[serde(default)]
    pub remote_config: bool,
    /// Print on the controller's printer (RustDesk's remote printer). Added
    /// in round 11; settings saved before it follow `view`.
    #[serde(default)]
    pub printer: bool,
}

impl Permissions {
    pub const ALL: Permissions = Permissions {
        view: true,
        input: true,
        clipboard: true,
        file_transfer: true,
        tunnel: true,
        audio: true,
        actions: true,
        recording: true,
        privacy: true,
        terminal: true,
        camera: true,
        block_input: true,
        remote_config: true,
        printer: true,
    };
    pub const NONE: Permissions = Permissions {
        view: false,
        input: false,
        clipboard: false,
        file_transfer: false,
        tunnel: false,
        audio: false,
        actions: false,
        recording: false,
        privacy: false,
        terminal: false,
        camera: false,
        block_input: false,
        remote_config: false,
        printer: false,
    };
    /// Chat comes with every session that shows the screen or files, as in
    /// RustDesk, where it isn't a permission of its own.
    pub fn chat(self) -> bool {
        self.view || self.file_transfer
    }
    pub fn intersect(self, o: Permissions) -> Permissions {
        Permissions {
            view: self.view && o.view,
            input: self.input && o.input,
            clipboard: self.clipboard && o.clipboard,
            file_transfer: self.file_transfer && o.file_transfer,
            tunnel: self.tunnel && o.tunnel,
            audio: self.audio && o.audio,
            actions: self.actions && o.actions,
            recording: self.recording && o.recording,
            privacy: self.privacy && o.privacy,
            terminal: self.terminal && o.terminal,
            camera: self.camera && o.camera,
            block_input: self.block_input && o.block_input,
            remote_config: self.remote_config && o.remote_config,
            printer: self.printer && o.printer,
        }
    }
    /// Everything either side allows.
    pub fn union(self, o: Permissions) -> Permissions {
        Permissions {
            view: self.view || o.view,
            input: self.input || o.input,
            clipboard: self.clipboard || o.clipboard,
            file_transfer: self.file_transfer || o.file_transfer,
            tunnel: self.tunnel || o.tunnel,
            audio: self.audio || o.audio,
            actions: self.actions || o.actions,
            recording: self.recording || o.recording,
            privacy: self.privacy || o.privacy,
            terminal: self.terminal || o.terminal,
            camera: self.camera || o.camera,
            block_input: self.block_input || o.block_input,
            remote_config: self.remote_config || o.remote_config,
            printer: self.printer || o.printer,
        }
    }
    /// The permissions as (field name, label, value), in display order.
    pub fn fields(self) -> [(&'static str, &'static str, bool); 14] {
        [
            ("view", "See the screen", self.view),
            ("input", "Mouse and keyboard", self.input),
            ("clipboard", "Clipboard", self.clipboard),
            ("file_transfer", "File transfer", self.file_transfer),
            ("tunnel", "TCP tunnels", self.tunnel),
            ("audio", "Audio", self.audio),
            ("actions", "Ctrl+Alt+Del, lock, restart", self.actions),
            ("recording", "Recording", self.recording),
            ("privacy", "Privacy mode (blank the screen)", self.privacy),
            ("terminal", "Terminal", self.terminal),
            ("camera", "Camera", self.camera),
            ("block_input", "Block the user's input", self.block_input),
            ("remote_config", "Change this computer's settings", self.remote_config),
            ("printer", "Remote printer", self.printer),
        ]
    }
    /// Set one permission by its field name (see `fields`); false if unknown.
    pub fn set(&mut self, name: &str, on: bool) -> bool {
        let f = match name {
            "view" => &mut self.view,
            "input" => &mut self.input,
            "clipboard" => &mut self.clipboard,
            "file_transfer" => &mut self.file_transfer,
            "tunnel" => &mut self.tunnel,
            "audio" => &mut self.audio,
            "actions" => &mut self.actions,
            "recording" => &mut self.recording,
            "privacy" => &mut self.privacy,
            "terminal" => &mut self.terminal,
            "camera" => &mut self.camera,
            "block_input" => &mut self.block_input,
            "remote_config" => &mut self.remote_config,
            "printer" => &mut self.printer,
            _ => return false,
        };
        *f = on;
        true
    }
    /// Restrict to what a session kind needs.
    pub fn for_kind(self, kind: SessionKind) -> Permissions {
        match kind {
            SessionKind::Control => Permissions { camera: false, ..self },
            SessionKind::View => Permissions {
                input: false,
                clipboard: false,
                tunnel: false,
                actions: false,
                privacy: false,
                terminal: false,
                camera: false,
                block_input: false,
                remote_config: false,
                printer: false,
                ..self
            },
            SessionKind::Terminal => Permissions {
                terminal: self.terminal,
                ..Permissions::NONE
            },
            SessionKind::Camera => Permissions {
                camera: self.camera,
                ..Permissions::NONE
            },
            SessionKind::FileTransfer => Permissions {
                file_transfer: self.file_transfer,
                ..Permissions::NONE
            },
            SessionKind::Tunnel => Permissions {
                tunnel: self.tunnel,
                ..Permissions::NONE
            },
        }
    }
}

impl Default for Permissions {
    fn default() -> Self {
        Permissions::ALL
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub index: u8,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

/// How the screen is sent. New codecs go at the end.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoCodec {
    /// Changed rectangles as JPEG tiles (`Msg::Frame`). Every app and the
    /// web client understand it.
    #[default]
    Jpeg,
    /// H.264 (`Msg::Video`), whole pictures, 4:2:0.
    H264,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tile {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    /// Baseline JPEG data for this rectangle.
    pub jpeg: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// Platform-neutral keys. Printable characters travel as `Char`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Key {
    Char(char),
    Enter,
    Escape,
    Backspace,
    Tab,
    Space,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Left,
    Right,
    Up,
    Down,
    Shift,
    Control,
    Alt,
    Meta,
    CapsLock,
    F(u8),
    PrintScreen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteAction {
    CtrlAltDel,
    LockScreen,
    Restart,
    /// Blank the host's physical screen while connected (privacy mode).
    PrivacyOn,
    PrivacyOff,
    /// Only in ActionDone: why "Switch sides" couldn't start.
    SwitchSides,
    /// Block the input of the person at the host (RustDesk's "Block user
    /// input"); the controller's own input still works. The host answers with
    /// `ActionDone` for the state it is in now. Added at the end (postcard).
    BlockInputOn,
    BlockInputOff,
    /// Windows: start the app again with administrator rights (RustDesk's
    /// "Request elevation"), so it can also control programs that run as
    /// administrator. The person at that computer answers the UAC prompt;
    /// the session then ends and the controller connects again.
    Elevate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Unix seconds.
    pub modified: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostInfo {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub username: String,
    pub version: String,
}

/// Every message in a session. Unknown variants make the peer drop the session,
/// so new variants must only be added at the end.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Msg {
    // ---- handshake (after the Noise handshake) ----
    /// Controller -> host, first message.
    Hello {
        kind: SessionKind,
        /// Controller device name and ID, for the host's prompt and logs.
        name: String,
        from_id: Option<String>,
        /// Server account of the controller, if logged in.
        user: Option<String>,
        version: String,
    },
    /// Host -> controller: how to authenticate.
    Challenge {
        salt: Vec<u8>,
        /// A password is accepted.
        password: bool,
        /// The host user can click Accept.
        approval: bool,
    },
    /// Controller -> host.
    Auth {
        /// `password_proof(password_verifier(salt, password), handshake_hash)`.
        proof: Option<Vec<u8>>,
        /// Ask the person at the host to accept.
        ask_approval: bool,
    },
    /// Host -> controller.
    AuthResult {
        ok: bool,
        reason: Option<String>,
        perms: Permissions,
        displays: Vec<DisplayInfo>,
        info: Option<HostInfo>,
    },

    // ---- screen ----
    /// One video frame as changed tiles. `full` means tiles cover the display.
    Frame {
        seq: u32,
        display: u8,
        width: u32,
        height: u32,
        full: bool,
        tiles: Vec<Tile>,
    },
    /// Controller acknowledges frame `seq` (flow control).
    FrameAck {
        seq: u32,
    },
    Cursor {
        x: i32,
        y: i32,
        visible: bool,
    },
    SelectDisplay(u8),
    /// quality 10..=95 (JPEG); fps from 1, capped by the host's limit
    /// (240 unless a strategy sets another).
    SetQuality {
        quality: u8,
        fps: u16,
    },
    /// Ask for a full refresh.
    Refresh,

    // ---- input ----
    MouseMove {
        x: i32,
        y: i32,
    },
    MouseButton {
        button: MouseButton,
        down: bool,
    },
    Scroll {
        dx: i32,
        dy: i32,
    },
    Key {
        key: Key,
        down: bool,
    },
    Text(String),
    Action(RemoteAction),

    // ---- clipboard / chat ----
    Clipboard(String),
    Chat(String),

    // ---- files ----
    ListDir {
        req: u32,
        path: String,
    },
    DirEntries {
        req: u32,
        path: String,
        entries: Vec<FileEntry>,
    },
    /// Host home directory / drive roots.
    Roots {
        req: u32,
    },
    RootsList {
        req: u32,
        roots: Vec<String>,
    },
    Mkdir {
        req: u32,
        path: String,
    },
    Remove {
        req: u32,
        path: String,
    },
    Rename {
        req: u32,
        from: String,
        to: String,
    },
    FsOk {
        req: u32,
    },
    FsError {
        req: u32,
        msg: String,
    },
    /// Controller wants file `path` from the host.
    Download {
        xfer: u32,
        path: String,
    },
    /// Start of a file in either direction.
    FileStart {
        xfer: u32,
        path: String,
        size: u64,
    },
    FileChunk {
        xfer: u32,
        data: Vec<u8>,
    },
    FileEnd {
        xfer: u32,
    },
    FileError {
        xfer: u32,
        msg: String,
    },
    FileCancel {
        xfer: u32,
    },

    // ---- TCP tunnel (port forwarding) ----
    TunnelOpen {
        id: u32,
        host: String,
        port: u16,
    },
    TunnelOpened {
        id: u32,
    },
    TunnelData {
        id: u32,
        data: Vec<u8>,
    },
    TunnelClose {
        id: u32,
    },

    // ---- misc ----
    Ping(u64),
    Pong(u64),
    /// Host updated permissions mid-session (e.g. the host user toggled one).
    Perms(Permissions),
    Bye(String),

    // ---- files, continued ----
    /// Controller -> host: the files of transfer `xfer` that follow go into
    /// folder `dir` on the host.
    Upload {
        xfer: u32,
        dir: String,
    },
    /// End of transfer `xfer` (download or upload). In a transfer, FileStart
    /// paths are relative to the destination folder, with `/` separators; a
    /// path ending in `/` is an empty folder. The receiver answers an upload
    /// with its own TransferDone once everything is written.
    TransferDone {
        xfer: u32,
        error: Option<String>,
    },

    // ---- round 6: sound, recording, privacy mode, actions ----
    /// Host -> controller: one Opus packet of what the host is playing
    /// (48 kHz, stereo, 20 ms).
    Audio {
        seq: u32,
        data: Vec<u8>,
    },
    /// Controller -> host: send the sound, or stop (muted).
    AudioOn(bool),
    /// Host -> controller: the sound can't be sent, and why.
    AudioUnavailable(String),
    /// Controller -> host: the controller started or stopped recording this
    /// session (shown to the person at the host, and audited). `file` is the
    /// recording's file name; `seconds` its length once it stops.
    Recording {
        on: bool,
        file: String,
        seconds: u64,
    },
    /// Host -> controller: the host records this session itself (its
    /// organization's strategy asks it to).
    HostRecording(bool),
    /// Host -> controller: privacy mode is on or off now, or why it couldn't
    /// be turned on.
    PrivacyState {
        on: bool,
        error: Option<String>,
    },
    /// Host -> controller: an action (lock, restart, Ctrl+Alt+Del) ran, or why not.
    ActionDone {
        action: RemoteAction,
        error: Option<String>,
    },
    /// Controller -> host: switch sides. The host connects back to the
    /// controller's ID as a controller itself, with this one-time token as
    /// the password; the controller then ends this session.
    SwitchSides(String),
    /// Controller -> host: ask for a voice call (true) or hang up (false).
    VoiceCall(bool),
    /// Host -> controller: the call is on now, or it ended or couldn't
    /// start (and why).
    VoiceState {
        on: bool,
        error: Option<String>,
    },
    /// Both ways during a voice call: one Opus packet of microphone sound
    /// (48 kHz, stereo, 20 ms).
    Voice(Vec<u8>),

    // ---- round 9 ----
    /// Controller -> host: send the screen with this codec from now on. The
    /// host starts with a key frame, and falls back to `Jpeg` tiles when it
    /// can't (or while it records the session itself).
    SetCodec(VideoCodec),
    /// Host -> controller: one compressed picture of the whole display,
    /// acknowledged with `FrameAck` like `Frame`. `width` and `height` are the
    /// display's; the coded picture may be a pixel bigger (even sizes).
    Video {
        seq: u32,
        display: u8,
        width: u32,
        height: u32,
        codec: VideoCodec,
        key: bool,
        data: Vec<u8>,
    },
    /// Host -> controller: the sizes a display can switch to (largest
    /// first) and its size now. Sent at the start of a session and after
    /// each change; never for displays the host can't change.
    Resolutions {
        display: u8,
        current: (u32, u32),
        list: Vec<(u32, u32)>,
    },
    /// Controller -> host: switch a display to one of its `Resolutions`.
    /// The host puts the old size back when the session ends.
    SetResolution {
        display: u8,
        width: u32,
        height: u32,
    },
    /// Controller -> host: say when the mouse pointer, or the window in
    /// front, moves to another display, so the view can follow it.
    SetFollow {
        cursor: bool,
        window: bool,
    },
    /// Host -> controller: the pointer or the window in front is now on
    /// this display (sent once per move, only when asked with `SetFollow`).
    FollowDisplay(u8),
    /// Both ways: a picture the sender copied, as PNG, in pieces of at most
    /// 768 KiB; `more` is false on the last piece.
    ClipboardImage {
        png: Vec<u8>,
        more: bool,
    },
    /// Both ways: the files and folders the sender copied follow as
    /// transfer `xfer` (FileStart, FileChunk, FileEnd, TransferDone, paths
    /// relative to each copied item's folder). The receiver writes them to a
    /// new folder of its own and puts them on its clipboard, ready to paste.
    /// It doesn't answer with TransferDone.
    ClipboardFiles {
        xfer: u32,
    },
    /// Controller -> host (Terminal sessions): open the shell with a window
    /// this many characters wide and lines high, or resize it.
    TermSize {
        cols: u16,
        rows: u16,
    },
    /// Both ways: bytes typed into the terminal (controller -> host), or
    /// what the shell printed (host -> controller).
    TermData(Vec<u8>),
    /// Host -> controller: the shell ended (its exit code if it has one),
    /// or couldn't start and why.
    TermExit {
        code: Option<i32>,
        error: Option<String>,
    },
    /// Host -> controller, after the right password: the host also wants a
    /// code from an authenticator app (two-step check). `wrong` after a
    /// code that didn't match.
    TwoFactor {
        wrong: bool,
    },
    /// Controller -> host: the code, and whether the host should trust this
    /// device so it isn't asked again for a while.
    TwoFactorCode {
        code: String,
        trust: bool,
    },
    /// Host -> controller: a document printed on the host's remote printer,
    /// as PDF, for the controller to print (RustDesk's remote printer).
    PrintJob {
        name: String,
        data: Vec<u8>,
    },
    /// Host -> controller, after the password: no desktop is running on this
    /// Linux computer, so sign in to an account here to start one (RustDesk's
    /// Linux headless). `error` after a try that failed.
    LinuxLoginNeeded {
        error: Option<String>,
    },
    /// Controller -> host: the Linux account to sign in to.
    LinuxLogin {
        user: String,
        password: String,
    },
}

/// Sound in sessions: Opus at this rate, in frames of this many samples per channel.
pub const AUDIO_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: usize = 2;
pub const AUDIO_FRAME: usize = 960;

/// File chunk size used by both sides.
pub const FILE_CHUNK: usize = 48 * 1024;
