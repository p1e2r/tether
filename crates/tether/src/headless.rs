//! Linux sessions for the system service, as in RustDesk.
//!
//! It follows the X display in front: the login screen (the greeter's
//! display and Xauthority) before anyone signs in, then their desktop.
//!
//! Linux headless (`allow-linux-headless`): when no desktop is running (a
//! server with no monitor, or nobody logged in), the person connecting signs
//! in with a Linux account here. The account is checked with PAM, then a
//! virtual X display (Xvfb) and that account's desktop session start, and the
//! session shares them. Only this host and that account can open the display
//! (an Xauthority cookie), and the desktop stops when the last session using
//! it ends.

use anyhow::{Result, bail};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The RustDesk option that turns it on.
pub const OPTION: &str = "allow-linux-headless";

/// A virtual desktop started here.
struct Started {
    user: String,
    n: u32,
    xvfb: Child,
    session: Child,
    /// Its Xauthority file.
    auth: std::path::PathBuf,
    /// Sessions sharing it now.
    users: usize,
}

static STARTED: Mutex<Vec<Started>> = Mutex::new(Vec::new());

/// Where the cookie files go: a folder only root can write to.
const AUTH_DIR: &str = "/run/tether-headless";

/// A session's use of a virtual desktop started here; the desktop stops when
/// the last one is dropped.
pub struct InUse(u32);

impl Drop for InUse {
    fn drop(&mut self) {
        let mut started = STARTED.lock().unwrap();
        let Some(i) = started.iter().position(|s| s.n == self.0) else { return };
        started[i].users = started[i].users.saturating_sub(1);
        if started[i].users > 0 {
            return;
        }
        let s = started.remove(i);
        drop(started);
        tracing::info!("the last session on :{} ended; stopping the virtual desktop of {}", s.n, s.user);
        let disp = format!(":{}", s.n);
        if std::env::var("DISPLAY").is_ok_and(|d| d == disp) {
            std::env::remove_var("DISPLAY");
            if std::env::var_os("XAUTHORITY").is_some_and(|a| Path::new(&a) == s.auth) {
                std::env::remove_var("XAUTHORITY");
            }
        }
        stop(s);
    }
}

/// End a desktop: its session's processes, then the display, then its cookie.
fn stop(mut s: Started) {
    // Both run in process groups of their own (setsid in `as_user`).
    let group = |c: &Child, sig| unsafe { libc::kill(-(c.id() as libc::pid_t), sig) };
    group(&s.session, libc::SIGTERM);
    group(&s.xvfb, libc::SIGTERM);
    std::thread::spawn(move || {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(5) && !(s.session.try_wait().ok().flatten().is_some() && s.xvfb.try_wait().ok().flatten().is_some()) {
            std::thread::sleep(Duration::from_millis(100));
        }
        group(&s.session, libc::SIGKILL);
        group(&s.xvfb, libc::SIGKILL);
        let _ = s.session.wait();
        let _ = s.xvfb.wait();
        let _ = std::fs::remove_file(&s.auth);
    });
}

/// The session about to share the current display uses the virtual desktop
/// on it, when that is one started here.
pub fn share_current() -> Option<InUse> {
    let d = std::env::var("DISPLAY").ok()?;
    let n: u32 = d.strip_prefix(':')?.parse().ok()?;
    let mut started = STARTED.lock().unwrap();
    let s = started.iter_mut().find(|s| s.n == n)?;
    s.users += 1;
    Some(InUse(n))
}

/// Nothing to share: no X server, no Wayland desktop.
pub fn no_desktop() -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("WAYLAND_DISPLAY") {
        return false;
    }
    if let Some(d) = std::env::var("DISPLAY").ok().filter(|d| !d.is_empty()) {
        // A display named but gone (the session ended) counts as none.
        return x11rb::connect(Some(&d)).is_err();
    }
    sockets().is_empty()
}

/// Whether this host may start a desktop: the option is on and it runs as
/// root (only root can start a session for another account).
pub fn allowed(cfg: &crate::config::Config) -> bool {
    (cfg.linux_headless || cfg.flag(OPTION)) && unsafe { libc::geteuid() } == 0
}

/// As the system service, share whatever X display is in front now: the
/// login screen's (its greeter's display and Xauthority) before anyone signs
/// in, then the user's desktop. Found from the processes running on it, as
/// RustDesk finds them. Leaves `DISPLAY` and `XAUTHORITY` set to one that
/// works; does nothing when the current one still works.
pub fn follow_x() {
    if unsafe { libc::geteuid() } != 0 || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        return;
    }
    if std::env::var("DISPLAY").ok().filter(|d| !d.is_empty()).is_some_and(|d| x11rb::connect(Some(&d)).is_ok()) {
        return;
    }
    let mut seen = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return };
    for p in procs.flatten() {
        if !p.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let Ok(env) = std::fs::read(p.path().join("environ")) else { continue };
        let get = |k: &str| env.split(|b| *b == 0).find_map(|kv| kv.strip_prefix(k.as_bytes())?.strip_prefix(b"=")).map(|v| String::from_utf8_lossy(v).into_owned());
        let (Some(d), auth) = (get("DISPLAY"), get("XAUTHORITY")) else { continue };
        if d.is_empty() || seen.contains(&(d.clone(), auth.clone())) {
            continue;
        }
        seen.push((d.clone(), auth.clone()));
        match &auth {
            Some(a) => std::env::set_var("XAUTHORITY", a),
            None => std::env::remove_var("XAUTHORITY"),
        }
        if x11rb::connect(Some(&d)).is_ok() {
            tracing::info!("sharing X display {d}");
            std::env::set_var("DISPLAY", d);
            return;
        }
    }
}

fn sockets() -> Vec<u32> {
    let mut n: Vec<u32> = std::fs::read_dir("/tmp/.X11-unix")
        .map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.strip_prefix('X')?.parse().ok()).collect())
        .unwrap_or_default();
    n.sort();
    n
}

/// A desktop for a session: the display to share (like `:50`), its
/// Xauthority file, and the session's use of it.
pub struct Desktop {
    pub display: String,
    pub auth: std::path::PathBuf,
    pub in_use: InUse,
}

/// Check `user` and `password` with PAM and start (or reuse) that account's
/// virtual desktop.
pub fn login(user: &str, password: &str) -> Result<Desktop> {
    if user.is_empty() || user.len() > 64 || !user.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        bail!("wrong user name or password");
    }
    pam_check(user, password)?;
    let mut started = STARTED.lock().unwrap();
    // A desktop started for this account earlier and still running.
    let mut ended = Vec::new();
    let mut i = 0;
    while i < started.len() {
        let s = &mut started[i];
        if s.xvfb.try_wait().ok().flatten().is_some() || s.session.try_wait().ok().flatten().is_some() {
            ended.push(started.remove(i));
        } else {
            i += 1;
        }
    }
    for s in ended {
        stop(s);
    }
    if let Some(s) = started.iter_mut().find(|s| s.user == user) {
        s.users += 1;
        return Ok(Desktop { display: format!(":{}", s.n), auth: s.auth.clone(), in_use: InUse(s.n) });
    }
    let pw = account(user)?;
    let used = sockets();
    let n = (50..100).find(|n| !used.contains(n)).ok_or_else(|| anyhow::anyhow!("no free display number"))?;
    let disp = format!(":{n}");
    let auth = write_cookie(Path::new(AUTH_DIR), n, &pw)?;
    let mut xvfb = Command::new("Xvfb");
    let mut xvfb = as_user(&mut xvfb, &pw)
        .args([disp.as_str(), "-auth", &auth.to_string_lossy(), "-screen", "0", "1920x1080x24", "-nolisten", "tcp", "+extension", "RANDR"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_file(&auth);
            anyhow::anyhow!("couldn't start a virtual display (is Xvfb installed?): {e}")
        })?;
    let sock = format!("/tmp/.X11-unix/X{n}");
    let t = Instant::now();
    while !Path::new(&sock).exists() {
        if t.elapsed() > Duration::from_secs(10) || xvfb.try_wait().ok().flatten().is_some() {
            let _ = xvfb.kill();
            let _ = xvfb.wait();
            let _ = std::fs::remove_file(&auth);
            bail!("the virtual display didn't start");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let exec = session_command();
    let mut cmd = if Path::new("/usr/bin/dbus-run-session").exists() {
        let mut c = Command::new("dbus-run-session");
        c.args(["--", "sh", "-c", &exec]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &exec]);
        c
    };
    as_user(&mut cmd, &pw);
    cmd.env("DISPLAY", &disp).env("XAUTHORITY", &auth).env("XDG_SESSION_TYPE", "x11").env("XDG_SESSION_CLASS", "user").current_dir(&pw.home);
    let runtime = format!("/run/user/{}", pw.uid);
    if Path::new(&runtime).is_dir() {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    let session = match cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(s) => s,
        Err(e) => {
            let _ = xvfb.kill();
            let _ = xvfb.wait();
            let _ = std::fs::remove_file(&auth);
            bail!("couldn't start the desktop session: {e}");
        }
    };
    tracing::info!("started a virtual desktop on {} for {user} ({exec})", &disp);
    started.push(Started { user: user.to_string(), n, xvfb, session, auth: auth.clone(), users: 1 });
    Ok(Desktop { display: disp, auth, in_use: InUse(n) })
}

/// An Xauthority file with a new MIT-MAGIC-COOKIE-1 for display `n`, in
/// `dir` (made root-only-writable if missing), readable only by `owner`.
fn write_cookie(dir: &Path, n: u32, owner: &Account) -> Result<std::path::PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    match std::fs::symlink_metadata(dir) {
        Ok(m) => {
            if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
                bail!("{} isn't a folder only this service can write to", dir.display());
            }
        }
        Err(_) => {
            std::fs::DirBuilder::new().mode(0o755).create(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    let path = dir.join(format!("Xauthority-{n}"));
    let _ = std::fs::remove_file(&path);
    let cookie: [u8; 16] = rand::random();
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    std::os::unix::fs::fchown(&f, Some(owner.uid), Some(owner.gid))?;
    f.write_all(&xauth_records(n, &cookie))?;
    f.sync_all()?;
    Ok(path)
}

/// Xauthority records for display `n` with `cookie`: one for this computer
/// by name and one for any address (what Xlib, xcb and x11rb look up).
fn xauth_records(n: u32, cookie: &[u8; 16]) -> Vec<u8> {
    const FAMILY_LOCAL: u16 = 256;
    const FAMILY_WILD: u16 = 65535;
    let host = whoami::fallible::hostname().unwrap_or_default();
    let mut out = Vec::new();
    for (family, addr) in [(FAMILY_LOCAL, host.as_bytes()), (FAMILY_WILD, &b""[..])] {
        if family == FAMILY_LOCAL && addr.is_empty() {
            continue;
        }
        out.extend_from_slice(&family.to_be_bytes());
        let number = n.to_string();
        for field in [addr, number.as_bytes(), &b"MIT-MAGIC-COOKIE-1"[..], &cookie[..]] {
            out.extend_from_slice(&(field.len() as u16).to_be_bytes());
            out.extend_from_slice(field);
        }
    }
    out
}

/// The desktop to start: the first session in /usr/share/xsessions, else a
/// terminal.
fn session_command() -> String {
    let mut files: Vec<_> = std::fs::read_dir("/usr/share/xsessions").map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    files.sort();
    files
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .find_map(|s| s.lines().find_map(|l| l.strip_prefix("Exec=").map(|e| e.trim().to_string())).filter(|e| !e.is_empty()))
        .unwrap_or_else(|| "xterm".into())
}

struct Account {
    uid: u32,
    gid: u32,
    name: CString,
    home: String,
    shell: String,
}

fn account(user: &str) -> Result<Account> {
    let name = CString::new(user)?;
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    if pw.is_null() {
        bail!("no such account");
    }
    let p = unsafe { &*pw };
    let s = |c: *const c_char| if c.is_null() { String::new() } else { unsafe { CStr::from_ptr(c) }.to_string_lossy().into_owned() };
    Ok(Account { uid: p.pw_uid, gid: p.pw_gid, name, home: s(p.pw_dir), shell: s(p.pw_shell) })
}

/// Run as `a`, with its groups and a clean login environment.
fn as_user<'c>(c: &'c mut Command, a: &Account) -> &'c mut Command {
    use std::os::unix::process::CommandExt;
    let (uid, gid, name) = (a.uid, a.gid, a.name.clone());
    c.env_clear()
        .env("HOME", &a.home)
        .env("USER", a.name.to_string_lossy().as_ref())
        .env("LOGNAME", a.name.to_string_lossy().as_ref())
        .env("SHELL", if a.shell.is_empty() { "/bin/sh" } else { &a.shell })
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(move || {
            if libc::setsid() < 0 || libc::initgroups(name.as_ptr(), gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    c
}

// --- PAM, loaded at run time so building needs no PAM headers -------------

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

#[repr(C)]
struct PamConv {
    conv: extern "C" fn(c_int, *mut *const PamMessage, *mut *mut PamResponse, *mut c_void) -> c_int,
    appdata: *mut c_void,
}

const PAM_SUCCESS: c_int = 0;
const PAM_CONV_ERR: c_int = 19;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;

struct Answers {
    user: CString,
    password: CString,
}

extern "C" fn converse(n: c_int, msgs: *mut *const PamMessage, out: *mut *mut PamResponse, data: *mut c_void) -> c_int {
    if n <= 0 || n > 32 || msgs.is_null() || out.is_null() || data.is_null() {
        return PAM_CONV_ERR;
    }
    let a = unsafe { &*(data as *const Answers) };
    // PAM frees the array and each answer with free().
    let resp = unsafe { libc::calloc(n as usize, std::mem::size_of::<PamResponse>()) } as *mut PamResponse;
    if resp.is_null() {
        return PAM_CONV_ERR;
    }
    for i in 0..n as usize {
        let m = unsafe { &**msgs.add(i) };
        let text = match m.msg_style {
            PAM_PROMPT_ECHO_OFF => Some(&a.password),
            PAM_PROMPT_ECHO_ON => Some(&a.user),
            _ => None,
        };
        if let Some(t) = text {
            unsafe { (*resp.add(i)).resp = libc::strdup(t.as_ptr()) };
        }
    }
    unsafe { *out = resp };
    PAM_SUCCESS
}

fn pam_check(user: &str, password: &str) -> Result<()> {
    type Start = unsafe extern "C" fn(*const c_char, *const c_char, *const PamConv, *mut *mut c_void) -> c_int;
    type Step = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type End = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    let lib = unsafe { libc::dlopen(c"libpam.so.0".as_ptr(), libc::RTLD_NOW) };
    if lib.is_null() {
        bail!("PAM isn't available on this computer");
    }
    let sym = |n: &CStr| unsafe { libc::dlsym(lib, n.as_ptr()) };
    let (start, auth, acct, end) = (sym(c"pam_start"), sym(c"pam_authenticate"), sym(c"pam_acct_mgmt"), sym(c"pam_end"));
    if [start, auth, acct, end].iter().any(|p| p.is_null()) {
        bail!("PAM isn't available on this computer");
    }
    let (start, auth, acct, end): (Start, Step, Step, End) = unsafe { (std::mem::transmute(start), std::mem::transmute(auth), std::mem::transmute(acct), std::mem::transmute(end)) };
    let answers = Answers { user: CString::new(user)?, password: CString::new(password)? };
    let conv = PamConv { conv: converse, appdata: &answers as *const Answers as *mut c_void };
    let mut h: *mut c_void = std::ptr::null_mut();
    let r = unsafe { start(c"login".as_ptr(), answers.user.as_ptr(), &conv, &mut h) };
    if r != PAM_SUCCESS {
        bail!("PAM didn't start ({r})");
    }
    let mut r = unsafe { auth(h, 0) };
    if r == PAM_SUCCESS {
        r = unsafe { acct(h, 0) };
    }
    unsafe { end(h, r) };
    if r != PAM_SUCCESS {
        bail!("wrong user name or password");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xauthority_records() {
        let r = xauth_records(57, &[7; 16]);
        // The last record is the wildcard one: family, empty address, "57",
        // the cookie's name and the 16 bytes.
        let mut wild = vec![0xff, 0xff, 0, 0, 0, 2, b'5', b'7', 0, 18];
        wild.extend_from_slice(b"MIT-MAGIC-COOKIE-1");
        wild.extend_from_slice(&[0, 16]);
        wild.extend_from_slice(&[7; 16]);
        assert!(r.ends_with(&wild));
    }

    /// The virtual display only lets in programs that have its cookie.
    /// Needs Xvfb and xdpyinfo (skipped without them).
    #[test]
    fn the_virtual_display_needs_its_cookie() {
        use std::os::unix::fs::MetadataExt;
        let have = |p: &str| ["/usr/bin", "/bin", "/usr/local/bin"].iter().any(|d| Path::new(d).join(p).exists());
        if !have("Xvfb") || !have("xdpyinfo") {
            eprintln!("skipped: no Xvfb or xdpyinfo here");
            return;
        }
        let me = account(&whoami::username()).unwrap();
        let dir = std::env::temp_dir().join(format!("tether-xauth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let used = sockets();
        let n = (150..250).find(|n| !used.contains(n)).unwrap();
        let auth = write_cookie(&dir, n, &me).unwrap();
        let m = std::fs::metadata(&auth).unwrap();
        assert_eq!((m.mode() & 0o777, m.uid()), (0o600, me.uid));
        let mut x = Command::new("Xvfb")
            .args([format!(":{n}").as_str(), "-auth", &auth.to_string_lossy(), "-nolisten", "tcp", "-screen", "0", "320x200x24"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let t = Instant::now();
        while !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists() && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let info = |auth: Option<&Path>| {
            let mut c = Command::new("xdpyinfo");
            c.env("DISPLAY", format!(":{n}")).env("HOME", &dir).env_remove("XAUTHORITY").stdout(Stdio::null()).stderr(Stdio::null());
            if let Some(a) = auth {
                c.env("XAUTHORITY", a);
            }
            c.status().unwrap().success()
        };
        let without = info(None);
        let with = info(Some(&auth));
        let _ = x.kill();
        let _ = x.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!without, "a program without the cookie got in");
        assert!(with, "a program with the cookie was refused");
    }
}
