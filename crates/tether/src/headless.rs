//! Linux sessions for the system service, as in RustDesk.
//!
//! It follows the X display in front: the login screen (the greeter's
//! display and Xauthority) before anyone signs in, then their desktop.
//!
//! Linux headless (`allow-linux-headless`): when no desktop is running (a
//! server with no monitor, or nobody logged in), the person connecting signs
//! in with a Linux account here. The account is checked with PAM, then a
//! virtual X display (Xvfb) and that account's desktop session start, and the
//! session shares them. They keep running after the session, like a login.

use anyhow::{Result, bail};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The RustDesk option that turns it on.
pub const OPTION: &str = "allow-linux-headless";

/// The displays started here: (user, display number, Xvfb, desktop session).
static STARTED: Mutex<Vec<(String, u32, Child, Child)>> = Mutex::new(Vec::new());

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

/// Check `user` and `password` with PAM and start (or reuse) that account's
/// virtual desktop. Gives the display to share, like `:50`.
pub fn login(user: &str, password: &str) -> Result<String> {
    if user.is_empty() || user.len() > 64 || !user.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        bail!("wrong user name or password");
    }
    pam_check(user, password)?;
    let mut started = STARTED.lock().unwrap();
    // A desktop started for this account earlier and still running.
    started.retain_mut(|(_, _, x, s)| x.try_wait().ok().flatten().is_none() && s.try_wait().ok().flatten().is_none());
    if let Some((_, n, ..)) = started.iter().find(|s| s.0 == user) {
        return Ok(format!(":{n}"));
    }
    let pw = account(user)?;
    let used = sockets();
    let n = (50..100).find(|n| !used.contains(n)).ok_or_else(|| anyhow::anyhow!("no free display number"))?;
    let disp = format!(":{n}");
    let mut xvfb = Command::new("Xvfb");
    let mut xvfb = as_user(&mut xvfb, &pw)
        .args([&disp, "-screen", "0", "1920x1080x24", "-nolisten", "tcp", "+extension", "RANDR"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| anyhow::anyhow!("couldn't start a virtual display (is Xvfb installed?): {e}"))?;
    let sock = format!("/tmp/.X11-unix/X{n}");
    let t = Instant::now();
    while !Path::new(&sock).exists() {
        if t.elapsed() > Duration::from_secs(10) || xvfb.try_wait().ok().flatten().is_some() {
            let _ = xvfb.kill();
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
    cmd.env("DISPLAY", &disp).env("XDG_SESSION_TYPE", "x11").env("XDG_SESSION_CLASS", "user").current_dir(&pw.home);
    let runtime = format!("/run/user/{}", pw.uid);
    if Path::new(&runtime).is_dir() {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    let session = match cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(s) => s,
        Err(e) => {
            let _ = xvfb.kill();
            bail!("couldn't start the desktop session: {e}");
        }
    };
    tracing::info!("started a virtual desktop on {} for {user} ({exec})", &disp);
    started.push((user.to_string(), n, xvfb, session));
    Ok(disp)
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
