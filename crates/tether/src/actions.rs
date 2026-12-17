//! Lock, restart, log out and Ctrl+Alt+Del, asked for by the controller.
//!
//! `TETHER_TEST_NO_REBOOT=1` makes restart and log out only log what they
//! would do, for tests.

use anyhow::{anyhow, bail, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use tether_proto::msg::RemoteAction;
use tracing::info;

/// Set when this process was started by the system service (`host --service`).
pub static AS_SERVICE: AtomicBool = AtomicBool::new(false);

fn stubbed() -> bool {
    std::env::var("TETHER_TEST_NO_REBOOT").is_ok_and(|v| v == "1")
}

pub fn name(a: RemoteAction) -> &'static str {
    match a {
        RemoteAction::CtrlAltDel => "ctrl_alt_del",
        RemoteAction::LockScreen => "lock",
        RemoteAction::Restart => "restart",
        RemoteAction::LogOut => "log_out",
        RemoteAction::PrivacyOn => "privacy_on",
        RemoteAction::PrivacyOff => "privacy_off",
    }
}

/// What the host should do with Ctrl+Alt+Del: the real secure attention
/// sequence (Windows service), or the key combination typed like any other.
pub fn ctrl_alt_del_is_sas() -> bool {
    cfg!(windows) && AS_SERVICE.load(Ordering::Relaxed)
}

/// Run an action. Blocking; call it off the async loop.
pub fn run(a: RemoteAction) -> Result<()> {
    match a {
        RemoteAction::LockScreen => lock(),
        RemoteAction::Restart => {
            if stubbed() {
                info!("TETHER_TEST_NO_REBOOT: would restart this computer now");
                return Ok(());
            }
            restart()
        }
        RemoteAction::LogOut => {
            if stubbed() {
                info!("TETHER_TEST_NO_REBOOT: would log out now");
                return Ok(());
            }
            log_out()
        }
        RemoteAction::CtrlAltDel => ctrl_alt_del(),
        RemoteAction::PrivacyOn | RemoteAction::PrivacyOff => bail!("not an action"),
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn cmd(prog: &str, args: &[&str]) -> Result<()> {
    let out = std::process::Command::new(prog).args(args).output().map_err(|e| anyhow!("{prog}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    bail!("{prog} {}: {}", args.join(" "), if err.is_empty() { out.status.to_string() } else { err })
}

#[cfg(target_os = "linux")]
fn lock() -> Result<()> {
    // The session's own lock first, then what desktops offer.
    let session = std::env::var("XDG_SESSION_ID").ok();
    let tries: Vec<(&str, Vec<&str>)> = vec![
        ("loginctl", session.as_deref().map(|s| vec!["lock-session", s]).unwrap_or_else(|| vec!["lock-session"])),
        ("xdg-screensaver", vec!["lock"]),
        ("dm-tool", vec!["lock"]),
        ("loginctl", vec!["lock-sessions"]),
    ];
    let mut first = None;
    for (p, a) in tries {
        match cmd(p, &a) {
            Ok(()) => {
                info!("locked the screen with {p}");
                return Ok(());
            }
            Err(e) => {
                first.get_or_insert(e);
            }
        }
    }
    Err(anyhow!("can't lock the screen ({})", first.map(|e| e.to_string()).unwrap_or_default()))
}

#[cfg(target_os = "linux")]
fn restart() -> Result<()> {
    info!("restarting this computer (asked by the controller)");
    cmd("systemctl", &["reboot"])
}

#[cfg(target_os = "linux")]
fn log_out() -> Result<()> {
    match std::env::var("XDG_SESSION_ID") {
        Ok(s) => cmd("loginctl", &["terminate-session", &s]),
        Err(_) => cmd("loginctl", &["terminate-user", &whoami::username()]),
    }
}

#[cfg(target_os = "linux")]
fn ctrl_alt_del() -> Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn lock() -> Result<()> {
    // Control+Command+Q, the system's own lock shortcut.
    cmd("osascript", &["-e", "tell application \"System Events\" to keystroke \"q\" using {control down, command down}"])
}

#[cfg(target_os = "macos")]
fn restart() -> Result<()> {
    info!("restarting this computer (asked by the controller)");
    cmd("osascript", &["-e", "tell application \"System Events\" to restart"])
}

#[cfg(target_os = "macos")]
fn log_out() -> Result<()> {
    cmd("osascript", &["-e", "tell application \"System Events\" to log out"])
}

#[cfg(target_os = "macos")]
fn ctrl_alt_del() -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn lock() -> Result<()> {
    unsafe { windows::Win32::System::Shutdown::LockWorkStation() }.map_err(|e| anyhow!("can't lock: {e}"))
}

#[cfg(windows)]
fn shutdown_privilege() {
    use windows::Win32::{
        Foundation::{CloseHandle, HANDLE, LUID},
        Security::{AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
            return;
        }
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(None, windows::core::w!("SeShutdownPrivilege"), &mut luid).is_ok() {
            let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
            let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
        }
        let _ = CloseHandle(token);
    }
}

#[cfg(windows)]
fn restart() -> Result<()> {
    use windows::Win32::System::Shutdown::{ExitWindowsEx, EWX_FORCEIFHUNG, EWX_REBOOT, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OTHER};
    info!("restarting this computer (asked by the controller)");
    shutdown_privilege();
    unsafe { ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_FLAG_PLANNED) }
        .map_err(|e| anyhow!("can't restart: {e}"))
}

#[cfg(windows)]
fn log_out() -> Result<()> {
    use windows::Win32::System::Shutdown::{ExitWindowsEx, EWX_FORCEIFHUNG, EWX_LOGOFF, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OTHER};
    unsafe { ExitWindowsEx(EWX_LOGOFF | EWX_FORCEIFHUNG, SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_FLAG_PLANNED) }
        .map_err(|e| anyhow!("can't log out: {e}"))
}

/// The real Ctrl+Alt+Del: SendSAS from sas.dll. Windows only lets a service
/// (or a process it starts as SYSTEM, like ours) do this, and only with the
/// SoftwareSASGeneration policy the service install sets.
#[cfg(windows)]
fn ctrl_alt_del() -> Result<()> {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    if !AS_SERVICE.load(Ordering::Relaxed) {
        bail!("Ctrl+Alt+Del needs Tether to run as a service on that computer; the keys were sent instead");
    }
    unsafe {
        let lib = LoadLibraryW(windows::core::w!("sas.dll")).map_err(|e| anyhow!("sas.dll: {e}"))?;
        let f = GetProcAddress(lib, windows::core::s!("SendSAS")).ok_or_else(|| anyhow!("SendSAS is missing"))?;
        let send: extern "system" fn(i32) = std::mem::transmute(f);
        send(0);
    }
    info!("sent Ctrl+Alt+Del");
    Ok(())
}
