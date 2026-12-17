//! Share this computer without the window, from the moment you log in (or
//! the computer starts): `tether service install|uninstall|start|stop|status`.
//!
//! - Linux: a systemd user unit (`~/.config/systemd/user/tether.service`)
//!   that runs `tether host --service` in your login session, where the X11
//!   display is. `--system` writes a system unit instead, for a computer that
//!   logs in to X11 by itself (see `systemd_unit`).
//! - macOS: a LaunchAgent (`~/Library/LaunchAgents/app.tether.host.plist`).
//!   Screen capture needs the logged-in session, so it is an agent, not a
//!   daemon.
//! - Windows: a Windows service ("Tether", LocalSystem) that starts
//!   `tether host --service` in the session at the console and starts it
//!   again when that changes (see `win`).
//!
//! The service and the app share the same settings, so the computer keeps
//! its ID. When the app opens, the service's host steps aside (see
//! `hostlock`) and takes over again once the app is closed.

use anyhow::{bail, Context, Result};
#[cfg(not(windows))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(not(windows))]
use std::process::Command;

pub const USAGE: &str = "usage: tether service install [--system [--user <name>]] [--print] | uninstall | start | stop | status";

/// What the system knows about the service.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Status {
    pub installed: bool,
    pub running: bool,
    /// Where it is installed (unit or plist file, or the service name).
    pub location: String,
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.installed {
            return write!(f, "not installed");
        }
        write!(f, "installed ({}), {}", self.location, if self.running { "running" } else { "not running" })
    }
}

/// `tether service ...`
pub fn cli(args: &[String]) -> Result<()> {
    let has = |f: &str| args.iter().any(|a| a == f);
    match args.first().map(String::as_str) {
        Some("install") => {
            #[cfg(target_os = "linux")]
            let system = if has("--system") {
                let user = args.iter().position(|a| a == "--user").and_then(|i| args.get(i + 1)).cloned();
                Some(linux::system_user(user)?)
            } else {
                None
            };
            if has("--print") {
                #[cfg(target_os = "linux")]
                print!("{}", systemd_unit(&exe()?, config_dir_env().as_deref(), system.as_ref()));
                #[cfg(target_os = "macos")]
                print!("{}", launchd_plist(&exe()?, config_dir_env().as_deref(), &mac::log_dir()));
                #[cfg(windows)]
                println!("{}", win::command_line(&exe()?, &crate::config::dir()));
                return Ok(());
            }
            #[cfg(target_os = "linux")]
            let msg = linux::install(system.as_ref())?;
            #[cfg(not(target_os = "linux"))]
            let msg = install()?;
            println!("{msg}");
        }
        Some("uninstall") => println!("{}", uninstall()?),
        Some("start") => println!("{}", start()?),
        Some("stop") => println!("{}", stop()?),
        Some("status") => println!("{}", status()),
        #[cfg(windows)]
        Some("run") => win::run()?,
        _ => bail!(USAGE),
    }
    Ok(())
}

fn exe() -> Result<PathBuf> {
    let p = std::env::current_exe().context("can't find this program's path")?;
    Ok(std::fs::canonicalize(&p).unwrap_or(p))
}

/// A settings folder chosen with TETHER_CONFIG_DIR goes into the service too.
#[cfg(not(windows))]
fn config_dir_env() -> Option<PathBuf> {
    std::env::var_os("TETHER_CONFIG_DIR").map(PathBuf::from)
}

/// Install for the current user and start it.
pub fn install() -> Result<String> {
    #[cfg(target_os = "linux")]
    return linux::install(None);
    #[cfg(target_os = "macos")]
    return mac::install();
    #[cfg(windows)]
    return win::install();
    #[allow(unreachable_code)]
    {
        bail!("installing a service isn't supported on this system")
    }
}

pub fn uninstall() -> Result<String> {
    #[cfg(target_os = "linux")]
    return linux::uninstall();
    #[cfg(target_os = "macos")]
    return mac::uninstall();
    #[cfg(windows)]
    return win::uninstall();
    #[allow(unreachable_code)]
    {
        bail!("not supported on this system")
    }
}

pub fn start() -> Result<String> {
    #[cfg(target_os = "linux")]
    return linux::start(true);
    #[cfg(target_os = "macos")]
    return mac::start();
    #[cfg(windows)]
    return win::start();
    #[allow(unreachable_code)]
    {
        bail!("not supported on this system")
    }
}

pub fn stop() -> Result<String> {
    #[cfg(target_os = "linux")]
    return linux::start(false);
    #[cfg(target_os = "macos")]
    return mac::stop();
    #[cfg(windows)]
    return win::stop();
    #[allow(unreachable_code)]
    {
        bail!("not supported on this system")
    }
}

pub fn status() -> Status {
    #[cfg(target_os = "linux")]
    return linux::status();
    #[cfg(target_os = "macos")]
    return mac::status();
    #[cfg(windows)]
    return win::status();
    #[allow(unreachable_code)]
    Status::default()
}

/// Run `tether service <what>` as administrator (Windows: the UAC prompt)
/// and wait for it.
#[cfg(windows)]
pub fn run_elevated(what: &str) -> Result<()> {
    let exe = exe()?;
    let ps = format!(
        "$p = Start-Process -FilePath '{}' -ArgumentList 'service','{}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
        exe.display().to_string().replace('\'', "''"),
        what
    );
    let st = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .creation_flags_hidden()
        .status()
        .context("can't start PowerShell")?;
    if !st.success() {
        bail!("the change was cancelled or failed");
    }
    Ok(())
}

#[cfg(windows)]
trait HiddenWindow {
    fn creation_flags_hidden(&mut self) -> &mut Self;
}

#[cfg(windows)]
impl HiddenWindow for std::process::Command {
    fn creation_flags_hidden(&mut self) -> &mut Self {
        use std::os::windows::process::CommandExt;
        self.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
    }
}

// --- file contents (generated on every system so they can be tested) ------

/// A systemd value in double quotes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn systemd_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))
}

/// For a system unit: the account whose X11 session is shared.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct SystemUser {
    pub name: String,
    pub home: PathBuf,
    pub display: String,
}

/// The systemd unit. Without `system` it is a user unit: it runs in your
/// login session, which is where the X11 display and its cookie are, so it
/// shares the screen you see once you've logged in. With `system` it is a
/// system unit that runs as that user on display `:0` with their
/// `~/.Xauthority`: that works for a computer that logs in to an X11 session
/// by itself (auto-login), not for the login screen or for Wayland.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn systemd_unit(exe: &std::path::Path, config_dir: Option<&std::path::Path>, system: Option<&SystemUser>) -> String {
    let mut s = String::from("[Unit]\nDescription=Tether remote desktop host (shares this screen for unattended access)\n");
    s.push_str("Documentation=https://github.com/p1e2r/tether\n");
    if system.is_some() {
        s.push_str("Wants=network-online.target\nAfter=network-online.target display-manager.service\n");
    } else {
        s.push_str("After=graphical-session.target\n");
    }
    s.push_str("\n[Service]\nType=simple\n");
    if let Some(u) = system {
        s.push_str(&format!("User={}\n", u.name));
        s.push_str(&format!("Environment={}\n", systemd_quote(&format!("HOME={}", u.home.display()))));
        s.push_str(&format!("Environment={}\n", systemd_quote(&format!("DISPLAY={}", u.display))));
        s.push_str(&format!("Environment={}\n", systemd_quote(&format!("XAUTHORITY={}/.Xauthority", u.home.display().to_string().trim_end_matches('/')))));
        // The user's sound server (for sending sound); %U is that user's id.
        s.push_str("Environment=XDG_RUNTIME_DIR=/run/user/%U\n");
    }
    if let Some(d) = config_dir {
        s.push_str(&format!("Environment={}\n", systemd_quote(&format!("TETHER_CONFIG_DIR={}", d.display()))));
    }
    s.push_str(&format!("ExecStart={} host --service\n", systemd_quote(&exe.display().to_string())));
    s.push_str("Restart=always\nRestartSec=3\n");
    s.push_str(&format!("\n[Install]\nWantedBy={}\n", if system.is_some() { "graphical.target" } else { "default.target" }));
    s
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The macOS LaunchAgent. It runs in the logged-in (Aqua) session, which is
/// what screen capture needs, and starts again if it stops.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn launchd_plist(exe: &std::path::Path, config_dir: Option<&std::path::Path>, log_dir: &std::path::Path) -> String {
    let mut env = String::new();
    if let Some(d) = config_dir {
        env = format!(
            "    <key>EnvironmentVariables</key>\n    <dict>\n        <key>TETHER_CONFIG_DIR</key>\n        <string>{}</string>\n    </dict>\n",
            xml_escape(&d.display().to_string())
        );
    }
    let log = xml_escape(&log_dir.join("host.log").display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>host</string>
        <string>--service</string>
    </array>
{env}    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        label = MAC_LABEL,
        exe = xml_escape(&exe.display().to_string()),
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const LINUX_UNIT: &str = "tether.service";
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MAC_LABEL: &str = "app.tether.host";

#[cfg(not(windows))]
fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("can't run {cmd}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("{cmd} {}: {}", args.join(" "), if err.is_empty() { format!("{}", out.status) } else { err });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(not(windows))]
fn write_file(path: &Path, body: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("can't make {}", d.display()))?;
    }
    std::fs::write(path, body).with_context(|| format!("can't write {}", path.display()))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    fn user_unit_path() -> PathBuf {
        let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".config"));
        base.join("systemd/user").join(LINUX_UNIT)
    }

    fn system_unit_path() -> PathBuf {
        PathBuf::from("/etc/systemd/system").join(LINUX_UNIT)
    }

    /// The account for a system unit: the one named, else the one that ran
    /// sudo, else this one. Its home folder comes from /etc/passwd.
    pub fn system_user(name: Option<String>) -> Result<SystemUser> {
        let name = name.or_else(|| std::env::var("SUDO_USER").ok()).unwrap_or_else(whoami::username);
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let home = passwd
            .lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .find(|f| f.len() >= 6 && f[0] == name)
            .map(|f| PathBuf::from(f[5]))
            .with_context(|| format!("no account named {name}"))?;
        Ok(SystemUser { name, home, display: std::env::var("DISPLAY").ok().filter(|d| !d.is_empty()).unwrap_or_else(|| ":0".into()) })
    }

    pub fn install(system: Option<&SystemUser>) -> Result<String> {
        let exe = exe()?;
        // A system unit runs as that account, which reads its own settings.
        let unit = systemd_unit(&exe, config_dir_env().as_deref(), system);
        if system.is_some() {
            let path = system_unit_path();
            write_file(&path, &unit).context("a system unit needs root (sudo)")?;
            run("systemctl", &["daemon-reload"])?;
            run("systemctl", &["enable", "--now", LINUX_UNIT])?;
            return Ok(format!("installed {} and started it", path.display()));
        }
        let path = user_unit_path();
        write_file(&path, &unit)?;
        run("systemctl", &["--user", "daemon-reload"]).context("wrote the unit, but systemd's user manager isn't reachable")?;
        run("systemctl", &["--user", "enable", "--now", LINUX_UNIT])?;
        Ok(format!("installed {} and started it; it starts whenever you log in", path.display()))
    }

    pub fn uninstall() -> Result<String> {
        let mut done = Vec::new();
        let user = user_unit_path();
        if user.exists() {
            let _ = run("systemctl", &["--user", "disable", "--now", LINUX_UNIT]);
            std::fs::remove_file(&user)?;
            let _ = run("systemctl", &["--user", "daemon-reload"]);
            done.push(user.display().to_string());
        }
        let sys = system_unit_path();
        if sys.exists() {
            run("systemctl", &["disable", "--now", LINUX_UNIT])?;
            std::fs::remove_file(&sys).context("removing the system unit needs root (sudo)")?;
            let _ = run("systemctl", &["daemon-reload"]);
            done.push(sys.display().to_string());
        }
        Ok(if done.is_empty() { "the service wasn't installed".into() } else { format!("removed {}", done.join(" and ")) })
    }

    fn scope() -> Option<bool> {
        if user_unit_path().exists() {
            Some(true)
        } else if system_unit_path().exists() {
            Some(false)
        } else {
            None
        }
    }

    pub fn start(on: bool) -> Result<String> {
        let verb = if on { "start" } else { "stop" };
        match scope() {
            Some(true) => run("systemctl", &["--user", verb, LINUX_UNIT])?,
            Some(false) => run("systemctl", &[verb, LINUX_UNIT])?,
            None => bail!("the service isn't installed (tether service install)"),
        };
        Ok(format!("{}", status()))
    }

    pub fn status() -> Status {
        let Some(user) = scope() else { return Status::default() };
        let mut args = vec!["is-active", "--quiet", LINUX_UNIT];
        if user {
            args.insert(0, "--user");
        }
        let running = Command::new("systemctl").args(&args).status().is_ok_and(|s| s.success());
        let location = if user { user_unit_path() } else { system_unit_path() }.display().to_string();
        Status { installed: true, running, location }
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;

    fn plist_path() -> PathBuf {
        dirs::home_dir().unwrap_or_default().join("Library/LaunchAgents").join(format!("{MAC_LABEL}.plist"))
    }

    pub fn log_dir() -> PathBuf {
        dirs::home_dir().unwrap_or_default().join("Library/Logs/Tether")
    }

    fn domain() -> Result<String> {
        Ok(format!("gui/{}", run("id", &["-u"])?.trim()))
    }

    pub fn install() -> Result<String> {
        let path = plist_path();
        let _ = std::fs::create_dir_all(log_dir());
        write_file(&path, &launchd_plist(&exe()?, config_dir_env().as_deref(), &log_dir()))?;
        let d = domain()?;
        let _ = run("launchctl", &["bootout", &format!("{d}/{MAC_LABEL}")]);
        run("launchctl", &["bootstrap", &d, &path.display().to_string()])?;
        Ok(format!("installed {} and started it; it starts whenever you log in", path.display()))
    }

    pub fn uninstall() -> Result<String> {
        let path = plist_path();
        if !path.exists() {
            return Ok("the service wasn't installed".into());
        }
        let _ = run("launchctl", &["bootout", &format!("{}/{MAC_LABEL}", domain()?)]);
        std::fs::remove_file(&path)?;
        Ok(format!("removed {}", path.display()))
    }

    pub fn start() -> Result<String> {
        let path = plist_path();
        if !path.exists() {
            bail!("the service isn't installed (tether service install)");
        }
        let d = domain()?;
        let _ = run("launchctl", &["bootstrap", &d, &path.display().to_string()]);
        run("launchctl", &["kickstart", &format!("{d}/{MAC_LABEL}")])?;
        Ok(format!("{}", status()))
    }

    pub fn stop() -> Result<String> {
        // KeepAlive would start it again, so unload it until the next login.
        run("launchctl", &["bootout", &format!("{}/{MAC_LABEL}", domain()?)])?;
        Ok(format!("{}", status()))
    }

    pub fn status() -> Status {
        let path = plist_path();
        if !path.exists() {
            return Status::default();
        }
        let running = domain()
            .and_then(|d| run("launchctl", &["print", &format!("{d}/{MAC_LABEL}")]))
            .is_ok_and(|o| o.contains("state = running"));
        Status { installed: true, running, location: path.display().to_string() }
    }
}

/// The Windows service. A service runs in session 0, which can't see the
/// desktop, so it starts `tether host --service` in the session at the
/// console, as LocalSystem with that session's ID (so the host can also
/// press Ctrl+Alt+Del with SendSAS), on the `winsta0\default` desktop, and
/// starts it again whenever it exits or the console session changes.
#[cfg(windows)]
pub mod win {
    use super::*;
    use std::{ffi::OsString, os::windows::ffi::OsStrExt, path::Path, sync::mpsc, time::Duration};
    use windows::{
        core::{PCWSTR, PWSTR},
        Win32::{
            Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT},
            Security::{DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, TOKEN_ALL_ACCESS},
            System::{
                RemoteDesktop::WTSGetActiveConsoleSessionId,
                Threading::{
                    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
                    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
                },
            },
        },
    };
    use windows_service::{
        define_windows_service,
        service::{
            ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType,
            ServiceState, ServiceStatus, ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    pub const NAME: &str = "Tether";

    pub fn command_line(exe: &Path, config_dir: &Path) -> String {
        format!("\"{}\" service run --config-dir \"{}\"", exe.display(), config_dir.display())
    }

    fn manager(create: bool) -> Result<ServiceManager> {
        let access = if create { ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE } else { ServiceManagerAccess::CONNECT };
        ServiceManager::local_computer(None::<&str>, access).context("can't open the service manager (run as administrator)")
    }

    pub fn install() -> Result<String> {
        let m = manager(true)?;
        let info = ServiceInfo {
            name: OsString::from(NAME),
            display_name: OsString::from("Tether remote desktop"),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe()?,
            // The app's settings folder, so the computer keeps its ID.
            launch_arguments: vec!["service".into(), "run".into(), "--config-dir".into(), crate::config::dir().into_os_string()],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
        let svc = match m.open_service(NAME, access) {
            Ok(s) => {
                s.change_config(&info).context("can't update the service")?;
                s
            }
            Err(_) => m.create_service(&info, access).context("can't create the service (run as administrator)")?,
        };
        let _ = svc.set_description("Shares this computer for unattended access with Tether.");
        // Let services (and the host the service starts) press Ctrl+Alt+Del.
        let _ = std::process::Command::new("reg")
            .args(["add", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "/v", "SoftwareSASGeneration", "/t", "REG_DWORD", "/d", "3", "/f"])
            .creation_flags_hidden()
            .status();
        let _ = svc.start::<&str>(&[]);
        Ok(format!("installed the {NAME} service and started it"))
    }

    pub fn uninstall() -> Result<String> {
        let m = manager(false)?;
        let Ok(svc) = m.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) else {
            return Ok("the service wasn't installed".into());
        };
        let _ = svc.stop();
        svc.delete().context("can't remove the service (run as administrator)")?;
        Ok(format!("removed the {NAME} service"))
    }

    pub fn start() -> Result<String> {
        let svc = manager(false)?.open_service(NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS).context("the service isn't installed")?;
        svc.start::<&str>(&[]).context("can't start the service")?;
        Ok(format!("{}", status()))
    }

    pub fn stop() -> Result<String> {
        let svc = manager(false)?.open_service(NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS).context("the service isn't installed")?;
        svc.stop().context("can't stop the service")?;
        Ok(format!("{}", status()))
    }

    pub fn status() -> Status {
        let Ok(m) = manager(false) else { return Status::default() };
        let Ok(svc) = m.open_service(NAME, ServiceAccess::QUERY_STATUS) else { return Status::default() };
        let running = svc.query_status().is_ok_and(|s| s.current_state == ServiceState::Running);
        Status { installed: true, running, location: format!("Windows service \"{NAME}\"") }
    }

    define_windows_service!(ffi_service_main, service_main);

    /// `tether service run`: called by the service manager.
    pub fn run() -> Result<()> {
        service_dispatcher::start(NAME, ffi_service_main).context("not started by the service manager")?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            tracing::warn!("service: {e:#}");
        }
    }

    fn config_dir() -> PathBuf {
        let a: Vec<String> = std::env::args().collect();
        a.iter().position(|x| x == "--config-dir").and_then(|i| a.get(i + 1)).map(PathBuf::from).unwrap_or_else(crate::config::dir)
    }

    fn run_service() -> Result<()> {
        let (stop_tx, stop_rx) = mpsc::channel();
        let handler = move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let h = service_control_handler::register(NAME, handler)?;
        let status = |state, accept| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        };
        h.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN))?;
        let dir = config_dir();
        let mut child: Option<(HANDLE, u32)> = None;
        let mut last_spawn: Option<std::time::Instant> = None;
        loop {
            if stop_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                break;
            }
            let session = unsafe { WTSGetActiveConsoleSessionId() };
            let alive = child.is_some_and(|(p, s)| s == session && unsafe { WaitForSingleObject(p, 0) } == WAIT_TIMEOUT);
            if alive {
                continue;
            }
            if let Some((p, _)) = child.take() {
                end(p);
            }
            if session == u32::MAX || last_spawn.is_some_and(|t| t.elapsed() < Duration::from_secs(3)) {
                continue;
            }
            last_spawn = Some(std::time::Instant::now());
            match spawn_in_session(session, &dir) {
                Ok(p) => child = Some((p, session)),
                Err(e) => tracing::warn!("service: can't start the host in session {session}: {e:#}"),
            }
        }
        if let Some((p, _)) = child.take() {
            end(p);
        }
        h.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        Ok(())
    }

    fn end(p: HANDLE) {
        unsafe {
            let _ = TerminateProcess(p, 0);
            let _ = CloseHandle(p);
        }
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn spawn_in_session(session: u32, dir: &Path) -> Result<HANDLE> {
        let exe = exe()?;
        let exe_w = wide(exe.as_os_str());
        let mut cmd = wide(OsString::from(format!("\"{}\" host --service", exe.display())).as_os_str());
        let mut desktop = wide(OsString::from("winsta0\\default").as_os_str());
        // This process's environment, plus the settings folder.
        let mut env: Vec<u16> = Vec::new();
        for (k, v) in std::env::vars_os() {
            if k.eq_ignore_ascii_case("TETHER_CONFIG_DIR") {
                continue;
            }
            let mut kv = k.clone();
            kv.push("=");
            kv.push(&v);
            env.extend(kv.encode_wide());
            env.push(0);
        }
        let mut kv = OsString::from("TETHER_CONFIG_DIR=");
        kv.push(dir.as_os_str());
        env.extend(kv.encode_wide());
        env.extend([0, 0]);
        unsafe {
            let mut tok = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut tok)?;
            let mut dup = HANDLE::default();
            let r = DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, &mut dup);
            let _ = CloseHandle(tok);
            r?;
            let r = (|| -> Result<HANDLE> {
                SetTokenInformation(dup, TokenSessionId, &session as *const u32 as *const _, 4)?;
                let si = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, lpDesktop: PWSTR(desktop.as_mut_ptr()), ..Default::default() };
                let mut pi = PROCESS_INFORMATION::default();
                CreateProcessAsUserW(
                    Some(dup),
                    PCWSTR(exe_w.as_ptr()),
                    Some(PWSTR(cmd.as_mut_ptr())),
                    None,
                    None,
                    false,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    Some(env.as_ptr() as *const _),
                    PCWSTR::null(),
                    &si,
                    &mut pi,
                )?;
                let _ = CloseHandle(pi.hThread);
                Ok(pi.hProcess)
            })();
            let _ = CloseHandle(dup);
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_and_plist() {
        let exe = std::path::Path::new("/opt/Tether app/tether");
        let u = systemd_unit(exe, None, None);
        assert!(u.contains("ExecStart=\"/opt/Tether app/tether\" host --service\n"));
        assert!(u.contains("WantedBy=default.target") && !u.contains("User="));
        let su = SystemUser { name: "ann".into(), home: "/home/ann".into(), display: ":0".into() };
        let s = systemd_unit(exe, Some(std::path::Path::new("/srv/te%ther")), Some(&su));
        assert!(s.contains("User=ann\n") && s.contains("Environment=\"XAUTHORITY=/home/ann/.Xauthority\"") && s.contains("XDG_RUNTIME_DIR=/run/user/%U") && s.contains("WantedBy=graphical.target"));
        assert!(s.contains("Environment=\"TETHER_CONFIG_DIR=/srv/te%%ther\""), "% is escaped for systemd");
        let p = launchd_plist(std::path::Path::new("/Applications/A&B.app/Contents/MacOS/tether"), None, std::path::Path::new("/tmp/logs"));
        assert!(p.contains("<string>/Applications/A&amp;B.app/Contents/MacOS/tether</string>"));
        assert!(p.contains("<string>app.tether.host</string>") && p.contains("<key>KeepAlive</key>"));
        // Kept for checking with plutil / plistlib outside the test.
        let _ = std::fs::write(std::env::temp_dir().join("tether-test.plist"), launchd_plist(std::path::Path::new("/Applications/Tether.app/Contents/MacOS/tether"), Some(std::path::Path::new("/tmp/a b")), std::path::Path::new("/Users/x/Library/Logs/Tether")));
    }
}
