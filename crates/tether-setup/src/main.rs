//! Tether's Windows installer, in Rust.
//!
//! Built with the app inside it (`cargo xtask windows-installer`), it shows a
//! small window: install just for you (no administrator needed, in
//! `%LOCALAPPDATA%\Programs\Tether`) or for everyone (`Program Files\Tether`,
//! asks for administrator), an optional desktop shortcut, and, for everyone,
//! the Windows service for unattended access. It adds a Start menu shortcut
//! and an uninstaller listed in Settings › Apps. Upgrading over an earlier
//! version keeps your settings and restarts the service if it was running.
//!
//! Built without the app inside, it's that uninstaller (`uninstall.exe` in
//! the install folder).
//!
//! From the command line (all optional, any order, any case):
//!
//! ```text
//! tether-<version>-windows-x86_64-setup.exe [/S] [/ALLUSERS] [/DESKTOP] [/SERVICE] [/NORUN] [/D=folder]
//! uninstall.exe [/S]
//! ```
//!
//! `/S` installs or removes without any window (exit code 0 when it worked),
//! `/ALLUSERS` installs for everyone (run it as administrator), `/SERVICE`
//! also installs the service (implies `/ALLUSERS`), `/DESKTOP` adds the
//! desktop shortcut, `/NORUN` doesn't open Tether when the window closes and
//! `/D=` picks another folder.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;

#[cfg(windows)]
mod ops;
#[cfg(windows)]
mod ui;

/// The app and the uninstaller, compressed by build.rs (empty in the
/// uninstaller itself).
#[cfg_attr(not(windows), allow(dead_code))]
const APP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.z"));
#[cfg_attr(not(windows), allow(dead_code))]
const UNINSTALLER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/uninstall.z"));
/// Whether this build is the installer (it has the app inside).
pub const IS_INSTALLER: bool = cfg!(payload);
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg_attr(not(windows), allow(dead_code))]
const LICENSE: &str = include_str!("../../../LICENSE");

/// The app's name, and its settings file for a custom client: from a
/// `tether.cfg` next to this program (the installer's, or the installed
/// uninstaller's).
pub struct Brand {
    pub name: String,
    pub cfg: Option<String>,
}

impl Brand {
    pub fn read(dir: Option<&std::path::Path>) -> Result<Brand, String> {
        let plain = Brand { name: "Tether".into(), cfg: None };
        let Some(text) = dir.and_then(|d| std::fs::read_to_string(d.join("tether.cfg")).ok()) else {
            return Ok(plain);
        };
        let (cfg, _) = tether_proto::config::SignedProvision::open(&text).map_err(|e| format!("The tether.cfg next to the installer isn't a Tether settings file from a server ({e})."))?;
        let name = cfg.app_name.as_deref().map(clean_name).filter(|n| !n.is_empty()).unwrap_or(plain.name);
        Ok(Brand { name, cfg: Some(text) })
    }

    /// Its entry in Settings › Apps (a custom client's sits beside Tether's).
    pub fn key(&self) -> String {
        if self.cfg.is_none() {
            return "Tether".into();
        }
        let s: String = self.name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
        let s = s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
        format!("Tether-{}", if s.is_empty() { "custom" } else { &s })
    }
}

/// A name usable for a folder and a shortcut.
pub fn clean_name(name: &str) -> String {
    let s: String = name.chars().filter(|c| !c.is_control() && !"\\/:*?\"<>|".contains(*c)).collect();
    s.trim().trim_end_matches('.').trim().chars().take(60).collect()
}

/// This program's brand, read once.
#[cfg(windows)]
pub fn brand() -> &'static Brand {
    static B: std::sync::OnceLock<Brand> = std::sync::OnceLock::new();
    B.get_or_init(|| {
        let dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()));
        Brand::read(dir.as_deref()).unwrap_or_else(|e| {
            ui::message(&e, true);
            std::process::exit(2)
        })
    })
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Install {
    pub all_users: bool,
    pub desktop: bool,
    pub service: bool,
    pub dir: Option<PathBuf>,
    pub silent: bool,
    /// Open Tether when the window closes.
    pub open: bool,
    /// Set on the copy started as administrator: write any error to this
    /// file for the window that started it.
    pub result: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Install(Install),
    Uninstall {
        silent: bool,
        /// As for [`Install::result`].
        result: Option<PathBuf>,
    },
}

/// Reads the command line (without the program name).
pub fn parse(args: &[String], installer: bool) -> Result<Action, String> {
    let mut install = Install { open: true, ..Install::default() };
    let mut uninstall = !installer;
    for arg in args {
        let upper = arg.to_ascii_uppercase();
        let value = |prefix: &str| (upper.starts_with(prefix)).then(|| arg[prefix.len()..].trim_matches('"').to_string());
        match upper.as_str() {
            "/S" | "/SILENT" | "/VERYSILENT" | "/QUIET" => install.silent = true,
            "/ALLUSERS" => install.all_users = true,
            "/CURRENTUSER" => install.all_users = false,
            "/DESKTOP" => install.desktop = true,
            "/SERVICE" => {
                install.service = true;
                install.all_users = true;
            }
            "/NORUN" => install.open = false,
            "/UNINSTALL" => uninstall = true,
            _ => {
                if let Some(d) = value("/D=") {
                    install.dir = Some(PathBuf::from(d));
                } else if let Some(r) = value("/RESULT=") {
                    install.result = Some(PathBuf::from(r));
                } else {
                    return Err(format!("Unknown option: {arg}\n\n{USAGE}"));
                }
            }
        }
    }
    if uninstall {
        return Ok(Action::Uninstall { silent: install.silent, result: install.result });
    }
    if install.dir.as_ref().is_some_and(|d| !d.is_absolute() && !d.to_string_lossy().contains(':')) {
        return Err(format!("The folder after /D= has to be a full path, like /D=C:\\Apps\\Tether\n\n{USAGE}"));
    }
    Ok(Action::Install(install))
}

pub const USAGE: &str = "setup.exe [/S] [/ALLUSERS] [/DESKTOP] [/SERVICE] [/NORUN] [/D=folder]\nuninstall.exe [/S]";

/// The command line for the copy started as administrator.
pub fn elevated_args(i: &Install, result: &std::path::Path, installer: bool) -> String {
    let mut a = vec!["/S".to_string()];
    if installer {
        a.push("/ALLUSERS".into());
    }
    if i.desktop {
        a.push("/DESKTOP".into());
    }
    if i.service {
        a.push("/SERVICE".into());
    }
    if let Some(d) = &i.dir {
        a.push(quote(&format!("/D={}", d.display())));
    }
    a.push(quote(&format!("/RESULT={}", result.display())));
    a.join(" ")
}

/// Quotes one Windows command-line argument when it has spaces.
pub fn quote(arg: &str) -> String {
    if arg.contains([' ', '\t']) {
        format!("\"{arg}\"")
    } else {
        arg.to_string()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    miniz_oxide::inflate::decompress_to_vec(data).map_err(|e| format!("the installer is damaged ({e:?}); download it again"))
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match parse(&args, IS_INSTALLER) {
        Ok(Action::Install(i)) if i.silent => match ops::install(&i) {
            Ok(()) => 0,
            Err(e) => ops::report(i.result.as_deref(), &e),
        },
        Ok(Action::Install(i)) => ui::run(i),
        Ok(Action::Uninstall { silent, result }) => ops::uninstall_main(silent, result),
        Err(e) => {
            ui::message(&e, true);
            2
        }
    };
    std::process::exit(code);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("tether-setup is the Windows installer; build it for Windows with `cargo xtask windows-installer`.");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reads_the_command_line() {
        let Ok(Action::Install(i)) = parse(&args(&["/s", "/Service", "/D=C:\\Apps\\Tether"]), true) else { panic!() };
        assert!(i.silent && i.service && i.all_users && i.open && !i.desktop);
        assert_eq!(i.dir, Some(PathBuf::from("C:\\Apps\\Tether")));
        assert!(matches!(parse(&args(&[]), false), Ok(Action::Uninstall { silent: false, .. })));
        assert!(matches!(parse(&args(&["/S"]), false), Ok(Action::Uninstall { silent: true, .. })));
        assert!(parse(&args(&["/what"]), true).is_err());
        assert!(parse(&args(&["/D=relative"]), true).is_err());
    }

    #[test]
    fn passes_choices_to_the_administrator_copy() {
        let i = Install { all_users: true, desktop: true, dir: Some("C:\\My Apps\\Tether".into()), ..Install::default() };
        let line = elevated_args(&i, std::path::Path::new("C:\\Temp\\r.txt"), true);
        assert_eq!(line, "/S /ALLUSERS /DESKTOP \"/D=C:\\My Apps\\Tether\" /RESULT=C:\\Temp\\r.txt");
        let parsed: Vec<String> = vec!["/S".into(), "/ALLUSERS".into(), "/DESKTOP".into(), "/D=C:\\My Apps\\Tether".into()];
        let Ok(Action::Install(back)) = parse(&parsed, true) else { panic!() };
        assert_eq!(back.dir, i.dir);
    }

    #[test]
    fn names_custom_clients() {
        assert_eq!(clean_name(" Acme: \"Remote\"/Help. "), "Acme RemoteHelp");
        let plain = Brand { name: "Tether".into(), cfg: None };
        assert_eq!(plain.key(), "Tether");
        let custom = Brand { name: "Acme Remote".into(), cfg: Some(String::new()) };
        assert_eq!(custom.key(), "Tether-acme-remote");
        let dir = std::env::temp_dir().join(format!("tether-setup-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(Brand::read(Some(&dir)).unwrap().name, "Tether");
        std::fs::write(dir.join("tether.cfg"), "not signed").unwrap();
        assert!(Brand::read(Some(&dir)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn inflates_what_build_rs_deflates() {
        let data = b"tether tether tether".repeat(100);
        let z = miniz_oxide::deflate::compress_to_vec(&data, 9);
        assert_eq!(inflate(&z).unwrap(), data);
        assert!(inflate(b"not deflate data at all").is_err());
    }
}
