//! What the installer and uninstaller change on the computer: files,
//! shortcuts, the Settings › Apps entry and the Windows service.

use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use windows::core::{Interface, GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_ProgramFiles, FOLDERID_Programs, FOLDERID_PublicDesktop, FOLDERID_UserProgramFiles, IShellLinkW, IsUserAnAdmin,
    SHGetKnownFolderPath, ShellExecuteExW, ShellLink, KF_FLAG_CREATE, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

use crate::{brand, inflate, Install, APP, LICENSE, UNINSTALLER, VERSION};

fn uninstall_key() -> String {
    format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{}", brand().key())
}
const SERVICE: &str = "Tether";
const NO_WINDOW: u32 = 0x0800_0000;

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

fn known(id: &GUID) -> Result<PathBuf, String> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_CREATE, None).map_err(|e| format!("can't find a Windows folder: {e}"))?;
        let path = PathBuf::from(p.to_string().unwrap_or_default());
        CoTaskMemFree(Some(p.0 as _));
        Ok(path)
    }
}

/// Where an install for everyone, or for you, goes.
pub struct Places {
    pub dir: PathBuf,
    pub start_menu: PathBuf,
    pub desktop: PathBuf,
}

impl Places {
    pub fn new(all_users: bool, dir: Option<&Path>) -> Result<Places, String> {
        let (programs, start, desktop) = if all_users {
            (&FOLDERID_ProgramFiles, &FOLDERID_CommonPrograms, &FOLDERID_PublicDesktop)
        } else {
            (&FOLDERID_UserProgramFiles, &FOLDERID_Programs, &FOLDERID_Desktop)
        };
        Ok(Places {
            dir: match dir {
                Some(d) => d.to_path_buf(),
                None => known(programs)?.join(&brand().name),
            },
            start_menu: known(start)?.join(format!("{}.lnk", brand().name)),
            desktop: known(desktop)?.join(format!("{}.lnk", brand().name)),
        })
    }
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Path::new(&root).join("System32").join(exe)
}

/// Runs a program without a console window; true when it succeeded.
fn quiet(program: &Path, args: &[&OsStr]) -> bool {
    Command::new(program).args(args).creation_flags(NO_WINDOW).status().map(|s| s.success()).unwrap_or(false)
}

fn sc(args: &[&str]) -> bool {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    quiet(&system32("sc.exe"), &args)
}

fn service_running() -> bool {
    Command::new(system32("sc.exe"))
        .args(["query", SERVICE])
        .creation_flags(NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false)
}

fn service_exists() -> bool {
    sc(&["query", SERVICE])
}

/// Stops the service and waits (up to 15 seconds) until it has stopped, so
/// its tether.exe can be replaced or removed.
fn stop_service() {
    if !sc(&["stop", SERVICE]) {
        return;
    }
    for _ in 0..30 {
        if !service_running() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Closes every running Tether (the app, or `tether host`).
fn close_tether() {
    quiet(&system32("taskkill.exe"), &[OsStr::new("/F"), OsStr::new("/IM"), OsStr::new("tether.exe")]);
}

/// Writes a file; when it's in use (Tether is open), closes Tether and tries
/// again for a few seconds.
fn put(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut closed = false;
    for _ in 0..20 {
        match fs::write(path, data) {
            Ok(()) => return Ok(()),
            Err(e) if e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::PermissionDenied => {
                if !closed {
                    close_tether();
                    closed = true;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            Err(e) => return Err(format!("can't write {}: {e}", path.display())),
        }
    }
    Err(format!("can't replace {} because it's still in use. Close Tether and try again.", path.display()))
}

fn shortcut(link: &Path, target: &Path, dir: &Path) -> Result<(), String> {
    let fail = |e: windows::core::Error| format!("can't make the shortcut {}: {e}", link.display());
    if let Some(parent) = link.parent() {
        let _ = fs::create_dir_all(parent);
    }
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let sl: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(fail)?;
        sl.SetPath(&HSTRING::from(target.as_os_str())).map_err(fail)?;
        sl.SetWorkingDirectory(&HSTRING::from(dir.as_os_str())).map_err(fail)?;
        sl.SetDescription(&HSTRING::from(format!("{} remote desktop", brand().name))).map_err(fail)?;
        let file: IPersistFile = sl.cast().map_err(fail)?;
        file.Save(&HSTRING::from(link.as_os_str()), true).map_err(fail)
    }
}

fn hive(all_users: bool) -> RegKey {
    RegKey::predef(if all_users { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER })
}

fn register(all_users: bool, dir: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("can't add Tether to Settings › Apps: {e}");
    let (key, _) = hive(all_users).create_subkey(uninstall_key()).map_err(fail)?;
    let un = dir.join("uninstall.exe");
    let size_kb = fs::read_dir(dir).map(|d| d.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum::<u64>() / 1024).unwrap_or(0);
    let text = [
        ("DisplayName", brand().name.clone()),
        ("DisplayVersion", VERSION.to_string()),
        ("Publisher", if brand().cfg.is_some() { brand().name.clone() } else { "Tether contributors".to_string() }),
        ("DisplayIcon", dir.join("tether.exe").display().to_string()),
        ("InstallLocation", dir.display().to_string()),
        ("UninstallString", format!("\"{}\"", un.display())),
        ("QuietUninstallString", format!("\"{}\" /S", un.display())),
        ("URLInfoAbout", "https://github.com/p1e2r/tether".to_string()),
        ("HelpLink", "https://github.com/p1e2r/tether/issues".to_string()),
    ];
    for (name, value) in text {
        key.set_value(name, &value).map_err(fail)?;
    }
    for (name, value) in [("NoModify", 1u32), ("NoRepair", 1), ("EstimatedSize", size_kb as u32)] {
        key.set_value(name, &value).map_err(fail)?;
    }
    Ok(())
}

/// Where Tether is installed for everyone, or for you, if it is.
pub fn installed_dir(all_users: bool) -> Option<PathBuf> {
    let key = hive(all_users).open_subkey(uninstall_key()).ok()?;
    key.get_value::<String, _>("InstallLocation").ok().map(PathBuf::from)
}

pub fn install(i: &Install) -> Result<(), String> {
    if i.all_users && !is_admin() {
        return Err("Installing for everyone needs administrator rights. Run the installer as administrator, or install just for you.".into());
    }
    let places = Places::new(i.all_users, i.dir.as_deref())?;
    let dir = &places.dir;
    // An upgrade replaces the tether.exe the service runs: stop it first.
    let had_service = i.all_users && service_exists();
    if had_service {
        stop_service();
    }
    fs::create_dir_all(dir).map_err(|e| format!("can't make the folder {}: {e}", dir.display()))?;
    let app = dir.join("tether.exe");
    put(&app, &inflate(APP)?)?;
    put(&dir.join("uninstall.exe"), &inflate(UNINSTALLER)?)?;
    put(&dir.join("LICENSE.txt"), LICENSE.replace("\r\n", "\n").replace('\n', "\r\n").as_bytes())?;
    // A custom client's settings, signed by its server, go beside the app,
    // which reads them on start.
    if let Some(cfg) = &brand().cfg {
        put(&dir.join("tether.cfg"), cfg.as_bytes())?;
    }
    shortcut(&places.start_menu, &app, dir)?;
    if i.desktop {
        shortcut(&places.desktop, &app, dir)?;
    }
    register(i.all_users, dir)?;
    // The remote printer needs administrator rights to add, so it comes
    // with an install for everyone. Not adding it doesn't stop the install.
    if i.all_users {
        quiet(&app, &[OsStr::new("printer"), OsStr::new("install")]);
    }
    if i.service {
        if !quiet(&app, &[OsStr::new("service"), OsStr::new("install")]) {
            return Err(format!("{0} is installed, but the service didn't install. Open {0} and turn on the service in Settings.", brand().name));
        }
    } else if had_service {
        sc(&["start", SERVICE]);
    }
    Ok(())
}

/// Removes Tether from the folder this uninstaller is in.
fn uninstall(dir: &Path, all_users: bool) -> Result<(), String> {
    let app = dir.join("tether.exe");
    if all_users && service_exists() {
        if !quiet(&app, &[OsStr::new("service"), OsStr::new("uninstall")]) {
            stop_service();
            sc(&["delete", SERVICE]);
        }
    }
    if all_users {
        quiet(&app, &[OsStr::new("printer"), OsStr::new("uninstall")]);
    }
    close_tether();
    std::thread::sleep(Duration::from_millis(300));
    for file in ["tether.exe", "LICENSE.txt", "tether.cfg"] {
        let p = dir.join(file);
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("can't remove {}: {e}", p.display()))?;
        }
    }
    if let Ok(places) = Places::new(all_users, Some(dir)) {
        let _ = fs::remove_file(places.start_menu);
        let _ = fs::remove_file(places.desktop);
    }
    let _ = hive(all_users).delete_subkey_all(uninstall_key());
    // This program can't delete itself while it runs: a hidden command does
    // it, and the folder, a moment after it exits.
    let me = dir.join("uninstall.exe");
    let line = format!("/C ping -n 3 127.0.0.1 >NUL & del /F /Q \"{}\" & rmdir \"{}\"", me.display(), dir.display());
    let _ = Command::new(system32("cmd.exe")).raw_arg(line).creation_flags(NO_WINDOW).spawn();
    Ok(())
}

pub fn uninstall_main(silent: bool, result: Option<PathBuf>) -> i32 {
    let me = std::env::current_exe().ok();
    let Some(dir) = me.as_deref().and_then(Path::parent).map(Path::to_path_buf) else {
        return report(result.as_deref(), "can't tell where Tether is installed");
    };
    let same = |d: Option<PathBuf>| d.is_some_and(|d| d.as_os_str().eq_ignore_ascii_case(dir.as_os_str()));
    let all_users = same(installed_dir(true)) || (!same(installed_dir(false)) && dir.starts_with(known(&FOLDERID_ProgramFiles).unwrap_or_default()));
    if !silent && !crate::ui::confirm(&format!("Remove {} from this computer?\n\nYour settings are kept, so installing it again picks them up.", brand().name)) {
        return 1;
    }
    if all_users && !is_admin() {
        return match elevate(&crate::Install::default(), false) {
            Ok(()) => {
                if !silent {
                    crate::ui::message(&format!("{} was removed from this computer.", brand().name), false);
                }
                0
            }
            Err(e) if silent => report(result.as_deref(), &e),
            Err(e) => {
                crate::ui::message(&e, true);
                1
            }
        };
    }
    match uninstall(&dir, all_users) {
        Ok(()) => {
            if !silent {
                crate::ui::message(&format!("{} was removed from this computer.", brand().name), false);
            }
            0
        }
        Err(e) if silent => report(result.as_deref(), &e),
        Err(e) => {
            crate::ui::message(&format!("{} wasn't fully removed: {e}", brand().name), true);
            1
        }
    }
}

/// Passes an error to the window that started this copy, or shows it.
pub fn report(result: Option<&Path>, error: &str) -> i32 {
    match result {
        Some(file) => {
            let _ = fs::write(file, error);
        }
        None => crate::ui::message(error, true),
    }
    1
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// Runs this program again as administrator (Windows asks first) with the
/// same choices and no window, and waits for it. Its error comes back
/// through a file.
pub fn elevate(i: &Install, installer: bool) -> Result<(), String> {
    let result = std::env::temp_dir().join(format!("tether-setup-{}.txt", std::process::id()));
    let _ = fs::remove_file(&result);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = wide(exe.as_os_str());
    let params = wide(OsStr::new(&crate::elevated_args(i, &result, installer)));
    let verb = wide(OsStr::new("runas"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            if e.code() == ERROR_CANCELLED.to_hresult() {
                return Err("Windows didn't get administrator permission, so nothing changed.".into());
            }
            return Err(format!("couldn't get administrator permission: {e}"));
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        let _ = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        if code == 0 {
            return Ok(());
        }
    }
    let why = fs::read_to_string(&result).unwrap_or_else(|_| "it stopped with an error".into());
    let _ = fs::remove_file(&result);
    Err(why)
}

/// Opens Tether (from the install window, as you, not as administrator).
pub fn open(i: &Install) {
    if let Ok(places) = Places::new(i.all_users, i.dir.as_deref()) {
        let _ = Command::new(places.dir.join("tether.exe")).current_dir(&places.dir).spawn();
    }
}

/// Shows the license in Notepad.
pub fn show_license() {
    let path = std::env::temp_dir().join("Tether-LICENSE.txt");
    if fs::write(&path, LICENSE.replace("\r\n", "\n").replace('\n', "\r\n")).is_ok() {
        let _ = Command::new(system32("notepad.exe")).arg(path).spawn();
    }
}
