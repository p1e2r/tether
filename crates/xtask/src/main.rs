//! Release build steps, in Rust so the repository needs no shell scripts:
//!
//! - `cargo xtask web [OUT]`: the browser parts tetherd serves at
//!   `/web/assets/` (default `target/web`): the web client (crates/tether-web)
//!   and the console's behaviours (crates/tether-console) built to
//!   WebAssembly, and `web-client.js` and `console.js`, the one-line modules
//!   that start each (browsers start WebAssembly from a script). Installs
//!   the wasm-bindgen command that matches Cargo.lock when it's missing.
//! - `cargo xtask deb VERSION BIN OUT`: the app's Debian package, with its
//!   dependencies read from the libraries the binary links (dpkg-shlibdeps).
//! - `cargo xtask windows-installer VERSION EXE OUT`: the Windows installer
//!   (crates/tether-setup) with `EXE` inside it, plus its uninstaller.
//!
//! Set `CARGO_LOCKED=--locked` to build with the exact Cargo.lock.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

type Result<T = ()> = std::result::Result<T, String>;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["web"] => web(&root().join("target/web")),
        ["web", out] => web(Path::new(out)),
        ["deb", version, bin, out] => deb(version, Path::new(bin), Path::new(out)),
        ["windows-installer", version, exe, out] => windows_installer(version, Path::new(exe), Path::new(out)),
        _ => Err("usage: cargo xtask web [OUT] | deb VERSION BIN OUT | windows-installer VERSION EXE OUT".into()),
    };
    if let Err(e) = done {
        eprintln!("xtask: {e}");
        exit(1);
    }
}

/// The workspace folder (this crate is crates/xtask).
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("workspace folder")
}

fn target_dir() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| root().join("target"))
}

fn cargo() -> Command {
    let mut c = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    c.current_dir(root());
    c
}

/// Runs a command, failing with its name if it can't start or doesn't succeed.
fn run(c: &mut Command) -> Result {
    let name = format!("{:?}", c.get_program());
    let status = c.status().map_err(|e| format!("{name} didn't start: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{name} failed ({status})"))
    }
}

/// Runs a command and returns what it printed.
fn output(c: &mut Command) -> Result<String> {
    let name = format!("{:?}", c.get_program());
    let o = c.output().map_err(|e| format!("{name} didn't start: {e}"))?;
    if !o.status.success() {
        return Err(format!("{name} failed: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn locked(c: &mut Command) -> &mut Command {
    if let Ok(flag) = env::var("CARGO_LOCKED") {
        if !flag.is_empty() {
            c.arg(flag);
        }
    }
    c
}

fn write(path: &Path, text: &str) -> Result {
    fs::write(path, text).map_err(|e| format!("can't write {}: {e}", path.display()))
}

/// The version of a package in Cargo.lock.
fn locked_version(package: &str) -> Result<String> {
    let lock = fs::read_to_string(root().join("Cargo.lock")).map_err(|e| format!("Cargo.lock: {e}"))?;
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == format!("name = \"{package}\"") {
            if let Some(v) = lines.next().and_then(|l| l.strip_prefix("version = \"")) {
                return Ok(v.trim_end_matches('"').to_string());
            }
        }
    }
    Err(format!("{package} isn't in Cargo.lock"))
}

fn web(out: &Path) -> Result {
    let version = locked_version("wasm-bindgen")?;
    let have = Command::new("wasm-bindgen").arg("--version").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    if have.as_deref().and_then(|v| v.split_whitespace().nth(1)) != Some(version.as_str()) {
        run(cargo().args(["install", "wasm-bindgen-cli", "--locked", "--version", &version]))?;
    }
    // Only needs doing once; fine if rustup isn't there and the target is.
    let _ = Command::new("rustup").args(["target", "add", "wasm32-unknown-unknown"]).status();
    run(locked(cargo().args(["build", "-p", "tether-web", "-p", "tether-console", "--target", "wasm32-unknown-unknown", "--profile", "wasm"])))?;
    fs::create_dir_all(out).map_err(|e| format!("can't make {}: {e}", out.display()))?;
    let wasm = target_dir().join("wasm32-unknown-unknown/wasm");
    for name in ["tether_web", "tether_console"] {
        run(Command::new("wasm-bindgen")
            .args(["--target", "web", "--no-typescript", "--remove-name-section", "--remove-producers-section", "--out-dir"])
            .arg(out)
            .arg(wasm.join(format!("{name}.wasm"))))?;
    }
    // If the web client can't load (say its .wasm is missing), the page says
    // so instead of showing "Loading…" for ever.
    write(
        &out.join("web-client.js"),
        r#"import init from "./tether_web.js";
init({ module_or_path: "/web/assets/tether_web_bg.wasm" }).catch((e) => {
  const m = document.getElementById("w-msg");
  if (m) m.textContent = "The web client didn't load: " + e;
  document.getElementById("w-loading")?.setAttribute("hidden", "");
});
"#,
    )?;
    write(
        &out.join("console.js"),
        r#"import init from "./tether_console.js";
init({ module_or_path: "/web/assets/tether_console_bg.wasm" });
"#,
    )?;
    for entry in fs::read_dir(out).map_err(|e| e.to_string())?.flatten() {
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        println!("{len:>10}  {}", entry.path().display());
    }
    Ok(())
}

/// Copies a file and sets its Unix mode.
fn install(from: &Path, to: &Path, mode: u32) -> Result {
    fs::copy(from, to).map_err(|e| format!("can't copy {} to {}: {e}", from.display(), to.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(to, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::read_dir(path).map(|d| d.flatten().map(|e| dir_size(&e.path())).sum()).unwrap_or(0),
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

fn deb(version: &str, bin: &Path, out: &Path) -> Result {
    let root = root();
    let arch = output(Command::new("dpkg").arg("--print-architecture"))?.trim().to_string();
    let work = env::temp_dir().join(format!("tether-deb-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let pkg = work.join(format!("tether_{version}_{arch}"));
    for d in ["DEBIAN", "usr/bin", "usr/share/applications", "usr/share/doc/tether", "../debian"] {
        fs::create_dir_all(pkg.join(d)).map_err(|e| e.to_string())?;
    }
    install(bin, &pkg.join("usr/bin/tether"), 0o755)?;
    install(&root.join("packaging/linux/tether.desktop"), &pkg.join("usr/share/applications/tether.desktop"), 0o644)?;
    install(&root.join("LICENSE"), &pkg.join("usr/share/doc/tether/copyright"), 0o644)?;
    // dpkg-shlibdeps wants a debian/control next to it.
    write(&work.join("debian/control"), "Source: tether\n")?;
    let shlibs = output(Command::new("dpkg-shlibdeps").current_dir(&work).arg("-O").arg(pkg.join("usr/bin/tether")))?;
    let deps = shlibs.lines().find_map(|l| l.strip_prefix("shlibs:Depends=")).unwrap_or("").trim().to_string();
    let size = dir_size(&pkg.join("usr")).div_ceil(1024);
    write(
        &pkg.join("DEBIAN/control"),
        &format!(
            "Package: tether
Version: {version}
Architecture: {arch}
Maintainer: Tether <https://github.com/p1e2r/tether>
Installed-Size: {size}
Depends: {deps}
Section: net
Priority: optional
Homepage: https://github.com/p1e2r/tether
Description: Remote desktop: share this screen or control another computer
 Tether connects to other computers by ID through your own self-hosted
 server, with screen sharing, remote control, file transfer, chat and more.
"
        ),
    )?;
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let file = out.join(format!("tether_{version}_{arch}.deb"));
    run(Command::new("dpkg-deb").args(["--root-owner-group", "--build"]).arg(&pkg).arg(&file))?;
    let _ = fs::remove_dir_all(&work);
    println!("{}", file.display());
    Ok(())
}

/// Builds crates/tether-setup twice: first on its own, which is the
/// uninstaller copied into the install folder, then with the app and that
/// uninstaller inside it, which is the installer.
fn windows_installer(version: &str, exe: &Path, out: &Path) -> Result {
    // TETHER_SETUP_TARGET (say x86_64-pc-windows-gnu) builds it from another system.
    let cross = env::var("TETHER_SETUP_TARGET").ok().filter(|t| !t.is_empty());
    let build = |envs: &[(&str, &Path)]| -> Result {
        let mut c = cargo();
        c.args(["build", "--release", "-p", "tether-setup"]);
        if let Some(t) = &cross {
            c.args(["--target", t]);
        }
        for (k, v) in envs {
            c.env(k, v);
        }
        run(locked(&mut c))
    };
    let built = match &cross {
        Some(t) => target_dir().join(t).join("release/tether-setup.exe"),
        None => target_dir().join("release/tether-setup.exe"),
    };
    let work = target_dir().join("tether-setup");
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let uninstaller = work.join("uninstall.exe");
    build(&[])?;
    fs::copy(&built, &uninstaller).map_err(|e| format!("{}: {e}", built.display()))?;
    let exe = exe.canonicalize().map_err(|e| format!("{}: {e}", exe.display()))?;
    build(&[("TETHER_SETUP_APP", &exe), ("TETHER_SETUP_UNINSTALLER", &uninstaller)])?;
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let file = out.join(format!("tether-{version}-windows-x86_64-setup.exe"));
    fs::copy(&built, &file).map_err(|e| e.to_string())?;
    println!("{}", file.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_versions_from_cargo_lock() {
        assert!(super::locked_version("wasm-bindgen").unwrap().starts_with("0.2."));
        assert!(super::locked_version("no-such-package").is_err());
    }
}
