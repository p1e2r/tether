//! Puts the app and the uninstaller inside the installer, compressed, when
//! `cargo xtask windows-installer` sets TETHER_SETUP_APP and
//! TETHER_SETUP_UNINSTALLER. Without them this builds the uninstaller.
//! On Windows it also adds the version resource and a manifest (modern
//! controls, sharp text on high-DPI screens, runs without administrator
//! rights until you choose an install for everyone).

use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(payload)");
    let out = env::var("OUT_DIR").unwrap();
    let mut have = true;
    for (var, file) in [("TETHER_SETUP_APP", "app.z"), ("TETHER_SETUP_UNINSTALLER", "uninstall.z")] {
        println!("cargo:rerun-if-env-changed={var}");
        let data = match env::var(var) {
            Ok(path) if !path.is_empty() => {
                println!("cargo:rerun-if-changed={path}");
                let raw = fs::read(&path).unwrap_or_else(|e| panic!("{var}={path}: {e}"));
                miniz_oxide::deflate::compress_to_vec(&raw, 9)
            }
            _ => {
                have = false;
                Vec::new()
            }
        };
        fs::write(Path::new(&out).join(file), data).unwrap();
    }
    if have {
        println!("cargo:rustc-cfg=payload");
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let (description, file) = if have { ("Tether installer", "tether-setup.exe") } else { ("Tether uninstaller", "uninstall.exe") };
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "Tether")
        .set("FileDescription", description)
        .set("InternalName", "tether-setup")
        .set("OriginalFilename", file)
        .set("CompanyName", "Tether contributors")
        .set("LegalCopyright", "MIT License, Tether contributors")
        .set("ProductVersion", &version)
        .set("FileVersion", &version)
        .set_manifest(MANIFEST);
    if let Err(e) = res.compile() {
        panic!("could not add the Windows resources: {e}");
    }
}

const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Tether.Setup" version="1.0.0.0"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;
