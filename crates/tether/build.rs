//! Sets the product name, description and version in the Windows .exe, so
//! Explorer, the installer and code signing show "Tether" and the right version.
//! Does nothing on other systems.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "Tether")
        .set("FileDescription", "Tether remote desktop")
        .set("InternalName", "tether")
        .set("OriginalFilename", "tether.exe")
        .set("CompanyName", "Tether contributors")
        .set("LegalCopyright", "MIT License, Tether contributors")
        .set("ProductVersion", &version)
        .set("FileVersion", &version);
    if let Err(e) = res.compile() {
        panic!("could not add the Windows version resource: {e}");
    }
}
