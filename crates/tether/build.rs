//! Two jobs:
//!
//! - Draws the Material Symbols listed in assets/symbols.txt to SVG (Rounded,
//!   outline and filled), so the app carries about 280 small SVGs and not the
//!   15 MB variable font they come from.
//! - Sets the product name, description and version in the Windows .exe, so
//!   Explorer, the installer and code signing show "Tether" and the right
//!   version.

use std::fmt::Write as _;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    symbols();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_resource();
    }
}

fn symbols() {
    use gpui_material_symbols::{Style, Symbol};
    println!("cargo:rerun-if-changed=assets/symbols.txt");
    let list = std::fs::read_to_string("assets/symbols.txt").expect("assets/symbols.txt");
    let mut out: Vec<(String, String)> = Vec::new();
    for name in list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let symbol = Symbol::named(name).unwrap_or_else(|| panic!("assets/symbols.txt: no Material Symbol named {name}"));
        for filled in [false, true] {
            let icon = symbol.icon().style(Style::Rounded).filled(filled);
            let svg = icon.to_svg().unwrap_or_else(|e| panic!("{name}: {e}"));
            out.push((icon.asset_path(), svg));
        }
    }
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    let mut rs = String::from("/// Asset path to SVG, sorted by path. Made by build.rs.\npub static RENDERED: &[(&str, &str)] = &[\n");
    for (path, svg) in &out {
        writeln!(rs, "    ({path:?}, {svg:?}),").unwrap();
    }
    rs.push_str("];\n");
    let dir = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{dir}/symbols.rs"), rs).unwrap();
}

fn windows_resource() {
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
