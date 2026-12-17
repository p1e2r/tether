//! A custom client's name, accent color and logo (from a signed provisioning
//! file), read once at start.

use gpui::{Image, ImageFormat, ImageSource};
use std::sync::{Arc, OnceLock};
use tether_proto::config::ProvisionConfig;

struct Brand {
    name: String,
    accent: Option<u32>,
    logo: Option<Arc<Image>>,
}

static BRAND: OnceLock<Brand> = OnceLock::new();

pub fn init(p: &ProvisionConfig) {
    use base64::Engine;
    let logo = p
        .logo_png
        .as_deref()
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .filter(|b| b.starts_with(b"\x89PNG"))
        .map(|b| Arc::new(Image::from_bytes(ImageFormat::Png, b)));
    let accent = p.accent.as_deref().and_then(gpui_kit_material::color::dynamic::SeedScheme::parse_hex);
    let name = p.app_name.clone().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "Tether".into());
    let _ = BRAND.set(Brand { name, accent, logo });
}

/// The app's name for window titles ("Tether" unless branded).
pub fn name() -> String {
    BRAND.get().map(|b| b.name.clone()).unwrap_or_else(|| "Tether".into())
}

/// Branded at all (a custom name).
pub fn custom() -> bool {
    BRAND.get().is_some_and(|b| b.name != "Tether")
}

/// The seed of the Material color scheme, if branded.
pub fn accent() -> Option<u32> {
    BRAND.get().and_then(|b| b.accent)
}

pub fn logo() -> Option<ImageSource> {
    BRAND.get().and_then(|b| b.logo.clone()).map(ImageSource::from)
}
