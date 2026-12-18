//! View camera sessions (RustDesk's View camera): the host's cameras sent
//! like screens, one "display" per camera.

use crate::capture::{Coder, Control};
use nokhwa::{
    Camera,
    pixel_format::RgbAFormat,
    utils::{ApiBackend, CameraIndex, RequestedFormat, RequestedFormatType},
};
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};
use tether_proto::msg::{DisplayInfo, Msg};
use tokio::sync::mpsc;
use tracing::warn;

/// The cameras on this computer, as displays.
pub fn list() -> Vec<DisplayInfo> {
    init();
    match nokhwa::query(ApiBackend::Auto) {
        Ok(cams) => cams
            .iter()
            .enumerate()
            .map(|(i, c)| DisplayInfo { index: i as u8, name: c.human_name(), width: 0, height: 0, primary: i == 0 })
            .collect(),
        Err(e) => {
            warn!("listing cameras: {e}");
            vec![]
        }
    }
}

/// macOS asks the person here for camera access the first time.
fn init() {
    #[cfg(target_os = "macos")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            if !nokhwa::nokhwa_check() {
                nokhwa::nokhwa_initialize(|granted| {
                    if !granted {
                        warn!("camera access was not allowed");
                    }
                });
                // The answer comes later; give the dialog a moment.
                std::thread::sleep(Duration::from_millis(500));
            }
        });
    }
}

/// Send camera pictures until `ctl.stop`; the camera follows `ctl.display`.
pub fn spawn(ctl: Arc<Control>, out: mpsc::Sender<Msg>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("tether-camera".into())
        .spawn(move || {
            init();
            let mut coder = Coder::default();
            let mut open: Option<(u32, Camera)> = None;
            let mut ack_wait_since: Option<Instant> = None;
            let mut failed_at: Option<Instant> = None;
            while !ctl.stop.load(Ordering::Acquire) {
                let started = Instant::now();
                let Some((fps, interval)) = crate::capture::pace(&ctl, &mut ack_wait_since) else { continue };
                let idx = ctl.display.load(Ordering::Relaxed);
                if open.as_ref().is_some_and(|(i, _)| *i != idx) {
                    open = None;
                }
                if open.is_none() {
                    if failed_at.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    let format = RequestedFormat::new::<RgbAFormat>(RequestedFormatType::AbsoluteHighestResolution);
                    match Camera::new(CameraIndex::Index(idx), format).and_then(|mut c| c.open_stream().map(|_| c)) {
                        Ok(c) => {
                            failed_at = None;
                            ctl.force_full.store(true, Ordering::Release);
                            open = Some((idx, c));
                        }
                        Err(e) => {
                            warn!("camera {idx}: {e}");
                            failed_at = Some(Instant::now());
                            continue;
                        }
                    }
                }
                let Some((_, cam)) = open.as_mut() else { continue };
                // The camera paces itself: frame() waits for its next picture.
                let img = match cam.frame().and_then(|f| f.decode_image::<RgbAFormat>()) {
                    Ok(i) => i,
                    Err(e) => {
                        warn!("camera {idx}: {e}");
                        open = None;
                        failed_at = Some(Instant::now());
                        continue;
                    }
                };
                // nokhwa's image crate is the app's, so this is the same type.
                let img: image::RgbaImage = img;
                if !coder.push(&ctl, &out, idx, img, fps) {
                    break;
                }
                if let Some(rest) = interval.checked_sub(started.elapsed()) {
                    std::thread::sleep(rest);
                }
            }
            if let Some((_, mut c)) = open {
                let _ = c.stop_stream();
            }
        })
        .expect("spawn camera")
}
