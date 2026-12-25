//! Screen capture and changed-tile JPEG encoding (host side).

use std::sync::{
    atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tether_proto::msg::{DisplayInfo, Msg, Tile, VideoCodec};
use tokio::sync::mpsc;
use tracing::warn;

const TILE: u32 = 64;
/// The fast X11 grab saw the same picture again.
#[cfg(target_os = "linux")]
const SAME: &str = "same picture";
/// Frames sent but not yet acknowledged before the encoder waits.
const MAX_IN_FLIGHT: i32 = 2;

/// Geometry of the display being shared, for mapping input coordinates.
/// The pointer's place in the captured picture, and whether it's on it.
fn cursor_in_image(g: &Geometry, lx: i32, ly: i32) -> (i32, i32, bool) {
    let (mw, mh) = (g.mon_w.max(1) as i64, g.mon_h.max(1) as i64);
    let (dx, dy) = ((lx - g.x) as i64, (ly - g.y) as i64);
    let x = (dx * g.img_w as i64 / mw) as i32;
    let y = (dy * g.img_h as i64 / mh) as i32;
    let on = dx >= 0 && dy >= 0 && dx < mw && dy < mh;
    (x, y, on)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Geometry {
    pub x: i32,
    pub y: i32,
    /// Captured image size in pixels.
    pub img_w: u32,
    pub img_h: u32,
    /// Monitor size in the coordinate space the input injector uses.
    pub mon_w: u32,
    pub mon_h: u32,
}

pub struct Control {
    pub display: AtomicU32,
    pub quality: AtomicU32,
    pub fps: AtomicU32,
    pub force_full: AtomicBool,
    pub in_flight: AtomicI32,
    pub stop: AtomicBool,
    pub geometry: Mutex<Geometry>,
    /// What the controller asked for (`VideoCodec as u32`); JPEG tiles
    /// unless it asked for H.264.
    pub codec: AtomicU32,
    /// A display changed size: list the displays again before the next picture.
    pub relist: AtomicBool,
}

impl Control {
    pub fn new() -> Arc<Self> {
        Arc::new(Control {
            display: AtomicU32::new(primary_index()),
            quality: AtomicU32::new(70),
            fps: AtomicU32::new(30),
            force_full: AtomicBool::new(true),
            in_flight: AtomicI32::new(0),
            stop: AtomicBool::new(false),
            geometry: Mutex::new(Geometry::default()),
            codec: AtomicU32::new(0),
            relist: AtomicBool::new(false),
        })
    }
    pub fn set_codec(&self, c: VideoCodec) {
        let n = match c {
            VideoCodec::Jpeg => 0,
            VideoCodec::H264 => 1,
        };
        if self.codec.swap(n, Ordering::AcqRel) != n {
            self.force_full.store(true, Ordering::Release);
        }
    }

    fn codec(&self) -> VideoCodec {
        match self.codec.load(Ordering::Acquire) {
            1 => VideoCodec::H264,
            _ => VideoCodec::Jpeg,
        }
    }

    pub fn ack(&self) {
        let v = self.in_flight.fetch_sub(1, Ordering::AcqRel);
        if v <= 0 {
            self.in_flight.store(0, Ordering::Release);
        }
    }
}

fn primary_index() -> u32 {
    xcap::Monitor::all()
        .ok()
        .and_then(|ms| ms.iter().position(|m| m.is_primary().unwrap_or(false)))
        .unwrap_or(0) as u32
}

pub fn displays() -> Vec<DisplayInfo> {
    match xcap::Monitor::all() {
        Ok(ms) => ms
            .iter()
            .enumerate()
            .map(|(i, m)| DisplayInfo {
                index: i as u8,
                name: m.name().unwrap_or_else(|_| format!("Display {}", i + 1)),
                width: m.width().unwrap_or(0),
                height: m.height().unwrap_or(0),
                primary: m.is_primary().unwrap_or(false),
            })
            .collect(),
        Err(e) => {
            warn!("listing displays: {e}");
            vec![]
        }
    }
}

/// Run the capture loop on a dedicated thread until `ctl.stop`.
pub fn spawn(ctl: Arc<Control>, out: mpsc::Sender<Msg>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("tether-capture".into())
        .spawn(move || capture_loop(ctl, out))
        .expect("spawn capture")
}

fn capture_loop(ctl: Arc<Control>, out: mpsc::Sender<Msg>) {
    let mut coder = Coder::default();
    let mut monitors = xcap::Monitor::all().unwrap_or_default();
    let mut last_list = Instant::now();
    let mut ack_wait_since: Option<Instant> = None;
    #[cfg(target_os = "linux")]
    let mut grabber: Option<crate::privacy::Grabber> = None;
    // X11: one connection and shared memory instead of xcap's three new
    // connections a picture. Tried again when DISPLAY changes (the login
    // screen); after a failure, xcap until then.
    #[cfg(target_os = "linux")]
    let mut fast: (Option<String>, Option<crate::x11grab::Grab>) = (None, None);
    // Where the mouse pointer is, for "show remote cursor" over there.
    let pointer = enigo::Enigo::new(&enigo::Settings::default()).map_err(|e| warn!("pointer position: {e}")).ok();
    let mut last_cursor: Option<(u32, i32, i32, bool)> = None;
    // Windows: follow the login screen and UAC prompts (service host only).
    let mut desk = crate::desktop::Follow::default();
    while !ctl.stop.load(Ordering::Acquire) {
        let started = Instant::now();
        let Some((fps, interval)) = pace(&ctl, &mut ack_wait_since) else { continue };
        if desk.sync() {
            monitors.clear();
            ctl.force_full.store(true, Ordering::Release);
        }

        if last_list.elapsed() > Duration::from_secs(5) || monitors.is_empty() || ctl.relist.swap(false, Ordering::AcqRel) {
            monitors = xcap::Monitor::all().unwrap_or_default();
            last_list = Instant::now();
        }
        let idx = (ctl.display.load(Ordering::Relaxed) as usize).min(monitors.len().saturating_sub(1));
        let Some(mon) = monitors.get(idx) else {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        };
        // In privacy mode (Linux) the picture is built without the black window.
        #[cfg(target_os = "linux")]
        let shot = if crate::privacy::active() {
            if grabber.is_none() {
                grabber = crate::privacy::Grabber::new().map_err(|e| warn!("privacy capture: {e:#}")).ok();
            }
            match grabber.as_ref() {
                Some(g) => g
                    .grab(mon.x().unwrap_or(0), mon.y().unwrap_or(0), mon.width().unwrap_or(1), mon.height().unwrap_or(1))
                    .map_err(|e| e.to_string()),
                None => Err("no privacy capture".to_string()),
            }
        } else {
            let now = std::env::var("DISPLAY").unwrap_or_default();
            if fast.0.as_deref() != Some(now.as_str()) {
                fast = (Some(now), crate::x11grab::Grab::new());
            }
            let (x, y, w, h) = (mon.x().unwrap_or(0), mon.y().unwrap_or(0), mon.width().unwrap_or(0), mon.height().unwrap_or(0));
            // Nothing to send for the same picture again, unless a whole
            // frame is due.
            let skip_same = idx as u32 == coder.last_display() && !coder.wants_frame() && !ctl.force_full.load(Ordering::Acquire);
            match fast.1.as_mut().filter(|_| w > 0 && h > 0).map(|g| g.grab(x, y, w, h, skip_same)) {
                Some(Ok(Some(img))) => Ok(img),
                Some(Ok(None)) => Err(SAME.to_string()),
                Some(Err(e)) => {
                    warn!("X11 capture: {e:#}, using xcap");
                    fast.1 = None;
                    mon.capture_image().map_err(|e| e.to_string())
                }
                None => mon.capture_image().map_err(|e| e.to_string()),
            }
        };
        #[cfg(not(target_os = "linux"))]
        let shot = mon.capture_image();
        // `None`: the same picture again, so nothing to send but the pointer.
        let img = match shot {
            Ok(i) => Some(i),
            #[cfg(target_os = "linux")]
            Err(e) if e == SAME => None,
            Err(e) => {
                warn!("capture: {e}");
                monitors.clear();
                std::thread::sleep(Duration::from_millis(300));
                continue;
            }
        };
        if let Some(img) = img {
            let (w, h) = img.dimensions();
            *ctl.geometry.lock().unwrap() = Geometry {
                x: mon.x().unwrap_or(0),
                y: mon.y().unwrap_or(0),
                img_w: w,
                img_h: h,
                mon_w: mon.width().unwrap_or(w),
                mon_h: mon.height().unwrap_or(h),
            };
            if !coder.push(&ctl, &out, idx as u32, img, fps) {
                break;
            }
        }
        if let Some(p) = pointer.as_ref() {
            use enigo::Mouse;
            if let Ok((lx, ly)) = p.location() {
                let c = cursor_in_image(&ctl.geometry.lock().unwrap(), lx, ly);
                let now = (idx as u32, c.0, c.1, c.2);
                if last_cursor != Some(now) {
                    last_cursor = Some(now);
                    if out.blocking_send(Msg::Cursor { x: c.0, y: c.1, visible: c.2 }).is_err() {
                        break;
                    }
                }
            }
        }
        // A frame clock: the next frame is due one interval after this one
        // started, so the time spent capturing doesn't slow the rate.
        if let Some(rest) = interval.checked_sub(started.elapsed()) {
            std::thread::sleep(rest);
        }
    }
}

/// Wait for the link and the frame rate: the rate and the frame interval,
/// or `None` to try again (too many frames unacknowledged).
pub(crate) fn pace(ctl: &Control, ack_wait_since: &mut Option<Instant>) -> Option<(u32, Duration)> {
    // The host already capped fps at its limit (240, or a strategy's).
    let fps = ctl.fps.load(Ordering::Relaxed).max(1);
    let interval = Duration::from_nanos(1_000_000_000 / fps as u64);
    // More frames may be on their way at high rates, so a link with some
    // delay isn't held to a handful a second.
    let max_in_flight = ((fps / 30) as i32).max(MAX_IN_FLIGHT);
    // Flow control: don't flood a slow link.
    if ctl.in_flight.load(Ordering::Acquire) >= max_in_flight {
        let since = *ack_wait_since.get_or_insert_with(Instant::now);
        if since.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(4));
            return None;
        }
        ctl.in_flight.store(0, Ordering::Release);
    }
    *ack_wait_since = None;
    Some((fps, interval))
}

/// Turns pictures into frames: changed JPEG tiles or H.264, as asked.
#[derive(Default)]
pub(crate) struct Coder {
    prev: Option<(u32, image::RgbaImage)>,
    seq: u32,
    /// H.264 encoder for the current size, quality and frame rate.
    h264: Option<(u32, u32, u8, u32, crate::video::Encoder)>,
    h264_again: bool,
    h264_failed: bool,
}

impl Coder {
    /// The display of the last picture (`u32::MAX` before the first).
    #[cfg(target_os = "linux")]
    pub(crate) fn last_display(&self) -> u32 {
        self.prev.as_ref().map_or(u32::MAX, |(i, _)| *i)
    }

    /// Whether the next picture must be coded even if it didn't change.
    #[cfg(target_os = "linux")]
    pub(crate) fn wants_frame(&self) -> bool {
        self.h264_again
    }

    /// Send what changed in `img` (picture `idx`). `false`: the session ended.
    pub(crate) fn push(&mut self, ctl: &Control, out: &mpsc::Sender<Msg>, idx: u32, img: image::RgbaImage, fps: u32) -> bool {
        let (w, h) = img.dimensions();
        let quality = ctl.quality.load(Ordering::Relaxed).clamp(10, 95) as u8;
        let full = ctl.force_full.swap(false, Ordering::AcqRel)
            || !matches!(&self.prev, Some((pi, p)) if *pi == idx && p.dimensions() == (w, h));
        let rects = if full { vec![(0, 0, w, h)] } else { changed_rects(&self.prev.as_ref().unwrap().1, &img) };
        let codec = if self.h264_failed { VideoCodec::Jpeg } else { ctl.codec() };
        if codec == VideoCodec::H264 && (!rects.is_empty() || self.h264_again) {
            let fresh = !matches!(&self.h264, Some((ew, eh, q, f, _)) if (*ew, *eh, *q, *f) == (w, h, quality, fps));
            if fresh {
                self.h264 = match crate::video::Encoder::new(w as usize, h as usize, quality, fps) {
                    Ok(e) => Some((w, h, quality, fps, e)),
                    Err(e) => {
                        warn!("H.264: {e:#}, sending JPEG tiles");
                        self.h264_failed = true;
                        ctl.force_full.store(true, Ordering::Release);
                        None
                    }
                };
            }
            if let Some((_, _, _, _, enc)) = self.h264.as_mut() {
                let yuv = crate::video::Yuv::from_rgba(img.as_raw(), w as usize, h as usize);
                match enc.encode(&yuv, full || fresh) {
                    Ok(Some((data, key))) => {
                        self.h264_again = false;
                        self.seq = self.seq.wrapping_add(1);
                        ctl.in_flight.fetch_add(1, Ordering::AcqRel);
                        let msg = Msg::Video { seq: self.seq, display: idx as u8, width: w, height: h, codec, key, data };
                        if out.blocking_send(msg).is_err() {
                            return false;
                        }
                    }
                    // Nothing came out: code the picture again next time,
                    // even if the screen doesn't change.
                    Ok(None) => self.h264_again = true,
                    Err(e) => {
                        warn!("{e:#}, sending JPEG tiles");
                        self.h264 = None;
                        self.h264_failed = true;
                        ctl.force_full.store(true, Ordering::Release);
                    }
                }
            }
        } else if codec == VideoCodec::Jpeg && !rects.is_empty() {
            self.h264 = None;
            let tiles = encode_tiles(&img, frame_rects(rects, full), quality);
            self.seq = self.seq.wrapping_add(1);
            ctl.in_flight.fetch_add(1, Ordering::AcqRel);
            let msg = Msg::Frame { seq: self.seq, display: idx as u8, width: w, height: h, full, tiles };
            if out.blocking_send(msg).is_err() {
                return false;
            }
        }
        self.prev = Some((idx, img));
        true
    }
}

/// Changed tiles, merged into horizontal runs per tile row.
fn changed_rects(a: &image::RgbaImage, b: &image::RgbaImage) -> Vec<(u32, u32, u32, u32)> {
    let (w, h) = b.dimensions();
    let stride = (w * 4) as usize;
    let (ar, br) = (a.as_raw(), b.as_raw());
    let mut out = Vec::new();
    let mut ty = 0;
    while ty < h {
        let th = TILE.min(h - ty);
        let mut run: Option<(u32, u32)> = None;
        let mut tx = 0;
        while tx < w {
            let tw = TILE.min(w - tx);
            let dirty = (ty..ty + th).any(|y| {
                let s = y as usize * stride + tx as usize * 4;
                let e = s + tw as usize * 4;
                ar[s..e] != br[s..e]
            });
            match (dirty, run) {
                (true, None) => run = Some((tx, tw)),
                (true, Some((sx, sw))) => run = Some((sx, sw + tw)),
                (false, Some((sx, sw))) => {
                    out.push((sx, ty, sw, th));
                    run = None;
                }
                (false, None) => {}
            }
            tx += tw;
        }
        if let Some((sx, sw)) = run {
            out.push((sx, ty, sw, th));
        }
        ty += th;
    }
    out
}

/// The rectangles to code. A full frame is cut into one horizontal band per
/// core (whole 16-row JPEG blocks), so all cores code it at once; every
/// viewer already draws a frame from many tiles.
fn frame_rects(rects: Vec<(u32, u32, u32, u32)>, full: bool) -> Vec<(u32, u32, u32, u32)> {
    let [(x, y, w, h)] = rects[..] else { return rects };
    let cores = rayon::current_num_threads().clamp(1, 8) as u32;
    if !full || cores == 1 || h < 32 * cores {
        return rects;
    }
    let band = h.div_ceil(cores).next_multiple_of(16);
    (0..h).step_by(band as usize).map(|by| (x, y + by, w, band.min(h - by))).collect()
}

/// The tiles of one frame against the previous picture (`None`: a full
/// frame), and whether it is full.
#[cfg(test)]
pub(crate) fn jpeg_frame(prev: Option<&image::RgbaImage>, img: &image::RgbaImage, quality: u8) -> (Vec<Tile>, bool) {
    let (w, h) = img.dimensions();
    let full = prev.is_none_or(|p| p.dimensions() != (w, h));
    let rects = if full { vec![(0, 0, w, h)] } else { changed_rects(prev.unwrap(), img) };
    (encode_tiles(img, frame_rects(rects, full), quality), full)
}

/// JPEG tiles for the changed rectangles of `img`.
pub(crate) fn encode_tiles(img: &image::RgbaImage, rects: Vec<(u32, u32, u32, u32)>, quality: u8) -> Vec<Tile> {
    use rayon::prelude::*;
    rects
        .into_par_iter()
        .filter_map(|(x, y, rw, rh)| {
            encode_rect(img, x, y, rw, rh, quality).map(|jpeg| Tile { x: x as u16, y: y as u16, w: rw as u16, h: rh as u16, jpeg })
        })
        .collect()
}

fn encode_rect(img: &image::RgbaImage, x: u32, y: u32, w: u32, h: u32, quality: u8) -> Option<Vec<u8>> {
    let iw = img.width() as usize;
    let raw = img.as_raw();
    // The encoder reads RGBA as it is (alpha ignored): full-width rows are
    // already one block of memory; otherwise copy whole rows, not pixels.
    let (x, y, w, h) = (x as usize, y as usize, w as usize, h as usize);
    let copied;
    let pixels: &[u8] = if x == 0 && w == iw {
        &raw[y * iw * 4..(y + h) * iw * 4]
    } else {
        let mut v = Vec::with_capacity(w * h * 4);
        for row in y..y + h {
            let s = (row * iw + x) * 4;
            v.extend_from_slice(&raw[s..s + w * 4]);
        }
        copied = v;
        &copied
    };
    let mut buf = Vec::with_capacity(pixels.len() / 16);
    let enc = jpeg_encoder::Encoder::new(&mut buf, quality);
    match enc.encode(pixels, w as u16, h as u16, jpeg_encoder::ColorType::Rgba) {
        Ok(()) => Some(buf),
        Err(e) => {
            warn!("jpeg encode: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cursor_scaled_to_picture() {
        // A 2x (HiDPI) monitor at x=1920: the picture has twice the pixels.
        let g = Geometry { x: 1920, y: 0, img_w: 3840, img_h: 2160, mon_w: 1920, mon_h: 1080 };
        assert_eq!(cursor_in_image(&g, 1920 + 100, 50), (200, 100, true));
        assert!(!cursor_in_image(&g, 100, 50).2);
        assert!(!cursor_in_image(&g, 1920 + 1920, 50).2);
    }

    #[test]
    fn diff_runs() {
        let a = image::RgbaImage::new(200, 130);
        let mut b = a.clone();
        b.put_pixel(10, 10, image::Rgba([255, 0, 0, 255]));
        b.put_pixel(70, 10, image::Rgba([255, 0, 0, 255]));
        b.put_pixel(199, 129, image::Rgba([0, 255, 0, 255]));
        let r = changed_rects(&a, &b);
        assert_eq!(r, vec![(0, 0, 128, 64), (192, 128, 8, 2)]);
        let j = encode_rect(&b, 0, 0, 128, 64, 70).unwrap();
        let d = image::load_from_memory_with_format(&j, image::ImageFormat::Jpeg).unwrap();
        assert_eq!((d.width(), d.height()), (128, 64));
    }

    /// A desktop-like picture: a real screenshot from TETHER_BENCH_IMAGE
    /// tiled to fill the screen, or else flat panels, text-like strokes and a
    /// noisy "photo".
    fn bench_screen(w: u32, h: u32) -> image::RgbaImage {
        if let Some(src) = std::env::var_os("TETHER_BENCH_IMAGE").and_then(|p| image::open(p).ok()).map(|i| i.to_rgba8()) {
            return image::RgbaImage::from_fn(w, h, |x, y| *src.get_pixel(x % src.width(), y % src.height()));
        }
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        image::RgbaImage::from_fn(w, h, |x, y| {
            let panel = ((x / 320) + (y / 180)) % 3;
            let base = [240 - panel as u8 * 30, 244 - panel as u8 * 20, 248, 255];
            if x > w * 2 / 3 && y > h / 2 {
                let n = rnd() as u8;
                image::Rgba([n, n / 2 + (x as u8 / 4), 255 - n / 3, 255])
            } else if (y % 18) < 11 && (x % 9) < 5 && (x / 4 + y / 3) % 7 != 0 {
                image::Rgba([30, 30, 40, 255])
            } else {
                image::Rgba(base)
            }
        })
    }

    /// Times host-side frame coding and viewer-side decoding:
    /// `cargo test --release -p tether-desktop bench_frames -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_frames() {
        let (w, h) = (1920, 1080);
        let a = bench_screen(w, h);
        let mut b = a.clone();
        // A window that changed: 400x300 near the top left.
        for y in 100..400 {
            for x in 200..600 {
                b.put_pixel(x, y, image::Rgba([(x % 255) as u8, (y % 255) as u8, 90, 255]));
            }
        }
        let runs = 20;
        let time = |f: &mut dyn FnMut() -> usize| {
            f();
            let t = Instant::now();
            let mut bytes = 0;
            for _ in 0..runs {
                bytes = f();
            }
            (t.elapsed().as_secs_f64() * 1000.0 / runs as f64, bytes)
        };
        let (full_ms, full_bytes) = time(&mut || jpeg_frame(None, &a, 70).0.iter().map(|t| t.jpeg.len()).sum());
        let (part_ms, part_bytes) = time(&mut || jpeg_frame(Some(&a), &b, 70).0.iter().map(|t| t.jpeg.len()).sum());
        let (same_ms, _) = time(&mut || changed_rects(&a, &a).len());
        let tiles = jpeg_frame(None, &a, 70).0;
        let (dec_ms, _) = time(&mut || crate::controller::decode_tiles(tiles.clone(), w, h).len());
        println!("BENCH {w}x{h}: full frame {full_ms:.1} ms ({full_bytes} bytes), changed window {part_ms:.2} ms ({part_bytes} bytes), unchanged diff {same_ms:.2} ms, viewer decode full {dec_ms:.1} ms");
    }
}
