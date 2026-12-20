//! Fast X11 screen grabs for the host. xcap opens three new X connections
//! for every picture and converts it pixel by pixel; this keeps one
//! connection and, when the X server is on this computer, reads the picture
//! through shared memory (MIT-SHM) instead of the socket.

use anyhow::{anyhow, bail, Result};
use x11rb::connection::Connection;
use x11rb::protocol::shm::ConnectionExt as _;
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
use x11rb::rust_connection::RustConnection;

/// A shared-memory segment the X server writes pictures into.
struct Segment {
    id: u32,
    addr: *mut u8,
    len: usize,
}

pub struct Grab {
    conn: RustConnection,
    root: u32,
    shm_ok: bool,
    seg: Option<Segment>,
    /// The last picture as the X server gave it, and where it was taken:
    /// a still screen is noticed before any conversion.
    last: (Vec<u8>, (i32, i32, u32, u32)),
}

// The segment's pointer is only used from the capture thread that owns it.
unsafe impl Send for Grab {}

impl Grab {
    /// On the current DISPLAY (the capture loop makes a new one when the host
    /// moves to another display, as to the login screen). `None` on Wayland
    /// or with no X display: xcap and the portal handle those.
    pub fn new() -> Option<Grab> {
        if std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v == "wayland") || std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty()) {
            return None;
        }
        let (conn, screen) = x11rb::connect(None).ok()?;
        let root = conn.setup().roots.get(screen)?.root;
        let shm_ok = conn.shm_query_version().ok().and_then(|c| c.reply().ok()).is_some();
        Some(Grab { conn, root, shm_ok, seg: None, last: (Vec::new(), (0, 0, 0, 0)) })
    }

    /// The rectangle (root coordinates) as RGBA. With `skip_same`, `None`
    /// when it is the same as the last picture.
    pub fn grab(&mut self, x: i32, y: i32, w: u32, h: u32, skip_same: bool) -> Result<Option<image::RgbaImage>> {
        let len = w as usize * h as usize * 4;
        if self.shm_ok {
            match self.grab_shm(x, y, w, h, len) {
                Ok(()) => {
                    let seg = self.seg.as_ref().unwrap();
                    // SAFETY: the segment is `seg.len >= len` bytes, mapped
                    // until drop_segment, and the X server finished writing
                    // before it replied.
                    let data = unsafe { std::slice::from_raw_parts(seg.addr, len) };
                    return Ok(Self::keep(&mut self.last, data, (x, y, w, h), skip_same));
                }
                // Shared memory only works with an X server on this computer
                // (not over ssh -X): read through the socket from now on.
                Err(e) => {
                    tracing::info!("X11 shared memory capture unavailable ({e:#}), using the socket");
                    self.drop_segment();
                    self.shm_ok = false;
                }
            }
        }
        let r = self.conn.get_image(ImageFormat::Z_PIXMAP, self.root, x as i16, y as i16, w as u16, h as u16, !0)?.reply()?;
        if !(r.depth == 24 || r.depth == 32) || r.data.len() < len {
            bail!("unsupported X picture (depth {})", r.depth);
        }
        Ok(Self::keep(&mut self.last, &r.data[..len], (x, y, w, h), skip_same))
    }

    /// The picture as RGBA, or `None` if it's the last one again.
    fn keep(last: &mut (Vec<u8>, (i32, i32, u32, u32)), data: &[u8], at: (i32, i32, u32, u32), skip_same: bool) -> Option<image::RgbaImage> {
        if skip_same && last.1 == at && last.0 == data {
            return None;
        }
        last.0.clear();
        last.0.extend_from_slice(data);
        last.1 = at;
        Some(to_rgba(data, at.2, at.3))
    }

    fn grab_shm(&mut self, x: i32, y: i32, w: u32, h: u32, len: usize) -> Result<()> {
        if self.seg.as_ref().is_none_or(|s| s.len < len) {
            self.drop_segment();
            self.seg = Some(self.attach(len)?);
        }
        let seg = self.seg.as_ref().unwrap();
        let r = self.conn.shm_get_image(self.root, x as i16, y as i16, w as u16, h as u16, !0, ImageFormat::Z_PIXMAP.into(), seg.id, 0)?.reply()?;
        if !(r.depth == 24 || r.depth == 32) || (r.size as usize) < len {
            bail!("unsupported X picture (depth {})", r.depth);
        }
        Ok(())
    }

    fn attach(&self, len: usize) -> Result<Segment> {
        // SAFETY: plain System V shared memory calls; the result is checked.
        unsafe {
            let shmid = libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600);
            if shmid < 0 {
                bail!("shmget: {}", std::io::Error::last_os_error());
            }
            let addr = libc::shmat(shmid, std::ptr::null(), 0);
            if addr as isize == -1 {
                libc::shmctl(shmid, libc::IPC_RMID, std::ptr::null_mut());
                bail!("shmat: {}", std::io::Error::last_os_error());
            }
            let id = self.conn.generate_id()?;
            let ok = self.conn.shm_attach(id, shmid as u32, false).map_err(|e| anyhow!("{e}")).and_then(|c| c.check().map_err(|e| anyhow!("{e}")));
            // Removed once both sides let go: nothing leaks if we crash.
            libc::shmctl(shmid, libc::IPC_RMID, std::ptr::null_mut());
            if let Err(e) = ok {
                libc::shmdt(addr);
                bail!("attach: {e}");
            }
            Ok(Segment { id, addr: addr as *mut u8, len })
        }
    }

    fn drop_segment(&mut self) {
        if let Some(s) = self.seg.take() {
            let _ = self.conn.shm_detach(s.id);
            let _ = self.conn.flush();
            // SAFETY: mapped by attach and not used after this.
            unsafe { libc::shmdt(s.addr as *const libc::c_void) };
        }
    }
}

impl Drop for Grab {
    fn drop(&mut self) {
        self.drop_segment();
    }
}

/// BGRX (the X server's 24/32-bit layout on little-endian) to RGBA.
fn to_rgba(bgrx: &[u8], w: u32, h: u32) -> image::RgbaImage {
    use rayon::prelude::*;
    let mut out = vec![0u8; bgrx.len()];
    // A pixel at a time: B G R X, read as one little-endian word, byte
    // swapped is X R G B; shifted down it is R G B in the low bytes, and
    // alpha goes on top. Rows in parallel, in blocks of 64 rows.
    let block = (w as usize * 4 * 64).max(4);
    out.par_chunks_mut(block).zip(bgrx.par_chunks(block)).for_each(|(d, s)| {
        for (d, s) in d.chunks_exact_mut(4).zip(s.chunks_exact(4)) {
            let v = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
            d.copy_from_slice(&((v.swap_bytes() >> 8) | 0xff00_0000).to_le_bytes());
        }
    });
    image::RgbaImage::from_raw(w, h, out).expect("w*h*4 bytes")
}

#[cfg(test)]
mod tests {
    /// `cargo test --release -p tether-desktop bench_swap -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_swap() {
        let (w, h) = (1920u32, 1080u32);
        let data: Vec<u8> = (0..w * h * 4).map(|i| (i * 7) as u8).collect();
        let _ = super::to_rgba(&data, w, h);
        let t = std::time::Instant::now();
        for _ in 0..50 {
            std::hint::black_box(super::to_rgba(std::hint::black_box(&data), w, h));
        }
        println!("BENCH swap {w}x{h}: {:.2} ms", t.elapsed().as_secs_f64() * 1000.0 / 50.0);
    }

    #[test]
    fn swaps_channels() {
        let img = super::to_rgba(&[1, 2, 3, 0, 4, 5, 6, 9], 2, 1);
        assert_eq!(img.as_raw(), &[3, 2, 1, 255, 6, 5, 4, 255]);
    }

    /// Against a real X server: `DISPLAY=:99 cargo test -p tether grabs_like_xcap -- --ignored`.
    #[test]
    #[ignore]
    fn grabs_like_xcap() {
        let mon = xcap::Monitor::all().unwrap().remove(0);
        let (x, y, w, h) = (mon.x().unwrap(), mon.y().unwrap(), mon.width().unwrap(), mon.height().unwrap());
        let mut g = super::Grab::new().expect("an X display");
        let t = std::time::Instant::now();
        let ours = g.grab(x, y, w, h, false).unwrap().unwrap();
        let ours_t = t.elapsed();
        let t = std::time::Instant::now();
        let theirs = mon.capture_image().unwrap();
        let theirs_t = t.elapsed();
        eprintln!("ours {ours_t:?}, xcap {theirs_t:?}, shm {}", g.shm_ok);
        assert_eq!(ours.dimensions(), theirs.dimensions());
        assert!(ours.as_raw() == theirs.as_raw(), "pictures differ");
        // A still screen: the same picture again is noticed.
        assert!(g.grab(x, y, w, h, true).unwrap().is_none());
        assert!(g.grab(x, y, w, h, false).unwrap().is_some());
    }
}
