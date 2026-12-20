//! H.264 for the screen (OpenH264, built from source). Pictures go in and
//! come out as RGBA; in between they are 8-bit 4:2:0 YUV (BT.601, limited
//! range). Odd sizes are padded to even by repeating the last row or column.

use anyhow::{anyhow, bail, Result};
use openh264::formats::{YUVSlices, YUVSource};

/// I420 planes, tightly packed.
pub struct Yuv {
    pub w: usize,
    pub h: usize,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

impl Yuv {
    pub fn from_rgba(rgba: &[u8], w: usize, h: usize) -> Yuv {
        use rayon::prelude::*;
        let (w2, h2) = ((w + 1) & !1, (h + 1) & !1);
        let (cw, ch) = (w2 / 2, h2 / 2);
        let stride = w * 4;
        let px = |x: usize, y: usize| {
            let o = y.min(h - 1) * stride + x.min(w - 1) * 4;
            (rgba[o] as i32, rgba[o + 1] as i32, rgba[o + 2] as i32)
        };
        // Rows on all cores; the same sums as one at a time.
        let mut y = vec![0u8; w2 * h2];
        y.par_chunks_mut(w2).enumerate().for_each(|(row, dst)| {
            let src = &rgba[row.min(h - 1) * stride..][..stride];
            for (p, out) in src.chunks_exact(4).zip(dst.iter_mut()) {
                let (r, g, b) = (p[0] as i32, p[1] as i32, p[2] as i32);
                *out = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
            }
            if w2 > w {
                dst[w2 - 1] = dst[w - 1];
            }
        });
        let mut u = vec![0u8; cw * ch];
        let mut v = vec![0u8; cw * ch];
        u.par_chunks_mut(cw).zip(v.par_chunks_mut(cw)).enumerate().for_each(|(cy, (ur, vr))| {
            for cx in 0..cw {
                let (x, yy) = (cx * 2, cy * 2);
                let ps = [px(x, yy), px(x + 1, yy), px(x, yy + 1), px(x + 1, yy + 1)];
                let r = ps.iter().map(|p| p.0).sum::<i32>() >> 2;
                let g = ps.iter().map(|p| p.1).sum::<i32>() >> 2;
                let b = ps.iter().map(|p| p.2).sum::<i32>() >> 2;
                ur[cx] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
                vr[cx] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
            }
        });
        Yuv { w: w2, h: h2, y, u, v }
    }
}

fn clamp(x: i32) -> u8 {
    x.clamp(0, 255) as u8
}

/// The top-left `w` x `h` of I420 planes (with their strides) as tightly
/// packed RGBA.
pub fn yuv_to_rgba(w: usize, h: usize, y: (&[u8], usize), u: (&[u8], usize), v: (&[u8], usize)) -> Vec<u8> {
    use rayon::prelude::*;
    let mut out = vec![0u8; w * h * 4];
    out.par_chunks_mut(w * 4).enumerate().for_each(|(row, dst)| {
        let yr = &y.0[row * y.1..];
        let ur = &u.0[(row / 2) * u.1..];
        let vr = &v.0[(row / 2) * v.1..];
        for (col, px) in dst.chunks_exact_mut(4).enumerate() {
            let c = 298 * (yr[col] as i32 - 16);
            let d = ur[col / 2] as i32 - 128;
            let e = vr[col / 2] as i32 - 128;
            px[0] = clamp((c + 409 * e + 128) >> 8);
            px[1] = clamp((c - 100 * d - 208 * e + 128) >> 8);
            px[2] = clamp((c + 516 * d + 128) >> 8);
            px[3] = 255;
        }
    });
    out
}

/// The app's quality (10..=95, the JPEG scale) as a bitrate for this
/// picture size and frame rate.
fn bitrate(quality: u8, w: usize, h: usize, fps: u32) -> u32 {
    let q = quality.clamp(10, 95) as f64 / 100.0;
    let bits_per_pixel = 0.01 + q * q * 0.2;
    ((w * h) as f64 * bits_per_pixel * fps.max(1) as f64).clamp(300_000.0, 40_000_000.0) as u32
}

pub struct Encoder {
    enc: openh264::encoder::Encoder,
    w: usize,
    h: usize,
}

// SAFETY: OpenH264's encoder keeps no thread-local state; it is used by one
// thread at a time.
unsafe impl Send for Encoder {}

impl Encoder {
    /// For pictures of `w` x `h` (before padding to even sizes).
    pub fn new(w: usize, h: usize, quality: u8, fps: u32) -> Result<Encoder> {
        use openh264::encoder::{BitRate, EncoderConfig, FrameRate, IntraFramePeriod, RateControlMode, UsageType};
        let (w, h) = ((w + 1) & !1, (h + 1) & !1);
        if w < 16 || h < 16 || w > 8192 || h > 8192 {
            bail!("picture size {w}x{h} is out of range for H.264");
        }
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).min(4);
        let cfg = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(bitrate(quality, w, h, fps)))
            .max_frame_rate(FrameRate::from_hz(fps.max(1) as f32))
            // A skipped picture would stay missing on a screen that then
            // stops changing, so every picture is coded.
            .skip_frames(false)
            .intra_frame_period(IntraFramePeriod::from_num_frames(0))
            .num_threads(threads as u16);
        let enc = openh264::encoder::Encoder::with_api_config(openh264::OpenH264API::from_source(), cfg)
            .map_err(|e| anyhow!("H.264 encoder: {e}"))?;
        Ok(Encoder { enc, w, h })
    }

    /// Code one picture; `key` asks for a key frame. Returns the data and
    /// whether it is a key frame, or `None` if the encoder gave nothing.
    pub fn encode(&mut self, yuv: &Yuv, key: bool) -> Result<Option<(Vec<u8>, bool)>> {
        use openh264::encoder::FrameType;
        if (yuv.w, yuv.h) != (self.w, self.h) {
            bail!("picture size changed");
        }
        if key {
            self.enc.force_intra_frame();
        }
        let src = YUVSlices::new((&yuv.y, &yuv.u, &yuv.v), (yuv.w, yuv.h), (yuv.w, yuv.w / 2, yuv.w / 2));
        let bs = self.enc.encode(&src).map_err(|e| anyhow!("H.264 encode: {e}"))?;
        let is_key = matches!(bs.frame_type(), FrameType::IDR | FrameType::I);
        let data = bs.to_vec();
        Ok((!data.is_empty()).then_some((data, is_key)))
    }
}

pub struct Decoder(openh264::decoder::Decoder);

// SAFETY: as for the encoder.
unsafe impl Send for Decoder {}

impl Decoder {
    pub fn new() -> Result<Decoder> {
        let d = openh264::decoder::Decoder::with_api_config(openh264::OpenH264API::from_source(), Default::default())
            .map_err(|e| anyhow!("H.264 decoder: {e}"))?;
        Ok(Decoder(d))
    }

    /// Decode one picture and cut it to `w` x `h` RGBA. `None` when the
    /// packet held no picture.
    pub fn decode(&mut self, data: &[u8], w: usize, h: usize) -> Result<Option<Vec<u8>>> {
        let Some(pic) = self.0.decode(data).map_err(|e| anyhow!("H.264 decode: {e}"))? else { return Ok(None) };
        let (pw, ph) = pic.dimensions();
        if pw < w || ph < h {
            bail!("H.264 picture is {pw}x{ph}, expected {w}x{h}");
        }
        let (sy, su, sv) = pic.strides();
        Ok(Some(yuv_to_rgba(w, h, (pic.y(), sy), (pic.u(), su), (pic.v(), sv))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The conversions one row at a time, as before they ran on all cores.
    struct Reference;
    impl Reference {
    fn reference_from_rgba(rgba: &[u8], w: usize, h: usize) -> Yuv {
        let (w2, h2) = ((w + 1) & !1, (h + 1) & !1);
        let (cw, ch) = (w2 / 2, h2 / 2);
        let stride = w * 4;
        let px = |x: usize, y: usize| {
            let o = y.min(h - 1) * stride + x.min(w - 1) * 4;
            (rgba[o] as i32, rgba[o + 1] as i32, rgba[o + 2] as i32)
        };
        let mut y = vec![0u8; w2 * h2];
        for row in 0..h2 {
            let src = &rgba[row.min(h - 1) * stride..][..stride];
            let dst = &mut y[row * w2..(row + 1) * w2];
            for (p, out) in src.chunks_exact(4).zip(dst.iter_mut()) {
                let (r, g, b) = (p[0] as i32, p[1] as i32, p[2] as i32);
                *out = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
            }
            if w2 > w {
                dst[w2 - 1] = dst[w - 1];
            }
        }
        let mut u = vec![0u8; cw * ch];
        let mut v = vec![0u8; cw * ch];
        for cy in 0..ch {
            for cx in 0..cw {
                let (x, yy) = (cx * 2, cy * 2);
                let ps = [px(x, yy), px(x + 1, yy), px(x, yy + 1), px(x + 1, yy + 1)];
                let r = ps.iter().map(|p| p.0).sum::<i32>() >> 2;
                let g = ps.iter().map(|p| p.1).sum::<i32>() >> 2;
                let b = ps.iter().map(|p| p.2).sum::<i32>() >> 2;
                u[cy * cw + cx] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
                v[cy * cw + cx] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
            }
        }
        Yuv { w: w2, h: h2, y, u, v }
    }
    }
fn reference_yuv_to_rgba(w: usize, h: usize, y: (&[u8], usize), u: (&[u8], usize), v: (&[u8], usize)) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 4];
    for row in 0..h {
        let yr = &y.0[row * y.1..];
        let ur = &u.0[(row / 2) * u.1..];
        let vr = &v.0[(row / 2) * v.1..];
        for (col, px) in out[row * w * 4..(row + 1) * w * 4].chunks_exact_mut(4).enumerate() {
            let c = 298 * (yr[col] as i32 - 16);
            let d = ur[col / 2] as i32 - 128;
            let e = vr[col / 2] as i32 - 128;
            px[0] = clamp((c + 409 * e + 128) >> 8);
            px[1] = clamp((c - 100 * d - 208 * e + 128) >> 8);
            px[2] = clamp((c + 516 * d + 128) >> 8);
            px[3] = 255;
        }
    }
    out
}

    #[test]
    fn same_as_one_row_at_a_time() {
        for (w, h) in [(37, 23), (64, 48), (1, 1), (321, 200)] {
            let p = picture(w, h, 2);
            let (a, b) = (Yuv::from_rgba(&p, w, h), Reference::reference_from_rgba(&p, w, h));
            assert_eq!((a.y.clone(), a.u.clone(), a.v.clone()), (b.y, b.u, b.v), "{w}x{h}");
            let (cs, ys) = (a.w / 2, a.w);
            assert_eq!(
                yuv_to_rgba(w, h, (&a.y, ys), (&a.u, cs), (&a.v, cs)),
                reference_yuv_to_rgba(w, h, (&a.y, ys), (&a.u, cs), (&a.v, cs)),
                "{w}x{h}"
            );
        }
    }

    /// `cargo test --release -p tether-desktop bench_yuv -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_yuv() {
        let (w, h) = (1920, 1080);
        let p = picture(w, h, 3);
        let runs = 30;
        let t = std::time::Instant::now();
        let mut yuv = Yuv::from_rgba(&p, w, h);
        for _ in 0..runs {
            yuv = Yuv::from_rgba(std::hint::black_box(&p), w, h);
        }
        let to = t.elapsed().as_secs_f64() * 1000.0 / runs as f64;
        let t = std::time::Instant::now();
        for _ in 0..runs {
            std::hint::black_box(yuv_to_rgba(w, h, (&yuv.y, yuv.w), (&yuv.u, yuv.w / 2), (&yuv.v, yuv.w / 2)));
        }
        let back = t.elapsed().as_secs_f64() * 1000.0 / runs as f64;
        println!("BENCH yuv {w}x{h}: rgba->yuv {to:.2} ms, yuv->rgba {back:.2} ms");
    }

    fn picture(w: usize, h: usize, t: usize) -> Vec<u8> {
        let mut p = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let o = (y * w + x) * 4;
                let inside = x >= t * 4 && x < t * 4 + 20 && y >= 10 && y < 30;
                p[o..o + 4].copy_from_slice(&if inside { [230, 30, 30, 255] } else { [(x * 2) as u8, (y * 3) as u8, 160, 255] });
            }
        }
        p
    }

    #[test]
    fn round_trip_odd_size() {
        let (w, h) = (101, 67);
        let mut enc = Encoder::new(w, h, 80, 30).unwrap();
        let mut dec = Decoder::new().unwrap();
        let mut pictures = 0;
        for t in 0..10 {
            let p = picture(w, h, t);
            let (data, key) = enc.encode(&Yuv::from_rgba(&p, w, h), t == 5).unwrap().expect("a picture");
            assert!(!data.is_empty());
            if t == 0 || t == 5 {
                assert!(key, "key frame {t}");
            }
            if let Some(rgba) = dec.decode(&data, w, h).unwrap() {
                pictures += 1;
                assert_eq!(rgba.len(), w * h * 4);
                // The red box arrives red.
                let o = (20 * w + t * 4 + 10) * 4;
                assert!(rgba[o] > 180 && rgba[o + 1] < 90, "pixel {:?}", &rgba[o..o + 4]);
            }
        }
        assert!(pictures >= 9);
    }

    #[test]
    fn colors_survive_conversion() {
        let p = [10u8, 200, 90, 255].repeat(4 * 4);
        let yuv = Yuv::from_rgba(&p, 4, 4);
        let back = yuv_to_rgba(4, 4, (&yuv.y, 4), (&yuv.u, 2), (&yuv.v, 2));
        for (a, b) in p.iter().zip(back.iter()) {
            assert!((*a as i32 - *b as i32).abs() <= 3);
        }
    }

    #[test]
    fn rejects_silly_sizes() {
        assert!(Encoder::new(4, 4, 50, 30).is_err());
    }
}
