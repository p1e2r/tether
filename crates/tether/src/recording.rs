//! Session recordings.
//!
//! A recording is a `.tether-rec` file: the screen updates exactly as they
//! came over the wire (changed JPEG tiles), each with the time it arrived,
//! and the session's sound as Opus packets. Nothing is decoded or encoded
//! again while recording, so it costs next to nothing. A full frame is
//! asked for every half minute, so the player can seek.
//!
//! ```text
//! "TETHREC1"  u32 header length  header (JSON)
//! records:    u8 kind  u32 milliseconds  u32 length  payload
//!   kind 1 = frame: u32 width  u32 height  u8 full  u16 tiles, then per tile
//!            u16 x  u16 y  u16 w  u16 h  u32 length  JPEG
//!   kind 2 = sound: one Opus packet (48 kHz stereo)
//! ```
//!
//! A recording that was cut off (a crash, a full disk) plays up to where it
//! stops. `export_avi` turns one into an MJPEG AVI that VLC and most players
//! open.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tether_proto::msg::Tile;

const MAGIC: &[u8; 8] = b"TETHREC1";
const KIND_FRAME: u8 = 1;
const KIND_AUDIO: u8 = 2;
pub const EXT: &str = "tether-rec";
/// A full frame is asked for this often, so the player can seek.
pub const KEYFRAME_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Header {
    pub version: u32,
    /// Unix seconds when the recording started.
    pub started: u64,
    /// The other computer (ID, address or name).
    pub peer: String,
    /// Recorded on the computer that was controlled (its strategy asked).
    pub incoming: bool,
}

/// The folder recordings go into.
pub fn dir() -> PathBuf {
    if let Ok(d) = std::env::var("TETHER_RECORDINGS_DIR") {
        return PathBuf::from(d);
    }
    dirs::video_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from(".")).join("Tether")
}

/// 2026-12-17 17-05-03 (UTC), for file names.
pub fn stamp(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}-{:02}-{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn safe_name(s: &str) -> String {
    s.chars().map(|c| if c.is_alphanumeric() || "-_.".contains(c) { c } else { '_' }).take(40).collect()
}

/// A new file `dir/base.ext`, or `dir/base (2).ext` and so on when that is
/// taken. Never opens a file that is already there.
pub fn create_unique(dir: &Path, base: &str, ext: &str) -> std::io::Result<(File, PathBuf)> {
    for n in 1..=1000 {
        let name = if n == 1 { format!("{base}.{ext}") } else { format!("{base} ({n}).{ext}") };
        let path = dir.join(name);
        match File::options().write(true).create_new(true).open(&path) {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "too many files with that name"))
}

/// Writes one recording.
pub struct Recorder {
    out: BufWriter<File>,
    path: PathBuf,
    started: Instant,
    /// Nothing is written until the first full frame.
    have_full: bool,
    last_full: Instant,
    failed: bool,
}

impl Recorder {
    /// Start a recording in `dir`. `peer` names the other computer.
    pub fn create(dir: &Path, peer: &str, incoming: bool) -> Result<Recorder> {
        Self::create_named(dir, peer, peer, incoming)
    }

    /// Like `create`, with the file named after `label` and `peer` kept inside.
    pub fn create_named(dir: &Path, label: &str, peer: &str, incoming: bool) -> Result<Recorder> {
        std::fs::create_dir_all(dir).with_context(|| format!("can't make {}", dir.display()))?;
        let started = now_unix();
        let base = format!("{} {} {}", stamp(started), if incoming { "from" } else { "to" }, safe_name(label));
        // Two sessions with the same computer can start in the same second
        // (one per display, say): each gets a file of its own.
        let (f, path) = create_unique(dir, &base, EXT).with_context(|| format!("can't write {}", dir.join(format!("{base}.{EXT}")).display()))?;
        let mut out = BufWriter::with_capacity(256 * 1024, f);
        let header = serde_json::to_vec(&Header { version: 1, started, peer: peer.to_string(), incoming })?;
        out.write_all(MAGIC)?;
        out.write_all(&(header.len() as u32).to_le_bytes())?;
        out.write_all(&header)?;
        Ok(Recorder { out, path, started: Instant::now(), have_full: false, last_full: Instant::now(), failed: false })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_name(&self) -> String {
        self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// Time to ask for a full frame (none yet, or the last one is old).
    pub fn wants_full(&self) -> bool {
        !self.have_full || self.last_full.elapsed() >= KEYFRAME_EVERY
    }

    fn record(&mut self, kind: u8, payload: &[u8]) {
        if self.failed {
            return;
        }
        let ms = self.started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let r = (|| {
            self.out.write_all(&[kind])?;
            self.out.write_all(&ms.to_le_bytes())?;
            self.out.write_all(&(payload.len() as u32).to_le_bytes())?;
            self.out.write_all(payload)
        })();
        if let Err(e) = r {
            tracing::warn!("recording {}: {e}", self.path.display());
            self.failed = true;
        }
    }

    pub fn frame(&mut self, width: u32, height: u32, full: bool, tiles: &[Tile]) {
        if full {
            self.have_full = true;
            self.last_full = Instant::now();
        } else if !self.have_full {
            return;
        }
        let mut p = Vec::with_capacity(16 + tiles.iter().map(|t| t.jpeg.len() + 12).sum::<usize>());
        p.extend_from_slice(&width.to_le_bytes());
        p.extend_from_slice(&height.to_le_bytes());
        p.push(full as u8);
        p.extend_from_slice(&(tiles.len().min(u16::MAX as usize) as u16).to_le_bytes());
        for t in tiles.iter().take(u16::MAX as usize) {
            for v in [t.x, t.y, t.w, t.h] {
                p.extend_from_slice(&v.to_le_bytes());
            }
            p.extend_from_slice(&(t.jpeg.len() as u32).to_le_bytes());
            p.extend_from_slice(&t.jpeg);
        }
        self.record(KIND_FRAME, &p);
    }

    pub fn audio(&mut self, packet: &[u8]) {
        if self.have_full {
            self.record(KIND_AUDIO, packet);
        }
    }

    /// Close the file. Returns its path and how long it ran.
    pub fn finish(mut self) -> (PathBuf, Duration) {
        let _ = self.out.flush();
        let took = self.started.elapsed();
        if !self.have_full {
            // Nothing was recorded (no picture ever came): don't leave an empty file.
            let _ = std::fs::remove_file(&self.path);
        }
        (self.path.clone(), took)
    }
}

// --- reading -----------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct Entry {
    pub kind: u8,
    pub ms: u32,
    pub offset: u64,
    pub len: u32,
    pub full: bool,
}

/// An open recording, indexed.
pub struct Recording {
    pub header: Header,
    pub entries: Vec<Entry>,
    file: BufReader<File>,
}

impl Recording {
    pub fn open(path: &Path) -> Result<Recording> {
        let mut file = BufReader::new(File::open(path).with_context(|| format!("can't open {}", path.display()))?);
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic).context("not a Tether recording")?;
        if &magic != MAGIC {
            bail!("not a Tether recording");
        }
        let hl = read_u32(&mut file)? as usize;
        if hl > 1 << 20 {
            bail!("damaged recording");
        }
        let mut h = vec![0u8; hl];
        file.read_exact(&mut h)?;
        let header: Header = serde_json::from_slice(&h).context("damaged recording")?;
        let total = file.get_ref().metadata()?.len();
        let mut entries = Vec::new();
        let mut pos = 12 + hl as u64;
        let mut head = [0u8; 9];
        // Walk the records; a cut-off tail just ends the list.
        while pos + 9 <= total {
            file.seek(SeekFrom::Start(pos))?;
            if file.read_exact(&mut head).is_err() {
                break;
            }
            let kind = head[0];
            let ms = u32::from_le_bytes(head[1..5].try_into().unwrap());
            let len = u32::from_le_bytes(head[5..9].try_into().unwrap());
            let offset = pos + 9;
            if offset + len as u64 > total {
                break;
            }
            let mut full = false;
            if kind == KIND_FRAME && len >= 9 {
                let mut b = [0u8; 9];
                file.read_exact(&mut b)?;
                full = b[8] != 0;
            }
            entries.push(Entry { kind, ms, offset, len, full });
            pos = offset + len as u64;
        }
        Ok(Recording { header, entries, file })
    }

    /// Length in milliseconds.
    pub fn duration_ms(&self) -> u32 {
        self.entries.last().map(|e| e.ms).unwrap_or(0)
    }

    fn payload(&mut self, e: &Entry) -> Result<Vec<u8>> {
        self.file.seek(SeekFrom::Start(e.offset))?;
        let mut b = vec![0u8; e.len as usize];
        self.file.read_exact(&mut b)?;
        Ok(b)
    }
}

fn read_u32(r: &mut impl Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

/// A decoded frame record.
struct FrameRec {
    width: u32,
    height: u32,
    full: bool,
    /// x, y, width, height and JPEG of each tile.
    tiles: Vec<(u32, u32, u32, u32, Vec<u8>)>,
}

fn parse_frame(p: &[u8]) -> Option<FrameRec> {
    let u16_at = |i: usize| p.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |i: usize| p.get(i..i + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let width = u32_at(0)?;
    let height = u32_at(4)?;
    let full = *p.get(8)? != 0;
    let n = u16_at(9)? as usize;
    let mut tiles = Vec::with_capacity(n);
    let mut i = 11;
    for _ in 0..n {
        let x = u16_at(i)? as u32;
        let y = u16_at(i + 2)? as u32;
        let w = u16_at(i + 4)? as u32;
        let h = u16_at(i + 6)? as u32;
        let len = u32_at(i + 8)? as usize;
        let jpeg = p.get(i + 12..i + 12 + len)?.to_vec();
        tiles.push((x, y, w, h, jpeg));
        i += 12 + len;
    }
    Some(FrameRec { width, height, full, tiles })
}

/// Largest side accepted from a recording file (as from a live session).
const MAX_SIDE: u32 = 16384;

/// Plays a recording into an RGBA picture.
pub struct Player {
    pub rec: Recording,
    pub picture: image::RgbaImage,
    /// Next record to apply.
    next: usize,
    /// Position in milliseconds.
    pub pos: u32,
}

impl Player {
    pub fn open(path: &Path) -> Result<Player> {
        let rec = Recording::open(path)?;
        if !rec.entries.iter().any(|e| e.kind == KIND_FRAME) {
            bail!("this recording has no picture");
        }
        let mut p = Player { rec, picture: image::RgbaImage::new(1, 1), next: 0, pos: 0 };
        p.seek(0)?;
        Ok(p)
    }

    pub fn duration_ms(&self) -> u32 {
        self.rec.duration_ms()
    }

    fn apply(&mut self, e: Entry) -> Result<()> {
        if e.kind != KIND_FRAME {
            return Ok(());
        }
        let data = self.rec.payload(&e)?;
        let Some(f) = parse_frame(&data) else { return Ok(()) };
        if !(1..=MAX_SIDE).contains(&f.width) || !(1..=MAX_SIDE).contains(&f.height) {
            return Ok(());
        }
        if f.full || self.picture.dimensions() != (f.width, f.height) {
            self.picture = image::RgbaImage::from_pixel(f.width, f.height, image::Rgba([0, 0, 0, 255]));
        }
        // As in a live session: only tiles whose JPEG is the size they say,
        // inside the picture, about two pictures' worth at most.
        let tiles = crate::controller::tiles_to_decode(f.tiles, f.width, f.height, |t| (t.0, t.1, t.2, t.3, &t.4));
        for (x, y, w, h, jpeg) in tiles {
            if let Some(img) = crate::controller::decode_jpeg(&jpeg, w, h) {
                image::imageops::replace(&mut self.picture, &img, x as i64, y as i64);
            }
        }
        Ok(())
    }

    /// Show the picture at `ms`: from the last full frame before it.
    pub fn seek(&mut self, ms: u32) -> Result<()> {
        let ms = ms.min(self.duration_ms());
        let upto = self.rec.entries.partition_point(|e| e.ms <= ms);
        let start = self.rec.entries[..upto].iter().rposition(|e| e.kind == KIND_FRAME && e.full).unwrap_or(0);
        self.next = start;
        self.picture = image::RgbaImage::from_pixel(1, 1, image::Rgba([0, 0, 0, 255]));
        // The first picture shows even at 0 ms.
        let upto = upto.max(self.rec.entries.iter().position(|e| e.kind == KIND_FRAME).map(|i| i + 1).unwrap_or(0));
        while self.next < upto {
            let e = self.rec.entries[self.next];
            self.apply(e)?;
            self.next += 1;
        }
        self.pos = ms;
        Ok(())
    }

    /// Move on to `ms` (forward). Returns whether the picture changed.
    pub fn advance(&mut self, ms: u32) -> Result<bool> {
        let mut changed = false;
        while let Some(e) = self.rec.entries.get(self.next).copied() {
            if e.ms > ms {
                break;
            }
            if e.kind == KIND_FRAME {
                self.apply(e)?;
                changed = true;
            }
            self.next += 1;
        }
        self.pos = ms.min(self.duration_ms());
        Ok(changed)
    }

}

/// A recording in the folder, for the list.
#[derive(Debug, Clone)]
pub struct Listed {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub modified: u64,
}

/// Recordings in the folder, newest first.
pub fn list(dir: &Path) -> Vec<Listed> {
    let mut v: Vec<Listed> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == EXT))
                .filter_map(|e| {
                    let m = e.metadata().ok()?;
                    let modified = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
                    let path = e.path();
                    let name = path.file_stem()?.to_string_lossy().into_owned();
                    Some(Listed { path, name, size: m.len(), modified })
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.name.cmp(&a.name)));
    v
}

// --- AVI export ----------------------------------------------------------------

/// Write the recording as an MJPEG AVI at `fps` frames a second. The size
/// is that of the first picture; later pictures of another size are drawn
/// into it from the top left. `progress` gets 0.0 to 1.0 and can stop the
/// export by returning false. Returns the number of frames written.
pub fn export_avi(src: &Path, out: &Path, fps: u32, mut progress: impl FnMut(f32) -> bool) -> Result<u32> {
    let fps = fps.clamp(1, 30);
    let mut player = Player::open(src)?;
    let (w, h) = player.picture.dimensions();
    let duration = player.duration_ms();
    let frames = (duration as u64 * fps as u64 / 1000) as u32 + 1;
    let f = File::create(out).with_context(|| format!("can't write {}", out.display()))?;
    let mut avi = AviWriter::new(BufWriter::new(f), w, h, fps)?;
    let mut last: Option<image::RgbaImage> = None;
    let mut canvas = image::RgbaImage::from_pixel(w, h, image::Rgba([0, 0, 0, 255]));
    for i in 0..frames {
        let t = (i as u64 * 1000 / fps as u64) as u32;
        let changed = player.advance(t)? || i == 0;
        if changed {
            if player.picture.dimensions() == (w, h) {
                canvas.clone_from(&player.picture);
            } else {
                image::imageops::replace(&mut canvas, &player.picture, 0, 0);
            }
        }
        if changed && last.as_ref() != Some(&canvas) {
            avi.frame(&jpeg_of(&canvas)?)?;
            last = Some(canvas.clone());
        } else {
            // An empty chunk repeats the previous picture.
            avi.frame(&[])?;
        }
        if i % 16 == 0 && !progress(i as f32 / frames as f32) {
            bail!("export stopped");
        }
    }
    avi.finish()?;
    progress(1.0);
    Ok(frames)
}

fn jpeg_of(img: &image::RgbaImage) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let rgb: Vec<u8> = img.as_raw().chunks_exact(4).flat_map(|p| [p[0], p[1], p[2]]).collect();
    jpeg_encoder::Encoder::new(&mut buf, 85).encode(&rgb, img.width() as u16, img.height() as u16, jpeg_encoder::ColorType::Rgb)?;
    Ok(buf)
}

/// A minimal AVI 1.0 writer for one MJPEG video stream.
struct AviWriter<W: Write + Seek> {
    w: W,
    width: u32,
    height: u32,
    fps: u32,
    riff_size_at: u64,
    total_frames_at: u64,
    length_at: u64,
    suggested_at: [u64; 2],
    movi_size_at: u64,
    movi_start: u64,
    index: Vec<(u32, u32)>,
    biggest: u32,
}

impl<W: Write + Seek> AviWriter<W> {
    fn new(mut w: W, width: u32, height: u32, fps: u32) -> Result<Self> {
        let le = |v: u32| v.to_le_bytes();
        w.write_all(b"RIFF")?;
        let riff_size_at = w.stream_position()?;
        w.write_all(&le(0))?;
        w.write_all(b"AVI LIST")?;
        // hdrl = 'hdrl' + avih chunk (8 + 56) + strl list (12 + strh 8+56 + strf 8+40)
        w.write_all(&le(4 + 64 + 12 + 64 + 48))?;
        w.write_all(b"hdrlavih")?;
        w.write_all(&le(56))?;
        w.write_all(&le(1_000_000 / fps))?; // microseconds per frame
        w.write_all(&le(0))?; // max bytes per second
        w.write_all(&le(0))?; // padding granularity
        w.write_all(&le(0x10))?; // AVIF_HASINDEX
        let total_frames_at = w.stream_position()?;
        w.write_all(&le(0))?; // total frames
        w.write_all(&le(0))?; // initial frames
        w.write_all(&le(1))?; // streams
        let s1 = w.stream_position()?;
        w.write_all(&le(0))?; // suggested buffer size
        w.write_all(&le(width))?;
        w.write_all(&le(height))?;
        w.write_all(&[0u8; 16])?;
        w.write_all(b"LIST")?;
        w.write_all(&le(4 + 64 + 48))?;
        w.write_all(b"strlstrh")?;
        w.write_all(&le(56))?;
        w.write_all(b"vidsMJPG")?;
        w.write_all(&le(0))?; // flags
        w.write_all(&[0u8; 4])?; // priority, language
        w.write_all(&le(0))?; // initial frames
        w.write_all(&le(1))?; // scale
        w.write_all(&le(fps))?; // rate
        w.write_all(&le(0))?; // start
        let length_at = w.stream_position()?;
        w.write_all(&le(0))?; // length (frames)
        let s2 = w.stream_position()?;
        w.write_all(&le(0))?; // suggested buffer size
        w.write_all(&le(u32::MAX))?; // quality: default
        w.write_all(&le(0))?; // sample size
        for v in [0i16, 0, width.min(i16::MAX as u32) as i16, height.min(i16::MAX as u32) as i16] {
            w.write_all(&v.to_le_bytes())?;
        }
        w.write_all(b"strf")?;
        w.write_all(&le(40))?;
        w.write_all(&le(40))?;
        w.write_all(&(width as i32).to_le_bytes())?;
        w.write_all(&(height as i32).to_le_bytes())?;
        w.write_all(&1u16.to_le_bytes())?;
        w.write_all(&24u16.to_le_bytes())?;
        w.write_all(b"MJPG")?;
        w.write_all(&le(width * height * 3))?;
        w.write_all(&[0u8; 16])?;
        w.write_all(b"LIST")?;
        let movi_size_at = w.stream_position()?;
        w.write_all(&le(0))?;
        let movi_start = w.stream_position()?;
        w.write_all(b"movi")?;
        Ok(AviWriter {
            w,
            width,
            height,
            fps,
            riff_size_at,
            total_frames_at,
            length_at,
            suggested_at: [s1, s2],
            movi_size_at,
            movi_start,
            index: Vec::new(),
            biggest: 0,
        })
    }

    fn frame(&mut self, jpeg: &[u8]) -> Result<()> {
        let at = self.w.stream_position()?;
        if at + jpeg.len() as u64 > 0xF000_0000 {
            bail!("the video would be too big for an AVI file; export a shorter recording");
        }
        self.w.write_all(b"00dc")?;
        self.w.write_all(&(jpeg.len() as u32).to_le_bytes())?;
        self.w.write_all(jpeg)?;
        if jpeg.len() % 2 == 1 {
            self.w.write_all(&[0])?;
        }
        self.index.push(((at - self.movi_start) as u32, jpeg.len() as u32));
        self.biggest = self.biggest.max(jpeg.len() as u32);
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        let movi_end = self.w.stream_position()?;
        self.w.write_all(b"idx1")?;
        self.w.write_all(&((self.index.len() * 16) as u32).to_le_bytes())?;
        for (off, len) in &self.index {
            self.w.write_all(b"00dc")?;
            self.w.write_all(&0x10u32.to_le_bytes())?; // AVIIF_KEYFRAME
            self.w.write_all(&off.to_le_bytes())?;
            self.w.write_all(&len.to_le_bytes())?;
        }
        let end = self.w.stream_position()?;
        let n = self.index.len() as u32;
        let fix = |w: &mut W, at: u64, v: u32| -> Result<()> {
            w.seek(SeekFrom::Start(at))?;
            w.write_all(&v.to_le_bytes())?;
            Ok(())
        };
        fix(&mut self.w, self.riff_size_at, (end - 8) as u32)?;
        fix(&mut self.w, self.movi_size_at, (movi_end - self.movi_start) as u32)?;
        fix(&mut self.w, self.total_frames_at, n)?;
        fix(&mut self.w, self.length_at, n)?;
        for at in self.suggested_at {
            fix(&mut self.w, at, self.biggest + 8)?;
        }
        let _ = (self.width, self.height, self.fps);
        self.w.seek(SeekFrom::Start(end))?;
        self.w.flush()?;
        Ok(())
    }
}

/// Show a folder in the system's file manager (made first if missing).
pub fn open_folder(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("can't make {}", dir.display()))?;
    let prog = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    let mut child = std::process::Command::new(prog)
        .arg(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("couldn't open the folder ({prog})"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// "1:05:09" or "05:09".
pub fn clock(ms: u32) -> String {
    let s = ms / 1000;
    if s >= 3600 { format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60) } else { format!("{:02}:{:02}", s / 60, s % 60) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tile(x: u16, y: u16, w: u16, h: u16, rgb: [u8; 3]) -> Tile {
        let img = image::RgbaImage::from_pixel(w as u32, h as u32, image::Rgba([rgb[0], rgb[1], rgb[2], 255]));
        Tile { x, y, w, h, jpeg: jpeg_of(&img).unwrap() }
    }

    #[test]
    fn two_recordings_in_the_same_second_both_get_a_file() {
        let dir = std::env::temp_dir().join(format!("tether-rec-same-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = Recorder::create_named(&dir, "123456789", "a", true).unwrap();
        let b = Recorder::create_named(&dir, "123456789", "a", true).unwrap();
        assert_ne!(a.path(), b.path());
        let (_, p) = create_unique(&dir, "shot", "png").unwrap();
        let (_, q) = create_unique(&dir, "shot", "png").unwrap();
        assert_eq!(q.file_name().unwrap(), "shot (2).png");
        assert_ne!(p, q);
        drop((a, b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_play_seek_export() {
        let dir = std::env::temp_dir().join(format!("tether-rec-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut r = Recorder::create(&dir, "123 456 789", false).unwrap();
        // A partial frame before any full one is skipped.
        r.frame(128, 64, false, &[tile(0, 0, 64, 64, [255, 255, 255])]);
        r.frame(128, 64, true, &[tile(0, 0, 128, 64, [200, 0, 0])]);
        std::thread::sleep(Duration::from_millis(30));
        r.audio(&[1, 2, 3]);
        r.frame(128, 64, false, &[tile(64, 0, 64, 64, [0, 0, 200])]);
        std::thread::sleep(Duration::from_millis(30));
        r.frame(128, 64, true, &[tile(0, 0, 128, 64, [0, 200, 0])]);
        let (path, took) = r.finish();
        assert!(took >= Duration::from_millis(60));
        assert!(path.file_name().unwrap().to_string_lossy().ends_with(" to 123_456_789.tether-rec"));

        let rec = Recording::open(&path).unwrap();
        assert_eq!(rec.header.peer, "123 456 789");
        assert_eq!(rec.entries.len(), 4, "three frames and one sound packet");
        let mut p = Player::open(&path).unwrap();
        let px = |p: &Player, x| *p.picture.get_pixel(x, 10);
        assert!(px(&p, 10)[0] > 150 && px(&p, 100)[0] > 150, "red at the start");
        let mid = rec.entries[2].ms;
        assert!(p.advance(mid).unwrap());
        assert!(px(&p, 10)[0] > 150 && px(&p, 100)[2] > 150, "right half turned blue");
        p.seek(rec.duration_ms()).unwrap();
        assert!(px(&p, 10)[1] > 150, "green at the end");
        p.seek(mid).unwrap();
        assert!(px(&p, 100)[2] > 150, "seeking back rebuilds from the full frame");

        // A cut-off file still opens.
        let bytes = std::fs::read(&path).unwrap();
        let cut = dir.join("cut.tether-rec");
        std::fs::write(&cut, &bytes[..bytes.len() - 10]).unwrap();
        assert_eq!(Recording::open(&cut).unwrap().entries.len(), 3);

        let avi = dir.join("out.avi");
        let n = export_avi(&path, &avi, 30, |_| true).unwrap();
        assert!(n >= 2);
        let a = std::fs::read(&avi).unwrap();
        assert_eq!(&a[0..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(a[4..8].try_into().unwrap()) as usize, a.len() - 8);
        assert_eq!(list(&dir).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names() {
        assert_eq!(stamp(0), "1970-01-01 00-00-00");
        assert_eq!(stamp(1_798_074_061), "2026-12-24 01-01-01");
        assert_eq!(clock(3_725_000), "1:02:05");
        assert_eq!(clock(65_000), "01:05");
    }
}
