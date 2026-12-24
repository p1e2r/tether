//! Clipboard sync: text, pictures and copied files. One background thread
//! per process owns the system clipboard (so what we put there stays
//! available after a session ends) and tells subscribed sessions when the
//! local user copies something.

use std::{
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    sync::{mpsc as smpsc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Bigger clipboard texts are not synced.
pub const MAX_TEXT: usize = 1 << 20;
/// Bigger pictures (as PNG) are not synced.
pub const MAX_IMAGE: usize = 64 << 20;
/// Copied files and folders bigger than this in total are not synced.
pub const MAX_FILES: u64 = 2 << 30;
/// PNG bytes per `ClipboardImage` message (frames are at most 1 MiB).
pub const IMAGE_CHUNK: usize = 768 << 10;

/// Something the local user copied, or something to put on the clipboard.
#[derive(Clone, Debug, PartialEq)]
pub enum Content {
    Text(String),
    /// A picture, as PNG.
    Image(Vec<u8>),
    /// Copied files and folders.
    Files(Vec<PathBuf>),
}

struct Hub {
    cmd: Mutex<smpsc::Sender<Cmd>>,
}

enum Cmd {
    Subscribe(u64, mpsc::UnboundedSender<Content>),
    Unsubscribe(u64),
    Set(Content),
    Current(smpsc::Sender<Option<String>>),
}

fn hub() -> &'static Hub {
    static HUB: OnceLock<Hub> = OnceLock::new();
    HUB.get_or_init(|| {
        let (tx, rx) = smpsc::channel();
        std::thread::Builder::new().name("clipboard".into()).spawn(move || run(rx)).expect("clipboard thread");
        Hub { cmd: Mutex::new(tx) }
    })
}

fn send(c: Cmd) {
    let _ = hub().cmd.lock().unwrap().send(c);
}

/// Receive what the user copies here, whenever it changes. Dropping the
/// subscription stops it.
pub struct Subscription {
    id: u64,
    pub rx: mpsc::UnboundedReceiver<Content>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        send(Cmd::Unsubscribe(self.id));
    }
}

pub fn subscribe() -> Subscription {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = mpsc::unbounded_channel();
    send(Cmd::Subscribe(id, tx));
    Subscription { id, rx }
}

/// Put text from the other computer on the local clipboard. It is not echoed
/// back to subscribers.
pub fn set(text: String) {
    if text.len() <= MAX_TEXT {
        send(Cmd::Set(Content::Text(text)));
    }
}

/// Put a picture (PNG) or files from the other computer on the local
/// clipboard. Not echoed back either.
pub fn set_content(c: Content) {
    send(Cmd::Set(c));
}

/// The local clipboard text right now, if there is any.
pub fn current() -> Option<String> {
    let (tx, rx) = smpsc::channel();
    send(Cmd::Current(tx));
    rx.recv_timeout(Duration::from_secs(2)).ok().flatten()
}

/// What we compare to notice a new copy, without keeping big pictures twice.
#[derive(PartialEq, Clone, Debug)]
enum Seen {
    Text(String),
    Image(u64),
    Files(Vec<PathBuf>),
}

fn hash(bytes: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// Files first (file managers often add the paths as text too), then text,
/// then a picture. Pictures are only looked at when `images` is set, as
/// reading one is slow.
fn look(c: &mut arboard::Clipboard, images: bool) -> Option<(Seen, Option<Content>)> {
    if let Ok(files) = c.get().file_list() {
        let files: Vec<PathBuf> = files.into_iter().filter(|p| p.is_absolute()).collect();
        if !files.is_empty() {
            return Some((Seen::Files(files.clone()), Some(Content::Files(files))));
        }
    }
    if let Ok(t) = c.get_text() {
        if !t.is_empty() {
            let ok = t.len() <= MAX_TEXT;
            return Some((Seen::Text(t.clone()), ok.then_some(Content::Text(t))));
        }
    }
    if images {
        if let Ok(img) = c.get_image() {
            let h = hash(&img.bytes);
            return Some((Seen::Image(h), Some(Content::Image(Vec::new()))));
        }
    }
    None
}

fn encode_png(img: &arboard::ImageData) -> Option<Vec<u8>> {
    let mut out = std::io::Cursor::new(Vec::new());
    image::write_buffer_with_format(&mut out, &img.bytes, img.width as u32, img.height as u32, image::ColorType::Rgba8, image::ImageFormat::Png).ok()?;
    Some(out.into_inner())
}

fn decode_png(png: &[u8]) -> Option<arboard::ImageData<'static>> {
    let img = image::load_from_memory_with_format(png, image::ImageFormat::Png).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some(arboard::ImageData { width: w as usize, height: h as usize, bytes: img.into_raw().into() })
}

fn run(rx: smpsc::Receiver<Cmd>) {
    let mut cb = match arboard::Clipboard::new() {
        Ok(c) => Some(c),
        Err(e) => {
            warn!("clipboard unavailable: {e}");
            None
        }
    };
    let mut subs: Vec<(u64, mpsc::UnboundedSender<Content>)> = Vec::new();
    // What we last saw or wrote, so we only report real changes.
    let mut last: Option<Seen> = cb.as_mut().and_then(|c| look(c, true)).map(|(s, _)| s);
    let mut tick = 0u32;
    loop {
        match rx.recv_timeout(Duration::from_millis(400)) {
            Ok(Cmd::Subscribe(id, tx)) => {
                // Only copies made from now on are reported.
                if subs.is_empty() {
                    if let Some((s, _)) = cb.as_mut().and_then(|c| look(c, true)) {
                        last = Some(s);
                    }
                }
                subs.push((id, tx));
            }
            Ok(Cmd::Unsubscribe(id)) => subs.retain(|(i, _)| *i != id),
            Ok(Cmd::Set(content)) => {
                if let Some(c) = cb.as_mut() {
                    let r = match &content {
                        Content::Text(t) => c.set_text(t.clone()).map(|_| Seen::Text(t.clone())),
                        Content::Files(f) => c.set().file_list(f).map(|_| Seen::Files(f.clone())),
                        Content::Image(png) => match decode_png(png) {
                            Some(img) => {
                                let h = hash(&img.bytes);
                                c.set_image(img).map(|_| Seen::Image(h))
                            }
                            None => {
                                debug!("clipboard picture from the other side isn't a PNG");
                                continue;
                            }
                        },
                    };
                    match r {
                        // Read it back, as the system may store it differently
                        // (a picture's pixels, say) and we must not echo it.
                        Ok(s) => last = look(c, true).map(|(s, _)| s).or(Some(s)),
                        Err(e) => debug!("clipboard set: {e}"),
                    }
                }
            }
            Ok(Cmd::Current(reply)) => {
                let _ = reply.send(cb.as_mut().and_then(|c| c.get_text().ok()).filter(|t| !t.is_empty()));
            }
            Err(smpsc::RecvTimeoutError::Timeout) => {}
            Err(smpsc::RecvTimeoutError::Disconnected) => return,
        }
        if subs.is_empty() {
            continue;
        }
        let Some(c) = cb.as_mut() else { continue };
        tick = tick.wrapping_add(1);
        // Pictures every third look (about a second): reading one is slow.
        let Some((seen, content)) = look(c, tick % 3 == 0) else { continue };
        if last.as_ref() == Some(&seen) {
            continue;
        }
        // A picture while we skipped pictures this time: wait for the next look.
        let content = match content {
            Some(Content::Image(_)) => match c.get_image().ok().and_then(|i| encode_png(&i)) {
                Some(png) if png.len() <= MAX_IMAGE => Some(Content::Image(png)),
                _ => None,
            },
            other => other,
        };
        last = Some(seen);
        if let Some(content) = content {
            subs.retain(|(_, tx)| tx.send(content.clone()).is_ok());
        }
    }
}

/// Total size of copied files and folders (stops counting past `limit`).
pub fn files_size(paths: &[PathBuf], limit: u64) -> u64 {
    fn walk(p: &Path, total: &mut u64, limit: u64) {
        if *total > limit {
            return;
        }
        let Ok(md) = std::fs::symlink_metadata(p) else { return };
        if md.is_dir() {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    walk(&e.path(), total, limit);
                }
            }
        } else if md.is_file() {
            *total += md.len();
        }
    }
    let mut total = 0;
    for p in paths {
        walk(p, &mut total, limit);
    }
    total
}

/// Where files pasted from the other computer go: this user's own cache
/// folder (not the shared temporary folder), private to them.
fn files_root() -> std::io::Result<PathBuf> {
    let root = match dirs::cache_dir() {
        Some(d) => d.join("tether").join("clipboard"),
        None => std::env::temp_dir().join(format!("tether-clipboard-{}", whoami::username())),
    };
    private_dir(&root)?;
    Ok(root)
}

/// Make `dir` a folder only this user can open. One that is there already
/// and isn't theirs (or is a link) is refused, never used.
#[cfg(unix)]
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if let Some(p) = dir.parent() {
        std::fs::create_dir_all(p)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != my_uid()? {
        return Err(std::io::Error::other(format!("{} isn't a folder of this user's own", dir.display())));
    }
    if m.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    // Under the user's own profile (LocalAppData), which only they can open.
    std::fs::create_dir_all(dir)
}

/// This process's user id.
#[cfg(unix)]
fn my_uid() -> std::io::Result<u32> {
    #[cfg(target_os = "linux")]
    return Ok(unsafe { libc::geteuid() });
    // Without libc here: the owner of a file this process just made.
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::MetadataExt;
        let probe = std::env::temp_dir().join(format!("tether-uid-{}-{}", std::process::id(), crate::recording::now_unix()));
        let f = std::fs::OpenOptions::new().write(true).create_new(true).open(&probe)?;
        let uid = f.metadata()?.uid();
        drop(f);
        let _ = std::fs::remove_file(&probe);
        Ok(uid)
    }
}

/// A new, empty folder for files pasted from the other computer. This
/// app's older ones are removed (the clipboard only ever points at the
/// newest), and any left over for a day by other runs.
pub fn new_files_dir() -> std::io::Result<PathBuf> {
    let root = files_root()?;
    let mine = format!("{}-", std::process::id());
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a > Duration::from_secs(86_400));
            if old || e.file_name().to_string_lossy().starts_with(&mine) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = root.join(format!("{}-{}-{n}", std::process::id(), crate::recording::now_unix()));
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

/// The top-level files and folders written into `dir`, to put on the
/// clipboard once a transfer of copied files is done.
pub fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

/// Gathers a picture sent in pieces.
#[derive(Default)]
pub struct ImageParts {
    buf: Vec<u8>,
    too_big: bool,
}

impl ImageParts {
    /// Add one piece; the whole PNG once the last piece is in.
    pub fn push(&mut self, part: Vec<u8>, more: bool) -> Option<Vec<u8>> {
        if !self.too_big {
            if self.buf.len() + part.len() > MAX_IMAGE {
                self.too_big = true;
                self.buf = Vec::new();
            } else {
                self.buf.extend_from_slice(&part);
            }
        }
        if more {
            return None;
        }
        let too_big = std::mem::take(&mut self.too_big);
        let png = std::mem::take(&mut self.buf);
        (!too_big && !png.is_empty()).then_some(png)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn pasted_files_go_to_a_private_folder() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = std::env::temp_dir().join(format!("tether-clip-private-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("clipboard");
        private_dir(&dir).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        // An open folder already there is closed up.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        private_dir(&dir).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        // A link put there in its place is refused.
        let other = base.join("elsewhere");
        std::fs::create_dir(&other).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert!(private_dir(&link).is_err());
        // So is a folder of another user (only root can make one to test).
        if my_uid().unwrap() == 0 {
            std::os::unix::fs::chown(&other, Some(65534), Some(65534)).unwrap();
            assert!(private_dir(&other).is_err());
        }
        // The real one is the user's own cache, not the shared temp folder.
        let root = files_root().unwrap();
        assert!(!root.starts_with(std::env::temp_dir()) || dirs::cache_dir().is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn picture_round_trip_and_parts() {
        let img = arboard::ImageData { width: 3, height: 2, bytes: (0..24u8).collect::<Vec<_>>().into() };
        let png = encode_png(&img).unwrap();
        let back = decode_png(&png).unwrap();
        assert_eq!((back.width, back.height), (3, 2));
        assert_eq!(back.bytes.as_ref(), img.bytes.as_ref());

        let mut parts = ImageParts::default();
        let (a, b) = png.split_at(png.len() / 2);
        assert_eq!(parts.push(a.to_vec(), true), None);
        assert_eq!(parts.push(b.to_vec(), false), Some(png.clone()));
        // A new picture starts empty.
        assert_eq!(parts.push(png.clone(), false), Some(png));
    }

    #[test]
    fn counts_copied_files() {
        let dir = std::env::temp_dir().join(format!("tether-clip-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a"), [0u8; 10]).unwrap();
        std::fs::write(dir.join("sub/b"), [0u8; 5]).unwrap();
        assert_eq!(files_size(&[dir.clone()], u64::MAX), 15);
        assert_eq!(files_in(&dir), vec![dir.join("a"), dir.join("sub")]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
