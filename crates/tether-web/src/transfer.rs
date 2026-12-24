//! File transfers of the web client: what a download keeps and when it is
//! too big, and whether an upload may go on.

use crate::zip::{safe_name, Crc32, Skip, Zip};
use std::collections::HashMap;

/// The most a download (a file, or all of a folder) may take in a tab.
pub const DOWNLOAD_MAX: u64 = 512 << 20;

/// Where a download's bytes are kept: in the page, chunk by chunk, so they
/// don't sit in WebAssembly memory (which never shrinks) or get copied
/// into one big buffer.
pub trait Store: Default {
    fn push(&mut self, bytes: &[u8]);
    fn append(&mut self, other: Self);
}

impl Store for Vec<Vec<u8>> {
    fn push(&mut self, bytes: &[u8]) {
        Vec::push(self, bytes.to_vec());
    }
    fn append(&mut self, mut other: Self) {
        Vec::append(self, &mut other);
    }
}

/// The download is over the limit.
#[derive(Debug, PartialEq, Eq)]
pub struct TooBig;

pub struct Download<S: Store> {
    /// The file coming in now: its name, bytes and checksum. The name is
    /// `None` for a file left out of the zip (unsafe name).
    current: Option<(Option<String>, S, u64, Crc32)>,
    /// Bytes kept so far.
    total: u64,
    pub files: u32,
    pub skipped: u32,
    /// A folder: its files go into one zip, saved as `<folder>.zip`.
    folder: Option<(String, Zip, S)>,
}

impl<S: Store> Download<S> {
    pub fn file() -> Self {
        Download {
            current: None,
            total: 0,
            files: 0,
            skipped: 0,
            folder: None,
        }
    }

    /// A folder, saved as `zip_name`.
    pub fn folder(zip_name: String) -> Self {
        Download {
            folder: Some((zip_name, Zip::default(), S::default())),
            ..Self::file()
        }
    }

    /// A file (or, ending in `/`, a folder) starts; `size` is what the other
    /// computer says it has, only used to refuse early.
    pub fn start(&mut self, path: &str, size: u64) -> Result<(), TooBig> {
        if let Some((_, zip, out)) = self.folder.as_mut() {
            if path.ends_with(['/', '\\']) {
                match safe_name(path)
                    .ok_or(Skip::Name)
                    .and_then(|n| zip.entry(&n, 0, 0))
                {
                    Ok(header) => out.push(&header),
                    Err(_) => self.skipped += 1,
                }
                return Ok(());
            }
        }
        if self.total.saturating_add(size) > DOWNLOAD_MAX {
            return Err(TooBig);
        }
        let name = match self.folder {
            Some(_) => safe_name(path),
            None => Some(file_name(path)),
        };
        self.current = Some((name, S::default(), 0, Crc32::default()));
        Ok(())
    }

    pub fn chunk(&mut self, data: &[u8]) -> Result<(), TooBig> {
        let Some((Some(_), store, size, crc)) = self.current.as_mut() else {
            return Ok(());
        };
        self.total += data.len() as u64;
        if self.total > DOWNLOAD_MAX {
            return Err(TooBig);
        }
        *size += data.len() as u64;
        crc.update(data);
        store.push(data);
        Ok(())
    }

    /// The file is complete. A single file is returned, to be saved.
    pub fn end(&mut self) -> Option<(String, S)> {
        let (name, data, size, crc) = self.current.take()?;
        let Some(name) = name else {
            self.skipped += 1;
            return None;
        };
        match self.folder.as_mut() {
            None => {
                self.files += 1;
                Some((name, data))
            }
            Some((_, zip, out)) => {
                match zip.entry(&name, size, crc.value()) {
                    Ok(header) => {
                        out.push(&header);
                        out.append(data);
                        self.files += 1;
                    }
                    Err(_) => {
                        self.total -= size;
                        self.skipped += 1;
                    }
                }
                None
            }
        }
    }

    /// The transfer is done: a folder's zip, to be saved.
    pub fn finish(self) -> Option<(String, S)> {
        let (name, zip, mut out) = self.folder?;
        out.push(&zip.finish());
        Some((name, out))
    }
}

/// The last part of a path, as a file name to save.
pub fn file_name(p: &str) -> String {
    let n = p
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    match n {
        "" | "." | ".." => "download".into(),
        n => n.into(),
    }
}

/// What an upload does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Send,
    /// Stop; `tell_host`: end the transfer over there (it is still open).
    Stop {
        tell_host: bool,
    },
}

/// Uploads under way, and those the other computer stopped.
#[derive(Default)]
pub struct Uploads(HashMap<u32, bool>);

impl Uploads {
    pub fn start(&mut self, xfer: u32) {
        self.0.insert(xfer, false);
    }

    /// The other computer can't take the rest: true if it is one of ours.
    pub fn error(&mut self, xfer: u32) -> bool {
        match self.0.get_mut(&xfer) {
            Some(stopped) => {
                *stopped = true;
                true
            }
            None => false,
        }
    }

    /// The transfer ended (or was given up here): true if it was ours.
    pub fn done(&mut self, xfer: u32) -> bool {
        self.0.remove(&xfer).is_some()
    }

    pub fn next(&self, xfer: u32) -> Next {
        match self.0.get(&xfer) {
            Some(false) => Next::Send,
            Some(true) => Next::Stop { tell_host: true },
            None => Next::Stop { tell_host: false },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::crc32;

    type D = Download<Vec<Vec<u8>>>;

    fn bytes(s: Vec<Vec<u8>>) -> Vec<u8> {
        s.concat()
    }

    #[test]
    fn single_file() {
        let mut d = D::file();
        d.start("/home/me/a.txt", 5).unwrap();
        d.chunk(b"hel").unwrap();
        d.chunk(b"lo").unwrap();
        let (name, data) = d.end().unwrap();
        assert_eq!(name, "a.txt");
        assert_eq!(bytes(data), b"hello");
        assert_eq!(d.files, 1);
        assert!(d.finish().is_none());
    }

    /// The zip is the same as one built in one piece.
    #[test]
    fn folder_zip() {
        let mut d = D::folder("Docs.zip".into());
        d.start("Docs/", 0).unwrap();
        d.start("Docs/a.txt", 5).unwrap();
        d.chunk(b"he").unwrap();
        d.chunk(b"llo").unwrap();
        assert!(d.end().is_none());
        let (name, out) = d.finish().unwrap();
        assert_eq!(name, "Docs.zip");
        let mut z = Zip::default();
        let mut want = z.entry("Docs/", 0, 0).unwrap();
        want.extend(z.entry("Docs/a.txt", 5, crc32(b"hello")).unwrap());
        want.extend_from_slice(b"hello");
        want.extend(z.finish());
        assert_eq!(bytes(out), want);
    }

    /// The other computer's word for the size takes no memory: a huge size
    /// is refused before anything is kept.
    #[test]
    fn claimed_size_over_the_limit() {
        let mut d = D::file();
        assert_eq!(d.start("big.iso", u64::MAX), Err(TooBig));
        let mut d = D::file();
        assert_eq!(d.start("big.iso", DOWNLOAD_MAX + 1), Err(TooBig));
        assert!(d.start("ok.iso", DOWNLOAD_MAX).is_ok());
    }

    /// Bytes beyond the limit stop the download, whatever size was claimed.
    #[test]
    fn data_over_the_limit() {
        let mut d = D::folder("x.zip".into());
        d.start("x/a", 0).unwrap();
        let chunk = vec![0u8; 1 << 20];
        for _ in 0..512 {
            d.chunk(&chunk).unwrap();
        }
        assert_eq!(d.chunk(b"!"), Err(TooBig));
    }

    /// Unsafe names are left out and counted, not written into the zip.
    #[test]
    fn unsafe_names_are_skipped() {
        let mut d = D::folder("x.zip".into());
        d.start("../../evil", 4).unwrap();
        d.chunk(b"evil").unwrap();
        d.end();
        d.start("../up/", 0).unwrap();
        d.start("x/ok", 2).unwrap();
        d.chunk(b"ok").unwrap();
        d.end();
        assert_eq!((d.files, d.skipped), (1, 2));
        let out = bytes(d.finish().unwrap().1);
        assert!(!out.windows(4).any(|w| w == b"evil"));
        assert!(!out.windows(3).any(|w| w == b"../"));
        // Only the safe file is in the archive.
        let n = out.len() - 22;
        assert_eq!(u16::from_le_bytes([out[n + 10], out[n + 11]]), 1);
    }

    /// An upload stops once the other computer reports an error or ends it.
    #[test]
    fn uploads_stop_on_error() {
        let mut u = Uploads::default();
        u.start(7);
        assert_eq!(u.next(7), Next::Send);
        assert!(u.error(7));
        assert_eq!(u.next(7), Next::Stop { tell_host: true });
        assert!(u.done(7));
        assert_eq!(u.next(7), Next::Stop { tell_host: false });
        // Refused at once (file transfer off): TransferDone with an error.
        u.start(8);
        assert!(u.done(8));
        assert_eq!(u.next(8), Next::Stop { tell_host: false });
        assert!(!u.error(9));
    }
}
