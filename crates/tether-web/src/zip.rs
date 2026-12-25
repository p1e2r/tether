//! A folder downloaded from the web client arrives as one `.zip` (stored,
//! not compressed), so the browser saves one file instead of asking about
//! many.
//!
//! The writer only makes the headers: the caller keeps each file's bytes
//! where it likes (in the page, outside WebAssembly memory) and puts them
//! after the header `entry` returns. The archive is
//! `entry(a) ++ a's bytes ++ entry(b) ++ b's bytes ++ … ++ finish()`.

/// Why a file can't go into the archive.
#[derive(Debug, PartialEq, Eq)]
pub enum Skip {
    /// The name isn't a safe relative path, or is too long for a zip.
    Name,
    /// The archive is full (65535 entries or 4 GiB).
    Full,
}

#[derive(Default)]
pub struct Zip {
    /// Bytes of the archive so far (headers and data).
    len: u64,
    central: Vec<u8>,
    count: u16,
}

impl Zip {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The local header of a file (or, for a name ending in `/`, a folder)
    /// of `size` bytes with checksum `crc`; its bytes follow it. `name` must
    /// already be safe (see `safe_name`).
    pub fn entry(&mut self, name: &str, size: u64, crc: u32) -> Result<Vec<u8>, Skip> {
        if name.is_empty() || name.len() > u16::MAX as usize {
            return Err(Skip::Name);
        }
        let offset = self.len;
        let end = offset + 30 + name.len() as u64 + size;
        if self.count == u16::MAX
            || end > u32::MAX as u64
            // Room left for this entry's central record and the end record.
            || end + self.central.len() as u64 + 46 + name.len() as u64 + 22 > u32::MAX as u64
        {
            return Err(Skip::Full);
        }
        let (size, nlen) = (size as u32, name.len() as u16);
        // Bit 11: the name is UTF-8.
        let flags: u16 = 1 << 11;
        let mut local = Vec::with_capacity(30 + name.len());
        local.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&flags.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes()); // stored
        local.extend_from_slice(&0u16.to_le_bytes()); // time
        local.extend_from_slice(&0x21u16.to_le_bytes()); // date: 1980-01-01
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&size.to_le_bytes());
        local.extend_from_slice(&size.to_le_bytes());
        local.extend_from_slice(&nlen.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());

        let c = &mut self.central;
        c.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        c.extend_from_slice(&20u16.to_le_bytes()); // made by
        c.extend_from_slice(&20u16.to_le_bytes()); // needed
        c.extend_from_slice(&flags.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&0x21u16.to_le_bytes());
        c.extend_from_slice(&crc.to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&nlen.to_le_bytes());
        c.extend_from_slice(&[0; 8]); // extra, comment, disk, internal attributes
        let external: u32 = if name.ends_with('/') { 0x10 } else { 0 };
        c.extend_from_slice(&external.to_le_bytes());
        c.extend_from_slice(&(offset as u32).to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        self.count += 1;
        self.len = end;
        Ok(local)
    }

    /// The central directory and end record: the archive's last bytes.
    pub fn finish(self) -> Vec<u8> {
        let mut out = self.central;
        let size = out.len() as u32;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(self.len as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

/// A name from the other computer as a safe path inside the archive:
/// relative, `/`-separated, no `..`, no drive letter or leading slash, no
/// control characters. `None` if nothing safe is left or it is too long.
pub fn safe_name(raw: &str) -> Option<String> {
    let dir = raw.ends_with(['/', '\\']);
    let mut parts = vec![];
    for (i, p) in raw.split(['/', '\\']).enumerate() {
        match p {
            "" | "." => continue,
            ".." => return None,
            // A drive ("C:") at the start.
            _ if i == 0
                && p.len() == 2
                && p.ends_with(':')
                && p.as_bytes()[0].is_ascii_alphabetic() =>
            {
                continue
            }
            _ => parts.push(
                p.chars()
                    .map(|c| if c.is_control() || c == ':' { '_' } else { c })
                    .collect::<String>(),
            ),
        }
    }
    if parts.is_empty() {
        return None;
    }
    let mut name = parts.join("/");
    if dir {
        name.push('/');
    }
    (name.len() <= u16::MAX as usize).then_some(name)
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC: [u32; 256] = crc_table();

/// CRC-32 of data that arrives in pieces.
#[derive(Clone, Copy)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Crc32(!0)
    }
}

impl Crc32 {
    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for b in data {
            crc = CRC[((crc ^ *b as u32) & 0xff) as usize] ^ (crc >> 8);
        }
        self.0 = crc;
    }

    pub fn value(&self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::default();
    c.update(data);
    c.value()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_the_standard() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        let mut c = Crc32::default();
        c.update(b"1234");
        c.update(b"56789");
        assert_eq!(c.value(), 0xCBF4_3926);
    }

    #[test]
    fn archive_layout() {
        let mut z = Zip::default();
        assert!(z.is_empty());
        let mut b = z.entry("Docs/", 0, 0).unwrap();
        b.extend(z.entry("Docs/a.txt", 5, crc32(b"hello")).unwrap());
        b.extend_from_slice(b"hello");
        assert_eq!(z.len(), b.len() as u64);
        b.extend(z.finish());
        assert_eq!(&b[..4], b"PK\x03\x04");
        let end = b.len() - 22;
        assert_eq!(&b[end..end + 4], b"PK\x05\x06");
        assert_eq!(u16::from_le_bytes([b[end + 10], b[end + 11]]), 2);
        // The central directory starts where the end record says.
        let start = u32::from_le_bytes(b[end + 16..end + 20].try_into().unwrap()) as usize;
        assert_eq!(&b[start..start + 4], b"PK\x01\x02");
        if let Ok(dir) = std::env::var("TETHER_ZIP_OUT") {
            std::fs::write(dir, &b).unwrap();
        }
    }

    /// Names from the other computer can't point outside the folder.
    #[test]
    fn names_stay_inside_the_archive() {
        assert_eq!(safe_name("Docs/a.txt").as_deref(), Some("Docs/a.txt"));
        assert_eq!(safe_name("Docs/").as_deref(), Some("Docs/"));
        assert_eq!(
            safe_name("Docs\\sub\\a.txt").as_deref(),
            Some("Docs/sub/a.txt")
        );
        assert_eq!(safe_name("../../x"), None);
        assert_eq!(safe_name("Docs/../../x"), None);
        assert_eq!(safe_name("/etc/x").as_deref(), Some("etc/x"));
        assert_eq!(safe_name("C:\\x").as_deref(), Some("x"));
        assert_eq!(safe_name("C:x").as_deref(), Some("C_x"));
        assert_eq!(safe_name("a/./b//c").as_deref(), Some("a/b/c"));
        assert_eq!(safe_name("a\u{0}b").as_deref(), Some("a_b"));
        assert_eq!(safe_name("/"), None);
        assert_eq!(safe_name(""), None);
        assert_eq!(safe_name(&"a".repeat(70_000)), None);
    }

    /// A name too long for a zip is refused, not cut (which broke the archive).
    #[test]
    fn long_names_are_refused() {
        let mut z = Zip::default();
        assert_eq!(z.entry(&"a".repeat(65_536), 0, 0), Err(Skip::Name));
        assert!(z.entry(&"a".repeat(65_535), 0, 0).is_ok());
    }

    /// Past 65535 entries the archive says it is full.
    #[test]
    fn full_archive() {
        let mut z = Zip::default();
        for i in 0..u16::MAX {
            assert!(z.entry(&format!("{i}"), 0, 0).is_ok());
        }
        assert_eq!(z.entry("one more", 0, 0), Err(Skip::Full));
        let end = z.finish();
        let n = end.len() - 22;
        assert_eq!(u16::from_le_bytes([end[n + 10], end[n + 11]]), u16::MAX);
    }
}
