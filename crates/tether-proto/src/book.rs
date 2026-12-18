//! Address books kept on the server: a personal book for each account and
//! shared books an account can read or write. The app and the server change
//! a book with the same small operations, so both apply them the same way.

use serde::{Deserialize, Serialize};

/// Most entries one book may hold.
pub const MAX_ENTRIES: usize = 5000;
/// Most tags one book may have.
pub const MAX_TAGS: usize = 200;

/// One computer in an address book.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookEntry {
    /// The computer's ID (or an IP address for direct LAN connections).
    pub id: String,
    // Optional in JSON (the server's API); postcard always carries them.
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub note: String,
    /// This computer's password, shared with everyone who can read the book
    /// (RustDesk's device password in a shared book). Empty: the book's.
    #[serde(default)]
    pub password: String,
}

/// The contents of a book: its tags (in the order they were made) and entries
/// (in the order they were added).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    pub tags: Vec<String>,
    pub entries: Vec<BookEntry>,
    /// Tag colours as 0xRRGGBB (tags without one use the default colour).
    #[serde(default)]
    pub colors: Vec<(String, u32)>,
    /// The book's password, for every computer in it without its own.
    #[serde(default)]
    pub password: String,
}

/// A change to a book.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BookOp {
    /// Add an entry, or replace the one with the same ID. Its tags are added
    /// to the book's tags.
    Upsert(BookEntry),
    /// Take the entry with this ID out.
    Remove(String),
    AddTag(String),
    /// Rename a tag everywhere; renaming onto an existing tag merges them.
    RenameTag { from: String, to: String },
    /// Delete a tag; the entries that had it stay.
    RemoveTag(String),
    /// Give a tag a colour (0xRRGGBB); `None` goes back to the default.
    SetTagColor { tag: String, color: Option<u32> },
}

/// What the account may do with a book, as the server reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookInfo {
    pub id: i64,
    pub name: String,
    /// The account's own "My address book".
    pub personal: bool,
    pub writable: bool,
    /// Who owns (made) it.
    pub owner: String,
    /// Goes up with every change.
    pub rev: i64,
    /// Full control: may also rename, share and delete it.
    #[serde(default)]
    pub full: bool,
}

/// The server's answer to a book request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BookReply {
    List(Vec<BookInfo>),
    Book { info: BookInfo, book: Book },
    Failed(String),
}

fn clean(s: &str, max: usize) -> String {
    let s = s.trim();
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// An entry's ID: an ID as `id::normalize` makes it, or an IP address
/// (with an optional port) kept as typed.
pub fn entry_id(s: &str) -> Option<String> {
    if let Some(id) = crate::id::normalize(s) {
        return Some(id);
    }
    let s = s.trim();
    let ok = !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit() || ".:[]".contains(c));
    ok.then(|| s.to_string())
}

/// The tag colours the console and the apps offer (0xRRGGBB).
pub const TAG_COLORS: [(&str, u32); 12] = [
    ("Red", 0xE53935),
    ("Pink", 0xD81B60),
    ("Purple", 0x8E24AA),
    ("Indigo", 0x3949AB),
    ("Blue", 0x1E88E5),
    ("Cyan", 0x00ACC1),
    ("Teal", 0x00897B),
    ("Green", 0x43A047),
    ("Lime", 0xC0CA33),
    ("Amber", 0xFFB300),
    ("Orange", 0xFB8C00),
    ("Brown", 0x6D4C41),
];

/// The offered colour nearest to `c` (its index in [`TAG_COLORS`]).
pub fn nearest_color(c: u32) -> usize {
    let d = |a: u32| {
        let ch = |x: u32, s: u32| ((x >> s) & 0xff) as i32;
        (0..3).map(|i| (ch(a, i * 8) - ch(c, i * 8)).pow(2)).sum::<i32>()
    };
    (0..TAG_COLORS.len()).min_by_key(|&i| d(TAG_COLORS[i].1)).unwrap_or(0)
}

impl Book {
    pub fn entry(&self, id: &str) -> Option<&BookEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// A tag's colour, if it has one.
    pub fn color(&self, tag: &str) -> Option<u32> {
        self.colors.iter().find(|(t, _)| t == tag).map(|(_, c)| *c)
    }

    /// The password to try for an entry: its own, else the book's.
    pub fn password_for(&self, id: &str) -> Option<&str> {
        let own = self.entry(id).map(|e| e.password.as_str()).filter(|p| !p.is_empty());
        own.or(Some(self.password.as_str()).filter(|p| !p.is_empty()))
    }

    fn add_tag(&mut self, t: &str) -> Result<(), &'static str> {
        if !self.tags.iter().any(|x| x == t) {
            if self.tags.len() >= MAX_TAGS {
                return Err("too many tags in this address book");
            }
            self.tags.push(t.to_string());
        }
        Ok(())
    }

    /// Apply one change, checking sizes. Nothing changes when it fails.
    pub fn apply(&mut self, op: &BookOp) -> Result<(), &'static str> {
        match op {
            BookOp::Upsert(e) => {
                let id = entry_id(&e.id).ok_or("that isn't an ID or an IP address")?;
                let mut tags: Vec<String> = Vec::new();
                for t in &e.tags {
                    let t = clean(t, 32);
                    if !t.is_empty() && !tags.contains(&t) {
                        tags.push(t);
                    }
                }
                if tags.len() > 50 {
                    return Err("too many tags on one computer");
                }
                let entry = BookEntry { id: id.clone(), alias: clean(&e.alias, 64), tags, note: clean(&e.note, 500), password: e.password.chars().take(128).collect() };
                let new_tags = entry.tags.iter().filter(|t| !self.tags.contains(t)).count();
                if self.tags.len() + new_tags > MAX_TAGS {
                    return Err("too many tags in this address book");
                }
                match self.entries.iter_mut().find(|x| x.id == id) {
                    Some(x) => *x = entry.clone(),
                    None => {
                        if self.entries.len() >= MAX_ENTRIES {
                            return Err("this address book is full");
                        }
                        self.entries.push(entry.clone());
                    }
                }
                for t in &entry.tags {
                    self.add_tag(t)?;
                }
            }
            BookOp::Remove(id) => self.entries.retain(|e| e.id != *id),
            BookOp::AddTag(t) => {
                let t = clean(t, 32);
                if t.is_empty() {
                    return Err("a tag needs a name");
                }
                self.add_tag(&t)?;
            }
            BookOp::RenameTag { from, to } => {
                let to = clean(to, 32);
                if to.is_empty() || *from == to {
                    return Ok(());
                }
                if self.tags.contains(&to) {
                    self.tags.retain(|t| t != from);
                    self.colors.retain(|(t, _)| t != from);
                } else if let Some(t) = self.tags.iter_mut().find(|t| *t == from) {
                    *t = to.clone();
                    if let Some(c) = self.colors.iter_mut().find(|(t, _)| t == from) {
                        c.0 = to.clone();
                    }
                }
                for e in &mut self.entries {
                    if e.tags.contains(from) {
                        e.tags.retain(|t| t != from);
                        if !e.tags.contains(&to) {
                            e.tags.push(to.clone());
                        }
                    }
                }
            }
            BookOp::SetTagColor { tag, color } => {
                if !self.tags.contains(tag) {
                    return Err("there's no such tag");
                }
                self.colors.retain(|(t, _)| t != tag);
                if let Some(c) = color {
                    self.colors.push((tag.clone(), c & 0xFF_FFFF));
                }
            }
            BookOp::RemoveTag(t) => {
                self.colors.retain(|(x, _)| x != t);
                self.tags.retain(|x| x != t);
                for e in &mut self.entries {
                    e.tags.retain(|x| x != t);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(id: &str, alias: &str, tags: &[&str]) -> BookEntry {
        BookEntry { id: id.into(), alias: alias.into(), tags: tags.iter().map(|t| t.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn ops() {
        let mut b = Book::default();
        b.apply(&BookOp::Upsert(e("123 456 789", " Office ", &["work", "work", " "]))).unwrap();
        b.apply(&BookOp::Upsert(e("192.168.1.5", "", &["home"]))).unwrap();
        assert_eq!(b.entries[0].id, "123456789");
        assert_eq!(b.entries[0].alias, "Office");
        assert_eq!(b.entries[0].tags, ["work"]);
        assert_eq!(b.tags, ["work", "home"]);
        assert!(b.apply(&BookOp::Upsert(e("not an id!", "", &[]))).is_err());
        // Replace keeps the position.
        b.apply(&BookOp::Upsert(e("123456789", "Desk", &["home"]))).unwrap();
        assert_eq!(b.entries[0].alias, "Desk");
        b.apply(&BookOp::RenameTag { from: "home".into(), to: "house".into() }).unwrap();
        assert_eq!(b.tags, ["work", "house"]);
        assert_eq!(b.entries[1].tags, ["house"]);
        // Renaming onto an existing tag merges them.
        b.apply(&BookOp::RenameTag { from: "house".into(), to: "work".into() }).unwrap();
        assert_eq!(b.tags, ["work"]);
        assert_eq!(b.entries[0].tags, ["work"]);
        b.apply(&BookOp::RemoveTag("work".into())).unwrap();
        assert!(b.tags.is_empty() && b.entries.iter().all(|e| e.tags.is_empty()));
        b.apply(&BookOp::Remove("123456789".into())).unwrap();
        assert_eq!(b.entries.len(), 1);
        assert!(b.apply(&BookOp::AddTag("  ".into())).is_err());
    }

    #[test]
    fn limits() {
        let mut b = Book::default();
        for i in 0..MAX_TAGS {
            b.apply(&BookOp::AddTag(format!("t{i}"))).unwrap();
        }
        let before = b.clone();
        assert!(b.apply(&BookOp::Upsert(e("123456789", "", &["new"]))).is_err());
        assert_eq!(b, before, "a refused change changes nothing");
    }
}
