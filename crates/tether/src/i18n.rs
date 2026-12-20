//! The app's languages (RustDesk's "Language" setting).
//!
//! Strings are looked up by their English text, gettext style: `tr("Connect")`
//! gives the current language's word, or the English when it has none.
//! Strings with values use numbered placeholders: `trf("Connected to {0}",
//! &[&id])`. `n_("...")` only marks a string for translation where it is
//! written down (in a table, say) and translated later with `tr`.
//!
//! Each language is a Rust file in `i18n/` with a slice of (English,
//! translation) pairs; the tests check that every language translates every
//! string the UI uses.

use std::{
    collections::HashMap,
    fmt::Display,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

mod de;
mod es;
mod fr;
mod id;
mod it;
mod ja;
mod ko;
mod nl;
mod pl;
mod pt_br;
mod ru;
mod tr;
mod vi;
mod zh_cn;
mod zh_tw;

type Table = &'static [(&'static str, &'static str)];

/// A language the app speaks.
pub struct Lang {
    /// What the config stores, e.g. `de` or `zh-CN`.
    pub code: &'static str,
    /// The language's name in itself.
    pub name: &'static str,
    table: Table,
}

/// English first (it needs no table), then the others.
pub const LANGS: &[Lang] = &[
    Lang { code: "en", name: "English", table: &[] },
    Lang { code: "id", name: "Bahasa Indonesia", table: id::T },
    Lang { code: "es", name: "Español", table: es::T },
    Lang { code: "fr", name: "Français", table: fr::T },
    Lang { code: "de", name: "Deutsch", table: de::T },
    Lang { code: "pt-BR", name: "Português (Brasil)", table: pt_br::T },
    Lang { code: "it", name: "Italiano", table: it::T },
    Lang { code: "nl", name: "Nederlands", table: nl::T },
    Lang { code: "pl", name: "Polski", table: pl::T },
    Lang { code: "ru", name: "Русский", table: ru::T },
    Lang { code: "tr", name: "Türkçe", table: tr::T },
    Lang { code: "vi", name: "Tiếng Việt", table: vi::T },
    Lang { code: "zh-CN", name: "简体中文", table: zh_cn::T },
    Lang { code: "zh-TW", name: "繁體中文", table: zh_tw::T },
    Lang { code: "ja", name: "日本語", table: ja::T },
    Lang { code: "ko", name: "한국어", table: ko::T },
];

/// One lookup map per language, each built the first time that language is
/// used (so only the language in use is in memory).
static MAPS: [OnceLock<HashMap<&'static str, &'static str>>; LANGS.len()] = [const { OnceLock::new() }; LANGS.len()];

fn map(i: usize) -> &'static HashMap<&'static str, &'static str> {
    MAPS[i].get_or_init(|| LANGS[i].table.iter().copied().collect())
}

/// The language in use, as an index into `LANGS`.
static CURRENT: AtomicUsize = AtomicUsize::new(0);

/// Use the language with this code; empty (or unknown) follows the system.
pub fn set(code: &str) {
    let code = if code.is_empty() { system() } else { code };
    let i = LANGS.iter().position(|l| l.code.eq_ignore_ascii_case(code)).unwrap_or(0);
    CURRENT.store(i, Ordering::Relaxed);
}

/// The system's language, as one of `LANGS`' codes (English if it isn't one).
pub fn system() -> &'static str {
    sys_locale::get_locale().map_or("en", |l| from_locale(&l))
}

/// A locale such as `de-DE`, `zh-Hant-TW` or `pt_BR.UTF-8` as one of
/// `LANGS`' codes.
fn from_locale(locale: &str) -> &'static str {
    let l = locale.split('.').next().unwrap_or("").to_ascii_lowercase().replace('_', "-");
    let mut parts = l.split('-');
    let lang = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    match lang {
        "zh" if rest.iter().any(|p| matches!(*p, "hant" | "tw" | "hk" | "mo")) => "zh-TW",
        "zh" => "zh-CN",
        "pt" => "pt-BR",
        // Old Java-style code for Indonesian.
        "in" => "id",
        _ => LANGS.iter().find(|x| x.code == lang).map_or("en", |x| x.code),
    }
}

/// The current language's translation of an English string, or the string
/// itself when there is none.
pub fn tr(s: &str) -> &str {
    let i = CURRENT.load(Ordering::Relaxed);
    if i == 0 {
        return s;
    }
    match map(i).get(s) {
        Some(t) => t,
        None => s,
    }
}

/// [`tr`], then `{0}`, `{1}`... replaced by `args`.
pub fn trf(s: &str, args: &[&dyn Display]) -> String {
    fill(tr(s), args)
}

fn fill(s: &str, args: &[&dyn Display]) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let n = after.find('}').and_then(|close| after[..close].parse::<usize>().ok().map(|n| (n, close)));
        match n {
            Some((n, close)) if n < args.len() => {
                out.push_str(&args[n].to_string());
                rest = &after[close + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Marks a string for translation without translating it (yet).
pub const fn n_(s: &'static str) -> &'static str {
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The UI's source, where the strings are marked.
    const SOURCES: &[(&str, &str)] = &[
        ("cm.rs", include_str!("ui/cm.rs")),
        ("files.rs", include_str!("ui/files.rs")),
        ("home.rs", include_str!("ui/home.rs")),
        ("mod.rs", include_str!("ui/mod.rs")),
        ("ontop.rs", include_str!("ui/ontop.rs")),
        ("recordings.rs", include_str!("ui/recordings.rs")),
        ("remote.rs", include_str!("ui/remote.rs")),
        ("terminal.rs", include_str!("ui/terminal.rs")),
        ("tunnels.rs", include_str!("ui/tunnels.rs")),
        ("widgets.rs", include_str!("ui/widgets.rs")),
    ];

    /// The string literal at the start of `s` (after its opening quote),
    /// unescaped, and the rest.
    fn literal(s: &str) -> Option<String> {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => return Some(out),
                '\\' => match chars.next()? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    c => out.push(c),
                },
                c => out.push(c),
            }
        }
        None
    }

    /// Every string the UI hands to `tr`, `trf` or `n_` as a literal.
    fn used_in_source() -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for (file, src) in SOURCES {
            for call in ["tr(\"", "trf(\"", "n_(\""] {
                for (at, _) in src.match_indices(call) {
                    let before = src[..at].chars().next_back();
                    if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        continue;
                    }
                    let k = literal(&src[at + call.len()..]).unwrap_or_else(|| panic!("unclosed string in {file}"));
                    keys.insert(k);
                }
            }
        }
        keys
    }

    /// The controller's status lines, which the session window translates.
    const STATUSES: &[&str] = &["Connecting directly…", "Asking the server…", "Connecting…", "Waiting for the other person to accept…"];

    #[test]
    fn statuses_are_the_controllers() {
        let src = include_str!("controller.rs");
        for s in STATUSES {
            assert!(src.contains(&format!("Event::Status(\"{s}\"")), "the controller no longer says \"{s}\"");
        }
    }

    /// Strings from outside the UI that it translates (labels of settings,
    /// the controller's status lines).
    fn used_elsewhere() -> BTreeSet<String> {
        let mut keys: BTreeSet<String> = STATUSES.iter().map(|s| s.to_string()).collect();
        for q in crate::config::Quality::ALL {
            keys.insert(q.label().to_string());
        }
        for c in crate::config::CodecPref::ALL {
            keys.insert(c.label().to_string());
        }
        for v in crate::config::Verify::ALL {
            keys.insert(v.label().to_string());
        }
        // The controller's errors in the password box.
        keys.insert("Wrong password".into());
        keys.insert("Wrong code".into());
        for f in tether_proto::msg::Permissions::default().fields() {
            keys.insert(f.1.to_string());
        }
        keys
    }

    fn all_keys() -> BTreeSet<String> {
        let mut k = used_in_source();
        k.extend(used_elsewhere());
        // Names of codecs and the like stay as they are.
        k.retain(|s| tr_needed(s));
        k
    }

    /// Strings with no words to translate.
    fn tr_needed(s: &str) -> bool {
        !matches!(s, "H.264")
    }

    fn placeholders(s: &str) -> Vec<String> {
        let mut v: Vec<String> = s
            .match_indices('{')
            .filter_map(|(i, _)| {
                let rest = &s[i + 1..];
                let end = rest.find('}')?;
                rest[..end].parse::<usize>().ok().map(|n| format!("{{{n}}}"))
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn every_language_has_every_string() {
        let keys = all_keys();
        assert!(keys.len() > 100, "found only {} strings", keys.len());
        for l in &LANGS[1..] {
            let have: BTreeSet<String> = l.table.iter().map(|(k, _)| k.to_string()).collect();
            let missing: Vec<_> = keys.difference(&have).collect();
            assert!(missing.is_empty(), "{} is missing {} strings: {missing:?}", l.code, missing.len());
            let stale: Vec<_> = have.difference(&keys).collect();
            assert!(stale.is_empty(), "{} has {} strings the app doesn't use: {stale:?}", l.code, stale.len());
        }
    }

    #[test]
    fn translations_are_whole() {
        for l in &LANGS[1..] {
            let mut seen = BTreeSet::new();
            for (k, v) in l.table {
                assert!(seen.insert(*k), "{}: \"{k}\" is there twice", l.code);
                assert!(!v.trim().is_empty(), "{}: \"{k}\" has an empty translation", l.code);
                assert_eq!(placeholders(k), placeholders(v), "{}: placeholders of \"{k}\" differ in \"{v}\"", l.code);
            }
        }
    }

    #[test]
    fn codes_are_unique() {
        let codes: BTreeSet<_> = LANGS.iter().map(|l| l.code).collect();
        assert_eq!(codes.len(), LANGS.len());
    }

    #[test]
    fn locales() {
        assert_eq!(from_locale("de-DE"), "de");
        assert_eq!(from_locale("en_US.UTF-8"), "en");
        assert_eq!(from_locale("zh-Hans-CN"), "zh-CN");
        assert_eq!(from_locale("zh-TW"), "zh-TW");
        assert_eq!(from_locale("zh_HK"), "zh-TW");
        assert_eq!(from_locale("pt-PT"), "pt-BR");
        assert_eq!(from_locale("in-ID"), "id");
        assert_eq!(from_locale("ja"), "ja");
        assert_eq!(from_locale("xx-YY"), "en");
    }

    #[test]
    fn filling() {
        assert_eq!(fill("Connected to {0}", &[&"123"]), "Connected to 123");
        assert_eq!(fill("{1} of {0}", &[&1, &2]), "2 of 1");
        assert_eq!(fill("a {b} {9}", &[&1]), "a {b} {9}");
    }
}
