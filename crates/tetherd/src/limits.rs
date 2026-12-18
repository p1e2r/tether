//! Limits on the relay and the rendezvous, as RustDesk's hbbs/hbbr have them:
//!
//! * Bandwidth: a total limit for everything a relay carries and a limit
//!   per session, in Mbit/s (`TETHER_RELAY_TOTAL_MBPS`,
//!   `TETHER_RELAY_SESSION_MBPS`, else Settings › Relays). Token buckets:
//!   a frame waits until the bucket has room for it.
//! * An IP blocklist (`TETHER_BLOCKLIST`, a text file of addresses and
//!   ranges, `#` comments), read again when the file changes. Connections
//!   from listed addresses are refused before anything else happens.
//! * `TETHER_ALWAYS_USE_RELAY=Y`: devices are never told how to reach each
//!   other directly, so every session goes through a relay.

use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime},
};
use tracing::{info, warn};

/// Bytes per second in one Mbit/s.
pub const BYTES_PER_MBIT: u64 = 125_000;
/// The largest limit that can be set (100 Gbit/s).
pub const MAX_MBPS: u32 = 100_000;

/// A Mbit/s value from the environment: unset or empty is `None`, `0` is no limit.
pub fn mbps_env(name: &str) -> Option<u32> {
    let v = std::env::var(name).ok()?;
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    match parse_mbps(v) {
        Some(m) => Some(m),
        None => {
            warn!("{name}: {v:?} isn't a whole number of Mbit/s (0 to {MAX_MBPS}); ignored");
            None
        }
    }
}

/// A whole number of Mbit/s, 0 to [`MAX_MBPS`].
pub fn parse_mbps(s: &str) -> Option<u32> {
    s.trim().parse::<u32>().ok().filter(|m| *m <= MAX_MBPS)
}

/// A token bucket: `take` says how long to wait before sending `n` bytes
/// at `rate` bytes a second. It holds up to one second of traffic, and a
/// frame bigger than that is let through on credit (the next ones wait).
#[derive(Default)]
pub struct Bucket {
    state: Mutex<(f64, Option<Instant>)>,
}

impl Bucket {
    pub fn take(&self, n: u64, rate: u64, now: Instant) -> Duration {
        let mut s = self.state.lock().unwrap();
        if rate == 0 {
            *s = (0.0, None);
            return Duration::ZERO;
        }
        let rate = rate as f64;
        let elapsed = match s.1 {
            Some(last) => now.saturating_duration_since(last).as_secs_f64(),
            None => 1.0,
        };
        s.0 = (s.0 + elapsed * rate).min(rate) - n as f64;
        s.1 = Some(now);
        if s.0 >= 0.0 { Duration::ZERO } else { Duration::from_secs_f64(-s.0 / rate) }
    }
}

/// A relay's bandwidth limits. The environment wins over the console.
pub struct Limits {
    env_total: Option<u32>,
    env_session: Option<u32>,
    /// Mbit/s now (0: no limit).
    total_mbps: AtomicU64,
    session_mbps: AtomicU64,
    /// Everything the relay carries.
    pub total: Bucket,
}

impl Default for Limits {
    fn default() -> Self {
        Limits::new(None, None)
    }
}

impl Limits {
    pub fn new(env_total: Option<u32>, env_session: Option<u32>) -> Self {
        Limits {
            env_total,
            env_session,
            total_mbps: AtomicU64::new(env_total.unwrap_or(0) as u64),
            session_mbps: AtomicU64::new(env_session.unwrap_or(0) as u64),
            total: Bucket::default(),
        }
    }

    /// From `TETHER_RELAY_TOTAL_MBPS` and `TETHER_RELAY_SESSION_MBPS`.
    pub fn from_env() -> Self {
        let l = Limits::new(mbps_env("TETHER_RELAY_TOTAL_MBPS"), mbps_env("TETHER_RELAY_SESSION_MBPS"));
        if l.env_total.is_some() || l.env_session.is_some() {
            info!("relay bandwidth limits from the environment: total {}, per session {}", show(l.total_mbps()), show(l.session_mbps()));
        }
        l
    }

    /// The console's limits (Mbit/s, 0: none); each one the environment
    /// sets stays as the environment says.
    pub fn set_configured(&self, total: u32, session: u32) {
        self.total_mbps.store(self.env_total.unwrap_or(total) as u64, Ordering::Relaxed);
        self.session_mbps.store(self.env_session.unwrap_or(session) as u64, Ordering::Relaxed);
    }

    pub fn total_mbps(&self) -> u32 {
        self.total_mbps.load(Ordering::Relaxed) as u32
    }

    pub fn session_mbps(&self) -> u32 {
        self.session_mbps.load(Ordering::Relaxed) as u32
    }

    /// Which limits the environment sets (total, per session).
    pub fn env_set(&self) -> (bool, bool) {
        (self.env_total.is_some(), self.env_session.is_some())
    }

    /// How long `n` bytes of a session (with its own bucket) wait.
    pub fn delay(&self, session: &Bucket, n: u64, now: Instant) -> Duration {
        let a = self.total.take(n, self.total_mbps() as u64 * BYTES_PER_MBIT, now);
        let b = session.take(n, self.session_mbps() as u64 * BYTES_PER_MBIT, now);
        a.max(b)
    }

    /// Wait until `n` bytes of a session may go.
    pub async fn wait(&self, session: &Bucket, n: u64) {
        let d = self.delay(session, n, Instant::now());
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }
}

/// `100 Mbit/s`, or `no limit`.
pub fn show(mbps: u32) -> String {
    if mbps == 0 { "no limit".into() } else { format!("{mbps} Mbit/s") }
}

// --- blocklist ---------------------------------------------------------------------

/// Read a blocklist: one address or range a line (`203.0.113.7`,
/// `198.51.100.0/24`, `2001:db8::/32`), `#` starts a comment. Returns the
/// ranges and the lines that aren't addresses.
pub fn parse_blocklist(text: &str) -> (Vec<(IpAddr, u8)>, Vec<String>) {
    let mut nets = Vec::new();
    let mut bad = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        match tether_proto::ipmatch::parse_entry(line) {
            Ok(n) => nets.push(n),
            Err(_) => bad.push(line.to_string()),
        }
    }
    (nets, bad)
}

#[derive(Default)]
struct BlockState {
    nets: Vec<(IpAddr, u8)>,
    /// The file as last read (modified time, length), to see changes.
    seen: Option<(Option<SystemTime>, u64)>,
    /// The file wasn't there at the last check (and that was logged).
    missing: bool,
}

/// The IP blocklist of `TETHER_BLOCKLIST` (no file: nothing is blocked).
#[derive(Default)]
pub struct Blocklist {
    path: Option<PathBuf>,
    state: RwLock<BlockState>,
}

/// How often the file is checked for changes.
pub const BLOCKLIST_CHECK_SECS: u64 = 10;

impl Blocklist {
    pub fn new(path: Option<PathBuf>) -> Self {
        let b = Blocklist { path, state: RwLock::default() };
        b.reload_if_changed();
        b
    }

    pub fn from_env() -> Self {
        Blocklist::new(std::env::var("TETHER_BLOCKLIST").ok().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).map(PathBuf::from))
    }

    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }

    /// Ranges on the list now.
    pub fn len(&self) -> usize {
        self.state.read().unwrap().nets.len()
    }

    /// Read the file again if it changed (or appeared, or went away).
    /// Returns the number of ranges when it was read.
    pub fn reload_if_changed(&self) -> Option<usize> {
        let path = self.path.as_ref()?;
        let meta = std::fs::metadata(path).ok();
        let now_seen = meta.as_ref().map(|m| (m.modified().ok(), m.len()));
        if self.state.read().unwrap().seen == now_seen && now_seen.is_some() {
            return None;
        }
        let Some(seen) = now_seen else {
            let mut s = self.state.write().unwrap();
            if s.missing {
                return None;
            }
            warn!("TETHER_BLOCKLIST: can't read {}; nothing is blocked until it's there", path.display());
            *s = BlockState { missing: true, ..Default::default() };
            return Some(0);
        };
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                warn!("TETHER_BLOCKLIST: can't read {}: {e}; the previous list stays", path.display());
                return None;
            }
        };
        let (nets, bad) = parse_blocklist(&text);
        for b in bad.iter().take(5) {
            warn!("TETHER_BLOCKLIST: {b:?} isn't an IP address or range; skipped");
        }
        let n = nets.len();
        info!("IP blocklist {}: {n} address(es) and range(s)", path.display());
        *self.state.write().unwrap() = BlockState { nets, seen: Some(seen), missing: false };
        Some(n)
    }

    /// Is `ip` (text, maybe with a port) on the list?
    pub fn blocked(&self, ip: &str) -> bool {
        let s = self.state.read().unwrap();
        if s.nets.is_empty() {
            return false;
        }
        let Some(ip) = tether_proto::ipmatch::parse_ip(ip) else { return false };
        s.nets.iter().any(|(net, bits)| tether_proto::ipmatch::contains(*net, *bits, ip))
    }

    /// Check the file every [`BLOCKLIST_CHECK_SECS`] seconds, forever.
    pub async fn watch(self: std::sync::Arc<Self>) {
        if self.path.is_none() {
            return;
        }
        let mut every = tokio::time::interval(Duration::from_secs(BLOCKLIST_CHECK_SECS));
        every.tick().await;
        loop {
            every.tick().await;
            self.reload_if_changed();
        }
    }
}

/// `TETHER_ALWAYS_USE_RELAY=Y` (also `yes`, `true`, `1`).
pub fn always_use_relay_env() -> bool {
    std::env::var("TETHER_ALWAYS_USE_RELAY").is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "y" | "yes" | "true" | "1" | "on"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket() {
        let t0 = Instant::now();
        let b = Bucket::default();
        assert_eq!(b.take(10_000_000, 0, t0), Duration::ZERO, "no limit");
        // 1000 bytes/s: a second's worth goes at once, then it waits.
        assert_eq!(b.take(1000, 1000, t0), Duration::ZERO);
        assert_eq!(b.take(500, 1000, t0), Duration::from_millis(500));
        // The next one queues behind the first's debt.
        assert_eq!(b.take(500, 1000, t0), Duration::from_millis(1000));
        // Two seconds later the debt is paid and there's room again (at most a second's).
        assert_eq!(b.take(1000, 1000, t0 + Duration::from_secs(2)), Duration::ZERO);
        assert_eq!(b.take(1, 1000, t0 + Duration::from_secs(2)), Duration::from_millis(1));
        // A frame bigger than a second's worth goes on credit.
        let big = Bucket::default();
        assert_eq!(big.take(4000, 1000, t0), Duration::from_secs(3));

        // A steady sender gets the rate: 64 KiB frames for 10 s at 1 Mbit/s.
        let b = Bucket::default();
        let rate = BYTES_PER_MBIT;
        let mut now = t0;
        let mut sent = 0u64;
        while now < t0 + Duration::from_secs(10) {
            now += b.take(65_536, rate, now);
            sent += 65_536;
        }
        let got = sent as f64 / 10.0;
        assert!(got > rate as f64 * 0.9 && got < rate as f64 * 1.2, "{got} bytes/s");
    }

    #[test]
    fn limits_and_environment() {
        let l = Limits::new(None, Some(5));
        assert_eq!((l.total_mbps(), l.session_mbps()), (0, 5));
        l.set_configured(100, 20);
        assert_eq!((l.total_mbps(), l.session_mbps()), (100, 5), "the environment wins");
        assert_eq!(l.env_set(), (false, true));
        // Per session: two sessions don't share a bucket; the total is shared.
        let l = Limits::new(None, None);
        l.set_configured(0, 1);
        let (a, b) = (Bucket::default(), Bucket::default());
        let t = Instant::now();
        assert_eq!(l.delay(&a, BYTES_PER_MBIT, t), Duration::ZERO);
        assert_eq!(l.delay(&b, BYTES_PER_MBIT, t), Duration::ZERO, "its own bucket");
        assert_eq!(l.delay(&a, BYTES_PER_MBIT / 2, t), Duration::from_millis(500));
        l.set_configured(1, 0);
        let (c, d) = (Bucket::default(), Bucket::default());
        assert_eq!(l.delay(&c, BYTES_PER_MBIT, t), Duration::ZERO);
        assert_eq!(l.delay(&d, BYTES_PER_MBIT / 2, t), Duration::from_millis(500), "the total is shared");
        assert_eq!(parse_mbps(" 250 "), Some(250));
        assert_eq!(parse_mbps("0"), Some(0));
        assert_eq!(parse_mbps("-1"), None);
        assert_eq!(parse_mbps("1.5"), None);
        assert_eq!(parse_mbps("100001"), None);
        assert_eq!(show(0), "no limit");
    }

    #[test]
    fn blocklist() {
        let (nets, bad) = parse_blocklist("# bad actors\n203.0.113.7\n198.51.100.0/24  # a whole range\n\n2001:db8::/32\nexample.com\n10.0.0.0/40\n");
        assert_eq!(nets.len(), 3);
        assert_eq!(bad, vec!["example.com".to_string(), "10.0.0.0/40".to_string()]);

        let dir = std::env::temp_dir().join(format!("tetherd-block-{}", tether_proto::crypto::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("blocked.txt");
        let none = Blocklist::new(None);
        assert!(!none.blocked("203.0.113.7") && none.reload_if_changed().is_none());

        let b = Blocklist::new(Some(f.clone()));
        assert!(!b.blocked("203.0.113.7"), "no file: nothing is blocked");
        assert_eq!(b.reload_if_changed(), None, "still no file: nothing new");
        std::fs::write(&f, "203.0.113.7\n198.51.100.0/24\n2001:db8::/32\n").unwrap();
        assert_eq!(b.reload_if_changed(), Some(3));
        assert_eq!(b.reload_if_changed(), None, "unchanged");
        assert!(b.blocked("203.0.113.7"));
        assert!(b.blocked("203.0.113.7:51234"));
        assert!(b.blocked("::ffff:198.51.100.200"));
        assert!(b.blocked("2001:db8:5::1"));
        assert!(!b.blocked("203.0.113.8"));
        assert!(!b.blocked("not an address"));
        // A change is picked up (the length differs even if the time doesn't).
        std::fs::write(&f, "# emptied\n").unwrap();
        assert_eq!(b.reload_if_changed(), Some(0));
        assert!(!b.blocked("203.0.113.7"));
        std::fs::write(&f, "203.0.113.0/24\n").unwrap();
        assert_eq!(b.reload_if_changed(), Some(1));
        assert!(b.blocked("203.0.113.99"));
        // The file going away unblocks everyone.
        std::fs::remove_file(&f).unwrap();
        assert_eq!(b.reload_if_changed(), Some(0));
        assert!(!b.blocked("203.0.113.99"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
