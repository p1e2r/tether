//! Where computers and relays are, for choosing the nearest relay.
//!
//! Like RustDesk Server Pro, the server reads a MaxMind GeoLite2 City (or
//! GeoIP2 City) database: `<data>/GeoLite2-City.mmdb`, or the file named by
//! `TETHER_GEOIP_FILE`. MaxMind gives the database away free after signing
//! up; it isn't shipped with tether. Without it, relays are chosen by load
//! alone. An admin can also type a relay's coordinates (its Geo override),
//! which wins over the database.
//!
//! The file is read again when an admin presses Reload in Settings › Relays,
//! and on its own when it changes on disk (checked every minute), so a cron
//! job can keep it current.

use maxminddb::{geoip2, Reader};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::SystemTime,
};
use tracing::{info, warn};

pub const DEFAULT_FILE: &str = "GeoLite2-City.mmdb";

/// A place on Earth: latitude, longitude in degrees.
pub type Point = (f64, f64);

#[derive(Default)]
struct Loaded {
    reader: Option<Arc<Reader<Vec<u8>>>>,
    /// Why the last load failed (no file is not an error).
    error: Option<String>,
    /// File time of what's loaded, to notice a new file.
    mtime: Option<SystemTime>,
    /// When it was loaded (Unix seconds).
    loaded: u64,
}

/// The location database, if there is one.
#[derive(Default)]
pub struct Geo {
    path: PathBuf,
    inner: RwLock<Loaded>,
}

/// What the console shows about the database.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Status {
    pub path: String,
    pub loaded: bool,
    pub error: Option<String>,
    /// `GeoLite2-City`, ...
    pub kind: String,
    /// When MaxMind built it (Unix seconds).
    pub built: u64,
    pub loaded_at: u64,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl Geo {
    /// The file to use: `TETHER_GEOIP_FILE`, else the data folder's.
    pub fn path_for(data_dir: &Path) -> PathBuf {
        std::env::var("TETHER_GEOIP_FILE").ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from).unwrap_or_else(|| data_dir.join(DEFAULT_FILE))
    }

    /// Open the database at `path` if it's there.
    pub fn open(path: PathBuf) -> Geo {
        let g = Geo { path, inner: RwLock::default() };
        g.reload();
        g
    }

    /// Read the file again. A broken file keeps the last good one.
    pub fn reload(&self) -> Status {
        let path = &self.path;
        if path.as_os_str().is_empty() {
            return self.status();
        }
        let m = mtime(path);
        if m.is_none() {
            let mut l = self.inner.write().unwrap();
            if l.reader.take().is_some() {
                info!("location database {} is gone; relays are chosen by load", path.display());
            }
            *l = Loaded::default();
            drop(l);
            return self.status();
        }
        match Reader::open_readfile(path) {
            Ok(r) => {
                let ok = r.metadata().database_type.contains("City");
                let mut l = self.inner.write().unwrap();
                if ok {
                    info!("location database {} loaded ({}, built {})", path.display(), r.metadata().database_type, r.metadata().build_epoch);
                    *l = Loaded { reader: Some(Arc::new(r)), error: None, mtime: m, loaded: crate::now() };
                } else {
                    let e = format!("{} is a {} database; a City database is needed", path.display(), r.metadata().database_type);
                    warn!("{e}");
                    l.error = Some(e);
                    l.mtime = m;
                }
            }
            Err(e) => {
                let e = format!("couldn't read {}: {e}", path.display());
                warn!("location database: {e}");
                let mut l = self.inner.write().unwrap();
                l.error = Some(e);
                l.mtime = m;
            }
        }
        self.status()
    }

    /// Reload when the file was replaced, added or removed.
    pub fn reload_if_changed(&self) {
        let now = mtime(&self.path);
        let had = self.inner.read().unwrap().mtime;
        if now != had {
            self.reload();
        }
    }

    pub fn status(&self) -> Status {
        let l = self.inner.read().unwrap();
        Status {
            path: self.path.display().to_string(),
            loaded: l.reader.is_some(),
            error: l.error.clone(),
            kind: l.reader.as_ref().map(|r| r.metadata().database_type.clone()).unwrap_or_default(),
            built: l.reader.as_ref().map(|r| r.metadata().build_epoch).unwrap_or(0),
            loaded_at: l.loaded,
        }
    }

    pub fn available(&self) -> bool {
        self.inner.read().unwrap().reader.is_some()
    }

    /// Where an address is, if the database knows (not for private ones).
    pub fn locate(&self, ip: IpAddr) -> Option<Point> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            ip => ip,
        };
        let reader = self.inner.read().unwrap().reader.clone()?;
        let found = reader.lookup(ip).ok()?;
        let city: geoip2::City = found.decode().ok()??;
        Some((city.location.latitude?, city.location.longitude?))
    }
}

/// Distance along the Earth's surface, in kilometres.
pub fn distance_km(a: Point, b: Point) -> f64 {
    const R: f64 = 6371.0;
    let (la1, lo1, la2, lo2) = (a.0.to_radians(), a.1.to_radians(), b.0.to_radians(), b.1.to_radians());
    let h = ((la2 - la1) / 2.0).sin().powi(2) + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * R * h.sqrt().min(1.0).asin()
}

/// `48.8566, 2.3522` (latitude, longitude). Empty: none.
pub fn parse_point(s: &str) -> Result<Option<Point>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let bad = || "Type the location as latitude, longitude, like 48.8566, 2.3522".to_string();
    let parts: Vec<&str> = s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).collect();
    if parts.len() != 2 {
        return Err(bad());
    }
    let lat: f64 = parts[0].parse().map_err(|_| bad())?;
    let lon: f64 = parts[1].parse().map_err(|_| bad())?;
    if !lat.is_finite() || !lon.is_finite() || !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return Err("Latitude is -90 to 90 and longitude -180 to 180".into());
    }
    Ok(Some((lat, lon)))
}

/// A point as it's stored and shown.
pub fn format_point(p: Point) -> String {
    format!("{:.4}, {:.4}", p.0, p.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distances() {
        let paris = (48.8566, 2.3522);
        let london = (51.5074, -0.1278);
        let jakarta = (-6.2088, 106.8456);
        let d = distance_km(paris, london);
        assert!((d - 344.0).abs() < 5.0, "{d}");
        let d = distance_km(paris, jakarta);
        assert!((d - 11_600.0).abs() < 100.0, "{d}");
        assert_eq!(distance_km(paris, paris), 0.0);
    }

    #[test]
    fn points() {
        assert_eq!(parse_point(""), Ok(None));
        assert_eq!(parse_point(" 48.85, 2.35 "), Ok(Some((48.85, 2.35))));
        assert_eq!(parse_point("-6.2 106.8"), Ok(Some((-6.2, 106.8))));
        assert!(parse_point("91, 0").is_err());
        assert!(parse_point("0, 181").is_err());
        assert!(parse_point("paris").is_err());
        assert!(parse_point("1, 2, 3").is_err());
        assert!(parse_point("NaN, 1").is_err());
        assert_eq!(format_point((48.856_61, 2.352_22)), "48.8566, 2.3522");
    }

    #[test]
    fn no_file_no_locations() {
        let g = Geo::open(std::env::temp_dir().join("tether-no-such-geo.mmdb"));
        assert!(!g.available());
        assert_eq!(g.locate("8.8.8.8".parse().unwrap()), None);
        let s = g.status();
        assert!(!s.loaded && s.error.is_none());
        // A file that isn't a database is reported, not fatal.
        let p = std::env::temp_dir().join(format!("tether-bad-geo-{}.mmdb", tether_proto::crypto::random_token()));
        std::fs::write(&p, b"not a database").unwrap();
        let g = Geo::open(p.clone());
        assert!(!g.available());
        assert!(g.status().error.is_some());
        let _ = std::fs::remove_file(p);
    }
}
