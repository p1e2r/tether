//! Only one process shares this computer at a time: the app, `tether host`
//! or the system service. They agree through a lock file in the settings
//! folder. The service steps aside when the app opens (it asks with a
//! "yield" file), and takes over again once the app is closed.

use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
    time::{Duration, Instant},
};

/// Held for as long as this process is the one sharing the screen.
pub struct HostLock {
    _file: File,
}

fn lock_path() -> PathBuf {
    crate::config::dir().join("host.lock")
}

fn yield_path() -> PathBuf {
    crate::config::dir().join("host.yield")
}

/// Become the host if nobody else is.
pub fn try_acquire() -> Option<HostLock> {
    let _ = std::fs::create_dir_all(crate::config::dir());
    let mut f = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(lock_path()).ok()?;
    f.try_lock().ok()?;
    let _ = f.set_len(0);
    let _ = writeln!(f, "{}", std::process::id());
    Some(HostLock { _file: f })
}

/// The app wants to share the screen itself: ask a service host to step
/// aside, and wait up to `wait` for it. The request is withdrawn either way.
pub fn take_over(wait: Duration) -> Option<HostLock> {
    if let Some(l) = try_acquire() {
        return Some(l);
    }
    let _ = std::fs::write(yield_path(), std::process::id().to_string());
    let deadline = Instant::now() + wait;
    let got = loop {
        if let Some(l) = try_acquire() {
            break Some(l);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = std::fs::remove_file(yield_path());
    got
}

/// The app asked the service host to step aside.
pub fn yield_requested() -> bool {
    yield_path().exists()
}

/// Wait until this process may share the screen (the app, or another host,
/// may hold it). `waiting` is called once if it has to wait.
pub fn acquire_blocking(mut waiting: impl FnMut()) -> HostLock {
    let mut told = false;
    loop {
        if !yield_requested() {
            if let Some(l) = try_acquire() {
                return l;
            }
        }
        if !told {
            told = true;
            waiting();
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_host_at_a_time() {
        let dir = std::env::temp_dir().join(format!("tether-lock-{}", std::process::id()));
        // Tests in this binary don't read TETHER_CONFIG_DIR otherwise.
        std::env::set_var("TETHER_CONFIG_DIR", &dir);
        let a = try_acquire().expect("first lock");
        assert!(try_acquire().is_none(), "a second process can't share at the same time");
        assert!(take_over(Duration::from_millis(300)).is_none());
        assert!(!yield_requested(), "the request is withdrawn after waiting");
        drop(a);
        let b = take_over(Duration::from_millis(300));
        assert!(b.is_some());
        let _ = std::fs::remove_dir_all(dir);
    }
}
