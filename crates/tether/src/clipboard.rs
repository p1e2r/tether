//! Text clipboard sync. One background thread per process owns the system
//! clipboard (so what we put there stays available after a session ends) and
//! tells subscribed sessions when the local user copies something.

use std::{
    sync::{mpsc as smpsc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Bigger clipboard texts are not synced.
pub const MAX_TEXT: usize = 1 << 20;

struct Hub {
    cmd: Mutex<smpsc::Sender<Cmd>>,
}

enum Cmd {
    Subscribe(u64, mpsc::UnboundedSender<String>),
    Unsubscribe(u64),
    Set(String),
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

/// Receive the local clipboard text whenever the user copies something new.
/// Dropping the subscription stops it.
pub struct Subscription {
    id: u64,
    pub rx: mpsc::UnboundedReceiver<String>,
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
        send(Cmd::Set(text));
    }
}

/// The local clipboard text right now, if there is any.
pub fn current() -> Option<String> {
    let (tx, rx) = smpsc::channel();
    send(Cmd::Current(tx));
    rx.recv_timeout(Duration::from_secs(2)).ok().flatten()
}

fn run(rx: smpsc::Receiver<Cmd>) {
    let mut cb = match arboard::Clipboard::new() {
        Ok(c) => Some(c),
        Err(e) => {
            warn!("clipboard unavailable: {e}");
            None
        }
    };
    let mut subs: Vec<(u64, mpsc::UnboundedSender<String>)> = Vec::new();
    // What we last saw or wrote, so we only report real changes.
    let mut last: Option<String> = cb.as_mut().and_then(|c| c.get_text().ok());
    loop {
        match rx.recv_timeout(Duration::from_millis(400)) {
            Ok(Cmd::Subscribe(id, tx)) => {
                // Only copies made from now on are reported.
                if let Some(t) = cb.as_mut().and_then(|c| c.get_text().ok()) {
                    last = Some(t);
                }
                subs.push((id, tx));
            }
            Ok(Cmd::Unsubscribe(id)) => subs.retain(|(i, _)| *i != id),
            Ok(Cmd::Set(t)) => {
                if let Some(c) = cb.as_mut() {
                    match c.set_text(t.clone()) {
                        Ok(()) => last = Some(t),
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
        if let Ok(t) = c.get_text() {
            if !t.is_empty() && t.len() <= MAX_TEXT && last.as_deref() != Some(t.as_str()) {
                last = Some(t.clone());
                subs.retain(|(_, tx)| tx.send(t.clone()).is_ok());
            }
        }
    }
}
