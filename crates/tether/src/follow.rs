//! "Follow remote cursor" and "follow remote window focus": the host looks
//! a few times a second at which display the mouse pointer, or the window in
//! front, is on, and says so when it changes.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub const CURSOR: u8 = 1;
pub const WINDOW: u8 = 2;

pub struct Follow {
    want: Arc<AtomicU8>,
    stop: Arc<AtomicBool>,
}

impl Follow {
    /// Starts the watcher; `out` gets a display index each time the followed
    /// thing moves to another display.
    pub fn spawn(out: mpsc::Sender<u8>) -> Self {
        let want = Arc::new(AtomicU8::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (w, s) = (want.clone(), stop.clone());
        let _ = std::thread::Builder::new().name("tether-follow".into()).spawn(move || watch(w, s, out));
        Follow { want, stop }
    }

    pub fn set(&self, cursor: bool, window: bool) {
        self.want.store(if cursor { CURSOR } else { 0 } | if window { WINDOW } else { 0 }, Ordering::Relaxed);
    }
}

impl Drop for Follow {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A display's place in the injector's coordinate space.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

/// Which of `rects` holds the point.
fn display_at(rects: &[Rect], x: i32, y: i32) -> Option<u8> {
    rects.iter().position(|r| x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h).map(|i| i as u8)
}

fn rects() -> Vec<Rect> {
    xcap::Monitor::all()
        .map(|ms| {
            ms.iter()
                .map(|m| Rect {
                    x: m.x().unwrap_or(0),
                    y: m.y().unwrap_or(0),
                    w: m.width().unwrap_or(0) as i32,
                    h: m.height().unwrap_or(0) as i32,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The display the window in front is on.
fn focused_display() -> Option<u8> {
    let windows = xcap::Window::all().ok()?;
    let w = windows.iter().find(|w| w.is_focused().unwrap_or(false) && !w.is_minimized().unwrap_or(false))?;
    let id = w.current_monitor().ok()?.id().ok()?;
    let ms = xcap::Monitor::all().ok()?;
    ms.iter().position(|m| m.id().ok() == Some(id)).map(|i| i as u8)
}

fn watch(want: Arc<AtomicU8>, stop: Arc<AtomicBool>, out: mpsc::Sender<u8>) {
    let mut pointer: Option<enigo::Enigo> = None;
    let (mut last_cursor, mut last_window) = (None, None);
    while !stop.load(Ordering::Relaxed) && !out.is_closed() {
        std::thread::sleep(Duration::from_millis(300));
        let w = want.load(Ordering::Relaxed);
        if w & CURSOR != 0 {
            if pointer.is_none() {
                pointer = enigo::Enigo::new(&enigo::Settings::default()).ok();
            }
            use enigo::Mouse;
            let at = pointer.as_ref().and_then(|p| p.location().ok());
            let d = at.and_then(|(x, y)| display_at(&rects(), x, y));
            if d.is_some() && d != last_cursor {
                // Not on the first look: only a move is news.
                if last_cursor.is_some() && out.blocking_send(d.unwrap()).is_err() {
                    break;
                }
                last_cursor = d;
            }
        } else {
            last_cursor = None;
        }
        if w & WINDOW != 0 {
            let d = focused_display();
            if d.is_some() && d != last_window {
                if last_window.is_some() && out.blocking_send(d.unwrap()).is_err() {
                    break;
                }
                last_window = d;
            }
        } else {
            last_window = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_display_under_a_point() {
        let r = [Rect { x: 0, y: 0, w: 1920, h: 1080 }, Rect { x: 1920, y: -200, w: 1280, h: 1024 }];
        assert_eq!(display_at(&r, 10, 10), Some(0));
        assert_eq!(display_at(&r, 1920, -100), Some(1));
        assert_eq!(display_at(&r, 3200, 0), None);
        assert_eq!(display_at(&r, -1, 0), None);
    }
}
