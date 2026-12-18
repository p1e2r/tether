//! "Keep on top": hold a window above the others. GPUI has no switch for
//! it, so this asks the system directly, through the window's handle.

use raw_window_handle::{HasWindowHandle, RawWindowHandle};

/// Keep `window` above other windows (`on`) or let it go back to normal.
pub fn set(window: &gpui::Window, on: bool) -> Result<(), String> {
    let handle = HasWindowHandle::window_handle(window).map_err(|e| format!("no window handle: {e}"))?;
    set_raw(handle.as_raw(), on)
}

#[cfg(target_os = "linux")]
fn set_raw(raw: RawWindowHandle, on: bool) -> Result<(), String> {
    use x11rb::{
        connection::Connection,
        protocol::xproto::{ClientMessageEvent, ConnectionExt, EventMask},
    };
    let win: u32 = match raw {
        RawWindowHandle::Xlib(h) => h.window as u32,
        RawWindowHandle::Xcb(h) => h.window.get(),
        RawWindowHandle::Wayland(_) => return Err(crate::i18n::tr("Wayland doesn't let apps keep a window on top").into()),
        _ => return Err(crate::i18n::tr("not supported on this desktop").into()),
    };
    let (conn, screen) = x11rb::connect(None).map_err(|e| format!("can't open the display: {e}"))?;
    let root = conn.setup().roots[screen].root;
    let atom = |name: &[u8]| -> Result<u32, String> {
        Ok(conn.intern_atom(false, name).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?.atom)
    };
    let state = atom(b"_NET_WM_STATE")?;
    let above = atom(b"_NET_WM_STATE_ABOVE")?;
    // EWMH: _NET_WM_STATE_ADD = 1, _NET_WM_STATE_REMOVE = 0; source 1 = an application.
    let ev = ClientMessageEvent::new(32, win, state, [u32::from(on), above, 0, 1, 0]);
    conn.send_event(false, root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, ev).map_err(|e| e.to_string())?;
    conn.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(windows)]
fn set_raw(raw: RawWindowHandle, on: bool) -> Result<(), String> {
    use windows::Win32::{
        Foundation::HWND,
        UI::WindowsAndMessaging::{HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos},
    };
    let RawWindowHandle::Win32(h) = raw else { return Err("not a Windows window".into()) };
    let hwnd = HWND(h.hwnd.get() as *mut core::ffi::c_void);
    let after = if on { HWND_TOPMOST } else { HWND_NOTOPMOST };
    unsafe { SetWindowPos(hwnd, Some(after), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE) }.map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
fn set_raw(raw: RawWindowHandle, on: bool) -> Result<(), String> {
    use objc2_app_kit::{NSFloatingWindowLevel, NSNormalWindowLevel, NSView};
    let RawWindowHandle::AppKit(h) = raw else { return Err("not a macOS window".into()) };
    // SAFETY: GPUI hands out its live NSView, and the UI runs on the main thread.
    let view: &NSView = unsafe { h.ns_view.cast::<NSView>().as_ref() };
    let Some(w) = view.window() else { return Err("the view has no window".into()) };
    w.setLevel(if on { NSFloatingWindowLevel } else { NSNormalWindowLevel });
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn set_raw(_: RawWindowHandle, _: bool) -> Result<(), String> {
    Err(crate::i18n::tr("not supported on this system").into())
}
