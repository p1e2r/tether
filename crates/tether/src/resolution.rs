//! Change a display's resolution for the person connected, as RustDesk's
//! display menu does, and put it back when the session ends. Displays are
//! counted as `xcap::Monitor::all()` lists them (the same numbers the
//! session uses). Linux: X11 RandR. Windows: ChangeDisplaySettingsEx (a
//! temporary change, never saved to the registry). macOS: Core Graphics
//! display modes (also undone when this app quits).

use anyhow::{Result, anyhow, bail};

/// The sizes a display can switch to (largest first) and its size now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modes {
    pub current: (u32, u32),
    pub list: Vec<(u32, u32)>,
}

fn tidy(mut list: Vec<(u32, u32)>, current: (u32, u32)) -> Modes {
    list.retain(|&(w, h)| w >= 640 && h >= 480 || (w, h) == current);
    if !list.contains(&current) {
        list.push(current);
    }
    list.sort_by(|a, b| (b.0 * b.1, b.0).cmp(&(a.0 * a.1, a.0)));
    list.dedup();
    Modes { current, list }
}

fn monitor(index: usize) -> Result<xcap::Monitor> {
    xcap::Monitor::all()?.into_iter().nth(index).ok_or_else(|| anyhow!("no display {}", index + 1))
}

/// What display `index` can do, or `None` when this system can't change it.
pub fn modes(index: usize) -> Option<Modes> {
    match imp::modes(&monitor(index).ok()?) {
        Ok(m) => Some(m),
        Err(e) => {
            tracing::debug!("resolutions of display {}: {e:#}", index + 1);
            None
        }
    }
}

/// Switch display `index` to `w` x `h`, one of the sizes `modes` lists.
pub fn set(index: usize, w: u32, h: u32) -> Result<()> {
    let m = monitor(index)?;
    let have = imp::modes(&m)?;
    if have.current == (w, h) {
        return Ok(());
    }
    if !have.list.contains(&(w, h)) {
        bail!("display {} can't show {w}x{h}", index + 1);
    }
    imp::set(&m, w, h)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{Modes, tidy};
    use anyhow::{Context, Result, anyhow, bail};
    use x11rb::{
        connection::Connection,
        protocol::randr::{self, ConnectionExt as _},
    };

    struct Found {
        root: u32,
        config_ts: u32,
        crtc: u32,
        modes: Vec<randr::ModeInfo>,
        output_modes: Vec<u32>,
        info: randr::GetCrtcInfoReply,
        res: randr::GetScreenResourcesCurrentReply,
    }

    fn find(conn: &impl Connection, screen: usize, name: &str) -> Result<Found> {
        let root = conn.setup().roots.get(screen).ok_or_else(|| anyhow!("no X screen"))?.root;
        let res = conn.randr_get_screen_resources_current(root)?.reply()?;
        for &output in &res.outputs {
            let o = conn.randr_get_output_info(output, res.config_timestamp)?.reply()?;
            if String::from_utf8_lossy(&o.name) != name || o.crtc == 0 {
                continue;
            }
            let info = conn.randr_get_crtc_info(o.crtc, res.config_timestamp)?.reply()?;
            return Ok(Found { root, config_ts: res.config_timestamp, crtc: o.crtc, modes: res.modes.clone(), output_modes: o.modes, info, res });
        }
        bail!("no RandR output named {name}")
    }

    fn connect(m: &xcap::Monitor) -> Result<(x11rb::rust_connection::RustConnection, usize, String)> {
        let name = m.name()?;
        let (conn, screen) = x11rb::connect(None).context("X11")?;
        Ok((conn, screen, name))
    }

    pub fn modes(m: &xcap::Monitor) -> Result<Modes> {
        let (conn, screen, name) = connect(m)?;
        let f = find(&conn, screen, &name)?;
        let list = f
            .output_modes
            .iter()
            .filter_map(|id| f.modes.iter().find(|mi| mi.id == *id))
            .map(|mi| (u32::from(mi.width), u32::from(mi.height)))
            .collect();
        Ok(tidy(list, (u32::from(f.info.width), u32::from(f.info.height))))
    }

    /// Refresh rate of a mode, for picking the closest one.
    fn hz(mi: &randr::ModeInfo) -> f64 {
        let total = f64::from(mi.htotal) * f64::from(mi.vtotal);
        if total > 0.0 { f64::from(mi.dot_clock) / total } else { 0.0 }
    }

    pub fn set(m: &xcap::Monitor, w: u32, h: u32) -> Result<()> {
        let (conn, screen, name) = connect(m)?;
        let f = find(&conn, screen, &name)?;
        let now_hz = f.modes.iter().find(|mi| mi.id == f.info.mode).map(hz).unwrap_or(60.0);
        let mode = f
            .output_modes
            .iter()
            .filter_map(|id| f.modes.iter().find(|mi| mi.id == *id))
            .filter(|mi| (u32::from(mi.width), u32::from(mi.height)) == (w, h))
            .min_by(|a, b| (hz(a) - now_hz).abs().total_cmp(&(hz(b) - now_hz).abs()))
            .ok_or_else(|| anyhow!("{name} has no {w}x{h} mode"))?;
        // The screen must hold every display: grow it first, shrink it after.
        let rotated = f.info.rotation.contains(randr::Rotation::ROTATE90) || f.info.rotation.contains(randr::Rotation::ROTATE270);
        let (cw, ch) = if rotated { (h, w) } else { (w, h) };
        let mut bw = u32::try_from(i32::from(f.info.x) + cw as i32).unwrap_or(cw);
        let mut bh = u32::try_from(i32::from(f.info.y) + ch as i32).unwrap_or(ch);
        for &c in &f.res.crtcs {
            if c == f.crtc {
                continue;
            }
            let ci = conn.randr_get_crtc_info(c, f.config_ts)?.reply()?;
            if ci.mode != 0 {
                bw = bw.max((i32::from(ci.x) + i32::from(ci.width)).max(0) as u32);
                bh = bh.max((i32::from(ci.y) + i32::from(ci.height)).max(0) as u32);
            }
        }
        let root = &conn.setup().roots[screen];
        let (sw, sh) = (u32::from(root.width_in_pixels), u32::from(root.height_in_pixels));
        let mm = |px: u32, mm: u16, of: u32| if mm == 0 || of == 0 { px * 254 / 960 } else { px * u32::from(mm) / of };
        let size = |w: u32, h: u32| {
            conn.randr_set_screen_size(f.root, w as u16, h as u16, mm(w, root.width_in_millimeters, sw), mm(h, root.height_in_millimeters, sh))
        };
        if bw > sw || bh > sh {
            size(bw.max(sw), bh.max(sh))?.check().context("growing the X screen")?;
        }
        let r = conn
            .randr_set_crtc_config(f.crtc, x11rb::CURRENT_TIME, f.config_ts, f.info.x, f.info.y, mode.id, f.info.rotation, &f.info.outputs)?
            .reply()?;
        if r.status != randr::SetConfig::SUCCESS {
            bail!("RandR refused the change ({:?})", r.status);
        }
        if (bw, bh) != (sw, sh) {
            // Best effort: a screen bigger than its displays still works.
            let _ = size(bw, bh).map(|c| c.check());
        }
        conn.flush()?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use super::{Modes, tidy};
    use anyhow::{Result, anyhow, bail};
    use windows::{
        Win32::Graphics::Gdi::{
            CDS_TYPE, ChangeDisplaySettingsExW, DEVMODEW, DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH, ENUM_CURRENT_SETTINGS,
            ENUM_DISPLAY_SETTINGS_MODE, EnumDisplaySettingsW,
        },
        core::PCWSTR,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn blank() -> DEVMODEW {
        DEVMODEW { dmSize: std::mem::size_of::<DEVMODEW>() as u16, ..Default::default() }
    }

    fn current(dev: &[u16]) -> Result<DEVMODEW> {
        let mut dm = blank();
        if !unsafe { EnumDisplaySettingsW(PCWSTR(dev.as_ptr()), ENUM_CURRENT_SETTINGS, &mut dm) }.as_bool() {
            bail!("can't read the display's settings");
        }
        Ok(dm)
    }

    fn all(dev: &[u16]) -> Vec<DEVMODEW> {
        let mut out = Vec::new();
        for i in 0..4096u32 {
            let mut dm = blank();
            if !unsafe { EnumDisplaySettingsW(PCWSTR(dev.as_ptr()), ENUM_DISPLAY_SETTINGS_MODE(i), &mut dm) }.as_bool() {
                break;
            }
            out.push(dm);
        }
        out
    }

    pub fn modes(m: &xcap::Monitor) -> Result<Modes> {
        let dev = wide(&m.name()?);
        let cur = current(&dev)?;
        let list = all(&dev)
            .iter()
            .filter(|d| d.dmBitsPerPel == cur.dmBitsPerPel)
            .map(|d| (d.dmPelsWidth, d.dmPelsHeight))
            .collect();
        Ok(tidy(list, (cur.dmPelsWidth, cur.dmPelsHeight)))
    }

    pub fn set(m: &xcap::Monitor, w: u32, h: u32) -> Result<()> {
        let dev = wide(&m.name()?);
        let cur = current(&dev)?;
        let mut dm = all(&dev)
            .into_iter()
            .filter(|d| (d.dmPelsWidth, d.dmPelsHeight) == (w, h) && d.dmBitsPerPel == cur.dmBitsPerPel)
            .min_by_key(|d| d.dmDisplayFrequency.abs_diff(cur.dmDisplayFrequency))
            .ok_or_else(|| anyhow!("no {w}x{h} mode"))?;
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
        // Flags 0: change it now, for now; nothing goes in the registry.
        let r = unsafe { ChangeDisplaySettingsExW(PCWSTR(dev.as_ptr()), Some(&dm), None, CDS_TYPE(0), None) };
        if r != DISP_CHANGE_SUCCESSFUL {
            bail!("Windows refused the change ({})", r.0);
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{Modes, tidy};
    use anyhow::{Result, anyhow, bail};
    use std::ffi::c_void;

    type CFArrayRef = *const c_void;
    type ModeRef = *const c_void;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGDisplayCopyAllDisplayModes(display: u32, options: *const c_void) -> CFArrayRef;
        fn CGDisplayCopyDisplayMode(display: u32) -> ModeRef;
        fn CGDisplayModeGetWidth(mode: ModeRef) -> usize;
        fn CGDisplayModeGetHeight(mode: ModeRef) -> usize;
        fn CGDisplayModeGetRefreshRate(mode: ModeRef) -> f64;
        fn CGDisplayModeIsUsableForDesktopGUI(mode: ModeRef) -> bool;
        fn CGDisplayModeRelease(mode: ModeRef);
        fn CGDisplaySetDisplayMode(display: u32, mode: ModeRef, options: *const c_void) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(a: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(a: CFArrayRef, i: isize) -> *const c_void;
        fn CFRelease(o: *const c_void);
    }

    /// Calls `f` with each usable mode of `id`.
    fn each(id: u32, mut f: impl FnMut(ModeRef)) -> Result<()> {
        let arr = unsafe { CGDisplayCopyAllDisplayModes(id, std::ptr::null()) };
        if arr.is_null() {
            bail!("no display modes");
        }
        for i in 0..unsafe { CFArrayGetCount(arr) } {
            let m = unsafe { CFArrayGetValueAtIndex(arr, i) };
            if !m.is_null() && unsafe { CGDisplayModeIsUsableForDesktopGUI(m) } {
                f(m);
            }
        }
        unsafe { CFRelease(arr) };
        Ok(())
    }

    fn now(id: u32) -> Result<(u32, u32, f64)> {
        let m = unsafe { CGDisplayCopyDisplayMode(id) };
        if m.is_null() {
            bail!("no current display mode");
        }
        let r = unsafe { (CGDisplayModeGetWidth(m) as u32, CGDisplayModeGetHeight(m) as u32, CGDisplayModeGetRefreshRate(m)) };
        unsafe { CGDisplayModeRelease(m) };
        Ok(r)
    }

    pub fn modes(m: &xcap::Monitor) -> Result<Modes> {
        let id = m.id()?;
        let (w, h, _) = now(id)?;
        let mut list = Vec::new();
        each(id, |m| list.push(unsafe { (CGDisplayModeGetWidth(m) as u32, CGDisplayModeGetHeight(m) as u32) }))?;
        Ok(tidy(list, (w, h)))
    }

    pub fn set(m: &xcap::Monitor, w: u32, h: u32) -> Result<()> {
        let id = m.id()?;
        let (_, _, hz) = now(id)?;
        let arr = unsafe { CGDisplayCopyAllDisplayModes(id, std::ptr::null()) };
        if arr.is_null() {
            bail!("no display modes");
        }
        // The usable mode of that size closest to the refresh rate now.
        let mut best: Option<(f64, ModeRef)> = None;
        for i in 0..unsafe { CFArrayGetCount(arr) } {
            let m = unsafe { CFArrayGetValueAtIndex(arr, i) };
            if m.is_null() || !unsafe { CGDisplayModeIsUsableForDesktopGUI(m) } {
                continue;
            }
            if unsafe { (CGDisplayModeGetWidth(m) as u32, CGDisplayModeGetHeight(m) as u32) } == (w, h) {
                let d = (unsafe { CGDisplayModeGetRefreshRate(m) } - hz).abs();
                if best.is_none_or(|(b, _)| d < b) {
                    best = Some((d, m));
                }
            }
        }
        let r = best.map(|(_, m)| unsafe { CGDisplaySetDisplayMode(id, m, std::ptr::null()) });
        unsafe { CFRelease(arr) };
        match r {
            Some(0) => Ok(()),
            Some(r) => Err(anyhow!("macOS refused the change ({r})")),
            None => Err(anyhow!("no {w}x{h} mode")),
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod imp {
    use super::Modes;
    use anyhow::{Result, bail};
    pub fn modes(_: &xcap::Monitor) -> Result<Modes> {
        bail!("not on this system")
    }
    pub fn set(_: &xcap::Monitor, _: u32, _: u32) -> Result<()> {
        bail!("not on this system")
    }
}

#[cfg(test)]
mod tests {
    use super::tidy;

    #[test]
    fn modes_are_sorted_and_keep_the_current_one() {
        let m = tidy(vec![(800, 600), (1920, 1080), (1280, 720), (1920, 1080), (320, 200)], (1366, 768));
        assert_eq!(m.list, vec![(1920, 1080), (1366, 768), (1280, 720), (800, 600)]);
        assert_eq!(m.current, (1366, 768));
    }
}

