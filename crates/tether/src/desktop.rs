//! The login screen and UAC prompts on Windows, as in RustDesk.
//!
//! Windows shows the sign-in screen, the lock screen, Ctrl+Alt+Del and UAC
//! prompts on a separate desktop ("Winlogon"). Programs on the normal desktop
//! see a frozen or black screen then, and their input goes nowhere. The host
//! that the system service starts runs as LocalSystem, which may open that
//! desktop: before each frame and each input event, the capture and input
//! threads move to whichever desktop has the input now.
//!
//! Elsewhere this does nothing: macOS and Linux show their login screens
//! through other means (see the service on Linux).

/// Follows the input desktop on one thread.
#[derive(Default)]
pub struct Follow {
    #[cfg(windows)]
    current: String,
    #[cfg(windows)]
    handle: Option<windows::Win32::System::StationsAndDesktops::HDESK>,
}

#[cfg(windows)]
impl Follow {
    /// Move this thread to the desktop that has the input, if it changed.
    /// True when it moved (the screen behind the picture changed). Only the
    /// host the service started can do this; elsewhere it's a no-op.
    pub fn sync(&mut self) -> bool {
        use windows::Win32::System::StationsAndDesktops::{CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, UOI_NAME};
        if !crate::actions::AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed) {
            return false;
        }
        unsafe {
            // GENERIC_ALL: read the screen and send input there.
            let Ok(h) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0x1000_0000)) else {
                return false;
            };
            let mut name = [0u16; 128];
            let mut len = 0u32;
            let name = if GetUserObjectInformationW(windows::Win32::Foundation::HANDLE(h.0), UOI_NAME, Some(name.as_mut_ptr() as *mut _), (name.len() * 2) as u32, Some(&mut len)).is_ok() {
                String::from_utf16_lossy(&name[..(len as usize / 2).saturating_sub(1)])
            } else {
                String::new()
            };
            if name == self.current || SetThreadDesktop(h).is_err() {
                let _ = CloseDesktop(h);
                return false;
            }
            if let Some(old) = self.handle.replace(h) {
                let _ = CloseDesktop(old);
            }
            tracing::info!("now on the {name} desktop");
            self.current = name;
            true
        }
    }
}

#[cfg(windows)]
impl Drop for Follow {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            unsafe {
                let _ = windows::Win32::System::StationsAndDesktops::CloseDesktop(h);
            }
        }
    }
}

#[cfg(not(windows))]
impl Follow {
    pub fn sync(&mut self) -> bool {
        false
    }
}
