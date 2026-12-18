//! The installer's window: who to install for, a desktop shortcut and the
//! service, then a finished page that can open Tether. Plain Win32 controls,
//! so it looks like the rest of Windows and follows its theme and scaling.

use std::cell::RefCell;

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateFontIndirectW, GetSysColor, GetSysColorBrush, SetBkMode, SetTextColor, COLOR_GRAYTEXT, COLOR_WINDOW, COLOR_WINDOWTEXT, FW_SEMIBOLD, HDC, HFONT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Controls::{BST_CHECKED, BST_UNCHECKED};
use windows::Win32::UI::WindowsAndMessaging::*;

use crate::{brand, ops, Install, VERSION};

const ID_ME: i32 = 101;
const ID_ALL: i32 = 102;
const ID_DESKTOP: i32 = 103;
const ID_SERVICE: i32 = 104;
const ID_LICENSE: i32 = 105;
const ID_INSTALL: i32 = 106;
const ID_CANCEL: i32 = 107;
const ID_OPEN: i32 = 108;
const WM_DONE: u32 = WM_APP + 1;

struct State {
    options: Install,
    title: HWND,
    intro: HWND,
    path: HWND,
    open: HWND,
    /// Everything that hides on the finished page.
    form: Vec<HWND>,
    installing: bool,
    done: bool,
    error: Option<String>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE.with(|s| s.borrow_mut().as_mut().map(f))
}

pub fn message(text: &str, error: bool) {
    let icon = if error { MB_ICONERROR } else { MB_ICONINFORMATION };
    unsafe {
        MessageBoxW(None, &HSTRING::from(text), &HSTRING::from(brand().name.as_str()), MB_OK | icon);
    }
}

pub fn confirm(text: &str) -> bool {
    unsafe { MessageBoxW(None, &HSTRING::from(text), &HSTRING::from(brand().name.as_str()), MB_YESNO | MB_ICONQUESTION) == IDYES }
}

fn item(win: HWND, id: i32) -> HWND {
    unsafe { GetDlgItem(Some(win), id).unwrap_or_default() }
}

fn checked(win: HWND, id: i32) -> bool {
    unsafe { SendMessageW(item(win, id), BM_GETCHECK, None, None).0 == BST_CHECKED.0 as isize }
}

fn set_check(win: HWND, id: i32, on: bool) {
    let v = if on { BST_CHECKED } else { BST_UNCHECKED };
    unsafe {
        SendMessageW(item(win, id), BM_SETCHECK, Some(WPARAM(v.0 as usize)), None);
    }
}

fn set_text(h: HWND, text: &str) {
    unsafe {
        let _ = SetWindowTextW(h, &HSTRING::from(text));
    }
}

/// Reads the choices from the window and updates what depends on them.
fn sync(win: HWND) {
    let all = checked(win, ID_ALL);
    unsafe {
        let _ = EnableWindow(item(win, ID_SERVICE), all);
    }
    if !all {
        set_check(win, ID_SERVICE, false);
    }
    with(|s| {
        s.options.all_users = all;
        s.options.desktop = checked(win, ID_DESKTOP);
        s.options.service = all && checked(win, ID_SERVICE);
        let folder = ops::Places::new(all, s.options.dir.as_deref()).map(|p| p.dir.display().to_string()).unwrap_or_default();
        set_text(s.path, &format!("Installs to {folder}"));
    });
}

fn start_install(win: HWND) {
    sync(win);
    let Some(options) = with(|s| {
        s.installing = true;
        for h in &s.form {
            unsafe {
                let _ = EnableWindow(*h, false);
            }
        }
        s.options.clone()
    }) else {
        return;
    };
    set_text(item(win, ID_INSTALL), "Installing…");
    let target = win.0 as isize;
    std::thread::spawn(move || {
        let result = if options.all_users && !ops::is_admin() { ops::elevate(&options, true) } else { ops::install(&options) };
        let ok = result.is_ok();
        with_error(result.err());
        unsafe {
            let _ = PostMessageW(Some(HWND(target as _)), WM_DONE, WPARAM(ok as usize), LPARAM(0));
        }
    });
}

/// The install runs on another thread; its error waits here for the window.
static ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn with_error(e: Option<String>) {
    *ERROR.lock().unwrap() = e;
}

fn finished(win: HWND, ok: bool) {
    if !ok {
        let why = ERROR.lock().unwrap().take().unwrap_or_default();
        with(|s| {
            s.installing = false;
            s.error = Some(why.clone());
            for h in &s.form {
                unsafe {
                    let _ = EnableWindow(*h, true);
                }
            }
        });
        sync(win);
        set_text(item(win, ID_INSTALL), "Install");
        message(&format!("{} wasn't installed.\n\n{why}", brand().name), true);
        return;
    }
    with(|s| {
        s.installing = false;
        s.done = true;
        for h in &s.form {
            unsafe {
                let _ = ShowWindow(*h, SW_HIDE);
            }
        }
        set_text(s.title, &format!("{} is installed", brand().name));
        set_text(s.intro, &format!("{} {VERSION} is ready. You'll find it in the Start menu.", brand().name));
        unsafe {
            let _ = ShowWindow(s.open, SW_SHOW);
        }
    });
    let button = item(win, ID_INSTALL);
    set_text(button, "Finish");
    unsafe {
        let _ = EnableWindow(button, true);
    }
}

extern "system" fn proc(win: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_COMMAND => {
                let id = (wp.0 & 0xffff) as i32;
                match id {
                    ID_ME | ID_ALL | ID_DESKTOP | ID_SERVICE => sync(win),
                    ID_LICENSE => ops::show_license(),
                    ID_INSTALL => {
                        if with(|s| s.done) == Some(true) {
                            let (open, options) = with(|s| (checked(win, ID_OPEN), s.options.clone())).unwrap();
                            if open {
                                ops::open(&options);
                            }
                            let _ = DestroyWindow(win);
                        } else if with(|s| s.installing) == Some(false) {
                            start_install(win);
                        }
                    }
                    ID_CANCEL => {
                        let _ = PostMessageW(Some(win), WM_CLOSE, WPARAM(0), LPARAM(0));
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_DONE => {
                finished(win, wp.0 != 0);
                LRESULT(0)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                let dc = HDC(wp.0 as _);
                SetBkMode(dc, TRANSPARENT);
                let muted = with(|s| s.path.0 as isize == lp.0).unwrap_or(false);
                SetTextColor(dc, COLORREF(GetSysColor(if muted { COLOR_GRAYTEXT } else { COLOR_WINDOWTEXT })));
                LRESULT(GetSysColorBrush(COLOR_WINDOW).0 as isize)
            }
            WM_CLOSE => {
                if with(|s| s.installing) != Some(true) {
                    let _ = DestroyWindow(win);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(win, msg, wp, lp),
        }
    }
}

fn fonts(scale: f32) -> (HFONT, HFONT) {
    unsafe {
        let mut m = NONCLIENTMETRICSW { cbSize: size_of::<NONCLIENTMETRICSW>() as u32, ..Default::default() };
        let _ = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, m.cbSize, Some(&mut m as *mut _ as _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
        let mut body = m.lfMessageFont;
        if body.lfHeight == 0 {
            body.lfHeight = -(12.0 * scale) as i32;
        }
        let mut title = body;
        title.lfHeight = (body.lfHeight as f32 * 1.6) as i32;
        title.lfWeight = FW_SEMIBOLD.0 as i32;
        (CreateFontIndirectW(&body), CreateFontIndirectW(&title))
    }
}

/// Shows the window and returns the exit code: 0 once installed.
pub fn run(options: Install) -> i32 {
    unsafe {
        let module = GetModuleHandleW(None).unwrap_or_default();
        let class = w!("TetherSetup");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(proc),
            hInstance: module.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassExW(&wc);
        let scale = GetDpiForSystem() as f32 / 96.0;
        let px = |v: i32| (v as f32 * scale).round() as i32;
        let (client_w, client_h) = (px(520), px(356));
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut r = RECT { left: 0, top: 0, right: client_w, bottom: client_h };
        let _ = AdjustWindowRectEx(&mut r, style, false, WS_EX_CONTROLPARENT);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
        let y = (GetSystemMetrics(SM_CYSCREEN) - h) / 3;
        let name = &brand().name;
        let title = HSTRING::from(format!("{name} {VERSION} setup"));
        let Ok(win) = CreateWindowExW(WS_EX_CONTROLPARENT, class, &title, style, x, y, w, h, None, None, Some(module.into()), None) else {
            message("The installer's window didn't open.", true);
            return 1;
        };
        let (body, big) = fonts(scale);
        let add = |class: PCWSTR, text: &str, style: u32, x: i32, y: i32, w: i32, h: i32, id: i32, font: HFONT| -> HWND {
            let h = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                &HSTRING::from(text),
                WS_CHILD | WS_VISIBLE | WINDOW_STYLE(style),
                px(x),
                px(y),
                px(w),
                px(h),
                Some(win),
                Some(HMENU(id as isize as _)),
                Some(module.into()),
                None,
            )
            .unwrap_or_default();
            SendMessageW(h, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
            h
        };
        let tab = WS_TABSTOP.0;
        let group = WS_GROUP.0;
        let (button, check, radio, multi, def) = (BS_PUSHBUTTON as u32, BS_AUTOCHECKBOX as u32, BS_AUTORADIOBUTTON as u32, BS_MULTILINE as u32, BS_DEFPUSHBUTTON as u32);
        let t = add(w!("STATIC"), &format!("Install {name} {VERSION}"), 0, 24, 20, 472, 34, 0, big);
        let about = if brand().cfg.is_some() {
            format!("Remote desktop for {name}: share this screen, or control another computer. Built on Tether, free and open source under the MIT license.")
        } else {
            "Remote desktop: share this screen, or control another computer. Free and open source under the MIT license.".to_string()
        };
        let intro = add(w!("STATIC"), &about, 0, 24, 60, 472, 36, 0, body);
        let label = add(w!("STATIC"), "Install for", 0, 24, 108, 472, 20, 0, body);
        let me = add(w!("BUTTON"), "Just me (no administrator needed)", radio | tab | group, 36, 130, 460, 24, ID_ME, body);
        let all = add(w!("BUTTON"), "Everyone on this computer (Windows asks for administrator)", radio, 36, 156, 460, 24, ID_ALL, body);
        let desk = add(w!("BUTTON"), "Add a desktop shortcut", check | tab | group, 24, 192, 472, 24, ID_DESKTOP, body);
        let svc = add(
            w!("BUTTON"),
            "Run as a service, for unattended access: share this computer whenever it's on, even before anyone signs in (for everyone only)",
            check | tab | multi,
            24,
            218,
            472,
            40,
            ID_SERVICE,
            body,
        );
        let path = add(w!("STATIC"), "", 0x8000 /* SS_PATHELLIPSIS */, 24, 270, 472, 20, 0, body);
        let open = add(w!("BUTTON"), &format!("Open {name} now"), check | tab, 24, 108, 472, 24, ID_OPEN, body);
        let _ = ShowWindow(open, SW_HIDE);
        let license = add(w!("BUTTON"), "View license", button | tab | group, 24, 308, 112, 30, ID_LICENSE, body);
        let install = add(w!("BUTTON"), "Install", def | tab, 292, 308, 100, 30, ID_INSTALL, body);
        let cancel = add(w!("BUTTON"), "Cancel", button | tab, 400, 308, 96, 30, ID_CANCEL, body);
        // Upgrading an install for everyone? Start from that.
        let everyone = options.all_users || ops::installed_dir(true).is_some();
        STATE.with(|s| {
            *s.borrow_mut() = Some(State {
                options: options.clone(),
                title: t,
                intro,
                path,
                open,
                form: vec![label, me, all, desk, svc, path, license, cancel],
                installing: false,
                done: false,
                error: None,
            })
        });
        set_check(win, if everyone { ID_ALL } else { ID_ME }, true);
        set_check(win, ID_DESKTOP, options.desktop);
        set_check(win, ID_SERVICE, options.service);
        set_check(win, ID_OPEN, options.open);
        sync(win);
        let _ = ShowWindow(win, SW_SHOW);
        let _ = windows::Win32::UI::Input::KeyboardAndMouse::SetFocus(Some(install));
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if IsDialogMessageW(win, &msg).as_bool() {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if with(|s| s.done) == Some(true) {
            0
        } else {
            1
        }
    }
}
