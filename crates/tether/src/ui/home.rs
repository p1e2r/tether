//! The main window: the home screen (this computer's ID and password, the
//! connect box and known computers) and the settings page.

use super::{
    Windows, brand,
    theme::{Pref, Theme, c, ca, font, peer_color, shape, tag_color, theme},
    widgets::{
        Btn, HasMenu, MONO, Menu, MenuItem, Submit, TextField, button, checkbox, close_button, dialog, icon, icon_button, icon_filled,
        indicator, menu_layer, radio, tab, tag_chip, toast,
    },
};
use crate::{
    books::Which,
    config::{Accept, AccessMode, PERM_KEYS, Peer, Quality, ThemePref, Verify},
    core::{CoreRef, Link},
};
use crate::i18n::{n_, tr, trf};
use gpui::{
    AnyElement, App, Bounds, ClickEvent, ClipboardItem, Context, Div, Entity, FontWeight, Render, SharedString, TitlebarOptions, Window,
    WindowBounds, WindowOptions, div, point, prelude::*, px, size,
};
use gpui_kit_material::{
    components::{CheckboxState, IconButtonVariant, MaterialButton},
    tokens::elevation,
};
use std::time::{Duration, Instant};
use tether_proto::{
    book::{Book, BookEntry, BookOp},
    msg::SessionKind,
};

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Home,
    Settings,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Section {
    General,
    Security,
    Network,
    Display,
    Account,
    About,
}

const SECTIONS: [(Section, &str, &str); 6] = [
    (Section::General, "settings", n_("General")),
    (Section::Security, "shield-check", n_("Security")),
    (Section::Network, "network", n_("Network")),
    (Section::Display, "monitor", n_("Display")),
    (Section::Account, "user", n_("Account")),
    (Section::About, "info", n_("About")),
];

/// A part of Settings a custom client or strategy hides.
fn section_hidden(cfg: &crate::config::Config, s: Section) -> bool {
    match s {
        Section::General => cfg.flag("hide-general-settings"),
        Section::Security => cfg.flag("hide-security-settings"),
        Section::Network => cfg.flag("hide-network-settings"),
        Section::Account => cfg.flag("disable-account"),
        Section::Display | Section::About => false,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum PeerTab {
    Recent,
    Favorites,
    Discovered,
    AddressBook,
}

/// A tab a custom client or strategy hides.
fn tab_hidden(cfg: &crate::config::Config, p: PeerTab) -> bool {
    match p {
        PeerTab::AddressBook => cfg.flag("disable-ab"),
        PeerTab::Discovered => cfg.flag("disable-discovery-panel"),
        _ => false,
    }
}

const PEER_TABS: [(PeerTab, &str, &str); 4] = [
    (PeerTab::Recent, "clock", n_("Recent sessions")),
    (PeerTab::Favorites, "star", n_("Favorites")),
    (PeerTab::Discovered, "compass", n_("Discovered")),
    (PeerTab::AddressBook, "book-user", n_("Address book")),
];

#[derive(Clone, Copy, PartialEq)]
enum Sort {
    Recent,
    Id,
    Host,
    User,
}

enum Dialog {
    Rename(String),
    Remove(String),
    /// Add a computer to the address book.
    AddToBook,
    /// Pick the tags on one computer in the address book.
    EditTags(String),
    NewTag,
    RenameTag(String),
    RemoveTag(String),
    /// Take a computer out of the address book.
    Unbook(String),
    /// Log in to an account on the server.
    Login,
    /// Signing in with a provider in the browser; the app waits.
    SsoWait,
    /// Pick a new ID for this computer.
    ChangeId,
}

pub struct MainWindow {
    core: CoreRef,
    page: Page,
    settings_open: bool,
    section: Section,
    connect_id: Entity<TextField>,
    server: Entity<TextField>,
    perm: Entity<TextField>,
    perm2: Entity<TextField>,
    pin: Entity<TextField>,
    pin2: Entity<TextField>,
    default_pw: Entity<TextField>,
    /// The PIN typed to unlock the security settings.
    pin_unlock: Entity<TextField>,
    /// The security settings were unlocked with the PIN in this window.
    unlocked: bool,
    /// The secret being set up for the two-step check, until a code confirms it.
    tfa_secret: Option<String>,
    tfa_code: Entity<TextField>,
    proxy_addr: Entity<TextField>,
    proxy_user: Entity<TextField>,
    proxy_pass: Entity<TextField>,
    whitelist: Entity<TextField>,
    rename: Entity<TextField>,
    search: Entity<TextField>,
    peer_tab: PeerTab,
    grid: bool,
    searching: bool,
    sort: Sort,
    menu: Option<Menu<Self>>,
    dialog: Option<Dialog>,
    toast: Option<(SharedString, Instant)>,
    /// Computers found on the local network, by what to type to reach them.
    discovered: Vec<(String, Peer)>,
    scanning: bool,
    book_id: Entity<TextField>,
    book_alias: Entity<TextField>,
    /// A password the server's address book keeps for the computer.
    book_pw: Entity<TextField>,
    tag_name: Entity<TextField>,
    /// Address book tags picked to filter the list (any of them matches).
    tag_filter: Vec<String>,
    /// "Untagged" is picked in the tag filter.
    untagged: bool,
    /// Tags ticked in the add and edit dialogs.
    pick_tags: Vec<String>,
    login_user: Entity<TextField>,
    login_pw: Entity<TextField>,
    login_code: Entity<TextField>,
    new_id: Entity<TextField>,
    /// A login or change of ID is on its way to the server.
    busy: bool,
    /// Why the last login or change of ID failed, shown in its dialog.
    dialog_error: Option<String>,
    /// The server asked for a two-step verification code.
    need_code: bool,
    /// ...sent by email to this (masked) address.
    email_to: Option<String>,
    /// The server's "Sign in with ..." buttons.
    sso_buttons: Vec<tether_proto::rendezvous::SsoButton>,
    /// The browser sign-in the app waits for, and how to stop waiting.
    sso: Option<tether_proto::rendezvous::SsoBegin>,
    sso_cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The address book the Address book tab shows.
    book: Which,
    /// The person picked it (else "My address book" once logged in).
    book_chosen: bool,
    /// The system service, as last read (Settings › General).
    service: Option<crate::service::Status>,
    /// Installing or removing it.
    service_busy: bool,
    /// A newer release, once the update check finds one.
    update: Option<crate::update::Release>,
    updating: bool,
}

impl HasMenu for MainWindow {
    fn menu_slot(&mut self) -> &mut Option<Menu<Self>> {
        &mut self.menu
    }
}

impl MainWindow {
    pub fn new(core: CoreRef, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let connect_id = cx.new(|cx| TextField::new(n_("Enter Remote ID"), false, cx).big());
        let server = cx.new(|cx| TextField::new("wss://remote.example.com", false, cx).mono());
        let perm = cx.new(|cx| TextField::new(n_("Password"), true, cx));
        let perm2 = cx.new(|cx| TextField::new(n_("Confirm password"), true, cx));
        let pin = cx.new(|cx| TextField::new(n_("PIN"), true, cx));
        let pin2 = cx.new(|cx| TextField::new(n_("Confirm PIN"), true, cx));
        let default_pw = cx.new(|cx| TextField::new(n_("Password"), true, cx));
        let tfa_code = cx.new(|cx| TextField::new(n_("6-digit code"), false, cx));
        let proxy_addr = cx.new(|cx| TextField::new("socks5://127.0.0.1:1080", false, cx).mono());
        let proxy_user = cx.new(|cx| TextField::new(n_("User name"), false, cx));
        let proxy_pass = cx.new(|cx| TextField::new(n_("Password"), true, cx));
        if let Some(p) = core.cfg().proxy {
            proxy_addr.update(cx, |f, cx| f.set(p.url(), cx));
            proxy_user.update(cx, |f, cx| f.set(p.user, cx));
            proxy_pass.update(cx, |f, cx| f.set(p.pass, cx));
        }
        let pin_unlock = cx.new(|cx| TextField::new(n_("PIN"), true, cx));
        cx.subscribe_in(&pin_unlock, window, |this, _, _: &Submit, _, cx| this.unlock(cx)).detach();
        let whitelist = cx.new(|cx| TextField::new("192.168.1.0/24, 10.0.0.5", false, cx).mono());
        let rename = cx.new(|cx| TextField::new(n_("Name"), false, cx));
        let search = cx.new(|cx| TextField::new(n_("Search ID, name or user"), false, cx));
        let book_id = cx.new(|cx| TextField::new(n_("ID or IP address"), false, cx));
        let book_alias = cx.new(|cx| TextField::new(n_("Name (optional)"), false, cx));
        let book_pw = cx.new(|cx| TextField::new(n_("Password (optional)"), true, cx));
        cx.subscribe_in(&book_pw, window, |this, _, _: &Submit, _, cx| this.finish_add(cx)).detach();
        let tag_name = cx.new(|cx| TextField::new(n_("Tag name"), false, cx));
        cx.subscribe_in(&book_id, window, |this, _, _: &Submit, _, cx| this.finish_add(cx)).detach();
        cx.subscribe_in(&book_alias, window, |this, _, _: &Submit, _, cx| this.finish_add(cx)).detach();
        cx.subscribe_in(&tag_name, window, |this, _, _: &Submit, _, cx| this.finish_tag(cx)).detach();
        let login_user = cx.new(|cx| TextField::new(n_("Username"), false, cx));
        let login_pw = cx.new(|cx| TextField::new(n_("Password"), true, cx));
        let login_code = cx.new(|cx| TextField::new(n_("Verification code"), false, cx));
        let new_id = cx.new(|cx| TextField::new(n_("New ID"), false, cx).mono());
        for f in [&login_user, &login_pw, &login_code] {
            cx.subscribe_in(f, window, |this, _, _: &Submit, _, cx| this.finish_login(cx)).detach();
        }
        cx.subscribe_in(&new_id, window, |this, _, _: &Submit, _, cx| this.finish_change_id(cx)).detach();
        server.update(cx, |f, cx| f.set(core.cfg().server, cx));
        cx.subscribe_in(&connect_id, window, |this, _, _: &Submit, _, cx| this.connect(SessionKind::Control, cx)).detach();
        cx.subscribe_in(&rename, window, |this, _, _: &Submit, _, cx| this.finish_rename(cx)).detach();
        cx.subscribe(&search, |_, _, _: &Submit, cx| cx.notify()).detach();
        window.focus(&connect_id.read(cx).focus.clone(), cx);
        // Re-render on system light/dark changes.
        super::prepare_window(window, cx);
        let mut w = MainWindow {
            core,
            page: Page::Home,
            settings_open: false,
            section: Section::General,
            connect_id,
            server,
            perm,
            perm2,
            pin,
            pin2,
            default_pw,
            tfa_secret: None,
            tfa_code,
            proxy_addr,
            proxy_user,
            proxy_pass,
            pin_unlock,
            unlocked: false,
            whitelist,
            rename,
            search,
            peer_tab: PeerTab::Recent,
            grid: true,
            searching: false,
            sort: Sort::Recent,
            menu: None,
            dialog: None,
            toast: None,
            discovered: Vec::new(),
            scanning: false,
            book_id,
            book_alias,
            book_pw,
            tag_name,
            tag_filter: Vec::new(),
            untagged: false,
            pick_tags: Vec::new(),
            login_user,
            login_pw,
            login_code,
            new_id,
            busy: false,
            dialog_error: None,
            need_code: false,
            email_to: None,
            sso_buttons: Vec::new(),
            sso: None,
            sso_cancel: Default::default(),
            book: Which::Local,
            book_chosen: false,
            service: None,
            service_busy: false,
            update: None,
            updating: false,
        };
        w.check_update(false, cx);
        w
    }

    // --- updates ---------------------------------------------------------------

    /// Ask GitHub for the latest release: on start (when on in Settings), or
    /// from "Check for updates".
    fn check_update(&mut self, manual: bool, cx: &mut Context<Self>) {
        let cfg = self.core.cfg();
        if !crate::update::allowed(&cfg) {
            if manual {
                self.toast(tr("Your organization provides the updates for this app"), cx);
            }
            return;
        }
        if !manual && !cfg.check_updates {
            return;
        }
        let job = self.core.rt.spawn(crate::update::latest());
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| {
                match r {
                    Ok(Ok(rel)) if crate::update::newer(&rel.version, crate::update::current()) => {
                        let auto = this.core.cfg().auto_update && crate::update::installer(&rel).is_some();
                        this.update = Some(rel);
                        if auto {
                            this.install_update(cx);
                        }
                    }
                    Ok(Ok(_)) if manual => this.toast(tr("This is the latest version"), cx),
                    Ok(Err(e)) if manual => this.toast(trf("Couldn't check for updates: {0}", &[&e]), cx),
                    Ok(Err(e)) => tracing::info!("update check: {e:#}"),
                    _ => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Install the update (an installed Windows app), or open its download page.
    fn install_update(&mut self, cx: &mut Context<Self>) {
        let Some(rel) = self.update.clone() else { return };
        if crate::update::installer(&rel).is_none() {
            if let Err(e) = crate::sso::open_browser(&rel.page) {
                self.toast(e.to_string(), cx);
            }
            return;
        }
        if self.updating {
            return;
        }
        self.updating = true;
        cx.notify();
        let job = self.core.rt.spawn(async move { crate::update::install(&rel).await });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| {
                this.updating = false;
                match r {
                    // The installer replaces this copy and opens the new one.
                    Ok(Ok(())) => cx.quit(),
                    Ok(Err(e)) => this.toast(trf("The update didn't install: {0}", &[&e]), cx),
                    Err(_) => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn update_banner(&mut self, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        let rel = self.update.as_ref()?;
        let installs = crate::update::installer(rel).is_some();
        let label = if self.updating {
            tr("Updating...")
        } else if installs {
            tr("Update")
        } else {
            tr("Download")
        };
        Some(
            div()
                .mr(px(12.))
                .mt(px(12.))
                .px(px(16.))
                .py(px(10.))
                .rounded(px(shape::MEDIUM))
                .bg(c(t.pane))
                .flex()
                .items_center()
                .gap_3()
                .child(div().flex_1().min_w_0().text_size(px(font::BODY_MEDIUM)).text_color(c(t.text)).child(trf("{0} {1} is available", &[&brand::name(), &rel.version])))
                .child(button(t, "update-now", label, Btn::Primary).disabled(self.updating).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.install_update(cx)))),
        )
    }

    // --- system service --------------------------------------------------------

    fn refresh_service(&mut self, cx: &mut Context<Self>) {
        let job = self.core.rt.spawn_blocking(crate::service::status);
        cx.spawn(async move |this, cx| {
            if let Ok(st) = job.await {
                let _ = this.update(cx, |this, cx| {
                    this.service = Some(st);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn set_service(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.service_busy {
            return;
        }
        self.service_busy = true;
        let job = self.core.rt.spawn_blocking(move || -> anyhow::Result<String> {
            #[cfg(windows)]
            {
                crate::service::run_elevated(if on { "install" } else { "uninstall" })?;
                Ok(String::new())
            }
            #[cfg(not(windows))]
            {
                if on { crate::service::install() } else { crate::service::uninstall() }
            }
        });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| {
                this.service_busy = false;
                match r {
                    Ok(Ok(_)) => this.toast(&if on { trf("{0} now starts with the system", &[&brand::name()]) } else { tr("The service was removed").to_string() }, cx),
                    Ok(Err(e)) => this.toast(format!("{e:#}"), cx),
                    Err(_) => {}
                }
                this.refresh_service(cx);
            });
        })
        .detach();
        cx.notify();
    }

    // --- account and ID ------------------------------------------------------

    fn open_login(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.login_pw.update(cx, |f, cx| f.set("", cx));
        self.login_code.update(cx, |f, cx| f.set("", cx));
        self.dialog_error = None;
        self.need_code = false;
        self.email_to = None;
        self.busy = false;
        window.focus(&self.login_user.read(cx).focus.clone(), cx);
        self.dialog = Some(Dialog::Login);
        // The server's single sign-on buttons, when it has any.
        let core = self.core.clone();
        let job = self.core.rt.spawn(async move { core.sso_providers().await });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(list)) = job.await {
                let _ = this.update(cx, |this, cx| {
                    this.sso_buttons = list;
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    /// "Sign in with ...": the server starts a browser sign-in for this
    /// device; open it and wait.
    fn start_sso(&mut self, provider: String, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.dialog_error = None;
        let core = self.core.clone();
        let job = self.core.rt.spawn(async move { core.sso_start(&provider).await });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match r {
                    Ok(Ok(begin)) => {
                        if let Err(e) = crate::sso::open_browser(&begin.url) {
                            this.toast(trf("{0}; open the link yourself", &[&format!("{e:#}")]), cx);
                        }
                        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                        this.sso_cancel = cancel.clone();
                        this.sso = Some(begin.clone());
                        this.dialog = Some(Dialog::SsoWait);
                        let core = this.core.clone();
                        let job = this.core.rt.spawn(async move { core.sso_wait(&begin, move || cancel.load(std::sync::atomic::Ordering::Relaxed)).await });
                        cx.spawn(async move |this, cx| {
                            let r = job.await;
                            let _ = this.update(cx, |this, cx| {
                                if !matches!(this.dialog, Some(Dialog::SsoWait)) {
                                    return;
                                }
                                use tether_proto::rendezvous::LoginResult;
                                this.sso = None;
                                match r {
                                    Ok(Ok(LoginResult::Ok { account, .. })) => {
                                        this.dialog = None;
                                        this.toast(trf("Logged in as {0}", &[&account]), cx);
                                    }
                                    Ok(Ok(LoginResult::Failed(e))) => {
                                        this.dialog = Some(Dialog::Login);
                                        this.dialog_error = Some(e);
                                    }
                                    Ok(Ok(_)) => {
                                        this.dialog = Some(Dialog::Login);
                                        this.dialog_error = Some(tr("unexpected answer from the server").into());
                                    }
                                    Ok(Err(e)) => {
                                        this.dialog = Some(Dialog::Login);
                                        this.dialog_error = Some(format!("{e:#}"));
                                    }
                                    Err(_) => this.dialog = Some(Dialog::Login),
                                }
                                cx.notify();
                            });
                        })
                        .detach();
                    }
                    Ok(Err(e)) => this.dialog_error = Some(format!("{e:#}")),
                    Err(_) => this.dialog_error = Some(tr("something went wrong").into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn cancel_sso(&mut self, cx: &mut Context<Self>) {
        self.sso_cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        self.sso = None;
        self.dialog = Some(Dialog::Login);
        cx.notify();
    }

    fn finish_login(&mut self, cx: &mut Context<Self>) {
        if !matches!(self.dialog, Some(Dialog::Login)) || self.busy || self.core.cfg().flag("hide-account-password-login") {
            return;
        }
        let user = self.login_user.read(cx).text.trim().to_string();
        let pw = self.login_pw.read(cx).text.clone();
        let code = self.login_code.read(cx).text.trim().to_string();
        if user.is_empty() || pw.is_empty() {
            self.dialog_error = Some(tr("Enter your username and password").into());
            cx.notify();
            return;
        }
        self.busy = true;
        self.dialog_error = None;
        let core = self.core.clone();
        let job = self.core.rt.spawn(async move { core.login(&user, &pw, Some(&code)).await });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                use tether_proto::rendezvous::LoginResult;
                match r {
                    Ok(Ok(LoginResult::Ok { account, .. })) => {
                        this.dialog = None;
                        this.login_pw.update(cx, |f, cx| f.set("", cx));
                        this.login_code.update(cx, |f, cx| f.set("", cx));
                        this.toast(trf("Logged in as {0}", &[&account]), cx);
                    }
                    Ok(Ok(LoginResult::NeedCode)) => {
                        this.need_code = true;
                        this.email_to = None;
                        this.dialog_error = None;
                    }
                    Ok(Ok(LoginResult::NeedEmailCode { to })) => {
                        this.need_code = true;
                        this.dialog_error = None;
                        this.email_to = Some(to);
                    }
                    Ok(Ok(LoginResult::Failed(e))) => this.dialog_error = Some(e),
                    Ok(Err(e)) => this.dialog_error = Some(format!("{e:#}")),
                    Err(_) => this.dialog_error = Some(tr("something went wrong").into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn logout(&mut self, cx: &mut Context<Self>) {
        let core = self.core.clone();
        let job = self.core.rt.spawn(async move { core.logout().await });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| match r {
                Ok(Ok(())) => this.toast(tr("Logged out"), cx),
                Ok(Err(e)) => this.toast(format!("{e:#}"), cx),
                Err(_) => this.toast(tr("Logged out"), cx),
            });
        })
        .detach();
    }

    fn open_change_id(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.core.state.lock().unwrap().id.clone().unwrap_or_default();
        self.new_id.update(cx, |f, cx| f.set(id, cx));
        self.dialog_error = None;
        self.busy = false;
        window.focus(&self.new_id.read(cx).focus.clone(), cx);
        self.dialog = Some(Dialog::ChangeId);
        cx.notify();
    }

    fn finish_change_id(&mut self, cx: &mut Context<Self>) {
        if !matches!(self.dialog, Some(Dialog::ChangeId)) || self.busy {
            return;
        }
        let new_id = self.new_id.read(cx).text.trim().to_string();
        let current = self.core.state.lock().unwrap().id.clone();
        if tether_proto::id::normalize(&new_id).is_some_and(|n| Some(&n) == current.as_ref()) {
            self.dialog = None;
            cx.notify();
            return;
        }
        self.busy = true;
        self.dialog_error = None;
        let core = self.core.clone();
        let job = self.core.rt.spawn(async move { core.change_id(&new_id).await });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match r {
                    Ok(Ok(id)) => {
                        this.dialog = None;
                        this.toast(trf("Your ID is now {0}", &[&tether_proto::id::pretty(&id)]), cx);
                    }
                    Ok(Err(e)) => this.dialog_error = Some(format!("{e:#}")),
                    Err(_) => this.dialog_error = Some(tr("something went wrong").into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// The core changed (the app's wake loop calls this while the window is open).
    pub(super) fn poll(&mut self, cx: &mut Context<Self>) {
        let (notice, personal) = {
            let mut st = self.core.state.lock().unwrap();
            (st.books.notice.take(), st.books.personal().map(|b| b.id))
        };
        if !self.book_chosen {
            self.book = personal.map_or(Which::Local, Which::Server);
        }
        if let Some(n) = notice {
            self.toast(n, cx);
        }
        cx.notify();
    }

    // --- address books ---------------------------------------------------------

    /// The address book the Address book tab shows, its contents and whether
    /// it can be changed here. Falls back to this computer's own book when a
    /// server book is gone (logged out, unshared).
    fn shown_book(&self) -> (Which, Book, bool) {
        if let Some((b, w)) = self.core.book(self.book).filter(|_| self.book != Which::Local) {
            return (self.book, b, w);
        }
        let (b, w) = self.core.book(Which::Local).unwrap_or_default();
        (Which::Local, b, w)
    }

    fn book_name(&self, w: Which) -> String {
        match w {
            Which::Local => tr("On this computer").into(),
            Which::Server(id) => self.core.state.lock().unwrap().books.info(id).map(|b| b.name.clone()).unwrap_or_default(),
        }
    }

    /// Change the shown book; says why not in a toast.
    fn edit_book(&mut self, ops: Vec<BookOp>, cx: &mut Context<Self>) -> bool {
        let (w, _, writable) = self.shown_book();
        if !writable {
            self.toast(tr("This address book is read-only for you"), cx);
            return false;
        }
        match self.core.book_apply(w, ops) {
            Ok(()) => true,
            Err(e) => {
                self.toast(e, cx);
                false
            }
        }
    }

    /// The tags in the order that gives them their colors in the list
    /// shown, with the colors picked for them.
    fn tag_order(&self) -> (Vec<String>, Vec<(String, u32)>) {
        if self.peer_tab == PeerTab::AddressBook {
            let b = self.shown_book().1;
            (b.tags, b.colors)
        } else {
            let cfg = self.core.cfg();
            (cfg.tags, cfg.tag_colors)
        }
    }

    /// The password the address book keeps for a computer (its own, else
    /// the book's), to connect with; empty when there's none or another
    /// list is shown.
    fn book_password(&self, id: &str) -> String {
        if self.peer_tab != PeerTab::AddressBook {
            return String::new();
        }
        self.shown_book().1.password_for(id).unwrap_or_default().to_string()
    }

    /// A computer's name as the list shown has it.
    fn alias_of(&self, id: &str) -> String {
        if self.peer_tab == PeerTab::AddressBook {
            if let Some(e) = self.shown_book().1.entry(id).filter(|e| !e.alias.is_empty()) {
                return e.alias.clone();
            }
        }
        self.core.cfg().peers.get(id).map(|p| p.alias.clone()).unwrap_or_default()
    }

    /// The menu that picks the address book (when logged in to an account).
    fn book_menu(&mut self, at: gpui::Point<gpui::Pixels>) {
        let (cur, _, _) = self.shown_book();
        let (list, me) = {
            let st = self.core.state.lock().unwrap();
            (st.books.list.clone(), st.account.clone().unwrap_or_default())
        };
        let mut items = vec![MenuItem::new(tr("On this computer"), |this: &mut Self, _, _| {
            this.book = Which::Local;
            this.book_chosen = true;
            this.tag_filter.clear();
            this.untagged = false;
        })
        .checked(cur == Which::Local)];
        for (n, b) in list.into_iter().enumerate() {
            let w = Which::Server(b.id);
            let label = match (b.personal || b.owner == me, b.writable, b.full) {
                (true, _, _) => b.name.clone(),
                (false, _, true) => trf("{0} (shared by {1}, full control)", &[&b.name, &b.owner]),
                (false, true, false) => trf("{0} (shared by {1}, read and write)", &[&b.name, &b.owner]),
                (false, false, false) => trf("{0} (shared by {1}, read-only)", &[&b.name, &b.owner]),
            };
            items.push(
                MenuItem::new(label, move |this: &mut Self, _, _| {
                    this.book = w;
                    this.book_chosen = true;
                    this.tag_filter.clear();
                    this.untagged = false;
                })
                .checked(cur == w),
            );
            if n == 0 {
                // A line between this computer's book and the server's.
                let i = items.pop().unwrap();
                items.push(i.divider());
            }
        }
        self.menu = Some(Menu { at, items });
    }

    /// The menu that picks the app's language (RustDesk's "Language").
    fn language_menu(&mut self, at: gpui::Point<gpui::Pixels>) {
        let cur = self.core.cfg().language;
        let pick = |code: &'static str| {
            move |this: &mut Self, _: &mut Window, cx: &mut Context<Self>| {
                this.core.update_cfg(|c| c.language = code.to_string());
                crate::i18n::set(code);
                cx.refresh_windows();
            }
        };
        let mut items = vec![MenuItem::new(tr("Default (system)"), pick("")).checked(cur.is_empty())];
        for (n, l) in crate::i18n::LANGS.iter().enumerate() {
            let item = MenuItem::new(l.name, pick(l.code)).checked(cur == l.code);
            items.push(if n == 0 { item.divider() } else { item });
        }
        self.menu = Some(Menu { at, items });
    }

    /// Unlock the security settings with the PIN typed.
    fn unlock(&mut self, cx: &mut Context<Self>) {
        let pin = self.pin_unlock.read(cx).text.clone();
        let cfg = self.core.cfg();
        if cfg.pin_ok(&pin) {
            self.unlocked = true;
            self.pin_unlock.update(cx, |f, cx| f.set("", cx));
            cx.notify();
        } else {
            self.toast(tr("Wrong PIN"), cx);
        }
    }

    fn toast(&mut self, s: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.toast = Some((s.into(), Instant::now()));
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(2600)).await;
            let _ = this.update(cx, |this, cx| {
                if this.toast.as_ref().is_some_and(|(_, at)| at.elapsed() >= Duration::from_millis(2500)) {
                    this.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn connect(&mut self, kind: SessionKind, cx: &mut Context<Self>) {
        let id = self.connect_id.read(cx).text.trim().to_string();
        if tether_proto::id::normalize(&id).is_none() && crate::controller::parse_direct(&id).is_none() {
            self.toast(tr("Enter the remote computer's ID or IP address"), cx);
            return;
        }
        super::open_session(cx, id, String::new(), kind);
    }

    fn open_settings(&mut self, section: Section, cx: &mut Context<Self>) {
        if self.core.cfg().settings_hidden() {
            self.toast(tr("Settings are managed by your organization"), cx);
            return;
        }
        self.settings_open = true;
        self.page = Page::Settings;
        self.section = section;
        let cfg = self.core.cfg();
        self.server.update(cx, |f, cx| f.set(cfg.server.clone(), cx));
        self.whitelist.update(cx, |f, cx| f.set(cfg.ip_whitelist.join(", "), cx));
        cx.notify();
    }

    fn finish_rename(&mut self, cx: &mut Context<Self>) {
        let Some(Dialog::Rename(id)) = self.dialog.take() else { return };
        let name = self.rename.update(cx, |f, cx| f.take(cx)).trim().to_string();
        let (w, book, _) = self.shown_book();
        match book.entry(&id).cloned() {
            // A server book keeps its own names.
            Some(mut e) if self.peer_tab == PeerTab::AddressBook && w != Which::Local => {
                e.alias = name;
                self.edit_book(vec![BookOp::Upsert(e)], cx);
            }
            _ => self.core.update_cfg(|c| c.peers.entry(id).or_default().alias = name),
        }
        cx.notify();
    }

    fn open_add(&mut self, prefill: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let alias = prefill.as_ref().and_then(|id| self.core.cfg().peers.get(id).map(|p| p.alias.clone())).unwrap_or_default();
        let has_id = prefill.is_some();
        self.book_id.update(cx, |f, cx| f.set(prefill.unwrap_or_default(), cx));
        self.book_alias.update(cx, |f, cx| f.set(alias, cx));
        self.book_pw.update(cx, |f, cx| f.set("", cx));
        self.pick_tags = self.tag_filter.clone();
        let focus = if has_id { self.book_alias.read(cx).focus.clone() } else { self.book_id.read(cx).focus.clone() };
        window.focus(&focus, cx);
        self.dialog = Some(Dialog::AddToBook);
        cx.notify();
    }

    fn finish_add(&mut self, cx: &mut Context<Self>) {
        if !matches!(self.dialog, Some(Dialog::AddToBook)) {
            return;
        }
        let raw = self.book_id.read(cx).text.trim().to_string();
        let id = match tether_proto::id::normalize(&raw) {
            Some(id) => id,
            None if crate::controller::parse_direct(&raw).is_some() => raw,
            None => {
                self.toast(tr("Enter an ID or an IP address"), cx);
                return;
            }
        };
        let alias = self.book_alias.update(cx, |f, cx| f.take(cx)).trim().to_string();
        let pw = self.book_pw.update(cx, |f, cx| f.take(cx));
        let tags = std::mem::take(&mut self.pick_tags);
        let (w, book, _) = self.shown_book();
        let mut e = book.entry(&id).cloned().unwrap_or(BookEntry { id: id.clone(), ..Default::default() });
        if !alias.is_empty() {
            e.alias = alias;
        }
        // An empty box keeps the password saved before.
        if !pw.is_empty() && w != Which::Local {
            e.password = pw;
        }
        for t in tags {
            if !e.tags.contains(&t) {
                e.tags.push(t);
            }
        }
        if !self.edit_book(vec![BookOp::Upsert(e)], cx) {
            return;
        }
        self.book_id.update(cx, |f, cx| f.set("", cx));
        self.dialog = None;
        self.peer_tab = PeerTab::AddressBook;
        let pretty = tether_proto::id::pretty(&id);
        let msg = if w == Which::Local { trf("Added {0} to the address book", &[&pretty]) } else { trf("Added {0} to \"{1}\"", &[&pretty, &self.book_name(w)]) };
        self.toast(msg, cx);
    }

    fn open_tags(&mut self, id: String, cx: &mut Context<Self>) {
        self.pick_tags = self.shown_book().1.entry(&id).map(|e| e.tags.clone()).unwrap_or_default();
        self.tag_name.update(cx, |f, cx| f.set("", cx));
        self.dialog = Some(Dialog::EditTags(id));
        cx.notify();
    }

    /// The tag name field: makes a tag, renames one, or (in Edit tags) adds one
    /// and ticks it.
    fn finish_tag(&mut self, cx: &mut Context<Self>) {
        let name = self.tag_name.read(cx).text.trim().to_string();
        match self.dialog.take() {
            Some(Dialog::NewTag) => {
                if !name.is_empty() {
                    self.edit_book(vec![BookOp::AddTag(name)], cx);
                }
            }
            Some(Dialog::RenameTag(old)) => {
                if !self.edit_book(vec![BookOp::RenameTag { from: old.clone(), to: name.clone() }], cx) {
                    return;
                }
                for t in &mut self.tag_filter {
                    if *t == old {
                        *t = name.clone();
                    }
                }
            }
            Some(d @ (Dialog::EditTags(_) | Dialog::AddToBook)) => {
                if !name.is_empty() && self.edit_book(vec![BookOp::AddTag(name.clone())], cx) {
                    if !self.pick_tags.contains(&name) {
                        self.pick_tags.push(name);
                    }
                }
                self.dialog = Some(d);
            }
            d => self.dialog = d,
        }
        self.tag_name.update(cx, |f, cx| f.set("", cx));
        cx.notify();
    }

    fn save_tags(&mut self, cx: &mut Context<Self>) {
        let Some(Dialog::EditTags(id)) = self.dialog.take() else { return };
        let tags = std::mem::take(&mut self.pick_tags);
        let (_, book, _) = self.shown_book();
        if let Some(mut e) = book.entry(&id).cloned() {
            e.tags = book.tags.iter().filter(|t| tags.contains(t)).cloned().collect();
            self.edit_book(vec![BookOp::Upsert(e)], cx);
        }
        cx.notify();
    }

    fn tag_menu(&mut self, tag: String, at: gpui::Point<gpui::Pixels>) {
        let (a, b, c) = (tag.clone(), tag.clone(), tag);
        self.menu = Some(Menu {
            at,
            items: vec![
                MenuItem::new(tr("Rename"), move |this: &mut Self, window, cx| {
                    this.tag_name.update(cx, |f, cx| {
                        f.set(a.clone(), cx);
                        f.select_all(cx);
                    });
                    window.focus(&this.tag_name.read(cx).focus.clone(), cx);
                    this.dialog = Some(Dialog::RenameTag(a.clone()));
                }),
                MenuItem::new(tr("Change color"), move |this: &mut Self, _, _| this.color_menu(c.clone(), at)),
                MenuItem::new(tr("Delete"), move |this: &mut Self, _, _| this.dialog = Some(Dialog::RemoveTag(b.clone()))).danger(),
            ],
        });
    }

    /// The colors a tag can have (RustDesk lets you color tags).
    fn color_menu(&mut self, tag: String, at: gpui::Point<gpui::Pixels>) {
        let cur = self.shown_book().1.color(&tag);
        // Names in the order of `TAG_COLORS`, so they get translated.
        let names = [
            tr("Red"),
            tr("Pink"),
            tr("Purple"),
            tr("Indigo"),
            tr("Blue"),
            tr("Cyan"),
            tr("Teal"),
            tr("Green"),
            tr("Lime"),
            tr("Amber"),
            tr("Orange"),
            tr("Brown"),
        ];
        let t0 = tag.clone();
        let mut items = vec![MenuItem::new(tr("Default color"), move |this: &mut Self, _, cx| {
            this.edit_book(vec![BookOp::SetTagColor { tag: t0.clone(), color: None }], cx);
        })
        .checked(cur.is_none())];
        for (name, (_, rgb)) in names.into_iter().zip(tether_proto::book::TAG_COLORS) {
            let t1 = tag.clone();
            items.push(
                MenuItem::new(name, move |this: &mut Self, _, cx| {
                    this.edit_book(vec![BookOp::SetTagColor { tag: t1.clone(), color: Some(rgb) }], cx);
                })
                .checked(cur == Some(rgb)),
            );
        }
        self.menu = Some(Menu { at, items });
    }

    // --- tab bar -----------------------------------------------------------

    fn tab_bar(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .h(px(40.))
            .flex_none()
            .flex()
            .items_center()
            .bg(c(t.pane))
            .border_b_1()
            .border_color(c(t.border))
            .child(div().px_4().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::BOLD).text_color(c(t.accent)).child(if brand::custom() { brand::name() } else { "tether".into() }))
            .child(tab(t, "tab-home", "house", tr("Home"), self.page == Page::Home).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.page = Page::Home;
                cx.notify();
            })));
        if self.settings_open {
            bar = bar.child(
                tab(t, "tab-settings", "settings", tr("Settings"), self.page == Page::Settings)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.page = Page::Settings;
                        cx.notify();
                    }))
                    .child(close_button(t, "close-settings").on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        cx.stop_propagation();
                        this.settings_open = false;
                        this.page = Page::Home;
                        cx.notify();
                    }))),
            );
        }
        bar
    }

    // --- home --------------------------------------------------------------

    fn left_pane(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let (id, otp, account) = {
            let st = self.core.state.lock().unwrap();
            (st.id.clone(), st.otp.clone(), st.account.clone())
        };
        let cfg = self.core.cfg();
        let id_text = id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| "...".into());
        let raw = id.clone().unwrap_or_default();
        let label = |s: &'static str| div().text_size(px(font::LABEL_LARGE)).font_weight(FontWeight::MEDIUM).text_color(c(t.muted)).child(s);
        let bar = |h: f32| div().w(px(3.)).h(px(h)).mt(px(5.)).rounded_full().bg(c(t.accent)).flex_none();

        let id_board = div()
            .ml(px(20.))
            .mr(px(11.))
            .h(px(57.))
            .flex()
            .child(bar(50.))
            .child(
                div()
                    .pl(px(7.))
                    .flex_1()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .h(px(25.))
                            .flex()
                            .items_center()
                            .child(label(tr("ID")))
                            .child(div().flex_1())
                            .child(icon_button(t, "id-menu", "ellipsis-vertical", 16.).on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                                this.menu = Some(Menu {
                                    at: ev.position(),
                                    items: vec![
                                        MenuItem::new(tr("Copy ID"), |this: &mut Self, _, cx| {
                                            let id = this.core.state.lock().unwrap().id.clone().unwrap_or_default();
                                            cx.write_to_clipboard(ClipboardItem::new_string(id));
                                            this.toast(tr("Copied"), cx);
                                        }),
                                        MenuItem::new(tr("Change ID"), |this: &mut Self, window, cx| this.open_change_id(window, cx)),
                                    ]
                                    .into_iter()
                                    .filter(|m| !(this.core.cfg().flag("disable-change-id") && m.label.as_ref() == tr("Change ID")))
                                    .chain((!this.core.cfg().settings_hidden()).then(|| MenuItem::new(tr("Settings"), |this: &mut Self, _, cx| this.open_settings(Section::General, cx))))
                                    // Windows, not installed as a service: the portable
                                    // app can start again with administrator rights.
                                    .chain(cfg!(windows).then(|| {
                                        MenuItem::new(tr("Run with administrator rights"), |this: &mut Self, _, cx| {
                                            if let Err(e) = crate::actions::run(tether_proto::msg::RemoteAction::Elevate) {
                                                let e = format!("{e:#}");
                                                let mut ch = e.chars();
                                                this.toast(ch.next().map(|f| f.to_uppercase().chain(ch).collect::<String>()).unwrap_or_default(), cx);
                                            }
                                        })
                                    }))
                                    .collect(),
                                });
                                cx.notify();
                            }))),
                    )
                    .child(
                        div()
                            .id("my-id")
                            .text_size(px(font::TITLE_LARGE))
                            .text_color(c(t.text))
                            .cursor_pointer()
                            .child(id_text)
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(raw.clone()));
                                this.toast(tr("ID copied"), cx);
                            })),
                    ),
            );

        let otp_copy = otp.clone();
        let pw_board = div()
            .ml(px(20.))
            .mr(px(16.))
            .my(px(13.))
            .flex()
            .child(bar(52.))
            .child(
                div()
                    .pl(px(7.))
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(label(tr("One-time Password")))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .child(
                                div()
                                    .id("my-otp")
                                    .flex_1()
                                    .text_size(px(font::TITLE_MEDIUM))
                                    .text_color(c(t.text))
                                    .cursor_pointer()
                                    .child(if cfg.accept_mode() == Accept::Click || otp.is_empty() { "-".to_string() } else { otp })
                                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(otp_copy.clone()));
                                        this.toast(tr("Password copied"), cx);
                                    })),
                            )
                            .child(icon_button(t, "otp-new", "rotate-cw", 14.).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.core.new_otp();
                                cx.notify();
                            })))
                            .child(icon_button(t, "otp-edit", "pencil", 14.).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.open_settings(Section::Security, cx)
                            }))),
                    ),
            );

        div()
            .w(px(200.))
            .flex_none()
            .h_full()
            .bg(c(t.pane))
            .flex()
            .flex_col()
            // Logo spot: a custom client's logo, else its name.
            .child(match brand::logo() {
                Some(logo) => div().pt(px(22.)).pl(px(20.)).pr(px(16.)).child(gpui::img(logo).max_w(px(164.)).max_h(px(48.)).object_fit(gpui::ObjectFit::Contain)),
                None => div()
                    .pt(px(26.))
                    .pl(px(20.))
                    .pr(px(12.))
                    .text_size(px(if brand::custom() { 22. } else { 28. }))
                    .font_weight(FontWeight::BOLD)
                    .text_color(c(t.accent))
                    .child(if brand::custom() { brand::name() } else { "tether".into() }),
            })
            .child(
                div()
                    .pl(px(20.))
                    .pr(px(16.))
                    .pt(px(16.))
                    .pb(px(5.))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(div().text_size(px(font::TITLE_LARGE)).text_color(c(t.text)).child(tr("Your Desktop")))
                    .child(div().text_size(px(font::BODY_SMALL)).line_height(px(16.)).text_color(c(t.muted)).child(if self.core.host_mode {
                        tr("Your desktop can be accessed with this ID and password.").to_string()
                    } else {
                        trf("Another {0} process (the service or tether host) shares this desktop. Connect with its permanent password.", &[&brand::name()])
                    })),
            )
            .child(id_board)
            .when(self.core.host_mode, |d| d.child(pw_board))
            .when(cfg.permanent.is_some(), |d| {
                d.child(
                    div()
                        .mx(px(20.))
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_size(px(12.))
                        .text_color(c(t.muted))
                        .child(icon("lock", 12., t.muted))
                        .child(div().flex_1().min_w_0().child(if cfg.permanent_managed {
                            tr("Your organization set a permanent password")
                        } else {
                            tr("A permanent password is set")
                        })),
                )
            })
            .when(!cfg.incoming_allowed() && !cfg.flag("hide-help-cards"), |d| {
                d.child(
                    div()
                        .mx(px(20.))
                        .mt_1()
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_size(px(12.))
                        .text_color(c(t.err))
                        .child(icon("shield-check", 12., t.err))
                        .child(div().flex_1().min_w_0().child(tr("Incoming sessions are turned off by your organization"))),
                )
            })
            .child(div().flex_1())
            // Who this computer is logged in as on the server (or a way to log in).
            .when(!cfg.flag("disable-account"), |d| d.child(
                div()
                    .id("account-chip")
                    .mx(px(12.))
                    .mb(px(12.))
                    .px(px(8.))
                    .h(px(40.))
                    .rounded_full()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .cursor_pointer()
                    .hover(|d| d.bg(t.hover))
                    .child(icon("user-round", 22., if account.is_some() { t.accent } else { t.muted }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_size(px(font::LABEL_LARGE))
                            .text_color(c(if account.is_some() { t.text } else { t.muted }))
                            .child(account.clone().unwrap_or_else(|| tr("Not logged in").into())),
                    )
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_settings(Section::Account, cx))),
            ))
    }

    fn connect_box(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        div()
            .w(px(360.))
            .pt(px(24.))
            .px(px(20.))
            .pb(px(22.))
            .rounded(px(shape::MEDIUM))
            .bg(c(t.surface_low))
            .shadow(elevation::level(1))
            .flex()
            .flex_col()
            .child(
                div()
                    .mb(px(15.))
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().min_w_0().text_size(px(font::TITLE_LARGE)).text_color(c(t.text)).child(tr("Control Remote Desktop"))),
            )
            .child(self.connect_id.clone())
            .child(
                div()
                    .mt(px(13.))
                    .flex()
                    .justify_end()
                    .items_center()
                    .gap(px(8.))
                    .child(button(t, "connect", tr("Connect"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.connect(SessionKind::Control, cx)
                    })))
                    .child(
                        icon_button(t, "connect-more", "ellipsis", 16.)
                            .variant(IconButtonVariant::Outlined)
                            .on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                                this.menu = Some(Menu {
                                    at: ev.position(),
                                    items: vec![
                                        MenuItem::new(tr("Transfer file"), |this: &mut Self, _, cx| this.connect(SessionKind::FileTransfer, cx)),
                                        MenuItem::new(tr("View only"), |this: &mut Self, _, cx| this.connect(SessionKind::View, cx)),
                                        MenuItem::new(tr("TCP tunneling"), |this: &mut Self, _, cx| this.connect(SessionKind::Tunnel, cx)),
                                        MenuItem::new(tr("Terminal"), |this: &mut Self, _, cx| this.connect(SessionKind::Terminal, cx)),
                                        MenuItem::new(tr("View camera"), |this: &mut Self, _, cx| this.connect(SessionKind::Camera, cx)),
                                    ],
                                });
                                let cfg = this.core.cfg();
                                if let Some(m) = this.menu.as_mut() {
                                    super::drop_hidden(&cfg, &mut m.items);
                                }
                                cx.notify();
                            })),
                    ),
            )
    }

    /// Ask the local network who's there and fill the Discovered tab.
    fn scan(&mut self, cx: &mut Context<Self>) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        let core = self.core.clone();
        let job = self.core.rt.spawn(async move { crate::lan::discover(&core, Duration::from_millis(1500)).await });
        cx.spawn(async move |this, cx| {
            let found = job.await.unwrap_or_default();
            let _ = this.update(cx, |this, cx| {
                this.scanning = false;
                // Remember MAC addresses of computers we know by ID, for Wake up later.
                this.core.update_cfg(|c| {
                    for f in &found {
                        if let Some(p) = f.id.as_ref().and_then(|id| c.peers.get_mut(id)) {
                            if !f.macs.is_empty() {
                                p.macs = f.macs.clone();
                            }
                            p.lan_ip = f.ip.to_string();
                        }
                    }
                });
                let cfg = this.core.cfg();
                this.discovered = found
                    .into_iter()
                    .filter_map(|f| {
                        let target = f.target()?;
                        let saved = f.id.as_ref().and_then(|id| cfg.peers.get(id)).cloned().unwrap_or_default();
                        Some((
                            target,
                            Peer {
                                alias: if saved.alias.is_empty() { f.hostname.clone() } else { saved.alias },
                                hostname: f.hostname,
                                username: f.login,
                                os: f.os,
                                favorite: saved.favorite,
                                last: saved.last,
                                macs: f.macs,
                                lan_ip: f.ip.to_string(),
                                tags: saved.tags,
                                view: saved.view,
                                saved_pw: saved.saved_pw,
                            },
                        ))
                    })
                    .collect();
                cx.notify();
            });
        })
        .detach();
    }

    /// Send Wake-on-LAN packets to a computer we've seen before.
    fn wake(&mut self, name: String, macs: Vec<String>, ip: String, cx: &mut Context<Self>) {
        let job = self.core.rt.spawn(async move { crate::lan::wake(&macs, ip.parse().ok()).await });
        cx.spawn(async move |this, cx| {
            let ok = matches!(job.await, Ok(Ok(n)) if n > 0);
            let _ = this.update(cx, |this, cx| {
                this.toast(if ok { trf("Sent a wake-up signal to {0}", &[&name]) } else { trf("Couldn't send a wake-up signal to {0}", &[&name]) }, cx)
            });
        })
        .detach();
    }

    fn peers(&self, cx: &App) -> Vec<(String, Peer)> {
        let cfg = self.core.cfg();
        let q = self.search.read(cx).text.trim().to_lowercase().replace(' ', "");
        let mut list: Vec<(String, Peer)> = match self.peer_tab {
            PeerTab::Recent => cfg.recent.iter().map(|id| (id.clone(), cfg.peers.get(id).cloned().unwrap_or_default())).collect(),
            PeerTab::Favorites => cfg.peers.iter().filter(|(_, p)| p.favorite).map(|(i, p)| (i.clone(), p.clone())).collect(),
            PeerTab::Discovered => self.discovered.clone(),
            PeerTab::AddressBook => self
                .shown_book()
                .1
                .entries
                .into_iter()
                .map(|e| {
                    // What this computer knows of it (name, OS), with the book's name and tags.
                    let mut p = cfg.peers.get(&e.id).cloned().unwrap_or_default();
                    if !e.alias.is_empty() {
                        p.alias = e.alias;
                    }
                    p.tags = e.tags;
                    (e.id, p)
                })
                .filter(|(_, p)| tag_match(&p.tags, &self.tag_filter, self.untagged, cfg.tag_and))
                .collect(),
        };
        if self.searching && !q.is_empty() {
            list.retain(|(id, p)| {
                id.contains(&q) || [&p.alias, &p.hostname, &p.username].iter().any(|s| s.to_lowercase().replace(' ', "").contains(&q))
            });
        }
        match self.sort {
            Sort::Recent => {}
            Sort::Id => list.sort_by(|a, b| a.0.cmp(&b.0)),
            Sort::Host => list.sort_by(|a, b| a.1.hostname.to_lowercase().cmp(&b.1.hostname.to_lowercase())),
            Sort::User => list.sort_by(|a, b| a.1.username.to_lowercase().cmp(&b.1.username.to_lowercase())),
        }
        list
    }

    fn peer_menu(&mut self, id: String, at: gpui::Point<gpui::Pixels>) {
        let cfg = self.core.cfg();
        let known = cfg.peers.get(&id).cloned().or_else(|| self.discovered.iter().find(|d| d.0 == id).map(|d| d.1.clone())).unwrap_or_default();
        let fav = known.favorite;
        let (a, b, c2, d, e, f) = (id.clone(), id.clone(), id.clone(), id.clone(), id.clone(), id.clone());
        self.menu = Some(Menu {
            at,
            items: vec![
                MenuItem::new(tr("Connect"), move |this: &mut Self, _, cx| super::open_session(cx, a.clone(), this.book_password(&a), SessionKind::Control)),
                MenuItem::new(tr("Transfer file"), move |this: &mut Self, _, cx| super::open_session(cx, b.clone(), this.book_password(&b), SessionKind::FileTransfer)),
                MenuItem::new(tr("View only"), move |this: &mut Self, _, cx| super::open_session(cx, c2.clone(), this.book_password(&c2), SessionKind::View)),
                MenuItem::new(tr("TCP tunneling"), {
                    let id = id.clone();
                    move |this: &mut Self, _, cx| super::open_session(cx, id.clone(), this.book_password(&id), SessionKind::Tunnel)
                }),
                MenuItem::new(tr("Terminal"), {
                    let id = id.clone();
                    move |this: &mut Self, _, cx| super::open_session(cx, id.clone(), this.book_password(&id), SessionKind::Terminal)
                }),
                MenuItem::new(tr("RDP"), {
                    let id = id.clone();
                    move |this: &mut Self, _, cx| {
                        super::tunnels::RDP_NEXT.lock().unwrap().push(id.clone());
                        super::open_session(cx, id.clone(), this.book_password(&id), SessionKind::Tunnel)
                    }
                }),
                MenuItem::new(tr("View camera"), {
                    let id = id.clone();
                    move |this: &mut Self, _, cx| super::open_session(cx, id.clone(), this.book_password(&id), SessionKind::Camera)
                }),
                MenuItem::new(tr("Rename"), move |this: &mut Self, window, cx| {
                    let alias = this.alias_of(&d);
                    this.rename.update(cx, |f, cx| {
                        f.set(alias, cx);
                        f.select_all(cx);
                    });
                    window.focus(&this.rename.read(cx).focus.clone(), cx);
                    this.dialog = Some(Dialog::Rename(d.clone()));
                })
                .divider(),
                MenuItem::new(if fav { tr("Remove from Favorites") } else { tr("Add to Favorites") }, move |this: &mut Self, _, _| {
                    this.core.update_cfg(|c| {
                        let p = c.peers.entry(e.clone()).or_default();
                        p.favorite = !p.favorite;
                    })
                }),
                MenuItem::new(tr("Remove"), move |this: &mut Self, _, _| this.dialog = Some(Dialog::Remove(f.clone()))).danger(),
            ],
        });
        // As RustDesk, RDP only to a Windows computer (or one not seen yet).
        if !(known.os.is_empty() || known.os == "windows") {
            if let Some(m) = self.menu.as_mut() {
                m.items.retain(|i| i.label.as_ref() != tr("RDP"));
            }
        }
        let (w, book, writable) = self.shown_book();
        let book_label = if w == Which::Local { tr("Add to address book").to_string() } else { trf("Add to \"{0}\"", &[&self.book_name(w)]) };
        let items = &mut self.menu.as_mut().unwrap().items;
        let (g, h) = (id.clone(), id.clone());
        if self.peer_tab == PeerTab::AddressBook {
            // Address book: tags, and Remove takes it out of the book only.
            // A book shared read-only can't be changed here.
            items.pop();
            if writable {
                items.insert(5, MenuItem::new(tr("Edit tags"), move |this: &mut Self, _, cx| this.open_tags(g.clone(), cx)));
                items.push(MenuItem::new(tr("Remove from address book"), move |this: &mut Self, _, _| this.dialog = Some(Dialog::Unbook(h.clone()))).danger());
            } else {
                // "Rename" names it in the book, which is read-only.
                // (A divider goes above its item.)
                items.remove(4);
                let fav = items.remove(4);
                items.insert(4, fav.divider());
            }
        } else if writable && book.entry(&id).is_none() {
            items.insert(5, MenuItem::new(book_label, move |this: &mut Self, window, cx| this.open_add(Some(g.clone()), window, cx)));
        }
        if known.saved_pw.is_some() {
            let id = id.clone();
            self.menu.as_mut().unwrap().items.push(MenuItem::new(tr("Forget password"), move |this: &mut Self, _, cx| {
                this.core.update_cfg(|c| if let Some(p) = c.peers.get_mut(&id) { p.saved_pw = None });
                this.toast(tr("Password forgotten"), cx);
            }));
        }
        if !known.macs.is_empty() {
            let name = Self::peer_label(&id, &known);
            let items = &mut self.menu.as_mut().unwrap().items;
            items.insert(
                4,
                MenuItem::new(tr("Wake up"), move |this: &mut Self, _, cx| this.wake(name.clone(), known.macs.clone(), known.lan_ip.clone(), cx)),
            );
        }
        if let Some(m) = self.menu.as_mut() {
            super::drop_hidden(&cfg, &mut m.items);
        }
    }

    fn peer_section(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut tabs = div().flex().items_center().gap_1();
        if tab_hidden(&self.core.cfg(), self.peer_tab) {
            self.peer_tab = PeerTab::Recent;
        }
        for (n, (pt, ic, _label)) in PEER_TABS.into_iter().enumerate() {
            if tab_hidden(&self.core.cfg(), pt) {
                continue;
            }
            let sel = self.peer_tab == pt;
            tabs = tabs.child(
                div()
                    .id(("peer-tab", n))
                    .relative()
                    .h(px(40.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .rounded_t(px(shape::SMALL))
                    .hover(move |s| s.bg(t.hover))
                    .child(icon(ic, 20., if sel { t.accent } else { t.muted }))
                    .when(sel, |d| d.child(indicator(t)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.peer_tab = pt;
                        if pt == PeerTab::Discovered {
                            this.scan(cx);
                        }
                        cx.notify();
                    })),
            );
        }
        let title = PEER_TABS.iter().find(|p| p.0 == self.peer_tab).map(|p| p.2).unwrap_or("");
        let in_book = self.peer_tab == PeerTab::AddressBook;
        let (shown, _, writable) = self.shown_book();
        // Logged in: the title picks the book (this computer's or the server's).
        let has_books = !self.core.state.lock().unwrap().books.list.is_empty();
        let title_el = if in_book && has_books {
            div()
                .id("book-pick")
                .ml_2()
                .h(px(32.))
                .pl(px(8.))
                .pr(px(4.))
                .flex()
                .items_center()
                .gap_1()
                .rounded(px(shape::SMALL))
                .cursor_pointer()
                .hover(move |d| d.bg(t.hover))
                .child(div().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child(self.book_name(shown)))
                .child(icon("chevron-down", 18., t.muted))
                .on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                    this.book_menu(ev.position());
                    cx.notify();
                }))
                .into_any_element()
        } else {
            div().ml_3().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child(tr(title)).into_any_element()
        };
        let read_only = in_book && !writable;
        let actions = div()
            .flex()
            .items_center()
            .gap_1()
            .when(read_only, |d| {
                d.child(
                    div()
                        .h(px(24.))
                        .px_2()
                        .mr_1()
                        .flex()
                        .items_center()
                        .gap_1()
                        .rounded(px(shape::SMALL))
                        .border_1()
                        .border_color(c(t.border))
                        .text_size(px(font::LABEL_MEDIUM))
                        .text_color(c(t.muted))
                        .child(icon("lock", 12., t.muted))
                        .child(tr("Read-only")),
                )
            })
            .when(in_book && writable, |d| {
                d.child(icon_button(t, "book-add", "plus", 16.).on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.open_add(None, window, cx))))
            })
            .child(icon_button(t, "peers-refresh", "rotate-cw", 16.).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                if this.peer_tab == PeerTab::Discovered {
                    this.scan(cx);
                }
                cx.notify();
            })))
            .child(icon_button(t, "peers-search", "search", 16.).on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.searching = !this.searching;
                if this.searching {
                    window.focus(&this.search.read(cx).focus.clone(), cx);
                }
                cx.notify();
            })))
            .child(icon_button(t, "peers-view", if self.grid { "layout-grid" } else { "list" }, 16.).on_click(cx.listener(
                |this, ev: &ClickEvent, _, cx| {
                    let g = this.grid;
                    this.menu = Some(Menu {
                        at: ev.position(),
                        items: vec![
                            MenuItem::new(tr("Big tiles"), |this: &mut Self, _, _| this.grid = true).checked(g),
                            MenuItem::new(tr("List"), |this: &mut Self, _, _| this.grid = false).checked(!g),
                        ],
                    });
                    cx.notify();
                },
            )))
            .child(icon_button(t, "peers-sort", "arrow-down-up", 16.).on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                let s = this.sort;
                let item = |label: &'static str, v: Sort| MenuItem::new(label, move |this: &mut Self, _, _| this.sort = v).checked(s == v);
                this.menu = Some(Menu {
                    at: ev.position(),
                    items: vec![item(tr("Last used"), Sort::Recent), item(tr("Remote ID"), Sort::Id), item(tr("Remote Host"), Sort::Host), item(tr("Username"), Sort::User)],
                });
                cx.notify();
            })));

        let peers = self.peers(cx);
        let mut body = div().id("peer-list").flex_1().min_h_0().overflow_y_scroll().pt_2().pr(px(12.));
        if peers.is_empty() {
            let msg = match self.peer_tab {
                PeerTab::Recent => tr("Computers you connect to will show up here.").to_string(),
                PeerTab::Favorites => tr("Add computers to your favorites from their menu.").to_string(),
                PeerTab::Discovered if self.scanning => tr("Looking for computers on this network…").to_string(),
                PeerTab::Discovered => trf("No {0} computers answered on this network.", &[&brand::name()]),
                PeerTab::AddressBook if !self.tag_filter.is_empty() || self.untagged => tr("No computers have these tags.").to_string(),
                PeerTab::AddressBook if read_only => tr("Nothing in this shared address book yet.").to_string(),
                PeerTab::AddressBook => tr("This address book is empty. Add a computer with the + button.").to_string(),
            };
            body = body.child(
                div()
                    .pt(px(60.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .child(icon(PEER_TABS.iter().find(|p| p.0 == self.peer_tab).map(|p| p.1).unwrap_or("clock"), 48., t.hint))
                    .child(div().text_size(px(font::BODY_MEDIUM)).text_color(c(t.muted)).child(msg)),
            );
        } else if self.grid {
            let mut wrap = div().flex().flex_wrap().gap(px(12.));
            for (n, (id, p)) in peers.into_iter().enumerate() {
                wrap = wrap.child(self.peer_card(t, n, id, p, cx));
            }
            body = body.child(wrap);
        } else {
            let mut col = div().flex().flex_col().gap(px(6.));
            for (n, (id, p)) in peers.into_iter().enumerate() {
                col = col.child(self.peer_row(t, n, id, p, cx));
            }
            body = body.child(col);
        }

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .pr(px(12.))
                    .child(tabs)
                    .child(title_el)
                    .child(div().flex_1())
                    .when(self.searching, |d| d.child(div().w(px(200.)).mr_1().child(self.search.clone())))
                    .child(actions),
            )
            .child(if self.peer_tab == PeerTab::AddressBook {
                div().flex_1().min_h_0().flex().flex_row().child(self.tag_pane(t, cx)).child(body.flex_1().min_w_0()).into_any_element()
            } else {
                body.into_any_element()
            })
    }

    /// The address book's tag list: click to filter, menu to rename or delete.
    fn tag_pane(&mut self, t: Theme, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let (_, book, writable) = self.shown_book();
        let (all_tags, picked) = (book.tags, book.colors);
        let mut wrap = div().flex().flex_wrap().gap(px(6.));
        for (n, tag) in all_tags.clone().into_iter().enumerate() {
            let on = self.tag_filter.contains(&tag);
            let (a, b) = (tag.clone(), tag.clone());
            let color = tag_color(&tag, &all_tags, &picked);
            wrap = wrap.child(
                div()
                    .id(("tag", n))
                    .child(tag_chip(("tag-chip", n), tag, color, on).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(i) = this.tag_filter.iter().position(|t| *t == a) {
                            this.tag_filter.remove(i);
                        } else {
                            this.tag_filter.push(a.clone());
                        }
                        cx.notify();
                    })))
                    .on_mouse_down(
                        gpui::MouseButton::Right,
                        cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                            if writable {
                                this.tag_menu(b.clone(), ev.position);
                                cx.notify();
                            }
                        }),
                    ),
            );
        }
        let any = !self.tag_filter.is_empty() || self.untagged;
        let and = self.core.cfg().tag_and;
        if !all_tags.is_empty() {
            wrap = wrap.child(
                div().id("tag-untagged").child(tag_chip("tag-untagged-chip", tr("Untagged"), c(t.muted), self.untagged).on_click(cx.listener(
                    |this, _: &ClickEvent, _, cx| {
                        this.untagged = !this.untagged;
                        cx.notify();
                    },
                ))),
            );
        }
        div()
            .id("tag-pane")
            .w(px(180.))
            .flex_none()
            .min_h_0()
            .overflow_y_scroll()
            .mt_2()
            .mb_3()
            .mr(px(12.))
            .p(px(12.))
            .rounded(px(shape::MEDIUM))
            .bg(c(t.surface_low))
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .child(div().flex_1().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child(tr("Tags")))
                    .child(div().child(icon_button(t, "tags-menu", "ellipsis-vertical", 14.).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                        let mut items = Vec::new();
                        if writable {
                            items.push(MenuItem::new(tr("Add tag"), |this: &mut Self, window, cx| {
                                this.tag_name.update(cx, |f, cx| f.set("", cx));
                                window.focus(&this.tag_name.read(cx).focus.clone(), cx);
                                this.dialog = Some(Dialog::NewTag);
                            }));
                        }
                        if any {
                            items.push(MenuItem::new(tr("Unselect all tags"), |this: &mut Self, _, _| {
                                this.tag_filter.clear();
                                this.untagged = false;
                            }));
                        }
                        items.push(
                            MenuItem::new(tr("Filter by intersection"), |this: &mut Self, _, _| this.core.update_cfg(|c| c.tag_and = !c.tag_and))
                                .checked(and),
                        );
                        if !items.is_empty() {
                            this.menu = Some(Menu { at: ev.position(), items });
                        }
                        cx.notify();
                    })))),
            )
            .child(wrap)
            .when(all_tags.is_empty(), |d| d.child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).child(tr("No tags yet"))))
    }

    fn peer_label(id: &str, p: &Peer) -> String {
        if p.alias.is_empty() { tether_proto::id::pretty(id) } else { p.alias.clone() }
    }

    fn os_icon(os: &str) -> &'static str {
        match os {
            "macos" => "laptop",
            "" => "monitor",
            _ => "monitor",
        }
    }

    fn peer_card(&mut self, t: Theme, n: usize, id: String, p: Peer, cx: &mut Context<Self>) -> impl IntoElement {
        let who = match (p.username.is_empty() || self.core.cfg().flag("hide-username-on-card"), p.hostname.is_empty()) {
            (false, false) => format!("{}@{}", p.username, p.hostname),
            (true, false) => p.hostname.clone(),
            _ => String::new(),
        };
        let top = peer_color(&id, &p.os);
        let (all_tags, picked) = self.tag_order();
        let (cid, mid) = (id.clone(), id.clone());
        div()
            .id(("peer", n))
            .w(px(220.))
            .h(px(140.))
            .rounded(px(shape::MEDIUM))
            .overflow_hidden()
            .bg(c(t.surface_low))
            .shadow(elevation::level(1))
            .flex()
            .flex_col()
            .cursor_pointer()
            .hover(|s| s.shadow(elevation::level(2)))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                if ev.click_count() >= 2 {
                    super::open_session(cx, cid.clone(), this.book_password(&cid), SessionKind::Control);
                }
            }))
            .child(
                div()
                    .flex_1()
                    .bg(top)
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_1()
                    .child(icon(Self::os_icon(&p.os), 52., 0xffffff))
                    .child(div().text_size(px(12.)).text_color(ca(0xffffff, 0xb3)).child(who)),
            )
            .child(
                div()
                    .h(px(40.))
                    .pl(px(12.))
                    .pr(px(4.))
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().size(px(8.)).rounded_full().bg(c(if self.peer_tab == PeerTab::Discovered || self.core.state.lock().unwrap().online.contains(&id) { t.ok } else { t.hint })))
                    .child(div().flex_1().overflow_hidden().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child(Self::peer_label(&id, &p)))
                    .children(p.tags.iter().take(4).map(|tag| div().size(px(8.)).rounded_full().bg(tag_color(tag, &all_tags, &picked))))
                    .when(p.favorite, |d| d.child(icon_filled("star", 16., t.warn)))
                    .child(icon_button(t, ("peer-menu", n), "ellipsis-vertical", 14.).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                        cx.stop_propagation();
                        this.peer_menu(mid.clone(), ev.position());
                        cx.notify();
                    }))),
            )
    }

    fn peer_row(&mut self, t: Theme, n: usize, id: String, p: Peer, cx: &mut Context<Self>) -> impl IntoElement {
        let who = match (p.hostname.is_empty(), p.username.is_empty() || self.core.cfg().flag("hide-username-on-card")) {
            (true, _) => String::new(),
            (false, true) => p.hostname.clone(),
            (false, false) => format!("{}@{}", p.username, p.hostname),
        };
        let (all_tags, picked) = self.tag_order();
        let (cid, mid) = (id.clone(), id.clone());
        div()
            .id(("peer-row", n))
            .h(px(48.))
            .rounded(px(shape::MEDIUM))
            .bg(c(t.surface_low))
            .flex()
            .items_center()
            .gap_3()
            .pr_1()
            .overflow_hidden()
            .cursor_pointer()
            .hover(move |s| s.bg(c(t.surface_high)))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                if ev.click_count() >= 2 {
                    super::open_session(cx, cid.clone(), this.book_password(&cid), SessionKind::Control);
                }
            }))
            .child(div().w(px(48.)).h_full().bg(peer_color(&id, &p.os)).flex().items_center().justify_center().child(icon(Self::os_icon(&p.os), 22., 0xffffff)))
            .child(div().size(px(8.)).rounded_full().bg(c(if self.peer_tab == PeerTab::Discovered || self.core.state.lock().unwrap().online.contains(&id) { t.ok } else { t.hint })))
            .child(div().w(px(160.)).text_size(px(14.)).text_color(c(t.text)).child(Self::peer_label(&id, &p)))
            .child(div().flex_1().text_size(px(12.)).text_color(c(t.muted)).child(who))
            .children(p.tags.iter().take(3).map(|tag| {
                div()
                    .h(px(24.))
                    .px_2()
                    .flex()
                    .items_center()
                    .gap_1()
                    .rounded(px(shape::SMALL))
                    .border_1()
                    .border_color(c(t.border))
                    .text_size(px(font::LABEL_MEDIUM))
                    .text_color(c(t.muted))
                    .child(div().size(px(6.)).rounded_full().bg(tag_color(tag, &all_tags, &picked)))
                    .child(tag.clone())
            }))
            .when(p.favorite, |d| d.child(icon_filled("star", 16., t.warn)))
            .child(icon_button(t, ("peer-row-menu", n), "ellipsis-vertical", 14.).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                cx.stop_propagation();
                this.peer_menu(mid.clone(), ev.position());
                cx.notify();
            })))
    }

    fn status_bar(&self, t: Theme) -> Div {
        let link = self.core.state.lock().unwrap().link.clone();
        let (dot, label) = match &link {
            Link::Online => (t.ok, tr("Ready").to_string()),
            Link::Connecting => (t.warn, tr("Connecting to the server…").to_string()),
            Link::Offline(e) => (t.err, trf("Not ready. Please check your connection ({0})", &[&offline_reason(e)])),
        };
        div()
            .h(px(40.))
            .flex_none()
            .border_t_1()
            .border_color(c(t.border))
            .px(px(12.))
            .flex()
            .items_center()
            .gap(px(8.))
            .child(div().size(px(8.)).rounded_full().bg(c(dot)).flex_none())
            .child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).overflow_hidden().text_ellipsis().whitespace_nowrap().child(label))
    }

    fn home(&mut self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let cfg = self.core.cfg();
        // Incoming only (a support app): just this computer's ID and password,
        // as RustDesk's incoming-only client.
        if !cfg.outgoing_allowed() {
            return div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(div().flex_1().min_h_0().flex().flex_row().child(self.left_pane(t, cx)).child(div().flex_1().bg(c(t.bg))))
                .child(self.status_bar(t))
                .into_any_element();
        }
        let outgoing_only = cfg.outgoing_only();
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_row()
            .when(!outgoing_only, |d| d.child(self.left_pane(t, cx)).child(div().w(px(1.)).h_full().bg(c(t.border))))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .bg(c(t.bg))
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .pl(px(12.))
                            .flex()
                            .flex_col()
                            .children(self.update_banner(t, cx).filter(|_| !self.core.cfg().flag("hide-help-cards")))
                            .child(div().mt(px(22.)).child(self.connect_box(t, cx)))
                            .child(div().mt(px(12.)).mr(px(12.)).h(px(1.)).bg(c(t.border)))
                            .child(self.peer_section(t, cx)),
                    )
                    .child(self.status_bar(t)),
            )
            .into_any_element()
    }

    // --- settings ------------------------------------------------------------

    fn card(t: Theme, title: &str) -> Div {
        div()
            .w_full()
            .max_w(px(560.))
            .p(px(16.))
            .rounded(px(shape::MEDIUM))
            .bg(c(t.pane))
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_size(px(font::TITLE_MEDIUM)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).mb_1().child(title.to_string()))
    }

    fn settings(&mut self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let mut nav = div().w(px(200.)).flex_none().h_full().bg(c(t.pane)).pt_3().px(px(12.)).flex().flex_col().gap(px(2.));
        if section_hidden(&self.core.cfg(), self.section) {
            if let Some(f) = SECTIONS.iter().find(|x| !section_hidden(&self.core.cfg(), x.0)) {
                self.section = f.0;
            }
        }
        for (n, (s, ic, label)) in SECTIONS.into_iter().enumerate() {
            if section_hidden(&self.core.cfg(), s) {
                continue;
            }
            let sel = self.section == s;
            nav = nav.child(
                div()
                    .id(("section", n))
                    .h(px(48.))
                    .px(px(16.))
                    .flex()
                    .items_center()
                    .gap_3()
                    .rounded_full()
                    .cursor_pointer()
                    .when(sel, |d| d.bg(c(t.tonal)))
                    .hover(move |d| d.bg(if sel { c(t.tonal).blend(t.hover) } else { t.hover }))
                    .child(if sel { icon_filled(ic, 22., t.on_tonal) } else { icon(ic, 22., t.muted) })
                    .child(
                        div()
                            .text_size(px(font::LABEL_LARGE))
                            .font_weight(if sel { FontWeight::BOLD } else { FontWeight::MEDIUM })
                            .text_color(c(if sel { t.on_tonal } else { t.muted }))
                            .child(tr(label)),
                    )
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.section = s;
                        cx.notify();
                    })),
            );
        }
        let cfg = self.core.cfg();
        // One scroll position per section, so a new section opens at its top.
        let sec_n = SECTIONS.iter().position(|x| x.0 == self.section).unwrap_or(0);
        let mut body = div().id(("settings-body", sec_n)).flex_1().min_w_0().h_full().overflow_y_scroll().bg(c(t.bg)).p(px(20.)).flex().flex_col().gap_4();
        let muted = |s: String| div().text_size(px(font::BODY_SMALL)).line_height(px(16.)).text_color(c(t.muted)).child(s);
        // Settings the server's strategy sets can't be changed here; with
        // "lock settings" none of the ones below can.
        let locked = cfg.locked();
        let m = cfg.managed.clone();
        let managed_note = |what: &str| {
            div()
                .flex()
                .items_center()
                .gap_1()
                .text_size(px(font::BODY_SMALL))
                .text_color(c(t.accent))
                .child(icon("lock", 12., t.accent))
                .child(what.to_string())
        };
        if cfg.is_managed() && self.section != Section::About {
            let row = |k: &str, v: String| {
                div()
                    .flex()
                    .gap_3()
                    .text_size(px(font::BODY_SMALL))
                    .child(div().w(px(200.)).flex_none().text_color(c(t.muted)).child(k.to_string()))
                    .child(div().flex_1().text_color(c(t.text)).child(v))
            };
            let yes = |b: bool| if b { tr("Yes").to_string() } else { tr("No").to_string() };
            let mut card = Self::card(t, tr("Managed by your organization")).child(muted(
                if locked {
                    tr("Your organization's server sets these, and has locked this computer's settings.")
                } else {
                    tr("Your organization's server sets these. The rest you can change here.")
                }
                .into(),
            ));
            if let Some(v) = m.allow_incoming {
                card = card.child(row(tr("Incoming sessions"), if v { tr("Allowed").into() } else { tr("Turned off").into() }));
            }
            if m.accept_mode.is_some() {
                card = card.child(row(tr("Accept sessions"), match cfg.accept_mode() {
                    Accept::Password => tr("With a password").into(),
                    Accept::Click => tr("With a click").into(),
                    Accept::Both => tr("With a password or a click").into(),
                }));
            }
            if cfg.permanent_managed {
                card = card.child(row(tr("Permanent password"), tr("Set by your organization").into()));
            }
            if let Some(n) = m.otp_length {
                card = card.child(row(tr("One-time password"), if n == 0 { tr("Off").into() } else { trf("{0} characters", &[&n]) }));
            }
            if let Some(v) = m.require_login {
                card = card.child(row(tr("Only people logged in to the server"), yes(v)));
            }
            if let Some(v) = m.allow_direct {
                card = card.child(row(tr("Direct IP access"), if v { tr("Allowed").into() } else { tr("Off").into() }));
            }
            if let Some(v) = m.always_notify {
                card = card.child(row(tr("Always ask before letting someone in"), yes(v)));
            }
            if m.max_quality.is_some() || m.max_fps.is_some() {
                let (q, f) = cfg.quality_cap();
                card = card.child(row(tr("Image"), trf("At most {0}% quality, {1} frames a second", &[&q, &f])));
            }
            if let Some(p) = m.perms {
                let off: Vec<&str> = p.fields().iter().filter(|f| !f.2).map(|f| tr(f.1)).collect();
                card = card.child(row(tr("Not allowed in sessions"), if off.is_empty() { tr("Nothing is held back").into() } else { off.join(", ") }));
            }
            if let Some(v) = m.record_incoming {
                card = card.child(row(tr("Record incoming sessions"), if v { tr("Yes, into the Recordings folder").into() } else { tr("No").into() }));
            }
            if let Some(v) = m.allow_privacy {
                card = card.child(row(tr("Privacy mode"), if v { tr("Allowed").into() } else { tr("Not allowed").into() }));
            }
            // RustDesk option keys from the custom client or the strategy
            // (passwords not shown).
            let fixed = cfg.fixed_options();
            if !fixed.is_empty() {
                let list: Vec<String> = fixed.iter().map(|(k, v)| if k.contains("password") { format!("{k} = ••••") } else { format!("{k} = {v}") }).collect();
                card = card.child(row(tr("Other settings"), list.join(", ")));
            }
            if locked {
                card = card.child(row(tr("Settings"), tr("Locked").into()));
            }
            body = body.child(card);
        }
        // A PIN keeps the security and network settings shut until typed
        // (RustDesk's "Unlock security settings").
        let pin_gate = cfg.settings_pin.is_some() && !self.unlocked && matches!(self.section, Section::Security | Section::Network);
        if pin_gate {
            body = body.child(
                Self::card(t, tr("Unlock security settings"))
                    .child(muted(tr("Type this computer's PIN to change its security and network settings.").into()))
                    .child(self.pin_unlock.clone())
                    .child(div().flex().justify_end().child(button(t, "pin-unlock", tr("Unlock"), Btn::Primary).on_click(cx.listener(
                        |this, _: &ClickEvent, _, cx| this.unlock(cx),
                    )))),
            );
        }
        match self.section {
            _ if pin_gate => {}
            Section::General => {
                let mut card = Self::card(t, tr("Theme"));
                for (n, (v, label)) in [(ThemePref::Light, tr("Light")), (ThemePref::Dark, tr("Dark")), (ThemePref::System, tr("Follow system"))].into_iter().enumerate() {
                    card = card.child(radio(t, ("theme", n), label, cfg.theme == v).on_change(cx.listener(move |this, _: &bool, window, cx| {
                        this.core.update_cfg(|c| c.theme = v);
                        cx.set_global(Pref(v));
                        super::theme::sync(cx);
                        cx.refresh_windows();
                        let _ = window;
                    })));
                }
                body = body.child(card);
                let current = match crate::i18n::LANGS.iter().find(|l| l.code == cfg.language) {
                    Some(l) => l.name.to_string(),
                    None => tr("Default (system)").to_string(),
                };
                body = body.child(
                    Self::card(t, tr("Language")).child(
                        div().flex().child(
                            div()
                                .id("language")
                                .h(px(40.))
                                .min_w(px(240.))
                                .pl(px(12.))
                                .pr(px(8.))
                                .flex()
                                .items_center()
                                .gap_2()
                                .rounded(px(shape::XS))
                                .border_1()
                                .border_color(c(t.hint))
                                .cursor_pointer()
                                .hover(move |s| s.border_color(c(t.text)))
                                .child(div().flex_1().text_size(px(font::BODY_MEDIUM)).child(current))
                                .child(icon("chevron-down", 18., t.muted))
                                .on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                                    this.language_menu(ev.position());
                                    cx.notify();
                                })),
                        ),
                    ),
                );
                if self.service.is_none() && !self.service_busy {
                    self.service_busy = true;
                    let job = self.core.rt.spawn_blocking(crate::service::status);
                    cx.spawn(async move |this, cx| {
                        let st = job.await.unwrap_or_default();
                        let _ = this.update(cx, |this, cx| {
                            this.service_busy = false;
                            this.service = Some(st);
                            cx.notify();
                        });
                    })
                    .detach();
                }
                let st = self.service.clone().unwrap_or_default();
                let how = if cfg!(target_os = "linux") {
                    tr("A systemd user service shares this screen whenever you're logged in, without this window. For the login screen as well, an administrator installs the system service: tether service install --system.")
                } else if cfg!(target_os = "macos") {
                    tr("A LaunchAgent shares this screen whenever you're logged in, without this window. macOS asks once for Screen Recording and Accessibility.")
                } else {
                    tr("A Windows service shares this computer from the moment it starts, without this window. Windows asks for an administrator.")
                };
                let state = if self.service_busy && self.service.is_some() {
                    tr("Working…").to_string()
                } else if !st.installed {
                    tr("Not installed.").to_string()
                } else if st.running {
                    tr("Installed and running. While this window is open, the app shares the screen instead; the service takes over again when you close it.").to_string()
                } else {
                    tr("Installed, not running right now.").to_string()
                };
                let svc = Self::card(t, tr("Start with the system"))
                    .child(
                        checkbox(t, "service", tr("Run as a service (unattended access)"), st.installed)
                            .disabled(self.service_busy || locked)
                            .on_change(cx.listener(|this, on: &CheckboxState, _, cx| this.set_service(*on == CheckboxState::Checked, cx))),
                    )
                    .child(muted(how.into()))
                    .child(muted(state))
                    .when(!self.core.host_mode, |d| {
                        d.child(muted(trf("Another {0} process (the service or `tether host`) is sharing this computer right now, so this window only connects to others.", &[&brand::name()]).into()))
                    })
                    .when(cfg.permanent.is_none(), |d| d.child(muted(tr("Set a permanent password (Security) to connect when nobody is here.").into())));
                if !cfg.flag("disable-installation") {
                    body = body.child(svc);
                }
                body = body.child(
                    Self::card(t, tr("Remote windows")).child(
                        checkbox(t, "new-window", tr("Open each session in a new window instead of a tab"), cfg.new_window)
                            .disabled(locked)
                            .on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                let on = *on == CheckboxState::Checked;
                                this.core.update_cfg(|c| c.new_window = on);
                                cx.notify();
                            })),
                    )
                    .child(
                        checkbox(t, "displays-in-windows", tr("Show the other computer's displays in separate windows"), cfg.displays_in_windows)
                            .disabled(locked)
                            .on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                let on = *on == CheckboxState::Checked;
                                this.core.update_cfg(|c| c.displays_in_windows = on);
                                cx.notify();
                            })),
                    ),
                );
                let note_managed = cfg.managed.ask_for_note.is_some();
                body = body.child(
                    Self::card(t, tr("Session notes"))
                        .child(
                            checkbox(t, "ask-note", tr("Ask for a note when a session I started ends"), cfg.ask_for_note())
                                .disabled(locked || note_managed)
                                .on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                    let on = *on == CheckboxState::Checked;
                                    this.core.update_cfg(|c| c.ask_for_note = on);
                                    cx.notify();
                                })),
                        )
                        .child(muted(tr("Notes go to the server's audit log with the session. The pencil in a session's toolbar adds one at any time. Sessions through the server only.").into()))
                        .when(note_managed, |d| d.child(muted(tr("Set by your organization.").into()))),
                );
                let rec_dir = crate::recording::dir();
                let recs = Self::card(t, tr("Recordings"))
                    .child(muted(trf("Sessions you record (the Record button in a session's toolbar) are saved here. Recordings play in {0} and export to an AVI video.", &[&brand::name()]).into()))
                    .when(cfg.record_incoming(), |d| d.child(muted(tr("Your organization asks this computer to record incoming sessions; they are saved here too.").into())))
                    .child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded(px(shape::SMALL))
                            .bg(c(t.surface_highest))
                            .text_size(px(font::BODY_SMALL))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .child(rec_dir.display().to_string()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .child(button(t, "rec-open-folder", tr("Open folder"), Btn::Outline).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                if let Err(e) = crate::recording::open_folder(&crate::recording::dir()) {
                                    this.toast(format!("{e:#}"), cx);
                                }
                            })))
                            .child(button(t, "rec-show", tr("Show recordings"), Btn::Primary).on_click(cx.listener(|_, _: &ClickEvent, _, cx| {
                                super::open_recordings(cx);
                            }))),
                    );
                body = body.child(recs);
                let allowed = crate::update::allowed(&cfg);
                let mut updates = Self::card(t, tr("Updates")).child(muted(trf("This is version {0}.", &[&crate::update::current()])));
                if allowed {
                    updates = updates.child(checkbox(t, "check-updates", tr("Check for updates on startup"), cfg.check_updates).on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                        let on = *on == CheckboxState::Checked;
                        this.core.update_cfg(|c| c.check_updates = on);
                        cx.notify();
                    })));
                    if cfg!(windows) && crate::update::installed() {
                        updates = updates
                            .child(checkbox(t, "auto-update", tr("Install updates automatically"), cfg.auto_update).on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                let on = *on == CheckboxState::Checked;
                                this.core.update_cfg(|c| c.auto_update = on);
                                cx.notify();
                            })))
                            .child(muted(tr("The new version installs when the app starts, then opens again.").into()));
                    }
                    updates = updates.child(div().flex().justify_end().child(button(t, "check-now", tr("Check for updates"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.check_update(true, cx)))));
                } else {
                    updates = updates.child(muted(tr("Your organization provides the updates for this app").into()));
                }
                body = body.child(updates);
            }
            Section::Security => {
                // RustDesk's Permissions: what people who connect may do.
                let access_fixed = locked || cfg.option_fixed("access-mode").is_some();
                let mut modes = div().flex().flex_wrap().gap_4();
                for (n, mode) in AccessMode::ALL.into_iter().enumerate() {
                    modes = modes.child(radio(t, ("access", n), tr(mode.label()), cfg.access_mode == mode).disabled(access_fixed).on_change(cx.listener(
                        move |this, _: &bool, _, cx| {
                            this.core.update_cfg(|c| c.access_mode = mode);
                            cx.notify();
                        },
                    )));
                }
                let mut access = Self::card(t, tr("Permissions")).child(modes);
                if cfg.access_mode == AccessMode::Custom {
                    let mut ticks = div().flex().flex_col().gap_1().pl(px(32.));
                    for (name, label, on) in cfg.own_perms.fields().into_iter().filter(|f| f.0 != "view") {
                        let fixed = locked || PERM_KEYS.iter().any(|(k, f)| *f == name && cfg.option_fixed(k).is_some());
                        ticks = ticks.child(checkbox(t, SharedString::from(format!("perm-{name}")), tr(label), on).disabled(fixed).on_change(cx.listener(
                            move |this, s: &CheckboxState, _, cx| {
                                let on = *s == CheckboxState::Checked;
                                this.core.update_cfg(|c| {
                                    c.own_perms.set(name, on);
                                });
                                cx.notify();
                            },
                        )));
                    }
                    access = access.child(ticks);
                }
                if access_fixed && !locked {
                    access = access.child(managed_note(tr("These permissions are managed by your organization")));
                }
                let mut approve = Self::card(t, tr("Accept incoming connections"));
                for (n, (mode, label)) in [
                    (Accept::Password, tr("Accept sessions via password")),
                    (Accept::Click, tr("Accept sessions via click")),
                    (Accept::Both, tr("Accept sessions via both")),
                ]
                .into_iter()
                .enumerate()
                {
                    approve = approve.child(
                        radio(t, ("accept", n), label, cfg.accept_mode() == mode)
                            .disabled(locked || m.accept_mode.is_some())
                            .on_change(cx.listener(move |this, _: &bool, _, cx| {
                                this.core.update_cfg(|c| c.accept = mode);
                                cx.notify();
                            })),
                    );
                }
                approve = approve.child(muted(tr("A computer shared without this window open only accepts passwords.").into()));
                if locked || m.accept_mode.is_some() {
                    approve = approve.child(managed_note(tr("How sessions are accepted is managed by your organization")));
                }

                let pw_managed = Self::card(t, tr("Permanent password"))
                    .child(muted(tr("Your organization set this computer's permanent password. It works alongside the one-time password.").into()))
                    .child(managed_note(tr("The permanent password is managed by your organization")));
                let pw_locked = Self::card(t, tr("Permanent password"))
                    .child(muted(
                        if cfg.permanent.is_some() { tr("A permanent password is set.") } else { tr("No permanent password is set.") }.into(),
                    ))
                    .child(managed_note(tr("This setting is managed by your organization")));
                let pw = Self::card(t, tr("Permanent password"))
                    .child(muted(
                        if cfg.permanent.is_some() {
                            tr("A permanent password is set. It works alongside the one-time password, so you can connect when nobody is there.")
                        } else {
                            tr("Set a permanent password to connect when nobody is at this computer.")
                        }
                        .into(),
                    ))
                    .child(self.perm.clone())
                    .child(self.perm2.clone())
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .when(cfg.permanent.is_some(), |d| {
                                d.child(button(t, "rm-perm", tr("Remove"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| c.set_permanent(None));
                                    this.toast(tr("Permanent password removed"), cx);
                                })))
                            })
                            .child(button(t, "set-perm", tr("Set"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let (a, b) = (this.perm.read(cx).text.clone(), this.perm2.read(cx).text.clone());
                                if a.chars().count() < 6 {
                                    this.toast(tr("Use at least 6 characters"), cx);
                                    return;
                                }
                                if a != b {
                                    this.toast(tr("The two passwords don't match"), cx);
                                    return;
                                }
                                this.perm.update(cx, |f, cx| f.set("", cx));
                                this.perm2.update(cx, |f, cx| f.set("", cx));
                                this.core.update_cfg(|c| c.set_permanent(Some(&a)));
                                this.toast(tr("Permanent password set"), cx);
                            }))),
                    );
                let pw = if cfg.permanent_managed {
                    pw_managed
                } else if locked || cfg.flag("disable-change-permanent-password") {
                    pw_locked
                } else {
                    pw
                };
                let mut verify = Self::card(t, tr("Password verification"));
                for (n, v) in Verify::ALL.into_iter().enumerate() {
                    verify = verify.child(
                        radio(t, ("verify", n), tr(v.label()), cfg.verify == v)
                            .disabled(locked)
                            .on_change(cx.listener(move |this, _: &bool, _, cx| {
                                this.core.update_cfg(|c| c.verify = v);
                                cx.notify();
                            })),
                    );
                }
                let otp_fixed = locked || m.otp_length.is_some();
                let otp = Self::card(t, tr("One-time password")).child(muted(
                    if m.otp_length == Some(0) {
                        tr("Your organization turned one-time passwords off for this computer.").to_string()
                    } else if cfg.otp_length() == 0 {
                        tr("One-time passwords are off: only the permanent password lets people in.").to_string()
                    } else {
                        trf("A new one-time password ({0} characters) is made after every session.", &[&cfg.otp_length()])
                    },
                ))
                .when(cfg.verify.one_time(), |card| {
                    let mut lens = div().flex().flex_wrap().gap_4();
                    for (n, len) in [6u8, 8, 10].into_iter().enumerate() {
                        lens = lens.child(
                            radio(t, ("otp-len", n), trf("{0} characters", &[&len]), cfg.otp_length() == usize::from(len))
                                .disabled(otp_fixed)
                                .on_change(cx.listener(move |this, _: &bool, _, cx| {
                                    this.core.update_cfg(|c| c.otp_len = len);
                                    cx.notify();
                                })),
                        );
                    }
                    card.child(lens)
                        .child(
                            checkbox(t, "otp-digits", tr("Numbers only"), cfg.otp_digits).disabled(locked).on_change(cx.listener(
                                |this, on: &CheckboxState, _, cx| {
                                    let on = *on == CheckboxState::Checked;
                                    this.core.update_cfg(|c| c.otp_digits = on);
                                    cx.notify();
                                },
                            )),
                        )
                        .child(div().flex().child(button(t, "otp-renew", tr("Make a new one now"), Btn::Outline).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                this.core.new_otp();
                                this.toast(tr("New one-time password made"), cx);
                            },
                        ))))
                })
                .when(m.otp_length.is_some(), |d| d.child(managed_note(tr("The one-time password's length is managed by your organization"))));

                let mut idle_row = div().flex().flex_wrap().gap_4().pl(px(32.));
                for (n, mins) in [5u16, 10, 30, 60].into_iter().enumerate() {
                    idle_row = idle_row.child(
                        radio(t, ("idle", n), trf("{0} minutes", &[&mins]), cfg.idle_minutes == mins)
                            .disabled(locked)
                            .on_change(cx.listener(move |this, _: &bool, _, cx| {
                                this.core.update_cfg(|c| c.idle_minutes = mins);
                                cx.notify();
                            })),
                    );
                }
                let sessions = Self::card(t, tr("Incoming sessions"))
                    .child(
                        checkbox(t, "only-window", &trf("Only allow connections while the {0} window is open", &[&brand::name()]), cfg.only_window_open)
                            .disabled(locked)
                            .on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                let on = *on == CheckboxState::Checked;
                                this.core.update_cfg(|c| c.only_window_open = on);
                                cx.notify();
                            })),
                    )
                    // RustDesk's "Allow Linux headless" (it works for the system service).
                    .when(cfg!(target_os = "linux"), |d| {
                        d.child(
                            checkbox(t, "linux-headless", tr("Allow Linux headless: with no desktop running, people who connect sign in to an account here"), cfg.linux_headless)
                                .disabled(locked || cfg.option_fixed("allow-linux-headless").is_some())
                                .on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                    let on = *on == CheckboxState::Checked;
                                    this.core.update_cfg(|c| c.linux_headless = on);
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        checkbox(t, "idle-close", tr("Close a session after the other side is inactive"), cfg.idle_minutes > 0)
                            .disabled(locked)
                            .on_change(cx.listener(|this, on: &CheckboxState, _, cx| {
                                let on = *on == CheckboxState::Checked;
                                this.core.update_cfg(|c| c.idle_minutes = if on { 10 } else { 0 });
                                cx.notify();
                            })),
                    )
                    .when(cfg.idle_minutes > 0, |d| d.child(idle_row));

                let pin = Self::card(t, tr("PIN for security settings"))
                    .child(muted(
                        if cfg.settings_pin.is_some() {
                            tr("A PIN is set. The security and network settings ask for it each time this window opens.")
                        } else {
                            tr("Set a PIN so nobody else at this computer can change its security and network settings.")
                        }
                        .into(),
                    ))
                    .when(!locked, |card| {
                        card.child(self.pin.clone()).child(self.pin2.clone()).child(
                            div()
                                .flex()
                                .gap_2()
                                .justify_end()
                                .when(cfg.settings_pin.is_some(), |d| {
                                    d.child(button(t, "rm-pin", tr("Remove"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                        this.core.update_cfg(|c| c.set_pin(None));
                                        this.toast(tr("PIN removed"), cx);
                                    })))
                                })
                                .child(button(t, "set-pin", tr("Set"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    let (a, b) = (this.pin.read(cx).text.trim().to_string(), this.pin2.read(cx).text.trim().to_string());
                                    if a.chars().count() < 4 {
                                        this.toast(tr("Use at least 4 characters"), cx);
                                        return;
                                    }
                                    if a != b {
                                        this.toast(tr("The two PINs don't match"), cx);
                                        return;
                                    }
                                    this.pin.update(cx, |f, cx| f.set("", cx));
                                    this.pin2.update(cx, |f, cx| f.set("", cx));
                                    this.core.update_cfg(|c| c.set_pin(Some(&a)));
                                    this.unlocked = true;
                                    this.toast(tr("PIN set"), cx);
                                }))),
                        )
                    });
                let wl_managed = m.ip_whitelist.is_some();
                let wl_on = !cfg.ip_whitelist().is_empty();
                let wl = Self::card(t, tr("IP whitelist"))
                    .child(muted(
                        if wl_on {
                            trf("Only {0} may connect to this computer, also by direct IP access.", &[&cfg.ip_whitelist().join(", ")])
                        } else {
                            tr("Anyone with the password or your Accept may connect. Add addresses or ranges to let only those in.").to_string()
                        }
                        .into(),
                    ));
                let wl = if locked || wl_managed {
                    wl.child(managed_note(tr("The IP whitelist is managed by your organization")))
                } else {
                    wl.child(self.whitelist.clone()).child(
                        div().flex().gap_2().justify_end()
                            .when(!cfg.ip_whitelist.is_empty(), |d| {
                                d.child(button(t, "wl-clear", tr("Turn off"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| c.ip_whitelist.clear());
                                    this.whitelist.update(cx, |f, cx| f.set("", cx));
                                    this.toast(tr("IP whitelist off"), cx);
                                })))
                            })
                            .child(button(t, "wl-save", tr("Save"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let text = this.whitelist.read(cx).text.clone();
                                match tether_proto::ipmatch::parse_list(text.split([',', ' ', '\n'])) {
                                    Ok(w) => {
                                        let on = !w.is_empty();
                                        this.core.update_cfg(|c| c.ip_whitelist = w);
                                        this.toast(if on { tr("IP whitelist saved") } else { tr("IP whitelist off") }, cx);
                                    }
                                    Err(e) => this.toast(e, cx),
                                }
                            }))),
                    )
                };
                let defpw = Self::card(t, tr("Default connection password"))
                    .child(muted(
                        if cfg.default_password.is_empty() {
                            tr("Tried first when you connect to a computer whose password isn't remembered.")
                        } else {
                            tr("Set. It's tried first when you connect to a computer whose password isn't remembered.")
                        }
                        .into(),
                    ))
                    .child(self.default_pw.clone())
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .when(!cfg.default_password.is_empty(), |d| {
                                d.child(button(t, "rm-defpw", tr("Remove"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| c.default_password.clear());
                                    this.default_pw.update(cx, |f, cx| f.set("", cx));
                                    this.toast(tr("Default connection password removed"), cx);
                                })))
                            })
                            .child(button(t, "set-defpw", tr("Set"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let p = this.default_pw.read(cx).text.trim().to_string();
                                if p.is_empty() {
                                    return;
                                }
                                this.default_pw.update(cx, |f, cx| f.set("", cx));
                                this.core.update_cfg(|c| c.default_password = p);
                                this.toast(tr("Default connection password set"), cx);
                            }))),
                    );
                let now = crate::recording::now_unix();
                let tfa = Self::card(t, tr("Two-step verification")).child(muted(
                    if cfg.two_factor.is_some() {
                        tr("On. People who connect with a password also give a code from your authenticator app. Devices they choose to trust skip it for 90 days.")
                    } else {
                        tr("Ask people who connect with a password for a code from an authenticator app as well.")
                    }
                    .into(),
                ));
                let tfa = if locked {
                    tfa
                } else if let Some(secret) = self.tfa_secret.clone() {
                    let label = self.core.state.lock().unwrap().id.clone().map(|i| tether_proto::id::pretty(&i)).unwrap_or_else(|| "Tether".into());
                    let uri = tether_proto::totp::otpauth_uri("Tether", &label, &secret);
                    let spaced = secret.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ");
                    tfa.child(muted(tr("Scan this with an authenticator app, or type the key into it, then enter the code it shows.").into()))
                        .child(div().flex().justify_center().child(qr_code(&uri)))
                        .child(div().text_size(px(13.)).text_color(c(t.text)).child(spaced))
                        .child(self.tfa_code.clone())
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .justify_end()
                                .child(button(t, "tfa-cancel", tr("Cancel"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.tfa_secret = None;
                                    this.tfa_code.update(cx, |f, cx| f.set("", cx));
                                    cx.notify();
                                })))
                                .child(button(t, "tfa-on", tr("Turn on"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    let Some(secret) = this.tfa_secret.clone() else { return };
                                    let code = this.tfa_code.read(cx).text.clone();
                                    let Some(step) = tether_proto::totp::totp_verify(&secret, &code, crate::recording::now_unix(), 0) else {
                                        this.toast(tr("Wrong code"), cx);
                                        return;
                                    };
                                    this.core.update_cfg(|c| {
                                        c.two_factor = Some(secret);
                                        c.two_factor_step = step;
                                        c.trusted.clear();
                                    });
                                    this.tfa_secret = None;
                                    this.tfa_code.update(cx, |f, cx| f.set("", cx));
                                    this.toast(tr("Two-step verification is on"), cx);
                                }))),
                        )
                } else if cfg.two_factor.is_none() {
                    tfa.child(div().flex().justify_end().child(button(t, "tfa-setup", tr("Set up"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.tfa_secret = Some(tether_proto::totp::new_totp_secret());
                        cx.notify();
                    }))))
                } else {
                    let trusted: Vec<_> = cfg.trusted.iter().filter(|d| d.until > now).cloned().collect();
                    let mut list = div().flex().flex_col().gap_1();
                    if trusted.is_empty() {
                        list = list.child(muted(tr("No trusted devices.").into()));
                    }
                    for d in trusted.iter() {
                        let key = d.key.clone();
                        let days = (d.until - now).div_ceil(86_400);
                        let name = match &d.id {
                            Some(id) => format!("{} ({})", d.name, tether_proto::id::pretty(id)),
                            None => d.name.clone(),
                        };
                        list = list.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(div().flex_1().min_w_0().text_size(px(13.)).text_color(c(t.text)).child(name))
                                .child(div().text_size(px(12.)).text_color(c(t.muted)).child(trf("{0} days left", &[&days])))
                                .child(button(t, SharedString::from(format!("untrust-{key}")), tr("Remove"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    let key = key.clone();
                                    this.core.update_cfg(|c| c.trusted.retain(|d| d.key != key));
                                    cx.notify();
                                }))),
                        );
                    }
                    tfa.child(div().text_size(px(13.)).font_weight(gpui::FontWeight::MEDIUM).text_color(c(t.text)).child(tr("Trusted devices")))
                        .child(list)
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .justify_end()
                                .when(!trusted.is_empty(), |d| {
                                    d.child(button(t, "untrust-all", tr("Remove all"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                        this.core.update_cfg(|c| c.trusted.clear());
                                        this.toast(tr("Trusted devices removed"), cx);
                                    })))
                                })
                                .child(button(t, "tfa-off", tr("Turn off"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| {
                                        c.two_factor = None;
                                        c.two_factor_step = 0;
                                        c.trusted.clear();
                                    });
                                    this.toast(tr("Two-step verification is off"), cx);
                                }))),
                        )
                };
                body = body.child(access).child(approve).child(verify).child(pw).child(otp).child(tfa).child(sessions).child(wl).child(defpw).when(!cfg.flag("disable-unlock-pin"), |b| b.child(pin));
            }
            Section::Network => {
                let card = Self::card(t, tr("ID / Relay server"))
                    .child(muted(tr("Your own tetherd server. Leave it as it is unless you run a different one.").into()))
                    .child(self.server.clone())
                    .when(locked, |d| d.child(managed_note(tr("The server is managed by your organization"))))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .child(button(t, "export-server", tr("Export"), Btn::Text).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let line = this.core.cfg().server_config_string();
                                cx.write_to_clipboard(ClipboardItem::new_string(line));
                                this.toast(tr("Server config copied"), cx);
                            })))
                            .child(button(t, "import-server", tr("Import"), Btn::Text).disabled(locked).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let text = cx.read_from_clipboard().and_then(|c| c.text()).unwrap_or_default();
                                let Some(server) = crate::config::Config::parse_server_config(&text) else {
                                    this.toast(tr("The clipboard has no server config"), cx);
                                    return;
                                };
                                this.server.update(cx, |f, cx| f.set(&server, cx));
                                this.core.update_cfg(|c| c.server = server);
                                this.core.reconnect();
                                this.toast(tr("Server saved"), cx);
                            })))
                            .child(button(t, "save-server", tr("Apply"), Btn::Primary).disabled(locked).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let s = this.server.read(cx).text.trim().to_string();
                                this.core.update_cfg(|c| c.server = s);
                                this.core.reconnect();
                                this.toast(tr("Server saved"), cx);
                            }))),
                    );
                let lan = Self::card(t, tr("Local network"))
                    .child(checkbox(t, "direct-access", tr("Enable direct IP access"), cfg.direct_on()).disabled(locked || m.allow_direct == Some(false) || !cfg.incoming_allowed()).on_change(cx.listener(
                        |this, on: &CheckboxState, _, cx| {
                            let on = *on == CheckboxState::Checked;
                            this.core.update_cfg(|c| c.direct_access = on);
                            cx.notify();
                        },
                    )))
                    .child(muted(trf("Computers on your network can connect by typing this computer's IP address, without the server. They still need the password or your Accept. Port {0}.", &[&cfg.direct_port])))
                    .when(locked || m.allow_direct == Some(false) || !cfg.incoming_allowed(), |d| d.child(managed_note(tr("Direct IP access is managed by your organization"))))
                    .child(checkbox(t, "lan-discovery", tr("Let other computers on this network find this one"), cfg.lan_discovery).disabled(locked).on_change(
                        cx.listener(|this, on: &CheckboxState, _, cx| {
                            let on = *on == CheckboxState::Checked;
                            this.core.update_cfg(|c| c.lan_discovery = on);
                            cx.notify();
                        }),
                    ))
                    .child(muted(tr("Shows this computer in other people's Discovered tab, and lets them wake it up later.").into()))
                    .child(checkbox(t, "udp-punch", tr("Enable UDP hole punching"), cfg.punch_on()).disabled(locked || m.allow_direct == Some(false)).on_change(
                        cx.listener(|this, on: &CheckboxState, _, cx| {
                            let on = *on == CheckboxState::Checked;
                            this.core.update_cfg(|c| c.punch = on);
                            cx.notify();
                        }),
                    ))
                    .child(muted(tr("Tries a direct path to the other computer through both routers, so sessions skip the relay when it works. Falls back to the relay when it doesn't.").into()));
                let proxy = Self::card(t, tr("Proxy"))
                    .child(muted(
                        match &cfg.proxy {
                            Some(p) => trf("Connections to the server and relays go through {0}.", &[&p.url()]),
                            None => tr("Reach the server and relays through a SOCKS5 or HTTP proxy.").to_string(),
                        }
                        .into(),
                    ))
                    .child(self.proxy_addr.clone())
                    .child(div().flex().gap_2().child(div().flex_1().child(self.proxy_user.clone())).child(div().flex_1().child(self.proxy_pass.clone())))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .when(cfg.proxy.is_some(), |d| {
                                d.child(button(t, "proxy-off", tr("Remove"), Btn::Outline).disabled(locked).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| c.proxy = None);
                                    for f in [&this.proxy_addr, &this.proxy_user, &this.proxy_pass] {
                                        f.update(cx, |f, cx| f.set("", cx));
                                    }
                                    this.toast(tr("Proxy removed"), cx);
                                })))
                            })
                            .child(button(t, "proxy-save", tr("Apply"), Btn::Primary).disabled(locked).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let (a, u, p) = (this.proxy_addr.read(cx).text.clone(), this.proxy_user.read(cx).text.clone(), this.proxy_pass.read(cx).text.clone());
                                if a.trim().is_empty() {
                                    this.core.update_cfg(|c| c.proxy = None);
                                    this.toast(tr("Proxy removed"), cx);
                                    return;
                                }
                                match crate::config::ProxySetting::parse(&a, u.trim(), &p) {
                                    Some(px) => {
                                        this.core.update_cfg(|c| c.proxy = Some(px));
                                        this.toast(tr("Proxy saved"), cx);
                                    }
                                    None => this.toast(tr("Use socks5://host:port or http://host:port"), cx),
                                }
                            }))),
                    );
                body = body.when(!cfg.flag("hide-server-settings"), |b| b.child(card)).child(lan).when(!cfg.flag("hide-proxy-settings"), |b| b.child(proxy));
            }
            Section::Display => {
                let mut card = Self::card(t, tr("Default image quality"));
                for (n, q) in Quality::ALL.into_iter().enumerate() {
                    card = card.child(radio(t, ("quality", n), tr(q.label()), cfg.quality == q).disabled(locked).on_change(cx.listener(
                        move |this, _: &bool, _, cx| {
                            this.core.update_cfg(|c| c.quality = q);
                            cx.notify();
                        },
                    )));
                }
                let mut codec = Self::card(t, tr("Codec"));
                for (n, c) in crate::config::CodecPref::ALL.into_iter().enumerate() {
                    codec = codec.child(radio(t, ("codec", n), tr(c.label()), cfg.codec == c).disabled(locked).on_change(cx.listener(
                        move |this, _: &bool, _, cx| {
                            this.core.update_cfg(|cf| cf.codec = c);
                            cx.notify();
                        },
                    )));
                }
                codec = codec.child(muted(tr("How other computers send their screen to this one. H.264 uses much less data than JPEG tiles; Auto uses it when the other computer has it. Recording a session switches to JPEG tiles for the recording. New sessions use this.").into()));
                body = body.child(codec);
                if m.max_quality.is_some() || m.max_fps.is_some() {
                    let (q, f) = cfg.quality_cap();
                    card = card.child(muted(trf("People connecting to this computer get at most {0}% quality and {1} frames a second.", &[&q, &f])));
                }
                if locked {
                    card = card.child(managed_note(tr("This setting is managed by your organization")));
                }
                body = body.child(card);
            }
            Section::Account => {
                let (account, id, online) = {
                    let st = self.core.state.lock().unwrap();
                    (st.account.clone(), st.id.clone(), st.link == Link::Online)
                };
                let card = match account {
                    Some(name) => Self::card(t, tr("Account"))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_3()
                                .child(icon("user-round", 40., t.accent))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).child(tr("Logged in as")))
                                        .child(div().text_size(px(font::TITLE_MEDIUM)).font_weight(FontWeight::MEDIUM).child(name)),
                                ),
                        )
                        .child(muted(
                            tr("This computer is managed by your account on the server. Your name is shown to the people you connect to.").into(),
                        ))
                        .child(div().flex().justify_end().child(button(t, "logout", tr("Log out"), Btn::Outline).on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| this.logout(cx),
                        )))),
                    None => Self::card(t, tr("Account"))
                        .child(muted(
                            trf("Log in with your account on the {0} server. The computer then shows up under your devices in the web console, and your name is shown to the people you connect to.", &[&brand::name()]).into(),
                        ))
                        .child(div().flex().justify_end().child(button(t, "login", tr("Log in"), Btn::Primary).disabled(!online).on_click(cx.listener(
                            |this, _: &ClickEvent, window, cx| this.open_login(window, cx),
                        )))),
                };
                let id_card = Self::card(t, tr("ID"))
                    .child(
                        div()
                            .text_size(px(font::TITLE_LARGE))
                            .font_family(MONO)
                            .child(id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| "...".into())),
                    )
                    .when(!cfg.flag("disable-change-id"), |d| {
                        d.child(muted(tr("Pick an easier ID to remember: 6 to 16 letters, digits, - or _.").into())).child(
                            div().flex().justify_end().child(
                                button(t, "change-id", tr("Change ID"), Btn::Outline)
                                    .disabled(!online)
                                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.open_change_id(window, cx))),
                            ),
                        )
                    });
                body = body.child(card).child(id_card);
            }
            Section::About => {
                let fp = tether_proto::crypto::fingerprint(&cfg.keypair.public);
                let row = |k: &str, v: String, mono: bool| {
                    div()
                        .flex()
                        .gap_3()
                        .text_size(px(font::BODY_MEDIUM))
                        .child(div().w(px(140.)).flex_none().whitespace_nowrap().text_color(c(t.muted)).child(k.to_string()))
                        .child(div().flex_1().min_w_0().text_color(c(t.text)).when(mono, |d| d.font_family(MONO)).child(v))
                };
                let provisioned = cfg.provision_key.as_deref().and_then(|k| hex::decode(k).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok());
                if let Some(k) = provisioned {
                    body = body.child(
                        Self::card(t, &trf("{0} settings", &[&brand::name()]))
                            .child(row(tr("Server"), cfg.server.clone(), true))
                            .child(row(tr("Signed by"), tether_proto::config::key_fingerprint(&k), true))
                            .child(row(tr("Configuration"), cfg.provision.client.clone().unwrap_or_default(), false)),
                    );
                }
                body = body.child(
                    Self::card(t, &trf("About {0}", &[&brand::name()]))
                        .child(row(tr("Version"), env!("CARGO_PKG_VERSION").into(), false))
                        .child(row(tr("License"), tr("MIT, free for any use").into(), false))
                        .child(row(tr("Key fingerprint"), fp, true))
                        .child(row(tr("Look"), "Material 3 (gpui-kit-material, MIT)".into(), false))
                        .child(row(tr("Icons"), "Material Symbols (Apache-2.0)".into(), false)),
                );
            }
        }
        // As RustDesk: while someone controls this computer, its settings
        // can't be changed (by them) unless it lets them change its settings.
        let locked_by_peer = self.core.state.lock().unwrap().incoming.iter().any(|i| i.kind == SessionKind::Control && !i.perms.lock().unwrap().remote_config);
        let body = div().relative().flex_1().min_w_0().h_full().child(body.size_full()).when(locked_by_peer, |d| {
            d.child(
                div()
                    .id("settings-locked")
                    .absolute()
                    .inset_0()
                    .occlude()
                    .bg(ca(0x000000, 0x52))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .max_w(px(360.))
                            .p_4()
                            .rounded(px(12.))
                            .bg(c(t.surface_high))
                            .text_size(px(font::BODY_MEDIUM))
                            .text_color(c(t.text))
                            .child(tr("Settings can't be changed while someone controls this computer. Allow them to change this computer's settings to unlock them.")),
                    ),
            )
        });
        div().flex_1().min_h_0().flex().flex_row().child(nav).child(div().w(px(1.)).h_full().bg(c(t.border))).child(body).into_any_element()
    }

    /// Tags to tick in the add and edit dialogs, with a field to make a new one.
    fn tag_picker(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let book = self.shown_book().1;
        let (all_tags, picked) = (book.tags, book.colors);
        let mut wrap = div().flex().flex_wrap().gap(px(6.));
        for (n, tag) in all_tags.clone().into_iter().enumerate() {
            let on = self.pick_tags.contains(&tag);
            let a = tag.clone();
            let color = tag_color(&tag, &all_tags, &picked);
            wrap = wrap.child(tag_chip(("pick-tag", n), tag, color, on).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(i) = this.pick_tags.iter().position(|t| *t == a) {
                    this.pick_tags.remove(i);
                } else {
                    this.pick_tags.push(a.clone());
                }
                cx.notify();
            })));
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child(tr("Tags")))
            .child(wrap)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().child(self.tag_name.clone()))
                    .child(button(t, "pick-new-tag", tr("Add tag"), Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_tag(cx)))),
            )
    }

    fn cancel_btn(t: Theme, id: &'static str, cx: &mut Context<Self>) -> MaterialButton {
        button(t, id, tr("Cancel"), Btn::Text).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
            this.dialog = None;
            cx.notify();
        }))
    }

    fn dialog_layer(&mut self, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        match self.dialog.as_ref()? {
            Dialog::AddToBook => {
                let picker = self.tag_picker(t, cx);
                let (w, _, _) = self.shown_book();
                let title = if w == Which::Local { tr("Add to address book").to_string() } else { trf("Add to \"{0}\"", &[&self.book_name(w)]) };
                Some(dialog(
                    t,
                    title,
                    Some("book-user"),
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(self.book_id.clone())
                        .child(self.book_alias.clone())
                        .when(w != Which::Local, |d| d.child(self.book_pw.clone()))
                        .child(picker),
                    div().flex().child(Self::cancel_btn(t, "add-cancel", cx)).child(
                        button(t, "add-ok", tr("OK"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_add(cx))),
                    ),
                ))
            }
            Dialog::EditTags(id) => {
                let title = trf("Tags for {0}", &[&tether_proto::id::pretty(id)]);
                let picker = self.tag_picker(t, cx);
                Some(dialog(
                    t,
                    title,
                    Some("pencil"),
                    picker,
                    div().flex().child(Self::cancel_btn(t, "tags-cancel", cx)).child(
                        button(t, "tags-ok", tr("OK"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save_tags(cx))),
                    ),
                ))
            }
            Dialog::NewTag | Dialog::RenameTag(_) => {
                let title = if matches!(self.dialog, Some(Dialog::NewTag)) { tr("Add tag") } else { tr("Rename tag") };
                Some(dialog(
                    t,
                    title,
                    Some("pencil"),
                    div().child(self.tag_name.clone()),
                    div().flex().child(Self::cancel_btn(t, "tag-cancel", cx)).child(
                        button(t, "tag-ok", tr("OK"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_tag(cx))),
                    ),
                ))
            }
            Dialog::RemoveTag(tag) => {
                let tag = tag.clone();
                let n = self.shown_book().1.entries.iter().filter(|e| e.tags.contains(&tag)).count();
                let text = match n {
                    0 => trf("Delete the tag \"{0}\"?", &[&tag]),
                    1 => trf("Delete the tag \"{0}\"? 1 computer has it. The computer stays in the address book.", &[&tag]),
                    n => trf("Delete the tag \"{0}\"? {1} computers have it. They stay in the address book.", &[&tag, &n]),
                };
                Some(dialog(
                    t,
                    tr("Delete tag"),
                    Some("trash"),
                    div().child(text),
                    div().flex().child(Self::cancel_btn(t, "rmtag-cancel", cx)).child(button(t, "rmtag-ok", tr("Delete"), Btn::Danger).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            if this.edit_book(vec![BookOp::RemoveTag(tag.clone())], cx) {
                                this.tag_filter.retain(|t| *t != tag);
                            }
                            this.dialog = None;
                            cx.notify();
                        },
                    ))),
                ))
            }
            Dialog::Unbook(id) => {
                let id = id.clone();
                let (w, _, _) = self.shown_book();
                let pretty = tether_proto::id::pretty(&id);
                let question = if w == Which::Local { trf("Remove {0} from the address book?", &[&pretty]) } else { trf("Remove {0} from \"{1}\"?", &[&pretty, &self.book_name(w)]) };
                Some(dialog(
                    t,
                    tr("Remove from address book"),
                    Some("trash"),
                    div().child(question),
                    div().flex().child(Self::cancel_btn(t, "unbook-cancel", cx)).child(button(t, "unbook-ok", tr("Remove"), Btn::Danger).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            this.edit_book(vec![BookOp::Remove(id.clone())], cx);
                            this.dialog = None;
                            cx.notify();
                        },
                    ))),
                ))
            }
            Dialog::SsoWait => {
                let begin = self.sso.clone()?;
                let url = begin.url.clone();
                let url2 = begin.url.clone();
                Some(dialog(
                    t,
                    tr("Continue in your browser"),
                    Some("log-in"),
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(muted_text(t, tr("Sign in on the page that opened. Check that it shows this code before you go on:")))
                        .child(
                            div()
                                .flex()
                                .justify_center()
                                .py(px(12.))
                                .rounded(px(12.))
                                .bg(c(t.surface_highest))
                                .text_size(px(28.))
                                .line_height(px(36.))
                                .font_family("monospace")
                                .child(begin.code.clone()),
                        )
                        .child(muted_text(t, tr("No page? Open the link yourself; it works for 5 minutes.")))
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(button(t, "sso-open", tr("Open again"), Btn::Outline).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    if let Err(e) = crate::sso::open_browser(&url) {
                                        this.toast(format!("{e:#}"), cx);
                                    }
                                })))
                                .child(button(t, "sso-copy", tr("Copy link"), Btn::Text).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(url2.clone()));
                                    this.toast(tr("Link copied"), cx);
                                }))),
                        ),
                    div().flex().child(button(t, "sso-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.cancel_sso(cx)))),
                ))
            }
            Dialog::Login => {
                let err = self.dialog_error.clone();
                let busy = self.busy;
                let need_code = self.need_code;
                let email = self.email_to.clone();
                let sso: Vec<_> = self.sso_buttons.clone();
                // A custom client may allow single sign-on only.
                let pw_login = !self.core.cfg().flag("hide-account-password-login");
                let no_way = !pw_login && sso.is_empty();
                Some(dialog(
                    t,
                    tr("Log in"),
                    Some("user-round"),
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .when(no_way, |d| {
                            d.child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.muted)).child(tr("This app logs in with single sign-on only, and the server has none set up.")))
                        })
                        .when(pw_login, |d| d.child(self.login_user.clone()).child(self.login_pw.clone()).child(self.login_code.clone()))
                        .when(pw_login, |d| d.child(
                            div()
                                .text_size(px(font::BODY_SMALL))
                                .text_color(c(t.muted))
                                .child(if let Some(to) = &email {
                                    trf("We emailed a code to {0}. Enter it above; it works once, for 10 minutes.", &[to])
                                } else if need_code {
                                    tr("Two-step verification is on: enter the code from your authenticator app (or a recovery code).").to_string()
                                } else {
                                    tr("Only if two-step verification is on (or the server emails you a code). A recovery code works too.").to_string()
                                }),
                        ))
                        .when_some(err, |d, e| d.child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.err)).child(e)))
                        .when(!sso.is_empty(), |d| {
                            d.when(pw_login, |d| d.child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .text_size(px(font::BODY_SMALL))
                                    .text_color(c(t.muted))
                                    .child(div().flex_1().h(px(1.)).bg(c(t.border)))
                                    .child(tr("or"))
                                    .child(div().flex_1().h(px(1.)).bg(c(t.border))),
                            ))
                            .children(sso.into_iter().enumerate().map(|(i, b)| {
                                let id = b.id.clone();
                                div().flex().flex_col().child(
                                    button(t, ("sso", i), b.label.clone(), Btn::Outline)
                                        .disabled(busy)
                                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.start_sso(id.clone(), cx))),
                                )
                            }))
                        }),
                    div().flex().child(Self::cancel_btn(t, "login-cancel", cx)).when(pw_login, |d| {
                        d.child(
                            button(t, "login-ok", if busy { tr("Logging in…") } else { tr("Log in") }, Btn::Primary)
                                .disabled(busy)
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_login(cx))),
                        )
                    }),
                ))
            }
            Dialog::ChangeId => {
                let err = self.dialog_error.clone();
                let busy = self.busy;
                Some(dialog(
                    t,
                    tr("Change ID"),
                    Some("id-card"),
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(muted_text(t, tr("6 to 16 characters: letters, digits, - and _. People who have your old ID will need the new one.")))
                        .child(self.new_id.clone())
                        .when_some(err, |d, e| d.child(div().text_size(px(font::BODY_SMALL)).text_color(c(t.err)).child(e))),
                    div().flex().child(Self::cancel_btn(t, "id-cancel", cx)).child(
                        button(t, "id-ok", if busy { tr("Changing…") } else { tr("OK") }, Btn::Primary)
                            .disabled(busy)
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_change_id(cx))),
                    ),
                ))
            }
            Dialog::Rename(id) => Some(dialog(
                t,
                tr("Rename"),
                Some("pencil"),
                div().flex().flex_col().gap_2().child(trf("A name for {0}", &[&tether_proto::id::pretty(id)])).child(self.rename.clone()),
                div()
                    .flex()
                    .child(button(t, "rename-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.dialog = None;
                        cx.notify();
                    })))
                    .child(button(t, "rename-ok", tr("OK"), Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_rename(cx)))),
            )),
            Dialog::Remove(id) => {
                let id = id.clone();
                Some(dialog(
                    t,
                    tr("Remove"),
                    Some("trash"),
                    div().child(trf("Remove {0} from this list?", &[&tether_proto::id::pretty(&id)])),
                    div()
                        .flex()
                        .child(button(t, "rm-cancel", tr("Cancel"), Btn::Text).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.dialog = None;
                            cx.notify();
                        })))
                        .child(button(t, "rm-ok", tr("Remove"), Btn::Danger).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.core.update_cfg(|c| {
                                c.recent.retain(|r| *r != id);
                                c.book.retain(|r| *r != id);
                                c.peers.remove(&id);
                            });
                            this.dialog = None;
                            cx.notify();
                        }))),
                ))
            }
        }
    }
}

/// A line of small secondary text.
fn muted_text(t: Theme, s: &'static str) -> Div {
    div().text_size(px(font::BODY_SMALL)).line_height(px(16.)).text_color(c(t.muted)).child(s)
}

impl Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme(cx);
        let body = match self.page {
            Page::Home => self.home(t, cx),
            Page::Settings => self.settings(t, cx),
        };
        let toast_text = self.toast.as_ref().map(|(s, _)| s.clone());
        div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(c(t.bg))
            .text_color(c(t.text))
            .text_size(px(14.))
            .child(self.tab_bar(t, cx))
            .child(body)
            .when_some(self.dialog_layer(t, cx), |d, l| d.child(l))
            .when_some(menu_layer(self, window, cx), |d, m| d.child(m))
            .when_some(toast_text, |d, s| d.child(toast(t, s)))
    }
}

/// A QR code drawn with plain boxes, dark on white.
fn qr_code(data: &str) -> Div {
    use qrcode::{Color, EcLevel, QrCode};
    let Ok(code) = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M) else { return div() };
    let w = code.width();
    let colors = code.to_colors();
    let module = px(4.);
    let mut grid = div().flex().flex_col().p(px(16.)).bg(c(0xffffff)).rounded(px(shape::SMALL));
    for y in 0..w {
        let mut row = div().flex();
        for x in 0..w {
            row = row.child(div().size(module).when(colors[y * w + x] == Color::Dark, |d| d.bg(c(0x000000))));
        }
        grid = grid.child(row);
    }
    grid
}

/// Show the connection window while someone is connected or asking.
pub(super) fn sync_cm(core: &CoreRef, cx: &mut App) {
    let busy = {
        let st = core.state.lock().unwrap();
        !st.asks.is_empty() || !st.incoming.is_empty()
    };
    if cx.global::<Windows>().cm_opening {
        return;
    }
    let open = cx.global::<Windows>().cm;
    match (busy, open) {
        (true, Some(h)) => {
            if h.update(cx, |_, _, cx| cx.notify()).is_err() {
                cx.global_mut::<Windows>().cm = None;
                sync_cm(core, cx);
            }
        }
        (true, None) => {
            let (w, h) = (320., 600.);
            let bounds = match cx.primary_display() {
                Some(d) => {
                    let b = d.bounds();
                    Bounds::new(point(b.origin.x + b.size.width - px(w + 24.), b.origin.y + b.size.height - px(h + 64.)), size(px(w), px(h)))
                }
                None => Bounds::centered(None, size(px(w), px(h)), cx),
            };
            let core = core.clone();
            let task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions { title: Some(trf("{0}: Connection", &[&brand::name()]).into()), ..Default::default() }),
                    window_min_size: Some(size(px(280.), px(420.))),
                    ..Default::default()
                },
                move |window, cx| cx.new(|cx| super::cm::CmWindow::new(core, window, cx)),
            );
            // Mark it as opening so a second wake doesn't open another.
            cx.global_mut::<Windows>().cm_opening = true;
            cx.spawn(async move |cx| {
                let h = task.await.ok();
                let _ = cx.update_global::<Windows, _>(|w, _| {
                    w.cm = h;
                    w.cm_opening = false;
                });
            })
            .detach();
        }
        (false, Some(h)) => {
            let _ = h.update(cx, |_, window, _| window.remove_window());
            cx.global_mut::<Windows>().cm = None;
        }
        (false, None) => {}
    }
}

/// Whether a computer's tags pass the address book's tag filter: any picked
/// tag, or all of them with "Filter by intersection"; "Untagged" picks the
/// computers with no tags.
fn tag_match(tags: &[String], picked: &[String], untagged: bool, and: bool) -> bool {
    if picked.is_empty() && !untagged {
        return true;
    }
    if and {
        (!untagged || tags.is_empty()) && picked.iter().all(|t| tags.contains(t))
    } else {
        (untagged && tags.is_empty()) || tags.iter().any(|t| picked.contains(t))
    }
}

/// The reason the server can't be reached, in a few plain words instead of
/// the raw network error (which goes to the log).
fn offline_reason(e: &str) -> String {
    let l = e.to_ascii_lowercase();
    let r = if l.contains("refused") || l.contains("reset") {
        tr("the server isn't answering")
    } else if l.contains("timed out") || l.contains("timeout") {
        tr("the server took too long to answer")
    } else if l.contains("lookup") || l.contains("resolve") || l.contains("dns") || l.contains("name or service") {
        tr("the server's name wasn't found")
    } else if l.contains("certificate") || l.contains("tls") || l.contains("handshake") {
        tr("the server's certificate isn't trusted")
    } else if l.contains("unreachable") {
        tr("no network")
    } else {
        return e.split(": ").last().unwrap_or(e).to_string();
    };
    r.to_string()
}
