//! The main window: the home screen (this computer's ID and password, the
//! connect box and known computers) and the settings page.

use super::{
    Windows,
    theme::{ACCENT, ERR, OK, Pref, Theme, WARN, c, ca, peer_color, tag_color, theme},
    widgets::{checkbox, Btn, HasMenu, MONO, Menu, MenuItem, Submit, TextField, button, dialog, icon, icon_button, menu_layer, radio, tab, toast},
};
use crate::{
    config::{Accept, Peer, Quality, ThemePref},
    core::{CoreRef, Link},
};
use futures::channel::mpsc;
use gpui::{
    AnyElement, App, Bounds, ClickEvent, ClipboardItem, Context, Div, Entity, FontWeight, Render, SharedString, TitlebarOptions, Window,
    WindowBounds, WindowOptions, div, point, prelude::*, px, size,
};
use std::time::{Duration, Instant};
use tether_proto::msg::SessionKind;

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
    (Section::General, "settings", "General"),
    (Section::Security, "shield-check", "Security"),
    (Section::Network, "network", "Network"),
    (Section::Display, "monitor", "Display"),
    (Section::Account, "user", "Account"),
    (Section::About, "info", "About"),
];

#[derive(Clone, Copy, PartialEq)]
enum PeerTab {
    Recent,
    Favorites,
    Discovered,
    AddressBook,
}

const PEER_TABS: [(PeerTab, &str, &str); 4] = [
    (PeerTab::Recent, "clock", "Recent sessions"),
    (PeerTab::Favorites, "star", "Favorites"),
    (PeerTab::Discovered, "compass", "Discovered"),
    (PeerTab::AddressBook, "book-user", "Address book"),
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
    tag_name: Entity<TextField>,
    /// Address book tags picked to filter the list (any of them matches).
    tag_filter: Vec<String>,
    /// Tags ticked in the add and edit dialogs.
    pick_tags: Vec<String>,
}

impl HasMenu for MainWindow {
    fn menu_slot(&mut self) -> &mut Option<Menu<Self>> {
        &mut self.menu
    }
}

impl MainWindow {
    pub fn new(core: CoreRef, wake: mpsc::UnboundedReceiver<()>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        super::spawn_wake(wake, cx, Self::poll);
        let connect_id = cx.new(|cx| TextField::new("Enter Remote ID", false, cx).big());
        let server = cx.new(|cx| TextField::new("wss://remote.example.com", false, cx).mono());
        let perm = cx.new(|cx| TextField::new("Password", true, cx));
        let perm2 = cx.new(|cx| TextField::new("Confirm password", true, cx));
        let rename = cx.new(|cx| TextField::new("Name", false, cx));
        let search = cx.new(|cx| TextField::new("Search ID, name or user", false, cx));
        let book_id = cx.new(|cx| TextField::new("ID or IP address", false, cx));
        let book_alias = cx.new(|cx| TextField::new("Name (optional)", false, cx));
        let tag_name = cx.new(|cx| TextField::new("Tag name", false, cx));
        cx.subscribe_in(&book_id, window, |this, _, _: &Submit, _, cx| this.finish_add(cx)).detach();
        cx.subscribe_in(&book_alias, window, |this, _, _: &Submit, _, cx| this.finish_add(cx)).detach();
        cx.subscribe_in(&tag_name, window, |this, _, _: &Submit, _, cx| this.finish_tag(cx)).detach();
        server.update(cx, |f, cx| f.set(core.cfg().server, cx));
        cx.subscribe_in(&connect_id, window, |this, _, _: &Submit, _, cx| this.connect(SessionKind::Control, cx)).detach();
        cx.subscribe_in(&rename, window, |this, _, _: &Submit, _, cx| this.finish_rename(cx)).detach();
        cx.subscribe(&search, |_, _, _: &Submit, cx| cx.notify()).detach();
        window.focus(&connect_id.read(cx).focus.clone(), cx);
        // Re-render on system light/dark changes.
        cx.observe_window_appearance(window, |_, _, cx| cx.notify()).detach();
        MainWindow {
            core,
            page: Page::Home,
            settings_open: false,
            section: Section::General,
            connect_id,
            server,
            perm,
            perm2,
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
            tag_name,
            tag_filter: Vec::new(),
            pick_tags: Vec::new(),
        }
    }

    fn poll(&mut self, cx: &mut Context<Self>) {
        self.sync_cm(cx);
        cx.notify();
    }

    /// Show the connection window while someone is connected or asking.
    fn sync_cm(&mut self, cx: &mut App) {
        let busy = {
            let st = self.core.state.lock().unwrap();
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
                    self.sync_cm(cx);
                }
            }
            (true, None) => {
                let (w, h) = (320., 520.);
                let bounds = match cx.primary_display() {
                    Some(d) => {
                        let b = d.bounds();
                        Bounds::new(point(b.origin.x + b.size.width - px(w + 24.), b.origin.y + b.size.height - px(h + 64.)), size(px(w), px(h)))
                    }
                    None => Bounds::centered(None, size(px(w), px(h)), cx),
                };
                let core = self.core.clone();
                let task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: Some(TitlebarOptions { title: Some("Tether: Connection".into()), ..Default::default() }),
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
            self.toast("Enter the remote computer's ID or IP address", cx);
            return;
        }
        super::open_session(cx, id, String::new(), kind);
    }

    fn open_settings(&mut self, section: Section, cx: &mut Context<Self>) {
        self.settings_open = true;
        self.page = Page::Settings;
        self.section = section;
        let server = self.core.cfg().server;
        self.server.update(cx, |f, cx| f.set(server, cx));
        cx.notify();
    }

    fn finish_rename(&mut self, cx: &mut Context<Self>) {
        let Some(Dialog::Rename(id)) = self.dialog.take() else { return };
        let name = self.rename.update(cx, |f, cx| f.take(cx)).trim().to_string();
        self.core.update_cfg(|c| c.peers.entry(id).or_default().alias = name);
        cx.notify();
    }

    fn open_add(&mut self, prefill: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let alias = prefill.as_ref().and_then(|id| self.core.cfg().peers.get(id).map(|p| p.alias.clone())).unwrap_or_default();
        let has_id = prefill.is_some();
        self.book_id.update(cx, |f, cx| f.set(prefill.unwrap_or_default(), cx));
        self.book_alias.update(cx, |f, cx| f.set(alias, cx));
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
                self.toast("Enter an ID or an IP address", cx);
                return;
            }
        };
        let alias = self.book_alias.update(cx, |f, cx| f.take(cx)).trim().to_string();
        let tags = std::mem::take(&mut self.pick_tags);
        self.core.update_cfg(|c| c.book_add(&id, (!alias.is_empty()).then_some(alias.as_str()), &tags));
        self.book_id.update(cx, |f, cx| f.set("", cx));
        self.dialog = None;
        self.peer_tab = PeerTab::AddressBook;
        self.toast(format!("Added {} to the address book", tether_proto::id::pretty(&id)), cx);
    }

    fn open_tags(&mut self, id: String, cx: &mut Context<Self>) {
        self.pick_tags = self.core.cfg().peers.get(&id).map(|p| p.tags.clone()).unwrap_or_default();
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
                    self.core.update_cfg(|c| {
                        if !c.tags.contains(&name) {
                            c.tags.push(name.clone());
                        }
                    });
                }
            }
            Some(Dialog::RenameTag(old)) => {
                self.core.update_cfg(|c| c.tag_rename(&old, &name));
                for t in &mut self.tag_filter {
                    if *t == old {
                        *t = name.clone();
                    }
                }
            }
            Some(d @ (Dialog::EditTags(_) | Dialog::AddToBook)) => {
                if !name.is_empty() {
                    self.core.update_cfg(|c| {
                        if !c.tags.contains(&name) {
                            c.tags.push(name.clone());
                        }
                    });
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
        self.core.update_cfg(|c| {
            let order = c.tags.clone();
            let p = c.peers.entry(id).or_default();
            p.tags = order.into_iter().filter(|t| tags.contains(t)).collect();
        });
        cx.notify();
    }

    fn tag_menu(&mut self, tag: String, at: gpui::Point<gpui::Pixels>) {
        let (a, b) = (tag.clone(), tag);
        self.menu = Some(Menu {
            at,
            items: vec![
                MenuItem::new("Rename", move |this: &mut Self, window, cx| {
                    this.tag_name.update(cx, |f, cx| {
                        f.set(a.clone(), cx);
                        f.select_all(cx);
                    });
                    window.focus(&this.tag_name.read(cx).focus.clone(), cx);
                    this.dialog = Some(Dialog::RenameTag(a.clone()));
                }),
                MenuItem::new("Delete", move |this: &mut Self, _, _| this.dialog = Some(Dialog::RemoveTag(b.clone()))).danger(),
            ],
        });
    }

    // --- tab bar -----------------------------------------------------------

    fn tab_bar(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .h(px(32.))
            .flex_none()
            .flex()
            .items_center()
            .bg(c(t.pane))
            .border_b_1()
            .border_color(c(t.border))
            .child(div().px_3().text_size(px(13.)).font_weight(FontWeight::BOLD).text_color(c(ACCENT)).child("tether"))
            .child(tab(t, "tab-home", "house", "Home", self.page == Page::Home).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.page = Page::Home;
                cx.notify();
            })));
        if self.settings_open {
            bar = bar.child(
                tab(t, "tab-settings", "settings", "Settings", self.page == Page::Settings)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.page = Page::Settings;
                        cx.notify();
                    }))
                    .child(icon_button(t, "close-settings", "x", 12.).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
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
        let (id, otp) = {
            let st = self.core.state.lock().unwrap();
            (st.id.clone(), st.otp.clone())
        };
        let cfg = self.core.cfg();
        let id_text = id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| "...".into());
        let raw = id.clone().unwrap_or_default();
        let label = |s: &'static str| div().text_size(px(14.)).text_color(ca(t.text & 0xffffff, 0x80)).child(s);
        let bar = |h: f32| div().w(px(2.)).h(px(h)).mt(px(5.)).bg(c(ACCENT)).flex_none();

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
                            .child(label("ID"))
                            .child(div().flex_1())
                            .child(icon_button(t, "id-menu", "ellipsis-vertical", 16.).on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                                this.menu = Some(Menu {
                                    at: ev.position(),
                                    items: vec![
                                        MenuItem::new("Copy ID", |this: &mut Self, _, cx| {
                                            let id = this.core.state.lock().unwrap().id.clone().unwrap_or_default();
                                            cx.write_to_clipboard(ClipboardItem::new_string(id));
                                            this.toast("Copied", cx);
                                        }),
                                        MenuItem::new("Settings", |this: &mut Self, _, cx| this.open_settings(Section::General, cx)),
                                    ],
                                });
                                cx.notify();
                            }))),
                    )
                    .child(
                        div()
                            .id("my-id")
                            .text_size(px(22.))
                            .text_color(c(t.text))
                            .cursor_pointer()
                            .child(id_text)
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(raw.clone()));
                                this.toast("ID copied", cx);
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
                    .child(label("One-time Password"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .child(
                                div()
                                    .id("my-otp")
                                    .flex_1()
                                    .text_size(px(15.))
                                    .text_color(c(t.text))
                                    .cursor_pointer()
                                    .child(if cfg.accept == Accept::Click { "-".to_string() } else { otp })
                                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(otp_copy.clone()));
                                        this.toast("Password copied", cx);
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
            // Logo spot (the plain name until there is a logo).
            .child(div().pt(px(26.)).pl(px(20.)).text_size(px(26.)).font_weight(FontWeight::BOLD).text_color(c(ACCENT)).child("tether"))
            .child(
                div()
                    .pl(px(20.))
                    .pr(px(16.))
                    .pt(px(16.))
                    .pb(px(5.))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(div().text_size(px(19.)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child("Your Desktop"))
                    .child(div().text_size(px(12.)).text_color(c(t.muted)).child("Your desktop can be accessed with this ID and password.")),
            )
            .child(id_board)
            .child(pw_board)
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
                        .child(div().flex_1().min_w_0().child("A permanent password is set")),
                )
            })
    }

    fn connect_box(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        div()
            .w(px(360.))
            .pt(px(24.))
            .px(px(20.))
            .pb(px(22.))
            .rounded(px(13.))
            .border_1()
            .border_color(c(t.pane))
            .flex()
            .flex_col()
            .child(
                div()
                    .mb(px(15.))
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_size(px(19.)).font_weight(FontWeight::MEDIUM).text_color(c(t.text)).child("Control Remote Desktop")),
            )
            .child(self.connect_id.clone())
            .child(
                div()
                    .mt(px(13.))
                    .flex()
                    .justify_end()
                    .items_center()
                    .gap(px(8.))
                    .child(button(t, "connect", "Connect", Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.connect(SessionKind::Control, cx)
                    })))
                    .child(
                        div()
                            .id("connect-more")
                            .size(px(28.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(c(t.border))
                            .cursor_pointer()
                            .hover(move |s| s.bg(c(t.hover)))
                            .child(icon("ellipsis", 16., t.muted))
                            .on_click(cx.listener(|this, ev: &ClickEvent, _, cx| {
                                this.menu = Some(Menu {
                                    at: ev.position(),
                                    items: vec![
                                        MenuItem::new("Transfer file", |this: &mut Self, _, cx| this.connect(SessionKind::FileTransfer, cx)),
                                        MenuItem::new("View only", |this: &mut Self, _, cx| this.connect(SessionKind::View, cx)),
                                        MenuItem::new("TCP tunneling", |this: &mut Self, _, cx| this.connect(SessionKind::Tunnel, cx)),
                                    ],
                                });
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
                                username: f.username,
                                os: f.os,
                                favorite: saved.favorite,
                                last: saved.last,
                                macs: f.macs,
                                lan_ip: f.ip.to_string(),
                                tags: saved.tags,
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
                this.toast(if ok { format!("Sent a wake-up signal to {name}") } else { format!("Couldn't send a wake-up signal to {name}") }, cx)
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
            PeerTab::AddressBook => cfg
                .book
                .iter()
                .map(|id| (id.clone(), cfg.peers.get(id).cloned().unwrap_or_default()))
                .filter(|(_, p)| self.tag_filter.is_empty() || p.tags.iter().any(|t| self.tag_filter.contains(t)))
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
                MenuItem::new("Connect", move |_, _, cx| super::open_session(cx, a.clone(), String::new(), SessionKind::Control)),
                MenuItem::new("Transfer file", move |_, _, cx| super::open_session(cx, b.clone(), String::new(), SessionKind::FileTransfer)),
                MenuItem::new("View only", move |_, _, cx| super::open_session(cx, c2.clone(), String::new(), SessionKind::View)),
                MenuItem::new("TCP tunneling", {
                    let id = id.clone();
                    move |_, _, cx| super::open_session(cx, id.clone(), String::new(), SessionKind::Tunnel)
                }),
                MenuItem::new("Rename", move |this: &mut Self, window, cx| {
                    let alias = this.core.cfg().peers.get(&d).map(|p| p.alias.clone()).unwrap_or_default();
                    this.rename.update(cx, |f, cx| {
                        f.set(alias, cx);
                        f.select_all(cx);
                    });
                    window.focus(&this.rename.read(cx).focus.clone(), cx);
                    this.dialog = Some(Dialog::Rename(d.clone()));
                })
                .divider(),
                MenuItem::new(if fav { "Remove from Favorites" } else { "Add to Favorites" }, move |this: &mut Self, _, _| {
                    this.core.update_cfg(|c| {
                        let p = c.peers.entry(e.clone()).or_default();
                        p.favorite = !p.favorite;
                    })
                }),
                MenuItem::new("Remove", move |this: &mut Self, _, _| this.dialog = Some(Dialog::Remove(f.clone()))).danger(),
            ],
        });
        let items = &mut self.menu.as_mut().unwrap().items;
        let (g, h) = (id.clone(), id.clone());
        if self.peer_tab == PeerTab::AddressBook {
            // Address book: tags, and Remove takes it out of the book only.
            items.insert(5, MenuItem::new("Edit tags", move |this: &mut Self, _, cx| this.open_tags(g.clone(), cx)));
            items.pop();
            items.push(MenuItem::new("Remove from address book", move |this: &mut Self, _, _| this.dialog = Some(Dialog::Unbook(h.clone()))).danger());
        } else if !cfg.book.contains(&id) {
            items.insert(5, MenuItem::new("Add to address book", move |this: &mut Self, window, cx| this.open_add(Some(g.clone()), window, cx)));
        }
        if !known.macs.is_empty() {
            let name = Self::peer_label(&id, &known);
            let items = &mut self.menu.as_mut().unwrap().items;
            items.insert(
                4,
                MenuItem::new("Wake up", move |this: &mut Self, _, cx| this.wake(name.clone(), known.macs.clone(), known.lan_ip.clone(), cx)),
            );
        }
    }

    fn peer_section(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut tabs = div().flex().items_center().gap_1();
        for (n, (pt, ic, _label)) in PEER_TABS.into_iter().enumerate() {
            let sel = self.peer_tab == pt;
            tabs = tabs.child(
                div()
                    .id(("peer-tab", n))
                    .h(px(32.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .border_b_2()
                    .border_color(if sel { c(ACCENT) } else { gpui::transparent_black() })
                    .child(icon(ic, 18., if sel { ACCENT } else { t.muted }))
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
        let actions = div()
            .flex()
            .items_center()
            .gap_1()
            .when(self.peer_tab == PeerTab::AddressBook, |d| {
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
                            MenuItem::new("Big tiles", |this: &mut Self, _, _| this.grid = true).checked(g),
                            MenuItem::new("List", |this: &mut Self, _, _| this.grid = false).checked(!g),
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
                    items: vec![item("Last used", Sort::Recent), item("Remote ID", Sort::Id), item("Remote Host", Sort::Host), item("Username", Sort::User)],
                });
                cx.notify();
            })));

        let peers = self.peers(cx);
        let mut body = div().id("peer-list").flex_1().min_h_0().overflow_y_scroll().pt_2().pr(px(12.));
        if peers.is_empty() {
            let msg = match self.peer_tab {
                PeerTab::Recent => "Computers you connect to will show up here.",
                PeerTab::Favorites => "Add computers to your favorites from their menu.",
                PeerTab::Discovered if self.scanning => "Looking for computers on this network…",
                PeerTab::Discovered => "No tether computers answered on this network.",
                PeerTab::AddressBook if !self.tag_filter.is_empty() => "No computers have these tags.",
                PeerTab::AddressBook => "Your address book is empty. Add a computer with the + button.",
            };
            body = body.child(
                div()
                    .pt(px(60.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .child(icon(PEER_TABS.iter().find(|p| p.0 == self.peer_tab).map(|p| p.1).unwrap_or("clock"), 40., t.hint))
                    .child(div().text_size(px(13.)).text_color(c(t.hint)).child(msg)),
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
                    .child(div().ml_2().text_size(px(13.)).text_color(c(t.muted)).child(title))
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
    fn tag_pane(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let all_tags = self.core.cfg().tags;
        let mut wrap = div().flex().flex_wrap().gap(px(6.));
        for (n, tag) in all_tags.clone().into_iter().enumerate() {
            let on = self.tag_filter.contains(&tag);
            let (a, b) = (tag.clone(), tag.clone());
            wrap = wrap.child(
                div()
                    .id(("tag", n))
                    .h(px(24.))
                    .px_2()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .rounded(px(12.))
                    .cursor_pointer()
                    .text_size(px(12.))
                    .when(on, |d| d.bg(c(ACCENT)).text_color(gpui::white()))
                    .when(!on, |d| d.bg(c(t.pane)).text_color(c(t.text)).hover(move |s| s.bg(c(t.hover))))
                    .child(div().size(px(8.)).rounded_full().bg(tag_color(&tag, &all_tags)))
                    .child(tag)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(i) = this.tag_filter.iter().position(|t| *t == a) {
                            this.tag_filter.remove(i);
                        } else {
                            this.tag_filter.push(a.clone());
                        }
                        cx.notify();
                    }))
                    .on_mouse_down(
                        gpui::MouseButton::Right,
                        cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                            this.tag_menu(b.clone(), ev.position);
                            cx.notify();
                        }),
                    ),
            );
        }
        let any = !self.tag_filter.is_empty();
        div()
            .w(px(180.))
            .flex_none()
            .mt_2()
            .mr(px(12.))
            .p_2()
            .rounded(px(5.))
            .border_1()
            .border_color(c(t.border))
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .child(div().flex_1().text_size(px(13.)).text_color(c(t.muted)).child("Tags"))
                    .child(icon_button(t, "tags-menu", "ellipsis-vertical", 14.).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                        let mut items = vec![MenuItem::new("Add tag", |this: &mut Self, window, cx| {
                            this.tag_name.update(cx, |f, cx| f.set("", cx));
                            window.focus(&this.tag_name.read(cx).focus.clone(), cx);
                            this.dialog = Some(Dialog::NewTag);
                        })];
                        if any {
                            items.push(MenuItem::new("Unselect all tags", |this: &mut Self, _, _| this.tag_filter.clear()));
                        }
                        this.menu = Some(Menu { at: ev.position(), items });
                        cx.notify();
                    }))),
            )
            .child(wrap)
            .when(self.core.cfg().tags.is_empty(), |d| d.child(div().text_size(px(12.)).text_color(c(t.hint)).child("No tags yet")))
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
        let who = match (p.username.is_empty(), p.hostname.is_empty()) {
            (false, false) => format!("{}@{}", p.username, p.hostname),
            (true, false) => p.hostname.clone(),
            _ => String::new(),
        };
        let top = peer_color(&id, &p.os).opacity(0.5);
        let all_tags = self.core.cfg().tags;
        let (cid, mid) = (id.clone(), id.clone());
        div()
            .id(("peer", n))
            .w(px(220.))
            .h(px(140.))
            .rounded(px(5.))
            .overflow_hidden()
            .border_1()
            .border_color(c(t.border))
            .flex()
            .flex_col()
            .cursor_pointer()
            .hover(|s| s.border_color(c(ACCENT)))
            .on_click(cx.listener(move |_, ev: &ClickEvent, _, cx| {
                if ev.click_count() >= 2 {
                    super::open_session(cx, cid.clone(), String::new(), SessionKind::Control);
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
                    .h(px(36.))
                    .px_2()
                    .bg(c(t.pane))
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().size(px(8.)).rounded_full().bg(c(if self.peer_tab == PeerTab::Discovered { OK } else { t.hint })))
                    .child(div().flex_1().overflow_hidden().text_size(px(14.)).text_color(c(t.text)).child(Self::peer_label(&id, &p)))
                    .children(p.tags.iter().take(4).map(|tag| div().size(px(8.)).rounded_full().bg(tag_color(tag, &all_tags))))
                    .when(p.favorite, |d| d.child(icon("star", 12., WARN)))
                    .child(icon_button(t, ("peer-menu", n), "ellipsis-vertical", 14.).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                        cx.stop_propagation();
                        this.peer_menu(mid.clone(), ev.position());
                        cx.notify();
                    }))),
            )
    }

    fn peer_row(&mut self, t: Theme, n: usize, id: String, p: Peer, cx: &mut Context<Self>) -> impl IntoElement {
        let who = if p.hostname.is_empty() { String::new() } else { format!("{}@{}", p.username, p.hostname) };
        let all_tags = self.core.cfg().tags;
        let (cid, mid) = (id.clone(), id.clone());
        div()
            .id(("peer-row", n))
            .h(px(46.))
            .rounded(px(5.))
            .border_1()
            .border_color(c(t.border))
            .flex()
            .items_center()
            .gap_3()
            .pr_1()
            .overflow_hidden()
            .cursor_pointer()
            .hover(|s| s.border_color(c(ACCENT)))
            .on_click(cx.listener(move |_, ev: &ClickEvent, _, cx| {
                if ev.click_count() >= 2 {
                    super::open_session(cx, cid.clone(), String::new(), SessionKind::Control);
                }
            }))
            .child(div().w(px(46.)).h_full().bg(peer_color(&id, &p.os).opacity(0.5)).flex().items_center().justify_center().child(icon(Self::os_icon(&p.os), 22., 0xffffff)))
            .child(div().size(px(8.)).rounded_full().bg(c(if self.peer_tab == PeerTab::Discovered { OK } else { t.hint })))
            .child(div().w(px(160.)).text_size(px(14.)).text_color(c(t.text)).child(Self::peer_label(&id, &p)))
            .child(div().flex_1().text_size(px(12.)).text_color(c(t.muted)).child(who))
            .children(p.tags.iter().take(3).map(|tag| {
                div()
                    .h(px(20.))
                    .px_2()
                    .flex()
                    .items_center()
                    .gap_1()
                    .rounded(px(10.))
                    .bg(c(t.pane))
                    .text_size(px(11.))
                    .text_color(c(t.text))
                    .child(div().size(px(6.)).rounded_full().bg(tag_color(tag, &all_tags)))
                    .child(tag.clone())
            }))
            .when(p.favorite, |d| d.child(icon("star", 12., WARN)))
            .child(icon_button(t, ("peer-row-menu", n), "ellipsis-vertical", 14.).on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                cx.stop_propagation();
                this.peer_menu(mid.clone(), ev.position());
                cx.notify();
            })))
    }

    fn status_bar(&self, t: Theme) -> Div {
        let link = self.core.state.lock().unwrap().link.clone();
        let (dot, label) = match &link {
            Link::Online => (OK, "Ready".to_string()),
            Link::Connecting => (WARN, "Connecting to the server…".to_string()),
            Link::Offline(e) => (ERR, format!("Not ready. Please check your connection ({e})")),
        };
        div()
            .h(px(40.))
            .flex_none()
            .border_t_1()
            .border_color(c(t.pane))
            .px(px(12.))
            .flex()
            .items_center()
            .gap(px(8.))
            .child(div().size(px(8.)).rounded_full().bg(c(dot)).flex_none())
            .child(div().text_size(px(13.)).text_color(c(t.text)).overflow_hidden().child(label))
    }

    fn home(&mut self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_row()
            .child(self.left_pane(t, cx))
            .child(div().w(px(1.)).h_full().bg(c(t.border)))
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
            .rounded(px(6.))
            .bg(c(t.bg))
            .border_1()
            .border_color(c(t.border))
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).text_color(c(t.text)).mb_1().child(title.to_string()))
    }

    fn settings(&mut self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let mut nav = div().w(px(200.)).flex_none().h_full().bg(c(t.pane)).pt_3().flex().flex_col();
        for (n, (s, ic, label)) in SECTIONS.into_iter().enumerate() {
            let sel = self.section == s;
            nav = nav.child(
                div()
                    .id(("section", n))
                    .h(px(40.))
                    .px(px(20.))
                    .flex()
                    .items_center()
                    .gap_3()
                    .cursor_pointer()
                    .when(sel, |d| d.bg(c(t.bg)))
                    .hover(move |d| d.bg(c(t.hover)))
                    .child(icon(ic, 18., if sel { ACCENT } else { t.muted }))
                    .child(div().text_size(px(14.)).text_color(c(if sel { ACCENT } else { t.text })).child(label))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.section = s;
                        cx.notify();
                    })),
            );
        }
        let cfg = self.core.cfg();
        let mut body = div().id("settings-body").flex_1().min_w_0().h_full().overflow_y_scroll().bg(c(t.pane)).p(px(20.)).flex().flex_col().gap_4();
        let muted = |s: String| div().text_size(px(12.)).text_color(c(t.muted)).child(s);
        match self.section {
            Section::General => {
                let mut card = Self::card(t, "Theme");
                for (n, (v, label)) in [(ThemePref::Light, "Light"), (ThemePref::Dark, "Dark"), (ThemePref::System, "Follow system")].into_iter().enumerate() {
                    card = card.child(radio(t, ("theme", n), label, cfg.theme == v).on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.core.update_cfg(|c| c.theme = v);
                        cx.set_global(Pref(v));
                        cx.refresh_windows();
                        let _ = window;
                    })));
                }
                body = body.child(card);
            }
            Section::Security => {
                let mut approve = Self::card(t, "Accept incoming connections");
                for (n, (mode, label)) in [
                    (Accept::Password, "Accept sessions via password"),
                    (Accept::Click, "Accept sessions via click"),
                    (Accept::Both, "Accept sessions via both"),
                ]
                .into_iter()
                .enumerate()
                {
                    approve = approve.child(radio(t, ("accept", n), label, cfg.accept == mode).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.core.update_cfg(|c| c.accept = mode);
                        cx.notify();
                    })));
                }
                approve = approve.child(muted("A computer shared without this window open only accepts passwords.".into()));

                let pw = Self::card(t, "Permanent password")
                    .child(muted(
                        if cfg.permanent.is_some() {
                            "A permanent password is set. It works alongside the one-time password, so you can connect when nobody is there."
                        } else {
                            "Set a permanent password to connect when nobody is at this computer."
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
                                d.child(button(t, "rm-perm", "Remove", Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.core.update_cfg(|c| c.set_permanent(None));
                                    this.toast("Permanent password removed", cx);
                                })))
                            })
                            .child(button(t, "set-perm", "Set", Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                let (a, b) = (this.perm.read(cx).text.clone(), this.perm2.read(cx).text.clone());
                                if a.chars().count() < 6 {
                                    this.toast("Use at least 6 characters", cx);
                                    return;
                                }
                                if a != b {
                                    this.toast("The two passwords don't match", cx);
                                    return;
                                }
                                this.perm.update(cx, |f, cx| f.set("", cx));
                                this.perm2.update(cx, |f, cx| f.set("", cx));
                                this.core.update_cfg(|c| c.set_permanent(Some(&a)));
                                this.toast("Permanent password set", cx);
                            }))),
                    );
                let otp = Self::card(t, "One-time password").child(muted("A new one-time password is made after every session.".into())).child(
                    div().flex().child(button(t, "otp-renew", "Make a new one now", Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.core.new_otp();
                        this.toast("New one-time password made", cx);
                    }))),
                );
                body = body.child(approve).child(pw).child(otp);
            }
            Section::Network => {
                let card = Self::card(t, "ID / Relay server")
                    .child(muted("Your own tetherd server. Leave it as it is unless you run a different one.".into()))
                    .child(self.server.clone())
                    .child(div().flex().justify_end().child(button(t, "save-server", "Apply", Btn::Primary).on_click(cx.listener(
                        |this, _: &ClickEvent, _, cx| {
                            let s = this.server.read(cx).text.trim().to_string();
                            this.core.update_cfg(|c| c.server = s);
                            this.core.reconnect();
                            this.toast("Server saved", cx);
                        },
                    ))));
                let lan = Self::card(t, "Local network")
                    .child(checkbox(t, "direct-access", "Enable direct IP access", cfg.direct_access).on_click(cx.listener(
                        |this, _: &ClickEvent, _, cx| {
                            this.core.update_cfg(|c| c.direct_access = !c.direct_access);
                            cx.notify();
                        },
                    )))
                    .child(muted(format!(
                        "Computers on your network can connect by typing this computer's IP address, without the server. They still need the password or your Accept. Port {}.",
                        cfg.direct_port
                    )))
                    .child(checkbox(t, "lan-discovery", "Let other computers on this network find this one", cfg.lan_discovery).on_click(
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.core.update_cfg(|c| c.lan_discovery = !c.lan_discovery);
                            cx.notify();
                        }),
                    ))
                    .child(muted("Shows this computer in other people's Discovered tab, and lets them wake it up later.".into()));
                body = body.child(card).child(lan);
            }
            Section::Display => {
                let mut card = Self::card(t, "Default image quality");
                for (n, q) in Quality::ALL.into_iter().enumerate() {
                    card = card.child(radio(t, ("quality", n), q.label(), cfg.quality == q).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.core.update_cfg(|c| c.quality = q);
                        cx.notify();
                    })));
                }
                body = body.child(card);
            }
            Section::Account => {
                body = body.child(
                    Self::card(t, "Account")
                        .child(muted("Signing in to your tether server (including with GitHub) comes with the web console.".into()))
                        .child(div().flex().child(button(t, "login", "Login", Btn::Primary).opacity(0.5))),
                );
            }
            Section::About => {
                let fp = tether_proto::crypto::fingerprint(&cfg.keypair.public);
                let row = |k: &str, v: String| {
                    div()
                        .flex()
                        .gap_3()
                        .text_size(px(13.))
                        .child(div().w(px(120.)).text_color(c(t.muted)).child(k.to_string()))
                        .child(div().flex_1().text_color(c(t.text)).child(v))
                };
                body = body.child(
                    Self::card(t, "About tether")
                        .child(row("Version", env!("CARGO_PKG_VERSION").into()))
                        .child(row("License", "MIT, free for any use".into()))
                        .child(row("Key fingerprint", fp).font_family(MONO))
                        .child(row("Icons", "Lucide (ISC license)".into())),
                );
            }
        }
        div().flex_1().min_h_0().flex().flex_row().child(nav).child(div().w(px(1.)).h_full().bg(c(t.border))).child(body).into_any_element()
    }

    /// Tags to tick in the add and edit dialogs, with a field to make a new one.
    fn tag_picker(&mut self, t: Theme, cx: &mut Context<Self>) -> Div {
        let all_tags = self.core.cfg().tags;
        let mut wrap = div().flex().flex_wrap().gap(px(6.));
        for (n, tag) in all_tags.clone().into_iter().enumerate() {
            let on = self.pick_tags.contains(&tag);
            let a = tag.clone();
            wrap = wrap.child(
                div()
                    .id(("pick-tag", n))
                    .h(px(26.))
                    .px_2()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .rounded(px(13.))
                    .border_1()
                    .cursor_pointer()
                    .text_size(px(13.))
                    .when(on, |d| d.bg(c(ACCENT)).border_color(c(ACCENT)).text_color(gpui::white()))
                    .when(!on, |d| d.border_color(c(t.border)).text_color(c(t.text)).hover(move |s| s.bg(c(t.hover))))
                    .child(div().size(px(8.)).rounded_full().bg(tag_color(&tag, &all_tags)))
                    .child(tag)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(i) = this.pick_tags.iter().position(|t| *t == a) {
                            this.pick_tags.remove(i);
                        } else {
                            this.pick_tags.push(a.clone());
                        }
                        cx.notify();
                    })),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_size(px(13.)).text_color(c(t.muted)).child("Tags"))
            .child(wrap)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().child(self.tag_name.clone()))
                    .child(button(t, "pick-new-tag", "Add tag", Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_tag(cx)))),
            )
    }

    fn cancel_btn(t: Theme, id: &'static str, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        button(t, id, "Cancel", Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
            this.dialog = None;
            cx.notify();
        }))
    }

    fn dialog_layer(&mut self, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        match self.dialog.as_ref()? {
            Dialog::AddToBook => {
                let picker = self.tag_picker(t, cx);
                Some(dialog(
                    t,
                    "Add to address book",
                    Some("book-user"),
                    div().flex().flex_col().gap_3().child(self.book_id.clone()).child(self.book_alias.clone()).child(picker),
                    div().flex().child(Self::cancel_btn(t, "add-cancel", cx)).child(
                        button(t, "add-ok", "OK", Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_add(cx))),
                    ),
                ))
            }
            Dialog::EditTags(id) => {
                let title = format!("Tags for {}", tether_proto::id::pretty(id));
                let picker = self.tag_picker(t, cx);
                Some(dialog(
                    t,
                    title,
                    Some("pencil"),
                    picker,
                    div().flex().child(Self::cancel_btn(t, "tags-cancel", cx)).child(
                        button(t, "tags-ok", "OK", Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save_tags(cx))),
                    ),
                ))
            }
            Dialog::NewTag | Dialog::RenameTag(_) => {
                let title = if matches!(self.dialog, Some(Dialog::NewTag)) { "Add tag" } else { "Rename tag" };
                Some(dialog(
                    t,
                    title,
                    Some("pencil"),
                    div().child(self.tag_name.clone()),
                    div().flex().child(Self::cancel_btn(t, "tag-cancel", cx)).child(
                        button(t, "tag-ok", "OK", Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_tag(cx))),
                    ),
                ))
            }
            Dialog::RemoveTag(tag) => {
                let tag = tag.clone();
                let n = self.core.cfg().peers.values().filter(|p| p.tags.contains(&tag)).count();
                let text = match n {
                    0 => format!("Delete the tag \"{tag}\"?"),
                    1 => format!("Delete the tag \"{tag}\"? 1 computer has it. The computer stays in the address book."),
                    n => format!("Delete the tag \"{tag}\"? {n} computers have it. They stay in the address book."),
                };
                Some(dialog(
                    t,
                    "Delete tag",
                    Some("trash"),
                    div().child(text),
                    div().flex().child(Self::cancel_btn(t, "rmtag-cancel", cx)).child(button(t, "rmtag-ok", "Delete", Btn::Danger).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            this.core.update_cfg(|c| c.tag_remove(&tag));
                            this.tag_filter.retain(|t| *t != tag);
                            this.dialog = None;
                            cx.notify();
                        },
                    ))),
                ))
            }
            Dialog::Unbook(id) => {
                let id = id.clone();
                Some(dialog(
                    t,
                    "Remove from address book",
                    Some("trash"),
                    div().child(format!("Remove {} from the address book?", tether_proto::id::pretty(&id))),
                    div().flex().child(Self::cancel_btn(t, "unbook-cancel", cx)).child(button(t, "unbook-ok", "Remove", Btn::Danger).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            this.core.update_cfg(|c| c.book_remove(&id));
                            this.dialog = None;
                            cx.notify();
                        },
                    ))),
                ))
            }
            Dialog::Rename(id) => Some(dialog(
                t,
                "Rename",
                Some("pencil"),
                div().flex().flex_col().gap_2().child(format!("A name for {}", tether_proto::id::pretty(id))).child(self.rename.clone()),
                div()
                    .flex()
                    .child(button(t, "rename-cancel", "Cancel", Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.dialog = None;
                        cx.notify();
                    })))
                    .child(button(t, "rename-ok", "OK", Btn::Primary).on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.finish_rename(cx)))),
            )),
            Dialog::Remove(id) => {
                let id = id.clone();
                Some(dialog(
                    t,
                    "Remove",
                    Some("trash"),
                    div().child(format!("Remove {} from this list?", tether_proto::id::pretty(&id))),
                    div()
                        .flex()
                        .child(button(t, "rm-cancel", "Cancel", Btn::Outline).on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.dialog = None;
                            cx.notify();
                        })))
                        .child(button(t, "rm-ok", "Remove", Btn::Danger).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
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

impl Render for MainWindow {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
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
            .when_some(menu_layer(self, cx), |d, m| d.child(m))
            .when_some(toast_text, |d, s| d.child(toast(t, s)))
    }
}
