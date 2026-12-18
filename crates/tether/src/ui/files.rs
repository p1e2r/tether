//! File transfer: this computer on the left, the other one on the right, and
//! the list of transfers.

use super::{
    remote::RemoteWindow,
    theme::{Theme, c, font, shape},
    widgets::{Btn, TextField, button, close_button, fmt_size, fmt_time, icon, icon_button, kit_icon},
};
use gpui_kit_material::components::ButtonIconPosition;
use crate::controller;
use crate::i18n::tr;
use gpui::{ClickEvent, Context, Div, Entity, FontWeight, div, prelude::*, px};
use tether_proto::msg::{FileEntry, Msg};


#[derive(Clone, Copy, PartialEq)]
pub(super) enum Side {
    Local,
    Remote,
}

#[derive(Default)]
pub(super) struct Pane {
    pub(super) path: String,
    pub(super) entries: Vec<FileEntry>,
    pub(super) selected: Option<usize>,
    pub(super) error: Option<String>,
    pub(super) roots: Vec<String>,
}

pub(super) struct TransferRow {
    pub(super) xfer: u32,
    pub(super) label: String,
    pub(super) file: String,
    pub(super) bytes: u64,
    pub(super) done: bool,
    pub(super) error: Option<String>,
}

pub(super) struct FilesView {
    pub(super) local: Pane,
    pub(super) remote: Pane,
    /// Path separator on the other computer.
    pub(super) sep: &'static str,
    pub(super) transfers: Vec<TransferRow>,
    pub(super) next_xfer: u32,
    pub(super) next_req: u32,
    /// Request whose listing we're waiting for.
    pub(super) list_req: u32,
    pub(super) naming: Option<Side>,
    pub(super) confirm_delete: Option<Side>,
    pub(super) name_input: Entity<TextField>,
    /// Folders to go back to, per side.
    pub(super) back: [Vec<String>; 2],
}

impl FilesView {
    pub(super) fn new(host_os: Option<&str>, name_input: Entity<TextField>) -> Self {
        let mut v = FilesView {
            local: Pane::default(),
            remote: Pane::default(),
            sep: if host_os == Some("windows") { "\\" } else { "/" },
            transfers: Vec::new(),
            next_xfer: 0,
            next_req: 0,
            list_req: 0,
            naming: None,
            confirm_delete: None,
            name_input,
            back: [Vec::new(), Vec::new()],
        };
        v.local.roots = crate::files::roots();
        let home = v.local.roots.first().cloned().unwrap_or_else(|| "/".into());
        v.list_local(&home);
        v
    }

    pub(super) fn pane(&mut self, s: Side) -> &mut Pane {
        match s {
            Side::Local => &mut self.local,
            Side::Remote => &mut self.remote,
        }
    }

    pub(super) fn list_local(&mut self, path: &str) {
        match crate::files::list(path) {
            Ok((p, e)) => {
                self.local.path = p;
                self.local.entries = visible(e);
                self.local.selected = None;
                self.local.error = None;
            }
            Err(e) => self.local.error = Some(format!("{path}: {e}")),
        }
    }

    pub(super) fn req(&mut self) -> u32 {
        self.next_req += 1;
        self.next_req
    }

    pub(super) fn list_remote(&mut self, s: &controller::Handle, path: String) {
        let req = self.req();
        self.list_req = req;
        let _ = s.to_host.send(Msg::ListDir { req, path });
    }

    pub(super) fn join(&self, side: Side, dir: &str, name: &str) -> String {
        match side {
            Side::Local => std::path::Path::new(dir).join(name).to_string_lossy().into_owned(),
            Side::Remote if dir.ends_with(self.sep) => format!("{dir}{name}"),
            Side::Remote => format!("{dir}{}{name}", self.sep),
        }
    }

    pub(super) fn parent(&self, side: Side, path: &str) -> Option<String> {
        match side {
            Side::Local => std::path::Path::new(path).parent().map(|p| p.to_string_lossy().into_owned()),
            Side::Remote => {
                let t = path.trim_end_matches(self.sep);
                let i = t.rfind(self.sep)?;
                let p = &t[..i];
                // "/" on Unix, "C:\" on Windows.
                Some(if p.is_empty() || p.ends_with(':') { format!("{p}{}", self.sep) } else { p.to_string() })
            }
        }
    }

    pub(super) fn open(&mut self, s: &controller::Handle, side: Side, path: String) {
        let cur = self.pane(side).path.clone();
        if !cur.is_empty() && cur != path {
            self.back[side as usize].push(cur);
        }
        self.go(s, side, path);
    }

    pub(super) fn go_back(&mut self, s: &controller::Handle, side: Side) {
        if let Some(p) = self.back[side as usize].pop() {
            self.go(s, side, p);
        }
    }

    fn go(&mut self, s: &controller::Handle, side: Side, path: String) {
        self.confirm_delete = None;
        match side {
            Side::Local => self.list_local(&path),
            Side::Remote => self.list_remote(s, path),
        }
    }

    pub(super) fn refresh(&mut self, s: &controller::Handle, side: Side) {
        let p = self.pane(side).path.clone();
        if !p.is_empty() {
            self.go(s, side, p);
        }
    }

    pub(super) fn selected_path(&mut self, side: Side) -> Option<(String, bool)> {
        let pane = self.pane(side);
        let e = pane.entries.get(pane.selected?)?.clone();
        let dir = pane.path.clone();
        Some((self.join(side, &dir, &e.name), e.is_dir))
    }

    pub(super) fn transfer(&mut self, s: &controller::Handle, from: Side) {
        let Some((path, _)) = self.selected_path(from) else { return };
        self.next_xfer += 1;
        let xfer = self.next_xfer;
        let name = path.rsplit(['/', '\\']).next().unwrap_or(&path).to_string();
        let (cmd, label) = match from {
            Side::Local => {
                let remote_dir = self.remote.path.clone();
                (controller::FileCmd::Upload { xfer, local: path.into(), remote_dir }, format!("↑ {name}"))
            }
            Side::Remote => {
                let local_dir = std::path::PathBuf::from(&self.local.path);
                (controller::FileCmd::Download { xfer, remote: path, local_dir }, format!("↓ {name}"))
            }
        };
        if from == Side::Local && self.remote.path.is_empty() {
            return;
        }
        let _ = s.files.send(cmd);
        self.transfers.push(TransferRow { xfer, label, file: String::new(), bytes: 0, done: false, error: None });
    }

    pub(super) fn delete(&mut self, s: &controller::Handle, side: Side) {
        self.confirm_delete = None;
        let Some((path, _)) = self.selected_path(side) else { return };
        match side {
            Side::Local => {
                if let Err(e) = crate::files::remove(&path) {
                    self.local.error = Some(e.to_string());
                }
                self.refresh(s, Side::Local);
            }
            Side::Remote => {
                let req = self.req();
                let _ = s.to_host.send(Msg::Remove { req, path });
            }
        }
    }

    pub(super) fn mkdir(&mut self, s: &controller::Handle, side: Side, name: &str) {
        self.naming = None;
        let name = name.trim();
        if name.is_empty() || name.contains(['/', '\\']) {
            return;
        }
        let dir = self.pane(side).path.clone();
        let path = self.join(side, &dir, name);
        match side {
            Side::Local => {
                if let Err(e) = std::fs::create_dir_all(&path) {
                    self.local.error = Some(e.to_string());
                }
                self.refresh(s, Side::Local);
            }
            Side::Remote => {
                let req = self.req();
                let _ = s.to_host.send(Msg::Mkdir { req, path });
            }
        }
    }

    /// Answers from the other computer. Returns true when the remote listing
    /// should be refreshed.
    pub(super) fn on_fs(&mut self, m: Msg) -> bool {
        match m {
            Msg::RootsList { roots, .. } => {
                let first = self.remote.path.is_empty();
                self.remote.roots = roots;
                return first;
            }
            Msg::DirEntries { req, path, entries } if req == self.list_req => {
                self.remote.path = path;
                self.remote.entries = visible(entries);
                self.remote.selected = None;
                self.remote.error = None;
            }
            Msg::FsOk { .. } => return true,
            Msg::FsError { req, msg } => {
                self.remote.error = Some(msg);
                let _ = req;
            }
            _ => {}
        }
        false
    }

    pub(super) fn on_transfer(&mut self, xfer: u32, file: String, bytes: u64, done: bool, error: Option<String>) -> Option<Side> {
        let row = self.transfers.iter_mut().find(|t| t.xfer == xfer)?;
        if !file.is_empty() {
            row.file = file;
        }
        row.bytes = bytes;
        row.error = error.or(row.error.take());
        row.done = done;
        // Show the new files once a transfer finishes.
        (done).then(|| if row.label.starts_with('↓') { Side::Local } else { Side::Remote })
    }
}


impl RemoteWindow {
    pub(super) fn files_tab(&mut self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Div {
        let Some(f) = self.tabs[idx].files.as_ref() else { return div() };
        let local = self.pane_view(idx, f, Side::Local, t, cx);
        let remote = self.pane_view(idx, f, Side::Remote, t, cx);
        let jobs = self.jobs_view(idx, f, t, cx);
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_row()
            .bg(c(t.pane))
            .child(local)
            .child(div().w(px(1.)).h_full().bg(c(t.border)))
            .child(remote)
            .child(div().w(px(1.)).h_full().bg(c(t.border)))
            .child(jobs)
    }

    fn jobs_view(&self, idx: usize, f: &FilesView, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut list = div().id("jobs").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_1().p_2();
        if f.transfers.is_empty() {
            list = list.child(
                div()
                    .pt(px(40.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .child(icon("arrow-right-left", 28., t.hint))
                    .child(div().text_size(px(12.)).text_color(c(t.hint)).child(tr("No transfers yet"))),
            );
        }
        for r in f.transfers.iter().rev() {
            let up = r.label.starts_with('↑');
            let name = r.label.trim_start_matches(['↑', '↓', ' ']).to_string();
            let (color, state) = match (&r.error, r.done) {
                (Some(e), _) => (t.err, e.clone()),
                (None, true) => (t.ok, crate::i18n::trf("Done, {0}", &[&fmt_size(r.bytes)])),
                (None, false) => (t.muted, format!("{}  {}", fmt_size(r.bytes), r.file)),
            };
            let xfer = r.xfer;
            list = list.child(
                div()
                    .p_2()
                    .rounded(px(shape::MEDIUM))
                    .bg(c(t.bg))
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(if up { "arrow-up" } else { "arrow-down" }, 16., t.accent))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(div().text_size(px(13.)).overflow_hidden().child(name))
                            .child(div().text_size(px(11.)).text_color(c(color)).overflow_hidden().child(state)),
                    )
                    .when(!r.done, |d| {
                        d.child(close_button(t, ("job-cancel", xfer as usize)).on_click(cx.listener(move |this, _: &ClickEvent, _, _| {
                            if let Some(s) = this.tabs.get(idx) {
                                let _ = s.handle.files.send(controller::FileCmd::Cancel(xfer));
                            }
                        })))
                    }),
            );
        }
        div()
            .w(px(220.))
            .flex_none()
            .flex()
            .flex_col()
            .child(div().h(px(40.)).px_3().flex().items_center().text_size(px(14.)).font_weight(FontWeight::MEDIUM).child(tr("Transfers")))
            .child(list)
    }

    fn pane_view(&self, idx: usize, f: &FilesView, side: Side, t: Theme, cx: &mut Context<Self>) -> Div {
        let pane = match side {
            Side::Local => &f.local,
            Side::Remote => &f.remote,
        };
        let k = side as usize;
        let act = move |cx: &mut Context<Self>, name: &'static str, ic: &'static str, go: fn(&mut FilesView, &controller::Handle, Side)| {
            icon_button(t, (name, k), ic, 16.).on_click(cx.listener(move |this: &mut RemoteWindow, _: &ClickEvent, window, cx| {
                if let Some(s) = this.tabs.get_mut(idx) {
                    if let Some(f) = s.files.as_mut() {
                        go(f, &s.handle, side);
                        if f.naming == Some(side) {
                            window.focus(&f.name_input.read(cx).focus.clone(), cx);
                        }
                    }
                    cx.notify();
                }
            }))
        };
        let has_sel = pane.selected.is_some();
        let title = match side {
            Side::Local => tr("Local").to_string(),
            Side::Remote => {
                let s = &self.tabs[idx];
                s.info.as_ref().map(|i| i.hostname.clone()).unwrap_or_else(|| tether_proto::id::pretty(&s.target))
            }
        };
        let header = div()
            .h(px(40.))
            .px_3()
            .flex()
            .items_center()
            .gap_2()
            .child(icon(if side == Side::Local { "laptop" } else { "monitor" }, 18., t.accent))
            .child(div().flex_1().text_size(px(font::TITLE_SMALL)).font_weight(FontWeight::MEDIUM).child(title));

        let send_label = match side {
            Side::Local => tr("Send"),
            Side::Remote => tr("Receive"),
        };
        let header = header
            .child(
                button(t, ("send", k), send_label, Btn::Primary)
                    .icon(kit_icon(if side == Side::Remote { "arrow-left" } else { "arrow-right" }))
                    .when(side == Side::Local, |b| b.icon_position(ButtonIconPosition::Trailing))
                    .disabled(!has_sel)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if let Some(s) = this.tabs.get_mut(idx) {
                            if let Some(f) = s.files.as_mut() {
                                f.transfer(&s.handle, side);
                            }
                        }
                        cx.notify();
                    })),
            );
        let tools = div()
            .px_2()
            .pb_2()
            .flex()
            .items_center()
            .gap_1()
            .child(act(cx, "back", "arrow-left", |f, h, s| f.go_back(h, s)))
            .child(act(cx, "up", "arrow-up", |f, h, s| {
                let p = f.pane(s).path.clone();
                if let Some(parent) = f.parent(s, &p) {
                    f.open(h, s, parent);
                }
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h(px(32.))
                    .px_3()
                    .rounded_full()
                    .bg(c(t.surface_highest))
                    .text_color(c(t.muted))
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .text_size(px(font::BODY_SMALL))
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(if pane.path.is_empty() { "…".to_string() } else { pane.path.clone() }),
            )
            .child(act(cx, "refresh", "rotate-cw", |f, h, s| f.refresh(h, s)))
            .child(act(cx, "home", "house", |f, h, s| {
                if let Some(r) = f.pane(s).roots.first().cloned() {
                    f.open(h, s, r);
                }
            }))
            .child(act(cx, "mkdir", "folder-plus", |f, _, s| {
                f.naming = if f.naming == Some(s) { None } else { Some(s) };
            }))
            .child(if f.confirm_delete == Some(side) {
                button(t, ("del-yes", k), tr("Delete?"), Btn::Danger).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if let Some(s) = this.tabs.get_mut(idx) {
                        if let Some(f) = s.files.as_mut() {
                            f.delete(&s.handle, side);
                        }
                    }
                    cx.notify();
                }))
                .into_any_element()
            } else {
                act(cx, "del", "trash", |f, _, s| {
                    if f.pane(s).selected.is_some() {
                        f.confirm_delete = Some(s)
                    }
                })
                .into_any_element()
            });

        let naming = (f.naming == Some(side)).then(|| {
            div().px_2().pb_2().flex().gap_2().child(div().flex_1().child(f.name_input.clone())).child(
                button(t, ("mk", k), tr("Create"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    let Some(s) = this.tabs.get_mut(idx) else { return };
                    let Some(f) = s.files.as_mut() else { return };
                    let name = f.name_input.update(cx, |i, cx| i.take(cx));
                    f.mkdir(&s.handle, side, &name);
                    cx.notify();
                })),
            )
        });

        let cols = div()
            .h(px(28.))
            .px_3()
            .flex()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(c(t.border))
            .text_size(px(12.))
            .text_color(c(t.muted))
            .child(div().flex_1().child(tr("Name")))
            .child(div().w(px(120.)).child(tr("Modified")))
            .child(div().w(px(70.)).flex().justify_end().child(tr("Size")));

        let mut list = div().id(("list", k)).flex_1().min_h_0().overflow_y_scroll().flex().flex_col();
        if pane.path.is_empty() {
            list = list.child(div().p_3().text_color(c(t.hint)).child(tr("Loading…")));
        } else if pane.entries.is_empty() {
            list = list.child(div().p_3().text_color(c(t.hint)).child(tr("Empty folder")));
        }
        const MAX_ROWS: usize = 2000;
        for (i, e) in pane.entries.iter().enumerate().take(MAX_ROWS) {
            let sel = pane.selected == Some(i);
            let is_dir = e.is_dir;
            let name = e.name.clone();
            list = list.child(
                div()
                    .id(("row", k * 1_000_000 + i))
                    .h(px(28.))
                    .px_3()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap_2()
                    .text_size(px(13.))
                    .cursor_pointer()
                    .rounded(px(shape::SMALL))
                    .when(sel, |d| d.bg(c(t.tonal)).text_color(c(t.on_tonal)))
                    .when(!sel, |d| d.hover(move |s| s.bg(t.hover)))
                    .child(icon(if is_dir { "folder" } else { "file" }, 16., if is_dir { t.accent } else { t.muted }))
                    .child(div().flex_1().min_w_0().overflow_hidden().child(e.name.clone()))
                    .child(div().w(px(120.)).text_size(px(12.)).text_color(c(t.muted)).child(fmt_time(e.modified)))
                    .child(div().w(px(70.)).flex().justify_end().text_size(px(12.)).text_color(c(t.muted)).child(if is_dir {
                        String::new()
                    } else {
                        fmt_size(e.size)
                    }))
                    .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                        let Some(s) = this.tabs.get_mut(idx) else { return };
                        let Some(f) = s.files.as_mut() else { return };
                        f.confirm_delete = None;
                        if ev.click_count() >= 2 && is_dir {
                            let dir = f.pane(side).path.clone();
                            let path = f.join(side, &dir, &name);
                            f.open(&s.handle, side, path);
                        } else {
                            f.pane(side).selected = Some(i);
                        }
                        cx.notify();
                    })),
            );
        }
        if pane.entries.len() > MAX_ROWS {
            list = list.child(div().p_2().text_size(px(12.)).text_color(c(t.muted)).child(crate::i18n::trf("…and {0} more", &[&(pane.entries.len() - MAX_ROWS)])));
        }

        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .child(header)
            .child(tools)
            .when_some(naming, |d, n| d.child(n))
            .when_some(pane.error.clone(), |d, e| d.child(div().px_3().pb_1().text_size(px(12.)).text_color(c(t.err)).child(e)))
            .child(div().flex_1().min_h_0().mx_2().mb_2().p_1().rounded(px(shape::MEDIUM)).bg(c(t.bg)).flex().flex_col().child(cols).child(list))
    }
}

/// Hide dot files, like most file managers do by default.
fn visible(mut e: Vec<FileEntry>) -> Vec<FileEntry> {
    e.retain(|e| !e.name.starts_with('.'));
    e.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    e
}
