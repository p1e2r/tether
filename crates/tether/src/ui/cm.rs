//! The connection window: a small window at the bottom right that shows who
//! wants in or is connected, with Accept / Dismiss, live permissions, chat and
//! Disconnect. One tab per person.

use super::{
    theme::{Theme, c, font, shape, theme},
    widgets::{Btn, Submit, TextField, button, icon, icon_filled, indicator},
};
use crate::core::{Call, ChatLine, CoreRef};
use crate::i18n::{n_, tr, trf};
use gpui::{
    ClickEvent, Context, Div, Entity, FontWeight, Render, SharedString, Window, div, prelude::*, px,
};
use std::{collections::HashSet, time::Duration};
use tether_proto::msg::{Permissions, SessionKind};

pub struct CmWindow {
    core: CoreRef,
    /// Session id of the selected tab.
    selected: Option<String>,
    /// Asks already shown, so a new one jumps to the front once.
    seen: HashSet<String>,
    reply: Entity<TextField>,
}

/// One row in the window, read from the core.
struct Item {
    session: String,
    who: String,
    /// The controller's account on the server, if its app is logged in.
    user: Option<String>,
    kind: SessionKind,
    ask: bool,
    perms: Permissions,
    allowed: Permissions,
    secs: u64,
    chat: Vec<ChatLine>,
    privacy: bool,
    blocked: bool,
    /// Recorded by the controller, by this computer.
    recording: (bool, bool),
    call: Call,
}

impl CmWindow {
    pub fn new(core: CoreRef, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let reply = cx.new(|cx| TextField::new(n_("Reply"), false, cx));
        cx.subscribe_in(&reply, window, |this, field, _: &Submit, _, cx| {
            let text = field.update(cx, |f, cx| f.take(cx)).trim().to_string();
            if let (false, Some(s)) = (text.is_empty(), this.selected.clone()) {
                this.core.incoming_chat(&s, text);
            }
            cx.notify();
        })
        .detach();
        super::prepare_window(window, cx);
        // Tick once a second for the connected-for timer.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();
        CmWindow { core, selected: None, seen: HashSet::new(), reply }
    }

    fn items(&self) -> Vec<Item> {
        let st = self.core.state.lock().unwrap();
        let mut v: Vec<Item> = st
            .asks
            .iter()
            .map(|a| Item {
                session: a.session.clone(),
                who: a.who.clone(),
                user: a.user.clone(),
                kind: a.kind,
                ask: true,
                perms: Permissions::NONE,
                allowed: Permissions::NONE,
                secs: 0,
                chat: vec![],
                privacy: false,
                blocked: false,
                recording: (false, false),
                call: Call::None,
            })
            .collect();
        v.extend(st.incoming.iter().map(|i| Item {
            session: i.session.clone(),
            who: i.who.clone(),
            user: i.user.clone(),
            kind: i.kind,
            ask: false,
            perms: *i.perms.lock().unwrap(),
            allowed: i.allowed,
            secs: i.started.elapsed().as_secs(),
            chat: i.chat.clone(),
            privacy: i.privacy,
            blocked: i.blocked,
            recording: (i.recording, i.host_recording),
            call: i.call,
        }));
        v
    }

    fn card(&self, it: &Item, t: Theme) -> Div {
        let letter = it.who.chars().find(|c| c.is_alphanumeric()).map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
        let what = match (it.ask, it.kind) {
            (true, SessionKind::FileTransfer) => tr("wants to transfer files with this computer").to_string(),
            (true, SessionKind::View) => tr("wants to view this screen").to_string(),
            (true, SessionKind::Camera) => tr("wants to view this computer's camera").to_string(),
            (true, SessionKind::Terminal) => tr("wants to open a terminal on this computer").to_string(),
            (true, SessionKind::Tunnel) => tr("wants to open a TCP tunnel through this computer").to_string(),
            (true, _) => tr("wants to control this computer").to_string(),
            (false, _) => {
                let s = it.secs;
                trf("Connected  {0}", &[&format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)])
            }
        };
        div()
            .m_3()
            .p_4()
            .rounded(px(shape::LARGE))
            .bg(c(t.accent_box))
            .text_color(c(t.on_accent_box))
            .flex()
            .items_center()
            .gap_3()
            .child(
                div()
                    .size(px(48.))
                    .flex_none()
                    .rounded_full()
                    .bg(c(t.accent))
                    .text_color(c(t.on_accent))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(22.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(letter),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(div().text_size(px(font::TITLE_MEDIUM)).font_weight(FontWeight::MEDIUM).overflow_hidden().text_ellipsis().child(it.who.clone()))
                    // The server vouches for this name: the controller's app is
                    // logged in to that account.
                    .when_some(it.user.clone(), |d, u| {
                        d.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.))
                                .text_size(px(font::BODY_SMALL))
                                .child(icon("shield-check", 14., t.on_accent_box))
                                .child(div().overflow_hidden().text_ellipsis().whitespace_nowrap().child(trf("Signed in as {0}", &[&u]))),
                        )
                    })
                    .child(div().text_size(px(font::BODY_SMALL)).child(what))
                    .when(it.privacy || it.recording.0 || it.recording.1, |d| {
                        let chip = |ic: &str, text: &str| {
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.))
                                .px_2()
                                .h(px(22.))
                                .rounded_full()
                                .bg(c(t.surface_low))
                                .text_color(c(t.text))
                                .text_size(px(font::LABEL_SMALL))
                                .child(if ic == "record" { icon_filled(ic, 12., t.err) } else { icon(ic, 12., t.accent) })
                                .child(text.to_string())
                        };
                        let mut row = div().mt_1().flex().flex_wrap().gap_1();
                        if it.privacy {
                            row = row.child(chip("eye-off", tr("Privacy mode: your screen is black")));
                        }
                        if it.blocked {
                            row = row.child(chip("keyboard-off", tr("Your mouse and keyboard are blocked")));
                        }
                        if it.recording.0 {
                            row = row.child(chip("record", tr("They are recording")));
                        }
                        if it.recording.1 {
                            row = row.child(chip("record", tr("Recorded here")));
                        }
                        d.child(row)
                    }),
            )
    }

    fn perm_grid(&self, it: &Item, t: Theme, cx: &mut Context<Self>) -> Div {
        type Get = fn(&mut Permissions) -> &mut bool;
        let rows: [(&str, &str, Get); 10] = [
            ("keyboard", n_("Keyboard & mouse"), |p| &mut p.input),
            ("clipboard", n_("Clipboard"), |p| &mut p.clipboard),
            ("volume-2", n_("Sound"), |p| &mut p.audio),
            ("folder", n_("File transfer"), |p| &mut p.file_transfer),
            ("cable", n_("TCP tunnel"), |p| &mut p.tunnel),
            ("record", n_("Recording"), |p| &mut p.recording),
            ("eye-off", n_("Privacy mode"), |p| &mut p.privacy),
            ("keyboard-off", n_("Block user input"), |p| &mut p.block_input),
            ("printer", n_("Remote printer"), |p| &mut p.printer),
            ("power", n_("Remote restart"), |p| &mut p.actions),
        ];
        let mut tiles = Vec::new();
        for (i, (ic, label, get)) in rows.into_iter().enumerate() {
            let mut allowed = it.allowed;
            if !*get(&mut allowed) {
                continue;
            }
            let mut cur = it.perms;
            let on = *get(&mut cur);
            let session = it.session.clone();
            tiles.push(
                div()
                    .id(("perm", i))
                    .flex_1()
                    .min_w_0()
                    .h(px(40.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .rounded(px(shape::SMALL))
                    // Material filter chip look: secondary container when on,
                    // an outline when off.
                    .when(on, |d| d.bg(c(t.tonal)))
                    .when(!on, |d| d.border_1().border_color(c(t.hint)))
                    .hover(move |s| s.bg(if on { c(t.tonal).blend(t.hover) } else { t.hover }))
                    .cursor_pointer()
                    .child(icon(if on { "check" } else { ic }, 14., if on { t.on_tonal } else { t.muted }))
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_size(px(font::LABEL_MEDIUM))
                            .text_color(c(if on { t.on_tonal } else { t.muted }))
                            .child(tr(label)),
                    )
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        let mut p = cur;
                        let v = get(&mut p);
                        *v = !*v;
                        this.core.set_perms(&session, p);
                        cx.notify();
                    })),
            );
        }
        let mut grid = div().px_3().flex().flex_col().gap_2();
        let mut it = tiles.into_iter();
        while let Some(a) = it.next() {
            let row = div().flex().gap_2().child(a);
            grid = grid.child(match it.next() {
                Some(b) => row.child(b),
                None => row.child(div().flex_1()),
            });
        }
        grid
    }

    fn chat_view(&self, it: &Item, t: Theme) -> Div {
        let mut log = div().id("cm-chat").flex_1().min_h_0().overflow_y_scroll().flex().flex_col().gap_2().p_3();
        if it.chat.is_empty() {
            log = log.child(div().text_size(px(12.)).text_color(c(t.hint)).child(tr("Messages from the other side show here.")));
        }
        for l in &it.chat {
            log = log.child(
                div().flex().when(l.mine, |d| d.justify_end()).child(
                    div()
                        .max_w(px(220.))
                        .px_3()
                        .py(px(6.))
                        .rounded(px(shape::LARGE))
                        .text_size(px(font::BODY_MEDIUM))
                        .when(l.mine, |d| d.bg(c(t.accent)).text_color(c(t.on_accent)))
                        .when(!l.mine, |d| d.bg(c(t.surface_highest)).text_color(c(t.text)))
                        .child(l.text.clone()),
                ),
            );
        }
        div()
            .flex_1()
            .min_h_0()
            .mx_3()
            .mt_3()
            .rounded(px(shape::MEDIUM))
            .bg(c(t.surface_low))
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(log)
            .child(div().p_2().child(self.reply.clone()))
    }
}

impl Render for CmWindow {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme(cx);
        let items = self.items();
        // A new ask comes to the front so it isn't missed behind another tab.
        for i in items.iter().filter(|i| i.ask) {
            if self.seen.insert(i.session.clone()) {
                self.selected = Some(i.session.clone());
            }
        }
        if !items.iter().any(|i| Some(&i.session) == self.selected.as_ref()) {
            self.selected = items.first().map(|i| i.session.clone());
        }
        let root = div().size_full().flex().flex_col().bg(c(t.bg)).text_color(c(t.text)).text_size(px(14.));
        let Some(it) = items.iter().find(|i| Some(&i.session) == self.selected.as_ref()) else {
            return root.child(div().m_auto().text_color(c(t.hint)).child(tr("No one is connected.")));
        };

        // Tabs, when more than one person.
        let mut tabs = div().h(px(36.)).flex_none().flex().items_center().bg(c(t.pane)).border_b_1().border_color(c(t.border));
        if items.len() > 1 {
            for (i, x) in items.iter().enumerate() {
                let sel = Some(&x.session) == self.selected.as_ref();
                let s = x.session.clone();
                // "name (123 456 789)" -> "name"; fall back to the whole thing.
                let short = x.who.split(" (").next().unwrap_or(&x.who);
                let label: SharedString = short.chars().take(16).collect::<String>().into();
                let ic = if x.kind == SessionKind::FileTransfer { "folder" } else { "monitor" };
                tabs = tabs.child(
                    div()
                        .id(("cm-tab", i))
                        .relative()
                        .h_full()
                        .px_3()
                        .flex()
                        .items_center()
                        .gap_1()
                        .text_size(px(font::LABEL_MEDIUM))
                        .font_weight(FontWeight::MEDIUM)
                        .cursor_pointer()
                        .hover(move |s| s.bg(t.hover))
                        .when(sel, |d| d.text_color(c(t.text)).child(indicator(t)))
                        .when(!sel, |d| d.text_color(c(t.muted)))
                        .when(x.ask, |d| d.child(div().size(px(6.)).rounded_full().bg(c(t.err))))
                        .child(icon(ic, 14., if sel { t.accent } else { t.muted }))
                        .child(label)
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.selected = Some(s.clone());
                            cx.notify();
                        })),
                );
            }
        }

        let session = it.session.clone();
        let mut body = div().flex_1().min_h_0().flex().flex_col().child(self.card(it, t));
        let actions;
        if it.ask {
            body = body.child(
                div()
                    .px_4()
                    .text_size(px(13.))
                    .text_color(c(t.muted))
                    .child(tr("Only accept if you know who this is. They will see your screen.")),
            );
            let (s1, s2) = (session.clone(), session.clone());
            actions = div()
                .flex()
                .gap_2()
                .child(div().flex_1().child(button(t, "cm-accept", tr("Accept"), Btn::Primary).w_full().on_click(cx.listener(
                    move |this, _: &ClickEvent, _, cx| {
                        this.core.answer(&s1, true);
                        cx.notify();
                    },
                ))))
                .child(div().flex_1().child(button(t, "cm-dismiss", tr("Dismiss"), Btn::Danger).w_full().on_click(cx.listener(
                    move |this, _: &ClickEvent, _, cx| {
                        this.core.answer(&s2, false);
                        cx.notify();
                    },
                ))));
        } else {
            body = body
                .child(div().px_4().pb_2().text_size(px(12.)).text_color(c(t.muted)).child(tr("Permissions")))
                .child(self.perm_grid(it, t, cx));
            if it.allowed.chat() {
                body = body.child(self.chat_view(it, t));
            }
            // A voice call: answer or decline it, or hang up.
            if it.call != Call::None {
                let (s1, s2) = (session.clone(), session.clone());
                let ringing = it.call == Call::Ringing;
                let mut row = div()
                    .mx_4()
                    .mb_2()
                    .p_2()
                    .rounded(px(12.))
                    .bg(c(t.pane))
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(icon("phone", 18., t.accent))
                    .child(div().flex_1().min_w(px(120.)).text_size(px(13.)).child(if ringing { tr("Wants a voice call") } else { tr("Voice call") }));
                if ringing {
                    row = row.child(button(t, "cm-call-answer", tr("Answer"), Btn::Primary).on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.core.incoming_call(&s1, true);
                        cx.notify();
                    })));
                }
                row = row.child(button(t, "cm-call-end", if ringing { tr("Decline") } else { tr("Hang up") }, Btn::Danger).on_click(cx.listener(
                    move |this, _: &ClickEvent, _, cx| {
                        this.core.incoming_call(&s2, false);
                        cx.notify();
                    },
                )));
                body = body.child(row);
            }
            actions = div().flex().child(div().flex_1().child(
                button(t, "cm-disconnect", tr("Disconnect"), Btn::Danger).w_full().on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    let st = this.core.state.lock().unwrap();
                    if let Some(i) = st.incoming.iter().find(|i| i.session == session) {
                        i.disconnect();
                    }
                    drop(st);
                    cx.notify();
                })),
            ));
        }
        root.when(items.len() > 1, |d| d.child(tabs))
            .child(body)
            .child(div().p_3().child(actions))
            .child(div().h(px(18.)).px_3().flex().items_center().gap_1().child(icon("shield-check", 11., t.hint)).child(
                div().text_size(px(10.)).text_color(c(t.hint)).child(tr("End-to-end encrypted")),
            ))
    }
}
