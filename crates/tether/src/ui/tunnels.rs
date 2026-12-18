//! Port forwarding: a table of local ports that lead to a host and port as
//! seen from the other computer.

use super::{
    remote::RemoteWindow,
    theme::{Theme, c, font, shape},
    widgets::{TextField, icon, icon_button},
};
use gpui_kit_material::components::IconButtonVariant;
use crate::{
    controller::TunnelCmd,
    i18n::{n_, tr, trf},
    tunnel::Forward,
};
use gpui::{ClickEvent, Context, Div, Entity, FontWeight, div, prelude::*, px};

pub(super) struct FwdRow {
    pub(super) fwd: Forward,
    /// The local port actually listened on.
    pub(super) bound: u16,
}

pub(super) struct TunnelView {
    pub(super) rows: Vec<FwdRow>,
    /// Connections open through the tunnels right now.
    pub(super) conns: usize,
    pub(super) error: Option<String>,
    pub(super) local: Entity<TextField>,
    pub(super) host: Entity<TextField>,
    pub(super) port: Entity<TextField>,
    /// Opened for RustDesk's "RDP" item: forward a free port to the other
    /// computer's Remote Desktop (3389) and start the RDP client on it.
    pub(super) rdp: bool,
}

/// The computers the next port-forward session opens RDP to.
pub(super) static RDP_NEXT: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The other computer's Remote Desktop port.
pub(super) const RDP_PORT: u16 = 3389;

/// Start this computer's RDP client on `127.0.0.1:port`, as RustDesk starts
/// mstsc; elsewhere the usual RDP apps.
pub(super) fn launch_rdp(port: u16) -> Result<(), String> {
    use std::process::Command;
    let addr = format!("127.0.0.1:{port}");
    let tries: Vec<(&str, Vec<String>)> = if cfg!(windows) {
        vec![("mstsc", vec![format!("/v:{addr}")])]
    } else if cfg!(target_os = "macos") {
        vec![("open", vec![format!("rdp://full%20address=s:{addr}")])]
    } else {
        vec![
            ("xfreerdp3", vec![format!("/v:{addr}")]),
            ("xfreerdp", vec![format!("/v:{addr}")]),
            ("remmina", vec!["-c".into(), format!("rdp://{addr}")]),
        ]
    };
    for (prog, args) in tries {
        if Command::new(prog).args(&args).spawn().is_ok() {
            return Ok(());
        }
    }
    Err(trf("No RDP app found; connect your RDP app to {0}", &[&addr]).into())
}

impl TunnelView {
    pub(super) fn new(cx: &mut Context<RemoteWindow>) -> TunnelView {
        let local = cx.new(|cx| TextField::new(n_("Local port"), false, cx));
        let host = cx.new(|cx| {
            let mut f = TextField::new(n_("Remote host"), false, cx);
            f.set("localhost", cx);
            f
        });
        let port = cx.new(|cx| TextField::new(n_("Remote port"), false, cx));
        TunnelView { rows: vec![], conns: 0, error: None, local, host, port, rdp: false }
    }

    pub(super) fn on_forward(&mut self, fwd: Forward, bound: Option<u16>, error: Option<String>) {
        match (bound, error) {
            (Some(bound), _) => {
                self.error = None;
                self.rows.push(FwdRow { fwd, bound });
            }
            (None, e) => self.error = Some(e.unwrap_or_else(|| tr("couldn't forward that port").into())),
        }
    }
}

impl RemoteWindow {
    /// Read the add row and ask the controller to listen.
    fn add_forward(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(s) = self.tabs.get_mut(idx) else { return };
        let Some(v) = s.tunnel.as_mut() else { return };
        let local = v.local.read(cx).text.trim().to_string();
        let host = v.host.read(cx).text.trim().to_string();
        let port = v.port.read(cx).text.trim().to_string();
        let host = if host.is_empty() { "localhost".to_string() } else { host };
        let (Ok(port), Ok(local_port)) = (port.parse::<u16>(), if local.is_empty() { Ok(0) } else { local.parse::<u16>() }) else {
            v.error = Some(tr("Ports are numbers from 1 to 65535.").into());
            cx.notify();
            return;
        };
        if port == 0 {
            v.error = Some(tr("Enter the remote port.").into());
            cx.notify();
            return;
        }
        let local_port = if local_port == 0 { port } else { local_port };
        let _ = s.handle.tunnels.send(TunnelCmd::Add(Forward { local_port, host, port }));
        v.local.update(cx, |f, cx| f.set("", cx));
        v.port.update(cx, |f, cx| f.set("", cx));
        cx.notify();
    }

    pub(super) fn tunnel_tab(&mut self, idx: usize, t: Theme, cx: &mut Context<Self>) -> Div {
        let Some(v) = self.tabs[idx].tunnel.as_ref() else { return div() };
        let connected = self.tabs[idx].connected;
        let cell = |w: f32| div().w(px(w)).flex_none().px_3();
        let header = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(40.))
            .border_b_1()
            .border_color(c(t.border))
            .text_size(px(font::LABEL_LARGE))
            .font_weight(FontWeight::MEDIUM)
            .text_color(c(t.muted))
            .child(cell(130.).child(tr("Local Port")))
            .child(div().flex_1().px_3().child(tr("Remote Host")))
            .child(cell(130.).child(tr("Remote Port")))
            .child(cell(70.));
        let field = |e: &Entity<TextField>| e.clone();
        let add_row = div()
            .flex()
            .flex_row()
            .items_center()
            .py_3()
            .border_b_1()
            .border_color(c(t.border))
            .child(cell(130.).child(field(&v.local)))
            .child(div().flex_1().px_3().child(field(&v.host)))
            .child(cell(130.).child(field(&v.port)))
            .child(
                cell(70.).child(
                    icon_button(t, ("fwd-add", idx), "plus", 16.)
                        .variant(IconButtonVariant::Filled)
                        .disabled(!connected)
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.add_forward(idx, cx))),
                ),
            );
        let mut list = div().id("fwd-rows").flex_1().min_h_0().overflow_y_scroll().flex().flex_col();
        for (i, r) in v.rows.iter().enumerate() {
            let port = r.bound;
            list = list.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .h(px(48.))
                    .border_b_1()
                    .border_color(c(t.border))
                    .text_size(px(font::BODY_MEDIUM))
                    .text_color(c(t.text))
                    .hover(|d| d.bg(t.hover))
                    .child(cell(130.).flex().flex_row().items_center().gap_2().child(div().size(px(8.)).rounded_full().bg(c(t.ok))).child(port.to_string()))
                    .child(div().flex_1().px_3().child(r.fwd.host.clone()))
                    .child(cell(130.).child(r.fwd.port.to_string()))
                    .child(cell(70.).child(icon_button(t, ("fwd-del", i), "trash", 15.).on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            if let Some(s) = this.tabs.get_mut(idx) {
                                let _ = s.handle.tunnels.send(TunnelCmd::Remove(port));
                                if let Some(v) = s.tunnel.as_mut() {
                                    v.rows.retain(|r| r.bound != port);
                                }
                            }
                            cx.notify();
                        },
                    )))),
            );
        }
        if v.rows.is_empty() {
            list = list.child(
                div()
                    .pt(px(48.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .child(icon("cable", 48., t.hint))
                    .child(div().text_size(px(font::BODY_MEDIUM)).text_color(c(t.muted)).child(tr("No ports forwarded yet"))),
            );
        }
        let hint = match (&v.error, v.rows.first()) {
            (Some(e), _) => div().text_color(c(t.err)).child(e.clone()),
            (None, Some(r)) => div().child(trf("Programs on this computer can reach {0}:{1} on the other computer through localhost:{2}.", &[&r.fwd.host, &r.fwd.port, &r.bound])),
            (None, None) => div().child(tr("Pick a port on the other computer, then open localhost and the local port here.")),
        };
        let conns = match v.conns {
            0 => tr("No open connections").to_string(),
            1 => tr("1 open connection").to_string(),
            n => trf("{0} open connections", &[&n]),
        };
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(c(t.bg))
            .p_3()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .rounded(px(shape::MEDIUM))
                    .bg(c(t.surface_low))
                    .overflow_hidden()
                    .child(header)
                    .child(add_row)
                    .child(list),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .px_4()
                    .h(px(40.))
                    .rounded_full()
                    .bg(c(t.surface_high))
                    .text_size(px(font::BODY_SMALL))
                    .text_color(c(t.muted))
                    .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().whitespace_nowrap().child(hint))
                    .child(div().flex_none().child(conns)),
            )
    }
}
