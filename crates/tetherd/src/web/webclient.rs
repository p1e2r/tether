//! `/web/`: control a computer from a browser (the `tether-web` WebAssembly
//! client), and Settings › Web client.

use super::{
    check_csrf, flash_to, ip_of,
    pages::page,
    settings::{admins, checked, tabs},
    view::{self, icon, Nav},
    Console, Form,
};
use crate::{webclient, Shared};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use maud::{html, Markup, DOCTYPE};
use std::collections::HashMap;

const APP_JS: &str = include_str!("../../assets/web-client.js");

fn client(ticket: &str, prefill: &str, ready: bool) -> Markup {
    html! {
        div #web.web-client data-ticket=(ticket) data-id=(prefill) {
            @if !ready {
                div.card {
                    h3 { (icon("warning")) "The web client isn't installed on this server" }
                    p.muted {
                        "Its WebAssembly files (" code { "tether_web.js" } ", " code { "tether_web_bg.wasm" } ") aren't in the web folder. "
                        "The Docker image has them; for a server you built yourself, build " code { "crates/tether-web" } " as the README says and set " code { "TETHER_WEB_DIR" } "."
                    }
                }
            } @else {
                p #w-loading.muted { "Loading…" }
                div.card.web-connect {
                    h3 { (icon("desktop")) "Control a computer" }
                    form #w-connect hidden autocomplete="off" {
                        div.form-grid {
                            div.field {
                                label for="w-id" { "ID" }
                                input #w-id type="text" inputmode="numeric" required maxlength="20" placeholder="123 456 789" spellcheck="false";
                            }
                            div.field {
                                label for="w-pw" { "Password" }
                                input #w-pw type="password" maxlength="128" autocomplete="off" placeholder="One-time or permanent";
                            }
                        }
                        label.check { input #w-view type="checkbox"; span { "View only" span.sub { "Watch the screen without mouse and keyboard" } } }
                        div.row.end { button.btn type="submit" { (icon("login")) "Connect" } }
                    }
                    p #w-msg.web-msg {}
                    button #w-forget.btn.tonal type="button" hidden { (icon("key")) "Forget the old key" }
                }
                div #w-session.web-session hidden {
                    div.web-bar {
                        b #w-title {}
                        span #w-status.muted {}
                        div.grow {}
                        select #w-screens hidden title="Which screen to show" aria-label="Screen" {}
                        label.check.compact { input #w-viewonly type="checkbox"; span { "View only" } }
                        button #w-chat-btn.btn.tonal type="button" hidden title="Chat with the person at the other computer" { "Chat" }
                        button #w-files-btn.btn.tonal type="button" hidden title="Send and get files" { "Files" }
                        button #w-clip.btn.tonal type="button" hidden title="Copy the text the other computer copied" { "Copy their clipboard" }
                        button #w-cad.btn.tonal type="button" title="Send Ctrl+Alt+Del" { "Ctrl+Alt+Del" }
                        button #w-full.btn.tonal type="button" title="Full screen" { "Full screen" }
                        button #w-bye.btn type="button" { (icon("close")) "Disconnect" }
                    }
                    form #w-pwform.web-bar hidden autocomplete="off" {
                        label for="w-pw2" { "Password" }
                        input #w-pw2 type="password" maxlength="128";
                        button.btn type="submit" { "Send" }
                    }
                    form #w-typeform.web-bar.web-type autocomplete="off" {
                        input #w-type type="text" maxlength="2000" placeholder="Type text on the other computer (or paste with Ctrl+V into the screen)";
                        button.btn.tonal type="submit" { "Type it" }
                    }
                    div #w-chat.web-panel hidden {
                        div.web-panel-head { b { "Chat" } div.grow {} button #w-chat-x.btn.text type="button" title="Close" { (icon("close")) } }
                        div #w-chat-log.web-chat-log aria-live="polite" {}
                        form #w-chat-form.web-bar autocomplete="off" {
                            input #w-chat-in type="text" maxlength="2000" placeholder="Write a message";
                            button.btn.tonal type="submit" { "Send" }
                        }
                    }
                    div #w-files.web-panel hidden {
                        div.web-panel-head {
                            b { "Files on the other computer" }
                            button #w-files-up.btn.text type="button" title="Up one folder" { "Up" }
                            span #w-files-path.mono.muted {}
                            div.grow {}
                            label.btn.tonal for="w-files-pick" title="Send files from this computer into this folder" { "Upload here" }
                            input #w-files-pick type="file" multiple hidden;
                            button #w-files-x.btn.text type="button" title="Close" { (icon("close")) }
                        }
                        p #w-files-msg.muted {}
                        ul #w-files-list.web-files {}
                    }
                    div #w-screen.web-screen {
                        canvas #w-canvas tabindex="0" width="1280" height="720" {}
                    }
                }
                script type="module" src="/web/app.js" {}
            }
        }
    }
}

/// The page's own policy: WebAssembly, and WebSockets to this server and its relays.
fn with_csp(st: &Shared, headers: &HeaderMap, mut r: Response) -> Response {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(*c))
        .collect();
    let csp = format!(
        "default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self' 'wasm-unsafe-eval'; connect-src {}; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        webclient::connect_sources(st, &host)
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        r.headers_mut().insert("content-security-policy", v);
    }
    r
}

pub async fn redirect() -> Redirect {
    Redirect::to("/web/")
}

pub async fn index(
    State(st): State<Shared>,
    c: Result<Console, Response>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let prefill: String = q
        .get("id")
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_digit() || *c == ' ')
                .take(20)
                .collect()
        })
        .unwrap_or_default();
    let ready = webclient::assets_present(&st);
    match c {
        Ok(c) => {
            let body = if webclient::enabled(&st) {
                client(
                    &webclient::issue(&st, Some((c.user.id, c.sess.clone()))),
                    &prefill,
                    ready,
                )
            } else {
                html! { div.card { p { "The web client is turned off on this server." } @if c.user.is_admin() { a.btn.tonal href="/settings/web" { "Settings" } } } }
            };
            with_csp(
                &st,
                &headers,
                page(&st, &c, Nav::Web, "Web client", None, body),
            )
        }
        Err(_) if webclient::anonymous(&st) => {
            let ip = ip_of(&headers, &ext);
            if !st
                .throttle
                .allow(&format!("web-page:{ip}"), 60, 600, crate::now())
            {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many requests; wait a few minutes",
                )
                    .into_response();
            }
            let body = client(&webclient::issue(&st, None), &prefill, ready);
            let m = html! {
                (DOCTYPE)
                html lang="en" {
                    (view::head("Web client"))
                    body {
                        main.main.web-anon {
                            div.top { h1 { "Tether" } div.grow {} a.btn.text href="/login" { (icon("login")) "Sign in" } }
                            (body)
                        }
                    }
                }
            };
            with_csp(&st, &headers, Html(m.into_string()).into_response())
        }
        Err(_) => Redirect::to("/login").into_response(),
    }
}

pub async fn app_js() -> Response {
    let mut r = APP_JS.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

pub async fn asset(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    let Some((name, ct)) = webclient::ASSETS.iter().find(|(n, _)| *n == file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tokio::fs::read(webclient::asset_dir(&st).join(name)).await {
        Ok(b) => {
            let mut r = b.into_response();
            let h = r.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            r
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

// --- Settings › Web client -------------------------------------------------------------

pub async fn settings(State(st): State<Shared>, c: Console, headers: HeaderMap) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    let on = webclient::enabled(&st);
    let anon = webclient::anonymous(&st);
    let dir = webclient::asset_dir(&st);
    let ready = webclient::assets_present(&st);
    let base = crate::idp::web_base(&st, &headers);
    let body = html! {
        (tabs("/settings/web"))
        div.cards.wide-first {
            div.card {
                h3 { (icon("desktop")) "Web client" }
                p.muted {
                    "People control a computer from a browser at " a href="/web/" { (base) "/web/" } ": its ID and password, the screen (and which screen), mouse and keyboard, "
                    "pasting text, the other computer's clipboard, chat, file transfer, view only and Ctrl+Alt+Del. Sessions are end-to-end encrypted like the app's; access rules and audit apply, and the audit log names them \"Web browser\"."
                }
                form method="post" action="/settings/web" {
                    (view::csrf(&c.csrf))
                    label.check { input type="checkbox" name="on" value="1" checked[on]; span { "Web client on" span.sub { "For people signed in to this console (they act as themselves for access rules)." } } }
                    label.check { input type="checkbox" name="anonymous" value="1" checked[anon]; span { "Also for people who aren't signed in"
                        span.sub { "Anyone with a computer's ID and password can connect from a browser, as someone not signed in: access rules for that still apply (\"Only people logged in\" strategies refuse them)." } } }
                    div.row.end { button.btn.tonal type="submit" { "Save" } }
                }
            }
            div.card {
                h3 { "Files" }
                dl.kv {
                    dt { "Status" } dd { @if ready { span.chip.ok { "Installed" } } @else { span.chip.err { "Missing" } } }
                    dt { "Folder" } dd.mono { (dir.display()) }
                }
                p.muted { "The Docker image includes them. Elsewhere, build them (see the README) and set " code { "TETHER_WEB_DIR" } "." }
            }
        }
    };
    page(&st, &c, Nav::Settings, "Settings", None, body)
}

pub async fn settings_save(State(st): State<Shared>, c: Console, axum::Form(f): Form) -> Response {
    if let Some(r) = admins(&st, &c) {
        return r;
    }
    if let Err(r) = check_csrf(&c, &f) {
        return r;
    }
    let on = checked(&f, "on");
    let anon = checked(&f, "anonymous") && on;
    let r = st
        .db
        .set_setting(webclient::SETTING_ON, Some(if on { "1" } else { "0" }))
        .and_then(|_| {
            st.db
                .set_setting(webclient::SETTING_ANON, anon.then_some("1"))
        });
    if let Err(e) = r {
        return flash_to(&st, &c, false, &e.to_string(), "/settings/web");
    }
    c.actor().audit(
        &st,
        "settings_changed",
        "",
        format!(
            "web client {}{}",
            if on { "on" } else { "off" },
            if anon {
                ", also for people not signed in"
            } else {
                ""
            }
        ),
    );
    flash_to(&st, &c, true, "Saved", "/settings/web")
}
