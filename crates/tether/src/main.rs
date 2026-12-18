//! Tether desktop app.
//!
//! ```text
//! tether                         open the app
//! tether host [--service]       share this computer without a window (unattended);
//!                                --service: step aside while the app is open
//! tether service install [--system [--user <name>]] [--print] | uninstall | start | stop | status
//!                                start the host with the system (systemd, launchd,
//!                                Windows service)
//! tether --install-service      the same as `service install --system` (also --silent-install;
//!                                the Windows installer takes /S for a silent install);
//!                                --uninstall-service removes it
//! tether set-server <url>        e.g. wss://remote.example.com or ws://192.168.1.10:21800
//! tether --export-config         print the server config as one line (Settings > Network > Export)
//! tether --config <line>         take the server from such a line or a ws:// / wss:// address;
//!                                --import-config <file> reads it from a file
//! tether --get-id                print this computer's ID
//! tether set-password <pw>       permanent password for unattended access ("" clears it; also --password)
//! tether direct-access on|off    let the local network connect by IP address (port 21801)
//! tether discover                list tether computers on the local network
//! tether wake <id or MAC>        send a Wake-on-LAN signal
//! tether login <user> [--code n] log this computer in to an account on the server
//!                                (password from TETHER_PASSWORD or a prompt)
//! tether login --sso [provider]  ... with a single sign-on provider, through the browser
//!                                (no provider: list them; --no-browser: just print the URL)
//! tether logout                  log out of the account
//! tether whoami                  show the server, this computer's ID and the account
//! tether change-id <new id>      pick a new ID (6 to 16 letters, digits, - or _; also --set-id)
//! tether book [add <id or IP> [--name n] [--tag t]... | remove <id> | tag <id> <t,t>]
//!                                list or change the address book
//! tether books [<book> [add <id> [--name n] [--tag t]... | remove <id>]]
//!                                the server's address books (when logged in)
//! tether assign --token <api token> [--user u] [--strategy s] [--device-group g]
//!                [--address-book b [--address-book-tag t]... [--address-book-alias a]] [--note n]
//!                                file this computer on the server (mass deployment;
//!                                RustDesk's --assign spellings work too)
//! tether connect <id or IP> --password <pw> [--code n] [--linux-user name] [--snapshot out.png] [--move x,y] [--type text]
//!                [--clip text] [--chat text] [--note text] [--ls dir] [--get path --into dir] [--put path --into dir]
//!                [--forward local_port:host:port]... [--record] [--privacy] [--wait seconds]
//!                [--action lock|restart|ctrl-alt-del|block-input|elevate] [--resolution WxH] [--terminal command] [--camera]
//!                                connect without a window (scripting, tunnels and tests)
//! tether printer install | uninstall
//!                                add or remove the remote printer (Windows, as administrator)
//! tether recordings [export <file.tether-rec> [out.avi] [--fps n]]
//!                                list session recordings, or turn one into a video
//! ```

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod actions;
mod audio;
mod blockinput;
mod books;
mod capture;
mod clipboard;
mod config;
mod controller;
mod files;
mod follow;
#[cfg(target_os = "linux")]
mod headless;
mod core;
mod desktop;
mod host;
mod hostlock;
mod i18n;
mod input;
mod lan;
mod punch;
mod video;
mod printer;
mod privacy;
mod recording;
mod resolution;
mod service;
mod sso;
mod term;
mod camera;
mod tunnel;
mod update;
#[cfg(target_os = "linux")]
mod wayland;
#[cfg(target_os = "linux")]
mod x11grab;
mod ui;

use anyhow::{bail, Context, Result};
use std::time::Duration;
use tether_proto::msg::{MouseButton, Msg, RemoteAction, SessionKind};

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,wgpu=warn,wgpu_core=warn,wgpu_hal=warn,naga=warn,pulseaudio::client::reactor=off".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("host") {
        guess_display();
    }
    #[cfg(target_os = "linux")]
    audio::find_sound_server();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(4).build()?;
    match args.first().map(String::as_str) {
        None => {
            // Share this computer from the app, unless a host that can't
            // step aside now (it's in a session) already does.
            let lock = hostlock::take_over(Duration::from_secs(6));
            if lock.is_none() {
                tracing::info!("another Tether process shares this computer; this window only connects to others");
            }
            let core = core::Core::start_as(config::Config::load()?, rt.handle().clone(), lock.is_some());
            let r = ui::run(core);
            drop(lock);
            r
        }
        Some("host") => {
            let service = args.iter().any(|a| a == "--service");
            actions::AS_SERVICE.store(service, std::sync::atomic::Ordering::Relaxed);
            let lock = hostlock::acquire_blocking(|| eprintln!("waiting: the Tether app (or another host) is sharing this computer"));
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            let r = rt.block_on(headless_host(core, service));
            drop(lock);
            r
        }
        Some("service") => service::cli(&args[1..]),
        Some("printer") => match args.get(1).map(String::as_str) {
            Some("install") => printer::install().map(|_| println!("{} added", printer::NAME)),
            Some("uninstall") => printer::uninstall().map(|_| println!("{} removed", printer::NAME)),
            _ => bail!("use: tether printer install | uninstall"),
        },
        Some("--install-service" | "--silent-install") => service::cli(&["install".into(), "--system".into()]),
        Some("--uninstall-service") => service::cli(&["uninstall".into()]),
        Some("get-id" | "--get-id") => {
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            let _ = rt.block_on(wait_online(&core));
            let id = core.state.lock().unwrap().id.clone();
            println!("{}", id.context("no ID yet: the server can't be reached")?);
            Ok(())
        }
        Some("--config" | "--import-config") => {
            let arg = args.get(1).context("usage: tether --config <server config> | --import-config <file>")?;
            let text = if args[0] == "--import-config" { std::fs::read_to_string(arg).with_context(|| format!("can't read {arg}"))? } else { arg.clone() };
            let mut c = config::Config::load()?;
            if c.cli_locked() {
                bail!("the server is managed by your organization");
            }
            c.server = config::Config::parse_server_config(&text).context("that isn't a server config: copy it from Settings > Network > Export, or give a ws:// or wss:// address")?;
            c.save()?;
            println!("server set to {}", c.server);
            Ok(())
        }
        Some("--export-config") => {
            println!("{}", config::Config::load()?.server_config_string());
            Ok(())
        }
        Some("recordings") => recordings_cli(&args[1..]),
        Some("set-server") => {
            let mut c = config::Config::load()?;
            c.server = args.get(1).context("usage: tether set-server <url>")?.clone();
            c.save()?;
            println!("server set to {}", c.server_base());
            Ok(())
        }
        Some("set-password" | "--password") => {
            let mut c = config::Config::load()?;
            let pw = args.get(1).context("usage: tether set-password <password>")?;
            if c.permanent_managed || c.flag("disable-change-permanent-password") {
                bail!("the permanent password is managed by your organization");
            }
            c.set_permanent(Some(pw.as_str()).filter(|p| !p.is_empty()));
            c.save()?;
            println!("{}", if c.permanent.is_some() { "permanent password set" } else { "permanent password removed" });
            Ok(())
        }
        Some("direct-access") => {
            let mut c = config::Config::load()?;
            if c.cli_locked() || c.managed.allow_direct.is_some() {
                bail!("direct access is managed by your organization");
            }
            c.direct_access = match args.get(1).map(String::as_str) {
                Some("on") => true,
                Some("off") => false,
                _ => bail!("usage: tether direct-access on|off"),
            };
            c.save()?;
            println!("direct access {} (port {})", if c.direct_access { "on" } else { "off" }, c.direct_port);
            Ok(())
        }
        Some("discover") => {
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            let found = rt.block_on(lan::discover(&core, Duration::from_secs(2)));
            if found.is_empty() {
                println!("no tether computers answered on this network");
            }
            for f in found {
                println!(
                    "{:<16} {:<14} {}@{} ({}){}",
                    f.ip,
                    f.id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| "-".into()),
                    f.login,
                    f.hostname,
                    f.os,
                    if f.direct_port.is_some() { "  direct access on" } else { "" }
                );
            }
            Ok(())
        }
        Some("wake") => {
            let c = config::Config::load()?;
            let who = args.get(1).context("usage: tether wake <id or MAC address>")?;
            let (macs, ip) = if tether_proto::lan::parse_mac(who).is_some() {
                (vec![who.clone()], None)
            } else {
                let id = tether_proto::id::normalize(who).unwrap_or_else(|| who.clone());
                let p = c.peers.get(&id).context("no saved MAC address for that computer; find it with `tether discover` first")?;
                (p.macs.clone(), p.lan_ip.parse().ok())
            };
            if macs.is_empty() {
                bail!("no saved MAC address for that computer; find it with `tether discover` first");
            }
            let n = rt.block_on(lan::wake(&macs, ip))?;
            println!("sent {n} wake-up packets for {}", macs.join(", "));
            Ok(())
        }
        Some("book") => {
            let mut c = config::Config::load()?;
            let usage = "usage: tether book [add <id or IP> [--name n] [--tag t]... | remove <id> | tag <id> <tag,tag>]";
            let target = |s: Option<&String>| -> Result<String> {
                let s = s.context(usage)?;
                match tether_proto::id::normalize(s) {
                    Some(id) => Ok(id),
                    None if controller::parse_direct(s).is_some() => Ok(s.clone()),
                    None => bail!("{s:?} isn't an ID or an IP address"),
                }
            };
            match args.get(1).map(String::as_str) {
                None => {
                    if c.book.is_empty() {
                        println!("the address book is empty");
                    }
                    for id in &c.book {
                        let p = c.peers.get(id).cloned().unwrap_or_default();
                        println!("{:<16} {:<20} {}", tether_proto::id::pretty(id), p.alias, p.tags.join(", "));
                    }
                    return Ok(());
                }
                Some("add") => {
                    let id = target(args.get(2))?;
                    let (mut name, mut tags) = (None, Vec::new());
                    let mut it = args[3..].iter();
                    while let Some(a) = it.next() {
                        match a.as_str() {
                            "--name" => name = Some(it.next().context(usage)?.clone()),
                            "--tag" => tags.push(it.next().context(usage)?.trim().to_string()),
                            _ => bail!(usage),
                        }
                    }
                    tags.retain(|t| !t.is_empty());
                    c.book_add(&id, name.as_deref(), &tags);
                }
                Some("remove") => {
                    let id = target(args.get(2))?;
                    if !c.book.contains(&id) {
                        bail!("{} isn't in the address book", tether_proto::id::pretty(&id));
                    }
                    c.book_remove(&id);
                }
                Some("tag") => {
                    let id = target(args.get(2))?;
                    if !c.book.contains(&id) {
                        bail!("{} isn't in the address book", tether_proto::id::pretty(&id));
                    }
                    let tags: Vec<String> = args.get(3).context(usage)?.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
                    if let Some(p) = c.peers.get_mut(&id) {
                        p.tags.clear();
                    }
                    c.book_add(&id, None, &tags);
                }
                _ => bail!(usage),
            }
            c.save()?;
            println!("address book saved ({} computers)", c.book.len());
            Ok(())
        }
        Some("books") => {
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            rt.block_on(server_books(core, &args[1..]))
        }
        Some("login") if args.iter().any(|a| a == "--sso") => {
            // `tether login --sso [provider]`: sign in through the browser.
            let provider = flag(&args, "--sso").filter(|p| !p.starts_with("--")).map(str::to_string);
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            rt.block_on(async {
                wait_online(&core).await?;
                use tether_proto::rendezvous::LoginResult;
                let list = core.sso_providers().await?;
                let Some(provider) = provider else {
                    if list.is_empty() {
                        bail!("this server has no single sign-on providers");
                    }
                    println!("Sign-in providers on this server:");
                    for b in &list {
                        println!("  {:<16} {}", b.id, b.label);
                    }
                    println!("Use: tether login --sso <provider>");
                    return Ok(());
                };
                if !list.iter().any(|b| b.id == provider) {
                    let ids: Vec<_> = list.iter().map(|b| b.id.as_str()).collect();
                    bail!("no provider called {provider} (this server has: {})", if ids.is_empty() { "none".to_string() } else { ids.join(", ") });
                }
                let begin = core.sso_start(&provider).await?;
                println!("Open this page in a browser and sign in:\n\n    {}\n", begin.url);
                println!("Check that the page shows this code: {}\n", begin.code);
                if !args.iter().any(|a| a == "--no-browser") {
                    let _ = sso::open_browser(&begin.url);
                }
                println!("Waiting for the browser (up to {} minutes)...", begin.expires_in.div_ceil(60));
                match core.sso_wait(&begin, || false).await? {
                    LoginResult::Ok { account, .. } => {
                        println!("logged in as {account}");
                        Ok(())
                    }
                    LoginResult::Failed(e) => bail!("{e}"),
                    _ => bail!("unexpected answer from the server"),
                }
            })
        }
        Some("login") => {
            let usage = "usage: tether login <user> [--code 123456] | tether login --sso [provider]";
            let user = args.get(1).filter(|a| !a.starts_with("--")).context(usage)?.clone();
            let code = flag(&args, "--code").map(str::to_string);
            let password = match std::env::var("TETHER_PASSWORD") {
                Ok(p) if !p.is_empty() => p,
                _ => rpassword::prompt_password(format!("Password for {user}: "))?,
            };
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            rt.block_on(async {
                wait_online(&core).await?;
                use tether_proto::rendezvous::LoginResult;
                let mut r = core.login(&user, &password, code.as_deref()).await?;
                if code.is_none() {
                    match &r {
                        LoginResult::NeedCode => {
                            let c = prompt("Two-step verification code: ")?;
                            r = core.login(&user, &password, Some(&c)).await?;
                        }
                        LoginResult::NeedEmailCode { to } => {
                            let c = prompt(&format!("Code sent to {to}: "))?;
                            r = core.login(&user, &password, Some(&c)).await?;
                        }
                        _ => {}
                    }
                }
                match r {
                    LoginResult::Ok { account, .. } => {
                        println!("logged in as {account}");
                        Ok(())
                    }
                    LoginResult::NeedCode => bail!("a two-step verification code is needed (--code)"),
                    LoginResult::NeedEmailCode { to } => bail!("a code was emailed to {to}; run again with --code"),
                    LoginResult::Failed(e) => bail!("{e}"),
                }
            })
        }
        Some("logout") => {
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            if core.cfg().account_token.is_none() {
                println!("not logged in");
                return Ok(());
            }
            rt.block_on(async {
                let _ = wait_online(&core).await;
                core.logout().await
            })?;
            println!("logged out");
            Ok(())
        }
        Some("whoami") => {
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            let online = rt.block_on(wait_online(&core)).is_ok();
            let (id, account, server) = {
                let st = core.state.lock().unwrap();
                (st.id.clone(), st.account.clone(), st.cfg.server_base())
            };
            println!("server:  {server}{}", if online { "" } else { " (not reachable; showing what was saved)" });
            println!("ID:      {}", id.as_deref().map(tether_proto::id::pretty).unwrap_or_else(|| "-".into()));
            println!("account: {}", account.as_deref().unwrap_or("not logged in"));
            Ok(())
        }
        Some("change-id" | "--set-id") => {
            let new_id = args.get(1).context("usage: tether change-id <new id>")?.clone();
            let cfg = config::Config::load()?;
            if cfg.flag("disable-change-id") {
                bail!("this computer's ID can't be changed (your organization's setting)");
            }
            let core = core::Core::start(cfg, rt.handle().clone());
            let id = rt.block_on(async {
                wait_online(&core).await?;
                core.change_id(&new_id).await
            })?;
            println!("this computer's ID is now {}", tether_proto::id::pretty(&id));
            Ok(())
        }
        Some("assign") | Some("--assign") => {
            let a = assign_args(&args[1..])?;
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            let done = rt.block_on(async {
                wait_online(&core).await?;
                core.assign(a).await
            })?;
            println!("assigned: {done}");
            Ok(())
        }
        Some("connect") => {
            let core = core::Core::start(config::Config::load()?, rt.handle().clone());
            rt.block_on(headless_connect(core, &args[1..]))
        }
        Some("-h" | "--help" | "help") => {
            println!("{}", include_str!("main.rs").lines().skip(3).take_while(|l| !l.contains("```")).map(|l| l.trim_start_matches("//! ")).collect::<Vec<_>>().join("\n"));
            Ok(())
        }
        Some(other) => bail!("unknown command {other:?}; try `tether help`"),
    }
}

/// `tether assign --token T [--user u] [--strategy s] [--device-group g]
/// [--address-book b [--address-book-tag t]... [--address-book-alias a]] [--note n]`.
/// RustDesk's spellings (`--user_name`, `--strategy_name`, ...) work too.
fn assign_args(args: &[String]) -> Result<tether_proto::rendezvous::Assign> {
    let mut a = tether_proto::rendezvous::Assign { token: std::env::var("TETHER_TOKEN").unwrap_or_default(), ..Default::default() };
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let k = k.replace('_', "-");
        let mut v = || it.next().cloned().with_context(|| format!("{k} needs a value"));
        match k.as_str() {
            "--token" => a.token = v()?,
            "--user" | "--user-name" => a.user = Some(v()?),
            "--strategy" | "--strategy-name" => a.strategy = Some(v()?),
            "--device-group" | "--device-group-name" => a.device_group = Some(v()?),
            "--address-book" | "--address-book-name" => a.book = Some(v()?),
            "--address-book-tag" => a.book_tag.push(v()?),
            "--address-book-alias" => a.book_alias = Some(v()?),
            "--note" => a.note = Some(v()?),
            other => bail!("unknown option {other:?} for assign; try `tether help`"),
        }
    }
    if a.token.trim().is_empty() {
        bail!("give an API token with --token (or TETHER_TOKEN); make one in the console under your account");
    }
    if a.book.is_none() && (!a.book_tag.is_empty() || a.book_alias.is_some()) {
        bail!("--address-book-tag and --address-book-alias go with --address-book");
    }
    Ok(a)
}

async fn headless_host(core: core::CoreRef, service: bool) -> Result<()> {
    let mut shown = (None, String::new());
    let mut tick = 0u32;
    loop {
        // Started by the service: the app opened, so it shares the screen
        // now. Step aside between sessions; the service starts us again and
        // we wait until the app is closed.
        if service && hostlock::yield_requested() && core.state.lock().unwrap().incoming.is_empty() {
            println!("the Tether app opened; it shares this computer until it is closed");
            std::process::exit(0);
        }
        tick += 1;
        if tick % 4 != 1 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        let (id, otp, link) = {
            let st = core.state.lock().unwrap();
            (st.id.clone(), st.otp.clone(), st.link.clone())
        };
        if (id.clone(), otp.clone()) != shown {
            if let Some(id) = &id {
                println!("ID: {}   one-time password: {}", tether_proto::id::pretty(id), otp);
            }
            shown = (id, otp);
        }
        if let core::Link::Offline(e) = link {
            eprintln!("offline: {e}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A host started by systemd or at boot may not be told which X11 display
/// to share: take the first one that has a socket.
fn guess_display() {
    #[cfg(target_os = "linux")]
    {
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        if set("DISPLAY") || set("WAYLAND_DISPLAY") {
            return;
        }
        let mut n: Vec<u32> = std::fs::read_dir("/tmp/.X11-unix")
            .map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.strip_prefix('X')?.parse().ok()).collect())
            .unwrap_or_default();
        n.sort();
        if let Some(d) = n.first() {
            std::env::set_var("DISPLAY", format!(":{d}"));
            eprintln!("no DISPLAY given; sharing :{d}");
        }
    }
}

/// Wait (up to 10 seconds) until the server has registered this computer.
async fn wait_online(core: &core::CoreRef) -> Result<()> {
    for _ in 0..100 {
        if core.state.lock().unwrap().link == core::Link::Online {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    match core.state.lock().unwrap().link.clone() {
        core::Link::Offline(e) => bail!("can't reach the server: {e}"),
        _ => bail!("can't reach the server"),
    }
}

/// `tether books`: list, show and change the server's address books.
async fn server_books(core: core::CoreRef, args: &[String]) -> Result<()> {
    use tether_proto::book::{BookEntry, BookOp};
    let usage = "usage: tether books [<book> [add <id> [--name n] [--tag t]... | remove <id>]]";
    wait_online(&core).await?;
    if core.state.lock().unwrap().account.is_none() {
        bail!("log in first (`tether login <user>`)");
    }
    core.books_now().await?;
    let (books, me) = {
        let st = core.state.lock().unwrap();
        (st.books.clone(), st.account.clone().unwrap_or_default())
    };
    if let Some(n) = &books.notice {
        println!("{n}");
    }
    let Some(which) = args.first() else {
        for b in &books.list {
            let n = books.content.get(&b.id).map_or(0, |c| c.entries.len());
            let whose = if b.owner == me { "yours".to_string() } else { format!("shared by {}", b.owner) };
            println!("{:>4}  {:<28} {:<22} {:<10} {n} computer(s)", b.id, b.name, whose, if b.writable { "read-write" } else { "read-only" });
        }
        return Ok(());
    };
    let info = books
        .list
        .iter()
        .find(|b| b.id.to_string() == *which || b.name.eq_ignore_ascii_case(which))
        .with_context(|| format!("no address book {which:?}; `tether books` lists them"))?
        .clone();
    let peer = |s: Option<&String>| -> Result<String> {
        let s = s.context(usage)?;
        tether_proto::id::normalize(s).or_else(|| controller::parse_direct(s).map(|_| s.clone())).with_context(|| format!("{s:?} isn't an ID or an IP address"))
    };
    let book = match args.get(1).map(String::as_str) {
        None => books.content.get(&info.id).cloned().unwrap_or_default(),
        Some("add") => {
            let id = peer(args.get(2))?;
            let mut e = BookEntry { id, ..Default::default() };
            let mut it = args[3..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--name" => e.alias = it.next().context(usage)?.clone(),
                    "--tag" => e.tags.push(it.next().context(usage)?.trim().to_string()),
                    _ => bail!(usage),
                }
            }
            let mut ops: Vec<BookOp> = e.tags.iter().map(|t| BookOp::AddTag(t.clone())).collect();
            ops.push(BookOp::Upsert(e));
            core.book_edit_now(info.id, ops).await?
        }
        Some("remove") => core.book_edit_now(info.id, vec![BookOp::Remove(peer(args.get(2))?)]).await?,
        _ => bail!(usage),
    };
    println!("{} ({}, {} computer(s))", info.name, if info.writable { "read-write" } else { "read-only" }, book.entries.len());
    for e in &book.entries {
        println!("  {:<16} {:<20} {:<24} {}", tether_proto::id::pretty(&e.id), e.alias, e.tags.join(", "), e.note);
    }
    Ok(())
}

/// Read one line from the terminal.
fn prompt(q: &str) -> Result<String> {
    use std::io::Write;
    print!("{q}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

/// `tether recordings [export <file> [out.avi] [--fps n]]`
fn recordings_cli(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None => {
            let dir = recording::dir();
            println!("{}", dir.display());
            for r in recording::list(&dir) {
                let len = recording::Recording::open(&r.path).map(|x| recording::clock(x.duration_ms())).unwrap_or_else(|e| format!("({e})"));
                println!("  {}  {len}  {} KiB", r.name, r.size / 1024);
            }
            Ok(())
        }
        Some("export") => {
            let src = std::path::PathBuf::from(args.get(1).context("usage: tether recordings export <file.tether-rec> [out.avi] [--fps n]")?);
            let out = args.get(2).filter(|a| !a.starts_with("--")).map(std::path::PathBuf::from).unwrap_or_else(|| src.with_extension("avi"));
            let fps = flag(args, "--fps").and_then(|f| f.parse().ok()).unwrap_or(10);
            let n = recording::export_avi(&src, &out, fps, |_| true)?;
            println!("wrote {} ({n} frames at {fps} a second)", out.display());
            Ok(())
        }
        Some(x) => bail!("unknown: recordings {x}"),
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

/// Connect, optionally save one full frame, inject test input, disconnect.
async fn headless_connect(core: core::CoreRef, args: &[String]) -> Result<()> {
    let target = args.first().context("usage: tether connect <id> --password <pw>")?.clone();
    let password = flag(args, "--password").unwrap_or_default().to_string();
    // A code from the other computer's authenticator app, when it asks for one.
    let mut code = flag(args, "--code").map(str::to_string);
    // Linux headless: the account to sign in to there (password from
    // TETHER_LINUX_PASSWORD).
    let mut linux_user = flag(args, "--linux-user").map(str::to_string);
    // Wait until we're registered so the host sees who we are.
    for _ in 0..100 {
        if core.state.lock().unwrap().link == core::Link::Online {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let forwards: Vec<tunnel::Forward> = args
        .iter()
        .enumerate()
        .filter(|(_, a)| *a == "--forward")
        .map(|(i, _)| {
            let s = args.get(i + 1).map(String::as_str).unwrap_or("");
            tunnel::Forward::parse(s).with_context(|| format!("{s:?}: use --forward local_port:host:port, e.g. 8080:localhost:80"))
        })
        .collect::<Result<_>>()?;
    let terminal = flag(args, "--terminal").map(str::to_string);
    let kind = if terminal.is_some() {
        SessionKind::Terminal
    } else if !forwards.is_empty() {
        SessionKind::Tunnel
    } else if args.iter().any(|a| a == "--camera") {
        SessionKind::Camera
    } else if args.iter().any(|a| a == "--view-only") {
        SessionKind::View
    } else {
        SessionKind::Control
    };
    let h = controller::start(core.clone(), target, password, kind, false, || {});
    let snapshot = flag(args, "--snapshot").map(str::to_string);
    let mv = flag(args, "--move").and_then(|s| s.split_once(',')).and_then(|(x, y)| Some((x.parse::<i32>().ok()?, y.parse::<i32>().ok()?)));
    let text = flag(args, "--type").map(str::to_string);
    let clip = flag(args, "--clip").map(str::to_string);
    let chat = flag(args, "--chat").map(str::to_string);
    let note = flag(args, "--note").map(str::to_string);
    let ls = flag(args, "--ls").map(str::to_string);
    let get = flag(args, "--get").map(str::to_string);
    let put = flag(args, "--put").map(std::path::PathBuf::from);
    let into = flag(args, "--into").map(str::to_string);
    let record = args.iter().any(|a| a == "--record");
    let privacy_on = args.iter().any(|a| a == "--privacy");
    let action = match flag(args, "--action") {
        None => None,
        Some("lock") => Some(RemoteAction::LockScreen),
        Some("restart") => Some(RemoteAction::Restart),
        Some("ctrl-alt-del") => Some(RemoteAction::CtrlAltDel),
        Some("block-input") => Some(RemoteAction::BlockInputOn),
        Some("elevate") => Some(RemoteAction::Elevate),
        Some(a) => bail!("--action {a}: use lock, restart, ctrl-alt-del, block-input or elevate"),
    };
    let resolution = match flag(args, "--resolution") {
        None => None,
        Some(r) => Some(
            r.split_once('x')
                .and_then(|(w, h)| Some((w.parse::<u32>().ok()?, h.parse::<u32>().ok()?)))
                .ok_or_else(|| anyhow::anyhow!("--resolution {r}: use WIDTHxHEIGHT, e.g. 1280x720"))?,
        ),
    };
    let mut pending = 0usize;
    let mut canvas: Option<image::RgbaImage> = None;
    let mut frames = 0;
    let mut finish_at: Option<tokio::time::Instant> = None;
    let wait: u64 = flag(args, "--wait").and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(30 + wait);
    let events = h.events;
    loop {
        if tokio::time::Instant::now() > deadline {
            bail!("timed out");
        }
        if pending == 0 && finish_at.is_some_and(|t| tokio::time::Instant::now() > t) {
            if let (Some(path), Some(c)) = (&snapshot, &canvas) {
                c.save(path)?;
                println!("saved {path}");
            }
            h.to_host.send(Msg::Bye("done".into()))?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            return Ok(());
        }
        let ev = match events.try_recv() {
            Ok(e) => e,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            Err(_) => bail!("session ended"),
        };
        match ev {
            controller::Event::Status(s) => println!("{s}"),
            controller::Event::NeedPassword { waiting, error } => {
                if let Some(e) = error {
                    bail!("{e}");
                }
                if !waiting {
                    bail!("enter the other computer's password with --password");
                }
            }
            controller::Event::NeedCode { error } => {
                if let Some(e) = error {
                    bail!("{e}");
                }
                let c = code.take().context("the other computer asks for a code from its authenticator app (--code)")?;
                h.password.send((c, false))?;
            }
            controller::Event::NeedLinuxLogin { error } => {
                if let Some(e) = error {
                    bail!("{e}");
                }
                let u = linux_user.take().context("no desktop runs on the other computer; sign in to an account there with --linux-user (password in TETHER_LINUX_PASSWORD)")?;
                let pw = std::env::var("TETHER_LINUX_PASSWORD").unwrap_or_default();
                h.password.send((format!("{u}\n{pw}"), false))?;
            }
            controller::Event::Perms(p) => println!("permissions changed: {p:?}"),
            controller::Event::Connected { displays, fingerprint, info, perms, session, .. } => {
                if let Some(n) = &note {
                    match session {
                        Some(session) => {
                            core.send(tether_proto::rendezvous::ToServer::Audit(tether_proto::rendezvous::AuditEvent::Note { session, note: n.clone() }));
                            println!("note sent to the audit log");
                        }
                        None => println!("note: a direct (LAN) session has no server record, so the note isn't saved"),
                    }
                }
                println!("connected; host key {fingerprint}; {} display(s); {:?}", displays.len(), info.map(|i| i.hostname));
                let allowed: Vec<&str> = perms.fields().iter().filter(|f| f.2).map(|f| f.0).collect();
                println!("allowed in this session: {}", if allowed.is_empty() { "nothing".to_string() } else { allowed.join(", ") });
                // Send what was asked for anyway: the other computer must refuse it.
                if (mv.is_some() || text.is_some()) && !perms.input {
                    println!("note: mouse and keyboard aren't allowed; the other computer will ignore them");
                }
                if (ls.is_some() || get.is_some() || put.is_some()) && !perms.file_transfer {
                    println!("note: file transfer isn't allowed; the other computer will refuse it");
                }
                for f in &forwards {
                    h.tunnels.send(controller::TunnelCmd::Add(f.clone()))?;
                }
                if !forwards.is_empty() {
                    // Stay connected until the session ends or we're stopped.
                    deadline = tokio::time::Instant::now() + Duration::from_secs(u32::MAX as u64);
                }
                if let Some((x, y)) = mv {
                    h.to_host.send(Msg::MouseMove { x, y })?;
                    h.to_host.send(Msg::MouseButton { button: MouseButton::Left, down: true })?;
                    h.to_host.send(Msg::MouseButton { button: MouseButton::Left, down: false })?;
                }
                if let Some(t) = &text {
                    h.to_host.send(Msg::Text(t.clone()))?;
                }
                if let Some(t) = &clip {
                    h.to_host.send(Msg::Clipboard(t.clone()))?;
                }
                if let Some(t) = &chat {
                    h.to_host.send(Msg::Chat(t.clone()))?;
                }
                if record {
                    h.record.send(true)?;
                }
                if privacy_on {
                    h.to_host.send(Msg::Action(RemoteAction::PrivacyOn))?;
                    pending += 1;
                }
                if let Some(a) = action {
                    h.to_host.send(Msg::Action(a))?;
                    pending += 1;
                }
                if let Some((width, height)) = resolution {
                    h.to_host.send(Msg::SetResolution { display: 0, width, height })?;
                }
                if let Some(c) = &terminal {
                    // Run the command in the other computer's shell, then end it.
                    h.to_host.send(Msg::TermSize { cols: 120, rows: 40 })?;
                    h.to_host.send(Msg::TermData(format!("{c}\rexit\r").into_bytes()))?;
                    pending += 1;
                }
                if let Some(p) = &ls {
                    h.to_host.send(Msg::ListDir { req: 1, path: p.clone() })?;
                    pending += 1;
                }
                if let Some(r) = &get {
                    let local_dir = std::path::PathBuf::from(into.clone().unwrap_or_else(|| ".".into()));
                    h.files.send(controller::FileCmd::Download { xfer: 1, remote: r.clone(), local_dir })?;
                    pending += 1;
                }
                if let Some(l) = &put {
                    let remote_dir = into.clone().context("--put needs --into <folder on the other computer>")?;
                    h.files.send(controller::FileCmd::Upload { xfer: 2, local: l.clone(), remote_dir })?;
                    pending += 1;
                }
            }
            controller::Event::Frame { size, patches, full, .. } => {
                frames += 1;
                let c = canvas.get_or_insert_with(|| image::RgbaImage::new(size.0 as u32, size.1 as u32));
                if c.dimensions() != (size.0 as u32, size.1 as u32) {
                    *c = image::RgbaImage::new(size.0 as u32, size.1 as u32);
                }
                let bytes: usize = patches.iter().map(|p| p.rgba.len()).sum();
                for p in &patches {
                    let img = image::RgbaImage::from_raw(p.w as u32, p.h as u32, p.rgba.clone()).context("patch")?;
                    image::imageops::replace(c, &img, p.x as i64, p.y as i64);
                }
                println!("frame {frames}: {}x{} full={full} patches={} ({} KiB raw)", size.0, size.1, patches.len(), bytes / 1024);
                // Wait a little for follow-up frames (e.g. the effect of test
                // input), counted from the first one: a screen that keeps
                // changing would otherwise never let the session end.
                finish_at.get_or_insert(tokio::time::Instant::now() + Duration::from_millis(1500 + wait * 1000));
            }
            controller::Event::Cursor { .. } | controller::Event::Delay(_) | controller::Event::FollowDisplay(_) => {}
            controller::Event::Resolutions { display, current, list } => {
                let l: Vec<String> = list.iter().map(|(w, h)| format!("{w}x{h}")).collect();
                println!("display {} is {}x{}; can switch to {}", display + 1, current.0, current.1, l.join(", "));
            }
            controller::Event::Term(d) => {
                use std::io::Write;
                let mut out = std::io::stdout();
                out.write_all(&d)?;
                out.flush()?;
            }
            controller::Event::TermExit { code, error } => {
                pending = pending.saturating_sub(1);
                finish_at = Some(tokio::time::Instant::now());
                match error {
                    Some(e) => println!("\nterminal: {e}"),
                    None => println!("\nthe shell ended ({})", code.map_or("no exit code".into(), |c| format!("exit code {c}"))),
                }
            }
            controller::Event::Clipboard(t) => println!("remote clipboard: {t}"),
            controller::Event::Chat(t) => println!("chat: {t}"),
            controller::Event::Fs(m) => {
                pending = pending.saturating_sub(1);
                match m {
                    Msg::DirEntries { path, entries, .. } => {
                        println!("{path}:");
                        for e in entries {
                            println!("  {}{}  {}", e.name, if e.is_dir { "/" } else { "" }, e.size);
                        }
                    }
                    other => println!("{other:?}"),
                }
            }
            controller::Event::Transfer { xfer, file, bytes, done, error } => {
                if done {
                    pending = pending.saturating_sub(1);
                    match error {
                        Some(e) => println!("transfer {xfer} failed: {e}"),
                        None => println!("transfer {xfer} done: {bytes} bytes"),
                    }
                } else {
                    println!("transfer {xfer}: {file} {bytes} bytes");
                }
                finish_at = Some(tokio::time::Instant::now() + Duration::from_millis(500));
                deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            }
            controller::Event::Forward { fwd, bound, error } => match (bound, error) {
                (Some(p), _) => println!("forwarding 127.0.0.1:{p} to {}:{} on the other computer", fwd.host, fwd.port),
                (_, e) => bail!("can't forward port {}: {}", fwd.local_port, e.unwrap_or_default()),
            },
            controller::Event::Tunnels(n) => println!("{n} tunnel connection(s) open"),
            controller::Event::Recording { on, file, error } => match (on, file, error) {
                (_, _, Some(e)) => println!("can't record: {e}"),
                (true, Some(f), _) => println!("recording to {}", f.display()),
                (false, Some(f), _) => println!("recording saved: {}", f.display()),
                _ => {}
            },
            controller::Event::HostRecording(on) => println!("the other computer {} this session", if on { "records" } else { "stopped recording" }),
            controller::Event::Sound { on, error } => match error {
                Some(e) => println!("no sound: {e}"),
                None => println!("sound {}", if on { "on" } else { "off" }),
            },
            controller::Event::Voice { on, error } => match error {
                Some(e) => println!("voice call: {e}"),
                None => println!("voice call {}", if on { "on" } else { "ended" }),
            },
            controller::Event::Privacy { on, error } => {
                pending = pending.saturating_sub(1);
                match error {
                    Some(e) => println!("privacy mode: {e}"),
                    None => println!("privacy mode {}", if on { "on" } else { "off" }),
                }
            }
            controller::Event::ActionDone { action, error } => {
                pending = pending.saturating_sub(1);
                match error {
                    Some(e) => println!("{action:?} failed: {e}"),
                    None => println!("{action:?} done"),
                }
            }
            controller::Event::Printed { file, error } => match error {
                Some(e) => println!("couldn't print a job from the other computer: {e}"),
                None => println!("printed a job from the other computer; copy in {}", file.map(|f| f.display().to_string()).unwrap_or_default()),
            },
            controller::Event::Closed(r) => bail!("closed: {r}"),
        }
    }
}

#[cfg(test)]
mod assign_tests {
    use super::assign_args;
    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

    #[test]
    fn both_spellings() {
        let a = assign_args(&s(&["--token", "tth_x", "--user_name", "ana", "--strategy", "Kiosk", "--device_group_name", "Lab",
            "--address-book", "Office", "--address_book_tag", "a", "--address-book-tag", "b", "--address_book_alias", "Desk", "--note", "n"])).unwrap();
        assert_eq!(a.token, "tth_x");
        assert_eq!(a.user.as_deref(), Some("ana"));
        assert_eq!(a.strategy.as_deref(), Some("Kiosk"));
        assert_eq!(a.device_group.as_deref(), Some("Lab"));
        assert_eq!(a.book.as_deref(), Some("Office"));
        assert_eq!(a.book_tag, vec!["a", "b"]);
        assert_eq!(a.book_alias.as_deref(), Some("Desk"));
        assert_eq!(a.note.as_deref(), Some("n"));
    }

    #[test]
    fn refusals() {
        assert!(assign_args(&s(&["--token", "tth_x", "--bogus", "1"])).is_err());
        assert!(assign_args(&s(&["--token", "tth_x", "--user"])).is_err());
        assert!(assign_args(&s(&["--token", "tth_x", "--address-book-tag", "a"])).is_err());
        if std::env::var("TETHER_TOKEN").is_err() {
            assert!(assign_args(&s(&["--note", "x"])).is_err());
        }
    }
}
