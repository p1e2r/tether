//! Signing in to the server's account with a single sign-on provider: the
//! server starts a browser sign-in for this device, the app opens the page
//! in the system browser and asks the server how it's going until the
//! person has signed in there (or gave up).

use crate::core::Core;
use anyhow::{anyhow, Result};
use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tether_proto::rendezvous::{FromServer, LoginResult, SsoBegin, SsoButton, ToServer};
use tokio::sync::oneshot;

/// How often the app asks whether the browser sign-in is done.
pub const POLL_EVERY: Duration = Duration::from_secs(2);

impl Core {
    /// Send a request and wait for its answer (`SsoProviders`, `SsoStarted`, `SsoPolled`).
    async fn sso_call(&self, make: impl FnOnce(u32) -> ToServer) -> Result<FromServer> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.sso_reqs.lock().unwrap().insert(req, tx);
        let sent = match self.to_server.lock().unwrap().as_ref() {
            Some(s) => s.send(make(req)).is_ok(),
            None => false,
        };
        if !sent {
            self.sso_reqs.lock().unwrap().remove(&req);
            return Err(anyhow!("not connected to the server"));
        }
        match tokio::time::timeout(Duration::from_secs(20), rx).await {
            Ok(Ok(r)) => Ok(r),
            _ => {
                self.sso_reqs.lock().unwrap().remove(&req);
                Err(anyhow!("the server did not answer"))
            }
        }
    }

    pub(crate) fn sso_answer(&self, req: u32, m: FromServer) {
        if let Some(tx) = self.sso_reqs.lock().unwrap().remove(&req) {
            let _ = tx.send(m);
        }
    }

    /// `tether assign`: file this computer under a user, strategy, device
    /// group and address book with an admin's API token.
    pub async fn assign(&self, a: tether_proto::rendezvous::Assign) -> Result<String> {
        match self.sso_call(|req| ToServer::Assign { req, assign: a }).await? {
            FromServer::Assigned { result, .. } => result.map_err(|e| anyhow!(e)),
            _ => Err(anyhow!("unexpected answer")),
        }
    }

    /// The server's "Sign in with ..." buttons.
    pub async fn sso_providers(&self) -> Result<Vec<SsoButton>> {
        match self.sso_call(|req| ToServer::SsoProviders { req }).await? {
            FromServer::SsoProviders { providers, .. } => Ok(providers),
            _ => Err(anyhow!("unexpected answer")),
        }
    }

    /// Ask the server to start a browser sign-in with `provider`.
    pub async fn sso_start(&self, provider: &str) -> Result<SsoBegin> {
        match self.sso_call(|req| ToServer::SsoStart { req, provider: provider.to_string() }).await? {
            FromServer::SsoStarted { result, .. } => result.map_err(|e| anyhow!(e)),
            _ => Err(anyhow!("unexpected answer")),
        }
    }

    /// `None` while the browser sign-in is still going. On success the
    /// device-login token is kept, like a password login.
    pub async fn sso_poll(self: &Arc<Self>, poll: &str) -> Result<Option<LoginResult>> {
        let r = match self.sso_call(|req| ToServer::SsoPoll { req, poll: poll.to_string() }).await? {
            FromServer::SsoPolled { result, .. } => result,
            _ => return Err(anyhow!("unexpected answer")),
        };
        if let Some(r) = &r {
            self.logged_in(r);
        }
        Ok(r)
    }

    /// Wait for a browser sign-in to end (or `cancel` to say stop).
    pub async fn sso_wait(self: &Arc<Self>, begin: &SsoBegin, cancel: impl Fn() -> bool) -> Result<LoginResult> {
        let until = std::time::Instant::now() + Duration::from_secs(begin.expires_in as u64 + 10);
        loop {
            if cancel() {
                return Ok(LoginResult::Failed("Cancelled".into()));
            }
            if std::time::Instant::now() > until {
                return Ok(LoginResult::Failed("The sign-in took too long. Try again.".into()));
            }
            match self.sso_poll(&begin.poll).await {
                Ok(Some(r)) => return Ok(r),
                Ok(None) => {}
                // The connection may come back; keep asking until it expires.
                Err(e) => tracing::debug!("sso poll: {e}"),
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    }
}

/// Open `url` in the system browser. `TETHER_BROWSER` (a command that gets
/// the URL as its argument; for tests) or `BROWSER` win over the system's
/// default (xdg-open, open, or the Windows URL handler).
pub fn open_browser(url: &str) -> Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(anyhow!("not a web address"));
    }
    let custom = ["TETHER_BROWSER", "BROWSER"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));
    let mut cmd = if let Some(c) = custom {
        let mut parts = c.split_whitespace();
        let mut cmd = std::process::Command::new(parts.next().unwrap_or_default());
        cmd.args(parts);
        cmd
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else {
        std::process::Command::new("xdg-open")
    };
    cmd.arg(url).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().map_err(|e| anyhow!("couldn't open the browser: {e}"))?;
    // Don't leave a zombie behind.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}
