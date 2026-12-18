//! Checking for a newer release, as RustDesk does: the app asks GitHub for the
//! latest release on start. An installed Windows app can update itself (the
//! installer runs silently, then opens the app again); elsewhere the app
//! offers the download page.
//!
//! Downloads are checked against the release's `SHA256SUMS.txt` before they
//! run. Requests go through the proxy set in Settings, like the server
//! connection.

use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Where releases are published.
pub const REPO: &str = "p1e2r/tether";

/// A published release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// e.g. `0.2.0` (the tag without its `v`).
    pub version: String,
    /// The release's page, for people to download by hand.
    pub page: String,
    /// File names and their download addresses.
    pub assets: Vec<(String, String)>,
}

/// The latest release that isn't a draft or a prerelease.
pub async fn latest() -> Result<Release> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    match get(&url, 1 << 20).await {
        Ok(body) => parse_release(&body),
        Err(e) if e.to_string().ends_with("HTTP 404") => bail!("no release has been published yet"),
        Err(e) => Err(e),
    }
}

/// Whether this app takes updates from the public releases: not a custom
/// client, whose settings and branding come from its own server.
pub fn allowed(cfg: &crate::config::Config) -> bool {
    option_env!("TETHER_BUILTIN_CONFIG").is_none() && cfg.provision_key.is_none() && cfg.provision == Default::default()
}

fn parse_release(body: &[u8]) -> Result<Release> {
    let v: serde_json::Value = serde_json::from_slice(body).context("unexpected answer from GitHub")?;
    let tag = v["tag_name"].as_str().context("the release has no tag")?;
    let page = v["html_url"].as_str().unwrap_or_default();
    if !page.starts_with(&format!("https://github.com/{REPO}/releases/")) {
        bail!("unexpected release page");
    }
    let assets = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| Some((x["name"].as_str()?.to_string(), x["browser_download_url"].as_str()?.to_string())))
                .filter(|(_, url)| url.starts_with(&format!("https://github.com/{REPO}/releases/download/")))
                .collect()
        })
        .unwrap_or_default();
    Ok(Release { version: tag.trim_start_matches('v').to_string(), page: page.to_string(), assets })
}

/// Whether `latest` is a higher version than `current` (`x.y.z`, numbers
/// compared one by one; anything after `-` or `+` is ignored).
pub fn newer(latest: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim_start_matches('v').split(['-', '+']).next().unwrap_or("").split('.').map(|p| p.parse().unwrap_or(0)).collect()
    }
    let (mut a, mut b) = (parts(latest), parts(current));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
}

/// This build's version.
pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The installer of `release` for this computer, when the app can install it
/// by itself: only an installed Windows app.
pub fn installer(release: &Release) -> Option<&(String, String)> {
    if !cfg!(windows) || !installed() {
        return None;
    }
    let name = format!("tether-{}-windows-x86_64-setup.exe", release.version);
    release.assets.iter().find(|(n, _)| *n == name)
}

/// Whether this copy was put here by the Windows installer (its uninstaller
/// sits beside it).
pub fn installed() -> bool {
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("uninstall.exe").exists())).unwrap_or(false)
}

/// Whether this copy was installed for everyone (in Program Files), so the
/// installer needs administrator rights.
fn installed_for_everyone() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    ["ProgramFiles", "ProgramW6432"]
        .iter()
        .filter_map(|k| std::env::var_os(k))
        .any(|pf| exe.starts_with(std::path::Path::new(&pf)))
}

/// Download the installer, check it against the release's checksums, and run
/// it silently. The installer opens the app again when it's done, so the
/// caller quits right after.
pub async fn install(release: &Release) -> Result<()> {
    let (name, url) = installer(release).context("this copy can't update itself; download the new version instead")?;
    let sums_url = release.assets.iter().find(|(n, _)| n == "SHA256SUMS.txt").map(|(_, u)| u.clone()).context("the release has no checksums")?;
    let sums = String::from_utf8(get(&sums_url, 1 << 16).await?).context("bad checksums file")?;
    let want = sums
        .lines()
        .find_map(|l| {
            let (h, n) = l.split_once(char::is_whitespace)?;
            (n.trim().trim_start_matches('*') == name).then(|| h.to_ascii_lowercase())
        })
        .context("the checksums don't list the installer")?;
    let data = get(url, 512 << 20).await?;
    let have = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(&data))
    };
    if have != want {
        bail!("the download doesn't match the release's checksum");
    }
    let dir = std::env::temp_dir().join(format!("tether-update-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    std::fs::write(&path, &data)?;
    let mut args = vec!["/S".to_string()];
    if installed_for_everyone() {
        args.push("/ALLUSERS".into());
    }
    run_installer(&path, &args)
}

#[cfg(windows)]
fn run_installer(path: &std::path::Path, args: &[String]) -> Result<()> {
    // The installer asks for administrator rights itself (a UAC prompt) when
    // the app was installed for everyone.
    if args.iter().any(|a| a == "/ALLUSERS") {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let file = wide(path.as_os_str());
        let params = wide(std::ffi::OsStr::new(&args.join(" ")));
        let verb = wide(std::ffi::OsStr::new("runas"));
        let r = unsafe {
            windows::Win32::UI::Shell::ShellExecuteW(None, PCWSTR(verb.as_ptr()), PCWSTR(file.as_ptr()), PCWSTR(params.as_ptr()), PCWSTR::null(), windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL)
        };
        if r.0 as isize <= 32 {
            bail!("the installer didn't start (administrator rights were refused?)");
        }
        return Ok(());
    }
    std::process::Command::new(path).args(args).spawn().map(drop).map_err(|e| anyhow!("the installer didn't start: {e}"))
}

#[cfg(not(windows))]
fn run_installer(_: &std::path::Path, _: &[String]) -> Result<()> {
    bail!("only the Windows app updates itself")
}

// --- HTTPS ---------------------------------------------------------------------

/// GET an https:// address and return the body (redirects followed, at most
/// `limit` bytes).
pub async fn get(url: &str, limit: usize) -> Result<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let r = tokio::time::timeout(Duration::from_secs(120), get_once(&url, limit)).await.context("the download timed out")??;
        match r {
            Answer::Body(b) => return Ok(b),
            Answer::Redirect(to) => url = to,
        }
    }
    bail!("too many redirects")
}

enum Answer {
    Body(Vec<u8>),
    Redirect(String),
}

fn split_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url.strip_prefix("https://").context("only https:// addresses")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.is_empty() {
        bail!("bad address");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().context("bad port")?),
        None => (authority, 443),
    };
    Ok((host.to_string(), port, path.to_string()))
}

// ring has no post-quantum key exchange; this only fetches public files.
#[allow(deprecated)]
async fn get_once(url: &str, limit: usize) -> Result<Answer> {
    let (host, port, path) = split_url(url)?;
    let tcp = tether_proto::transport::tcp_connect(&host, port).await?;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // A company proxy that inspects TLS has its own root: the usual variable
    // names a PEM file with it.
    if let Some(file) = std::env::var_os("SSL_CERT_FILE") {
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        if let Ok(certs) = CertificateDer::pem_file_iter(&file) {
            roots.add_parsable_certificates(certs.flatten());
        }
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.clone()).context("bad host name")?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp).await.with_context(|| format!("TLS with {host}"))?;
    request(&mut tls, &host, &path, limit, url).await
}

async fn request<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, host: &str, path: &str, limit: usize, url: &str) -> Result<Answer> {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tether-updater/{}\r\nAccept: application/vnd.github+json, application/octet-stream, */*\r\nConnection: close\r\n\r\n",
        current()
    );
    s.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    // Headers, then the body; read until the server closes (Connection: close).
    let mut buf = [0u8; 16384];
    loop {
        let n = match s.read(&mut buf).await {
            Ok(n) => n,
            // Servers often skip TLS close_notify; what was read counts.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > limit + 65536 {
            bail!("the answer is too big");
        }
    }
    parse_response(&raw, limit, url)
}

fn parse_response(raw: &[u8], limit: usize, url: &str) -> Result<Answer> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").context("bad answer")?;
    let head = std::str::from_utf8(&raw[..end]).context("bad answer")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).context("bad answer")?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let header = |k: &str| headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.as_str());
    if (300..400).contains(&status) {
        let to = header("location").context("redirect without an address")?;
        let to = if to.starts_with('/') {
            let (host, port, _) = split_url(url)?;
            format!("https://{host}{}{to}", if port == 443 { String::new() } else { format!(":{port}") })
        } else {
            to.to_string()
        };
        if !to.starts_with("https://") {
            bail!("redirected away from https");
        }
        return Ok(Answer::Redirect(to));
    }
    if status != 200 {
        bail!("{url}: HTTP {status}");
    }
    let mut body = raw[end + 4..].to_vec();
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        body = unchunk(&body)?;
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if body.len() < len {
            bail!("the download stopped early");
        }
        body.truncate(len);
    }
    if body.len() > limit {
        bail!("the answer is too big");
    }
    Ok(Answer::Body(body))
}

fn unchunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("bad chunk"))?;
        let size = std::str::from_utf8(&b[..eol])?.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size, 16).context("bad chunk size")?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 {
            bail!("the download stopped early");
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("v1.0", "0.9.9"));
        assert!(newer("0.1.10", "0.1.9"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0-rc1", "0.1.0"));
        assert!(!newer("0.0.9", "0.1.0"));
    }

    #[test]
    fn releases() {
        let body = serde_json::json!({
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/p1e2r/tether/releases/tag/v0.2.0",
            "assets": [
                {"name": "tether-0.2.0-windows-x86_64-setup.exe", "browser_download_url": "https://github.com/p1e2r/tether/releases/download/v0.2.0/tether-0.2.0-windows-x86_64-setup.exe"},
                {"name": "evil.exe", "browser_download_url": "https://example.com/evil.exe"}
            ]
        });
        let r = parse_release(body.to_string().as_bytes()).unwrap();
        assert_eq!(r.version, "0.2.0");
        assert_eq!(r.assets.len(), 1, "files hosted elsewhere are ignored");
        let bad = serde_json::json!({"tag_name": "v9", "html_url": "https://example.com/x", "assets": []});
        assert!(parse_release(bad.to_string().as_bytes()).is_err());
    }

    #[test]
    fn answers() {
        let ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert!(matches!(parse_response(ok, 100, "https://a/").unwrap(), Answer::Body(b) if b == b"hello world"));
        let sized = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert!(matches!(parse_response(sized, 100, "https://a/").unwrap(), Answer::Body(b) if b == b"abc"));
        let moved = b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n";
        assert!(matches!(parse_response(moved, 100, "https://h.example/x").unwrap(), Answer::Redirect(u) if u == "https://h.example/next"));
        let plain = b"HTTP/1.1 302 Found\r\nLocation: http://h/x\r\n\r\n";
        assert!(parse_response(plain, 100, "https://h/").is_err());
        assert!(parse_response(b"HTTP/1.1 404 Not Found\r\n\r\n", 100, "https://h/").is_err());
        assert!(parse_response(sized, 2, "https://h/").is_err());
    }

    /// Talks to GitHub; run with `cargo test -p tether -- --ignored latest_release`.
    #[test]
    #[ignore]
    fn latest_release() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        if let Some(p) = std::env::var("TETHER_TEST_HTTP_PROXY").ok() {
            tether_proto::transport::set_proxy(Some(tether_proto::transport::Proxy { kind: tether_proto::transport::ProxyKind::Http, addr: p, user: String::new(), pass: String::new() }));
        }
        match rt.block_on(latest()) {
            Ok(r) => println!("{r:?}"),
            Err(e) => println!("{e:#}"),
        }
    }
}
