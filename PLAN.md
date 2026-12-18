# Tether plan

Tether is a self-hosted remote desktop, written from scratch in Rust and released
under the MIT license. It aims to match RustDesk feature for feature, including
everything RustDesk sells in its Server Pro plans, with no license keys and no
user or device limits. No RustDesk code is used.

It is built in rounds. Each round ends with a working, tested build.

## Architecture

- **tether-proto**: shared protocol. Noise_XX (X25519, ChaCha20-Poly1305, BLAKE2s)
  end-to-end encryption between the two computers, postcard-encoded messages,
  WebSocket and TCP transports.
- **tetherd**: the server. One HTTP port (default 21800) serves the rendezvous
  service, the relay and (later) the web console and API, so it works behind a
  reverse proxy or a Cloudflare tunnel. SQLite storage. Docker image.
- **tether**: the desktop app for macOS, Windows and Linux, with a small native UI built on GPUI
  (the UI framework from the Zed editor, written in Rust).
  The same app shares its own screen (host) and controls other computers.

The relay only ever sees ciphertext. The controller pins the host's public key,
which it gets from the server, and shows its fingerprint.

## Features

### Core (RustDesk free features)

- [x] Connect by 9-digit ID through the server
- [x] One-time password, refreshed after each session
- [x] Permanent password for unattended access
- [x] End-to-end encryption with key pinning
- [x] Screen sharing (changed-tile JPEG streaming, adaptive flow control)
- [x] Mouse and keyboard control
- [ ] Multiple monitors
- [x] View-only sessions
- [ ] Quality and frame rate settings
- [x] Relay fallback that works through NAT and firewalls
- [x] Direct LAN connections
- [x] LAN discovery
- [x] Wake-on-LAN
- [x] File transfer (browse, upload, download, rename, delete)
- [x] Clipboard sync
- [x] Chat
- [x] TCP tunnels (port forwarding)
- [x] Accept / deny prompt on the host (Settings: password, click to accept, or either)
- [x] Recent sessions and local address book
- [x] Session recording
- [x] Ctrl+Alt+Del, lock screen, restart
- [x] Privacy mode (blank host screen)
- [x] Audio
- [x] Headless host mode and system service install (systemd, launchd, Windows service)

### Pro features (RustDesk paid plans, free here)

- [x] Web console
- [x] Login users (no limit) with 2FA (TOTP)
- [x] Managed devices (no limit)
- [x] Unlimited concurrent connections
- [x] Shared address books synced to clients
- [x] Audit log: connections, file transfers, alarms, console actions
- [x] Change ID
- [x] Access control: users, user groups, device groups, cross-group access
- [x] Control roles (what a technician can do in a session)
- [x] Centralized settings (strategies pushed to devices)
- [x] Distributed relay servers
- [x] OIDC single sign-on
- [x] GitHub sign-in
- [x] LDAP / Active Directory
- [x] Email login verification (SMTP)
- [x] API tokens and REST API
- [x] Custom client generator (branded, pre-configured clients)
- [x] Web client (control a computer from a browser tab)
- [x] WebSocket transport (built in from day one)

## Rounds

Round 1 was tested in a Linux cloud machine: a full session through the Docker
server (screen, mouse, keyboard, wrong password, unknown ID, permanent password,
view-only) and the GPUI window. macOS and Windows builds are not tested yet.


- [x] **Round 1, core**: server in Docker (rendezvous + relay), desktop app with
      connect by ID, one-time and permanent passwords, screen sharing, mouse and
      keyboard, end-to-end encryption.
- [x] **Round 2, everyday tools**: file transfer, clipboard, chat, multi-monitor
      (built, needs a test on real hardware), quality presets (built, needs tuning), direct LAN, accept prompt, address book, LAN discovery,
      Wake-on-LAN, TCP tunnels.
- [x] **Release round, signed builds**: tagged releases built by GitHub
      Actions for Windows, macOS and Linux; a Windows installer with an
      uninstaller; product name and version set in the Windows files; a
      published Docker image for the server; a "Code signing policy" section
      with team roles and a privacy line, as SignPath Foundation asks. Signing
      itself starts once SignPath accepts the project (still to do).
- [x] **Round 3, accounts**: web console, users, 2FA, managed devices, audit log,
      change ID, API tokens. The app logs in to an account (Settings › Account
      or `tether login`), and the console can disconnect live sessions.
- [x] **Round 4, control**: user and device groups, access control, cross-group
      access, control roles, strategies, shared address books. The server
      checks every connection; the app applies the strategy it is sent.
- [x] **Round 5, identity**: OpenID Connect and GitHub sign-in (console, app
      and CLI through the browser), LDAP / Active Directory passwords, SMTP:
      emailed login codes, confirmed email addresses, password reset by email.
- [x] **Round 6, scale and distribution**: distributed relays, custom client
      generator, web client, recording, audio, privacy mode, service install.
- [x] **Web client upgrade**: screens, chat, files and clipboard in the
      browser client.
- [ ] **Round 7, RustDesk only**: drop what RustDesk doesn't have (LDAP group
      mapping and admins group, switching users to LDAP, LDAP auto-create
      switch, preauthorized sessions, a separate chat permission, remote log
      out). Add RustDesk Pro's smaller pieces: invite by email, force logout,
      2FA required per user, log retention, API token scopes, strategy on/off
      and duplicate, incoming-only client, IP/ID whitelist, `--assign`.
- [x] **Round 8, admin and session**: admin roles like RustDesk's, GeoIP
      relay choice, voice call, switch sides, view options, tabs, connection
      notes.
- [ ] **Round 9, media and platform**: NAT punching, video codecs, file and
      image clipboard, terminal, camera, virtual display, Wayland, languages.

The full comparison with RustDesk is in the gap list made for round 7
(`rustdesk-gap.md` in the project files).
