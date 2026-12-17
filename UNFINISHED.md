# Unfinished

What isn't done or tested yet. Kept current as work lands; see PLAN.md for the
full feature list and rounds.

## Not tested yet

- macOS and Windows builds. Everything so far was built and tested on Linux
  (X11, in a cloud machine). The Mac and Windows code paths compile in theory
  but have never run.
- Wayland screen capture and input (only X11 was tested).
- Multiple monitors: the screen picker is built but was only seen with one
  display.
- Quality presets (Fast, Balanced, Best): built, not tuned on a real network.
- Ctrl+Alt+Del button: sends the keys, not tested against a real login screen.
- HTTPS / `wss://` behind a reverse proxy or Cloudflare tunnel: supported by
  `TETHER_PUBLIC_URL`, not tested end to end.

## Round 2, in progress

- [x] Clipboard sync (text), both ways
- [x] Chat (the person at the other computer replies from Home)
- [x] File transfer: browse both computers, send and get files and folders,
      new folder, delete, cancel
- [x] Direct LAN connections (by IP, port 21801, off by default), LAN
      discovery (Discovered tab), Wake-on-LAN
- [x] Accept / deny prompt on the host, and the password asked inside the
      session (3 tries)
- [x] Window rebuilt to match RustDesk's layout and colors, light and dark
- [x] Connection window on the host: accept, live permissions, chat,
      disconnect
- [x] Address book with tags, kept on this computer (`tether book` on the
      command line too). Sharing it through the server comes with accounts.
- [x] TCP tunnels (port forwarding): "TCP tunneling" in the connect menu or a
      peer's menu opens a Port Forward window; `tether connect <id> --forward
      8080:localhost:80` on the command line

## Round 3, accounts

Built:

- [x] Users in SQLite (Argon2id passwords), roles admin and user, disable,
      delete. The first admin gets a random password (log and
      `initial_admin_password`, mode 0600) or `TETHER_ADMIN_PASSWORD`, and
      must change it at the first login. No API or app token is handed out
      before that change.
- [x] Two-step verification (TOTP): QR code (SVG) and key, confirm with a
      code, codes can't be reused, 10 hashed recovery codes, admin reset.
- [x] Login lockout per user (5 failures in 15 minutes) and per IP address
      (20), logged as alarms.
- [x] Web console at `/`: Devices, Sessions (Disconnect), Audit log
      (Connections, Files, Tunnels, Alarms, Console; filters, CSV), Users,
      My account. Server-rendered (maud), Material 3 light and dark, one small
      script file. Server-side sessions, CSRF on every form, strict CSP.
- [x] API tokens (`tth_`, SHA-256 hashed, optional expiry, revocable) and a
      REST API (README, "API").
- [x] App login: Settings › Account and `tether login/logout/whoami`. The
      device is bound to the account; the controller's account name is shown
      in the host's accept prompt and connection window.
- [x] Change ID from the app (Settings › Account, the ⋮ menu by the ID,
      `tether change-id`) and from the console or API, rate-limited and
      audited; an online device gets its new ID at once.
- [x] Audit: connection requests (accepted, rejected, denied, offline, no
      answer), session start and end with duration, files, tunnels, alarms,
      console actions.
- [x] Disconnect from the console: the host closes that session and logs it.

Tested (Linux, X11 under Xvfb, local server): everything above, by a scripted
run against the server (first admin, forced change, CSRF refusal, users, 2FA
with replay and recovery codes, API token, lockout, headers, CSV) and by hand
in the app (log in with a 2FA code, log out, change ID including a taken one,
accept prompt with the account name, Disconnect from the console).

Not tested yet:

- The console behind a real HTTPS proxy or Cloudflare tunnel (the Secure
  cookie flag was only checked with a faked `X-Forwarded-Proto`).
- The console in Chrome, Firefox and Safari (screenshots were taken with
  WebKitGTK).
- The app's account features on macOS and Windows.

Gaps:

- No email: a user who forgets their password needs an admin to reset it.
- Admins can't see or revoke another user's API tokens or app logins from the
  console (disabling the user stops them all).
- The API has no endpoints to create users or tokens; that is console only.
- `tether login`, `logout` and `change-id` connect as this computer for a
  moment. While the app or `tether host` is running with the same settings
  folder they briefly take over its server connection, and the running app
  may later save its settings over the new login. Use the app's Settings
  while it's open.
- Console times are shown in UTC.
- Lockout and rate-limit counters live in memory, so a server restart clears
  them.
- A disabled device is refused when it registers, but it can still reach other
  computers over the LAN direct connection, which doesn't use the server.
- Users, groups and per-device access rules (who may connect to what) come in
  round 4; today any logged-in user can still connect to any device whose
  password they have, as before.

## Later rounds (not started)

- Round 4, control: user and device groups, access control, cross-group
  access, control roles, strategies, shared address books.
- Round 5, identity: OIDC, GitHub sign-in, LDAP, email verification.
- Round 6, scale and distribution: distributed relays, custom client
  generator, web client, session recording, audio, privacy mode, system
  service install.

## Known gaps

- The Docker image isn't published to a registry yet; `docker compose up
  --build` builds it locally.
- The host can't run as a system service yet (no login-screen access).
- File manager: no rename button yet (the protocol supports it), no "show
  hidden files" switch (dot files are hidden), no drag and drop, no resume of
  a broken transfer, and it doesn't ask before overwriting (it keeps both by
  naming the new copy "name (1)").
- A headless host (`tether host`) logs chat messages but can't reply.
- A headless host (`tether host`) has no window, so it only takes passwords, never "click to accept".
- Image clipboard and file clipboard (copy a file, paste on the other side)
  aren't planned for round 2; text only.
- The logo is a placeholder (the word "tether") until there's a real one.
- Peer cards: no online/offline dot yet, and the OS icon only shows after a
  first connection.
- The address book lives on one computer for now. Syncing it between your
  computers and sharing it with a team comes in round 4.
- Port forwarding: the list of forwards isn't saved, so you add them again
  each session. TCP only, no UDP.
- Anyone the host lets open a tunnel can reach any address and port the host
  can reach, as in RustDesk. There's no list of allowed targets yet; the
  host's "TCP tunnel" switch in the connection window turns it off for that
  session.
- Text boxes have no cursor you can move: you type and delete at the end,
  and Ctrl/Cmd+A selects everything.
- `tether direct-access on|off` changes the saved setting, but a `tether host`
  that is already running keeps its old setting until it restarts. The
  toggle in Settings → Network takes effect at once.
- Wake-on-LAN only knows a computer's network card after it has been seen on
  the Discovered tab once, and it only reaches the same network (no relay
  through the server yet).
- Settings → Account is a placeholder until round 3 (accounts).
- "Remember password" for a computer isn't there yet; you type it each time
  unless the other side clicks Accept.
- The audio and recording permissions exist in the protocol but do nothing yet.

## Material 3 look

The windows use the Material 3 Baseline colors, shapes and type scale, and
gpui-kit-material's buttons, icon buttons, radios, checkboxes and input chips.
What's still not Material, or rough:

- Text boxes, menus, dialogs, tabs and the toast are tether's own widgets
  restyled to look Material, not the kit's. The kit's text field has no
  Submit event, secret field with a reveal button or big ID field; its menus,
  dialogs and snackbar need the kit's Root and overlay system, which the app
  doesn't use yet.
- Roboto isn't bundled, so text falls back to the system font (DejaVu Sans on
  the Linux test machine). Bundling Roboto (Apache-2.0) would make the type
  match the Material spec.
- Only the Baseline (purple) scheme; no dynamic color or scheme picker yet.
- No state animations (ripples, sliding tab indicator); hover and press are
  flat state layers.
- Peer card colors are RustDesk's (a hash of the ID at half opacity), not
  Material tonal colors, so in light mode the white icon on a pale card has
  low contrast.
- The window's rem size is now 14px (the kit's base) instead of 16px, so the
  spacing is a little tighter than before.
- gpui-kit-material is pre-release (0.7); a newer version may change names.
- In the file manager, Send / Receive moved up to the pane's title row so the
  path box has room next to the kit's 32px icon buttons.

## Release round

Built: CI on every pull request (build and test on Linux, macOS and Windows,
plus the server image), a Release workflow for `v*` tags (Linux tar.gz, macOS
Tether.app zips for Apple silicon and Intel, Windows installer and zip, server
binary, SHA256SUMS, GitHub Release, `ghcr.io/p1e2r/tetherd`), the Windows
version resource (product name Tether and the version), and the README's code
signing policy.

Still open:

- No release has been tagged yet, so the Release and Docker publish steps have
  only been checked as far as a pull request can (builds, no publishing).
- Code signing waits for SignPath Foundation to accept the project; the
  workflow then needs a signing step and the SignPath secrets.
- macOS builds are not signed or notarized (needs an Apple Developer account),
  so the first launch needs right-click › Open.
- No app icon yet ("logo later"): the installer, .exe and Tether.app use the
  default icons.
- The server image is built for x86_64 only, not arm64.
- The first image pushed to ghcr.io may start out private; if so, set the
  `tetherd` package to public under the GitHub profile's Packages tab.
- Linux ships as a tar.gz only (no .deb, AppImage or Flatpak).
- The installer is made with Inno Setup, a free build tool (not Rust, and not
  shipped inside the app). It doesn't install a background service yet; that
  is round 6.
