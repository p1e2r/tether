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
- (Done in round 4: groups and access rules now decide who may connect to
  what.)

## Round 4, control

Built:

- [x] User groups and device groups: create, rename, note, delete (console,
      API). Every user is in one user group and every device in one device
      group; new ones start in the built-in "Default" groups, which can't be
      deleted. Move people and devices on their pages or ticked in bulk on
      the Users and Devices lists.
- [x] Access control, decided by the server when a controller asks to
      connect (`ToServer::Connect`), before the device hears of it: admins
      reach everything; owners their own devices; a user group can let its
      members reach each other's devices (switch on the group's page, with a
      control role); access rules let a user group reach a device group or
      the devices of another user group's members. Someone not logged in is
      let through to the device's own password unless the strategy needs a
      login. Logged-in users without a grant are refused on managed devices
      (with an owner or in a device group other than Default); unmanaged
      devices behave as before, password only. Every refusal goes to the
      audit log with its reason, and accepted ones say why they were allowed.
- [x] Control roles: named permission sets (Full control, View only, Support
      without files built in; more can be made). The server sends the role's
      permissions, narrowed by the strategy, in `Incoming`; the host
      intersects them with its own managed settings and enforces them: input
      is dropped, file requests answer "file transfer isn't allowed in this
      session", tunnel and file sessions are refused up front.
- [x] Preauthorized sessions: a strategy can let a logged-in controller that
      passed access control in without the device's password. Off unless a
      strategy turns it on. The host trusts it only from the server's own
      message (never on a LAN direct connection), still shows the session,
      and with "ask every time" someone at the device must click Accept.
- [x] Strategies: named sets of settings (incoming on/off, accept mode,
      permanent password, one-time password length or off, logged-in
      controllers only, direct LAN on/off, ask every time, lock settings,
      highest quality and frame rate, permissions, preauthorized, record).
      Assigned to a device, a device group, a user group (for its members'
      devices) or as the server default; device > device group > user group
      > default, field by field. Pushed to online devices at once
      (`StrategyUpdate`) and sent at registration. The permanent password is
      turned into a verifier on the device and never shown or sent back.
- [x] The app applies them: managed values in Settings with a "Managed by
      your organization" card, locked controls greyed out, the CLI refuses
      `set-password` and `direct-access` when they're managed.
- [x] Shared address books: every user has "My address book"; more books can
      be made and shared with users or user groups, read-only or read-write.
      Entries: ID, name, tags, note (no passwords). Console page and API.
      The app shows them when logged in (a picker above the address book:
      "On this computer", "My address book", shared books), changes them on
      the server when writable, and reloads when the server says a book
      changed. The first time an account is used on a computer, that
      computer's own address book is copied into "My address book" (once),
      and the app says so. `tether books` lists, shows and edits them.
- [x] Group, role, rule, strategy and book changes are console actions in the
      audit log.
- [x] No limit on concurrent sessions (six at once to one host tested; the
      code has no cap).

Tested (Linux, X11 under Xvfb, local server, release builds): a scripted
console and API run (groups, bulk moves, roles, rules, strategies, books,
sharing, non-admins refused on groups, roles, rules, strategies and other
people's books); CLI sessions: refused without a grant, owner, not logged in,
View only role (`--move`/`--type` ignored by the host, `--ls` and `--get`
refused, `--forward` refused), same-group with "Support without files",
strategy precedence, managed permanent password and 8-character one-time
password pushed to a running host, "logged-in only" refused by the server and
by the host on a LAN direct connection, host-side permissions on a direct
connection, direct LAN closed by a strategy, incoming off, preauthorized
without a password, "ask every time" on a host with no window, six sessions
at once, address book copy at first login and sync between two logged-in
computers (pushed to a running one), editing a shared book from the app
window, read-only book in the app.

Not tested yet:

- The quality and frame-rate cap: the host clamps them, but nothing measured
  the frames.
- Preauthorized and "ask every time" with the app window open (only a
  headless host, which refuses, was tried).
- Strategies on macOS and Windows.

Gaps:

- Recording: a strategy can ask for it and the app shows it, but recording
  itself comes in round 6.
- Changing a strategy doesn't end sessions already running; it applies to
  the next one.
- A user group's strategy applies to the devices its members own; a device
  with no owner only gets its device group's or its own.
- Several access rules for the same pair add their permissions together;
  there is no "deny" rule.
- The address book picker isn't remembered between runs (it starts on "My
  address book" when logged in). Notes on entries show in the console and
  `tether books`, not in the app window yet.
- The Strategy struct gained a field (`preauthorized`), which changes the
  wire format: apps and servers from before this round don't understand
  strategies from this one. No release had strategies yet.
- Setting a strategy over the API replaces all of its settings (leave
  `permanent_password` out to keep the password).

## Later rounds (not started)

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
