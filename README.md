# Tether

A self-hosted remote desktop, written from scratch in Rust. MIT licensed, no
license keys, no user or device limits. It aims to match RustDesk feature for
feature, including the features RustDesk sells in its Pro plans. No RustDesk
code is used. See [PLAN.md](PLAN.md) for the feature list and the rounds, and
[UNFINISHED.md](UNFINISHED.md) for what is not done or tested yet.

Status: rounds 1 to 3 work. Connect by ID, one-time and permanent passwords,
end-to-end encryption, screen sharing, mouse and keyboard, file transfer,
clipboard, chat, TCP tunnels, LAN direct connections, and a server that runs in
Docker with a web console: users with two-step verification, managed devices,
an audit log, change ID and a REST API.

## Parts

- `tetherd`: the server (rendezvous, relay, web console and REST API) on one
  port, 21800.
- `tether`: the desktop app for macOS, Windows and Linux. The window UI is
  native, built with [GPUI](https://www.gpui.rs) (Apache-2.0), the Rust UI
  framework from the Zed editor. It keeps RustDesk's layout with a Material 3
  look (colors, shapes, type and controls from
  [gpui-kit-material](https://github.com/mizorewww/gpui-kit-material), MIT;
  icons are Material Symbols, Apache-2.0).
- `tether-proto`: the shared protocol (Noise_XX with X25519, ChaCha20-Poly1305
  and BLAKE2s over WebSockets). The server only relays ciphertext.

## Download

Releases are on the [Releases page](https://github.com/p1e2r/tether/releases):

- Windows: `tether-<version>-windows-x86_64-setup.exe` (installer, with an
  uninstaller under Settings › Apps) or the `.zip` with just `tether.exe`.
- macOS: `tether-<version>-macos-aarch64.zip` (Apple silicon) or `-x86_64.zip`
  (Intel). Builds are not notarized yet, so the first time, right-click
  Tether.app and choose Open.
- Linux: `tether-<version>-linux-x86_64.tar.gz`.
- Server: `docker pull ghcr.io/p1e2r/tetherd:latest`, or the
  `tetherd-<version>-linux-x86_64.tar.gz` binary.

`SHA256SUMS.txt` lists a checksum for every file.

## Run the server

```sh
git clone https://github.com/p1e2r/tether && cd tether
docker compose up -d          # or --build to build the image yourself
curl http://localhost:21800/api/health
```

Data (device keys, relay secret) lives in the `tether-data` volume.

Behind HTTPS (a reverse proxy or a Cloudflare tunnel pointing at port 21800),
set `TETHER_PUBLIC_URL` in `compose.yml` to your address, for example
`wss://remote.example.com`, so the relay hands out the right URL. WebSocket
upgrades must be allowed on `/ws/`.

Server settings (environment): `TETHER_BIND` (default `0.0.0.0:21800`),
`TETHER_DATA` (default `/data` in Docker), `TETHER_PUBLIC_URL`,
`TETHER_RELAY_SECRET` (optional; generated and saved if unset),
`TETHER_ADMIN_PASSWORD` (optional; the first admin's password, see below).

## Web console

Open the server's address in a browser, for example `http://localhost:21800/`
(or `https://remote.example.com/` behind HTTPS).

First login: on its first start, with no users yet, the server creates the
user **admin** with a random password. The password is printed once in the
log (`docker compose logs tetherd`) and saved to `initial_admin_password` in
the data folder (`/data` in Docker; readable by the server's user only). Set
`TETHER_ADMIN_PASSWORD` before the first start to choose it instead. Either
way you pick a new password at the first login, and the file is deleted then.
Nobody can become admin just by opening the console first.

- **Devices**: every computer that registered, with ID, name, OS, owner, IP
  address, last seen and version. Rename it or add a note, assign an owner,
  change its ID, disable or delete it.
- **Sessions**: the sessions running now; Disconnect ends one at once.
- **Audit log**: connections, file transfers, tunnels, alarms (wrong
  passwords, login lockouts, disconnected sessions) and console actions, with
  search, dates and CSV export.
- **Users** (admins): add users (they choose their own password at the first
  login), change the role (admin or user), reset a password, turn off a
  user's two-step verification, disable or delete.
- **Account**: change your password, set up two-step verification (any TOTP
  authenticator app; 10 one-time recovery codes), API tokens, and the apps
  logged in to your account.

- **Groups** (admins): user groups and device groups. Every user is in one
  user group and every device in one device group ("Default" to start).
  Move people and devices on their own pages, or tick several on the Users
  or Devices list and move them at once. A user group can let its members
  reach each other's devices.
- **Access** (admins): access rules ("members of Support may reach devices
  in Servers as View only") and control roles, the sets of permissions a
  session gets (Full control, View only, Support without files, or your
  own).
- **Strategies** (admins): named sets of app settings for devices: incoming
  sessions on or off, how sessions are accepted, a permanent password, the
  one-time password's length, logged-in controllers only, direct LAN, ask
  every time, lock the app's settings, highest quality and frame rate,
  what controllers may do, and letting access rules skip the password. Give
  one to a device, a device group, a user group (for its members' devices)
  or make it the server's default; the most specific wins, field by field.
  Online devices get a change at once.
- **Address books**: your own "My address book" and any books shared with
  you. Make a book and share it with users or user groups, read-only or
  read-write. The app shows them under Address book once it's logged in.

Who may connect: the server decides before the device hears of it. Admins
reach every device, owners their own, members of a user group each other's
(if the group allows it), and access rules the rest. Logged-in users without
any of these are refused on managed devices (devices with an owner or in a
device group other than Default). Someone not logged in still gets to the
device's password, unless its strategy needs a login. The device then allows
only what both the control role and its own strategy allow.

A user (not admin) sees only the devices they own and their audit records.
Repeated wrong passwords lock the username for 15 minutes (5 tries) and the
IP address too (20 tries); each lockout is logged as an alarm.

The app logs in under Settings › Account (or `tether login`). The computer is
then managed by that user: it shows up under their devices, and the people it
connects to see the account name in their accept prompt.

## API

A JSON REST API under `/api/`. Make a token under Account › API tokens (it
starts with `tth_` and is shown once) and send it as a bearer token:

```sh
curl -H "Authorization: Bearer tth_..." http://localhost:21800/api/devices
```

A token can do what its user can do (admins see everything, users their own
devices and records).

| Method and path | What it does |
| --- | --- |
| `GET /api/health` | `ok` (no token needed) |
| `GET /api/me` | the token's user |
| `GET /api/devices` | devices, with `online` and the logged-in `account` |
| `GET /api/devices/{id}` | one device |
| `POST /api/devices/{id}` | change it; JSON with any of `alias`, `note`, `owner` (username, `""` for none; admins), `disabled` (true/false), `new_id` |
| `DELETE /api/devices/{id}` | delete it (admins) |
| `GET /api/users` | users (admins) |
| `GET /api/sessions` | sessions running now |
| `POST /api/sessions/{session}/kill` | disconnect one |
| `GET /api/audit` | audit records, newest first; query `category` (`conn`, `file`, `tunnel`, `alarm`, `console`), `q`, `device`, `since`, `until` (Unix seconds), `limit`, `offset` |
| `GET /api/devices/{id}/strategy` | the settings the device gets (all its strategies merged; the password only as `permanent_password_set`) |
| `POST /api/users/{id}` | `{"group": id}` moves a user to a user group (admins) |
| `GET/POST /api/user-groups`, `GET/POST/DELETE /api/user-groups/{id}` | user groups; `name`, `note`, `same_group` (members reach each other's devices), `member_role`, `strategy` (admins) |
| `POST /api/user-groups/{id}/members` | `{"users": [id or name, ...]}` moves them in |
| `GET/POST /api/device-groups`, `GET/POST/DELETE /api/device-groups/{id}` | device groups; `name`, `note`, `strategy` (admins) |
| `POST /api/device-groups/{id}/members` | `{"devices": ["123456789", ...]}` |
| `POST /api/devices/{id}` | also takes `group` and `strategy` (`null` for none; admins) |
| `GET/POST /api/roles`, `GET/POST/DELETE /api/roles/{id}` | control roles; `name`, `perms` (`{"view": true, "input": false, ...}`: view, input, clipboard, file_transfer, tunnel, chat, audio, actions, recording) |
| `GET/POST /api/rules`, `DELETE /api/rules/{id}` | access rules; `user_group`, then `device_group` or `target_user_group`, and `role` |
| `GET/POST /api/strategies`, `GET/POST/DELETE /api/strategies/{id}` | strategies; `name`, `settings` (`allow_incoming`, `accept_mode` password/approve/both, `perms`, `permanent_password`, `otp_length` 0 or 4-16, `require_login`, `allow_direct`, `always_notify`, `lock_settings`, `max_quality`, `max_fps`, `preauthorized`, `record_incoming`). Posting settings replaces them all; leave `permanent_password` out to keep it, `null` to clear it. It is never returned. |
| `GET/POST /api/strategies/default` | `{"strategy": id or null}`, the server's default |
| `GET/POST /api/books`, `GET/POST/DELETE /api/books/{id}` | address books you can see; `{"name"}` makes or renames one |
| `GET/POST /api/books/{id}/entries`, `DELETE /api/books/{id}/entries/{peer}` | entries: `id`, `alias`, `tags`, `note` (needs write access) |
| `GET/POST /api/books/{id}/shares`, `DELETE /api/books/{id}/shares/{share}` | `{"user": name}` or `{"group": id}`, and `"write": true/false` (owner or admin) |
| `POST /api/login` | `{"username", "password", "code"}` gives a device-login token (`tthd_`), the kind the app keeps after `tether login`; answers 401 with `"need_code": true` when the two-step code is missing |

Errors come back as `{"error": "..."}` with a 4xx status.

## Build the app

Needs a recent stable Rust (tested with 1.100; `rustup update stable`).

```sh
cargo build --release -p tether
./target/release/tether
```

Linux build packages (Debian/Ubuntu):

```sh
sudo apt install build-essential pkg-config clang libxkbcommon-dev libxkbcommon-x11-dev \
  libwayland-dev libx11-dev libxcb1-dev libxrandr-dev libxi-dev libxtst-dev \
  libvulkan1 libegl-dev libgbm-dev libdbus-1-dev libpipewire-0.3-dev
```

macOS: the first time you share your screen, allow Tether under System Settings
› Privacy & Security, both **Screen Recording** and **Accessibility** (for
mouse and keyboard).

## Use it

Open the app, then Settings › Network, and enter your server, for example
`ws://192.168.1.10:21800` or `wss://remote.example.com`.

- The Home screen shows this computer's ID and one-time password. The password
  changes after every session.
- To control another computer, type its ID and password and press Connect, or
  View only.
- For unattended access, set a permanent password in Settings.
- Settings › Account logs this computer in to your account on the server
  (username, password and the two-step code if it's on). The account name is
  shown at the bottom left of Home. Change ID (in the ⋮ menu next to the ID,
  or Settings › Account) picks an easier ID: 6 to 16 letters, digits, - or _.

Command line:

```
tether                         open the app
tether host                    share this computer without a window (unattended)
tether set-server <url>        e.g. wss://remote.example.com or ws://192.168.1.10:21800
tether set-password <pw>       permanent password ("" clears it)
tether connect <id> --password <pw> [--snapshot out.png] [--move x,y] [--type text] [--view-only]
tether connect <id> --password <pw> --forward 8080:localhost:80   port forwarding (repeat --forward for more)
tether book [add <id|IP> [--name n] [--tag t] | remove <id> | tag <id> <t,t>]
tether login <user> [--code 123456]   log in to an account (password from TETHER_PASSWORD or a prompt)
tether logout                  log out (the server revokes this computer's login)
tether whoami                  server, this computer's ID and the account
tether change-id <new id>      pick a new ID
tether books [<book> [add <id> [--name n] [--tag t] | remove <id>]]   the server's address books
```

When the server's admin manages this computer with a strategy, Settings shows
a "Managed by your organization" card with what is set, and those controls
(or, with locked settings, all of them) can't be changed here. Once logged
in, the address book has a picker: this computer's own book, "My address
book" on the server and any books shared with you. The first login copies
this computer's address book into "My address book" once.

Run `login`, `logout` and `change-id` while the app isn't open, or use
Settings in the app: the command connects as this computer for a moment.

## Security

Web console: passwords are stored as Argon2id hashes; sessions live on the
server and their cookie is HttpOnly, SameSite=Strict and Secure over HTTPS
(seen from `X-Forwarded-Proto` or Cloudflare's `CF-Visitor`); every form has a
CSRF token; pages are sent with a strict Content-Security-Policy (no inline
scripts) and `X-Frame-Options: DENY`. API tokens, app logins and recovery codes
are stored only as SHA-256 hashes, and a two-step code can't be used twice.

Each computer has an X25519 key. The controller pins the host's key on first
connect and warns if it changes; the key fingerprint is shown in the session
toolbar. Passwords never cross the network: the controller proves it knows the
password with an HMAC bound to the encrypted handshake.

## Code signing policy

Windows builds are to be signed through the SignPath Foundation, once it
accepts the project. Free code signing provided by
[SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

- Only files built by this repository's GitHub Actions release workflow, from
  this repository's own source, are signed.
- Committers and reviewers: [p1e2r](https://github.com/p1e2r)
- Approvers (each signing request): [p1e2r](https://github.com/p1e2r)
- Changes reach `main` only through pull requests.

Privacy: this program will not transfer any information to other networked
systems unless specifically requested by the user or the person installing or
operating it. Tether only talks to the server you set in Settings › Network and
to the computers you connect to.

## Making a release

1. Set the new `version` in the root `Cargo.toml` and merge it to `main`.
2. Tag it: `git tag v0.2.0 && git push origin v0.2.0`.
3. The Release workflow builds every file, publishes the GitHub Release and
   pushes `ghcr.io/p1e2r/tetherd:<version>` and `:latest`.

## License

MIT. See [LICENSE](LICENSE).
