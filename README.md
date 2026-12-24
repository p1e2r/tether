<h1 align="center">tether</h1>

<p align="center">
  <b>A free, self-hosted remote desktop written in Rust: a RustDesk alternative
  with the Server Pro features built in and no license keys.</b><br>
  For people and teams who want to reach their own computers through their own
  server, with a web console, accounts and single sign-on, under the MIT license.
</p>

<p align="center">
  <a href="https://github.com/p1e2r/tether/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/p1e2r/tether/ci.yml?branch=main&label=CI"></a>
  <a href="https://github.com/p1e2r/tether/blob/main/LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/p1e2r/tether"></a>
  <a href="https://github.com/p1e2r/tether/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/p1e2r/tether?include_prereleases"></a>
  <a href="https://crates.io/crates/tether-desktop"><img alt="tether-desktop on crates.io" src="https://img.shields.io/crates/v/tether-desktop?label=crates.io%20app"></a>
  <a href="https://crates.io/crates/tetherd"><img alt="tetherd on crates.io" src="https://img.shields.io/crates/v/tetherd?label=crates.io%20server"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-dea584?logo=rust">
  <img alt="Linux, macOS, Windows" src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-6750a4">
  <a href="https://github.com/p1e2r/tether/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/p1e2r/tether?style=social"></a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/p1e2r/tether/main/docs/screenshots/tour.gif" width="800"
       alt="Tether: connect by ID, control the screen, send files, the web console's devices and audit log, and the web client">
</p>

## Quickstart

Start the server with Docker:

```sh
git clone https://github.com/p1e2r/tether && cd tether
docker compose up -d --build
docker compose logs tetherd | grep password   # the web console's first admin password
```

Then open <http://localhost:21800> for the web console, and install the app on
each computer from the [Releases page](https://github.com/p1e2r/tether/releases)
(or [build it](#build-the-app) until the first release is out). In the app,
set the server under Settings › Network, then connect to another computer by
its ID and password.

## Why tether

- **Everything in one free server.** The features RustDesk sells in Server Pro
  (web console, users and groups, access control, audit log, single sign-on,
  LDAP, shared address books, custom clients, a web client, relay servers) are
  part of the one MIT-licensed server, with no user or device limits.
- **End-to-end encrypted.** Noise_XX with X25519 and ChaCha20-Poly1305; the
  server and relays only pass ciphertext.
- **Native app.** The desktop app is Rust with a [GPUI](https://www.gpui.rs)
  window: RustDesk's layout with a Material 3 look.
- **Written from scratch.** No RustDesk code, so nothing from its AGPL license
  carries over.

| | tether | RustDesk (open source) | RustDesk Server Pro |
|---|---|---|---|
| License | MIT | AGPL-3.0 | Paid license |
| Price | Free | Free | Paid plans |
| Self-hosted server | Yes | Yes | Yes |
| Web console, users, 2FA, audit log | Yes | No | Yes |
| Groups, access control, shared address books | Yes | No | Yes |
| OIDC, GitHub sign-in, LDAP | Yes | No | Yes |
| Custom client generator, web client | Yes | No | Yes |
| Maturity | Early, not released yet | Mature | Mature |

Tether is young. The Linux build is tested end to end; the macOS and Windows
builds pass CI but haven't been tried on real machines yet. See
[UNFINISHED.md](https://github.com/p1e2r/tether/blob/main/UNFINISHED.md) for what isn't done or tested, and
[PLAN.md](https://github.com/p1e2r/tether/blob/main/PLAN.md) for the full feature list.

## Features

Connect by ID, one-time and permanent passwords, end-to-end encryption, screen
sharing, mouse and keyboard, file transfer, clipboard, chat, TCP tunnels, LAN
direct connections, and a server that runs in Docker with a web console: users
with two-step verification, managed devices, an audit log, change ID and a REST
API; groups, access control and strategies; single sign-on, LDAP and email;
recording, sound and privacy mode; relay servers, custom clients and a web
client.

## Parts

- `tetherd`: the server (rendezvous, relay, web console and REST API) on one
  port, 21800.
- `tether`: the desktop app for macOS, Windows and Linux. The window UI is
  native, built with [GPUI](https://www.gpui.rs) (Apache-2.0), the Rust UI
  framework from the Zed editor. It keeps RustDesk's layout with a Material 3
  look (colors, shapes, type and controls from
  [gpui-kit-material](https://github.com/mizorewww/gpui-kit-material), MIT;
  icons are Material Symbols, Apache-2.0).
- `tether-web`: the web client, the same protocol compiled to WebAssembly;
  `tetherd` serves it at `/web/`.
- `tether-proto`: the shared protocol (Noise_XX with X25519, ChaCha20-Poly1305
  and BLAKE2s over WebSockets). The server only relays ciphertext.

## Download

Releases are on the [Releases page](https://github.com/p1e2r/tether/releases):

- Windows: `tether-<version>-windows-x86_64-setup.exe` (installer, with an
  uninstaller under Settings › Apps) or the `.zip` with just `tether.exe`.
  Install just for you, or for everyone with the service for unattended
  access. `/S` installs without a window; add `/ALLUSERS`, `/DESKTOP` or
  `/SERVICE` (as administrator) and `/D=folder` as needed.
  For deploying to many computers there is also
  `tether-<version>-windows-x86_64.msi`, which installs for everyone with the
  service (`msiexec /i tether-<version>-windows-x86_64.msi /qn`; add
  `SERVICE=0` to leave the service out, `DESKTOPSHORTCUT=1` for a desktop
  shortcut).
- macOS: `tether-<version>-macos-aarch64.dmg` (Apple silicon) or
  `-x86_64.dmg` (Intel); open it and drag Tether to Applications. The same
  app also comes as a `.zip`. Builds are not notarized yet, so the first
  time, right-click Tether.app and choose Open.
- Linux: `tether_<version>_amd64.deb` for Debian and Ubuntu
  (`sudo apt install ./tether_<version>_amd64.deb`, which also installs what
  it needs), `tether-<version>-1.x86_64.rpm` for Fedora, RHEL and openSUSE
  (`sudo dnf install ./tether-<version>-1.x86_64.rpm`),
  `tether-<version>-linux-x86_64.AppImage` for any distribution (make it
  executable and run it), or `tether-<version>-linux-x86_64.tar.gz`.
- Server: `docker pull ghcr.io/p1e2r/tetherd:latest`, or the
  `tetherd-<version>-linux-x86_64.tar.gz` binary.

`SHA256SUMS.txt` lists a checksum for every file.

With Rust installed, both can also come from [crates.io](https://crates.io)
(the app's crate is named `tether-desktop`, because `tether` was taken; the
program is still `tether`):

```sh
cargo install tether-desktop   # the app (Linux needs the build packages under "Build the app")
cargo install tetherd          # the server
```

The server built this way has no web client files; take the `web` folder from
the `tetherd-<version>-linux-x86_64.tar.gz` release file, or build it with
`cargo xtask web <folder>`, and point `TETHER_WEB_DIR` at it.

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

The server takes the client's address (for the blocklist, rate limits, the
audit log and hosts' IP whitelists) from the connection itself. It believes
the proxy's `CF-Connecting-IP`, `X-Real-IP` or `X-Forwarded-For` header only
when the connection comes from a trusted proxy: by default one on the same
computer (127.0.0.0/8 and ::1). A proxy or tunnel on another machine, or in
another container, must be listed in `TETHER_TRUSTED_PROXIES`, and it must set
or overwrite that header itself (nginx: `proxy_set_header X-Real-IP
$remote_addr;`), never pass on one the client sent. In Docker the proxy on the
host usually reaches the container from the Docker network's gateway (for
example 172.17.0.1); `docker network inspect` shows it. Without that, every
client looks like the proxy's address and they share its rate limits.

Server settings (environment): `TETHER_BIND` (default `0.0.0.0:21800`),
`TETHER_DATA` (default `/data` in Docker), `TETHER_PUBLIC_URL`,
`TETHER_RELAY_SECRET` (optional; generated and saved if unset),
`TETHER_ADMIN_PASSWORD` (optional; the first admin's password, see below),
`TETHER_CLIENT_DIR` (custom clients' release files, default `<data>/clients`),
`TETHER_WEB_DIR` (the web client's files; the Docker image and the release
download have them, see [Web client](#web-client)). A relay node takes
`TETHER_MODE=relay` (or the `relay` argument), `TETHER_SERVER` and
`TETHER_RELAY_KEY`, see [Relay servers](#relay-servers).

| Variable | What it does |
| --- | --- |
| `TETHER_RELAY_TOTAL_MBPS` | Bandwidth limit for everything this relay carries, in Mbit/s (main server or relay node; 0 or unset: none). Wins over Settings › Relays. |
| `TETHER_RELAY_SESSION_MBPS` | Bandwidth limit per relayed session (both directions together), in Mbit/s. Wins over Settings › Relays. |
| `TETHER_BLOCKLIST` | A text file of IP addresses and ranges to refuse (`203.0.113.7`, `198.51.100.0/24`, `2001:db8::/32`, one a line, `#` comments). The rendezvous, the relay and the STUN port drop them. Read again within 10 seconds of a change. Works on relay nodes too. |
| `TETHER_TRUSTED_PROXIES` | Reverse proxies whose client-address headers are believed: IP addresses and ranges, comma-separated (`192.0.2.10, 10.0.0.0/8`), or `none`. Default: this computer only (`127.0.0.0/8, ::1`). Setting it replaces the default. Works on relay nodes too. See [Run the server](#run-the-server). |
| `TETHER_ALWAYS_USE_RELAY` | `Y`: never help two devices connect directly (no STUN port, no addresses, no hole punching), so every session goes through a relay. Direct LAN connections the apps make on their own are a strategy setting ("direct LAN"). |

Server commands (like RustDesk's `rustdesk-utils`). They work on the data
folder (`TETHER_DATA`) without starting the server, and can run while it
runs; in Docker, `docker compose exec tetherd tetherd doctor`. Each change
goes in the audit log.

- `tetherd set-password <user> [password]`: set a user's password and end
  their console sessions. Without a password, a random one is made and
  printed, and they choose their own at the next login; `-` reads it from
  stdin (a password typed on the command line stays in the shell history).
  Not for LDAP users.
- `tetherd reset-2fa <user>`: turn off the user's authenticator and its
  recovery codes (if two-step verification is required for them, they set
  it up again at the next login).
- `tetherd reset-email-verification <user>`: turn off the user's emailed
  login codes (says so when the server requires them for everyone).
- `tetherd genkeypair`: print a new key pair for signing custom clients'
  settings (put the secret in `<data>/provision_key` before the first start
  to use it). `tetherd validatekeypair [secret [public]]` checks the stored
  `provision_key` (or the given pair) and prints its public key and
  fingerprint.
- `tetherd doctor`: checks the data folder is writable, the database opens
  and passes SQLite's integrity check, there's an admin, the keys are valid,
  the TCP and UDP ports are free (or in use by the running server), the
  public address is set and HTTPS, and email is set up; one line each, exit
  code 1 if something is broken.
- `tetherd health`: exit code 0 if the server on this machine answers on
  its port; the Docker image's health check (the image has no shell).
- `tetherd help`: the list.

Direct connections: the server also answers on UDP port 21800 so two devices
behind home routers can find a direct path to each other (NAT hole punching).
When that works, the picture and input skip the relay; when it doesn't, the
session goes through the relay as before. Publish `21800:21800/udp` (the
compose file does). `TETHER_STUN_BIND` sets the UDP address (`off` turns it
off), and `TETHER_STUN_ADDR` is the address handed to apps, either `:port`
(same host as the server URL) or `host:port` when UDP reaches the server some
other way, for example through a Cloudflare tunnel, which carries no UDP.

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
  search, dates and CSV export. Settings › General sets how many days it is
  kept (log retention; by default everything is kept). Session notes show
  here too: with Settings › General › "Ask for a note when a session I
  started ends" (or a strategy), the app asks what was done when you close a
  session, and the pencil in the session toolbar adds one any time.
  `tether connect ... --note text` does the same from scripts. Direct LAN
  sessions have no server record, so they take no notes.
- **Users** (admins): add users (they choose their own password at the first
  login) or invite them by email (a link to choose a password, valid 7 days;
  needs email set up), change the role (admin or user), reset a password, require or turn
  off a user's two-step verification, log a user out everywhere (console and
  every logged-in app), disable or delete. A user who must use two-step
  verification sees only its setup until it's on, and can't log in from the
  app before that.
- **Admin roles** (admins): as in RustDesk Pro, give users who aren't admins
  part of the console. A role is global (everything), individual (their own
  devices and records) or group (the users and devices in the groups it
  names), with RustDesk's permissions (users, devices, user and device
  groups, audit log, strategies, custom clients, control roles). A user can
  hold several roles. Role holders can't manage admins or other role
  holders, and only admins manage admin roles, settings, sign-in and relays.
- **Account**: change your password, set up two-step verification (any TOTP
  authenticator app; 10 one-time recovery codes), your email address and
  emailed login codes, linked sign-in methods (single sign-on accounts), API
  tokens, and the apps logged in to your account.
- **Settings** (admins): the public web address, single sign-on providers,
  LDAP and email (see [Sign-in options](#sign-in-options)), relay servers,
  custom clients and the web client (see below).
- **Web client**: control a computer from the browser, see
  [Web client](#web-client).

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
  what controllers may do, an IP whitelist, asking for a note after each
  session, and letting access rules skip the password. A strategy can be turned off (its devices fall back to the
  next one) or duplicated as a starting point. Give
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

Two-step verification expiry (as in RustDesk Pro): an app stays logged in,
but for a user with two-step verification (an authenticator, or emailed
codes), the app's login ends after 180 days and the app has to log in again,
code included. Settings › General › Two-step verification expiry changes the
number of days (0: never). The server checks every hour and whenever an app
connects; each ended login is in the audit log (`device_login_expired`).
Console sessions end within 7 days anyway.

## Sign-in options

Besides Tether's own usernames and passwords, the console (Settings, admins)
can let people sign in with an OpenID Connect provider, with GitHub, with an
LDAP or Active Directory password, and can email login codes and password
reset links. Set the server's public web address first (Settings › General,
or `TETHER_PUBLIC_URL`): the callback URLs and emailed links use it.

### OpenID Connect (Google, Microsoft Entra ID, Okta, Keycloak, Authentik)

Settings › Single sign-on › Add OpenID Connect. Pick an ID (it goes in the
URLs, for example `google`); the page shows the callback URL to register at
the provider, for example:

```
https://remote.example.com/auth/oidc/google/callback
```

Register Tether as a web application with that redirect URI, then paste the
provider's issuer URL, client ID and client secret into Tether. The secret
stays on the server and is never shown again.

| Provider | Where to register | Issuer URL |
| --- | --- | --- |
| Google | Google Cloud console › APIs & Services › Credentials › Create OAuth client ID (Web application), "Authorized redirect URIs" | `https://accounts.google.com` |
| Microsoft Entra ID | Entra admin center › App registrations › New registration, platform "Web", Redirect URI; Certificates & secrets › New client secret | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| Okta | Admin console › Applications › Create App Integration › OIDC, Web Application, "Sign-in redirect URIs" | `https://<your-org>.okta.com` (or your custom authorization server, e.g. `.../oauth2/default`) |
| Keycloak | Realm › Clients › Create client (OpenID Connect, client authentication on), "Valid redirect URIs" | `https://keycloak.example.com/realms/<realm>` |
| Authentik | Applications › Providers › Create (OAuth2/OpenID), "Redirect URIs" | `https://authentik.example.com/application/o/<app-slug>/` |

Options per provider: scopes (default `openid email profile`), allowed email
domains (needs an email the provider marks verified), make a Tether user at
the first sign-in, link to an existing user with the same confirmed email
(only when the provider says the email is verified; off by default), and the
user group for new users. People who already have a Tether account can link a
provider under My account › Sign-in methods.

Entra ID doesn't mark emails as verified: leave email linking and domain
restrictions off and use Entra's "Assignment required" to choose who may
sign in.

### GitHub

Settings › Single sign-on › Add GitHub. In GitHub: Settings › Developer
settings › OAuth Apps › New OAuth App, with the callback URL Tether shows,
for example `https://remote.example.com/auth/github/github/callback`. Paste
the client ID and a client secret. Optionally list organizations: only their
members get in (Tether then asks for `read:org`). People are recognized by
their numeric GitHub ID. For GitHub Enterprise Server, set the GitHub
address (`https://github.example.com`) and the API address
(`https://github.example.com/api/v3`).

### LDAP and Active Directory

Settings › LDAP. Users then log in with their directory username and
password in the normal login form, the app and the CLI; Tether's two-step
verification still applies. Tether searches for the user as a service (bind)
account and then checks the password by binding as the user. Use `ldaps://`
or StartTLS so passwords aren't sent in the clear; paste your CA certificate
if the directory's isn't publicly trusted. The search scope is Subtree (the
search base and everything under it, the default) or One level (only the
entries directly under the search base). Saving with LDAP on tries the new
settings (connect, bind account, search base) and says if that fails; they
are saved either way. "Test connection" checks the saved settings, and looks
a user up when you give a username, without a password.

OpenLDAP example:

```
Server address  ldaps://ldap.example.com:636
Bind DN         cn=tether,ou=services,dc=example,dc=com
Search base     ou=people,dc=example,dc=com
Filter          (&(objectClass=inetOrgPerson)(uid={username}))
Name / email    cn / mail
```

Active Directory example:

```
Server address  ldaps://dc1.corp.example.com:636
Bind DN         CN=svc-tether,OU=Service Accounts,DC=corp,DC=example,DC=com
Search base     DC=corp,DC=example,DC=com
Filter          (&(objectClass=user)(sAMAccountName={username}))
Name / email    displayName / mail
```

`{username}` is escaped (RFC 4515). A Tether user is made at the first LDAP
login and gets their name and email from the directory. As in RustDesk,
directory groups aren't used (set roles and groups in Tether), and a local
Tether user with the same name keeps their Tether password.

### Email (SMTP)

Settings › Email: server, port, security (STARTTLS on 587, TLS on 465, or
none for a local relay), username and password, and the From address. "Send
a test email" checks them.

Microsoft 365 (which is turning off passwords for SMTP): pick Login ›
Microsoft 365 (OAuth 2.0). In the Entra admin center, register an app, give
it the Office 365 Exchange Online application permission `SMTP.SendAsApp`
(with admin consent) and a client secret, register its service principal in
Exchange Online and give it rights on the sending mailbox
(`New-ServicePrincipal`, `Add-MailboxPermission`), and make sure SMTP AUTH is
allowed for that mailbox. In Tether, set the username to that mailbox, the
tenant ID, client ID and client secret (stored, never shown again); the
server is `smtp.office365.com`, port 587, STARTTLS. Tether gets an access
token from `login.microsoftonline.com` with the client-credentials grant
(scope `https://outlook.office365.com/.default`), keeps it until 5 minutes
before it expires, and logs in with XOAUTH2.

With email working:

- Users set an email address under My account and confirm it with a code.
- Users can turn on a 6-digit code emailed after their password (10 minutes,
  single use), or the admin requires it for everyone. An authenticator app,
  when set up, is used instead. Keep one for the admins: if email stops
  working while codes are required, people without an authenticator can't
  log in with a password.
- "Forgot password?" on the login page emails a single-use link (30 minutes)
  to the user's confirmed address. It isn't offered to LDAP or single
  sign-on users.

### The app and the command line

When the server has providers, the app's login dialog (Settings › Account ›
Log in) shows a "Sign in with ..." button for each. The app opens the
browser on a one-time page for this computer and shows a code; check that the
page shows the same code, then sign in with the provider. The app is logged
in once the browser is done (the link works for 5 minutes). On the command
line:

```sh
tether login --sso              # list the providers
tether login --sso google       # opens the browser; --no-browser just prints the link
```

### Mass deployment (`tether assign`)

After installing on many computers, a script can file each one on the
server with an API token (Account › API tokens, with write access to
devices, and to address books if you use them):

```sh
tether assign --token tth_... --user ana --strategy Kiosk \
  --device-group Lab --address-book Office --address-book-tag front \
  --address-book-alias "Desk 1" --note "lobby PC"
```

Every option is optional, but give at least one. `TETHER_TOKEN` can hold the
token instead. RustDesk's spellings (`--user_name`, `--strategy_name`,
`--device_group_name`, `--address_book_name`, `--address_book_tag`,
`--address_book_alias`) work too. The changes go in the audit log.

## Relay servers

Sessions that can't connect directly go through a relay. The main server is
one; add more near your people or your computers and the server spreads the
sessions over them. The relays only pass encrypted bytes along: they can't
read a session, and they admit only sessions the main server signed a ticket
for (a token bound to that relay and that session, valid for two
minutes), so a relay is never open to anyone else.

1. Settings › Relays › Add relay: a name, its public address
   (`wss://relay-eu.example.com`, or `ws://10.0.0.5:21800` on a LAN), an
   optional region and, if you like, its location (`48.8566, 2.3522`, the
   Geo override). The console shows the relay's key once.
2. Run the same image or binary there as a relay node:

   ```yaml
   # compose.yml on the relay's machine
   services:
     relay:
       image: ghcr.io/p1e2r/tetherd:latest
       restart: unless-stopped
       command: ["relay"]
       ports:
         - "21800:21800"
       environment:
         TETHER_SERVER: https://remote.example.com   # the main server
         TETHER_RELAY_KEY: "3.kq8...."               # the key from step 1
         RUST_LOG: info
   ```

   Without Docker: `TETHER_SERVER=... TETHER_RELAY_KEY=... tetherd relay`.
   It keeps no data and needs no volume; put it behind HTTPS like the main
   server, with WebSocket upgrades on `/ws/relay`.
3. The node reports to the main server every 10 seconds (signed with its
   key). Settings › Relays shows each one online or offline, its sessions now
   and in total, the bytes passed and its version.

Bandwidth limits, as RustDesk's relay has them: Settings › Relays sets a
total limit (everything the relay carries) and a per-session limit (each
session, both directions together), in Mbit/s, for this server's relay and
for each node (a node gets its limits with the answer to its heartbeat,
within 10 seconds). `TETHER_RELAY_TOTAL_MBPS` and `TETHER_RELAY_SESSION_MBPS`
on a machine win over the console there. A relay over its limit holds frames
back (it doesn't drop them), so the picture gets choppier rather than broken.

How a relay is chosen for a session, as in RustDesk Server Pro: a custom
client's preferred relay first; else, with a location database, the relays
nearest the two computers (within 200 km of the nearest); else all of them;
the one with the fewest sessions among those. Offline,
disabled or stopping relays get nothing new, and with none online the main
server relays itself. "Also take sessions while relay nodes are online" puts
the main server's own relay in the pool next to the nodes. A relay that stops cleanly tells the main
server first; one that dies is dropped after 30 seconds without a report.

The location database is MaxMind's free GeoLite2 City (sign up at
maxmind.com, download `GeoLite2-City.mmdb`; tether doesn't ship it). Put it
in the main server's data folder (the `/data` volume in Docker), or point
`TETHER_GEOIP_FILE` at it. Settings › Relays shows whether it's loaded and has
a Reload button; a new file is also picked up within a minute, so a cron job
can keep it current. A relay's place is its Geo override if you typed one,
else where the database puts its address (or where its reports come from).
This server's own relay can have a Geo override too. Without the database,
relays are chosen by load alone.
Sessions already on it end, and the apps reconnect through another. The
Sessions page and the audit log show which relay carried each session. New
key makes a new key and stops the old one at once.

## Custom clients

Settings › Custom clients makes branded copies of the app for your people:
a name ("Acme Remote"), this server's address, an accent color, a logo (PNG,
up to 256 KB), and optionally a permanent password, a strategy, a device
group, a preferred relay, and the app's settings open, locked or hidden.
The direction, as in RustDesk, is both ways, incoming only (just the ID and
password: a support app for customers, which can't connect out) or outgoing
only (no ID and password: an app for staff that nobody can connect to). The
server enforces it too.
Each one has downloads for Windows (zip with an installer for the app under
its own name, `tether.exe` and the configuration), macOS Apple silicon and
Intel (the app renamed, with the configuration inside) and Linux (tar.gz with
a `.desktop` file).

The configuration (`tether.cfg`) is signed with the server's own key
(Ed25519, made on first start and kept in `<data>/provision_key`; its
fingerprint is shown on the page). The app reads `tether.cfg` next to it (or
in `Contents/Resources` on macOS), pins the key the first time and refuses a
file signed by another key afterwards; an unsigned or changed file only sets
the server address. A computer that starts with it enrolls into the device
group and strategy, and shows up with the custom client's name in Devices.

The packages are built from the plain release files: put
`tether-<version>-windows-x86_64-setup.exe`, `-windows-x86_64.zip`, `-macos-aarch64.zip`,
`-macos-x86_64.zip` and `-linux-x86_64.tar.gz` from the Releases page in the
clients folder (`TETHER_CLIENT_DIR`, default `<data>/clients`). Without them
the download is the configuration with instructions. On Windows the
installer next to `tether.cfg` installs the app under its own name with
those settings. The macOS app isn't
re-signed after the change: right-click it and choose Open the first time.

## Web client

People can control a computer from a browser at `https://<server>/web/`:
the ID and password, then the screen with mouse and keyboard, pasting text
(Ctrl+V into the screen, or the "Type it" box), view only, Ctrl+Alt+Del,
full screen and disconnect. It also has what RustDesk's web client has: a
screen picker, chat, file transfer (download files, a folder as a .zip,
upload into the open folder) and the other computer's clipboard. It is the Rust client compiled to WebAssembly
(`crates/tether-web`), so sessions are end-to-end encrypted like the app's:
the server and relays only see ciphertext. The browser remembers each
computer's key the first time (in its local storage) and refuses a computer
whose key changed, unless you choose "Forget the old key". Access rules
apply as for the signed-in console user, and the audit log names the
controller "Web browser".

Settings › Web client turns it on or off (on by default for signed-in
users), and can open it to people who aren't signed in (then only computers
whose strategy allows controllers who aren't logged in, with their
password). Connecting is limited to 30 tries per address in 10 minutes.

The Docker image and the release download include its files. For a server
you built yourself:

```sh
cargo xtask web "$PWD/target/web"   # needs the wasm32-unknown-unknown target
TETHER_WEB_DIR=$PWD/target/web tetherd
```

It installs the `wasm-bindgen` command that matches `Cargo.lock` if
it's missing. tetherd looks in `TETHER_WEB_DIR`, then a `web` folder next to
it, then `/usr/share/tether/web`, then `<data>/web`.

## API

A JSON REST API under `/api/`. Make a token under Account › API tokens (it
starts with `tth_` and is shown once) and send it as a bearer token. As in
RustDesk Pro, a token can be limited per area (devices, users, groups, access
control, strategies, address books, sessions, audit log, relays and custom
clients, admin roles) to read and write, read only or no access; a request outside its
permissions gets 403. By default it can do what you can.

```sh
curl -H "Authorization: Bearer tth_..." http://localhost:21800/api/devices
```

A token can do what its user can do (admins see everything, users their own
devices and records, and admin roles add what they cover). Where the table
says "admins", an admin role with the matching permission works too.

| Method and path | What it does |
| --- | --- |
| `GET /api/health` | `ok` (no token needed) |
| `GET /api/me` | the token's user |
| `GET /api/devices` | devices, with `online` and the logged-in `account` |
| `GET /api/devices/{id}` | one device |
| `POST /api/devices/{id}` | change it; JSON with any of `alias`, `note`, `owner` (username, `""` for none; admins), `disabled` (true/false), `new_id`, `username` and `hostname` (`""` shows the reported one again) |
| `DELETE /api/devices/{id}` | delete it (admins; disable it first) |
| `GET /api/users` | users (admins) |
| `GET /api/sessions` | sessions running now |
| `POST /api/sessions/{session}/kill` | disconnect one |
| `GET /api/audit` | audit records, newest first; query `category` (`conn`, `file`, `tunnel`, `alarm`, `console`), `q`, `device`, `since`, `until` (Unix seconds), `limit`, `offset` |
| `GET /api/devices/{id}/strategy` | the settings the device gets (all its strategies merged; the password only as `permanent_password_set`) |
| `POST /api/users/{id}` | `{"group": id}` moves a user to a user group; `{"require_2fa": true}` requires two-step verification (admins) |
| `POST /api/users/{id}/logout` | logs a user out everywhere: console sessions and every logged-in app (admins) |
| `GET/POST /api/user-groups`, `GET/POST/DELETE /api/user-groups/{id}` | user groups; `name`, `note`, `same_group` (members reach each other's devices), `member_role`, `strategy` (admins) |
| `POST /api/user-groups/{id}/members` | `{"users": [id or name, ...]}` moves them in |
| `GET/POST /api/device-groups`, `GET/POST/DELETE /api/device-groups/{id}` | device groups; `name`, `note`, `strategy` (admins) |
| `POST /api/device-groups/{id}/members` | `{"devices": ["123456789", ...]}` |
| `POST /api/devices/{id}` | also takes `group` and `strategy` (`null` for none; admins) |
| `GET/POST /api/roles`, `GET/POST/DELETE /api/roles/{id}` | control roles; `name`, `perms` (`{"view": true, "input": false, ...}`: view, input, clipboard, file_transfer, tunnel, audio, actions, recording, privacy) |
| `GET/POST /api/rules`, `DELETE /api/rules/{id}` | access rules; `user_group`, then `device_group` or `target_user_group`, and `role` |
| `GET/POST /api/strategies`, `GET/POST/DELETE /api/strategies/{id}` | strategies; `name`, `settings` (`allow_incoming`, `accept_mode` password/approve/both, `perms`, `permanent_password`, `otp_length` 0 or 4-16, `require_login`, `allow_direct`, `always_notify`, `lock_settings`, `max_quality`, `max_fps`, `record_incoming`, `allow_privacy`). Posting settings replaces them all; leave `permanent_password` out to keep it, `null` to clear it. It is never returned. |
| `GET/POST /api/strategies/default` | `{"strategy": id or null}`, the server's default |
| `GET/POST /api/books`, `GET/POST/DELETE /api/books/{id}` | address books you can see; `{"name"}` makes or renames one |
| `GET/POST /api/books/{id}/entries`, `DELETE /api/books/{id}/entries/{peer}` | entries: `id`, `alias`, `tags`, `note` (needs write access) |
| `GET/POST /api/books/{id}/shares`, `DELETE /api/books/{id}/shares/{share}` | `{"user": name}`, `{"group": id}` or `{"everyone": true}`, and `"level"`: `read`, `write` or `full` (owner or admin) |
| `POST /api/books/{id}/password` | `{"password"}` sets the book's password, `""` clears it (full control) |
| `GET/DELETE /api/books/{id}/bin`, `POST/DELETE /api/books/{id}/bin/{peer}` | the recycle bin: list or empty it, restore or delete one entry; entries stay 30 days |
| `POST /api/login` | `{"username", "password", "code"}` gives a device-login token (`tthd_`), the kind the app keeps after `tether login`; answers 401 with `"need_code": true` and `"method": "totp"` or `"email"` (with `"to"`, the masked address the code went to) when a code is missing, 503 if the email couldn't be sent. LDAP users log in here too |
| `GET/POST /api/relays`, `GET/POST/DELETE /api/relays/{id}` | relay nodes (admins); `name`, `url`, `region`, `geo` (`lat, lon`), `enabled`, `total_mbps`, `session_mbps` (bandwidth limits, 0: none); each node also has its resolved `location`. Adding one answers with its `key` (once) and the environment to run it with; each node has its health (`online`, `stopping`, `last_heartbeat`, sessions and bytes) |
| `POST /api/relays/{id}/key` | a new key for the node; the old one stops working |
| `GET/POST /api/admin-roles`, `GET/POST/DELETE /api/admin-roles/{id}` | admin roles (admins); `name`, `type` (`global`, `individual` or `group`, fixed once made), `note`, `permissions` (names like `"users.view"` or RustDesk's numbers like `257`), `user_groups`, `device_groups`, `unassigned` (group roles: devices in no group) |
| `POST /api/admin-roles/{id}/members` | `{"add": [id or name, ...], "remove": [...]}` |
| `POST /api/relays/builtin` | `{"in_pool": true}` lets the main server's own relay take sessions next to the nodes; `total_mbps` and `session_mbps` set its bandwidth limits (each field optional) |
| `GET/POST /api/custom-clients`, `GET/POST/DELETE /api/custom-clients/{id}` | custom clients (admins); `name`, `app_name`, `server`, `accent` (`#rrggbb`), `logo_base64` (PNG), `password`, `strategy`, `device_group`, `relay`, `settings` (`open`, `locked`, `hidden`), `direction` (`both`, `incoming`, `outgoing`), `overrides` and `defaults` (option keys). An update changes only the fields it sends (`null` clears `relay`, `strategy` or `device_group`). The list also gives the signing key's fingerprint |
| `GET /api/custom-clients/{id}/provision` | the signed `tether.cfg` |
| `GET /api/custom-clients/{id}/download/{os}` | the package; `os` is `windows`, `macos-aarch64`, `macos-x86_64` or `linux` |
| `GET /api/auth/providers` | the sign-in providers (`id`, `kind`, `name`, `label`, `start` URL) and whether password reset by email is offered (no token needed) |

Errors come back as `{"error": "..."}` with a 4xx status.

## Build the app

Needs a recent stable Rust (tested with 1.100; `rustup update stable`).

```sh
cargo build --release -p tether-desktop
./target/release/tether
```

Linux build packages (Debian/Ubuntu):

```sh
sudo apt install build-essential pkg-config clang libxkbcommon-dev libxkbcommon-x11-dev \
  libwayland-dev libx11-dev libxcb1-dev libxrandr-dev libxi-dev libxtst-dev \
  libvulkan1 libegl-dev libgbm-dev libdbus-1-dev libpipewire-0.3-dev \
  libasound2-dev cmake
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
  (username, password and the two-step code if it's on, or a "Sign in with
  ..." button for the server's single sign-on providers). The account name is
  shown at the bottom left of Home. Change ID (in the ⋮ menu next to the ID,
  or Settings › Account) picks an easier ID: 6 to 16 letters, digits, - or _.
- In a session, the screen menu sets original size, shrink or stretch to fit,
  the quality, the other computer's cursor and a quality monitor (frames per
  second, speed and delay). The keyboard menu has view only, swapped mouse
  buttons, a reversed wheel, lock the computer when the session ends and
  clipboard sharing off. The app keeps these for each computer.
- Switch sides (in the power menu of a session) lets the other computer
  control yours instead: it connects back with a one-time password that only
  it can use, within 30 seconds, and your session to it closes.
- The phone button in a session starts a voice call. The person at the other
  computer answers or declines in the connection window; then both
  microphones are heard on the other side until either one hangs up.
- The screen menu can also keep the session window on top of other windows,
  and move a tab, still connected, to a window of its own. Settings › General
  › "Open each session in a new window" opens every session that way.

Command line:

```
tether                         open the app
tether host                    share this computer without a window (unattended)
tether set-server <url>        e.g. wss://remote.example.com or ws://192.168.1.10:21800
tether set-password <pw>       permanent password ("" clears it)
tether connect <id> --password <pw> [--snapshot out.png] [--move x,y] [--type text] [--view-only]
tether connect <id> --password <pw> --forward 8080:localhost:80   port forwarding (repeat --forward for more)
tether book [add <id|IP> [--name n] [--tag t] | remove <id> | tag <id> <t,t>]
tether login <user> [--code 123456]   log in to an account (password from TETHER_PASSWORD or a prompt;
                               asks for an emailed code when the server sends one)
tether login --sso [<provider>] [--no-browser]   log in through the browser with single sign-on
tether logout                  log out (the server revokes this computer's login)
tether whoami                  server, this computer's ID and the account
tether change-id <new id>      pick a new ID
tether books [<book> [add <id> [--name n] [--tag t] | remove <id>]]   the server's address books
tether service install [--system [--user <name>]] [--print] | uninstall | start | stop | status
                               start the host with the system (see below)
tether printer install | uninstall   add the remote printer (Windows, as administrator)
tether connect <id> --password <pw> [--record] [--privacy] [--wait seconds]
               [--action lock|restart|ctrl-alt-del|block-input|elevate]
               [--linux-user name]   sign in on a Linux host with no desktop (password in TETHER_LINUX_PASSWORD)
tether recordings              list session recordings
tether recordings export <file.tether-rec> [out.avi] [--fps n]   turn one into a video
```

When the server's admin manages this computer with a strategy, Settings shows
a "Managed by your organization" card with what is set, and those controls
(or, with locked settings, all of them) can't be changed here. Once logged
in, the address book has a picker: this computer's own book, "My address
book" on the server and any books shared with you. The first login copies
this computer's address book into "My address book" once.

Run `login`, `logout` and `change-id` while the app isn't open, or use
Settings in the app: the command connects as this computer for a moment.

### Unattended access (system service)

Settings › General › "Run as a service", or `tether service install`, starts
a host without a window whenever this computer is on, so you can connect when
nobody is there. Set a permanent password first. The service and the app use
the same settings and ID: while the app is open the service steps aside, and
it takes over again when the app closes.

- Linux: a systemd user unit (`~/.config/systemd/user/tether.service`) that
  runs in your login session. `sudo tether service install --system --user
  <name>` writes a system unit instead, for a computer that logs in to an X11
  desktop by itself. Wayland and the login screen aren't supported yet.
- macOS: a LaunchAgent (`~/Library/LaunchAgents/app.tether.host.plist`), so it
  runs once you're logged in.
- Windows: a Windows service ("Tether") that starts the host in the session at
  the screen and again when that session changes. The installer has a
  checkbox for it. It doesn't switch to the login or lock screen's secure
  desktop yet.

`tether service install --print` shows the file it would write and changes
nothing. `status`, `start`, `stop` and `uninstall` do what they say.

### Recording

The record button in a session's toolbar saves the session (picture and
sound) to the Recordings folder: `Videos/Tether` (or `~/Tether` without a
Videos folder), or `TETHER_RECORDINGS_DIR`. Settings › General › Recordings
opens the folder or the player, which plays, seeks and exports a recording
to an AVI video (Motion JPEG, picture only). The other side sees that it is
being recorded. A strategy on the server can have hosts record every incoming
session on their own disk (`record_incoming`); the controller then sees
"Recorded by the other computer". Recordings start and end in the audit log.
Recording needs the Recording permission.

### Sound

Sessions carry the host's sound (what its speakers play) to the controller,
as Opus at 48 kHz stereo, when the Sound permission is on. The speaker button
in the toolbar mutes it. Linux captures the default PulseAudio or PipeWire
(pipewire-pulse) output's monitor; Windows and macOS capture the default
output device (macOS 14.6 or later, and it asks once for permission).

### Privacy mode

The eye button in the toolbar blacks out the host's screen while you work on
it ("This computer is being used remotely."); you still see the real screen.
It needs the Privacy mode permission, which the host can switch off in the
connection window and the server can forbid with a strategy
(`allow_privacy`). It works on Linux with X11 (Composite extension), Windows
10 2004 or later, and macOS up to 14; Wayland isn't supported. It hides the
screen, but on Linux it doesn't block the local keyboard and mouse.

### Power actions

The power button in the toolbar has Insert Ctrl+Alt+Del, Lock the screen and
Restart the computer (with a confirmation). After a restart the
session waits for the computer and connects again on its own, which works
when Tether runs there as a service. Ctrl+Alt+Del opens the real secure
screen only when Windows runs Tether as a service; otherwise it sends the
keys. Restart needs the Remote restart permission; lock needs that or
Keyboard & mouse. `TETHER_TEST_NO_REBOOT=1` makes restart only log what it
would do (for tests).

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
operating it. Tether talks to the server you set in Settings › Network, to the
computers you connect to, and to GitHub to check for updates (which you can turn
off). The full [privacy policy](https://github.com/p1e2r/tether/blob/main/PRIVACY.md) lists every connection and what the
server stores.

## Making a release

1. Set the new `version` in the root `Cargo.toml` and merge it to `main`.
2. Start the release one of two ways:
   - On GitHub, open Actions › Release › Run workflow on `main` and tick
     **Publish a GitHub Release** and, if you want the server image too,
     **Build and push the server image**. The tag (`v` plus the version) is
     made on the commit that was built.
   - Or tag it yourself: `git tag v0.2.0 && git push origin v0.2.0`, which
     always does both.
3. The Release workflow builds every file, publishes the GitHub Release and
   pushes `ghcr.io/p1e2r/tetherd:<version>` and `:latest` (only the parts you
   ticked when run by hand).
4. With a GitHub release, it also publishes the crates to crates.io when the
   repository has a `CARGO_REGISTRY_TOKEN` secret (a crates.io API token with
   the publish-new and publish-update scopes). Without the secret that step
   does nothing.

## Contributing

Bug reports, ideas and pull requests are welcome. See
[CONTRIBUTING.md](https://github.com/p1e2r/tether/blob/main/CONTRIBUTING.md) to get started; issues labelled
[good first issue](https://github.com/p1e2r/tether/labels/good%20first%20issue)
are a good place to begin.

## License

MIT. See [LICENSE](https://github.com/p1e2r/tether/blob/main/LICENSE).

If tether is useful to you, a star on GitHub helps other people find it.
