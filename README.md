# Tether

A self-hosted remote desktop, written from scratch in Rust. MIT licensed, no
license keys, no user or device limits. It aims to match RustDesk feature for
feature, including the features RustDesk sells in its Pro plans. No RustDesk
code is used. See [PLAN.md](PLAN.md) for the feature list and the rounds, and
[UNFINISHED.md](UNFINISHED.md) for what is not done or tested yet.

Status: **round 1 (core)** works. Connect by ID, one-time and permanent
passwords, end-to-end encryption, screen sharing, mouse and keyboard, view-only
sessions, and a server that runs in Docker.

## Parts

- `tetherd`: the server (rendezvous and relay) on one port, 21800.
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
`TETHER_RELAY_SECRET` (optional; generated and saved if unset).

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

Open the app, then Settings › Server, and enter your server, for example
`ws://192.168.1.10:21800` or `wss://remote.example.com`.

- The Home screen shows this computer's ID and one-time password. The password
  changes after every session.
- To control another computer, type its ID and password and press Connect, or
  View only.
- For unattended access, set a permanent password in Settings.

Command line:

```
tether                         open the app
tether host                    share this computer without a window (unattended)
tether set-server <url>        e.g. wss://remote.example.com or ws://192.168.1.10:21800
tether set-password <pw>       permanent password ("" clears it)
tether connect <id> --password <pw> [--snapshot out.png] [--move x,y] [--type text] [--view-only]
tether connect <id> --password <pw> --forward 8080:localhost:80   port forwarding (repeat --forward for more)
tether book [add <id|IP> [--name n] [--tag t] | remove <id> | tag <id> <t,t>]
```

## Security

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
operating it. Tether only talks to the server you set in Settings › Server and
to the computers you connect to.

## Making a release

1. Set the new `version` in the root `Cargo.toml` and merge it to `main`.
2. Tag it: `git tag v0.2.0 && git push origin v0.2.0`.
3. The Release workflow builds every file, publishes the GitHub Release and
   pushes `ghcr.io/p1e2r/tetherd:<version>` and `:latest`.

## License

MIT. See [LICENSE](LICENSE).
