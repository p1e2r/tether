# Contributing to tether

Thanks for helping. Bug reports, ideas, docs fixes and code are all welcome.

## Reporting a bug

Open an [issue](https://github.com/p1e2r/tether/issues/new/choose) with:

- what you did, what you expected and what happened;
- your system (Linux distribution, macOS or Windows version) and how you run
  the server (Docker or the binary);
- the log, if there is one: `docker compose logs tetherd` for the server, or
  run the app from a terminal with `RUST_LOG=debug tether`.

Please report security problems privately, through
[a security advisory](https://github.com/p1e2r/tether/security/advisories/new),
not in a public issue.

## Finding something to work on

- [UNFINISHED.md](UNFINISHED.md) lists what isn't done or tested yet. Testing
  on macOS, Windows, Wayland or with several monitors helps a lot.
- Issues labelled
  [good first issue](https://github.com/p1e2r/tether/labels/good%20first%20issue)
  are small and self-contained.
- For a bigger change, open an issue first so we can agree on the approach.

## Building and testing

You need a recent stable Rust. On Linux, install the packages listed under
[Build the app](README.md#build-the-app) first.

```sh
cargo build --workspace
cargo test --workspace
```

The crates:

- `crates/tether-proto`: the shared protocol and encryption.
- `crates/tetherd`: the server (rendezvous, relay, web console, REST API).
- `crates/tether`: the desktop app (GPUI) and its command line.
- `crates/tether-web`: the web client, compiled to WebAssembly.

## Pull requests

- Branch from `main` and open the pull request against `main`. Changes reach
  `main` only through pull requests, and CI must pass on Linux, macOS and
  Windows.
- Keep each pull request to one change, with a test where it makes sense.
- Write commit messages that say what changed and why, in plain words.
- Don't copy code from RustDesk or other GPL/AGPL projects: tether is MIT and
  written from scratch.
- By sending a pull request you agree that your contribution is licensed under
  the MIT license, like the rest of the project.
