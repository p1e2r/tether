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

- [ ] Clipboard sync (text)
- [ ] Chat
- [ ] File transfer (browse, upload, download, new folder, delete)
- [ ] Direct LAN connections, LAN discovery, Wake-on-LAN
- [ ] Accept / deny prompt on the host
- [ ] Address book
- [ ] TCP tunnels (port forwarding)

## Later rounds (not started)

- Round 3, accounts: web console, users, 2FA, managed devices, audit log,
  change ID, API tokens.
- Round 4, control: user and device groups, access control, cross-group
  access, control roles, strategies, shared address books.
- Round 5, identity: OIDC, GitHub sign-in, LDAP, email verification.
- Round 6, scale and distribution: distributed relays, custom client
  generator, web client, session recording, audio, privacy mode, system
  service install, release builds for macOS, Windows and Linux.

## Known gaps

- No release builds yet; you build from source (see README).
- The Docker image isn't published to a registry yet; `docker compose up
  --build` builds it locally.
- The host can't run as a system service yet (no login-screen access).
- Image clipboard and file clipboard (copy a file, paste on the other side)
  aren't planned for round 2; text only.
