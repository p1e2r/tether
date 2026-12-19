# Privacy policy

Last updated: 19 December 2026

Tether is free, open source software (MIT license) for remote desktop access.
It is made by the tether project at <https://github.com/p1e2r/tether>. This
page says what data the tether app, the tether server (`tetherd`) and the web
client handle, and where that data goes.

## The short version

- The tether project runs no servers and collects nothing. There is no
  telemetry, analytics, crash reporting or advertising in any part of tether.
- You, or whoever runs your tether server, decide where your data lives. The
  server is software you host yourself, and its data stays on that machine.
- Remote sessions are end-to-end encrypted between the two computers. The
  server and relays pass the encrypted traffic along and can't read it.
- The app makes one connection that you didn't set up yourself: it checks
  GitHub for a newer release. You can turn that off.

## The app

The app connects to:

- **The server you set** in Settings › Network, to register the computer,
  find the computers you connect to, and relay sessions when a direct
  connection isn't possible.
- **The computers you connect to**, and the computers that connect to you
  once you allow them.
- **Your local network**, when you use LAN discovery or Wake-on-LAN, so that
  tether computers on the same network can find and wake each other.
- **GitHub** (`api.github.com` and `github.com`), to check for and download
  new releases. This happens when the app starts, unless "Check for updates on
  startup" is off in Settings, and when you press the update button. GitHub
  sees your IP address and the request, as it does for any web page, under
  [GitHub's privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
  Custom clients made by a server operator never check GitHub.
- **A proxy**, if you set one in Settings.

The app keeps its settings, address book, connection history, trusted
computers and session recordings on your own computer. Recordings are
saved in your Videos folder (or your home folder), and only when recording is
turned on by you or by your server's administrator. Passwords you save for
other computers are kept as one-way verifiers, never as the password itself.

## The server

`tetherd` is run by you or by your organization, not by the tether project.
The person who runs it (the operator) is responsible for the data on it. It
stores, in a database in its own data folder:

- **Computers**: ID, name, operating system, signed-in user name, app
  version, public key, last IP address and when it was last seen.
- **Accounts**: user name, email address if one is set, role and groups, a
  password hash (Argon2id), two-step login secrets and hashed recovery codes,
  and when the account last signed in.
- **Sign-in tokens and console sessions**, stored as hashes, with the IP
  address a console session came from.
- **Address books, groups, access rules and settings** that admins and users
  create.
- **An audit log** of connections, file transfers, logins and admin changes,
  with times, IP addresses, computer IDs, user names and file names. The
  operator sets how long it is kept (log retention in Settings).

The server doesn't see what happens inside a session: the screen, keyboard,
clipboard, chat and files travel end-to-end encrypted.

The server only connects to other services that its operator sets up:

- sign-in providers (GitHub, or any OpenID Connect provider such as Google
  or Microsoft), when single sign-on is turned on;
- an LDAP directory, when LDAP sign-in is turned on;
- a mail server or Microsoft 365, when email (invites, login codes, alarms)
  is turned on;
- other tether relays, when the operator adds them.

For choosing the nearest relay, the server can read a MaxMind GeoLite2
database file that the operator downloads and puts in the data folder. The
lookup happens on the server; no IP address is sent to MaxMind.

## The web client and web console

Both are served by your own tether server and talk only to that server; their
security settings stop them loading anything from other websites. The web
console uses one cookie to keep you signed in, and short-lived cookies that
protect the sign-in forms. None of them are used for tracking. With single
sign-on, your browser visits the sign-in provider the operator chose.

## Your rights

The tether project holds no data about you, so there is nothing for it to
show, change or delete. For data on a tether server, ask the person or
organization that runs it. An admin can see, change and delete accounts,
computers and audit entries from the web console, and command line tools
are documented in the [README](README.md).

## Changes

Changes to this policy are made through pull requests to this repository,
so every version and its date are in the history of this file.

## Contact

Questions about this policy: open an issue at
<https://github.com/p1e2r/tether/issues>. Security problems: see
[SECURITY.md](SECURITY.md).
