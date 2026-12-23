# VPN Connect

A lightweight, open-source macOS client for FortiGate SSL-VPN and Check Point VPN, with a GUI and a CLI.

![VPN Connect](docs/screenshots/vpnconnect.png)

## Why?

If you've ever used the official FortiClient on macOS, you know the pain: bloated, buggy, and unreliable. Constant crashes, broken updates, and features you never asked for getting in the way of the one thing you need — a VPN connection.

I got tired of depending on it. So I built **VPN Connect** — a minimal, native macOS client with its own Fortinet and Check Point engines, written in Rust. No telemetry, no bloat, no surprises. Just a clean interface to manage your VPN profiles and connect.

The window is a native SwiftUI app, simple and focused, with the profile-based approach of [OpenVPN Connect](https://openvpn.net/client/).

## Features

- **Two engines** — Fortinet SSL VPN and Check Point (SSL tunnel); each Profile picks its engine when it is created
- **Multiple VPN profiles** — save and switch between different VPN connections
- **SAML authentication** — full support for SSO/SAML login flows (Fortinet), and the identity provider login in the browser (Check Point)
- **Password auth** — on both engines, with the password stored in the macOS Keychain
- **Second factor** — one-time password (OTP) on both engines, and FortiToken push on Fortinet
- **Networks through the VPN** — limit a Profile to the networks you choose, instead of the routes the gateway sends
- **Full tunnel warning** — the app and the CLI tell you when all your traffic goes through the VPN
- **Certificate trust management** — pin server certificates by SHA256 digest
- **Native macOS app** — system controls, light and dark appearance, keyboard shortcuts and VoiceOver labels
- **Menu bar** — connect, disconnect and switch profiles without opening the window
- **Real-time logs** — monitor connection logs and bandwidth
- **CLI** — the `vpnconnect` command covers what the window does (connect, status, Profiles, settings), with `--json` output
- **Automatic reconnect** — when the tunnel drops or the login expires on the gateway, the session comes back on its own whenever the gateway allows it without the browser, a code or an approval; it can be turned off in Settings
- **Dead tunnel and expiry handling** — the network is restored as soon as the tunnel drops or the session expires; when the session cannot come back, a notification says why
- **Lightweight** — small binary, minimal resource usage

## Installation

### Homebrew (recommended)

```bash
brew tap walcew/tap
brew install --cask vpnconnect
```

### Manual

Download the `.dmg` for your architecture (macOS 13 or later) from [Releases](https://github.com/walcew/vpnconnect/releases):

- **Apple Silicon (M1/M2/M3/M4):** `VPN.Connect_x.x.x_aarch64.dmg`
- **Intel:** `VPN.Connect_x.x.x_x64.dmg`

### First run and upgrades

On first run, the app offers to install its privileged Helper, with a single admin password prompt. The Helper owns the VPN session: it logs in to the gateway, opens the tunnel and applies routes and DNS. There is nothing else to install.

Each new version brings its own Helper: after an upgrade, the app asks you to update it, with the admin password, before the next connection. Profiles, saved passwords and settings stay as they are.

Upgrading from 0.3.x or earlier? Reinstall the Helper once, when the app asks for it: the installer also removes the previous Helper. Extra openfortivpn options saved in a profile (`extra_args`) no longer apply; the app logs a warning when you connect such a profile.

## Check Point

The Check Point engine speaks the SSL tunnel of the gateway and signs in through the identity provider (IdP), in the browser, or with a user name and password. It covers:

- SSL tunnel with the IdP login in the browser
- Password login, with the one-time code the gateway asks for during the login (for example, sent by e-mail): the app asks for it, and on the CLI `vpnconnect otp <code>` sends it
- Split routes from the gateway network ranges
- Split DNS, keepalive, session expiry (with a warning before it) and network change handling
- A Profile with a fixed engine, and `vpnconnect profile add --engine checkpoint` on the CLI

Not supported: IPsec/IKEv2, certificate login, the Mobile Access portal, posture checks and full tunnel.

If the internal names live outside the DNS suffixes the gateway announces, set the Profile DNS domains (`--dns-domain` on the CLI): that list replaces the gateway's.

The protocol the engines speak is documented in [docs/fortinet-protocol.md](docs/fortinet-protocol.md) and [docs/checkpoint-protocol.md](docs/checkpoint-protocol.md).

## Platforms and Roadmap

| Platform | Status |
|---|---|
| macOS 13 (Ventura) or later | Supported |
| Windows, Linux | Planned, no date yet |

Each system gets its own native interface. The VPN engines, the Profiles and the rules stay in Rust, shared by every platform and by the CLI. The decision and its trade-offs are in [ADR 0006](docs/adr/0006-native-swiftui-shell.md) (in Portuguese).

macOS 12 (Monterey) stays on [0.9.0](https://github.com/walcew/vpnconnect/releases/tag/v0.9.0), the last version that runs on it.

## Building from Source

### Requirements

- [Rust](https://rustup.rs/), current stable, through rustup
- Xcode Command Line Tools (`xcode-select --install`); Xcode itself is not needed. CI builds with the ones of macOS 26

### Build

```bash
macos/build.sh release
```

The script builds the Rust workspace, generates the Swift bindings and assembles `VPN Connect.app`, the `.dmg` and the `.app.tar.gz` in `macos/.build/app/release/`. For the other architecture, add its Rust target (`rustup target add x86_64-apple-darwin`) and pass it: `macos/build.sh release x86_64`.

### Development

```bash
macos/build.sh debug             # macos/.build/app/debug/VPN Connect.app
cd rust && cargo test --workspace
```

### Architecture

- `macos/` — the SwiftUI app. It draws the state that comes from Rust and sends actions back.
- `rust/core` — state, rules, texts and the CLI, exposed to Swift through UniFFI.
- `rust/helper` — the privileged Helper, with the VPN engines. The window and the CLI are both clients of its socket.
- `rust/fake-helper` — a scripted Helper for the tests.

The window and the `vpnconnect` command are the same executable: with arguments it runs the CLI, without arguments it opens the window.

## Contributing

Development guidelines, for people and coding agents alike, are in [AGENTS.md](AGENTS.md) (in Portuguese). Optional skills for coding agents are pinned in `skills-lock.json`; restore them with `npx skills install`.

## Tech Stack

- **App:** SwiftUI, with AppKit where needed
- **Core and CLI:** Rust, bridged to Swift with [UniFFI](https://github.com/mozilla/uniffi-rs)
- **VPN engines:** Fortinet SSL VPN client in Rust (rustls, utun, PPP) and Check Point SSL tunnel client in Rust (rustls, utun), both running in the privileged Helper
- **Security:** macOS Keychain for credential storage
- **DNS:** Native macOS `scutil` integration

## Credits

- [OpenVPN Connect](https://openvpn.net/client/) — inspiration for the clean, profile-based interface

## Disclaimer

This project is **not affiliated with, endorsed by, or associated with Fortinet, FortiClient, FortiGate, FortiVPN, or Check Point Software Technologies** in any way. These are registered trademarks of their owners; the app shows the Fortinet and Check Point marks only to tell which firewall a Profile connects to. This is an independent, open-source project.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Author

**Wallacy Santos Ferreira** — [@walcew](https://github.com/walcew)
