# VPN Connect

A lightweight, open-source client for FortiGate SSL-VPN, Check Point VPN and OpenVPN on macOS and Windows, with a GUI and a CLI.

![VPN Connect](docs/screenshots/vpnconnect.png)

## Why?

If you've ever used the official FortiClient on macOS, you know the pain: bloated, buggy, and unreliable. Constant crashes, broken updates, and features you never asked for getting in the way of the one thing you need — a VPN connection.

I got tired of depending on it. So I built **VPN Connect** — a minimal, native client with its own Fortinet, Check Point and OpenVPN engines, written in Rust, first for macOS and now for Windows too. No telemetry, no bloat, no surprises. Just a clean interface to manage your VPN profiles and connect.

The window is native on each system, SwiftUI on macOS and WinUI 3 on Windows: simple and focused, with the profile-based approach of [OpenVPN Connect](https://openvpn.net/client/).

## Features

- **Three engines** — Fortinet SSL VPN, Check Point (SSL tunnel) and [OpenVPN](#openvpn); each Profile picks its engine when it is created
- **Multiple VPN profiles** — save and switch between different VPN connections
- **Share a Profile** — export it to a `.vpnconnect` file and send it; whoever gets it imports it, checks the gateway and fills in their own user name and password, which never go in the file
- **SAML authentication** — full support for SSO/SAML login flows (Fortinet), and the identity provider login in the browser (Check Point)
- **Password auth** — on the three engines, with the password stored in the macOS Keychain or in Windows Credential Manager
- **Second factor** — one-time password (OTP) on the three engines, and FortiToken push on Fortinet
- **Networks through the VPN** — limit a Profile to the networks you choose, instead of the routes the gateway sends
- **Full tunnel warning** — the app and the CLI tell you when all your traffic goes through the VPN
- **Certificate trust management** — pin server certificates by SHA256 digest
- **Native apps** — system controls, light and dark appearance, keyboard shortcuts and screen reader labels
- **Menu bar and notification area** — connect, disconnect and switch profiles without opening the window
- **Real-time logs** — monitor connection logs and bandwidth
- **CLI** — the `vpnconnect` command covers what the window does (connect, status, Profiles, settings), with `--json` output
- **Browser login by an AI agent** — `vpnconnect connect --browser "<command>"` opens the SAML login in the browser the agent drives, and the skill that `vpnconnect skill install` sets up teaches it to finish the login. The agent brings its own browser, password manager and OTP source
- **Automatic reconnect** — when the tunnel drops or the login expires on the gateway, the session comes back on its own whenever the gateway allows it without the browser, a code or an approval; it can be turned off in Settings
- **Dead tunnel and expiry handling** — the network is restored as soon as the tunnel drops or the session expires; when the session cannot come back, a notification says why
- **Lightweight** — small binary, minimal resource usage

## Installing on macOS

### Homebrew (recommended)

```bash
brew tap walcew/tap
brew install --cask vpnconnect
```

### Manual

Download the `.dmg` for your architecture (macOS 13 or later) from [Releases](https://github.com/walcew/vpnconnect/releases):

- **Apple Silicon (M1/M2/M3/M4):** `VPN.Connect_x.x.x_aarch64.dmg`
- **Intel:** `VPN.Connect_x.x.x_x64.dmg`

From 1.2.1 on, the app is signed with the Developer ID of NUVEM.ONLINE LTDA and notarized by Apple.

### First run and upgrades

On first run, the app offers to install its privileged Helper, with a single admin password prompt. The Helper owns the VPN session: it logs in to the gateway, opens the tunnel and applies routes and DNS. There is nothing else to install.

Each new version brings its own Helper: after an upgrade, the app asks you to update it, with the admin password, before the next connection. Profiles, saved passwords and settings stay as they are.

Upgrading from 1.2.0 or earlier? macOS asks once for each saved password whether VPN Connect may read it: choose **Always Allow**. From 1.2.1 on, new versions keep that permission.

Upgrading from 0.3.x or earlier? Reinstall the Helper once, when the app asks for it: the installer also removes the previous Helper. Extra openfortivpn options saved in a profile (`extra_args`) no longer apply; the app logs a warning when you connect such a profile.

## Installing on Windows

Windows ships as an `.msi` attached to the same [release](https://github.com/walcew/vpnconnect/releases) as the macOS app, with the same version. Releases up to 1.0.1 are macOS only.

You need **Windows 11, on x64 or ARM64**. Download the installer for your PC:

- **x64 (Intel and AMD):** `VPN.Connect_x.x.x_x64.msi`
- **ARM64 (Snapdragon):** `VPN.Connect_x.x.x_aarch64.msi`

The port is new. The automated tests run on both architectures, with the three engines against fake gateways, and the app has also been tried by hand on Windows, with a real gateway too. Not every gateway and sign-in method has been covered, so please [report what you find](https://github.com/walcew/vpnconnect/issues), without gateway addresses or credentials. Windows 10 is not blocked, but it is neither tested nor supported.

### The unknown publisher warning

The installer is **not signed**, so Windows does not know who published it. SmartScreen stops a downloaded installer with "Windows protected your PC": choose **More info**, check the file name (the publisher reads "Unknown publisher"), then **Run anyway**. The administrator prompt that follows also says the publisher is unknown. Run it only if you downloaded the file from the releases page of this repository; its SHA-256 is in `checksums-sha256.txt`, in the same release, and `Get-FileHash` prints the one of your download.

### What gets installed

One administrator prompt installs the window, the `vpnconnect` command and the Helper, a Windows service, in `C:\Program Files\VPN Connect`. It adds a Start menu entry and puts the folder on the `PATH`, so open a new terminal before you run `vpnconnect`.

To upgrade, run the newer `.msi` over the old one: it ends the session, replaces the Helper and starts it again. To remove it, use **Settings > Apps**: the service and what the VPN left on the network go away. Either way, your Profiles and saved passwords stay in your user account.

![VPN Connect on Windows](docs/screenshots/windows.png)

![Editing a Profile on Windows, dark theme](docs/screenshots/windows-dark.png)

### What is different from macOS

The features and the CLI commands are the same. What changes:

- There is no separate Helper step on first run or after an upgrade: the installer takes care of it.
- Passwords are stored in Windows Credential Manager, one item per Profile. An OpenVPN Profile has one more for each of its keys.
- The app lives in the notification area instead of the menu bar.
- With the app opened as administrator, Windows does not show its notifications.
- `vpnconnect` is a console program of its own (`vpnconnect.exe`), not the window's executable. `vpnconnect helper install` and `helper uninstall` ask for administrator permission, or run directly in an elevated terminal.
- The Helper serves the person using the PC, at the console or over Remote Desktop, and administrators in an elevated terminal.
- The tunnel uses [Wintun](https://www.wintun.net/), and split DNS uses the Name Resolution Policy Table (NRPT). **On a PC whose DNS rules are managed by group policy, split DNS is not applied**: the session connects without the VPN's DNS servers, and the log says so. In full tunnel the VPN's DNS is set, but a name it does not know may be resolved outside the VPN.

## Check Point

The Check Point engine speaks the SSL tunnel of the gateway and signs in through the identity provider (IdP), in the browser, or with a user name and password. It covers:

- SSL tunnel with the IdP login in the browser
- Password login, with the one-time code the gateway asks for during the login (for example, sent by e-mail): the app asks for it, and on the CLI `vpnconnect otp <code>` sends it
- Split routes from the gateway network ranges
- Split DNS, keepalive, session expiry (with a warning before it) and network change handling
- A Profile with a fixed engine, and `vpnconnect profile add --engine checkpoint` on the CLI

Not supported: IPsec/IKEv2, certificate login, the Mobile Access portal, posture checks and full tunnel.

If the internal names live outside the DNS suffixes the gateway announces, set the Profile DNS domains (`--dns-domain` on the CLI): that list replaces the gateway's.

The protocol the engines speak is documented in [docs/fortinet-protocol.md](docs/fortinet-protocol.md), [docs/checkpoint-protocol.md](docs/checkpoint-protocol.md) and [docs/openvpn-protocol.md](docs/openvpn-protocol.md).

## OpenVPN

OpenVPN is the third engine, and it is still being built. This version connects over UDP or TCP, with a certificate, a user name and password, or both, and with the control channel key of the file (`tls-auth`, `tls-crypt` or `tls-crypt-v2`) if it has one. It tries the gateways of the file in order, or shuffled with `remote-random`, until one answers. The packets go with AES-GCM, ChaCha20-Poly1305 or AES-CBC, whichever the gateway picks among the ciphers of the file, and are never compressed: a gateway that requires compression is refused. A gateway may also ask for a code, along with the password (`static-challenge` in the file) or during the login. One that requires signing in through the browser is not supported. The keys are renewed while the session is up, without losing traffic. Over UDP the session follows you to another network when the gateway allows it. After a drop, it comes back with the token the gateway gave, with the certificate or with the saved password.

An OpenVPN Profile comes from an `.ovpn` file. The window imports it (**Import…**, or **New Profile** with the OpenVPN engine), and shows the gateways, the certificate authority and the sign-in before you save. `vpnconnect profile import <file.ovpn>` does the same. Either way VPN Connect creates the Profile, puts its keys and password in the Keychain or in Credential Manager, and never runs a script from the file. An option that VPN Connect does not support refuses the whole file, with the line it is on. Afterwards you can change the name, the user name, the password, the DNS domains and the networks; the rest comes from the file, so a renewed file becomes a new Profile. To share the VPN, send the original `.ovpn`: an OpenVPN Profile is not exported.

## Platforms and Roadmap

| Platform | Status |
|---|---|
| macOS 13 (Ventura) or later | Supported |
| Windows 11, x64 and ARM64 | Supported, from the first release with an `.msi` |
| Linux | Planned, no date yet |

Each system gets its own native interface. The VPN engines, the Profiles and the rules stay in Rust, shared by every platform and by the CLI. The decisions and their trade-offs are in [ADR 0006](docs/adr/0006-native-swiftui-shell.md) and [ADR 0008](docs/adr/0008-windows-port-winui-shell.md) (in Portuguese).

macOS 12 (Monterey) stays on [0.9.0](https://github.com/walcew/vpnconnect/releases/tag/v0.9.0), the last version that runs on it.

## Building from Source

### macOS

Requirements:

- [Rust](https://rustup.rs/), current stable, through rustup
- Xcode Command Line Tools (`xcode-select --install`); Xcode itself is not needed. CI builds with the ones of macOS 26

Build:

```bash
macos/build.sh release
```

The script builds the Rust workspace, generates the Swift bindings and assembles `VPN Connect.app`, the `.dmg` and the `.app.tar.gz` in `macos/.build/app/release/`. For the other architecture, add its Rust target (`rustup target add x86_64-apple-darwin`) and pass it: `macos/build.sh release x86_64`. The result has an ad hoc signature: macOS asks again for the saved passwords after each build.

### Windows

The Windows app and its `.msi` are built in a Linux container, from macOS or any machine with Docker, with about 6 GB of memory for it:

```bash
windows/build.sh release x86_64   # or aarch64; windows/.build/app/release/
```

### Development

```bash
macos/build.sh debug             # macos/.build/app/debug/VPN Connect.app
windows/build.sh debug           # windows/.build/app/debug/<architecture>/
cd rust && cargo test --workspace
```

### Architecture

- `macos/` — the SwiftUI app. It draws the state that comes from Rust and sends actions back.
- `windows/` — the WinUI 3 app, in C#, which does the same, and the installer.
- `rust/core` — state, rules, texts and the CLI, exposed to Swift and C# through UniFFI.
- `rust/helper` — the privileged Helper, with the VPN engines. The window and the CLI are both clients of its socket on macOS and of its named pipe on Windows.
- `rust/fake-helper` — a scripted Helper for the tests.

On macOS the window and the `vpnconnect` command are the same executable: with arguments it runs the CLI, without arguments it opens the window. On Windows they are two, side by side.

## Contributing

Development guidelines, for people and coding agents alike, are in [AGENTS.md](AGENTS.md) (in Portuguese). Optional skills for coding agents are pinned in `skills-lock.json`; restore them with `npx skills install`.

## Tech Stack

- **App:** SwiftUI, with AppKit where needed, on macOS; C# with WinUI 3, compiled with Native AOT, on Windows
- **Core and CLI:** Rust, bridged to Swift with [UniFFI](https://github.com/mozilla/uniffi-rs) and to C# with [uniffi-bindgen-cs](https://github.com/NordSecurity/uniffi-bindgen-cs)
- **VPN engines:** Fortinet SSL VPN client in Rust (rustls, PPP) and Check Point SSL tunnel client in Rust (rustls), both running in the privileged Helper, over utun on macOS and Wintun on Windows
- **Security:** macOS Keychain and Windows Credential Manager for credential storage
- **DNS:** `scutil` on macOS, the NRPT on Windows

## Credits

- [OpenVPN Connect](https://openvpn.net/client/) — inspiration for the clean, profile-based interface
- [Wintun](https://www.wintun.net/) — the tunnel driver on Windows, shipped unmodified under its own license

## Disclaimer

This project is **not affiliated with, endorsed by, or associated with Fortinet, FortiClient, FortiGate, FortiVPN, Check Point Software Technologies, or OpenVPN Inc.** in any way. These are registered trademarks of their owners; the app shows the Fortinet, Check Point and OpenVPN marks only to tell what kind of gateway a Profile connects to. This is an independent, open-source project.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Author

**Wallacy Santos Ferreira** — [@walcew](https://github.com/walcew)
