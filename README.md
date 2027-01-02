<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/rustnet-heading-dark.svg">
    <img src="./assets/rustnet-heading.svg" alt="RustNet" width="192" height="48">
  </picture>
</h1>

<p align="center">
  <a href="https://ratatui.rs/"><img src="https://ratatui.rs/built-with-ratatui/badge.svg" alt="Built with Ratatui"></a>
  <a href="https://github.com/domcyrus/rustnet/actions"><img src="https://github.com/domcyrus/rustnet/workflows/Rust/badge.svg" alt="Build status"></a>
  <a href="https://crates.io/crates/rustnet-monitor"><img src="https://img.shields.io/crates/v/rustnet-monitor.svg" alt="Crates.io version"></a>
  <a href="https://github.com/domcyrus/rustnet/releases"><img src="https://img.shields.io/github/v/release/domcyrus/rustnet.svg" alt="Latest release"></a>
  <a href="https://repology.org/project/rustnet/versions"><img src="https://repology.org/badge/tiny-repos/rustnet.svg" alt="Packaging status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 license"></a>
</p>

<p align="center"><a href="https://domcyrus.github.io/rustnet/">Website</a> · <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a> | <a href="README.ja.md">日本語</a></p>

<p align="center"><strong>Your network, in your terminal.</strong></p>

RustNet is an open-source, cross-platform network monitor built in Rust. See which processes connect where, in real time.

It bridges the gap between `ss`/`iftop` and Wireshark. RustNet passively monitors TCP, UDP, and QUIC connections on Linux, macOS, Windows, and FreeBSD. It works over SSH and requires no cloud services or active probes.

<p align="center">
  <img src="./assets/rustnet.gif" alt="RustNet demo" width="800">
</p>

## Why RustNet?

- **Independent and privacy-first:** Fully open source under Apache 2.0. No accounts, subscriptions, telemetry, or cloud dependencies. All features are available to everyone, and your network data stays under your control.
- **Process & container attribution:** Matches connections to processes (even short-lived ones) using Linux eBPF (`fentry`/`fexit` and `kprobe`), macOS PKTAP, Windows ETW/IP Helper, and FreeBSD `sockstat` — plus Docker, Podman, LXC, and Kubernetes pod/namespace attribution without daemon sockets.
- **Built-in passive diagnostics:** Spots failed TCP handshakes, resets, zero-window stalls, DNS failures and timeouts, plaintext HTTP 4xx/5xx errors, and legacy/cleartext protocols in one expandable **Health & Host** view.
- **Deep protocol visibility & instant filtering:** Inspects HTTP, HTTPS/TLS (SNI/ALPN), QUIC, DNS, SSH, MySQL, Redis, PostgreSQL, WireGuard, OpenVPN, MQTT, and 802.1Q VLANs. Filter live with vim/fzf-style queries (`process:`, `sni:`, `port:`, `state:`, `container:`, `/regex/`).
- **Strictly passive & security-conscious by design:** Sends zero active probes, supports least-privilege execution, drops root and capture capabilities after initialization, applies platform sandboxing where supported (Linux Landlock, macOS Seatbelt, and Windows token privilege removal with Job Object child-process limits), validates output files, and processes captured data locally. See [SECURITY.md](SECURITY.md) for scope, limits, and optional reverse DNS behavior.
- **Scriptable headless mode & Wireshark exports:** Stream versioned JSON/JSONL deltas (`--headless`) for automation or separate unprivileged metrics exporters, and export PCAP or annotated PCAPNG captures.
- **Shipped in official repositories:** Packaged in **Homebrew Core**, **Arch Linux `extra`**, **Void Linux**, **Alpine `community`**, **Nixpkgs**, **WinGet**, and **Scoop Main**, alongside portable static Linux binaries.

## Install

RustNet is available in official distribution and package repositories as well as prebuilt binaries:

| Platform / Repository | Command |
| --- | --- |
| macOS / Linux (**Homebrew Core**) | `brew install rustnet` |
| Arch Linux (**official `extra` repo**) | `sudo pacman -S rustnet` |
| Void Linux (**official XBPS repo**) | `sudo xbps-install -S rustnet` |
| Alpine Linux (**`edge/community`**) | `apk add rustnet` |
| Nix / NixOS (**Nixpkgs**) | `nix-shell -p rustnet` |
| Ubuntu 22.04+ / Linux Mint 21+ (PPA) | `sudo add-apt-repository ppa:domcyrus/rustnet`<br>`sudo apt update && sudo apt install rustnet` |
| Fedora 43+ (COPR) | `sudo dnf copr enable domcyrus/rustnet`<br>`sudo dnf install rustnet` |
| Windows (**WinGet**) | `winget install --id domcyrus.RustNet --exact --source winget` |
| Windows (**Scoop Main** / **Chocolatey**) | `scoop install rustnet` or `choco install rustnet` |
| Cargo (**prebuilt binary** / source) | `cargo binstall rustnet-monitor` or `cargo install rustnet-monitor` |

Windows also requires [Npcap](https://npcap.com) (default settings are supported since v1.7.0). For static Linux musl binaries, `.deb`/`.rpm`, openSUSE, Pop!_OS, FreeBSD, Docker, Android (Termux), and source builds, see the [installation guide](INSTALL.md).

### Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

This policy covers Windows executables and MSI installers built from the RustNet repository. [Marco Cadetg (@domcyrus)](https://github.com/domcyrus) is the sole committer, reviewer, and signing approver. Each production signing request requires his manual approval in SignPath.

**Privacy policy.** RustNet processes captured traffic locally and has no telemetry. Reverse DNS is enabled by default and can send observed IP addresses to your configured DNS resolver, whose privacy policy applies to those queries. Use `--no-resolve-dns` to disable them. See [Network Communication](SECURITY.md#no-external-communication).

## Quick Start

Packet capture requires platform-specific permissions. After configuring permissions for your OS, start the TUI:

```bash
# Linux (after granting capabilities with setcap, or with sudo):
rustnet

# macOS (sudo enables PKTAP process metadata; root is dropped after init):
sudo rustnet
```

On macOS, configuring BPF access also allows running without `sudo` (falling back to `lsof` for process attribution). See [INSTALL.md](INSTALL.md#permissions-setup) for Linux capabilities, macOS BPF setup, and troubleshooting.

**Optional Map (unreleased):** Run `rustnet geoip update` as a regular user before starting RustNet. [GeoIP setup](INSTALL.md#db-ip-lite-unreleased) · IP Geolocation by [DB-IP](https://db-ip.com) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)).

**Key shortcuts:** `/` to filter connections, `Enter` to inspect details, `a` to group by process, `t` to toggle history, `h` for help, and `q` to quit. See [USAGE.md](USAGE.md) for all controls, filters, headless streaming, and capture exports.

## Screenshots

<table>
  <tr>
    <td colspan="2" align="center"><strong>Health &amp; Host</strong><br>An expanded finding shows which destination refused a TCP connection<br><img src="./assets/screenshots/health-host.png" width="800" alt="RustNet Health &amp; Host with TCP handshake evidence"></td>
  </tr>
  <tr>
    <td align="center"><strong>Overview</strong><br>Live connections and traffic<br><img src="./assets/screenshots/overview.png" width="400" alt="RustNet Overview"></td>
    <td align="center"><strong>Details</strong><br>Process, protocol, and peer information<br><img src="./assets/screenshots/details.png" width="400" alt="RustNet Details"></td>
  </tr>
  <tr>
    <td align="center"><strong>Graph</strong><br>Traffic and application charts<br><img src="./assets/screenshots/graph.png" width="400" alt="RustNet Graph"></td>
    <td align="center"><strong>Activity</strong><br>Traffic by process<br><img src="./assets/screenshots/activity.png" width="400" alt="RustNet Activity"></td>
  </tr>
  <tr>
    <td align="center"><strong>Host sockets</strong><br>Listening and bound endpoints<br><img src="./assets/screenshots/host.png" width="400" alt="RustNet Host sockets"></td>
    <td align="center"><strong>DNS</strong><br>Passive DNS queries and responses<br><img src="./assets/screenshots/dns.png" width="400" alt="RustNet DNS"></td>
  </tr>
</table>

## Documentation

- [Installation](INSTALL.md): platforms, permissions, static binaries, and troubleshooting
- [Usage](USAGE.md): controls, filtering, headless automation, and capture exports
- [Security](SECURITY.md): sandboxing, privilege management, network communication, and supply chain security
- [Architecture](ARCHITECTURE.md): platform backends and performance
- [Profiling](PROFILING.md): CPU and headless snapshot performance profiling
- [Kubernetes and containers](KUBERNETES.md): pod/container attribution and capture exports
- [QUIC inspection](QUIC.md): handshake storage and library compatibility (available since v1.7.0)
- [Tool comparison](COMPARISON.md): how RustNet compares with similar tools
- [Changelog](CHANGELOG.md): releases and upcoming changes
- [Contributing](CONTRIBUTING.md): how to contribute

### Release & compatibility notes

- **Documentation version:** The demo GIF and screenshots show v1.8.0 (recorded with generated traffic in an isolated Linux environment using eBPF `fentry`/`fexit`). Guides linked from `main` may also describe [unreleased changes](CHANGELOG.md#unreleased). For an installed release, use the matching tag (e.g. [v1.8.0 documentation](https://github.com/domcyrus/rustnet/blob/v1.8.0/README.md)) and check `rustnet --version` / `rustnet --help`.
- **Unix output safety (v1.7.0+):** RustNet requires trusted directories for Unix output files and creates diagnostic logs exclusively.
- **ARM DEB packages (v1.7.0+):** Fixes ARM DEB compatibility with older glibc and Debian 13's time64 libraries; see [INSTALL.md](INSTALL.md#debianubuntu-deb-packages).
- **Windows Npcap (v1.7.0+):** Default Npcap settings are supported since v1.7.0; v1.6.0 requires "WinPcap API compatible mode".

## Project Commitment

Your network. Your data. Your tool.

RustNet is an independent open-source project. As an ongoing project commitment (not a legally binding guarantee):

- All features remain freely available under [Apache License 2.0](LICENSE).
- No commercial editions, paid feature tiers, or hosted cloud versions. RustNet is built on the belief that open-source software should stay genuinely open, with every feature freely available to everyone.
- No mandatory accounts, subscriptions, or cloud services are required.
- RustNet does not include telemetry or automatically transmit captured network data.
- Users remain in control of their data, with local processing and explicit, user-initiated exports.
- Development priorities are driven by user needs, technical quality, security, and reliability.

The `rustnet` binary is the supported product. Workspace crate APIs are internal and may change without compatibility shims.

RustNet uses [ratatui](https://github.com/ratatui-org/ratatui) for its terminal UI and [libpcap](https://www.tcpdump.org/)/[Npcap](https://npcap.com/) for packet capture. See [CONTRIBUTORS.md](CONTRIBUTORS.md) for project contributors.

Thank you to [SignPath.io](https://signpath.io/) and the [SignPath Foundation](https://signpath.org/projects/rustnet/) for making Windows code signing free for open source projects like RustNet.

Licensed under [Apache License 2.0](LICENSE).
