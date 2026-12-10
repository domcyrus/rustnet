<p align="center"><strong>English</strong> | <a href="COMPARISON.zh-CN.md">简体中文</a> | <a href="COMPARISON.ja.md">日本語</a></p>

# Comparison with Similar Tools

> **Last verified:** 2026-12-10. Network monitoring tools evolve over time. Every entry below reflects public primary sources available on this date. If something has changed or is inaccurate, please open an issue or pull request with a source link.

Different network monitoring tools are built for different jobs, from lightweight bandwidth views to active diagnostics and full packet forensics. This page summarizes how RustNet compares with several widely used open-source tools across licensing, governance, privacy, and technical capabilities, including areas where other tools offer features RustNet intentionally does not build.

## Licensing, Governance, and Data Handling

| Characteristic | RustNet | NetWatch | Wireshark / TShark | bandwhich | NetHogs | iftop |
| --- | --- | --- | --- | --- | --- | --- |
| **License** | Apache 2.0 (includes explicit patent grant) | MIT (TUI and `netwatch-sdk`; no explicit patent grant) | GPL-2.0-or-later | MIT | GPL-2.0-or-later | GPL-2.0-or-later |
| **Project governance** | Independent open-source project | Open-source TUI and SDK alongside NetWatch Labs | Wireshark Foundation (nonprofit) | Independent open-source project | Independent open-source project | Independent open-source project |
| **Commercial / cloud ecosystem** | None | Separate NetWatch Cloud SaaS (closed-source backend) | Third-party training and support ecosystem; core tool is open source | None | None | None |
| **Accounts and cloud dependencies** | None | None for local TUI use (accounts apply to NetWatch Cloud; optional `--remote` streaming) | None | None | None | None |
| **Telemetry and local data processing** | Local processing, no telemetry. Optional reverse DNS on by default (`--no-resolve-dns` disables it); local GeoIP databases | Local processing by default, no automatic cloud upload. Optional `--remote`, `geoip update`, active probes, and off-by-default AI Insights | Local processing, no telemetry. Optional name resolution can be disabled | Local processing, no telemetry. Optional reverse DNS (`--no-resolve` disables it) | Local processing, no telemetry | Local processing, no telemetry. Optional reverse DNS (`-n` disables it) |

## Technical Capabilities and Platform Support

| Characteristic | RustNet | NetWatch | Wireshark / TShark | bandwhich | NetHogs | iftop |
| --- | --- | --- | --- | --- | --- | --- |
| **Monitoring model** | Passive read-only capture (no active probes; requires capture permissions) | Packet capture and socket inspection plus active probing (latency, traceroute, target probes); runs unprivileged for basic interface/socket views | Passive capture and offline packet forensics | Passive packet capture (packet sizes) | Passive packet capture | Passive packet capture |
| **Process attribution** | Linux (eBPF + procfs), macOS (PKTAP + `lsof`), Windows (ETW + IP Helper), FreeBSD (`sockstat`) | Linux (procfs + eBPF hints via `netwatch-sdk`), macOS (`lsof` / PKTAP), Windows (IP Helper), FreeBSD (`sockstat`) | Yes in recent releases (`--process-info` via `dumpcap`): Linux (`NETLINK_SOCK_DIAG` + `/proc/<pid>/fd`, requires `CAP_SYS_PTRACE`/root for other users and skips already-closed sockets), macOS (`libproc`, plus `pktap` decode), Windows (IP Helper + Toolhelp); no FreeBSD backend | Linux (`/proc`), macOS (`lsof`), Windows (WinAPI) | Linux (`/proc`); macOS and FreeBSD show connections only | No (grouped by host and port pair) |
| **Container and Kubernetes attribution** | Built-in Linux container attribution (Docker, Podman, LXC via cgroups) and optional `kubernetes` feature (local cgroups and kubelet logs, plus `kubectl-rustnet`) | No built-in Kubernetes or cgroup pod attribution documented in current release (runs in containers with `--net=host --pid=host`) | No native host pod/container attribution (`tshark`/`dumpcap` commonly used in debug containers) | No built-in container or Kubernetes attribution | No built-in container or Kubernetes attribution | No built-in container or Kubernetes attribution |
| **Protocol inspection (metadata / DPI)** | Built-in passive DPI for ~20 common protocols (HTTP, TLS/SNI, DNS, SSH, QUIC, databases, VPN handshakes, LAN protocols) | Built-in packet decode (HTTP, TLS/SNI, DNS, QUIC, JA4) plus baseline diagnostics and egress policy linting | Thousands of protocol dissectors | No | No | No |
| **Payload inspection and TLS decryption** | No (metadata-only DPI; use Wireshark or NetWatch for full payloads or TLS decryption) | Yes (live packet inspection and optional TLS 1.2/1.3 decryption via `SSLKEYLOGFILE`) | Yes (full packet payload inspection, stream reassembly, and TLS/protocol decryption) | No | No | No |
| **Sandboxing and privilege reduction** | Post-init capability drop and root UID drop (Linux, macOS, FreeBSD); Linux Landlock; macOS Seatbelt; Windows token privilege removal and Job Object limits (no Windows filesystem/network sandbox; FreeBSD has UID drop only, no Capsicum yet) | Linux capability drop, Landlock worker policy, and per-thread `socket(2)` restrictions on supported Linux architectures; macOS, Windows, and FreeBSD sandbox backends not yet implemented | Privilege separation via `dumpcap` (capture isolated from unprivileged dissectors) | Linux file capabilities (`setcap`); no built-in post-init sandbox | Linux file capabilities (`setcap`); no built-in post-init sandbox | No built-in post-init sandbox |
| **Headless operation and metrics** | `--headless` streaming versioned JSONL (with optional incremental deltas and passive findings) or single JSON snapshot; relies on external exporters for Prometheus | `diagnose run --format json`, built-in Prometheus exporter (`daemon --metrics`), optional `--remote` streaming | `tshark` and `dumpcap` (JSON, EK, PDML, text outputs) | Raw text output (`--raw`) | Trace mode (`-t`) | Text mode (`-t`) |
| **Capture export** | PCAP (with `.connections.jsonl` sidecar) and live-annotated PCAPNG | PCAP and PCAPNG (experimental JSON packet comments) | Native PCAPNG and PCAP | No | No | No |
| **Supported operating systems** | Linux, macOS, Windows, FreeBSD | Linux, macOS, Windows, FreeBSD | Linux, macOS, Windows, BSD, and other Unix-like systems | Linux, macOS, Windows (best-effort Android) | Linux (full process attribution); macOS and FreeBSD (connections only) | Linux, macOS, BSD, and other Unix-like systems |

## Notes on Individual Tools

### RustNet

RustNet is an independent Apache 2.0 project with no commercial edition, paid feature tiers, or cloud service. It focuses on passive, local-first live connection monitoring with process, container, and Kubernetes attribution, metadata-only DPI, headless JSON snapshots, Wireshark-compatible PCAP/PCAPNG export, and post-initialization sandboxing across multiple platforms. It deliberately avoids active probing, TLS decryption, and full payload retention. See [SECURITY.md](SECURITY.md) for sandboxing scope and network communication details, and [ARCHITECTURE.md](ARCHITECTURE.md) for platform backend details.

### NetWatch

NetWatch (`netwatch-tui`) is a terminal network diagnostics tool written in Rust that pairs packet capture and socket inspection with active diagnostics (such as hop latency budgets, traceroute, egress policy linting, and diagnostic rules), a built-in Prometheus metrics daemon, unprivileged interface/socket views, and optional TLS decryption via `SSLKEYLOGFILE`.

Its licensing and ecosystem have three distinct parts:

- **`netwatch` (TUI):** MIT-licensed and runs locally without an account, subscription, or automatic upload to a cloud service.
- **`netwatch-sdk`:** MIT-licensed shared Rust crate providing wire-format types, collectors, and eBPF event collection. In `netwatch`'s `Cargo.toml`, the default `ebpf` feature depends on `netwatch-sdk`.
- **NetWatch Cloud:** A separate hosted SaaS offering from NetWatch Labs for multi-host fleet monitoring using `netwatch-agent` and `netwatch-sdk`. According to the `netwatch-sdk` README, the `netwatch-cloud` SaaS backend is closed source.

### Wireshark and TShark

Wireshark and its command-line companion TShark are the reference tools for deep packet forensics, supporting thousands of protocol dissectors and full payload inspection. Recent releases also add native host process attribution (`--process-info`) in `dumpcap`, `tshark`, and the GUI using OS socket-table lookups (`NETLINK_SOCK_DIAG` and `/proc/<pid>/fd` on Linux, `libproc` on macOS, and IP Helper on Windows). Because Linux attribution relies on socket-table and `/proc` polling rather than eBPF, short-lived or already-closed sockets can be missed and attributing other users' processes requires `CAP_SYS_PTRACE` or root. RustNet complements Wireshark for live terminal connection monitoring (with Linux eBPF, macOS PKTAP, Windows ETW, and FreeBSD `sockstat`) and can export captures via `--pcapng-export` or `--pcap-export` for deeper Wireshark analysis.

### bandwhich, NetHogs, and iftop

- **bandwhich** is a lightweight MIT-licensed Rust TUI that summarizes bandwidth by process, connection, and remote address without DPI or capture export. Its repository README notes that it is currently in passive maintenance.
- **NetHogs** is a mature GPL-2.0 tool focused on grouping live bandwidth by process on Linux using `/proc` and `libpcap`.
- **iftop** is a classic GPL-2.0 console tool focused on real-time interface bandwidth between host and port pairs without process attribution or DPI.

## Primary Sources

Verified on 2026-12-10:

- **RustNet:** [Repository](https://github.com/domcyrus/rustnet), [Cargo.toml](Cargo.toml), [SECURITY.md](SECURITY.md), [ARCHITECTURE.md](ARCHITECTURE.md), [KUBERNETES.md](KUBERNETES.md)
- **NetWatch:** [netwatch repository](https://github.com/matthart1983/netwatch), [netwatch Cargo.toml](https://github.com/matthart1983/netwatch/blob/main/Cargo.toml), [netwatch CAPABILITIES.md](https://github.com/matthart1983/netwatch/blob/main/docs/CAPABILITIES.md), [netwatch-sdk repository](https://github.com/matthart1983/netwatch-sdk), [NetWatch Cloud](https://www.netwatchlabs.com/cloud)
- **Wireshark / TShark:** [Wireshark website](https://www.wireshark.org/), [Wireshark repository](https://github.com/wireshark/wireshark), [Wireshark COPYING](https://github.com/wireshark/wireshark/blob/master/COPYING), [process_lookup-linux.c](https://github.com/wireshark/wireshark/blob/master/wsutil/process_lookup-linux.c)
- **bandwhich:** [bandwhich repository](https://github.com/imsnif/bandwhich), [bandwhich Cargo.toml](https://github.com/imsnif/bandwhich/blob/main/Cargo.toml)
- **NetHogs:** [NetHogs repository](https://github.com/raboof/nethogs), [NetHogs COPYING](https://github.com/raboof/nethogs/blob/main/COPYING)
- **iftop:** [iftop homepage](https://www.ex-parrot.com/~pdw/iftop/)
