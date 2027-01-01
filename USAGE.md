<p align="center"><strong>English</strong> | <a href="USAGE.zh-CN.md">简体中文</a> | <a href="USAGE.ja.md">日本語</a></p>

# Usage Guide

> **Documentation version:** On `main`, this guide describes development code and may include unreleased features. For v1.8.0, use the [v1.8.0 usage guide](https://github.com/domcyrus/rustnet/blob/v1.8.0/USAGE.md). Check `rustnet --version` for your installed version and `rustnet --help` for its supported options.

This guide covers detailed usage of RustNet, including command-line options, keyboard controls, filtering, sorting, and understanding connection lifecycle.

## Table of Contents

- [Terminal views](#compact-terminals)
- [Traffic charts](#traffic-charts)
- [Running RustNet](#running-rustnet)
- [Command-line Options](#command-line-options)
- [Headless Mode](#headless-mode)
- [Keyboard Controls](#keyboard-controls)
- [Mouse Controls](#mouse-controls)
- [Filtering](#filtering)
- [Sorting](#sorting)
- [Process Grouping](#process-grouping)
- [Network Statistics Panel](#network-statistics-panel)
- [Process Activity](#process-activity)
- [Host Socket Inventory](#host-socket-inventory)
- [Passive DNS Analytics](#passive-dns-analytics)
- [Interface Statistics](#interface-statistics)
- [Connection Lifecycle & Visual Indicators](#connection-lifecycle--visual-indicators)
- [Logging](#logging)

## Running RustNet

Packet capture requires elevated privileges on most systems. See [INSTALL.md](INSTALL.md) for detailed permission setup instructions.

**Quick start:**

```bash
# Run with sudo on Unix-like systems
sudo rustnet

# Or grant capabilities to run without sudo (see INSTALL.md for details)
# Linux example (modern kernel 5.8+):
sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' /path/to/rustnet
rustnet
```

On Windows, install Npcap and run `rustnet.exe` from PowerShell or Command
Prompt. Capture permissions depend on the Npcap installation. See the
[Windows installation steps](INSTALL.md#windows-msi-installation).

**Basic usage examples:**

```bash
# Run with default settings
# macOS: Uses PKTAP for process metadata
# Linux/Other: Auto-detects active interface
rustnet

# Specify network interface
rustnet -i eth0
rustnet --interface wlan0

# Linux: Monitor all interfaces simultaneously
rustnet -i any

# Filter out localhost connections (already filtered by default)
rustnet --no-localhost

# Show localhost connections (override default filtering)
rustnet --show-localhost

# Set the UI or headless snapshot refresh interval (in milliseconds)
rustnet -r 500
rustnet --refresh-interval 2000

# Disable deep packet inspection
rustnet --no-dpi

# Pick a color theme (muted, vivid, catppuccin-mocha, tokyo-night, gruvbox, nord)
rustnet --theme tokyo-night

# Disable reverse DNS lookups (enabled by default)
rustnet --no-resolve-dns

# Enable logging with specific level (options: error, warn, info, debug, trace)
rustnet -l debug
rustnet --log-level info

# View help and all options
rustnet --help
```

## Command-line Options

```
Usage: rustnet [OPTIONS]

Options:
  -i, --interface <INTERFACE>            Network interface to monitor
      --no-localhost                     Filter out localhost connections (default: filtered)
      --show-localhost                   Show localhost connections (overrides default filtering)
      --headless                         Run without the interactive terminal UI
      --list-interfaces                  List capture interfaces as JSON and exit without starting capture
      --doctor                           Check capture privileges, process attribution, sandboxing, and setup, then exit
      --doctor-format <FORMAT>           Doctor output format: text (default) or json
                                         [default: text]
      --stop-on-stdin-close              Stop headless capture when the controlling stdin pipe closes
      --include-historic                 Include retained closed connections in headless snapshots
      --headless-details <LEVEL>         Headless detail level: basic or full protocol, health and network metadata
                                         [default: basic]
      --capture-accounting               Collect lifetime capture and process-attribution coverage in headless output
      --duration <SECONDS>               Stop headless monitoring after this many seconds
      --output <FORMAT>                  Headless output format: jsonl (snapshots), jsonl-delta (incremental),
                                         or json (final snapshot)
      --filter <QUERY>                   Filter headless output using the shared connection filter syntax
  -r, --refresh-interval <MILLISECONDS>  UI and headless snapshot refresh interval in milliseconds
                                         [default: 500]
      --no-dpi                           Disable deep packet inspection
      --no-resolve-dns                   Disable reverse DNS lookups (enabled by default)
      --show-ptr-lookups                 Show PTR lookup connections (hidden by default)
  -l, --log-level <LEVEL>                Set the log level (if not provided, no logging will be enabled)
      --json-log <FILE>                  Enable JSON logging of connection events to specified file
      --pcap-export <FILE>               Export captured packets to PCAP file for Wireshark analysis
      --pcapng-export <FILE>             Export captured packets to annotated PCAPNG file for Wireshark analysis
      --private-view                     Start the TUI in a pseudonymous connection view (F4). Logs remain unchanged
      --no-color                         Disable all colors in the UI (also respects NO_COLOR env var)
      --theme <PRESET>                   Color theme: muted (default), vivid, catppuccin-mocha,
                                         tokyo-night, gruvbox, nord. Overrides the theme set in the
                                         config file (~/.config/rustnet/config.toml)
      --rate-unit <UNIT>                 Traffic rate display units: bytes (default: B/s, KiB/s, MiB/s)
                                         or bits (SI: bps, kbps, Mbps, Gbps). Overrides [view]
                                         rate_unit in the config file (~/.config/rustnet/config.toml)
      --geoip-country <PATH>             Path to GeoLite2-Country.mmdb or IP2Location LITE DB1 MMDB (auto-discovered if not specified)
      --geoip-asn <PATH>                 Path to GeoLite2-ASN.mmdb or IP2Location ASN LITE MMDB (auto-discovered if not specified)
      --geoip-city <PATH>                Path to GeoLite2-City.mmdb or IP2Location LITE DB11 MMDB (auto-discovered if not specified)
      --no-geoip                         Disable GeoIP lookups entirely
  -f, --bpf-filter <FILTER>              BPF filter expression for packet capture
      --no-sandbox                       Disable platform sandboxing
      --sandbox-strict                   Require full sandbox enforcement or exit
      --no-uid-drop                      Keep running as root instead of dropping to
                                         SUDO_UID/SUDO_GID (or nobody) after initialization (Linux, macOS, and FreeBSD)
  -h, --help                             Print help
  -V, --version                          Print version
```

Builds compiled with the optional `kubernetes` feature (including the official Docker image) additionally expose `--kubernetes <MODE>`. See [`--kubernetes`](#--kubernetes-mode-optional-feature) below.

### Environment Diagnostics (`--doctor`)

> **Unreleased (`main` only).**

Run `rustnet --doctor` to inspect whether packet capture, optimal process attribution (`eBPF`/`PKTAP`/`ETW`/`sockstat`), platform sandboxing (including `--sandbox-strict`), `config.toml`, and optional GeoIP databases are ready on the current host without opening a live capture:

```bash
# Human-readable environment report
rustnet --doctor

# Machine-readable JSON report (useful for scripts or bug reports)
rustnet --doctor --doctor-format json

# Check a specific interface or option combination
rustnet --doctor -i eth0
```

`--doctor` conflicts with `--headless` and `--list-interfaces`, respects `--no-color` and `NO_COLOR`, and never modifies system permissions or starts packet capture.

Exit code 0 means capture is ready. A blocking failure returns 1. On Windows, Npcap can list an adapter even when the current user cannot open it. If the other checks pass, doctor returns 2, sets JSON `ready` to `false`, and reports capture access as `unverified`. Starting a capture on that adapter confirms access.

### Headless Mode

> **Available since v1.7.0.**

RustNet starts its interactive TUI by default. If either stdin or stdout is not a terminal, interactive startup is refused before packet capture begins. Scripts, pipelines, schedulers, and services must opt in explicitly with `--headless`.

```bash
# Stream snapshots until interrupted
rustnet --headless

# Stop after 60 seconds and emit one final snapshot
rustnet --headless --duration 60 --output json

# Stream only matching connections
rustnet --headless --filter 'process:curl app:https'
```

Since v1.8.0, extended output is opt-in. `--headless-details full` adds
protocol, health, network, account-name and lifecycle fields on each connection,
plus a top-level `findings` report (`summary` counts and structured `items` with
bounded `observations`, evaluated over the five-minute window and active filter).
The default `--headless-details basic` preserves the basic schema and omits
`findings` and extended per-connection fields.
`--capture-accounting` independently enables lifetime captured, tracked and
process-attributed frame-byte totals under `stats.capture_accounting`; otherwise
that field is absent. These options require `--headless`. Accounting publishes
once per processor batch and survives UI counter resets. Ownership is recorded
when each packet is processed, without retroactive attribution. Full details
respect the existing DNS/DPI settings and can increase CPU use and output size.
Account names resolve in the background on Unix. Pending, unavailable, or
capacity-limited lookups use numeric IDs, including in terminal records, so
directory services cannot delay shutdown. Later snapshots can replace those IDs
with resolved names. The lookup queue and account cache are bounded.

The headless controls are:

- **`--headless`**: disables terminal setup and reserves stdout for machine-readable records only. Diagnostics go to stderr or configured log files.
- **`--duration <SECONDS>`**: stops after a positive whole number of seconds. Without it, monitoring continues until a supported shutdown signal arrives. JSONL also stops when it discovers that its output pipe has closed. Headless shutdown signals are SIGINT, SIGTERM, and SIGHUP on Unix, and Ctrl+C and Ctrl+Break on Windows.
- **`--output jsonl|jsonl-delta|json`**: selects the output shape. JSONL is the default and writes versioned latest-value snapshots, one JSON object per line. Under output backpressure, a stale queued snapshot is replaced by the newest one; consumers can detect skipped `runtime.snapshot_generation` values. After a duration or signal shutdown, JSONL also writes a final terminal record containing the termination reason and shutdown result. `jsonl-delta` (available since v1.8.0) opts into schema version 2 incremental updates (see below). JSON waits for shutdown and writes exactly one final versioned record.
- **`--filter <QUERY>`**: applies the same connection-filter syntax as the TUI, including fields such as `port:`, `src:`, `dst:`, `sni:`, `process:`, `state:`, and `proto:`, plus `/pattern/` regular expressions.

#### Headless automation (available since v1.8.0)

`--list-interfaces` returns a JSON array of capture interfaces (`name`, nullable
`description`, and `addresses`) without opening capture. It does not require
`--headless`; Windows still requires the Npcap runtime for enumeration.

For a controller-owned capture, use `--headless --stop-on-stdin-close` and keep
stdin open. EOF or a read failure requests normal shutdown and terminal output.
`--include-historic` includes retained closed connections within the engine's
retention limits. Both flags require `--headless`.

Full metadata and capture accounting work with `jsonl`, `json`, and `jsonl-delta`.
Deltas replace complete connection records, including late metadata and changing
lifecycle countdowns. Unchanged historic records reuse encoded JSON within the
existing cache limits. Linux process details retain executable paths observed at
startup when later procfs access is denied. Reuse requires matching PID, process start time, and
socket identity; unverifiable or changed identities stay unresolved.

#### Schema contract

The default `jsonl` and `json` wire schema is `schema_version = 1`. Every record is a snapshot object with these top-level fields: `schema_version`, `type`, `timestamp`, `runtime`, `sandbox`, `stats`, `tcp_attempts`, `filter`, `connection_count`, and `connections` (plus an optional additive `findings` object when `--headless-details full` is enabled). A terminal record sets `runtime.status` to `stopping`, `stopped`, or `stopped_with_errors`, and includes `runtime.termination_reason` and `runtime.shutdown`. Connection records cover endpoints, process attribution, traffic, protocol timing, GeoIP, and optional Kubernetes metadata. The `rtt` object includes current, initial, smoothed TCP, DNS, LLMNR, NetBIOS, ICMP echo, STUN, and NTP timings in milliseconds. Optional enrichment and timing fields remain null until discovered; connections drained during shutdown can appear before process, GeoIP, or Kubernetes enrichment completes. Consumers must branch on `schema_version` and tolerate unknown additive fields.

Since v1.8.0, RustNet reuses encoded JSON for unchanged historic headless connections. The cache retains at most 10,000 records and 16 MiB of encoded connection JSON, plus their projected fields and bookkeeping. It compares all exported connection fields, so late metadata and final counters still update. In `jsonl` and `json` mode, every output record remains a full snapshot with schema version 1; snapshot construction and output size still grow with the number of visible connections.

Connection `id` values are opaque identifiers that remain stable when a connection becomes historic and distinguish later connections reusing the same endpoints. Traffic rates use `traffic.outgoing_bytes_per_second` and `traffic.incoming_bytes_per_second`, both in bytes per second. If workers exceed the shutdown deadline, the terminal status remains `stopping` and `runtime.shutdown.timed_out_workers` reports their count. That record can contain the last published snapshot rather than fully drained state; the process exits unsuccessfully.

Closing a JSONL pipeline early, for example with `head`, produces a broken pipe. RustNet treats that as a successful request to stop, shuts down its workers, and does not attempt a terminal record on the closed pipe. A packet-capture initialization failure or a later capture failure exits with a nonzero status. `--duration`, `--output`, and `--filter` require `--headless`.

`stats.packets_captured` and `stats.bytes_captured` are cumulative totals since startup, independent of connection retention, `--filter`, and TUI clears. Every packet delivered by libpcap is counted before attribution gating, processing queue drops, parsing, or tracking limits. Bytes use libpcap's original packet length before snaplen truncation, including the capture link type's headers; they are neither application payload bytes nor exact physical wire usage. Capture interface selection and `--bpf-filter` determine coverage. Packets lost before delivery or bypassing capture are excluded, and duplicate observations on multiple interfaces are counted separately. These totals have no ingress/egress or client attribution. The fields extend schema version 1 additively; older producers may omit them. External exporters can expose them as Prometheus counters, treating restart as a reset and checking snapshot freshness and capture drops. Values are sampled independently while capture is running.

#### Incremental JSONL (available since v1.8.0)

`--headless --output jsonl-delta` opts into **schema version 2**. Default `jsonl` and `json` output stays at version 1. Consumers must support these rules before switching:

- **Snapshots:** `type: "snapshot"` replaces all state. `connections` contains all selected connections, `base_sequence` is null, and `removed_connection_ids` is empty. Full snapshots are sent initially, at shutdown, and after 60 records or on the next emission after 30 seconds, whichever comes first.
- **Deltas:** apply `type: "delta"` atomically: delete `removed_connection_ids`, then insert or replace the complete `connections` objects by `id`. Replace `timestamp`, `runtime`, `sandbox`, `stats`, `tcp_attempts`, `findings` (when present), and `filter` on every record. Verify the resulting total equals `connection_count`; sort by `id` to match full-snapshot ordering.
- **Recovery:** each new stream starts at `sequence: 1`. A delta's `base_sequence` must equal the last applied sequence, and `sequence` must be its successor. On gaps, duplicates, invalid records, or count mismatches, mark state stale and ignore deltas until a valid full snapshot arrives. Do not combine streams. Recovery uses periodic snapshots, with no stdin resync request.
- **Limits:** the baseline holds up to 10,000 active/historic connections and 16 MiB of encoded JSON, plus projected fields and bookkeeping. Larger states use full snapshots until a complete baseline fits again. All exported fields participate in change detection, including late metadata and final counters.

Deltas compare against the preceding emitted state, so skipped `runtime.snapshot_generation` values under backpressure are safe. Buffering, shutdown deadlines, and error handling match `jsonl`; terminal delivery is not guaranteed if writing fails or blocks.

This reduces unchanged output, but still constructs full snapshots and can cost more when most connections change. It does not add event history. See [PROFILING.md](PROFILING.md) for workload measurements. The synthetic benchmark is:

```bash
cargo test --release --locked --lib --all-features benchmark_history_encoding -- --ignored --nocapture
```

#### Traffic history and capture files

Snapshot JSONL is not a packet log or a complete connection-event history. Short-lived connections, especially generations that reuse the same endpoints between snapshots, can be absent from the entire stream. This can happen with zero packet drops and no gaps in `runtime.snapshot_generation`. Global `stats.packets_processed` can therefore be correct while the sum of the visible connection counters is smaller. Do not sum cumulative counters across snapshots or treat a terminal snapshot as a complete session history.

For packet-level analysis, save a separate PCAP alongside the snapshots:

```bash
umask 077
rustnet --headless --interface eth0 --duration 60 --refresh-interval 5000 \
  --pcap-export capture.pcap > snapshots.jsonl
```

When export succeeds, PCAP preserves the packets received by the capture backend, subject to capture filters and captured packet length; it cannot recover packets dropped before capture. Inspect `stats.packets_dropped` (processing queue), `stats.capture_packets_dropped` (capture backend), and `stats.interface_packets_dropped` (interface, when available). Also require zero `stats.pcap_export_errors`, check the shutdown result, and compare `stats.pcap_records_written` with the actual saved file: write or flush failures can leave an incomplete capture even with zero packet drops. These counters measure different stages and are not an unconditional proof of completeness. When validating coverage, compare against an independent capture using the same interface and capture filter, check its own drop counters, and compare packet identities and lengths rather than only totals. `--filter` filters snapshot rows, whereas `--bpf-filter` limits captured traffic. `--json-log` is a separate connection-event stream, not a packet capture.

Stdout, JSON logs, PCAP, its generated `.connections.jsonl` sidecar, and PCAPNG must use distinct files. RustNet rejects regular-file stdout aliases before it truncates or writes configured outputs. However, shell redirection with `>` can truncate a file before RustNet starts, so always choose a separate snapshot path.

With `jsonl` or `json`, every emitted record contains a full selected snapshot. More connections, richer metadata, and shorter refresh intervals increase CPU, memory, and disk usage. A five-second interval reduces output frequency but does not preserve connections missed between snapshots or remove background collection costs. Measure your own traffic and storage budget before unattended use.

### Option Details

#### `-i, --interface <INTERFACE>`

Specify which network interface to monitor.

**Default behavior (no `-i` flag):**
- **macOS**: Automatically uses PKTAP for enhanced process metadata (requires sudo)
- **Linux/Other**: Auto-detects the first available non-loopback interface

**Examples:**
```bash
# Default: Auto-detect interface (PKTAP on macOS)
rustnet

# Linux: Monitor all interfaces using the special "any" pseudo-interface
rustnet -i any

# Monitor specific interfaces
rustnet -i eth0          # Monitor Ethernet interface
rustnet -i wlan0         # Monitor WiFi interface
rustnet -i en0           # Monitor macOS primary interface

# Windows (available since v1.7.0): use the adapter's friendly name; it is resolved to the
# \Device\NPF_{GUID} device automatically
rustnet -i Ethernet
rustnet -i "Wi-Fi"

# Monitor VPN and tunnel interfaces (TUN/TAP support)
rustnet -i utun0         # macOS VPN tunnel (TUN, Layer 3)
rustnet -i tun0          # Linux/BSD VPN tunnel (TUN, Layer 3)
rustnet -i tap0          # TAP interface (Layer 2, includes Ethernet)
```

**TUN/TAP Interface Support:**

RustNet fully supports monitoring VPN and virtual network interfaces:

- **TUN interfaces** (Layer 3): Carry IP packets directly without Ethernet headers
  - Common on VPNs: WireGuard, OpenVPN (tun mode), Tailscale
  - Examples: `utun0-utun9` (macOS), `tun0-tun9` (Linux/BSD)

- **TAP interfaces** (Layer 2): Include full Ethernet frames
  - Used by: OpenVPN (tap mode), QEMU/KVM virtual networks, Docker
  - Examples: `tap0-tap9` (Linux/BSD)

RustNet automatically detects TUN/TAP interfaces and adjusts packet parsing accordingly. The interface type is displayed in the UI status area.

**Platform-specific notes:**
- **macOS**: Without `-i`, PKTAP is used automatically for better process detection. Use `-i <interface>` to monitor a specific interface instead
- **Linux**: Use `-i any` to capture on all interfaces simultaneously (not available on other platforms)
- **TUN/TAP**: When libpcap/Npcap exposes the interface, RustNet detects its type by name and adjusts parsing
- **All platforms**: If you specify a non-existent interface, an error will show available interfaces

**Finding your interfaces:**
- Linux: `ip link show` or `ifconfig`
- macOS: `ifconfig` or `networksetup -listallhardwareports`
- Windows: `ipconfig /all`

#### `--no-localhost` / `--show-localhost`

Control whether localhost (`127.0.0.0/8` and `::1`) traffic is shown and counted.

- **Default**: Localhost connections are filtered out (`--no-localhost`). Loopback traffic is also excluded from TCP handshake findings, TCP resets/ICMP event counts, TCP retransmit/loss totals, aggregate RTT, and loopback interface drop findings (unless capturing explicitly on a loopback interface such as `-i lo` / `-i lo0`). Passive DNS analytics and hostname attribution remain active for local stub resolvers (such as `127.0.0.53:53`).
- **Override**: Use `--show-localhost` to include localhost connections and loopback health counters.

This is useful for reducing noise in the connection list and health summaries, as most users don't need to monitor local IPC traffic.

#### `-r, --refresh-interval <MILLISECONDS>`

Set the UI and headless snapshot refresh rate in milliseconds. The minimum is 1ms. Lower values provide more responsive updates and more frequent JSONL records, but increase CPU usage.

**Recommendations:**
- **Default (500ms)**: Smooth live graphs and responsive updates
- **High-traffic networks (1000-2000ms)**: Reduce CPU usage on busy networks
- **Low-end systems (2000-3000ms)**: Reduce load on resource-constrained machines

#### `--no-dpi`

Disable Deep Packet Inspection (DPI). This can reduce CPU usage on busy
networks, but disables:
- HTTP host detection
- HTTPS/TLS SNI extraction
- DNS query/response detection
- SSH version identification
- QUIC protocol detection

Useful for performance-constrained environments or when application-level details aren't needed.

#### Database DPI (available since v1.7.0)

With DPI enabled, **Details → Application** shows:

| Protocol | Metadata |
| --- | --- |
| MySQL | Server version, connection ID, TLS capability/request |
| Redis | Command, requested HELLO version and SELECT database index |
| PostgreSQL | Requested protocol version, database, application name, TLS request |

Filter with `app:mysql`, `app:redis`, or `app:postgresql`. These protocol names also appear in headless output and JSON logs.

Only complete messages within a single TCP packet are inspected; encrypted or split traffic may remain unidentified. Credentials, SQL, Redis keys and values are excluded from DPI metadata.

#### `--no-resolve-dns` / `--show-ptr-lookups`

Reverse DNS lookups are **enabled by default**: IP addresses are resolved to hostnames in the background and shown in the connection list (toggle with the `d` key) and in the Details tab.

- **`--no-resolve-dns`**: Disable reverse DNS resolution entirely. The connection list shows IP addresses only and no PTR queries are issued.
- **`--show-ptr-lookups`**: PTR lookup traffic is hidden by default. Use this flag to show the DNS PTR queries generated by the resolver.

**Note**: Resolved hostnames are also included in JSON logs (`destination_hostname`, `source_hostname` fields).

#### `--private-view` (unreleased)

Start with this switch before showing the TUI on a shared screen. F4 switches between the live private table and your original view. Scroll with ↑ / ↓, Page Up / Down or the mouse wheel. Other views, filter editing and clipboard actions are unavailable while sharing. Press F4 again only when ready to reveal the original view.

The table uses session-specific aliases for IP addresses, hostnames and process names. It omits ports, MACs, interface and account names, raw messages, filters and protocol details. Protocol, rates, counts and timing remain visible and can identify patterns. Aliases are for display and can collide. This feature does not sanitize terminal scrollback, startup messages, existing clipboard contents, logs, exports or headless output.

#### `--theme <PRESET>`

Select the color theme preset:

- **`muted`** (default): A restrained palette with one cyan accent. Addresses
  keep calm colors (remote = blue, local = cyan); everything else uses color
  only for *signals*: transitional connection states, staleness (a removal
  stripe and countdown running yellow to red while context cells soften),
  and live bandwidth.
- **`vivid`**: The same ANSI-16 palette as `muted`, but the chrome itself takes
  color: yellow headings and keys, magenta borders, and a distinct color per
  column.
- **`catppuccin-mocha`**, **`tokyo-night`**, **`gruvbox`**, **`nord`**:
  Truecolor renditions of the popular palettes. On terminals without truecolor
  support they fall back to the nearest ANSI-16 colors.

```bash
# Color the chrome too, with a distinct color per column
rustnet --theme vivid

# Use a truecolor theme
rustnet --theme tokyo-night
```

The theme can also be set in an optional config file at
`~/.config/rustnet/config.toml` (`$XDG_CONFIG_HOME/rustnet/config.toml` when
set; `%APPDATA%\rustnet\config.toml` on Windows), so the flag is not needed on
every run. The `[theme.overrides]` table optionally replaces individual colors:

```toml
[theme]
name = "tokyo-night"

[theme.overrides]
accent = "#ff9e64"
border = "darkgray"
```

Override values are ANSI color names (`red`, `lightblue`, `darkgray`, ...) or
`#rrggbb` hex. Valid keys: `accent`, `ok`, `warn`, `err`, `info`, `special`,
`muted`, `faint`, `text`, `heading`, `label`, `key`, `border`, `rx`, `tx`,
`rx_wave`, `tx_wave`, `selection_bg`, `selection_fg`, `status_bg`.

Precedence: `--theme` on the command line overrides the config file, which
overrides the `muted` default. A missing config file is fine; an unreadable or
invalid file, or a bad override value, prints a warning at startup and falls
back to the defaults. Overrides that leave a foreground/background pair below
3:1 contrast also print a startup warning, though the colors are used as
given. Under `sudo rustnet`, the config of the user who ran sudo is read
rather than root's, and the file must be owned by that user.

On light terminal backgrounds, ANSI Gray (the muted/label text tier of the
`muted` and `vivid` presets) is nearly unreadable, so at startup rustnet asks
the terminal for its background color (an OSC 11 query, Unix only) and darkens
those gray tiers to ANSI DarkGray when the background reports as light; the
per-process name tints darken likewise. Terminals that do not answer the query
keep the theme as-is, and explicit `[theme.overrides]` values are never
touched.

**Available since v1.7.0:** The same file accepts an optional `[view]` table. Set `group_by_process = true`
to start Overview with collapsed process groups. The default is `false` (flat).
`a` toggles grouping for the session, `Space` expands a group, and `r` restores
the configured grouping preference. These settings do not affect headless output.

```toml
[view]
group_by_process = true
```

**Available since v1.8.0.** To start Graph with separate RX and TX plots, set
`mirrored_traffic_graph = false` under `[view]` in `config.toml`. The default is
`true`. To set the startup rate display unit (`bytes` or `bits`), set
`rate_unit = "bits"` under `[view]` in `config.toml`. Pressing `r` in Overview
resets view settings, including the graph layout, to their configured values.

**Unreleased (`main` branch).** To start Graph and Details with the zoomed 30-second
traffic window instead of 60 seconds, set `graph_window = "30s"` under `[view]` in
`config.toml` (valid values: `"60s"` default, `"30s"`). Pressing `r` in Overview
restores this setting alongside the other `[view]` defaults.

For an optional Help shadow, add `[ui]` with `popup_shadow = true` to the same
config file (default: `false`). `NO_COLOR` or `--no-color` disables the shadow.

Related: `--no-color` disables all colors entirely (also honors the `NO_COLOR`
environment variable).

#### `--rate-unit <UNIT>`

**Available since v1.8.0.** Choose the unit scale used for live traffic rates in the
interactive TUI:

- **`bytes`** (default): Binary IEC bytes per second (`B/s`, `KiB/s`, `MiB/s`, `GiB/s`)
- **`bits`**: Decimal SI bits per second (`bps`, `kbps`, `Mbps`, `Gbps`)

```bash
# Display live traffic rates in Mbps / kbps
rustnet --rate-unit bits
```

Precedence: `--rate-unit` on the command line overrides `[view] rate_unit` in
`config.toml`, which overrides the `bytes` default. Cumulative byte totals and
headless JSON output always remain in bytes.

#### `-f, --bpf-filter <FILTER>`

Apply a BPF (Berkeley Packet Filter) expression to filter packets at capture time. This is more efficient than application-level filtering as packets are filtered in the kernel before reaching RustNet.

**Common filter expressions:**

```bash
# Filter by port (matches source OR destination)
rustnet --bpf-filter "port 443"
rustnet --bpf-filter "port 80 or port 8080"

# Filter by destination port specifically
rustnet --bpf-filter "dst port 443"
rustnet --bpf-filter "tcp dst port 80"

# Filter by source port specifically
rustnet --bpf-filter "src port 443"

# Filter by host
rustnet --bpf-filter "host 192.168.1.1"
rustnet --bpf-filter "net 10.0.0.0/8"

# Filter by protocol
rustnet --bpf-filter "tcp"
rustnet --bpf-filter "udp port 53"

# Combine filters
rustnet --bpf-filter "tcp port 443 and host github.com"

# Exclude traffic
rustnet --bpf-filter "not port 22"
```

**Notes:**
- BPF filter syntax follows the pcap-filter(7) format. Invalid filters will cause RustNet to exit with an error. Use `man pcap-filter` for complete syntax documentation.
- **macOS limitation:** BPF filters are incompatible with PKTAP (linktype 149). When you specify a BPF filter on macOS, RustNet automatically falls back to regular interface capture. This means process identification uses `lsof` instead of PKTAP's direct process metadata, which may be slightly less accurate for short-lived connections.

#### `-l, --log-level <LEVEL>`

Enable logging with the specified level. Logging is **disabled by default**.

**Available levels:**
- `error` - Only errors (minimal logging)
- `warn` - Warnings and errors
- `info` - General information (recommended for normal debugging)
- `debug` - Detailed debugging information
- `trace` - Very verbose output (includes packet-level details)

Log files are created in the `logs/` directory with timestamp: `rustnet_YYYY-MM-DD_HH-MM-SS.log`. Since v1.7.0, RustNet adds a numeric suffix if that name already exists.

#### `--kubernetes <MODE>` (optional feature) <a id="--kubernetes-mode-optional-feature"></a>

Attribute connections to their owning Kubernetes pod and container. This flag only exists in builds compiled with the `kubernetes` cargo feature: the official Docker image (`ghcr.io/domcyrus/rustnet`) ships with it enabled, while native installs (cargo, Homebrew, deb/rpm) leave it off.

**Modes:**

- `auto` (default): Enable attribution only when RustNet itself is running inside a pod
- `on`: Always enable (e.g. when running directly on a node)
- `off`: Disable attribution

When active, RustNet maps each connection's PID to its pod UID and container ID via cgroups (`/proc/<pid>/cgroup`) and resolves human-readable pod and container names from the kubelet log directories (`/var/log/containers`, `/var/log/pods`). This is runtime-agnostic and needs no CRI socket or kubelet credentials. Pod-owned sockets are attributed even when RustNet runs with `hostNetwork: true`, because the per-PID socket tables are network-namespace aware.

Attribution is surfaced in:

- The **Details tab**, as a "Kubernetes" section showing pod name, namespace, pod UID, container name, and container ID
- **JSON logs** (`--json-log`) and the `--pcap-export` sidecar JSONL, as a `kubernetes` object per connection event
- **PCAPNG packet comments** (`--pcapng-export`), as `pod=`, `ns=`, `pod_uid=`, `container=`, and `container_id=` fields
- The `pod:`, `ns:`, and `container:` [filter keywords](#keyword-filters)

**Running on a cluster:** the easiest way to use this is the [kubectl-rustnet](https://github.com/domcyrus/kubectl-rustnet) plugin (`kubectl krew install rustnet`). It launches RustNet as an ephemeral debug pod on a node using the official image, mounts the kubelet log directories read-only for name resolution, and cleans up the pod on exit. Since the plugin runs RustNet inside a pod, the default `auto` mode enables attribution without any flags.

**Short flows (available since v1.7.0):** eBPF retains cgroup v2 pod/container identity after process exit. See [Kubernetes capture](KUBERNETES.md) for retention limits and the separate plugin’s `--output-dir` follow-up.

```bash
# On a Kubernetes cluster: run as an ephemeral debug pod via the plugin
kubectl rustnet --node worker-3

# Native build with the feature enabled
cargo build --release --features kubernetes

# Force attribution on outside a pod (e.g. directly on a node)
rustnet --kubernetes on
```

## Keyboard Controls

> **Available since v1.7.0.**

### Navigation

- `↑` or `k` - Navigate up in connection list
- `↓` or `j` - Navigate down in connection list
- `g` - Jump to first connection (vim-style)
- `G` (Shift+g) - Jump to last connection (vim-style)
- `PageUp` or `Ctrl+B` - Move up by one page
- `PageDown` or `Ctrl+F` - Move down by one page

### Screenshot privacy

Press `Shift+P` on any tab to cycle through the following modes. The top left
shows the active privacy mode. In the filter editor, `P` still types a letter.

- **Normal** (default) shows the original values.
- **Private** replaces IPs and DNS questions with aliases and hides hostnames,
  MAC addresses and free-form protocol data that could contain addresses.
  Processes, PIDs, ports and rates remain visible.
- **Extra Private** also aliases processes and interfaces and hides PIDs,
  executable paths, users, container and pod identities, VLANs and GeoIP details.

Aliases stay consistent during a run and can collide. Both private modes
mask filter text and disable RustNet's copy actions. Filtering and sorting still
use the original data. This only changes the TUI. Capture, DNS lookups, logs,
exports, existing clipboard contents and terminal history are unchanged.
Check the screen before sharing, especially if process names contain hostnames.

### Views and Tabs

- `Tab` - Next tab
- `Shift+Tab` - Previous tab
- `1` / `2` / `3` / `4` / `5` / `6` - Jump directly to Overview / Details / Activity / Graph / Health & Host / Map
- `Alt+Left` / `Alt+Right` (or `Alt+b` / `Alt+f` on macOS terminals where `Option+Left` / `Option+Right` send Esc sequences) - Go back / forward through the tabs you visited (available since v1.8.0)
- `Enter` - View detailed information about selected connection
- `Esc` - Go back to previous view or clear active filter
- `h` - Toggle a help overlay containing controls for the active tab

The help overlay keeps the active tab visible underneath it and only lists
controls and concepts that apply to that tab. Tab navigation (`Tab`,
`Shift+Tab`, `1`-`6`, `Alt+Left` / `Alt+Right`) stays available while the
overlay is open, and a mouse click anywhere dismisses it.

### Compact terminals

When the dashboard does not fit, use `v` / Shift+`v` or click a section name to
switch views. Health & Host uses these controls for Findings, Sockets, Interfaces, and DNS resolvers.
In Details they also page through long sections; `j` / `k` and the mouse wheel
switch connections. The selected section survives resizing and connection changes.

Host's Sockets and Interfaces use wrapped records when tables do not fit.
Scroll with `j` / `k`, arrows, Page Up/Down, `g` / `G`, or the mouse wheel.
In compact Overview, Esc returns from System to Connections; `i` toggles the
System sidebar on wider terminals. Press `h` for the active view's controls.

### Traffic charts

Graph uses the selected capture interface's counters. `any` and macOS default
`pktap` show all-interface totals, which can count the same traffic more than once.
Missing counters leave RX/TX plots unavailable until sampling resumes.

**Available since v1.8.0.** Graph defaults to a mirrored traffic chart. RX rises above the
shared time axis and TX extends below it. While Traffic is visible, press `m`
to switch between mirrored and split layouts for the current session.

**Unreleased (`main` branch).** While Traffic is visible on **Graph** or **Details**,
press `w` to toggle the scrolling window between `60s` (default) and a zoomed `30s`
view. Each window tracks its own peak readout and automatic linear vertical scale
so recent traffic is not flattened by older bursts outside the `30s` view.

Graph and Details preserve sampled bursts on independent automatic linear RX/TX
scales in the active rate unit (defaulting to binary bytes per second: `B/s`,
`KiB/s`, `MiB/s`, `GiB/s`; pass `--rate-unit bits` or set `[view] rate_unit = "bits"`
for SI `bps`/`Mbps`). Compare numeric readings
across directions. Headers show current rate, window peak, and `2s avg` when space
permits. `0 B/s` (or `0 bps`) means observed idle traffic; a placeholder means unavailable data.
Details and Top Processes use smoothed connection rates; Graph uses interface rates.

In Activity, `s` selects `2s Avg TX/RX` sorting and `d` switches TX/RX. Share bars
cover the last 60 seconds; interface shares can overlap for virtual/VPN interfaces.
Overview's filter and history toggle do not limit Activity. Both views hide PTR
traffic when DNS resolution is enabled unless `--show-ptr-lookups` is set.

### Observed VLAN IDs

> **Available since v1.7.0.**

Details shows **Observed VLANs** in the Connection section, with the sorted,
unique 802.1Q IDs seen for that connection. The field supports click-to-copy.
A placeholder means no tag was observed, not proof that the traffic is untagged.
VID `0` denotes a priority tag, not VLAN membership. Later packets without a
visible tag do not erase earlier observations.

Headless JSON/JSONL connections include `observed_vlan_ids` (an empty array
when none were observed), an additive field in schema version 1. JSON event
logs and PCAP sidecars include the same array when nonempty, using the IDs
known at the time of the record.

Tags must be present in captured Ethernet, Linux SLL, or SLL2 frames. OS/NIC
stripping, including macOS PKTAP, can hide them. Only the existing single
802.1Q tag parser is supported; this does not add stacked VLAN parsing.
Connection grouping still uses the protocol and endpoint tuple: multiple IDs
are observations for that row, not a VLAN stack or isolation between VLANs.

### Actions

- `c` - Copy remote address to clipboard
- `p` - Toggle between service names and port numbers
- `d` - Toggle hostnames/IPs on Overview or Egress (TX)/Ingress (RX) on Activity
- `/` - Enter filter mode (vim-style search with real-time results)
- `x` - Clear all connections and reset statistics (press twice to confirm)
- `t` - Toggle display of historic (closed) connections
- `r` - Reset view to defaults (clears grouping, sort, filter, and historic)

### Process Grouping

- `a` - Toggle process grouping mode (aggregate connections by process)
- `Space` - Expand/collapse selected process group
- `←` - Collapse selected group
- `→` or `l` - Expand selected group

### Sorting

- `s` - Cycle through sort columns (left-to-right order)
- `S` (Shift+s) - Toggle sort direction (ascending/descending)

### Exit

- `q` - Quit the application (press twice to confirm)
- `Ctrl+C` - Quit immediately

## Mouse Controls

RustNet has full mouse support. Mouse capture is enabled automatically — all interactions described below work out of the box.

### Overview Tab

| Action | Effect |
|--------|--------|
| **Click** on a connection row | Select that connection |
| **Double-click** a connection row | Open the Details tab for that connection |
| **Scroll wheel** over the connection list | Navigate up/down through connections |
| **Click** on a tab name | Switch to that tab |

### Grouped View (press `a` to enable)

| Action | Effect |
|--------|--------|
| **Click** on a group header (`▸`/`▾`) | Select the group |
| **Double-click** a group header | Expand or collapse the process group |
| **Click** on a connection within an expanded group | Select that connection |
| **Double-click** a connection within an expanded group | Open the Details tab for that connection |
| **Scroll wheel** | Navigate through groups and connections |

### Details Tab

| Action | Effect |
|--------|--------|
| **Scroll wheel** | Show the previous/next connection, skipping group headers |
| **Click** a connection in the top strip | Select that connection |
| **Click** on any field line | Copy the field value to the system clipboard |

Since v1.7.0, `v` / Shift+`v` moves through information pages and
sections when the complete dashboard does not fit; clicking a section opens its
first page. Details uses no information scrollbar. `j` / `k`, up/down arrows,
Page Up/Down (or Ctrl+B/F), and the mouse wheel navigate connections, skipping
group headers. `g` / `G` select the first/last connection. Changing connections
preserves the section and opens its first page. The Traffic section keeps its
RX/TX plots when space permits, otherwise it displays paged statistics.

Clicking a field copies just the value (not the label). For example, clicking the "Remote Address: 142.250.80.46:443" line copies `142.250.80.46:443` to your clipboard. A confirmation message appears in the status bar for 3 seconds.

Both the "Connection Information" and "Traffic Statistics" panels support click-to-copy.

## Filtering

Press `/` to enter filter mode. Type to filter connections in real-time, navigate with arrow keys while typing.

### Basic Search

Simply type any text to search across all connection fields:

```
/google        # Find connections containing "google"
/firefox       # Find Firefox connections
/192.168       # Find connections with IP starting with 192.168
```

### Keyword Filters

Use keyword filters for targeted searches:

| Keyword | Aliases | Description | Example |
|---------|---------|-------------|---------|
| `port:` | | Exact port match; use `/pattern/` for regex | `port:22` matches only 22; `port:/22/` matches 22, 220, 5522 |
| `sport:` | `srcport:`, `source-port:` | Source port (exact or regex) | `sport:80` matches only source port 80 |
| `dport:` | `dstport:`, `dest-port:`, `destination-port:` | Destination port (exact or regex) | `dport:443` matches only destination port 443 |
| `src:` | `source:` | Source IPs/hostnames | `src:192.168` matches 192.168.x.x |
| `dst:` | `dest:`, `destination:` | Destinations | `dst:github.com` matches github.com |
| `process:` | `proc:` | Process names; `unknown` includes unresolved names | `process:ssh` matches ssh, sshd |
| `pid:` | | Exact process ID (available since v1.7.0) | `pid:1234` matches PID 1234 |
| `sni:` | `host:`, `hostname:` | SNI hostnames (HTTPS) and DNS-attributed hostnames | `sni:api` matches api.example.com |
| `service:` | `svc:` | Service names | `service:https` matches HTTPS service |
| `app:` | `application:` | Detected application protocol | `app:ssh` matches SSH connections |
| `state:` | | Protocol states | `state:established` matches established connections |
| `proto:` | `protocol:` | Protocol type | `proto:tcp` matches TCP connections |
| `pod:` | | Kubernetes pod name or UID * | `pod:nginx` matches nginx-86644db9cc-mf5lx |
| `ns:` | `namespace:` | Kubernetes pod namespace * | `ns:kube-system` matches pods in kube-system |
| `container:` | `cont:` | Container name or ID (generic Linux support since v1.7.0) | `container:nginx` matches the nginx container |
| `runtime:` | | Container manager (available since v1.7.0) | `runtime:docker`, `runtime:podman`, `runtime:lxc` |

\* Requires a build with the `kubernetes` feature and active pod attribution. See [`--kubernetes`](#--kubernetes-mode-optional-feature).

### State Filtering

Filter connections by their current protocol state (case-insensitive):

⚠️ **Note:** State tracking accuracy varies by protocol. TCP states are most reliable, while UDP, QUIC, and other protocol states are derived from packet inspection and may not always reflect the true connection state.

**Examples:**
```
state:syn_recv       # Show half-open connections (useful for detecting SYN floods)
state:established    # Show only established connections
state:fin_wait       # Show connections in closing states
state:quic_handshake # Show QUIC connections during handshake
state:dns_query      # Show DNS query connections
state:udp_active     # Show active UDP connections
```

**Available states:**

| Protocol | States |
|----------|--------|
| **TCP** | `SYN_SENT`, `SYN_RECV`, `ESTABLISHED`, `FIN_WAIT1`, `FIN_WAIT2`, `TIME_WAIT`, `CLOSE_WAIT`, `LAST_ACK`, `CLOSING`, `CLOSED` |
| **QUIC** | `QUIC_INITIAL`, `QUIC_HANDSHAKE`, `QUIC_CONNECTED`, `QUIC_DRAINING`, `QUIC_CLOSED` ⚠️ *Note: May be incomplete due to encrypted handshakes* |
| **UDP** | `UDP_ACTIVE`, `UDP_IDLE`, `UDP_STALE` |
| **DNS** | `DNS_QUERY`, `DNS_RESPONSE` |
| **SSH** | `BANNER`, `KEYEXCHANGE`, `AUTHENTICATION`, `ESTABLISHED` ⚠️ *Note: Based on packet inspection* |
| **Other** | `ECHO_REQUEST`, `ECHO_REPLY`, `ARP_REQUEST`, `ARP_REPLY` |

### Regex Filters

Wrap any filter value in `/pattern/` to use a regular expression (case-insensitive). Regexes use standard syntax supported by the `regex-lite` crate.

```
/192\.168\.[0-9]+/         # General regex across all fields
port:/22/                  # Ports containing "22" (22, 220, 2200, 5522 …)
sni:/.*github\..*/         # SNI matching github.com, api.github.com, etc.
process:/chrom(e|ium)/     # Chrome or Chromium
```

> **Port matching**: `port:443` is an **exact** match (only port 443). Use `port:/443/` if you want substring/regex behaviour.

### Combining Filters

Combine multiple filters with spaces (implicit AND):

```
sport:80 process:nginx              # Nginx connections from port 80
dport:443 sni:google.com            # HTTPS connections to Google
sport:443 state:syn_recv            # Half-open connections to port 443 (SYN flood detection)
proto:tcp state:established         # All established TCP connections
process:firefox state:quic_connected # Active QUIC connections from Firefox
dport:22 app:openssh                # SSH connections using OpenSSH
state:established app:ssh           # Established SSH connections
```

### Clearing Filters

Press `Esc` to clear the active filter and return to the full connection list.

## Sorting

RustNet provides powerful table sorting to help you analyze network connections. Press `s` to cycle through sortable columns in left-to-right visual order, and press `S` (Shift+s) to toggle between ascending and descending order.

### Quick Start

**Find bandwidth hogs (combined up+down traffic):**
```
Press 's' repeatedly until you see: Bandwidth Total ↓
The connections with highest total bandwidth appear at the top
```

**Sort by process name:**
```
Press 's' repeatedly until you see: Process ↑
Connections are sorted alphabetically by process name
```

### Sortable Columns

Press `s` to cycle through columns in left-to-right order:

| Column | Default Direction | Description |
|--------|-------------------|-------------|
| **Process** | ↑ Ascending | Sort by process name alphabetically |
| **Remote Address** | ↑ Ascending | Sort by remote IP:port |
| **Local Address** | ↑ Ascending | Sort by local IP:port (useful for multi-interface systems) |
| **Location** | ↑ Ascending | Sort by country code (requires GeoIP database) |
| **Service** | ↑ Ascending | Sort by service name or port number |
| **Application** | ↑ Ascending | Sort by detected application protocol (HTTP, DNS, etc.), with TCP/UDP as tie-break |
| **State** | ↑ Ascending | Sort by connection state (ESTABLISHED, etc.) |
| **RTT** | ↓ Descending | Sort by round-trip time (slowest connections first by default) |
| **Health** (available since v1.7.0) | ↓ Descending | Sort protocol-aware health signals by severity, then event count |
| **Bandwidth (Rx/Tx)** | ↓ Descending | Sort by **combined up+down** bandwidth (highest first by default) |

Columns hidden at narrow terminal widths stay in the cycle — the active sort is always named in the table's section title.

### Sort Indicators

The active sort column is highlighted with:
- **Cyan color** and **underline** styling
- **Arrow symbol** (↑ or ↓) showing sort direction
- **Table title** showing current sort state

**Visual indicators:**
```
Active column header appears in cyan with underline:
Process │ Remote ↑ │ Local │ Service │ App │ ...
          ^^^^^^^^
          (cyan, underlined, with arrow)

Section title shows current sort:
▎ Active Connections · 42 shown · sort Remote Addr ↑
```

### Sort Behavior

**Press `s` (lowercase) - Cycle Columns:**
- Moves to the next column in left-to-right visual order
- **Resets to default direction** for that column
- Bandwidth, RTT, and Health default to descending (↓) to show the most significant values first
- Text columns default to ascending (↑) for alphabetical order

**Press `S` (Shift+s) - Toggle Direction:**
- **Stays on current column**
- Flips between ascending (↑) and descending (↓)
- Useful for reversing sort order (e.g., finding smallest bandwidth users)

**Press `s` multiple times to return to default:**
- Cycling through all columns returns to the default chronological sort (by connection creation time)
- No sort indicator is shown when in default mode

### Sorting with Filtering

Sorting works seamlessly with filtering:
1. **Filter first**: Press `/` and enter your filter criteria
2. **Then sort**: Press `s` to sort the filtered results
3. **The sort persists**: Changing the filter keeps your sort order active

Example workflow:
```
1. Press '/' and type 'firefox' to filter Firefox connections
2. Press 's' until you see "Bandwidth Total ↓"
3. Now viewing Firefox connections sorted by total bandwidth (up+down combined)
```

### Examples

**Find which process is using the most bandwidth:**
```
1. Press 's' until "Bandwidth Total ↓" appears
2. Top connection shows the highest total bandwidth (up+down combined)
3. Look at the "Process" column to see which application
```

**Sort connections by remote destination:**
```
1. Press 's' until "Remote Address ↑" appears
2. Connections are grouped by remote IP address
3. Press 'S' to reverse order if needed
```

**Find idle connections (lowest bandwidth):**
```
1. Press 's' to cycle to "Bandwidth Total ↓"
2. Press 'S' to toggle to "Bandwidth Total ↑" (ascending)
3. Connections with lowest total bandwidth appear first
```

**Sort by application protocol:**
```
1. Press 's' until "Application ↑" appears
2. All HTTPS connections group together, DNS queries together, etc.
3. Useful for finding all connections of a specific type
```

## Process Grouping

RustNet can group connections by process name, providing an aggregated view that makes it easier to see which applications are using your network.

### Enabling Process Grouping

Press `a` to toggle process grouping mode. When enabled:
- Connections are grouped by process name (sorted alphabetically)
- Each group shows aggregated statistics
- Groups can be expanded/collapsed to show individual connections

Press `a` again to return to the flat (ungrouped) connection list.

The Overview status bar highlights `a grouped` while this mode is active. It
also promotes the selected group's immediate action to `space expand` or
`space collapse`, including while an individual connection inside that group
is selected.

### Grouped View Display

When grouping is enabled, the connection list shows process groups:

```
▸ firefox (12)                                       TCP:10 UDP:2  12.5K/1.2K
▾ chrome (8)                                         TCP:8 UDP:0   45.2K/5.1K
  ├─ 4101   142.250.80.78:443  192.168.1.10:54321   ESTABLISHED   1.2K/0.3K
  ├─ 4101   142.250.80.78:443  192.168.1.10:54322   ESTABLISHED   0.8K/0.1K
  └─ 4102   8.8.8.8:53         192.168.1.10:54323   UDP_ACTIVE    0.2K/0.1K
▸ systemd-resolved (3)                               TCP:0 UDP:3   0.2K/0.1K
▸ <unknown> (5)                                      TCP:2 UDP:3   0.5K/0.2K
```

**Group header format:**
- `▸` / `▾` - Collapsed/expanded indicator
- Process name and connection count
- Protocol breakdown (TCP/UDP counts)
- Total bandwidth (rx/tx, in the Bandwidth column)

**Expanded connections:**
- Tree-style prefixes (`├─` / `└─`) with the PID (the group header carries the process name)
- The same columns as the flat view (addresses, state, application, bandwidth)

**Trend column (available since v1.8.0).** In Overview and the Details connection strip, the eight bars show about eight seconds of live throughput, newest on the right. Each second, RustNet samples byte counters independently of `--refresh-interval`. A process header sums its matching live connections. Bar height shows the combined receive and send rate relative to that row’s peak, with a minimum scale of 1 KiB/s. Color shows whether traffic in that second is mostly RX, mostly TX, or mixed (both directions at least 25%). A dot marks an idle or unsampled interval. Historic rows are blank, and narrow tables hide the column.

### Expanding and Collapsing Groups

| Key | Action |
|-----|--------|
| `Space` | Toggle expand/collapse on selected group |
| `→` or `l` | Expand selected group |
| `←` or `h` | Collapse selected group |

### Navigation in Grouped View

Navigation works the same as in flat view:
- `↑`/`k` and `↓`/`j` move through visible rows (groups and expanded connections)
- `g` jumps to the first row
- `G` jumps to the last row
- `Enter` on a connection opens the Details view

### Unknown Processes

Connections without process information are grouped into a single `<unknown>` group. This typically includes:
- Short-lived connections that closed before process lookup completed
- System-level connections on some platforms
- Connections from restricted processes

### Filtering with Grouping

Filtering works seamlessly with grouping:
1. Press `/` and enter your filter
2. Only groups containing matching connections are shown
3. Expand groups to see which connections matched

### Sorting in Grouped View

When grouping is enabled:
- Groups are sorted alphabetically by process name (A-Z)
- The sort column indicator shows how connections within groups are sorted
- Press `s` to change how connections are sorted within expanded groups

### Reset View

Press `r` to reset all view settings at once:
- Disables process grouping
- Clears any active filter
- Resets sort to default (chronological order)

## Network Statistics Panel

The Network Statistics panel appears in the right-side system panel between Statistics and Traffic. It provides passive DNS health and real-time TCP connection quality metrics derived directly from packet capture analysis, making it platform-independent across Linux, macOS, Windows, and FreeBSD.

### Available Metrics

**DNS Health**
Summarizes the last 60 seconds of captured unicast DNS activity. It distinguishes normal responses, degraded service, operational failures, and queries that received no reply. A responsive line also includes p95 response time when matched samples are available. No observed DNS traffic is reported as `not observed`, not as healthy.

**TCP Retransmits**
Detects when a TCP segment is retransmitted due to packet loss or timeout. RustNet identifies retransmissions by analyzing TCP sequence numbers: when a packet arrives with a sequence number lower than expected, it indicates the original packet was lost and is being resent.

**Out-of-Order Packets**
Tracks inbound TCP packets that arrive out of sequence, typically caused by network congestion or multiple routing paths. These packets eventually arrive but in the wrong order, requiring the receiver to buffer and reorder them.

**Fast Retransmits**
Identifies TCP fast retransmit events triggered by receiving three duplicate acknowledgments (RFC 2581). This mechanism allows TCP to detect and recover from packet loss more quickly than waiting for a timeout, improving connection performance.

### Statistics Display Format

The panel shows both **active** and **total** counts for each metric:

```
TCP Retransmits: 5 / 142 total
Out-of-Order: 2 / 89 total
Fast Retransmits: 1 / 23 total
Active TCP Flows: 18
```

- **Active count** (left number): Sum of events from currently tracked connections. This number goes up and down as connections are established and cleaned up.
- **Total count** (right number): Cumulative count since RustNet started. This number only increases and provides historical context.
- **Active TCP Flows**: Number of active TCP connections with analytics data.

### Per-Connection Statistics

> **Available since v1.7.0.**

The Overview table shows observable connection quality in the **Health**
column. The badge adapts to the protocol:

- `R3/O1` for TCP means three retransmits and one out-of-order packet.
- `R1/V0` for QUIC means one explicit Retry and no Version Negotiation packet.
- `R2/T1` for outgoing DNS, LLMNR, NetBIOS, STUN, or NTP transactions means
  two repeated request IDs and one request that expired unanswered. NTP polls
  carry a fresh transmit timestamp each time, so NTP surfaces timeouts rather
  than retries.

Clean, gradable connections show `ok`. Generic UDP, unsupported protocols, and
transaction rows where no outgoing request was observed show `-`. Double-digit
counts are displayed as `+`, while Details retains the exact counters. The
Details Transport Health card marks the two counters behind the badge with
their letters (`TCP Retransmits (R)`, `Out-of-Order (O)`), so the compact badge
maps back to exact numbers. Health
sorting is severity-first: TCP retransmits and request timeouts rank above
warning-only out-of-order, retry, and version events, then higher counts rank
first.

When viewing connection details (press `Enter` on a connection), TCP analytics are shown for that specific connection:

```
TCP Retransmits: 3
Out-of-Order: 1
Fast Retransmits: 0
```

These counters are tracked independently for each connection, allowing you to identify problematic connections experiencing packet loss or network issues.

**Window Size**
The same card reports each end's last advertised receive window as a pair:
`↓` is the window this host advertised, which bounds inbound data, and `↑` the
one the remote advertised, which bounds outbound data.

```
Window Size  ↓ 137.50 KB · ↑ 1.00 KB
```

Window scaling is negotiated only in the SYN handshake (RFC 7323), so a
connection that was already open when RustNet started reads
`unknown (no handshake)`. The 16-bit header field on its own stands for
anything up to 16384 times its value, so it is reported as unknown rather than
as a size that cannot be acted on. Connections opened while RustNet is running
show byte counts.

### Use Cases

**Network Quality Monitoring**
A sudden increase in retransmissions or out-of-order packets indicates network congestion, packet loss, or routing issues.

**Connection Troubleshooting**
High retransmit counts on specific connections can identify:
- Unreliable network paths to certain destinations
- Bandwidth-constrained links
- Faulty network hardware or drivers

**Performance Analysis**
Fast retransmit frequency indicates how well TCP is recovering from packet loss without waiting for timeouts.

### Technical Notes

- Statistics are derived from TCP sequence number analysis without requiring packet timestamps
- Analysis works on both outbound and inbound packets
- SYN and FIN flags are properly accounted for in sequence number tracking (each consumes 1 sequence number)
- Only TCP connections show analytics; UDP, ICMP, and other protocols do not have these metrics

## Process Activity

> **Available since v1.7.0.**

The Activity tab derives bounded process traffic totals from active connections and RustNet's existing pool of up to 5,000 retained historic connections. A short-lived uploader remains visible after its socket closes, until its historic connection is evicted or the connections are cleared. Press `3` to open it.

Activity groups traffic by exact process name, matching Overview's process-name
groups. For example, all retained `gh` PIDs contribute to one application row.
Overview browses connections; Activity compares application traffic over time.
Activity includes traffic in its retained pool, regardless of the
Overview filter or history toggle. An active Overview filter adds an `all traffic`
label to Activity's summary.

**Available since v1.7.0:** Activity follows Overview's PTR visibility setting. When reverse
DNS resolution is enabled, DNS PTR queries and responses are excluded from both
views unless `--show-ptr-lookups` is set. With `--no-resolve-dns`, captured PTR
traffic from other programs remains visible. Interface counters still include it.

The application browser switches between Egress (TX) and Ingress (RX). Its table
and inline application or process details expose:

- Current and peak rates, plus the process share of captured traffic in the selected direction over the rolling 60-second window
- Retained bytes in the selected direction, including active and retained historic connections
- Active and total connection counts
- Unique remote destinations and the highest-volume remote peer
- Process attribution coverage, with unresolved traffic grouped as `Unknown`
- Rolling 60-second process traffic as a percentage of interface traffic in the selected direction

The table shows one row per application, with no ten-row display cap. Use arrows
/ `j` / `k`, Page Up/Down (or Ctrl+B/F), Home/End (or `g` / `G`), and the mouse
wheel to navigate. A scrollbar and visible row range show your position.
Selection follows the application or process across sorting, updates, and resizing.

Enter or a double-click opens the application summary. Enter again opens its
PID list, where Enter or a double-click opens individual process details. Both
lists share the same sorting, scrolling, and selection controls. Details retain
all fields omitted by narrow tables and scroll with the same keys or mouse wheel.
Esc returns one level. An expired selection is identified instead of silently
replaced with another application or process.

Press `o` from an application or PID to open its connections in Overview. This
replaces the Overview filter with an exact process-name query, adds `pid:` for an
individual PID, and enables historic connections. The accounting overflow bucket
`Other` has no connection shortcut because it combines unrelated names.

Metrics apply to the selected application or individual process. Application
peers are deduplicated across PIDs; its top peer uses combined traffic. Its peak
is the highest combined rate observed in one sample, rather than the sum of peaks
that individual PIDs reached at different times. Table columns and fields mean:

| Column | Meaning |
|---|---|
| **Application / Process** | Process name, with PID in the application's process list. Unresolved names are grouped as `Unknown`. |
| **Share · 60s** | Relative share of the selected direction's rolling 60-second captured traffic. |
| **TX/s / RX/s** | Current traffic rate for the process in the selected direction. |
| **Peak/s / Peak rate** | Highest observed current rate while the process remains in the retained Activity view. |
| **60s %** | Process share of all captured process traffic in the selected direction over the rolling 60-second window. |
| **Share of interface 60s** | Process traffic over 60 seconds as a percentage of the matching interface traffic. A `~` prefix indicates an approximate host-wide comparison for multi-interface capture. |
| **Last 60s** | Captured bytes attributed to the process in the selected direction over the rolling 60-second window. |
| **Retained** | Total bytes across the process's active and retained historic connections in the selected direction. This is bounded retained data, not a lifetime counter. |
| **Conns** | `active/total`, for example `41/66` means 41 active connections and 66 retained connections in total. The total includes active plus recently completed historic connections. |
| **Remote peers** | Number of unique remote socket endpoints across the retained connections. An endpoint is an IP address plus port, so one host contacted on two ports counts as two remotes. Repeated connections to the same endpoint count once. A `+` suffix means the count exceeded the 256-destination display cap. |
| **Top remote peer** | Remote endpoint with the most retained traffic in the selected direction. |

The compact TX/RX summary shows current captured rates. Capture calculates coverage from captured bytes and interface-counter bytes over the same rolling 60-second window. This avoids the large fluctuations caused by comparing independently sampled instantaneous rates. Coverage divides the captured total by the interface total and caps the displayed percentage at 100%, because slightly different window endpoints or counter visibility can otherwise produce small overages. Capture shows both raw totals and their interface basis. When RustNet captures one named interface, it compares directly with that interface. With multi-interface capture, RustNet compares against a host-wide interface aggregate and prefixes the value with `~` because VPN and virtual interface counters can overlap.

Wide terminals place Capture beside the application table. When both do not fit,
`v` / Shift+`v` or clicking Applications / Capture switches sections using the shared
tab strip. Capture scrolls and preserves its position across resizing. It separates
coverage over the last 60 seconds from process attribution over retained traffic,
including mapped, unknown, and total bytes. Interface inventory and rate tables
live in Host. Activity only retains the interface basis needed to explain coverage.
Share bars use the theme's traffic colours and appear inline when space permits.

Press `d` to switch between Egress (TX, blue) and Ingress (RX, green) in the default theme, `s` to cycle the Activity sort metric, and `S` to reverse its order. Other themes keep their own TX/RX colours. The detailed interface table lives under Health & Host (press `5`, then select Interfaces with `v` / Shift+`v`).

For a quick security review, sort Egress by the rolling or retained byte count, look for an unexpected high-volume process, and inspect its top remote peer. Retained traffic keeps a short-lived uploader visible after its socket closes.

## Host Socket Inventory

> **Available since v1.7.0.**

Press `5` for **Health & Host**, then select **Sockets**. Unlike the Overview connection list, this view reads the operating system's socket table and does not require a packet to have been captured for a row to appear.

The Sockets view includes:

- Counts for TCP LISTEN, ESTABLISHED, opening, closing, and TIME_WAIT states
- The total number of UDP BOUND endpoints
- Average and maximum RTT from connections observed by packet capture
- A table of TCP LISTEN sockets and UDP BOUND endpoints with local address, optional peer, service, PID, and process name

UDP does not have a LISTEN state. Every UDP row represents a local bound endpoint, including endpoints that were bound implicitly by their first send. A connected UDP endpoint may also have a peer.

The inventory refreshes every 5 seconds. Process ownership is best effort because a process can exit during a scan or permissions can hide its details. The socket row remains visible when ownership is unavailable.

On Linux, cached startup owners remain visible for unchanged sockets after
sandboxing. Shared sockets, exited processes, changed identities, or insufficient
permissions can leave ownership unknown. Newly created sockets still require procfs access.

| Platform | Socket source |
|---|---|
| Linux | `/proc/net/tcp`, `tcp6`, `udp`, and `udp6`, joined to socket inodes in `/proc/<pid>/fd` |
| macOS | Numeric `lsof` socket inventory, also used for this view while PKTAP supplies packet process metadata |
| FreeBSD | `sockstat -s` for native TCP states plus UDP socket rows |
| Windows | IP Helper owner tables from `GetExtendedTcpTable` and `GetExtendedUdpTable` |

Use `v` / Shift+`v` or click Findings / Sockets / Interfaces / DNS resolvers to select a section. The footer shows the shortcut. Tab / Shift+Tab and 1-6 switch main tabs.

### Observed network events (available since v1.8.0)

Findings > Resets and ICMP counts sent/received TCP resets and ICMPv4/v6 errors: unreachable,
prohibited, packet too big/fragmentation needed, time exceeded, and parameter problems.
Counts cover captured traffic since startup or clear, independent of display filters
and connection retention. They are observations, not firewall verdicts or OS-wide
counters; MTU and traceroute messages can be normal. A matching peer reset to a
link-scoped (TTL/hop limit 1) LLMNR TCP lookup is treated as informational: it
still appears in Details and raw reset counts, while TCP attempt health excludes
it from failure counts.

Details > Health shows counts and the latest error's type/code, reporter, direction,
age, and advertised MTU when available. TCP/UDP correlation uses quoted endpoints
without changing connection state or traffic totals. Truncated quotes, fragments,
IPv6 extensions, NAT, or missing/reused connections can prevent or confuse matching.
Unmatched errors still count in Health; individual error records are not retained.

### Host timeframes (available since v1.8.0)

Press `w` in Findings, Health & Host > Interfaces, or Health & Host > DNS resolvers to cycle **60s / 5m / 1h / since startup**. These sections share the selection. Socket inventory and interface rates remain live.

- **Network events:** sent and received counts show the selected window alongside the cumulative Rustnet total since startup or clear, including event types whose selected-window count is zero.
- **Interfaces:** errors, drops, and collisions show `window/OS total`. Only increases observed after the first interface sample enter the selected window. OS totals and packet totals remain visible; existing OS errors are not counted as new errors. Highlighting follows the selected window.
- `x` resets Rustnet's histories and cumulative counts, changes the session label to **since clear**, and establishes fresh interface baselines on the next post-clear poll. Samples collected before the clear are ignored. It does not reset OS totals. A decreasing OS counter starts a new counter epoch; disappearing interfaces lose their history and reappearing interfaces establish a new baseline.

Event and interface histories use bounded one-second buckets. Counts near a rolling cutoff can remain visible for up to one extra second. Interface increments are assigned to the poll that observes them, so the exact time within a polling interval is unknown. The session choice covers observed data, including interfaces first seen after startup.

## Passive DNS Analytics

Press `5` for Health & Host, then select DNS resolvers with `v` / Shift+`v` or click its name. The view summarizes captured unicast UDP DNS traffic over a rolling 60-second window. **Available since v1.8.0:** press `w` to cycle through 60 seconds, 5 minutes, 1 hour, and since startup. Outcomes, latency, resolver evidence, and question names use the selected window; Overview always keeps its 60-second health window:

- **Outcomes**: lookup, answer, pending, timeout, NOERROR, NXDOMAIN, NODATA, SERVFAIL, REFUSED, and other response-code counts
- **Response time**: p50, p95, maximum, and latency buckets for responses paired by connection and transaction ID
- **Question names**: normalized query name and type with lookup, NXDOMAIN, failure, and p95 latency totals

Queries become timeouts after 10 seconds without a matching response. A retransmitted query with the same connection and transaction ID remains one logical lookup and restarts that timeout. **Available since v1.8.0:** retries and the oldest pending age are shown per resolver, and analytics latency measures from the first observed attempt, including retry delays. Press `o` to sort question names by lookups, NXDOMAIN, failures, or p95 latency. The up/down arrow keys, Page Up, Page Down, and mouse wheel scroll the table.

The DNS health state uses enough recent evidence to avoid alarming on a single packet:

- `not observed`: no captured DNS lookup is in the rolling window
- `checking`: queries are pending or fewer than three completed lookups are inconclusive
- `responsive`: at least one NOERROR or NXDOMAIN response was observed without a degradation threshold being crossed
- `degraded`: at least five completed lookups have a 20% operational failure rate, or at least five latency samples have p95 of 500 ms or more
- `failing`: at least three completed lookups produced no NOERROR or NXDOMAIN response
- `no replies`: no response was captured and at least three lookups timed out

**Available since v1.8.0:** health is also evaluated per observed resolver. If any resolver is degraded, failing, or has no replies, an otherwise responsive overall status becomes `degraded`, so a busy healthy server cannot hide a failing secondary server.

NXDOMAIN is a valid resolver response, so it does not by itself make DNS unhealthy. Operational failures include SERVFAIL, REFUSED, other response codes, and timeouts.

This is passive evidence, not an active DNS probe. DNS over HTTPS, DNS over TLS, cached answers, and traffic not present on the selected capture interface are not visible. Missing replies can also indicate capture loss or asymmetric routing. If capture stops, Overview reports DNS health as unknown. Pressing `x` to clear captured state also resets these DNS aggregates.

### Resolver evidence (available since v1.8.0)

Health & Host > DNS resolvers shows observed resolver addresses with separate health, failures/finalized lookups, pending queries (`wait`), repeated queries (`retry`), and oldest pending age or p95 latency. Problematic resolvers appear first. Depending on terminal height, two or three resolver rows are shown; an additional count indicates omitted rows.

The three rolling windows share a bounded buffer of up to 8,192 completed transactions and 4,096 pending queries. A `sampled` indicator means capacity pressure omitted evidence from the selected window; at high query rates, the selected duration of complete detail may not fit. Switching windows does not clear data, and data is collected only while RustNet is capturing.

**Since startup** uses cumulative outcome counts for all tracked transactions, even after rolling details expire or are evicted. It retains cumulative detail for the first 128 resolver endpoints and 1,024 question-name/type pairs; `details limited` indicates that additional detail was omitted while overall totals continue. Session p50/p95 values (including per-question and per-resolver p95) use bounded histograms and are marked `~` as estimates. Counts, maximum latency, and the four latency buckets remain exact for tracked transactions; health uses exact slow-response threshold counts. `sampled` still indicates queries lost to tracking limits. Pressing `x` resets these totals and changes the label to **since clear**. This is session history, not current health; Overview continues to show the last 60 seconds.

The view retains up to 64 individual timeout, SERVFAIL, REFUSED, other error, or slow-reply (at least 500 ms) observations for 15 minutes. Recent issues group those retained observations by resolver and cause, newest first, with a count, last-seen age, and the latest question name. Counts cover only retained observations, and the heading shows how many groups fit. This history survives the 60-second health window and does not imply an outage is still ongoing. `x` clears it together with the live aggregates.

Guidance distinguishes missing replies, resolver errors, refused queries, retries, and slow replies. Missing packets cannot prove a resolver outage: inspect Findings > Resets and ICMP for ICMP errors and Health & Host > Interfaces for errors/drops, and check capture scope. When capture fails, Host displays `unknown` rather than continuing to claim live resolver health.

On Linux, `sudo rustnet -i any --no-resolve-dns` includes loopback DNS stubs as well as upstream traffic. `127.0.0.53:53` is commonly a local systemd-resolved stub; loopback resolvers such as `127.0.0.1:53` and `[::1]:53` are supported. Capturing only a physical interface misses local stub exchanges. If both stub and upstream traffic are visible, they are separate wire transactions, not unique application lookups. `resolvectl status` can identify configured per-link servers when systemd-resolved is in use; RustNet's list contains only observed endpoints. The host configuration is not changed and no active probes are sent.

These diagnostics cover unicast UDP DNS. They cannot establish success of TCP fallback, encrypted DNS, cached or `/etc/hosts` answers, or requests made through NSS/D-Bus without a DNS packet. macOS resolver activity can likewise be hidden by caching or attributed to mDNSResponder; captured unicast UDP DNS still provides resolver-level evidence.

## World Map

Press `6` for **Map** (or Tab until it). The tab plots the remote endpoints of captured connections on a world map using the GeoIP data already gathered by the background enrichment, grouped by country:

- Dots mark country centers. A hollow circle means multiple countries share a cell. The five busiest countries get labels where space permits. Small maps show just the country code.
- **Connections by Country** lists each country separately with a proportional bar and exact count. The ranking appears beside or below the map depending on terminal size. Scroll by row with `j` / `k`, the arrows, Page Up/Down, `g` / `G`, or the mouse wheel.
- The map header summarizes located and unlocated connections when space permits. Local endpoints and pending GeoIP lookups can appear as unlocated.
- The view mirrors the Overview filter and historic toggle. The tab appears only when a GeoIP database is installed — a GeoLite2 Country/City database or an IP2Location LITE DB1/DB11 database; `rustnet --doctor` reports whether one is found (`--geoip-country` / `--geoip-city`).
- **Extra Private** mode hides the map and country list.

## Interface Statistics

RustNet provides real-time network interface statistics across all supported platforms (Linux, macOS, FreeBSD, Windows). Interface stats are displayed in two locations:

### Accessing Interface Statistics

**Overview Tab (Main Screen):**
- Interface stats appear in the right panel below Network Stats
- Network Stats includes the compact rolling DNS health line
- Shows up to 3 active interfaces with current rates
- Displays: `InterfaceName: X KB/s ↓ / Y KB/s ↑`
- Shows cumulative totals: `Errors (Total): N  Drops (Total): M`

**Health & Host (detailed view)**
- Press `5` for Health & Host, then select Interfaces with `v` / Shift+`v` or click its name
- Shows a detailed table of all network interfaces
- Displays comprehensive metrics for each interface

### Statistics Displayed

| Metric | Description | Notes |
|--------|-------------|-------|
| **RX Rate** | Current receive rate (bytes/sec) | Calculated from recent activity |
| **TX Rate** | Current transmit rate (bytes/sec) | Calculated from recent activity |
| **RX Packets** | Total packets received | Cumulative since boot/interface up |
| **TX Packets** | Total packets transmitted | Cumulative since boot/interface up |
| **RX Err** | Receive errors | OS cumulative total; Host also shows window increments (since v1.8.0) |
| **TX Err** | Transmit errors | OS cumulative total; Host also shows window increments (since v1.8.0) |
| **RX Drop** | Dropped incoming packets | OS cumulative total; Host also shows window increments (since v1.8.0) |
| **TX Drop** | Dropped outgoing packets | OS cumulative total; Host also shows window increments (since v1.8.0) |
| **Collisions** | Network collisions | Platform-dependent availability |

**Important**: OS error and drop totals can predate RustNet and cannot establish when a problem occurred. Since **v1.8.0**, Host shows selected-window increments alongside these totals; Overview retains cumulative totals.

### Platform-Specific Behavior

**All Platforms:**
- Underlying OS counters (bytes, packets, errors, drops) are cumulative; Host window counts (since v1.8.0) are differences between observations
- Rates (bytes/sec) are calculated from snapshots taken every 500ms
- Loopback interface is included for monitoring local traffic

**Windows:**
- Filters out virtual/filter adapters to show only physical interfaces:
  - Excludes: `-Npcap`, `-WFP`, `-QoS`, `-Native`, `-Virtual`, `-Packet` variants
  - Excludes: `Lightweight Filter`, `MAC Layer` interfaces
  - Excludes: Disconnected "Local Area Connection" adapters
- Uses LUID-based deduplication to prevent duplicate interface entries
- Collisions: Always 0 (not available on modern Windows interfaces)

**macOS:**
- Includes data validation to detect corrupt counters on virtual interfaces
- TX Drops: Always 0 (limited availability on macOS)
- Sanitizes error/drop counters if values appear corrupted (>2^31 or errors>packets)

**FreeBSD:**
- TX Drops: Always 0 (not typically available on FreeBSD)
- Uses BSD getifaddrs API with AF_LINK filtering

**Linux:**
- Reads statistics from `/sys/class/net/{interface}/statistics`
- All counters typically available and reliable

### Interpreting the Statistics

**Healthy Interface:**
```
Ethernet: 2.40 KB/s ↓ / 1.96 KB/s ↑
  Errors (Total): 0  Drops (Total): 0
```
Zero or very low error/drop counts indicate a reliable network connection.

**Problematic Interface:**
```
WiFi: 150 KB/s ↓ / 45 KB/s ↑
  Errors (Total): 1089  Drops (Total): 2178
```
High error/drop counts may indicate:
- Signal interference (WiFi)
- Cable issues (Ethernet)
- Network congestion
- Driver or hardware problems

**Note**: Evaluate OS error/drop totals relative to total packets. In the Host view (since v1.8.0), use the selected-window increments to identify recent changes; the OS packet total covers a different period.

### Interface Filtering

**Which Interfaces Are Shown:**
- Interfaces must be operationally "up" OR have traffic statistics
- Loopback interface is included (useful for monitoring local connections)
- Virtual/filter adapters are excluded on Windows (they mirror physical interfaces)

**Overview Tab Filtering:**
- Windows: Shows all active interfaces (NPF device path detected automatically)
- macOS/Linux: Shows interfaces with recent traffic (`rx_bytes > 0 || tx_bytes > 0 || rx_packets > 0 || tx_packets > 0`)
- Special interfaces (`any`, `pktap`): Shows all interfaces with any activity

**Host Interface Details:**
- Shows all detected interfaces that pass the platform-specific filters
- Sorts to show the currently captured interface first (highlighted)
- Other interfaces appear in alphabetical order

### Use Cases

**Bandwidth Monitoring:**
Monitor real-time bandwidth usage across all network interfaces to identify:
- Which interface is carrying the most traffic
- Bandwidth distribution across WiFi vs Ethernet
- Local traffic volume (loopback interface)

**Reliability Analysis:**
Check cumulative error and drop counters to:
- Identify unreliable network interfaces
- Detect hardware or driver issues
- Compare interface quality over time

**Multi-Interface Systems:**
On systems with multiple network interfaces:
- Compare performance across interfaces
- Monitor VPN tunnel statistics
- Track interface failover behavior

## Connection Lifecycle & Visual Indicators

RustNet uses intelligent timeout management to automatically clean up inactive connections while providing visual warnings before removal.

### Hostname Display

Hostnames extracted from the connection itself (TLS SNI from HTTPS or QUIC, the HTTP `Host:` header) are shown in the **App** column. Since v1.7.0, DNS-attributed names also appear in **App**, for example `TCP·HTTPS (~example.com)` or `UDP (~example.com)` when no application protocol is detected. They appear when no SNI / Host name is available and a DNS resolution to the remote IP was observed within the last **10 seconds**. Compact App columns omit hostname metadata.

The **Remote** column shows reverse DNS (unless disabled with `--no-resolve-dns`), falling back to the raw IP address. The `d` key toggles reverse-DNS names without hiding application names.

The leading `~` glyph signals that the hostname was *inferred* from a DNS response seen on the wire, not extracted from the connection. This is most useful for QUIC sessions after the handshake (where SNI is encrypted) and for plain TCP/UDP connections that carry no hostname-bearing payload. Attribution needs no active lookups, so it works even with `--no-resolve-dns`. Since v1.7.0, the Details tab’s **Application** card shows a separate **Attributed Name** row with the full inferred hostname, plus an **Attributed Via** row with the source and observation age (`Captured DNS, 5s ago`) so the provenance is explicit. Attributed names are searchable like any other hostname: both the `sni:` / `host:` / `hostname:` keyword filter and the free-text search match them.

**Caveats** (RustNet learns names by sniffing DNS on the wire):

- **DoH / DoT** (encrypted DNS): no plaintext to observe, no attribution.
- **`/etc/hosts`, NSCD cache, `systemd-resolved` D-Bus API** (`org.freedesktop.resolve1`): no DNS packet is emitted, so attribution is impossible regardless of capture method.
- **Local stub resolvers** (e.g. `systemd-resolved` on `127.0.0.53`): if you only capture a physical interface, you see the stub's upstream queries but not which app talked to the stub. Capture on `lo` as well to see the application side.
- **VPN/WireGuard tunnels**: capture on the tunnel interface (e.g. `utun0`, `wg0`) rather than the underlay so you see plaintext DNS.

### Visual Staleness Indicators

> **Available since v1.7.0.**

The cleanup clock uses the time since the last packet for nonterminal connections
and the first terminal observation for terminal connections. The visual cue also
requires both displayed traffic rates to have decayed to zero, so it can start
later than halfway through the timeout:

| Look | Meaning | Condition |
|------|---------|-----------|
| **Full color** | Live rates and connection details remain visible | Before halfway through the timeout, or while either displayed rate is nonzero |
| **Stripe + countdown** | A `▎` stripe and time left in ↓/↑, e.g. `45s left`, run yellow through orange to red | At least halfway through the timeout, with both displayed rates at zero |
| **Gray** | Historic, archived connection; `closed` in State, `n/a` in ↓/↑ | After cleanup or replacement by a new connection generation (toggle `t`) |

Only the Process, Remote, Local, Loc, Service, and App columns soften. Truecolor
themes blend these context colors toward the muted tier; ANSI themes switch them
to the muted color around 75% of the timeout. State, RTT, and Health retain
their colors. A selected row with a selection background keeps its context
colors, and `NO_COLOR` disables color softening. The stripe and countdown still
identify a connection approaching cleanup. The Details Status line shows the
same countdown. Unselected historic rows alone use the faint gray row style.

**Example**: An HTTP connection with a 10-minute timeout keeps its live display
until at least 5 minutes without packets and until its displayed rates reach
zero. It then shows the stripe and countdown. The next cleanup sweep after the
10-minute deadline removes it; with history visible, its archived row reads
`closed`.

This gives you advance warning when a connection is about to disappear from the list.

### Smart Protocol-Aware Timeouts

RustNet adjusts connection timeouts based on the protocol and detected application:

#### TCP Connections
- **HTTP/HTTPS** (detected via DPI): **10 minutes** - supports HTTP keep-alive
- **SSH** (detected via DPI): **30 minutes** - accommodates long interactive sessions
- **Generic established**: **5 minutes**
- **TIME_WAIT**: 30 seconds - standard TCP timeout
- **CLOSED**: 15 seconds - terminal archival grace
- **SYN_SENT, FIN_WAIT, etc.**: 30-60 seconds

#### UDP Connections
- **SSH over UDP**: **30 minutes** - long-lived sessions
- **DNS**: **30 seconds** - short-lived queries
- **Regular UDP**: **60 seconds** - standard timeout

#### QUIC Connections (Detected State)
- **Connected**: **3 minutes** default (or uses idle timeout from transport parameters if available)
- **With CONNECTION_CLOSE frame**: 15 seconds
- **Initial/Handshaking**: 60 seconds - allow connection establishment
- **Draining/Closed**: 15 seconds - terminal archival grace

Every packet resets the idle timer for nonterminal connections. Terminal TCP
and QUIC connections use the time when they first entered their terminal state,
so repeated FIN, ACK, RST, or close packets do not postpone archival.

A new TCP SYN observed against a closing connection starts a new live
generation and archives the previous generation as an immutable historic
record. Delayed teardown-only TCP packets matching a recently archived
terminal connection are ignored for 30 seconds rather than creating a phantom
established row.

### Why Connections Disappear

A connection is removed by the periodic cleanup sweep after its protocol and
state-specific timeout elapses. For nonterminal connections, packets reset the
idle clock. TCP TIME_WAIT/CLOSED and terminal QUIC states use the first terminal
observation as the cleanup clock; entering those states or seeing a QUIC close
frame does not remove the row immediately. A new TCP SYN reusing a closing
connection's tuple can archive the old generation sooner.

**Available since v1.8.0:** TCP/UDP flows can close earlier using process-exit or
socket evidence. Details shows the status in `Exit Cleanup`. Shared sockets or
unavailable evidence retain normal timeouts. macOS requires root visibility;
FreeBSD also requires running outside a jail.

**Note**: Rate indicators show decaying traffic based on recent activity. A
connection may show declining bandwidth while it approaches its idle or
terminal timeout. Historic rows show `n/a` for current bandwidth because a
closed connection has no live rate; final byte and packet totals remain
available in Details.

### Historic Connections

By default, connections disappear from the list once they time out or close. Press `t` to toggle **historic connections** mode, which keeps closed connections visible alongside active ones.

While historic connections are visible, the Overview status bar highlights
`t history`. This indicator can be active alongside the process-grouping
indicator.

**How it works:**

When a connection is cleaned up, it is archived into a historic connections pool (up to 5,000 entries; oldest are evicted first). Pressing `t` toggles their visibility:

- **Active connections** display normally with standard color indicators
- **Historic connections** appear in **dim gray** to clearly distinguish them from active connections
- **Historic bandwidth** displays as `n/a`; final byte and packet totals remain available
- The table title changes to **"Active + Historic Connections"** when historic mode is on

**Details view:**

Selecting a historic connection and pressing `Enter` shows the usual connection details, plus a **Status** field displaying how long ago the connection was closed (e.g., "Closed (5m ago)").

**Stats panel:**

When historic connections are present, the stats panel shows a separate **"Historic: N"** count below the total active connections.

**Grouped view:**

In process grouping mode (`a`), group headers show the historic connection count separately from the active count when historic mode is enabled.

**Graph tab:**

The graph tab always shows only active connections, even when historic mode is on.

Observed Network Health, Observed TCP States, and Application Distribution use the same bar style as Activity: theme-derived shading, fractional tips, and dotted tracks, with textured blocks for ANSI themes. Health bars match their numeric value's healthy, warning, or error colour; missing RTT uses an empty dotted track and `--`. Distribution bars match their state or protocol label colour. TCP bars are scaled to the largest state count, with counts aligned on the right; application bars show each protocol's percentage of active connections.

**Resetting:**

- Press `r` to reset all view settings, which also hides historic connections
- Press `x` twice to clear all connections, which also clears the historic pool

## Logging

Logging is **disabled by default**. When enabled with the `--log-level` option, RustNet creates timestamped log files in the `logs/` directory. Each session generates a new log file with the format `rustnet_YYYY-MM-DD_HH-MM-SS.log`. Since v1.7.0, RustNet adds a numeric suffix when that name already exists and requires a trusted launch directory on Unix.

### Log File Contents

Log files contain:
- Application startup and shutdown events
- Network interface information
- Packet capture statistics
- Connection state changes
- Error diagnostics
- DPI detection results (at debug/trace levels)
- Performance metrics (at trace level)

### Enabling Logging

Use the `--log-level` option to enable logging:

```bash
# Info-level logging (recommended for general use)
sudo rustnet --log-level info

# Debug-level logging (detailed troubleshooting)
sudo rustnet --log-level debug

# Trace-level logging (very verbose, includes packet-level details)
sudo rustnet --log-level trace

# Error-only logging (minimal logging)
sudo rustnet --log-level error
```

### Log Levels Explained

| Level | What Gets Logged | Use Case |
|-------|------------------|----------|
| `error` | Only errors and critical issues | Production monitoring |
| `warn` | Warnings and errors | Normal operation with warnings |
| `info` | General information, startup/shutdown | Standard debugging |
| `debug` | Detailed debugging information | Troubleshooting issues |
| `trace` | Packet-level details, very verbose | Deep debugging |

### Managing Log Files

**Log cleanup script:**

The `scripts/clear_old_logs.sh` script is provided for log cleanup:

```bash
# Remove logs older than 7 days
./scripts/clear_old_logs.sh

# Customize retention period by editing the script
```

**Manual cleanup:**

```bash
# Remove all logs
rm -rf logs/

# Remove logs older than 7 days (Linux/macOS)
find logs/ -name "rustnet_*.log" -mtime +7 -delete

# View log file size
du -sh logs/
```

### Log File Privacy

⚠️ **Warning**: Log files may contain sensitive information:
- IP addresses and ports
- Hostnames and SNI data (HTTPS)
- DNS queries and responses
- Process names and PIDs
- Packet contents (at trace level)

**Best practices:**
- Only enable logging when needed for debugging
- Secure log directory permissions: `chmod 700 logs/`
- Review logs for sensitive data before sharing
- Implement log rotation and retention policies
- Delete logs when no longer needed

### Troubleshooting with Logs

When reporting issues:
1. Enable debug logging: `rustnet --log-level debug`
2. Reproduce the issue
3. Find the latest log file in `logs/`
4. Review for errors or unexpected behavior
5. Redact sensitive information before sharing

For performance issues, trace-level logging provides the most detail but generates large log files quickly.

### JSON Logging

The `--json-log` option enables structured JSON logging of connection events to a file. Each line is a separate JSON object (JSONL format).

```bash
# Enable JSON logging
sudo rustnet --json-log /tmp/connections.json

# Combine with other options
sudo rustnet -i eth0 --json-log ~/network-events.json
```

**Event types:**
- `new_connection` - Logged when a new connection is first detected
- `connection_closed` - Logged when a connection is cleaned up after becoming inactive

**JSON fields:**

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | RFC3339 UTC timestamp |
| `event` | string | Event type (`new_connection` or `connection_closed`) |
| `protocol` | string | Protocol (TCP, UDP, etc.) |
| `source_ip` | string | Local IP address |
| `source_port` | number | Local port number |
| `local_port_status` | string | `opened`, `closed`, or `unknown` for new incoming TCP/UDP flows (available since v1.8.0) |
| `destination_ip` | string | Remote IP address |
| `destination_port` | number | Remote port number |
| `pid` | number | Process ID (if available) |
| `process_name` | string | Process name (if available) |
| `service_name` | string | Service name from port lookup (if available) |
| `direction` | string | Connection direction (`outgoing` or `incoming`), TCP only when handshake observed |
| `dpi_protocol` | string | Detected application protocol (if DPI enabled) |
| `dpi_domain` | string | Extracted domain/hostname (if available) |
| `bytes_sent` | number | Total bytes sent (connection_closed only) |
| `bytes_received` | number | Total bytes received (connection_closed only) |
| `duration_secs` | number | Connection duration in seconds (connection_closed only) |

`local_port_status` (available since v1.8.0) uses the cached host inventory: `opened` means a
matching TCP listener or UDP bind, `closed` means no observed match, and `unknown`
means an unavailable/failed inventory or ambiguous IPv4/IPv6 wildcard binding.
It is included only on incoming `new_connection` events, using the TCP handshake
direction when known, otherwise the first packet's direction. The five-second
refresh and OS visibility limit accuracy; this is not a firewall verdict.

**Example output:**

```json
{"timestamp":"2025-01-15T10:30:00Z","event":"new_connection","protocol":"TCP","source_ip":"192.168.1.100","source_port":54321,"destination_ip":"93.184.216.34","destination_port":443,"pid":1234,"process_name":"curl","service_name":"https","direction":"outgoing","dpi_protocol":"HTTPS","dpi_domain":"example.com"}
{"timestamp":"2025-01-15T10:30:05Z","event":"connection_closed","protocol":"TCP","source_ip":"192.168.1.100","source_port":54321,"destination_ip":"93.184.216.34","destination_port":443,"pid":1234,"process_name":"curl","service_name":"https","direction":"outgoing","bytes_sent":1024,"bytes_received":4096,"duration_secs":5}
```

**Processing JSON logs:**

```bash
# Pretty-print latest events
tail -f /tmp/connections.json | jq .

# Filter by process
cat /tmp/connections.json | jq 'select(.process_name == "firefox")'

# Count connections by destination
cat /tmp/connections.json | jq -s 'group_by(.destination_ip) | map({ip: .[0].destination_ip, count: length})'
```

### PCAP Export

The `--pcap-export` option captures raw packets to a standard PCAP file for analysis in Wireshark, tcpdump, or other tools.

```bash
# Export all captured packets
sudo rustnet -i eth0 --pcap-export capture.pcap

# Combine with BPF filter
sudo rustnet -i eth0 --bpf-filter "tcp port 443" --pcap-export https.pcap
```

**Output files:**

| File | Description |
|------|-------------|
| `capture.pcap` | Raw packet data in standard PCAP format |
| `capture.pcap.connections.jsonl` | Streaming connection metadata with process info |

**Sidecar JSONL format** (one JSON object per line, written as connections close):

```json
{"timestamp":"2026-01-17T10:30:00Z","protocol":"TCP","local_addr":"192.168.1.100:54321","remote_addr":"142.250.80.46:443","pid":1234,"process_name":"firefox","first_seen":"...","last_seen":"...","bytes_sent":1024,"bytes_received":8192,"state":"ESTABLISHED"}
```

| Field | Description |
|-------|-------------|
| `timestamp` | When the connection record was written |
| `protocol` | TCP, UDP, ICMP, etc. |
| `local_addr` / `remote_addr` | Connection endpoints |
| `pid` / `process_name` | Process info (if identified) |
| `first_seen` / `last_seen` | Connection timestamps |
| `bytes_sent` / `bytes_received` | Traffic totals |
| `state` | Final connection state |

#### Enriching PCAP with Process Information

Standard PCAP files don't include process information. Use the included `scripts/pcap_enrich.py` script to correlate packets with processes:

```bash
# Install scapy (required)
pip install scapy

# Show packets with process info
python scripts/pcap_enrich.py capture.pcap

# Output as TSV for further processing
python scripts/pcap_enrich.py capture.pcap --format tsv > report.tsv

# Create annotated PCAPNG with process comments (requires Wireshark's editcap)
python scripts/pcap_enrich.py capture.pcap -o annotated.pcapng
```

The annotated PCAPNG embeds process information as packet comments, visible in Wireshark's packet details.

#### Native Annotated PCAPNG Export

The `--pcapng-export` option writes a PCAPNG file directly with RustNet packet comments. This avoids the Python enrichment step when you want to open the capture in Wireshark immediately:

```bash
sudo rustnet -i eth0 --pcapng-export capture.pcapng
```

Packet comments are live best-effort annotations. RustNet waits briefly for process and GeoIP enrichment, then writes the packet even if attribution is still unavailable; packets may still have DPI/SNI, direction, or GeoIP comments without `process=`/`pid=` fields. Under heavy load, packets dropped before the processor stage or dropped by the bounded PCAPNG export queue will not appear in the PCAPNG, so a simultaneous `--pcap-export` file can contain packets missing from the PCAPNG. Packet blocks may be written out of capture order, but they keep their true capture timestamps and Wireshark can sort/display them by time.

Use `--pcap-export` plus `capture.pcap.connections.jsonl` when cleanup-time metadata completeness matters more than a single annotated file.

**Manual correlation:**

```bash
# View packets
wireshark capture.pcap

# View process mappings
cat capture.pcap.connections.jsonl | jq -r '[.protocol, .local_addr, .remote_addr, .pid, .process_name] | @tsv'

# Filter in Wireshark by connection tuple
# ip.addr == 142.250.80.46 && tcp.port == 443
```

### TCP attempt health (available since v1.8.0)

Findings > TCP handshakes shows a fixed five-minute summary of observed outbound TCP attempts, independently of the selected Host timeframe and connection filters. An initial outbound SYN starts an attempt; identical SYN retries share that attempt. A matching SYN-ACK and final outbound ACK establish observed success, including local-to-local connections and TCP Fast Open fallback when SYN data is not accepted. A matching peer reset (including Fast Open fallback), no complete handshake observed within ten seconds, and replacement by a new initial sequence number are separate outcomes. Incoming-only or midstream flows do not count as attempts. Unexpected ACKs and invalid SYN-ACK acknowledgments remain evidence even when an attempt subsequently succeeds. Corrective local resets do not immediately close an attempt.

Headless `json`, `jsonl`, and `jsonl-delta` records include an additive `tcp_attempts` object: `window_seconds`, `timeout_seconds`, `pending`, `omitted_since_clear`, `total`, `destinations`, and `recent_issues`. Replace this entire object on every incremental record. Completed outcomes are grouped by remote socket address and `ip_version`; the window uses completion time. Counts include `completed`, `established`, `reset`, `no_handshake_observed`, `superseded`, `syn_retries`, and `anomalous` (attempts with unexpected replies, including recovered attempts). Pending attempts are not failures. These are rolling counts, not cumulative counters to sum across snapshots.

The tracker retains at most 4,096 pending and 8,192 completed attempts, plus 32 recent issue records in each exported snapshot. The tracker reclaims expired slots before counting a capacity omission. Capacity omissions increment `omitted_since_clear`, never network failures. State clears with the connection history. A timeout shown while capture packets are queued can change to established when an on-time handshake is processed. Ten seconds is an observation deadline, not an operating-system connection timeout; identical late SYN retries are suppressed while their completed record is retained. Capture loss, asymmetric visibility, local cancellation and capture shutdown can prevent observed completion. Check capture status and drop counters before interpreting failures. These observations cannot locate a faulty router, NAT or remote host. DNS transport and IPv4/IPv6 application success remain separate measurements.

Press `5` for **Health & Host** (the tab bar shows `!` for errors or `•` for warnings when findings need attention). **Findings** always shows five core groups — TCP handshakes, resets and ICMP, interface drops, DNS replies, and capture quality — and adds eight extended passive diagnostic detectors whenever matching wire evidence is observed: **TCP flow quality** (zero-window stalls, repeated retransmits/out-of-order segments, low MSS), **DNS NXDOMAIN bursts**, **TLS security & alerts** (unencrypted alerts, SSL 3.0 / TLS 1.0 / 1.1, weak/broken ciphers, missing EMS/EtM, downgrade canaries, obsolete PQ drafts/QUIC drafts), **SSH crypto & security** (SSH-1, weak/broken negotiated SSHv2 algorithms, Terrapin `CVE-2023-48795` without `kex-strict`), **HTTP error responses** (plaintext 4xx/5xx), **LAN & DHCP anomalies** (DHCP NAK/DECLINE and IP-to-MAC neighbor changes), **VPN tunnel handshakes** (repeated unanswered WireGuard/OpenVPN handshakes), and **Cleartext & legacy protocols** (plaintext HTTP Basic/Bearer/Proxy-Authorization headers, FTP logins, SNMP v1/v2c and unencrypted SNMPv3, Redis `AUTH`, MQTT credentials, and non-loopback unencrypted MySQL/PostgreSQL startups). Findings describe observed wire behavior without causal verdicts, retain at most 32 observations per finding, and never store credentials or application payloads; flow-backed observations link directly to **Details**. The header shows the active window and issue counts, and each heading shows its time window. Press `Space`, `Enter`, or click a heading to expand all of its evidence inline. Several groups can stay open; press `e` to expand all findings needing attention or collapse all. Use `j`/`k` or `↓`/`↑` to visit every heading and evidence item in order, `Page Up`/`Page Down` (or `Ctrl+B`/`F`) to step by a page, and `g`/`G` to jump to the first or last item. From an item, `Space` collapses its group, `c` copies the selected address, domain, or interface, `←` selects its heading then collapses it on the next press, and `→` or `l` expands a heading.

RustNet infers SSH algorithms and possible Terrapin exposure from both peers’ KEXINIT offers. If the peers claim the same role, RustNet uses the TCP initiator or port 22 to label banners when possible and leaves negotiation unresolved. RFC 5647 AES-GCM requires matching cipher and MAC selections and provides its own authentication.

Headless `--headless-details full` exports the same shared diagnostic engine under the additive top-level `findings` object (`summary`: `errors`, `warnings`, `total_attention`; `items`: `id`, `category`, `title`, `severity`, `summary`, `hint`, `window`, `affected_count`, and bounded `observations` with optional `process_name`, `pid`, and `remote_addr`), evaluated over the five-minute window and active filter. `--headless-details basic` omits `findings`. In `jsonl-delta`, replace the entire `findings` object on every record when present.

Findings opens on the highest-priority row. Errors come first, then warnings, then healthy or unobserved findings. Ties keep their category order. When a group moves or new evidence arrives, the same item stays selected.

In the default theme, green marks healthy handshakes or responsive DNS. Yellow marks degraded health, drops, or incomplete evidence. Red marks observed failures such as peer TCP resets, a DNS timeout, an interface error, or a stopped capture. Checking and unobserved states are muted. Zero error counts stay neutral. Status words, counts, and the `▌` selection marker remain readable with `NO_COLOR`.

In **DNS replies**, browse resolvers and individual issues. Follow **Open DNS resolvers** for resolver outcomes, latency and question names. **Interface drops** links to the OS counters. Expand **TCP handshakes** to see every affected destination and its retained attempts. Linked rows show a quiet trailing `[↗]` badge and expand to the full action chip (`[Open Details ↵]`, `[Open DNS resolvers ↵]`, `[Open interface counters ↵]`) when selected; press `Enter` or click the badge to open the linked view. **Open Details** appears while the matching connection is available. Press `t` in Findings to show or hide historic connections, including retained closed connections you can open in Details. `Esc` returns to the source item (advertised as `esc findings` in the status bar), or back to Overview from Findings. Use the mouse wheel to scroll independently of selection. Use `v` to visit **Sockets** for the owner of a listening port and `V` to return. Each section keeps its position.

Each completed attempt counts for five minutes. Findings shows the completion time and the time left in the five-minute window on each retained attempt and keeps up to 32 recent issues across destinations. If the selected attempt leaves the list, a notice explains the retention limits. Selection moves to a nearby item in TCP handshakes, or to its heading when the group is empty.

In Findings, press `h` to open the TCP Attempt Health help for counter meanings, the fixed window, recovered anomalies, export evidence and diagnostic limits.

Overview > Network Stats also shows TCP handshake health for the same fixed five-minute window, staying on a single compact line while quiet or healthy and expanding when degradation, anomalies, or incomplete evidence occur. Clicking the DNS or TCP health lines in the Overview sidebar jumps straight to that category in Findings. Statuses distinguish not observed, checking, healthy, recovered anomalies, degraded, and incomplete evidence. Capture errors, reported drops or tracking omissions override a healthy label. Superseded attempts alone are inconclusive. Overview and Findings rank affected destinations by reset/incomplete fraction, then failure count, anomaly fraction and anomaly count; ties use a stable address order. Counts are shown because small samples are not proof of a persistent fault. Healthy IPv6 traffic cannot dilute an affected IPv4 destination. Long endpoints may be shortened in the sidebar; Findings and JSON retain full addresses. Press `h` in Overview for interpretation and limitations. JSON counts now include `recovered_anomalies`, counting anomalous attempts that established successfully; this is not inferred from the limited recent-issue list.
