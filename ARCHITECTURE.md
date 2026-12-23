<p align="center"> <strong>English</strong> | <a href="ARCHITECTURE.zh-CN.md">简体中文</a></p>

# Architecture

> **Documentation version:** On `main`, this guide describes development code and may include unreleased implementation details. For v1.8.0, use the [v1.8.0 architecture guide](https://github.com/domcyrus/rustnet/blob/v1.8.0/ARCHITECTURE.md). Check `rustnet --version` for your installed version.

This document describes the technical architecture and implementation details of RustNet.

## Table of Contents

- [Crate Structure](#crate-structure)
- [Multi-threaded Architecture](#multi-threaded-architecture)
- [Key Components](#key-components)
- [Platform-Specific Implementations](#platform-specific-implementations)
- [Performance Considerations](#performance-considerations)
- [Dependencies](#dependencies)
- [Security](#security)

## Crate Structure

RustNet is a Cargo workspace of five crates. The analysis logic, capture backend, process attribution, and sandboxing each live in their own reusable library crate; the binary composes them into the TUI application.

| Crate | Type | Responsibility |
| --- | --- | --- |
| [`rustnet-core`](crates/rustnet-core) | library | Platform- and capture-independent analysis core: packet parsing, protocol/connection types, deep packet inspection, link-layer parsers, connection merging, DNS/GeoIP/OUI lookups, a reusable `ConnectionTracker`, and bounded retained process-activity accounting. Operates only on byte slices and parsed structures, with no libpcap, raw sockets, or OS process tables. |
| [`rustnet-capture`](crates/rustnet-capture) | library | libpcap/Npcap packet-capture backend: device selection, BPF filters, macOS PKTAP, TUN/TAP, and a raw-frame `PacketReader`. |
| [`rustnet-host`](crates/rustnet-host) | library | Per-connection process attribution plus a host TCP/UDP socket inventory: eBPF/procfs on Linux, PKTAP/lsof on macOS, ETW/IP Helper on Windows, and `sockstat` on FreeBSD. Owns the eBPF build tooling and bundled `vmlinux.h`. |
| [`rustnet-sandbox`](crates/rustnet-sandbox) | library | Post-initialization sandboxing and root privilege dropping behind one `apply_sandbox` entry point: Landlock + capability drops on Linux, Seatbelt on macOS, token privilege removal + job object on Windows, and the shared uid drop on Linux/macOS/FreeBSD. Depends on no other workspace crate. |
| `rustnet-monitor` (binary `rustnet`) | binary | The user-facing application: CLI, TUI, and the app event loop. Dogfoods `ConnectionTracker` as the single source of truth. |

The package is named `rustnet-monitor` because the `rustnet` crate name is taken on crates.io; the installed binary is `rustnet`.

### Dependency Graph

```mermaid
flowchart TD
    BIN[rustnet-monitor<br/>bin: rustnet]
    CAP[rustnet-capture]
    HOST[rustnet-host]
    SBX[rustnet-sandbox]
    CORE[rustnet-core]

    BIN --> CAP
    BIN --> HOST
    BIN --> SBX
    BIN --> CORE
    CAP --> CORE
    HOST --> CORE
```

The graph is acyclic: `rustnet-core` has no workspace dependencies, `rustnet-capture` and `rustnet-host` depend only on it, and `rustnet-sandbox` depends on no workspace crate at all. Keeping `rustnet-core` a leaf lets it be published and reused independently -- a headless front-end (e.g. a Prometheus exporter) can pair `rustnet-capture` + `rustnet-core` without the TUI; [`examples/headless.rs`](examples/headless.rs) shows the full pairing including `rustnet-host` and `rustnet-sandbox`.

### Re-export Facade

To keep the split internal to the binary, `src/network/mod.rs` re-exports `rustnet_core::network::*` and `rustnet_capture` (as `capture`), so existing `crate::network::*` paths, integration tests, and benches compile unchanged. Process and socket lookup are imported directly from `rustnet-host`. The per-platform interface-stats providers live in `rustnet-core` behind `interface_stats::create_stats_provider`; sandboxing and the root uid drop live in `rustnet-sandbox`.

### Frontend Modules

`src/main.rs` delegates to the library's `bootstrap::run`. `src/bootstrap.rs` parses options, validates output paths, prepares privileged resources, applies the sandbox, starts workers through the runtime permit, and selects the frontend. `src/tui.rs` owns the interactive event loop. Headless orchestration lives in `src/headless/mod.rs`, the versioned snapshot projection in `src/headless/schema.rs`, and the bounded latest-value writer in `src/headless/output.rs`. Both frontends use the same application state, filters, signal flag, and owned shutdown report.

Configured JSON log, PCAP, PCAP sidecar, and PCAPNG destinations receive early pathname validation and an opened-file identity check before capture outputs are truncated. Their descriptors stay open through the UID drop and sandbox transition, without output-path write grants or later reopening. Shutdown stops and joins producers before rebuilding the final snapshot; if a worker misses the deadline, the terminal headless record reports `stopping` rather than claiming shutdown completed.

## Multi-threaded Architecture

RustNet uses a multi-threaded architecture for efficient packet processing:

```mermaid
flowchart LR
    PC[Packet Capture<br/>libpcap]
    CH([Crossbeam Channel])
    PP[Packet Processors<br/>Thread 0..N]
    PE[Process Enrichment<br/>Platform API]
    DM[(Active Connections)]
    HI[(Historic Pool<br/>up to 5,000)]
    SP[Snapshot Provider]
    UI[/RwLock&lt;Vec&lt;Connection&gt;&gt;<br/>for UI/]
    CT[Cleanup Thread]
    PA[Process Activity Sampler]
    PS[/Process Activity Snapshot/]

    PC -- packets --> CH --> PP --> DM
    PE --> DM
    DM --> SP --> UI
    DM --> CT
    CT --> HI
    HI --> SP
    SP --> PA --> PS
```

## Key Components

### 1. Packet Capture Thread

Uses libpcap to capture raw packets from the network interface. This thread runs independently and feeds packets into a Crossbeam channel for processing.

**Responsibilities:**
- Open network interface for packet capture (non-promiscuous, read-only mode)
- Apply BPF filters if needed
- Capture raw packets
- Stream packets to PCAP file if `--pcap-export` is enabled (direct disk write, no memory buffering)
- Feed parsed packets to the annotated PCAPNG writer if `--pcapng-export` is enabled (bounded best-effort queue)
- Send packets to processing queue

### 2. Packet Processors

Multiple worker threads (up to 4 by default, based on CPU cores) that parse packets and perform Deep Packet Inspection (DPI) analysis.

**Responsibilities:**
- Parse Ethernet, IP, TCP, UDP, ICMP, ARP headers
- Extract connection 5-tuple (protocol, src IP, src port, dst IP, dst port)
- Perform DPI to detect application protocols:
  - HTTP with host information
  - HTTPS/TLS with SNI (Server Name Indication)
  - DNS queries and responses
  - SSH connections with version detection
  - FTP control channel with commands, response codes, username, server software, and system type
  - QUIC protocol with CONNECTION_CLOSE frame detection
  - MQTT with packet types, version, and client identifier
  - MySQL classic greetings/SSLRequest, Redis RESP commands, and PostgreSQL
    startup/SSLRequest, using bounded packet-local inspection (available since v1.7.0)
  - BitTorrent handshakes and DHT messages
  - WireGuard and OpenVPN tunnel traffic
  - STUN for WebRTC and NAT traversal
  - NTP with version, mode, and stratum
  - mDNS and LLMNR for local name resolution
  - DHCP with message types and hostnames
  - SNMP (v1, v2c, v3) with PDU types
  - SSDP for UPnP device discovery
  - NetBIOS Name Service and Datagram Service
- Track connection states and lifecycle
- Update connection metadata in DashMap
- Calculate bandwidth metrics

### 3. Process Enrichment

Platform-specific APIs to associate network connections with running processes. This component runs periodically to enrich connection data with process information.

**Responsibilities:**
- Map socket inodes to process IDs
- Resolve process names and command lines
- Update connection records with process information
- Handle permission-related fallbacks

See [Platform-Specific Implementations](#platform-specific-implementations) for details on each platform.

### 4. Snapshot Provider

Creates consistent snapshots of connection data for the UI at regular intervals (default: 500ms). This ensures the UI has a stable view of connections without race conditions.

**Responsibilities:**
- Read from DashMap at configured intervals
- Apply filtering based on user criteria (localhost, etc.)
- Sort connections based on user-selected column
- Create immutable snapshot for UI rendering
- Provide RwLock-protected Vec<Connection> for UI thread

### 5. DNS Attribution Cache

`network::dns_attribution::DnsAttributionCache` in `rustnet-core` is an `IpAddr -> recent domains` map populated from DNS responses observed on the wire, owned by the `ConnectionTracker` (toggle via `TrackerConfig::dns_attribution`, on by default). When a connection has no SNI / Host header to identify it (encrypted QUIC after the handshake, plain TCP, fragmented ClientHello), the cache provides a hostname inferred from a DNS resolution the user just performed.

The design is **event-driven**: connections that can't be attributed at creation time (no fresh DNS yet) are enrolled into a side index keyed by their remote IP, and the eventual matching DNS response drains the waiters. There is no per-packet polling and no timer.

**Data flow:**

```
1. DNS response ──record──► IP→domains cache      IP→[ConnectionKey]
                                 ▲    │            pending waiters
                                 │    │                ▲    │
2. New connection ──attribute────┘    │                │    │ 3. drain on
      │  hit: tag attributed_hostname ◄────────────────┼──────  DNS arrival
      └─ miss: enroll ─────────────────────────────────┘

4. Cleanup thread (every sweep): cleanup_tick(now)
    ├─ prune cache entries past retention (10 min)
    └─ prune pending enrollments past the 10s freshness window

5. Connection removal: forget_pending(remote_ip, key)
```

Cache properties:

- **Freshness window**: 10s, applied symmetrically to cached `IP -> domain` entries (a connection is only attributed when the DNS response for its remote IP was observed within this window) and to pending enrollments (a new DNS resolution only attributes connections opened within this window). Matches Little Snitch's `MAX_QUERY_AGE`.
- **Retention** (cache entries): 10 minutes. Older entries are pruned but never used for attribution.
- **Cap**: 8192 IPs in the cache, up to 4 recent domains per IP, up to 256 pending waiters per IP.
- **First-write-wins** per connection: once tagged, not retagged from a later resolution to the same IP.

**Hot-path cost**: zero per-packet DNS lookups for established connections. Attribution is attempted once per connection (at creation), and again at most once per matching DNS response. Connections that already carry a hostname in the payload (checked via the unified `ApplicationProtocol::hostname()` accessor, so TLS SNI for HTTPS and QUIC plus the HTTP `Host:` header) and protocols where attribution is meaningless (DNS, mDNS, LLMNR, DHCP, SSDP, NetBIOS, ARP) short-circuit before any cache touch.

**Race safety**: `attribute()` enrolls the connection in the pending index, then re-checks the cache. If a concurrent `record_and_drain_pending()` for the same IP landed between the lookup and the enrollment, the re-check tags the connection; the now-stale enrollment is harmless and is removed by `forget_pending` when the connection is cleaned up or by the pending prune after the freshness window.

**Distinct from `network::dns::DnsResolver`**: that component performs *reverse* DNS (IP to PTR) via the system resolver; the attribution cache is *forward* DNS (domain to IPs) harvested from observed packets. The two are complementary. Since v1.7.0, the UI shows reverse DNS in Remote and DNS attribution in App, with SNI / Host taking precedence over inferred names.

CNAME chains need no separate map: the DNS DPI parser records the original *question* name, and the answer's A/AAAA records map directly to it. Capturing at the wire sees fewer signals than an eBPF socket-level approach (no app-to-stub traffic on `lo` unless captured, no D-Bus resolutions, no DoH/DoT plaintext); this is a known limitation.

#### Passive DNS Analytics

`network::dns_analytics::DnsAnalyticsTracker` is a separate bounded aggregate owned by `ConnectionTracker`. For captured unicast UDP DNS, it pairs each outgoing query with an incoming response using the host-oriented connection key and 16-bit transaction ID. Retransmissions refresh the pending entry, unmatched responses are ignored, and an unanswered query is finalized as a timeout after 10 seconds.

Snapshot collection prunes completed transactions older than one hour and expired recent issues. Packet ingestion checks pending-query timeouts and enforces storage caps without scanning retained history. Host snapshots filter them to the selected 60-second, five-minute, or one-hour window; default snapshot methods and Overview retain 60-second health semantics. The tracker caps pending transactions at 4,096 and completed transactions at 8,192; capacity pressure is surfaced as a sampled indicator in the Host DNS view. Snapshots contain response-code and NODATA totals, latency percentiles and buckets, normalized question-name aggregates, and the DNS health classification used by Overview. `ConnectionTracker::clear()` resets both pending and completed DNS state.

Health is deliberately evidence based. NXDOMAIN counts as a normal resolver response, while SERVFAIL, REFUSED, other response codes, and timeouts count as operational failures. At least three failed observations are required for a failing or no-replies state. Degraded status requires either five completed observations with at least 20% operational failures, or five latency samples with p95 of at least 500 ms. No observed plaintext DNS remains unknown rather than healthy because encrypted DNS, caches, capture loss, and interface selection can hide activity.

**Available since v1.8.0:** loopback DNS packets are oriented by query/response role so local IPv4 and IPv6 stub replies match the client flow. Matching checks available question names and types as well as transaction IDs. Retries retain the first-attempt timestamp for analytics latency and pending age, while the 10-second inactivity timeout restarts on each retry.

Snapshots also aggregate observed resolver endpoints and retain at most 64 error or slow-response observations for 15 minutes. Resolver health uses the same thresholds; any unhealthy resolver degrades an otherwise responsive aggregate. The separate issue history remains available after live samples expire, is ordered by observation time, and is cleared with the tracker. It is passive UDP evidence, independent of system resolver configuration or active probing.

Rolling and since-startup views use the same DNS aggregate for outcomes, resolver health, questions, and snapshot construction. Rolling snapshots rebuild it from retained transactions with exact latency samples. The since-startup aggregate is updated once per finalized transaction and stores bounded latency histograms. It survives raw-history expiry and eviction. Overall counters remain complete for tracked transactions, with bounded maps for the first 128 resolver endpoints and 1,024 question-name/type pairs. Fixed logarithmic histograms provide explicitly approximate percentiles, while maximum latency, latency-bucket counts, and slow-response threshold classification remain exact. Detail limits and lost query correlation have separate indicators. Clearing resets both accumulators and labels cumulative results as since-clear.

Host shares a `TimeWindow` selector across DNS, network events, and interface errors. Event and interface counters use bounded one-second buckets for an hour plus separate session totals. Interface polling establishes a baseline, records positive deltas, and starts a new counter epoch on decreases; absent interfaces lose their history. Clearing resets observed counts and rebaselines interfaces without changing OS counters.

### 6. Cleanup Thread

Removes inactive connections using smart, protocol-aware timeouts. This prevents memory leaks and keeps the connection list relevant. When `--pcap-export` is enabled, also streams connection metadata (PID, process name, timestamps) to a JSONL sidecar file as connections close.

**Timeout Strategy:**

#### TCP Connections
- **HTTP/HTTPS** (detected via DPI): **10 minutes** - supports HTTP keep-alive
- **SSH** (detected via DPI): **30 minutes** - accommodates long interactive sessions
- **Generic established**: **5 minutes**
- **TIME_WAIT**: 30 seconds - standard TCP timeout
- **CLOSED**: 15 seconds - terminal archival grace
- **SYN_SENT, FIN_WAIT, etc.**: 30-60 seconds

#### UDP Connections
- **HTTP/3 (QUIC with HTTP)**: **10 minutes** - connection reuse
- **HTTPS/3 (QUIC with HTTPS)**: **10 minutes** - connection reuse
- **SSH over UDP**: **30 minutes** - long-lived sessions
- **DNS**: **30 seconds** - short-lived queries
- **Regular UDP**: **60 seconds** - standard timeout

#### QUIC Connections (Detected State)
- **Connected**: 3 minutes default, or the peer's `max_idle_timeout` transport parameter when present
- **With CONNECTION_CLOSE frame**: 15 seconds
- **Initial/Handshaking**: 60 seconds - allow connection establishment
- **Draining/Closed**: 15 seconds - terminal archival grace

Terminal connections retain the timestamp of their first terminal state.
Repeated teardown packets update final counters without postponing archival.
When a new TCP SYN reuses a closing tuple, cleanup and packet ingestion perform
one lifecycle-safe transition: the old generation is archived immutably and a
fresh live generation is created. A bounded 30-second tombstone prevents late
TCP teardown packets from creating phantom established rows.

**Visual Staleness Indicators:**

Once a connection has used at least half of its cleanup timeout and both
displayed traffic rates have decayed to zero, its row shows a left-edge stripe
and a removal countdown. Context columns soften toward the muted color on
truecolor themes; signal columns retain their colors. The stripe and countdown
progress from yellow toward red as cleanup approaches. A selected row with a
selection background keeps its context colors for readability. Unselected
historic rows appear gray when history is enabled.

### 7. Rate Refresh Thread

Updates bandwidth calculations every 500ms with gentle decay. This provides smooth bandwidth visualization without abrupt changes.

**Responsibilities:**
- Calculate bytes/second for download and upload
- Apply exponential decay to older measurements
- Update visual bandwidth indicators
- Maintain rolling window of packet rates

### 8. DashMap

Concurrent hashmap (`DashMap<ConnectionKey, Connection>`) for storing connection state. It uses per-shard locks for concurrent access; lifecycle transitions also use a separate synchronization lock.

**Key Features:**
- Fine-grained locking (per-shard)
- Sharded access to connection entries
- Safe concurrent reads and writes
- High performance under concurrent load

## Platform-Specific Implementations

### Process Lookup

RustNet uses platform-specific APIs to associate network connections with processes. On every platform, an attribution also carries a capped parent-process chain (up to four ancestors with PID, name, executable path, and start time), shown as a process tree in the Details tab and exported in JSONL.

The same backend publishes a socket snapshot every 5 seconds for the Host tab. This snapshot is independent of packet capture and therefore includes TCP LISTEN sockets and UDP BOUND endpoints that may not have emitted a packet. TCP state aggregates come from this native snapshot, while RTT remains an observed packet-derived metric. Per platform:

#### Linux

**Standard Mode (procfs):**
- Parses `/proc/net/tcp` and `/proc/net/udp` to get socket inodes
- Reads `tcp6`, `udp`, and `udp6` alongside the IPv4 tables and retains every native TCP state for the Host snapshot
- Iterates through `/proc/<pid>/fd/` to find socket file descriptors
- Maps inodes to process IDs and resolves process names from `/proc/<pid>/comm`, recovering comm-truncated names from the executable's file name
- Resolves the executable path, PPID, and UID/GID from `/proc/<pid>/`

**eBPF Mode (Default on Linux):**
- Uses kernel eBPF programs attached to socket syscalls
- Captures socket creation events with process context
- On Linux 5.11+, runs a task-file iterator after attaching the live probes to capture owners of sockets that predate RustNet, including other users' sockets in file-capability mode
- Provides lower overhead than procfs scanning
- Records the group leader's TGID, the acting TID, credentials, and process name
- Since v1.7.0, also snapshots the executable and immediate parent (PID, name, executable, and birth time) at socket observation, retaining them after exit or exec. Procfs extends the parent chain only while task birth times still match.
- **Limitations:**
  - Names originate from the 16-byte kernel `comm` field; a retained executable basename can recover truncation. Executable snapshots are bounded to 255 path bytes and 32 directory/mount steps; incomplete paths remain unknown. Scripts identify the running interpreter. Ancestors beyond the immediate parent remain best effort.
- **Capability requirements:**
  - Modern Linux (5.8+): `CAP_NET_RAW` (packet capture), `CAP_BPF`, `CAP_PERFMON` (eBPF)
  - Legacy Linux (pre-5.8): eBPF requires broad `CAP_SYS_ADMIN`; RustNet packages do not grant it automatically and fall back to procfs instead
  - Note: CAP_NET_ADMIN is NOT required (uses read-only, non-promiscuous packet capture)

**Fallback Behavior:**
- Reusing an unreadable startup path requires a fresh task-file scan per lookup to check the socket inode, TGID, start time and exec generation. The kernel walks the full descriptor table but returns only holders of that inode. RustNet serializes filter changes and scans on the same iterator link so a second owner cannot be hidden by another lookup. Procfs results bypass the event cache. Exact UDP paths also require a unique current tuple in the UDP table.
- If the task-file iterator is unavailable, keeps the live eBPF tracker and uses the procfs startup inventory
- If the live eBPF tracker fails to load, automatically falls back to procfs mode
- TUI Statistics panel shows active detection method

#### macOS

**PKTAP Mode (with sudo):**
- Uses PKTAP (Packet Tap) kernel interface
- Extracts PID and process name directly from packet metadata
- Uses libproc to add the PPID, executable path, and effective UID/GID
- Requires root privileges (privileged kernel interface)
- Faster and more accurate than lsof

**lsof Mode (without sudo or fallback):**
- Uses `lsof -i -n -P -l` to list network connections with numeric UIDs
- Keeps the lsof socket inventory active for the Host tab even when PKTAP supplies packet process metadata
- Parses output to associate sockets with processes, then uses libproc for the
  PPID and executable path
- Higher CPU overhead but works without root
- Used automatically when PKTAP is unavailable

**Detection:**
- TUI Statistics panel shows "pktap" or "lsof" based on active method
- Automatically selects best available method

#### FreeBSD

- Uses `sockstat -s` to associate TCP and UDP sockets with processes and retain native TCP states
- Uses native `KERN_PROC_PID` and `KERN_PROC_PATHNAME` sysctl queries to add
  PPID, effective UID/GID, and executable path
- Caches process details by PID for each socket-table refresh

#### Windows

**ETW + IP Helper API:**
- Starts a real-time user trace for the kernel network and process providers
- Consumes TCP/UDP events with their process IDs, direction, and connection tuples
- Caches tuple ownership and process lifecycle metadata so short-lived processes remain attributable after exit
- Uses `GetExtendedTcpTable` and `GetExtendedUdpTable` for reconciliation, cache misses, and complete fallback when ETW cannot start
- Uses the same IP Helper owner tables as the Host socket inventory, including TCP LISTEN and all assigned UDP endpoints
- Supports TCP and UDP over both IPv4 and IPv6
- Resolves process names using lifecycle events or `OpenProcess` and `QueryFullProcessImageNameW`

**Requirements:**
- Starting the ETW session may require Administrator or **Performance Log Users** membership, subject to provider security policy
- ETW failure does not stop capture; the detection method becomes `IP Helper`, which is snapshot-based and can miss short-lived processes
- Npcap is required for packet capture, and its capture permissions are independent of ETW permissions

### Network Interfaces

The capture backend lists devices through libpcap/Npcap and selects a suitable
active device when `--interface` is omitted. Separately, the packet parser
collects the host's assigned addresses to determine traffic direction:

- **Linux, macOS, and FreeBSD**: `pnet_datalink` enumerates assigned IPv4 and IPv6 addresses.
- **Windows**: IP Helper's `GetAdaptersAddresses()` enumerates assigned IPv4 and IPv6 addresses.

Packet endpoint orientation maintains a snapshot of the addresses currently assigned to
the host. Packet-processing workers refresh it every 30 seconds and, when neither unicast
endpoint is recognized as local, perform a rate-limited refresh and retry that packet once.
This keeps direction detection correct across DHCP changes, VPN connections, roaming, and
IPv6 privacy-address rotation. On Windows, `GetAdaptersAddresses()` supplies
both temporary and stable IPv6 addresses without relying on the capture driver.

### Process Activity Accounting

`ProcessActivityTracker` receives active and retained historic connections from the existing snapshot provider every 500ms. It calculates current rates, a 60-second window, peaks, retained totals, bandwidth shares, connection counts, and bounded destination summaries per process identity.

The interface-statistics collector keeps a compact 60-second counter window per interface. Activity coverage compares captured process bytes with interface bytes over that shared duration instead of dividing independently sampled instantaneous rates.

The cleanup thread already moves closed rows into `ConnectionTracker`'s historic pool, which retains up to 5,000 connections. Activity reuses that pool as its source of truth. It does not keep a second copy of full connections or run a separate sampling thread. Only compact rate histories, peaks, and the latest process snapshot remain Activity-specific. Historic overflow is folded into bounded process and destination buckets for each sample.

Activity and the connection UI are fed by the same active and historic sources. This keeps short-lived helper processes visible after exit until their historic rows are evicted or the user clears the connections.

## Performance Considerations

### Multi-threaded Processing

Packet processing is distributed across multiple threads (up to 4 by default, based on CPU cores). This enables:
- Parallel packet parsing and DPI analysis
- Better utilization of multi-core systems
- Reduced latency for high packet rates

### Concurrent Data Structures

**DashMap** uses per-shard locking for concurrent connection-map access. It
avoids one global map lock, but operations on the same shard can still contend.

### Batch Processing

The capture thread sends bounded packet batches to the processing queue. A
single worker processes each packet immediately; multiple workers may combine
already queued batches before ordered tracker updates.

### Selective DPI

Deep packet inspection can be disabled with `--no-dpi` for lower overhead:
- Can reduce CPU usage on busy networks; measure the effect on your workload
- Still tracks basic connection information
- Useful for performance-constrained environments

### Configurable Intervals

Adjust refresh rates based on your needs:
- **UI refresh**: Default 500ms (adjustable with `--refresh-interval`)
- **Process enrichment**: Every 2 seconds
- **Cleanup check**: Every 5 seconds
- **Rate calculation**: Every 500ms

### Memory Management

**Connection cleanup** prevents unbounded memory growth:
- Protocol-aware timeouts remove stale connections
- Visual staleness warnings before removal

**Snapshot isolation** prevents UI blocking:
- UI reads from immutable snapshots
- Background threads update DashMap concurrently
- UI rendering does not hold connection-map locks used by packet processing

## Dependencies

RustNet is built with the following key dependencies:

### Core Dependencies

- **ratatui** - Terminal user interface framework with full widget support
- **crossterm** - Cross-platform terminal manipulation
- **pcap** - Packet capture library bindings for libpcap/Npcap
- **pnet_datalink** - Network interface enumeration and low-level networking

### Concurrency & Threading

- **dashmap** - Concurrent hashmap with fine-grained locking
- **crossbeam** - Multi-threading utilities and lock-free channels

### Networking & Protocols

- **dns-lookup** - DNS resolution capabilities
- **maxminddb** - GeoIP database lookups (GeoLite2)

### Serialization

- **serde** / **serde_json** - JSON serialization for event logging and PCAP sidecar

### Command-line & Logging

- **clap** - Command-line argument parsing with derive features
- **simplelog** - Flexible logging framework
- **log** - Logging facade
- **anyhow** - Error handling and context

### Platform-Specific

- **procfs** (Linux) - Process information from /proc filesystem (runtime fallback)
- **libbpf-rs** (Linux) - eBPF program loading and management
- **landlock** (Linux) - Filesystem and network sandboxing
- **caps** (Linux) - Linux capability management
- **windows** (Windows) - Windows API bindings for ETW and IP Helper API

### Utilities

- **arboard** - Clipboard access for copying addresses
- **time** - Date and time handling
- **ring** - Cryptographic operations (for TLS/SNI parsing)
- **aes** - AES encryption support (for protocol detection)
- **flate2** - Gzip decompression (for compressed embedded data)
- **libc** - Low-level C bindings

## Embedded Data Files

RustNet embeds static lookup databases at compile time, avoiding runtime file dependencies. Both follow the same pattern: embed the file, parse into a `HashMap` at startup, expose a `lookup()` method.

### Service Lookup (`crates/rustnet-core/assets/services`)

Port-to-service-name mappings (e.g., 80/tcp -> http). Loaded by `ServiceLookup` in `crates/rustnet-core/src/network/services.rs` using `include_str!`.

### OUI Vendor Database (`crates/rustnet-core/assets/oui.gz`)

IEEE MA-L OUI prefix-to-vendor mappings for MAC address vendor resolution (e.g., `00:1B:63` -> Apple). Gzip-compressed to reduce binary size (~400KB compressed vs ~1.2MB raw). Decompressed at startup by `OuiLookup` in `crates/rustnet-core/src/network/oui.rs` using `include_bytes!` + `flate2`. Used for ARP connections and for the Local/Remote MAC rows in the Details tab, which are backed by a neighbor cache (`crates/rustnet-core/src/network/neighbors.rs`) that passively learns IP-to-MAC mappings from observed ARP (IPv4) and NDP (IPv6) traffic. ARP never crosses a router, and NDP messages are trusted only at hop limit 255 — which proves they were not routed (RFC 4861) — with fragmented NDP ignored entirely (RFC 6980), so the cache only ever labels on-link addresses (LAN devices and the gateway), never public remotes.

A GitHub Action (`.github/workflows/update-oui.yml`) updates this file monthly from the [IEEE public database](https://standards-oui.ieee.org/oui/oui.txt) and opens a PR if there are changes.

## Security

For security documentation including Landlock sandboxing, privilege requirements, and threat model, see [SECURITY.md](SECURITY.md).

## Packet Capture and Process Attribution <a id="comparison-with-similar-tools"></a>

RustNet combines packet capture with operating-system process lookup to show
connection metadata in the terminal. Process attribution is best effort: it can
be unavailable or delayed when privileges, the capture interface, or a platform
backend limit visibility. RustNet does not decode every protocol or retain full
packet payloads in its connection view.

Use `--pcap-export` to save captured packets to a standard PCAP file. RustNet
also writes `capture.pcap.connections.jsonl` when the PCAP path is
`capture.pcap`; this sidecar records connection metadata as connections close.
The sidecar is a separate file and is not embedded in the PCAP.

Use `--pcapng-export` to write packet comments with the process information
available at capture time. These annotations are best effort and can be absent
when ownership has not yet been resolved. Both capture formats can be opened in
Wireshark for packet analysis.

```bash
sudo rustnet -i eth0 --pcap-export capture.pcap
sudo rustnet -i eth0 --pcapng-export annotated.pcapng

# Optional: combine a saved PCAP with its sidecar after capture.
python scripts/pcap_enrich.py capture.pcap -o enriched.pcapng
```

See [PCAP Export](USAGE.md#pcap-export) for output details and limitations, and [COMPARISON.md](COMPARISON.md) for a dated comparison with similar network monitoring tools.
