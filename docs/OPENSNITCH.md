[简体中文](OPENSNITCH.zh-CN.md) | [日本語](OPENSNITCH.ja.md)

# Reviewing RustNet observations with OpenSnitch

Development builds only. RustNet observes traffic. The optional Apache-2.0 helper reads a local recording and explains possible actions. Only OpenSnitch enforces rules you review, import and enable. The helper has no packet capture, daemon client, network requests, telemetry, capabilities or root requirement. It leaves RustNet's sandbox and privilege drop unchanged.

## Collect and review

Build from this checkout. The optional binary is separate from normal installations. A separate Cargo package or release artifact could be distributed later. Publishing is disabled while the interface is experimental.

```sh
cargo build --locked --release -p rustnet-monitor -p rustnet-opensnitch
umask 077
target/release/rustnet --headless --headless-details full --no-resolve-dns \
  --duration 60 --output jsonl-delta > capture.jsonl
target/release/rustnet-opensnitch --input capture.jsonl --dry-run
target/release/rustnet-opensnitch --input capture.jsonl --security-findings --json
```

Use the [normal capture permissions](../INSTALL.md) for RustNet. Run the helper as your ordinary user. Omit `--dry-run` for the same report. Reports cover outbound TCP and UDP. DNS queries and decrypted QUIC client Initials can establish UDP direction. Each ID identifies an executable, IP, port and protocol. At least one observation of that tuple must establish outbound direction. Without one, findings remain report-only. Findings and restrictions from all observations of that tuple are combined before filtering. One restriction makes the whole entry report-only. Observations confer no trust.

- Compact JSON and JSONL snapshots use version 1. Version 2 deltas require a full baseline and contiguous base sequences. Updates retain earlier finding IDs. Removed flows are folded into the tuple report. A full snapshot resets membership. Capture errors, packet drops and skipped generations indicate gaps. A broken delta chain, inconsistent counts, unsupported schema, records above 16 MiB or more than 10,000 concurrent flows or 10,000 distinct tuples stop processing. Split large recordings at full snapshots.
- Full details add per-connection `security.findings` codes and optional `security.tls` and `security.ssh` metadata. These come from the existing detectors. Older or basic captures lack this evidence. The helper never joins capped summary examples by PID or parses UI text. Missing findings do not establish safety.
- Distinguish server-selected TLS versions and groups from client offers or partial records. SSH choices are inferred from both KEXINIT messages. Modern classical and post-quantum choices can both be sound. Investigate weak algorithms, obsolete QUIC drafts, downgrade signals and TLS hardening gaps with both peers. For possible Terrapin exposure (CVE-2023-48795), patch both SSH peers. Require encrypted transport for cleartext logins and databases, and rotate exposed credentials.

## Stage selected rules on Linux

Use the same recording you reviewed. Check its origin independently. Replace the ID with one from the report. Repeat `--select` for alternatives. Choose `deny` only if blocking the entire tuple is appropriate, or explicitly choose `allow` for a verified need.

```sh
target/release/rustnet-opensnitch --input capture.jsonl \
  --security-findings --select REVIEWED_ID --action deny --output ./review
```

Staging requires an absolute executable path, exact recorded attribution (`exact-tuple`, `procfs-exact` or `startup-snapshot`) and a unicast endpoint. Historic observations from `--include-historic` or `--output json` qualify under the same conditions. The client may have exited. The helper does not look up PIDs or files on the review host. Ambiguous attribution, suspect or deleted paths and detected containers or Kubernetes workloads remain report-only.

**Recordings are unauthenticated.** A null `kubernetes` or `container` field cannot establish host scope. Default builds omit Kubernetes detection. Before manual import as administrator, verify the source host, namespace, executable and current destination independently. Skip import if you cannot confirm them.

Choose a new or empty directory in a trusted parent, outside **all** live rule locations. The helper resolves symlinks in the parent path and refuses traversal, a symlink at the target and the default `/etc/opensnitchd/rules` tree including detectable inode aliases. Use a parent owned by you or root. Group write access is allowed. World-writable parents require the sticky bit. Inaccessible or custom live paths can limit alias detection. It publishes a complete directory by rename, with private directories (0700) and files (0600). Inspect `manifest.json` for the selected action, exact conditions, attribution, observation times, evidence, advice and filenames. Only `rules/*.json` are rules. Names include the action, sanitized executable basename, port and tuple hash. Secure or remove recordings, stdout logs and exports after review. Raw recordings may contain sensitive metadata. The helper excludes application payloads, credentials, SNI and UI detail fields from exports.

## Decide, import and roll back

**Rules apply to every matching connection, including future secure sessions.** OpenSnitch cannot enforce a TLS cipher, SSH exchange or PQC requirement. A shared interpreter may serve many scripts or users. Shared CDN addresses may serve unrelated sites. IPs can change. SNI can be encrypted or differ from cached DNS names. There is no hostname or wildcard conversion.

Each disabled, non-priority rule uses one AND list of case-sensitive exact comparisons for `process.path`, `dest.ip`, `dest.port` and `protocol` (tcp/udp or tcp6/udp6). Under [OpenSnitch 1.8.0](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/rule/loader.go), enabled rules are sorted alphabetically by name. A matching ordinary allow is provisional. The first matching priority rule, deny or reject stops the search. Existing rules can change outcomes. Unmatched traffic still depends on the UI and default action. An allow list does not impose default deny, and a single deny does not allow other destinations under default deny.

Back up existing rules and check name collisions first. In OpenSnitch 1.8.0, the main menu’s **Import rules** reads every file in the selected directory as a rule and imports the rules on all connected nodes. With only the intended node connected, select `./review/rules/` after reviewing every file. Keep `manifest.json` outside that directory. For manual file placement, follow the [OpenSnitch rules guide](https://github.com/evilsocket/opensnitch/wiki/Rules).

In **Rules**, confirm that each rule is disabled and check all four conditions. If a rule is missing after startup, reconnect the GUI after the daemon finishes loading before retrying import. Right-click a reviewed rule and choose **Enable**. Test matching and unrelated traffic. To roll back, disable or remove only the imported names and restore any previous rules from backup. Deleting staging files has no effect on imported rules.

## Validation

Tested against [v1.8.0](https://github.com/evilsocket/opensnitch/tree/v1.8.0) on Debian 13 arm64. Run `cargo test --locked -p rustnet-opensnitch`. Run `cargo test --locked -p rustnet-monitor opensnitch_reviews` to exercise both real encoders. With the upstream daemon module prepared for building (including generated Go bindings), set `RUSTNET_OPENSNITCH` to the absolute helper binary path and run `go test -count=1 /absolute/path/to/scripts/opensnitch/upstream_test.go` from its `daemon` directory. This checks disabled loading, exact matching, IPv4 TCP, IPv6 UDP, negative cases and precedence in memory.

On an isolated virtual link, RustNet captured IPv4 and IPv6 TCP and UDP traffic. An unprivileged user staged rules after the client exited. The OpenSnitch GUI imported the IPv6 TCP (8080) and IPv4 and IPv6 UDP (53) rules disabled, preserving all four conditions. After enabling them in the GUI and restarting the daemon, only the three targets were blocked. Changing the executable, IP, port or protocol allowed traffic. A separate IPv4 TCP test used a manually enabled copy. These tests used nftables and the `proc` process monitor on one node.

Two isolated VMs also ran RustNet and OpenSnitch with eBPF. RustNet attributed IPv4 and IPv6 TCP (8080) and UDP (53) to the exact executable on each VM. One GUI import saved all four rules disabled on both nodes. Enabling a rule on one node left its copy on the other disabled. After daemon restarts, each node passed 39 checks. All 13 connections succeeded with rules disabled. With rules enabled, only the four targets were blocked. The nine controls and all 13 connections from a different executable succeeded. OpenSnitch logged eBPF lookups for all probes with no fallback to `/proc`. Other versions remain unverified.
