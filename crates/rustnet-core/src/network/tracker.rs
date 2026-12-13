//! Live connection tracking.
//!
//! [`ConnectionTracker`] folds parsed packets into a long-lived, lifecycle-
//! managed table of [`Connection`]s. It owns everything needed to turn a stream
//! of [`ParsedPacket`]s into the same connection view the `rustnet` TUI shows:
//! the active table, an archive of recently-closed ("historic") connections,
//! RTT estimation from TCP, QUIC handshakes, and ICMP echo, plus DNS-shaped
//! response timing, QUIC connection-ID coalescing, and timeout-based cleanup,
//! all without any UI, capture, or process-lookup
//! dependency.
//!
//! This is the piece that makes headless tools easy: pair a capture source with
//! a parser, then feed each parsed packet to [`ConnectionTracker::ingest_at`]
//! and periodically call [`ConnectionTracker::cleanup`]. A Prometheus exporter,
//! a pcap post-processor, or a test harness can all reuse the exact connection
//! semantics of the main application. Offline consumers replaying a saved trace
//! should pass each packet's capture timestamp so connection lifetimes and
//! timeouts follow trace time rather than the replay wall clock.
//!
//! ```no_run
//! use rustnet_core::network::parser::PacketParser;
//! use rustnet_core::network::tracker::ConnectionTracker;
//! use std::time::SystemTime;
//!
//! let parser = PacketParser::new();
//! let tracker = ConnectionTracker::new();
//! # let frames: Vec<Vec<u8>> = Vec::new();
//! for frame in frames {
//!     if let Some(parsed) = parser.parse_packet(&frame) {
//!         tracker.ingest_at(&parsed, SystemTime::now());
//!     }
//! }
//! tracker.cleanup(SystemTime::now()); // expire idle/closed connections
//! for entry in tracker.connections().iter() {
//!     let conn = entry.value();
//!     println!("{} {} -> {}", conn.protocol, conn.local_addr, conn.remote_addr);
//! }
//! ```
//!
//! All methods take `&self` (the internal tables use interior mutability), so a
//! single tracker can be wrapped in an [`std::sync::Arc`] and shared across a
//! capture thread, a cleanup thread, and a reader thread.

use crate::network::dns_analytics::{DnsAnalyticsSnapshot, DnsAnalyticsTracker};
use crate::network::dns_attribution::DnsAttributionCache;
use crate::network::merge::{
    TcpMergeEvents, create_connection_from_packet, merge_packet_into_connection,
};
use crate::network::neighbors::{NeighborCache, NeighborChange, NeighborEntry};
use crate::network::parser::ParsedPacket;
use crate::network::time_window::TimeWindow;
#[cfg(test)]
use crate::network::types::NetworkEventCounts;
use crate::network::types::{
    ApplicationProtocol, AttributionSource, Connection, ConnectionKey, ConnectionObservation,
    NetworkEventHistory, NetworkEventKind, NetworkEventSnapshot, Protocol, ProtocolState,
    QuicPacketType, RequestHealthEvents, RttTracker,
};
use dashmap::DashMap;
use rustc_hash::FxBuildHasher;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime};

/// Recently archived TCP tuples remain tombstoned briefly so delayed teardown
/// packets do not create phantom established connections.
const RECENTLY_CLOSED_TTL: Duration = Duration::from_secs(30);

/// Tombstone capacity floor. `max_historic` sizes the user-facing archive,
/// but tombstones guard correctness, so a tiny or zero `max_historic` must
/// not strip them and reopen the phantom-connection window. Entries are a
/// key and a timestamp; the TTL above bounds how long any of them live.
const RECENTLY_CLOSED_MIN_ENTRIES: usize = 1024;

/// Whether a QUIC packet belongs to the handshake exchange that RTT timing
/// pairs up.
///
/// 0-RTT is deliberately excluded: it is client-only application data sent
/// alongside the Initial, so treating it as a fresh send would restart the
/// timer and report a fraction of the real round trip. 1-RTT packets carry a
/// short header and reveal nothing to time against.
fn is_quic_handshake_packet(packet_type: QuicPacketType) -> bool {
    matches!(
        packet_type,
        QuicPacketType::Initial
            | QuicPacketType::Handshake
            | QuicPacketType::Retry
            | QuicPacketType::VersionNegotiation
    )
}

/// Whether a UDP packet's DPI classification is one the RTT tracker times.
/// Gates the RTT lock in `measure_timings` so untimed UDP traffic (QUIC 1-RTT
/// bulk data, SSDP, mDNS, ...) never touches the mutex on the packet path.
fn udp_application_is_timed(application: &ApplicationProtocol) -> bool {
    match application {
        ApplicationProtocol::Quic(quic) => is_quic_handshake_packet(quic.packet_type),
        ApplicationProtocol::Dns(_)
        | ApplicationProtocol::Llmnr(_)
        | ApplicationProtocol::NetBios(_)
        | ApplicationProtocol::Stun(_)
        | ApplicationProtocol::Ntp(_) => true,
        _ => false,
    }
}

/// The active connection table: flow key -> connection.
///
/// Keys are compact `Copy` structs, and the map uses FxHash; with a small
/// fixed-size key, hashing is a handful of multiplies instead of SipHash over
/// a formatted string. (Hash-flooding resistance isn't needed here: the table
/// is bounded by `max_connections` and keyed by addresses, not attacker-chosen
/// bytes of arbitrary length.)
pub type ConnectionMap = DashMap<ConnectionKey, Connection, FxBuildHasher>;

/// The historic (recently-closed) connection table.
pub type HistoricMap = DashMap<HistoricKey, Connection, FxBuildHasher>;

/// Identity of an archived (closed) connection: the flow key plus the
/// connection's creation time, so multiple closed connections that reused the
/// same 4-tuple don't clobber each other. (Replaces the former
/// `"<key>:<created_at_nanos>"` string suffix.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoricKey {
    pub key: ConnectionKey,
    pub created_nanos: u128,
}

impl HistoricKey {
    /// The identity `conn` has (or will have) in the historic table.
    pub fn for_connection(key: ConnectionKey, conn: &Connection) -> Self {
        Self {
            key,
            created_nanos: conn
                .created_at
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        }
    }
}

impl std::fmt::Display for HistoricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.key, self.created_nanos)
    }
}

/// Tuning knobs for a [`ConnectionTracker`].
#[derive(Debug, Clone)]
pub struct TrackerConfig {
    /// Maximum number of concurrent active connections. New connections beyond
    /// this limit are dropped (existing ones still update) to bound memory
    /// under port scans or connection floods.
    pub max_connections: usize,
    /// Maximum number of recently-closed ("historic") connections retained.
    /// Oldest-closed entries are evicted first.
    pub max_historic: usize,
    /// Maximum number of QUIC connection-ID -> connection-key mappings kept for
    /// coalescing migrated QUIC connections. Cleared wholesale when exceeded.
    pub max_quic_mappings: usize,
    /// Whether [`ConnectionTracker::cleanup`] archives removed connections into
    /// the historic table. Headless tools that don't need a closed-connection
    /// view can set this to `false` to save memory.
    pub keep_historic: bool,
    /// Whether connections without an authoritative hostname (TLS SNI or HTTP
    /// `Host:`) are tagged with the name from a DNS response observed on the
    /// wire shortly before the connection appeared. Purely passive; consumers
    /// that don't display hostnames can set this to `false`.
    pub dns_attribution: bool,
    /// Whether loopback-only packets (`127.0.0.0/8` or `::1` on both endpoints)
    /// are excluded from aggregate health and latency counters (`tcp_attempts`,
    /// `network_events`, `rtt`). Passive DNS analytics and attribution stay
    /// active so local stub resolvers such as `127.0.0.53:53` keep working.
    pub ignore_localhost_health: bool,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            max_connections: 50_000,
            max_historic: 5_000,
            max_quic_mappings: 10_000,
            keep_historic: true,
            dns_attribution: true,
            ignore_localhost_health: false,
        }
    }
}

/// What happened when a packet was ingested via
/// [`ingest_at`](ConnectionTracker::ingest_at).
///
/// Returned so callers can layer their own concerns (global statistics,
/// structured logging, DNS enrichment) on top of the core table update without
/// the tracker needing to know about them. Protocol timing measurements are
/// retained on the [`Connection`] stored under [`key`](Self::key).
#[derive(Debug, Clone)]
pub struct IngestOutcome {
    /// The (possibly QUIC-coalesced) key under which the connection is stored.
    /// `Copy`, and its `Display` form matches the historical string key
    /// (`"TCP:1.2.3.4:80-TCP:5.6.7.8:443"`).
    pub key: ConnectionKey,
    /// `true` if this packet created a new connection entry.
    pub created: bool,
    /// `true` if the packet was dropped because `max_connections` was reached
    /// (the connection did not already exist and was not inserted).
    pub dropped: bool,
    /// `true` when a delayed packet matched a recently archived TCP tuple and
    /// was intentionally not turned into a new active connection.
    pub ignored_late: bool,
    /// Previous live generation archived by a strong new-session signal.
    /// Historic storage receives an immutable snapshot of this connection.
    pub archived: Option<Connection>,
    /// New TCP retransmissions detected by this packet.
    pub retransmits: u64,
    /// New out-of-order TCP segments detected by this packet.
    pub out_of_order: u64,
    /// New TCP fast-retransmits detected by this packet.
    pub fast_retransmits: u64,
}

/// Timing measurements extracted from one packet and applied to its connection.
#[derive(Clone, Copy, Default)]
struct PacketTimings {
    measured_rtt: Option<Duration>,
    dns_response_time: Option<Duration>,
    llmnr_response_time: Option<Duration>,
    netbios_response_time: Option<Duration>,
    icmp_echo_rtt: Option<Duration>,
    stun_rtt: Option<Duration>,
    ntp_rtt: Option<Duration>,
}

impl IngestOutcome {
    fn new(key: ConnectionKey) -> Self {
        Self {
            key,
            created: false,
            dropped: false,
            ignored_late: false,
            archived: None,
            retransmits: 0,
            out_of_order: 0,
            fast_retransmits: 0,
        }
    }
}

/// Stamp any round trips this packet completed onto its connection.
fn apply_timings(conn: &mut Connection, timings: &PacketTimings) {
    if let Some(rtt) = timings.measured_rtt
        && conn.initial_rtt.is_none()
    {
        conn.initial_rtt = Some(rtt);
    }
    // Last-wins, unlike `initial_rtt`: each completed query refreshes the
    // displayed response time.
    if let Some(rtt) = timings.dns_response_time {
        conn.dns_response_time = Some(rtt);
    }
    if let Some(rtt) = timings.llmnr_response_time {
        conn.llmnr_response_time = Some(rtt);
    }
    if let Some(rtt) = timings.netbios_response_time {
        conn.netbios_response_time = Some(rtt);
    }
    if let Some(rtt) = timings.icmp_echo_rtt {
        conn.icmp_echo_rtt = Some(rtt);
    }
    if let Some(rtt) = timings.stun_rtt {
        conn.stun_rtt = Some(rtt);
    }
    if let Some(rtt) = timings.ntp_rtt {
        conn.ntp_rtt = Some(rtt);
    }
}

/// Count explicit QUIC health signals and mark outgoing timed requests.
fn apply_observed_protocol_health(conn: &mut Connection, parsed: &ParsedPacket) {
    let Some(dpi) = parsed.dpi_result.as_ref() else {
        return;
    };
    match &dpi.application {
        ApplicationProtocol::Quic(quic) => match quic.packet_type {
            QuicPacketType::Retry => {
                conn.protocol_health.quic_retry_count =
                    conn.protocol_health.quic_retry_count.saturating_add(1);
            }
            QuicPacketType::VersionNegotiation => {
                conn.protocol_health.quic_version_negotiation_count = conn
                    .protocol_health
                    .quic_version_negotiation_count
                    .saturating_add(1);
            }
            _ => {}
        },
        ApplicationProtocol::Dns(info) if parsed.is_outgoing && !info.is_response => {
            conn.protocol_health.request_observed = true;
        }
        ApplicationProtocol::Llmnr(info) if parsed.is_outgoing && !info.is_response => {
            conn.protocol_health.request_observed = true;
        }
        ApplicationProtocol::NetBios(info) if parsed.is_outgoing && info.is_request() => {
            conn.protocol_health.request_observed = true;
        }
        ApplicationProtocol::Stun(info)
            if parsed.is_outgoing
                && info.message_class == crate::network::types::StunMessageClass::Request =>
        {
            conn.protocol_health.request_observed = true;
        }
        ApplicationProtocol::Ntp(info)
            if parsed.is_outgoing && info.mode == crate::network::types::NtpMode::Client =>
        {
            conn.protocol_health.request_observed = true;
        }
        _ => {}
    }
}

/// A live, lifecycle-managed table of network connections built from parsed
/// packets. See the [module docs](self) for the intended usage.
pub struct ConnectionTracker {
    connections: ConnectionMap,
    historic: HistoricMap,
    /// Coordinates moves between the active and historic maps with readers
    /// that need one consistent retained-connection view.
    lifecycle: RwLock<()>,
    rtt: Mutex<RttTracker>,
    dns_analytics: Mutex<DnsAnalyticsTracker>,
    tcp_attempts: Mutex<super::tcp_attempts::TcpAttemptTracker>,
    /// Fast-path flag indicating whether `tcp_attempts` currently tracks any
    /// pending handshakes, allowing steady-state established TCP packets to
    /// skip acquiring the `tcp_attempts` mutex.
    has_pending_tcp_attempts: AtomicBool,
    network_events: Mutex<NetworkEventHistory>,
    quic_map: Mutex<HashMap<String, ConnectionKey>>,
    recently_closed: Mutex<HashMap<ConnectionKey, SystemTime>>,
    config: TrackerConfig,
    /// Active-connection count maintained by `ingest_at`/`cleanup`/`clear`.
    /// Lets the per-packet `max_connections` check be a single atomic load
    /// instead of a `DashMap::len()` (which read-locks every shard) plus an
    /// extra `contains_key` lookup. May transiently lag `connections.len()`
    /// by a few entries under concurrent ingest near the limit, acceptable
    /// for a flood-protection bound.
    active_count: AtomicUsize,
    /// IP -> MAC/vendor mappings learned passively from ingested ARP (IPv4)
    /// and NDP (IPv6) packets. Outlives the connections themselves, so LAN
    /// peers stay identified after their ARP/NDP rows are cleaned up.
    neighbors: NeighborCache,
    /// IP -> domain mappings learned passively from ingested DNS responses,
    /// used to tag SNI-less connections with a hostname. Fed and drained by
    /// `ingest_at`, pruned by `cleanup`.
    dns_attribution: DnsAttributionCache,
}

impl ConnectionTracker {
    /// Create a tracker with default configuration.
    pub fn new() -> Self {
        Self::with_config(TrackerConfig::default())
    }

    /// Create a tracker with custom [`TrackerConfig`].
    pub fn with_config(config: TrackerConfig) -> Self {
        Self {
            connections: ConnectionMap::with_hasher(FxBuildHasher),
            historic: HistoricMap::with_hasher(FxBuildHasher),
            lifecycle: RwLock::new(()),
            rtt: Mutex::new(RttTracker::new()),
            dns_analytics: Mutex::new(DnsAnalyticsTracker::default()),
            tcp_attempts: Mutex::new(super::tcp_attempts::TcpAttemptTracker::default()),
            has_pending_tcp_attempts: AtomicBool::new(false),
            network_events: Mutex::new(NetworkEventHistory::default()),
            quic_map: Mutex::new(HashMap::new()),
            recently_closed: Mutex::new(HashMap::new()),
            config,
            active_count: AtomicUsize::new(0),
            neighbors: NeighborCache::default(),
            dns_attribution: DnsAttributionCache::default(),
        }
    }

    /// Fold a parsed packet into the connection table, creating or updating the
    /// matching connection, stamping the update with the supplied `now`.
    ///
    /// Pass the packet's own capture timestamp: for offline processing (pcap
    /// replay, tests) this keeps `created_at`/`last_activity` and the
    /// [`cleanup`](Self::cleanup) timeout sweep on trace time rather than the
    /// replay wall clock. Live callers should also pass each packet's own
    /// capture timestamp, not one clock read shared across a batch of packets.
    /// Handshake RTT is the difference between two packets' `now` values, so a
    /// shared timestamp collapses every round trip that completes within one
    /// batch to zero.
    pub fn ingest_at(&self, parsed: &ParsedPacket, now: SystemTime) -> IngestOutcome {
        self.ingest_at_impl(parsed, now, |_| {})
    }

    /// Ingest a packet and return capture-time ownership collected under its connection guard.
    /// Ownership is `None` for untracked packets. Ordinary ingestion skips this collection
    /// and keeps its original result layout.
    pub fn ingest_at_with_accounting(
        &self,
        parsed: &ParsedPacket,
        now: SystemTime,
    ) -> (IngestOutcome, Option<bool>) {
        let mut attributed = None;
        let outcome = self.ingest_at_impl(parsed, now, |owner| attributed = owner);
        (outcome, attributed)
    }

    /// Whether this tracker suppresses loopback-only packets from aggregate
    /// health and latency counters.
    pub fn ignores_localhost_health(&self) -> bool {
        self.config.ignore_localhost_health
    }

    #[inline]
    fn suppress_localhost_health(&self, parsed: &ParsedPacket) -> bool {
        self.config.ignore_localhost_health && parsed.is_loopback()
    }

    fn ingest_at_impl(
        &self,
        parsed: &ParsedPacket,
        now: SystemTime,
        observe_owner: impl FnOnce(Option<bool>),
    ) -> IngestOutcome {
        // Harvest IP -> MAC mappings from ARP and NDP packets; only they pay
        // this cost.
        match &parsed.protocol_state {
            ProtocolState::Arp(arp_info) => self.neighbors.learn_from_arp(arp_info, now),
            ProtocolState::Icmp {
                ndp_neighbor: Some(neighbor),
                ..
            } => self.neighbors.learn_from_ndp(neighbor, now),
            _ => {}
        }

        let suppress_health = self.suppress_localhost_health(parsed);
        let timings = if suppress_health {
            PacketTimings::default()
        } else {
            self.measure_timings(parsed, now)
        };
        if parsed.protocol == Protocol::Udp
            && let Some(dpi) = &parsed.dpi_result
            && let ApplicationProtocol::Dns(dns) = &dpi.application
            && let Ok(mut analytics) = self.dns_analytics.lock()
        {
            analytics.record_packet(parsed.connection_key(), dns, parsed.is_outgoing, now);
        }

        // Passive DNS attribution: record answered A/AAAA mappings and collect
        // the connections that were waiting on one of the answered IPs.
        let waiters = if self.config.dns_attribution
            && let Some(dpi) = &parsed.dpi_result
            && let ApplicationProtocol::Dns(dns) = &dpi.application
            && dns.is_response
            && !dns.response_ips.is_empty()
            && let Some(query_name) = &dns.query_name
        {
            self.dns_attribution.record_and_drain_pending(
                query_name,
                &dns.response_ips,
                AttributionSource::CapturedDns,
            )
        } else {
            Vec::new()
        };

        let outcome = self.ingest_update(parsed, now, timings, |connection| {
            observe_owner(connection.map(|(_, attributed)| attributed));
            if !suppress_health && let Some(tcp) = &parsed.tcp_header {
                self.record_tcp_health(
                    parsed,
                    tcp,
                    now,
                    connection.map(|(created_at, _)| created_at),
                );
            }
        });

        // Tag drained waiters after the table update so the DNS packet's own
        // row never holds an entry lock while a waiter's row is taken.
        for waiter_key in waiters {
            if let Some(mut conn) = self.connections.get_mut(&waiter_key) {
                self.dns_attribution.attribute(&mut conn, waiter_key);
            }
        }

        outcome
    }

    /// The connection-table update half of [`ingest_at`](Self::ingest_at):
    /// resolve the key and fold the packet into the active table, splitting
    /// off a new generation or ignoring a late teardown packet as needed.
    fn ingest_update(
        &self,
        parsed: &ParsedPacket,
        now: SystemTime,
        timings: PacketTimings,
        observe: impl FnOnce(Option<(SystemTime, bool)>),
    ) -> IngestOutcome {
        // A read guard makes ordinary packet updates atomic with cleanup. The
        // uncommon generation-split path drops it and reacquires a write guard
        // so retained-source readers also see one consistent move.
        let lifecycle = self
            .lifecycle
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = self.resolve_connection_key(parsed);
        self.record_icmp_error(parsed, now);

        // Existing flows need one shard lookup and lock, not separate
        // presence, generation and update lookups. Keep the lifecycle guard
        // until the update finishes so cleanup cannot archive this generation.
        if let Some(mut conn) = self.connections.get_mut(&key) {
            if Self::packet_starts_new_generation(&conn, parsed) {
                // The split takes the lifecycle write lock and rechecks the
                // generation. Never retain a shard guard while upgrading.
                drop(conn);
                drop(lifecycle);
                return self.ingest_new_generation(parsed, now, key, timings, observe);
            }

            let deltas = merge_packet_into_connection(&mut conn, parsed, now);
            apply_timings(&mut conn, &timings);
            apply_observed_protocol_health(&mut conn, parsed);
            let observation = (conn.created_at, conn.pid.is_some());
            drop(conn);
            observe(Some(observation));
            return self.finish_ingest(key, false, deltas, self.suppress_localhost_health(parsed));
        }

        if self.is_recent_late_packet(key, parsed, now) {
            observe(None);
            return IngestOutcome {
                ignored_late: true,
                ..IngestOutcome::new(key)
            };
        }

        // Another ingestion caller can insert after the initial miss. Keep
        // the slow path's generation check before its entry-based update.
        let starts_new_generation = self
            .connections
            .get(&key)
            .is_some_and(|conn| Self::packet_starts_new_generation(&conn, parsed));
        if starts_new_generation {
            drop(lifecycle);
            return self.ingest_new_generation(parsed, now, key, timings, observe);
        }

        self.ingest_into_active(parsed, now, key, timings, observe)
    }

    /// Called under the lifecycle guard, after releasing the connection shard.
    fn record_tcp_health(
        &self,
        parsed: &ParsedPacket,
        tcp: &super::protocol::tcp::TcpHeaderInfo,
        now: SystemTime,
        created_at: Option<SystemTime>,
    ) {
        let key = parsed.connection_key();
        let mut llmnr_refused = false;
        if ((parsed.is_outgoing
            && tcp.flags.syn
            && !tcp.flags.ack
            && !tcp.flags.rst
            && !tcp.flags.fin)
            || self.has_pending_tcp_attempts.load(Ordering::Acquire))
            && let Ok(mut attempts) = self.tcp_attempts.lock()
        {
            let outcome = attempts.record(
                key,
                tcp,
                parsed.is_outgoing,
                now,
                created_at,
                parsed.tcp_hop_limit,
            );
            llmnr_refused = outcome == Some(super::tcp_attempts::AttemptOutcome::LlmnrRefused);
            self.has_pending_tcp_attempts
                .store(attempts.has_pending(), Ordering::Release);
        }
        if tcp.flags.rst {
            self.network_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_classified(
                    NetworkEventKind::TcpReset,
                    parsed.is_outgoing,
                    now,
                    llmnr_refused,
                );
            if llmnr_refused
                && let Some(mut conn) = self.connections.get_mut(&key)
                && Some(conn.created_at) == created_at
                && let Some(events) = conn.network_events.as_mut()
            {
                events.llmnr_refusals = events.llmnr_refusals.saturating_add(1);
            }
        }
    }

    /// Called under the lifecycle guard, before taking any connection shard.
    /// Count packets even when their own flow cannot be retained. Correlation
    /// annotates only an existing TCP/UDP flow and never changes its lifecycle.
    fn record_icmp_error(&self, parsed: &ParsedPacket, now: SystemTime) {
        let Some(error) = &parsed.icmp_error else {
            return;
        };
        if !self.suppress_localhost_health(parsed) {
            self.network_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record(error.error.kind, parsed.is_outgoing, now);
        }

        if let Some(key) = error.quoted_connection
            && matches!(key.protocol, Protocol::Tcp | Protocol::Udp)
            && let Some(mut conn) = self.connections.get_mut(&key)
            && now >= conn.created_at
        {
            conn.network_events
                .get_or_insert_with(Default::default)
                .record_icmp(error.error, parsed.is_outgoing, now);
        }
    }

    /// Run this packet through the RTT tracker and collect any round trips it
    /// completed.
    fn measure_timings(&self, parsed: &ParsedPacket, now: SystemTime) -> PacketTimings {
        // Track RTT for TCP connections using SYN/SYN-ACK timing, and for QUIC
        // using the long-header handshake exchange. Everything QUIC sends after
        // the handshake is behind header protection, so this initial flight is
        // the only round trip an on-path observer can time.
        let mut measured_rtt: Option<Duration> = None;
        let mut dns_response_time: Option<Duration> = None;
        let mut llmnr_response_time: Option<Duration> = None;
        let mut netbios_response_time: Option<Duration> = None;
        let mut stun_rtt: Option<Duration> = None;
        let mut ntp_rtt: Option<Duration> = None;
        let mut request_health_events = RequestHealthEvents::default();
        let base_key = parsed.connection_key();
        if parsed.protocol == Protocol::Tcp
            && let Some(tcp_header) = &parsed.tcp_header
        {
            if tcp_header.flags.syn && !tcp_header.flags.ack {
                if let Ok(mut tracker) = self.rtt.lock() {
                    tracker.record_syn(base_key, now);
                }
            } else if tcp_header.flags.syn
                && tcp_header.flags.ack
                && let Ok(mut tracker) = self.rtt.lock()
            {
                measured_rtt = tracker.record_syn_ack(&base_key, now);
            }
        } else if parsed.protocol == Protocol::Udp
            && let Some(dpi) = &parsed.dpi_result
            && udp_application_is_timed(&dpi.application)
            && let Ok(mut tracker) = self.rtt.lock()
        {
            // One lock acquisition covers every timed UDP application; a
            // packet carries one DPI result, so at most one arm runs.
            match &dpi.application {
                ApplicationProtocol::Quic(_) => {
                    measured_rtt = tracker.record_quic_handshake(base_key, parsed.is_outgoing, now);
                }
                // Time DNS query→response pairs by transaction ID. Port-53
                // gating already happened in DPI dispatch, so any DNS result
                // here is unicast DNS (mDNS/LLMNR map to their own variants).
                ApplicationProtocol::Dns(dns) => {
                    dns_response_time = tracker.record_dns_packet(
                        base_key,
                        dns.txid,
                        parsed.is_outgoing,
                        dns.is_response,
                        now,
                    );
                }
                // LLMNR uses the DNS transaction ID, but sends the query to a
                // multicast address and receives each response from a unicast
                // address. The RTT tracker returns the multicast request row
                // so both views can carry the first response time.
                ApplicationProtocol::Llmnr(llmnr) => {
                    let completed =
                        tracker.record_llmnr_packet(base_key, llmnr, parsed.is_outgoing, now);
                    if let Some((rtt, request_key)) = completed {
                        llmnr_response_time = Some(rtt);
                        self.stamp_request_row_timing(request_key, base_key, |conn| {
                            conn.llmnr_response_time = Some(rtt);
                        });
                    }
                }
                // NetBIOS Name Service broadcasts are answered from a host's
                // unicast address, so the RTT tracker pairs on local socket,
                // service, and transaction ID rather than the full connection
                // key.
                ApplicationProtocol::NetBios(netbios) => {
                    let completed =
                        tracker.record_netbios_packet(base_key, netbios, parsed.is_outgoing, now);
                    if let Some((rtt, request_key)) = completed {
                        netbios_response_time = Some(rtt);
                        self.stamp_request_row_timing(request_key, base_key, |conn| {
                            conn.netbios_response_time = Some(rtt);
                        });
                    }
                }
                // STUN requests and responses share a 96-bit transaction ID
                // that retransmits reuse, so request→response pairing is
                // exact.
                ApplicationProtocol::Stun(stun) => {
                    stun_rtt = tracker.record_stun(
                        base_key,
                        stun.transaction_id,
                        parsed.is_outgoing,
                        stun.message_class,
                        now,
                    );
                }
                // NTP servers echo the client's transmit timestamp as the
                // originate timestamp, pairing each poll with its response.
                ApplicationProtocol::Ntp(ntp) => {
                    ntp_rtt = tracker.record_ntp(base_key, ntp, parsed.is_outgoing, now);
                }
                _ => {}
            }
            request_health_events = tracker.take_request_health_events();
        }

        self.apply_request_health_events(request_health_events);

        // ICMP echo requests reuse one identifier for the life of a ping
        // process, so sequence number is part of the key. That allows several
        // subsecond requests to be pending at once and replies to arrive out of
        // order without cross-pairing samples.
        let echo_metadata = match &parsed.protocol_state {
            ProtocolState::Icmp {
                icmp_type,
                icmp_id: Some(identifier),
                icmp_sequence: Some(sequence),
                ..
            } => match icmp_type {
                8 | 128 => Some((*identifier, *sequence, false)),
                0 | 129 => Some((*identifier, *sequence, true)),
                _ => None,
            },
            _ => None,
        };
        let mut icmp_echo_rtt: Option<Duration> = None;
        if let Some((identifier, sequence, is_reply)) = echo_metadata
            && let Ok(mut tracker) = self.rtt.lock()
        {
            // Loopback captures classify the reply as outgoing too (both
            // endpoints are local), so reclassify it as incoming to let it
            // match the pending request.
            let is_outgoing = parsed.is_outgoing
                && !(is_reply && parsed.local_addr.ip() == parsed.remote_addr.ip());
            icmp_echo_rtt = tracker.record_icmp_echo(
                base_key,
                (identifier, sequence),
                is_outgoing,
                is_reply,
                now,
            );
        }

        PacketTimings {
            measured_rtt,
            dns_response_time,
            llmnr_response_time,
            netbios_response_time,
            icmp_echo_rtt,
            stun_rtt,
            ntp_rtt,
        }
    }

    /// Stamp a completed broadcast or multicast exchange on its request row.
    /// The response packet's own row is updated later through `PacketTimings`.
    fn stamp_request_row_timing(
        &self,
        request_key: ConnectionKey,
        response_key: ConnectionKey,
        stamp: impl FnOnce(&mut Connection),
    ) {
        if request_key != response_key
            && let Some(mut conn) = self.connections.get_mut(&request_key)
        {
            stamp(&mut conn);
        }
    }

    fn apply_request_health_events(&self, events: RequestHealthEvents) {
        for key in events.retries {
            if let Some(mut conn) = self.connections.get_mut(&key) {
                conn.protocol_health.request_retry_count =
                    conn.protocol_health.request_retry_count.saturating_add(1);
            }
        }
        for key in events.timeouts {
            if let Some(mut conn) = self.connections.get_mut(&key) {
                conn.protocol_health.request_timeout_count =
                    conn.protocol_health.request_timeout_count.saturating_add(1);
            }
        }
    }

    fn ingest_into_active(
        &self,
        parsed: &ParsedPacket,
        now: SystemTime,
        key: ConnectionKey,
        timings: PacketTimings,
        observe: impl FnOnce(Option<(SystemTime, bool)>),
    ) -> IngestOutcome {
        // Prevent unbounded growth from port scans or connection floods. Only
        // limit new connections; existing ones always get updated. The fast
        // path is a single atomic load; only when at the cap do we pay a
        // lookup to distinguish update-existing from drop-new. (Never call
        // `len()` here or while holding an entry guard; it read-locks every
        // shard.)
        if self.active_count.load(Ordering::Relaxed) >= self.config.max_connections
            && !self.connections.contains_key(&key)
        {
            observe(None);
            return IngestOutcome {
                dropped: true,
                ..IngestOutcome::new(key)
            };
        }

        let mut created = false;
        let mut deltas = TcpMergeEvents::default();
        let conn = self
            .connections
            .entry(key)
            .and_modify(|conn| {
                deltas = merge_packet_into_connection(conn, parsed, now);
                apply_timings(conn, &timings);
                apply_observed_protocol_health(conn, parsed);
            })
            .or_insert_with(|| {
                created = true;
                let mut conn = create_connection_from_packet(parsed, now);
                apply_timings(&mut conn, &timings);
                apply_observed_protocol_health(&mut conn, parsed);
                // Attribute a hostname (or enroll for a later DNS response)
                // at creation. The cache only touches its own maps, so this
                // is safe under the entry's shard lock.
                if self.config.dns_attribution {
                    self.dns_attribution.attribute(&mut conn, key);
                }
                conn
            });
        let observation = (conn.created_at, conn.pid.is_some());
        if created {
            self.active_count.fetch_add(1, Ordering::Relaxed);
        }
        drop(conn);
        observe(Some(observation));

        self.finish_ingest(key, created, deltas, self.suppress_localhost_health(parsed))
    }

    /// Finish an update after releasing the connection's shard guard. RTT
    /// aggregation must not acquire its mutex while a shard is still locked.
    fn finish_ingest(
        &self,
        key: ConnectionKey,
        created: bool,
        deltas: TcpMergeEvents,
        suppress_health: bool,
    ) -> IngestOutcome {
        // Feed completed data round trips into the aggregate view, so the
        // average RTT reflects established connections rather than only the
        // handshakes of freshly opened ones.
        if !suppress_health
            && let Some(rtt) = deltas.rtt_sample
            && let Ok(mut tracker) = self.rtt.lock()
        {
            tracker.record_data_rtt(rtt);
        }

        IngestOutcome {
            created,
            retransmits: deltas.retransmits,
            out_of_order: deltas.out_of_order,
            fast_retransmits: deltas.fast_retransmits,
            ..IngestOutcome::new(key)
        }
    }

    fn ingest_new_generation(
        &self,
        parsed: &ParsedPacket,
        now: SystemTime,
        key: ConnectionKey,
        timings: PacketTimings,
        observe: impl FnOnce(Option<(SystemTime, bool)>),
    ) -> IngestOutcome {
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut replacement_now = now;

        let still_needs_split = self
            .connections
            .get(&key)
            .is_some_and(|conn| Self::packet_starts_new_generation(&conn, parsed));
        let archived = if still_needs_split {
            self.connections.remove(&key).map(|(_, conn)| {
                // Historic keys include `created_at`, so two generations of
                // the same tuple must not share a creation timestamp. This is
                // possible when several captured packets use one batch time.
                // Windows SystemTime stores 100 ns ticks, so a smaller step
                // would be rounded away instead of producing a distinct key.
                if replacement_now <= conn.created_at {
                    replacement_now = conn
                        .created_at
                        .checked_add(Duration::from_nanos(100))
                        .unwrap_or(replacement_now);
                }
                self.archive_snapshot(key, &conn, now);
                self.retire(key, &conn, now);
                conn
            })
        } else {
            None
        };

        // Cleanup may have removed the old generation while this packet was
        // waiting to acquire the write guard. Reassociate any visible QUIC ID
        // before creating the replacement.
        self.associate_quic_id(parsed, key);
        let mut outcome = self.ingest_into_active(parsed, replacement_now, key, timings, observe);
        outcome.archived = archived;
        self.enforce_historic_limit();
        self.prune_recently_closed(now);
        outcome
    }

    fn resolve_connection_key(&self, parsed: &ParsedPacket) -> ConnectionKey {
        let mut key = parsed.connection_key();
        let Some(conn_id_hex) = Self::parsed_quic_id(parsed) else {
            return key;
        };
        let Ok(mut mapping) = self.quic_map.lock() else {
            return key;
        };
        if let Some(existing_key) = mapping.get(conn_id_hex) {
            key = *existing_key;
        } else {
            if mapping.len() >= self.config.max_quic_mappings {
                mapping.clear();
            }
            mapping.insert(conn_id_hex.to_string(), key);
        }
        key
    }

    fn parsed_quic_id(parsed: &ParsedPacket) -> Option<&str> {
        let dpi = parsed.dpi_result.as_ref()?;
        let ApplicationProtocol::Quic(quic) = &dpi.application else {
            return None;
        };
        quic.connection_id_hex.as_deref()
    }

    fn associate_quic_id(&self, parsed: &ParsedPacket, key: ConnectionKey) {
        let Some(conn_id_hex) = Self::parsed_quic_id(parsed) else {
            return;
        };
        if let Ok(mut mapping) = self.quic_map.lock() {
            if mapping.len() >= self.config.max_quic_mappings {
                mapping.clear();
            }
            mapping.insert(conn_id_hex.to_string(), key);
        }
    }

    fn packet_starts_new_generation(conn: &Connection, parsed: &ParsedPacket) -> bool {
        if !conn.is_closing_or_terminal() {
            return false;
        }
        match parsed.protocol {
            Protocol::Tcp => parsed
                .tcp_header
                .as_ref()
                .is_some_and(|header| header.flags.syn),
            Protocol::Udp => {
                let Some(new_id) = Self::parsed_quic_id(parsed) else {
                    return false;
                };
                let Some(dpi) = conn.dpi_info.as_ref() else {
                    return false;
                };
                let ApplicationProtocol::Quic(old_quic) = &dpi.application else {
                    return false;
                };
                old_quic
                    .connection_id_hex
                    .as_deref()
                    .is_some_and(|old_id| old_id != new_id)
            }
            _ => false,
        }
    }

    fn is_recent_late_packet(
        &self,
        key: ConnectionKey,
        parsed: &ParsedPacket,
        now: SystemTime,
    ) -> bool {
        if parsed.protocol != Protocol::Tcp {
            return false;
        }
        let Some(header) = parsed.tcp_header.as_ref() else {
            return false;
        };
        let is_teardown_only = !header.flags.syn
            && (header.flags.fin
                || header.flags.rst
                || (header.flags.ack && header.payload_len == 0));
        if !is_teardown_only {
            return false;
        }
        self.recently_closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .is_some_and(|closed_at| {
                now.duration_since(*closed_at).unwrap_or_default() <= RECENTLY_CLOSED_TTL
            })
    }

    /// Archive a historic copy of `conn`, closed at `now`, when
    /// `keep_historic` is set. The historic key includes created_at so
    /// multiple closed connections sharing a 4-tuple don't clobber each
    /// other. snapshot_clone: historic connections never refresh their rates,
    /// so don't pin the (potentially large) sample buffer in the archive.
    fn archive_snapshot(&self, key: ConnectionKey, conn: &Connection, now: SystemTime) {
        if !self.config.keep_historic {
            return;
        }
        let mut historic = conn.snapshot_clone();
        historic.is_historic = true;
        historic.closed_at = Some(now);
        // Cached rates describe live traffic. Carrying them into a closed
        // record makes Overview and Details report traffic that can no longer
        // occur, and leaves a moving fallback point after the live rate
        // history is retired.
        historic.current_incoming_rate_bps = 0.0;
        historic.current_outgoing_rate_bps = 0.0;
        self.historic
            .insert(HistoricKey::for_connection(key, conn), historic);
    }

    /// Bookkeeping for a connection that has left the active table: the
    /// active count, the recently-closed tombstone, its pending
    /// DNS-attribution enrollment (so a later response cannot surface a dead
    /// key, and a replacement generation enrolls with a fresh timestamp) and
    /// any QUIC connection-ID mappings still pointing at it.
    ///
    /// Must not be called from inside a `connections` shard lock.
    fn retire(&self, key: ConnectionKey, conn: &Connection, now: SystemTime) {
        self.active_count.fetch_sub(1, Ordering::Relaxed);
        self.record_recently_closed(key, conn, now);
        self.dns_attribution
            .forget_pending(conn.remote_addr.ip(), key);
        self.remove_quic_mappings_for_key(key);
    }

    fn enforce_historic_limit(&self) {
        if self.historic.len() <= self.config.max_historic {
            return;
        }
        let mut entries: Vec<(HistoricKey, SystemTime)> = self
            .historic
            .iter()
            .map(|entry| {
                let closed = entry.value().closed_at.unwrap_or(entry.value().created_at);
                (*entry.key(), closed)
            })
            .collect();
        entries.sort_by_key(|(_, closed)| *closed);
        let to_remove = self.historic.len() - self.config.max_historic;
        for (key, _) in entries.into_iter().take(to_remove) {
            self.historic.remove(&key);
        }
    }

    fn record_recently_closed(&self, key: ConnectionKey, conn: &Connection, now: SystemTime) {
        if !conn.is_terminal() {
            return;
        }
        self.recently_closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, now);
    }

    fn prune_recently_closed(&self, now: SystemTime) {
        let mut recently_closed = self
            .recently_closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        recently_closed.retain(|_, closed_at| {
            now.duration_since(*closed_at).unwrap_or_default() <= RECENTLY_CLOSED_TTL
        });
        let max_entries = self.config.max_historic.max(RECENTLY_CLOSED_MIN_ENTRIES);
        if recently_closed.len() > max_entries {
            let mut entries: Vec<(ConnectionKey, SystemTime)> = recently_closed
                .iter()
                .map(|(key, closed_at)| (*key, *closed_at))
                .collect();
            entries.sort_by_key(|(_, closed_at)| *closed_at);
            let to_remove = recently_closed.len() - max_entries;
            for (key, _) in entries.into_iter().take(to_remove) {
                recently_closed.remove(&key);
            }
        }
    }

    fn remove_quic_mappings_for_key(&self, key: ConnectionKey) {
        if let Ok(mut mapping) = self.quic_map.lock() {
            mapping.retain(|_, conn_key| *conn_key != key);
        }
    }

    /// Retire a batch after external evidence confirms local socket closure.
    /// Recheck each generation and its packet activity under the lifecycle
    /// lock, then enforce retention limits once for the whole batch. Preserve
    /// transport state: host closure does not imply an observed TCP/QUIC close.
    pub fn retire_if_unchanged(
        &self,
        observations: impl IntoIterator<Item = ConnectionObservation>,
        now: SystemTime,
    ) -> Vec<Connection> {
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = Vec::new();
        for observed in observations {
            if let Some((key, conn)) = self
                .connections
                .remove_if(&observed.key, |_, conn| observed.matches(conn))
            {
                self.archive_snapshot(key, &conn, now);
                self.retire(key, &conn, now);
                removed.push(conn);
            }
        }
        if !removed.is_empty() {
            self.enforce_historic_limit();
            self.prune_recently_closed(now);
        }
        removed
    }

    /// Remove connections whose protocol-aware timeout has elapsed as of `now`.
    ///
    /// Removed connections are archived into the historic table (when
    /// `keep_historic` is set, subject to `max_historic` eviction) and their
    /// QUIC
    /// mappings are dropped. Returns the removed connections (in their original,
    /// pre-archive form) so callers can emit close events or export them.
    pub fn cleanup(&self, now: SystemTime) -> Vec<Connection> {
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let request_health_events = self
            .rtt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .expire_requests(now);
        self.apply_request_health_events(request_health_events);
        let mut removed: Vec<Connection> = Vec::new();
        let mut removed_keys: Vec<ConnectionKey> = Vec::new();

        self.connections.retain(|key, conn| {
            let should_keep = !conn.should_cleanup(now);
            if !should_keep {
                removed_keys.push(*key);
                removed.push(conn.clone());
            }
            should_keep
        });
        // Archive and retire outside the retain closure so no shard lock is
        // held while the tracker's other locks are taken.
        for (key, conn) in removed_keys.iter().zip(&removed) {
            self.archive_snapshot(*key, conn, now);
            self.retire(*key, conn, now);
        }
        self.enforce_historic_limit();
        self.prune_recently_closed(now);
        self.dns_attribution.cleanup_tick(std::time::Instant::now());

        removed
    }

    /// Inspect the active and historic maps as one consistent retained view.
    ///
    /// Cleanup cannot move a connection between the maps while `inspect` is
    /// running. Packet updates may still update active rows through DashMap's
    /// per-entry locking.
    pub fn with_retained_sources<R>(
        &self,
        inspect: impl FnOnce(&ConnectionMap, &HistoricMap) -> R,
    ) -> R {
        let _lifecycle = self
            .lifecycle
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inspect(&self.connections, &self.historic)
    }

    /// Number of historic (recently-closed) connections.
    pub fn historic_len(&self) -> usize {
        self.historic.len()
    }

    /// Outbound TCP attempt evidence over the last five minutes, on capture time.
    /// Shares an immutable snapshot until visible state or an expiry deadline changes.
    pub fn tcp_attempt_snapshot_at(
        &self,
        now: SystemTime,
    ) -> std::sync::Arc<super::tcp_attempts::TcpAttemptSnapshot> {
        self.tcp_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(now)
    }

    /// Return passive DNS analytics for the latest rolling 60-second window.
    pub fn dns_analytics_snapshot(&self) -> DnsAnalyticsSnapshot {
        self.dns_analytics_snapshot_at(SystemTime::now())
    }

    /// Return passive DNS analytics relative to a supplied capture time.
    /// Offline consumers can use this to keep the window aligned with a
    /// replayed trace instead of wall-clock time.
    pub fn dns_analytics_snapshot_at(&self, now: SystemTime) -> DnsAnalyticsSnapshot {
        self.dns_analytics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(now)
    }

    /// Return DNS evidence over the selected window at a supplied capture time.
    /// The default snapshot methods continue to use 60 seconds for live health.
    pub fn dns_analytics_snapshot_for_window_at(
        &self,
        now: SystemTime,
        window: TimeWindow,
    ) -> DnsAnalyticsSnapshot {
        self.dns_analytics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot_for_window(now, window)
    }

    /// Packet observations since startup or the last clear, independent of
    /// active/historic connection retention and frontend display filters.
    #[cfg(test)]
    pub(crate) fn network_event_counts(&self) -> NetworkEventCounts {
        self.network_event_snapshot(SystemTime::now(), TimeWindow::SinceStartup)
            .total
    }

    pub fn network_event_snapshot(
        &self,
        now: SystemTime,
        window: TimeWindow,
    ) -> NetworkEventSnapshot {
        self.network_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(now, window)
    }

    /// Drop all active and historic connections and reset RTT, DNS, QUIC,
    /// and learned-neighbor state.
    pub fn clear(&self) {
        let _lifecycle = self
            .lifecycle
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.connections.clear();
        self.active_count.store(0, Ordering::Relaxed);
        self.historic.clear();
        self.network_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        if let Ok(mut tracker) = self.rtt.lock() {
            tracker.clear();
        }
        if let Ok(mut attempts) = self.tcp_attempts.lock() {
            *attempts = super::tcp_attempts::TcpAttemptTracker::default();
            self.has_pending_tcp_attempts
                .store(false, Ordering::Release);
        }
        if let Ok(mut analytics) = self.dns_analytics.lock() {
            analytics.clear();
        }
        if let Ok(mut mapping) = self.quic_map.lock() {
            mapping.clear();
        }
        self.recently_closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.neighbors.clear();
        self.dns_attribution.clear();
    }

    /// Direct access to the active connection table.
    ///
    /// Use this for in-place enrichment (e.g. attaching process, DNS, or GeoIP
    /// information via `iter_mut`) or custom reads. Lifecycle changes should go
    /// through [`ingest_at`](Self::ingest_at) and [`cleanup`](Self::cleanup) so the
    /// connection-count limit, RTT, and QUIC coalescing stay consistent;
    /// inserting or removing entries directly desyncs the internal counter
    /// backing the `max_connections` check.
    pub fn connections(&self) -> &ConnectionMap {
        &self.connections
    }

    /// Direct access to the historic (recently-closed) connection table.
    pub fn historic(&self) -> &HistoricMap {
        &self.historic
    }

    /// The ARP/NDP-learned MAC/vendor mapping for `ip`, if one has been
    /// observed.
    pub fn neighbor(&self, ip: &std::net::IpAddr) -> Option<NeighborEntry> {
        self.neighbors.get(ip)
    }

    /// Recent IP-to-MAC changes observed on the local segment, newest first.
    pub fn recent_neighbor_changes(&self) -> Vec<NeighborChange> {
        self.neighbors.recent_changes()
    }

    /// Average network RTT (in milliseconds) over the last `window_secs`
    /// seconds of handshake, TCP data, and ICMP echo samples. `None` if no
    /// samples are available.
    pub fn take_average_rtt(&self, window_secs: u64) -> Option<f64> {
        self.rtt
            .lock()
            .ok()
            .and_then(|mut tracker| tracker.take_average_rtt(window_secs))
    }
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::parser::PacketParser;
    use crate::network::types::NetBiosOpcode;

    impl ConnectionTracker {
        /// Wall-clock `ingest_at` shorthand for tests that don't exercise
        /// packet timing.
        fn ingest(&self, parsed: &ParsedPacket) -> IngestOutcome {
            self.ingest_at(parsed, SystemTime::now())
        }

        /// Copy a retained connection so assertions never hold a shard lock
        /// across a later ingest or cleanup.
        fn connection(&self, key: ConnectionKey) -> Connection {
            self.connections()
                .get(&key)
                .expect("tracked connection")
                .clone()
        }
    }

    /// A minimal Ethernet+IPv4+UDP frame, parsed into a `ParsedPacket` so we can
    /// exercise the tracker with a realistic input.
    fn udp_frame(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut f = Vec::new();
        // Ethernet header: dst mac, src mac, ethertype IPv4 (0x0800)
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        f.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header (20 bytes)
        let ip_total_len = (20 + 8u16).to_be_bytes(); // IP header + UDP header
        f.extend_from_slice(&[0x45, 0x00]);
        f.extend_from_slice(&ip_total_len);
        f.extend_from_slice(&[0, 0, 0, 0]); // id, flags/frag
        f.push(64); // ttl
        f.push(17); // protocol = UDP
        f.extend_from_slice(&[0, 0]); // checksum
        f.extend_from_slice(&[192, 168, 0, 1]); // src ip
        f.extend_from_slice(&[192, 168, 0, 2]); // dst ip
        // UDP header (8 bytes)
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&8u16.to_be_bytes()); // length
        f.extend_from_slice(&[0, 0]); // checksum
        f
    }

    fn parse(frame: &[u8]) -> ParsedPacket {
        PacketParser::new()
            .parse_packet(frame)
            .expect("frame should parse")
    }

    fn tcp_packet(syn: bool, ack: bool, fin: bool, rst: bool, is_outgoing: bool) -> ParsedPacket {
        use crate::network::protocol::tcp::{TcpFlags, TcpHeaderInfo};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_tcp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 40_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)), 443),
            TcpHeaderInfo {
                seq: 1_000,
                ack: 2_000,
                window: 65_535,
                flags: TcpFlags { syn, ack, fin, rst },
                payload_len: 0,
                window_scale: None,
                mss: None,
            },
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 60;
        packet
    }

    fn router_error(protocol: u8) -> ParsedPacket {
        let local = "192.168.0.1".parse().unwrap();
        let router = "192.168.0.254".parse().unwrap();
        let bytes = [
            3, 4, 0, 0, 0, 0, 5, 120, 0x45, 0, 0, 60, 0, 0, 0, 0, 64, protocol, 0, 0, 192, 168, 0,
            1, 192, 168, 0, 2, 0x9c, 0x40, 1, 0xbb, 0, 0, 0, 1,
        ];
        crate::network::protocol::icmp::parse(
            &bytes,
            crate::network::protocol::TransportParams::new(router, local, 56, None, None),
            &std::collections::HashSet::from([local]),
        )
        .unwrap()
    }

    #[test]
    fn icmp_errors_annotate_exact_tcp_and_udp_flows_without_changing_lifecycle() {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let tracker = ConnectionTracker::new();
            let mut packet = tcp_packet(true, false, false, false, true);
            if protocol == Protocol::Udp {
                packet.protocol = protocol;
                packet.protocol_state = ProtocolState::Udp;
                packet.tcp_header = None;
            }
            let started = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
            let key = tracker.ingest_at(&packet, started).key;
            let error = router_error(if protocol == Protocol::Tcp { 6 } else { 17 });
            tracker.ingest_at(&error, started + Duration::from_secs(1));
            // An older observation contributes to counts but cannot replace latest.
            tracker.ingest_at(&error, started + Duration::from_millis(500));
            let conn = tracker.connections().get(&key).unwrap();
            assert_eq!(conn.last_activity, started);
            assert_eq!(conn.packets_sent, 1);
            assert_eq!(conn.packets_received, 0);
            assert_eq!(conn.bytes_sent, 60);
            assert!(!conn.is_terminal());
            let events = conn.network_events.as_ref().unwrap();
            assert_eq!(events.icmp_errors.received, 2);
            assert_eq!(
                events.latest_icmp.unwrap().observed_at,
                started + Duration::from_secs(1)
            );
            assert_eq!(events.latest_icmp.unwrap().error.mtu, Some(1400));
            assert_eq!(
                conn.snapshot_clone()
                    .network_events
                    .unwrap()
                    .icmp_errors
                    .received,
                2
            );
            assert_eq!(
                tracker
                    .network_event_counts()
                    .observed()
                    .next()
                    .unwrap()
                    .1
                    .received,
                2
            );
            drop(conn);
            tracker.clear();
            assert_eq!(
                tracker.network_event_counts(),
                NetworkEventCounts::default()
            );
        }
    }

    #[test]
    fn unmatched_errors_count_without_creating_quoted_flows() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 0,
            ..Default::default()
        });
        let error = router_error(17);
        let outcome = tracker.ingest(&error);
        assert!(outcome.dropped);
        assert!(tracker.connections().is_empty());
        assert_eq!(
            tracker
                .network_event_counts()
                .observed()
                .next()
                .unwrap()
                .1
                .received,
            1
        );

        let tracker = ConnectionTracker::new();
        let packet = tcp_packet(true, false, false, false, true);
        let key = tracker.ingest(&packet).key;
        tracker.ingest(&error); // Same ports, different protocol: no match.
        assert!(
            tracker
                .connections()
                .get(&key)
                .unwrap()
                .network_events
                .is_none()
        );
        let mut error = router_error(6);
        error
            .icmp_error
            .as_mut()
            .unwrap()
            .quoted_connection
            .as_mut()
            .unwrap()
            .remote_addr
            .set_port(444);
        tracker.ingest(&error);
        assert!(
            tracker
                .connections()
                .get(&key)
                .unwrap()
                .network_events
                .is_none()
        );
    }

    #[test]
    fn reset_counts_survive_archival_and_reset_on_clear() {
        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let sent = tcp_packet(false, true, false, true, true);
        let received = tcp_packet(false, true, false, true, false);
        let key = tracker.ingest_at(&sent, started).key;
        tracker.ingest_at(&received, started + Duration::from_secs(1));
        let conn = tracker.connections().get(&key).unwrap();
        let counts = conn.network_events.as_ref().unwrap().tcp_resets;
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1);
        drop(conn);
        tracker.cleanup(started + Duration::from_secs(600));
        assert!(tracker.connections().is_empty());
        assert_eq!(
            tracker
                .historic()
                .iter()
                .next()
                .unwrap()
                .network_events
                .as_ref()
                .unwrap()
                .tcp_resets,
            counts
        );
        assert_eq!(
            tracker.network_event_counts().observed().next().unwrap(),
            (NetworkEventKind::TcpReset, counts)
        );
        tracker.clear();
        assert_eq!(
            tracker.network_event_counts(),
            NetworkEventCounts::default()
        );
    }

    fn quic_packet(packet_type: QuicPacketType, is_outgoing: bool) -> ParsedPacket {
        use crate::network::types::QuicInfo;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut quic = QuicInfo::new(1);
        quic.packet_type = packet_type;

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 40_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)), 443),
            ApplicationProtocol::Quic(Box::new(quic)),
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 1_200;
        packet
    }

    fn dns_packet(txid: u16, is_outgoing: bool, is_response: bool, rcode: u8) -> ParsedPacket {
        use crate::network::types::{DnsInfo, DnsQueryType};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 40_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)), 53),
            ApplicationProtocol::Dns(DnsInfo {
                query_name: Some("example.com".to_string()),
                query_type: Some(DnsQueryType::A),
                response_ips: Vec::new(),
                is_response,
                txid,
                rcode: is_response.then_some(rcode),
                nodata: None,
            }),
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 80;
        packet
    }

    fn llmnr_packet(
        txid: u16,
        is_outgoing: bool,
        is_response: bool,
        remote_ip: [u8; 4],
    ) -> ParsedPacket {
        use crate::network::types::{AddrKind, DnsQueryType, LlmnrInfo};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 40_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(remote_ip)), 5355),
            ApplicationProtocol::Llmnr(LlmnrInfo {
                query_name: Some("workstation".to_string()),
                query_type: Some(DnsQueryType::A),
                is_response,
                response_ips: Vec::new(),
                txid,
            }),
        );
        if remote_ip == [224, 0, 0, 252] {
            packet.remote_addr_kind = AddrKind::Multicast;
        }
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 80;
        packet
    }

    #[test]
    fn udp_direction_requires_client_evidence() {
        let direction = |packet: ParsedPacket| {
            let tracker = ConnectionTracker::new();
            let flow = tracker.ingest_at(&packet, capture_time(0));
            tracker.connection(flow.key).connection_direction
        };
        assert_eq!(direction(plain_udp_packet()), None);
        assert_eq!(direction(dns_packet(10, true, true, 0)), None);
        assert_eq!(direction(dns_packet(10, true, false, 0)), Some(true));
        assert_eq!(direction(dns_packet(10, false, false, 0)), Some(false));
        let mut initial = quic_packet(QuicPacketType::Initial, true);
        assert_eq!(direction(quic_packet(QuicPacketType::Initial, false)), None);
        let ApplicationProtocol::Quic(q) = &mut initial.dpi_result.as_mut().unwrap().application
        else {
            unreachable!()
        };
        // A fragmented hybrid ClientHello may have no per-packet TLS metadata.
        q.has_crypto_frame = true;
        assert!(q.tls_info.is_none());
        assert_eq!(direction(initial), Some(true));
    }

    /// An outgoing plain UDP packet (no DPI classification) to
    /// 203.0.113.80:9999, the flow the attribution tests try to name.
    fn plain_udp_packet() -> ParsedPacket {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_base(
            Protocol::Udp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 40_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 80)), 9_999),
            ProtocolState::Udp,
        );
        packet.is_outgoing = true;
        packet.packet_len = 60;
        packet
    }

    /// An incoming DNS response answering `query_name` with `response_ips`,
    /// as the passive attribution path sees it.
    fn dns_answer_packet(
        txid: u16,
        query_name: &str,
        response_ips: &[std::net::IpAddr],
    ) -> ParsedPacket {
        use crate::network::types::{DnsInfo, DnsQueryType};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 40_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)), 53),
            ApplicationProtocol::Dns(DnsInfo {
                query_name: Some(query_name.to_string()),
                query_type: Some(DnsQueryType::A),
                response_ips: response_ips.to_vec(),
                is_response: true,
                txid,
                rcode: Some(0),
                nodata: Some(false),
            }),
        );
        packet.is_outgoing = false;
        packet.packet_len = 120;
        packet
    }

    fn netbios_packet(
        transaction_id: u16,
        is_outgoing: bool,
        opcode: NetBiosOpcode,
        is_response: bool,
        remote_ip: [u8; 4],
    ) -> ParsedPacket {
        use crate::network::types::{AddrKind, NetBiosInfo, NetBiosResponseStatus, NetBiosService};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 137),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(remote_ip)), 137),
            ApplicationProtocol::NetBios(NetBiosInfo {
                service: NetBiosService::NameService,
                opcode,
                name: Some("FILESERVER".to_string()),
                transaction_id,
                is_response,
                response_status: is_response.then_some(NetBiosResponseStatus::NameService(0)),
            }),
        );
        if remote_ip == [255, 255, 255, 255] {
            packet.remote_addr_kind = AddrKind::Broadcast;
        }
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 80;
        packet
    }

    fn icmp_echo_packet(
        identifier: u16,
        sequence: u16,
        is_outgoing: bool,
        is_reply: bool,
    ) -> ParsedPacket {
        use crate::network::types::ProtocolState;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_base(
            Protocol::Icmp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0),
            ProtocolState::Icmp {
                icmp_type: if is_reply { 0 } else { 8 },
                icmp_id: Some(identifier),
                icmp_sequence: Some(sequence),
                ndp_neighbor: None,
            },
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 84;
        packet
    }

    /// Capture time for a packet `millis` into a synthetic trace. Tests drive
    /// `ingest_at` with these rather than the wall clock so an RTT assertion
    /// pins a real duration instead of however long the test loop took.
    fn capture_time(millis: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_millis(millis)
    }

    fn arp_packet(operation: crate::network::types::ArpOperation) -> ParsedPacket {
        use crate::network::types::{ArpInfo, ProtocolState};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_base(
            Protocol::Arp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 132)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 0),
            ProtocolState::Arp(ArpInfo {
                operation,
                sender_mac: "04:d9:f5:c5:ed:e8".to_string(),
                sender_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
                target_mac: "68:5e:dd:09:15:5e".to_string(),
                target_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 132)),
                sender_vendor: Some("ASUSTek COMPUTER INC.".to_string()),
                target_vendor: Some("Apple, Inc.".to_string()),
            }),
        );
        packet.packet_len = 42;
        packet
    }

    /// Ingesting an ARP reply must populate the neighbor cache for both the
    /// answering host and the requester, and the mapping must outlive the ARP
    /// connection row itself.
    #[test]
    fn arp_ingest_learns_neighbors() {
        use crate::network::types::ArpOperation;
        use std::net::{IpAddr, Ipv4Addr};

        let tracker = ConnectionTracker::new();
        let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
        let laptop = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 132));
        assert!(tracker.neighbor(&gateway).is_none());

        let outcome = tracker.ingest_at(&arp_packet(ArpOperation::Reply), capture_time(0));

        let entry = tracker.neighbor(&gateway).expect("gateway learned");
        assert_eq!(entry.mac, "04:d9:f5:c5:ed:e8");
        assert_eq!(entry.vendor.as_deref(), Some("ASUSTek COMPUTER INC."));
        assert_eq!(
            tracker.neighbor(&laptop).expect("requester learned").mac,
            "68:5e:dd:09:15:5e"
        );

        // The mapping survives removal of the ARP connection entry.
        tracker.connections().remove(&outcome.key);
        assert!(tracker.neighbor(&gateway).is_some());
    }

    /// A full Ethernet+IPv6 frame carrying an NDP neighbor advertisement,
    /// so the test exercises the parser's hop-limit gate end to end.
    fn ndp_advertisement_frame(hop_limit: u8) -> Vec<u8> {
        let mut f = Vec::new();
        // Ethernet header: dst mac, src mac, ethertype IPv6 (0x86dd)
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        f.extend_from_slice(&[0x86, 0xdd]);
        // IPv6 header (40 bytes)
        f.extend_from_slice(&[0x60, 0, 0, 0]); // version/tc/flow
        f.extend_from_slice(&32u16.to_be_bytes()); // payload length
        f.push(58); // next header = ICMPv6
        f.push(hop_limit);
        let src: std::net::Ipv6Addr = "fe80::cafe".parse().unwrap();
        let dst: std::net::Ipv6Addr = "ff02::1".parse().unwrap();
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        // ICMPv6 neighbor advertisement: header, target address, then the
        // target link-layer address option.
        f.extend_from_slice(&[136, 0, 0, 0, 0x20, 0, 0, 0]); // override flag
        let target: std::net::Ipv6Addr = "2001:db8::10".parse().unwrap();
        f.extend_from_slice(&target.octets());
        f.extend_from_slice(&[2, 1, 0x68, 0x5e, 0xdd, 0x09, 0x15, 0x5e]);
        f
    }

    /// Ingesting an NDP neighbor advertisement must populate the neighbor
    /// cache for the advertised target address, but only when the frame
    /// arrived with hop limit 255, which proves it was not routed (RFC 4861).
    #[test]
    fn ndp_ingest_learns_advertised_target_at_hop_limit_255_only() {
        let target: std::net::IpAddr = "2001:db8::10".parse().unwrap();

        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&parse(&ndp_advertisement_frame(255)), capture_time(0));
        assert_eq!(
            tracker.neighbor(&target).expect("target learned").mac,
            "68:5e:dd:09:15:5e"
        );

        let routed = ConnectionTracker::new();
        routed.ingest_at(&parse(&ndp_advertisement_frame(64)), capture_time(0));
        assert!(routed.neighbor(&target).is_none());
    }

    /// QUIC's handshake is the only round trip an on-path observer can time,
    /// so the client Initial and the server's reply must pair up into the
    /// connection's initial RTT the way SYN/SYN-ACK does for TCP.
    ///
    /// The RTT must come from the packets' capture timestamps. Capture hands
    /// packets to processing in batches spanning up to 100 packets or 100ms, so
    /// a handshake this quick is processed as one microseconds-wide burst; a
    /// tracker that read its own clock would report 0.0ms here.
    #[test]
    fn quic_handshake_exchange_measures_initial_rtt() {
        let tracker = ConnectionTracker::new();

        let client_initial =
            tracker.ingest_at(&quic_packet(QuicPacketType::Initial, true), capture_time(0));
        assert!(
            tracker.connection(client_initial.key).initial_rtt.is_none(),
            "the opening Initial has nothing to pair with yet"
        );

        let server_initial = tracker.ingest_at(
            &quic_packet(QuicPacketType::Initial, false),
            capture_time(18),
        );
        assert_eq!(
            tracker.connection(server_initial.key).initial_rtt,
            Some(Duration::from_millis(18)),
            "the measured RTT should land on the connection"
        );
    }

    /// A repeated client Initial is a retransmission, not a reply, so it must
    /// not be read as a completed round trip.
    #[test]
    fn repeated_quic_initial_in_one_direction_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&quic_packet(QuicPacketType::Initial, true), capture_time(0));
        let retransmit = tracker.ingest_at(
            &quic_packet(QuicPacketType::Initial, true),
            capture_time(250),
        );
        assert!(tracker.connection(retransmit.key).initial_rtt.is_none());
    }

    #[test]
    fn quic_retry_and_version_negotiation_packets_are_counted() {
        let tracker = ConnectionTracker::new();
        let retry = tracker.ingest_at(&quic_packet(QuicPacketType::Retry, false), capture_time(0));
        tracker.ingest_at(
            &quic_packet(QuicPacketType::VersionNegotiation, false),
            capture_time(1),
        );

        let conn = tracker.connection(retry.key);
        assert_eq!(conn.protocol_health.quic_retry_count, 1);
        assert_eq!(conn.protocol_health.quic_version_negotiation_count, 1);
    }

    /// rustnet watches from an endpoint, so an arriving packet followed by this
    /// host's own answer spans no network at all; it times the local stack's
    /// turnaround. Only an outbound packet may start the clock.
    ///
    /// A server's first flight is several datagrams, so this ordering shows up
    /// on ordinary connections once the first datagram has been paired off.
    #[test]
    fn inbound_quic_handshake_packet_does_not_start_the_clock() {
        let tracker = ConnectionTracker::new();

        tracker.ingest_at(
            &quic_packet(QuicPacketType::Handshake, false),
            capture_time(0),
        );
        let local_reply = tracker.ingest_at(
            &quic_packet(QuicPacketType::Handshake, true),
            capture_time(1),
        );
        assert!(tracker.connection(local_reply.key).initial_rtt.is_none());
    }

    /// Once the client Initial has been paired with the server's first
    /// datagram, the rest of the server's flight must not overwrite the real
    /// measurement with a local-turnaround one.
    #[test]
    fn later_server_flight_does_not_replace_the_handshake_rtt() {
        let tracker = ConnectionTracker::new();

        tracker.ingest_at(&quic_packet(QuicPacketType::Initial, true), capture_time(0));
        tracker.ingest_at(
            &quic_packet(QuicPacketType::Initial, false),
            capture_time(18),
        );

        // Remainder of the server's first flight, then this host's ACK.
        tracker.ingest_at(
            &quic_packet(QuicPacketType::Handshake, false),
            capture_time(19),
        );
        let ack = tracker.ingest_at(
            &quic_packet(QuicPacketType::Handshake, true),
            capture_time(19),
        );

        assert_eq!(
            tracker.connection(ack.key).initial_rtt,
            Some(Duration::from_millis(18))
        );
    }

    /// A DNS response pairs with its query by transaction ID, and the delta
    /// between the two capture timestamps lands on the connection. The
    /// transport-level `initial_rtt` must stay untouched: DNS time includes
    /// resolver processing.
    #[test]
    fn dns_query_response_measures_response_time() {
        let tracker = ConnectionTracker::new();

        let query = tracker.ingest_at(&dns_packet(0x1234, true, false, 0), capture_time(0));
        assert!(tracker.connection(query.key).dns_response_time.is_none());

        let response = tracker.ingest_at(&dns_packet(0x1234, false, true, 0), capture_time(35));
        let conn = tracker.connection(response.key);
        assert_eq!(conn.dns_response_time, Some(Duration::from_millis(35)));
        let analytics = tracker.dns_analytics_snapshot_at(capture_time(35));
        assert_eq!(analytics.lookups, 1);
        assert_eq!(analytics.answered, 1);
        assert_eq!(analytics.noerror, 1);
        assert_eq!(analytics.latency_p95, Some(Duration::from_millis(35)));
        assert!(
            conn.initial_rtt.is_none(),
            "DNS timing must not pollute the transport RTT"
        );
    }

    /// A response whose transaction ID matches no pending query (spoofed,
    /// expired, or captured mid-exchange) measures nothing.
    #[test]
    fn dns_response_with_unknown_txid_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&dns_packet(0x1234, true, false, 0), capture_time(0));
        let response = tracker.ingest_at(&dns_packet(0x9999, false, true, 0), capture_time(20));
        assert!(tracker.connection(response.key).dns_response_time.is_none());
    }

    /// Stub resolvers reuse one socket for many queries, so each completed
    /// exchange refreshes the connection's response time (last wins, unlike
    /// the one-shot `initial_rtt`).
    #[test]
    fn later_dns_exchange_updates_the_response_time() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&dns_packet(1, true, false, 0), capture_time(0));
        tracker.ingest_at(&dns_packet(1, false, true, 0), capture_time(35));
        tracker.ingest_at(&dns_packet(2, true, false, 0), capture_time(1_000));
        let second = tracker.ingest_at(&dns_packet(2, false, true, 0), capture_time(1_012));
        assert_eq!(
            tracker.connection(second.key).dns_response_time,
            Some(Duration::from_millis(12))
        );
    }

    /// When the local host is the DNS server, the inbound query followed by
    /// our own answer times the local resolver's turnaround, not the network,
    /// so it must measure nothing (mirrors the QUIC direction rule).
    #[test]
    fn local_dns_server_role_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&dns_packet(0x1234, false, false, 0), capture_time(0));
        let reply = tracker.ingest_at(&dns_packet(0x1234, true, true, 0), capture_time(1));
        assert!(tracker.connection(reply.key).dns_response_time.is_none());
    }

    /// A re-sent query restarts the timer from the most recent send, so the
    /// measurement reflects the answered attempt, not the retry wait.
    #[test]
    fn retransmitted_dns_query_measures_from_the_last_send() {
        let tracker = ConnectionTracker::new();
        let query = tracker.ingest_at(&dns_packet(0x1234, true, false, 0), capture_time(0));
        tracker.ingest_at(&dns_packet(0x1234, true, false, 0), capture_time(1_000));
        let response = tracker.ingest_at(&dns_packet(0x1234, false, true, 0), capture_time(1_018));
        assert_eq!(
            tracker.connection(response.key).dns_response_time,
            Some(Duration::from_millis(18))
        );

        let conn = tracker.connection(query.key);
        assert!(conn.protocol_health.request_observed);
        assert_eq!(conn.protocol_health.request_retry_count, 1);
        assert_eq!(conn.protocol_health.request_timeout_count, 0);
        let analytics = tracker.dns_analytics_snapshot_at(capture_time(1_018));
        assert_eq!(analytics.lookups, 1);
        assert_eq!(analytics.resolvers[0].retries, 1);
        assert_eq!(analytics.latency_p95, Some(Duration::from_millis(1_018)));
    }

    #[test]
    fn unanswered_dns_query_is_counted_as_a_timeout() {
        let tracker = ConnectionTracker::new();
        let query = tracker.ingest_at(&dns_packet(0x1234, true, false, 0), capture_time(0));

        tracker.cleanup(capture_time(10_001));

        let conn = tracker.connection(query.key);
        assert!(conn.protocol_health.request_observed);
        assert_eq!(conn.protocol_health.request_retry_count, 0);
        assert_eq!(conn.protocol_health.request_timeout_count, 1);
    }

    /// SERVFAIL is still an answer: the round trip completed, so it is a valid
    /// timing sample. The response code is surfaced separately in the UI.
    #[test]
    fn dns_servfail_response_still_measures_response_time() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&dns_packet(0x1234, true, false, 0), capture_time(0));
        let response = tracker.ingest_at(&dns_packet(0x1234, false, true, 2), capture_time(40));
        assert_eq!(
            tracker.connection(response.key).dns_response_time,
            Some(Duration::from_millis(40))
        );
    }

    /// LLMNR sends a query to the link-local multicast group, then each
    /// responder replies via unicast. The first reply should time the lookup
    /// even though it belongs to a different connection-table key, and that
    /// timing should be visible from both rows.
    #[test]
    fn llmnr_multicast_query_measures_first_unicast_response_time() {
        let tracker = ConnectionTracker::new();
        let query = tracker.ingest_at(
            &llmnr_packet(0x1234, true, false, [224, 0, 0, 252]),
            capture_time(0),
        );
        assert!(tracker.connection(query.key).llmnr_response_time.is_none());

        let response = tracker.ingest_at(
            &llmnr_packet(0x1234, false, true, [192, 168, 0, 20]),
            capture_time(27),
        );
        assert_ne!(query.key, response.key);

        let response_conn = tracker.connection(response.key);
        assert_eq!(
            response_conn.llmnr_response_time,
            Some(Duration::from_millis(27))
        );
        assert!(response_conn.initial_rtt.is_none());

        let query_conn = tracker.connection(query.key);
        assert_eq!(
            query_conn.llmnr_response_time,
            Some(Duration::from_millis(27))
        );

        let second_response = tracker.ingest_at(
            &llmnr_packet(0x1234, false, true, [192, 168, 0, 21]),
            capture_time(35),
        );
        assert!(
            tracker
                .connection(second_response.key)
                .llmnr_response_time
                .is_none()
        );
    }

    #[test]
    fn llmnr_response_with_unknown_transaction_id_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &llmnr_packet(0x1234, true, false, [224, 0, 0, 252]),
            capture_time(0),
        );
        let response = tracker.ingest_at(
            &llmnr_packet(0x9999, false, true, [192, 168, 0, 20]),
            capture_time(27),
        );
        assert!(
            tracker
                .connection(response.key)
                .llmnr_response_time
                .is_none()
        );
    }

    /// Name Service requests are normally broadcast, then answered from a
    /// host's unicast address. The transaction still pairs even though the
    /// request and response belong to different connection-table keys.
    #[test]
    fn netbios_broadcast_request_measures_unicast_response_time() {
        let tracker = ConnectionTracker::new();
        let query = tracker.ingest_at(
            &netbios_packet(
                0x1234,
                true,
                NetBiosOpcode::Query,
                false,
                [255, 255, 255, 255],
            ),
            capture_time(0),
        );
        assert!(
            tracker
                .connection(query.key)
                .netbios_response_time
                .is_none()
        );

        let response = tracker.ingest_at(
            &netbios_packet(
                0x1234,
                false,
                NetBiosOpcode::Response,
                true,
                [192, 168, 0, 20],
            ),
            capture_time(27),
        );
        assert_ne!(query.key, response.key);
        let conn = tracker.connection(response.key);
        assert_eq!(conn.netbios_response_time, Some(Duration::from_millis(27)));
        assert!(conn.initial_rtt.is_none());

        // The broadcast row is the one a user naturally inspects, so the
        // round trip must land there as well, not only on the responder.
        let query_conn = tracker.connection(query.key);
        assert_eq!(
            query_conn.netbios_response_time,
            Some(Duration::from_millis(27))
        );
    }

    #[test]
    fn netbios_response_with_unknown_transaction_id_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &netbios_packet(
                0x1234,
                true,
                NetBiosOpcode::Query,
                false,
                [255, 255, 255, 255],
            ),
            capture_time(0),
        );
        let response = tracker.ingest_at(
            &netbios_packet(
                0x9999,
                false,
                NetBiosOpcode::Response,
                true,
                [192, 168, 0, 20],
            ),
            capture_time(27),
        );
        assert!(
            tracker
                .connection(response.key)
                .netbios_response_time
                .is_none()
        );
    }

    /// A WACK extends an NBNS transaction and must not consume its pending
    /// request. The eventual final response completes the original timing.
    #[test]
    fn netbios_wack_keeps_request_pending() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &netbios_packet(
                0x1234,
                true,
                NetBiosOpcode::Registration,
                false,
                [192, 168, 0, 2],
            ),
            capture_time(0),
        );
        let wack = tracker.ingest_at(
            &netbios_packet(0x1234, false, NetBiosOpcode::Wack, false, [192, 168, 0, 2]),
            capture_time(10),
        );
        assert!(tracker.connection(wack.key).netbios_response_time.is_none());

        let response = tracker.ingest_at(
            &netbios_packet(
                0x1234,
                false,
                NetBiosOpcode::Response,
                true,
                [192, 168, 0, 2],
            ),
            capture_time(40),
        );
        assert_eq!(
            tracker.connection(response.key).netbios_response_time,
            Some(Duration::from_millis(40))
        );
    }

    /// Subsecond ping intervals can leave several requests outstanding. The
    /// sequence number keeps each reply attached to its own send timestamp,
    /// even when replies complete out of order.
    #[test]
    fn fast_ping_pairs_each_echo_by_identifier_and_sequence() {
        let tracker = ConnectionTracker::new();

        tracker.ingest_at(&icmp_echo_packet(0x1234, 1, true, false), capture_time(0));
        tracker.ingest_at(&icmp_echo_packet(0x1234, 2, true, false), capture_time(200));
        let second_reply =
            tracker.ingest_at(&icmp_echo_packet(0x1234, 2, false, true), capture_time(225));
        assert_eq!(
            tracker.connection(second_reply.key).icmp_echo_rtt,
            Some(Duration::from_millis(25))
        );
        let first_reply =
            tracker.ingest_at(&icmp_echo_packet(0x1234, 1, false, true), capture_time(350));
        assert_eq!(
            tracker.connection(first_reply.key).icmp_echo_rtt,
            Some(Duration::from_millis(350))
        );

        tracker.ingest_at(&icmp_echo_packet(0x1234, 3, true, false), capture_time(400));
        let third_reply =
            tracker.ingest_at(&icmp_echo_packet(0x1234, 3, false, true), capture_time(418));
        let conn = tracker.connection(third_reply.key);
        assert_eq!(conn.icmp_echo_rtt, Some(Duration::from_millis(18)));
        assert_eq!(conn.current_rtt(), Some(Duration::from_millis(18)));
    }

    #[test]
    fn echo_reply_with_unknown_sequence_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&icmp_echo_packet(7, 10, true, false), capture_time(0));
        let reply = tracker.ingest_at(&icmp_echo_packet(7, 11, false, true), capture_time(12));

        assert!(tracker.connection(reply.key).icmp_echo_rtt.is_none());
    }

    #[test]
    fn local_echo_responder_turnaround_measures_nothing() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&icmp_echo_packet(7, 1, false, false), capture_time(0));
        let reply = tracker.ingest_at(&icmp_echo_packet(7, 1, true, true), capture_time(1));

        assert!(tracker.connection(reply.key).icmp_echo_rtt.is_none());
    }

    fn loopback_echo_packet(identifier: u16, sequence: u16, is_reply: bool) -> ParsedPacket {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = icmp_echo_packet(identifier, sequence, true, is_reply);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        packet.local_addr = loopback;
        packet.remote_addr = loopback;
        packet
    }

    /// Loopback captures classify both the request and its reply as outgoing
    /// because both endpoints are local. The reply must still pair up.
    #[test]
    fn loopback_ping_measures_rtt() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&loopback_echo_packet(9, 1, false), capture_time(0));
        let reply = tracker.ingest_at(&loopback_echo_packet(9, 1, true), capture_time(1));

        assert_eq!(
            tracker.connection(reply.key).icmp_echo_rtt,
            Some(Duration::from_millis(1))
        );
    }

    /// Echo requests reveal who initiated the flow; the Details tab uses the
    /// direction to hide the RTT row on flows this host only answers.
    #[test]
    fn echo_request_sets_connection_direction() {
        let tracker = ConnectionTracker::new();
        let outgoing = tracker.ingest_at(&icmp_echo_packet(7, 1, true, false), capture_time(0));
        let direction = tracker.connection(outgoing.key).connection_direction;
        assert_eq!(direction, Some(true));

        let tracker = ConnectionTracker::new();
        let inbound = tracker.ingest_at(&icmp_echo_packet(7, 1, false, false), capture_time(0));
        tracker.ingest_at(&icmp_echo_packet(7, 1, true, true), capture_time(1));
        let direction = tracker.connection(inbound.key).connection_direction;
        assert_eq!(direction, Some(false), "our reply must not flip it");
    }

    fn stun_packet(
        transaction_id: [u8; 12],
        is_outgoing: bool,
        class: crate::network::types::StunMessageClass,
    ) -> ParsedPacket {
        use crate::network::types::{StunInfo, StunMethod};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 54_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 3478),
            ApplicationProtocol::Stun(StunInfo {
                message_class: class,
                method: StunMethod::Binding,
                transaction_id,
                software: None,
            }),
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 48;
        packet
    }

    /// STUN binding requests and responses pair by transaction ID, giving a
    /// UDP flow with no handshake a real request→response time.
    #[test]
    fn stun_binding_response_measures_rtt() {
        use crate::network::types::StunMessageClass;

        let tracker = ConnectionTracker::new();
        let txid = [3u8; 12];
        tracker.ingest_at(
            &stun_packet(txid, true, StunMessageClass::Request),
            capture_time(0),
        );
        let response = tracker.ingest_at(
            &stun_packet(txid, false, StunMessageClass::SuccessResponse),
            capture_time(31),
        );

        let conn = tracker.connection(response.key);
        assert_eq!(conn.stun_rtt, Some(Duration::from_millis(31)));
    }

    fn ntp_packet(
        mode: crate::network::types::NtpMode,
        is_outgoing: bool,
        origin_timestamp: u64,
        transmit_timestamp: u64,
    ) -> ParsedPacket {
        use crate::network::types::NtpInfo;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut packet = ParsedPacket::test_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 47_000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 123),
            ApplicationProtocol::Ntp(NtpInfo {
                version: 4,
                mode,
                stratum: 2,
                origin_timestamp,
                transmit_timestamp,
            }),
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 90;
        packet
    }

    /// An NTP poll pairs with its response through the originate timestamp
    /// echo, giving the UDP flow a request→response time.
    #[test]
    fn ntp_server_response_measures_rtt() {
        use crate::network::types::NtpMode;

        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &ntp_packet(NtpMode::Client, true, 0, 0xAABB),
            capture_time(0),
        );
        let response = tracker.ingest_at(
            &ntp_packet(NtpMode::Server, false, 0xAABB, 0xCCDD),
            capture_time(21),
        );

        let conn = tracker.connection(response.key);
        assert_eq!(conn.ntp_rtt, Some(Duration::from_millis(21)));
    }

    #[test]
    fn stun_response_with_unknown_transaction_measures_nothing() {
        use crate::network::types::StunMessageClass;

        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &stun_packet([3u8; 12], true, StunMessageClass::Request),
            capture_time(0),
        );
        let response = tracker.ingest_at(
            &stun_packet([4u8; 12], false, StunMessageClass::SuccessResponse),
            capture_time(31),
        );

        assert!(tracker.connection(response.key).stun_rtt.is_none());
    }

    /// 1-RTT packets carry a short header with nothing timeable in the clear.
    #[test]
    fn quic_one_rtt_packets_do_not_measure_rtt() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(&quic_packet(QuicPacketType::OneRtt, true), capture_time(0));
        let inbound = tracker.ingest_at(
            &quic_packet(QuicPacketType::OneRtt, false),
            capture_time(18),
        );
        assert!(tracker.connection(inbound.key).initial_rtt.is_none());
    }

    /// The TCP handshake is timed from capture timestamps for the same reason
    /// the QUIC one is: SYN and SYN-ACK routinely land in a single batch.
    #[test]
    fn tcp_handshake_rtt_comes_from_capture_timestamps() {
        let tracker = ConnectionTracker::new();

        tracker.ingest_at(
            &tcp_packet(true, false, false, false, true),
            capture_time(0),
        );
        let syn_ack = tracker.ingest_at(
            &tcp_packet(true, true, false, false, false),
            capture_time(12),
        );
        assert_eq!(
            tracker.connection(syn_ack.key).initial_rtt,
            Some(Duration::from_millis(12))
        );
    }

    #[test]
    fn ingest_creates_then_updates() {
        let tracker = ConnectionTracker::new();
        let p = parse(&udp_frame(40000, 53));

        let first = tracker.ingest(&p);
        assert!(first.created, "first packet should create a connection");
        assert!(!first.dropped);
        assert_eq!(tracker.connections().len(), 1);

        let second = tracker.ingest(&p);
        assert!(!second.created, "second packet should update, not create");
        assert_eq!(second.key, first.key);
        assert_eq!(tracker.connections().len(), 1);
    }

    #[test]
    fn distinct_flows_are_separate_connections() {
        let tracker = ConnectionTracker::new();
        tracker.ingest(&parse(&udp_frame(40000, 53)));
        tracker.ingest(&parse(&udp_frame(40001, 53)));
        assert_eq!(tracker.connections().len(), 2);
    }

    #[test]
    fn concurrent_existing_flow_updates_preserve_counters_at_connection_limit() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 1,
            ..TrackerConfig::default()
        });
        let packet = parse(&udp_frame(40000, 9999));
        let first = tracker.ingest_at(&packet, capture_time(0));
        let barrier = std::sync::Barrier::new(4);

        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    barrier.wait();
                    for _ in 0..1_000 {
                        let outcome = tracker.ingest_at(&packet, capture_time(1));
                        assert!(!outcome.created);
                        assert!(!outcome.dropped);
                        assert!(!outcome.ignored_late);
                        assert!(outcome.archived.is_none());
                        assert_eq!(outcome.key, first.key);
                    }
                });
            }
        });

        let conn = tracker.connections.get(&first.key).unwrap();
        assert_eq!(conn.packets_sent + conn.packets_received, 4_001);
        assert_eq!(
            conn.bytes_sent + conn.bytes_received,
            4_001 * packet.packet_len as u64
        );
        drop(conn);
        assert_eq!(tracker.active_count.load(Ordering::Relaxed), 1);
        assert!(tracker.ingest(&parse(&udp_frame(40001, 9999))).dropped);
    }

    #[test]
    fn existing_terminal_generation_can_be_replaced_at_connection_limit() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 1,
            ..TrackerConfig::default()
        });
        let first = tracker.ingest_at(
            &tcp_packet(false, false, false, true, true),
            capture_time(0),
        );
        let replacement = tracker.ingest_at(
            &tcp_packet(true, false, false, false, true),
            capture_time(1),
        );
        assert_eq!(replacement.key, first.key);
        assert!(replacement.created);
        assert!(!replacement.dropped);
        assert!(replacement.archived.is_some());
        assert_eq!(tracker.active_count.load(Ordering::Relaxed), 1);
        assert_eq!(tracker.connections().len(), 1);
        assert_eq!(tracker.historic_len(), 1);

        let update = tracker.ingest_at(
            &tcp_packet(false, true, false, false, true),
            capture_time(2),
        );
        assert!(!update.created);
        assert!(!update.dropped);
        assert!(!update.ignored_late);
        assert!(update.archived.is_none());
        let conn = tracker.connections.get(&first.key).unwrap();
        assert_eq!(conn.packets_sent + conn.packets_received, 2);
    }

    #[test]
    fn existing_flow_updates_publish_tcp_deltas_and_data_rtt() {
        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &tcp_packet(false, true, false, false, true),
            capture_time(0),
        );
        let mut data = tcp_packet(false, true, false, false, true);
        data.tcp_header.as_mut().unwrap().payload_len = 100;
        let sent = tracker.ingest_at(&data, capture_time(10));
        assert!(!sent.created);
        assert_eq!(sent.retransmits, 0);

        let mut ack = tcp_packet(false, true, false, false, false);
        ack.tcp_header.as_mut().unwrap().ack = 1_100;
        tracker.ingest_at(&ack, capture_time(35));
        assert_eq!(tracker.take_average_rtt(60), Some(25.0));

        let retransmit = tracker.ingest_at(&data, capture_time(40));
        assert!(!retransmit.created);
        assert_eq!(retransmit.retransmits, 1);
        let conn = tracker.connections.get(&sent.key).unwrap();
        assert_eq!(conn.packets_sent + conn.packets_received, 4);
    }

    #[test]
    fn ingest_reports_ownership_at_the_time_of_each_packet() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 1,
            ..TrackerConfig::default()
        });
        let now = SystemTime::now();
        let mut packet = parse(&udp_frame(40000, 9999));
        assert_eq!(
            tracker.ingest_at_with_accounting(&packet, now).1,
            Some(false)
        );
        packet.process_id = Some(42);
        assert_eq!(
            tracker.ingest_at_with_accounting(&packet, now).1,
            Some(true)
        );
        let ordinary = tracker.ingest_at(&packet, now);
        assert_eq!(
            tracker.connections().get(&ordinary.key).unwrap().pid,
            Some(42)
        );
        packet.process_id = None;
        assert_eq!(
            tracker.ingest_at_with_accounting(&packet, now).1,
            Some(true)
        );
        let mut dropped = parse(&udp_frame(40001, 9999));
        dropped.process_id = Some(43);
        let (outcome, attributed) = tracker.ingest_at_with_accounting(&dropped, now);
        assert!(outcome.dropped);
        assert_eq!(attributed, None);
        tracker.clear();
        assert_eq!(
            tracker.ingest_at_with_accounting(&packet, now).1,
            Some(false)
        );
        tracker.clear();
        packet.process_id = Some(44);
        assert_eq!(
            tracker.ingest_at_with_accounting(&packet, now).1,
            Some(true)
        );
    }

    #[test]
    fn max_connections_limit_drops_new_only() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 1,
            ..TrackerConfig::default()
        });
        let a = tracker.ingest(&parse(&udp_frame(40000, 53)));
        assert!(a.created && !a.dropped);

        // A different flow can't be inserted (limit reached) and is dropped.
        let b = tracker.ingest(&parse(&udp_frame(40001, 53)));
        assert!(b.dropped, "new connection beyond the limit must be dropped");
        assert!(!b.created);
        assert_eq!(tracker.connections().len(), 1);

        // The existing flow still updates despite the limit.
        let a2 = tracker.ingest(&parse(&udp_frame(40000, 53)));
        assert!(!a2.dropped && !a2.created);
    }

    #[test]
    fn connection_limit_recovers_after_cleanup() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 1,
            ..TrackerConfig::default()
        });
        assert!(tracker.ingest(&parse(&udp_frame(40000, 53))).created);
        assert!(tracker.ingest(&parse(&udp_frame(40001, 53))).dropped);

        // Expire everything; the limit accounting must follow the removals.
        tracker.cleanup(SystemTime::now() + Duration::from_secs(86_400));
        assert_eq!(tracker.connections().len(), 0);

        let c = tracker.ingest(&parse(&udp_frame(40002, 53)));
        assert!(
            c.created && !c.dropped,
            "slot freed by cleanup must be reusable"
        );
        assert_eq!(tracker.connections().len(), 1);
    }

    #[test]
    fn connection_limit_recovers_after_clear() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_connections: 1,
            ..TrackerConfig::default()
        });
        assert!(tracker.ingest(&parse(&udp_frame(40000, 53))).created);
        tracker.clear();
        let b = tracker.ingest(&parse(&udp_frame(40001, 53)));
        assert!(b.created && !b.dropped, "clear() must reset the limit");
    }

    #[test]
    fn host_retirement_archives_once_and_rejects_new_packets_and_tuple_reuse() {
        let tracker = ConnectionTracker::new();
        let packet = parse(&udp_frame(40000, 9999));
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let key = tracker.ingest_at(&packet, started).key;
        let observed =
            ConnectionObservation::from_connection(&tracker.connections().get(&key).unwrap())
                .unwrap();
        // Even packets with the same timestamp invalidate an observation.
        tracker.ingest_at(&packet, started);
        assert!(tracker.retire_if_unchanged([observed], started).is_empty());
        let current =
            ConnectionObservation::from_connection(&tracker.connections().get(&key).unwrap())
                .unwrap();
        let now = started + Duration::from_secs(1);
        let retired = tracker.retire_if_unchanged([current, current], now);
        assert_eq!(retired.len(), 1);
        assert!(matches!(retired[0].protocol_state, ProtocolState::Udp));
        assert!(tracker.connections().is_empty());
        assert_eq!(tracker.historic_len(), 1);
        assert_eq!(
            tracker.historic().iter().next().unwrap().closed_at,
            Some(now)
        );
        tracker.ingest_at(&packet, now);
        assert!(tracker.retire_if_unchanged([current], now).is_empty());
        assert_eq!(tracker.connections().len(), 1);
    }

    #[test]
    fn host_retirement_batch_preserves_changed_flows_and_enforces_history_limit() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            max_historic: 2,
            ..Default::default()
        });
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let packets: Vec<_> = (40000..40004)
            .map(|port| parse(&udp_frame(port, 9999)))
            .collect();
        let observations: Vec<_> = packets
            .iter()
            .map(|packet| {
                let key = tracker.ingest_at(packet, now).key;
                ConnectionObservation::from_connection(&tracker.connections().get(&key).unwrap())
                    .unwrap()
            })
            .collect();
        tracker.ingest_at(&packets[0], now);
        let retired = tracker.retire_if_unchanged(observations, now + Duration::from_secs(1));
        assert_eq!(retired.len(), 3);
        assert_eq!(tracker.connections().len(), 1);
        assert_eq!(tracker.historic_len(), 2);
    }

    #[test]
    fn cleanup_archives_to_historic() {
        let tracker = ConnectionTracker::new();
        tracker.ingest(&parse(&udp_frame(40000, 53)));
        assert_eq!(tracker.connections().len(), 1);

        for mut entry in tracker.connections().iter_mut() {
            entry.current_incoming_rate_bps = 2048.0;
            entry.current_outgoing_rate_bps = 1024.0;
        }

        // A far-future `now` forces every connection past its timeout.
        let far_future = SystemTime::now() + Duration::from_secs(86_400);
        let removed = tracker.cleanup(far_future);

        assert_eq!(removed.len(), 1, "the idle connection should be removed");
        assert!(!removed[0].is_historic, "returned form is the original");
        assert_eq!(tracker.connections().len(), 0);
        assert_eq!(
            tracker.historic_len(),
            1,
            "removed conn archived as historic"
        );
        let historic = tracker.historic().iter().next().unwrap();
        assert_eq!(historic.current_incoming_rate_bps, 0.0);
        assert_eq!(historic.current_outgoing_rate_bps, 0.0);
    }

    #[test]
    fn traffic_refreshes_a_stale_nonterminal_connection() {
        let tracker = ConnectionTracker::new();
        let packet = parse(&udp_frame(40000, 9999));
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&packet, started);

        assert!(
            tracker
                .cleanup(started + Duration::from_secs(59))
                .is_empty()
        );
        tracker.ingest_at(&packet, started + Duration::from_secs(59));
        assert!(
            tracker
                .cleanup(started + Duration::from_secs(61))
                .is_empty()
        );
        assert_eq!(tracker.connections().len(), 1);
    }

    #[test]
    fn terminal_retransmissions_do_not_postpone_archival() {
        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&tcp_packet(false, false, false, true, true), started);
        tracker.ingest_at(
            &tcp_packet(false, true, false, false, false),
            started + Duration::from_secs(10),
        );

        let conn = tracker.connections().iter().next().unwrap();
        assert_eq!(conn.last_activity, started + Duration::from_secs(10));
        assert_eq!(conn.terminal_since, Some(started));
        drop(conn);

        let removed = tracker.cleanup(started + Duration::from_secs(16));
        assert_eq!(removed.len(), 1);
        assert_eq!(tracker.historic_len(), 1);
    }

    #[test]
    fn syn_after_terminal_state_starts_a_new_generation() {
        use crate::network::types::{ProtocolState, TcpState};

        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&tcp_packet(false, false, false, true, true), started);
        for mut entry in tracker.connections().iter_mut() {
            entry.current_incoming_rate_bps = 2048.0;
            entry.current_outgoing_rate_bps = 1024.0;
        }

        let outcome = tracker.ingest_at(&tcp_packet(true, false, false, false, true), started);
        assert!(outcome.created);
        assert!(outcome.archived.is_some());
        assert_eq!(tracker.connections().len(), 1);
        assert_eq!(tracker.historic_len(), 1);

        let active = tracker.connections().iter().next().unwrap();
        assert!(
            active.created_at > started,
            "a same-batch replacement needs a distinct historic identity"
        );
        assert!(matches!(
            active.protocol_state,
            ProtocolState::Tcp(TcpState::SynSent)
        ));
        assert!(!active.is_historic);
        drop(active);

        let historic = tracker.historic().iter().next().unwrap();
        assert_eq!(historic.created_at, started);
        assert!(historic.is_historic);
        assert_eq!(historic.closed_at, Some(started));
        assert_eq!(
            historic.current_incoming_rate_bps, 0.0,
            "a superseded generation is archived with its rates zeroed, like cleanup"
        );
        assert_eq!(historic.current_outgoing_rate_bps, 0.0);
        drop(historic);

        tracker.cleanup(started + Duration::from_secs(61));
        assert_eq!(
            tracker.historic_len(),
            2,
            "archiving the replacement must not overwrite the old generation"
        );
    }

    #[test]
    fn delayed_ack_after_archival_is_not_a_phantom_connection() {
        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&tcp_packet(false, false, false, true, true), started);
        tracker.cleanup(started + Duration::from_secs(16));

        let outcome = tracker.ingest_at(
            &tcp_packet(false, true, false, false, false),
            started + Duration::from_secs(17),
        );
        assert!(outcome.ignored_late);
        assert!(!outcome.created);
        assert!(tracker.connections().is_empty());
        assert_eq!(tracker.historic_len(), 1);
    }

    #[test]
    fn payload_after_terminal_archival_starts_a_new_generation() {
        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&tcp_packet(false, false, false, true, true), started);
        tracker.cleanup(started + Duration::from_secs(16));

        let mut packet = tcp_packet(false, true, false, false, false);
        packet.tcp_header.as_mut().unwrap().payload_len = 100;
        let outcome = tracker.ingest_at(&packet, started + Duration::from_secs(17));

        assert!(!outcome.ignored_late);
        assert!(outcome.created);
        assert_eq!(tracker.connections().len(), 1);
        assert_eq!(tracker.historic_len(), 1);
    }

    #[test]
    fn traffic_after_idle_archival_starts_a_new_generation_immediately() {
        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&tcp_packet(false, true, false, false, true), started);
        tracker.cleanup(started + Duration::from_secs(301));

        let outcome = tracker.ingest_at(
            &tcp_packet(false, true, false, false, false),
            started + Duration::from_secs(302),
        );
        assert!(!outcome.ignored_late);
        assert!(outcome.created);
        assert_eq!(tracker.connections().len(), 1);
        assert_eq!(tracker.historic_len(), 1);
    }

    #[test]
    fn midstream_ack_is_allowed_after_recent_tombstone_expires() {
        use crate::network::types::{ProtocolState, TcpState};

        let tracker = ConnectionTracker::new();
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&tcp_packet(false, false, false, true, true), started);
        tracker.cleanup(started + Duration::from_secs(16));

        let outcome = tracker.ingest_at(
            &tcp_packet(false, true, false, false, false),
            started + Duration::from_secs(47),
        );
        assert!(!outcome.ignored_late);
        assert!(outcome.created);
        let active = tracker.connections().iter().next().unwrap();
        assert!(matches!(
            active.protocol_state,
            ProtocolState::Tcp(TcpState::Established)
        ));
    }

    #[test]
    fn new_activity_does_not_mutate_a_historic_snapshot() {
        let tracker = ConnectionTracker::new();
        let packet = parse(&udp_frame(40000, 9999));
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&packet, started);
        tracker.cleanup(started + Duration::from_secs(61));

        let historic_before = tracker.historic.iter().next().unwrap().value().clone();
        tracker.ingest_at(&packet, started + Duration::from_secs(62));
        tracker.ingest_at(&packet, started + Duration::from_secs(63));
        let historic_after = tracker.historic.iter().next().unwrap().value().clone();

        assert_eq!(historic_after.bytes_sent, historic_before.bytes_sent);
        assert_eq!(
            historic_after.bytes_received,
            historic_before.bytes_received
        );
        assert_eq!(historic_after.last_activity, historic_before.last_activity);
        assert_eq!(historic_after.closed_at, historic_before.closed_at);
        assert_eq!(tracker.connections().len(), 1);
    }

    #[test]
    fn retained_source_view_is_atomic_across_cleanup() {
        let tracker = std::sync::Arc::new(ConnectionTracker::new());
        tracker.ingest(&parse(&udp_frame(40000, 53)));

        let (active_scanned_tx, active_scanned_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let reader_tracker = std::sync::Arc::clone(&tracker);
        let reader = std::thread::spawn(move || {
            reader_tracker.with_retained_sources(|active, historic| {
                let active_count = active.iter().count();
                active_scanned_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                active_count + historic.iter().count()
            })
        });

        active_scanned_rx.recv().unwrap();
        let (cleanup_started_tx, cleanup_started_rx) = std::sync::mpsc::channel();
        let (cleanup_done_tx, cleanup_done_rx) = std::sync::mpsc::channel();
        let cleanup_tracker = std::sync::Arc::clone(&tracker);
        let cleanup = std::thread::spawn(move || {
            cleanup_started_tx.send(()).unwrap();
            let removed = cleanup_tracker.cleanup(SystemTime::now() + Duration::from_secs(86_400));
            cleanup_done_tx.send(removed.len()).unwrap();
        });

        cleanup_started_rx.recv().unwrap();
        assert!(
            cleanup_done_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err(),
            "cleanup must wait for the retained source view"
        );
        release_tx.send(()).unwrap();

        assert_eq!(reader.join().unwrap(), 1);
        assert_eq!(cleanup_done_rx.recv().unwrap(), 1);
        cleanup.join().unwrap();
        assert_eq!(tracker.connections().len(), 0);
        assert_eq!(tracker.historic_len(), 1);
    }

    #[test]
    fn cleanup_without_keep_historic_skips_archive() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            keep_historic: false,
            ..TrackerConfig::default()
        });
        tracker.ingest(&parse(&udp_frame(40000, 53)));
        let far_future = SystemTime::now() + Duration::from_secs(86_400);
        let removed = tracker.cleanup(far_future);
        assert_eq!(removed.len(), 1);
        assert_eq!(tracker.historic_len(), 0, "historic disabled");
    }

    /// `max_historic` sizes the user-facing archive; it must not shrink the
    /// tombstone table below the floor, or closing more flows than the cap
    /// lets delayed teardown packets resurrect phantom connections.
    #[test]
    fn zero_max_historic_keeps_tombstones_for_all_closed_flows() {
        let tracker = ConnectionTracker::with_config(TrackerConfig {
            keep_historic: false,
            max_historic: 0,
            ..TrackerConfig::default()
        });

        let start = SystemTime::now();
        for port in [40_000u16, 40_001] {
            let mut syn = tcp_packet(true, false, false, false, true);
            syn.local_addr.set_port(port);
            tracker.ingest_at(&syn, start);
            let mut rst = tcp_packet(false, false, false, true, true);
            rst.local_addr.set_port(port);
            tracker.ingest_at(&rst, start + Duration::from_secs(1));
        }
        assert_eq!(tracker.connections().len(), 2);

        let closed_at = start + Duration::from_secs(86_400);
        let removed = tracker.cleanup(closed_at);
        assert_eq!(removed.len(), 2);

        for port in [40_000u16, 40_001] {
            let mut late_fin = tcp_packet(false, true, true, false, true);
            late_fin.local_addr.set_port(port);
            let outcome = tracker.ingest_at(&late_fin, closed_at + Duration::from_secs(1));
            assert!(
                outcome.ignored_late,
                "delayed teardown for port {port} must hit a tombstone"
            );
        }
        assert!(
            tracker.connections().is_empty(),
            "no phantom connections may be created"
        );
    }

    #[test]
    fn ingest_at_uses_supplied_time_for_cleanup() {
        // A packet ingested "in the past" must be eligible for cleanup at a
        // `now` only slightly later than its supplied capture time, proving the
        // tracker stamps the connection with the caller's time, not the wall
        // clock. (Wall-clock stamping would make `created_at` ~= real now, so a
        // cleanup at trace-time + a few minutes would NOT expire it.)
        let tracker = ConnectionTracker::new();
        let capture_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        tracker.ingest_at(&parse(&udp_frame(40000, 53)), capture_time);
        assert_eq!(tracker.connections().len(), 1);

        // One day after the capture time the UDP flow is well past its timeout.
        let removed = tracker.cleanup(capture_time + Duration::from_secs(86_400));
        assert_eq!(
            removed.len(),
            1,
            "flow stamped at capture time should expire"
        );
        assert_eq!(tracker.connections().len(), 0);
    }

    /// A connection opened right after a captured DNS response to one of the
    /// answered IPs must be tagged with the query name at creation. With
    /// `dns_attribution` disabled, the same traffic must stay untagged.
    #[test]
    fn dns_response_attributes_a_following_connection() {
        let answered_ip: std::net::IpAddr = "203.0.113.80".parse().unwrap();

        let tracker = ConnectionTracker::new();
        tracker.ingest_at(
            &dns_answer_packet(1, "cdn.example", &[answered_ip]),
            capture_time(0),
        );
        let outcome = tracker.ingest_at(&plain_udp_packet(), capture_time(50));
        assert_eq!(
            tracker
                .connections()
                .get(&outcome.key)
                .and_then(|conn| conn.attributed_hostname.as_ref().map(|a| a.name.clone())),
            Some("cdn.example".to_string())
        );

        let disabled = ConnectionTracker::with_config(TrackerConfig {
            dns_attribution: false,
            ..TrackerConfig::default()
        });
        disabled.ingest_at(
            &dns_answer_packet(1, "cdn.example", &[answered_ip]),
            capture_time(0),
        );
        let outcome = disabled.ingest_at(&plain_udp_packet(), capture_time(50));
        assert!(
            disabled
                .connections()
                .get(&outcome.key)
                .unwrap()
                .attributed_hostname
                .is_none(),
            "the config flag must disable attribution"
        );
    }

    /// A connection observed before any matching DNS waits in the pending
    /// index; the DNS response that later answers its remote IP tags it.
    #[test]
    fn late_dns_response_attributes_a_pending_connection() {
        let tracker = ConnectionTracker::new();
        let outcome = tracker.ingest_at(&plain_udp_packet(), capture_time(0));
        assert!(
            tracker
                .connections()
                .get(&outcome.key)
                .unwrap()
                .attributed_hostname
                .is_none()
        );

        let answered_ip: std::net::IpAddr = "203.0.113.80".parse().unwrap();
        tracker.ingest_at(
            &dns_answer_packet(1, "late.example", &[answered_ip]),
            capture_time(200),
        );
        assert_eq!(
            tracker
                .connections()
                .get(&outcome.key)
                .and_then(|conn| conn.attributed_hostname.as_ref().map(|a| a.name.clone())),
            Some("late.example".to_string())
        );
    }

    /// Cleaning up a still-pending connection must drop its enrollment, so a
    /// DNS response arriving after its death finds no waiter and the archived
    /// record stays unattributed.
    #[test]
    fn cleanup_forgets_pending_attribution_enrollments() {
        let tracker = ConnectionTracker::new();
        tracker.ingest(&plain_udp_packet());
        let removed = tracker.cleanup(SystemTime::now() + Duration::from_secs(86_400));
        assert_eq!(removed.len(), 1);

        let answered_ip: std::net::IpAddr = "203.0.113.80".parse().unwrap();
        tracker.ingest(&dns_answer_packet(1, "posthumous.example", &[answered_ip]));
        assert!(
            tracker
                .historic
                .iter()
                .all(|conn| conn.attributed_hostname.is_none()),
            "a response after death must not label the archived record"
        );
    }

    #[test]
    fn clear_empties_everything() {
        let tracker = ConnectionTracker::new();
        tracker.ingest(&parse(&udp_frame(40000, 53)));
        tracker.cleanup(SystemTime::now() + Duration::from_secs(86_400));
        assert_eq!(tracker.historic_len(), 1);

        let dns_at = SystemTime::now();
        tracker.ingest_at(&dns_packet(7, true, false, 0), dns_at);
        tracker.ingest_at(
            &dns_packet(7, false, true, 0),
            dns_at + Duration::from_millis(15),
        );
        assert_eq!(
            tracker
                .dns_analytics_snapshot_at(dns_at + Duration::from_millis(15))
                .lookups,
            1
        );

        tracker.clear();
        assert!(tracker.connections().is_empty());
        assert_eq!(tracker.historic_len(), 0);
        assert_eq!(
            tracker.dns_analytics_snapshot_at(dns_at + Duration::from_millis(15)),
            DnsAnalyticsSnapshot::default()
        );
    }

    #[test]
    fn ignore_localhost_health_suppresses_loopback_health_counters_but_keeps_dns_stubs() {
        use crate::network::parser::ParsedIcmpError;
        use crate::network::types::IcmpError;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        let tracker = ConnectionTracker::with_config(TrackerConfig {
            ignore_localhost_health: true,
            ..TrackerConfig::default()
        });
        let t0 = SystemTime::now();

        // IPv4 and IPv6 loopback TCP handshakes ending in RST must not count in
        // TCP attempt findings or network events.
        for (local, remote) in [
            (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_001),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            ),
            (
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40_002),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080),
            ),
        ] {
            let mut syn = tcp_packet(true, false, false, false, true);
            syn.local_addr = local;
            syn.remote_addr = remote;
            tracker.ingest_at(&syn, t0);

            let mut rst = tcp_packet(false, true, false, true, false);
            rst.local_addr = local;
            rst.remote_addr = remote;
            rst.tcp_header.as_mut().unwrap().ack = 1_001;
            tracker.ingest_at(&rst, t0 + Duration::from_millis(5));
        }

        // Loopback ICMP error (both direct loopback and non-loopback outer
        // quoting a loopback flow) must not count in network events.
        let mut icmp_loopback = loopback_echo_packet(1, 1, false);
        icmp_loopback.icmp_error = Some(Box::new(ParsedIcmpError {
            error: IcmpError {
                ipv6: false,
                message_type: 3,
                code: 3,
                kind: NetworkEventKind::PortUnreachable,
                reporter: IpAddr::V4(Ipv4Addr::LOCALHOST),
                mtu: None,
            },
            quoted_connection: None,
        }));
        tracker.ingest_at(&icmp_loopback, t0 + Duration::from_millis(6));

        let mut icmp_quoted_loopback = icmp_echo_packet(2, 1, false, false);
        icmp_quoted_loopback.icmp_error = Some(Box::new(ParsedIcmpError {
            error: IcmpError {
                ipv6: false,
                message_type: 3,
                code: 3,
                kind: NetworkEventKind::PortUnreachable,
                reporter: "192.0.2.1".parse().unwrap(),
                mtu: None,
            },
            quoted_connection: Some(ConnectionKey::new(
                Protocol::Udp,
                "127.0.0.1:41000".parse().unwrap(),
                "127.0.0.1:9000".parse().unwrap(),
            )),
        }));
        tracker.ingest_at(&icmp_quoted_loopback, t0 + Duration::from_millis(7));

        // Loopback SYN/SYN-ACK and loopback ping must not pollute aggregate RTT.
        let mut lo_syn = tcp_packet(true, false, false, false, true);
        lo_syn.local_addr = "127.0.0.1:40010".parse().unwrap();
        lo_syn.remote_addr = "127.0.0.1:8081".parse().unwrap();
        tracker.ingest_at(&lo_syn, t0);
        let mut lo_syn_ack = tcp_packet(true, true, false, false, false);
        lo_syn_ack.local_addr = lo_syn.local_addr;
        lo_syn_ack.remote_addr = lo_syn.remote_addr;
        tracker.ingest_at(&lo_syn_ack, t0 + Duration::from_millis(1));
        tracker.ingest_at(&loopback_echo_packet(9, 1, false), t0);
        tracker.ingest_at(
            &loopback_echo_packet(9, 1, true),
            t0 + Duration::from_millis(1),
        );

        let attempts = tracker.tcp_attempt_snapshot_at(t0 + Duration::from_secs(10));
        assert_eq!(attempts.total.completed, 0);
        assert_eq!(attempts.pending, 0);
        assert_eq!(tracker.network_event_counts().observed().count(), 0);
        assert!(tracker.take_average_rtt(60).is_none());

        // Loopback DNS stub traffic (e.g. systemd-resolved at 127.0.0.53:53)
        // stays visible in DNS analytics and still feeds passive attribution.
        let stub_client: SocketAddr = "127.0.0.1:53123".parse().unwrap();
        let stub_server: SocketAddr = "127.0.0.53:53".parse().unwrap();
        let mut stub_query = dns_packet(42, true, false, 0);
        stub_query.local_addr = stub_client;
        stub_query.remote_addr = stub_server;
        tracker.ingest_at(&stub_query, t0 + Duration::from_millis(10));

        let answered_ip: IpAddr = "203.0.113.80".parse().unwrap();
        let mut stub_reply = dns_answer_packet(42, "example.com", &[answered_ip]);
        stub_reply.local_addr = stub_client;
        stub_reply.remote_addr = stub_server;
        tracker.ingest_at(&stub_reply, t0 + Duration::from_millis(25));

        let dns_snapshot = tracker.dns_analytics_snapshot_at(t0 + Duration::from_millis(25));
        assert_eq!(dns_snapshot.lookups, 1);
        assert_eq!(dns_snapshot.answered, 1);
        assert!(
            tracker.take_average_rtt(60).is_none(),
            "loopback DNS latency should stay in dns_analytics without polluting aggregate RTT"
        );

        let ext = tracker.ingest_at(&plain_udp_packet(), t0 + Duration::from_millis(30));
        assert_eq!(
            tracker
                .connections()
                .get(&ext.key)
                .and_then(|conn| conn.attributed_hostname.as_ref().map(|a| a.name.clone())),
            Some("example.com".to_string())
        );

        // Non-loopback health signals still record normally.
        tracker.ingest_at(&tcp_packet(true, false, false, false, true), t0);
        let mut remote_rst = tcp_packet(false, true, false, true, false);
        remote_rst.tcp_header.as_mut().unwrap().ack = 1_001;
        tracker.ingest_at(&remote_rst, t0 + Duration::from_millis(20));
        let attempts = tracker.tcp_attempt_snapshot_at(t0 + Duration::from_secs(1));
        assert_eq!(attempts.total.reset, 1);
        assert_eq!(
            tracker
                .network_event_counts()
                .get(NetworkEventKind::TcpReset)
                .received,
            1
        );
    }
}
