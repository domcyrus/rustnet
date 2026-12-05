//! Plain data shared across the `app` module: configuration, output handles,
//! statistics, process-detection status, and per-connection rate history.
//! Sandbox status is `rustnet_sandbox::SandboxReport`.

use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::network::types::{
    Connection, GraphScroll, Protocol, WindowedScale, half_window_samples,
};

/// Process detection status information for UI display
#[derive(Debug, Clone, Default)]
pub struct ProcessDetectionStatus {
    /// The active detection method (e.g., "eBPF + procfs", "pktap", "lsof")
    pub method: String,
    /// Whether the detection is degraded from optimal
    pub is_degraded: bool,
    /// Human-readable reason for degradation (if any)
    pub degradation_reason: Option<String>,
    /// What feature is unavailable (e.g., "eBPF", "PKTAP")
    pub unavailable_feature: Option<String>,
}

impl ProcessDetectionStatus {
    /// Create a new status with just a method (no degradation)
    pub fn with_method(method: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            is_degraded: false,
            degradation_reason: None,
            unavailable_feature: None,
        }
    }

    /// Create a new degraded status
    pub fn degraded(
        method: impl Into<String>,
        unavailable_feature: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            method: method.into(),
            is_degraded: true,
            degradation_reason: Some(reason.into()),
            unavailable_feature: Some(unavailable_feature.into()),
        }
    }
}

/// Application configuration
#[derive(Debug, Clone)]
pub struct Config {
    /// Network interface to capture from (None for default)
    pub interface: Option<String>,
    /// Filter localhost connections
    pub filter_localhost: bool,
    /// UI refresh interval in milliseconds
    pub refresh_interval: u64,
    /// Enable deep packet inspection
    pub enable_dpi: bool,
    /// Collect lifetime capture coverage, published once per processor batch.
    pub capture_accounting: bool,
    /// BPF filter for packet capture
    pub bpf_filter: Option<String>,
    /// JSON log file path for connection events
    pub json_log_file: Option<String>,
    /// PCAP export file path for Wireshark analysis
    pub pcap_export_file: Option<String>,
    /// Annotated PCAPNG export file path for Wireshark analysis
    pub pcapng_export_file: Option<String>,
    /// Enable reverse DNS resolution for IP addresses
    pub resolve_dns: bool,
    /// Show PTR lookup connections in UI (when DNS resolution is enabled)
    pub show_ptr_lookups: bool,
    /// Path to GeoLite2-Country.mmdb database (None for auto-discovery)
    pub geoip_country_path: Option<String>,
    /// Path to GeoLite2-ASN.mmdb database (None for auto-discovery)
    pub geoip_asn_path: Option<String>,
    /// Path to GeoLite2-City.mmdb database (None for auto-discovery)
    pub geoip_city_path: Option<String>,
    /// Disable GeoIP lookups entirely
    pub disable_geoip: bool,
    /// Kubernetes pod/container attribution mode
    #[cfg(feature = "kubernetes")]
    pub kubernetes_mode: crate::network::kubernetes::KubernetesMode,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interface: None,
            filter_localhost: true,
            refresh_interval: 500,
            enable_dpi: true,
            capture_accounting: false,
            bpf_filter: None, // No filter by default to see all packets
            json_log_file: None,
            pcap_export_file: None,
            pcapng_export_file: None,
            resolve_dns: true,
            show_ptr_lookups: false,
            geoip_country_path: None,
            geoip_asn_path: None,
            geoip_city_path: None,
            disable_geoip: false,
            #[cfg(feature = "kubernetes")]
            kubernetes_mode: crate::network::kubernetes::KubernetesMode::default(),
        }
    }
}

#[derive(Default)]
pub struct AppOutputHandles {
    pub json_log: Option<File>,
    pub pcap_sidecar: Option<File>,
    pub pcapng_export: Option<File>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ConnectionCounts {
    pub tcp: usize,
    pub udp: usize,
    pub active: usize,
    pub historic: usize,
    pub processes: usize,
    pub tcp_retransmits: u64,
    pub tcp_out_of_order: u64,
    pub tcp_fast_retransmits: u64,
    pub tcp_flows_with_analytics: usize,
}

impl ConnectionCounts {
    pub(crate) fn from_connections<'a>(
        connections: impl IntoIterator<Item = &'a Connection>,
    ) -> Self {
        let mut counts = Self::default();
        let mut processes: HashSet<&str> = HashSet::new();

        for connection in connections {
            if let Some(analytics) = &connection.tcp_analytics {
                counts.tcp_retransmits += analytics.retransmit_count;
                counts.tcp_out_of_order += analytics.out_of_order_count;
                counts.tcp_fast_retransmits += analytics.fast_retransmit_count;
                counts.tcp_flows_with_analytics += 1;
            }

            if connection.is_historic {
                counts.historic += 1;
                continue;
            }

            counts.active += 1;
            match connection.protocol {
                Protocol::Tcp => counts.tcp += 1,
                Protocol::Udp => counts.udp += 1,
                _ => {}
            }
            processes.insert(crate::network::process_activity::process_group_label(
                connection,
            ));
        }

        counts.processes = processes.len();
        counts
    }
}

/// Lifetime capture coverage, all measured in original captured frame bytes.
/// Attribution records ownership at packet processing time, without later revision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct CaptureAccounting {
    pub captured: u64,
    pub tracked_received: u64,
    pub tracked_sent: u64,
    pub attributed_received: u64,
    pub attributed_sent: u64,
}

impl CaptureAccounting {
    pub(super) fn record_tracked(&mut self, bytes: u64, outgoing: bool, attributed: bool) {
        if outgoing {
            self.tracked_sent += bytes;
            if attributed {
                self.attributed_sent += bytes;
            }
        } else {
            self.tracked_received += bytes;
            if attributed {
                self.attributed_received += bytes;
            }
        }
    }
}

/// Application statistics
#[derive(Debug)]
pub struct AppStats {
    capture_accounting: Option<Mutex<CaptureAccounting>>,
    /// Packets delivered by the capture backend since startup, before queue
    /// drops, attribution gating, parsing, or connection tracking.
    pub packets_captured: AtomicU64,
    /// Sum of libpcap's original packet lengths, before snaplen truncation.
    /// Includes the backend's link-layer headers, not physical wire overhead.
    pub bytes_captured: AtomicU64,
    pub packets_processed: AtomicU64,
    /// Packets rejected by the bounded capture-to-processor queue.
    pub packets_dropped: AtomicU64,
    /// Packets libpcap reports dropping because its capture buffer was full.
    pub capture_packets_dropped: AtomicU64,
    /// Packets libpcap reports dropping at the network interface or driver.
    pub interface_packets_dropped: AtomicU64,
    /// Windows packets captured before ETW attribution became active. Raw
    /// exports retain them, but connection tracking intentionally skips them.
    pub pre_attribution_packets: AtomicU64,
    pub connections_tracked: AtomicU64,
    pub total_connections_created: AtomicU64,
    pub total_connections_archived: AtomicU64,
    pub last_update: RwLock<Instant>,
    // TCP analytics totals (since program start)
    pub total_tcp_retransmits: AtomicU64,
    pub total_tcp_out_of_order: AtomicU64,
    pub total_tcp_fast_retransmits: AtomicU64,
    pub pcap_records_written: AtomicU64,
    pub pcap_export_errors: AtomicU64,
    pub pcapng_records_queued: AtomicU64,
    pub pcapng_records_written: AtomicU64,
    pub pcapng_records_annotated: AtomicU64,
    pub pcapng_records_unannotated: AtomicU64,
    pub pcapng_records_dropped: AtomicU64,
    pub pcapng_export_errors: AtomicU64,
    /// Monotonic export failures used for the final process result. Unlike the
    /// visible session counters, this is intentionally not cleared by the UI.
    output_errors_total: AtomicU64,
}

impl Default for AppStats {
    fn default() -> Self {
        Self {
            capture_accounting: None,
            packets_captured: AtomicU64::new(0),
            bytes_captured: AtomicU64::new(0),
            packets_processed: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            capture_packets_dropped: AtomicU64::new(0),
            interface_packets_dropped: AtomicU64::new(0),
            pre_attribution_packets: AtomicU64::new(0),
            connections_tracked: AtomicU64::new(0),
            total_connections_created: AtomicU64::new(0),
            total_connections_archived: AtomicU64::new(0),
            last_update: RwLock::new(Instant::now()),
            total_tcp_retransmits: AtomicU64::new(0),
            total_tcp_out_of_order: AtomicU64::new(0),
            total_tcp_fast_retransmits: AtomicU64::new(0),
            pcap_records_written: AtomicU64::new(0),
            pcap_export_errors: AtomicU64::new(0),
            pcapng_records_queued: AtomicU64::new(0),
            pcapng_records_written: AtomicU64::new(0),
            pcapng_records_annotated: AtomicU64::new(0),
            pcapng_records_unannotated: AtomicU64::new(0),
            pcapng_records_dropped: AtomicU64::new(0),
            pcapng_export_errors: AtomicU64::new(0),
            output_errors_total: AtomicU64::new(0),
        }
    }
}

impl AppStats {
    pub(super) fn with_capture_accounting(enabled: bool) -> Self {
        Self {
            capture_accounting: enabled.then(Mutex::default),
            ..Self::default()
        }
    }

    pub(super) fn capture_accounting_enabled(&self) -> bool {
        self.capture_accounting.is_some()
    }

    pub fn capture_accounting(&self) -> Option<CaptureAccounting> {
        let totals = self
            .capture_accounting
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Capture increments this existing lifetime counter before queueing each
        // packet. Read it after locking the published tracked totals so a
        // snapshot cannot report more tracked bytes than captured bytes.
        Some(CaptureAccounting {
            captured: self.bytes_captured.load(Ordering::Relaxed),
            ..*totals
        })
    }

    pub(super) fn publish_capture_accounting(&self, batch: CaptureAccounting) {
        let Some(accounting) = &self.capture_accounting else {
            return;
        };
        let mut totals = accounting.lock().unwrap_or_else(|e| e.into_inner());
        totals.tracked_received += batch.tracked_received;
        totals.tracked_sent += batch.tracked_sent;
        totals.attributed_received += batch.attributed_received;
        totals.attributed_sent += batch.attributed_sent;
    }

    /// Session counters cleared by the UI, in declaration order. Lifetime
    /// capture totals and output failures are deliberately excluded.
    fn counters(&self) -> [&AtomicU64; 19] {
        [
            &self.packets_processed,
            &self.packets_dropped,
            &self.capture_packets_dropped,
            &self.interface_packets_dropped,
            &self.pre_attribution_packets,
            &self.connections_tracked,
            &self.total_connections_created,
            &self.total_connections_archived,
            &self.total_tcp_retransmits,
            &self.total_tcp_out_of_order,
            &self.total_tcp_fast_retransmits,
            &self.pcap_records_written,
            &self.pcap_export_errors,
            &self.pcapng_records_queued,
            &self.pcapng_records_written,
            &self.pcapng_records_annotated,
            &self.pcapng_records_unannotated,
            &self.pcapng_records_dropped,
            &self.pcapng_export_errors,
        ]
    }

    /// Reset session counters, preserving lifetime totals and the timestamp.
    pub(crate) fn reset_counters(&self) {
        for counter in self.counters() {
            counter.store(0, Ordering::Relaxed);
        }
    }

    /// Copy of the current counter values and last-update timestamp.
    pub(crate) fn snapshot(&self) -> AppStats {
        let snapshot = AppStats {
            capture_accounting: self.capture_accounting().map(Mutex::new),
            packets_captured: AtomicU64::new(self.packets_captured.load(Ordering::Relaxed)),
            bytes_captured: AtomicU64::new(self.bytes_captured.load(Ordering::Relaxed)),
            last_update: RwLock::new(*self.last_update.read().unwrap()),
            ..AppStats::default()
        };
        for (dst, src) in snapshot.counters().into_iter().zip(self.counters()) {
            dst.store(src.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        snapshot
    }

    pub(super) fn record_pcap_export_error(&self) {
        self.pcap_export_errors.fetch_add(1, Ordering::Relaxed);
        self.output_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_pcapng_export_error(&self) {
        self.pcapng_export_errors.fetch_add(1, Ordering::Relaxed);
        self.output_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn output_errors_total(&self) -> u64 {
        self.output_errors_total.load(Ordering::Relaxed)
    }
}

/// Slack before the previous sample's wall clock when classifying a newly
/// observed flow as born during the current interval (capture batches can
/// delay committing kernel-timestamped packets by ~100 ms).
const CONN_RATE_BIRTH_SLACK: Duration = Duration::from_millis(250);

/// Ring buffers of per-connection RX/TX rates (bytes/sec), capped at
/// the same 60-second window as [`TrafficHistory`](crate::network::types::TrafficHistory).
#[derive(Debug, Clone, Default)]
pub(super) struct ConnRateHistory {
    pub(super) rx: VecDeque<u64>,
    pub(super) tx: VecDeque<u64>,
    pub(super) timestamps: VecDeque<Instant>,
    pub(super) sample_count: u64,
    pub(super) scroll: GraphScroll,
    pub(super) rx_scale: WindowedScale,
    pub(super) tx_scale: WindowedScale,
    generation: Option<SystemTime>,
    last_bytes_received: u64,
    last_bytes_sent: u64,
    last_sampled_at: Option<Instant>,
}

impl ConnRateHistory {
    /// Record one sample from a live connection's cumulative byte counters.
    ///
    /// Diffing `bytes_received` / `bytes_sent` directly preserves short
    /// sub-second exchanges (such as DNS queries or keepalive pings) that
    /// `RateTracker`'s 10-second sliding average zeroes out whenever all
    /// packets in the window span `< 1s`.
    pub(super) fn observe_counters(
        &mut self,
        conn: &Connection,
        now: Instant,
        previous_sample: Option<(Instant, SystemTime)>,
        cap: usize,
    ) {
        if self.generation != Some(conn.created_at) {
            *self = Self {
                generation: Some(conn.created_at),
                ..Self::default()
            };
        }
        let (rx, tx) = match self.last_sampled_at {
            Some(prev_at) => {
                let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                let rx_delta = conn.bytes_received.saturating_sub(self.last_bytes_received);
                let tx_delta = conn.bytes_sent.saturating_sub(self.last_bytes_sent);
                (
                    super::per_second_rate(rx_delta, elapsed, 1.0),
                    super::per_second_rate(tx_delta, elapsed, 1.0),
                )
            }
            None => {
                let born_this_interval = previous_sample.is_some_and(|(_, wall_last)| {
                    let cutoff = wall_last
                        .checked_sub(CONN_RATE_BIRTH_SLACK)
                        .unwrap_or(SystemTime::UNIX_EPOCH);
                    conn.created_at > cutoff
                });
                if born_this_interval && let Some((prev_instant, _)) = previous_sample {
                    let elapsed = now.saturating_duration_since(prev_instant).as_secs_f64();
                    (
                        super::per_second_rate(conn.bytes_received, elapsed, 1.0),
                        super::per_second_rate(conn.bytes_sent, elapsed, 1.0),
                    )
                } else {
                    (0, 0)
                }
            }
        };
        self.last_bytes_received = conn.bytes_received;
        self.last_bytes_sent = conn.bytes_sent;
        self.last_sampled_at = Some(now);
        self.push_at(now, rx, tx, cap);
    }

    pub(super) fn was_sampled_at(&self, now: Instant) -> bool {
        self.last_sampled_at == Some(now)
    }

    /// Push one sample for the connection generation stamped `created_at`.
    /// Live connection keys are tuple-only, so a replacement generation reuses
    /// its predecessor's map entry; a new generation resets the rings (and
    /// the sticky graph scales) instead of inheriting the old connection's
    /// graph and ceiling.
    #[cfg(test)]
    pub(super) fn push_for_generation(
        &mut self,
        created_at: SystemTime,
        rx: u64,
        tx: u64,
        cap: usize,
    ) {
        self.push_for_generation_at(created_at, Instant::now(), rx, tx, cap);
    }

    #[cfg(test)]
    pub(super) fn push_for_generation_at(
        &mut self,
        created_at: SystemTime,
        now: Instant,
        rx: u64,
        tx: u64,
        cap: usize,
    ) {
        if self.generation != Some(created_at) {
            *self = Self {
                generation: Some(created_at),
                ..Self::default()
            };
        }
        self.push_at(now, rx, tx, cap);
    }

    #[cfg(test)]
    pub(super) fn push(&mut self, rx: u64, tx: u64, cap: usize) {
        self.push_at(Instant::now(), rx, tx, cap);
    }

    fn push_at(&mut self, now: Instant, rx: u64, tx: u64, cap: usize) {
        if self.rx.len() >= cap {
            self.rx.pop_front();
        }
        if self.tx.len() >= cap {
            self.tx.pop_front();
        }
        if self.timestamps.len() >= cap {
            self.timestamps.pop_front();
        }
        self.scroll.record_at(now);
        self.timestamps.push_back(now);
        self.rx.push_back(rx);
        self.tx.push_back(tx);
        self.sample_count = self.sample_count.saturating_add(1);
        let half = half_window_samples(cap);
        let peak_in = |ring: &VecDeque<u64>, window: usize| {
            ring.iter()
                .skip(ring.len().saturating_sub(window))
                .copied()
                .max()
                .unwrap_or(0)
        };
        self.rx_scale
            .update_peaks_at(peak_in(&self.rx, cap), peak_in(&self.rx, half), now);
        self.tx_scale
            .update_peaks_at(peak_in(&self.tx, cap), peak_in(&self.tx, half), now);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ConnRateHistorySnapshot {
    pub(crate) scroll_fraction: f64,
    pub(crate) sample_count: u64,
    pub(crate) rx: Vec<u64>,
    pub(crate) tx: Vec<u64>,
    pub(crate) recent_average: Option<(f64, f64)>,
    pub(super) rx_graph_ceiling: f64,
    pub(super) tx_graph_ceiling: f64,
    pub(super) rx_graph_ceiling_half: f64,
    pub(super) tx_graph_ceiling_half: f64,
}

impl ConnRateHistorySnapshot {
    pub(crate) fn ceilings_for_window(&self, window: usize, capacity: usize) -> (f64, f64) {
        if window <= half_window_samples(capacity) {
            (self.rx_graph_ceiling_half, self.tx_graph_ceiling_half)
        } else {
            (self.rx_graph_ceiling, self.tx_graph_ceiling)
        }
    }
}

#[cfg(test)]
mod conn_rate_history_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn display_history_preserves_a_burst_without_rewriting_previous_samples() {
        let mut history = ConnRateHistory::default();
        for rx in [0, 0, 9000, 0, 0, 0] {
            history.push(rx, 0, 6);
        }
        assert_eq!(history.rx, [0, 0, 9000, 0, 0, 0]);
        let before = history.rx.clone();
        history.push(0, 0, 6);
        assert_eq!(
            history.rx.iter().take(5).copied().collect::<Vec<_>>(),
            before.iter().skip(1).copied().collect::<Vec<_>>()
        );
        assert_eq!(history.timestamps.len(), history.rx.len());
    }

    /// Live connection keys are tuple-only, so a replacement generation lands
    /// on its predecessor's map entry; it must start with a fresh graph
    /// instead of inheriting the old connection's history.
    #[test]
    fn replacement_generation_starts_with_fresh_rate_history() {
        let mut history = ConnRateHistory::default();
        let first_generation = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        history.push_for_generation(first_generation, 1_000_000, 2_000_000, 10);
        history.push_for_generation(first_generation, 1_000_000, 2_000_000, 10);
        assert_eq!(history.rx.len(), 2);

        let second_generation = first_generation + Duration::from_secs(5);
        history.push_for_generation(second_generation, 10, 20, 10);
        assert_eq!(history.rx, [10]);
        assert_eq!(history.tx, [20]);
    }

    #[test]
    fn observe_counters_captures_subsecond_bursts_and_baselines_existing_flows() {
        let mut history = ConnRateHistory::default();
        let mut conn = crate::test_support::local_tcp(43000, "codex");
        let start = Instant::now();
        let wall = SystemTime::now();
        conn.created_at = wall - Duration::from_secs(30);
        conn.bytes_received = 1_000;
        conn.bytes_sent = 1_000;

        // First observation of an existing flow establishes a baseline (0 B/s).
        history.observe_counters(&conn, start, None, 10);
        assert_eq!(history.rx, [0]);
        assert_eq!(history.tx, [0]);

        // A quick keepalive exchange (208 B each way within one 500 ms interval)
        // produces a real rate spike instead of flattening to zero.
        conn.bytes_received += 208;
        conn.bytes_sent += 208;
        let t1 = start + Duration::from_millis(500);
        history.observe_counters(&conn, t1, Some((start, wall)), 10);
        assert_eq!(history.rx, [0, 416]);
        assert_eq!(history.tx, [0, 416]);

        // Next idle interval decays cleanly to 0 while keeping the spike in history.
        let t2 = start + Duration::from_millis(1000);
        history.observe_counters(&conn, t2, Some((t1, wall + Duration::from_millis(500))), 10);
        assert_eq!(history.rx, [0, 416, 0]);
        assert_eq!(history.tx, [0, 416, 0]);
    }

    #[test]
    fn observe_counters_counts_initial_exchange_for_newly_born_flow() {
        let mut history = ConnRateHistory::default();
        let start = Instant::now();
        let wall = SystemTime::now();
        let mut conn = crate::test_support::local_tcp(43001, "resolver");
        conn.created_at = wall + Duration::from_millis(200);
        conn.bytes_received = 256;
        conn.bytes_sent = 64;

        let t1 = start + Duration::from_millis(500);
        history.observe_counters(&conn, t1, Some((start, wall)), 10);
        assert_eq!(history.rx, [512]);
        assert_eq!(history.tx, [128]);
    }
}

#[cfg(test)]
mod app_stats_tests {
    use super::*;

    #[test]
    fn capture_coverage_uses_frame_bytes_and_survives_connection_counter_resets() {
        let stats = AppStats::with_capture_accounting(true);
        stats.bytes_captured.store(1000, Ordering::Relaxed);
        let mut batch = CaptureAccounting::default();
        batch.record_tracked(200, false, true);
        batch.record_tracked(300, true, false);
        batch.record_tracked(100, true, true);
        assert_eq!(stats.capture_accounting().unwrap().tracked_sent, 0);
        stats.publish_capture_accounting(batch);
        let copy = stats.snapshot();
        stats.reset_counters();
        stats.bytes_captured.fetch_add(50, Ordering::Relaxed);
        assert_eq!(
            stats.capture_accounting().unwrap(),
            CaptureAccounting {
                captured: 1050,
                tracked_received: 200,
                tracked_sent: 400,
                attributed_received: 200,
                attributed_sent: 100,
            }
        );
        assert_eq!(copy.capture_accounting().unwrap().captured, 1000);
    }

    #[test]
    fn capture_accounting_is_unavailable_by_default() {
        let stats = AppStats::default();
        stats.bytes_captured.store(1000, Ordering::Relaxed);
        stats.publish_capture_accounting(CaptureAccounting {
            tracked_sent: 100,
            ..CaptureAccounting::default()
        });
        assert_eq!(stats.capture_accounting(), None);
        assert_eq!(stats.snapshot().capture_accounting(), None);
    }

    #[test]
    fn snapshots_all_counters_and_resets_only_session_counters() {
        let stats = AppStats::default();
        stats.packets_captured.store(42, Ordering::Relaxed);
        stats.bytes_captured.store(63_000, Ordering::Relaxed);
        for (index, counter) in stats.counters().into_iter().enumerate() {
            counter.store(index as u64 + 1, Ordering::Relaxed);
        }

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.packets_captured.load(Ordering::Relaxed), 42);
        assert_eq!(snapshot.bytes_captured.load(Ordering::Relaxed), 63_000);
        for (index, counter) in snapshot.counters().into_iter().enumerate() {
            assert_eq!(counter.load(Ordering::Relaxed), index as u64 + 1);
        }

        stats.reset_counters();
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.packets_captured.load(Ordering::Relaxed), 42);
        assert_eq!(snapshot.bytes_captured.load(Ordering::Relaxed), 63_000);
        for counter in stats.counters() {
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn clearing_visible_counters_preserves_lifetime_output_failures() {
        let stats = AppStats::default();
        stats.record_pcap_export_error();
        stats.record_pcapng_export_error();

        stats.reset_counters();

        assert_eq!(stats.pcap_export_errors.load(Ordering::Relaxed), 0);
        assert_eq!(stats.pcapng_export_errors.load(Ordering::Relaxed), 0);
        assert_eq!(stats.output_errors_total(), 2);
    }
}
