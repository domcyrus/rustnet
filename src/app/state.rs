//! The [`App`] orchestrator: construction, the privileged/worker startup
//! phases, UI accessors, clearing, and shutdown.

use anyhow::Result;
use crossbeam::channel::Receiver;
use dashmap::DashMap;
use log::{info, warn};
use rustnet_host::SocketSnapshot;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime};

#[cfg(test)]
use crate::network::parser::ParsedPacket;
use crate::network::{
    capture::CapturedPacket,
    dns::DnsResolver,
    dns_analytics::DnsAnalyticsSnapshot,
    findings::{FindingsInput, FindingsReport, evaluate_findings},
    geoip::{GeoIpConfig, GeoIpResolver},
    interface_stats::{
        InterfaceErrorCounts, InterfaceRates, InterfaceStats, InterfaceTrafficWindow,
    },
    neighbors::{NeighborChange, NeighborEntry},
    oui::OuiLookup,
    process_activity::{ProcessActivitySnapshot, ProcessActivityTracker},
    services::ServiceLookup,
    tcp_attempts::TcpAttemptSnapshot,
    time_window::TimeWindow,
    tracker::{ConnectionTracker, TrackerConfig},
    types::{
        ApplicationProtocol, Connection, DnsQueryType, NetworkEventSnapshot, Protocol,
        TrafficHistory,
    },
};
use rustnet_core::network::filter::ConnectionFilter;

use super::capture::{CaptureStatus, PreparedCapture};
use super::enrichment::PreparedProcessEnrichment;
use super::logging::{JsonLineWriter, log_pcap_connection};
#[cfg(test)]
use super::output::precreate_private_file;
use super::runtime::{InitStatus, RuntimeSupervisor, StopReport, WorkerStartupPermit};
use super::sampling::build_connection_snapshot;
use super::types::{
    AppOutputHandles, AppStats, Config, ConnRateHistory, ConnRateHistorySnapshot, ConnectionCounts,
    ProcessDetectionStatus,
};
use super::{STARTUP_SPLASH_DURATION, TRAFFIC_HISTORY_CAPACITY};
use rustnet_sandbox::{SandboxConfig, SandboxMode, SandboxReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppLifecycle {
    Created,
    Prepared,
    Sandboxed,
    WorkersStarted,
    Failed,
    Stopping,
    Stopped,
}

pub(super) fn is_ptr_lookup(connection: &Connection) -> bool {
    matches!(
        connection.dpi_info.as_ref().map(|dpi| &dpi.application),
        Some(ApplicationProtocol::Dns(dns_info))
            if dns_info.query_type == Some(DnsQueryType::PTR)
    )
}

/// Evidence used by both the detailed Findings view and the headless report.
pub(crate) struct FindingsEvidence {
    pub tcp: Arc<TcpAttemptSnapshot>,
    pub events: NetworkEventSnapshot,
    pub interfaces: HashMap<String, InterfaceErrorCounts>,
    pub interfaces_since_clear: bool,
    pub dns: DnsAnalyticsSnapshot,
    pub capture_error: Option<String>,
    pub queue: u64,
    pub capture: u64,
    pub iface: u64,
    neighbors: Vec<NeighborChange>,
    window: TimeWindow,
}

impl FindingsEvidence {
    pub(crate) fn report(&self, connections: &[Connection]) -> FindingsReport {
        evaluate_findings(&FindingsInput {
            connections,
            tcp_attempts: &self.tcp,
            network_events: &self.events,
            dns: &self.dns,
            interfaces: &self.interfaces,
            interfaces_since_clear: self.interfaces_since_clear,
            neighbor_changes: &self.neighbors,
            window: self.window,
            capture_error: self.capture_error.as_deref(),
            capture_drops: self.capture,
            interface_drops: self.iface,
            queue_drops: self.queue,
        })
    }
}

/// Main application state
pub struct App {
    /// Configuration
    pub(super) config: Config,

    /// Enforces the one-shot privileged, sandbox, and worker startup phases.
    lifecycle: Mutex<AppLifecycle>,

    /// Control flag for graceful shutdown
    pub(super) should_stop: Arc<AtomicBool>,

    /// Owns every application worker and coordinates idempotent shutdown.
    pub(super) runtime: RuntimeSupervisor,

    /// Live connection tracker (active + historic tables, RTT, QUIC coalescing,
    /// and lifecycle cleanup). Shared with background threads. This is the same
    /// `rustnet_core::network::tracker::ConnectionTracker` headless tools use,
    /// the single source of truth for connection state.
    pub(super) tracker: Arc<ConnectionTracker>,

    /// Current connections snapshot for UI
    pub(super) connections_snapshot: Arc<RwLock<Vec<Connection>>>,

    /// Bumped by the snapshot thread after each snapshot write. Lets the UI
    /// loop skip re-cloning and re-sorting an unchanged snapshot (the
    /// snapshot refreshes every `refresh_interval` ms, the UI ticks every
    /// 200ms; without this, most ticks redo identical work).
    pub(super) snapshot_generation: Arc<AtomicU64>,

    /// Whether to include historic connections in the snapshot
    pub(super) show_historic: Arc<AtomicBool>,

    /// Service name lookup
    pub(super) service_lookup: Arc<ServiceLookup>,

    /// OUI vendor lookup for MAC addresses
    pub(super) oui_lookup: Option<Arc<OuiLookup>>,

    /// Application statistics
    pub(super) stats: Arc<AppStats>,

    /// Loading state
    pub(super) is_loading: Arc<AtomicBool>,

    /// Current network interface name
    pub(super) current_interface: Arc<RwLock<Option<String>>>,

    /// Data link type for packet parsing (needed for PKTAP detection)
    pub(super) linktype: Arc<RwLock<Option<i32>>>,

    /// Packet-capture lifecycle state. Runtime failures are retained so the
    /// TUI does not look healthy after its capture thread has exited.
    pub(super) capture_status: Arc<RwLock<CaptureStatus>>,

    /// Whether PKTAP is active (macOS only) - used to disable process enrichment
    pub(super) pktap_active: Arc<AtomicBool>,

    /// Current process detection status (method and degradation info)
    pub(super) process_detection_status: Arc<RwLock<ProcessDetectionStatus>>,

    /// Latest operating-system socket table, independent of captured packets.
    pub(super) socket_snapshot: Arc<RwLock<SocketSnapshot>>,

    /// Interface statistics (cumulative totals)
    pub(super) interface_stats: Arc<DashMap<String, InterfaceStats>>,

    /// Interface rates (per-second rates)
    pub(super) interface_rates: Arc<RwLock<HashMap<String, InterfaceRates>>>,

    /// Traffic transferred over the latest rolling 60-second interface window.
    pub(super) interface_traffic_windows: Arc<DashMap<String, InterfaceTrafficWindow>>,

    /// Observed error increments, with independent OS lifetime totals.
    pub(super) interface_errors: Arc<Mutex<crate::network::interface_stats::InterfaceErrorTracker>>,

    /// Cumulative interface samples backing the rolling traffic windows.
    /// Shared with the clear path so both sides of Activity coverage reset
    /// atomically instead of the polling thread restoring pre-clear samples.
    pub(super) interface_traffic_history: Arc<Mutex<HashMap<String, VecDeque<InterfaceStats>>>>,

    /// Traffic history for graph visualization
    pub(super) traffic_history: Arc<RwLock<TrafficHistory>>,

    /// Per-connection RX/TX rate history (bytes/sec, oldest→newest),
    /// keyed by `Connection::key()`. Sampled by the traffic-history
    /// thread on the same 500ms cadence as `traffic_history`, so the
    /// Details tab can draw per-connection waves that scroll in sync
    /// with the aggregate graphs. Entries for vanished connections are
    /// dropped each sample.
    pub(super) conn_rate_history: Arc<RwLock<HashMap<String, ConnRateHistory>>>,

    /// Process traffic derived from active and bounded historic connections.
    pub(super) process_activity: Arc<RwLock<ProcessActivityTracker>>,

    /// DNS resolver for reverse DNS lookups
    pub(super) dns_resolver: Option<Arc<DnsResolver>>,

    /// GeoIP resolver for location/ASN lookups
    pub(super) geoip_resolver: Option<Arc<GeoIpResolver>>,

    /// Receiver half of the packet channel, stashed between synchronous
    /// privileged setup in `start` and the post-sandbox worker phase in
    /// `start_workers`. Taken by `start_workers`.
    pub(super) packet_rx: Option<Receiver<Vec<CapturedPacket>>>,

    /// Capture handle and packet sender opened synchronously during privileged
    /// startup. Moved into the capture worker only after sandboxing.
    pub(super) prepared_capture: Option<PreparedCapture>,

    /// Process-attribution backend initialized synchronously during privileged
    /// startup. Moved into its worker only after sandboxing.
    pub(super) prepared_process_enrichment: Option<PreparedProcessEnrichment>,

    /// JSONL outputs opened before sandboxing and uid drop. Worker threads
    /// share these handles so they never need to traverse the configured path
    /// after privileges have been reduced.
    pub(super) json_log_file: Option<Arc<JsonLineWriter>>,
    pub(super) pcap_sidecar_file: Option<Arc<JsonLineWriter>>,

    /// Securely pre-opened classic PCAP destination. Capture preparation wraps
    /// this descriptor directly without reopening its configured pathname.
    pub(super) pcap_export_file: Option<File>,

    /// Securely pre-opened PCAPNG output file. Held until post-sandbox worker
    /// startup so the writer uses the retained descriptor without path access.
    pub(super) pcapng_export_file: Option<File>,

    /// Sandbox status (Linux Landlock / macOS Seatbelt / Windows restricted token)
    pub(super) sandbox_info: Arc<RwLock<SandboxReport>>,
}

/// Build the GeoIP resolver from explicit database paths when any are
/// configured, otherwise by auto-discovery. Returns `None` when GeoIP is
/// disabled or no database could be opened; a miss at explicitly configured
/// paths is logged as a warning, an auto-discovery miss as info.
fn build_geoip_resolver(config: &Config) -> Option<Arc<GeoIpResolver>> {
    if config.disable_geoip {
        info!("GeoIP resolution disabled by configuration");
        return None;
    }
    let explicit = config.geoip_country_path.is_some()
        || config.geoip_asn_path.is_some()
        || config.geoip_city_path.is_some();
    let resolver = GeoIpResolver::new(GeoIpConfig::from_paths(
        config.geoip_country_path.as_deref(),
        config.geoip_asn_path.as_deref(),
        config.geoip_city_path.as_deref(),
    ));
    if resolver.is_available() {
        let (has_country, has_asn, has_city) = resolver.get_status();
        info!(
            "GeoIP resolution enabled - Country: {}, ASN: {}, City: {}",
            has_country, has_asn, has_city
        );
        Some(Arc::new(resolver))
    } else if explicit {
        warn!("GeoIP databases not found at specified paths - location display disabled");
        None
    } else {
        info!("GeoIP databases not found - location display disabled");
        None
    }
}

impl App {
    /// Create a test application with default output handles.
    #[cfg(test)]
    pub(crate) fn new(config: Config) -> Result<Self> {
        let pcap_export_file = config
            .pcap_export_file
            .as_deref()
            .map(precreate_private_file)
            .transpose()
            .map_err(|error| anyhow::anyhow!("failed to open PCAP output: {error}"))?;
        Self::new_with_preopened_pcap(config, AppOutputHandles::default(), pcap_export_file)
    }

    /// Construct an application using a classic-PCAP descriptor opened during
    /// the caller's privileged, pre-sandbox phase.
    pub fn new_with_preopened_pcap(
        config: Config,
        mut output_handles: AppOutputHandles,
        pcap_export_file: Option<File>,
    ) -> Result<Self> {
        if config.json_log_file.is_some() != output_handles.json_log.is_some() {
            anyhow::bail!("JSON logging requires exactly one matching pre-opened output handle");
        }
        if config.pcap_export_file.is_some() != output_handles.pcap_sidecar.is_some() {
            anyhow::bail!(
                "PCAP export requires exactly one matching pre-opened sidecar output handle"
            );
        }
        if config.pcap_export_file.is_some() != pcap_export_file.is_some() {
            anyhow::bail!("PCAP export requires exactly one matching pre-opened output handle");
        }
        if config.pcapng_export_file.is_some() != output_handles.pcapng_export.is_some() {
            anyhow::bail!("PCAPNG export requires exactly one matching pre-opened output handle");
        }

        let json_log_file = output_handles.json_log.take().map(|file| {
            Arc::new(JsonLineWriter::new(
                file,
                config.json_log_file.clone().unwrap_or_default(),
            ))
        });
        let pcap_sidecar_file = output_handles.pcap_sidecar.take().map(|file| {
            Arc::new(JsonLineWriter::new(
                file,
                config
                    .pcap_export_file
                    .as_ref()
                    .map(|path| format!("{path}.connections.jsonl"))
                    .unwrap_or_default(),
            ))
        });

        let service_lookup = ServiceLookup::from_embedded().unwrap_or_else(|e| {
            warn!("Failed to load embedded services: {}, using defaults", e);
            ServiceLookup::with_defaults()
        });

        let oui_lookup = match OuiLookup::from_embedded() {
            Ok(oui) => Some(Arc::new(oui)),
            Err(e) => {
                warn!("Failed to load OUI vendor database: {}", e);
                None
            }
        };

        let dns_resolver = if config.resolve_dns {
            info!("DNS resolution enabled");
            Some(Arc::new(DnsResolver::with_defaults_deferred()))
        } else {
            None
        };

        let geoip_resolver = build_geoip_resolver(&config);

        let runtime = RuntimeSupervisor::new();
        let should_stop = runtime.stop_token();

        let stats = Arc::new(AppStats::with_capture_accounting(config.capture_accounting));
        let tracker = Arc::new(ConnectionTracker::with_config(TrackerConfig {
            ignore_localhost_health: config.filter_localhost,
            ..TrackerConfig::default()
        }));
        Ok(Self {
            config,
            lifecycle: Mutex::new(AppLifecycle::Created),
            should_stop,
            runtime,
            tracker,
            connections_snapshot: Arc::new(RwLock::new(Vec::new())),
            snapshot_generation: Arc::new(AtomicU64::new(0)),
            show_historic: Arc::new(AtomicBool::new(false)),
            service_lookup: Arc::new(service_lookup),
            oui_lookup,
            stats,
            is_loading: Arc::new(AtomicBool::new(true)),
            current_interface: Arc::new(RwLock::new(None)),
            linktype: Arc::new(RwLock::new(None)),
            capture_status: Arc::new(RwLock::new(CaptureStatus::default())),
            pktap_active: Arc::new(AtomicBool::new(false)),
            process_detection_status: Arc::new(RwLock::new(ProcessDetectionStatus::with_method(
                "initializing...",
            ))),
            socket_snapshot: Arc::new(RwLock::new(SocketSnapshot::default())),
            interface_stats: Arc::new(DashMap::new()),
            interface_rates: Arc::new(RwLock::new(HashMap::new())),
            interface_traffic_windows: Arc::new(DashMap::new()),
            interface_errors: Arc::new(Mutex::new(Default::default())),
            interface_traffic_history: Arc::new(Mutex::new(HashMap::new())),
            traffic_history: Arc::new(RwLock::new(TrafficHistory::new(TRAFFIC_HISTORY_CAPACITY))),
            conn_rate_history: Arc::new(RwLock::new(HashMap::new())),
            process_activity: Arc::new(RwLock::new(ProcessActivityTracker::new())),
            dns_resolver,
            geoip_resolver,
            packet_rx: None,
            prepared_capture: None,
            prepared_process_enrichment: None,
            json_log_file,
            pcap_sidecar_file,
            pcap_export_file,
            pcapng_export_file: output_handles.pcapng_export.take(),
            sandbox_info: Arc::new(RwLock::new(SandboxReport::default())),
        })
    }

    /// Perform privileged initialization: synchronously open the packet-capture
    /// handle and initialize process attribution, including eBPF loading. Both
    /// operations complete synchronously before the sandbox is applied.
    ///
    /// The DPI parser/worker threads are intentionally NOT started here: the
    /// caller must apply the sandbox and then call [`App::start_workers`]. On
    /// Linux the Landlock domain and dropped capabilities are per-thread and are
    /// only inherited by threads spawned *after* `restrict_self`, so spawning the
    /// parser threads in the worker phase is what places the untrusted-input DPI
    /// code inside the sandbox, even when rustnet runs as root.
    ///
    /// Returns the already-known typed process and capture statuses. Failures
    /// are not application errors here, allowing the TUI to retain its
    /// process-only or capture-only fallback while other frontends can enforce
    /// a stricter policy.
    pub fn start(&mut self) -> Result<(InitStatus, InitStatus)> {
        self.require_lifecycle(AppLifecycle::Created, "prepare the runtime")?;
        info!("Starting network monitor application");

        // Privileged init is synchronous, so no capture worker can survive
        // outside the sandbox while the caller waits for readiness.
        let capture_status = self.prepare_packet_capture_pipeline();

        let process_status = match self.prepare_process_enrichment() {
            Ok(prepared) => {
                self.prepared_process_enrichment = Some(prepared);
                InitStatus::Ready
            }
            Err(error) => {
                warn!("Process attribution initialization failed: {error}");
                InitStatus::Failed(error.to_string())
            }
        };

        self.transition_lifecycle(AppLifecycle::Created, AppLifecycle::Prepared);
        Ok((process_status, capture_status))
    }

    /// Start the worker threads: DNS, the DPI packet processors, enrichment,
    /// snapshot, cleanup, and the rate/stats/history collectors.
    ///
    /// Call this AFTER the sandbox has been applied on the main thread (see
    /// [`App::start`]); these threads then inherit the sandbox. Spawning the
    /// packet processors here rather than in `start` is what places the
    /// untrusted-input DPI parsers inside the Landlock domain on Linux.
    pub fn start_workers(&mut self, _sandbox_permit: WorkerStartupPermit) -> Result<()> {
        self.require_lifecycle(AppLifecycle::Sandboxed, "start workers")?;
        // Mark the phase before spawning anything. A partial spawn failure is
        // terminal and Drop will stop the workers already registered; retrying
        // would duplicate collectors and consume one-shot output handles.
        self.transition_lifecycle(AppLifecycle::Sandboxed, AppLifecycle::WorkersStarted);
        let tracker = Arc::clone(&self.tracker);

        if let Some(resolver) = &self.dns_resolver {
            resolver.start()?;
        }

        let pcapng_tx = self.start_pcapng_export_thread(tracker.clone())?;

        // Activate event-driven attribution before any buffered capture packet
        // can be consumed. On Windows the returned cutoff rejects packets that
        // predate ETW startup and therefore cannot be attributed reliably.
        let capture_not_before = if let Some(prepared) = self.prepared_process_enrichment.take() {
            self.start_process_enrichment_thread(tracker.clone(), prepared)?
        } else {
            None
        };

        if self.start_capture_thread(capture_not_before, pcapng_tx.clone())? {
            self.start_packet_processors(tracker.clone(), pcapng_tx)?;
        }

        self.start_geoip_enrichment_thread(tracker.clone())?;

        self.start_snapshot_provider(tracker.clone())?;

        self.start_cleanup_thread(tracker.clone())?;

        self.start_rate_refresh_thread(tracker)?;

        self.start_interface_stats_thread()?;

        self.start_traffic_history_thread()?;

        // Required capture and attribution initialization is already complete.
        // Keep the splash briefly so it reads as an intentional transition.
        let is_loading = Arc::clone(&self.is_loading);
        let shutdown = self.runtime.shutdown_signal();
        let handle = thread::Builder::new()
            .name("startup_flag".to_string())
            .spawn(move || {
                if !shutdown.wait_timeout(STARTUP_SPLASH_DURATION) {
                    is_loading.store(false, Ordering::Relaxed);
                }
            })
            .map_err(|error| anyhow::anyhow!("failed to spawn startup flag worker: {error}"))?;
        self.runtime.register_unmonitored(handle);

        Ok(())
    }

    pub fn get_connections(&self) -> Vec<Connection> {
        self.get_filtered_connections("")
    }

    /// Generation of the current snapshot; bumped on every snapshot rebuild.
    /// The UI loop compares this against the last generation it consumed to
    /// skip re-cloning and re-sorting unchanged data.
    pub fn snapshot_generation(&self) -> u64 {
        self.snapshot_generation.load(Ordering::Acquire)
    }

    /// Polling cadence for consumers of the published connection snapshot.
    pub(crate) fn snapshot_refresh_interval(&self) -> Duration {
        Duration::from_millis(self.config.refresh_interval)
    }

    /// Count the unfiltered UI snapshot without cloning connection records.
    pub(crate) fn get_connection_counts(&self) -> ConnectionCounts {
        let hide_ptr_lookups = self.hide_ptr_lookups();
        let snapshot = self.connections_snapshot.read().unwrap();
        ConnectionCounts::from_connections(
            snapshot
                .iter()
                .filter(|connection| !hide_ptr_lookups || !is_ptr_lookup(connection)),
        )
    }

    pub fn get_filtered_connections(&self, filter_query: &str) -> Vec<Connection> {
        let snapshot = self.connections_snapshot.read().unwrap();
        self.clone_filtered_connections(&snapshot, filter_query)
    }

    /// Clone a filtered snapshot together with the generation that published
    /// it. Writers update both while holding the snapshot lock, so headless
    /// records cannot pair one generation number with another generation's
    /// connection data.
    pub(crate) fn get_filtered_connections_with_generation(
        &self,
        filter_query: &str,
    ) -> (u64, Vec<Connection>) {
        let snapshot = self.connections_snapshot.read().unwrap();
        let connections = self.clone_filtered_connections(&snapshot, filter_query);
        let generation = self.snapshot_generation.load(Ordering::Acquire);
        (generation, connections)
    }

    fn clone_filtered_connections(
        &self,
        snapshot: &[Connection],
        filter_query: &str,
    ) -> Vec<Connection> {
        let hide_ptr_lookups = self.hide_ptr_lookups();
        let filter = if filter_query.trim().is_empty() {
            None
        } else {
            Some(ConnectionFilter::parse(filter_query))
        };

        // Filter by reference under the read guard and clone only the
        // matches, instead of cloning the whole snapshot first.
        snapshot
            .iter()
            .filter(|conn| {
                // Hide DNS PTR queries/responses (used for reverse DNS lookups)
                if hide_ptr_lookups && is_ptr_lookup(conn) {
                    return false;
                }
                filter.as_ref().is_none_or(|f| f.matches(conn))
            })
            .cloned()
            .collect()
    }

    /// Shared PTR visibility policy for connection rows and process activity.
    pub(super) fn hide_ptr_lookups(&self) -> bool {
        self.dns_resolver.is_some() && !self.config.show_ptr_lookups
    }

    pub(crate) fn get_interface_stats(&self) -> Vec<InterfaceStats> {
        self.interface_stats
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }

    pub(crate) fn get_tcp_attempt_snapshot(
        &self,
    ) -> Arc<crate::network::tcp_attempts::TcpAttemptSnapshot> {
        self.tracker.tcp_attempt_snapshot_at(SystemTime::now())
    }

    /// Return passive DNS analytics for the latest rolling window.
    pub(crate) fn get_dns_analytics_snapshot(&self) -> DnsAnalyticsSnapshot {
        self.tracker.dns_analytics_snapshot()
    }

    pub(crate) fn get_dns_analytics_for_window(&self, window: TimeWindow) -> DnsAnalyticsSnapshot {
        self.tracker
            .dns_analytics_snapshot_for_window_at(std::time::SystemTime::now(), window)
    }

    pub(crate) fn should_filter_loopback_interface(&self, interface_name: &str) -> bool {
        if !self.config.filter_localhost {
            return false;
        }
        let is_loopback = self
            .interface_stats
            .get(interface_name)
            .is_some_and(|stat| stat.is_loopback);
        if !is_loopback {
            return false;
        }
        self.get_current_interface()
            .as_deref()
            .is_none_or(|captured| captured != interface_name)
    }

    pub(crate) fn get_interface_errors(
        &self,
        window: crate::network::time_window::TimeWindow,
    ) -> (
        HashMap<String, crate::network::interface_stats::InterfaceErrorCounts>,
        bool,
    ) {
        let tracker = self
            .interface_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            tracker.snapshot(SystemTime::now(), window),
            tracker.since_clear(),
        )
    }

    pub(crate) fn get_health_interface_errors(
        &self,
        window: crate::network::time_window::TimeWindow,
    ) -> (
        HashMap<String, crate::network::interface_stats::InterfaceErrorCounts>,
        bool,
    ) {
        let (mut errors, since_clear) = self.get_interface_errors(window);
        if self.config.filter_localhost {
            errors.retain(|name, _| !self.should_filter_loopback_interface(name));
        }
        (errors, since_clear)
    }

    pub(crate) fn get_network_event_snapshot(
        &self,
        window: crate::network::time_window::TimeWindow,
    ) -> crate::network::types::NetworkEventSnapshot {
        self.tracker
            .network_event_snapshot(SystemTime::now(), window)
    }

    /// Get interface rates (bytes/sec)
    pub(crate) fn get_interface_rates(&self) -> HashMap<String, InterfaceRates> {
        self.interface_rates
            .read()
            .map(|rates| rates.clone())
            .unwrap_or_default()
    }

    /// Get traffic transferred over each interface's rolling 60-second window.
    pub(crate) fn get_interface_traffic_windows(&self) -> HashMap<String, InterfaceTrafficWindow> {
        self.interface_traffic_windows
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect()
    }

    /// Get the latest retained process traffic snapshot.
    pub(crate) fn get_process_activity_snapshot(&self) -> ProcessActivitySnapshot {
        self.process_activity
            .read()
            .map(|activity| activity.snapshot())
            .unwrap_or_default()
    }

    /// Take a timestamped copy only when entering the history inspector.
    pub(crate) fn inspect_connection_rates(
        &self,
        key: &str,
    ) -> Option<Vec<(std::time::Instant, u64, u64)>> {
        let histories = self.conn_rate_history.read().ok()?;
        let history = histories.get(key)?;
        Some(
            history
                .timestamps
                .iter()
                .zip(&history.rx)
                .zip(&history.tx)
                .map(|((&time, &rx), &tx)| (time, rx, tx))
                .collect(),
        )
    }

    /// RX/TX rate history for one connection (by `Connection::key()`),
    /// as (rx, tx) bytes/sec vectors oldest→newest. None until the
    /// traffic-history thread has sampled the connection at least once.
    pub(crate) fn get_connection_rate_history(&self, key: &str) -> Option<ConnRateHistorySnapshot> {
        self.conn_rate_history
            .read()
            .ok()?
            .get(key)
            .map(|history| ConnRateHistorySnapshot {
                rx: history.rx.iter().copied().collect(),
                tx: history.tx.iter().copied().collect(),
                recent_average: crate::network::types::recent_rate_average(
                    history
                        .timestamps
                        .iter()
                        .zip(&history.rx)
                        .zip(&history.tx)
                        .map(|((&time, &rx), &tx)| (time, rx, tx)),
                    std::time::Duration::from_secs(2),
                ),
                scroll_fraction: history.scroll.fraction(),
                sample_count: history.sample_count,
                rx_graph_ceiling: history.rx_scale.full_ceiling(),
                tx_graph_ceiling: history.tx_scale.full_ceiling(),
                rx_graph_ceiling_half: history.rx_scale.half_ceiling(),
                tx_graph_ceiling_half: history.tx_scale.half_ceiling(),
            })
    }

    /// Interface counters matching capture, or all counters for aggregate capture.
    pub(crate) fn get_traffic_interface(&self) -> Option<String> {
        self.get_current_interface()
            .or_else(|| self.config.interface.clone())
            .filter(|name| name != "any" && !(cfg!(target_os = "macos") && name == "pktap"))
    }

    pub(crate) fn get_traffic_history(&self) -> TrafficHistory {
        self.traffic_history
            .read()
            .map(|h| h.clone())
            .unwrap_or_default()
    }

    pub fn get_stats(&self) -> AppStats {
        self.stats.snapshot()
    }

    /// Whether annotated PCAPNG export is active for this run.
    pub(crate) fn is_pcapng_export_enabled(&self) -> bool {
        self.config.pcapng_export_file.is_some()
    }

    /// Whether classic PCAP export is active for this run.
    pub(crate) fn is_pcap_export_enabled(&self) -> bool {
        self.config.pcap_export_file.is_some()
    }

    pub fn is_loading(&self) -> bool {
        self.is_loading.load(Ordering::Relaxed)
    }

    pub(crate) fn get_current_interface(&self) -> Option<String> {
        self.current_interface.read().unwrap().clone()
    }

    /// Get the persistent packet-capture failure shown by the TUI.
    pub fn capture_error(&self) -> Option<String> {
        self.capture_status
            .read()
            .ok()
            .and_then(|status| match &*status {
                CaptureStatus::Failed(message) => Some(message.clone()),
                CaptureStatus::Healthy => None,
            })
    }

    /// Return a core worker that exited before application shutdown.
    pub(crate) fn runtime_error(&self) -> Option<String> {
        self.runtime
            .unexpected_worker_exit()
            .map(|worker| format!("critical worker {worker} exited unexpectedly"))
    }

    /// Get the current process detection status (method and degradation info)
    pub(crate) fn get_process_detection_status(&self) -> ProcessDetectionStatus {
        self.process_detection_status
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    /// Get the latest host socket inventory.
    pub(crate) fn get_socket_snapshot(&self) -> SocketSnapshot {
        self.socket_snapshot
            .read()
            .map(|snapshot| snapshot.clone())
            .unwrap_or_default()
    }

    /// Resolve a conventional service name for a local endpoint.
    pub(crate) fn get_service_name(&self, port: u16, protocol: Protocol) -> Option<&str> {
        self.service_lookup.lookup(port, protocol)
    }

    /// Get the recorded cross-platform sandbox outcome.
    pub fn sandbox_report(&self) -> SandboxReport {
        self.sandbox_info
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    /// Apply the configured sandbox and authorize post-sandbox worker startup.
    ///
    /// Strict mode propagates any enforcement failure. A failed requested
    /// identity drop is fatal in every mode; best-effort mode permits fallback
    /// only for optional sandbox layers.
    /// Disabled mode still passes through the sandbox crate so the lifecycle
    /// cannot be advanced with a caller-forged report.
    pub fn apply_sandbox(&mut self, config: &SandboxConfig) -> Result<WorkerStartupPermit> {
        self.require_lifecycle(AppLifecycle::Prepared, "apply the sandbox")?;
        let sandbox_result = if self.config.resolve_dns {
            rustnet_sandbox::apply_sandbox_allowing_dns(config)
        } else {
            rustnet_sandbox::apply_sandbox(config)
        };
        self.complete_sandbox_attempt(config.mode, sandbox_result)
    }

    fn complete_sandbox_attempt(
        &mut self,
        mode: SandboxMode,
        sandbox_result: Result<SandboxReport>,
    ) -> Result<WorkerStartupPermit> {
        self.require_lifecycle(AppLifecycle::Prepared, "complete the sandbox attempt")?;
        let info = match sandbox_result {
            Ok(report) => report,
            Err(error)
                if mode == SandboxMode::Strict
                    || error.is::<rustnet_sandbox::PrivilegeDropError>() =>
            {
                self.transition_lifecycle(AppLifecycle::Prepared, AppLifecycle::Failed);
                return Err(error.context("Sandbox enforcement required but failed"));
            }
            Err(error) => {
                warn!("Sandbox application error (non-strict mode): {error}");
                SandboxReport::from_error(&error)
            }
        };
        self.record_sandbox_outcome(info)
    }

    fn record_sandbox_outcome(&mut self, info: SandboxReport) -> Result<WorkerStartupPermit> {
        self.require_lifecycle(AppLifecycle::Prepared, "record the sandbox result")?;
        *self
            .sandbox_info
            .write()
            .map_err(|_| anyhow::anyhow!("sandbox status lock is poisoned"))? = info;
        self.transition_lifecycle(AppLifecycle::Prepared, AppLifecycle::Sandboxed);
        Ok(WorkerStartupPermit::after_sandbox_result())
    }

    /// Get link layer information for the current interface
    /// Returns (link_layer_type_name, is_tunnel)
    pub(crate) fn get_link_layer_info(&self) -> (String, bool) {
        use crate::network::link_layer::LinkLayerType;

        if let Ok(linktype_opt) = self.linktype.read()
            && let Some(dlt) = *linktype_opt
        {
            let interface_name = self
                .current_interface
                .read()
                .ok()
                .and_then(|opt| opt.clone())
                .unwrap_or_default();

            let link_type = LinkLayerType::from_dlt_and_name(dlt, &interface_name);
            let type_name = format!("{:?}", link_type);
            let is_tunnel = link_type.is_tunnel();
            return (type_name, is_tunnel);
        }
        (String::from("Unknown"), false)
    }

    pub(crate) fn get_dns_resolver(&self) -> Option<Arc<DnsResolver>> {
        self.dns_resolver.clone()
    }

    pub(crate) fn is_dns_resolution_enabled(&self) -> bool {
        self.dns_resolver.is_some()
    }

    /// The ARP/NDP-learned MAC/vendor mapping for `ip`, if one has been
    /// observed.
    pub(crate) fn lookup_neighbor(&self, ip: std::net::IpAddr) -> Option<NeighborEntry> {
        self.tracker.neighbor(&ip)
    }

    pub(crate) fn findings_evidence(
        &self,
        stats: &AppStats,
        window: TimeWindow,
    ) -> FindingsEvidence {
        let (interfaces, interfaces_since_clear) = self.get_health_interface_errors(window);
        FindingsEvidence {
            tcp: self.get_tcp_attempt_snapshot(),
            events: self.get_network_event_snapshot(window),
            interfaces,
            interfaces_since_clear,
            dns: self.get_dns_analytics_for_window(window),
            capture_error: self.capture_error(),
            queue: stats.packets_dropped.load(Ordering::Relaxed),
            capture: stats.capture_packets_dropped.load(Ordering::Relaxed),
            iface: stats.interface_packets_dropped.load(Ordering::Relaxed),
            neighbors: self.tracker.recent_neighbor_changes(),
            window,
        }
    }

    /// Get GeoIP database availability status.
    /// Returns (has_location, has_asn, has_city) where has_location is true when
    /// either the country or city database is loaded.
    pub fn get_geoip_status(&self) -> (bool, bool, bool) {
        match &self.geoip_resolver {
            Some(resolver) => resolver.get_status(),
            None => (false, false, false),
        }
    }

    pub(crate) fn toggle_show_historic(&self) {
        let next = !self.show_historic.load(Ordering::Relaxed);
        self.show_historic.store(next, Ordering::Relaxed);
        self.publish_connection_snapshot(next);
    }

    pub(crate) fn set_show_historic(&self, value: bool) {
        self.show_historic.store(value, Ordering::Relaxed);
    }

    /// Rebuild and publish the UI connection snapshot immediately so toggling
    /// history from Overview or Findings takes effect without waiting for the
    /// next periodic snapshot tick.
    fn publish_connection_snapshot(&self, include_historic: bool) {
        let snapshot = build_connection_snapshot(
            &self.tracker,
            &self.service_lookup,
            self.config.filter_localhost,
            include_historic,
        );
        let mut published = self
            .connections_snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *published = snapshot;
        self.snapshot_generation.fetch_add(1, Ordering::Release);
    }

    /// Seed the UI snapshot directly. Tests only.
    #[cfg(test)]
    pub(crate) fn set_connections_snapshot_for_test(&self, snapshot: Vec<Connection>) {
        let mut published = self.connections_snapshot.write().unwrap();
        *published = snapshot;
        self.snapshot_generation.fetch_add(1, Ordering::Release);
    }

    /// Publish a replay tracker's state through the production snapshot builder.
    #[cfg(test)]
    pub(crate) fn publish_tracker_snapshot_for_test(&self, tracker: &ConnectionTracker) {
        self.set_connections_snapshot_for_test(build_connection_snapshot(
            tracker,
            &self.service_lookup,
            false,
            true,
        ));
    }

    /// Override the loading flag. Tests only.
    #[cfg(test)]
    pub(crate) fn set_loading_for_test(&self, value: bool) {
        self.is_loading.store(value, Ordering::Relaxed);
    }

    /// Seed the tracker through the production ingest path. Tests only.
    #[cfg(test)]
    pub(crate) fn ingest_packet_for_test(&self, parsed: &ParsedPacket) {
        self.ingest_packet_at_for_test(parsed, SystemTime::now());
    }

    /// Feed one parsed packet to the tracker at a deterministic capture time.
    #[cfg(test)]
    pub(crate) fn ingest_packet_at_for_test(&self, parsed: &ParsedPacket, at: SystemTime) {
        self.tracker.ingest_at(parsed, at);
    }

    /// Advance the production cleanup path without waiting for expiry.
    #[cfg(test)]
    pub(crate) fn cleanup_connections_for_test(&self, at: SystemTime) {
        self.tracker.cleanup(at);
    }

    /// Override the current interface label. Tests only.
    #[cfg(test)]
    pub(crate) fn set_current_interface_for_test(&self, iface: Option<String>) {
        *self.current_interface.write().unwrap() = iface;
    }

    /// Override packet-capture failure state. Tests only.
    #[cfg(test)]
    pub(crate) fn set_capture_error_for_test(&self, error: Option<&str>) {
        *self.capture_status.write().unwrap() = match error {
            Some(message) => CaptureStatus::Failed(message.to_string()),
            None => CaptureStatus::Healthy,
        };
    }

    /// Register a critical worker that panics immediately. Tests only.
    #[cfg(test)]
    pub(crate) fn inject_worker_panic_for_test(&mut self) {
        self.runtime
            .spawn_monitored("injected-critical-worker", || {
                // Exercise unwinding without panic-hook backtrace latency.
                std::panic::resume_unwind(Box::new("injected worker panic"));
            })
            .unwrap();
    }

    /// Seed an interface's cumulative stats. Tests only.
    #[cfg(test)]
    pub(crate) fn set_interface_stats_for_test(&self, name: &str, stats: InterfaceStats) {
        self.interface_stats.insert(name.to_string(), stats);
        self.interface_errors
            .lock()
            .unwrap()
            .observe(&self.get_interface_stats());
    }

    /// Seed the host socket inventory. Tests only.
    #[cfg(test)]
    pub(crate) fn set_socket_snapshot_for_test(&self, snapshot: SocketSnapshot) {
        *self.socket_snapshot.write().unwrap() = snapshot;
    }

    /// Seed an interface's rate counters. Tests only.
    #[cfg(test)]
    pub(crate) fn set_interface_rates_for_test(&self, name: &str, rates: InterfaceRates) {
        self.interface_rates
            .write()
            .unwrap()
            .insert(name.to_string(), rates);
    }

    /// Seed an interface's rolling traffic window. Tests only.
    #[cfg(test)]
    pub(crate) fn set_interface_traffic_window_for_test(
        &self,
        name: &str,
        window: InterfaceTrafficWindow,
    ) {
        self.interface_traffic_windows
            .insert(name.to_string(), window);
    }

    /// Supply a connection history with deterministic 500 ms timestamps.
    #[cfg(test)]
    pub(crate) fn set_connection_rates_for_test(&self, conn: &Connection, rates: &[(u64, u64)]) {
        let mut history = super::types::ConnRateHistory::default();
        let now = std::time::Instant::now();
        for (index, &(rx, tx)) in rates.iter().enumerate() {
            let time = now - Duration::from_millis((rates.len() - 1 - index) as u64 * 500);
            history.push_for_generation_at(conn.created_at, time, rx, tx, 120);
        }
        self.conn_rate_history
            .write()
            .unwrap()
            .insert(conn.key(), history);
    }

    /// Override the traffic history ring. Tests only.
    #[cfg(test)]
    pub(crate) fn set_traffic_history_for_test(&self, history: TrafficHistory) {
        *self.traffic_history.write().unwrap() = history;
    }

    /// Feed a deterministic process-activity sample. Tests only.
    #[cfg(test)]
    pub(crate) fn observe_process_activity_for_test(
        &self,
        connections: &[Connection],
        now: SystemTime,
    ) {
        self.process_activity.write().unwrap().observe_sources(
            now,
            |observe| {
                for connection in connections.iter().filter(|conn| !conn.is_historic) {
                    observe(connection);
                }
            },
            |observe| {
                for connection in connections.iter().filter(|conn| conn.is_historic) {
                    observe(connection);
                }
            },
        );
    }

    /// Drop every tracked connection, the UI snapshot, all traffic history,
    /// and reset the statistics counters.
    pub(crate) fn clear_all_connections(&self) {
        info!("Clearing all connections and resetting statistics");

        self.tracker.clear();
        self.show_historic.store(false, Ordering::Relaxed);

        if let Ok(mut snapshot) = self.connections_snapshot.write() {
            snapshot.clear();
            self.snapshot_generation.fetch_add(1, Ordering::Release);
        }

        if let Ok(mut history) = self.traffic_history.write() {
            history.clear();
        }

        if let Ok(mut rates) = self.conn_rate_history.write() {
            rates.clear();
        }

        if let Ok(mut activity) = self.process_activity.write() {
            activity.clear();
        }

        // Keep the process and interface sides of Activity coverage on the
        // same post-clear window. Holding this lock prevents the collector
        // from republishing a window based on pre-clear samples.
        let mut interface_history = self
            .interface_traffic_history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        interface_history.clear();
        self.interface_traffic_windows.clear();
        drop(interface_history);
        self.interface_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();

        self.stats.reset_counters();

        info!("All connections cleared successfully");
    }

    /// Stop all threads gracefully
    pub fn stop(&mut self) -> StopReport {
        info!("Stopping application");
        {
            let mut lifecycle = self
                .lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *lifecycle != AppLifecycle::Stopped {
                *lifecycle = AppLifecycle::Stopping;
            }
        }

        // A caller may abort after privileged preparation but before worker
        // startup. Release every staged descriptor/backend immediately rather
        // than keeping capture, ETW, or output resources alive until Drop.
        self.packet_rx.take();
        if let Some(prepared_capture) = &mut self.prepared_capture
            && let Err(error) = prepared_capture.flush_pcap()
        {
            warn!("Failed to flush staged PCAP output: {error}");
            self.stats.record_pcap_export_error();
        }
        self.prepared_capture.take();
        self.prepared_process_enrichment.take();
        self.pcap_export_file.take();
        self.pcapng_export_file.take();

        let output_errors = || {
            self.json_log_file
                .as_ref()
                .map_or(0, |writer| writer.failed_writes())
                .saturating_add(
                    self.pcap_sidecar_file
                        .as_ref()
                        .map_or(0, |writer| writer.failed_writes()),
                )
                .saturating_add(self.stats.output_errors_total())
        };
        let report = self.runtime.stop_and_join(
            |report| {
                if let Some(resolver) = &self.dns_resolver {
                    let dns = resolver.stop();
                    report.joined_workers += dns.joined + dns.panicked;
                    report.panicked_workers += dns.panicked;
                    report.timed_out_workers += dns.timed_out;
                }
                report.output_errors = output_errors();
            },
            |report| {
                // The periodic snapshot worker exits as soon as shutdown is
                // requested, while capture processors keep draining their
                // bounded queue. Rebuild once after every producer has joined
                // so final headless output includes that drained tail.
                let final_snapshot = build_connection_snapshot(
                    &self.tracker,
                    &self.service_lookup,
                    self.config.filter_localhost,
                    self.show_historic.load(Ordering::Relaxed),
                );
                let mut published = self
                    .connections_snapshot
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *published = final_snapshot;
                self.snapshot_generation.fetch_add(1, Ordering::Release);
                drop(published);
                self.stats
                    .connections_tracked
                    .store(self.tracker.connections().len() as u64, Ordering::Relaxed);

                // Connections not yet cleaned up still need their sidecar record.
                // Read the tracker only after all producers and enrichment workers
                // have joined instead of using a potentially stale, filtered UI
                // snapshot.
                if let Some(writer) = &self.pcap_sidecar_file {
                    let connections: Vec<Connection> = self
                        .tracker
                        .connections()
                        .iter()
                        .map(|entry| entry.value().snapshot_clone())
                        .collect();
                    let count = connections.len();
                    let with_pids = connections.iter().filter(|c| c.pid.is_some()).count();

                    let written = connections
                        .iter()
                        .filter(|conn| log_pcap_connection(writer, conn))
                        .count();

                    if written == count {
                        info!(
                            "Wrote {} remaining connections ({} with PIDs) to JSONL",
                            count, with_pids
                        );
                    } else {
                        warn!(
                            "Wrote {} of {} remaining connections to JSONL",
                            written, count
                        );
                    }
                }

                report.output_errors = output_errors();
            },
        );

        if report.panicked_workers > 0 {
            warn!(
                "{} of {} application workers panicked during shutdown",
                report.panicked_workers, report.joined_workers
            );
        }
        if report.timed_out_workers > 0 {
            warn!(
                "{} workers did not stop before the shutdown deadline",
                report.timed_out_workers
            );
        }
        if report.output_errors > 0 {
            warn!("{} output operations failed", report.output_errors);
        }
        let pending_workers = self.runtime.has_pending_workers();
        *self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = if pending_workers {
            AppLifecycle::Stopping
        } else {
            AppLifecycle::Stopped
        };
        if !pending_workers {
            self.json_log_file.take();
            self.pcap_sidecar_file.take();
        }
        report
    }

    fn require_lifecycle(&self, expected: AppLifecycle, action: &str) -> Result<()> {
        let actual = *self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if actual != expected {
            anyhow::bail!("cannot {action}: runtime is in {actual:?} state, expected {expected:?}");
        }
        Ok(())
    }

    fn transition_lifecycle(&self, expected: AppLifecycle, next: AppLifecycle) {
        let mut lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert_eq!(*lifecycle, expected);
        *lifecycle = next;
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod activity_reset_tests {
    use super::*;
    use crate::network::types::{Protocol, ProtocolState, TcpState};
    use std::net::SocketAddr;
    use std::time::Duration;

    fn interface_sample(timestamp: SystemTime, rx_bytes: u64, tx_bytes: u64) -> InterfaceStats {
        InterfaceStats {
            interface_name: "eth0".to_string(),
            is_loopback: false,
            rx_bytes,
            tx_bytes,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            collisions: 0,
            timestamp,
        }
    }

    #[test]
    fn clear_resets_both_activity_coverage_windows() {
        let app = crate::test_support::test_app();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut conn = Connection::new(
            Protocol::Tcp,
            SocketAddr::from(([192, 0, 2, 1], 40_000)),
            SocketAddr::from(([198, 51, 100, 1], 443)),
            ProtocolState::Tcp(TcpState::Established),
        );
        conn.bytes_sent = 2_000;
        app.observe_process_activity_for_test(&[conn], now);

        let first = interface_sample(now, 1_000, 500);
        let second = interface_sample(now + Duration::from_secs(30), 5_000, 2_500);
        app.interface_traffic_history
            .lock()
            .unwrap()
            .insert("eth0".to_string(), VecDeque::from([first, second]));
        app.interface_traffic_windows.insert(
            "eth0".to_string(),
            InterfaceTrafficWindow {
                rx_bytes: 4_000,
                tx_bytes: 2_000,
            },
        );

        app.clear_all_connections();

        assert_eq!(app.get_process_activity_snapshot().window_tx_bytes, 0);
        assert!(app.get_interface_traffic_windows().is_empty());
        assert!(app.interface_traffic_history.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::network::types::ProtocolState;
    use std::net::SocketAddr;
    use std::sync::Condvar;
    use std::sync::mpsc;
    use std::time::Duration;

    fn app() -> App {
        App::new(Config {
            resolve_dns: false,
            disable_geoip: true,
            ..Config::default()
        })
        .unwrap()
    }

    #[test]
    fn traffic_scope_uses_the_active_interface_and_recognizes_aggregate_capture() {
        let mut app = app();
        app.config.interface = Some("en0".into());
        assert_eq!(app.get_traffic_interface().as_deref(), Some("en0"));
        app.set_current_interface_for_test(Some("lo0".into()));
        assert_eq!(app.get_traffic_interface().as_deref(), Some("lo0"));
        app.set_current_interface_for_test(Some("any".into()));
        assert_eq!(app.get_traffic_interface(), None);
        app.set_current_interface_for_test(Some("missing".into()));
        assert_eq!(app.get_traffic_interface().as_deref(), Some("missing"));
    }

    #[test]
    fn sampler_records_capture_metrics_without_interface_counters() {
        use std::time::Instant;
        let mut app = app();
        app.config.interface = Some("missing".into());
        app.start_traffic_history_thread().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !app.get_traffic_history().has_enough_data() {
            assert!(Instant::now() < deadline, "capture history stayed empty");
            std::thread::sleep(Duration::from_millis(10));
        }
        app.stats
            .packets_processed
            .fetch_add(100, Ordering::Relaxed);
        app.stats
            .total_connections_created
            .fetch_add(5, Ordering::Relaxed);
        loop {
            let history = app.get_traffic_history();
            if history.get_latest_packets_per_sec() > 0 {
                assert!(history.get_opened_sparkline_data(1)[0] > 0);
                assert!(!history.has_enough_traffic_data());
                assert!(history.get_raw_traffic_data().0.is_empty());
                break;
            }
            assert!(Instant::now() < deadline, "packet rates stayed at zero");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn assert_aggregate_capture_samples_real_counters(capture: &str) {
        let mut app = app();
        app.config.interface = Some(capture.into());
        assert_eq!(app.get_traffic_interface(), None);
        app.set_current_interface_for_test(Some(capture.into()));
        assert_eq!(app.get_traffic_interface(), None);
        for name in ["eth0", "lo"] {
            app.set_interface_rates_for_test(
                name,
                InterfaceRates {
                    rx_bytes_per_sec: 1200,
                    tx_bytes_per_sec: 2400,
                },
            );
        }
        app.start_traffic_history_thread().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !app.get_traffic_history().has_enough_data() {
            assert!(
                std::time::Instant::now() < deadline,
                "{capture} history stayed empty"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let (rx, tx) = app.get_traffic_history().get_raw_traffic_data();
        assert!(rx.iter().all(|&rate| rate == 2400));
        assert!(tx.iter().all(|&rate| rate == 4800));

        for name in ["eth0", "lo"] {
            app.set_interface_rates_for_test(name, InterfaceRates::default());
        }
        loop {
            let (rx, tx) = app.get_traffic_history().get_raw_traffic_data();
            if rx.last() == Some(&0) && tx.last() == Some(&0) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{capture} failed to return to idle"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn any_samples_real_interface_counters_without_an_any_counter() {
        assert_aggregate_capture_samples_real_counters("any");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pktap_samples_real_interface_counters_without_a_pktap_counter() {
        assert_aggregate_capture_samples_real_counters("pktap");
    }

    #[test]
    fn sandbox_result_requires_prepared_runtime_and_is_one_shot() {
        let mut app = app();
        assert!(
            app.record_sandbox_outcome(SandboxReport::default())
                .is_err(),
            "sandboxing before privileged preparation must be rejected"
        );

        app.transition_lifecycle(AppLifecycle::Created, AppLifecycle::Prepared);
        let _permit = app
            .record_sandbox_outcome(SandboxReport::default())
            .expect("prepared runtime accepts one sandbox result");
        assert!(
            app.record_sandbox_outcome(SandboxReport::default())
                .is_err(),
            "a second permit must not be minted"
        );
    }

    #[test]
    fn strict_sandbox_failure_is_terminal() {
        let mut app = app();
        app.transition_lifecycle(AppLifecycle::Created, AppLifecycle::Prepared);

        assert!(
            app.complete_sandbox_attempt(
                SandboxMode::Strict,
                Err(anyhow::anyhow!("injected enforcement failure")),
            )
            .is_err()
        );
        assert_eq!(*app.lifecycle.lock().unwrap(), AppLifecycle::Failed);
        assert!(
            app.complete_sandbox_attempt(SandboxMode::Strict, Ok(SandboxReport::default()),)
                .is_err(),
            "an irreversible partial sandbox must not be retried"
        );
    }

    #[test]
    fn requested_identity_drop_failure_blocks_workers_in_best_effort_mode() {
        let mut app = app();
        app.transition_lifecycle(AppLifecycle::Created, AppLifecycle::Prepared);
        let error = anyhow::anyhow!("injected identity syscall failure")
            .context(rustnet_sandbox::PrivilegeDropError)
            .context("platform sandbox setup");

        assert!(
            app.complete_sandbox_attempt(SandboxMode::BestEffort, Err(error))
                .is_err()
        );
        assert_eq!(*app.lifecycle.lock().unwrap(), AppLifecycle::Failed);
        assert!(
            app.start_workers(WorkerStartupPermit::after_sandbox_result())
                .is_err()
        );
        assert!(
            app.complete_sandbox_attempt(SandboxMode::BestEffort, Ok(SandboxReport::default()))
                .is_err(),
            "a partially changed identity must not be retried"
        );
    }

    #[test]
    fn optional_sandbox_failure_still_allows_best_effort_fallback() {
        let mut app = app();
        app.transition_lifecycle(AppLifecycle::Created, AppLifecycle::Prepared);

        let _permit = app
            .complete_sandbox_attempt(
                SandboxMode::BestEffort,
                Err(anyhow::anyhow!("optional sandbox layer unavailable")),
            )
            .unwrap();
        assert_eq!(*app.lifecycle.lock().unwrap(), AppLifecycle::Sandboxed);
        assert_eq!(
            app.sandbox_info.read().unwrap().status,
            rustnet_sandbox::SandboxStatus::Error
        );
    }

    #[test]
    fn worker_start_requires_sandbox_phase() {
        let mut app = app();
        let permit = WorkerStartupPermit::after_sandbox_result();

        assert!(app.start_workers(permit).is_err());
        assert_eq!(
            *app.lifecycle.lock().unwrap(),
            AppLifecycle::Created,
            "rejection must happen before any lifecycle side effect"
        );
    }

    #[test]
    fn stopped_runtime_cannot_be_prepared() {
        let mut app = app();
        let _ = app.stop();

        assert!(app.start().is_err());
    }

    #[test]
    fn timed_out_stop_retains_output_handles_until_retry_finishes() {
        let mut app = app();
        app.runtime = RuntimeSupervisor::with_shutdown_deadline(Duration::from_millis(40));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_release = Arc::clone(&release);
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        app.runtime
            .spawn_monitored("blocked-test-worker", move || {
                started_tx.send(()).unwrap();
                let (lock, wake) = &*worker_release;
                let mut released = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !*released {
                    released = wake
                        .wait(released)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            })
            .unwrap();
        started_rx.recv().unwrap();

        let output_path =
            std::env::temp_dir().join(format!("rustnet-stop-retry-test-{}", std::process::id()));
        let output = File::create(&output_path).unwrap();
        app.json_log_file = Some(Arc::new(JsonLineWriter::new(
            output,
            output_path.to_string_lossy().into_owned(),
        )));

        let first = app.stop();
        assert_eq!(first.timed_out_workers, 1);
        assert!(app.json_log_file.is_some());
        assert_eq!(*app.lifecycle.lock().unwrap(), AppLifecycle::Stopping);

        let (lock, wake) = &*release;
        *lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        wake.notify_all();

        let retry = app.stop();
        assert_eq!(retry.timed_out_workers, 0);
        assert!(app.json_log_file.is_none());
        assert_eq!(*app.lifecycle.lock().unwrap(), AppLifecycle::Stopped);
        let _ = std::fs::remove_file(output_path);
    }

    #[test]
    fn unavailable_configured_pcap_is_a_shutdown_output_error() {
        let mut app = app();
        app.config.pcap_export_file = Some("unavailable.pcap".to_string());

        app.record_unavailable_pcap_export();
        let report = app.stop();

        assert_eq!(report.output_errors, 1);
    }

    #[test]
    fn snapshot_generation_and_payload_are_published_together() {
        let app = app();
        let snapshot = Arc::clone(&app.connections_snapshot);
        let generation_counter = Arc::clone(&app.snapshot_generation);
        let publish = thread::spawn(move || {
            for generation in 1..=1_000u16 {
                let connection = Connection::new(
                    Protocol::Udp,
                    SocketAddr::from(([192, 0, 2, 1], 40_000)),
                    SocketAddr::from(([198, 51, 100, 1], generation)),
                    ProtocolState::Udp,
                );
                let mut published = snapshot.write().unwrap();
                *published = vec![connection];
                generation_counter.fetch_add(1, Ordering::Release);
                drop(published);
                thread::yield_now();
            }
        });

        for _ in 0..2_000 {
            let (generation, connections) = app.get_filtered_connections_with_generation("");
            if generation > 0 {
                assert_eq!(connections.len(), 1);
                assert_eq!(u64::from(connections[0].remote_addr.port()), generation);
            }
            thread::yield_now();
        }
        publish.join().unwrap();

        let (generation, connections) = app.get_filtered_connections_with_generation("");
        assert_eq!(generation, 1_000);
        assert_eq!(connections[0].remote_addr.port(), 1_000);
    }

    #[test]
    fn filter_localhost_gates_app_health_counters_and_loopback_interface_errors() {
        use crate::network::parser::{TcpFlags, TcpHeaderInfo};
        use crate::network::types::TcpState;

        let make_app = |filter_localhost: bool| {
            App::new(Config {
                filter_localhost,
                resolve_dns: false,
                disable_geoip: true,
                ..Config::default()
            })
            .expect("test app")
        };

        let make_tcp = |local: &str, remote: &str, syn: bool, rst: bool, is_outgoing: bool| {
            let mut packet = ParsedPacket::new(
                Protocol::Tcp,
                local.parse().unwrap(),
                remote.parse().unwrap(),
                ProtocolState::Tcp(TcpState::SynSent),
                is_outgoing,
                60,
                None,
                None,
            );
            packet.tcp_header = Some(TcpHeaderInfo {
                seq: 1,
                ack: if rst { 2 } else { 0 },
                window: 65_535,
                flags: TcpFlags {
                    fin: false,
                    syn,
                    rst,
                    ack: rst,
                },
                payload_len: 0,
                window_scale: None,
                mss: None,
            });
            packet
        };

        let now = SystemTime::now();
        let filtered = make_app(true);
        filtered.ingest_packet_at_for_test(
            &make_tcp("127.0.0.1:40000", "127.0.0.1:8080", true, false, true),
            now,
        );
        filtered.ingest_packet_at_for_test(
            &make_tcp("127.0.0.1:40000", "127.0.0.1:8080", false, true, false),
            now + Duration::from_millis(5),
        );
        assert_eq!(filtered.get_tcp_attempt_snapshot().total.completed, 0);
        assert_eq!(
            filtered
                .get_network_event_snapshot(TimeWindow::SinceStartup)
                .total
                .observed()
                .count(),
            0
        );

        let unfiltered = make_app(false);
        unfiltered.ingest_packet_at_for_test(
            &make_tcp("127.0.0.1:40000", "127.0.0.1:8080", true, false, true),
            now,
        );
        unfiltered.ingest_packet_at_for_test(
            &make_tcp("127.0.0.1:40000", "127.0.0.1:8080", false, true, false),
            now + Duration::from_millis(5),
        );
        assert_eq!(unfiltered.get_tcp_attempt_snapshot().total.reset, 1);
        assert_eq!(
            unfiltered
                .get_network_event_snapshot(TimeWindow::SinceStartup)
                .total
                .get(crate::network::types::NetworkEventKind::TcpReset)
                .received,
            1
        );

        // Seed loopback + non-loopback interface drop deltas.
        let sample = |name: &str, is_loopback: bool, rx_dropped: u64, timestamp: SystemTime| {
            InterfaceStats {
                interface_name: name.to_string(),
                is_loopback,
                rx_bytes: 100,
                tx_bytes: 100,
                rx_packets: 10,
                tx_packets: 10,
                rx_errors: 0,
                tx_errors: 0,
                rx_dropped,
                tx_dropped: 0,
                collisions: 0,
                timestamp,
            }
        };
        let seed_drops = |target: &App| {
            let earlier = now - Duration::from_secs(10);
            target.set_interface_stats_for_test("lo", sample("lo", true, 0, earlier));
            target.set_interface_stats_for_test("eth0", sample("eth0", false, 0, earlier));
            target.set_interface_stats_for_test("lo", sample("lo", true, 4, now));
            target.set_interface_stats_for_test("eth0", sample("eth0", false, 2, now));
        };

        seed_drops(&filtered);
        filtered.set_current_interface_for_test(Some("any".to_string()));
        // Host > Interfaces retains lo; Findings > Interface drops excludes it.
        let (all_errors, _) = filtered.get_interface_errors(TimeWindow::SinceStartup);
        assert!(all_errors.contains_key("lo"));
        let (health_errors, _) = filtered.get_health_interface_errors(TimeWindow::SinceStartup);
        assert!(!health_errors.contains_key("lo"));
        assert_eq!(health_errors["eth0"].rx_dropped, 2);

        // Explicitly capturing on `lo` includes `lo` even without --show-localhost.
        filtered.set_current_interface_for_test(Some("lo".to_string()));
        let (explicit_lo_errors, _) =
            filtered.get_health_interface_errors(TimeWindow::SinceStartup);
        assert_eq!(explicit_lo_errors["lo"].rx_dropped, 4);

        // --show-localhost includes `lo` under `any`.
        seed_drops(&unfiltered);
        unfiltered.set_current_interface_for_test(Some("any".to_string()));
        let (unfiltered_health_errors, _) =
            unfiltered.get_health_interface_errors(TimeWindow::SinceStartup);
        assert_eq!(unfiltered_health_errors["lo"].rx_dropped, 4);
    }
}
