//! Versioned wire schema, independent of application internals.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde_json::value::RawValue;

use crate::app::{App, AppStats, StopReport};
use crate::network::findings::FindingsReport;
use crate::network::time_window::TimeWindow;
use crate::network::types::{AddrKind, AttributionSource, Connection, ConnectionKey, Protocol};

use super::{SCHEMA_VERSION, TerminationReason};

pub(super) mod incremental;
#[cfg(test)]
mod profiling;

#[derive(Serialize)]
pub(super) struct SnapshotEnvelope<C = ConnectionSnapshots> {
    schema_version: u8,
    #[serde(rename = "type")]
    record_type: &'static str,
    timestamp: String,
    runtime: RuntimeSnapshot,
    sandbox: SandboxSnapshot,
    stats: StatsSnapshot,
    tcp_attempts: TcpAttemptSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<FindingsSnapshot>,
    filter: Option<String>,
    connection_count: usize,
    connections: C,
}

impl<C> SnapshotEnvelope<C> {
    fn with_connections<D>(self, connections: D) -> SnapshotEnvelope<D> {
        SnapshotEnvelope {
            schema_version: self.schema_version,
            record_type: self.record_type,
            timestamp: self.timestamp,
            runtime: self.runtime,
            sandbox: self.sandbox,
            stats: self.stats,
            tcp_attempts: self.tcp_attempts,
            findings: self.findings,
            filter: self.filter,
            connection_count: self.connection_count,
            connections,
        }
    }
}

impl SnapshotEnvelope {
    pub(super) fn new(
        app: &App,
        filter_query: Option<&str>,
        phase: RuntimePhase,
        termination_reason: Option<TerminationReason>,
        stop_report: Option<StopReport>,
        full_details: bool,
    ) -> (u64, Self) {
        let filter = filter_query
            .map(str::trim)
            .filter(|query| !query.is_empty());
        let (generation, connections) =
            app.get_filtered_connections_with_generation(filter.unwrap_or_default());
        let connection_count = connections.len();
        let stats = app.get_stats();
        let findings = full_details.then(|| {
            FindingsSnapshot::from_report(
                &app.findings_evidence(&stats, TimeWindow::FiveMinutes)
                    .report(&connections),
            )
        });
        let connections = if full_details {
            let resolver = app.get_dns_resolver();
            let mut snapshots: Vec<_> = connections
                .iter()
                .map(|connection| {
                    let mut snapshot = FullConnectionSnapshot::from_connection(connection);
                    snapshot.details.network_context = NetworkContextSnapshot {
                        local_hostname: resolver
                            .as_ref()
                            .filter(|_| {
                                connection.protocol != Protocol::Arp
                                    && connection.local_addr_kind == AddrKind::Unicast
                            })
                            .and_then(|r| r.get_hostname(&connection.local_addr.ip())),
                        remote_hostname: resolver
                            .as_ref()
                            .filter(|_| {
                                connection.protocol != Protocol::Arp
                                    && connection.remote_addr_kind == AddrKind::Unicast
                            })
                            .and_then(|r| r.get_hostname(&connection.remote_addr.ip())),
                        local_mac: app
                            .lookup_neighbor(connection.local_addr.ip())
                            .map(NeighborSnapshot::from),
                        remote_mac: app
                            .lookup_neighbor(connection.remote_addr.ip())
                            .map(NeighborSnapshot::from),
                    };
                    snapshot
                })
                .collect();
            snapshots.sort_unstable_by(|left, right| left.connection.id.cmp(&right.connection.id));
            ConnectionSnapshots::Full(snapshots)
        } else {
            let mut snapshots: Vec<_> = connections
                .iter()
                .map(ConnectionSnapshot::from_connection)
                .collect();
            snapshots.sort_unstable_by(|left, right| left.id.cmp(&right.id));
            ConnectionSnapshots::Basic(snapshots)
        };

        (
            generation,
            Self {
                schema_version: SCHEMA_VERSION,
                record_type: "snapshot",
                timestamp: timestamp(SystemTime::now()),
                runtime: RuntimeSnapshot::new(
                    app,
                    generation,
                    phase,
                    termination_reason,
                    stop_report,
                ),
                sandbox: SandboxSnapshot::from_app(app),
                stats: StatsSnapshot::from_stats(&stats),
                tcp_attempts: TcpAttemptSummary::from(app.get_tcp_attempt_snapshot().as_ref()),
                findings,
                filter: filter.map(str::to_string),
                connection_count,
                connections,
            },
        )
    }
}

// Cache only the immediately preceding emitted snapshot. Both limits bound the
// extra retained state independently of the tracker's connection configuration.
const MAX_CACHED_CONNECTIONS: usize = 10_000;
const MAX_CACHED_JSON_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize)]
#[serde(untagged)]
enum EncodedConnection<T> {
    Cached(Arc<RawValue>),
    Direct(Box<T>),
}

struct CachedConnection<T> {
    projected: T,
    json: Arc<RawValue>,
}

#[derive(Default)]
pub(super) struct ConnectionCache {
    basic: RecordCache<ConnectionSnapshot>,
    full: RecordCache<FullConnectionSnapshot>,
}

impl ConnectionCache {
    pub(super) fn serialize(&mut self, snapshot: SnapshotEnvelope) -> anyhow::Result<Vec<u8>> {
        self.serialize_with_limits(snapshot, MAX_CACHED_CONNECTIONS, MAX_CACHED_JSON_BYTES)
    }

    fn serialize_with_limits(
        &mut self,
        mut snapshot: SnapshotEnvelope,
        max_connections: usize,
        max_bytes: usize,
    ) -> anyhow::Result<Vec<u8>> {
        let has_history = match &snapshot.connections {
            ConnectionSnapshots::Basic(records) => {
                records.iter().any(CacheableConnection::historic)
            }
            ConnectionSnapshots::Full(records) => records.iter().any(CacheableConnection::historic),
        };
        if !has_history {
            self.basic.entries.clear();
            self.full.entries.clear();
            return super::output::serialize_record(&snapshot);
        }
        let records = std::mem::replace(
            &mut snapshot.connections,
            ConnectionSnapshots::Basic(Vec::new()),
        );
        match records {
            ConnectionSnapshots::Basic(records) => {
                self.full.entries.clear();
                let encoded = self.basic.encode(records, max_connections, max_bytes)?;
                super::output::serialize_record(&snapshot.with_connections(encoded))
            }
            ConnectionSnapshots::Full(records) => {
                self.basic.entries.clear();
                let encoded = self.full.encode(records, max_connections, max_bytes)?;
                super::output::serialize_record(&snapshot.with_connections(encoded))
            }
        }
    }
}

struct RecordCache<T> {
    entries: Vec<CachedConnection<T>>,
}
impl<T> Default for RecordCache<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}
impl<T: CacheableConnection> RecordCache<T> {
    fn encode(
        &mut self,
        connections: Vec<T>,
        max_connections: usize,
        max_bytes: usize,
    ) -> anyhow::Result<Vec<EncodedConnection<T>>> {
        let mut previous = std::mem::take(&mut self.entries).into_iter().peekable();
        let mut next = Vec::with_capacity(previous.len().min(max_connections));
        let mut cached_bytes = 0;
        let mut encoded = Vec::with_capacity(connections.len());
        for projected in connections {
            // Active records usually change every tick. Serialize them directly
            // to avoid allocating a separate JSON buffer for each connection.
            if !projected.historic() {
                encoded.push(EncodedConnection::Direct(Box::new(projected)));
                continue;
            }
            // Both snapshots are sorted by ID. A merge avoids rebuilding a hash
            // table and duplicating connection IDs for each emitted snapshot.
            while previous
                .peek()
                .is_some_and(|entry| entry.projected.id() < projected.id())
            {
                previous.next();
            }
            let matching = if previous
                .peek()
                .is_some_and(|entry| entry.projected.id() == projected.id())
            {
                previous.next()
            } else {
                None
            };
            // Compare the entire wire projection: enrichment can still change
            // retained records after closure, without any traffic changes.
            let cached = match matching {
                Some(previous) if previous.projected == projected => previous,
                _ => CachedConnection {
                    json: Arc::from(serde_json::value::to_raw_value(&projected)?),
                    projected,
                },
            };
            encoded.push(EncodedConnection::Cached(Arc::clone(&cached.json)));
            let bytes = cached.json.get().len();
            if next.len() < max_connections && bytes <= max_bytes - cached_bytes {
                cached_bytes += bytes;
                next.push(cached);
            }
        }
        self.entries = next;
        Ok(encoded)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RuntimePhase {
    Starting,
    Running,
    Stopping,
    Stopped,
    StoppedWithErrors,
}

impl RuntimePhase {
    pub(super) const fn after_stop(report: StopReport, failed: bool) -> Self {
        if report.timed_out_workers > 0 {
            Self::Stopping
        } else if failed || report.panicked_workers > 0 || report.output_errors > 0 {
            Self::StoppedWithErrors
        } else {
            Self::Stopped
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::StoppedWithErrors => "stopped_with_errors",
        }
    }
}

#[derive(Serialize)]
struct RuntimeSnapshot {
    status: &'static str,
    snapshot_generation: u64,
    interface: Option<String>,
    capture_status: &'static str,
    capture_error: Option<String>,
    process_detection: ProcessDetectionSnapshot,
    termination_reason: Option<&'static str>,
    shutdown: Option<ShutdownSnapshot>,
}

impl RuntimeSnapshot {
    fn new(
        app: &App,
        generation: u64,
        phase: RuntimePhase,
        termination_reason: Option<TerminationReason>,
        stop_report: Option<StopReport>,
    ) -> Self {
        let capture_error = app.capture_error();
        let process = app.get_process_detection_status();
        Self {
            status: phase.as_str(),
            snapshot_generation: generation,
            interface: app.get_current_interface(),
            capture_status: if capture_error.is_some() {
                "failed"
            } else {
                "healthy"
            },
            capture_error,
            process_detection: ProcessDetectionSnapshot {
                method: process.method,
                degraded: process.is_degraded,
                degradation_reason: process.degradation_reason,
                unavailable_feature: process.unavailable_feature,
            },
            termination_reason: termination_reason.map(TerminationReason::as_str),
            shutdown: stop_report.map(ShutdownSnapshot::from),
        }
    }
}

#[derive(Serialize)]
struct ProcessDetectionSnapshot {
    method: String,
    degraded: bool,
    degradation_reason: Option<String>,
    unavailable_feature: Option<String>,
}

#[derive(Serialize)]
struct ShutdownSnapshot {
    joined_workers: usize,
    panicked_workers: usize,
    timed_out_workers: usize,
    output_errors: u64,
}

impl From<StopReport> for ShutdownSnapshot {
    fn from(report: StopReport) -> Self {
        Self {
            joined_workers: report.joined_workers,
            panicked_workers: report.panicked_workers,
            timed_out_workers: report.timed_out_workers,
            output_errors: report.output_errors,
        }
    }
}

#[derive(Serialize)]
struct SandboxSnapshot {
    status: &'static str,
    message: String,
    filesystem_restricted: bool,
    network_restricted: bool,
    uid_dropped: bool,
}

impl SandboxSnapshot {
    fn from_app(app: &App) -> Self {
        use rustnet_sandbox::SandboxStatus;

        let report = app.sandbox_report();
        let status = match report.status {
            SandboxStatus::FullyEnforced => "fully_enforced",
            SandboxStatus::PartiallyEnforced => "partially_enforced",
            SandboxStatus::NotApplied => "not_applied",
            SandboxStatus::Error => "error",
        };
        Self {
            status,
            message: report.message,
            filesystem_restricted: report.fs_restricted,
            network_restricted: report.net_restricted,
            uid_dropped: report.uid_dropped,
        }
    }
}

#[derive(Serialize)]
struct StatsSnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_accounting: Option<crate::app::CaptureAccounting>,
    packets_captured: u64,
    bytes_captured: u64,
    packets_processed: u64,
    packets_dropped: u64,
    capture_packets_dropped: u64,
    interface_packets_dropped: u64,
    pre_attribution_packets: u64,
    connections_tracked: u64,
    total_connections_created: u64,
    total_connections_archived: u64,
    tcp_retransmits: u64,
    tcp_out_of_order: u64,
    tcp_fast_retransmits: u64,
    pcap_records_written: u64,
    pcap_export_errors: u64,
    pcapng_records_queued: u64,
    pcapng_records_written: u64,
    pcapng_records_annotated: u64,
    pcapng_records_unannotated: u64,
    pcapng_records_dropped: u64,
    pcapng_export_errors: u64,
}

impl StatsSnapshot {
    fn from_stats(stats: &AppStats) -> Self {
        let load = |counter: &std::sync::atomic::AtomicU64| counter.load(Ordering::Relaxed);
        Self {
            capture_accounting: stats.capture_accounting(),
            packets_captured: load(&stats.packets_captured),
            bytes_captured: load(&stats.bytes_captured),
            packets_processed: load(&stats.packets_processed),
            packets_dropped: load(&stats.packets_dropped),
            capture_packets_dropped: load(&stats.capture_packets_dropped),
            interface_packets_dropped: load(&stats.interface_packets_dropped),
            pre_attribution_packets: load(&stats.pre_attribution_packets),
            connections_tracked: load(&stats.connections_tracked),
            total_connections_created: load(&stats.total_connections_created),
            total_connections_archived: load(&stats.total_connections_archived),
            tcp_retransmits: load(&stats.total_tcp_retransmits),
            tcp_out_of_order: load(&stats.total_tcp_out_of_order),
            tcp_fast_retransmits: load(&stats.total_tcp_fast_retransmits),
            pcap_records_written: load(&stats.pcap_records_written),
            pcap_export_errors: load(&stats.pcap_export_errors),
            pcapng_records_queued: load(&stats.pcapng_records_queued),
            pcapng_records_written: load(&stats.pcapng_records_written),
            pcapng_records_annotated: load(&stats.pcapng_records_annotated),
            pcapng_records_unannotated: load(&stats.pcapng_records_unannotated),
            pcapng_records_dropped: load(&stats.pcapng_records_dropped),
            pcapng_export_errors: load(&stats.pcapng_export_errors),
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum ConnectionSnapshots {
    Basic(Vec<ConnectionSnapshot>),
    Full(Vec<FullConnectionSnapshot>),
}

trait CacheableConnection: PartialEq + Serialize {
    fn id(&self) -> &str;
    fn historic(&self) -> bool;
}
impl CacheableConnection for ConnectionSnapshot {
    fn id(&self) -> &str {
        &self.id
    }
    fn historic(&self) -> bool {
        self.historic
    }
}
impl CacheableConnection for FullConnectionSnapshot {
    fn id(&self) -> &str {
        &self.connection.id
    }
    fn historic(&self) -> bool {
        self.connection.historic
    }
}

#[derive(PartialEq, Serialize)]
pub(super) struct FullConnectionSnapshot {
    #[serde(flatten)]
    connection: ConnectionSnapshot<FullProcessSnapshot>,
    #[serde(flatten)]
    details: ConnectionDetailsSnapshot,
}

impl FullConnectionSnapshot {
    fn from_connection(connection: &Connection) -> Self {
        Self {
            connection: ConnectionSnapshot::from_connection_with_process(connection, |process| {
                FullProcessSnapshot {
                    user_group: process.uid.map(|uid| {
                        crate::accounts::format_user_group_nonblocking(uid, process.gid)
                    }),
                    process,
                }
            }),
            details: ConnectionDetailsSnapshot::new(connection),
        }
    }
}

#[derive(PartialEq, Serialize)]
pub(super) struct ConnectionSnapshot<P = ProcessSnapshot> {
    id: String,
    protocol: &'static str,
    state: String,
    local: EndpointSnapshot,
    remote: EndpointSnapshot,
    remote_is_gateway: bool,
    observed_vlan_ids: Vec<u16>,
    direction: Option<&'static str>,
    process: Option<P>,
    service: Option<String>,
    application: Option<&'static str>,
    hostname: Option<String>,
    hostname_source: Option<&'static str>,
    traffic: TrafficSnapshot,
    rtt: RttSnapshot,
    geoip: Option<GeoIpSnapshot>,
    kubernetes: Option<KubernetesSnapshot>,
    container: Option<ContainerSnapshot>,
    created_at: String,
    last_activity: String,
    historic: bool,
    closed_at: Option<String>,
}

#[derive(PartialEq, Serialize)]
struct ConnectionDetailsSnapshot {
    security: SecuritySnapshot,
    protocol_details: Vec<crate::connection_details::DetailField>,
    health_details: Vec<crate::connection_details::DetailField>,
    tcp_health: Option<TcpHealthSnapshot>,
    request_health: RequestHealthSnapshot,
    network_context: NetworkContextSnapshot,
    remote_scope: &'static str,
    attributed_hostname: Option<AttributedHostnameSnapshot>,
    lifecycle: Option<LifecycleSnapshot>,
}

// Never join capped, session-wide findings to a process by PID or address.
// Export only detector codes and registry metadata, without payload strings.
#[derive(PartialEq, Serialize)]
struct SecuritySnapshot {
    findings: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls: Option<TlsSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh: Option<SshSnapshot>,
}

#[derive(PartialEq, Serialize)]
struct TlsSnapshot {
    version: Option<&'static str>,
    version_from_server: bool,
    cipher: Option<&'static str>,
    group: Option<&'static str>,
    group_kind: Option<&'static str>,
    group_from_server: bool,
}

#[derive(PartialEq, Serialize)]
struct SshSnapshot {
    negotiated: bool,
    kex_kind: Option<&'static str>,
}

impl SecuritySnapshot {
    fn new(conn: &Connection) -> Self {
        use crate::network::{dpi, findings, types::ApplicationProtocol};
        let tls = conn
            .dpi_info
            .as_ref()
            .and_then(|d| d.application.tls_info())
            .map(|info| {
                let group = info.key_exchange_info();
                TlsSnapshot {
                    version: info.version.map(|v| v.as_str()),
                    version_from_server: info.version_from_server,
                    cipher: info.assess_cipher_suite().and_then(|c| c.name),
                    group: group.and_then(|g| g.name),
                    group_kind: group.and_then(|g| g.kind_label()),
                    group_from_server: info.key_exchange_from_server,
                }
            });
        let ssh = match conn.dpi_info.as_ref().map(|d| &d.application) {
            Some(ApplicationProtocol::Ssh(info)) => Some(SshSnapshot {
                negotiated: info.negotiated.is_some(),
                kex_kind: info
                    .negotiated
                    .as_ref()
                    .and_then(|n| n.kex.as_deref())
                    .and_then(|k| dpi::classify_ssh_kex(k).0.label()),
            }),
            _ => None,
        };
        Self {
            findings: findings::security_finding_ids(conn),
            tls,
            ssh,
        }
    }
}

#[derive(PartialEq, Serialize)]
struct LifecycleSnapshot {
    timeout_ms: u64,
    remaining_ms: u64,
}

impl LifecycleSnapshot {
    fn from_connection(connection: &Connection, now: SystemTime) -> Option<Self> {
        if connection.is_historic {
            return None;
        }
        let timeout = connection.get_timeout();
        Some(Self {
            timeout_ms: timeout.as_millis() as u64,
            remaining_ms: timeout
                .saturating_sub(connection.cleanup_age(now))
                .as_millis() as u64,
        })
    }
}

impl ConnectionSnapshot {
    fn from_connection(connection: &Connection) -> Self {
        Self::from_connection_with_process(connection, |process| process)
    }
}

impl<P> ConnectionSnapshot<P> {
    fn from_connection_with_process(
        connection: &Connection,
        map_process: impl FnOnce(ProcessSnapshot) -> P,
    ) -> Self {
        let authoritative_hostname = connection.authoritative_hostname();
        let (hostname, hostname_source) = if let Some(hostname) = authoritative_hostname {
            (Some(hostname.to_string()), Some("application"))
        } else if let Some(attributed) = &connection.attributed_hostname {
            let source = match attributed.source {
                AttributionSource::CapturedDns => "captured_dns",
            };
            (Some(attributed.name.clone()), Some(source))
        } else {
            (None, None)
        };

        let process = if connection.pid.is_some()
            || connection.process_ppid.is_some()
            || connection.process_name.is_some()
            || connection.executable.is_some()
            || connection.process_uid.is_some()
            || connection.process_gid.is_some()
            || connection.attribution_quality.is_some()
            || connection.process_lineage.is_some()
        {
            Some(ProcessSnapshot {
                pid: connection.pid,
                ppid: connection.process_ppid,
                name: connection.process_name.clone(),
                executable: connection
                    .executable
                    .as_ref()
                    .map(|path| executable_path(path)),
                uid: connection.process_uid,
                gid: connection.process_gid,
                attribution_match: connection
                    .attribution_quality
                    .map(|quality| quality.as_token()),
                lineage: connection.process_lineage.as_deref().map(|lineage| {
                    ProcessLineageSnapshot {
                        ancestors: lineage
                            .ancestors
                            .iter()
                            .map(|ancestor| ProcessAncestorSnapshot {
                                pid: ancestor.pid,
                                name: ancestor.name.clone(),
                                executable: ancestor
                                    .executable
                                    .as_ref()
                                    .map(|path| executable_path(path)),
                                started_at_unix_ms: ancestor.started_at_unix_ms,
                            })
                            .collect(),
                        truncated: lineage.truncated,
                    }
                }),
            })
        } else {
            None
        };

        let geoip = connection.geoip_info.as_ref().and_then(|info| {
            info.has_data().then(|| GeoIpSnapshot {
                country_code: info.country_code.clone(),
                country_name: info.country_name.clone(),
                asn: info.asn,
                as_org: info.as_org.clone(),
                city: info.city.clone(),
                postal_code: info.postal_code.clone(),
            })
        });

        #[cfg(feature = "kubernetes")]
        let kubernetes = connection.k8s_info.as_ref().map(|info| KubernetesSnapshot {
            pod_uid: info.pod_uid.clone(),
            pod_name: info.pod_name.clone(),
            pod_namespace: info.pod_namespace.clone(),
            container_id: info.container_id.clone(),
            container_name: info.container_name.clone(),
            cgroup_path: info.cgroup_path.clone(),
        });
        #[cfg(not(feature = "kubernetes"))]
        let kubernetes = None;

        Self {
            id: connection_id(connection),
            protocol: connection.protocol.as_str(),
            state: connection.state().into_owned(),
            local: EndpointSnapshot {
                ip: connection.local_addr.ip().to_string(),
                port: connection.local_addr.port(),
                address_kind: connection.local_addr_kind.as_token(),
            },
            remote: EndpointSnapshot {
                ip: connection.remote_addr.ip().to_string(),
                port: connection.remote_addr.port(),
                address_kind: connection.remote_addr_kind.as_token(),
            },
            remote_is_gateway: connection.remote_is_gateway,
            observed_vlan_ids: connection.observed_vlan_ids.clone(),
            direction: connection
                .connection_direction
                .map(|outgoing| if outgoing { "outbound" } else { "inbound" }),
            process: process.map(map_process),
            service: connection.service_name.clone(),
            application: connection
                .dpi_info
                .as_ref()
                .map(|dpi| dpi.application.sort_key()),
            hostname,
            hostname_source,
            traffic: TrafficSnapshot {
                bytes_sent: connection.bytes_sent,
                bytes_received: connection.bytes_received,
                packets_sent: connection.packets_sent,
                packets_received: connection.packets_received,
                outgoing_bytes_per_second: finite(connection.current_outgoing_rate_bps),
                incoming_bytes_per_second: finite(connection.current_incoming_rate_bps),
            },
            rtt: RttSnapshot {
                current_ms: duration_ms(connection.current_rtt()),
                initial_ms: duration_ms(connection.initial_rtt),
                tcp_smoothed_ms: duration_ms(
                    connection
                        .tcp_analytics
                        .as_ref()
                        .and_then(|analytics| analytics.smoothed_rtt),
                ),
                dns_response_ms: duration_ms(connection.dns_response_time),
                llmnr_response_ms: duration_ms(connection.llmnr_response_time),
                netbios_response_ms: duration_ms(connection.netbios_response_time),
                icmp_echo_ms: duration_ms(connection.icmp_echo_rtt),
                stun_ms: duration_ms(connection.stun_rtt),
                ntp_ms: duration_ms(connection.ntp_rtt),
            },
            geoip,
            kubernetes,
            container: connection
                .container_info
                .as_ref()
                .map(|c| ContainerSnapshot {
                    runtime: c.runtime.as_str(),
                    id: c.id.clone(),
                    name: c.name.clone(),
                    cgroup_path: c.cgroup_path.clone(),
                }),
            created_at: timestamp(connection.created_at),
            last_activity: timestamp(connection.last_activity),
            historic: connection.is_historic,
            closed_at: connection.closed_at.map(timestamp),
        }
    }
}

impl ConnectionDetailsSnapshot {
    fn new(connection: &Connection) -> Self {
        Self {
            security: SecuritySnapshot::new(connection),
            protocol_details: crate::connection_details::application_fields(connection),
            health_details: crate::connection_details::health_fields(connection),
            tcp_health: connection
                .tcp_analytics
                .as_ref()
                .map(|a| TcpHealthSnapshot {
                    retransmits: a.retransmit_count,
                    out_of_order: a.out_of_order_count,
                    duplicate_acks: a.duplicate_ack_count,
                    fast_retransmits: a.fast_retransmit_count,
                    local_receive_window: a.last_window_out.map(WindowSnapshot::from),
                    remote_receive_window: a.last_window_in.map(WindowSnapshot::from),
                }),
            request_health: RequestHealthSnapshot {
                retries: connection
                    .protocol_health
                    .request_observed
                    .then_some(connection.protocol_health.request_retry_count),
                timeouts: connection
                    .protocol_health
                    .request_observed
                    .then_some(connection.protocol_health.request_timeout_count),
                quic_retries: connection.protocol_health.quic_retry_count,
                quic_version_negotiations: connection
                    .protocol_health
                    .quic_version_negotiation_count,
            },
            network_context: NetworkContextSnapshot::default(),
            remote_scope: if connection.remote_addr_kind
                == crate::network::types::AddrKind::Broadcast
            {
                crate::network::bogon::Scope::Broadcast
            } else {
                crate::network::bogon::classify(connection.remote_addr.ip())
            }
            .label(),
            attributed_hostname: connection.attributed_hostname.as_ref().map(|a| {
                AttributedHostnameSnapshot {
                    name: a.name.clone(),
                    source: "captured_dns",
                    observed_at: timestamp(a.observed_at),
                }
            }),
            lifecycle: LifecycleSnapshot::from_connection(connection, SystemTime::now()),
        }
    }
}

#[derive(PartialEq, Serialize, Default)]
struct NetworkContextSnapshot {
    local_hostname: Option<String>,
    remote_hostname: Option<String>,
    local_mac: Option<NeighborSnapshot>,
    remote_mac: Option<NeighborSnapshot>,
}
#[derive(PartialEq, Serialize)]
struct NeighborSnapshot {
    mac: String,
    vendor: Option<String>,
}
impl From<crate::network::neighbors::NeighborEntry> for NeighborSnapshot {
    fn from(n: crate::network::neighbors::NeighborEntry) -> Self {
        Self {
            mac: n.mac,
            vendor: n.vendor,
        }
    }
}
#[derive(PartialEq, Serialize)]
struct AttributedHostnameSnapshot {
    name: String,
    source: &'static str,
    observed_at: String,
}
#[derive(PartialEq, Serialize)]
struct TcpHealthSnapshot {
    retransmits: u64,
    out_of_order: u64,
    duplicate_acks: u64,
    fast_retransmits: u64,
    local_receive_window: Option<WindowSnapshot>,
    remote_receive_window: Option<WindowSnapshot>,
}
#[derive(PartialEq, Serialize)]
struct WindowSnapshot {
    bytes: u64,
    scale_known: bool,
}
impl From<crate::network::types::WindowSample> for WindowSnapshot {
    fn from(w: crate::network::types::WindowSample) -> Self {
        Self {
            bytes: w.bytes(),
            scale_known: w.scale_known,
        }
    }
}
#[derive(PartialEq, Serialize)]
struct RequestHealthSnapshot {
    retries: Option<u64>,
    timeouts: Option<u64>,
    quic_retries: u64,
    quic_version_negotiations: u64,
}

#[derive(PartialEq, Serialize)]
struct EndpointSnapshot {
    ip: String,
    port: u16,
    address_kind: &'static str,
}

#[derive(PartialEq, Serialize)]
struct FullProcessSnapshot {
    #[serde(flatten)]
    process: ProcessSnapshot,
    user_group: Option<String>,
}

#[derive(PartialEq, Serialize)]
pub(super) struct ProcessSnapshot {
    pid: Option<u32>,
    ppid: Option<u32>,
    name: Option<String>,
    executable: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    attribution_match: Option<&'static str>,
    lineage: Option<ProcessLineageSnapshot>,
}

#[derive(PartialEq, Serialize)]
struct ProcessLineageSnapshot {
    ancestors: Vec<ProcessAncestorSnapshot>,
    truncated: bool,
}

#[derive(PartialEq, Serialize)]
struct ProcessAncestorSnapshot {
    pid: u32,
    name: String,
    executable: Option<String>,
    started_at_unix_ms: Option<u64>,
}

#[derive(PartialEq, Serialize)]
struct TrafficSnapshot {
    bytes_sent: u64,
    bytes_received: u64,
    packets_sent: u64,
    packets_received: u64,
    outgoing_bytes_per_second: Option<JsonFloat>,
    incoming_bytes_per_second: Option<JsonFloat>,
}

#[derive(PartialEq, Serialize)]
struct RttSnapshot {
    current_ms: Option<JsonFloat>,
    initial_ms: Option<JsonFloat>,
    tcp_smoothed_ms: Option<JsonFloat>,
    dns_response_ms: Option<JsonFloat>,
    llmnr_response_ms: Option<JsonFloat>,
    netbios_response_ms: Option<JsonFloat>,
    icmp_echo_ms: Option<JsonFloat>,
    stun_ms: Option<JsonFloat>,
    ntp_ms: Option<JsonFloat>,
}

#[derive(PartialEq, Serialize)]
struct GeoIpSnapshot {
    country_code: Option<String>,
    country_name: Option<String>,
    asn: Option<u32>,
    as_org: Option<String>,
    city: Option<String>,
    postal_code: Option<String>,
}

#[derive(PartialEq, Serialize)]
struct ContainerSnapshot {
    runtime: &'static str,
    id: String,
    name: Option<String>,
    cgroup_path: Option<String>,
}

#[derive(PartialEq, Serialize)]
struct KubernetesSnapshot {
    pod_uid: Option<String>,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    container_id: Option<String>,
    container_name: Option<String>,
    cgroup_path: Option<String>,
}

fn executable_path(path: &std::path::Path) -> String {
    // Validate UTF-8 directly on the common path, retaining the existing
    // replacement behavior for non-Unicode paths.
    match path.to_str() {
        Some(path) => path.to_owned(),
        None => path.to_string_lossy().into_owned(),
    }
}

fn timestamp(time: SystemTime) -> String {
    crate::timestamps::headless_time(time)
}

fn connection_id(connection: &Connection) -> String {
    // Tracker keys distinguish active and archived entries, but a consumer
    // needs one identity throughout a flow's lifetime, including tuple reuse.
    let (seconds, nanos) = crate::timestamps::unix_timestamp_parts(connection.created_at);
    format!(
        "{}:{seconds}.{nanos:09}",
        ConnectionKey::from_connection(connection),
    )
}

// JSON distinguishes signed zero. Compare float bits so cache reuse preserves
// the exact encoding as well as the numeric value. Non-finite values stay null.
#[derive(Serialize)]
#[serde(transparent)]
struct JsonFloat(f64);

impl PartialEq for JsonFloat {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

fn finite(value: f64) -> Option<JsonFloat> {
    value.is_finite().then_some(JsonFloat(value))
}

fn duration_ms(value: Option<Duration>) -> Option<JsonFloat> {
    value.and_then(|duration| finite(duration.as_secs_f64() * 1_000.0))
}

#[cfg(test)]
mod cache_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headless::{
        shutdown_failure,
        tests::{app_with_connections, object_keys},
    };
    use crate::network::types::{Protocol, ProtocolState, TcpState};

    #[test]
    fn full_details_never_emit_snmp_community() {
        use crate::network::types::{
            ApplicationProtocol, DpiInfo, SnmpInfo, SnmpPduType, SnmpVersion,
        };
        let mut conn = app_with_connections().get_connections().pop().unwrap();
        // Even manually populated or legacy metadata must stay out of output.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Snmp(SnmpInfo {
                version: SnmpVersion::V2c,
                community: Some("sentinel-community".into()),
                pdu_type: SnmpPduType::GetRequest,
                v3_security_level: None,
                v3_discovery: false,
            }),
        });
        let json = serde_json::to_string(&FullConnectionSnapshot::from_connection(&conn)).unwrap();
        assert!(!json.contains("sentinel-community"));
    }

    #[test]
    fn rich_connection_details_keep_observations_and_missing_measurements_distinct() {
        use crate::network::types::{
            ApplicationProtocol, DpiInfo, HttpsInfo, TlsInfo, TlsVersion, WindowSample,
        };
        let app = app_with_connections();
        let mut c = app
            .get_connections()
            .into_iter()
            .find(|c| c.protocol == Protocol::Tcp)
            .unwrap();
        c.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    sni: Some("example.org".into()),
                    alpn: vec!["h2".into()],
                    cipher_suite: Some(0x1301),
                    alert: None,
                    ..TlsInfo::new()
                }),
            }),
        });
        c.packets_received = 42;
        let tcp = c.tcp_analytics.as_mut().unwrap();
        tcp.retransmit_count = 3;
        tcp.last_window_in = Some(WindowSample {
            raw: 1024,
            shift: 0,
            scale_known: false,
        });
        tcp.last_window_out = Some(WindowSample {
            raw: 1024,
            shift: 7,
            scale_known: true,
        });
        let value = serde_json::to_value(FullConnectionSnapshot::from_connection(&c)).unwrap();
        let fields = value["protocol_details"].as_array().unwrap();
        assert!(
            fields
                .iter()
                .any(|f| f["label"] == "SNI" && f["value"] == "example.org")
        );
        assert!(
            fields
                .iter()
                .any(|f| f["label"] == "TLS Version" && f["value"] == "TLS 1.3")
        );
        assert!(
            fields
                .iter()
                .any(|f| f["label"] == "ALPN" && f["value"] == "h2")
        );
        assert!(fields.iter().any(
            |f| f["label"] == "Cipher Suite" && f["value"].as_str().unwrap().contains("0x1301")
        ));
        assert_eq!(value["tcp_health"]["retransmits"], 3);
        assert_eq!(value["tcp_health"]["local_receive_window"]["bytes"], 131072);
        assert_eq!(
            value["tcp_health"]["remote_receive_window"]["scale_known"],
            false
        );
        assert_eq!(value["traffic"]["packets_received"], 42);
        assert!(value["request_health"]["retries"].is_null());
        assert!(value["network_context"]["remote_mac"].is_null());
        c.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo { tls_info: None }),
        });
        let value = serde_json::to_value(FullConnectionSnapshot::from_connection(&c)).unwrap();
        assert_eq!(value["protocol_details"].as_array().unwrap().len(), 7);
        assert!(
            value["protocol_details"]
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["value"].is_null())
        );
    }

    #[test]
    fn capture_totals_survive_stats_snapshot_and_reset_in_wire_output() {
        let stats = AppStats::default();
        stats.packets_captured.store(3, Ordering::Relaxed);
        stats.bytes_captured.store(10_560, Ordering::Relaxed);
        stats.reset_counters();

        let value = serde_json::to_value(StatsSnapshot::from_stats(&stats.snapshot())).unwrap();
        assert_eq!(value["packets_captured"], 3);
        assert_eq!(value["bytes_captured"], 10_560);
        assert_eq!(value["packets_processed"], 0);
    }

    #[test]
    fn snapshots_export_observed_vlan_ids_including_priority_tags() {
        let app = app_with_connections();
        let mut connection = app.get_connections()[0].clone();
        let snapshot = ConnectionSnapshot::from_connection(&connection);
        assert_eq!(
            serde_json::to_value(snapshot).unwrap()["observed_vlan_ids"],
            serde_json::json!([])
        );
        connection.observed_vlan_ids = vec![0, 42, 100];
        let snapshot = ConnectionSnapshot::from_connection(&connection);
        assert_eq!(
            serde_json::to_value(snapshot).unwrap()["observed_vlan_ids"],
            serde_json::json!([0, 42, 100])
        );
    }

    #[test]
    fn database_classifications_appear_in_headless_output() {
        use crate::network::types::{
            ApplicationProtocol, DpiInfo, MySqlInfo, PostgreSqlInfo, RedisInfo,
        };
        let app = app_with_connections();
        let mut connection = app.get_connections()[0].clone();
        for (name, application) in [
            ("MySQL", ApplicationProtocol::MySql(MySqlInfo::default())),
            (
                "PostgreSQL",
                ApplicationProtocol::PostgreSql(PostgreSqlInfo::default()),
            ),
            (
                "Redis",
                ApplicationProtocol::Redis(RedisInfo {
                    command: "GET".into(),
                    requested_version: None,
                    requested_database: None,
                    has_cleartext_auth: false,
                }),
            ),
        ] {
            connection.dpi_info = Some(DpiInfo { application });
            let snapshot = ConnectionSnapshot::from_connection(&connection);
            assert_eq!(serde_json::to_value(snapshot).unwrap()["application"], name);
        }
    }

    #[test]
    fn executable_paths_keep_display_encoding() {
        let mut paths = vec![
            std::path::PathBuf::from("/usr/bin/client"),
            std::path::PathBuf::from("/home/用户/client"),
            std::path::PathBuf::from(format!("/profile/{}/client", "x".repeat(4096))),
        ];
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            paths.push(std::ffi::OsString::from_vec(b"/bin/invalid-\xff".to_vec()).into());
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            paths.push(std::ffi::OsString::from_wide(&[67, 58, 92, 0xd800, 97]).into());
        }
        let app = app_with_connections();
        let mut connection = app.get_connections().remove(0);
        for path in paths {
            let expected = path.display().to_string();
            connection.executable = Some(path.into());
            let record =
                serde_json::to_value(ConnectionSnapshot::from_connection(&connection)).unwrap();
            assert_eq!(record["process"]["executable"], expected);
        }
    }

    #[test]
    fn version_one_schema_keys_and_protocol_timings_are_stable() {
        let app = app_with_connections();
        let (_, snapshot) =
            SnapshotEnvelope::new(&app, None, RuntimePhase::Running, None, None, false);
        let value = serde_json::to_value(snapshot).unwrap();

        assert_eq!(
            object_keys(&value),
            [
                "connection_count",
                "connections",
                "filter",
                "runtime",
                "sandbox",
                "schema_version",
                "stats",
                "tcp_attempts",
                "timestamp",
                "type",
            ]
        );
        assert_eq!(
            object_keys(&value["runtime"]),
            [
                "capture_error",
                "capture_status",
                "interface",
                "process_detection",
                "shutdown",
                "snapshot_generation",
                "status",
                "termination_reason",
            ]
        );
        assert_eq!(
            object_keys(&value["runtime"]["process_detection"]),
            [
                "degradation_reason",
                "degraded",
                "method",
                "unavailable_feature",
            ]
        );
        assert_eq!(
            object_keys(&value["sandbox"]),
            [
                "filesystem_restricted",
                "message",
                "network_restricted",
                "status",
                "uid_dropped",
            ]
        );
        assert_eq!(
            object_keys(&value["stats"]),
            [
                "bytes_captured",
                "capture_packets_dropped",
                "connections_tracked",
                "interface_packets_dropped",
                "packets_captured",
                "packets_dropped",
                "packets_processed",
                "pcap_export_errors",
                "pcap_records_written",
                "pcapng_export_errors",
                "pcapng_records_annotated",
                "pcapng_records_dropped",
                "pcapng_records_queued",
                "pcapng_records_unannotated",
                "pcapng_records_written",
                "pre_attribution_packets",
                "tcp_fast_retransmits",
                "tcp_out_of_order",
                "tcp_retransmits",
                "total_connections_archived",
                "total_connections_created",
            ]
        );

        let connection = value["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connection| connection["protocol"] == "TCP")
            .unwrap();
        assert_eq!(
            object_keys(connection),
            [
                "application",
                "closed_at",
                "container",
                "created_at",
                "direction",
                "geoip",
                "historic",
                "hostname",
                "hostname_source",
                "id",
                "kubernetes",
                "last_activity",
                "local",
                "observed_vlan_ids",
                "process",
                "protocol",
                "remote",
                "remote_is_gateway",
                "rtt",
                "service",
                "state",
                "traffic",
            ]
        );
        assert_eq!(
            object_keys(&connection["local"]),
            ["address_kind", "ip", "port"]
        );
        assert_eq!(
            object_keys(&connection["remote"]),
            ["address_kind", "ip", "port"]
        );
        assert_eq!(
            object_keys(&connection["process"]),
            [
                "attribution_match",
                "executable",
                "gid",
                "lineage",
                "name",
                "pid",
                "ppid",
                "uid",
            ]
        );
        assert_eq!(
            object_keys(&connection["traffic"]),
            [
                "bytes_received",
                "bytes_sent",
                "incoming_bytes_per_second",
                "outgoing_bytes_per_second",
                "packets_received",
                "packets_sent",
            ]
        );
        assert_eq!(
            object_keys(&connection["rtt"]),
            [
                "current_ms",
                "dns_response_ms",
                "icmp_echo_ms",
                "initial_ms",
                "llmnr_response_ms",
                "netbios_response_ms",
                "ntp_ms",
                "stun_ms",
                "tcp_smoothed_ms",
            ]
        );
        assert_eq!(connection["rtt"]["current_ms"], 18.0);
        assert_eq!(connection["rtt"]["initial_ms"], 11.0);
        assert_eq!(connection["rtt"]["tcp_smoothed_ms"], 18.0);
        assert_eq!(connection["rtt"]["dns_response_ms"], 12.0);
        assert_eq!(connection["rtt"]["llmnr_response_ms"], 13.0);
        assert_eq!(connection["rtt"]["netbios_response_ms"], 14.0);
        assert_eq!(connection["rtt"]["icmp_echo_ms"], 15.0);
        assert_eq!(connection["rtt"]["stun_ms"], 16.0);
        assert_eq!(connection["rtt"]["ntp_ms"], 17.0);
        assert!(connection["traffic"]["outgoing_bytes_per_second"].is_null());
        assert!(connection["traffic"]["incoming_bytes_per_second"].is_null());
        assert_eq!(
            value["connection_count"],
            value["connections"].as_array().unwrap().len()
        );
        assert!(value["filter"].is_null());
        time::OffsetDateTime::parse(
            value["timestamp"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let ids: Vec<_> = value["connections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|connection| connection["id"].as_str().unwrap())
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] <= pair[1]));

        let lineage = serde_json::to_value(ProcessLineageSnapshot {
            ancestors: vec![ProcessAncestorSnapshot {
                pid: 1,
                name: "init".to_string(),
                executable: None,
                started_at_unix_ms: None,
            }],
            truncated: false,
        })
        .unwrap();
        assert_eq!(object_keys(&lineage), ["ancestors", "truncated"]);
        assert_eq!(
            object_keys(&lineage["ancestors"][0]),
            ["executable", "name", "pid", "started_at_unix_ms"]
        );

        let geoip = serde_json::to_value(GeoIpSnapshot {
            country_code: None,
            country_name: None,
            asn: None,
            as_org: None,
            city: None,
            postal_code: None,
        })
        .unwrap();
        assert_eq!(
            object_keys(&geoip),
            [
                "as_org",
                "asn",
                "city",
                "country_code",
                "country_name",
                "postal_code",
            ]
        );

        let kubernetes = serde_json::to_value(KubernetesSnapshot {
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: None,
            container_name: None,
            cgroup_path: None,
        })
        .unwrap();
        assert_eq!(
            object_keys(&kubernetes),
            [
                "cgroup_path",
                "container_id",
                "container_name",
                "pod_name",
                "pod_namespace",
                "pod_uid",
            ]
        );
    }

    #[test]
    fn connection_identity_survives_archival_and_distinguishes_tuple_reuse() {
        let mut connection = Connection::new(
            Protocol::Tcp,
            "127.0.0.1:45000".parse().unwrap(),
            "93.184.216.34:443".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );
        connection.created_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let live = serde_json::to_value(ConnectionSnapshot::from_connection(&connection)).unwrap();
        connection.is_historic = true;
        connection.closed_at = Some(connection.created_at + Duration::from_secs(1));
        let archived =
            serde_json::to_value(ConnectionSnapshot::from_connection(&connection)).unwrap();
        assert_eq!(live["id"], archived["id"]);

        connection.is_historic = false;
        connection.closed_at = None;
        connection.created_at += Duration::from_nanos(100);
        let reused =
            serde_json::to_value(ConnectionSnapshot::from_connection(&connection)).unwrap();
        assert_ne!(live["id"], reused["id"]);
        assert_eq!(live["local"], reused["local"]);
        assert_eq!(live["remote"], reused["remote"]);
    }

    #[test]
    fn lifecycle_uses_engine_cleanup_clock_and_stops_at_archival() {
        let now = SystemTime::now();
        let mut connection = Connection::new(
            Protocol::Tcp,
            "127.0.0.1:45000".parse().unwrap(),
            "93.184.216.34:443".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Closed),
        );
        let timeout = connection.get_timeout();
        connection.terminal_since = Some(now - timeout / 2);
        connection.last_activity = now;
        let lifecycle = LifecycleSnapshot::from_connection(&connection, now).unwrap();
        assert_eq!(lifecycle.timeout_ms, timeout.as_millis() as u64);
        assert_eq!(lifecycle.remaining_ms, (timeout / 2).as_millis() as u64);
        let expired = LifecycleSnapshot::from_connection(&connection, now + timeout).unwrap();
        assert_eq!(expired.remaining_ms, 0);
        connection.is_historic = true;
        assert!(LifecycleSnapshot::from_connection(&connection, now).is_none());
        connection.is_historic = false;
        connection.protocol_state = ProtocolState::Tcp(TcpState::Established);
        connection.last_activity = now - Duration::from_secs(10);
        let active = LifecycleSnapshot::from_connection(&connection, now).unwrap();
        assert_eq!(active.remaining_ms, active.timeout_ms - 10_000);
    }

    #[test]
    fn traffic_rates_serialize_explicit_byte_units() {
        let mut connection = Connection::new(
            Protocol::Udp,
            "127.0.0.1:45000".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            ProtocolState::Udp,
        );
        connection.current_outgoing_rate_bps = 125.0;
        connection.current_incoming_rate_bps = 250.0;
        let value = serde_json::to_value(ConnectionSnapshot::from_connection(&connection)).unwrap();
        assert_eq!(value["traffic"]["outgoing_bytes_per_second"], 125.0);
        assert_eq!(value["traffic"]["incoming_bytes_per_second"], 250.0);
        assert!(value["traffic"].get("outgoing_rate_bps").is_none());
        assert!(value["traffic"].get("incoming_rate_bps").is_none());
    }

    #[test]
    fn terminal_status_keeps_timed_out_workers_in_stopping_phase() {
        let app = app_with_connections();
        for report in [
            StopReport {
                timed_out_workers: 1,
                ..StopReport::default()
            },
            StopReport {
                timed_out_workers: 1,
                panicked_workers: 1,
                output_errors: 1,
                ..StopReport::default()
            },
        ] {
            let failure = shutdown_failure(report).unwrap();
            let (_, snapshot) = SnapshotEnvelope::new(
                &app,
                None,
                RuntimePhase::after_stop(report, true),
                Some(failure.kind.termination_reason()),
                Some(report),
                false,
            );
            let value = serde_json::to_value(snapshot).unwrap();
            assert_eq!(value["runtime"]["status"], "stopping");
            assert_eq!(value["runtime"]["termination_reason"], "runtime_failed");
            assert_eq!(value["runtime"]["shutdown"]["timed_out_workers"], 1);
        }
    }

    #[test]
    fn process_snapshot_keeps_metadata_without_a_pid_name_or_executable() {
        let mut connection = Connection::new(
            Protocol::Udp,
            "127.0.0.1:40000".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            ProtocolState::Udp,
        );
        connection.process_ppid = Some(7);

        let value = serde_json::to_value(ConnectionSnapshot::from_connection(&connection)).unwrap();

        assert_eq!(value["process"]["ppid"], 7);
        assert!(value["process"]["pid"].is_null());
        assert!(value["process"]["name"].is_null());
        assert!(value["process"]["executable"].is_null());
    }

    #[test]
    fn whitespace_only_filter_serializes_as_null() {
        let app = app_with_connections();
        let (_, snapshot) =
            SnapshotEnvelope::new(&app, Some(" \t "), RuntimePhase::Running, None, None, false);
        let value = serde_json::to_value(snapshot).unwrap();

        assert!(value["filter"].is_null());
        assert_eq!(value["connection_count"], 2);
    }

    #[test]
    fn generic_container_snapshot_has_stable_fields() {
        use crate::network::types::{ContainerInfo, ContainerRuntime};
        let mut conn = Connection::new(
            Protocol::Udp,
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:5678".parse().unwrap(),
            ProtocolState::Udp,
        );
        conn.container_info = Some(ContainerInfo {
            runtime: ContainerRuntime::Lxc,
            id: "web".into(),
            name: Some("web".into()),
            cgroup_path: Some("/lxc.payload.web".into()),
        });
        let value = serde_json::to_value(ConnectionSnapshot::from_connection(&conn)).unwrap();
        assert_eq!(
            object_keys(&value["container"]),
            ["cgroup_path", "id", "name", "runtime"]
        );
        assert_eq!(value["container"]["runtime"], "lxc");
        assert_eq!(value["container"]["id"], "web");
        assert_eq!(value["container"]["name"], "web");
        assert_eq!(value["container"]["cgroup_path"], "/lxc.payload.web");
    }
}

// Additive snapshot evidence. It is independent of connection display filters
// and is emitted in full in both ordinary and incremental JSON snapshots.
#[derive(Serialize)]
struct TcpAttemptSummary {
    window_seconds: u64,
    timeout_seconds: u64,
    pending: usize,
    omitted_since_clear: u64,
    total: TcpAttemptCounts,
    destinations: Vec<TcpAttemptDestination>,
    recent_issues: Vec<TcpAttemptIssue>,
}

#[derive(Serialize)]
struct TcpAttemptCounts {
    completed: u64,
    established: u64,
    reset: u64,
    no_handshake_observed: u64,
    superseded: u64,
    syn_retries: u64,
    anomalous: u64,
    recovered_anomalies: u64,
}
impl From<crate::network::tcp_attempts::AttemptCounts> for TcpAttemptCounts {
    fn from(c: crate::network::tcp_attempts::AttemptCounts) -> Self {
        Self {
            completed: c.completed,
            established: c.established,
            reset: c.reset,
            no_handshake_observed: c.no_handshake,
            superseded: c.superseded,
            syn_retries: c.syn_retries,
            anomalous: c.anomalous,
            recovered_anomalies: c.recovered_anomalies,
        }
    }
}
#[derive(Serialize)]
struct TcpAttemptDestination {
    address: String,
    ip_version: u8,
    #[serde(flatten)]
    counts: TcpAttemptCounts,
}
#[derive(Serialize)]
struct TcpAttemptIssue {
    local_address: String,
    remote_address: String,
    started_at: String,
    finished_at: String,
    initial_sequence: u32,
    expected_acknowledgment: u32,
    last_unexpected_acknowledgment: Option<u32>,
    outcome: &'static str,
    syn_retries: u64,
    unexpected_acks: u64,
    invalid_syn_acks: u64,
    local_resets: u64,
}
impl From<&crate::network::tcp_attempts::TcpAttemptSnapshot> for TcpAttemptSummary {
    fn from(s: &crate::network::tcp_attempts::TcpAttemptSnapshot) -> Self {
        Self {
            window_seconds: crate::network::tcp_attempts::WINDOW.as_secs(),
            timeout_seconds: crate::network::tcp_attempts::ATTEMPT_TIMEOUT.as_secs(),
            pending: s.pending,
            omitted_since_clear: s.omitted,
            total: s.total.clone().into(),
            destinations: s
                .destinations
                .iter()
                .map(|(address, counts)| TcpAttemptDestination {
                    address: address.to_string(),
                    ip_version: if address.is_ipv4() { 4 } else { 6 },
                    counts: counts.clone().into(),
                })
                .collect(),
            recent_issues: s
                .recent_issues
                .iter()
                .map(|a| TcpAttemptIssue {
                    local_address: a.key.local_addr.to_string(),
                    remote_address: a.key.remote_addr.to_string(),
                    started_at: timestamp(a.started_at),
                    finished_at: timestamp(a.finished_at),
                    initial_sequence: a.initial_sequence,
                    expected_acknowledgment: a.expected_acknowledgment,
                    last_unexpected_acknowledgment: a.last_unexpected_acknowledgment,
                    outcome: a.outcome.label(),
                    syn_retries: a.syn_retries,
                    unexpected_acks: a.unexpected_acks,
                    invalid_syn_acks: a.invalid_syn_acks,
                    local_resets: a.local_resets,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tcp_attempt_json_tests {
    use super::*;
    use crate::network::tcp_attempts::{
        AttemptCounts, AttemptOutcome, TcpAttempt, TcpAttemptSnapshot,
    };
    use crate::network::types::Protocol;

    #[test]
    fn exports_destination_family_outcome_and_packet_evidence() {
        let key = ConnectionKey::new(
            Protocol::Tcp,
            "[2001:db8::1]:40000".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        );
        let counts = AttemptCounts {
            completed: 1,
            no_handshake: 1,
            anomalous: 1,
            syn_retries: 2,
            ..Default::default()
        };
        let snapshot = TcpAttemptSnapshot {
            total: counts.clone(),
            destinations: [(key.remote_addr, counts)].into(),
            pending: 1,
            omitted: 3,
            recent_issues: vec![TcpAttempt {
                key,
                connection_created_at: None,
                started_at: SystemTime::UNIX_EPOCH,
                finished_at: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
                initial_sequence: 1000,
                expected_acknowledgment: 1001,
                last_unexpected_acknowledgment: Some(999999),
                outcome: AttemptOutcome::NoHandshake,
                syn_retries: 2,
                unexpected_acks: 2,
                invalid_syn_acks: 0,
                local_resets: 2,
            }],
        };
        let value = serde_json::to_value(TcpAttemptSummary::from(&snapshot)).unwrap();
        assert_eq!(value["window_seconds"], 300);
        assert_eq!(value["timeout_seconds"], 10);
        assert_eq!(value["omitted_since_clear"], 3);
        assert_eq!(value["destinations"][0]["ip_version"], 6);
        assert_eq!(value["destinations"][0]["address"], "[2001:db8::2]:443");
        assert_eq!(value["total"]["no_handshake_observed"], 1);
        assert_eq!(
            value["recent_issues"][0]["outcome"],
            "no_handshake_observed"
        );
        assert_eq!(value["recent_issues"][0]["unexpected_acks"], 2);
        assert_eq!(value["recent_issues"][0]["local_resets"], 2);
        assert_eq!(value["recent_issues"][0]["initial_sequence"], 1000);
        assert_eq!(value["recent_issues"][0]["expected_acknowledgment"], 1001);
        assert_eq!(
            value["recent_issues"][0]["last_unexpected_acknowledgment"],
            999999
        );
    }
}

#[derive(Serialize)]
struct FindingsSnapshot {
    summary: FindingsSummarySnapshot,
    items: Vec<FindingEntrySnapshot>,
}

#[derive(Serialize)]
struct FindingsSummarySnapshot {
    errors: usize,
    warnings: usize,
    total_attention: usize,
}

#[derive(Serialize)]
struct FindingEntrySnapshot {
    id: &'static str,
    category: &'static str,
    title: &'static str,
    severity: &'static str,
    summary: String,
    hint: &'static str,
    window: &'static str,
    affected_count: usize,
    observations: Vec<FindingObservationSnapshot>,
}

#[derive(Serialize)]
struct FindingObservationSnapshot {
    severity: &'static str,
    subject: String,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_addr: Option<String>,
}

impl FindingsSnapshot {
    fn from_report(report: &FindingsReport) -> Self {
        Self {
            summary: FindingsSummarySnapshot {
                errors: report.summary.errors,
                warnings: report.summary.warnings,
                total_attention: report.summary.attention_count(),
            },
            items: report
                .entries
                .iter()
                .map(|entry| FindingEntrySnapshot {
                    id: entry.id.as_str(),
                    category: entry.id.category().as_str(),
                    title: entry.id.title(),
                    severity: entry.severity.as_str(),
                    summary: entry.summary.clone(),
                    hint: entry.id.hint(),
                    window: entry.window_label,
                    affected_count: entry.affected_count,
                    observations: entry
                        .observations
                        .iter()
                        .map(|obs| FindingObservationSnapshot {
                            severity: obs.severity.as_str(),
                            subject: obs.subject.clone(),
                            detail: obs.detail.clone(),
                            process_name: obs.process_name.clone(),
                            pid: obs.pid,
                            remote_addr: obs.remote_addr.map(|addr| addr.to_string()),
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod findings_json_tests {
    use super::*;
    use crate::app::Config;
    use crate::network::types::{
        ApplicationProtocol, DpiInfo, HttpInfo, HttpVersion, HttpsInfo, Protocol, ProtocolState,
        TcpState, TlsAlert, TlsAlertLevel, TlsInfo, TlsVersion,
    };

    #[test]
    fn full_details_exports_structured_findings_while_compact_omits_them() {
        let app = App::new(Config {
            resolve_dns: false,
            disable_geoip: true,
            ..Config::default()
        })
        .unwrap();

        let mut tls = Connection::new(
            Protocol::Tcp,
            "192.168.1.10:50100".parse().unwrap(),
            "198.51.100.20:443".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );
        tls.process_name = Some("legacy-client".into());
        tls.pid = Some(777);
        tls.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls10),
                    sni: Some("old.example".into()),
                    alert: Some(TlsAlert {
                        level: TlsAlertLevel::Fatal,
                        description: 40,
                    }),
                    ..TlsInfo::new()
                }),
            }),
        });

        let mut http = Connection::new(
            Protocol::Tcp,
            "192.168.1.10:50101".parse().unwrap(),
            "198.51.100.21:80".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );
        http.process_name = Some("curl".into());
        http.pid = Some(888);
        http.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Http(HttpInfo {
                version: HttpVersion::Http11,
                method: Some("GET".into()),
                host: Some("intranet.local".into()),
                path: Some("/admin".into()),
                status_code: Some(503),
                status_token: Some("503".into()),
                user_agent: None,
                has_basic_auth: true,
                has_bearer_auth: false,
                has_proxy_auth: false,
            }),
        });
        app.set_connections_snapshot_for_test(vec![tls, http]);

        let (_, compact) =
            SnapshotEnvelope::new(&app, None, RuntimePhase::Running, None, None, false);
        assert!(
            serde_json::to_value(compact)
                .unwrap()
                .get("findings")
                .is_none()
        );

        let (_, full) = SnapshotEnvelope::new(&app, None, RuntimePhase::Running, None, None, true);
        let full = serde_json::to_value(full).unwrap();
        let connections = full["connections"].as_array().unwrap();
        let security = |pid| {
            &connections
                .iter()
                .find(|c| c["process"]["pid"] == pid)
                .unwrap()["security"]
        };
        assert_eq!(security(777)["findings"], serde_json::json!(["tls_alert"]));
        assert_eq!(security(777)["tls"]["version_from_server"], false);
        assert_eq!(
            security(888)["findings"],
            serde_json::json!(["http_cleartext_auth"])
        );
        let findings = &full["findings"];
        assert_eq!(findings["summary"]["errors"], 2);
        assert_eq!(findings["summary"]["warnings"], 1);
        let items = findings["items"].as_array().unwrap();
        let tls_item = items.iter().find(|i| i["id"] == "tls_health").unwrap();
        assert_eq!(tls_item["observations"][0]["process_name"], "legacy-client");
        assert!(
            tls_item["observations"][0]["detail"]
                .as_str()
                .unwrap()
                .contains("handshake_failure")
        );
        assert_eq!(
            items.iter().find(|i| i["id"] == "http_errors").unwrap()["severity"],
            "error"
        );
        assert_eq!(
            items
                .iter()
                .find(|i| i["id"] == "cleartext_protocols")
                .unwrap()["severity"],
            "warning"
        );
    }
}
