//! JSONL event and PCAP-sidecar emission shared by the packet, cleanup, and
//! shutdown paths.

use log::warn;
use rustnet_host::LocalPortStatus;
use serde_json::{Map, Value, json};
use std::fs::File;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::SystemTime;

use crate::network::dns::DnsResolver;
use crate::network::geoip::GeoIpInfo;
use crate::network::types::{AddrKind, ApplicationProtocol, Connection, ProcessLineage, Protocol};

pub(super) fn process_lineage_json(lineage: &ProcessLineage) -> Value {
    let ancestors: Vec<Value> = lineage
        .ancestors
        .iter()
        .map(|ancestor| {
            let mut value = Map::new();
            value.insert("pid".to_string(), json!(ancestor.pid));
            value.insert("name".to_string(), json!(ancestor.name));
            if let Some(executable) = &ancestor.executable {
                value.insert(
                    "executable".to_string(),
                    json!(executable.display().to_string()),
                );
            }
            if let Some(started_at_unix_ms) = ancestor.started_at_unix_ms {
                value.insert("started_at_unix_ms".to_string(), json!(started_at_unix_ms));
            }
            Value::Object(value)
        })
        .collect();
    json!({
        "ancestors": ancestors,
        "truncated": lineage.truncated,
    })
}

/// A JSONL writer opened before sandboxing and uid drop.
///
/// Keeping the descriptor open is required for paths such as `/root`: after
/// dropping to the invoking user or `nobody`, the process may no longer be able
/// to traverse the parent directory even when the file itself was chowned.
pub(super) struct JsonLineWriter {
    file: Mutex<File>,
    path: String,
    failure_reported: AtomicBool,
    failed_writes: AtomicU64,
}

impl JsonLineWriter {
    pub(super) fn new(file: File, path: String) -> Self {
        Self {
            file: Mutex::new(file),
            path,
            failure_reported: AtomicBool::new(false),
            failed_writes: AtomicU64::new(0),
        }
    }

    pub(super) fn write(&self, value: &serde_json::Value) -> bool {
        let result = serde_json::to_string(value)
            .map_err(std::io::Error::other)
            .and_then(|json| {
                let mut file = self
                    .file
                    .lock()
                    .map_err(|_| std::io::Error::other("JSONL writer lock poisoned"))?;
                writeln!(file, "{json}")
            });

        match result {
            Ok(()) => true,
            Err(e) => {
                self.failed_writes.fetch_add(1, Ordering::Relaxed);
                if !self.failure_reported.swap(true, Ordering::Relaxed) {
                    warn!(
                        "Failed to write JSONL output '{}': {}. Further write errors will be suppressed.",
                        self.path, e
                    );
                }
                false
            }
        }
    }

    pub(super) fn failed_writes(&self) -> u64 {
        self.failed_writes.load(Ordering::Relaxed)
    }
}

/// Observed VLAN IDs, address-kind and gateway markers, with endpoint fields
/// parameterized on the two key vocabularies
/// (`source_`/`destination_` in the event log, `local_`/`remote_` in the
/// sidecar). Fields are omitted when there is no corresponding observation.
fn add_network_fields(
    event: &mut Value,
    conn: &Connection,
    local_key: &str,
    remote_key: &str,
    gateway_key: &str,
) {
    if conn.local_addr_kind != AddrKind::Unicast {
        event[local_key] = json!(conn.local_addr_kind.as_token());
    }
    if conn.remote_addr_kind != AddrKind::Unicast {
        event[remote_key] = json!(conn.remote_addr_kind.as_token());
    }
    if conn.remote_is_gateway {
        event[gateway_key] = json!(true);
    }
    if !conn.observed_vlan_ids.is_empty() {
        event["observed_vlan_ids"] = json!(conn.observed_vlan_ids);
    }
}

/// Rich process-attribution fields shared by the event log and the sidecar:
/// ppid, executable, uid/gid, match quality, lineage, the RTT estimate, and
/// Kubernetes attribution. Both outputs are per connection, not per packet, so
/// the verbose executable path costs nothing here (unlike a PCAPNG packet
/// comment).
fn add_process_fields(event: &mut Value, conn: &Connection) {
    if let Some(ppid) = conn.process_ppid {
        event["process_ppid"] = json!(ppid);
    }
    if let Some(executable) = &conn.executable {
        event["process_executable"] = json!(executable.display().to_string());
    }
    if let Some(uid) = conn.process_uid {
        event["process_uid"] = json!(uid);
    }
    if let Some(gid) = conn.process_gid {
        event["process_gid"] = json!(gid);
    }
    if let Some(quality) = conn.attribution_quality {
        event["attribution_match"] = json!(quality.as_token());
    }
    if let Some(lineage) = &conn.process_lineage {
        event["process_lineage"] = process_lineage_json(lineage);
    }

    if let Some(container) = &conn.container_info {
        event["container"] = json!({
            "runtime": container.runtime.as_str(), "id": container.id,
            "name": container.name, "cgroup_path": container.cgroup_path,
        });
    }

    // Round-trip estimate: smoothed TCP data RTT, a handshake RTT, or the
    // latest ICMP echo RTT. One decimal of milliseconds.
    if let Some(rtt) = conn.current_rtt() {
        event["rtt_ms"] = json!((rtt.as_secs_f64() * 10_000.0).round() / 10.0);
    }

    #[cfg(feature = "kubernetes")]
    if let Some(k8s) = kubernetes_json(conn) {
        event["kubernetes"] = k8s;
    }
}

/// The six-field Kubernetes walk; `None` when no field is populated.
#[cfg(feature = "kubernetes")]
fn kubernetes_json(conn: &Connection) -> Option<Value> {
    let k8s = conn.k8s_info.as_ref()?;
    let mut obj = Map::new();
    if let Some(v) = &k8s.pod_uid {
        obj.insert("pod_uid".into(), json!(v));
    }
    if let Some(v) = &k8s.pod_name {
        obj.insert("pod_name".into(), json!(v));
    }
    if let Some(v) = &k8s.pod_namespace {
        obj.insert("pod_namespace".into(), json!(v));
    }
    if let Some(v) = &k8s.container_id {
        obj.insert("container_id".into(), json!(v));
    }
    if let Some(v) = &k8s.container_name {
        obj.insert("container_name".into(), json!(v));
    }
    if let Some(v) = &k8s.cgroup_path {
        obj.insert("cgroup_path".into(), json!(v));
    }
    (!obj.is_empty()).then_some(Value::Object(obj))
}

/// GeoIP fields, added only when they have actual values.
///
/// Key order is irrelevant: `serde_json::Map` is a BTreeMap (no
/// `preserve_order` feature), so output is sorted.
fn add_geoip_fields(event: &mut Value, geoip: &GeoIpInfo) {
    if let Some(ref cc) = geoip.country_code {
        event["geoip_country_code"] = json!(cc);
    }
    if let Some(ref name) = geoip.country_name {
        event["geoip_country_name"] = json!(name);
    }
    if let Some(asn) = geoip.asn {
        event["geoip_asn"] = json!(asn);
    }
    if let Some(ref org) = geoip.as_org {
        event["geoip_as_org"] = json!(org);
    }
    if let Some(ref city) = geoip.city {
        event["geoip_city"] = json!(city);
    }
    if let Some(ref postal) = geoip.postal_code {
        event["geoip_postal_code"] = json!(postal);
    }
}

/// Record a closed (archived or timed-out) connection: the
/// `connection_closed` JSONL event when JSON logging is enabled and the PCAP
/// sidecar line when PCAP export is enabled. The duration is measured from
/// the connection's `created_at` up to `now`.
pub(super) fn log_connection_closed(
    conn: &Connection,
    now: SystemTime,
    json_log: Option<&JsonLineWriter>,
    pcap_sidecar: Option<&JsonLineWriter>,
    dns_resolver: Option<&DnsResolver>,
) {
    let duration_secs = now
        .duration_since(conn.created_at)
        .map(|duration| duration.as_secs())
        .ok();
    if let Some(writer) = json_log {
        log_connection_event(
            writer,
            "connection_closed",
            conn,
            duration_secs,
            dns_resolver,
            None,
        );
    }
    if let Some(writer) = pcap_sidecar {
        log_pcap_connection(writer, conn);
    }
}

fn base_connection_json(conn: &Connection) -> Value {
    let mut event = json!({
        "timestamp": crate::timestamps::json_log_time(std::time::SystemTime::now()),
        "protocol": conn.protocol.to_string(),
    });
    add_process_fields(&mut event, conn);
    if let Some(geoip) = &conn.geoip_info {
        add_geoip_fields(&mut event, geoip);
    }
    event
}

/// Log a connection event as JSON.
pub(super) fn log_connection_event(
    writer: &JsonLineWriter,
    event_type: &str,
    conn: &Connection,
    duration_secs: Option<u64>,
    dns_resolver: Option<&DnsResolver>,
    local_port_status: Option<LocalPortStatus>,
) -> bool {
    let mut event = base_connection_json(conn);
    event["event"] = json!(event_type);
    event["source_ip"] = json!(conn.local_addr.ip().to_string());
    event["source_port"] = json!(conn.local_addr.port());
    event["destination_ip"] = json!(conn.remote_addr.ip().to_string());
    event["destination_port"] = json!(conn.remote_addr.port());

    if event_type == "new_connection"
        && let Some(status) = local_port_status
    {
        event["local_port_status"] = json!(status.as_token());
    }

    add_network_fields(
        &mut event,
        conn,
        "source_addr_kind",
        "destination_addr_kind",
        "destination_is_gateway",
    );

    // ARP connections are skipped: DNS lookups generate ARP traffic, so
    // resolving them would feed back on itself. Broadcast and multicast
    // endpoints (including subnet-directed broadcasts) never name a host.
    if let Some(resolver) = dns_resolver.filter(|_| conn.protocol != Protocol::Arp) {
        if conn.remote_addr_kind == AddrKind::Unicast
            && let Some(hostname) = resolver.get_hostname(&conn.remote_addr.ip())
        {
            event["destination_hostname"] = json!(hostname);
        }
        if conn.local_addr_kind == AddrKind::Unicast
            && let Some(hostname) = resolver.get_hostname(&conn.local_addr.ip())
        {
            event["source_hostname"] = json!(hostname);
        }
    }

    if let Some(pid) = conn.pid {
        event["pid"] = json!(pid);
    }
    if let Some(process_name) = &conn.process_name {
        event["process_name"] = json!(process_name);
    }

    if let Some(service_name) = &conn.service_name {
        event["service_name"] = json!(service_name);
    }

    // Direction is only known for TCP when the handshake was observed.
    if let Some(is_outgoing) = conn.connection_direction {
        event["direction"] = json!(if is_outgoing { "outgoing" } else { "incoming" });
    }

    if let Some(dpi) = &conn.dpi_info {
        event["dpi_protocol"] = json!(dpi.application.to_string());

        if let Some(domain) = dpi_domain(&dpi.application) {
            event["dpi_domain"] = json!(domain);
        }
    }

    if event_type == "connection_closed" {
        event["bytes_sent"] = json!(conn.bytes_sent);
        event["bytes_received"] = json!(conn.bytes_received);
        if let Some(duration) = duration_secs {
            event["duration_secs"] = json!(duration);
        }
    }

    writer.write(&event)
}

/// Log a connection to the PCAP sidecar (JSONL).
pub(super) fn log_pcap_connection(writer: &JsonLineWriter, conn: &Connection) -> bool {
    let mut event = base_connection_json(conn);
    event["local_addr"] = json!(conn.local_addr.to_string());
    event["remote_addr"] = json!(conn.remote_addr.to_string());
    event["pid"] = json!(conn.pid);
    event["process_name"] = json!(conn.process_name);
    event["first_seen"] = json!(conn.created_at);
    event["last_seen"] = json!(conn.last_activity);
    event["bytes_sent"] = json!(conn.bytes_sent);
    event["bytes_received"] = json!(conn.bytes_received);
    event["state"] = json!(conn.state());

    add_network_fields(
        &mut event,
        conn,
        "local_addr_kind",
        "remote_addr_kind",
        "remote_is_gateway",
    );

    writer.write(&event)
}

/// Domain reported for a connection: DNS query name, or the hostname from
/// the payload (SNI or HTTP Host) for other protocols.
pub(super) fn dpi_domain(application: &ApplicationProtocol) -> Option<&str> {
    match application {
        ApplicationProtocol::Dns(info) => info.query_name.as_deref(),
        _ => application.hostname(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn writer_counts_each_failed_write() {
        let directory = std::env::temp_dir();
        let file = File::open(&directory).unwrap();
        let writer = JsonLineWriter::new(file, directory.display().to_string());

        assert!(!writer.write(&json!({"record": 1})));
        assert!(!writer.write(&json!({"record": 2})));
        assert_eq!(writer.failed_writes(), 2);
    }
}

#[cfg(test)]
mod vlan_tests {
    use super::*;
    use crate::network::types::ProtocolState;
    use crate::test_support::scratch_dir::ScratchDir;

    #[test]
    fn events_and_sidecars_export_only_observed_vlan_ids() {
        let directory = ScratchDir::new("vlan-log", "observed-ids");
        let path = directory.join("events.jsonl");
        let file = File::create_new(&path).unwrap();
        let writer = JsonLineWriter::new(file, path.display().to_string());
        let mut conn = Connection::new(
            Protocol::Udp,
            "192.0.2.1:1234".parse().unwrap(),
            "192.0.2.2:5678".parse().unwrap(),
            ProtocolState::Udp,
        );
        assert!(log_connection_event(
            &writer,
            "new_connection",
            &conn,
            None,
            None,
            None
        ));
        assert!(log_pcap_connection(&writer, &conn));
        conn.observed_vlan_ids = vec![0, 42, 100];
        conn.geoip_info = Some(GeoIpInfo {
            country_code: Some("DE".into()),
            country_name: None,
            city: None,
            postal_code: None,
            asn: Some(64500),
            as_org: None,
        });
        conn.container_info = Some(crate::network::types::ContainerInfo {
            runtime: crate::network::types::ContainerRuntime::Docker,
            id: "0123456789abcdef".into(),
            name: Some("web".into()),
            cgroup_path: None,
        });
        assert!(log_connection_event(
            &writer,
            "connection_closed",
            &conn,
            Some(0),
            None,
            None
        ));
        assert!(log_pcap_connection(&writer, &conn));
        drop(writer);
        let contents = std::fs::read_to_string(&path).unwrap();
        let records: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 4);
        assert!(records[0].get("pid").is_none());
        assert!(records[0].get("process_name").is_none());
        assert_eq!(records[1].get("pid"), Some(&Value::Null));
        assert_eq!(records[1].get("process_name"), Some(&Value::Null));
        assert!(records[0].get("local_addr").is_none());
        assert!(records[1].get("source_ip").is_none());
        assert!(records[1].get("event").is_none());
        for record in &records[..2] {
            assert!(record.get("observed_vlan_ids").is_none());
            assert!(record.get("container").is_none());
        }
        for record in &records[2..] {
            assert_eq!(record["geoip_country_code"], "DE");
            assert_eq!(record["geoip_asn"], 64500);
            assert!(record.get("geoip_country_name").is_none());
            assert_eq!(record["observed_vlan_ids"], json!([0, 42, 100]));
            assert_eq!(record["container"]["runtime"], "docker");
            assert_eq!(record["container"]["id"], "0123456789abcdef");
            assert_eq!(record["container"]["name"], "web");
        }
    }
}
