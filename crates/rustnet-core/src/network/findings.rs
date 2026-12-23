//! Shared passive diagnostic findings engine.
//!
//! Evaluates bounded, evidence-first findings from `rustnet-core` snapshots.
//! Findings describe observed wire behavior, never causal verdicts, and never
//! retain credentials or application payloads.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::SystemTime;

use crate::network::dns_analytics::{DnsAnalyticsSnapshot, DnsHealth, DnsIssueKind};
use crate::network::dpi::{
    CryptoGrade, NamedGroupKind, SshKexKind, classify_ssh_cipher, classify_ssh_host_key,
    classify_ssh_kex, classify_ssh_mac, is_ssh_terrapin_vulnerable,
};
use crate::network::interface_stats::InterfaceErrorCounts;
use crate::network::neighbors::NeighborChange;
use crate::network::tcp_attempts::TcpAttemptSnapshot;
use crate::network::time_window::TimeWindow;
use crate::network::types::{
    ApplicationProtocol, Connection, ConnectionKey, DhcpMessageType, NetworkEventKind,
    NetworkEventSnapshot, OpenVpnPacketType, Protocol, SnmpV3SecurityLevel, SnmpVersion, SshInfo,
    SshVersion, TlsAlertLevel, TlsInfo, TlsVersion, WireGuardPacketType,
};

const MAX_OBSERVATIONS: usize = 32;
const LOW_MSS_THRESHOLD: u16 = 1200;
const RETRANSMIT_WARN_COUNT: u64 = 5;
const RETRANSMIT_HIGH_COUNT: u64 = 10;
const OUT_OF_ORDER_WARN_COUNT: u64 = 10;
const ZERO_WINDOW_ERROR_COUNT: u64 = 5;
const NXDOMAIN_BURST_MIN_COUNT: usize = 10;
const NXDOMAIN_BURST_HIGH_COUNT: usize = 25;
const NXDOMAIN_BURST_PERCENT: usize = 25;
const TUNNEL_UNANSWERED_PACKETS: u64 = 3;
const MIDSTREAM_MIN_TCP_FLOWS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingSeverity {
    Error,
    Warning,
    Healthy,
    Muted,
}

impl FindingSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Healthy => "healthy",
            Self::Muted => "muted",
        }
    }

    pub const fn is_attention(self) -> bool {
        matches!(self, Self::Error | Self::Warning)
    }

    pub const fn observed(error: bool, warning: bool) -> Self {
        if error {
            Self::Error
        } else if warning {
            Self::Warning
        } else {
            Self::Muted
        }
    }

    fn escalate(&mut self, other: Self) {
        if other < *self {
            *self = other;
        }
    }

    const fn sort_rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
            Self::Healthy | Self::Muted => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingCategory {
    Tcp,
    Path,
    NameAndAddress,
    Application,
    Tunnel,
    Security,
    HostAndCapture,
}

impl FindingCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Path => "path",
            Self::NameAndAddress => "name_and_address",
            Self::Application => "application",
            Self::Tunnel => "tunnel",
            Self::Security => "security",
            Self::HostAndCapture => "host_and_capture",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingId {
    TcpHandshakes,
    TcpFlowQuality,
    ResetsAndIcmp,
    InterfaceDrops,
    DnsReplies,
    DnsNxdomainBurst,
    TlsHealth,
    HttpErrors,
    LanAndDhcp,
    TunnelHealth,
    SshSecurity,
    CleartextProtocols,
    CaptureQuality,
}

struct FindingSpec {
    id: &'static str,
    title: &'static str,
    category: FindingCategory,
    hint: &'static str,
}

impl FindingId {
    const fn spec(self) -> FindingSpec {
        use FindingCategory as Cat;
        match self {
            Self::TcpHandshakes => FindingSpec {
                id: "tcp_handshakes",
                title: "TCP handshakes",
                category: Cat::Tcp,
                hint: "Resets often come from closed ports or middleboxes; unanswered SYNs can also reflect silent drops, routing issues, or capture gaps.",
            },
            Self::TcpFlowQuality => FindingSpec {
                id: "tcp_flow_quality",
                title: "TCP flow quality",
                category: Cat::Tcp,
                hint: "Inspect affected flows in Details for receive window, RTT, and retransmits; low MSS or repeated retransmits can signal MTU clamping or congestion.",
            },
            Self::ResetsAndIcmp => FindingSpec {
                id: "resets_and_icmp",
                title: "Resets and ICMP",
                category: Cat::Path,
                hint: "ICMP Packet Too Big points to path MTU limits; Administratively Prohibited or Port Unreachable indicates peer or router rejection.",
            },
            Self::InterfaceDrops => FindingSpec {
                id: "interface_drops",
                title: "Interface drops",
                category: Cat::HostAndCapture,
                hint: "OS interface drops/errors occur below the application layer; check NIC ring buffers, link errors, or saturation.",
            },
            Self::DnsReplies => FindingSpec {
                id: "dns_replies",
                title: "DNS replies",
                category: Cat::NameAndAddress,
                hint: "Timeouts or SERVFAIL/REFUSED point to unreachable or failing upstream resolvers; compare per-resolver latency and error counts.",
            },
            Self::DnsNxdomainBurst => FindingSpec {
                id: "dns_nxdomain_burst",
                title: "DNS NXDOMAIN bursts",
                category: Cat::NameAndAddress,
                hint: "High NXDOMAIN volume often comes from misconfigured search domains, stale service-discovery names, or client retry loops.",
            },
            Self::TlsHealth => FindingSpec {
                id: "tls_health",
                title: "TLS alerts & security",
                category: Cat::Application,
                hint: "Inspect affected flows in Details for TLS alerts, weak or RFC 10015 deprecated ciphers (static RSA/DHE/CBC), missing TLS 1.2 EMS/EtM, downgrade canaries, or obsolete QUIC/PQ drafts.",
            },
            Self::HttpErrors => FindingSpec {
                id: "http_errors",
                title: "HTTP error responses",
                category: Cat::Application,
                hint: "Plaintext HTTP 5xx indicates upstream server errors; 4xx spikes typically indicate missing routes, bad requests, or rejected auth.",
            },
            Self::LanAndDhcp => FindingSpec {
                id: "lan_and_dhcp",
                title: "LAN & DHCP anomalies",
                category: Cat::NameAndAddress,
                hint: "DHCP NAK/DECLINE signals lease rejection or IP conflicts; IP-to-MAC changes can reflect failover, proxy ARP, duplicate IPs, or ARP spoofing.",
            },
            Self::TunnelHealth => FindingSpec {
                id: "tunnel_health",
                title: "VPN tunnel handshakes",
                category: Cat::Tunnel,
                hint: "Repeated unanswered WireGuard or OpenVPN handshakes usually indicate UDP filtering, stale endpoints, or mismatched keys.",
            },
            Self::SshSecurity => FindingSpec {
                id: "ssh_security",
                title: "SSH crypto & security",
                category: Cat::Security,
                hint: "SSH-1, weak algorithms or possible Terrapin exposure inferred from SSH banners and KEXINIT offers. Upgrade endpoints and disable SHA-1, CBC, RC4, 3DES, and DSA.",
            },
            Self::CleartextProtocols => FindingSpec {
                id: "cleartext_protocols",
                title: "Cleartext & legacy protocols",
                category: Cat::Security,
                hint: "Plaintext credentials, unencrypted database/SNMPv3 traffic, or legacy protocol framing were observed; migrate the owning process to TLS, SFTP/FTPS, or SNMPv3 authPriv.",
            },
            Self::CaptureQuality => FindingSpec {
                id: "capture_quality",
                title: "Capture quality",
                category: Cat::HostAndCapture,
                hint: "Dropped packets or mid-stream connections limit passive visibility; check capture buffers or filters before trusting missing-reply findings.",
            },
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.spec().id
    }
    pub const fn title(self) -> &'static str {
        self.spec().title
    }
    pub const fn category(self) -> FindingCategory {
        self.spec().category
    }
    pub const fn hint(self) -> &'static str {
        self.spec().hint
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRef {
    pub key: ConnectionKey,
    pub created_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingObservation {
    pub severity: FindingSeverity,
    pub subject: String,
    pub detail: String,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub remote_addr: Option<SocketAddr>,
    pub connection: Option<ConnectionRef>,
}

impl FindingObservation {
    fn note(
        severity: FindingSeverity,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            subject: subject.into(),
            detail: detail.into(),
            process_name: None,
            pid: None,
            remote_addr: None,
            connection: None,
        }
    }

    fn for_conn(severity: FindingSeverity, conn: &Connection, detail: impl Into<String>) -> Self {
        let subject = match conn.authoritative_hostname() {
            Some(host) => format!("{host} ({})", conn.remote_addr),
            None => conn.remote_addr.to_string(),
        };
        Self {
            severity,
            subject,
            detail: detail.into(),
            process_name: conn.process_name.clone(),
            pid: conn.pid,
            remote_addr: Some(conn.remote_addr),
            connection: Some(ConnectionRef {
                key: ConnectionKey::from_connection(conn),
                created_at: conn.created_at,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingEntry {
    pub id: FindingId,
    pub severity: FindingSeverity,
    pub summary: String,
    pub window_label: &'static str,
    pub affected_count: usize,
    pub observations: Vec<FindingObservation>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FindingsSummary {
    pub errors: usize,
    pub warnings: usize,
}

impl FindingsSummary {
    pub const fn attention_count(self) -> usize {
        self.errors + self.warnings
    }
}

#[derive(Debug, Clone, Default)]
pub struct FindingsReport {
    pub summary: FindingsSummary,
    pub entries: Vec<FindingEntry>,
}

pub struct FindingsInput<'a> {
    pub connections: &'a [Connection],
    pub tcp_attempts: &'a TcpAttemptSnapshot,
    pub network_events: &'a NetworkEventSnapshot,
    pub dns: &'a DnsAnalyticsSnapshot,
    pub interfaces: &'a HashMap<String, InterfaceErrorCounts>,
    pub interfaces_since_clear: bool,
    pub neighbor_changes: &'a [NeighborChange],
    pub window: TimeWindow,
    pub capture_error: Option<&'a str>,
    pub capture_drops: u64,
    pub interface_drops: u64,
    pub queue_drops: u64,
}

struct FindingAcc {
    id: FindingId,
    severity: FindingSeverity,
    affected_count: usize,
    observations: Vec<FindingObservation>,
}

impl FindingAcc {
    fn new(id: FindingId) -> Self {
        Self {
            id,
            severity: FindingSeverity::Muted,
            affected_count: 0,
            observations: Vec::new(),
        }
    }

    /// Count every match, but build only the examples that will be retained.
    fn record(
        &mut self,
        severity: FindingSeverity,
        build: impl FnOnce(FindingSeverity) -> FindingObservation,
    ) {
        self.severity.escalate(severity);
        self.affected_count += 1;
        if self.observations.len() < MAX_OBSERVATIONS {
            self.observations.push(build(severity));
        }
    }

    fn record_connection<S: Into<String>>(
        &mut self,
        severity: FindingSeverity,
        conn: &Connection,
        detail: impl FnOnce() -> S,
    ) {
        self.record(severity, |severity| {
            FindingObservation::for_conn(severity, conn, detail())
        });
    }

    fn finish(self, summary: impl Into<String>, window_label: &'static str) -> FindingEntry {
        FindingEntry {
            id: self.id,
            severity: self.severity,
            summary: summary.into(),
            window_label,
            affected_count: self.affected_count,
            observations: self.observations,
        }
    }
}

/// Evaluate all core and extended passive diagnostic detectors.
pub fn evaluate_findings(input: &FindingsInput<'_>) -> FindingsReport {
    let mut entries = vec![
        eval_tcp_handshakes(input),
        eval_resets_and_icmp(input),
        eval_interface_drops(input),
        eval_dns_replies(input),
        eval_capture_quality(input),
    ];
    entries.extend(evaluate_extended_findings(
        input.connections,
        input.dns,
        input.neighbor_changes,
    ));
    entries.sort_by_key(|e| e.severity.sort_rank());

    let mut summary = FindingsSummary::default();
    for entry in &entries {
        match entry.severity {
            FindingSeverity::Error => summary.errors += 1,
            FindingSeverity::Warning => summary.warnings += 1,
            FindingSeverity::Healthy | FindingSeverity::Muted => {}
        }
    }
    FindingsReport { summary, entries }
}

/// Single-pass evaluation of extended passive detectors (TCP flow quality,
/// TLS, HTTP, DNS NXDOMAIN bursts, LAN/DHCP, VPN tunnels, cleartext hygiene).
pub fn evaluate_extended_findings(
    connections: &[Connection],
    dns: &DnsAnalyticsSnapshot,
    neighbor_changes: &[NeighborChange],
) -> Vec<FindingEntry> {
    let mut tcp_flow = FindingAcc::new(FindingId::TcpFlowQuality);
    let mut tls = FindingAcc::new(FindingId::TlsHealth);
    let mut http = FindingAcc::new(FindingId::HttpErrors);
    let mut lan = FindingAcc::new(FindingId::LanAndDhcp);
    let mut tunnel = FindingAcc::new(FindingId::TunnelHealth);
    let mut ssh_sec = FindingAcc::new(FindingId::SshSecurity);
    let mut cleartext = FindingAcc::new(FindingId::CleartextProtocols);

    let (mut zw_flows, mut loss_flows, mut low_mss_flows) = (0usize, 0usize, 0usize);
    let mut tls_counts = TlsFindingCounts::default();
    let mut ssh_counts = SshFindingCounts::default();
    let (mut http_4xx, mut http_5xx) = (0usize, 0usize);
    let mut dhcp_errors = 0usize;
    let mut gateway_ips = HashSet::new();

    for conn in connections.iter().filter(|conn| !conn.is_historic) {
        if conn.remote_is_gateway {
            gateway_ips.insert(conn.remote_addr.ip());
        }
        inspect_tcp_flow(
            conn,
            &mut tcp_flow,
            &mut zw_flows,
            &mut loss_flows,
            &mut low_mss_flows,
        );
        inspect_tls(conn, Some(&mut tls), &mut tls_counts, |_| {});
        if let Some((_, detail)) = cleartext_finding(conn) {
            cleartext.record_connection(FindingSeverity::Warning, conn, || {
                if let Some(ApplicationProtocol::Http(h)) =
                    conn.dpi_info.as_ref().map(|d| &d.application)
                {
                    let mut kinds = Vec::new();
                    if h.has_basic_auth {
                        kinds.push("Basic");
                    }
                    if h.has_bearer_auth {
                        kinds.push("Bearer");
                    }
                    if h.has_proxy_auth {
                        kinds.push("Proxy-Authorization");
                    }
                    format!("HTTP {} authorization over plaintext", kinds.join(" / "))
                } else {
                    detail.to_owned()
                }
            });
        }
        let Some(app) = conn.dpi_info.as_ref().map(|d| &d.application) else {
            continue;
        };
        match app {
            ApplicationProtocol::Http(h) => {
                if let Some(code) = h.status_code.filter(|&c| c >= 400) {
                    let sev = if code >= 500 {
                        http_5xx += 1;
                        FindingSeverity::Error
                    } else {
                        http_4xx += 1;
                        FindingSeverity::Warning
                    };
                    http.record_connection(sev, conn, || match (&h.method, &h.path) {
                        (Some(m), Some(p)) => {
                            let short: String = p.chars().take(48).collect();
                            format!("HTTP {code} ({m} {short})")
                        }
                        (Some(m), None) => format!("HTTP {code} ({m})"),
                        _ => format!("HTTP {code}"),
                    });
                }
            }
            ApplicationProtocol::Dhcp(d)
                if matches!(
                    d.message_type,
                    DhcpMessageType::Nak | DhcpMessageType::Decline
                ) =>
            {
                dhcp_errors += 1;
                lan.record_connection(FindingSeverity::Error, conn, || {
                    let host = d
                        .hostname
                        .as_deref()
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    format!("DHCP {} observed{host}", d.message_type)
                });
            }
            ApplicationProtocol::WireGuard(wg)
                if wg.packet_type == WireGuardPacketType::HandshakeInitiation
                    && conn.packets_sent >= TUNNEL_UNANSWERED_PACKETS
                    && conn.packets_received == 0 =>
            {
                tunnel.record_connection(FindingSeverity::Warning, conn, || {
                    format!(
                        "WireGuard handshake unanswered ({} sent, 0 received)",
                        conn.packets_sent
                    )
                });
            }
            ApplicationProtocol::OpenVpn(ovpn) => {
                if matches!(
                    ovpn.packet_type,
                    OpenVpnPacketType::ControlHardResetClientV2
                        | OpenVpnPacketType::ControlHardResetClientV3
                ) && conn.packets_sent >= TUNNEL_UNANSWERED_PACKETS
                    && conn.packets_received == 0
                {
                    tunnel.record_connection(FindingSeverity::Warning, conn, || {
                        format!(
                            "OpenVPN reset unanswered ({} sent, 0 received)",
                            conn.packets_sent
                        )
                    });
                }
            }
            ApplicationProtocol::Ssh(s) => {
                inspect_ssh(conn, s, Some(&mut ssh_sec), &mut ssh_counts, |_| {});
            }
            _ => {}
        }
    }

    for change in neighbor_changes {
        let is_gw = gateway_ips.contains(&change.ip);
        let sev = if is_gw {
            FindingSeverity::Error
        } else {
            FindingSeverity::Warning
        };
        lan.record(sev, |sev| {
            let subject = if is_gw {
                format!("{} (gateway)", change.ip)
            } else {
                change.ip.to_string()
            };
            FindingObservation::note(
                sev,
                subject,
                format!(
                    "MAC changed {} -> {}",
                    change.previous_mac, change.current_mac
                ),
            )
        });
    }

    let tcp_summary = join_counts(&[
        (zw_flows, "zero-window"),
        (loss_flows, "loss/reordering"),
        (low_mss_flows, "low-MSS"),
    ]);
    let tls_summary = join_counts(&[
        (tls_counts.alerts, "TLS alerts"),
        (tls_counts.legacy, "legacy TLS/SSL"),
        (tls_counts.weak_ciphers, "weak/broken ciphers"),
        (tls_counts.hardening, "hardening/downgrade"),
        (tls_counts.quic_drafts, "obsolete QUIC drafts"),
    ]);
    let http_summary = format!(
        "{} plaintext error flows",
        join_counts(&[(http_5xx, "5xx"), (http_4xx, "4xx")])
    );
    let lan_summary = join_counts(&[
        (dhcp_errors, "DHCP NAK/DECLINE"),
        (neighbor_changes.len(), "IP-to-MAC changes"),
    ]);
    let tunnel_summary = format!("{} unanswered VPN handshake flows", tunnel.affected_count);
    let ssh_summary = join_counts(&[
        (ssh_counts.ssh1, "SSH-1"),
        (ssh_counts.weak_algos, "weak/broken algorithms"),
        (ssh_counts.terrapin, "Terrapin exposure"),
    ]);
    let clear_summary = format!(
        "{} cleartext auth or legacy flows",
        cleartext.affected_count
    );

    let mut entries: Vec<FindingEntry> = [
        tcp_flow.finish(tcp_summary, "active"),
        tls.finish(tls_summary, "active"),
        http.finish(http_summary, "active"),
        eval_dns_nxdomain_burst(dns),
        lan.finish(lan_summary, "session"),
        tunnel.finish(tunnel_summary, "active"),
        ssh_sec.finish(ssh_summary, "active"),
        cleartext.finish(clear_summary, "active"),
    ]
    .into_iter()
    .filter(|e| e.severity.is_attention())
    .collect();
    entries.sort_by_key(|e| e.severity.sort_rank());
    entries
}

fn join_counts(items: &[(usize, &str)]) -> String {
    items
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, label)| format!("{n} {label}"))
        .collect::<Vec<_>>()
        .join(" · ")
}

fn is_loopback_conn(conn: &Connection) -> bool {
    conn.local_addr.ip().is_loopback() && conn.remote_addr.ip().is_loopback()
}

fn cleartext_finding(conn: &Connection) -> Option<(&'static str, &'static str)> {
    let (id, detail) = match &conn.dpi_info.as_ref()?.application {
        ApplicationProtocol::Http(h)
            if h.has_basic_auth || h.has_bearer_auth || h.has_proxy_auth =>
        {
            ("http_cleartext_auth", "HTTP authorization over plaintext")
        }
        ApplicationProtocol::Ftp(f)
            if f.username.is_some() || f.command.as_deref() == Some("PASS") =>
        {
            ("ftp_cleartext_login", "FTP cleartext login sequence")
        }
        ApplicationProtocol::Snmp(s) => match s.version {
            SnmpVersion::V1 | SnmpVersion::V2c => {
                ("snmp_community", "SNMP v1/v2c plaintext community protocol")
            }
            SnmpVersion::V3 => match s.v3_security_level {
                Some(SnmpV3SecurityLevel::AuthNoPriv) => {
                    ("snmp_auth_no_priv", "SNMPv3 unencrypted (authNoPriv)")
                }
                Some(SnmpV3SecurityLevel::NoAuthNoPriv) if !s.v3_discovery => {
                    ("snmp_no_auth_no_priv", "SNMPv3 unencrypted (noAuthNoPriv)")
                }
                _ => return None,
            },
        },
        ApplicationProtocol::Redis(r) if r.has_cleartext_auth => {
            ("redis_cleartext_auth", "Redis AUTH over plaintext")
        }
        ApplicationProtocol::Mqtt(m) if m.has_credentials => (
            "mqtt_cleartext_credentials",
            "MQTT CONNECT with plaintext credentials",
        ),
        ApplicationProtocol::MySql(m)
            if !is_loopback_conn(conn)
                && m.tls_supported == Some(false)
                && m.tls_info.is_none() =>
        {
            ("mysql_no_tls", "MySQL server does not advertise TLS")
        }
        ApplicationProtocol::PostgreSql(p)
            if !is_loopback_conn(conn) && p.protocol_minor.is_some() && p.tls_info.is_none() =>
        {
            if p.tls_requested || p.gss_encryption_requested {
                (
                    "postgresql_upgrade_rejected",
                    "PostgreSQL plaintext startup after rejected TLS/GSSAPI upgrade",
                )
            } else {
                (
                    "postgresql_plaintext",
                    "PostgreSQL plaintext startup without TLS/GSSAPI",
                )
            }
        }
        _ => return None,
    };
    Some((id, detail))
}

/// Stable, payload-free codes for one flow, independent of the report's example limit.
pub fn security_finding_ids(conn: &Connection) -> Vec<&'static str> {
    let mut ids = Vec::new();
    if let Some((id, _)) = cleartext_finding(conn) {
        ids.push(id);
    }
    inspect_tls(conn, None, &mut TlsFindingCounts::default(), |id| {
        ids.push(id)
    });
    if let Some(ApplicationProtocol::Ssh(ssh)) = conn.dpi_info.as_ref().map(|d| &d.application) {
        inspect_ssh(conn, ssh, None, &mut SshFindingCounts::default(), |id| {
            if !ids.contains(&id) {
                ids.push(id);
            }
        });
    }
    ids
}

#[derive(Default)]
struct SshFindingCounts {
    ssh1: usize,
    weak_algos: usize,
    terrapin: usize,
}

fn distinct_pair<'a>(
    first: &'a Option<String>,
    second: &'a Option<String>,
) -> impl Iterator<Item = &'a str> {
    first
        .iter()
        .chain(second.iter().filter(move |_| second != first))
        .map(String::as_str)
}

fn inspect_ssh(
    conn: &Connection,
    ssh: &SshInfo,
    acc: Option<&mut FindingAcc>,
    counts: &mut SshFindingCounts,
    mut flag: impl FnMut(&'static str),
) {
    let mut sev = FindingSeverity::Muted;
    let mut reasons = Vec::new();
    let describe = acc
        .as_ref()
        .is_some_and(|a| a.observations.len() < MAX_OBSERVATIONS);

    if ssh.version == Some(SshVersion::V1) {
        counts.ssh1 += 1;
        flag("ssh_1");
        sev.escalate(FindingSeverity::Error);
        if describe {
            reasons.push("SSH-1 broken legacy protocol".to_string());
        }
    }

    if let Some(neg) = &ssh.negotiated {
        let mut had_weak_algo = false;
        let mut algorithm =
            |name: &str, label: &str, grade: CryptoGrade, reason: Option<&str>, weak, broken| {
                let severity = match grade {
                    CryptoGrade::Broken => {
                        flag(broken);
                        FindingSeverity::Error
                    }
                    CryptoGrade::Weak => {
                        flag(weak);
                        FindingSeverity::Warning
                    }
                    _ => return,
                };
                had_weak_algo = true;
                sev.escalate(severity);
                if describe {
                    let level = if grade == CryptoGrade::Broken {
                        "broken"
                    } else {
                        "weak"
                    };
                    let suffix = reason.map(|r| format!(" ({r})")).unwrap_or_default();
                    reasons.push(format!("{level} {label} {name}{suffix}"));
                }
            };

        if let Some(kex) = &neg.kex {
            let (kind, reason) = classify_ssh_kex(kex);
            let grade = match kind {
                SshKexKind::Broken => CryptoGrade::Broken,
                SshKexKind::Weak => CryptoGrade::Weak,
                _ => CryptoGrade::Unknown,
            };
            algorithm(kex, "KEX", grade, reason, "ssh_weak_kex", "ssh_broken_kex");
        }
        if let Some(host_key) = &neg.host_key {
            let (grade, reason) = classify_ssh_host_key(host_key);
            algorithm(
                host_key,
                "host key",
                grade,
                reason,
                "ssh_weak_host_key",
                "ssh_broken_host_key",
            );
        }
        for cipher in distinct_pair(&neg.cipher_c2s, &neg.cipher_s2c) {
            let (grade, _, _, reason) = classify_ssh_cipher(cipher);
            algorithm(
                cipher,
                "cipher",
                grade,
                reason,
                "ssh_weak_cipher",
                "ssh_broken_cipher",
            );
        }
        for mac in distinct_pair(&neg.mac_c2s, &neg.mac_s2c) {
            let (grade, _, reason) = classify_ssh_mac(mac);
            algorithm(mac, "MAC", grade, reason, "ssh_weak_mac", "ssh_broken_mac");
        }

        if had_weak_algo {
            counts.weak_algos += 1;
        }

        if is_ssh_terrapin_vulnerable(neg) {
            counts.terrapin += 1;
            flag("ssh_terrapin");
            sev.escalate(FindingSeverity::Warning);
            if describe {
                reasons.push("Potential Terrapin exposure inferred from KEXINIT (CVE-2023-48795: missing kex-strict)".to_string());
            }
        }
    }

    if let Some(acc) = acc
        && sev.is_attention()
    {
        acc.record_connection(sev, conn, || reasons.join(" · "));
    }
}

fn inspect_tcp_flow(
    conn: &Connection,
    acc: &mut FindingAcc,
    zw_flows: &mut usize,
    loss_flows: &mut usize,
    low_mss_flows: &mut usize,
) {
    if conn.protocol != Protocol::Tcp {
        return;
    }
    let Some(tcp) = conn.tcp_analytics.as_ref() else {
        return;
    };
    let mut sev = FindingSeverity::Muted;

    let zw = tcp
        .zero_window_in_count
        .saturating_add(tcp.zero_window_out_count);
    if zw > 0 {
        *zw_flows += 1;
        sev.escalate(FindingSeverity::observed(
            zw >= ZERO_WINDOW_ERROR_COUNT,
            true,
        ));
    }

    let high_retrans = tcp.fast_retransmit_count > 0
        || tcp.retransmit_count >= RETRANSMIT_HIGH_COUNT
        || (tcp.retransmit_count >= RETRANSMIT_WARN_COUNT
            && tcp
                .retransmit_count
                .saturating_mul(100)
                .checked_div(conn.packets_sent)
                .unwrap_or(0)
                >= 2);
    let high_ooo = tcp.out_of_order_count >= OUT_OF_ORDER_WARN_COUNT;
    if high_retrans || high_ooo {
        *loss_flows += 1;
        let severe = conn.packets_sent >= 20
            && tcp.retransmit_count.saturating_mul(100) / conn.packets_sent >= 10;
        sev.escalate(FindingSeverity::observed(severe, true));
    }

    let loopback = conn.local_addr.ip().is_loopback() && conn.remote_addr.ip().is_loopback();
    let low_mss = [tcp.mss_out, tcp.mss_in]
        .into_iter()
        .flatten()
        .filter(|&m| !loopback && m > 0 && m < LOW_MSS_THRESHOLD)
        .min();
    if low_mss.is_some() {
        *low_mss_flows += 1;
        sev.escalate(FindingSeverity::Warning);
    }

    if sev.is_attention() {
        acc.record_connection(sev, conn, || {
            let mut reasons = Vec::new();
            if zw > 0 {
                reasons.push(format!(
                    "zero window ({} peer / {} local)",
                    tcp.zero_window_in_count, tcp.zero_window_out_count
                ));
            }
            if high_retrans || high_ooo {
                if tcp.retransmit_count > 0 {
                    reasons.push(format!("{} retransmits", tcp.retransmit_count));
                }
                if tcp.fast_retransmit_count > 0 {
                    reasons.push(format!("{} fast retransmits", tcp.fast_retransmit_count));
                }
                if high_ooo {
                    reasons.push(format!("{} out-of-order", tcp.out_of_order_count));
                }
            }
            if let Some(mss) = low_mss {
                reasons.push(format!("low MSS {mss} B"));
            }
            reasons.join(" · ")
        });
    }
}

#[derive(Default)]
struct TlsFindingCounts {
    alerts: usize,
    legacy: usize,
    weak_ciphers: usize,
    hardening: usize,
    quic_drafts: usize,
}

fn inspect_tls(
    conn: &Connection,
    acc: Option<&mut FindingAcc>,
    counts: &mut TlsFindingCounts,
    mut flag: impl FnMut(&'static str),
) {
    let tls = conn
        .dpi_info
        .as_ref()
        .and_then(|d| d.application.tls_info());
    let quic_obsolete_draft = match conn.dpi_info.as_ref().map(|d| &d.application) {
        Some(ApplicationProtocol::Quic(q)) if q.is_obsolete_draft() => q.version_string.as_deref(),
        _ => None,
    };
    if tls.is_none() && quic_obsolete_draft.is_none() {
        return;
    }
    let mut sev = FindingSeverity::Muted;

    let alert = tls.and_then(|t| t.alert).filter(|a| a.description != 0);
    let legacy_version = tls
        .and_then(TlsInfo::negotiated_version)
        .filter(|v| v.is_legacy());
    let cipher = tls
        .and_then(|t| t.assess_cipher_suite())
        .filter(|c| matches!(c.grade, CryptoGrade::Broken | CryptoGrade::Weak));
    let downgrade = tls.is_some_and(TlsInfo::is_downgrade_detected);
    let compression = tls
        .and_then(|t| t.compression_method)
        .is_some_and(|c| c != 0);
    let missing_ems = tls.is_some_and(|t| {
        t.negotiated_version() == Some(TlsVersion::Tls12) && t.extended_master_secret == Some(false)
    });
    let cbc_without_etm =
        cipher.is_some_and(|c| c.is_cbc) && tls.is_some_and(|t| t.encrypt_then_mac == Some(false));
    let weak_kex = tls
        .filter(|t| t.is_deprecated_key_exchange())
        .and_then(TlsInfo::key_exchange_info);

    if let Some(alert) = alert {
        flag("tls_alert");
        counts.alerts += 1;
        sev.escalate(FindingSeverity::observed(
            alert.level == TlsAlertLevel::Fatal,
            true,
        ));
    }
    if let Some(version) = legacy_version {
        flag("tls_deprecated_version");
        counts.legacy += 1;
        sev.escalate(FindingSeverity::observed(
            version == TlsVersion::Ssl30,
            true,
        ));
    }
    if let Some(c) = cipher {
        flag(if c.grade == CryptoGrade::Broken {
            "tls_broken_cipher"
        } else {
            "tls_weak_cipher"
        });
        counts.weak_ciphers += 1;
        sev.escalate(FindingSeverity::observed(
            c.grade == CryptoGrade::Broken,
            true,
        ));
    }
    if downgrade || compression || missing_ems || weak_kex.is_some() {
        if downgrade {
            flag("tls_downgrade");
        }
        if compression {
            flag("tls_compression");
        }
        if missing_ems {
            flag("tls_missing_ems");
        }
        if let Some(group) = weak_kex {
            flag(if group.kind == NamedGroupKind::ObsoletePqDraft {
                "tls_obsolete_pq_draft"
            } else {
                "tls_legacy_group"
            });
        }
        counts.hardening += 1;
        sev.escalate(FindingSeverity::observed(downgrade || compression, true));
    }
    if quic_obsolete_draft.is_some() {
        flag("quic_obsolete_draft");
        counts.quic_drafts += 1;
        sev.escalate(FindingSeverity::Warning);
    }

    if let Some(acc) = acc
        && sev.is_attention()
    {
        acc.record_connection(sev, conn, || {
            let mut reasons = Vec::new();
            if let Some(alert) = alert {
                reasons.push(format!("TLS alert: {alert}"));
            }
            if let Some(version) = legacy_version {
                reasons.push(format!("deprecated {version}"));
            }
            if let Some(c) = cipher {
                let label = if c.grade == CryptoGrade::Broken {
                    "broken cipher"
                } else {
                    "weak cipher"
                };
                let name = c
                    .name
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("0x{:04X}", c.code));
                match (c.reason, cbc_without_etm) {
                    (Some(reason), true) => reasons.push(format!(
                        "{label} {name} ({reason}; without Encrypt-then-MAC)"
                    )),
                    (Some(reason), false) => reasons.push(format!("{label} {name} ({reason})")),
                    (None, true) => {
                        reasons.push(format!("{label} {name} (without Encrypt-then-MAC)"))
                    }
                    (None, false) => reasons.push(format!("{label} {name}")),
                }
            }
            if downgrade {
                reasons.push("TLS 1.3 downgrade canary observed (RFC 9846)".to_string());
            }
            if compression {
                reasons.push("TLS compression enabled (CRIME risk)".to_string());
            }
            if missing_ems {
                reasons.push("TLS 1.2 without Extended Master Secret (RFC 7627)".to_string());
            }
            if let Some(group) = weak_kex {
                let name = group
                    .name
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("0x{:04X}", group.code));
                match group.kind {
                    NamedGroupKind::ObsoletePqDraft => reasons.push(format!(
                        "obsolete PQ draft group {name} (superseded by RFC 10024)"
                    )),
                    NamedGroupKind::ClassicalLegacy | NamedGroupKind::Ffdhe => {
                        reasons.push(format!("legacy key exchange group {name}"))
                    }
                    _ => {}
                }
            }
            if let Some(draft) = quic_obsolete_draft {
                reasons.push(format!("obsolete QUIC {draft}"));
            }
            reasons.join(" · ")
        });
    }
}

fn eval_dns_nxdomain_burst(dns: &DnsAnalyticsSnapshot) -> FindingEntry {
    let ratio = dns
        .nxdomain
        .saturating_mul(100)
        .checked_div(dns.lookups)
        .unwrap_or(0);
    let triggered = dns.nxdomain >= NXDOMAIN_BURST_HIGH_COUNT
        || (dns.nxdomain >= NXDOMAIN_BURST_MIN_COUNT && ratio >= NXDOMAIN_BURST_PERCENT);
    let mut acc = FindingAcc::new(FindingId::DnsNxdomainBurst);
    if triggered {
        acc.severity = FindingSeverity::Warning;
        let mut offenders: Vec<_> = dns.questions.iter().filter(|q| q.nxdomain > 0).collect();
        offenders.sort_by(|a, b| {
            b.nxdomain
                .cmp(&a.nxdomain)
                .then_with(|| a.name.cmp(&b.name))
        });
        for q in offenders {
            acc.record(FindingSeverity::Warning, |severity| {
                FindingObservation::note(
                    severity,
                    q.name.clone(),
                    format!("{} NXDOMAIN / {} lookups", q.nxdomain, q.lookups),
                )
            });
        }
        acc.affected_count = dns.nxdomain;
    }
    acc.finish(
        format!(
            "{} NXDOMAIN ({ratio}% of {} lookups)",
            dns.nxdomain, dns.lookups
        ),
        dns.window_label(),
    )
}

/// Interpret the observed outbound TCP attempts, including gaps in capture coverage.
pub fn tcp_handshake_status(
    snapshot: &TcpAttemptSnapshot,
    capture_incomplete: bool,
) -> (&'static str, FindingSeverity) {
    let c = &snapshot.total;
    if capture_incomplete || snapshot.omitted > 0 {
        ("incomplete evidence", FindingSeverity::Warning)
    } else if c.reset > 0 {
        ("degraded", FindingSeverity::Error)
    } else if c.no_handshake > 0 {
        ("degraded", FindingSeverity::Warning)
    } else if c.recovered_anomalies > 0 {
        ("recovered anomalies", FindingSeverity::Warning)
    } else if c.superseded > 0 {
        ("incomplete evidence", FindingSeverity::Warning)
    } else if snapshot.pending > 0 {
        ("checking", FindingSeverity::Muted)
    } else if c.established > 0 {
        ("healthy", FindingSeverity::Healthy)
    } else {
        ("not observed", FindingSeverity::Muted)
    }
}

pub fn dns_health_status(
    health: DnsHealth,
    capture_failed: bool,
) -> (&'static str, FindingSeverity) {
    if capture_failed {
        return ("unknown (capture stopped)", FindingSeverity::Warning);
    }
    match health {
        DnsHealth::NotObserved => ("not observed", FindingSeverity::Muted),
        DnsHealth::Checking => ("checking", FindingSeverity::Muted),
        DnsHealth::Responsive => ("responsive", FindingSeverity::Healthy),
        DnsHealth::Degraded => ("degraded", FindingSeverity::Warning),
        DnsHealth::Failing => ("failing", FindingSeverity::Error),
        DnsHealth::NoReplies => ("no replies", FindingSeverity::Error),
    }
}

fn eval_tcp_handshakes(input: &FindingsInput<'_>) -> FindingEntry {
    let snap = input.tcp_attempts;
    let c = &snap.total;
    let incomplete = input.capture_error.is_some()
        || input.capture_drops > 0
        || input.interface_drops > 0
        || input.queue_drops > 0;

    let mut acc = FindingAcc::new(FindingId::TcpHandshakes);
    for (&addr, counts) in &snap.destinations {
        if !counts.is_affected() {
            continue;
        }
        acc.record(
            FindingSeverity::observed(counts.reset > 0, true),
            |severity| {
                let mut obs = FindingObservation::note(
                    severity,
                    addr.to_string(),
                    format!(
                        "{}/{} reset or incomplete, {} anomalous, {} SYN retries",
                        counts.reset + counts.no_handshake,
                        counts.completed,
                        counts.anomalous,
                        counts.syn_retries,
                    ),
                );
                obs.remote_addr = Some(addr);
                obs
            },
        );
    }

    acc.severity = tcp_handshake_status(snap, incomplete).1;
    let summary = if c.completed == 0 && snap.pending == 0 {
        "No outbound TCP handshakes observed".to_string()
    } else {
        format!(
            "{}/{} reset or incomplete, {} anomalous ({} pending)",
            c.reset + c.no_handshake,
            c.completed,
            c.anomalous,
            snap.pending
        )
    };
    acc.finish(summary, "5m")
}

fn eval_resets_and_icmp(input: &FindingsInput<'_>) -> FindingEntry {
    let resets = input
        .network_events
        .selected
        .get(NetworkEventKind::TcpReset);
    let mut icmp = 0u64;
    let mut acc = FindingAcc::new(FindingId::ResetsAndIcmp);
    for (kind, counts) in input.network_events.selected.observed() {
        if kind != NetworkEventKind::TcpReset {
            icmp = icmp.saturating_add(counts.sent + counts.received);
        }
        let llmnr = input.network_events.selected.llmnr_refusals;
        let only_llmnr =
            kind == NetworkEventKind::TcpReset && counts.sent == 0 && counts.received == llmnr;
        acc.record(FindingSeverity::observed(false, !only_llmnr), |severity| {
            FindingObservation::note(
                severity,
                kind.to_string(),
                if kind == NetworkEventKind::TcpReset && llmnr > 0 {
                    format!(
                        "sent {} / received {} ({} LLMNR refused)",
                        counts.sent, counts.received, llmnr
                    )
                } else {
                    format!("sent {} / received {}", counts.sent, counts.received)
                },
            )
        });
    }
    acc.finish(
        format!(
            "RST {} sent / {} received · {icmp} ICMP errors",
            resets.sent, resets.received
        ),
        input
            .window
            .label_since_clear(input.network_events.since_clear),
    )
}

fn eval_interface_drops(input: &FindingsInput<'_>) -> FindingEntry {
    let mut acc = FindingAcc::new(FindingId::InterfaceDrops);
    if !input.interfaces.is_empty() {
        acc.severity = FindingSeverity::Healthy;
    }
    let (mut drops, mut errors) = (0u64, 0u64);
    let mut names: Vec<_> = input.interfaces.keys().collect();
    names.sort_unstable();
    for name in names {
        let c = &input.interfaces[name];
        let (d, e) = (c.rx_dropped + c.tx_dropped, c.rx_errors + c.tx_errors);
        drops += d;
        errors += e;
        if d > 0 || e > 0 {
            acc.record(FindingSeverity::observed(e > 0, d > 0), |severity| {
                FindingObservation::note(
                    severity,
                    name.clone(),
                    format!(
                        "RX/TX drops {}/{} · errors {}/{}",
                        c.rx_dropped, c.tx_dropped, c.rx_errors, c.tx_errors
                    ),
                )
            });
        }
    }
    let summary = if input.interfaces.is_empty() {
        "Waiting for interface statistics".to_string()
    } else if errors > 0 {
        format!("{drops} drops · {errors} errors observed")
    } else {
        format!("{drops} drops observed")
    };
    acc.finish(
        summary,
        input.window.label_since_clear(input.interfaces_since_clear),
    )
}

fn eval_dns_replies(input: &FindingsInput<'_>) -> FindingEntry {
    let dns = input.dns;
    let mut acc = FindingAcc::new(FindingId::DnsReplies);
    for issue in &dns.recent_issues {
        let sev = FindingSeverity::observed(issue.kind != DnsIssueKind::Slow, true);
        acc.record(sev, |severity| {
            let mut obs = FindingObservation::note(
                severity,
                issue
                    .query_name
                    .clone()
                    .unwrap_or_else(|| issue.resolver.to_string()),
                format!("{} via {}", issue.kind.label(), issue.resolver),
            );
            obs.remote_addr = Some(issue.resolver);
            obs
        });
    }
    acc.severity = if dns.failures > 0 {
        FindingSeverity::Error
    } else {
        dns_health_status(dns.health, input.capture_error.is_some()).1
    };
    acc.affected_count = dns.failures + dns.slow_responses;
    acc.finish(
        format!(
            "{} replies · {} timeouts · {} error replies",
            dns.answered,
            dns.timeouts,
            dns.failures.saturating_sub(dns.timeouts),
        ),
        dns.window_label(),
    )
}

fn eval_capture_quality(input: &FindingsInput<'_>) -> FindingEntry {
    let reported = input.capture_drops.saturating_add(input.interface_drops);
    let mut acc = FindingAcc::new(FindingId::CaptureQuality);
    acc.severity = FindingSeverity::Healthy;
    if let Some(error) = input.capture_error {
        acc.record(FindingSeverity::Error, |severity| {
            FindingObservation::note(severity, "Capture error", error)
        });
    }
    for (label, count) in [
        ("Capture backend drops", input.capture_drops),
        ("Interface-reported drops", input.interface_drops),
        ("Processing queue drops", input.queue_drops),
    ] {
        if count > 0 {
            acc.record(FindingSeverity::Warning, |severity| {
                FindingObservation::note(severity, label, format!("{count} packets dropped"))
            });
        }
    }
    let mut tcp_total = 0usize;
    let mut tcp_mid = 0;
    for conn in input
        .connections
        .iter()
        .filter(|c| !c.is_historic && c.protocol == Protocol::Tcp)
    {
        tcp_total += 1;
        tcp_mid += usize::from(conn.connection_direction.is_none());
    }
    if tcp_total >= MIDSTREAM_MIN_TCP_FLOWS && tcp_mid * 2 >= tcp_total {
        acc.observations.push(FindingObservation::note(
            FindingSeverity::Muted,
            "Mid-stream TCP connections",
            format!("{tcp_mid}/{tcp_total} TCP flows observed without initial handshake"),
        ));
    }
    let summary = if input.capture_error.is_some() {
        "Capture failed".to_string()
    } else {
        format!(
            "{reported} reported drops · {} queue drops",
            input.queue_drops
        )
    };
    acc.finish(
        summary,
        if input.network_events.since_clear {
            "since clear"
        } else {
            "since startup"
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::dns_analytics::DnsQuestionStats;
    use crate::network::types::{
        DhcpInfo, DpiInfo, FtpInfo, FtpMessageType, HttpInfo, HttpVersion, HttpsInfo, SnmpInfo,
        SnmpPduType, TcpState, TlsAlert, WireGuardInfo,
    };

    #[test]
    fn counts_and_escalates_after_the_example_limit_without_building_more_details() {
        let mut acc = FindingAcc::new(FindingId::TcpFlowQuality);
        let conn = tcp_conn("198.51.100.2:443");
        let mut built = 0;
        for index in 0..MAX_OBSERVATIONS + 2 {
            let severity = FindingSeverity::observed(index > MAX_OBSERVATIONS, true);
            acc.record_connection(severity, &conn, || {
                built += 1;
                index.to_string()
            });
        }
        assert_eq!(built, MAX_OBSERVATIONS);
        assert_eq!(acc.affected_count, MAX_OBSERVATIONS + 2);
        assert_eq!(acc.severity, FindingSeverity::Error);
        assert_eq!(acc.observations.len(), MAX_OBSERVATIONS);
        for (index, observation) in acc.observations.iter().enumerate() {
            assert_eq!(observation.detail, index.to_string());
            assert_eq!(observation.severity, FindingSeverity::Warning);
        }
    }

    fn tcp_conn(remote: &str) -> Connection {
        let mut conn = Connection::new(
            Protocol::Tcp,
            "192.168.1.10:50000".parse().unwrap(),
            remote.parse().unwrap(),
            crate::network::types::ProtocolState::Tcp(TcpState::Established),
        );
        conn.process_name = Some("curl".into());
        conn.pid = Some(1234);
        conn
    }

    fn udp_conn(local: &str, remote: &str, app: ApplicationProtocol) -> Connection {
        let mut conn = Connection::new(
            Protocol::Udp,
            local.parse().unwrap(),
            remote.parse().unwrap(),
            crate::network::types::ProtocolState::Udp,
        );
        conn.dpi_info = Some(DpiInfo { application: app });
        conn
    }

    #[test]
    fn extended_detectors_flag_tcp_tls_http_dns_lan_tunnel_and_cleartext() {
        // TCP zero-window + loss + low MSS
        let mut bad_tcp = tcp_conn("93.184.216.34:443");
        bad_tcp.packets_sent = 40;
        let t = bad_tcp.tcp_analytics.as_mut().unwrap();
        t.zero_window_in_count = 2;
        t.retransmit_count = 6;
        t.mss_in = Some(536);

        // TLS fatal alert + legacy TLS 1.0, plus normal close_notify (ignored)
        let mut bad_tls = tcp_conn("198.51.100.1:443");
        bad_tls.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls10),
                    sni: Some("legacy.example".into()),
                    alert: Some(TlsAlert {
                        level: TlsAlertLevel::Fatal,
                        description: 40,
                    }),
                    ..TlsInfo::new()
                }),
            }),
        });
        let mut clean_tls = tcp_conn("198.51.100.2:443");
        clean_tls.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    alert: Some(TlsAlert {
                        level: TlsAlertLevel::Warning,
                        description: 0,
                    }),
                    ..TlsInfo::new()
                }),
            }),
        });

        // HTTP 502 + Basic auth
        let mut bad_http = tcp_conn("198.51.100.10:80");
        bad_http.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Http(HttpInfo {
                version: HttpVersion::Http11,
                method: Some("GET".into()),
                host: Some("api.local".into()),
                path: Some("/secret".into()),
                status_code: Some(502),
                status_token: Some("502".into()),
                user_agent: None,
                has_basic_auth: true,
                has_bearer_auth: false,
                has_proxy_auth: false,
            }),
        });

        // Gateway + DHCP NAK + ARP MAC change
        let mut gw = tcp_conn("192.168.1.1:80");
        gw.remote_is_gateway = true;
        let dhcp = udp_conn(
            "0.0.0.0:68",
            "192.168.1.1:67",
            ApplicationProtocol::Dhcp(DhcpInfo {
                message_type: DhcpMessageType::Nak,
                hostname: Some("laptop".into()),
                client_mac: None,
            }),
        );
        let mac_change = NeighborChange {
            ip: "192.168.1.1".parse().unwrap(),
            previous_mac: "aa:bb:cc:dd:ee:01".into(),
            current_mac: "aa:bb:cc:dd:ee:02".into(),
            observed_at: SystemTime::UNIX_EPOCH,
        };

        // Unanswered WireGuard handshake
        let mut wg = udp_conn(
            "192.168.1.10:51820",
            "203.0.113.5:51820",
            ApplicationProtocol::WireGuard(WireGuardInfo {
                packet_type: WireGuardPacketType::HandshakeInitiation,
            }),
        );
        wg.packets_sent = 4;

        // Cleartext FTP PASS + SNMP v2c (never leak secrets)
        let mut ftp = tcp_conn("203.0.113.6:21");
        ftp.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ftp(FtpInfo {
                message_type: FtpMessageType::Request,
                command: Some("PASS".into()),
                args: Some("redacted".into()),
                response_code: None,
                response_message: None,
                username: None,
                server_software: None,
                system_type: None,
            }),
        });
        let snmp = udp_conn(
            "192.168.1.10:55555",
            "192.168.1.2:161",
            ApplicationProtocol::Snmp(SnmpInfo {
                version: SnmpVersion::V2c,
                community: Some("public".into()),
                pdu_type: SnmpPduType::GetRequest,
                v3_security_level: None,
                v3_discovery: false,
            }),
        );

        let dns = DnsAnalyticsSnapshot {
            lookups: 20,
            nxdomain: 12,
            questions: vec![DnsQuestionStats {
                name: "bad.internal".into(),
                query_type: None,
                lookups: 12,
                nxdomain: 12,
                failures: 0,
                latency_p95: None,
            }],
            ..Default::default()
        };

        let conns = vec![
            bad_tcp, bad_tls, clean_tls, bad_http, gw, dhcp, wg, ftp, snmp,
        ];
        let entries = evaluate_extended_findings(&conns, &dns, &[mac_change]);
        let by_id = |id| entries.iter().find(|e| e.id == id).unwrap();

        let tcp_f = by_id(FindingId::TcpFlowQuality);
        assert_eq!(tcp_f.severity, FindingSeverity::Error);
        assert!(tcp_f.observations[0].detail.contains("low MSS 536 B"));

        let tls_f = by_id(FindingId::TlsHealth);
        assert_eq!(tls_f.severity, FindingSeverity::Error);
        assert_eq!(tls_f.observations.len(), 1);
        assert!(tls_f.observations[0].detail.contains("handshake_failure"));

        assert_eq!(
            by_id(FindingId::HttpErrors).severity,
            FindingSeverity::Error
        );
        assert_eq!(
            by_id(FindingId::DnsNxdomainBurst).observations[0].subject,
            "bad.internal"
        );

        let lan_f = by_id(FindingId::LanAndDhcp);
        assert_eq!(lan_f.severity, FindingSeverity::Error);
        assert_eq!(lan_f.affected_count, 2);
        assert!(
            lan_f
                .observations
                .iter()
                .any(|o| o.subject.contains("gateway"))
        );

        assert_eq!(
            by_id(FindingId::TunnelHealth).severity,
            FindingSeverity::Warning
        );

        let sec_f = by_id(FindingId::CleartextProtocols);
        assert_eq!(sec_f.affected_count, 3);
        for obs in &sec_f.observations {
            assert!(!obs.detail.contains("redacted") && !obs.detail.contains("public"));
        }
    }

    #[test]
    fn crypto_findings_flag_weak_broken_ciphers_hardening_quic_draft_and_ssh1() {
        use crate::network::types::{QuicInfo, SshInfo, TlsDowngradeCanary};

        // 1. Broken RC4 cipher -> Error
        let mut rc4 = tcp_conn("198.51.100.20:443");
        rc4.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    cipher_suite: Some(0x0004),
                    extended_master_secret: Some(true),
                    ..TlsInfo::new()
                }),
            }),
        });

        // 2. RFC 10015 static RSA + CBC without EtM + missing EMS -> Warning
        let mut weak_tls12 = tcp_conn("198.51.100.21:443");
        weak_tls12.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    version_from_server: true,
                    cipher_suite: Some(0x002f),
                    extended_master_secret: Some(false),
                    encrypt_then_mac: Some(false),
                    ..TlsInfo::new()
                }),
            }),
        });

        // 3. TLS 1.3 downgrade canary + CRIME compression -> Error
        let mut downgraded = tcp_conn("198.51.100.22:443");
        downgraded.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    client_offered_tls13: true,
                    downgrade_canary: Some(TlsDowngradeCanary::Tls12),
                    compression_method: Some(1),
                    cipher_suite: Some(0xc02f),
                    extended_master_secret: Some(true),
                    ..TlsInfo::new()
                }),
            }),
        });

        // 4. Negotiated obsolete PQ draft (X25519Kyber768Draft00) -> Warning
        let mut obsolete_pq = tcp_conn("198.51.100.23:443");
        obsolete_pq.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    cipher_suite: Some(0x1301),
                    key_exchange_group: Some(0x6399),
                    key_exchange_from_server: true,
                    ..TlsInfo::new()
                }),
            }),
        });

        // 5. Modern TLS 1.3 + X25519MLKEM768 and classical x25519 -> zero findings
        let mut modern_pq = tcp_conn("198.51.100.24:443");
        modern_pq.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    cipher_suite: Some(0x1302),
                    key_exchange_group: Some(0x11ec),
                    key_exchange_from_server: true,
                    extended_master_secret: Some(false), // irrelevant in TLS 1.3
                    ..TlsInfo::new()
                }),
            }),
        });
        let mut modern_classical = tcp_conn("198.51.100.25:443");
        modern_classical.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    cipher_suite: Some(0x1301),
                    key_exchange_group: Some(0x001d),
                    key_exchange_from_server: true,
                    ..TlsInfo::new()
                }),
            }),
        });

        // 6. Obsolete QUIC draft-29 -> Warning; QUIC v1 -> clean
        let quic_draft = udp_conn(
            "192.168.1.10:55000",
            "198.51.100.26:443",
            ApplicationProtocol::Quic(Box::new(QuicInfo::new(0xff00001d))),
        );
        let quic_v1 = udp_conn(
            "192.168.1.10:55001",
            "198.51.100.27:443",
            ApplicationProtocol::Quic(Box::new(QuicInfo::new(0x00000001))),
        );

        // 7. SSH-1 -> SshSecurity Error; SSH-2 -> clean
        let mut ssh1 = tcp_conn("198.51.100.28:22");
        ssh1.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V1),
                server_software: Some("1.2.27".into()),
                ..SshInfo::default()
            }),
        });
        let mut ssh2 = tcp_conn("198.51.100.29:22");
        ssh2.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                server_software: Some("OpenSSH_10.0".into()),
                ..SshInfo::default()
            }),
        });

        assert!(security_finding_ids(&rc4).contains(&"tls_broken_cipher"));
        assert!(security_finding_ids(&weak_tls12).contains(&"tls_missing_ems"));
        assert!(security_finding_ids(&downgraded).contains(&"tls_downgrade"));
        assert!(security_finding_ids(&downgraded).contains(&"tls_compression"));
        assert!(security_finding_ids(&obsolete_pq).contains(&"tls_obsolete_pq_draft"));
        assert!(security_finding_ids(&modern_pq).is_empty());
        assert!(security_finding_ids(&modern_classical).is_empty());
        assert_eq!(security_finding_ids(&quic_draft), ["quic_obsolete_draft"]);
        assert_eq!(security_finding_ids(&ssh1), ["ssh_1"]);
        let conns = vec![
            rc4,
            weak_tls12,
            downgraded,
            obsolete_pq,
            modern_pq,
            modern_classical,
            quic_draft,
            quic_v1,
            ssh1,
            ssh2,
        ];
        let entries = evaluate_extended_findings(&conns, &DnsAnalyticsSnapshot::default(), &[]);
        let by_id = |id| entries.iter().find(|e| e.id == id).unwrap();

        let tls_f = by_id(FindingId::TlsHealth);
        assert_eq!(tls_f.severity, FindingSeverity::Error);
        assert_eq!(tls_f.affected_count, 5);
        assert!(
            tls_f
                .observations
                .iter()
                .any(|o| o.severity == FindingSeverity::Error && o.detail.contains("RC4"))
        );
        assert!(tls_f.observations.iter().any(|o| {
            o.severity == FindingSeverity::Warning
                && o.detail.contains("without Encrypt-then-MAC")
                && o.detail.contains("Extended Master Secret")
        }));
        assert!(tls_f.observations.iter().any(|o| {
            o.severity == FindingSeverity::Error
                && o.detail.contains("downgrade canary")
                && o.detail.contains("CRIME")
        }));
        assert!(
            tls_f
                .observations
                .iter()
                .any(|o| o.detail.contains("X25519Kyber768Draft00"))
        );
        assert!(
            tls_f
                .observations
                .iter()
                .any(|o| o.detail.contains("obsolete QUIC draft-29"))
        );

        let ssh_f = by_id(FindingId::SshSecurity);
        assert_eq!(ssh_f.severity, FindingSeverity::Error);
        assert_eq!(ssh_f.affected_count, 1);
        assert!(ssh_f.observations[0].detail.contains("SSH-1"));

        // FFDHE deprecation is scoped to TLS 1.2 (RFC 10015), not TLS 1.3 (RFC 7919 / RFC 9846).
        let mut tls13_ffdhe = tcp_conn("198.51.100.38:443");
        tls13_ffdhe.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    cipher_suite: Some(0x1301),
                    key_exchange_group: Some(0x0100), // ffdhe2048
                    key_exchange_from_key_share: true,
                    key_exchange_from_server: true,
                    ..TlsInfo::new()
                }),
            }),
        });
        let mut tls12_ffdhe = tcp_conn("198.51.100.39:443");
        tls12_ffdhe.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    version_from_server: true,
                    cipher_suite: Some(0xc02f),
                    key_exchange_group: Some(0x0100), // ffdhe2048
                    key_exchange_from_key_share: true,
                    key_exchange_from_server: true,
                    extended_master_secret: Some(true),
                    ..TlsInfo::new()
                }),
            }),
        });
        let ffdhe_entries = evaluate_extended_findings(
            &[tls13_ffdhe, tls12_ffdhe],
            &DnsAnalyticsSnapshot::default(),
            &[],
        );
        let ffdhe_tls = ffdhe_entries
            .iter()
            .find(|e| e.id == FindingId::TlsHealth)
            .expect("TLS 1.2 FFDHE should trigger finding");
        assert_eq!(ffdhe_tls.affected_count, 1);
        assert!(ffdhe_tls.observations[0].detail.contains("ffdhe2048"));
    }

    #[test]
    fn phase3_ssh_security_and_cleartext_protocol_findings() {
        use crate::network::types::{
            MqttInfo, MqttPacketType, MySqlInfo, OpenVpnInfo, PostgreSqlInfo, RedisInfo,
            SshKexInit, SshNegotiated,
        };

        // 1. SSHv2 broken KEX + DSA + Terrapin -> Error
        let mut ssh_broken = tcp_conn("198.51.100.40:22");
        ssh_broken.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                negotiated: Some(Box::new(SshNegotiated {
                    kex: Some("diffie-hellman-group1-sha1".into()),
                    host_key: Some("ssh-dss".into()),
                    cipher_c2s: Some("chacha20-poly1305@openssh.com".into()),
                    cipher_s2c: Some("chacha20-poly1305@openssh.com".into()),
                    mac_c2s: None,
                    mac_s2c: None,
                    strict_kex: false,
                })),
                ..SshInfo::default()
            }),
        });

        // 2. SSHv2 modern PQ-Hybrid + AEAD + kex-strict -> clean (no finding)
        let mut ssh_modern = tcp_conn("198.51.100.41:22");
        ssh_modern.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                negotiated: Some(Box::new(SshNegotiated {
                    kex: Some("mlkem768x25519-sha256".into()),
                    host_key: Some("ssh-ed25519".into()),
                    cipher_c2s: Some("chacha20-poly1305@openssh.com".into()),
                    cipher_s2c: Some("chacha20-poly1305@openssh.com".into()),
                    mac_c2s: None,
                    mac_s2c: None,
                    strict_kex: true,
                })),
                ..SshInfo::default()
            }),
        });

        // 3. SSHv2 single-sided KEXINIT only (incomplete capture) -> clean (no overclaiming)
        let mut ssh_half = tcp_conn("198.51.100.42:22");
        ssh_half.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                outgoing_kexinit: Some(Box::new(SshKexInit {
                    kex_algorithms: vec!["diffie-hellman-group1-sha1".into()],
                    ..SshKexInit::default()
                })),
                ..SshInfo::default()
            }),
        });

        // 4. SNMPv3 authNoPriv -> flagged; SNMPv3 discovery & authPriv -> clean
        let snmp_auth_no_priv = udp_conn(
            "192.168.1.10:55556",
            "192.168.1.2:161",
            ApplicationProtocol::Snmp(SnmpInfo {
                version: SnmpVersion::V3,
                community: None,
                pdu_type: SnmpPduType::GetRequest,
                v3_security_level: Some(SnmpV3SecurityLevel::AuthNoPriv),
                v3_discovery: false,
            }),
        );
        let snmp_discovery = udp_conn(
            "192.168.1.10:55557",
            "192.168.1.2:161",
            ApplicationProtocol::Snmp(SnmpInfo {
                version: SnmpVersion::V3,
                community: None,
                pdu_type: SnmpPduType::GetRequest,
                v3_security_level: Some(SnmpV3SecurityLevel::NoAuthNoPriv),
                v3_discovery: true,
            }),
        );
        let snmp_auth_priv = udp_conn(
            "192.168.1.10:55558",
            "192.168.1.2:161",
            ApplicationProtocol::Snmp(SnmpInfo {
                version: SnmpVersion::V3,
                community: None,
                pdu_type: SnmpPduType::Encrypted,
                v3_security_level: Some(SnmpV3SecurityLevel::AuthPriv),
                v3_discovery: false,
            }),
        );

        // 5. Redis AUTH, MQTT credentials, HTTP Bearer, OpenVPN DataV1
        let mut redis = tcp_conn("198.51.100.43:6379");
        redis.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Redis(RedisInfo {
                command: "AUTH".into(),
                requested_version: None,
                requested_database: None,
                has_cleartext_auth: true,
            }),
        });
        let mut mqtt = tcp_conn("198.51.100.44:1883");
        mqtt.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Mqtt(MqttInfo {
                version: None,
                packet_type: MqttPacketType::Connect,
                client_id: Some("iot-1".into()),
                topic: None,
                qos: None,
                has_credentials: true,
            }),
        });
        let mut http_bearer = tcp_conn("198.51.100.45:80");
        http_bearer.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Http(HttpInfo {
                version: HttpVersion::Http11,
                method: Some("GET".into()),
                host: Some("api.internal".into()),
                path: Some("/v1".into()),
                status_code: Some(200),
                status_token: Some("200".into()),
                user_agent: None,
                has_basic_auth: false,
                has_bearer_auth: true,
                has_proxy_auth: false,
            }),
        });
        let ovpn_v1 = udp_conn(
            "192.168.1.10:55559",
            "198.51.100.46:1194",
            ApplicationProtocol::OpenVpn(OpenVpnInfo {
                packet_type: OpenVpnPacketType::DataV1,
                key_id: 0,
            }),
        );

        // 6. Remote unencrypted MySQL & PostgreSQL (including plaintext fallback after a
        //    rejected SSLRequest/GSSENCRequest) -> flagged; loopback PostgreSQL & OpenVPN
        //    DataV1 framing -> clean.
        let mut mysql_no_tls = tcp_conn("198.51.100.47:3306");
        mysql_no_tls.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::MySql(MySqlInfo {
                server_version: Some("8.0.0".into()),
                tls_supported: Some(false),
                ..MySqlInfo::default()
            }),
        });
        let mut pg_plain = tcp_conn("198.51.100.48:5432");
        pg_plain.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::PostgreSql(PostgreSqlInfo {
                protocol_minor: Some(0),
                database: Some("prod".into()),
                ..PostgreSqlInfo::default()
            }),
        });
        let mut pg_rejected_upgrade = tcp_conn("198.51.100.49:5432");
        pg_rejected_upgrade.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::PostgreSql(PostgreSqlInfo {
                protocol_minor: Some(0),
                database: Some("fallback".into()),
                tls_requested: true,
                gss_encryption_requested: true,
                tls_info: None,
                ..PostgreSqlInfo::default()
            }),
        });
        let mut pg_loopback = Connection::new(
            Protocol::Tcp,
            "127.0.0.1:50000".parse().unwrap(),
            "127.0.0.1:5432".parse().unwrap(),
            crate::network::types::ProtocolState::Tcp(TcpState::Established),
        );
        pg_loopback.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::PostgreSql(PostgreSqlInfo {
                protocol_minor: Some(0),
                database: Some("dev".into()),
                ..PostgreSqlInfo::default()
            }),
        });

        assert_eq!(
            security_finding_ids(&ssh_broken),
            ["ssh_broken_kex", "ssh_broken_host_key", "ssh_terrapin"]
        );
        assert!(security_finding_ids(&ssh_half).is_empty());
        assert!(security_finding_ids(&ssh_modern).is_empty());
        assert_eq!(security_finding_ids(&redis), ["redis_cleartext_auth"]);
        assert_eq!(security_finding_ids(&mqtt), ["mqtt_cleartext_credentials"]);
        assert_eq!(security_finding_ids(&mysql_no_tls), ["mysql_no_tls"]);
        assert_eq!(security_finding_ids(&pg_plain), ["postgresql_plaintext"]);
        assert_eq!(
            security_finding_ids(&pg_rejected_upgrade),
            ["postgresql_upgrade_rejected"]
        );
        let conns = vec![
            ssh_broken,
            ssh_modern,
            ssh_half,
            snmp_auth_no_priv,
            snmp_discovery,
            snmp_auth_priv,
            redis,
            mqtt,
            http_bearer,
            ovpn_v1,
            mysql_no_tls,
            pg_plain,
            pg_rejected_upgrade,
            pg_loopback,
        ];
        let entries = evaluate_extended_findings(&conns, &DnsAnalyticsSnapshot::default(), &[]);
        let by_id = |id| entries.iter().find(|e| e.id == id).unwrap();

        let ssh_f = by_id(FindingId::SshSecurity);
        assert_eq!(ssh_f.severity, FindingSeverity::Error);
        assert_eq!(ssh_f.affected_count, 1);
        let ssh_detail = &ssh_f.observations[0].detail;
        assert!(ssh_detail.contains("diffie-hellman-group1-sha1"));
        assert!(ssh_detail.contains("ssh-dss"));
        assert!(ssh_detail.contains("Terrapin"));

        let clear_f = by_id(FindingId::CleartextProtocols);
        assert_eq!(clear_f.severity, FindingSeverity::Warning);
        assert_eq!(clear_f.affected_count, 7);
        assert!(
            clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("SNMPv3 unencrypted (authNoPriv)"))
        );
        assert!(
            clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("Redis AUTH"))
        );
        assert!(
            clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("MQTT CONNECT"))
        );
        assert!(
            clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("HTTP Bearer"))
        );
        assert!(
            !clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("OpenVPN")),
            "OpenVPN DataV1 framing must not be flagged as cleartext"
        );
        assert!(
            clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("MySQL server does not advertise TLS"))
        );
        assert!(clear_f.observations.iter().any(|o| {
            o.detail
                .contains("PostgreSQL plaintext startup without TLS/GSSAPI")
        }));
        assert!(
            clear_f
                .observations
                .iter()
                .any(|o| o.detail.contains("rejected TLS/GSSAPI upgrade"))
        );
    }
}
