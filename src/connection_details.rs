//! Shared observed application fields for terminal details and headless consumers.
use crate::network::dpi::{
    CryptoGrade, NamedGroupKind, SshKexKind, classify_ssh_cipher, classify_ssh_host_key,
    classify_ssh_kex, classify_ssh_mac, format_ssh_kex, is_ssh_aead_cipher,
    is_ssh_terrapin_vulnerable,
};
use crate::network::types::{
    Connection, HttpInfo, ProtocolState, SnmpV3SecurityLevel, SnmpVersion, SshInfo, SshNegotiated,
    SshVersion, TlsInfo, TlsVersion,
};
use serde::Serialize;

#[derive(PartialEq, Serialize)]
pub(crate) struct DetailField {
    pub label: &'static str,
    pub value: Option<String>,
    pub warning: bool,
    /// UI-only hint for green (`theme::ok()`) styling; omitted from JSON wire output.
    #[serde(skip)]
    pub positive: bool,
}

struct Fields<F>(F);
impl<F: FnMut(DetailField)> Fields<F> {
    fn app_rows(&mut self, rows: impl IntoIterator<Item = (&'static str, Option<String>)>) {
        for (label, value) in rows {
            (self.0)(DetailField {
                label,
                value,
                warning: false,
                positive: false,
            });
        }
    }

    fn row(&mut self, label: &'static str, value: Option<String>, warning: bool) {
        (self.0)(DetailField {
            label,
            value,
            warning,
            positive: false,
        });
    }

    fn styled_row(
        &mut self,
        label: &'static str,
        value: Option<String>,
        warning: bool,
        positive: bool,
    ) {
        (self.0)(DetailField {
            label,
            value,
            warning,
            positive: !warning && positive,
        });
    }
}

fn tls_legacy_version_warning(tls: Option<&TlsInfo>) -> bool {
    tls.is_some_and(|t| t.negotiated_version().is_some_and(TlsVersion::is_legacy))
}

fn tls_cipher_warning(tls: Option<&TlsInfo>) -> bool {
    tls.and_then(TlsInfo::assess_cipher_suite)
        .is_some_and(|c| matches!(c.grade, CryptoGrade::Weak | CryptoGrade::Broken))
}

fn tls_cipher_recommended(tls: Option<&TlsInfo>) -> bool {
    tls.and_then(TlsInfo::assess_cipher_suite)
        .is_some_and(|c| c.grade == CryptoGrade::Recommended)
}

fn tls_kex_warning(tls: Option<&TlsInfo>) -> bool {
    tls.is_some_and(TlsInfo::is_deprecated_key_exchange)
}

/// Compact human-readable TLS cryptographic posture summary for the Details
/// card and headless JSON, returning `(summary, has_warning, has_positive)`.
///
/// Only properties actually verified from the wire are reported:
/// - Legacy TLS/SSL warnings require a negotiated ServerHello version
///   (`version_from_server`), never a ClientHello record-layer compatibility byte.
/// - `PFS` in TLS 1.3 requires an observed final `ServerHello` `key_share`
///   (RFC 9846 §4.1.1; the cipher suite alone allows non-PFS `psk_ke`).
/// - `PQ-Hybrid` / `PQ` / KEX warnings require a final `ServerHello`-selected
///   group (`key_exchange_from_server`), never a ClientHello offer or HRR;
///   RFC 7919 FFDHE is deprecated only for TLS 1.2 (RFC 10015), not TLS 1.3.
/// - `ECH extension seen` reflects presence of `0xFE0D` without claiming
///   acceptance (RFC 9849 §6.2 allows GREASE dummy extensions).
fn tls_security_summary(tls: Option<&TlsInfo>) -> (Option<String>, bool, bool) {
    let Some(tls) = tls else {
        return (None, false, false);
    };
    let mut issues: Vec<&'static str> = Vec::new();
    let mut positives: Vec<&'static str> = Vec::new();
    let mut has_verified_positive = false;

    if tls.negotiated_version().is_some_and(TlsVersion::is_legacy) {
        issues.push("Legacy TLS/SSL");
    }
    if tls.is_downgrade_detected() {
        issues.push("Downgrade canary");
    }
    if tls.compression_method.is_some_and(|c| c != 0) {
        issues.push("CRIME compression");
    }
    if let Some(c) = tls.assess_cipher_suite() {
        match c.grade {
            CryptoGrade::Broken if c.is_integrity_only() => {
                issues.push("Integrity only (no encryption)")
            }
            CryptoGrade::Broken => issues.push("Broken cipher"),
            CryptoGrade::Weak => {
                if c.forward_secrecy == Some(false) {
                    issues.push("No PFS");
                }
                if c.is_cbc && tls.encrypt_then_mac == Some(false) {
                    issues.push("CBC without EtM");
                } else if c.is_cbc {
                    issues.push("CBC");
                } else if c.forward_secrecy != Some(false) {
                    issues.push("Deprecated cipher");
                }
            }
            CryptoGrade::Recommended | CryptoGrade::Acceptable => {
                if c.is_aead {
                    positives.push("AEAD");
                    has_verified_positive = true;
                }
                if tls.observed_forward_secrecy() == Some(true) {
                    positives.push("PFS");
                    has_verified_positive = true;
                }
            }
            CryptoGrade::Unknown => {}
        }
    }
    if tls.negotiated_version() == Some(TlsVersion::Tls12) {
        match tls.extended_master_secret {
            Some(true) => {
                positives.push("EMS");
                has_verified_positive = true;
            }
            Some(false) => issues.push("No EMS"),
            None => {}
        }
    }
    if tls.key_exchange_from_server
        && let Some(group) = tls.key_exchange_info()
    {
        match group.kind {
            NamedGroupKind::PqHybrid => {
                positives.push("PQ-Hybrid");
                has_verified_positive = true;
            }
            NamedGroupKind::PqPure => {
                positives.push("PQ");
                has_verified_positive = true;
            }
            NamedGroupKind::ObsoletePqDraft => issues.push("Obsolete PQ draft"),
            NamedGroupKind::ClassicalLegacy => issues.push("Legacy KEX"),
            NamedGroupKind::Ffdhe if tls.is_deprecated_key_exchange() => {
                issues.push("Legacy KEX");
            }
            NamedGroupKind::Ffdhe | NamedGroupKind::ClassicalModern | NamedGroupKind::Unknown => {}
        }
    }
    if tls.ech_present {
        positives.push("ECH extension seen");
    }
    if tls.hello_retry_request {
        positives.push("HRR");
    }

    if !issues.is_empty() {
        (Some(issues.join(" · ")), true, false)
    } else if !positives.is_empty() {
        (Some(positives.join(" · ")), false, has_verified_positive)
    } else {
        (None, false, false)
    }
}

fn ssh_kex_field(info: &SshInfo) -> (Option<String>, bool) {
    if let Some(kex) = info.negotiated.as_ref().and_then(|n| n.kex.as_deref()) {
        let (kind, _) = classify_ssh_kex(kex);
        let warn = matches!(kind, SshKexKind::Weak | SshKexKind::Broken);
        (Some(format_ssh_kex(kex)), warn)
    } else {
        (None, false)
    }
}

fn format_ssh_dir_cipher_mac(cipher: Option<&str>, mac: Option<&str>) -> Option<String> {
    match (cipher, mac) {
        (Some(c), _) if is_ssh_aead_cipher(c) => Some(format!("{c} (AEAD)")),
        (Some(c), Some(m)) => Some(format!("{c} / {m}")),
        (Some(c), None) => Some(c.to_string()),
        (None, Some(m)) => Some(m.to_string()),
        (None, None) => None,
    }
}

fn ssh_cipher_mac_field(neg: Option<&SshNegotiated>) -> (Option<String>, bool, bool) {
    let Some(neg) = neg else {
        return (None, false, false);
    };

    let mut warn = false;
    let mut all_recommended = neg.cipher_c2s.is_some() && neg.cipher_s2c.is_some();
    for (cipher, mac) in [
        (neg.cipher_c2s.as_deref(), neg.mac_c2s.as_deref()),
        (neg.cipher_s2c.as_deref(), neg.mac_s2c.as_deref()),
    ] {
        if let Some(c) = cipher {
            let (grade, is_aead, _, _) = classify_ssh_cipher(c);
            match grade {
                CryptoGrade::Weak | CryptoGrade::Broken => {
                    warn = true;
                    all_recommended = false;
                }
                CryptoGrade::Recommended => {}
                _ => all_recommended = false,
            }
            if !is_aead {
                match mac.map(|m| classify_ssh_mac(m).0) {
                    Some(CryptoGrade::Recommended) => {}
                    Some(CryptoGrade::Weak | CryptoGrade::Broken) => {
                        warn = true;
                        all_recommended = false;
                    }
                    _ => all_recommended = false,
                }
            }
        } else if let Some(m) = mac
            && matches!(
                classify_ssh_mac(m).0,
                CryptoGrade::Weak | CryptoGrade::Broken
            )
        {
            warn = true;
            all_recommended = false;
        }
    }

    let c2s = format_ssh_dir_cipher_mac(neg.cipher_c2s.as_deref(), neg.mac_c2s.as_deref());
    let s2c = format_ssh_dir_cipher_mac(neg.cipher_s2c.as_deref(), neg.mac_s2c.as_deref());
    let value = match (c2s, s2c) {
        (Some(a), Some(b)) if a == b => Some(a),
        (Some(a), Some(b)) => Some(format!("c2s: {a} · s2c: {b}")),
        (Some(a), None) => Some(format!("c2s: {a}")),
        (None, Some(b)) => Some(format!("s2c: {b}")),
        (None, None) => None,
    };
    (value, warn, !warn && all_recommended)
}

/// Compact SSH cryptographic posture summary from verified signals only
/// (`SSH-1` banner or both-sides RFC 4253 `KEXINIT` negotiation).
fn ssh_security_summary(info: &SshInfo) -> (Option<String>, bool) {
    let mut issues: Vec<&'static str> = Vec::new();
    let mut positives: Vec<&'static str> = Vec::new();

    if info.version == Some(SshVersion::V1) {
        issues.push("SSH-1 (broken)");
    }

    if let Some(neg) = &info.negotiated {
        if let Some(kex) = neg.kex.as_deref() {
            match classify_ssh_kex(kex).0 {
                SshKexKind::PqHybrid => positives.push("PQ-Hybrid"),
                SshKexKind::Broken => issues.push("Broken KEX"),
                SshKexKind::Weak => issues.push("Weak KEX"),
                SshKexKind::ClassicalModern | SshKexKind::Unknown => {}
            }
        }
        if let Some(hk) = neg.host_key.as_deref() {
            match classify_ssh_host_key(hk).0 {
                CryptoGrade::Broken => issues.push("Broken host key"),
                CryptoGrade::Weak => issues.push("Weak host key"),
                _ => {}
            }
        }

        let mut all_aead = neg.cipher_c2s.is_some() && neg.cipher_s2c.is_some();
        let mut saw_broken_cipher = false;
        let mut saw_weak_cipher = false;
        for c in [neg.cipher_c2s.as_deref(), neg.cipher_s2c.as_deref()]
            .into_iter()
            .flatten()
        {
            let (grade, is_aead, _, _) = classify_ssh_cipher(c);
            all_aead &= is_aead;
            match grade {
                CryptoGrade::Broken => saw_broken_cipher = true,
                CryptoGrade::Weak => saw_weak_cipher = true,
                _ => {}
            }
        }
        if saw_broken_cipher {
            issues.push("Broken cipher");
        } else if saw_weak_cipher {
            issues.push("Weak cipher");
        } else if all_aead {
            positives.push("AEAD");
        }

        let mut saw_broken_mac = false;
        let mut saw_weak_mac = false;
        for m in [neg.mac_c2s.as_deref(), neg.mac_s2c.as_deref()]
            .into_iter()
            .flatten()
        {
            match classify_ssh_mac(m).0 {
                CryptoGrade::Broken => saw_broken_mac = true,
                CryptoGrade::Weak => saw_weak_mac = true,
                _ => {}
            }
        }
        if saw_broken_mac {
            issues.push("Broken MAC");
        } else if saw_weak_mac {
            issues.push("Weak MAC");
        }

        if is_ssh_terrapin_vulnerable(neg) {
            issues.push("Terrapin (no kex-strict)");
        } else if neg.strict_kex {
            positives.push("Strict KEX");
        }
    }

    if !issues.is_empty() {
        (Some(issues.join(" · ")), true)
    } else if !positives.is_empty() {
        (Some(positives.join(" · ")), false)
    } else {
        (None, false)
    }
}

pub(crate) fn application_fields(conn: &Connection) -> Vec<DetailField> {
    let mut fields = Vec::new();
    visit_application_fields(conn, |field| fields.push(field));
    fields
}

/// Emit owned fields directly so terminal rendering needs no intermediate list
/// or extra string clones. Headless output collects only when requested.
pub(crate) fn visit_application_fields(conn: &Connection, emit: impl FnMut(DetailField)) {
    let mut details = Fields(emit);
    if let Some(dpi) = &conn.dpi_info {
        match &dpi.application {
            crate::network::types::ApplicationProtocol::Http(info) => {
                details.app_rows([
                    ("HTTP Version", Some(info.version.to_string())),
                    ("HTTP Method", info.method.clone()),
                    ("HTTP Host", info.host.clone()),
                    ("HTTP Path", info.path.clone()),
                    ("HTTP Status", format_http_status(info)),
                    ("User-Agent", info.user_agent.clone()),
                ]);
            }
            crate::network::types::ApplicationProtocol::Https(info) => {
                let tls = info.tls_info.as_ref();
                let (security_val, security_warn, security_pos) = tls_security_summary(tls);
                details.app_rows([
                    ("SNI", tls.and_then(|t| t.sni.clone())),
                    (
                        "ALPN",
                        tls.and_then(|t| (!t.alpn.is_empty()).then(|| t.alpn.join(", "))),
                    ),
                ]);
                details.row(
                    "TLS Version",
                    tls.and_then(TlsInfo::format_version),
                    tls_legacy_version_warning(tls),
                );
                details.styled_row(
                    "Cipher Suite",
                    tls.and_then(|t| t.format_cipher_suite()),
                    tls_cipher_warning(tls),
                    tls_cipher_recommended(tls),
                );
                details.row(
                    "Key Exchange",
                    tls.and_then(|t| t.format_key_exchange()),
                    tls_kex_warning(tls),
                );
                details.styled_row("TLS Security", security_val, security_warn, security_pos);
                details.row(
                    "TLS Alert",
                    tls.and_then(|t| t.alert.map(|a| a.to_string())),
                    tls.and_then(|t| t.alert)
                        .is_some_and(|a| a.description != 0),
                );
            }
            crate::network::types::ApplicationProtocol::Dns(info) => {
                details.app_rows([
                    ("DNS Query", info.query_name.clone()),
                    ("DNS Type", info.query_type.map(|t| t.to_string())),
                    ("DNS Response IPs", join_ips(&info.response_ips)),
                    (
                        "DNS Answer",
                        (info.nodata == Some(true))
                            .then(|| "no data (name exists, no record of this type)".to_string()),
                    ),
                    ("Transaction ID", Some(format!("0x{:04x}", info.txid))),
                ]);
            }
            crate::network::types::ApplicationProtocol::Quic(info) => {
                let tls = info.tls_info.as_ref();
                let quic_kex = match (
                    tls.and_then(TlsInfo::format_key_exchange),
                    tls.is_some_and(|t| t.ech_present),
                ) {
                    (Some(kex), true) => Some(format!("{kex} · ECH extension seen")),
                    (Some(kex), false) => Some(kex),
                    (None, true) => Some("ECH extension seen".to_string()),
                    (None, false) => None,
                };
                details.app_rows([
                    ("QUIC SNI", tls.and_then(|t| t.sni.clone())),
                    (
                        "QUIC ALPN",
                        tls.and_then(|t| (!t.alpn.is_empty()).then(|| t.alpn.join(", "))),
                    ),
                ]);
                details.row(
                    "QUIC Version",
                    info.version_string.as_deref().map(str::to_owned),
                    info.is_obsolete_draft(),
                );
                details.row("Key Exchange", quic_kex, tls_kex_warning(tls));
                details.app_rows([
                    ("Connection ID", info.connection_id_hex.clone()),
                    ("Packet Type", Some(info.packet_type.to_string())),
                    ("Connection State", Some(info.connection_state.to_string())),
                ]);
            }
            crate::network::types::ApplicationProtocol::Ssh(info) => {
                let (kex_val, kex_warn) = ssh_kex_field(info);
                let (cipher_val, cipher_warn, cipher_pos) =
                    ssh_cipher_mac_field(info.negotiated.as_deref());
                let (sec_val, sec_warn) = ssh_security_summary(info);
                let sec_pos = sec_val.is_some() && !sec_warn;
                details.row(
                    "SSH Version",
                    info.version.as_ref().map(|v| v.to_string()),
                    info.version == Some(SshVersion::V1),
                );
                details.app_rows([
                    ("Connection State", Some(info.connection_state.to_string())),
                    ("Server Software", info.server_software.clone()),
                    ("Client Software", info.client_software.clone()),
                ]);
                details.row("Key Exchange", kex_val, kex_warn);
                details.styled_row("Cipher / MAC", cipher_val, cipher_warn, cipher_pos);
                details.styled_row("SSH Security", sec_val, sec_warn, sec_pos);
            }
            crate::network::types::ApplicationProtocol::Ntp(info) => {
                details.app_rows([
                    ("NTP Version", Some(info.version.to_string())),
                    ("NTP Mode", Some(info.mode.to_string())),
                    (
                        "Stratum",
                        (info.stratum != 0).then(|| info.stratum.to_string()),
                    ),
                ]);
            }
            crate::network::types::ApplicationProtocol::Mdns(info) => {
                details.app_rows(name_service_rows(
                    info.query_name.as_ref(),
                    info.query_type.as_ref(),
                    &info.response_ips,
                ));
            }
            crate::network::types::ApplicationProtocol::Llmnr(info) => {
                let [name, query_type, ips] = name_service_rows(
                    info.query_name.as_ref(),
                    info.query_type.as_ref(),
                    &info.response_ips,
                );
                details.app_rows([
                    name,
                    query_type,
                    ips,
                    ("Transaction ID", Some(format!("0x{:04x}", info.txid))),
                ]);
            }
            crate::network::types::ApplicationProtocol::Dhcp(info) => {
                details.app_rows([
                    ("Message Type", Some(info.message_type.to_string())),
                    ("Hostname", info.hostname.clone()),
                    ("Client MAC", info.client_mac.clone()),
                ]);
            }
            crate::network::types::ApplicationProtocol::Snmp(info) => {
                let sec_warn = matches!(
                    info.v3_security_level,
                    Some(SnmpV3SecurityLevel::AuthNoPriv)
                ) || (matches!(
                    info.v3_security_level,
                    Some(SnmpV3SecurityLevel::NoAuthNoPriv)
                ) && !info.v3_discovery);
                details.row(
                    "SNMP Version",
                    Some(info.version.to_string()),
                    matches!(info.version, SnmpVersion::V1 | SnmpVersion::V2c),
                );
                details.styled_row(
                    "Security Level",
                    info.v3_security_level.map(|l| l.to_string()),
                    sec_warn,
                    info.v3_security_level == Some(SnmpV3SecurityLevel::AuthPriv),
                );
                details.app_rows([
                    ("PDU Type", Some(info.pdu_type.to_string())),
                    ("Community", None),
                ]);
            }
            crate::network::types::ApplicationProtocol::Ssdp(info) => {
                details.app_rows([
                    ("Method", Some(info.method.to_string())),
                    ("Service Type", info.service_type.clone()),
                ]);
            }
            crate::network::types::ApplicationProtocol::NetBios(info) => {
                details.app_rows([
                    ("Service", Some(info.service.to_string())),
                    ("Opcode", Some(info.opcode.to_string())),
                    ("Name", info.name.clone()),
                    (
                        "Transaction ID",
                        Some(format!("0x{:04x}", info.transaction_id)),
                    ),
                ]);
            }
            crate::network::types::ApplicationProtocol::BitTorrent(info) => {
                let extensions: Vec<&str> = [
                    (info.supports_dht, "DHT"),
                    (info.supports_extension, "Extension Protocol"),
                    (info.supports_fast, "Fast"),
                ]
                .into_iter()
                .filter_map(|(supported, name)| supported.then_some(name))
                .collect();
                details.app_rows([
                    ("Type", Some(info.protocol_type.to_string())),
                    ("Client", info.client.clone()),
                    ("Info Hash", info.info_hash.clone()),
                    ("DHT Method", info.dht_method.clone()),
                    (
                        "Extensions",
                        (!extensions.is_empty()).then(|| extensions.join(", ")),
                    ),
                ]);
            }
            crate::network::types::ApplicationProtocol::Stun(info) => {
                details.app_rows([
                    ("Method", Some(info.method.to_string())),
                    ("Class", Some(info.message_class.to_string())),
                    (
                        "Transaction ID",
                        Some(crate::network::util::hex_encode(&info.transaction_id, "")),
                    ),
                    ("Software", info.software.clone()),
                ]);
            }
            crate::network::types::ApplicationProtocol::MySql(info) => {
                let tls = info.tls_info.as_ref();
                details.app_rows([
                    ("Server Version", info.server_version.clone()),
                    ("Connection ID", info.connection_id.map(|id| id.to_string())),
                    (
                        "TLS Advertised",
                        info.tls_supported
                            .map(|yes| if yes { "Yes" } else { "No" }.to_string()),
                    ),
                    (
                        "TLS Request",
                        info.tls_requested.then(|| "Observed".to_string()),
                    ),
                    ("SNI", tls.and_then(|t| t.sni.clone())),
                ]);
                details.row(
                    "TLS Version",
                    tls.and_then(TlsInfo::format_version),
                    tls_legacy_version_warning(tls),
                );
                details.styled_row(
                    "Cipher Suite",
                    tls.and_then(|t| t.format_cipher_suite()),
                    tls_cipher_warning(tls),
                    tls_cipher_recommended(tls),
                );
            }
            crate::network::types::ApplicationProtocol::Redis(info) => {
                details.app_rows([
                    ("Command", Some(info.command.clone())),
                    (
                        "Requested RESP",
                        info.requested_version.map(|v| v.to_string()),
                    ),
                    (
                        "Requested DB",
                        info.requested_database.map(|db| db.to_string()),
                    ),
                ]);
            }
            crate::network::types::ApplicationProtocol::PostgreSql(info) => {
                let tls = info.tls_info.as_ref();
                details.app_rows([
                    (
                        "Startup Version",
                        info.protocol_minor.map(|v| format!("3.{v}")),
                    ),
                    ("Database", info.database.clone()),
                    ("Client App", info.application_name.clone()),
                    (
                        "TLS Request",
                        info.tls_requested.then(|| "Observed".to_string()),
                    ),
                    (
                        "GSSAPI Request",
                        info.gss_encryption_requested
                            .then(|| "Observed".to_string()),
                    ),
                    ("SNI", tls.and_then(|t| t.sni.clone())),
                ]);
                details.row(
                    "TLS Version",
                    tls.and_then(TlsInfo::format_version),
                    tls_legacy_version_warning(tls),
                );
                details.styled_row(
                    "Cipher Suite",
                    tls.and_then(|t| t.format_cipher_suite()),
                    tls_cipher_warning(tls),
                    tls_cipher_recommended(tls),
                );
            }
            crate::network::types::ApplicationProtocol::Ftp(info) => {
                let response = match (info.response_code, &info.response_message) {
                    (Some(code), Some(message)) => Some(format!("{} {}", code, message)),
                    (Some(code), None) => Some(code.to_string()),
                    (None, Some(message)) => Some(message.clone()),
                    (None, None) => None,
                };
                details.app_rows([
                    ("Message Type", Some(info.message_type.to_string())),
                    ("Command", info.command.clone()),
                    ("Arguments", info.args.clone()),
                    ("Response", response),
                    ("Username", info.username.clone()),
                    ("Server Software", info.server_software.clone()),
                    ("System Type", info.system_type.clone()),
                ]);
            }
            crate::network::types::ApplicationProtocol::Mqtt(info) => {
                details.app_rows([
                    ("Packet Type", Some(info.packet_type.to_string())),
                    ("Version", info.version.map(|v| v.to_string())),
                    ("Client ID", info.client_id.clone()),
                    ("Topic", info.topic.clone()),
                    ("QoS", info.qos.map(|q| q.to_string())),
                ]);
            }
            crate::network::types::ApplicationProtocol::WireGuard(info) => {
                details.app_rows([("Packet Type", Some(info.packet_type.to_string()))]);
            }
            crate::network::types::ApplicationProtocol::OpenVpn(info) => {
                details.app_rows([
                    ("Packet Type", Some(info.packet_type.to_string())),
                    ("Key ID", Some(info.key_id.to_string())),
                ]);
            }
        }
    } else if let ProtocolState::Arp(info) = &conn.protocol_state {
        details.app_rows([
            (
                "Operation",
                Some(
                    match info.operation {
                        crate::network::types::ArpOperation::Request => "Request",
                        crate::network::types::ArpOperation::Reply => "Reply",
                    }
                    .to_string(),
                ),
            ),
            ("Sender MAC", Some(info.sender_mac.clone())),
            ("Sender Vendor", info.sender_vendor.clone()),
            ("Sender IP", Some(info.sender_ip.to_string())),
            ("Target MAC", Some(info.target_mac.clone())),
            ("Target Vendor", info.target_vendor.clone()),
            ("Target IP", Some(info.target_ip.to_string())),
        ]);
    } else if let ProtocolState::Icmp {
        icmp_type,
        icmp_id,
        icmp_sequence,
        ndp_neighbor,
    } = &conn.protocol_state
    {
        let is_ipv6 = conn.local_addr.is_ipv6();
        let neighbor = ndp_neighbor.as_ref().map(|n| match &n.vendor {
            Some(vendor) => format!("{} at {} ({})", n.ip, n.mac, vendor),
            None => format!("{} at {}", n.ip, n.mac),
        });
        details.app_rows([
            (
                "Message",
                Some(crate::network::types::icmp_message_name(*icmp_type, is_ipv6).into_owned()),
            ),
            ("Echo ID", icmp_id.map(|id| id.to_string())),
            ("Sequence", icmp_sequence.map(|seq| seq.to_string())),
            ("NDP Neighbor", neighbor),
        ]);
    } else if let ProtocolState::Igmp {
        igmp_type,
        group_addr,
    } = &conn.protocol_state
    {
        details.app_rows([
            (
                "Message",
                Some(crate::network::types::igmp_message_name(*igmp_type).into_owned()),
            ),
            ("Group Address", group_addr.map(|addr| addr.to_string())),
        ]);
    } else {
        details.app_rows([("Detected", None)]);
    }
}

/// Comma-joined display form of a response-IP list, `None` when empty so the
/// Application card renders its placeholder instead of `[]`-style debug
/// output.
fn join_ips(ips: &[std::net::IpAddr]) -> Option<String> {
    (!ips.is_empty()).then(|| {
        ips.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    })
}

/// Shared Application-card row set for the name-service protocols whose info
/// structs carry identical fields (mDNS and LLMNR are distinct types with the
/// same query/response shape).
fn name_service_rows(
    query_name: Option<&String>,
    query_type: Option<&crate::network::types::DnsQueryType>,
    response_ips: &[std::net::IpAddr],
) -> [(&'static str, Option<String>); 3] {
    [
        ("Query Name", query_name.cloned()),
        ("Query Type", query_type.map(|t| t.to_string())),
        ("Response IPs", join_ips(response_ips)),
    ]
}

/// Outcomes that accompany protocol timing and request counters.
pub(crate) fn health_fields(conn: &Connection) -> Vec<DetailField> {
    use crate::network::types::ApplicationProtocol;
    let mut output = Vec::new();
    let mut fields = Fields(|field| output.push(field));
    match conn.dpi_info.as_ref().map(|d| &d.application) {
        Some(ApplicationProtocol::Quic(q)) => fields.app_rows([
            (
                "Idle timeout",
                q.idle_timeout.map(|d| format!("{} s", d.as_secs_f64())),
            ),
            (
                "Connection close",
                q.connection_close.as_ref().map(|c| {
                    format!(
                        "{} 0x{:x}",
                        if c.frame_type == 0x1d {
                            "application"
                        } else {
                            "transport"
                        },
                        c.error_code
                    )
                }),
            ),
        ]),
        Some(ApplicationProtocol::Dns(d)) => fields.app_rows([(
            "Last response code",
            d.rcode
                .map(|code| crate::network::types::dns_rcode_name(code).into_owned()),
        )]),
        Some(ApplicationProtocol::NetBios(n)) => fields.app_rows([(
            "Last response status",
            n.response_status.map(|status| status.to_string()),
        )]),
        _ => {}
    }
    output
}

/// Preserve the observed token and flag malformed values only in the display.
fn format_http_status(info: &HttpInfo) -> Option<String> {
    let Some(token) = info.status_token.as_deref() else {
        return info.status_code.map(|code| code.to_string());
    };
    let valid = token.len() == 3
        && token.bytes().all(|byte| byte.is_ascii_digit())
        && token
            .parse::<u16>()
            .is_ok_and(|code| (100..=599).contains(&code));
    Some(if valid {
        token.to_string()
    } else {
        format!("{token} (invalid format)")
    })
}

#[cfg(test)]
mod http_status_tests {
    use super::format_http_status;
    use crate::network::types::{HttpInfo, HttpVersion};

    #[test]
    fn observed_http_status_checks_format_and_range_only_for_display() {
        let mut info = HttpInfo {
            version: HttpVersion::Http11,
            method: None,
            host: None,
            path: None,
            status_code: Some(200),
            status_token: None,
            user_agent: None,
            has_basic_auth: false,
            has_bearer_auth: false,
            has_proxy_auth: false,
        };
        for token in ["100", "200", "599"] {
            info.status_token = Some(token.to_string());
            assert_eq!(format_http_status(&info).as_deref(), Some(token));
        }
        for token in ["+200", "0200", "099", "600", "20", "OK", "２００"] {
            info.status_token = Some(token.to_string());
            assert_eq!(
                format_http_status(&info),
                Some(format!("{token} (invalid format)"))
            );
        }
        info.status_token = None;
        assert_eq!(format_http_status(&info).as_deref(), Some("200"));
        info.status_code = None;
        assert_eq!(format_http_status(&info), None);
    }

    #[test]
    fn tls_security_details_surface_pqc_ech_and_weak_crypto_warnings() {
        use super::application_fields;
        use crate::network::types::{
            ApplicationProtocol, Connection, DpiInfo, HttpsInfo, Protocol, ProtocolState, TcpState,
            TlsAlert, TlsAlertLevel, TlsInfo, TlsVersion,
        };

        let mut conn = Connection::new(
            Protocol::Tcp,
            "192.168.1.10:50000".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );

        // Modern TLS 1.3 + X25519MLKEM768 + ECH
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    sni: Some("cloudflare-ech.com".into()),
                    alpn: vec!["h2".into()],
                    cipher_suite: Some(0x1302),
                    key_exchange_group: Some(0x11ec),
                    key_exchange_from_server: true,
                    ech_present: true,
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("Key Exchange").value.as_deref(),
            Some("X25519MLKEM768 (PQ Hybrid)")
        );
        assert!(!field("Key Exchange").warning);
        assert_eq!(
            field("TLS Security").value.as_deref(),
            Some("AEAD · PFS · PQ-Hybrid · ECH extension seen")
        );
        assert!(!field("TLS Security").warning);
        assert_eq!(field("TLS Alert").value, None);

        // Weak TLS 1.2 + static RSA CBC without EtM + missing EMS + fatal alert
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    version_from_server: true,
                    cipher_suite: Some(0x002f),
                    extended_master_secret: Some(false),
                    encrypt_then_mac: Some(false),
                    alert: Some(TlsAlert {
                        level: TlsAlertLevel::Fatal,
                        description: 40,
                    }),
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert!(field("Cipher Suite").warning);
        assert!(field("TLS Security").warning);
        assert_eq!(
            field("TLS Security").value.as_deref(),
            Some("No PFS · CBC without EtM · No EMS")
        );
        assert!(field("TLS Alert").warning);
        assert_eq!(
            field("TLS Alert").value.as_deref(),
            Some("fatal handshake_failure (40)")
        );
    }

    #[test]
    fn client_hello_only_and_tls13_without_server_key_share_do_not_overclaim_security() {
        use super::application_fields;
        use crate::network::types::{
            ApplicationProtocol, Connection, DpiInfo, HttpsInfo, Protocol, ProtocolState, TcpState,
            TlsInfo, TlsVersion,
        };

        let mut conn = Connection::new(
            Protocol::Tcp,
            "192.168.1.10:50000".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );

        // 1. ClientHello-only capture with offered X25519MLKEM768 and GREASE/outer ECH:
        //    must NOT claim PQ-Hybrid or PFS, and must describe ECH as observed extension only.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: false,
                    client_offered_tls13: true,
                    sni: Some("cloudflare-ech.com".into()),
                    key_exchange_group: Some(0x11ec),
                    key_exchange_from_server: false,
                    ech_present: true,
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("Key Exchange").value.as_deref(),
            Some("X25519MLKEM768 (PQ Hybrid) [offered]")
        );
        assert!(!field("Key Exchange").warning);
        assert_eq!(
            field("TLS Security").value.as_deref(),
            Some("ECH extension seen")
        );
        assert!(!field("TLS Security").warning);

        // 2. HelloRetryRequest before final ServerHello: key_exchange_from_server is false,
        //    so neither PQ-Hybrid nor PFS is claimed yet.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    cipher_suite: Some(0x1302),
                    key_exchange_group: Some(0x11ec),
                    key_exchange_from_server: false,
                    hello_retry_request: true,
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(field("TLS Security").value.as_deref(), Some("AEAD · HRR"));
        assert!(!field("TLS Security").warning);

        // 3. TLS 1.3 ServerHello without key_share (e.g. PSK-only psk_ke resumption):
        //    cipher suite alone does not prove PFS (RFC 9846 §4.1.1).
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    cipher_suite: Some(0x1301),
                    key_exchange_group: None,
                    key_exchange_from_server: false,
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(field("TLS Security").value.as_deref(), Some("AEAD"));
        assert!(!field("TLS Security").warning);

        // 4. TLS 1.3 CCM_8 without key_share: warns as deprecated cipher, does not falsely
        //    report "No PFS".
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    cipher_suite: Some(0x1305),
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("TLS Security").value.as_deref(),
            Some("Deprecated cipher")
        );
        assert!(field("TLS Security").warning);

        // 5. TLS 1.2 ECDHE-GCM + EMS: cipher suite encodes ephemeral key exchange -> PFS holds.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    version_from_server: true,
                    cipher_suite: Some(0xc02f),
                    extended_master_secret: Some(true),
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("TLS Security").value.as_deref(),
            Some("AEAD · PFS · EMS")
        );
        assert!(!field("TLS Security").warning);
        assert!(field("Cipher Suite").positive);
        assert!(field("TLS Security").positive);

        // 6. Unknown/unmapped cipher suite: must NOT be styled green (`positive == false`).
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    version_from_server: true,
                    cipher_suite: Some(0x9999),
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert!(!field("Cipher Suite").warning);
        assert!(!field("Cipher Suite").positive);

        // 7. Acceptable RFC-standardized ARIA-GCM cipher (policy vs deprecation):
        //    no warning, Cipher Suite stays neutral, TLS Security still shows AEAD · PFS.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls12),
                    version_from_server: true,
                    cipher_suite: Some(0xc05c),
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert!(!field("Cipher Suite").warning);
        assert!(!field("Cipher Suite").positive);
        assert_eq!(field("TLS Security").value.as_deref(), Some("AEAD · PFS"));
        assert!(!field("TLS Security").warning);

        // 8. ClientHello record-layer legacy TLS 1.0 (not negotiated by ServerHello):
        //    must NOT trigger legacy version warning or "Legacy TLS/SSL".
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls10),
                    version_from_server: false,
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("TLS Version").value.as_deref(),
            Some("TLS 1.0 [unconfirmed]")
        );
        assert!(!field("TLS Version").warning);
        assert_eq!(field("TLS Security").value, None);
        assert!(!field("TLS Security").warning);

        // 9. RFC 7919 FFDHE in TLS 1.3 is NOT deprecated (no warning), whereas in TLS 1.2 it is.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Https(HttpsInfo {
                tls_info: Some(TlsInfo {
                    version: Some(TlsVersion::Tls13),
                    version_from_server: true,
                    cipher_suite: Some(0x1301),
                    key_exchange_group: Some(0x0100),
                    key_exchange_from_key_share: true,
                    key_exchange_from_server: true,
                    ..TlsInfo::new()
                }),
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("Key Exchange").value.as_deref(),
            Some("ffdhe2048 (FFDHE)")
        );
        assert!(!field("Key Exchange").warning);
        assert_eq!(field("TLS Security").value.as_deref(), Some("AEAD · PFS"));
        assert!(!field("TLS Security").warning);
    }

    #[test]
    fn ssh_details_surface_pq_hybrid_terrapin_and_avoid_single_sided_claims() {
        use super::application_fields;
        use crate::network::types::{
            ApplicationProtocol, Connection, DpiInfo, Protocol, ProtocolState, SshInfo, SshKexInit,
            SshNegotiated, SshVersion, TcpState,
        };

        let mut conn = Connection::new(
            Protocol::Tcp,
            "192.168.1.10:50000".parse().unwrap(),
            "198.51.100.3:22".parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );

        // 1. Complete negotiated OpenSSH 10.x PQ-Hybrid + AEAD + Strict KEX
        conn.dpi_info = Some(DpiInfo {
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
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("Key Exchange").value.as_deref(),
            Some("mlkem768x25519-sha256 (PQ Hybrid)")
        );
        assert!(!field("Key Exchange").warning);
        assert_eq!(
            field("Cipher / MAC").value.as_deref(),
            Some("chacha20-poly1305@openssh.com (AEAD)")
        );
        assert!(!field("Cipher / MAC").warning);
        assert_eq!(
            field("SSH Security").value.as_deref(),
            Some("PQ-Hybrid · AEAD · Strict KEX")
        );
        assert!(!field("SSH Security").warning);

        // 2. Single-sided KEXINIT or unnegotiated substring-scan `algorithms` only:
        //    Key Exchange is reserved for negotiated KEX, and no PQ-Hybrid/warnings are claimed.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                algorithms: vec!["curve25519-sha256".into(), "ssh-ed25519".into()],
                outgoing_kexinit: Some(Box::new(SshKexInit {
                    kex_algorithms: vec!["mlkem768x25519-sha256".into()],
                    ..SshKexInit::default()
                })),
                ..SshInfo::default()
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(field("Key Exchange").value, None);
        assert_eq!(field("Cipher / MAC").value, None);
        assert_eq!(field("SSH Security").value, None);
        assert!(!field("SSH Security").warning);

        // 3. Asymmetric c2s vs s2c algorithms: both directions must be displayed and warning set.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                negotiated: Some(Box::new(SshNegotiated {
                    kex: Some("curve25519-sha256".into()),
                    host_key: Some("ssh-ed25519".into()),
                    cipher_c2s: Some("chacha20-poly1305@openssh.com".into()),
                    cipher_s2c: Some("aes128-cbc".into()),
                    mac_c2s: None,
                    mac_s2c: Some("hmac-sha1".into()),
                    strict_kex: true,
                })),
                ..SshInfo::default()
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("Cipher / MAC").value.as_deref(),
            Some("c2s: chacha20-poly1305@openssh.com (AEAD) · s2c: aes128-cbc / hmac-sha1")
        );
        assert!(field("Cipher / MAC").warning);
        assert!(field("SSH Security").warning);

        // 4. Only one direction's cipher resolved as AEAD: must NOT claim session-wide AEAD badge.
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                negotiated: Some(Box::new(SshNegotiated {
                    kex: Some("curve25519-sha256".into()),
                    host_key: Some("ssh-ed25519".into()),
                    cipher_c2s: Some("aes256-gcm@openssh.com".into()),
                    cipher_s2c: None,
                    mac_c2s: None,
                    mac_s2c: None,
                    strict_kex: true,
                })),
                ..SshInfo::default()
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("Cipher / MAC").value.as_deref(),
            Some("c2s: aes256-gcm@openssh.com (AEAD)")
        );
        assert_eq!(field("SSH Security").value.as_deref(), Some("Strict KEX"));

        // 5. Terrapin-vulnerable ChaCha20-Poly1305 without kex-strict
        conn.dpi_info = Some(DpiInfo {
            application: ApplicationProtocol::Ssh(SshInfo {
                version: Some(SshVersion::V2),
                negotiated: Some(Box::new(SshNegotiated {
                    kex: Some("curve25519-sha256".into()),
                    host_key: Some("ssh-ed25519".into()),
                    cipher_c2s: Some("chacha20-poly1305@openssh.com".into()),
                    cipher_s2c: Some("chacha20-poly1305@openssh.com".into()),
                    mac_c2s: None,
                    mac_s2c: None,
                    strict_kex: false,
                })),
                ..SshInfo::default()
            }),
        });
        let fields = application_fields(&conn);
        let field = |label| fields.iter().find(|f| f.label == label).unwrap();
        assert_eq!(
            field("SSH Security").value.as_deref(),
            Some("Terrapin (no kex-strict)")
        );
        assert!(field("SSH Security").warning);
    }
}
