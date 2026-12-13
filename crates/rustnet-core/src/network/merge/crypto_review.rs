use super::*;
use crate::network::dns_analytics::DnsAnalyticsSnapshot;
use crate::network::dpi::{self, test_fixtures::*};
use crate::network::findings::{FindingEntry, evaluate_extended_findings};
use crate::network::types::{Protocol, TlsVersion};

fn tcp(local: u16, remote: u16, packets: &[(bool, &[u8])]) -> Connection {
    let mut conn = Connection::new(
        Protocol::Tcp,
        format!("192.0.2.1:{local}").parse().unwrap(),
        format!("198.51.100.2:{remote}").parse().unwrap(),
        ProtocolState::Tcp(TcpState::Established),
    );
    conn.connection_direction = Some(local == 50000);
    for &(outgoing, payload) in packets {
        if let Some(result) = dpi::analyze_tcp_packet(payload, local, remote, outgoing) {
            merge_dpi_info(&mut conn, &result, outgoing);
        }
    }
    conn
}

fn findings(conn: Connection) -> Vec<FindingEntry> {
    evaluate_extended_findings(&[conn], &DnsAnalyticsSnapshot::default(), &[])
}

fn record(message: &[u8]) -> Vec<u8> {
    let mut bytes = vec![22, 3, 3];
    bytes.extend_from_slice(&(message.len() as u16).to_be_bytes());
    bytes.extend_from_slice(message);
    bytes
}

fn tls(conn: &Connection) -> &TlsInfo {
    let ApplicationProtocol::Https(h) = &conn.dpi_info.as_ref().unwrap().application else {
        panic!("expected TLS");
    };
    h.tls_info.as_ref().unwrap()
}

#[test]
fn compatibility_record_is_not_negotiated_tls10() {
    let mut bytes = record(&from_hex(RFC9001_CLIENT_HELLO));
    bytes[2] = 1;
    let conn = tcp(50000, 443, &[(true, &bytes[..9])]);
    assert!(!tls(&conn).version_from_server);
    assert_eq!(findings(conn), vec![]);
}

#[test]
fn invalid_supported_versions_never_confirms_a_legacy_version() {
    for extension in [
        "002b0000",
        "002b0003030400",
        "002b00020301",
        "002b00027f1c",
        "002b00020304 002b00020304",
    ] {
        let hello = build_server_hello(&from_hex(extension));
        let conn = tcp(50000, 443, &[(false, &record(&hello))]);
        assert_eq!(tls(&conn).negotiated_version(), None, "{extension}");
        assert!(findings(conn).is_empty(), "{extension}");
    }
}

#[test]
fn control_legacy_server_is_flagged() {
    let mut hello = build_server_hello(&[]);
    hello[5] = 1;
    hello[39..41].copy_from_slice(&0xc013u16.to_be_bytes());
    let mut wire = record(&hello);
    wire[2] = 1;
    let conn = tcp(50000, 443, &[(false, &wire)]);
    assert!(tls(&conn).version_from_server);
    assert!(
        findings(conn)[0].observations[0]
            .detail
            .contains("deprecated")
    );
}

#[test]
fn control_complete_hybrid_server_share() {
    // Synthetic 32-byte X25519 share plus 1088-byte ML-KEM ciphertext.
    let mut ext = from_hex("002b00020304 0033046411ec0460");
    ext.extend_from_slice(&[1; 1120]);
    let wire = record(&build_server_hello(&ext));
    for cut in 5..wire.len() {
        let prefix = tcp(50000, 443, &[(false, &wire[..cut])]);
        assert!(!tls(&prefix).key_exchange_from_server, "cut at {cut}");
    }
    let conn = tcp(50000, 443, &[(false, &wire)]);
    let t = tls(&conn);
    assert!(t.key_exchange_from_server);
    assert_eq!(
        t.key_exchange_info().unwrap().kind,
        dpi::NamedGroupKind::PqHybrid
    );
    assert_eq!(t.observed_forward_secrecy(), Some(true));
    assert_eq!(findings(conn), vec![]);
}

#[test]
fn uncompressed_point_tag_is_required_for_classical_and_hybrid_shares() {
    for (group, size) in [
        (0x0017u16, 65u16),
        (0x0018, 97),
        (0x0019, 133),
        (0x11eb, 65 + 1088),
        (0x11ed, 97 + 1568),
    ] {
        let mut ext = from_hex("002b00020304 0033");
        for value in [size + 4, group, size] {
            ext.extend_from_slice(&value.to_be_bytes());
        }
        let start = ext.len();
        ext.resize(start + usize::from(size), 1);
        for tag in [0, 2, 4] {
            ext[start] = tag;
            let wire = record(&build_server_hello(&ext));
            let conn = tcp(50000, 443, &[(false, &wire)]);
            let info = tls(&conn);
            assert_eq!(info.key_exchange_group, (tag == 4).then_some(group));
            assert_eq!(info.observed_forward_secrecy(), (tag == 4).then_some(true));
        }
    }
}

#[test]
fn group_id_alone_cannot_prove_forward_secrecy() {
    let hello = build_server_hello(&from_hex("002b00020304 0033000211ec"));
    let conn = tcp(50000, 443, &[(false, &record(&hello))]);
    assert_eq!(tls(&conn).version, Some(TlsVersion::Tls13));
    assert_ne!(tls(&conn).observed_forward_secrecy(), Some(true));
}

#[test]
fn unknown_group_and_invalid_legacy_version_do_not_prove_forward_secrecy() {
    let unknown = build_server_hello(&from_hex("002b00020304 00330005 0000000101"));
    let mut ext = from_hex("00330024 001d0020");
    ext.extend_from_slice(&[1; 32]);
    let mut invalid = build_server_hello(&ext);
    invalid[5] = 4; // TLS 1.3 requires supported_versions.
    for hello in [unknown, invalid] {
        let conn = tcp(50000, 443, &[(false, &record(&hello))]);
        assert_eq!(tls(&conn).observed_forward_secrecy(), None);
    }
}

#[test]
fn integrity_only_tls_requires_a_confidentiality_warning() {
    let mut ext = from_hex("002b00020304 00330024 001d0020");
    ext.extend_from_slice(&[1; 32]);
    for suite in [0xc0b4u16, 0xc0b5] {
        let mut hello = build_server_hello(&ext);
        hello[39..41].copy_from_slice(&suite.to_be_bytes());
        let conn = tcp(50000, 443, &[(false, &record(&hello))]);
        assert!(tls(&conn).key_exchange_from_server);
        assert_eq!(tls(&conn).observed_forward_secrecy(), None);
        assert!(
            findings(conn)[0].observations[0]
                .detail
                .contains("no confidentiality")
        );
    }
}

#[test]
fn redis_reply_arrays_are_not_requests() {
    // MGET replies can contain arbitrary strings, including command names.
    let data = b"*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nAUTH\r\n$5\r\nvalue\r\n";
    for (local, remote, client) in [(50000, 6380, true), (6380, 50000, false)] {
        assert_eq!(findings(tcp(local, remote, &[(client, data)])).len(), 1);
        assert!(findings(tcp(local, remote, &[(!client, data)])).is_empty());
    }
}

#[test]
fn redis_pipeline_skips_unlisted_commands_after_identification() {
    let pipeline = b"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nTIME\r\n*2\r\n$4\r\nAUTH\r\n$4\r\ndemo\r\n";
    for (local, remote, client) in [(50000, 6380, true), (6380, 50000, false)] {
        let conn = tcp(local, remote, &[(client, pipeline)]);
        assert_eq!(findings(conn).len(), 1);
        assert!(findings(tcp(local, remote, &[(!client, pipeline)])).is_empty());
    }
}

#[test]
fn redis_pipelining_preserves_auth_presence() {
    let a = b"*1\r\n$4\r\nPING\r\n";
    let b = b"*2\r\n$4\r\nAUTH\r\n$4\r\ndemo\r\n";
    let split = tcp(50000, 6379, &[(true, a), (true, b)]);
    let together = tcp(
        50000,
        6379,
        &[(true, &[a.as_slice(), b.as_slice()].concat())],
    );
    assert_eq!(findings(split).len(), 1);
    assert_eq!(findings(together).len(), 1);
}

#[test]
fn snmp_community_stays_out_of_display() {
    let wire = from_hex("301b 020101 0406 73616d706c65 a00e 020400000001 020100 020100 3000");
    let parsed = dpi::analyze_udp_packet(&wire, 50000, 161, true).unwrap();
    assert!(matches!(parsed.application, ApplicationProtocol::Snmp(_)));
    assert!(!parsed.application.to_string().contains("sample"));
}
