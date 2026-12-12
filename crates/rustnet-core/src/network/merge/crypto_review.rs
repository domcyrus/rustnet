use super::*;
use crate::network::dns_analytics::DnsAnalyticsSnapshot;
use crate::network::dpi::{self, CryptoGrade, test_fixtures::*};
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
            merge_dpi_info(&mut conn, &result);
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
    let conn = tcp(50000, 443, &[(false, &wire)]);
    let t = tls(&conn);
    assert!(t.key_exchange_from_server);
    assert!(t.key_exchange_info().unwrap().is_post_quantum());
    assert_eq!(t.observed_forward_secrecy(), Some(true));
    assert_eq!(findings(conn), vec![]);
}

#[test]
fn group_id_alone_cannot_prove_forward_secrecy() {
    let hello = build_server_hello(&from_hex("002b00020304 0033000211ec"));
    let conn = tcp(50000, 443, &[(false, &record(&hello))]);
    assert_eq!(tls(&conn).version, Some(TlsVersion::Tls13));
    assert_ne!(tls(&conn).observed_forward_secrecy(), Some(true));
}

#[test]
fn registered_rc4_is_broken() {
    assert_eq!(dpi::assess_cipher_suite(0xc002).grade, CryptoGrade::Broken);
}

#[test]
fn integrity_only_tls_requires_a_confidentiality_warning() {
    let warnings = [0xc0b4u16, 0xc0b5].map(|suite| {
        let mut hello = build_server_hello(&from_hex("002b00020304"));
        hello[39..41].copy_from_slice(&suite.to_be_bytes());
        let conn = tcp(50000, 443, &[(false, &record(&hello))]);
        assert_eq!(tls(&conn).cipher_suite, Some(suite));
        !findings(conn).is_empty()
    });
    assert_eq!(warnings, [true, true]);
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
fn kexinit(ciphers: &str, compression: &str) -> Vec<u8> {
    let mut bytes = vec![0; 22];
    bytes[5] = 20;
    for list in [
        "curve25519-sha256",
        "ssh-ed25519",
        ciphers,
        "aes128-gcm@openssh.com",
        "hmac-sha1",
        "hmac-sha2-256",
        compression,
        compression,
        "",
        "",
    ] {
        bytes.extend_from_slice(&(list.len() as u32).to_be_bytes());
        bytes.extend_from_slice(list.as_bytes());
    }
    bytes.extend_from_slice(&[0; 5]);
    let padding = 4 + (8 - (bytes.len() + 4) % 8) % 8;
    bytes.resize(bytes.len() + padding, 0);
    bytes[4] = padding as u8;
    let size = (bytes.len() - 4) as u32;
    bytes[..4].copy_from_slice(&size.to_be_bytes());
    bytes
}

fn ssh(conn: &Connection) -> &SshInfo {
    let ApplicationProtocol::Ssh(s) = &conn.dpi_info.as_ref().unwrap().application else {
        panic!("expected SSH");
    };
    s
}

#[test]
fn disjoint_compression_cannot_negotiate() {
    let c = kexinit("chacha20-poly1305@openssh.com", "none");
    let s = kexinit("chacha20-poly1305@openssh.com", "zlib");
    let conn = tcp(50000, 22, &[(true, &c), (false, &s)]);
    assert!(findings(conn).is_empty());
}

#[test]
fn control_aead_ignores_weak_mac() {
    let pkt = kexinit("aes128-gcm@openssh.com", "none");
    let conn = tcp(50000, 22, &[(true, &pkt), (false, &pkt)]);
    assert!(ssh(&conn).negotiated.is_some());
    assert!(findings(conn).is_empty());
}

#[test]
fn capped_server_cipher_list_does_not_prove_a_mac() {
    let c = kexinit("aes128-gcm@openssh.com", "none");
    let mut server = (0..64)
        .map(|i| format!("algo{i}@example.org"))
        .collect::<Vec<_>>();
    server.push("aes128-gcm@openssh.com".into());
    let s = kexinit(&server.join(","), "none");
    let conn = tcp(50000, 22, &[(true, &c), (false, &s)]);
    assert!(findings(conn).is_empty());
}

#[test]
fn inbound_banner_roles_match_the_tcp_initiator() {
    let conn = tcp(
        22,
        50100,
        &[
            (false, b"SSH-2.0-RemoteClient\r\n"),
            (true, b"SSH-2.0-LocalServer\r\n"),
        ],
    );
    assert_eq!(ssh(&conn).server_software.as_deref(), Some("LocalServer"));
    assert_eq!(ssh(&conn).client_software.as_deref(), Some("RemoteClient"));
}

#[test]
fn kex_role_corrects_a_provisional_banner_without_a_syn() {
    let mut conn = tcp(2222, 50100, &[]);
    conn.connection_direction = None;
    for (outgoing, payload) in [
        (true, b"SSH-2.0-LocalServer\r\n".as_slice()),
        (false, b"SSH-2.0-RemoteClient\r\n"),
    ] {
        let packet = dpi::analyze_tcp_packet(payload, 2222, 50100, outgoing).unwrap();
        merge_dpi_info(&mut conn, &packet);
    }
    let marker = SshInfo {
        outgoing_kexinit: Some(Box::new(crate::network::types::SshKexInit {
            explicit_is_client: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    };
    merge_dpi_info(
        &mut conn,
        &DpiResult {
            application: ApplicationProtocol::Ssh(marker),
        },
    );
    assert_eq!(ssh(&conn).server_software.as_deref(), Some("LocalServer"));
    assert_eq!(ssh(&conn).client_software.as_deref(), Some("RemoteClient"));
}
