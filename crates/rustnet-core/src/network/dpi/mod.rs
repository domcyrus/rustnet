use crate::network::types::{ApplicationProtocol, QuicInfo};
use log::{debug, warn};

mod bittorrent;
mod cipher_suites;
#[cfg(test)]
mod database_tests;
mod dhcp;
mod dns;
mod ftp;
mod http;
mod https;
mod llmnr;
mod mdns;
mod mqtt;
mod mysql;
mod netbios;
mod ntp;
mod openvpn;
mod postgres;
mod quic;
mod redis;
mod snmp;
mod ssdp;
mod ssh;
mod stun;
mod tls_common;
mod tls_stream;
pub(crate) use tls_stream::split_hello_len;
pub use tls_stream::{TlsHelloBatch, TlsHelloReassembler};
mod wireguard;

pub use cipher_suites::{
    CipherSuiteAssessment, CryptoGrade, NamedGroupInfo, NamedGroupKind, assess_cipher_suite,
    classify_named_group, format_cipher_suite, format_named_group, is_grease_u16,
};
pub(crate) use quic::try_extract_tls_from_reassembler;
pub(crate) use ssh::negotiate_ssh_kexinit;
pub use ssh::{
    SshKexKind, classify_ssh_cipher, classify_ssh_host_key, classify_ssh_kex, classify_ssh_mac,
    format_ssh_kex, is_ssh_aead_cipher, is_ssh_terrapin_vulnerable,
};
pub(crate) use tls_common::is_partial_sni;
#[cfg(test)]
pub(crate) use tls_common::test_fixtures;

// Well-known port numbers used for DPI protocol detection.
const PORT_DNS: u16 = 53;
const PORT_FTP: u16 = 21;
const PORT_SSH: u16 = 22;
const PORT_DHCP_SERVER: u16 = 67;
const PORT_DHCP_CLIENT: u16 = 68;
const PORT_NTP: u16 = 123;
const PORT_NETBIOS_NS: u16 = 137;
const PORT_NETBIOS_DGM: u16 = 138;
const PORT_SNMP: u16 = 161;
const PORT_SNMP_TRAP: u16 = 162;
const PORT_HTTPS: u16 = 443;
const PORT_MQTT: u16 = 1883;
const PORT_SSDP: u16 = 1900;
const PORT_MDNS: u16 = 5353;
pub(super) const PORT_LLMNR: u16 = 5355;
const PORT_OPENVPN: u16 = 1194;

/// Result of DPI analysis
#[derive(Debug, Clone)]
pub struct DpiResult {
    pub application: ApplicationProtocol,
}

/// Analyze a TCP packet payload
pub(crate) fn analyze_tcp_packet(
    payload: &[u8],
    local_port: u16,
    remote_port: u16,
    _is_outgoing: bool,
) -> Option<DpiResult> {
    if payload.is_empty() {
        return None;
    }

    let source_port = if _is_outgoing {
        local_port
    } else {
        remote_port
    };
    let destination_port = if _is_outgoing {
        remote_port
    } else {
        local_port
    };
    // Both binary decoders cap message lengths at 16 KiB. Check the zero
    // high bytes here before calling them on unrelated TCP payloads.
    if matches!(payload, [_, _, 0, ..])
        && let Some(info) = mysql::analyze_mysql(payload, destination_port == 3306)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::MySql(info),
        });
    }
    if payload.starts_with(&[0, 0])
        && let Some(info) = postgres::analyze_postgres(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::PostgreSql(info),
        });
    }
    // RESP replies can also be arrays of bulk strings. On the standard port,
    // only inspect traffic toward the server so result values cannot become
    // command metadata.
    if payload[0] == b'*'
        && source_port != 6379
        && let Some(info) = redis::analyze_redis(payload, destination_port == 6379)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Redis(info),
        });
    }

    // Try protocols in order of likelihood/speed

    // 1. Check for HTTP (fast string matching)
    if let Some(http_result) = http::analyze_http(payload) {
        return Some(DpiResult {
            application: ApplicationProtocol::Http(http_result),
        });
    }

    // 2. Check for TLS/HTTPS (port 443, TLS handshake, or cleartext TLS alert).
    //    SSH and OpenVPN are often run on port 443 to get through firewalls.
    //    SSH packets and OpenVPN hard resets have signatures of their own, so
    //    leave those to the checks below rather than call them HTTPS by port.
    if (https::is_tls_handshake(payload)
        || https::is_tls_alert(payload)
        || ((local_port == PORT_HTTPS || remote_port == PORT_HTTPS)
            && !is_ssh_or_openvpn_signature(payload)))
        && let Some(tls_result) = https::analyze_https(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Https(tls_result),
        });
    }

    // 3. Check for BitTorrent (handshake signature \x13BitTorrent protocol)
    if let Some(bt_result) = bittorrent::analyze_bittorrent(payload) {
        return Some(DpiResult {
            application: ApplicationProtocol::BitTorrent(bt_result),
        });
    }

    // 4. Check for MQTT (port 1883 or MQTT signature)
    if (local_port == PORT_MQTT || remote_port == PORT_MQTT || mqtt::is_mqtt_packet(payload))
        && let Some(mqtt_result) = mqtt::analyze_mqtt(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Mqtt(mqtt_result),
        });
    }

    // 5. Check for SSH (port 22, or a distinctive signature on any port)
    if (local_port == PORT_SSH || remote_port == PORT_SSH || ssh::is_ssh_signature(payload))
        && let Some(ssh_result) = ssh::analyze_ssh(payload, _is_outgoing)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Ssh(ssh_result),
        });
    }

    // 6. Check for FTP control channel (port 21 plaintext / AUTH TLS upgrade,
    //    or signature). Off port 21 only distinctively-FTP commands count as
    //    a signature; 3-digit reply lines are shared with SMTP/POP3/NNTP and
    //    are only classified on port 21.
    //
    //    Implicit FTPS on port 990 is intentionally NOT routed here: that
    //    flow is TLS from the very first byte and falls through to the
    //    HTTPS/TLS branch. AUTH TLS on port 21 is captured via the `AUTH`
    //    command in the plaintext control channel before the upgrade.
    if (local_port == PORT_FTP || remote_port == PORT_FTP || ftp::is_ftp(payload))
        && let Some(ftp_result) = ftp::analyze_ftp(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Ftp(ftp_result),
        });
    }

    // 7. OpenVPN over TCP uses a two-byte length prefix. On its registered
    // port we accept all current packet opcodes; elsewhere the analyzer only
    // accepts a distinctive hard-reset exchange.
    if let Some(openvpn_result) = openvpn::analyze_openvpn_tcp(
        payload,
        local_port == PORT_OPENVPN || remote_port == PORT_OPENVPN,
    ) {
        return Some(DpiResult {
            application: ApplicationProtocol::OpenVpn(openvpn_result),
        });
    }

    // More protocols here...

    None
}

/// Whether a TCP payload is recognisably SSH (an identification string or a
/// binary packet) or an OpenVPN hard reset, whichever port it is on.
fn is_ssh_or_openvpn_signature(payload: &[u8]) -> bool {
    ssh::is_ssh_signature(payload) || openvpn::analyze_openvpn_tcp(payload, false).is_some()
}

/// Analyze a UDP packet payload
pub(crate) fn analyze_udp_packet(
    payload: &[u8],
    local_port: u16,
    remote_port: u16,
    _is_outgoing: bool,
) -> Option<DpiResult> {
    if payload.is_empty() {
        return None;
    }

    // Recognize STUN by its header and cookie before port-based protocols.
    // ICE connectivity checks can use DNS port 53 too.
    if let Some(stun_result) = stun::analyze_stun(payload) {
        return Some(DpiResult {
            application: ApplicationProtocol::Stun(stun_result),
        });
    }

    // 1. DNS (port 53)
    if (local_port == PORT_DNS || remote_port == PORT_DNS)
        && let Some(dns_result) = dns::analyze_dns(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Dns(dns_result),
        });
    }

    // 2. QUIC/HTTP3 (port 443)
    if (local_port == PORT_HTTPS || remote_port == PORT_HTTPS) && quic::is_quic_packet(payload) {
        let quic_info = quic::parse_quic_packet(payload);
        if let Some(quic_info) = quic_info {
            debug!("QUIC packet detected: {:?}", quic_info);
            return Some(DpiResult {
                application: ApplicationProtocol::Quic(Box::new(quic_info)),
            });
        } else {
            warn!("Failed to parse QUIC packet");
            let empty_quic_info = QuicInfo::new(0);

            return Some(DpiResult {
                application: ApplicationProtocol::Quic(Box::new(empty_quic_info)),
            });
        }
    }

    // 3. mDNS (port 5353)
    if (local_port == PORT_MDNS || remote_port == PORT_MDNS)
        && let Some(mdns_result) = mdns::analyze_mdns(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Mdns(mdns_result),
        });
    }

    // 4. DHCP (ports 67-68)
    if matches!(
        (local_port, remote_port),
        (PORT_DHCP_SERVER, _)
            | (PORT_DHCP_CLIENT, _)
            | (_, PORT_DHCP_SERVER)
            | (_, PORT_DHCP_CLIENT)
    ) && let Some(dhcp_result) = dhcp::analyze_dhcp(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Dhcp(dhcp_result),
        });
    }

    // 5. NTP (port 123)
    if (local_port == PORT_NTP || remote_port == PORT_NTP)
        && let Some(ntp_result) = ntp::analyze_ntp(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Ntp(ntp_result),
        });
    }

    // 6. LLMNR (port 5355)
    if (local_port == PORT_LLMNR || remote_port == PORT_LLMNR)
        && let Some(llmnr_result) = llmnr::analyze_llmnr(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Llmnr(llmnr_result),
        });
    }

    // 7. SSDP (port 1900)
    if (local_port == PORT_SSDP || remote_port == PORT_SSDP)
        && let Some(ssdp_result) = ssdp::analyze_ssdp(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Ssdp(ssdp_result),
        });
    }

    // 8. NetBIOS-NS (port 137)
    if (local_port == PORT_NETBIOS_NS || remote_port == PORT_NETBIOS_NS)
        && let Some(netbios_result) = netbios::analyze_netbios_ns(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::NetBios(netbios_result),
        });
    }

    // 9. NetBIOS-DGM (port 138)
    if (local_port == PORT_NETBIOS_DGM || remote_port == PORT_NETBIOS_DGM)
        && let Some(netbios_result) = netbios::analyze_netbios_dgm(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::NetBios(netbios_result),
        });
    }

    // 10. SNMP (ports 161-162)
    if matches!(
        (local_port, remote_port),
        (PORT_SNMP, _) | (PORT_SNMP_TRAP, _) | (_, PORT_SNMP) | (_, PORT_SNMP_TRAP)
    ) && let Some(snmp_result) = snmp::analyze_snmp(payload)
    {
        return Some(DpiResult {
            application: ApplicationProtocol::Snmp(snmp_result),
        });
    }

    // 11. WireGuard (fixed message types, reserved bytes, and lengths)
    if let Some(wireguard_result) = wireguard::analyze_wireguard(payload) {
        return Some(DpiResult {
            application: ApplicationProtocol::WireGuard(wireguard_result),
        });
    }

    // 12. OpenVPN. The registered port permits all structurally plausible
    // opcodes; alternate ports require a distinctive hard-reset exchange.
    if let Some(openvpn_result) = openvpn::analyze_openvpn_udp(
        payload,
        local_port == PORT_OPENVPN || remote_port == PORT_OPENVPN,
    ) {
        return Some(DpiResult {
            application: ApplicationProtocol::OpenVpn(openvpn_result),
        });
    }

    // 13. BitTorrent DHT / uTP (no port gating, signature-based)
    if let Some(bt_result) = bittorrent::analyze_udp_bittorrent(payload) {
        return Some(DpiResult {
            application: ApplicationProtocol::BitTorrent(bt_result),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::types::{OpenVpnPacketType, SshConnectionState, WireGuardPacketType};

    /// An SSH key exchange packet that offers one algorithm of each kind.
    fn ssh_kexinit() -> Vec<u8> {
        let mut packet = vec![0, 0, 0, 0, 4, 20];
        packet.extend([0x5a; 16]); // cookie
        for names in [
            "curve25519-sha256",
            "ssh-ed25519",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            "",
        ] {
            packet.extend((names.len() as u32).to_be_bytes());
            packet.extend(names.as_bytes());
        }
        packet.extend([0; 5]); // first_kex_packet_follows, reserved
        packet.extend([0; 4]); // padding
        let length = packet.len() as u32 - 4;
        packet[..4].copy_from_slice(&length.to_be_bytes());
        packet
    }

    #[test]
    fn dispatches_ssh_signatures_on_standard_and_alternate_ports() {
        for (local, remote) in [
            (50_000, 22),
            (22, 50_000),
            (50_000, 2222),
            (50_000, PORT_HTTPS),
            (PORT_HTTPS, 50_000),
        ] {
            for outgoing in [false, true] {
                let result =
                    analyze_tcp_packet(b"SSH-2.0-OpenSSH_8.9\r\n", local, remote, outgoing)
                        .expect("SSH banner should be classified");
                let ApplicationProtocol::Ssh(info) = result.application else {
                    panic!("expected SSH on {local}:{remote}");
                };
                assert_eq!(
                    info.client_software.as_deref(),
                    outgoing.then_some("OpenSSH_8.9")
                );
                assert_eq!(
                    info.server_software.as_deref(),
                    (!outgoing).then_some("OpenSSH_8.9")
                );
                assert!(analyze_tcp_packet(b"SSH", local, remote, outgoing).is_none());

                // The key exchange that follows the banners.
                let result = analyze_tcp_packet(&ssh_kexinit(), local, remote, outgoing)
                    .expect("SSH packet should be classified");
                let ApplicationProtocol::Ssh(info) = result.application else {
                    panic!("expected SSH KEXINIT on {local}:{remote}");
                };
                assert_eq!(info.connection_state, SshConnectionState::KeyExchange);
            }
        }
    }

    #[test]
    fn other_traffic_that_resembles_an_ssh_packet_is_not_ssh() {
        let mut smb_file_data = vec![0, 0, 0x48, 0x0e, 0x50, 2];
        smb_file_data.resize(1448, 0x59);
        // A payment in a Bitcoin block: end of the amount, script length, script.
        let mut bitcoin_block = vec![0, 0, 0x19, 0x76, 0xa9, 0x14];
        bitcoin_block.resize(1448, 0x59);
        let peer_exchange =
            b"\0\0\0\x1f\x14\x01d5:added6:\x7f\0\0\x01\x1a\xe57:added.f1:\x0ce".to_vec();

        for (payload, port) in [
            (smb_file_data, 445),
            (bitcoin_block, 8333),
            (peer_exchange, 6881),
        ] {
            for (local, remote) in [(50_000, port), (port, 50_000), (50_000, PORT_HTTPS)] {
                let result = analyze_tcp_packet(&payload, local, remote, true);
                assert!(
                    !matches!(
                        result.map(|dpi| dpi.application),
                        Some(ApplicationProtocol::Ssh(_))
                    ),
                    "SSH on {local}:{remote}"
                );
            }
        }
    }

    #[test]
    fn running_ssh_session_with_a_clear_length_is_ssh_on_any_port() {
        // Length, 32 encrypted bytes and the AES-GCM tag.
        let mut packet = vec![0, 0, 0, 32, 9, 94];
        packet.resize(4 + 32 + 16, 0x5a);
        for port in [PORT_SSH, 2222, PORT_HTTPS] {
            let result = analyze_tcp_packet(&packet, 50_000, port, true)
                .expect("encrypted SSH packet should be classified");
            assert!(matches!(result.application, ApplicationProtocol::Ssh(_)));
        }
        packet.push(0x5a);
        assert!(analyze_tcp_packet(&packet, 50_000, 2222, true).is_none());
    }

    #[test]
    fn dispatches_bittorrent_handshake_on_any_port() {
        for (local, remote) in [(50_000, 6881), (6881, 50_000), (50_000, 50_001)] {
            let result = analyze_tcp_packet(b"\x13BitTorrent protocol", local, remote, true)
                .expect("partial BitTorrent handshake should be classified");
            assert!(matches!(
                result.application,
                ApplicationProtocol::BitTorrent(_)
            ));
            assert!(analyze_tcp_packet(b"\x12BitTorrent protocol", local, remote, true).is_none());
        }
    }

    #[test]
    fn dispatches_stun_only_with_a_valid_header_on_any_port() {
        let mut payload = [0; 20];
        payload[1] = 1; // Binding request
        payload[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        for port in [53, 3478, 5349, 50_001] {
            for (local, remote) in [(50_000, port), (port, 50_000)] {
                let result = analyze_udp_packet(&payload, local, remote, true)
                    .expect("STUN header should be classified");
                assert!(matches!(result.application, ApplicationProtocol::Stun(_)));
                assert!(analyze_udp_packet(&payload[..19], local, remote, true).is_none());
                let mut invalid = payload;
                invalid[4] = 0;
                assert!(analyze_udp_packet(&invalid, local, remote, true).is_none());
            }
        }
    }

    #[test]
    fn stun_responses_on_dns_port_remain_stun() {
        for message_type in [0x0101u16, 0x0111] {
            let mut payload = [0; 20];
            payload[..2].copy_from_slice(&message_type.to_be_bytes());
            payload[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
            for (local, remote) in [(50_000, 53), (53, 50_000)] {
                for outgoing in [false, true] {
                    let result = analyze_udp_packet(&payload, local, remote, outgoing).unwrap();
                    assert!(matches!(result.application, ApplicationProtocol::Stun(_)));
                }
            }
        }
    }

    #[test]
    fn dispatches_wireguard_before_bittorrent() {
        let mut payload = vec![0x5a; 148];
        payload[..4].copy_from_slice(&[1, 0, 0, 0]);

        let result = analyze_udp_packet(&payload, 50_000, 51_820, true).unwrap();
        let ApplicationProtocol::WireGuard(info) = result.application else {
            panic!("expected WireGuard classification");
        };
        assert_eq!(info.packet_type, WireGuardPacketType::HandshakeInitiation);
    }

    #[test]
    fn dispatches_openvpn_udp_on_registered_port() {
        let mut payload = vec![0x5a; 20];
        payload[0] = 9 << 3;

        let result = analyze_udp_packet(&payload, 50_000, PORT_OPENVPN, true).unwrap();
        let ApplicationProtocol::OpenVpn(info) = result.application else {
            panic!("expected OpenVPN classification");
        };
        assert_eq!(info.packet_type, OpenVpnPacketType::DataV2);
    }

    #[test]
    fn dispatches_openvpn_tcp_frame() {
        let mut packet = vec![0x5a; 14];
        packet[0] = 7 << 3;
        packet[9..].fill(0);
        let mut frame = Vec::with_capacity(16);
        frame.extend_from_slice(&14u16.to_be_bytes());
        frame.extend_from_slice(&packet);

        // OpenVPN is often run on the HTTPS port as well.
        for port in [PORT_OPENVPN, PORT_HTTPS] {
            let result = analyze_tcp_packet(&frame, 50_000, port, true).unwrap();
            assert!(matches!(
                result.application,
                ApplicationProtocol::OpenVpn(_)
            ));
        }
    }

    #[test]
    fn other_payloads_on_https_port_stay_https() {
        // A TLS application data record, and bytes from the middle of one.
        for payload in [
            &[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5][..],
            &[0x9c; 32][..],
        ] {
            let result = analyze_tcp_packet(payload, 50_000, PORT_HTTPS, true).unwrap();
            assert!(matches!(result.application, ApplicationProtocol::Https(_)));
        }
    }

    #[test]
    fn registered_port_alone_does_not_classify_random_udp() {
        assert!(analyze_udp_packet(b"not an OpenVPN packet", 50_000, PORT_OPENVPN, true).is_none());
    }
}
