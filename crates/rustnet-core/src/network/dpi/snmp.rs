//! SNMP (Simple Network Management Protocol) Deep Packet Inspection
//!
//! Parses SNMP packets (v1, v2c, v3) using simplified BER decoding.
//! SNMP uses UDP ports 161 (agent) and 162 (trap).

use crate::network::types::{SnmpInfo, SnmpPduType, SnmpV3SecurityLevel, SnmpVersion};

/// Minimum SNMP packet size
const MIN_SNMP_SIZE: usize = 10;

/// BER tag types
const BER_SEQUENCE: u8 = 0x30;
const BER_INTEGER: u8 = 0x02;
const BER_OCTET_STRING: u8 = 0x04;

/// SNMP PDU types (context-specific tags)
const PDU_GET_REQUEST: u8 = 0xA0;
const PDU_GET_NEXT_REQUEST: u8 = 0xA1;
const PDU_GET_RESPONSE: u8 = 0xA2;
const PDU_SET_REQUEST: u8 = 0xA3;
const PDU_TRAP_V1: u8 = 0xA4;
const PDU_GET_BULK_REQUEST: u8 = 0xA5;
const PDU_INFORM_REQUEST: u8 = 0xA6;
const PDU_TRAP_V2: u8 = 0xA7;
const PDU_REPORT: u8 = 0xA8;

/// Analyze an SNMP packet and extract key information.
///
/// Returns `None` if the packet is not valid SNMP.
pub(super) fn analyze_snmp(payload: &[u8]) -> Option<SnmpInfo> {
    if payload.len() < MIN_SNMP_SIZE {
        return None;
    }

    // SNMP message is wrapped in a SEQUENCE
    if payload[0] != BER_SEQUENCE {
        return None;
    }

    let (seq_len, mut offset) = parse_ber_length(&payload[1..])?;
    offset += 1; // Account for SEQUENCE tag

    let payload = payload.get(..offset.checked_add(seq_len)?)?;

    let (version_bytes, offset) = read_tlv(payload, offset, BER_INTEGER)?;
    let version = parse_version(version_bytes)?;

    // Parse community string for v1/v2c (OCTET STRING). It is mandatory in
    // both versions (RFC 1157 §4, RFC 3416), so its absence means the
    // payload is not SNMP.
    let (community, pdu_type, v3_security_level, v3_discovery) = match version {
        SnmpVersion::V1 | SnmpVersion::V2c => {
            let (community_bytes, offset) = read_tlv(payload, offset, BER_OCTET_STRING)?;
            let community = std::str::from_utf8(community_bytes)
                .ok()
                .map(|s| s.to_string());

            // The PDU tag directly follows the community string.
            (community, pdu_type_at(payload, offset)?, None, false)
        }
        SnmpVersion::V3 => {
            let (pdu, sec_level, discovery) = v3_details(payload, offset)?;
            (None, pdu, sec_level, discovery)
        }
    };

    Some(SnmpInfo {
        version,
        community,
        pdu_type,
        v3_security_level,
        v3_discovery,
    })
}

/// Parse BER length encoding.
/// Returns (length, bytes consumed).
fn parse_ber_length(data: &[u8]) -> Option<(usize, usize)> {
    if data.is_empty() {
        return None;
    }

    let first = data[0];

    if first < 0x80 {
        // Short form: length is in first byte
        Some((first as usize, 1))
    } else if first == 0x80 {
        // Indefinite form - not supported
        None
    } else {
        // Long form: first byte tells how many bytes encode the length
        let num_bytes = (first & 0x7F) as usize;
        if num_bytes > 4 || data.len() < 1 + num_bytes {
            return None;
        }

        let mut length: usize = 0;
        for i in 0..num_bytes {
            length = (length << 8) | (data[1 + i] as usize);
        }

        Some((length, 1 + num_bytes))
    }
}

/// Parse SNMP version from INTEGER value
fn parse_version(data: &[u8]) -> Option<SnmpVersion> {
    if data.is_empty() {
        return None;
    }

    // Version is encoded as 0=v1, 1=v2c, 3=v3
    match data[data.len() - 1] {
        0 => Some(SnmpVersion::V1),
        1 => Some(SnmpVersion::V2c),
        3 => Some(SnmpVersion::V3),
        _ => None,
    }
}

/// Read the PDU tag expected at exactly `offset`. Structural, never scans:
/// a byte in the 0xA0-0xA8 range inside a length or INTEGER value (e.g. a
/// request-id) must not be mistaken for a PDU tag.
fn pdu_type_at(payload: &[u8], offset: usize) -> Option<SnmpPduType> {
    let pdu_type = match *payload.get(offset)? {
        PDU_GET_REQUEST => SnmpPduType::GetRequest,
        PDU_GET_NEXT_REQUEST => SnmpPduType::GetNextRequest,
        PDU_GET_RESPONSE => SnmpPduType::GetResponse,
        PDU_SET_REQUEST => SnmpPduType::SetRequest,
        PDU_TRAP_V1 => SnmpPduType::Trap,
        PDU_GET_BULK_REQUEST => SnmpPduType::GetBulkRequest,
        PDU_INFORM_REQUEST => SnmpPduType::InformRequest,
        PDU_TRAP_V2 => SnmpPduType::TrapV2,
        PDU_REPORT => SnmpPduType::Report,
        _ => return None,
    };
    Some(pdu_type)
}

/// Walk the SNMPv3 message structure (RFC 3412 §6) to extract the PDU tag,
/// `msgFlags` security level (`noAuthNoPriv` / `authNoPriv` / `authPriv`), and
/// whether a `noAuthNoPriv` message looks like an RFC 3414 USM engine-ID
/// discovery probe/report.
fn v3_details(
    payload: &[u8],
    offset: usize,
) -> Option<(SnmpPduType, Option<SnmpV3SecurityLevel>, bool)> {
    let (global_data, offset) = read_tlv(payload, offset, BER_SEQUENCE)?; // msgGlobalData
    let mut sec_level = parse_v3_security_level(global_data);
    let offset = skip_tlv(payload, offset, BER_OCTET_STRING)?; // msgSecurityParameters

    match *payload.get(offset)? {
        BER_SEQUENCE => {
            // Scope nested reads to the declared SEQUENCE, including its length.
            let (scoped, _) = read_tlv(payload, offset, BER_SEQUENCE)?;
            let (context_engine_id, offset) = read_tlv(scoped, 0, BER_OCTET_STRING)?;
            let offset = skip_tlv(scoped, offset, BER_OCTET_STRING)?; // contextName
            let pdu = pdu_type_at(scoped, offset)?;
            // Plaintext ScopedPDU cannot be authPriv; fall back if msgGlobalData was minimal.
            if sec_level == Some(SnmpV3SecurityLevel::AuthPriv) {
                sec_level = Some(SnmpV3SecurityLevel::AuthNoPriv);
            }
            // RFC 3414 §4 USM engine-ID discovery sends an initial noAuthNoPriv
            // GetRequest with empty contextEngineID and receives a Report PDU.
            let is_discovery = sec_level != Some(SnmpV3SecurityLevel::AuthNoPriv)
                && (pdu == SnmpPduType::Report || context_engine_id.is_empty());
            Some((pdu, sec_level, is_discovery))
        }
        BER_OCTET_STRING => {
            read_tlv(payload, offset, BER_OCTET_STRING)?;
            // Encrypted ScopedPDU proves privacy even if msgGlobalData omitted flags.
            Some((
                SnmpPduType::Encrypted,
                Some(sec_level.unwrap_or(SnmpV3SecurityLevel::AuthPriv)),
                false,
            ))
        }
        _ => None,
    }
}

/// Extract SNMPv3 security level from `msgGlobalData` (RFC 3412 §6.3):
/// `SEQUENCE { msgID INTEGER, msgMaxSize INTEGER, msgFlags OCTET STRING (1), msgSecurityModel INTEGER }`.
fn parse_v3_security_level(global_data: &[u8]) -> Option<SnmpV3SecurityLevel> {
    let offset = skip_tlv(global_data, 0, BER_INTEGER)?; // msgID
    let offset = skip_tlv(global_data, offset, BER_INTEGER)?; // msgMaxSize
    let (flags_bytes, _) = read_tlv(global_data, offset, BER_OCTET_STRING)?;
    let flags = *flags_bytes.first()?;
    let auth = (flags & 0x01) != 0;
    let priv_flag = (flags & 0x02) != 0;
    match (auth, priv_flag) {
        (true, true) => Some(SnmpV3SecurityLevel::AuthPriv),
        (true, false) => Some(SnmpV3SecurityLevel::AuthNoPriv),
        (false, false) => Some(SnmpV3SecurityLevel::NoAuthNoPriv),
        // RFC 3412 §6.3 forbids priv without auth.
        (false, true) => None,
    }
}

/// Read one TLV with the expected tag at exactly `offset`, returning its
/// value bytes and the offset just past it. Structural, never scans.
fn read_tlv(payload: &[u8], offset: usize, expected_tag: u8) -> Option<(&[u8], usize)> {
    if *payload.get(offset)? != expected_tag {
        return None;
    }
    let offset = offset + 1;
    let (len, len_bytes) = parse_ber_length(&payload[offset..])?;
    let start = offset.checked_add(len_bytes)?;
    let end = start.checked_add(len)?;
    (end <= payload.len()).then(|| (&payload[start..end], end))
}

/// Skip one TLV with the expected tag, returning the offset just past it.
fn skip_tlv(payload: &[u8], offset: usize, expected_tag: u8) -> Option<usize> {
    read_tlv(payload, offset, expected_tag).map(|(_, end)| end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_sequence_lengths_are_rejected() {
        let mut packet = vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff];
        packet.extend_from_slice(&[0x02, 1, 1, 0x04, 0, 0xa0]);
        assert!(analyze_snmp(&packet).is_none());
    }

    #[test]
    fn sequence_cannot_borrow_fields_from_trailing_bytes() {
        let packet = [0x30, 3, 0x02, 1, 1, 0x04, 0, 0xa0, 0, 0];
        assert!(analyze_snmp(&packet).is_none());
    }

    #[test]
    fn nested_v3_lengths_cannot_escape_their_container() {
        // Empty global/security fields followed by a ScopedPDU whose length
        // cannot cover the two context fields and the PDU tag after it.
        for length in [0, 1, 4, 6, 0xff] {
            let body = [0x30, 0, 0x04, 0, 0x30, length, 0x04, 0, 0x04, 0, 0xa0];
            assert!(v3_details(&body, 0).is_none());
        }
        let valid = [0x30, 0, 0x04, 0, 0x30, 5, 0x04, 0, 0x04, 0, 0xa0];
        assert_eq!(
            v3_details(&valid, 0).map(|(pdu, _, _)| pdu),
            Some(SnmpPduType::GetRequest)
        );
        for suffix in [
            &[0x04][..],
            &[0x04, 1],
            &[0x04, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        ] {
            let mut body = vec![0x30, 0, 0x04, 0];
            body.extend_from_slice(suffix);
            assert!(v3_details(&body, 0).is_none());
        }
    }

    #[test]
    fn snmpv3_msg_flags_and_discovery_distinction() {
        fn build_v3(flags: u8, encrypted: bool, engine_id: &[u8], pdu_tag: u8) -> Vec<u8> {
            // msgGlobalData: msgID=1, msgMaxSize=65507, msgFlags=[flags], msgSecurityModel=3
            let global = [
                0x02, 1, 1, // msgID
                0x02, 2, 0x05, 0xc0, // msgMaxSize
                0x04, 1, flags, // msgFlags
                0x02, 1, 3, // msgSecurityModel = USM
            ];
            let mut body = vec![0x02, 1, 3]; // version = 3
            body.push(0x30);
            body.push(global.len() as u8);
            body.extend_from_slice(&global);
            body.extend_from_slice(&[0x04, 0]); // empty msgSecurityParameters
            if encrypted {
                body.extend_from_slice(&[0x04, 4, 0xde, 0xad, 0xbe, 0xef]);
            } else {
                let mut scoped = vec![0x04, engine_id.len() as u8];
                scoped.extend_from_slice(engine_id);
                scoped.extend_from_slice(&[0x04, 0, pdu_tag, 0]);
                body.push(0x30);
                body.push(scoped.len() as u8);
                body.extend_from_slice(&scoped);
            }
            let mut pkt = vec![0x30, body.len() as u8];
            pkt.extend_from_slice(&body);
            pkt
        }

        // Discovery probe: noAuthNoPriv + empty contextEngineID
        let disc = analyze_snmp(&build_v3(0x04, false, b"", PDU_GET_REQUEST)).unwrap();
        assert_eq!(
            disc.v3_security_level,
            Some(SnmpV3SecurityLevel::NoAuthNoPriv)
        );
        assert!(disc.v3_discovery);

        // Non-discovery noAuthNoPriv: non-empty contextEngineID
        let plain = analyze_snmp(&build_v3(0x00, false, b"\x80\x00\x1f", PDU_GET_REQUEST)).unwrap();
        assert_eq!(
            plain.v3_security_level,
            Some(SnmpV3SecurityLevel::NoAuthNoPriv)
        );
        assert!(!plain.v3_discovery);

        // authNoPriv: authenticated but unencrypted
        let auth_only =
            analyze_snmp(&build_v3(0x01, false, b"\x80\x00\x1f", PDU_GET_REQUEST)).unwrap();
        assert_eq!(
            auth_only.v3_security_level,
            Some(SnmpV3SecurityLevel::AuthNoPriv)
        );
        assert!(!auth_only.v3_discovery);

        // authPriv: encrypted ScopedPDU
        let enc = analyze_snmp(&build_v3(0x03, true, b"", PDU_GET_REQUEST)).unwrap();
        assert_eq!(enc.pdu_type, SnmpPduType::Encrypted);
        assert_eq!(enc.v3_security_level, Some(SnmpV3SecurityLevel::AuthPriv));
        assert!(!enc.v3_discovery);
    }

    #[test]
    fn ber_lengths_and_tlv_offsets_are_bounded() {
        assert_eq!(
            parse_ber_length(&[0x84, 0xff, 0xff, 0xff, 0xff]),
            Some((u32::MAX as usize, 5))
        );
        for bytes in [&[0x80][..], &[0x84, 0xff], &[0x85, 0, 0, 0, 0, 1]] {
            assert!(parse_ber_length(bytes).is_none());
        }
        assert!(read_tlv(&[BER_INTEGER, 1, 3], usize::MAX, BER_INTEGER).is_none());
    }

    /// Build a community-based (v1 / v2c) SNMP message: `version` is the
    /// INTEGER value (0 = v1, 1 = v2c), `pdu_tag` the PDU's context-specific
    /// tag. The PDU carries request-id 1, error-status 0, error-index 0 and
    /// empty variable bindings.
    fn build_snmp_community_msg(version: u8, pdu_tag: u8, community: &str) -> Vec<u8> {
        let mut packet = Vec::new();

        // SEQUENCE
        packet.push(BER_SEQUENCE);
        let len_pos = packet.len();
        packet.push(0x00); // Placeholder, patched below

        // Version: INTEGER
        packet.push(BER_INTEGER);
        packet.push(0x01);
        packet.push(version);

        // Community: OCTET STRING
        packet.push(BER_OCTET_STRING);
        packet.push(community.len() as u8);
        packet.extend_from_slice(community.as_bytes());

        // PDU
        packet.push(pdu_tag);
        packet.push(0x10); // PDU length
        // Request ID
        packet.push(BER_INTEGER);
        packet.push(0x04);
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        // Error status
        packet.push(BER_INTEGER);
        packet.push(0x01);
        packet.push(0x00);
        // Error index
        packet.push(BER_INTEGER);
        packet.push(0x01);
        packet.push(0x00);
        // Variable bindings (empty)
        packet.push(BER_SEQUENCE);
        packet.push(0x00);

        packet[len_pos] = (packet.len() - len_pos - 1) as u8;

        packet
    }

    fn build_snmp_v1_get(community: &str) -> Vec<u8> {
        build_snmp_community_msg(0x00, PDU_GET_REQUEST, community)
    }

    fn build_snmp_v2c_response(community: &str) -> Vec<u8> {
        build_snmp_community_msg(0x01, PDU_GET_RESPONSE, community)
    }

    #[test]
    fn test_snmp_v1_get() {
        let packet = build_snmp_v1_get("public");
        let info = analyze_snmp(&packet).expect("should parse");
        assert_eq!(info.version, SnmpVersion::V1);
        assert_eq!(info.community, Some("public".to_string()));
        assert_eq!(info.pdu_type, SnmpPduType::GetRequest);
    }

    #[test]
    fn test_snmp_v2c_response() {
        let packet = build_snmp_v2c_response("private");
        let info = analyze_snmp(&packet).expect("should parse");
        assert_eq!(info.version, SnmpVersion::V2c);
        assert_eq!(info.community, Some("private".to_string()));
        assert_eq!(info.pdu_type, SnmpPduType::GetResponse);
    }

    #[test]
    fn test_snmp_too_short() {
        let packet = [0x30, 0x05, 0x02, 0x01, 0x00];
        assert!(analyze_snmp(&packet).is_none());
    }

    #[test]
    fn test_snmp_not_sequence() {
        let packet = [
            0x31, 0x10, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
        ];
        assert!(analyze_snmp(&packet).is_none());
    }

    #[test]
    fn test_ber_length_short() {
        let data = [0x10];
        let (len, bytes) = parse_ber_length(&data).unwrap();
        assert_eq!(len, 16);
        assert_eq!(bytes, 1);
    }

    #[test]
    fn test_ber_length_long() {
        let data = [0x82, 0x01, 0x00]; // 256
        let (len, bytes) = parse_ber_length(&data).unwrap();
        assert_eq!(len, 256);
        assert_eq!(bytes, 3);
    }

    /// Build an SNMPv3 message. `scoped_pdu_plaintext` selects between a
    /// plaintext ScopedPDU (carrying a GetRequest) and an encrypted one.
    fn build_snmp_v3(scoped_pdu_plaintext: bool) -> Vec<u8> {
        let mut packet = Vec::new();

        packet.push(BER_SEQUENCE);
        let len_pos = packet.len();
        packet.push(0x00);

        // Version: INTEGER 3 (v3)
        packet.push(BER_INTEGER);
        packet.push(0x01);
        packet.push(0x03);

        // msgGlobalData SEQUENCE: msgID, msgMaxSize, msgFlags, msgSecurityModel.
        // msgID contains a 0xA3 byte, which must not be read as a PDU tag.
        packet.push(BER_SEQUENCE);
        packet.push(0x10);
        packet.push(BER_INTEGER);
        packet.push(0x04);
        packet.extend_from_slice(&[0x12, 0xA3, 0x44, 0x56]); // msgID
        packet.push(BER_INTEGER);
        packet.push(0x02);
        packet.extend_from_slice(&[0x05, 0xDC]); // msgMaxSize 1500
        packet.push(BER_OCTET_STRING);
        packet.push(0x01);
        packet.push(0x04); // msgFlags: reportable
        packet.push(BER_INTEGER);
        packet.push(0x01);
        packet.push(0x03); // msgSecurityModel: USM

        // msgSecurityParameters: opaque OCTET STRING
        packet.push(BER_OCTET_STRING);
        packet.push(0x02);
        packet.extend_from_slice(&[0x30, 0x00]);

        if scoped_pdu_plaintext {
            // ScopedPDU SEQUENCE: contextEngineID, contextName, PDU
            packet.push(BER_SEQUENCE);
            packet.push(0x0D);
            packet.push(BER_OCTET_STRING);
            packet.push(0x02);
            packet.extend_from_slice(&[0x80, 0x01]); // contextEngineID
            packet.push(BER_OCTET_STRING);
            packet.push(0x00); // contextName (empty)
            packet.push(PDU_GET_REQUEST);
            packet.push(0x05);
            packet.push(BER_INTEGER);
            packet.push(0x01);
            packet.push(0x01); // request-id
            packet.push(BER_SEQUENCE);
            packet.push(0x00); // varbinds (empty)
        } else {
            // Encrypted ScopedPDU: opaque OCTET STRING
            packet.push(BER_OCTET_STRING);
            packet.push(0x04);
            packet.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }

        packet[len_pos] = (packet.len() - len_pos - 1) as u8;
        packet
    }

    #[test]
    fn test_snmp_v3_plaintext_scoped_pdu() {
        let packet = build_snmp_v3(true);
        let info = analyze_snmp(&packet).expect("should parse");
        assert_eq!(info.version, SnmpVersion::V3);
        assert_eq!(info.community, None);
        assert_eq!(info.pdu_type, SnmpPduType::GetRequest);
    }

    #[test]
    fn test_snmp_v3_encrypted_scoped_pdu() {
        let packet = build_snmp_v3(false);
        let info = analyze_snmp(&packet).expect("should parse");
        assert_eq!(info.version, SnmpVersion::V3);
        assert_eq!(info.pdu_type, SnmpPduType::Encrypted);
    }

    #[test]
    fn test_pdu_tag_not_scanned_from_value_bytes() {
        // A v1 message whose community is followed by a non-PDU byte must be
        // rejected; the detector must not scan ahead for a 0xA0-0xA8 byte.
        let mut packet = build_snmp_v1_get("public");
        // Overwrite the PDU tag with an INTEGER tag: still not SNMP.
        let pdu_pos = packet.iter().position(|&b| b == PDU_GET_REQUEST).unwrap();
        packet[pdu_pos] = BER_INTEGER;
        assert!(analyze_snmp(&packet).is_none());
    }
}
