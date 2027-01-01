use crate::network::types::{MqttInfo, MqttPacketType, MqttVersion};
use log::debug;

/// Longest remaining length accepted for a packet that only acknowledges or
/// ends something. These carry a few bytes, or a reason string and properties
/// in MQTT 5. Larger values come from bytes that are not a packet header.
const MAX_CONTROL_LEN: usize = 1024;

/// Start of a CONNECT packet body: the length-prefixed protocol name.
const CONNECT_NAMES: [&[u8]; 2] = [b"\0\x04MQTT", b"\0\x06MQIsdp"];

/// Quick check if payload looks like an MQTT packet.
pub(super) fn is_mqtt_packet(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }

    let packet_type = payload[0] >> 4;
    let flags = payload[0] & 0x0F;

    // Valid MQTT packet types are 1-15 (AUTH=15 was added in MQTT 5)
    if !(1..=15).contains(&packet_type) {
        return false;
    }

    if !has_valid_flags(packet_type, flags) {
        return false;
    }

    // Validate remaining length encoding and check it's plausible
    let Some((remaining_len, header_bytes)) = decode_remaining_length(payload, 1) else {
        return false;
    };

    // The total packet size should match what we see
    let total = 1 + header_bytes + remaining_len;
    if total > payload.len() + 4 {
        // Allow a small overshoot since we may have a partial payload,
        // but reject wildly wrong lengths (e.g. HTTP text decoded as huge length)
        return false;
    }

    // Only CONNECT packets have a strong enough signature for port-independent detection
    // (they contain "MQTT" or "MQIsdp" protocol name string).
    // All other types (PINGREQ, UNSUBSCRIBE, etc.) have weak 2-byte signatures that
    // easily match random binary data (e.g. BitTorrent file transfers).
    // Those types are still detected via port-based matching (port 1883) in the caller.
    packet_type == 1 && has_mqtt_protocol_name(payload)
}

/// Validate the fixed header flags (MQTT spec §2.1.2). PUBLISH(3) carries
/// DUP/QoS/RETAIN there, where QoS 3 is not allowed. Every other type has
/// reserved flags: 0x02 for PUBREL(6), SUBSCRIBE(8), and UNSUBSCRIBE(10),
/// 0x00 for the rest. MQTT 3.1 also sets DUP when it resends those three.
fn has_valid_flags(packet_type: u8, flags: u8) -> bool {
    match packet_type {
        3 => flags & 0x06 != 0x06,
        6 | 8 | 10 => flags & 0x07 == 0x02,
        _ => flags == 0x00,
    }
}

/// Whether a segment starts with an MQTT packet, rather than in the middle of
/// one. A large PUBLISH spans many segments, and nearly half of all byte pairs
/// decode as some fixed header, so check the start of the first packet and
/// that every packet ends where another one begins.
fn starts_with_packet(payload: &[u8]) -> bool {
    let Some((packet_type, var_start, end)) = read_fixed_header(payload, 0) else {
        return false;
    };

    // Only what the segment holds can be checked: a client may send a packet
    // in several small writes.
    let body = &payload[var_start..payload.len().min(end)];
    let valid_start = match packet_type {
        // The protocol name is proof enough, whatever follows the packet.
        1 if CONNECT_NAMES.iter().any(|name| body.starts_with(name)) => return true,
        1 => CONNECT_NAMES.iter().any(|name| name.starts_with(body)),
        // Acknowledge flags: only "session present" is defined.
        2 => body.first().is_none_or(|flags| *flags <= 1),
        // A topic name has no wildcards (MQTT spec §3.3.2.1). It is empty in
        // MQTT 5 when a topic alias replaces it.
        3 => string_fits(payload, var_start, end)
            .is_some_and(|topic| !topic.iter().any(|b| b"#+\0".contains(b))),
        // The first topic filter follows the packet ID, and in MQTT 5 the
        // properties as well.
        8 | 10 => {
            let filter = var_start + 2;
            [filter, skip_mqtt5_properties(payload, filter)]
                .into_iter()
                .any(|at| {
                    // The segment can end before the text of the filter.
                    (payload.len() <= at + 2 && body.len() < 16)
                        || string_fits(payload, at, end).is_some_and(|filter| !filter.is_empty())
                })
        }
        // Reason codes of AUTH (MQTT 5 spec §3.15.2.1).
        15 => body
            .first()
            .is_none_or(|code| matches!(code, 0x00 | 0x18 | 0x19)),
        _ => true,
    };
    if !valid_start {
        return false;
    }

    let mut offset = end;
    while offset < payload.len() {
        let Some((_, _, end)) = read_fixed_header(payload, offset) else {
            return is_cut_fixed_header(&payload[offset..]);
        };
        offset = end;
    }
    true
}

/// Read the fixed header at `offset`. Returns the packet type and the offsets
/// of the variable header and of the packet end, or `None` if the flags or the
/// remaining length do not suit the type.
fn read_fixed_header(payload: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    let byte = *payload.get(offset)?;
    let packet_type = byte >> 4;
    let (remaining_len, header_len) = decode_remaining_length(payload, offset + 1)?;
    let valid_len = match packet_type {
        0 => false,
        1 | 3 | 8 | 10 => remaining_len > 2,
        12 | 13 => remaining_len == 0,
        14 => remaining_len <= MAX_CONTROL_LEN,
        // Can carry authentication data, up to 64 KiB.
        2 => remaining_len >= 2,
        15 => true,
        _ => (2..=MAX_CONTROL_LEN).contains(&remaining_len),
    };
    let var_start = offset + 1 + header_len;
    (valid_len && has_valid_flags(packet_type, byte & 0x0F)).then_some((
        packet_type,
        var_start,
        var_start + remaining_len,
    ))
}

/// Whether the segment ended inside a fixed header, before the last byte of
/// the remaining length.
fn is_cut_fixed_header(rest: &[u8]) -> bool {
    let packet_type = rest[0] >> 4;
    rest.len() < 5
        && rest[1..].iter().all(|b| b & 0x80 != 0)
        && packet_type != 0
        && has_valid_flags(packet_type, rest[0] & 0x0F)
}

/// Read the length-prefixed string at `offset` as far as the segment holds it.
/// Returns `None` if it does not fit before `end`, the end of the packet, or is
/// not UTF-8.
fn string_fits(payload: &[u8], offset: usize, end: usize) -> Option<&[u8]> {
    let Some(len) = payload.get(offset..offset + 2) else {
        return (offset <= payload.len() && offset + 2 <= end).then_some(&[]);
    };
    let start = offset + 2;
    let string_end = start + usize::from(u16::from_be_bytes([len[0], len[1]]));
    let bytes = &payload[start..payload.len().min(string_end)];
    let valid = match std::str::from_utf8(bytes) {
        Ok(_) => true,
        // The segment can end inside a character.
        Err(e) => string_end > payload.len() && e.error_len().is_none(),
    };
    (valid && string_end <= end).then_some(bytes)
}

/// Full MQTT packet analysis. Returns `None` for a segment that continues an
/// earlier packet.
pub(super) fn analyze_mqtt(payload: &[u8]) -> Option<MqttInfo> {
    if !starts_with_packet(payload) {
        return None;
    }

    let type_byte = payload[0] >> 4;
    let flags = payload[0] & 0x0F;

    let (remaining_len, header_len) = decode_remaining_length(payload, 1)?;

    let packet_type = match type_byte {
        1 => MqttPacketType::Connect,
        2 => MqttPacketType::Connack,
        3 => MqttPacketType::Publish,
        4 => MqttPacketType::Puback,
        5 => MqttPacketType::Pubrec,
        6 => MqttPacketType::Pubrel,
        7 => MqttPacketType::Pubcomp,
        8 => MqttPacketType::Subscribe,
        9 => MqttPacketType::Suback,
        10 => MqttPacketType::Unsubscribe,
        11 => MqttPacketType::Unsuback,
        12 => MqttPacketType::Pingreq,
        13 => MqttPacketType::Pingresp,
        14 => MqttPacketType::Disconnect,
        15 => MqttPacketType::Auth,
        _ => return None,
    };

    let var_start = 1 + header_len;
    let packet_end = var_start + remaining_len;

    // Clamp to actual payload size
    let available = &payload[..payload.len().min(packet_end)];

    let mut info = MqttInfo {
        version: None,
        packet_type,
        client_id: None,
        topic: None,
        qos: None,
        has_credentials: false,
    };

    match packet_type {
        MqttPacketType::Connect => {
            parse_connect(available, var_start, &mut info);
        }
        MqttPacketType::Publish => {
            let qos = (flags >> 1) & 0x03;
            info.qos = Some(qos);
            parse_publish_topic(available, var_start, &mut info);
        }
        MqttPacketType::Subscribe => {
            info.qos = Some(1); // SUBSCRIBE always uses QoS 1
        }
        MqttPacketType::Pingreq | MqttPacketType::Pingresp => {
            // No variable header or payload
        }
        _ => {}
    }

    debug!("MQTT analysis result: {:?}", info);
    Some(info)
}

/// Decode MQTT variable-length encoding starting at `offset`.
/// Returns (decoded_length, bytes_consumed).
fn decode_remaining_length(payload: &[u8], offset: usize) -> Option<(usize, usize)> {
    let mut multiplier: usize = 1;
    let mut value: usize = 0;

    for i in 0..4 {
        let idx = offset + i;
        if idx >= payload.len() {
            return None;
        }
        let byte = payload[idx] as usize;
        value += (byte & 0x7F) * multiplier;
        multiplier *= 128;
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None // More than 4 bytes is invalid
}

/// Check if payload contains "MQTT" or "MQIsdp" protocol name in a CONNECT packet.
fn has_mqtt_protocol_name(payload: &[u8]) -> bool {
    if payload.len() < 8 {
        return false;
    }

    let (_, header_len) = decode_remaining_length(payload, 1).unwrap_or((0, 1));
    let var_start = 1 + header_len;

    // Protocol name is a length-prefixed string
    matches!(
        read_mqtt_string(payload, var_start),
        Some((b"MQTT" | b"MQIsdp", _))
    )
}

/// Read an MQTT UTF-8 encoded string at `offset`: a 2-byte big-endian length
/// prefix followed by that many bytes. Returns the bytes and the offset just
/// past them, or `None` if the prefix or the body is cut off.
fn read_mqtt_string(payload: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    let len_bytes = payload.get(offset..offset + 2)?;
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let start = offset + 2;
    let end = start + len;
    Some((payload.get(start..end)?, end))
}

/// Like [`read_mqtt_string`], but only accepts non-empty valid UTF-8 and
/// returns an owned `String`.
fn read_mqtt_str(payload: &[u8], offset: usize) -> Option<(String, usize)> {
    let (bytes, end) = read_mqtt_string(payload, offset)?;
    let s = std::str::from_utf8(bytes).ok()?;
    (!s.is_empty()).then(|| (s.to_string(), end))
}

/// Parse a CONNECT packet to extract version, client ID.
fn parse_connect(payload: &[u8], var_start: usize, info: &mut MqttInfo) {
    // Protocol Name (length-prefixed string)
    let Some((_, after_name)) = read_mqtt_string(payload, var_start) else {
        return;
    };

    // Protocol Level byte
    if after_name >= payload.len() {
        return;
    }
    let level = payload[after_name];
    info.version = match level {
        3 => Some(MqttVersion::V31),
        4 => Some(MqttVersion::V311),
        5 => Some(MqttVersion::V50),
        _ => None,
    };

    // Connect Flags (1 byte: bit 7 = username, bit 6 = password) + Keep Alive (2 bytes).
    // Record only whether credential flags were set; never read or store credentials.
    if let Some(&connect_flags) = payload.get(after_name + 1)
        && (connect_flags & 0xC0) != 0
    {
        info.has_credentials = true;
    }
    let payload_start = after_name + 4; // level(1) + flags(1) + keepalive(2)

    // For MQTT v5, skip properties length
    let payload_start = if level == 5 {
        skip_mqtt5_properties(payload, payload_start)
    } else {
        payload_start
    };

    // Client ID (length-prefixed string)
    if let Some((client_id, _)) = read_mqtt_str(payload, payload_start) {
        info.client_id = Some(client_id);
    }
}

/// Parse the topic from a PUBLISH packet.
fn parse_publish_topic(payload: &[u8], var_start: usize, info: &mut MqttInfo) {
    if let Some((topic, _)) = read_mqtt_str(payload, var_start) {
        info.topic = Some(topic);
    }
}

/// Skip MQTT v5 properties section, returning the new offset.
fn skip_mqtt5_properties(payload: &[u8], offset: usize) -> usize {
    if let Some((prop_len, consumed)) = decode_remaining_length(payload, offset) {
        offset + consumed + prop_len
    } else {
        offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: build a CONNECT packet.
    fn build_connect(protocol_name: &[u8], level: u8, client_id: &str) -> Vec<u8> {
        let name_len = protocol_name.len();
        // variable header: name_len(2) + name + level(1) + flags(1) + keepalive(2) + client_id_len(2) + client_id
        let var_len = 2 + name_len + 1 + 1 + 2 + 2 + client_id.len();

        let mut pkt = Vec::new();
        pkt.push(0x10); // CONNECT type (1 << 4)
        // Remaining length (simple single-byte for test payloads < 128)
        pkt.push(var_len as u8);
        // Protocol name
        pkt.extend_from_slice(&(name_len as u16).to_be_bytes());
        pkt.extend_from_slice(protocol_name);
        // Protocol level
        pkt.push(level);
        // Connect flags (clean session)
        pkt.push(0x02);
        // Keep alive
        pkt.extend_from_slice(&60u16.to_be_bytes());
        // Client ID
        pkt.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
        pkt.extend_from_slice(client_id.as_bytes());
        pkt
    }

    /// Helper: build a PUBLISH packet.
    fn build_publish(topic: &str, qos: u8, payload_data: &[u8]) -> Vec<u8> {
        let flags = (qos & 0x03) << 1;
        let packet_id_len = if qos > 0 { 2 } else { 0 };
        let var_len = 2 + topic.len() + packet_id_len + payload_data.len();

        let mut pkt = Vec::new();
        pkt.push(0x30 | flags); // PUBLISH type (3 << 4) | flags
        pkt.push(var_len as u8);
        // Topic
        pkt.extend_from_slice(&(topic.len() as u16).to_be_bytes());
        pkt.extend_from_slice(topic.as_bytes());
        // Packet ID (for QoS > 0)
        if qos > 0 {
            pkt.extend_from_slice(&1u16.to_be_bytes());
        }
        pkt.extend_from_slice(payload_data);
        pkt
    }

    #[test]
    fn test_empty_payload_safe() {
        // This simulates a potential DoS attack with an empty packet
        // Should return None, not panic
        assert!(analyze_mqtt(&[]).is_none());
    }

    #[test]
    fn test_connect_v311() {
        let pkt = build_connect(b"MQTT", 4, "my-client");
        assert!(is_mqtt_packet(&pkt));

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Connect);
        assert_eq!(info.version, Some(MqttVersion::V311));
        assert_eq!(info.client_id.as_deref(), Some("my-client"));
        assert!(!info.has_credentials);

        // Set username + password bits (0xC0) in Connect Flags byte.
        let mut cred_pkt = pkt;
        cred_pkt[9] |= 0xC0;
        assert!(analyze_mqtt(&cred_pkt).unwrap().has_credentials);
    }

    #[test]
    fn test_connect_v31_mqisdp() {
        let pkt = build_connect(b"MQIsdp", 3, "old-device");
        assert!(is_mqtt_packet(&pkt));

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Connect);
        assert_eq!(info.version, Some(MqttVersion::V31));
        assert_eq!(info.client_id.as_deref(), Some("old-device"));
    }

    #[test]
    fn test_connect_v50() {
        // Build a v5 CONNECT with properties length = 0
        let mut pkt = Vec::new();
        pkt.push(0x10); // CONNECT
        // We'll fill remaining length at the end
        let var_header_start = pkt.len();
        pkt.push(0); // placeholder

        // Protocol name
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(b"MQTT");
        // Level 5
        pkt.push(5);
        // Flags
        pkt.push(0x02);
        // Keep alive
        pkt.extend_from_slice(&60u16.to_be_bytes());
        // Properties length = 0
        pkt.push(0);
        // Client ID
        let client = "v5-client";
        pkt.extend_from_slice(&(client.len() as u16).to_be_bytes());
        pkt.extend_from_slice(client.as_bytes());

        // Fix remaining length
        pkt[var_header_start] = (pkt.len() - var_header_start - 1) as u8;

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.version, Some(MqttVersion::V50));
        assert_eq!(info.client_id.as_deref(), Some("v5-client"));
    }

    #[test]
    fn test_connack() {
        // CONNACK: type 2, remaining length 2, session present=0, return code=0
        // Not detected by is_mqtt_packet (only CONNECT has strong signature),
        // but analyze_mqtt still parses it (used via port-based detection path)
        let pkt = vec![0x20, 0x02, 0x00, 0x00];
        assert!(!is_mqtt_packet(&pkt));

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Connack);
    }

    #[test]
    fn test_publish_qos0() {
        let pkt = build_publish("home/temp", 0, b"22.5");

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Publish);
        assert_eq!(info.topic.as_deref(), Some("home/temp"));
        assert_eq!(info.qos, Some(0));
    }

    #[test]
    fn test_publish_qos1() {
        let pkt = build_publish("sensors/humidity", 1, b"65");

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Publish);
        assert_eq!(info.topic.as_deref(), Some("sensors/humidity"));
        assert_eq!(info.qos, Some(1));
    }

    #[test]
    fn test_subscribe() {
        // SUBSCRIBE: type 8, flags 0x02, packet id, topic filter
        let topic = "home/#";
        let var_len = 2 + 2 + topic.len() + 1; // packet_id + topic_len + topic + qos
        let mut pkt = vec![0x82, var_len as u8];
        pkt.extend_from_slice(&1u16.to_be_bytes()); // packet ID
        pkt.extend_from_slice(&(topic.len() as u16).to_be_bytes());
        pkt.extend_from_slice(topic.as_bytes());
        pkt.push(0x01); // QoS 1

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Subscribe);
        assert_eq!(info.qos, Some(1));
    }

    #[test]
    fn test_pingreq() {
        let pkt = vec![0xC0, 0x00];
        assert!(!is_mqtt_packet(&pkt));

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Pingreq);
    }

    #[test]
    fn test_pingresp() {
        let pkt = vec![0xD0, 0x00];
        assert!(!is_mqtt_packet(&pkt));

        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Pingresp);
    }

    #[test]
    fn test_disconnect() {
        let pkt = vec![0xE0, 0x00];
        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Disconnect);
    }

    #[test]
    fn test_invalid_type() {
        // Type 0 is reserved/invalid
        let pkt = vec![0x00, 0x00];
        assert!(!is_mqtt_packet(&pkt));
        assert!(analyze_mqtt(&pkt).is_none());
    }

    #[test]
    fn test_type_15_auth() {
        // Type 15 is AUTH in MQTT 5. Not signature-detected (only CONNECT
        // is), but the port-based path must classify it.
        let pkt = vec![0xF0, 0x00];
        assert!(!is_mqtt_packet(&pkt));
        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Auth);
    }

    #[test]
    fn test_qos2_flow_packets() {
        // PUBREC / PUBREL / PUBCOMP make up the QoS 2 delivery flow;
        // PUBREL carries the reserved flags 0x02 (MQTT spec §2.1.2).
        let pubrec = vec![0x50, 0x02, 0x00, 0x01];
        assert_eq!(
            analyze_mqtt(&pubrec).unwrap().packet_type,
            MqttPacketType::Pubrec
        );

        let pubrel = vec![0x62, 0x02, 0x00, 0x01];
        assert_eq!(
            analyze_mqtt(&pubrel).unwrap().packet_type,
            MqttPacketType::Pubrel
        );

        let pubcomp = vec![0x70, 0x02, 0x00, 0x01];
        assert_eq!(
            analyze_mqtt(&pubcomp).unwrap().packet_type,
            MqttPacketType::Pubcomp
        );
    }

    #[test]
    fn test_too_short() {
        assert!(!is_mqtt_packet(&[]));
        assert!(!is_mqtt_packet(&[0x10]));
        assert!(analyze_mqtt(&[]).is_none());
    }

    #[test]
    fn test_connect_without_mqtt_name_rejected() {
        // CONNECT type but garbage protocol name
        let pkt = vec![0x10, 0x08, 0x00, 0x04, b'X', b'Y', b'Z', b'W', 4, 0];
        assert!(!is_mqtt_packet(&pkt));
    }

    #[test]
    fn test_non_connect_not_detected_by_signature() {
        // Non-CONNECT packets are not detected by is_mqtt_packet (signature-based).
        // They are only detected via port 1883 matching in the caller.
        let pkt = vec![0x20, 0x02, 0x00, 0x00]; // CONNACK
        assert!(!is_mqtt_packet(&pkt));
    }

    #[test]
    fn test_multibyte_remaining_length() {
        // Non-CONNECT with multi-byte length should NOT be detected by signature
        let mut pkt = vec![0x30, 0xC8, 0x01, 0x00, 0x01, b't']; // PUBLISH with 200-byte remaining
        pkt.extend(vec![0; 197]);
        assert!(!is_mqtt_packet(&pkt));

        // Multi-byte remaining length decoding is still exercised via analyze_mqtt
        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Publish);
        assert_eq!(info.topic.as_deref(), Some("t"));
    }

    #[test]
    fn test_middle_of_large_publish_is_not_a_packet() {
        // Segments that continue a large message. Each starts with two bytes
        // that decode as a fixed header.
        for start in [
            b"\x10\x7f".as_slice(), // CONNECT
            b"\x20\x02",            // CONNACK
            b"\x32\x30",            // PUBLISH
            b"\x40\x02",            // PUBACK
            b"\x62\x02",            // PUBREL
            b"\x82\xff\x7f",        // SUBSCRIBE
            b"\xa2\x08",            // UNSUBSCRIBE
            b"\xc0\x00",            // PINGREQ
            b"\xe0\xff\xff\x7f",    // DISCONNECT
            b"\xf0\x00",            // AUTH
            b"0.5, \"unit\": ",     // JSON text
        ] {
            let mut segment = start.to_vec();
            segment.extend((0..1400u32).map(|i| (i * 7 + 3) as u8));
            assert!(analyze_mqtt(&segment).is_none(), "{start:02x?}");
        }

        // Bytes that a fixed header cannot have.
        for segment in [
            [0x36, 0x05, 0x00, 0x01, b't', 0x00, 0x01].as_slice(), // PUBLISH with QoS 3
            &[0x30, 0x05, 0x00, 0x03, b'a', b'/', b'#'],           // wildcard in a topic name
            &[0x30, 0x04, 0x00, 0x09, b'a', b'b'],                 // topic longer than the packet
            &[0x21, 0x02, 0x00, 0x00],                             // reserved flags
            &[0xC0, 0x02, 0x00, 0x00],                             // PINGREQ with a body
            &[0x10, 0x08, 0x00, 0x04, b'X', b'Y', b'Z', b'W', 4, 0],
        ] {
            assert!(analyze_mqtt(segment).is_none(), "{segment:02x?}");
        }
    }

    #[test]
    fn test_first_segment_of_large_publish() {
        let mut pkt = vec![0x32, 0x80, 0x80, 0x10, 0x00, 0x08];
        pkt.extend_from_slice(b"home/cam\x00\x01");
        pkt.extend([0xFF; 1400]);
        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.topic.as_deref(), Some("home/cam"));
        assert_eq!(info.qos, Some(1));

        // The fixed header alone, with the rest in the next segment.
        let info = analyze_mqtt(&pkt[..4]).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Publish);
        assert_eq!(info.topic, None);
    }

    #[test]
    fn test_packet_sent_in_small_writes() {
        let subscribe = [0x82, 0x09, 0, 1, 0, 4, b'a', b'/', 0xC3, 0xA9, 1];
        let subscribe_v5 = [0x82, 0x08, 0, 1, 0, 0, 2, b'a', b'b', 1];
        let unsubscribe_v5 = [0xA2, 0x0B, 0, 1, 4, 0x26, 0, 0, 0, 0, 2, b'a', b'b'];
        for (packet, packet_type) in [
            (build_connect(b"MQTT", 4, "c"), MqttPacketType::Connect),
            (build_connect(b"MQIsdp", 3, "c"), MqttPacketType::Connect),
            (build_publish("home/é", 1, b"65"), MqttPacketType::Publish),
            (subscribe.to_vec(), MqttPacketType::Subscribe),
            (subscribe_v5.to_vec(), MqttPacketType::Subscribe),
            (unsubscribe_v5.to_vec(), MqttPacketType::Unsubscribe),
        ] {
            for end in 2..=packet.len() {
                let info = analyze_mqtt(&packet[..end]).unwrap();
                assert_eq!(info.packet_type, packet_type, "{packet_type} cut at {end}");
            }
        }
    }

    #[test]
    fn test_connect_followed_by_other_bytes() {
        let mut pkt = build_connect(b"MQTT", 4, "my-client");
        pkt.push(0x00);
        assert!(is_mqtt_packet(&pkt));
        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.client_id.as_deref(), Some("my-client"));
    }

    #[test]
    fn test_long_auth_and_v31_resend() {
        // AUTH with 3 KB of authentication data, as Kerberos sends.
        let mut auth = vec![0xF0, 0x80, 0x18, 0x18];
        auth.extend([0xAB; 3071]);
        assert_eq!(
            analyze_mqtt(&auth).unwrap().packet_type,
            MqttPacketType::Auth
        );

        // PUBREL with the DUP flag of MQTT 3.1.
        assert_eq!(
            analyze_mqtt(&[0x6A, 0x02, 0x00, 0x01]).unwrap().packet_type,
            MqttPacketType::Pubrel
        );
    }

    #[test]
    fn test_several_packets_in_one_segment() {
        let mut segment = vec![0x40, 0x02, 0x00, 0x01]; // PUBACK
        segment.extend(build_publish("home/temp", 0, b"22.5"));
        segment.extend([0xD0, 0x00]); // PINGRESP
        let complete = segment.len();
        segment.extend(build_publish("home/humidity", 1, b"65"));

        // The segment may end anywhere in the last packet.
        for end in complete..=segment.len() {
            let info = analyze_mqtt(&segment[..end]).unwrap();
            assert_eq!(info.packet_type, MqttPacketType::Puback, "end {end}");
        }

        segment[complete] = 0x00;
        assert!(analyze_mqtt(&segment).is_none());
    }

    #[test]
    fn test_v5_packets_with_properties() {
        for (packet, packet_type) in [
            // Topic alias instead of a topic name.
            (
                [0x30, 0x07, 0x00, 0x00, 0x03, 0x23, 0x00, 0x01, b'x'].as_slice(),
                MqttPacketType::Publish,
            ),
            // Subscription identifier before the topic filter.
            (
                &[
                    0x82, 0x09, 0x00, 0x01, 0x02, 0x0B, 0x01, 0x00, 0x01, b'#', 0x00,
                ],
                MqttPacketType::Subscribe,
            ),
            // Reason code and an empty property list.
            (&[0xE0, 0x02, 0x04, 0x00], MqttPacketType::Disconnect),
        ] {
            assert_eq!(analyze_mqtt(packet).unwrap().packet_type, packet_type);
        }
    }

    #[test]
    fn test_invalid_remaining_length() {
        // All continuation bits set (> 4 bytes): invalid
        let pkt = vec![0x20, 0x80, 0x80, 0x80, 0x80, 0x01];
        assert!(!is_mqtt_packet(&pkt));
    }

    #[test]
    fn test_connect_empty_client_id() {
        let pkt = build_connect(b"MQTT", 4, "");
        let info = analyze_mqtt(&pkt).unwrap();
        assert_eq!(info.packet_type, MqttPacketType::Connect);
        assert_eq!(info.client_id, None); // empty string stored as None
    }

    #[test]
    fn test_http_not_mqtt() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!is_mqtt_packet(payload));
    }

    #[test]
    fn test_binary_data_not_false_positive_mqtt() {
        // Bytes resembling MQTT PINGREQ from random BitTorrent file transfer data
        assert!(!is_mqtt_packet(&[0xC0, 0x00]));
        assert!(!is_mqtt_packet(&[0xC0, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]));

        // Bytes resembling MQTT UNSUBSCRIBE
        assert!(!is_mqtt_packet(&[0xA2, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00]));

        // Bytes resembling MQTT PUBLISH
        assert!(!is_mqtt_packet(&[
            0x30, 0x0A, 0x00, 0x04, b't', b'e', b's', b't'
        ]));

        // Bytes resembling MQTT DISCONNECT
        assert!(!is_mqtt_packet(&[0xE0, 0x00]));
    }
}
