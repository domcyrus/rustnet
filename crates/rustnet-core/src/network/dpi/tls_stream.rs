//! Bounded TCP reassembly for incomplete TLS hellos. Only a recognizable
//! handshake record opens a window. Never put the bytes into flow snapshots.

use super::{
    DpiResult,
    tls_common::{self, TlsParseOptions},
};
use crate::network::parser::ParsedPacket;
use crate::network::types::{ApplicationProtocol, CryptoFrameReassembler, HttpsInfo, TlsInfo};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

// Up to 8 MiB of stream data per capture, plus bounded range metadata.
const MAX_STREAMS: usize = 128;
const TTL: Duration = Duration::from_secs(5);
const MAX_RECORDS: usize = 16;
const MIN_HELLO_SIZE: usize = 4 + 38;
const WINDOW: usize = CryptoFrameReassembler::MAX_BUFFER_SIZE;

type Stream = (SocketAddr, SocketAddr, Option<u16>);

// Both directions use the same bit so SYN and RST can invalidate the reverse
// stream too. Collisions only cause an extra lookup under the lock.
fn port_bit(a: u16, b: u16) -> usize {
    1usize.wrapping_shl(u32::from(a ^ b))
}

enum Fragments {
    InOrder(Vec<u8>),
    Sparse(Box<CryptoFrameReassembler>),
}

impl Fragments {
    fn new(payload: &[u8], record_end: usize) -> Self {
        // Reserve room for the common second segment, but don't let a tiny
        // prefix with a large declared length force a large allocation.
        let hint = record_end.min(payload.len() * 2).min(4096);
        let mut bytes = Vec::with_capacity(payload.len().max(hint));
        bytes.extend_from_slice(payload);
        Self::InOrder(bytes)
    }

    fn append(&mut self, offset: usize, data: &[u8]) -> Option<&[u8]> {
        if let Self::InOrder(bytes) = self
            && offset > bytes.len()
        {
            // Only a gap needs a range map. Move the prefix into it once.
            let sparse = CryptoFrameReassembler::from_prefix(std::mem::take(bytes));
            *self = Self::Sparse(Box::new(sparse));
        }
        match self {
            Self::InOrder(bytes) => {
                // Retransmissions keep the first observed bytes.
                let overlap = (bytes.len() - offset).min(data.len());
                let tail = &data[overlap..];
                if bytes.capacity() > WINDOW / 2 && bytes.len() + tail.len() > bytes.capacity() {
                    bytes.reserve_exact(WINDOW - bytes.len());
                }
                bytes.extend_from_slice(tail);
                Some(bytes)
            }
            Self::Sparse(sparse) => {
                sparse.add_fragment_slice(offset as u64, data).ok()?;
                Some(sparse.contiguous_prefix())
            }
        }
    }
}

struct Pending {
    start: u32,
    created: Instant,
    fragments: Fragments,
    // Bound repeated scans, including overlapping segments and retransmits.
    remaining: u8,
}

#[derive(Default)]
struct State {
    ports: usize,
    streams: HashMap<Stream, Pending>,
    last_sweep: Option<Instant>,
    // Reused only for a pair that completes a single record immediately.
    scratch: Vec<u8>,
}

/// Only defer a known ClientHello or ServerHello that fits its first record.
/// Short headers and multi-record messages still use ordinary inspection.
pub(crate) fn split_hello_len(payload: &[u8]) -> Option<usize> {
    let [22, 3, 0..=4, hi, lo, 1 | 2, a, b, c, ..] = payload else {
        return None;
    };
    let record = usize::from(u16::from_be_bytes([*hi, *lo]));
    let hello = 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize;
    (record <= 16384 && (MIN_HELLO_SIZE..=record).contains(&hello) && hello > payload.len() - 5)
        .then_some(hello)
}

fn tcp_payload<'a>(frame: &'a [u8], packet: &ParsedPacket) -> Option<&'a [u8]> {
    let end = frame.len().checked_sub(packet.tcp_trailer_len?)?;
    let start = end.checked_sub(packet.tcp_header?.payload_len as usize)?;
    Some(&frame[start..end])
}

fn stream(packet: &ParsedPacket) -> Stream {
    if packet.is_outgoing {
        (packet.local_addr, packet.remote_addr, packet.vlan_id)
    } else {
        (packet.remote_addr, packet.local_addr, packet.vlan_id)
    }
}

/// Shared by workers at ordered commit time. For single-parser use,
/// `PacketParser` already performs this step by default.
#[derive(Default)]
pub struct TlsHelloReassembler {
    active: AtomicBool,
    state: Mutex<State>,
}

/// Acquire after the commit ticket is granted. This guard never crosses
/// worker boundaries or waits for the next batch.
pub struct TlsHelloBatch<'a> {
    state: MutexGuard<'a, State>,
    active: &'a AtomicBool,
    now: Instant,
}

impl Drop for TlsHelloBatch<'_> {
    fn drop(&mut self) {
        self.active
            .store(!self.state.streams.is_empty(), Ordering::Relaxed);
    }
}

impl TlsHelloReassembler {
    /// Share a monotonic time and one lock for an ordered group of packets.
    pub fn batch(&self) -> TlsHelloBatch<'_> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if !state.streams.is_empty()
            && state
                .last_sweep
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
        {
            let mut mask = 0;
            state.streams.retain(|(src, dst, _), p| {
                if now.duration_since(p.created) >= TTL {
                    return false;
                }
                mask |= port_bit(src.port(), dst.port());
                true
            });
            state.ports = mask;
            state.last_sweep = Some(now);
        }
        TlsHelloBatch {
            state,
            active: &self.active,
            now,
        }
    }

    /// Feed a single frame, preserving provisional metadata without lookahead.
    pub fn observe(&self, frame: &[u8], packet: &mut ParsedPacket) {
        let Some(payload) = tcp_payload(frame, packet) else {
            return;
        };
        if !self.active.load(Ordering::Relaxed) && !needs_inspection(payload) {
            return;
        }
        self.batch().observe(frame, packet, None);
    }
}

// HTTPS DPI already decoded complete single-record hellos.
fn needs_inspection(payload: &[u8]) -> bool {
    if let [22, 3, _, hi, lo, 1 | 2, a, b, c, ..] = payload {
        let record = usize::from(u16::from_be_bytes([*hi, *lo]));
        let hello = 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize;
        return hello > record || hello > payload.len() - 5;
    }
    payload.first() == Some(&22)
}

impl TlsHelloBatch<'_> {
    /// Returns true if the next packet's TLS inspection is also complete.
    /// The caller still commits both packets separately in capture order.
    pub fn observe(
        &mut self,
        frame: &[u8],
        packet: &mut ParsedPacket,
        next: Option<(&[u8], &mut ParsedPacket)>,
    ) -> bool {
        let (Some(tcp), Some(payload)) = (packet.tcp_header, tcp_payload(frame, packet)) else {
            return false;
        };
        let state = &mut *self.state;
        let bit = port_bit(packet.local_addr.port(), packet.remote_addr.port());
        let matched = state.ports & bit != 0;
        if !matched && !needs_inspection(payload) {
            return false;
        }
        if payload.is_empty() && !tcp.flags.syn && !tcp.flags.rst && !tcp.flags.fin {
            return false;
        }
        let key = stream(packet);
        if std::mem::take(&mut packet.tls_hello_deferred) {
            if !matched
                && let Some((data, following)) = next
                && let Some(result) = state.decode_pair(payload, packet, data, following)
            {
                following.dpi_result = Some(result);
                following.tls_hello_deferred = false;
                return true;
            }
            // A gap, batch boundary or existing window must never cost us
            // provisional metadata if no further packets arrive.
            packet.dpi_result = super::analyze_tcp_packet(
                payload,
                packet.local_addr.port(),
                packet.remote_addr.port(),
                packet.is_outgoing,
            );
        }
        if tcp.flags.syn || tcp.flags.rst {
            state.streams.remove(&key);
            if !tcp.flags.ack || tcp.flags.rst {
                state.streams.remove(&(key.1, key.0, key.2));
            }
        }
        if !payload.is_empty() && !tcp.flags.rst {
            let seq = tcp.seq.wrapping_add(u32::from(tcp.flags.syn));
            state.inspect(key, seq, payload, self.now, &mut packet.dpi_result);
        }
        if tcp.flags.fin {
            state.streams.remove(&key);
        }
        if state.streams.is_empty() {
            state.ports = 0;
        }
        false
    }
}

impl State {
    // A contiguous pair can bypass both the range map and provisional decode.
    // Keep all connection lifecycle events on the ordinary path.
    fn decode_pair(
        &mut self,
        payload: &[u8],
        packet: &ParsedPacket,
        data: &[u8],
        following: &ParsedPacket,
    ) -> Option<DpiResult> {
        let first = packet.tcp_header?;
        let second = following.tcp_header?;
        if first.flags.syn || first.flags.rst || first.flags.fin {
            return None;
        }
        if second.flags.syn || second.flags.rst || second.flags.fin {
            return None;
        }
        if second.seq != first.seq.wrapping_add(first.payload_len)
            || stream(following) != stream(packet)
        {
            return None;
        }
        let len = split_hello_len(payload)?;
        let prefix = &payload[5..];
        let rest = tcp_payload(data, following)?.get(..len - prefix.len())?;
        self.scratch.clear();
        self.scratch.reserve(len);
        self.scratch.extend_from_slice(prefix);
        self.scratch.extend_from_slice(rest);
        let result = decode(&self.scratch);
        self.scratch.clear();
        result
    }

    fn inspect(
        &mut self,
        key: Stream,
        seq: u32,
        payload: &[u8],
        now: Instant,
        result: &mut Option<DpiResult>,
    ) {
        if let Some(pending) = self.streams.get_mut(&key) {
            // TCP sequence numbers wrap. A delayed segment may start before
            // this hello and still carry new bytes inside the window.
            let delta = seq.wrapping_sub(pending.start) as i32;
            if delta < WINDOW as i32
                && pending.remaining > 0
                && now.duration_since(pending.created) < TTL
            {
                let (offset, bytes) = if delta < 0 {
                    let skip = delta.unsigned_abs() as usize;
                    if skip >= payload.len() {
                        return;
                    }
                    (0, &payload[skip..])
                } else {
                    (delta as usize, payload)
                };
                pending.remaining -= 1;
                let data = &bytes[..bytes.len().min(WINDOW - offset)];
                if let Some(prefix) = pending.fragments.append(offset, data) {
                    match scan(prefix) {
                        // A new hello beyond a gap needs its own window. Keep
                        // buffering later records if this hello spans them.
                        Hello::More {
                            record_end,
                            continues: false,
                        } if offset >= record_end
                            && payload.first() == Some(&22)
                            && !matches!(scan(payload), Hello::Invalid) => {}
                        Hello::More { record_end, .. } if prefix.len() < WINDOW => {
                            // Suppress signatures inside the unfinished record only.
                            // A gap may be followed by a separate alert or hello.
                            if offset != 0 && offset < record_end {
                                *result = None;
                            }
                            return;
                        }
                        Hello::Complete(bytes) => {
                            *result = decode(&bytes);
                            self.streams.remove(&key);
                            return;
                        }
                        _ => {}
                    }
                }
            }
            self.streams.remove(&key);
        }

        if payload.first() != Some(&22) {
            return;
        }
        match scan(payload) {
            Hello::More { record_end, .. }
                if payload.len() < WINDOW && self.streams.len() < MAX_STREAMS =>
            {
                self.ports |= port_bit(key.0.port(), key.1.port());
                self.streams.insert(
                    key,
                    Pending {
                        start: seq,
                        created: now,
                        remaining: 127,
                        fragments: Fragments::new(payload, record_end),
                    },
                );
            }
            // Ordinary single-record hellos were already parsed by HTTPS DPI.
            Hello::Complete(Cow::Owned(bytes)) => *result = decode(&bytes),
            _ => {}
        }
    }
}

fn decode(bytes: &[u8]) -> Option<DpiResult> {
    let mut info = TlsInfo::new();
    tls_common::parse_handshake(bytes, &mut info, TlsParseOptions::tcp()).then_some(DpiResult {
        application: ApplicationProtocol::Https(HttpsInfo {
            tls_info: Some(info),
        }),
    })
}

enum Hello<'a> {
    More {
        /// Exclusive end of the current record (or its incomplete header).
        record_end: usize,
        /// The handshake length requires another record.
        continues: bool,
    },
    Invalid,
    Complete(Cow<'a, [u8]>),
}

// A TLS handshake may cross both TCP segments and TLS records. Strip only
// handshake record headers. Never include a following message or application data.
fn scan(mut data: &[u8]) -> Hello<'_> {
    let mut record_end = 0;
    let mut message = Cow::Borrowed(&[][..]);
    for _ in 0..MAX_RECORDS {
        if data.first().is_some_and(|&b| b != 22)
            || data.get(1).is_some_and(|&b| b != 3)
            || data.get(2).is_some_and(|&b| b > 4)
        {
            return Hello::Invalid;
        }
        if data.len() < 5 {
            return Hello::More {
                record_end: record_end + 5,
                continues: !message.is_empty(),
            };
        }
        let len = usize::from(u16::from_be_bytes([data[3], data[4]]));
        if !(1..=16384).contains(&len) {
            return Hello::Invalid;
        }
        record_end += 5 + len;
        data = &data[5..];
        let part = &data[..len.min(data.len())];
        if message.is_empty() {
            message = Cow::Borrowed(part);
        } else {
            message.to_mut().extend_from_slice(part);
        }
        if message.first().is_some_and(|&b| !matches!(b, 1 | 2)) {
            return Hello::Invalid;
        }
        let size = if message.len() >= 4 {
            let size = 4 + u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if !(MIN_HELLO_SIZE..=WINDOW).contains(&size) {
                return Hello::Invalid;
            }
            if message.len() >= size {
                return Hello::Complete(message);
            }
            size
        } else {
            // Even the handshake header can be split across records.
            MIN_HELLO_SIZE
        };
        if data.len() <= len {
            return Hello::More {
                record_end,
                continues: size - message.len() > len - part.len(),
            };
        }
        data = &data[len..];
    }
    Hello::Invalid
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::dpi::test_fixtures::{RFC9001_CLIENT_HELLO, build_server_hello, from_hex};
    use crate::network::parser::{PacketParser, ParserConfig};
    use crate::network::types::TlsVersion;

    fn record(hello: &[u8]) -> Vec<u8> {
        let mut wire = vec![22, 3, 3];
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(hello);
        wire
    }

    fn server() -> Vec<u8> {
        let mut ext = from_hex("002b00020304 00330024001d0020");
        ext.extend_from_slice(&[1; 32]);
        build_server_hello(&ext)
    }

    fn frame(offset: usize, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; 40];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&(40 + payload.len() as u16).to_be_bytes());
        frame[9] = 6;
        frame[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        frame[20..22].copy_from_slice(&8443u16.to_be_bytes());
        frame[22..24].copy_from_slice(&50000u16.to_be_bytes());
        // Wrap the sequence number within the handshake.
        let seq = (u32::MAX - 20).wrapping_add(offset as u32);
        frame[24..28].copy_from_slice(&seq.to_be_bytes());
        frame[32] = 0x50;
        frame[33] = 0x10;
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&[0; 6]); // padding outside the IP datagram
        frame
    }

    fn tls(packet: &ParsedPacket) -> Option<&TlsInfo> {
        packet.dpi_result.as_ref()?.application.tls_info()
    }

    #[test]
    fn adjacent_hellos_decode_once_and_reuse_scratch() {
        let parser = PacketParser::new()
            .with_linktype(101)
            .defer_tls_reassembly();
        let hellos = TlsHelloReassembler::default();
        for hello in [server(), from_hex(RFC9001_CLIENT_HELLO)] {
            let wire = record(&hello);
            let mut batch = hellos.batch();
            for cut in 9..wire.len() {
                let first = frame(0, &wire[..cut]);
                let last = frame(cut, &wire[cut..]);
                let mut a = parser.parse_packet(&first).unwrap();
                let mut b = parser.parse_packet(&last).unwrap();
                assert!(a.tls_hello_deferred && a.dpi_result.is_none());
                assert!(batch.observe(&first, &mut a, Some((&last, &mut b))));
                assert!(a.dpi_result.is_none());
                assert_eq!(tls(&b).unwrap().version, Some(TlsVersion::Tls13));
                assert!(batch.state.streams.is_empty());
                assert!(batch.state.scratch.is_empty());
                assert!(batch.state.scratch.capacity() >= hello.len());
            }
        }
    }

    #[test]
    fn unmatched_lookahead_preserves_prefix_and_cross_batch_completion() {
        let parser = PacketParser::new()
            .with_linktype(101)
            .defer_tls_reassembly();
        let wire = record(&from_hex(RFC9001_CLIENT_HELLO));
        let first = frame(0, &wire[..80]);
        let last = frame(80, &wire[80..]);
        for case in 0..5 {
            let hellos = TlsHelloReassembler::default();
            let mut a = parser.parse_packet(&first).unwrap();
            let mut b = parser.parse_packet(&last).unwrap();
            match case {
                0 => b.vlan_id = Some(1),
                1 => b.tcp_header.as_mut().unwrap().seq += 1,
                2 => b.tcp_header.as_mut().unwrap().flags.rst = true,
                3 => b.is_outgoing = !b.is_outgoing,
                _ => {}
            }
            let next = (case != 4).then_some((last.as_slice(), &mut b));
            assert!(!hellos.batch().observe(&first, &mut a, next));
            assert_eq!(tls(&a).unwrap().sni.as_deref(), Some("example.com"));
            let mut actual = parser.parse_packet(&last).unwrap();
            assert!(!hellos.batch().observe(&last, &mut actual, None));
            assert!(tls(&actual).unwrap().client_offered_tls13);
        }
    }

    #[test]
    fn in_order_reuses_storage_until_a_gap() {
        let mut parts = Fragments::new(&[1, 2, 3], 6);
        let first = parts.append(1, &[9, 9, 4]).unwrap();
        assert_eq!(first, [1, 2, 3, 4]);
        let ptr = first.as_ptr();
        assert_eq!(parts.append(4, &[5, 6]).unwrap().as_ptr(), ptr);
        assert!(matches!(parts, Fragments::InOrder(_)));
        assert_eq!(parts.append(8, &[9]).unwrap(), [1, 2, 3, 4, 5, 6]);
        assert!(matches!(parts, Fragments::Sparse(_)));
        parts.append(9, &[10]).unwrap();
        let joined = parts.append(6, &[7, 8, 0]).unwrap();
        assert_eq!(joined, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn colliding_ports_preserve_other_stream_and_unrelated_traffic_sweeps() {
        let parser = PacketParser::new()
            .with_linktype(101)
            .defer_tls_reassembly();
        let hellos = TlsHelloReassembler::default();
        let wire = record(&server());
        let first = frame(0, &wire[..20]);
        let last = frame(20, &wire[20..]);
        let ports = [40000, 40000 + usize::BITS as u16];
        for port in ports {
            let mut packet = parser.parse_packet(&first).unwrap();
            packet.local_addr.set_port(port);
            hellos.observe(&first, &mut packet);
        }
        for port in ports {
            let mut packet = parser.parse_packet(&last).unwrap();
            packet.local_addr.set_port(port);
            hellos.observe(&last, &mut packet);
            assert!(tls(&packet).unwrap().version_from_server);
        }
        assert!(!hellos.active.load(Ordering::Relaxed));

        let mut packet = parser.parse_packet(&first).unwrap();
        hellos.observe(&first, &mut packet);
        for pending in hellos.state.lock().unwrap().streams.values_mut() {
            pending.created -= TTL;
        }
        hellos.state.lock().unwrap().last_sweep = None;
        let ack = frame(0, &[]);
        let mut other = parser.parse_packet(&ack).unwrap();
        other.local_addr.set_port(12345);
        hellos.observe(&ack, &mut other);
        assert!(hellos.state.lock().unwrap().streams.is_empty());
        assert!(!hellos.active.load(Ordering::Relaxed));
    }

    #[test]
    fn split_server_hello_should_recover_the_same_selection() {
        let parser = PacketParser::new().with_linktype(101);
        let wire = record(&server());
        for cut in 1..wire.len() {
            parser.parse_packet(&frame(0, &wire[..cut])).unwrap();
            let second = parser.parse_packet(&frame(cut, &wire[cut..])).unwrap();
            let info = tls(&second).unwrap_or_else(|| panic!("missing hello at split {cut}"));
            assert!(info.version_from_server);
            assert_eq!(info.version, Some(TlsVersion::Tls13));
            assert_eq!(info.key_exchange_group, Some(29));
            assert_eq!(info.observed_forward_secrecy(), Some(true));
        }
    }

    #[test]
    fn split_x25519mlkem768_hellos_preserve_offer_and_selection() {
        use crate::network::dpi::test_fixtures::build_client_hello;

        // Pad the ClientHello so a 1460-byte TCP segment ends inside the share.
        let mut client = from_hex("00150100");
        client.extend_from_slice(&[0; 256]);
        client.extend_from_slice(&from_hex("003304c6 04c4 11ec04c0"));
        client.extend_from_slice(&[1; 1216]);
        client.extend_from_slice(&from_hex("002b0003020304"));

        let mut server = from_hex("002b00020304 00330464 11ec0460");
        server.extend_from_slice(&[1; 1120]);

        for (hello, selected) in [
            (build_client_hello(&client), false),
            (build_server_hello(&server), true),
        ] {
            let parser = PacketParser::new().with_linktype(101);
            let wire = record(&hello);
            for cut in 1..wire.len() {
                let first = parser.parse_packet(&frame(0, &wire[..cut])).unwrap();
                assert!(!tls(&first).is_some_and(|t| t.key_exchange_from_server));
                let second = parser.parse_packet(&frame(cut, &wire[cut..])).unwrap();
                let info = tls(&second).unwrap_or_else(|| panic!("missing hello at split {cut}"));
                assert_eq!(info.version, Some(TlsVersion::Tls13));
                assert_eq!(info.key_exchange_group, Some(0x11ec));
                assert!(info.key_exchange_from_key_share);
                assert_eq!(info.key_exchange_from_server, selected);
            }
        }
    }

    #[test]
    fn ordered_commit_handles_retransmission_gaps_and_separate_workers() {
        let workers = [0, 1].map(|_| {
            PacketParser::new()
                .with_linktype(101)
                .defer_tls_reassembly()
        });
        let hellos = TlsHelloReassembler::default();
        let wire = record(&from_hex(RFC9001_CLIENT_HELLO));
        for (worker, start, end) in [(0, 0, 14), (1, 0, 14), (1, 80, wire.len()), (0, 14, 80)] {
            let frame = frame(start, &wire[start..end]);
            let mut parsed = workers[worker].parse_packet(&frame).unwrap();
            hellos.observe(&frame, &mut parsed);
            if start == 14 {
                let info = tls(&parsed).unwrap();
                assert!(info.client_offered_tls13);
                assert_eq!(info.sni.as_deref(), Some("example.com"));
            } else {
                assert!(!tls(&parsed).is_some_and(|t| t.client_offered_tls13));
            }
        }
        assert!(hellos.state.lock().unwrap().streams.is_empty());
    }

    #[test]
    fn completed_client_hello_replaces_partial_metadata_in_flow() {
        use crate::network::merge::merge_tls_info;
        let parser = PacketParser::new().with_linktype(101);
        let mut wire = record(&from_hex(RFC9001_CLIENT_HELLO));
        wire[2] = 1;
        let cut = wire.windows(4).position(|w| w == b"alpn").unwrap() + 2;
        let mut merged = None;
        for (offset, bytes) in [(0, &wire[..cut]), (cut, &wire[cut..])] {
            let parsed = parser.parse_packet(&frame(offset, bytes)).unwrap();
            merge_tls_info(&mut merged, &tls(&parsed).cloned());
        }
        let info = merged.unwrap();
        assert_eq!(info.alpn, ["alpn"]);
        assert_eq!(info.version, Some(TlsVersion::Tls13));
        assert!(!info.version_from_server);
    }

    #[test]
    fn multiple_records_and_disabled_dpi() {
        let hello = server();
        let wire = [
            record(&hello[..2]),
            record(&hello[2..]),
            vec![23, 3, 3, 0, 1, 0],
        ]
        .concat();
        let parser = PacketParser::new().with_linktype(101);
        let packet = parser.parse_packet(&frame(0, &wire)).unwrap();
        assert_eq!(tls(&packet).unwrap().key_exchange_group, Some(29));

        let disabled =
            PacketParser::with_config(ParserConfig { enable_dpi: false }).with_linktype(101);
        let hellos = TlsHelloReassembler::default();
        for (start, bytes) in [(0, &wire[..10]), (10, &wire[10..])] {
            let data = frame(start, bytes);
            let mut packet = disabled.parse_packet(&data).unwrap();
            hellos.observe(&data, &mut packet);
            assert!(packet.dpi_result.is_none());
        }
        assert!(hellos.state.lock().unwrap().streams.is_empty());
    }

    #[test]
    fn bounded_state_expires_and_resets_on_tuple_reuse() {
        let parser = PacketParser::new()
            .with_linktype(101)
            .defer_tls_reassembly();
        let hellos = TlsHelloReassembler::default();
        let wire = record(&server());
        let data = frame(0, &wire[..50]);
        let mut parsed = parser.parse_packet(&data).unwrap();
        for port in 1..=MAX_STREAMS + 1 {
            parsed.local_addr.set_port(port as u16);
            hellos.observe(&data, &mut parsed);
        }
        {
            let mut state = hellos.state.lock().unwrap();
            assert_eq!(state.streams.len(), MAX_STREAMS);
            for p in state.streams.values_mut() {
                p.created -= TTL;
            }
            state.last_sweep = None;
        }
        hellos.observe(&data, &mut parsed);
        assert_eq!(hellos.state.lock().unwrap().streams.len(), 1);
        let mut reset = frame(0, &[]);
        reset[33] = 2;
        let mut syn = parser.parse_packet(&reset).unwrap();
        syn.local_addr = parsed.local_addr;
        hellos.observe(&reset, &mut syn);
        assert!(hellos.state.lock().unwrap().streams.is_empty());
    }

    #[test]
    fn capture_gap_preserves_subsequent_fatal_alert() {
        let parser = PacketParser::new().with_linktype(101);
        let mut hello = build_server_hello(&from_hex("00170000"));
        hello[39..41].copy_from_slice(&0xc02fu16.to_be_bytes());
        let wire = record(&hello);
        let alert = from_hex("15030300020228");
        let f = frame(wire.len(), &alert);
        assert!(
            tls(&parser.parse_packet(&f).unwrap())
                .unwrap()
                .alert
                .is_some()
        );
        let _ = parser.parse_packet(&frame(0, &wire[..14])).unwrap();
        let after = parser.parse_packet(&f).unwrap();
        assert!(
            tls(&after).is_some_and(|t| t.alert.is_some()),
            "lost complete fatal alert after a missing segment"
        );
    }

    #[test]
    fn server_alpn_wins_in_both_capture_orders() {
        use crate::network::dpi::test_fixtures::build_client_hello;
        use crate::network::merge::merge_tls_info;
        let mut hello = build_server_hello(&from_hex("001000050003026832"));
        hello[39..41].copy_from_slice(&0xc02fu16.to_be_bytes());
        let mut offer = build_client_hello(&from_hex("0010000e000c02683208687474702f312e31"));
        offer[41..43].copy_from_slice(&0xc02fu16.to_be_bytes());
        let parser = PacketParser::new().with_linktype(101);
        let server = tls(&parser.parse_packet(&frame(0, &record(&hello))).unwrap()).cloned();
        let client = tls(&parser.parse_packet(&frame(0, &record(&offer))).unwrap()).cloned();
        assert_eq!(client.as_ref().unwrap().alpn, ["h2", "http/1.1"]);
        for (mut initial, later) in [(server.clone(), &client), (client.clone(), &server)] {
            merge_tls_info(&mut initial, later);
            assert_eq!(initial.unwrap().alpn, ["h2"]);
        }
    }

    fn retry_record() -> Vec<u8> {
        let mut hrr = build_server_hello(&from_hex("002b00020304 00330002001d"));
        hrr[6..38].copy_from_slice(&from_hex(
            "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
        ));
        record(&hrr)
    }

    #[test]
    fn gap_in_retry_request_preserves_final_server_hello() {
        let parser = PacketParser::new().with_linktype(101);
        let wire = retry_record();
        parser.parse_packet(&frame(0, &wire[..45])).unwrap();
        let hello = frame(wire.len(), &record(&server()));
        let control = PacketParser::new()
            .with_linktype(101)
            .parse_packet(&hello)
            .unwrap();
        assert!(tls(&control).unwrap().key_exchange_from_server);
        let parsed = parser.parse_packet(&hello).unwrap();
        assert!(
            tls(&parsed).is_some_and(|t| t.key_exchange_from_server),
            "lost final ServerHello"
        );
    }

    #[test]
    fn split_server_hello_after_gap_in_retry_request() {
        let retry = retry_record();
        let hello = record(&server());
        for cut in 1..hello.len() {
            let parser = PacketParser::new().with_linktype(101);
            parser.parse_packet(&frame(0, &retry[..45])).unwrap();
            parser
                .parse_packet(&frame(retry.len(), &hello[..cut]))
                .unwrap();
            let last = parser
                .parse_packet(&frame(retry.len() + cut, &hello[cut..]))
                .unwrap();
            assert_eq!(
                tls(&last).and_then(|t| t.key_exchange_group),
                Some(29),
                "split at {cut}"
            );
        }
    }

    #[test]
    fn out_of_order_continuation_record_keeps_first_record() {
        let hello = server();
        for (cut, gap) in [(2, 6), (50, 20)] {
            let parser = PacketParser::new().with_linktype(101);
            let first = record(&hello[..cut]);
            let second = record(&hello[cut..]);
            parser.parse_packet(&frame(0, &first[..gap])).unwrap();
            parser
                .parse_packet(&frame(first.len(), &second[..1]))
                .unwrap();
            parser
                .parse_packet(&frame(first.len() + 1, &second[1..]))
                .unwrap();
            let last = parser.parse_packet(&frame(gap, &first[gap..])).unwrap();
            assert_eq!(tls(&last).and_then(|t| t.key_exchange_group), Some(29));
        }
    }

    #[test]
    fn partial_continuation_header_preserves_pending_hello() {
        let hello = server();
        let first = record(&hello[..20]);
        let second = record(&hello[20..50]);
        let third = record(&hello[50..]);
        let third_start = first.len() + second.len();
        let wire = [first.as_slice(), second.as_slice(), third.as_slice()].concat();

        // Leave the second header incomplete until the entire third record arrives.
        for second_cut in 1..5 {
            for third_cut in 1..=5 {
                let parser = PacketParser::new().with_linktype(101);
                let gap = first.len() + second_cut;
                for (offset, bytes) in [
                    (0, &wire[..gap]),
                    (third_start, &third[..third_cut]),
                    (third_start + third_cut, &third[third_cut..]),
                ] {
                    parser.parse_packet(&frame(offset, bytes)).unwrap();
                }
                let last = parser
                    .parse_packet(&frame(gap, &wire[gap..third_start]))
                    .unwrap();
                assert!(
                    tls(&last).is_some_and(
                        |t| t.key_exchange_from_server && t.key_exchange_group == Some(29)
                    ),
                    "lost ServerHello at header splits {second_cut} and {third_cut}"
                );
            }
        }
    }

    #[test]
    fn delayed_retry_duplicate_keeps_pending_server_hello() {
        let parser = PacketParser::new().with_linktype(101);
        let retry = retry_record();
        let hello = record(&server());
        parser.parse_packet(&frame(0, &retry)).unwrap();
        parser
            .parse_packet(&frame(retry.len(), &hello[..30]))
            .unwrap();
        parser.parse_packet(&frame(0, &retry)).unwrap();
        let last = parser
            .parse_packet(&frame(retry.len() + 30, &hello[30..]))
            .unwrap();
        assert_eq!(tls(&last).and_then(|t| t.key_exchange_group), Some(29));
    }

    #[test]
    fn retransmission_starting_before_hello_contributes_new_bytes() {
        let parser = PacketParser::new().with_linktype(101);
        let retry = retry_record();
        let hello = record(&server());
        parser
            .parse_packet(&frame(retry.len(), &hello[..30]))
            .unwrap();
        let overlap = [&retry[retry.len() - 5..], &hello[..50]].concat();
        parser
            .parse_packet(&frame(retry.len() - 5, &overlap))
            .unwrap();
        let last = parser
            .parse_packet(&frame(retry.len() + 50, &hello[50..]))
            .unwrap();
        assert_eq!(tls(&last).and_then(|t| t.key_exchange_group), Some(29));
    }

    #[test]
    fn tls12_client_hello_supersedes_compatibility_record() {
        let parser = PacketParser::new().with_linktype(101);
        let mut wire = record(&crate::network::dpi::test_fixtures::build_client_hello(&[]));
        wire[2] = 1;
        wire[46..48].copy_from_slice(&[0xc0, 0x2f]);
        let control = parser.parse_packet(&frame(0, &wire)).unwrap();
        assert_eq!(tls(&control).unwrap().version, Some(TlsVersion::Tls12));
        let mut merged = None;
        for (off, part) in [(0, &wire[..9]), (9, &wire[9..])] {
            let packet = parser.parse_packet(&frame(off, part)).unwrap();
            crate::network::merge::merge_tls_info(&mut merged, &tls(&packet).cloned());
        }
        assert_eq!(merged.unwrap().version, Some(TlsVersion::Tls12));
    }
}
