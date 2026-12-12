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
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

// Up to 8 MiB of stream data per capture, plus bounded range metadata.
const MAX_STREAMS: usize = 128;
const TTL: Duration = Duration::from_secs(5);
const MAX_RECORDS: usize = 16;
const WINDOW: usize = CryptoFrameReassembler::MAX_BUFFER_SIZE;

type Stream = (SocketAddr, SocketAddr, Option<u16>);

struct Pending {
    start: u32,
    created: Instant,
    fragments: CryptoFrameReassembler,
    // Bound repeated scans, including overlapping segments and retransmits.
    remaining: u8,
}

#[derive(Default)]
struct State {
    streams: HashMap<Stream, Pending>,
    last_sweep: Option<Instant>,
}

/// Shared by workers at ordered commit time. For single-parser use,
/// `PacketParser` already performs this step by default.
#[derive(Default)]
pub struct TlsHelloReassembler {
    active: AtomicBool,
    state: Mutex<State>,
}

impl TlsHelloReassembler {
    /// Feed the original captured frame and its parsed metadata in capture order.
    pub fn observe(&self, frame: &[u8], packet: &mut ParsedPacket) {
        let (Some(tcp), Some(trailer)) = (packet.tcp_header, packet.tcp_trailer_len) else {
            return;
        };
        let Some(end) = frame.len().checked_sub(trailer) else {
            return;
        };
        let Some(start) = end.checked_sub(tcp.payload_len as usize) else {
            return;
        };
        let payload = &frame[start..end];
        let candidate = payload.first() == Some(&22);
        if !self.active.load(Ordering::Relaxed) {
            if !candidate {
                return;
            }
            // No stream to consult. Skip locking for complete, single-record hellos.
            if let [22, 3, _, hi, lo, 1 | 2, a, b, c, ..] = payload {
                let record = usize::from(u16::from_be_bytes([*hi, *lo]));
                let hello = 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize;
                if hello <= record && hello <= payload.len() - 5 {
                    return;
                }
            }
        }
        let (src, dst) = if packet.is_outgoing {
            (packet.local_addr, packet.remote_addr)
        } else {
            (packet.remote_addr, packet.local_addr)
        };
        let key = (src, dst, packet.vlan_id);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if state
            .last_sweep
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1))
        {
            state
                .streams
                .retain(|_, p| now.duration_since(p.created) < TTL);
            state.last_sweep = Some(now);
        }
        if tcp.flags.syn || tcp.flags.rst {
            state.streams.remove(&key);
            if !tcp.flags.ack || tcp.flags.rst {
                state.streams.remove(&(dst, src, packet.vlan_id));
            }
        }
        if !payload.is_empty() && !tcp.flags.rst {
            let seq = tcp.seq.wrapping_add(u32::from(tcp.flags.syn));
            state.inspect(key, seq, payload, now, &mut packet.dpi_result);
        }
        if tcp.flags.fin {
            state.streams.remove(&key);
        }
        self.active
            .store(!state.streams.is_empty(), Ordering::Relaxed);
    }
}

impl State {
    fn inspect(
        &mut self,
        key: Stream,
        seq: u32,
        payload: &[u8],
        now: Instant,
        result: &mut Option<DpiResult>,
    ) {
        if let Some(pending) = self.streams.get_mut(&key) {
            let offset = seq.wrapping_sub(pending.start) as usize;
            if offset < WINDOW && pending.remaining > 0 && now.duration_since(pending.created) < TTL
            {
                pending.remaining -= 1;
                let data = &payload[..payload.len().min(WINDOW - offset)];
                if pending
                    .fragments
                    .add_fragment(offset as u64, data.to_vec())
                    .is_ok()
                {
                    let prefix = pending.fragments.contiguous_prefix();
                    match scan(prefix) {
                        Hello::More if prefix.len() < WINDOW => {
                            // Continuation bytes aren't standalone protocol signatures.
                            if offset != 0 {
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
            Hello::More if payload.len() < WINDOW && self.streams.len() < MAX_STREAMS => {
                let mut fragments = CryptoFrameReassembler::new();
                if fragments.add_fragment(0, payload.to_vec()).is_ok() {
                    self.streams.insert(
                        key,
                        Pending {
                            start: seq,
                            created: now,
                            remaining: 127,
                            fragments,
                        },
                    );
                }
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
    More,
    Invalid,
    Complete(Cow<'a, [u8]>),
}

// A TLS handshake may cross both TCP segments and TLS records. Strip only
// handshake record headers. Never include a following message or application data.
fn scan(mut data: &[u8]) -> Hello<'_> {
    let mut message = Cow::Borrowed(&[][..]);
    for _ in 0..MAX_RECORDS {
        if data.first().is_some_and(|&b| b != 22)
            || data.get(1).is_some_and(|&b| b != 3)
            || data.get(2).is_some_and(|&b| b > 4)
        {
            return Hello::Invalid;
        }
        if data.len() < 5 {
            return Hello::More;
        }
        let len = usize::from(u16::from_be_bytes([data[3], data[4]]));
        if !(1..=16384).contains(&len) {
            return Hello::Invalid;
        }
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
        if message.len() >= 4 {
            let size = 4 + u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if !(4 + 38..=WINDOW).contains(&size) {
                return Hello::Invalid;
            }
            if message.len() >= size {
                return Hello::Complete(message);
            }
        }
        if data.len() <= len {
            return Hello::More;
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
    fn split_server_hello_should_recover_the_same_selection() {
        let parser = PacketParser::new().with_linktype(101);
        let wire = record(&server());
        for cut in 1..wire.len() {
            let first = parser.parse_packet(&frame(0, &wire[..cut])).unwrap();
            assert!(!tls(&first).is_some_and(|t| t.key_exchange_from_server));
            let second = parser.parse_packet(&frame(cut, &wire[cut..])).unwrap();
            let info = tls(&second).unwrap_or_else(|| panic!("missing hello at split {cut}"));
            assert_eq!(info.negotiated_version(), Some(TlsVersion::Tls13));
            assert_eq!(info.key_exchange_group, Some(29));
            assert_eq!(info.observed_forward_secrecy(), Some(true));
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
        assert!(info.negotiated_version().is_none());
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
}
