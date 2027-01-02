//! Connection merging and update utilities.

use log::{debug, warn};
use std::fmt::Debug;
use std::time::{Duration, SystemTime};

use crate::network::dpi::{
    DpiResult, is_partial_sni, negotiate_ssh_kexinit, try_extract_tls_from_reassembler,
};
use crate::network::parser::{ParsedPacket, SynWindowScale, TcpFlags, TcpHeaderInfo};
use crate::network::types::{
    ApplicationProtocol, Connection, DnsInfo, DpiInfo, FtpInfo, HttpInfo, MqttInfo, NetBiosInfo,
    ProtocolState, QuicConnectionState, QuicInfo, SnmpInfo, SnmpV3SecurityLevel, SshInfo, TcpState,
    TlsInfo,
};

/// Upper bound on DNS response IPs accumulated per connection across packets.
/// The per-packet parser already caps extraction (see `MAX_RESPONSE_IPS_PER_PACKET`
/// in dpi/dns.rs); this bounds the cross-packet merge accumulator so a sustained
/// flow cannot grow it without limit.
const MAX_MERGED_RESPONSE_IPS: usize = 64;

/// Update TCP connection state based on observed flags and current state
/// This implements the TCP state machine according to RFC 793
fn update_tcp_state(current_state: TcpState, flags: &TcpFlags, is_outgoing: bool) -> TcpState {
    debug!(
        "Updating TCP state: current_state={:?}, flags={:?}, is_outgoing={}",
        current_state, flags, is_outgoing
    );

    match (current_state, flags.syn, flags.ack, flags.fin, flags.rst) {
        // Connection establishment - three-way handshake
        (TcpState::Unknown, true, false, false, false) if !is_outgoing => TcpState::SynReceived,
        (TcpState::Unknown, true, false, false, false) if is_outgoing => TcpState::SynSent,
        (TcpState::SynSent, true, true, false, false) if !is_outgoing => TcpState::Established,
        // The peer's ACK of our SYN-ACK completes a passive open (RFC 9293
        // §3.10.7.4). An ACK of ours shows it completed too, when the peer's
        // ACK was not captured.
        (TcpState::SynReceived, false, true, false, false) => TcpState::Established,

        // This might happen if we start parsing connections after the SYN-ACK
        (TcpState::Unknown, false, true, false, false) => TcpState::Established,
        (TcpState::Unknown, false, true, true, false) => TcpState::Established,

        // Connection termination - normal close
        (TcpState::Established, false, _, true, false) if is_outgoing => TcpState::FinWait1,
        (TcpState::Established, false, _, true, false) if !is_outgoing => TcpState::CloseWait,
        (TcpState::FinWait1, false, true, false, false) if !is_outgoing => TcpState::FinWait2,
        (TcpState::FinWait1, false, _, true, false) if !is_outgoing => TcpState::Closing,
        (TcpState::FinWait2, false, _, true, false) if !is_outgoing => TcpState::TimeWait,
        (TcpState::CloseWait, false, _, true, false) if is_outgoing => TcpState::LastAck,
        (TcpState::LastAck, false, true, false, false) if !is_outgoing => TcpState::Closed,
        (TcpState::Closing, false, true, false, false) if !is_outgoing => TcpState::TimeWait,

        // Connection reset
        (_, _, _, _, true) => TcpState::Closed,

        // Keep current state if no state transition
        _ => current_state,
    }
}

/// RFC 1982 serial-number comparison: true when `a` precedes `b` in TCP
/// sequence space. A plain `a < b` inverts once the 32-bit counter wraps,
/// which long-lived or high-volume connections do reach.
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Per-packet TCP events produced while merging a packet into a connection.
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpMergeEvents {
    pub retransmits: u64,
    pub out_of_order: u64,
    pub fast_retransmits: u64,
    /// Completed data round trip when this packet's ACK closed the pending
    /// probe. Karn-filtered: never produced by a retransmitted segment.
    pub rtt_sample: Option<Duration>,
}

/// A pending RTT probe whose ACK never arrived within this window is
/// abandoned and replaced by the next outbound segment, so the estimator
/// recovers after captures miss the covering ACK.
const RTT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The fields of one TCP segment that the analytics care about.
struct TcpSegment {
    seq: u32,
    ack: u32,
    window: u16,
    /// Sequence space the segment consumes: payload bytes plus one each
    /// for SYN and FIN.
    payload_len: u32,
    is_outgoing: bool,
    has_ack_flag: bool,
    is_syn: bool,
    is_fin: bool,
    is_rst: bool,
    /// Window-scale verdict from this segment's options (SYN only).
    window_scale: Option<SynWindowScale>,
    /// Maximum Segment Size from this segment's options (SYN only).
    mss: Option<u16>,
}

/// The analytics view of one packet's TCP header.
fn tcp_segment_from(parsed: &ParsedPacket, tcp_header: &TcpHeaderInfo) -> TcpSegment {
    TcpSegment {
        seq: tcp_header.seq,
        ack: tcp_header.ack,
        window: tcp_header.window,
        // SYN and FIN each consume a sequence number even with no payload.
        payload_len: tcp_header.payload_len
            + u32::from(tcp_header.flags.syn)
            + u32::from(tcp_header.flags.fin),
        is_outgoing: parsed.is_outgoing,
        has_ack_flag: tcp_header.flags.ack,
        is_syn: tcp_header.flags.syn,
        is_fin: tcp_header.flags.fin,
        is_rst: tcp_header.flags.rst,
        window_scale: tcp_header.window_scale,
        mss: tcp_header.mss,
    }
}

/// Analyze TCP segment and update analytics for retransmissions, packet
/// quality, and round-trip timing. `at` is the packet's capture timestamp.
fn analyze_tcp_segment(
    analytics: &mut crate::network::types::TcpAnalytics,
    segment: TcpSegment,
    at: SystemTime,
) -> TcpMergeEvents {
    let TcpSegment {
        seq,
        ack,
        window,
        payload_len,
        is_outgoing,
        has_ack_flag,
        is_syn,
        is_fin,
        is_rst,
        window_scale,
        mss,
    } = segment;
    let mut events = TcpMergeEvents::default();
    // Read before this segment overwrites it: RFC 5681 asks whether the
    // window moved, which only the previous advertisement can answer.
    let previous_window_in = analytics.last_window_in;
    // A keepalive probe may carry one garbage byte at SND.NXT - 1 (RFC 1122
    // §4.2.3.6), which Windows does. It re-covers a sent byte without being a
    // resend, so it counts as neither loss nor reordering. SYN and FIN each
    // consume a sequence number, so a resent bare one has this same shape.
    let one_byte_data = payload_len == 1 && !is_syn && !is_fin && !is_rst;

    // Learn each side's window-scale shift and MSS from its SYN. Only a fully
    // examined SYN without the option turns scaling off (RFC 7323); a SYN
    // whose options could not be examined (truncated capture, malformed
    // options) proves nothing, and a complete retransmitted SYN may still
    // supply the shift later.
    if is_syn {
        match window_scale {
            Some(SynWindowScale::Present(shift)) => {
                if is_outgoing {
                    analytics.window_scale_out = Some(shift);
                } else {
                    analytics.window_scale_in = Some(shift);
                }
            }
            Some(SynWindowScale::Absent) => analytics.window_scaling_disabled = true,
            Some(SynWindowScale::Unknown) | None => {}
        }
        if let Some(mss) = mss {
            if is_outgoing {
                analytics.mss_out.get_or_insert(mss);
            } else {
                analytics.mss_in.get_or_insert(mss);
            }
        }
    }

    // Track the advertised window per direction, since each end advertises
    // its own and one shared slot would flip between them packet by packet.
    // A RST carries no meaningful window (RFC 9293 §3.1), so it must not
    // overwrite the last real advertisement with a zero.
    if !is_rst {
        analytics.record_window(window, is_outgoing, is_syn);
    }

    if is_outgoing {
        // Outbound packet - check for retransmissions
        if payload_len > 0 {
            // Only consider packets with payload for retransmit detection
            let seq_end = seq.wrapping_add(payload_len);

            if !analytics.seen_outbound {
                // First packet with data
                analytics.seen_outbound = true;
                analytics.highest_seq_outbound = seq_end;
                arm_rtt_probe(analytics, seq_end, at);
            } else if one_byte_data && seq_end == analytics.highest_seq_outbound {
                // Its reply cannot reliably time earlier data if capture
                // missed the original ACK. A genuine last-byte resend also
                // matches this heuristic, so Karn's ambiguity rule still applies.
                analytics.rtt_probe = None;
                debug!("TCP keepalive probe ignored: seq={}", seq);
            } else if !seq_lt(analytics.highest_seq_outbound, seq_end) {
                // Segment ends at or before the highest byte already sent, so
                // it carries data the peer was sent before: a retransmission.
                // Counted every time, as repeated resends of one segment are
                // each a distinct retransmission.
                analytics.retransmit_count += 1;
                events.retransmits += 1;
                // Karn's algorithm: after a retransmission the covering ACK
                // is ambiguous (original or resend?), so the pending probe
                // must not produce a sample.
                analytics.rtt_probe = None;
                debug!(
                    "TCP retransmission detected: seq={}, len={}, highest={}",
                    seq, payload_len, analytics.highest_seq_outbound
                );
            } else {
                // Advances the stream. Covers both in-order segments and gaps
                // left by dropped captures; either way the high-water mark
                // resyncs so later retransmissions are still detected.
                analytics.highest_seq_outbound = seq_end;
                arm_rtt_probe(analytics, seq_end, at);
            }
        }
    } else {
        // Inbound packet - check for out-of-order and duplicate ACKs
        if payload_len > 0 {
            let seq_end = seq.wrapping_add(payload_len);

            if !analytics.seen_inbound {
                // First inbound packet with data
                analytics.seen_inbound = true;
                analytics.highest_seq_inbound = seq_end;
            } else if one_byte_data && seq_end == analytics.highest_seq_inbound {
                debug!("TCP keepalive probe ignored: seq={}", seq);
            } else if !seq_lt(analytics.highest_seq_inbound, seq_end) {
                // Re-covers data already received: arrived late or duplicated.
                analytics.out_of_order_count += 1;
                events.out_of_order += 1;
                debug!(
                    "TCP out-of-order packet: seq={}, len={}, highest={}",
                    seq, payload_len, analytics.highest_seq_inbound
                );
            } else {
                analytics.highest_seq_inbound = seq_end;
            }
        }

        // Complete the pending RTT probe: an inbound segment acknowledging
        // every timed byte closes it. Data segments carry ACKs too, so this
        // is deliberately not limited to pure ACKs.
        if has_ack_flag
            && let Some((probe_seq, sent_at)) = analytics.rtt_probe
            && !seq_lt(ack, probe_seq)
        {
            // Err means the ACK's capture time precedes the send: clocks or
            // packet order went backwards, so no sample either way.
            if let Ok(rtt) = at.duration_since(sent_at) {
                analytics.smoothed_rtt = Some(match analytics.smoothed_rtt {
                    // RFC 6298 smoothing: 7/8 previous + 1/8 new sample.
                    Some(srtt) => (srtt * 7 + rtt) / 8,
                    None => rtt,
                });
                events.rtt_sample = Some(rtt);
            }
            analytics.rtt_probe = None;
        }

        // Check for duplicate ACKs (fast retransmit indicator).
        //
        // RFC 5681 §2 counts an ACK as duplicate only when it carries no data
        // (SYN and FIN consume sequence space, so `payload_len` covers both),
        // this host still has data outstanding, the ack number does not
        // advance, and the advertised window is unchanged. All four matter:
        // without the no-data test every inbound segment of a download counts,
        // and without the outstanding-data and window tests an idle
        // connection's keepalives and the peer's window updates do, which ends
        // in a phantom fast retransmit on a link that never lost a packet.
        if has_ack_flag && payload_len == 0 {
            // Anything we sent that this ACK does not yet cover.
            let data_outstanding =
                analytics.seen_outbound && seq_lt(ack, analytics.highest_seq_outbound);
            // No previous advertisement is no evidence of a window update.
            let window_unchanged = previous_window_in.is_none_or(|prev| prev.raw == window);
            if !analytics.seen_ack {
                // First ACK seen
                analytics.seen_ack = true;
                analytics.last_ack_received = ack;
            } else if ack == analytics.last_ack_received {
                // A repeat that fails the RFC's other conditions is a
                // keepalive or a window update: not counted, but it does not
                // end a run in progress either, so the run is left alone.
                if data_outstanding && window_unchanged {
                    analytics.dup_ack_run += 1;
                    analytics.duplicate_ack_count += 1;

                    // RFC 5681: 3 duplicate ACKs trigger fast retransmit
                    if analytics.dup_ack_run == 3 {
                        analytics.fast_retransmit_count += 1;
                        events.fast_retransmits += 1;
                        debug!("TCP fast retransmit triggered (3 duplicate ACKs)");
                    }
                }
            } else if seq_lt(analytics.last_ack_received, ack) {
                // Only a forward-moving ACK ends the run. A reordered stale
                // ACK must not clear it, or the run never reaches 3.
                analytics.last_ack_received = ack;
                analytics.dup_ack_run = 0;
            }
        }
    }

    events
}

/// Start timing an outbound segment unless a fresh probe is already in
/// flight. Timing the oldest outstanding segment measures the true round
/// trip; a probe past `RTT_PROBE_TIMEOUT` (its ACK was never captured) is
/// replaced so the estimator recovers.
fn arm_rtt_probe(
    analytics: &mut crate::network::types::TcpAnalytics,
    seq_end: u32,
    at: SystemTime,
) {
    let stale = analytics.rtt_probe.is_none_or(|(_, sent_at)| {
        at.duration_since(sent_at)
            .map_or(true, |age| age > RTT_PROBE_TIMEOUT)
    });
    if stale {
        analytics.rtt_probe = Some((seq_end, at));
    }
}

/// Merge a parsed packet into an existing connection, mutating it in place.
/// Returns the TCP events this packet produced (loss counters, RTT sample).
pub fn merge_packet_into_connection(
    conn: &mut Connection,
    parsed: &ParsedPacket,
    now: SystemTime,
) -> TcpMergeEvents {
    let tcp_events = apply_packet(conn, parsed, now);

    update_connection_rates(conn);

    tcp_events
}

/// Fold one observed packet into `conn`: activity time, endpoint kinds,
/// direction-keyed counters, protocol state, TCP analytics, DPI and PKTAP
/// process metadata, and the terminal-since marker.
///
/// Shared by [`merge_packet_into_connection`], which then records a rate
/// sample, and [`create_connection_from_packet`], which instead seeds the
/// rate tracker so the creation packet never shows up as a delta.
fn apply_packet(conn: &mut Connection, parsed: &ParsedPacket, now: SystemTime) -> TcpMergeEvents {
    let mut tcp_events = TcpMergeEvents::default();
    let was_terminal = conn.is_terminal();
    if let Some(error) = &parsed.icmp_error {
        conn.network_events
            .get_or_insert_with(Default::default)
            .record_icmp(error.error, parsed.is_outgoing, now);
    }

    // Record every observed packet. Terminal cleanup uses terminal_since, so
    // late teardown retransmissions update last seen data without postponing
    // archival.
    let observation_time = conn.last_activity.max(now);
    conn.last_activity = observation_time;

    // Deterministic for a given interface snapshot; last-wins self-heals
    // connections whose first packet raced interface enumeration.
    conn.local_addr_kind = parsed.local_addr_kind;
    conn.remote_addr_kind = parsed.remote_addr_kind;
    conn.remote_is_gateway = parsed.remote_is_gateway;

    // Keep observations from both directions, including priority tags. A
    // packet without a visible tag cannot erase earlier evidence. The
    // 12-bit VID bounds the set even when ingesting externally built packets.
    if let Some(vlan_id) = parsed.vlan_id.filter(|id| *id <= 0x0fff)
        && let Err(index) = conn.observed_vlan_ids.binary_search(&vlan_id)
    {
        conn.observed_vlan_ids.insert(index, vlan_id);
    }

    if parsed.is_outgoing {
        conn.packets_sent += 1;
        conn.bytes_sent += parsed.packet_len as u64;
    } else {
        conn.packets_received += 1;
        conn.bytes_received += parsed.packet_len as u64;
    }

    if let Some(tcp_header) = parsed.tcp_header {
        if tcp_header.flags.rst {
            conn.network_events
                .get_or_insert_with(Default::default)
                .tcp_resets
                .record(parsed.is_outgoing);
        }
        let current_tcp_state = match conn.protocol_state {
            ProtocolState::Tcp(state) => state,
            _ => {
                warn!("Merging TCP packet into non-TCP connection, resetting to Unknown state");
                TcpState::Unknown
            }
        };

        let new_tcp_state =
            update_tcp_state(current_tcp_state, &tcp_header.flags, parsed.is_outgoing);

        if current_tcp_state != new_tcp_state {
            debug!(
                "TCP state transition: {:?} -> {:?}",
                current_tcp_state, new_tcp_state
            );
        }

        conn.protocol_state = ProtocolState::Tcp(new_tcp_state);

        if let Some(analytics) = conn.tcp_analytics.as_mut() {
            tcp_events = analyze_tcp_segment(analytics, tcp_segment_from(parsed, &tcp_header), now);
        }
    } else {
        // If no TCP flags, keep existing state or use the one from packet
        match (&conn.protocol_state, &parsed.protocol_state) {
            (ProtocolState::Tcp(_), _) => {
                // Keep existing TCP state if we have it
            }
            _ => {
                // Use the state from the packet for non-TCP protocols
                conn.protocol_state = parsed.protocol_state.clone();
            }
        }

        // A flow first seen mid-capture starts with an unknown direction;
        // a later echo request still settles who initiated it.
        if conn.connection_direction.is_none() {
            conn.connection_direction = icmp_echo_direction(parsed);
        }
    }

    if let Some(dpi_result) = &parsed.dpi_result {
        merge_dpi_info(conn, dpi_result, parsed.is_outgoing);
    }

    // Once set, process info is immutable to prevent conflicts between sources.
    if let Some(new_process_name) = &parsed.process_name {
        adopt_immutable(
            conn,
            |c| &mut c.process_name,
            new_process_name,
            "process name",
        );
    }
    if let Some(new_pid) = parsed.process_id {
        adopt_immutable(conn, |c| &mut c.pid, &new_pid, "PID");
    }

    let is_terminal = conn.is_terminal();
    if is_terminal {
        if !was_terminal || conn.terminal_since.is_none() {
            conn.terminal_since = Some(observation_time);
        }
    } else {
        conn.terminal_since = None;
    }

    tcp_events
}

/// Adopt `new` into the `slot` field of `conn` the first time it is seen and
/// treat it as immutable from then on: a later conflicting value is logged
/// and rejected, a matching one is confirmed at debug level. Keeps PKTAP and
/// other attribution sources from fighting over a connection's identity.
///
/// `slot` is a field accessor rather than a `&mut Option<T>` so the key used
/// in log lines is only formatted when a line is actually emitted.
fn adopt_immutable<T: PartialEq + Clone + Debug>(
    conn: &mut Connection,
    slot: fn(&mut Connection) -> &mut Option<T>,
    new: &T,
    what: &str,
) {
    match slot(conn) {
        None => {
            *slot(conn) = Some(new.clone());
            debug!(
                "🔒 Set IMMUTABLE {} for connection {} from PKTAP: {:?}",
                what,
                conn.key(),
                new
            );
        }
        Some(existing) if existing != new => {
            let existing = existing.clone();
            warn!(
                "🚫 IMMUTABILITY VIOLATION: Attempt to change {} for {} from {:?} to {:?} - REJECTED",
                what,
                conn.key(),
                existing,
                new
            );
        }
        Some(_) => {
            debug!(
                "✅ {} confirmed unchanged for {}: {:?}",
                what,
                conn.key(),
                new
            );
        }
    }
}

/// Flow direction from an ICMP echo request: whoever sends the request
/// initiated the flow. Replies are ignored because loopback captures see
/// them as outgoing too, which would misread a local ping as inbound.
fn icmp_echo_direction(parsed: &ParsedPacket) -> Option<bool> {
    match parsed.protocol_state {
        ProtocolState::Icmp {
            icmp_type: 8 | 128,
            icmp_id: Some(_),
            ..
        } => Some(parsed.is_outgoing),
        _ => None,
    }
}

/// Create a new connection from a parsed packet
pub(crate) fn create_connection_from_packet(parsed: &ParsedPacket, now: SystemTime) -> Connection {
    // TCP state is derived from the first packet's flags in `apply_packet`;
    // other protocols carry their state in the packet itself.
    let initial_state = if parsed.tcp_header.is_some() {
        ProtocolState::Tcp(TcpState::Unknown)
    } else {
        parsed.protocol_state.clone()
    };
    let mut conn = Connection::new(
        parsed.protocol,
        parsed.local_addr,
        parsed.remote_addr,
        initial_state,
    );
    // Anchor both timestamps to the packet before folding it in, so the
    // creation packet is the connection's first activity rather than a
    // packet older than the connection.
    conn.created_at = now;
    conn.last_activity = now;

    // The first packet counts too. For a connection this host initiates
    // it is our own SYN, the only segment carrying this side's
    // window-scale option, so skipping it left scaling unknown for the
    // connection's whole life; it also seeds the sequence high-water
    // marks the loss counters compare against.
    apply_packet(&mut conn, parsed, now);

    if let Some(tcp_header) = parsed.tcp_header
        && let ProtocolState::Tcp(tcp_state) = conn.protocol_state
    {
        // Set connection direction only if we observed the TCP handshake
        // SynSent = we initiated (outgoing), SynReceived = they initiated (incoming)
        // Also detect from SYN+ACK: receiving SYN+ACK means we initiated (outgoing)
        conn.connection_direction = match tcp_state {
            TcpState::SynSent => Some(true),      // outgoing - we sent SYN
            TcpState::SynReceived => Some(false), // incoming - we received SYN
            _ => {
                // Check if first packet is SYN+ACK - can also determine direction
                if tcp_header.flags.syn && tcp_header.flags.ack {
                    // SYN+ACK received = we initiated (outgoing)
                    // SYN+ACK sent = they initiated (incoming)
                    Some(!parsed.is_outgoing)
                } else {
                    None // mid-stream capture, direction unknown
                }
            }
        };

        debug!(
            "Created new {} connection: {:?} -> {:?}, state: {:?}, direction: {:?}",
            parsed.protocol,
            parsed.local_addr,
            parsed.remote_addr,
            conn.protocol_state,
            conn.connection_direction
        );
    }

    // Initialize the rate tracker with the initial byte counts
    // This prevents incorrect delta calculation on the first update
    conn.rate_tracker
        .initialize_with_counts(conn.bytes_sent, conn.bytes_received);

    conn
}

/// Merge DPI information into an existing connection
fn merge_dpi_info(conn: &mut Connection, dpi_result: &DpiResult, outgoing: bool) {
    // RESP reply arrays can look exactly like commands on nonstandard ports.
    // When we saw the handshake, only the TCP initiator can issue requests.
    if matches!(dpi_result.application, ApplicationProtocol::Redis(_))
        && conn
            .connection_direction
            .is_some_and(|client| client != outgoing)
    {
        return;
    }
    let connection_direction = conn.connection_direction;
    let local_port = conn.local_addr.port();
    let remote_port = conn.remote_addr.port();
    match &mut conn.dpi_info {
        None => {
            // No existing DPI info, use the new one
            let mut application = dpi_result.application.clone();
            match &mut application {
                ApplicationProtocol::Ssh(info) => {
                    orient_ssh_banners(info, connection_direction, local_port, remote_port);
                }
                ApplicationProtocol::Ftp(info) if info.has_credential_command() => {
                    info.args = None;
                }
                _ => {}
            }
            conn.dpi_info = Some(DpiInfo { application });

            debug!(
                "Added DPI info to connection: {} - {}",
                conn.key(),
                dpi_result.application
            );
        }
        Some(dpi_info) => {
            // Match on both the existing and new application protocols
            match (&mut dpi_info.application, &dpi_result.application) {
                (ApplicationProtocol::Http(old_info), ApplicationProtocol::Http(new_info)) => {
                    merge_http_info(old_info, new_info);
                }

                (ApplicationProtocol::Https(old_info), ApplicationProtocol::Https(new_info)) => {
                    merge_tls_info(&mut old_info.tls_info, &new_info.tls_info);
                }

                (ApplicationProtocol::Quic(old_info), ApplicationProtocol::Quic(new_info)) => {
                    merge_quic_info(old_info.as_mut(), new_info.as_ref());
                }

                (ApplicationProtocol::Dns(old_info), ApplicationProtocol::Dns(new_info)) => {
                    merge_dns_info(old_info, new_info);
                }

                (
                    ApplicationProtocol::NetBios(old_info),
                    ApplicationProtocol::NetBios(new_info),
                ) => {
                    merge_netbios_info(old_info, new_info);
                }

                (ApplicationProtocol::Ssh(old_info), ApplicationProtocol::Ssh(new_info)) => {
                    merge_ssh_info(
                        old_info,
                        new_info,
                        connection_direction,
                        local_port,
                        remote_port,
                    );
                }

                (
                    ApplicationProtocol::BitTorrent(old_info),
                    ApplicationProtocol::BitTorrent(new_info),
                ) => {
                    set_if_absent(&mut old_info.client, &new_info.client);
                    set_if_absent(&mut old_info.info_hash, &new_info.info_hash);
                }

                (ApplicationProtocol::Mqtt(old_info), ApplicationProtocol::Mqtt(new_info)) => {
                    merge_mqtt_info(old_info, new_info);
                }

                (ApplicationProtocol::Ftp(old_info), ApplicationProtocol::Ftp(new_info)) => {
                    merge_ftp_info(old_info, new_info);
                }

                (ApplicationProtocol::MySql(old), ApplicationProtocol::MySql(new)) => {
                    set_if_absent(&mut old.server_version, &new.server_version);
                    set_if_absent(&mut old.connection_id, &new.connection_id);
                    set_if_absent(&mut old.tls_supported, &new.tls_supported);
                    old.tls_requested |= new.tls_requested;
                    merge_tls_info(&mut old.tls_info, &new.tls_info);
                }
                (ApplicationProtocol::Redis(old), ApplicationProtocol::Redis(new)) => {
                    old.command.clone_from(&new.command);
                    overwrite_if_present(&mut old.requested_version, &new.requested_version);
                    overwrite_if_present(&mut old.requested_database, &new.requested_database);
                    old.has_cleartext_auth |= new.has_cleartext_auth;
                }
                (ApplicationProtocol::Snmp(old), ApplicationProtocol::Snmp(new)) => {
                    merge_snmp_info(old, new);
                }
                (ApplicationProtocol::PostgreSql(old), ApplicationProtocol::PostgreSql(new)) => {
                    set_if_absent(&mut old.protocol_minor, &new.protocol_minor);
                    set_if_absent(&mut old.database, &new.database);
                    set_if_absent(&mut old.application_name, &new.application_name);
                    old.tls_requested |= new.tls_requested;
                    old.gss_encryption_requested |= new.gss_encryption_requested;
                    merge_tls_info(&mut old.tls_info, &new.tls_info);
                }
                // Preserve the database identity after an observed plaintext
                // startup; the existing TLS decoder supplies handshake metadata.
                (ApplicationProtocol::MySql(old), ApplicationProtocol::Https(new)) => {
                    merge_tls_info(&mut old.tls_info, &new.tls_info);
                }
                (ApplicationProtocol::PostgreSql(old), ApplicationProtocol::Https(new)) => {
                    merge_tls_info(&mut old.tls_info, &new.tls_info);
                }

                _ => {
                    // Keep existing protocol
                }
            }
        }
    }
}

/// First-wins merge: copy `src` into `dst` only when `dst` is unset.
fn set_if_absent<T: Clone>(dst: &mut Option<T>, src: &Option<T>) {
    if dst.is_none() && src.is_some() {
        dst.clone_from(src);
    }
}

/// Latest-wins merge: overwrite `dst` whenever `src` carries a value.
fn overwrite_if_present<T: Clone>(dst: &mut Option<T>, src: &Option<T>) {
    if src.is_some() {
        dst.clone_from(src);
    }
}

/// Merge `src` TLS info into `dst` field by field, returning whether anything
/// changed.
///
/// Merge policies:
/// - **SNI**: partial-promotion (any SNI beats none; complete SNI replaces `[PARTIAL]`).
/// - **Version & Key Exchange**: negotiated ServerHello values (`*_from_server`)
///   overwrite ClientHello offers or record-layer fallbacks, preventing a modern
///   client's TLS 1.3 ClientHello from masking a server's TLS 1.2/1.1/1.0/SSL 3.0
///   negotiation.
/// - **Boolean flags** (`client_offered_tls13`, `ech_present`, `hello_retry_request`):
///   OR-accumulated across the handshake flight.
/// - **Server-only security metadata** (`cipher_suite`, `extended_master_secret`,
///   `encrypt_then_mac`, `renegotiation_info`, `compression_method`, `downgrade_canary`):
///   first-wins once observed.
/// - **Alert**: fatal alerts take precedence over warnings.
pub(crate) fn merge_tls_info(dst: &mut Option<TlsInfo>, src: &Option<TlsInfo>) -> bool {
    let Some(src_tls) = src else {
        return false;
    };
    let Some(dst_tls) = dst else {
        *dst = Some(src_tls.clone());
        return true;
    };

    let mut updated = false;

    let promote_sni = match (&dst_tls.sni, &src_tls.sni) {
        (None, Some(_)) => true,
        (Some(old), Some(new)) => is_partial_sni(old) && !is_partial_sni(new),
        _ => false,
    };
    if promote_sni {
        dst_tls.sni.clone_from(&src_tls.sni);
        updated = true;
    }

    // A completed hello can refine an earlier compatibility record or
    // ClientHello legacy_version. Preserve the actual server selection.
    if let Some(version) = src_tls.version
        && (dst_tls.version.is_none()
            || (!dst_tls.version_from_server
                && (src_tls.version_from_server
                    || (src_tls.version_from_client && !dst_tls.version_from_client)
                    || (src_tls.client_offered_tls13 && !dst_tls.client_offered_tls13))))
    {
        dst_tls.version = Some(version);
        dst_tls.version_from_server = src_tls.version_from_server;
        dst_tls.version_from_client = src_tls.version_from_client;
        updated = true;
    }
    if !src_tls.alpn.is_empty()
        && (!dst_tls.alpn_from_server || src_tls.alpn_from_server)
        && (dst_tls.alpn.is_empty()
            || (src_tls.alpn_from_server && !dst_tls.alpn_from_server)
            || (dst_tls.alpn.iter().any(|v| is_partial_sni(v))
                && !src_tls.alpn.iter().any(|v| is_partial_sni(v)))
            || (src_tls.alpn.len() > dst_tls.alpn.len() && src_tls.alpn.starts_with(&dst_tls.alpn)))
    {
        dst_tls.alpn.clone_from(&src_tls.alpn);
        dst_tls.alpn_from_server = src_tls.alpn_from_server;
        updated = true;
    }
    if dst_tls.cipher_suite.is_none() && src_tls.cipher_suite.is_some() {
        dst_tls.cipher_suite = src_tls.cipher_suite;
        updated = true;
    }
    let kex_rank = |t: &TlsInfo| -> u8 {
        if t.key_exchange_group.is_none() {
            0
        } else if t.key_exchange_from_server {
            3
        } else if t.key_exchange_from_key_share {
            2
        } else {
            1
        }
    };
    if let Some(src_group) = src_tls.key_exchange_group
        && kex_rank(src_tls) > kex_rank(dst_tls)
    {
        dst_tls.key_exchange_group = Some(src_group);
        dst_tls.key_exchange_from_key_share = src_tls.key_exchange_from_key_share;
        dst_tls.key_exchange_from_server = src_tls.key_exchange_from_server;
        updated = true;
    }
    if src_tls.client_offered_tls13 && !dst_tls.client_offered_tls13 {
        dst_tls.client_offered_tls13 = true;
        updated = true;
    }
    if src_tls.ech_present && !dst_tls.ech_present {
        dst_tls.ech_present = true;
        updated = true;
    }
    if src_tls.hello_retry_request && !dst_tls.hello_retry_request {
        dst_tls.hello_retry_request = true;
        updated = true;
    }
    if dst_tls.extended_master_secret.is_none() && src_tls.extended_master_secret.is_some() {
        dst_tls.extended_master_secret = src_tls.extended_master_secret;
        updated = true;
    }
    if dst_tls.encrypt_then_mac.is_none() && src_tls.encrypt_then_mac.is_some() {
        dst_tls.encrypt_then_mac = src_tls.encrypt_then_mac;
        updated = true;
    }
    if dst_tls.renegotiation_info.is_none() && src_tls.renegotiation_info.is_some() {
        dst_tls.renegotiation_info = src_tls.renegotiation_info;
        updated = true;
    }
    if dst_tls.compression_method.is_none() && src_tls.compression_method.is_some() {
        dst_tls.compression_method = src_tls.compression_method;
        updated = true;
    }
    if dst_tls.downgrade_canary.is_none() && src_tls.downgrade_canary.is_some() {
        dst_tls.downgrade_canary = src_tls.downgrade_canary;
        updated = true;
    }
    if let Some(alert) = src_tls.alert
        && dst_tls.alert != Some(alert)
    {
        // Keep a fatal alert over a subsequent warning, otherwise record the
        // latest observed unencrypted alert.
        let keep_existing = matches!(
            (dst_tls.alert, alert.level),
            (
                Some(crate::network::types::TlsAlert {
                    level: crate::network::types::TlsAlertLevel::Fatal,
                    ..
                }),
                crate::network::types::TlsAlertLevel::Warning
            )
        );
        if !keep_existing {
            dst_tls.alert = Some(alert);
            updated = true;
        }
    }

    updated
}

/// Merge HTTP information
fn merge_http_info(old_info: &mut HttpInfo, new_info: &HttpInfo) {
    set_if_absent(&mut old_info.method, &new_info.method);
    set_if_absent(&mut old_info.path, &new_info.path);
    set_if_absent(&mut old_info.host, &new_info.host);
    set_if_absent(&mut old_info.user_agent, &new_info.user_agent);
    old_info.has_basic_auth |= new_info.has_basic_auth;
    old_info.has_bearer_auth |= new_info.has_bearer_auth;
    old_info.has_proxy_auth |= new_info.has_proxy_auth;
    // Keep the numeric code and observed token from the same first response.
    if old_info.status_code.is_none() && old_info.status_token.is_none() {
        old_info.status_code = new_info.status_code;
        old_info.status_token.clone_from(&new_info.status_token);
    }
}

/// Merge QUIC information with reassembly support
fn merge_quic_info(old_info: &mut QuicInfo, new_info: &QuicInfo) {
    // Update connection state only if it progresses forward
    // State progression: Unknown -> Initial -> Handshaking -> Connected -> Draining -> Closed
    let old_priority = old_info.connection_state.priority();
    let new_priority = new_info.connection_state.priority();

    if new_priority > old_priority {
        debug!(
            "QUIC connection state progressed: {:?} -> {:?}",
            old_info.connection_state, new_info.connection_state
        );
        old_info.connection_state = new_info.connection_state;
    }

    old_info.packet_type = new_info.packet_type;

    if old_info.connection_id_hex.is_none() && new_info.connection_id_hex.is_some() {
        old_info
            .connection_id_hex
            .clone_from(&new_info.connection_id_hex);
        if !new_info.connection_id.is_empty() {
            old_info.connection_id.clone_from(&new_info.connection_id);
        }
    } else if old_info.connection_id.is_empty() && !new_info.connection_id.is_empty() {
        old_info.connection_id.clone_from(&new_info.connection_id);
    }

    set_if_absent(&mut old_info.version_string, &new_info.version_string);

    // Keep assembling the ClientHello even after its SNI is available: ALPN
    // and supported_versions can arrive in later fragments.
    if let Some(new_reassembler) = &new_info.crypto_reassembler {
        if old_info.crypto_reassembler.is_none() {
            old_info.crypto_reassembler = Some(new_reassembler.clone());
        } else if let Some(old_reassembler) = &mut old_info.crypto_reassembler
            && !old_reassembler.extraction_finished()
        {
            if new_reassembler.extraction_finished() {
                old_reassembler.finish_extraction(new_reassembler.get_cached_tls_info().cloned());
            } else {
                for (offset, data) in new_reassembler.get_fragments() {
                    if let Err(e) = old_reassembler.add_fragment(offset, data.to_vec()) {
                        warn!("QUIC: Failed to merge CRYPTO fragment: {}", e);
                    }
                }
                let extracted = try_extract_tls_from_reassembler(old_reassembler, false)
                    .or_else(|| try_extract_tls_from_reassembler(old_reassembler, true));
                merge_tls_info(&mut old_info.tls_info, &extracted);
            }
        }
        if let Some(reassembler) = &old_info.crypto_reassembler {
            merge_tls_info(
                &mut old_info.tls_info,
                &reassembler.get_cached_tls_info().cloned(),
            );
        }
    }

    if merge_tls_info(&mut old_info.tls_info, &new_info.tls_info) {
        debug!("QUIC: Merged TLS info");
    }

    if new_info.has_crypto_frame {
        old_info.has_crypto_frame = true;
    }

    if let Some(new_close) = &new_info.connection_close {
        // CONNECTION_CLOSE is final, so it always overwrites.
        old_info.connection_close = Some(new_close.clone());

        old_info.connection_state = match new_close.frame_type {
            0x1c if new_close.error_code == 0 => {
                // NO_ERROR transport close - enter draining state
                debug!("QUIC: Connection entering draining state (NO_ERROR transport close)");
                QuicConnectionState::Draining
            }
            0x1c => {
                // Transport error - connection is closed
                debug!(
                    "QUIC: Connection closed due to transport error: {}",
                    new_close.error_code
                );
                QuicConnectionState::Closed
            }
            0x1d => {
                // Application close - connection is closed
                debug!(
                    "QUIC: Connection closed by application: {}",
                    new_close.error_code
                );
                QuicConnectionState::Closed
            }
            _ => {
                // Unknown close type - assume closed
                debug!(
                    "QUIC: Connection closed (unknown frame type: 0x{:02x})",
                    new_close.frame_type
                );
                QuicConnectionState::Closed
            }
        };

        debug!(
            "QUIC: Updated connection state to {:?} due to CONNECTION_CLOSE frame",
            old_info.connection_state
        );
    }

    if matches!(
        old_info.connection_state,
        QuicConnectionState::Draining | QuicConnectionState::Closed
    ) && let Some(reassembler) = &mut old_info.crypto_reassembler
        && !reassembler.extraction_finished()
    {
        reassembler.finish_extraction(old_info.tls_info.clone());
    }

    overwrite_if_present(&mut old_info.idle_timeout, &new_info.idle_timeout);
}

/// Merge DNS information
fn merge_dns_info(old_info: &mut DnsInfo, new_info: &DnsInfo) {
    set_if_absent(&mut old_info.query_name, &new_info.query_name);
    set_if_absent(&mut old_info.query_type, &new_info.query_type);

    // Merge response IPs (keep unique). Cap the accumulator: a long-lived
    // DNS-shaped UDP flow (the idle timeout is refreshed on every packet) would
    // otherwise grow this Vec without bound, and the `contains` dedup is a linear
    // scan, so an attacker feeding a steady stream of distinct A/AAAA answers
    // drives O(n^2) CPU and unbounded memory on the processing pipeline. The UI
    // only renders a short list and the cap is far above any real resolver answer.
    for ip in &new_info.response_ips {
        if old_info.response_ips.len() >= MAX_MERGED_RESPONSE_IPS {
            break;
        }
        if !old_info.response_ips.contains(ip) {
            old_info.response_ips.push(*ip);
        }
    }

    if new_info.is_response {
        old_info.is_response = true;
    }

    // The txid identifies the most recent transaction on this socket
    old_info.txid = new_info.txid;

    // Latest response code wins; a query packet must not erase it
    overwrite_if_present(&mut old_info.rcode, &new_info.rcode);

    // Same rule for the NODATA flag: it is only ever set on responses, and
    // the latest response describes the current transaction
    overwrite_if_present(&mut old_info.nodata, &new_info.nodata);
}

/// Merge NetBIOS request and response information.
fn merge_netbios_info(old_info: &mut NetBiosInfo, new_info: &NetBiosInfo) {
    set_if_absent(&mut old_info.name, &new_info.name);

    old_info.opcode = new_info.opcode;
    old_info.transaction_id = new_info.transaction_id;

    if new_info.is_response {
        old_info.is_response = true;
    }

    // Keep the last completed response status. A later request on the same
    // socket must not erase it before its response arrives.
    overwrite_if_present(&mut old_info.response_status, &new_info.response_status);
}

/// Apply the same role evidence to both banners and algorithm preferences.
/// Packet decoders initially put the local banner in the client slot. A
/// KEXINIT marker may later correct a port-based guess, even without a SYN.
fn orient_ssh_banners(
    info: &mut SshInfo,
    connection_direction: Option<bool>,
    local_port: u16,
    remote_port: u16,
) -> Option<bool> {
    let outgoing = info
        .outgoing_kexinit
        .as_ref()
        .and_then(|k| k.explicit_is_client);
    let incoming = info
        .incoming_kexinit
        .as_ref()
        .and_then(|k| k.explicit_is_client);
    let fallback = connection_direction.or(match (local_port, remote_port) {
        (22, 22) => None,
        (_, 22) => Some(true),
        (22, _) => Some(false),
        _ => None,
    });
    // Contradictory markers invalidate the first marker's provisional swap.
    // Restore the transport-based banners, but do not infer a negotiation.
    let conflict = outgoing.is_some() && outgoing == incoming;
    let local_is_client = if conflict {
        fallback
    } else {
        outgoing
            .or_else(|| incoming.map(|client| !client))
            .or(info.local_is_client)
            .or(fallback)
    };
    if info.local_is_client.unwrap_or(true) != local_is_client.unwrap_or(true) {
        std::mem::swap(&mut info.client_software, &mut info.server_software);
    }
    info.local_is_client = local_is_client;
    if conflict { None } else { local_is_client }
}

/// Merge SSH information
fn merge_ssh_info(
    old_info: &mut SshInfo,
    new_info: &SshInfo,
    connection_direction: Option<bool>,
    local_port: u16,
    remote_port: u16,
) {
    set_if_absent(&mut old_info.version, &new_info.version);
    let (client, server) =
        if old_info.local_is_client.unwrap_or(true) == new_info.local_is_client.unwrap_or(true) {
            (&new_info.client_software, &new_info.server_software)
        } else {
            (&new_info.server_software, &new_info.client_software)
        };
    set_if_absent(&mut old_info.client_software, client);
    set_if_absent(&mut old_info.server_software, server);

    // Update connection state to the more advanced state
    use crate::network::types::SshConnectionState;
    match (&old_info.connection_state, &new_info.connection_state) {
        (SshConnectionState::Banner, _)
        | (
            SshConnectionState::KeyExchange,
            SshConnectionState::Authentication | SshConnectionState::Established,
        )
        | (SshConnectionState::Authentication, SshConnectionState::Established) => {
            old_info.connection_state = new_info.connection_state.clone()
        }
        _ => {} // Keep existing state if it's more advanced
    }

    // Merge algorithms - prioritize final negotiated algorithms over initial offers
    match (&old_info.connection_state, &new_info.connection_state) {
        // If we're moving to Established state and new info has algorithms, use those (final negotiated)
        (_, SshConnectionState::Established) if !new_info.algorithms.is_empty() => {
            old_info.algorithms = new_info.algorithms.clone();
        }
        // Otherwise accumulate all seen algorithms
        _ => {
            for algo in &new_info.algorithms {
                if !old_info.algorithms.contains(algo) {
                    old_info.algorithms.push(algo.clone());
                }
            }
        }
    }

    set_if_absent(&mut old_info.auth_method, &new_info.auth_method);

    // Intersect outgoing and incoming KEXINIT offers into deterministic
    // negotiated algorithms per RFC 4253 §7.1 once roles are resolved, then
    // discard raw offer lists. Incompatible offers leave `negotiated` unset.
    if old_info.negotiated.is_none() {
        if let Some(neg) = &new_info.negotiated {
            old_info.negotiated = Some(neg.clone());
            old_info.outgoing_kexinit = None;
            old_info.incoming_kexinit = None;
        } else {
            if old_info.outgoing_kexinit.is_none() && new_info.outgoing_kexinit.is_some() {
                old_info
                    .outgoing_kexinit
                    .clone_from(&new_info.outgoing_kexinit);
            }
            if old_info.incoming_kexinit.is_none() && new_info.incoming_kexinit.is_some() {
                old_info
                    .incoming_kexinit
                    .clone_from(&new_info.incoming_kexinit);
            }
            let local_is_client =
                orient_ssh_banners(old_info, connection_direction, local_port, remote_port);
            if let (Some(outgoing), Some(incoming)) =
                (&old_info.outgoing_kexinit, &old_info.incoming_kexinit)
            {
                old_info.negotiated = local_is_client
                    .and_then(|local| {
                        if local {
                            negotiate_ssh_kexinit(outgoing, incoming)
                        } else {
                            negotiate_ssh_kexinit(incoming, outgoing)
                        }
                    })
                    .map(Box::new);
                old_info.outgoing_kexinit = None;
                old_info.incoming_kexinit = None;
            }
        }
    }
}

/// Merge SNMP information across packets in the same flow.
///
/// Promotes real SNMPv3 traffic (`authPriv`, `authNoPriv`, or non-discovery
/// `noAuthNoPriv`) over RFC 3414 `noAuthNoPriv` engine-ID discovery probes,
/// while preserving any observed non-discovery plaintext exchange so a later
/// `authPriv` packet on the same flow never suppresses observed plaintext.
fn merge_snmp_info(old_info: &mut SnmpInfo, new_info: &SnmpInfo) {
    old_info.pdu_type = new_info.pdu_type;

    let rank = |level: Option<SnmpV3SecurityLevel>, discovery: bool| -> u8 {
        match (level, discovery) {
            (Some(SnmpV3SecurityLevel::NoAuthNoPriv), false) => 4,
            (Some(SnmpV3SecurityLevel::AuthNoPriv), _) => 3,
            (Some(SnmpV3SecurityLevel::AuthPriv), _) => 2,
            (Some(SnmpV3SecurityLevel::NoAuthNoPriv), true) => 1,
            (None, _) => 0,
        }
    };
    if rank(new_info.v3_security_level, new_info.v3_discovery)
        >= rank(old_info.v3_security_level, old_info.v3_discovery)
        && new_info.v3_security_level.is_some()
    {
        old_info.v3_security_level = new_info.v3_security_level;
        old_info.v3_discovery = new_info.v3_discovery;
    }
}

/// Merge FTP information across packets in the same control connection.
///
/// Identity-like fields (`username`, `server_software`, `system_type`) are
/// first-wins so the first observed value is preserved across long-lived
/// sessions. Dialog state (`message_type`, `command`, `args`, `response_code`,
/// `response_message`) is latest-wins so the connection-table column reflects
/// the most recent exchange.
fn merge_ftp_info(old_info: &mut FtpInfo, new_info: &FtpInfo) {
    set_if_absent(&mut old_info.username, &new_info.username);
    set_if_absent(&mut old_info.server_software, &new_info.server_software);
    set_if_absent(&mut old_info.system_type, &new_info.system_type);
    old_info.message_type = new_info.message_type;
    if let Some(command) = &new_info.command {
        old_info.command = Some(command.clone());
        old_info.args = new_info.display_args().map(str::to_owned);
    } else if old_info.has_credential_command() {
        old_info.args = None;
    }
    if let Some(code) = new_info.response_code {
        old_info.response_code = Some(code);
        old_info.response_message = new_info.response_message.clone();
    }
}

/// Merge MQTT information
fn merge_mqtt_info(old_info: &mut MqttInfo, new_info: &MqttInfo) {
    set_if_absent(&mut old_info.version, &new_info.version);
    set_if_absent(&mut old_info.client_id, &new_info.client_id);
    set_if_absent(&mut old_info.topic, &new_info.topic);
    set_if_absent(&mut old_info.qos, &new_info.qos);
    // Always update packet_type to show the latest activity
    old_info.packet_type = new_info.packet_type;
    old_info.has_credentials |= new_info.has_credentials;
}

/// Update connection rate calculations using sliding window
fn update_connection_rates(conn: &mut Connection) {
    conn.update_rates();
}

#[cfg(test)]
mod crypto_review;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::types::{AddrKind, Protocol, ProtocolState, TcpState, TlsVersion};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn observed_http_status_merge_keeps_the_first_response_pair() {
        let make_http = |code, token: Option<&str>| HttpInfo {
            version: crate::network::types::HttpVersion::Http11,
            method: None,
            host: None,
            path: None,
            status_code: code,
            status_token: token.map(str::to_string),
            user_agent: None,
            has_basic_auth: false,
            has_bearer_auth: false,
            has_proxy_auth: false,
        };
        let mut request = make_http(None, None);
        let response = make_http(Some(200), Some("+200"));
        merge_http_info(&mut request, &response);
        assert_eq!(request.status_code, Some(200));
        assert_eq!(request.status_token.as_deref(), Some("+200"));

        let later_response = make_http(Some(404), Some("0404"));
        merge_http_info(&mut request, &later_response);
        assert_eq!(request.status_code, Some(200));
        assert_eq!(request.status_token.as_deref(), Some("+200"));

        // Older metadata with only a numeric status must not gain the token
        // of a different response; Details can use its numeric fallback.
        let mut numeric_only = make_http(Some(200), None);
        merge_http_info(&mut numeric_only, &later_response);
        assert_eq!(numeric_only.status_code, Some(200));
        assert_eq!(numeric_only.status_token, None);
    }

    #[test]
    fn quic_merge_assembles_late_metadata_after_complete_sni() {
        use crate::network::dpi::test_fixtures::{RFC9001_CLIENT_HELLO, from_hex};
        let hello = from_hex(RFC9001_CLIENT_HELLO);
        let split = hello
            .windows(11)
            .position(|bytes| bytes == b"example.com")
            .unwrap()
            + 11;
        let mut old = QuicInfo::new(1);
        old.ensure_reassembler();
        let reassembler = old.crypto_reassembler.as_mut().unwrap();
        reassembler
            .add_fragment(0, hello[..split].to_vec())
            .unwrap();
        old.tls_info = try_extract_tls_from_reassembler(reassembler, false);
        assert_eq!(
            old.tls_info.as_ref().unwrap().sni.as_deref(),
            Some("example.com")
        );
        assert!(old.tls_info.as_ref().unwrap().alpn.is_empty());
        let mut new = QuicInfo::new(1);
        new.ensure_reassembler();
        new.crypto_reassembler
            .as_mut()
            .unwrap()
            .add_fragment(split as u64, hello[split..].to_vec())
            .unwrap();
        merge_quic_info(&mut old, &new);
        assert_eq!(old.tls_info.as_ref().unwrap().alpn, vec!["alpn"]);
        assert_eq!(
            old.tls_info.as_ref().unwrap().version,
            Some(TlsVersion::Tls13)
        );
        assert!(
            old.crypto_reassembler
                .as_ref()
                .unwrap()
                .get_fragments()
                .next()
                .is_none()
        );
        merge_quic_info(&mut old, &new);
        assert!(
            old.crypto_reassembler
                .as_ref()
                .unwrap()
                .get_fragments()
                .next()
                .is_none()
        );
    }

    #[test]
    fn quic_merge_complete_packet_releases_old_partial_handshake() {
        use crate::network::dpi::test_fixtures::{RFC9001_CLIENT_HELLO, from_hex};
        let hello = from_hex(RFC9001_CLIENT_HELLO);
        let mut old = QuicInfo::new(1);
        old.ensure_reassembler();
        old.crypto_reassembler
            .as_mut()
            .unwrap()
            .add_fragment(0, hello[..20].to_vec())
            .unwrap();
        let mut new = QuicInfo::new(1);
        new.ensure_reassembler();
        let reassembler = new.crypto_reassembler.as_mut().unwrap();
        reassembler.add_fragment(0, hello).unwrap();
        new.tls_info = try_extract_tls_from_reassembler(reassembler, false);
        merge_quic_info(&mut old, &new);
        assert_eq!(old.tls_info.as_ref().unwrap().alpn, vec!["alpn"]);
        assert!(
            old.crypto_reassembler
                .as_ref()
                .unwrap()
                .extraction_finished()
        );
        assert!(
            old.crypto_reassembler
                .as_ref()
                .unwrap()
                .get_fragments()
                .next()
                .is_none()
        );
    }

    #[test]
    fn quic_merge_close_releases_incomplete_handshake() {
        let mut old = QuicInfo::new(1);
        old.ensure_reassembler();
        old.crypto_reassembler
            .as_mut()
            .unwrap()
            .add_fragment(0, vec![1; 20])
            .unwrap();
        let mut closed = QuicInfo::new(1);
        closed.connection_state = QuicConnectionState::Closed;
        merge_quic_info(&mut old, &closed);
        assert!(
            old.crypto_reassembler
                .as_ref()
                .unwrap()
                .extraction_finished()
        );
        assert!(
            old.crypto_reassembler
                .as_ref()
                .unwrap()
                .get_fragments()
                .next()
                .is_none()
        );
    }

    #[test]
    fn quic_merge_adopts_tracking_id_when_connection_id_already_present() {
        // An earlier non-tracking packet (e.g. Retry, Handshake, or non-CRYPTO
        // Initial) already populated `connection_id` while leaving
        // `connection_id_hex` unset.
        let mut old = QuicInfo::new(1);
        old.connection_id = vec![0xaa, 0xbb, 0xcc, 0xdd];
        old.connection_id_hex = None;

        let mut client_initial = QuicInfo::new(1);
        client_initial.connection_id = vec![0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        client_initial.connection_id_hex = Some("83:94:c8:f0:3e:51:57:08".to_string());
        client_initial.has_crypto_frame = true;

        merge_quic_info(&mut old, &client_initial);
        assert_eq!(
            old.connection_id_hex.as_deref(),
            Some("83:94:c8:f0:3e:51:57:08")
        );
        assert_eq!(old.connection_id, client_initial.connection_id);

        // Once set, a later packet carrying a different tracking ID must not
        // overwrite the original connection tracking ID.
        let mut later = QuicInfo::new(1);
        later.connection_id = vec![0x01, 0x02, 0x03, 0x04];
        later.connection_id_hex = Some("01:02:03:04".to_string());
        merge_quic_info(&mut old, &later);
        assert_eq!(
            old.connection_id_hex.as_deref(),
            Some("83:94:c8:f0:3e:51:57:08")
        );
        assert_eq!(old.connection_id, client_initial.connection_id);
    }

    fn create_test_connection() -> Connection {
        Connection::new(
            Protocol::Tcp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 12345),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
            ProtocolState::Tcp(TcpState::Established),
        )
    }

    fn create_test_packet(is_outgoing: bool, fin: bool) -> ParsedPacket {
        use crate::network::protocol::tcp::{TcpFlags, TcpHeaderInfo};

        let mut packet = ParsedPacket::test_tcp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 12345),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
            TcpHeaderInfo {
                seq: 1000,
                ack: 2000,
                window: 65535,
                flags: TcpFlags {
                    syn: false,
                    ack: false,
                    fin,
                    rst: false,
                },
                payload_len: 60, // Simulated payload length
                window_scale: None,
                mss: None,
            },
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 100;
        packet
    }

    #[test]
    fn test_merge_dns_response_ips_is_capped() {
        // A sustained DNS-shaped flow must not grow response_ips without bound.
        // Feed far more distinct answer IPs than the cap and confirm it stops.
        let mut old = DnsInfo {
            query_name: Some("example.com".to_string()),
            query_type: None,
            response_ips: Vec::new(),
            is_response: true,
            txid: 0x1234,
            rcode: Some(0),
            nodata: None,
        };

        for i in 0..(MAX_MERGED_RESPONSE_IPS as u32 * 4) {
            let octets = i.to_be_bytes();
            let new = DnsInfo {
                query_name: None,
                query_type: None,
                response_ips: vec![IpAddr::V4(Ipv4Addr::new(
                    10, octets[1], octets[2], octets[3],
                ))],
                is_response: true,
                txid: 0x1234,
                rcode: Some(0),
                nodata: None,
            };
            merge_dns_info(&mut old, &new);
        }

        assert_eq!(old.response_ips.len(), MAX_MERGED_RESPONSE_IPS);
    }

    /// A `[PARTIAL]` SNI is promoted to a complete one, but only the SNI
    /// field: everything already observed stays first-wins.
    #[test]
    fn test_merge_tls_info_promotes_partial_sni_per_field() {
        let mut dst = Some(TlsInfo {
            version: None,
            sni: Some("exa[PARTIAL]".to_string()),
            alpn: vec!["h3".to_string()],
            cipher_suite: None,
            alert: None,
            ..TlsInfo::new()
        });
        let src = Some(TlsInfo {
            version: Some(TlsVersion::Tls13),
            sni: Some("example.com".to_string()),
            alpn: Vec::new(),
            cipher_suite: None,
            alert: None,
            ..TlsInfo::new()
        });

        assert!(merge_tls_info(&mut dst, &src));
        let merged = dst.as_ref().unwrap();
        assert_eq!(merged.sni.as_deref(), Some("example.com"));
        assert_eq!(merged.alpn, vec!["h3".to_string()]);
        assert_eq!(merged.version, Some(TlsVersion::Tls13));

        // A complete SNI is never displaced by a later one.
        let other = Some(TlsInfo {
            version: None,
            sni: Some("other.example".to_string()),
            alpn: Vec::new(),
            cipher_suite: None,
            alert: None,
            ..TlsInfo::new()
        });
        assert!(!merge_tls_info(&mut dst, &other));
        assert_eq!(dst.unwrap().sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn test_merge_tls_info_fills_missing_sni() {
        let mut dst = Some(TlsInfo {
            version: Some(TlsVersion::Tls12),
            sni: None,
            alpn: Vec::new(),
            cipher_suite: Some(0x1301),
            alert: None,
            ..TlsInfo::new()
        });
        let src = Some(TlsInfo {
            version: Some(TlsVersion::Tls13),
            sni: Some("example.com".to_string()),
            alpn: Vec::new(),
            cipher_suite: Some(0x1302),
            alert: None,
            ..TlsInfo::new()
        });

        assert!(merge_tls_info(&mut dst, &src));
        let merged = dst.unwrap();
        assert_eq!(merged.sni.as_deref(), Some("example.com"));
        assert_eq!(merged.version, Some(TlsVersion::Tls12));
        assert_eq!(merged.cipher_suite, Some(0x1301));
    }

    #[test]
    fn test_merge_tls_info_server_negotiated_version_and_kex_override_client_offer() {
        use crate::network::types::TlsDowngradeCanary;

        let client_hello = Some(TlsInfo {
            version: Some(TlsVersion::Tls13),
            version_from_server: false,
            client_offered_tls13: true,
            sni: Some("legacy.example".to_string()),
            key_exchange_group: Some(0x11ec),
            key_exchange_from_server: false,
            ech_present: true,
            ..TlsInfo::new()
        });
        let server_hello = Some(TlsInfo {
            version: Some(TlsVersion::Tls10),
            version_from_server: true,
            cipher_suite: Some(0x002f),
            key_exchange_group: Some(0x001d),
            key_exchange_from_server: true,
            extended_master_secret: Some(false),
            encrypt_then_mac: Some(false),
            downgrade_canary: Some(TlsDowngradeCanary::Tls11OrBelow),
            ..TlsInfo::new()
        });

        // ClientHello first, then ServerHello: server's negotiated version & KEX win.
        let mut forward = client_hello.clone();
        assert!(merge_tls_info(&mut forward, &server_hello));
        let merged = forward.unwrap();
        assert_eq!(merged.version, Some(TlsVersion::Tls10));
        assert!(merged.version_from_server);
        assert!(merged.client_offered_tls13);
        assert!(merged.is_downgrade_detected());
        assert_eq!(merged.key_exchange_group, Some(0x001d));
        assert!(merged.key_exchange_from_server);
        assert!(merged.ech_present);
        assert_eq!(merged.extended_master_secret, Some(false));

        // ServerHello first, then ClientHello: late ClientHello must not clobber server version.
        let mut reverse = server_hello;
        assert!(merge_tls_info(&mut reverse, &client_hello));
        let merged = reverse.unwrap();
        assert_eq!(merged.version, Some(TlsVersion::Tls10));
        assert!(merged.version_from_server);
        assert!(merged.client_offered_tls13);
        assert!(merged.is_downgrade_detected());
        assert_eq!(merged.key_exchange_group, Some(0x001d));
        assert!(merged.key_exchange_from_server);
        assert_eq!(merged.sni.as_deref(), Some("legacy.example"));
    }

    #[test]
    fn test_merge_tls_info_promotes_reassembled_key_share_and_handles_provisional_server_version() {
        // 1. Reassembled QUIC ClientHello `key_share` replaces earlier `supported_groups` fallback.
        let mut quic_tls = Some(TlsInfo {
            version: Some(TlsVersion::Tls13),
            key_exchange_group: Some(0x001d), // x25519 from supported_groups fallback
            key_exchange_from_key_share: false,
            key_exchange_from_server: false,
            ..TlsInfo::new()
        });
        let reassembled_client_key_share = Some(TlsInfo {
            version: Some(TlsVersion::Tls13),
            key_exchange_group: Some(0x11ec), // X25519MLKEM768 from actual key_share
            key_exchange_from_key_share: true,
            key_exchange_from_server: false,
            ..TlsInfo::new()
        });
        assert!(merge_tls_info(&mut quic_tls, &reassembled_client_key_share));
        let merged = quic_tls.as_ref().unwrap();
        assert_eq!(merged.key_exchange_group, Some(0x11ec));
        assert!(merged.key_exchange_from_key_share);
        assert!(!merged.key_exchange_from_server);

        // 2. Provisional TLS 1.2 from a truncated TLS 1.3 ServerHello is replaced once a
        //    complete TLS 1.3 ServerHello with `supported_versions` arrives.
        let mut provisional = Some(TlsInfo {
            version: Some(TlsVersion::Tls12),
            version_from_server: false,
            cipher_suite: Some(0x1301),
            ..TlsInfo::new()
        });
        let negotiated_tls13 = Some(TlsInfo {
            version: Some(TlsVersion::Tls13),
            version_from_server: true,
            cipher_suite: Some(0x1301),
            key_exchange_group: Some(0x11ec),
            key_exchange_from_key_share: true,
            key_exchange_from_server: true,
            ..TlsInfo::new()
        });
        assert!(merge_tls_info(&mut provisional, &negotiated_tls13));
        let merged = provisional.unwrap();
        assert_eq!(merged.version, Some(TlsVersion::Tls13));
        assert!(merged.version_from_server);
        assert_eq!(merged.key_exchange_group, Some(0x11ec));
        assert!(merged.key_exchange_from_server);
    }

    #[test]
    fn inbound_ssh_banners_follow_the_initiator_or_explicit_kex_role() {
        use crate::network::dpi::analyze_tcp_packet;
        use crate::network::types::SshKexInit;
        for (port, direction) in [(22, Some(false)), (2222, None)] {
            let mut conn = create_test_connection();
            conn.local_addr.set_port(port);
            conn.remote_addr.set_port(50100);
            conn.connection_direction = direction;
            for (outgoing, payload) in [
                (true, b"SSH-2.0-LocalServer\r\n".as_slice()),
                (false, b"SSH-2.0-RemoteClient\r\n"),
            ] {
                let mut packet = create_test_packet(outgoing, false);
                packet.dpi_result = analyze_tcp_packet(payload, port, 50100, outgoing);
                apply_packet(&mut conn, &packet, SystemTime::now());
            }
            if direction.is_none() {
                let mut packet = create_test_packet(true, false);
                packet.dpi_result = Some(DpiResult {
                    application: ApplicationProtocol::Ssh(SshInfo {
                        outgoing_kexinit: Some(Box::new(SshKexInit {
                            explicit_is_client: Some(false),
                            ..Default::default()
                        })),
                        ..Default::default()
                    }),
                });
                apply_packet(&mut conn, &packet, SystemTime::now());
            }
            let ApplicationProtocol::Ssh(info) = conn.dpi_info.unwrap().application else {
                panic!("expected SSH");
            };
            assert_eq!(info.server_software.as_deref(), Some("LocalServer"));
            assert_eq!(info.client_software.as_deref(), Some("RemoteClient"));
        }
    }

    #[test]
    fn conflicting_ssh_roles_restore_banner_direction_in_either_order() {
        use crate::network::types::SshKexInit;

        let offer = Box::new(SshKexInit {
            explicit_is_client: Some(true),
            kex_algorithms: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            cipher_c2s: vec!["aes128-gcm@openssh.com".into()],
            cipher_s2c: vec!["aes128-gcm@openssh.com".into()],
            compression_c2s: vec!["none".into()],
            compression_s2c: vec!["none".into()],
            ..Default::default()
        });
        let local = SshInfo {
            outgoing_kexinit: Some(offer.clone()),
            ..Default::default()
        };
        let remote = SshInfo {
            incoming_kexinit: Some(offer),
            ..Default::default()
        };
        for (direction, port, expected) in [
            (Some(true), 22, Some(true)), // TCP initiator outranks port 22.
            (None, 22, Some(false)),
            (None, 2222, None),
        ] {
            for order in [[&local, &remote], [&remote, &local]] {
                let mut info = SshInfo {
                    client_software: Some("local".into()),
                    server_software: Some("remote".into()),
                    ..Default::default()
                };
                for packet in order {
                    merge_ssh_info(&mut info, packet, direction, port, 50100);
                }
                assert!(info.negotiated.is_none());
                assert_eq!(info.local_is_client, expected);
                let (client, server) = if expected == Some(false) {
                    ("remote", "local")
                } else {
                    ("local", "remote")
                };
                assert_eq!(info.client_software.as_deref(), Some(client));
                assert_eq!(info.server_software.as_deref(), Some(server));
            }
        }
    }

    #[test]
    fn test_merge_ssh_kexinit_resolves_outbound_inbound_and_rejects_incompatible() {
        use crate::network::dpi::is_ssh_terrapin_vulnerable;
        use crate::network::types::SshKexInit;

        // 1. Outbound session: outgoing = client, incoming = server.
        let mut ssh = SshInfo {
            outgoing_kexinit: Some(Box::new(SshKexInit {
                kex_algorithms: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                cipher_c2s: vec!["chacha20-poly1305@openssh.com".into()],
                cipher_s2c: vec!["chacha20-poly1305@openssh.com".into()],
                mac_c2s: vec!["hmac-sha2-256".into()],
                mac_s2c: vec!["hmac-sha2-256".into()],
                has_strict_kex_c: true,
                has_strict_kex_s: false,
                explicit_is_client: Some(true),
                compression_c2s: vec!["none".into()],
                compression_s2c: vec!["none".into()],
                truncated_fields: 0,
            })),
            ..SshInfo::default()
        };
        let server = SshInfo {
            incoming_kexinit: Some(Box::new(SshKexInit {
                kex_algorithms: vec!["curve25519-sha256".into(), "mlkem768x25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                cipher_c2s: vec!["chacha20-poly1305@openssh.com".into()],
                cipher_s2c: vec!["chacha20-poly1305@openssh.com".into()],
                mac_c2s: vec!["hmac-sha2-256".into()],
                mac_s2c: vec!["hmac-sha2-256".into()],
                has_strict_kex_c: false,
                has_strict_kex_s: true,
                explicit_is_client: Some(false),
                compression_c2s: vec!["none".into()],
                compression_s2c: vec!["none".into()],
                truncated_fields: 0,
            })),
            ..SshInfo::default()
        };

        merge_ssh_info(&mut ssh, &server, Some(true), 50000, 22);
        let neg = ssh.negotiated.as_ref().expect("negotiated should resolve");
        assert_eq!(neg.kex.as_deref(), Some("mlkem768x25519-sha256"));
        assert!(neg.strict_kex);
        assert!(ssh.outgoing_kexinit.is_none());
        assert!(ssh.incoming_kexinit.is_none());

        // 2. Inbound sshd (local port 2222): legacy client (no ext-info/kex-strict) connects to
        //    modern local sshd (`kex-strict-s`). Must resolve incoming=client, outgoing=server
        //    and detect Terrapin exposure.
        let mut inbound = SshInfo {
            incoming_kexinit: Some(Box::new(SshKexInit {
                kex_algorithms: vec!["curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                cipher_c2s: vec![
                    "chacha20-poly1305@openssh.com".into(),
                    "aes256-gcm@openssh.com".into(),
                ],
                cipher_s2c: vec![
                    "chacha20-poly1305@openssh.com".into(),
                    "aes256-gcm@openssh.com".into(),
                ],
                mac_c2s: vec!["hmac-sha2-256".into()],
                mac_s2c: vec!["hmac-sha2-256".into()],
                has_strict_kex_c: false,
                has_strict_kex_s: false,
                explicit_is_client: None,
                compression_c2s: vec!["none".into()],
                compression_s2c: vec!["none".into()],
                truncated_fields: 0,
            })),
            ..SshInfo::default()
        };
        let local_sshd = SshInfo {
            outgoing_kexinit: Some(Box::new(SshKexInit {
                kex_algorithms: vec!["curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                cipher_c2s: vec![
                    "aes256-gcm@openssh.com".into(),
                    "chacha20-poly1305@openssh.com".into(),
                ],
                cipher_s2c: vec![
                    "aes256-gcm@openssh.com".into(),
                    "chacha20-poly1305@openssh.com".into(),
                ],
                mac_c2s: vec!["hmac-sha2-256".into()],
                mac_s2c: vec!["hmac-sha2-256".into()],
                has_strict_kex_c: false,
                has_strict_kex_s: true,
                explicit_is_client: Some(false),
                compression_c2s: vec!["none".into()],
                compression_s2c: vec!["none".into()],
                truncated_fields: 0,
            })),
            ..SshInfo::default()
        };
        merge_ssh_info(&mut inbound, &local_sshd, Some(false), 2222, 54321);
        let neg_in = inbound
            .negotiated
            .as_ref()
            .expect("inbound legacy client + modern sshd should negotiate");
        // Client preference wins (chacha20-poly1305), not server preference (aes256-gcm).
        assert_eq!(
            neg_in.cipher_c2s.as_deref(),
            Some("chacha20-poly1305@openssh.com")
        );
        assert!(!neg_in.strict_kex);
        assert!(is_ssh_terrapin_vulnerable(neg_in));

        // 3. Incompatible offers (disjoint KEX) must leave `negotiated == None`.
        let mut failed = SshInfo {
            outgoing_kexinit: Some(Box::new(SshKexInit {
                kex_algorithms: vec!["mlkem768x25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                cipher_c2s: vec!["chacha20-poly1305@openssh.com".into()],
                cipher_s2c: vec!["chacha20-poly1305@openssh.com".into()],
                explicit_is_client: Some(true),
                ..SshKexInit::default()
            })),
            ..SshInfo::default()
        };
        let incompat = SshInfo {
            incoming_kexinit: Some(Box::new(SshKexInit {
                kex_algorithms: vec!["curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                cipher_c2s: vec!["chacha20-poly1305@openssh.com".into()],
                cipher_s2c: vec!["chacha20-poly1305@openssh.com".into()],
                explicit_is_client: Some(false),
                ..SshKexInit::default()
            })),
            ..SshInfo::default()
        };
        merge_ssh_info(&mut failed, &incompat, Some(true), 50000, 22);
        assert!(failed.negotiated.is_none());
        assert!(failed.outgoing_kexinit.is_none());
        assert!(failed.incoming_kexinit.is_none());
    }

    #[test]
    fn test_merge_snmp_promotes_auth_priv_over_discovery_but_preserves_plaintext() {
        use crate::network::types::{SnmpPduType, SnmpVersion};

        let mut flow = SnmpInfo {
            version: SnmpVersion::V3,
            community: None,
            pdu_type: SnmpPduType::GetRequest,
            v3_security_level: Some(SnmpV3SecurityLevel::NoAuthNoPriv),
            v3_discovery: true,
        };
        let encrypted = SnmpInfo {
            version: SnmpVersion::V3,
            community: None,
            pdu_type: SnmpPduType::Encrypted,
            v3_security_level: Some(SnmpV3SecurityLevel::AuthPriv),
            v3_discovery: false,
        };
        merge_snmp_info(&mut flow, &encrypted);
        assert_eq!(flow.v3_security_level, Some(SnmpV3SecurityLevel::AuthPriv));
        assert!(!flow.v3_discovery);

        // A later discovery/Report packet must not downgrade an established authPriv flow.
        let report = SnmpInfo {
            version: SnmpVersion::V3,
            community: None,
            pdu_type: SnmpPduType::Report,
            v3_security_level: Some(SnmpV3SecurityLevel::NoAuthNoPriv),
            v3_discovery: true,
        };
        merge_snmp_info(&mut flow, &report);
        assert_eq!(flow.v3_security_level, Some(SnmpV3SecurityLevel::AuthPriv));

        // Non-discovery plaintext (authNoPriv) observed after authPriv must be preserved,
        // and a subsequent authPriv packet must NOT erase the plaintext observation.
        let auth_no_priv = SnmpInfo {
            version: SnmpVersion::V3,
            community: None,
            pdu_type: SnmpPduType::GetRequest,
            v3_security_level: Some(SnmpV3SecurityLevel::AuthNoPriv),
            v3_discovery: false,
        };
        merge_snmp_info(&mut flow, &auth_no_priv);
        assert_eq!(
            flow.v3_security_level,
            Some(SnmpV3SecurityLevel::AuthNoPriv)
        );
        merge_snmp_info(&mut flow, &encrypted);
        assert_eq!(
            flow.v3_security_level,
            Some(SnmpV3SecurityLevel::AuthNoPriv)
        );

        // Non-discovery noAuthNoPriv likewise dominates authPriv.
        let plain_no_auth = SnmpInfo {
            version: SnmpVersion::V3,
            community: None,
            pdu_type: SnmpPduType::GetRequest,
            v3_security_level: Some(SnmpV3SecurityLevel::NoAuthNoPriv),
            v3_discovery: false,
        };
        merge_snmp_info(&mut flow, &plain_no_auth);
        merge_snmp_info(&mut flow, &encrypted);
        assert_eq!(
            flow.v3_security_level,
            Some(SnmpV3SecurityLevel::NoAuthNoPriv)
        );
        assert!(!flow.v3_discovery);
    }

    #[test]
    fn test_merge_ftp_clears_stale_args_and_drops_credential_args() {
        use crate::network::types::FtpMessageType;

        let mut flow = FtpInfo {
            message_type: FtpMessageType::Request,
            command: Some("USER".into()),
            args: Some("alice".into()),
            response_code: None,
            response_message: None,
            username: Some("alice".into()),
            server_software: None,
            system_type: None,
        };

        // A response preserves the last request's command/args pair.
        let reply_331 = FtpInfo {
            message_type: FtpMessageType::Response,
            command: None,
            args: None,
            response_code: Some(331),
            response_message: Some("Password required".into()),
            username: None,
            server_software: None,
            system_type: None,
        };
        merge_ftp_info(&mut flow, &reply_331);
        assert_eq!(flow.command.as_deref(), Some("USER"));
        assert_eq!(flow.args.as_deref(), Some("alice"));
        assert_eq!(flow.response_code, Some(331));

        // PASS (even if args was populated manually) must clear stale USER args
        // and never retain the password.
        let pass = FtpInfo {
            message_type: FtpMessageType::Request,
            command: Some("PASS".into()),
            args: Some("sentinel-password".into()),
            response_code: None,
            response_message: None,
            username: None,
            server_software: None,
            system_type: None,
        };
        merge_ftp_info(&mut flow, &pass);
        assert_eq!(flow.command.as_deref(), Some("PASS"));
        assert_eq!(flow.args, None);
        assert_eq!(flow.username.as_deref(), Some("alice"));
        assert!(!format!("{flow:?}").contains("sentinel-password"));

        // A later argument-less command must not keep the previous command's args.
        let retr = FtpInfo {
            message_type: FtpMessageType::Request,
            command: Some("RETR".into()),
            args: Some("/pub/file.iso".into()),
            response_code: None,
            response_message: None,
            username: None,
            server_software: None,
            system_type: None,
        };
        merge_ftp_info(&mut flow, &retr);
        assert_eq!(flow.command.as_deref(), Some("RETR"));
        assert_eq!(flow.args.as_deref(), Some("/pub/file.iso"));

        let quit = FtpInfo {
            message_type: FtpMessageType::Request,
            command: Some("QUIT".into()),
            args: None,
            response_code: None,
            response_message: None,
            username: None,
            server_software: None,
            system_type: None,
        };
        merge_ftp_info(&mut flow, &quit);
        assert_eq!(flow.command.as_deref(), Some("QUIT"));
        assert_eq!(flow.args, None);
    }

    /// A follow-up query on the same socket must not erase the last response
    /// code, while the txid always tracks the most recent transaction.
    #[test]
    fn test_merge_dns_keeps_rcode_and_tracks_latest_txid() {
        let mut old = DnsInfo {
            query_name: Some("example.com".to_string()),
            query_type: None,
            response_ips: Vec::new(),
            is_response: true,
            txid: 0x1111,
            rcode: Some(3),
            nodata: None,
        };
        let new_query = DnsInfo {
            query_name: None,
            query_type: None,
            response_ips: Vec::new(),
            is_response: false,
            txid: 0x2222,
            rcode: None,
            nodata: None,
        };

        merge_dns_info(&mut old, &new_query);
        assert_eq!(old.txid, 0x2222);
        assert_eq!(old.rcode, Some(3), "a query must not erase the last rcode");

        let new_response = DnsInfo {
            query_name: None,
            query_type: None,
            response_ips: Vec::new(),
            is_response: true,
            txid: 0x2222,
            rcode: Some(0),
            nodata: None,
        };
        merge_dns_info(&mut old, &new_response);
        assert_eq!(old.rcode, Some(0), "the latest response code wins");
    }

    #[test]
    fn test_merge_netbios_keeps_status_and_tracks_latest_transaction() {
        use crate::network::types::{NetBiosOpcode, NetBiosResponseStatus, NetBiosService};

        let mut old = NetBiosInfo {
            service: NetBiosService::NameService,
            opcode: NetBiosOpcode::Response,
            name: Some("FILESERVER".to_string()),
            transaction_id: 0x1111,
            is_response: true,
            response_status: Some(NetBiosResponseStatus::NameService(3)),
        };
        let new_query = NetBiosInfo {
            service: NetBiosService::NameService,
            opcode: NetBiosOpcode::Query,
            name: None,
            transaction_id: 0x2222,
            is_response: false,
            response_status: None,
        };

        merge_netbios_info(&mut old, &new_query);
        assert_eq!(old.opcode, NetBiosOpcode::Query);
        assert_eq!(old.transaction_id, 0x2222);
        assert_eq!(
            old.response_status,
            Some(NetBiosResponseStatus::NameService(3)),
            "a request must not erase the last response status"
        );

        let new_response = NetBiosInfo {
            service: NetBiosService::NameService,
            opcode: NetBiosOpcode::Response,
            name: None,
            transaction_id: 0x2222,
            is_response: true,
            response_status: Some(NetBiosResponseStatus::NameService(0)),
        };
        merge_netbios_info(&mut old, &new_response);
        assert_eq!(old.opcode, NetBiosOpcode::Response);
        assert_eq!(
            old.response_status,
            Some(NetBiosResponseStatus::NameService(0))
        );
    }

    #[test]
    fn test_merge_packet_into_connection() {
        let mut conn = create_test_connection();
        let packet = create_test_packet(true, false);

        let _tcp_events = merge_packet_into_connection(&mut conn, &packet, SystemTime::now());

        assert_eq!(conn.packets_sent, 1);
        assert_eq!(conn.bytes_sent, 100);
        assert_eq!(conn.packets_received, 0);
    }

    #[test]
    fn test_create_connection_from_packet() {
        let packet = create_test_packet(false, false);
        let conn = create_connection_from_packet(&packet, SystemTime::now());

        assert_eq!(conn.packets_received, 1);
        assert_eq!(conn.bytes_received, 100);
        assert_eq!(conn.packets_sent, 0);
    }

    #[test]
    fn vlan_observations_accumulate_without_duplicates_or_erasure() {
        let mut packet = create_test_packet(true, false);
        packet.vlan_id = Some(42);
        let mut conn = create_connection_from_packet(&packet, SystemTime::now());
        assert_eq!(conn.observed_vlan_ids, [42]);

        packet.is_outgoing = false;
        for vlan_id in [
            None,
            Some(42),
            Some(100),
            Some(0),
            Some(42),
            Some(65535),
            None,
        ] {
            packet.vlan_id = vlan_id;
            merge_packet_into_connection(&mut conn, &packet, SystemTime::now());
        }
        assert_eq!(conn.observed_vlan_ids, [0, 42, 100]);
        assert_eq!(conn.snapshot_clone().observed_vlan_ids, [0, 42, 100]);
        let fresh = create_connection_from_packet(&packet, SystemTime::now());
        assert!(fresh.observed_vlan_ids.is_empty());
    }

    #[test]
    fn endpoint_kinds_are_copied_and_refreshed_on_merge() {
        let mut packet = create_test_packet(false, false);
        packet.local_addr_kind = AddrKind::Broadcast;
        let conn = create_connection_from_packet(&packet, SystemTime::now());
        assert_eq!(conn.local_addr_kind, AddrKind::Broadcast);
        assert_eq!(conn.remote_addr_kind, AddrKind::Unicast);

        // A connection first seen before a refresh added its subnet self-heals
        // when a later packet carries the corrected kind.
        let stale = create_test_packet(false, false);
        let mut conn = create_connection_from_packet(&stale, SystemTime::now());
        assert_eq!(conn.local_addr_kind, AddrKind::Unicast);
        merge_packet_into_connection(&mut conn, &packet, SystemTime::now());
        assert_eq!(conn.local_addr_kind, AddrKind::Broadcast);
    }

    #[test]
    fn gateway_flag_is_copied_and_refreshed_on_merge() {
        let mut packet = create_test_packet(false, false);
        packet.remote_is_gateway = true;
        let mut conn = create_connection_from_packet(&packet, SystemTime::now());
        assert!(conn.remote_is_gateway);

        // A route change is reflected by the next packet after the refresh.
        packet.remote_is_gateway = false;
        merge_packet_into_connection(&mut conn, &packet, SystemTime::now());
        assert!(!conn.remote_is_gateway);
    }

    #[test]
    fn test_tcp_state_transitions() {
        // Test SYN -> SYN_SENT
        let flags = TcpFlags {
            syn: true,
            ack: false,
            fin: false,
            rst: false,
        };
        let new_state = update_tcp_state(TcpState::Unknown, &flags, true);
        assert_eq!(new_state, TcpState::SynSent);

        // Test SYN-ACK -> ESTABLISHED
        let flags = TcpFlags {
            syn: true,
            ack: true,
            fin: false,
            rst: false,
        };
        let new_state = update_tcp_state(TcpState::SynSent, &flags, false);
        assert_eq!(new_state, TcpState::Established);

        // Test FIN -> FIN_WAIT_1
        let flags = TcpFlags {
            syn: false,
            ack: false,
            fin: true,
            rst: false,
        };
        let new_state = update_tcp_state(TcpState::Established, &flags, true);
        assert_eq!(new_state, TcpState::FinWait1);

        // Test RST -> CLOSED
        let flags = TcpFlags {
            syn: false,
            ack: false,
            fin: false,
            rst: true,
        };
        let new_state = update_tcp_state(TcpState::Established, &flags, true);
        assert_eq!(new_state, TcpState::Closed);
    }

    #[test]
    fn test_tcp_passive_open_and_close() {
        // A local listener: the peer connects, then closes first, with no
        // data sent by this host in between.
        let flags = |syn, ack, fin| TcpFlags {
            syn,
            ack,
            fin,
            rst: false,
        };
        let steps = [
            (flags(true, false, false), false, TcpState::SynReceived),
            (flags(true, true, false), true, TcpState::SynReceived),
            // the peer's ACK of the SYN-ACK completes the handshake
            (flags(false, true, false), false, TcpState::Established),
            (flags(false, true, true), false, TcpState::CloseWait),
            (flags(false, true, true), true, TcpState::LastAck),
            (flags(false, true, false), false, TcpState::Closed),
        ];
        let mut state = TcpState::Unknown;
        for (i, (flags, is_outgoing, expected)) in steps.iter().enumerate() {
            state = update_tcp_state(state, flags, *is_outgoing);
            assert_eq!(state, *expected, "step {i}");
        }

        // An ACK of ours also shows the handshake completed, when the peer's
        // ACK was not captured.
        let state = update_tcp_state(TcpState::SynReceived, &flags(false, true, false), true);
        assert_eq!(state, TcpState::Established);
    }

    use crate::network::types::TcpAnalytics;

    /// Fixed capture-time base for segment tests that don't care about time.
    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000)
    }

    /// Send one outbound data segment. Window and ack are irrelevant here.
    fn send(analytics: &mut TcpAnalytics, seq: u32, len: u32) {
        send_at(analytics, seq, len, t0());
    }

    /// Baseline segment shared by the helpers below: a bare inbound ACK with
    /// the largest unscaled window (65535 is deliberately not a `Default`).
    fn base_segment() -> TcpSegment {
        TcpSegment {
            seq: 0,
            ack: 0,
            window: 65535,
            payload_len: 0,
            is_outgoing: false,
            has_ack_flag: true,
            is_syn: false,
            is_fin: false,
            is_rst: false,
            window_scale: None,
            mss: None,
        }
    }

    fn send_at(analytics: &mut TcpAnalytics, seq: u32, len: u32, at: SystemTime) {
        analyze_tcp_segment(
            analytics,
            TcpSegment {
                seq,
                payload_len: len,
                is_outgoing: true,
                has_ack_flag: false,
                ..base_segment()
            },
            at,
        );
    }

    /// Receive one inbound segment.
    fn recv(analytics: &mut TcpAnalytics, seq: u32, ack: u32, len: u32) -> TcpMergeEvents {
        recv_at(analytics, seq, ack, len, t0())
    }

    fn recv_at(
        analytics: &mut TcpAnalytics,
        seq: u32,
        ack: u32,
        len: u32,
        at: SystemTime,
    ) -> TcpMergeEvents {
        analyze_tcp_segment(
            analytics,
            TcpSegment {
                seq,
                ack,
                payload_len: len,
                ..base_segment()
            },
            at,
        )
    }

    /// One data segment in the given direction advertising `window`.
    fn window_segment(analytics: &mut TcpAnalytics, window: u16, is_outgoing: bool) {
        analyze_tcp_segment(
            analytics,
            TcpSegment {
                seq: 1,
                ack: 1,
                window,
                is_outgoing,
                ..base_segment()
            },
            t0(),
        );
    }

    /// One inbound bare ACK carrying a specific ack number and window.
    fn window_recv_ack(analytics: &mut TcpAnalytics, ack: u32, window: u16) {
        analyze_tcp_segment(
            analytics,
            TcpSegment {
                ack,
                window,
                ..base_segment()
            },
            t0(),
        );
    }

    /// One inbound RST, which advertises a zero window.
    fn reset_recv(analytics: &mut TcpAnalytics) {
        analyze_tcp_segment(
            analytics,
            TcpSegment {
                seq: 1,
                ack: 1,
                window: 0,
                is_rst: true,
                ..base_segment()
            },
            t0(),
        );
    }

    fn window_send(analytics: &mut TcpAnalytics, window: u16) {
        window_segment(analytics, window, true);
    }

    fn window_recv(analytics: &mut TcpAnalytics, window: u16) {
        window_segment(analytics, window, false);
    }

    /// One SYN (or SYN-ACK, via `is_outgoing`/`ack`) with the given
    /// window-scale verdict and a raw window of 65535.
    fn syn(analytics: &mut TcpAnalytics, is_outgoing: bool, window_scale: SynWindowScale) {
        analyze_tcp_segment(
            analytics,
            TcpSegment {
                payload_len: 1,
                is_outgoing,
                has_ack_flag: !is_outgoing,
                is_syn: true,
                window_scale: Some(window_scale),
                ..base_segment()
            },
            t0(),
        );
    }

    #[test]
    fn window_scale_applies_after_observed_handshake() {
        let mut a = TcpAnalytics::new();
        syn(&mut a, true, SynWindowScale::Present(7));
        let out = a.last_window_out.unwrap();
        assert_eq!(out.shift, 0, "SYN windows are never scaled");
        assert!(out.scale_known, "a SYN window is an exact byte count");
        syn(&mut a, false, SynWindowScale::Present(8));
        assert_eq!(
            a.last_window_in.unwrap().shift,
            0,
            "SYN-ACK windows are never scaled"
        );

        recv(&mut a, 1, 1, 100);
        let inbound = a.last_window_in.unwrap();
        assert_eq!(inbound.shift, 8, "inbound uses the remote's shift");
        assert_eq!(inbound.bytes(), 65535 << 8);

        send(&mut a, 1, 100);
        let outbound = a.last_window_out.unwrap();
        assert_eq!(outbound.shift, 7, "outbound uses the local shift");
        assert_eq!(outbound.bytes(), 65535 << 7);
    }

    /// A SYN (or SYN-ACK) packet advertising `shift`, as the parser hands it
    /// to the tracker.
    fn syn_packet(is_outgoing: bool, is_syn_ack: bool, shift: u8) -> ParsedPacket {
        use crate::network::protocol::tcp::{TcpFlags, TcpHeaderInfo};

        let mut packet = ParsedPacket::test_tcp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 12345),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
            TcpHeaderInfo {
                seq: 0,
                ack: 0,
                window: 65535,
                flags: TcpFlags {
                    syn: true,
                    ack: is_syn_ack,
                    fin: false,
                    rst: false,
                },
                payload_len: 0,
                window_scale: Some(SynWindowScale::Present(shift)),
                mss: None,
            },
        );
        packet.is_outgoing = is_outgoing;
        packet.packet_len = 74;
        packet
    }

    #[test]
    fn the_connections_first_packet_reaches_the_analytics() {
        // The packet that creates the connection must feed the analytics too:
        // for a connection this host initiates, that is our own SYN, the only
        // carrier of the local window-scale option.
        let now = t0();
        let mut conn = create_connection_from_packet(&syn_packet(true, false, 7), now);
        merge_packet_into_connection(&mut conn, &syn_packet(false, true, 8), now);
        merge_packet_into_connection(&mut conn, &create_test_packet(false, false), now);

        let analytics = conn.tcp_analytics.unwrap();
        assert_eq!(analytics.window_scale_out, Some(7));
        assert_eq!(analytics.window_scale_in, Some(8));
        assert!(analytics.window_scale_known());
        assert_eq!(analytics.last_window_in.unwrap().bytes(), 65535 << 8);
    }

    #[test]
    fn window_directions_are_tracked_separately() {
        // Each direction keeps its own window slot, so the displayed window
        // must not flip between the two ends' advertisements.
        let mut a = TcpAnalytics::new();
        syn(&mut a, true, SynWindowScale::Present(7));
        syn(&mut a, false, SynWindowScale::Present(7));

        window_recv(&mut a, 8);
        window_send(&mut a, 1100);

        assert_eq!(a.last_window_in.unwrap().bytes(), 8 << 7);
        assert_eq!(a.last_window_out.unwrap().bytes(), 1100 << 7);
    }

    #[test]
    fn window_scale_off_when_one_side_lacks_the_option() {
        let mut a = TcpAnalytics::new();
        syn(&mut a, true, SynWindowScale::Present(7));
        syn(&mut a, false, SynWindowScale::Absent); // peer refused scaling
        recv(&mut a, 1, 1, 100);
        let inbound = a.last_window_in.unwrap();
        assert_eq!(inbound.shift, 0);
        assert!(inbound.scale_known, "absence of the option is a conclusion");
        assert_eq!(inbound.bytes(), 65535);
    }

    #[test]
    fn truncated_syn_options_do_not_disable_scaling() {
        // A SYN-ACK whose options were cut off by the snaplen proves
        // nothing; a complete retransmitted SYN-ACK must still be able to
        // enable scaling afterwards.
        let mut a = TcpAnalytics::new();
        syn(&mut a, true, SynWindowScale::Present(7));
        syn(&mut a, false, SynWindowScale::Unknown); // options unexaminable
        recv(&mut a, 1, 1, 100);
        let inbound = a.last_window_in.unwrap();
        assert_eq!(inbound.shift, 0, "no conclusion yet, raw window");
        assert!(!inbound.scale_known);

        syn(&mut a, false, SynWindowScale::Present(8)); // retransmitted, complete
        recv(&mut a, 101, 1, 100);
        let inbound = a.last_window_in.unwrap();
        assert_eq!(inbound.shift, 8);
        assert!(inbound.scale_known);
        assert_eq!(inbound.bytes(), 65535 << 8);
    }

    #[test]
    fn window_unscaled_when_handshake_not_observed() {
        // Connection picked up mid-stream: no SYNs seen, so the shift is
        // unknown and the raw field is all that can honestly be reported.
        let mut a = TcpAnalytics::new();
        recv(&mut a, 1, 1, 100);
        let inbound = a.last_window_in.unwrap();
        assert_eq!(inbound.shift, 0);
        assert!(!inbound.scale_known);
        assert_eq!(inbound.raw, 65535);
    }

    #[test]
    fn detects_retransmit_after_a_sequence_gap() {
        // A capture gap must not freeze the outbound tracker; seq 0 is a legal start.
        let mut a = TcpAnalytics::new();

        send(&mut a, 0, 100); // in order, high-water = 100
        assert!(a.seen_outbound);

        send(&mut a, 5000, 100); // gap (capture drop), must resync to 5100
        assert_eq!(a.retransmit_count, 0, "a gap is not a retransmission");
        assert_eq!(a.highest_seq_outbound, 5100, "tracker must resync on a gap");

        send(&mut a, 5000, 100); // genuine resend of data already sent
        assert_eq!(a.retransmit_count, 1);

        send(&mut a, 5100, 100); // stream continues normally afterwards
        assert_eq!(a.retransmit_count, 1);
        assert_eq!(a.highest_seq_outbound, 5200);
    }

    #[test]
    fn one_byte_keepalive_probe_is_not_a_retransmit() {
        // Windows keepalive probes carry one garbage byte at SND.NXT - 1.
        let mut a = TcpAnalytics::new();

        send(&mut a, 1000, 100); // highest is now 1100
        send(&mut a, 1099, 1); // probe
        send(&mut a, 1099, 1); // and the next one
        assert_eq!(a.retransmit_count, 0, "a keepalive probe is not a resend");
        assert_eq!(a.highest_seq_outbound, 1100);

        send(&mut a, 1000, 100); // genuine resend still counts
        assert_eq!(a.retransmit_count, 1);
    }

    #[test]
    fn one_byte_resend_below_the_top_is_a_retransmit() {
        let mut a = TcpAnalytics::new();

        send(&mut a, 1000, 100);
        send(&mut a, 1050, 1); // not at SND.NXT - 1, so not a probe
        assert_eq!(a.retransmit_count, 1);
    }

    #[test]
    fn resent_fin_is_a_retransmit_not_a_keepalive_probe() {
        // A bare FIN consumes one sequence number, so a resend of it has the
        // same shape as a one-byte probe.
        let mut a = TcpAnalytics::new();
        let fin = || TcpSegment {
            seq: 1100,
            payload_len: 1,
            is_outgoing: true,
            has_ack_flag: false,
            is_fin: true,
            ..base_segment()
        };

        send(&mut a, 1000, 100);
        analyze_tcp_segment(&mut a, fin(), t0());
        assert_eq!(a.retransmit_count, 0);
        analyze_tcp_segment(&mut a, fin(), t0());
        assert_eq!(a.retransmit_count, 1);
    }

    #[test]
    fn inbound_one_byte_keepalive_probe_is_not_out_of_order() {
        let mut a = TcpAnalytics::new();

        recv(&mut a, 1000, 0, 100);
        recv(&mut a, 1099, 0, 1); // probe from a Windows peer
        assert_eq!(a.out_of_order_count, 0);

        recv(&mut a, 1000, 0, 100); // genuine late segment still counts
        assert_eq!(a.out_of_order_count, 1);
    }

    #[test]
    fn sequence_comparison_survives_wraparound() {
        // Straddle the u32 boundary, where a raw `<` inverts.
        let mut a = TcpAnalytics::new();

        send(&mut a, u32::MAX - 50, 100); // wraps to 49
        assert_eq!(a.highest_seq_outbound, 49);

        send(&mut a, 49, 100); // advances past the wrap, not a retransmit
        assert_eq!(a.retransmit_count, 0);

        send(&mut a, u32::MAX - 50, 100); // pre-wrap data resent
        assert_eq!(a.retransmit_count, 1);
    }

    #[test]
    fn inbound_data_segments_are_not_duplicate_acks() {
        // A download repeats the same ack number on every data segment while
        // we have nothing to send. Those are not dup ACKs and must not count
        // as fast retransmits.
        let mut a = TcpAnalytics::new();

        let mut seq = 1000;
        for _ in 0..20 {
            recv(&mut a, seq, 500, 1400);
            seq += 1400;
        }

        assert_eq!(a.duplicate_ack_count, 0);
        assert_eq!(a.fast_retransmit_count, 0);
        assert_eq!(a.out_of_order_count, 0);
    }

    #[test]
    fn fast_retransmit_fires_once_per_dup_ack_run() {
        let mut a = TcpAnalytics::new();

        // A duplicate ACK is only meaningful with data outstanding, so put
        // some in flight first: every ack below covers only part of it.
        send(&mut a, 1000, 500);

        recv(&mut a, 0, 500, 0); // first ACK establishes the baseline
        recv(&mut a, 0, 500, 0); // dup 1
        recv(&mut a, 0, 500, 0); // dup 2
        assert_eq!(a.fast_retransmit_count, 0);

        recv(&mut a, 0, 500, 0); // dup 3 -> fast retransmit
        assert_eq!(a.fast_retransmit_count, 1);

        recv(&mut a, 0, 500, 0); // dup 4 must not re-trigger
        assert_eq!(a.fast_retransmit_count, 1);
        assert_eq!(a.duplicate_ack_count, 4, "cumulative, not the run length");

        // A new ACK ends the run; the next run triggers again.
        recv(&mut a, 0, 900, 0);
        assert_eq!(a.dup_ack_run, 0);
        for _ in 0..3 {
            recv(&mut a, 0, 900, 0);
        }
        assert_eq!(a.fast_retransmit_count, 2);
        assert_eq!(a.duplicate_ack_count, 7);
    }

    #[test]
    fn keepalives_without_outstanding_data_are_not_duplicate_acks() {
        // An idle connection the capture joined mid-stream sees only bare ACKs
        // and keepalives, all repeating the same ack number. Those must not
        // report a fast retransmit.
        let mut a = TcpAnalytics::new();

        for _ in 0..13 {
            recv(&mut a, 0, 500, 0);
        }

        assert_eq!(a.duplicate_ack_count, 0);
        assert_eq!(a.fast_retransmit_count, 0);
    }

    #[test]
    fn acks_covering_everything_sent_are_not_duplicate_acks() {
        // Nothing is outstanding once the peer has acked it all, so its
        // repeated ACKs cannot be duplicates in the RFC 5681 sense.
        let mut a = TcpAnalytics::new();
        send(&mut a, 1000, 500);

        for _ in 0..5 {
            recv(&mut a, 0, 1500, 0);
        }

        assert_eq!(a.duplicate_ack_count, 0);
        assert_eq!(a.fast_retransmit_count, 0);
    }

    #[test]
    fn window_updates_are_not_duplicate_acks() {
        // Same ack number, moving window: a window update, not a duplicate.
        let mut a = TcpAnalytics::new();
        send(&mut a, 1000, 500);
        recv(&mut a, 0, 1200, 0); // baseline, window 65535

        window_recv_ack(&mut a, 1200, 32768);
        window_recv_ack(&mut a, 1200, 16384);

        assert_eq!(a.duplicate_ack_count, 0);

        // A repeat at the same window is a genuine duplicate again.
        window_recv_ack(&mut a, 1200, 16384);
        assert_eq!(a.duplicate_ack_count, 1);
    }

    #[test]
    fn reset_does_not_overwrite_the_last_advertised_window() {
        // A RST's window field carries no advertisement, so the last real
        // one has to survive the teardown.
        let mut a = TcpAnalytics::new();
        window_recv(&mut a, 501);
        reset_recv(&mut a);

        assert_eq!(a.last_window_in.unwrap().raw, 501);
    }

    #[test]
    fn covering_ack_completes_an_rtt_probe() {
        let mut a = TcpAnalytics::new();

        send_at(&mut a, 0, 100, t0()); // times bytes up to 100
        let events = recv_at(&mut a, 0, 100, 0, t0() + Duration::from_millis(40));

        assert_eq!(events.rtt_sample, Some(Duration::from_millis(40)));
        assert_eq!(a.smoothed_rtt, Some(Duration::from_millis(40)));
        assert_eq!(a.rtt_probe, None, "a completed probe must not re-fire");
    }

    #[test]
    fn partial_ack_does_not_complete_the_probe() {
        let mut a = TcpAnalytics::new();

        send_at(&mut a, 0, 100, t0());
        let events = recv_at(&mut a, 0, 50, 0, t0() + Duration::from_millis(40));

        assert_eq!(events.rtt_sample, None, "50 acks only half the timed bytes");
        assert!(a.rtt_probe.is_some(), "the probe stays armed");

        let events = recv_at(&mut a, 0, 100, 0, t0() + Duration::from_millis(80));
        assert_eq!(events.rtt_sample, Some(Duration::from_millis(80)));
    }

    #[test]
    fn retransmission_invalidates_the_probe() {
        // Karn's algorithm: after a resend, the covering ACK is ambiguous
        // (original or retransmission?) and must not produce a sample.
        let mut a = TcpAnalytics::new();

        send_at(&mut a, 0, 100, t0());
        send_at(&mut a, 0, 100, t0() + Duration::from_millis(10)); // resend
        assert_eq!(a.retransmit_count, 1);

        let events = recv_at(&mut a, 0, 100, 0, t0() + Duration::from_millis(50));
        assert_eq!(events.rtt_sample, None);
    }

    #[test]
    fn one_byte_keepalive_discards_pending_rtt_after_a_missed_ack() {
        let mut a = TcpAnalytics::new();
        send_at(&mut a, 1000, 100, t0());

        // The peer ACKed the data, but capture missed that ACK. Its reply to
        // a later keepalive must not time the original data from a minute ago.
        send_at(&mut a, 1099, 1, t0() + Duration::from_secs(60));
        assert_eq!(a.retransmit_count, 0);
        let events = recv_at(&mut a, 5000, 1100, 0, t0() + Duration::from_millis(60_020));
        assert_eq!(events.rtt_sample, None);
        assert_eq!(a.smoothed_rtt, None);
        assert_eq!(a.rtt_probe, None);

        // Fresh data still arms a probe and produces a valid measurement.
        let sent = t0() + Duration::from_secs(61);
        send_at(&mut a, 1100, 100, sent);
        let events = recv_at(&mut a, 5000, 1200, 0, sent + Duration::from_millis(20));
        assert_eq!(events.rtt_sample, Some(Duration::from_millis(20)));
        assert_eq!(a.smoothed_rtt, Some(Duration::from_millis(20)));
    }

    #[test]
    fn one_byte_keepalive_shape_discards_ambiguous_retransmission_rtt() {
        let mut a = TcpAnalytics::new();
        send_at(&mut a, 1000, 1, t0());

        // A genuine resend of the last byte also matches the keepalive
        // heuristic. Excluding it from loss must not allow an ambiguous RTT.
        send_at(&mut a, 1000, 1, t0() + Duration::from_millis(200));
        assert_eq!(a.retransmit_count, 0);
        let events = recv_at(&mut a, 5000, 1001, 0, t0() + Duration::from_millis(220));
        assert_eq!(events.rtt_sample, None);
        assert_eq!(a.smoothed_rtt, None);
        assert_eq!(a.rtt_probe, None);
    }

    #[test]
    fn smoothed_rtt_is_an_ewma_of_samples() {
        let mut a = TcpAnalytics::new();

        send_at(&mut a, 0, 100, t0());
        recv_at(&mut a, 0, 100, 0, t0() + Duration::from_millis(80));
        assert_eq!(a.smoothed_rtt, Some(Duration::from_millis(80)));

        // Second sample of 16ms: 7/8 * 80 + 1/8 * 16 = 72ms.
        let sent = t0() + Duration::from_millis(100);
        send_at(&mut a, 100, 100, sent);
        recv_at(&mut a, 0, 200, 0, sent + Duration::from_millis(16));
        assert_eq!(a.smoothed_rtt, Some(Duration::from_millis(72)));
    }

    #[test]
    fn a_young_probe_is_not_replaced_but_a_stale_one_is() {
        let mut a = TcpAnalytics::new();

        send_at(&mut a, 0, 100, t0());
        send_at(&mut a, 100, 100, t0() + Duration::from_millis(5));
        assert_eq!(
            a.rtt_probe.map(|(seq, _)| seq),
            Some(100),
            "the oldest outstanding segment stays the timed one"
        );

        // Its ACK never arrives; past the timeout the next send re-arms.
        let late = t0() + RTT_PROBE_TIMEOUT + Duration::from_secs(1);
        send_at(&mut a, 200, 100, late);
        assert_eq!(a.rtt_probe, Some((300, late)));
    }

    #[test]
    fn probe_completion_survives_sequence_wraparound() {
        let mut a = TcpAnalytics::new();

        send_at(&mut a, u32::MAX - 50, 100, t0()); // timed bytes end at 49
        let events = recv_at(&mut a, 0, 49, 0, t0() + Duration::from_millis(30));
        assert_eq!(events.rtt_sample, Some(Duration::from_millis(30)));
    }

    #[test]
    fn inbound_data_segments_can_complete_the_probe() {
        // Request/response traffic: the response carries both the payload and
        // the ACK of the request. Requiring a pure ACK would starve the
        // estimator on exactly the flows users care about.
        let mut a = TcpAnalytics::new();

        send_at(&mut a, 0, 100, t0());
        let events = recv_at(&mut a, 0, 100, 1400, t0() + Duration::from_millis(25));
        assert_eq!(events.rtt_sample, Some(Duration::from_millis(25)));
    }
}
