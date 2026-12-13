use super::output::serialize_record;
use super::*;
use crate::app::Config;
use crate::network::parser::ParsedPacket;
use crate::network::types::{Connection, Protocol, ProtocolState, TcpState};
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::io;
use std::sync::{Arc, Mutex, mpsc};
use std::time::SystemTime;

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl SharedWriter {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn app_with_connections() -> App {
    let app = App::new(Config {
        resolve_dns: false,
        ..Config::default()
    })
    .unwrap();
    let mut udp = Connection::new(
        Protocol::Udp,
        "127.0.0.1:53000".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        ProtocolState::Udp,
    );
    udp.process_name = Some("resolver".to_string());
    let mut tcp = Connection::new(
        Protocol::Tcp,
        "127.0.0.1:45000".parse().unwrap(),
        "93.184.216.34:443".parse().unwrap(),
        ProtocolState::Tcp(TcpState::Established),
    );
    tcp.pid = Some(42);
    tcp.process_name = Some("curl".to_string());
    tcp.connection_direction = Some(true);
    tcp.initial_rtt = Some(Duration::from_millis(11));
    tcp.tcp_analytics.as_mut().unwrap().smoothed_rtt = Some(Duration::from_millis(18));
    tcp.dns_response_time = Some(Duration::from_millis(12));
    tcp.llmnr_response_time = Some(Duration::from_millis(13));
    tcp.netbios_response_time = Some(Duration::from_millis(14));
    tcp.icmp_echo_rtt = Some(Duration::from_millis(15));
    tcp.stun_rtt = Some(Duration::from_millis(16));
    tcp.ntp_rtt = Some(Duration::from_millis(17));
    tcp.current_outgoing_rate_bps = f64::NAN;
    tcp.current_incoming_rate_bps = f64::INFINITY;
    app.set_connections_snapshot_for_test(vec![udp, tcp]);
    app.ingest_packet_for_test(&ParsedPacket::new(
        Protocol::Udp,
        "127.0.0.1:53000".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        ProtocolState::Udp,
        true,
        64,
        Some("resolver".to_string()),
        None,
    ));
    app.ingest_packet_for_test(&ParsedPacket::new(
        Protocol::Tcp,
        "127.0.0.1:45000".parse().unwrap(),
        "93.184.216.34:443".parse().unwrap(),
        ProtocolState::Tcp(TcpState::Established),
        true,
        64,
        Some("curl".to_string()),
        Some(42),
    ));
    app
}

pub(super) fn object_keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

#[test]
fn extended_output_is_independent_and_applies_to_live_and_terminal_records() {
    for full_details in [false, true] {
        for capture_accounting in [false, true] {
            for format in [
                HeadlessFormat::Json,
                HeadlessFormat::JsonLines,
                HeadlessFormat::JsonLinesDelta,
            ] {
                let mut app = App::new(Config {
                    capture_accounting,
                    resolve_dns: false,
                    disable_geoip: true,
                    ..Config::default()
                })
                .unwrap();
                let mut packet = ParsedPacket::new(
                    Protocol::Tcp,
                    "127.0.0.1:40000".parse().unwrap(),
                    "192.0.2.1:443".parse().unwrap(),
                    ProtocolState::Tcp(TcpState::Established),
                    true,
                    100,
                    Some("fixture".into()),
                    Some(42),
                );
                app.ingest_packet_for_test(&packet);
                packet.process_id = None;
                app.ingest_packet_for_test(&packet);
                app.set_connections_snapshot_for_test(app_with_connections().get_connections());
                let writer = SharedWriter::default();
                let report = run(
                    &mut app,
                    writer.clone(),
                    &HeadlessOptions {
                        full_details,
                        format,
                        duration: Some(Duration::ZERO),
                        ..HeadlessOptions::default()
                    },
                    &AtomicBool::new(false),
                )
                .unwrap();
                assert_eq!(report.panicked_workers, 0);
                assert_eq!(report.timed_out_workers, 0);
                let records = writer.bytes();
                for line in records
                    .split(|byte| *byte == b'\n')
                    .filter(|line| !line.is_empty())
                {
                    let value: Value = serde_json::from_slice(line).unwrap();
                    assert_eq!(
                        value["stats"].get("capture_accounting").is_some(),
                        capture_accounting
                    );
                    for connection in value["connections"].as_array().unwrap() {
                        for field in [
                            "protocol_details",
                            "health_details",
                            "tcp_health",
                            "request_health",
                            "network_context",
                            "remote_scope",
                            "attributed_hostname",
                            "lifecycle",
                        ] {
                            assert_eq!(connection.get(field).is_some(), full_details, "{field}");
                        }
                        if connection["process"].is_object() {
                            assert_eq!(
                                connection["process"].get("user_group").is_some(),
                                full_details
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn retained_history_is_exported_only_when_requested() {
    for include_historic in [false, true] {
        for format in [
            HeadlessFormat::Json,
            HeadlessFormat::JsonLines,
            HeadlessFormat::JsonLinesDelta,
        ] {
            let mut app = app_with_connections();
            app.cleanup_connections_for_test(SystemTime::now() + Duration::from_secs(86400));
            let output = SharedWriter::default();
            let outcome = run(
                &mut app,
                output.clone(),
                &HeadlessOptions {
                    full_details: false,
                    format,
                    duration: Some(Duration::ZERO),
                    filter_query: Some("proto:tcp".into()),
                    include_historic,
                },
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(outcome.output_errors, 0);
            let records = output.bytes();
            let final_record = records
                .split(|byte| *byte == b'\n')
                .rfind(|line| !line.is_empty())
                .unwrap();
            let value: Value = serde_json::from_slice(final_record).unwrap();
            assert_eq!(value["runtime"]["termination_reason"], "duration_elapsed");
            let connections = value["connections"].as_array().unwrap();
            assert_eq!(connections.len(), usize::from(include_historic));
            if include_historic {
                assert_eq!(connections[0]["historic"], true);
                assert_eq!(connections[0]["protocol"], "TCP");
                assert!(connections[0]["closed_at"].is_string());
                assert_eq!(connections[0]["traffic"]["incoming_bytes_per_second"], 0.0);
            }
        }
    }
}

#[test]
fn json_writes_one_final_versioned_snapshot() {
    let mut app = app_with_connections();
    let output = SharedWriter::default();
    let stop_report = run(
        &mut app,
        output.clone(),
        &HeadlessOptions {
            full_details: false,
            include_historic: false,
            format: HeadlessFormat::Json,
            duration: Some(Duration::ZERO),
            filter_query: None,
        },
        &AtomicBool::new(false),
    )
    .unwrap();

    assert_eq!(stop_report.timed_out_workers, 0);
    let output = output.bytes();
    assert_eq!(output.iter().filter(|byte| **byte == b'\n').count(), 1);
    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["schema_version"], SCHEMA_VERSION);
    assert_eq!(value["type"], "snapshot");
    assert_eq!(value["runtime"]["status"], "stopped");
    assert_eq!(value["runtime"]["termination_reason"], "duration_elapsed");
    assert!(value["runtime"]["shutdown"].is_object());
    assert_eq!(
        object_keys(&value["runtime"]["shutdown"]),
        [
            "joined_workers",
            "output_errors",
            "panicked_workers",
            "timed_out_workers",
        ]
    );
    assert_eq!(value["connection_count"], 2);
    assert!(value["stats"]["packets_processed"].is_u64());
    assert!(value["sandbox"]["status"].is_string());
}

#[test]
fn jsonl_emits_an_initial_snapshot_and_applies_filter() {
    for format in [HeadlessFormat::JsonLines, HeadlessFormat::JsonLinesDelta] {
        let mut app = app_with_connections();
        let output = SharedWriter::default();
        let stop_report = run(
            &mut app,
            output.clone(),
            &HeadlessOptions {
                format,
                duration: Some(Duration::ZERO),
                filter_query: Some("proto:tcp".to_string()),
                ..HeadlessOptions::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap();

        assert_eq!(stop_report.timed_out_workers, 0);
        let output = output.bytes();
        let records: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert!((1..=2).contains(&records.len()));

        let value = records.last().unwrap();
        assert_eq!(value["filter"], "proto:tcp");
        assert_eq!(value["connection_count"], 1);
        assert_eq!(value["connections"][0]["protocol"], "TCP");
        assert_eq!(value["connections"][0]["process"]["name"], "curl");

        assert_eq!(value["runtime"]["status"], "stopped");
        assert_eq!(value["runtime"]["termination_reason"], "duration_elapsed");
        assert!(value["runtime"]["shutdown"].is_object());
    }
}

enum FailingWriter {
    Write(io::ErrorKind),
    Flush,
    Panic,
}

impl Write for FailingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Write(kind) => Err(io::Error::new(*kind, "injected output failure")),
            Self::Flush => Ok(buffer.len()),
            // Exercise unwinding without panic-hook backtrace latency.
            Self::Panic => std::panic::resume_unwind(Box::new("injected writer panic")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Flush => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader closed")),
            _ => Ok(()),
        }
    }
}

#[test]
fn broken_pipe_is_a_clean_exit() {
    for format in [HeadlessFormat::JsonLines, HeadlessFormat::JsonLinesDelta] {
        let mut app = app_with_connections();
        let stop_report = run(
            &mut app,
            FailingWriter::Write(io::ErrorKind::BrokenPipe),
            &HeadlessOptions {
                format,
                ..HeadlessOptions::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap();

        assert_eq!(stop_report.timed_out_workers, 0);
    }
}

#[test]
fn broken_pipe_while_flushing_is_a_clean_exit() {
    let mut app = app_with_connections();
    let stop_report = run(
        &mut app,
        FailingWriter::Flush,
        &HeadlessOptions::default(),
        &AtomicBool::new(false),
    )
    .unwrap();

    assert_eq!(stop_report.timed_out_workers, 0);
}

#[test]
fn non_pipe_writer_failure_is_an_error() {
    let mut app = app_with_connections();
    let error = run(
        &mut app,
        FailingWriter::Write(io::ErrorKind::Other),
        &HeadlessOptions::default(),
        &AtomicBool::new(false),
    )
    .unwrap_err();

    assert!(error.to_string().contains("headless output"));
}

#[test]
fn writer_panic_is_joined_and_reported() {
    let mut app = app_with_connections();
    let error = run(
        &mut app,
        FailingWriter::Panic,
        &HeadlessOptions::default(),
        &AtomicBool::new(false),
    )
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("headless output writer panicked")
    );
}

struct StallOnceWriter {
    on_flush: bool,
    output: SharedWriter,
    entered: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
    finished: Option<mpsc::Sender<()>>,
}

impl StallOnceWriter {
    fn stall(&mut self) {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
            let _ = self.release.recv();
        }
    }
}

impl Write for StallOnceWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if !self.on_flush {
            self.stall();
        }
        self.output.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.on_flush {
            self.stall();
        }
        self.output.flush()
    }
}

impl Drop for StallOnceWriter {
    fn drop(&mut self) {
        if let Some(finished) = self.finished.take() {
            let _ = finished.send(());
        }
    }
}

fn stalled_writer() -> (
    StallOnceWriter,
    SharedWriter,
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    mpsc::Receiver<()>,
) {
    let output = SharedWriter::default();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();
    (
        StallOnceWriter {
            on_flush: false,
            output: output.clone(),
            entered: Some(entered_tx),
            release: release_rx,
            finished: Some(finished_tx),
        },
        output,
        entered_rx,
        release_tx,
        finished_rx,
    )
}

struct SerializationProbe {
    value: u64,
    serialized: Arc<Mutex<Vec<u64>>>,
    dropped: mpsc::Sender<u64>,
}

impl Serialize for SerializationProbe {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.serialized.lock().unwrap().push(self.value);
        serializer.serialize_u64(self.value)
    }
}

impl Drop for SerializationProbe {
    fn drop(&mut self) {
        let _ = self.dropped.send(self.value);
    }
}

#[test]
fn superseded_snapshots_are_dropped_without_serialization_and_terminal_is_written() {
    let (writer, output, entered, release, finished) = stalled_writer();
    let serialized = Arc::new(Mutex::new(Vec::new()));
    let (dropped_tx, dropped_rx) = mpsc::channel();
    let snapshot = |value| SerializationProbe {
        value,
        serialized: Arc::clone(&serialized),
        dropped: dropped_tx.clone(),
    };
    let mut sink = AsyncOutput::spawn(writer).unwrap();
    sink.offer_latest(snapshot(1));
    entered.recv_timeout(Duration::from_secs(1)).unwrap();

    // The in-flight DTO has already been released while its bytes are blocked.
    assert_eq!(dropped_rx.recv_timeout(Duration::from_secs(1)).unwrap(), 1);
    for value in 2..=18 {
        sink.offer_latest(snapshot(value));
    }
    assert_eq!(*serialized.lock().unwrap(), [1]);

    let terminal = snapshot(19);
    let completion = thread::spawn(move || sink.finish(terminal, Duration::from_secs(1)));
    // Dropping 18 proves the terminal value replaced the final pending live
    // value before the writer is released. No scheduler timing is assumed.
    for value in 2..=18 {
        assert_eq!(
            dropped_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            value
        );
    }

    release.send(()).unwrap();
    completion.join().unwrap().unwrap();
    finished.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(*serialized.lock().unwrap(), [1, 19]);
    assert_eq!(dropped_rx.recv_timeout(Duration::from_secs(1)).unwrap(), 19);
    assert_eq!(output.bytes(), b"1\n19\n");
}

#[test]
fn incremental_baseline_tracks_written_records_after_queue_replacement() {
    for full_details in [false, true] {
        let app = app_with_connections();
        let snapshot =
            || SnapshotEnvelope::new(&app, None, RuntimePhase::Running, None, None, full_details).1;
        let initial = snapshot();
        let expected = serde_json::to_value(&initial).unwrap();
        let (writer, output, entered, release, finished) = stalled_writer();
        let mut encoder = IncrementalEncoder::default();
        let (encoded_tx, encoded_rx) = mpsc::channel();
        let mut sink = AsyncOutput::spawn_with_serializer(writer, move |record| {
            let bytes = encoder.serialize(record)?;
            encoded_tx.send(()).unwrap();
            Ok(bytes)
        })
        .unwrap();
        sink.offer_latest(initial);
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        encoded_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        for _ in 0..20 {
            let filtered = SnapshotEnvelope::new(
                &app,
                Some("proto:tcp"),
                RuntimePhase::Running,
                None,
                None,
                full_details,
            )
            .1;
            sink.offer_latest(filtered);
        }
        // Every filtered snapshot is superseded while the first write is blocked.
        // Diffing on the producer would incorrectly reinsert the UDP connection.
        let next = snapshot();
        let next_expected = serde_json::to_value(&next).unwrap();
        // Full metadata includes a countdown. Compare the exact queued projections,
        // allowing real metadata changes without diffing against discarded offers.
        let expected_updates: Vec<_> = next_expected["connections"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|connection| {
                !expected["connections"]
                    .as_array()
                    .unwrap()
                    .contains(connection)
            })
            .cloned()
            .collect();
        sink.offer_latest(next);
        release.send(()).unwrap();
        encoded_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let terminal = SnapshotEnvelope::new(
            &app,
            None,
            RuntimePhase::Stopped,
            Some(TerminationReason::DurationElapsed),
            Some(StopReport::default()),
            full_details,
        )
        .1;
        let terminal_expected = serde_json::to_value(&terminal).unwrap();
        sink.finish(terminal, Duration::from_secs(1)).unwrap();
        finished.recv_timeout(Duration::from_secs(1)).unwrap();
        let records: Vec<Value> = output
            .bytes()
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0]["connections"], expected["connections"]);
        assert_eq!(records[1]["type"], "delta");
        assert_eq!(records[1]["sequence"], 2);
        assert_eq!(records[1]["base_sequence"], 1);
        assert_eq!(
            records[1]["connections"],
            serde_json::json!(expected_updates)
        );
        assert_eq!(records[1]["removed_connection_ids"], serde_json::json!([]));
        assert_eq!(records[2]["type"], "snapshot");
        assert_eq!(records[2]["sequence"], 3);
        assert_eq!(records[2]["connections"], terminal_expected["connections"]);
        assert_eq!(records[2]["runtime"]["status"], "stopped");
    }
}

#[test]
fn stalled_writer_cannot_block_duration_shutdown() {
    for format in [HeadlessFormat::JsonLines, HeadlessFormat::JsonLinesDelta] {
        let (writer, _output, entered, release, finished) = stalled_writer();
        let mut app = app_with_connections();
        let started = Instant::now();
        let error = run_with_writer_deadline(
            &mut app,
            writer,
            &HeadlessOptions {
                format,
                duration: Some(Duration::from_millis(20)),
                ..HeadlessOptions::default()
            },
            &AtomicBool::new(false),
            Duration::from_millis(30),
        )
        .unwrap_err();

        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(error.to_string().contains("did not finish within 30ms"));
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        release.send(()).unwrap();
        finished.recv_timeout(Duration::from_secs(1)).unwrap();
    }
}

#[test]
fn stalled_flush_cannot_block_duration_shutdown() {
    let (mut writer, _output, entered_rx, release_tx, finished_rx) = stalled_writer();
    writer.on_flush = true;
    let mut app = app_with_connections();
    let started = Instant::now();
    let error = run_with_writer_deadline(
        &mut app,
        writer,
        &HeadlessOptions {
            duration: Some(Duration::from_millis(20)),
            ..HeadlessOptions::default()
        },
        &AtomicBool::new(false),
        Duration::from_millis(30),
    )
    .unwrap_err();

    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(error.to_string().contains("did not finish within 30ms"));
    entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    release_tx.send(()).unwrap();
    finished_rx.recv_timeout(Duration::from_secs(1)).unwrap();
}

#[test]
fn stalled_writer_cannot_block_signal_shutdown() {
    let (writer, _output, entered, release, finished) = stalled_writer();
    // Finish app setup before starting the writer-entry timeout.
    let mut app = app_with_connections();
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    let trigger = thread::spawn(move || {
        let entered = entered.recv_timeout(Duration::from_secs(5));
        let signaled_at = Instant::now();
        // Even on timeout, stop the duration-free monitor before reporting
        // the failure. Panicking here first would leave it running forever.
        signal.store(true, Ordering::Release);
        (entered, signaled_at)
    });
    let result = run_with_writer_deadline(
        &mut app,
        writer,
        &HeadlessOptions::default(),
        &shutdown,
        Duration::from_millis(30),
    );

    let (entered, signaled_at) = trigger.join().unwrap();
    let shutdown_elapsed = signaled_at.elapsed();
    release.send(()).unwrap();
    finished.recv_timeout(Duration::from_secs(5)).unwrap();
    entered.expect("writer did not start before the signal timeout");
    assert!(shutdown_elapsed < Duration::from_secs(1));
    let error = result.unwrap_err();
    assert!(error.to_string().contains("did not finish within 30ms"));
}

struct FailingSerialize;

impl Serialize for FailingSerialize {
    fn serialize<S: Serializer>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("injected serialization failure"))
    }
}

#[test]
fn serialization_failure_is_an_error() {
    let error = serialize_record(&FailingSerialize).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("failed to serialize headless output")
    );
}

#[test]
fn live_serialization_failure_is_reported_by_poll_and_finish() {
    let output = SharedWriter::default();
    let mut sink = AsyncOutput::spawn(output.clone()).unwrap();
    sink.offer_latest(FailingSerialize);
    let deadline = Instant::now() + Duration::from_secs(1);
    let error = loop {
        match sink.poll() {
            Err(error) => break error,
            Ok(None) => {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            Ok(Some(exit)) => panic!("unexpected successful writer exit: {exit:?}"),
        }
    };
    assert!(error.to_string().contains("injected serialization failure"));
    let error = sink
        .finish(FailingSerialize, Duration::from_secs(1))
        .unwrap_err();
    assert!(error.to_string().contains("injected serialization failure"));
    assert!(output.bytes().is_empty());
}

struct PartiallyFailingSerialize;

impl Serialize for PartiallyFailingSerialize {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut sequence = serializer.serialize_seq(Some(2))?;
        sequence.serialize_element(&1)?;
        Err(serde::ser::Error::custom(
            "injected terminal serialization failure",
        ))
    }
}

#[test]
fn terminal_serialization_failure_does_not_write_a_partial_record() {
    let output = SharedWriter::default();
    let sink = AsyncOutput::spawn(output.clone()).unwrap();
    let error = sink
        .finish(PartiallyFailingSerialize, Duration::from_secs(1))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected terminal serialization failure")
    );
    assert!(output.bytes().is_empty());
}

struct SlowSerialize {
    value: u64,
    gate: Option<(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>)>,
}

impl Serialize for SlowSerialize {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if let Some((entered, release)) = &self.gate {
            entered.send(()).unwrap();
            release.lock().unwrap().recv().unwrap();
        }
        serializer.serialize_u64(self.value)
    }
}

#[test]
fn serialization_cannot_extend_the_output_shutdown_deadline() {
    let (writer, output, entered, release, finished) = stalled_writer();
    let (serializing_tx, serializing_rx) = mpsc::channel();
    let (continue_tx, continue_rx) = mpsc::channel();
    let mut sink = AsyncOutput::spawn(writer).unwrap();
    sink.offer_latest(SlowSerialize {
        value: 1,
        gate: Some((serializing_tx, Mutex::new(continue_rx))),
    });
    serializing_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let started = Instant::now();
    let error = sink
        .finish(
            SlowSerialize {
                value: 2,
                gate: None,
            },
            Duration::from_millis(30),
        )
        .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(error.to_string().contains("did not finish within 30ms"));
    continue_tx.send(()).unwrap();
    entered.recv_timeout(Duration::from_secs(1)).unwrap();
    release.send(()).unwrap();
    finished.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(output.bytes(), b"1\n2\n");
}

struct PanickingSerialize;

impl Serialize for PanickingSerialize {
    fn serialize<S: Serializer>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error> {
        // Exercise unwinding without panic-hook backtrace latency.
        std::panic::resume_unwind(Box::new("injected serializer panic"));
    }
}

#[test]
fn terminal_serializer_panic_is_joined_and_reported() {
    let output = SharedWriter::default();
    let sink = AsyncOutput::spawn(output.clone()).unwrap();
    let error = sink
        .finish(PanickingSerialize, Duration::from_secs(1))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("headless output writer panicked")
    );
    assert!(output.bytes().is_empty());
}

#[test]
fn capture_failure_stops_an_indefinite_run() {
    let mut app = app_with_connections();
    app.set_capture_error_for_test(Some("injected device failure"));
    let generation_before_run = app.snapshot_generation();
    let output = SharedWriter::default();
    let error = run(
        &mut app,
        output.clone(),
        &HeadlessOptions {
            full_details: false,
            include_historic: false,
            format: HeadlessFormat::Json,
            ..HeadlessOptions::default()
        },
        &AtomicBool::new(false),
    )
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("packet capture stopped: injected device failure")
    );
    assert!(app.snapshot_generation() > generation_before_run);
    let value: Value = serde_json::from_slice(&output.bytes()).unwrap();
    assert_eq!(value["runtime"]["status"], "stopped_with_errors");
    assert_eq!(value["runtime"]["termination_reason"], "capture_failed");
    assert_eq!(value["runtime"]["capture_error"], "injected device failure");
    assert!(value["runtime"]["shutdown"].is_object());
}

#[test]
fn capture_failure_wins_a_simultaneous_normal_exit() {
    for format in [
        HeadlessFormat::JsonLines,
        HeadlessFormat::JsonLinesDelta,
        HeadlessFormat::Json,
    ] {
        let mut app = app_with_connections();
        app.set_capture_error_for_test(Some("injected device failure"));
        let output = SharedWriter::default();
        let error = run(
            &mut app,
            output.clone(),
            &HeadlessOptions {
                full_details: false,
                include_historic: false,
                format,
                duration: Some(Duration::ZERO),
                filter_query: None,
            },
            &AtomicBool::new(true),
        )
        .unwrap_err();

        assert!(error.to_string().contains("packet capture stopped"));
        let records = output.bytes();
        let value: Value = serde_json::from_slice(
            records
                .split(|byte| *byte == b'\n')
                .find(|line| !line.is_empty())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(value["runtime"]["status"], "stopped_with_errors");
        assert_eq!(value["runtime"]["termination_reason"], "capture_failed");
    }
}

#[test]
fn unexpected_critical_worker_exit_stops_an_indefinite_run() {
    let mut app = app_with_connections();
    app.inject_worker_panic_for_test();
    let started = Instant::now();
    let output = SharedWriter::default();
    let error = run(
        &mut app,
        output.clone(),
        &HeadlessOptions {
            full_details: false,
            include_historic: false,
            format: HeadlessFormat::Json,
            ..HeadlessOptions::default()
        },
        &AtomicBool::new(false),
    )
    .unwrap_err();

    assert!(error.to_string().contains("injected-critical-worker"));
    assert!(started.elapsed() < Duration::from_secs(1));
    let value: Value = serde_json::from_slice(&output.bytes()).unwrap();
    assert_eq!(value["runtime"]["status"], "stopped_with_errors");
    assert_eq!(value["runtime"]["termination_reason"], "runtime_failed");
}

#[test]
fn shared_shutdown_condition_ends_json_mode() {
    let mut app = app_with_connections();
    let output = SharedWriter::default();
    let stop_report = run(
        &mut app,
        output.clone(),
        &HeadlessOptions {
            full_details: false,
            include_historic: false,
            format: HeadlessFormat::Json,
            ..HeadlessOptions::default()
        },
        &AtomicBool::new(true),
    )
    .unwrap();

    assert_eq!(stop_report.timed_out_workers, 0);
    let output = output.bytes();
    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["runtime"]["status"], "stopped");
    assert_eq!(value["runtime"]["termination_reason"], "shutdown_requested");
}

#[test]
fn format_tokens_are_stable() {
    assert_eq!(HeadlessFormat::JsonLines.as_str(), "jsonl");
    assert_eq!(HeadlessFormat::Json.as_str(), "json");
    assert_eq!("jsonl".parse(), Ok(HeadlessFormat::JsonLines));
    assert_eq!(HeadlessFormat::JsonLinesDelta.as_str(), "jsonl-delta");
    assert_eq!("jsonl-delta".parse(), Ok(HeadlessFormat::JsonLinesDelta));
    assert_eq!("json".parse(), Ok(HeadlessFormat::Json));
    assert!("yaml".parse::<HeadlessFormat>().is_err());
}

#[test]
fn opensnitch_reviews_real_full_snapshots_and_incremental_updates() {
    use crate::network::types::{
        ApplicationProtocol, DpiInfo, HttpsInfo, MatchQuality, SshInfo, SshNegotiated, TlsInfo,
        TlsVersion,
    };

    let app = app_with_connections();
    let snapshot = || SnapshotEnvelope::new(&app, None, RuntimePhase::Running, None, None, true).1;
    let client = |port, name: &str| {
        let mut conn = Connection::new(
            Protocol::Tcp,
            format!("192.0.2.2:{port}").parse().unwrap(),
            format!("192.0.2.10:{port}").parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );
        conn.pid = Some(42);
        conn.connection_direction = Some(true);
        conn.executable = Some(std::path::Path::new(name).into());
        conn.attribution_quality = Some(MatchQuality::ExactTuple);
        conn
    };
    let mut tls = client(443, "/usr/bin/curl");
    let mut ssh = client(22, "/usr/bin/ssh");
    app.set_connections_snapshot_for_test(vec![tls.clone(), ssh.clone()]);
    let mut encoder = IncrementalEncoder::default();
    let mut stream = encoder.serialize(snapshot()).unwrap();

    tls.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Https(HttpsInfo {
            tls_info: Some(TlsInfo {
                version: Some(TlsVersion::Tls10),
                version_from_server: true,
                key_exchange_group: Some(29),
                key_exchange_from_server: true,
                ..TlsInfo::new()
            }),
        }),
    });
    ssh.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Ssh(SshInfo {
            negotiated: Some(Box::new(SshNegotiated {
                kex: Some("mlkem768x25519-sha256".into()),
                strict_kex: true,
                ..Default::default()
            })),
            ..Default::default()
        }),
    });
    app.set_connections_snapshot_for_test(vec![tls, ssh]);
    let full = serialize_record(&snapshot()).unwrap();
    stream.extend(encoder.serialize(snapshot()).unwrap());
    app.set_connections_snapshot_for_test(Vec::new());
    stream.extend(encoder.serialize(snapshot()).unwrap());

    for bytes in [full, stream] {
        let review = rustnet_opensnitch::review(bytes.as_slice(), false).unwrap();
        let report = serde_json::to_value(review).unwrap();
        assert_eq!(report["missing_security"], false);
        let entries = report["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e["report_only"].is_null()));
        assert_eq!(
            entries[0]["conditions"],
            serde_json::json!({
                "executable":"/usr/bin/curl", "ip":"192.0.2.10", "port":443, "protocol":"tcp"
            })
        );
        assert_eq!(
            entries[0]["findings"],
            serde_json::json!(["tls_deprecated_version"])
        );
        assert!(
            entries[0]["cryptography"][0]
                .as_str()
                .unwrap()
                .contains("server selection")
        );
        assert!(
            entries[0]["cryptography"][0]
                .as_str()
                .unwrap()
                .contains("x25519")
        );
        assert_eq!(entries[1]["findings"], serde_json::json!([]));
        assert!(
            entries[1]["cryptography"][0]
                .as_str()
                .unwrap()
                .contains("PQ Hybrid")
        );
    }
}
