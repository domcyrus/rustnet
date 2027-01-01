//! Snapshot tests covering chrome (tabs, filter, status bar, loading,
//! help) and full-page renders that need no live `App` plumbing.
//!
//! Rendering is captured as plain-text (cell symbols only); colors
//! and modifiers are dropped because they're hard to diff usefully and
//! the theme is exercised separately. Layout regressions are what
//! these tests catch.
//!
//! Snapshots live in `src/ui/snapshots/` (insta's default for unit
//! tests). Run `cargo insta review` after intentional UI changes.
use super::*;
use crate::test_support::{local_tcp, test_app, test_config};
use crate::ui::test_support::render;
use std::collections::HashSet;

/// Status bar rendered for `ui_state` on a 120-column row with capture
/// active and no capture error.
fn status_bar_output(ui_state: &UiState) -> String {
    render(120, 1, |f| {
        draw_status_bar(f, ui_state, true, None, f.area())
    })
}

/// Tabs bar rendered for `ui_state` on an 80-column terminal with an
/// empty capture cluster.
fn tabs_bar_output(ui_state: &UiState) -> String {
    let mut regions = ClickableRegions::default();
    render(80, 2, |f| {
        draw_tabs(
            f,
            ui_state,
            &CaptureCluster::default(),
            true,
            f.area(),
            &mut regions,
        )
    })
}

// --- Chrome: loading, help, tabs, filter input, status bar ---

#[test]
fn help_overlay_overview() {
    use crate::ui::tabs::help::draw_help_overlay;
    let ui_state = UiState {
        show_help: true,
        ..UiState::default()
    };
    let output = render(100, 40, |f| {
        draw_help_overlay(f, &ui_state, f.area()).expect("draw help overlay");
    });
    insta::assert_snapshot!(output);
}

#[test]
fn help_overlay_details() {
    use crate::ui::tabs::help::draw_help_overlay;
    let ui_state = UiState {
        selected_tab: 1,
        show_help: true,
        ..UiState::default()
    };
    let output = render(100, 30, |f| {
        draw_help_overlay(f, &ui_state, f.area()).expect("draw help overlay");
    });
    assert!(!output.contains("Filter"));
    insta::assert_snapshot!(output);
}

#[test]
fn help_overlay_activity() {
    use crate::ui::tabs::help::draw_help_overlay;
    let ui_state = UiState {
        selected_tab: 2,
        show_help: true,
        ..UiState::default()
    };
    let output = render(100, 30, |f| {
        draw_help_overlay(f, &ui_state, f.area()).expect("draw help overlay");
    });
    insta::assert_snapshot!(output);
}

#[test]
fn help_overlay_host_dns() {
    use crate::ui::tabs::help::draw_help_overlay;
    let ui_state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        show_help: true,
        ..UiState::default()
    };
    let output = render(100, 30, |f| {
        draw_help_overlay(f, &ui_state, f.area()).expect("draw help overlay");
    });
    insta::assert_snapshot!(output);
}

#[test]
fn help_global_jump_row_follows_geoip_availability() {
    use crate::ui::tabs::help::draw_help_overlay;
    let render_help = |has_geoip: bool| {
        let ui_state = UiState {
            selected_tab: 4,
            host_view: HostView::Dns,
            show_help: true,
            has_geoip,
            ..UiState::default()
        };
        render(100, 30, |f| {
            draw_help_overlay(f, &ui_state, f.area()).expect("draw help overlay");
        })
    };
    let without = render_help(false);
    assert!(without.contains("1-5"), "{without}");
    assert!(!without.contains("1-6"), "{without}");
    let with = render_help(true);
    assert!(with.contains("1-6"), "{with}");
    assert!(with.contains("or Map"), "{with}");
}

#[test]
fn tabs_bar_overview_active() {
    let ui_state = UiState {
        selected_tab: 0,
        ..Default::default()
    };
    insta::assert_snapshot!(tabs_bar_output(&ui_state));
}

#[test]
fn tabs_bar_details_active() {
    let ui_state = UiState {
        selected_tab: 1,
        ..Default::default()
    };
    insta::assert_snapshot!(tabs_bar_output(&ui_state));
}

/// The capture cluster is right-aligned on the title row and
/// carries the interface plus its link layer.
#[test]
fn tabs_bar_capture_cluster_is_right_aligned() {
    let ui_state = UiState::default();
    let mut regions = ClickableRegions::default();
    let capture = CaptureCluster {
        interface: Some("eth0"),
        link_type: Some("Ethernet"),
        failed: false,
    };
    let output = render(140, 2, |f| {
        draw_tabs(f, &ui_state, &capture, true, f.area(), &mut regions)
    });

    let title_row = output.lines().next().expect("title row");
    assert_eq!(ui_state.capture_header_visibility.get(), (true, true));
    assert!(
        title_row.trim_end().ends_with("● eth0 · Ethernet"),
        "cluster should sit at the right edge, got:\n{output}"
    );
}

/// The cluster degrades in two steps: link layer first, then the
/// whole cluster once the tab titles would collide with it.
#[test]
fn tabs_bar_capture_cluster_drops_on_narrow_terminals() {
    let ui_state = UiState::default();
    let capture = CaptureCluster {
        interface: Some("eth0"),
        link_type: Some("Ethernet"),
        failed: false,
    };

    let mut regions = ClickableRegions::default();
    let medium = render(79, 2, |f| {
        draw_tabs(f, &ui_state, &capture, true, f.area(), &mut regions)
    });
    assert!(
        medium.contains("● eth0") && !medium.contains("Ethernet"),
        "link layer should be dropped first, got:\n{medium}"
    );
    assert_eq!(ui_state.capture_header_visibility.get(), (true, false));

    let mut regions = ClickableRegions::default();
    let narrow = render(72, 2, |f| {
        draw_tabs(f, &ui_state, &capture, true, f.area(), &mut regions)
    });
    assert!(
        !narrow.contains("●"),
        "cluster should disappear rather than collide, got:\n{narrow}"
    );
    assert_eq!(ui_state.capture_header_visibility.get(), (false, false));
}

/// An active filter marks the Overview title, and the underline
/// grows with the wider label so the rule keeps tracking it.
#[test]
fn tabs_bar_marks_an_active_filter_on_overview() {
    let ui_state = UiState {
        selected_tab: 0,
        filter_query: "port:443".to_string(),
        ..Default::default()
    };
    let mut regions = ClickableRegions::default();
    let capture = CaptureCluster::default();
    let output = render(80, 2, |f| {
        draw_tabs(f, &ui_state, &capture, true, f.area(), &mut regions)
    });

    let mut rows = output.lines();
    let title_row = rows.next().expect("title row");
    let underline_row = rows.next().expect("underline row");
    assert!(
        title_row.contains("1 Overview •"),
        "filtered Overview should carry the activity dot, got:\n{output}"
    );
    let dot_column = title_row
        .chars()
        .position(|c| c == '•')
        .expect("dot column");
    assert_eq!(
        underline_row.chars().nth(dot_column),
        Some('━'),
        "the active underline must extend under the dot, got:\n{output}"
    );

    // No filter, no dot.
    let mut regions = ClickableRegions::default();
    let plain = render(80, 2, |f| {
        draw_tabs(
            f,
            &UiState::default(),
            &capture,
            true,
            f.area(),
            &mut regions,
        )
    });
    assert!(!plain.contains('•'), "unfiltered Overview stays plain");
}

#[test]
fn filter_input_mode_active_empty() {
    let ui_state = UiState {
        filter_mode: true,
        filter_query: String::new(),
        filter_cursor_position: 0,
        ..Default::default()
    };
    let output = render(80, 1, |f| draw_filter_input(f, &ui_state, f.area()));
    insta::assert_snapshot!(output);
}

#[test]
fn filter_input_mode_active_with_text() {
    let ui_state = UiState {
        filter_mode: true,
        filter_query: "port:443".to_string(),
        filter_cursor_position: 8,
        ..Default::default()
    };
    let output = render(80, 1, |f| draw_filter_input(f, &ui_state, f.area()));
    insta::assert_snapshot!(output);
}

#[test]
fn status_bar_overview_default() {
    let ui_state = UiState::default();
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_overview_grouped_collapsed() {
    let ui_state = UiState {
        grouping_enabled: true,
        selected_group: Some("firefox".to_string()),
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_overview_grouped_expanded_with_history() {
    let ui_state = UiState {
        grouping_enabled: true,
        selected_group: Some("firefox".to_string()),
        expanded_groups: HashSet::from(["firefox".to_string()]),
        show_historic: true,
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_details_tab() {
    let ui_state = UiState {
        selected_tab: 1,
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_activity_tab() {
    let ui_state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_help_overlay() {
    let ui_state = UiState {
        selected_tab: 1,
        show_help: true,
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_filtered() {
    let ui_state = UiState {
        filter_query: "port:443".to_string(),
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_quit_confirmation() {
    let ui_state = UiState {
        quit_confirmation: true,
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_clear_confirmation() {
    let ui_state = UiState {
        clear_confirmation: true,
        ..Default::default()
    };
    insta::assert_snapshot!(status_bar_output(&ui_state));
}

#[test]
fn status_bar_capture_error() {
    let ui_state = UiState::default();
    let output = render(120, 1, |f| {
        draw_status_bar(
            f,
            &ui_state,
            true,
            Some("Capture stopped: The interface disappeared."),
            f.area(),
        )
    });
    insta::assert_snapshot!(output);
}

/// A realistic libpcap error is longer than the status row, which does not
/// wrap: the cause is elided so the recovery hint stays on screen.
#[test]
fn status_bar_capture_error_keeps_hint_on_narrow_terminal() {
    let ui_state = UiState::default();
    let output = render(80, 1, |f| {
        draw_status_bar(
            f,
            &ui_state,
            true,
            Some(
                "Capture failed to start: eth0: You don't have permission to capture on that device (socket: Operation not permitted).",
            ),
            f.area(),
        )
    });

    assert!(
        output.contains("Restart rustnet to resume. Press 'q' to quit."),
        "recovery hint must survive truncation, got: {output}"
    );
    assert!(
        output.contains("Capture failed to start:"),
        "the cause must still be introduced, got: {output}"
    );
    assert!(output.contains('…'), "elision marker expected: {output}");
}

// --- Full-page renders backed by a seeded App ---
//
// A real `App` is built with `App::new(test_config())` (no threads, no
// DNS, no GeoIP). Connection lists, interface stats, and the loading
// flag are injected through `#[cfg(test)]` setters on `App`. Time-
// sensitive strings (Status "Active (last seen Xs ago)", "Started Xs
// ago", etc.) are scrubbed with `insta::with_settings!` filters so
// snapshots stay stable across runs.

use crate::app::App;
use crate::network::geoip::GeoIpInfo;
use crate::network::interface_stats::{InterfaceRates, InterfaceStats, InterfaceTrafficWindow};
use crate::network::parser::ParsedPacket;
use crate::network::types::{
    ApplicationProtocol, Connection, DnsInfo, DnsQueryType, Protocol, ProtocolState, TcpState,
    TrafficHistory,
};
use rustnet_core::network::dpi::DpiResult;
use rustnet_host::{HostSocket, HostSocketState, HostTcpState, SocketOwner, SocketSnapshot};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime};

fn dns_test_packet(
    txid: u16,
    name: &str,
    query_type: DnsQueryType,
    is_response: bool,
    rcode: Option<u8>,
) -> ParsedPacket {
    let mut packet = ParsedPacket::new(
        Protocol::Udp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53_000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        ProtocolState::Udp,
        !is_response,
        80,
        Some("resolver-client".to_string()),
        Some(4242),
    );
    packet.dpi_result = Some(DpiResult {
        application: ApplicationProtocol::Dns(DnsInfo {
            query_name: Some(name.to_string()),
            query_type: Some(query_type),
            response_ips: Vec::new(),
            is_response,
            txid,
            rcode,
            nodata: (is_response && rcode == Some(0)).then_some(false),
        }),
    });
    packet
}

fn seed_dns_lookup(
    app: &App,
    txid: u16,
    name: &str,
    query_type: DnsQueryType,
    rcode: u8,
    sent_at: SystemTime,
    latency: Duration,
) {
    app.ingest_packet_at_for_test(
        &dns_test_packet(txid, name, query_type, false, None),
        sent_at,
    );
    app.ingest_packet_at_for_test(
        &dns_test_packet(txid, name, query_type, true, Some(rcode)),
        sent_at + latency,
    );
}

/// Full-page render of `app` through `draw`, owning the stats /
/// click-regions boilerplate every such test repeats. Returns the text
/// dump plus the click regions the frame registered.
fn render_app_frame(
    app: &App,
    ui_state: &mut UiState,
    connections: &[Connection],
    grouped: Option<&[GroupedRow]>,
    width: u16,
    height: u16,
) -> (String, ClickableRegions) {
    let stats = app.get_stats();
    let mut click_regions = ClickableRegions::default();
    let output = render(width, height, |f| {
        draw(
            f,
            app,
            ui_state,
            connections,
            grouped,
            &stats,
            &mut click_regions,
        )
        .expect("draw full page");
    });
    (output, click_regions)
}

/// [`render_app_frame`] for the tests that only need the text dump.
fn render_app(
    app: &App,
    ui_state: &mut UiState,
    connections: &[Connection],
    grouped: Option<&[GroupedRow]>,
    width: u16,
    height: u16,
) -> String {
    render_app_frame(app, ui_state, connections, grouped, width, height).0
}

#[test]
fn privacy_shortcut_is_global_but_filter_input_owns_typed_characters() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let app = test_app();
    let regions = ClickableRegions::default();
    let key = KeyEvent::new(KeyCode::Char('P'), KeyModifiers::SHIFT);
    for selected_tab in 0..TAB_COUNT {
        let mut state = UiState {
            selected_tab,
            ..Default::default()
        };
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        for expected in [
            PrivacyMode::Private,
            PrivacyMode::ExtraPrivate,
            PrivacyMode::Normal,
        ] {
            assert!(dispatch_key(selected_tab, key, &mut ctx).is_some());
            assert_eq!(ctx.ui_state.privacy, expected);
        }
        ctx.ui_state.filter_mode = true;
        assert!(dispatch_key(selected_tab, key, &mut ctx).is_some());
        assert_eq!(ctx.ui_state.filter_query, "P");
        assert_eq!(ctx.ui_state.privacy, PrivacyMode::Normal);
    }
}

#[test]
fn privacy_redacts_rendered_frames_without_changing_capture_data() {
    use crate::network::types::{DpiInfo, HttpsInfo, TlsInfo};

    let app = seeded_activity_app();
    let mut connections = sample_connections();
    connections[0].current_incoming_rate_bps = 5000.0;
    connections[0].dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Https(HttpsInfo {
            tls_info: Some(TlsInfo {
                sni: Some("secret.example".into()),
                ..TlsInfo::new()
            }),
        }),
    });
    seed_dns_lookup(
        &app,
        42,
        "secret.example",
        DnsQueryType::A,
        3,
        SystemTime::now() - Duration::from_secs(1),
        Duration::from_millis(10),
    );
    let mut state = UiState {
        host_view: HostView::Dns,
        filter_query: "secret.example".into(),
        ..Default::default()
    };
    for tab in 0..TAB_COUNT {
        state.selected_tab = tab;
        for privacy in [PrivacyMode::Private, PrivacyMode::ExtraPrivate] {
            state.privacy = privacy;
            let frame = render_app(&app, &mut state, &connections, None, 180, 60);
            assert!(frame.contains("Private"), "{frame}");
            for raw in ["192.168.1.", "140.82.", "1.1.1.1", "secret.example"] {
                assert!(!frame.contains(raw), "{raw} leaked on tab {tab}");
            }
            if tab == 4 {
                assert!(frame.contains("dns-"), "{frame}");
            } else {
                // Tab 5 renders Map only with a GeoIP database; test_app
                // has none, so it falls back to Overview like tab 0.
                assert_eq!(frame.contains("firefox"), !privacy.extra(), "{frame}");
            }
        }
    }
    state.selected_tab = 0;
    state.privacy = PrivacyMode::Normal;
    let normal = render_app(&app, &mut state, &connections, None, 180, 60);
    assert!(normal.contains("140.82.121.4"));
    assert!(normal.contains("firefox"));
    assert!(normal.contains("secret.example"));
}

#[test]
fn privacy_hides_expanded_dns_evidence_errors_and_filter_input() {
    let app = seeded_dns_app();
    app.set_capture_error_for_test(Some("Capture stopped: secret-device disappeared"));
    let mut state = UiState {
        selected_tab: 4,
        privacy: PrivacyMode::Private,
        filter_mode: true,
        filter_query: "private-query".into(),
        ..Default::default()
    };
    state.expanded_findings.insert(HealthFinding::Dns);
    state.expanded_findings.insert(HealthFinding::Capture);
    let frame = render_app(&app, &mut state, &[], None, 100, 60);
    assert!(frame.contains("dns-"), "{frame}");
    assert!(frame.contains("Capture failed"), "{frame}");
    for raw in [
        "registry.example.com",
        "1.1.1.1",
        "secret-device",
        "private-query",
    ] {
        assert!(!frame.contains(raw), "{raw} leaked");
    }
}

#[test]
fn private_socket_inventory_masks_both_layouts() {
    let app = test_app();
    app.set_socket_snapshot_for_test(SocketSnapshot::new(vec![HostSocket {
        protocol: Protocol::Tcp,
        local_addr: "192.0.2.7:8080".parse().unwrap(),
        remote_addr: None,
        state: HostSocketState::Tcp(HostTcpState::Listen),
        owner: Some(SocketOwner::new(4242, "secret-server", Some(1000))),
        native_id: None,
    }]));
    for width in [70, 180] {
        let mut state = UiState {
            selected_tab: 4,
            host_view: HostView::Sockets,
            privacy: PrivacyMode::ExtraPrivate,
            ..Default::default()
        };
        let frame = render_app(&app, &mut state, &[], None, width, 40);
        assert!(frame.contains("ip-") && frame.contains(":8080"), "{frame}");
        assert!(frame.contains("proc-"), "{frame}");
        assert!(!frame.contains("192.0.2.") && !frame.contains("secret-server"));
    }
}

#[test]
fn full_page_shows_capture_error() {
    let app = test_app();
    app.set_capture_error_for_test(Some("Capture stopped: The interface disappeared."));
    let mut ui_state = UiState::default();
    let output = render_app(&app, &mut ui_state, &[], None, 100, 16);

    assert!(
        output
            .contains("Capture stopped: The interface disappeared. Restart rustnet to resume. Press 'q' to quit."),
        "capture failure should remain visible in the global status bar"
    );
}

/// A real libpcap error does not fit one row; the status bar claims a
/// second one so both the cause and the recovery hint stay readable.
#[test]
fn full_page_capture_error_grows_the_status_bar_to_two_rows() {
    let app = test_app();
    app.set_capture_error_for_test(Some(
        "Capture failed to start: eth0: You don't have permission to capture on that device (socket: Operation not permitted).",
    ));
    let mut ui_state = UiState::default();
    let output = render_app(&app, &mut ui_state, &[], None, 80, 16);

    let rows: Vec<&str> = output.lines().collect();
    let hint_row = rows
        .iter()
        .rposition(|row| row.contains("Restart rustnet to resume. Press 'q' to quit."))
        .expect("recovery hint must stay on screen");
    assert_eq!(
        hint_row,
        rows.len() - 1,
        "the hint belongs on the last row, got:\n{output}"
    );
    assert!(
        rows[hint_row - 1].contains("Capture failed to start: eth0: You don't have permission"),
        "the row above the hint should carry the cause, got:\n{output}"
    );
}

/// Test-fixture spec for one connection. Folded into a struct so
/// `sample_connections()` can build a vec literally instead of
/// passing nine positional args per entry.
struct ConnSpec {
    protocol: Protocol,
    local: (Ipv4Addr, u16),
    remote: (Ipv4Addr, u16),
    state: ProtocolState,
    service: &'static str,
    process: &'static str,
    pid: u32,
    bytes_sent: u64,
    bytes_received: u64,
}

fn build_conn(spec: ConnSpec) -> Connection {
    let local_sa = SocketAddr::new(IpAddr::V4(spec.local.0), spec.local.1);
    let remote_sa = SocketAddr::new(IpAddr::V4(spec.remote.0), spec.remote.1);
    let now = SystemTime::now();
    let mut conn = Connection::new(spec.protocol, local_sa, remote_sa, spec.state);
    conn.service_name = Some(spec.service.to_string());
    conn.process_name = Some(spec.process.to_string());
    conn.pid = Some(spec.pid);
    conn.bytes_sent = spec.bytes_sent;
    conn.bytes_received = spec.bytes_received;
    conn.packets_sent = spec.bytes_sent / 1024;
    conn.packets_received = spec.bytes_received / 1024;
    conn.created_at = now;
    conn.last_activity = now;
    conn
}

fn sample_connections() -> Vec<Connection> {
    [
        ConnSpec {
            protocol: Protocol::Tcp,
            local: (Ipv4Addr::new(192, 168, 1, 10), 51234),
            remote: (Ipv4Addr::new(140, 82, 121, 4), 443),
            state: ProtocolState::Tcp(TcpState::Established),
            service: "https",
            process: "firefox",
            pid: 2001,
            bytes_sent: 12_500,
            bytes_received: 240_000,
        },
        ConnSpec {
            protocol: Protocol::Udp,
            local: (Ipv4Addr::new(192, 168, 1, 10), 53),
            remote: (Ipv4Addr::new(1, 1, 1, 1), 53),
            state: ProtocolState::Udp,
            service: "dns",
            process: "systemd-resolved",
            pid: 820,
            bytes_sent: 1_200,
            bytes_received: 3_400,
        },
        ConnSpec {
            protocol: Protocol::Tcp,
            local: (Ipv4Addr::new(192, 168, 1, 10), 22),
            remote: (Ipv4Addr::new(10, 0, 0, 5), 51022),
            state: ProtocolState::Tcp(TcpState::Established),
            service: "ssh",
            process: "sshd",
            pid: 1500,
            bytes_sent: 88_000,
            bytes_received: 42_000,
        },
        ConnSpec {
            protocol: Protocol::Tcp,
            local: (Ipv4Addr::new(192, 168, 1, 10), 60123),
            remote: (Ipv4Addr::new(151, 101, 1, 195), 443),
            state: ProtocolState::Tcp(TcpState::TimeWait),
            service: "https",
            process: "curl",
            pid: 9876,
            bytes_sent: 0,
            bytes_received: 1_536,
        },
    ]
    .into_iter()
    .map(build_conn)
    .collect()
}

/// Insta filters that scrub volatile values from the rendered output.
/// The order matters: more specific patterns first.
fn time_filters() -> Vec<(&'static str, &'static str)> {
    vec![
        (r"last seen \d+[smhd] ago", "last seen <T> ago"),
        (r"Started \d+[smhd] ago", "Started <T> ago"),
        (r"Closed \(\d+[smhd] ago\)", "Closed (<T> ago)"),
        (r"\(idle \d+[smhd]\)", "(idle <T>)"),
        (r"(received|sent) · \d+[smhd] ago", "<direction> · <T> ago"),
    ]
}

/// Snapshot a full-page render with the relative-time strings scrubbed
/// by [`time_filters`]. A macro rather than a helper fn because insta
/// names the snapshot after the function the assertion expands in.
macro_rules! assert_app_snapshot {
    ($output:expr) => {
        insta::with_settings!({
            filters => time_filters(),
        }, {
            insta::assert_snapshot!($output);
        });
    };
}

// Full Overview snapshots omit the System sidebar because its Security
// text follows platform-specific code paths and includes the running
// user's UID. The connection canvas remains portable and is covered in
// both flat and process-aggregate modes below.

fn overview_connections() -> Vec<Connection> {
    use crate::network::types::{ApplicationProtocol, DnsInfo, DnsQueryType, DpiInfo};

    let mut connections = sample_connections();
    connections[0].current_incoming_rate_bps = 3_200_000.0;
    connections[0].current_outgoing_rate_bps = 950_000.0;
    connections[1].current_incoming_rate_bps = 48_000.0;
    connections[1].current_outgoing_rate_bps = 84_000.0;
    connections[2].current_incoming_rate_bps = 420_000.0;
    connections[2].current_outgoing_rate_bps = 1_800_000.0;
    // RTT column coverage: a measured live RTT, a handshake-only RTT,
    // and connections with nothing measured (placeholder).
    if let Some(analytics) = connections[0].tcp_analytics.as_mut() {
        analytics.smoothed_rtt = Some(Duration::from_micros(23_400));
        analytics.retransmit_count = 3;
        analytics.out_of_order_count = 1;
    }
    connections[1].dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Dns(DnsInfo {
            query_name: Some("example.com".to_string()),
            query_type: Some(DnsQueryType::A),
            response_ips: Vec::new(),
            is_response: false,
            txid: 0x1234,
            rcode: None,
            nodata: None,
        }),
    });
    connections[1].protocol_health.request_observed = true;
    connections[1].protocol_health.request_retry_count = 2;
    connections[1].protocol_health.request_timeout_count = 1;
    connections[2].initial_rtt = Some(Duration::from_millis(184));
    connections
}

fn render_overview(grouped: bool) -> String {
    let app = test_app();
    let connections = overview_connections();
    app.set_connections_snapshot_for_test(connections.clone());
    let mut ui_state = UiState {
        grouping_enabled: grouped,
        show_system_panel: false,
        visible_rows: 18,
        ..Default::default()
    };
    let grouped_rows =
        grouped.then(|| compute_grouped_rows(&connections, &ui_state.expanded_groups));
    render_app(
        &app,
        &mut ui_state,
        &connections,
        grouped_rows.as_deref(),
        140,
        26,
    )
}

#[test]
fn private_view_redacts_every_tab_and_blocks_hidden_actions() {
    use crate::network::types::{AttributedHostname, AttributionSource};
    use crossterm::event::{
        KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };
    let app = test_app();
    app.set_capture_error_for_test(Some("private-interface"));
    let mut connections = sample_connections();
    connections[0].attributed_hostname = Some(AttributedHostname {
        name: "private.example".into(),
        source: AttributionSource::CapturedDns,
        observed_at: SystemTime::now(),
    });
    let mut state = UiState {
        filter_query: "sensitive-filter".into(),
        show_help: true,
        ..Default::default()
    };
    let regions = ClickableRegions::default();
    let press = |state: &mut UiState, code| {
        let mut ctx = test_support::empty_ctx(&app, state, &regions);
        ctx.connections = &connections;
        dispatch_key(
            ctx.ui_state.selected_tab,
            KeyEvent::new(code, KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap()
    };
    press(&mut state, KeyCode::F(4));
    let mut first = None;
    for tab in 0..5 {
        state.selected_tab = tab;
        let text = render_app(&app, &mut state, &connections, None, 100, 12);
        assert!(
            text.contains("Private view") && text.contains("details hidden"),
            "{text}"
        );
        for secret in [
            "private-interface",
            "sensitive-filter",
            "private.example",
            "firefox",
            "140.82.121.4",
            "192.168.1.10",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
        assert_eq!(first.get_or_insert_with(|| text.clone()), &text);
        let aliases: Vec<_> = text
            .lines()
            .skip(2)
            .take(2)
            .map(|line| line.split_whitespace().nth(5).unwrap())
            .collect();
        assert_eq!(
            aliases[0], aliases[1],
            "same local IP should keep its alias"
        );
        for code in [
            KeyCode::Char('c'),
            KeyCode::Enter,
            KeyCode::Esc,
            KeyCode::Char('1'),
            KeyCode::Char('x'),
        ] {
            assert!(press(&mut state, code).is_empty());
        }
        assert_eq!(state.selected_tab, tab);
        assert!(state.private_view.enabled);
    }
    let click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: 3,
        row: 2,
        modifiers: KeyModifiers::NONE,
    };
    assert!(
        dispatch_mouse(
            4,
            click,
            &mut test_support::empty_ctx(&app, &mut state, &regions)
        )
        .unwrap()
        .is_empty()
    );
    render_app(&app, &mut state, &connections, None, 1, 1);
    press(&mut state, KeyCode::F(4));
    assert!(!state.private_view.enabled);
    assert_eq!(state.filter_query, "sensitive-filter");
}

#[test]
fn overview_live_connections() {
    insta::assert_snapshot!(render_overview(false));
}

/// One idle HTTPS connection (600s timeout) 450s into its window:
/// the staleness ratio is 0.75, well past the halfway fade threshold,
/// and 150s remain, so the bandwidth cell reads "2m left" with a 30s
/// margin on either side of the minute bucket. Both margins absorb
/// clock jitter between the fixture and the render. Its RTT and Health
/// badges stay put: signal columns do not change on a stale row.
#[test]
fn overview_stale_connection() {
    use crate::network::types::{ApplicationProtocol, DpiInfo, HttpsInfo};

    let app = test_app();
    let mut connections = overview_connections();
    let stale = &mut connections[0];
    stale.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Https(HttpsInfo { tls_info: None }),
    });
    stale.current_incoming_rate_bps = 0.0;
    stale.current_outgoing_rate_bps = 0.0;
    stale.last_activity = SystemTime::now() - Duration::from_secs(450);
    app.set_connections_snapshot_for_test(connections.clone());
    let mut ui_state = UiState {
        show_system_panel: false,
        visible_rows: 18,
        ..Default::default()
    };
    let output = render_app(&app, &mut ui_state, &connections, None, 140, 26);
    assert!(
        output.contains("2m left"),
        "expected a countdown, got:\n{output}"
    );
    insta::assert_snapshot!(output);
}

#[test]
fn overview_process_aggregate() {
    insta::assert_snapshot!(render_overview(true));
}

#[test]
fn overview_statistics_count_distinct_active_processes() {
    let app = test_app();
    let mut connections = overview_connections();
    connections[3].process_name = Some("firefox".to_string());
    app.set_connections_snapshot_for_test(connections.clone());
    let mut ui_state = UiState::default();
    let output = render_app(&app, &mut ui_state, &connections, None, 140, 40);

    assert!(output.contains("Processes: 3"));
}

#[test]
fn overview_filter_count_does_not_change_statistics_totals() {
    let app = test_app();
    let connections = overview_connections();
    app.set_connections_snapshot_for_test(connections.clone());
    let filtered = vec![connections[0].clone()];
    let mut ui_state = UiState {
        filter_query: "process:firefox".to_string(),
        ..Default::default()
    };
    let output = render_app(&app, &mut ui_state, &filtered, None, 140, 40);

    assert!(output.contains("Live Connections · 1 shown"));
    assert!(output.contains("Processes: 4"));
    assert!(output.contains("Total Connections: 4"));
}

#[test]
fn overview_filter_uses_the_shared_core_filter() {
    let app = test_app();
    let connections = overview_connections();
    app.set_connections_snapshot_for_test(connections);
    let mut ui_state = UiState {
        filter_query: "process:firefox port:443".to_string(),
        ..Default::default()
    };

    // This assignment is a compile-time guard that the root compatibility
    // export remains the exact filter type owned by rustnet-core.
    let filter: rustnet_core::network::filter::ConnectionFilter =
        rustnet_core::network::filter::ConnectionFilter::parse(&ui_state.filter_query);
    let filtered = app.get_filtered_connections(&ui_state.filter_query);

    assert_eq!(filtered.len(), 1);
    assert!(filter.matches(&filtered[0]));

    let output = render_app(&app, &mut ui_state, &filtered, None, 140, 40);
    assert!(output.contains("Live Connections · 1 shown"));
    assert!(output.contains("firefox"));
    assert!(!output.contains("sshd (1500)"));
}

#[test]
fn overview_keeps_queue_and_capture_drops_separate() {
    use std::sync::atomic::Ordering;

    let app = test_app();
    let connections = overview_connections();
    let stats = app.get_stats();
    stats.packets_dropped.store(7, Ordering::Relaxed);
    stats.capture_packets_dropped.store(11, Ordering::Relaxed);
    stats.interface_packets_dropped.store(5, Ordering::Relaxed);

    let mut click_regions = ClickableRegions::default();
    let output = render(140, 40, |f| {
        draw(
            f,
            &app,
            &mut UiState::default(),
            &connections,
            None,
            &stats,
            &mut click_regions,
        )
        .expect("draw overview with packet-drop counters");
    });

    assert!(
        output.contains("Queue Drops: 7 (backpressure)"),
        "queue backpressure count should be rendered independently:\n{output}"
    );
    assert!(
        output.contains("Capture Drops: 16"),
        "capture and interface loss should be combined:\n{output}"
    );
    assert!(!output.contains("Capture Drops: 7"));
}

#[test]
fn overview_system_panel_places_traffic_before_security() {
    let app = test_app();
    let connections = overview_connections();
    let output = render_app(&app, &mut UiState::default(), &connections, None, 140, 40);

    assert!(output.contains("DNS: not observed"));
    let traffic = output.find("Traffic").expect("Traffic section");
    let security = output.find("Security").expect("Security section");
    assert!(
        traffic < security,
        "Traffic should precede Security:\n{output}"
    );
}

#[cfg(any(
    target_os = "linux",
    target_os = "windows",
    all(target_os = "macos", feature = "macos-sandbox")
))]
#[test]
fn overview_system_panel_compacts_security_on_short_terminals() {
    let app = test_app();
    let connections = overview_connections();
    let output = render_app(&app, &mut UiState::default(), &connections, None, 140, 32);

    assert!(output.contains("Traffic"));
    assert!(output.contains("Security (compact)"));
    assert!(!output.contains("No restrictions active"));
}

#[cfg(any(
    target_os = "linux",
    target_os = "windows",
    all(target_os = "macos", feature = "macos-sandbox")
))]
#[test]
fn overview_system_panel_expands_security_when_space_returns() {
    let app = test_app();
    let connections = overview_connections();
    let output = render_app(&app, &mut UiState::default(), &connections, None, 140, 36);

    assert!(!output.contains("Security (compact)"));
    assert!(output.contains("No restrictions active"));
}

/// One observed ARP reply between the gateway and this host. Seeds the
/// tracker's neighbor cache so Details can label on-link addresses with
/// MAC + vendor. The fixture's remote (140.82.121.4) is public and never
/// ARPs, so its "Remote MAC" row renders the placeholder.
fn gateway_arp_reply() -> crate::network::parser::ParsedPacket {
    let (host, gateway, info) = gateway_arp_info();
    crate::network::parser::ParsedPacket::new(
        Protocol::Arp,
        SocketAddr::new(host, 0),
        SocketAddr::new(gateway, 0),
        ProtocolState::Arp(info),
        false,
        42,
        None,
        None,
    )
}

/// The `(host, gateway, reply)` triple behind [`gateway_arp_reply`], so
/// a test can build the matching ARP `Connection` from the same data.
fn gateway_arp_info() -> (IpAddr, IpAddr, crate::network::types::ArpInfo) {
    use crate::network::types::{ArpInfo, ArpOperation};

    let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let host = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let info = ArpInfo {
        operation: ArpOperation::Reply,
        sender_mac: "04:d9:f5:c5:ed:e8".to_string(),
        sender_ip: gateway,
        target_mac: "68:5e:dd:09:15:5e".to_string(),
        target_ip: host,
        sender_vendor: Some("ASUSTek COMPUTER INC.".to_string()),
        target_vendor: Some("Apple, Inc.".to_string()),
    };
    (host, gateway, info)
}

/// An ARP reply from the sshd fixture's on-link peer (10.0.0.5). Seeds
/// the neighbor cache so a Details render of that connection resolves
/// its "Remote MAC" row to an actual address.
fn sshd_peer_arp_reply() -> crate::network::parser::ParsedPacket {
    use crate::network::types::{ArpInfo, ArpOperation};

    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let host = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    crate::network::parser::ParsedPacket::new(
        Protocol::Arp,
        SocketAddr::new(host, 0),
        SocketAddr::new(peer, 0),
        ProtocolState::Arp(ArpInfo {
            operation: ArpOperation::Reply,
            sender_mac: "b8:27:eb:12:34:56".to_string(),
            sender_ip: peer,
            target_mac: "68:5e:dd:09:15:5e".to_string(),
            target_ip: host,
            sender_vendor: Some("Raspberry Pi Foundation".to_string()),
            target_vendor: Some("Apple, Inc.".to_string()),
        }),
        false,
        42,
        None,
        None,
    )
}

/// Details render of `connections[selected]` through the full-page
/// `draw`, returning the text dump plus the click regions the frame
/// registered. Height varies to exercise full dashboards and section pages.
fn render_details_frame(
    app: &App,
    connections: &[Connection],
    selected: usize,
    height: u16,
) -> (String, ClickableRegions) {
    let mut ui_state = UiState {
        selected_tab: 1, // Details
        selected_connection_key: Some(connections[selected].key()),
        ..Default::default()
    };
    render_app_frame(app, &mut ui_state, connections, None, 140, height)
}

/// Standard Details render at the 140x50 dashboard size.
fn render_details(app: &App, connections: &[Connection], selected: usize) -> String {
    render_details_frame(app, connections, selected, 50).0
}

/// Row index of the first rendered line containing `heading`.
fn heading_row(render: &str, heading: &str) -> usize {
    render
        .lines()
        .position(|line| line.contains(heading))
        .unwrap_or_else(|| panic!("missing {heading}"))
}

#[test]
fn every_tab_keeps_headings_aligned_across_terminal_sizes() {
    let app = test_app();
    let connections = sample_connections();
    for tab in 0..TAB_COUNT {
        for (width, height) in [
            (50, 12),
            (80, 24),
            (120, 32),
            (140, 50),
            (200, 70),
            (320, 80),
            (321, 90),
        ] {
            let mut state = UiState {
                selected_tab: tab,
                has_geoip: tab == MAP_TAB_INDEX,
                ..Default::default()
            };
            for section in 0..state.sections().0.len().max(1) {
                state.select_section(section);
                let output = render_app(&app, &mut state, &connections, None, width, height);
                assert_eq!(state.selected_tab, tab);
                let headings: Vec<_> = output
                    .lines()
                    .skip(2)
                    .take(usize::from(height - 3))
                    .filter(|row| row.contains('▎'))
                    .collect();
                assert!(
                    !headings.is_empty(),
                    "tab {tab}, section {section}, {width}x{height}: {output}"
                );
                for heading in headings {
                    assert!(
                        heading
                            .split('▎')
                            .skip(1)
                            .all(|title| title.starts_with(' ')),
                        "{heading}"
                    );
                    assert!(
                        format::cell_width(heading.trim_end()) >= usize::from(width - 4),
                        "tab {tab}, section {section}, {width}x{height}: heading stops short: {heading}"
                    );
                }
            }
        }
    }
}

#[test]
fn host_interface_columns_expand_and_keep_large_values_aligned() {
    let app = test_app();
    let name = "bridge-with-a-long-interface-name";
    app.set_interface_stats_for_test(
        name,
        InterfaceStats {
            interface_name: name.into(),
            is_loopback: false,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: u64::MAX,
            tx_packets: 123,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            collisions: 90,
            timestamp: SystemTime::UNIX_EPOCH,
        },
    );
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Interfaces,
        ..Default::default()
    };
    for width in [200, 320, 321] {
        let output = render_app(&app, &mut state, &[], None, width, 30);
        let header = output
            .lines()
            .find(|row| row.contains("Collisions"))
            .unwrap();
        let row = output.lines().find(|row| row.contains(name)).unwrap();
        assert_eq!(header.trim_end().len(), usize::from(width - 2));
        assert_eq!(row.trim_end().len(), usize::from(width - 2));
        assert!(row.contains(&u64::MAX.to_string()));
        assert!(row.trim_end().ends_with("90"));
    }
    let compact = render_app(&app, &mut state, &[], None, 120, 30);
    assert!(compact.contains("Collisions: 0/90"));
    assert!(compact.contains(&format!("Packets: RX {}", u64::MAX)));
}

#[test]
fn details_show_vlan_observations_in_full_and_compact_layouts() {
    let app = test_app();
    let mut connections = sample_connections();
    connections[0].observed_vlan_ids = vec![0, 42, 100];
    app.set_connections_snapshot_for_test(connections.clone());
    for (width, height) in [(140, 40), (80, 24)] {
        let mut state = UiState {
            selected_tab: 1,
            selected_connection_key: Some(connections[0].key()),
            ..Default::default()
        };
        let (output, regions) =
            render_app_frame(&app, &mut state, &connections, None, width, height);
        assert!(output.contains("Observed VLANs"));
        assert!(output.contains("0, 42, 100"));
        assert!((0..height).any(|row| (0..width).any(|col| {
            matches!(regions.hit_test(col, row), Some(ClickAction::CopyField { value, .. }) if value == "0, 42, 100")
        })));
    }
}

#[test]
fn details_shows_generic_container_identity() {
    use crate::network::types::{ContainerInfo, ContainerRuntime};
    let app = test_app();
    let mut connections = sample_connections();
    connections[0].container_info = Some(ContainerInfo {
        runtime: ContainerRuntime::Podman,
        id: "0123456789abcdef".into(),
        name: Some("web-worker".into()),
        cgroup_path: None,
    });
    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details_frame(&app, &connections, 0, 60).0;
    for text in [
        "Container",
        "Runtime",
        "podman",
        "web-worker",
        "0123456789abcdef",
    ] {
        assert!(output.contains(text), "missing {text}: {output}");
    }
}

#[test]
fn details_tab_tcp_https() {
    let app = test_app();
    app.ingest_packet_for_test(&gateway_arp_reply());
    let mut connections = sample_connections();
    connections[0].observed_vlan_ids = vec![0, 42];
    app.set_connections_snapshot_for_test(connections.clone());

    let output = render_details(&app, &connections, 0);

    assert_app_snapshot!(output);
}

/// QUIC rides on UDP, and its packet numbers and ACK frames sit behind
/// header protection, so TCP loss counters can never be filled in. The
/// Transport Health card must show what is actually observable instead,
/// without changing height.
#[test]
fn details_tab_quic_shows_transport_health_without_tcp_counters() {
    use crate::network::types::{
        ApplicationProtocol, DpiInfo, QuicCloseInfo, QuicConnectionState, QuicInfo, QuicPacketType,
    };

    let app = test_app();
    let mut connections = sample_connections();
    let mut quic = QuicInfo::new(1);
    quic.packet_type = QuicPacketType::OneRtt;
    quic.connection_state = QuicConnectionState::Connected;
    quic.idle_timeout = Some(Duration::from_secs(30));
    quic.connection_close = Some(QuicCloseInfo {
        frame_type: 0x1d,
        error_code: 0x100,
    });

    let quic_conn = &mut connections[1];
    quic_conn.remote_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(142, 250, 74, 138)), 443);
    quic_conn.service_name = Some("https".to_string());
    quic_conn.process_name = Some("firefox".to_string());
    quic_conn.initial_rtt = Some(Duration::from_micros(23_400));
    quic_conn.protocol_health.quic_retry_count = 2;
    quic_conn.protocol_health.quic_version_negotiation_count = 1;
    quic_conn.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Quic(Box::new(quic)),
    });

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 1);

    for tcp_only in [
        "TCP Retransmits",
        "Out-of-Order (O)",
        "Duplicate ACKs",
        "Fast Retransmits",
        "Window Size",
    ] {
        assert!(
            !output.contains(tcp_only),
            "{tcp_only} is a TCP counter and cannot be measured on a QUIC flow"
        );
    }
    assert!(
        output.contains("23.4ms"),
        "QUIC handshake RTT should fill the Initial RTT row"
    );
    assert!(output.contains("Idle Timeout") && output.contains("30s"));
    assert!(output.contains("Connection Close") && output.contains("application 0x100"));
    assert!(output.contains("Retry Packets (R)") && output.contains('2'));
    assert!(output.contains("Ver. Negotiations (V)") && output.contains('1'));
    assert!(
        output.contains("1-RTT loss counters are encrypted in QUIC"),
        "the card should say why the loss counters are absent"
    );

    // The card must not resize between protocols: Traffic Statistics is
    // anchored below Transport Health, so a shorter QUIC card would pull
    // the whole lower half of the dashboard upward.
    let tcp_output = render_details(&app, &connections, 0);
    assert_eq!(
        heading_row(&output, "Traffic Statistics"),
        heading_row(&tcp_output, "Traffic Statistics"),
        "Traffic Statistics moved between the QUIC and TCP records"
    );
}

/// A unicast DNS flow has no handshake, but query/response pairs are
/// timeable by transaction ID, so its Transport Health card shows the
/// response time and last response code instead of the "no metrics" note.
#[test]
fn details_tab_dns_shows_response_time_in_transport_health() {
    use crate::network::types::{ApplicationProtocol, DnsInfo, DnsQueryType, DpiInfo};

    let app = test_app();
    let mut connections = sample_connections();

    let dns_conn = &mut connections[1];
    dns_conn.dns_response_time = Some(Duration::from_micros(12_300));
    dns_conn.protocol_health.request_observed = true;
    dns_conn.protocol_health.request_retry_count = 2;
    dns_conn.protocol_health.request_timeout_count = 1;
    dns_conn.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Dns(DnsInfo {
            query_name: Some("example.com".to_string()),
            query_type: Some(DnsQueryType::A),
            response_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            is_response: true,
            txid: 0x1234,
            rcode: Some(0),
            nodata: Some(false),
        }),
    });

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 1);

    assert!(
        output.contains("DNS Response Time") && output.contains("12.3ms"),
        "the paired query/response time should fill the card"
    );
    assert!(output.contains("Last Response Code") && output.contains("NOERROR"));
    assert!(output.contains("Request Retries") && output.contains('2'));
    assert!(output.contains("Request Timeouts") && output.contains('1'));
    assert!(
        output.contains("DNS Query") && output.contains("example.com"),
        "the queried name should show alongside the response details"
    );
    assert!(
        output.contains("Timed by pairing query and response IDs"),
        "the card should say where the timing comes from"
    );
    assert!(
        !output.contains("No transport metrics for this protocol"),
        "DNS flows now have a transport metric"
    );
    for non_dns in ["Initial RTT", "TCP Retransmits", "Window Size"] {
        assert!(
            !output.contains(non_dns),
            "{non_dns} cannot be measured on a UDP DNS flow"
        );
    }

    // Same geometry invariant as the QUIC card: Traffic Statistics must
    // not move when flipping between a DNS and a TCP connection.
    let tcp_output = render_details(&app, &connections, 0);
    assert_eq!(
        heading_row(&output, "Traffic Statistics"),
        heading_row(&tcp_output, "Traffic Statistics"),
        "Traffic Statistics moved between the DNS and TCP records"
    );
}

/// LLMNR lookup latency is measured to the first unicast response, and is
/// shown on the multicast query row that a user naturally inspects.
#[test]
fn details_tab_llmnr_shows_response_time_in_transport_health() {
    use crate::network::types::{
        ApplicationProtocol, DnsQueryType, DpiInfo, LlmnrInfo, ProtocolState,
    };

    let app = test_app();
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 40_000);
    let multicast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252)), 5355);
    let mut llmnr = Connection::new(Protocol::Udp, local, multicast, ProtocolState::Udp);
    llmnr.llmnr_response_time = Some(Duration::from_micros(14_800));
    llmnr.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Llmnr(LlmnrInfo {
            query_name: Some("fileserver".to_string()),
            query_type: Some(DnsQueryType::A),
            is_response: false,
            response_ips: Vec::new(),
            txid: 0x1234,
        }),
    });
    let connections = vec![llmnr];

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 0);

    assert!(output.contains("LLMNR Response Time") && output.contains("14.8ms"));
    assert!(output.contains("First response paired by transaction ID"));
    assert!(output.contains("Query Name") && output.contains("fileserver"));
    assert!(!output.contains("No transport metrics for this protocol"));
}

#[test]
fn details_tab_netbios_shows_response_time_in_transport_health() {
    use crate::network::types::{
        ApplicationProtocol, DpiInfo, NetBiosInfo, NetBiosOpcode, NetBiosResponseStatus,
        NetBiosService,
    };

    let app = test_app();
    let mut connections = sample_connections();
    let netbios_conn = &mut connections[1];
    netbios_conn.netbios_response_time = Some(Duration::from_micros(18_700));
    netbios_conn.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::NetBios(NetBiosInfo {
            service: NetBiosService::NameService,
            opcode: NetBiosOpcode::Response,
            name: Some("FILESERVER".to_string()),
            transaction_id: 0x1234,
            is_response: true,
            response_status: Some(NetBiosResponseStatus::NameService(3)),
        }),
    });

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 1);

    assert!(output.contains("NetBIOS Response Time") && output.contains("18.7ms"));
    assert!(output.contains("Last Response Status") && output.contains("NAM_ERR"));
    assert!(output.contains("Timed by pairing request and response IDs"));
    assert!(!output.contains("No transport metrics for this protocol"));
}

/// ICMP echo has an explicit identifier and sequence pair, so it can show
/// a real RTT even when requests are sent more often than the UI refreshes.
#[test]
fn details_tab_ping_shows_echo_rtt_and_sequence() {
    let app = test_app();
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 0);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0);
    let mut ping = Connection::new(
        Protocol::Icmp,
        local,
        remote,
        ProtocolState::Icmp {
            icmp_type: 0,
            icmp_id: Some(0x1234),
            icmp_sequence: Some(42),
            ndp_neighbor: None,
        },
    );
    ping.process_name = Some("ping".to_string());
    ping.icmp_echo_rtt = Some(Duration::from_micros(8_700));
    let connections = vec![ping];

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 0);

    assert!(output.contains("Ping RTT") && output.contains("8.7ms"));
    assert!(output.contains("Last Sequence") && output.contains("42"));
    assert!(output.contains("Paired by echo ID and sequence"));
    assert!(!output.contains("No transport metrics for this protocol"));
}

/// Inbound pings are answered here but timed by the remote sender: the
/// Ping RTT row keeps its place with a placeholder (the row set depends
/// on the class, not on direction, which resolves asynchronously) and
/// the footnote explains who measures it.
#[test]
fn details_tab_inbound_ping_keeps_rtt_placeholder_row() {
    let app = test_app();
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 0);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 0);
    let mut ping = Connection::new(
        Protocol::Icmp,
        local,
        remote,
        ProtocolState::Icmp {
            icmp_type: 8,
            icmp_id: Some(0x0042),
            icmp_sequence: Some(4242),
            ndp_neighbor: None,
        },
    );
    ping.connection_direction = Some(false);
    let connections = vec![ping];

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 0);

    let rtt_row = output
        .lines()
        .find(|line| line.contains("Ping RTT"))
        .expect("inbound echo must keep the Ping RTT row");
    let rtt_value = rtt_row
        .split_once("Ping RTT")
        .and_then(|(_, rest)| rest.split_whitespace().next());
    assert!(
        rtt_value == Some(NONE_PLACEHOLDER),
        "an unmeasured inbound Ping RTT must render the placeholder, got: {rtt_row}"
    );
    assert!(output.contains("Last Sequence") && output.contains("4242"));
    assert!(output.contains("RTT is timed by the remote sender"));
}

/// A STUN flow has no handshake, but request/response pairs share a
/// transaction ID, so its Transport Health card shows a real RTT.
#[test]
fn details_tab_stun_shows_rtt_in_transport_health() {
    use crate::network::types::{
        ApplicationProtocol, DpiInfo, StunInfo, StunMessageClass, StunMethod,
    };

    let app = test_app();
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 54_000);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 3478);
    let mut stun = Connection::new(Protocol::Udp, local, remote, ProtocolState::Udp);
    stun.stun_rtt = Some(Duration::from_micros(23_400));
    stun.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Stun(StunInfo {
            message_class: StunMessageClass::SuccessResponse,
            method: StunMethod::Binding,
            transaction_id: [7u8; 12],
            software: None,
        }),
    });
    let connections = vec![stun];

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 0);

    assert!(output.contains("STUN RTT") && output.contains("23.4ms"));
    assert!(output.contains("Paired by 96-bit transaction ID"));
    assert!(!output.contains("No transport metrics for this protocol"));
    // Transport Health must not repeat method and class as a Last
    // Message row; they belong to the Application card.
    assert!(output.contains("Binding") && output.contains("Success"));
    assert!(!output.contains("Last Message"));
}

/// An NTP poll is timeable through the originate timestamp echo, so its
/// Transport Health card shows a real RTT plus the server stratum.
#[test]
fn details_tab_ntp_shows_rtt_in_transport_health() {
    use crate::network::types::{ApplicationProtocol, DpiInfo, NtpInfo, NtpMode};

    let app = test_app();
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 47_000);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 123);
    let mut ntp = Connection::new(Protocol::Udp, local, remote, ProtocolState::Udp);
    ntp.ntp_rtt = Some(Duration::from_micros(6_500));
    ntp.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Ntp(NtpInfo {
            version: 4,
            mode: NtpMode::Server,
            stratum: 2,
            origin_timestamp: 0xAABB,
            transmit_timestamp: 0xCCDD,
        }),
    });
    let connections = vec![ntp];

    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 0);

    assert!(output.contains("NTP RTT") && output.contains("6.5ms"));
    assert!(output.contains("Paired by originate timestamp echo"));
    assert!(!output.contains("No transport metrics for this protocol"));
    // Stratum belongs to the Application card only.
    assert_eq!(
        output.matches("Stratum").count(),
        1,
        "Stratum must render exactly once:\n{output}"
    );
}

/// The Attribution section repeats PID beside the richer process fields so
/// the identity remains visible as one self-contained block.
#[test]
fn details_tab_shows_complete_process_attribution() {
    use crate::network::types::{MatchQuality, ProcessAncestor, ProcessLineage};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    let app = test_app();
    let mut connections = sample_connections();
    app.set_connections_snapshot_for_test(connections.clone());

    // 52 rows so the lineage rows fit below the dashboard.
    let render_connections =
        |connections: &[Connection]| render_details_frame(&app, connections, 0, 52).0;

    connections[0].pid = None;
    let unattributed = render_connections(&connections);
    assert!(
        unattributed.contains("Attribution"),
        "the Attribution card renders placeholders even when nothing resolved"
    );

    connections[0].pid = Some(2001);
    connections[0].process_ppid = Some(1900);
    connections[0].executable = Some(Arc::from(Path::new("/usr/lib/firefox/firefox")));
    connections[0].process_uid = Some(1000);
    connections[0].process_gid = Some(1000);
    connections[0].attribution_quality = Some(MatchQuality::ExactTuple);
    connections[0].process_lineage = Some(Arc::new(ProcessLineage {
        ancestors: vec![
            ProcessAncestor {
                pid: 1,
                name: "systemd".to_string(),
                executable: Some(PathBuf::from("/usr/lib/systemd/systemd")),
                started_at_unix_ms: Some(1_700_000_000_000),
            },
            ProcessAncestor {
                pid: 1900,
                name: "bash".to_string(),
                executable: Some(PathBuf::from("/usr/bin/bash")),
                started_at_unix_ms: Some(1_700_000_010_000),
            },
        ],
        truncated: false,
    }));
    app.set_connections_snapshot_for_test(connections.clone());

    let attributed = render_connections(&connections);
    assert!(attributed.contains("Attribution"));
    assert!(attributed.contains("1900"));
    assert!(attributed.contains("/usr/lib/firefox/firefox"));
    assert!(attributed.contains("systemd > bash > firefox"));
    assert!(attributed.contains(&crate::accounts::format_user_group(1000, Some(1000))));
    assert!(attributed.contains("exact tuple"));
}

/// Partial attribution is the common case off Linux: resolved fields carry
/// values while unresolved ones keep their rows with a placeholder, so the
/// card never changes height. Placeholder rows must not register a
/// click-to-copy target.
#[test]
fn details_tab_explains_process_exit_cleanup() {
    use crate::network::types::ProcessExitStatus;
    let app = test_app();
    let mut connections = sample_connections();
    connections[0].process_exit_status = Some(ProcessExitStatus::IdentityChanged);
    app.set_connections_snapshot_for_test(connections.clone());
    let (output, _) = render_details_frame(&app, &connections, 0, 52);
    assert!(output.contains("Exit Cleanup"));
    assert!(output.contains("Timeout only: process identity mismatch"));
}

#[test]
fn details_tab_renders_partial_attribution() {
    use crate::network::types::MatchQuality;

    let app = test_app();
    let mut connections = sample_connections();
    connections[0].attribution_quality = Some(MatchQuality::ListenerSocket);
    app.set_connections_snapshot_for_test(connections.clone());

    // 52 rows so the Attribution card rows sit above the fold.
    let (output, click_regions) = render_details_frame(&app, &connections, 0, 52);

    assert!(output.contains("Attribution"));
    assert!(output.contains("listener socket"));
    for label in ["Executable", "User"] {
        let row = output
            .lines()
            .find(|line| line.trim_start().starts_with(label))
            .unwrap_or_else(|| panic!("missing {label} row"));
        assert!(
            row.split_whitespace().nth(1) == Some(NONE_PLACEHOLDER),
            "an unresolved {label} must keep its row with a placeholder, got: {row}"
        );
    }
    let copyable_labels: Vec<String> = (0..52u16)
        .flat_map(|row| (0..140u16).map(move |col| (col, row)))
        .filter_map(|(col, row)| click_regions.hit_test(col, row).cloned())
        .filter_map(|action| match action {
            ClickAction::CopyField { label, .. } => Some(label),
            _ => None,
        })
        .collect();
    for placeholder_label in ["Executable", "User"] {
        assert!(
            !copyable_labels.iter().any(|l| l == placeholder_label),
            "placeholder {placeholder_label} row must not be clickable"
        );
    }
}

/// Long executable paths shorten from the middle so the location prefix
/// and the basename stay visible instead of clipping at the pane edge;
/// click-to-copy must still yield the full path.
#[test]
fn details_tab_shortens_long_executable_paths() {
    use crate::network::types::MatchQuality;
    use std::path::Path;
    use std::sync::Arc;

    let app = test_app();
    let mut connections = sample_connections();
    let full = "/nix/store/8xkzp1qdcnhmzy4v7c9r2c8dyl4qv8bq-firefox-141.0/lib/firefox/firefox-bin";
    connections[0].executable = Some(Arc::from(Path::new(full)));
    connections[0].attribution_quality = Some(MatchQuality::ExactTuple);
    app.set_connections_snapshot_for_test(connections.clone());

    // 52 rows so the Attribution card rows sit above the fold.
    let (output, click_regions) = render_details_frame(&app, &connections, 0, 52);

    assert!(
        output.contains("/nix/store/"),
        "the location prefix must survive"
    );
    assert!(output.contains("firefox-bin"), "the basename must survive");
    assert!(
        !output.contains("8xkzp1qdcnhmzy4v7c9r2c8dyl4qv8bq"),
        "middle components must be elided, not clipped at the pane edge"
    );
    assert!(output.contains("…"), "the elision must be visible");

    // The shortening is display-only: hit-test every cell and confirm the
    // Executable copy region still carries the unshortened path.
    let copied = (0..52u16)
        .flat_map(|row| (0..140u16).map(move |col| (col, row)))
        .filter_map(|(col, row)| click_regions.hit_test(col, row).cloned())
        .find_map(|action| match action {
            ClickAction::CopyField { label, value } if label == "Executable" => Some(value),
            _ => None,
        });
    assert_eq!(copied.as_deref(), Some(full));
}

#[test]
fn details_tab_keeps_section_anchors_across_metadata_shapes() {
    let app = test_app();
    let mut connections = sample_connections();
    connections[0].geoip_info = Some(GeoIpInfo {
        country_code: Some("DE".to_string()),
        country_name: Some("Germany".to_string()),
        city: Some("Falkenstein".to_string()),
        postal_code: None,
        asn: Some(24_940),
        as_org: Some("Hetzner Online GmbH".to_string()),
    });
    app.set_connections_snapshot_for_test(connections.clone());

    let render_selected = |selected: usize| render_details(&app, &connections, selected);

    let enriched_tcp = render_selected(0);
    let plain_udp = render_selected(1);
    assert!(
        enriched_tcp
            .lines()
            .any(|line| line.contains("Network Context") && line.contains("Transport Health")),
        "second-row card headings should share one visual anchor"
    );
    let card_header = enriched_tcp
        .lines()
        .find(|line| line.contains("Connection") && line.contains("Application"))
        .expect("missing dashboard card header");
    let traffic_header = enriched_tcp
        .lines()
        .find(|line| line.contains("↓ RX") && line.contains("↑ TX"))
        .expect("missing traffic card header");
    let cell_position = |line: &str, needle: &str| {
        let byte_index = line.find(needle).unwrap();
        line[..byte_index].chars().count()
    };
    let left_card_x = cell_position(card_header, "Connection");
    let right_card_x = cell_position(card_header, "Application");
    let rx_x = cell_position(traffic_header, "↓ RX");
    let tx_x = cell_position(traffic_header, "↑ TX");
    assert_eq!(
        rx_x, left_card_x,
        "RX must align with the left dashboard card"
    );
    assert_eq!(
        tx_x, right_card_x,
        "TX must align with the right dashboard card"
    );
    let peak_positions: Vec<usize> = traffic_header
        .match_indices("peak")
        .map(|(byte_index, _)| traffic_header[..byte_index].chars().count())
        .collect();
    assert_eq!(peak_positions.len(), 2);
    assert_eq!(
        peak_positions[0] - rx_x,
        peak_positions[1] - tx_x,
        "peak labels must use the same offset within both traffic cards"
    );
    for heading in [
        "Connection",
        "Network Context",
        "Application",
        "Transport Health",
        "Traffic Statistics",
    ] {
        let enriched_row = enriched_tcp
            .lines()
            .position(|line| line.contains(heading))
            .unwrap_or_else(|| panic!("missing {heading} in enriched render"));
        let plain_row = plain_udp
            .lines()
            .position(|line| line.contains(heading))
            .unwrap_or_else(|| panic!("missing {heading} in plain render"));
        assert_eq!(
            enriched_row, plain_row,
            "{heading} moved between enriched TCP and plain UDP records"
        );
    }
}

/// The Details row set depends only on the connection class, never on
/// data availability: a fully enriched record and a bare one must render
/// the same labels at the same vertical positions, so a hovered
/// click-to-copy row never turns into a different field while navigating.
#[test]
fn details_tab_row_positions_do_not_depend_on_data_availability() {
    use crate::network::types::{
        AttributedHostname, AttributionSource, MatchQuality, ProcessAncestor, ProcessLineage,
    };
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    // Enriched: neighbor cache seeded, DNS attribution, full process
    // attribution. Bare: the same TCP connection with none of it.
    let rich_app = test_app();
    rich_app.ingest_packet_for_test(&gateway_arp_reply());
    let mut rich_connections = sample_connections();
    rich_connections[0].attributed_hostname = Some(AttributedHostname {
        name: "lb-140-82-121-4.github.com".to_string(),
        source: AttributionSource::CapturedDns,
        observed_at: SystemTime::now(),
    });
    rich_connections[0].process_ppid = Some(1900);
    rich_connections[0].executable = Some(Arc::from(Path::new("/usr/lib/firefox/firefox")));
    rich_connections[0].process_uid = Some(1000);
    rich_connections[0].process_gid = Some(1000);
    rich_connections[0].attribution_quality = Some(MatchQuality::ExactTuple);
    rich_connections[0].process_lineage = Some(Arc::new(ProcessLineage {
        ancestors: vec![ProcessAncestor {
            pid: 1900,
            name: "bash".to_string(),
            executable: Some(PathBuf::from("/usr/bin/bash")),
            started_at_unix_ms: Some(1_700_000_010_000),
        }],
        truncated: false,
    }));
    rich_app.set_connections_snapshot_for_test(rich_connections.clone());
    let rich = render_details_frame(&rich_app, &rich_connections, 0, 52).0;
    let attributed_row = rich
        .lines()
        .find(|line| line.contains("Attributed Name"))
        .unwrap();
    let application_row = rich
        .lines()
        .find(|line| line.contains("Application"))
        .unwrap();
    assert_eq!(
        attributed_row.find("Attributed Name"),
        application_row.find("Application"),
        "DNS attribution must be in the Application card",
    );
    assert!(attributed_row.contains("~lb-140-82-121-4.github.com"));
    assert!(
        rich.lines()
            .any(|line| line.contains("Attributed Via") && line.contains("Captured DNS"))
    );

    let bare_app = test_app();
    let mut bare_connections = sample_connections();
    bare_connections[0].pid = None;
    bare_app.set_connections_snapshot_for_test(bare_connections.clone());
    let bare = render_details_frame(&bare_app, &bare_connections, 0, 52).0;

    // Every card heading and every conditional-looking label must sit on
    // the same row in both renders.
    for needle in [
        "Network Context",
        "Local MAC",
        "Attributed Name",
        "Attributed Via",
        "Remote MAC",
        "Attribution",
        "PPID",
        "Process Tree",
        "Executable",
        "User",
        "Match",
        "Transport Health",
        "Traffic Statistics",
    ] {
        assert_eq!(
            heading_row(&rich, needle),
            heading_row(&bare, needle),
            "{needle} moved between the enriched and the bare record"
        );
    }

    // Stronger form: the whole label column of the details body is
    // identical, only values differ. The body starts at the dashboard
    // card header; the continuity strip above legitimately differs
    // (the bare record has no PID to show there).
    let label_column = |render: &str| -> Vec<String> {
        let body_start = heading_row(render, "Protocol");
        render
            .lines()
            .skip(body_start)
            .map(|line| {
                line.chars()
                    .take(tabs::details::DETAIL_LABEL_WIDTH)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect()
    };
    assert_eq!(
        label_column(&rich),
        label_column(&bare),
        "the label column must not depend on data availability"
    );

    // The resolved direction of the Remote MAC row: the sshd remote
    // (10.0.0.5) is on-link and seeded in the neighbor cache, so its row
    // must carry the actual MAC while sitting exactly where the
    // placeholder sits for the off-link remote above. This is the
    // scroll-between-on-link-and-off-link case the fixed row set exists
    // for.
    rich_app.ingest_packet_for_test(&sshd_peer_arp_reply());
    let on_link = render_details_frame(&rich_app, &rich_connections, 2, 52).0;
    let remote_mac_row = heading_row(&on_link, "Remote MAC");
    assert_eq!(
        remote_mac_row,
        heading_row(&rich, "Remote MAC"),
        "Remote MAC must sit on the same row for on-link and off-link remotes"
    );
    assert!(
        on_link
            .lines()
            .nth(remote_mac_row)
            .expect("Remote MAC row")
            .contains("b8:27:eb:12:34:56"),
        "an on-link remote must render its resolved MAC on the Remote MAC row"
    );
}

/// ARP is not exempt from the fixed row layout: it renders the same
/// Network Context rows and the same Attribution card (all placeholders,
/// there is no owning process), so the cards below sit on the same rows
/// as for any other connection while the selection moves through a mixed
/// list of ARP and non-ARP entries.
#[test]
fn details_tab_arp_uses_the_same_row_layout() {
    let app = test_app();
    app.ingest_packet_for_test(&gateway_arp_reply());
    let (host, gateway, info) = gateway_arp_info();
    let arp = Connection::new(
        Protocol::Arp,
        SocketAddr::new(host, 0),
        SocketAddr::new(gateway, 0),
        ProtocolState::Arp(info),
    );
    let mut connections = sample_connections();
    connections.push(arp);
    let arp_index = connections.len() - 1;
    app.set_connections_snapshot_for_test(connections.clone());

    let arp_render = render_details_frame(&app, &connections, arp_index, 52).0;
    let tcp_render = render_details_frame(&app, &connections, 0, 52).0;

    assert!(arp_render.contains("Application: ARP"));
    assert!(arp_render.contains("Sender MAC") && arp_render.contains("Target MAC"));

    // Every shared card heading and left-column label sits on the same
    // row for the ARP record as for the TCP record; only the Application
    // card content is allowed to differ between classes.
    for needle in [
        "Network Context",
        "Local MAC",
        "Attributed Name",
        "Attributed Via",
        "Remote MAC",
        "Attribution",
        "PPID",
        "Process Tree",
        "Executable",
        "User ",
        "Match ",
        "Transport Health",
        "Traffic Statistics",
    ] {
        assert_eq!(
            heading_row(&arp_render, needle),
            heading_row(&tcp_render, needle),
            "{needle} moved between the ARP and the TCP record"
        );
    }

    // The ingested reply seeds both endpoints in the neighbor cache, so
    // the ARP record's MAC rows resolve like any other on-link
    // connection instead of pinning dead placeholders.
    for (label, mac) in [
        ("Remote MAC", "04:d9:f5:c5:ed:e8"),
        ("Local MAC", "68:5e:dd:09:15:5e"),
    ] {
        let row = heading_row(&arp_render, label);
        assert!(
            arp_render.lines().nth(row).expect("MAC row").contains(mac),
            "ARP must resolve its on-link {label}:\n{arp_render}"
        );
    }
}

#[test]
fn details_uses_full_width_with_bounded_bottom_plots_and_aligned_copy_targets() {
    let app = test_app();
    let connections = sample_connections();
    app.set_connection_rates_for_test(&connections[0], &[(512, 256), (4096, 2048)]);
    let mut state = UiState {
        selected_tab: 1,
        ..Default::default()
    };
    for (width, height) in [
        (140, 46),
        (140, 50),
        (200, 70),
        (320, 80),
        (321, 90),
        (200, 120),
        (140, 50),
    ] {
        let (output, regions) =
            render_app_frame(&app, &mut state, &connections, None, width, height);
        assert!(!state.details_compact.get());
        let rows: Vec<_> = output.lines().collect();
        let traffic = heading_row(&output, "Traffic Statistics");
        let traffic_rows = usize::from(height - 1) - traffic;
        assert!(
            (7..=18).contains(&traffic_rows),
            "traffic must stay readable and bounded: {traffic_rows}"
        );
        assert!(
            traffic > heading_row(&output, "Match") + 1,
            "traffic must leave the information cards intact"
        );
        if height >= 70 {
            assert_eq!(
                traffic_rows, 18,
                "tall windows must keep a stable graph height"
            );
        }
        assert!(
            rows[traffic].ends_with('─'),
            "heading must reach the right edge"
        );
        let columns = rows
            .iter()
            .find(|row| row.contains("Connection") && row.contains("Application"))
            .unwrap();
        let application_x = format::cell_width(&columns[..columns.find("Application").unwrap()]);
        let tx_x = rows[traffic + 1].chars().position(|ch| ch == '↑').unwrap();
        assert_eq!(
            tx_x, application_x,
            "TX and Application must share a column"
        );
        assert!(tx_x >= usize::from(width / 2));
        let time_axis = rows[usize::from(height - 2)];
        assert_eq!(time_axis.matches("Now").count(), 2);
        assert_eq!(time_axis.matches("-60s").count(), 2);
        let last_content = rows[usize::from(height - 3)];
        assert!(
            last_content.starts_with("    0│"),
            "RX plot must reach the footer: {last_content}"
        );
        assert!(
            last_content
                .chars()
                .skip(tx_x)
                .collect::<String>()
                .starts_with("    0│"),
            "TX plot must reach the footer"
        );
        assert!(
            matches!(regions.hit_test(width - 3, (traffic + 2) as u16), Some(ClickAction::CopyField { label, .. }) if label == "Traffic Total")
        );
    }
    let compact = render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(compact.contains("▎ Connection"));
    assert!(!compact.contains("▎Connection"));
}

#[test]
fn host_compact_records_preserve_ipv6_and_unicode_owners() {
    let app = test_app();
    let endpoint = "[2001:db8:1234:5678:abcd:1234:5678:abcd]:65535";
    app.set_socket_snapshot_for_test(SocketSnapshot::new(vec![HostSocket {
        protocol: Protocol::Tcp,
        local_addr: endpoint.parse().unwrap(),
        remote_addr: None,
        state: HostSocketState::Tcp(HostTcpState::Listen),
        owner: Some(SocketOwner::new(123456, "日本語-server", Some(1000))),
        native_id: None,
    }]));
    for width in [50, 80, 100, 140] {
        let mut state = UiState {
            selected_tab: 4,
            host_view: HostView::Sockets,
            ..Default::default()
        };
        let output = render_app(&app, &mut state, &[], None, width, 30);
        assert!(output.contains(endpoint), "{output}");
        // Check cells directly through Span widths separately; the text dump
        // includes trailing cells for wide glyphs.
        assert!(output.contains("123456"), "{output}");
        assert!(output.contains("server"), "{output}");
    }
}

#[test]
fn host_interfaces_keep_rate_digits_and_scroll_every_record() {
    let app = test_app();
    for name in ["eth0", "veth-long-interface-name", "zzz-last"] {
        app.set_interface_stats_for_test(
            name,
            InterfaceStats {
                interface_name: name.to_string(),
                is_loopback: false,
                rx_bytes: 1,
                tx_bytes: 1,
                rx_packets: 123456789,
                tx_packets: 987654321,
                rx_errors: 12,
                tx_errors: 34,
                rx_dropped: 56,
                tx_dropped: 78,
                collisions: 90,
                timestamp: SystemTime::UNIX_EPOCH,
            },
        );
        app.set_interface_rates_for_test(
            name,
            InterfaceRates {
                rx_bytes_per_sec: 2097152,
                tx_bytes_per_sec: 4194304,
            },
        );
    }
    for width in [50, 80, 100, 140] {
        let mut state = UiState {
            selected_tab: 4,
            host_view: HostView::Interfaces,
            ..Default::default()
        };
        let output = render_app(&app, &mut state, &[], None, width, 12);
        assert!(
            output.contains("2.00 MiB/s") && output.contains("4.00 MiB/s"),
            "{output}"
        );
        if width >= 140 {
            // The responsive table now fits all three interfaces without scrolling.
            assert!(!state.interfaces_scroll.can_scroll());
            assert!(output.contains("veth-long-interface-name") && output.contains("zzz-last"));
            assert!(!output.contains("Collisions: 0/90"));
            continue;
        }
        assert!(state.interfaces_scroll.can_scroll());
        let regions = ClickableRegions::default();
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char('G'),
                crossterm::event::KeyModifiers::NONE,
            ),
            &mut ctx,
        )
        .unwrap();
        let bottom = render_app(&app, &mut state, &[], None, width, 12);
        assert!(
            bottom.contains("zzz-last") && bottom.contains("Collisions: 0/90"),
            "{bottom}"
        );
    }
}

#[test]
fn short_graph_can_scroll_to_last_tcp_state() {
    let app = test_app();
    let connections: Vec<_> = [
        TcpState::Established,
        TcpState::SynSent,
        TcpState::SynReceived,
        TcpState::FinWait1,
        TcpState::FinWait2,
        TcpState::TimeWait,
        TcpState::CloseWait,
        TcpState::LastAck,
        TcpState::Closing,
        TcpState::Closed,
        TcpState::Unknown,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, tcp_state)| {
        let mut conn = local_tcp(1000 + i as u16, "process");
        conn.protocol_state = ProtocolState::Tcp(tcp_state);
        conn
    })
    .collect();
    let mut state = UiState {
        selected_tab: 3,
        graph_section: GraphSection::Health,
        ..Default::default()
    };
    let first = render_app(&app, &mut state, &connections, None, 50, 12);
    assert!(first.contains("ESTAB"));
    assert!(state.graph_states_scroll.can_scroll());
    let regions = ClickableRegions::default();
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    dispatch_key(
        3,
        crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('G'),
            crossterm::event::KeyModifiers::NONE,
        ),
        &mut ctx,
    )
    .unwrap();
    let last = render_app(&app, &mut state, &connections, None, 50, 12);
    assert!(last.contains("UNKNOWN"), "{last}");
}

#[test]
fn host_socket_inventory() {
    let app = test_app();
    let mut connections = sample_connections();
    connections[0].initial_rtt = Some(Duration::from_millis(24));
    app.set_connections_snapshot_for_test(connections);
    app.set_socket_snapshot_for_test(SocketSnapshot::new(vec![
        HostSocket {
            protocol: Protocol::Tcp,
            local_addr: "0.0.0.0:8080".parse().unwrap(),
            remote_addr: None,
            state: HostSocketState::Tcp(HostTcpState::Listen),
            owner: Some(SocketOwner::new(4242, "web-server", Some(1000))),
            native_id: Some(123),
        },
        HostSocket {
            protocol: Protocol::Tcp,
            local_addr: "192.0.2.10:49152".parse().unwrap(),
            remote_addr: Some("198.51.100.20:443".parse().unwrap()),
            state: HostSocketState::Tcp(HostTcpState::Established),
            owner: None,
            native_id: Some(124),
        },
        HostSocket {
            protocol: Protocol::Udp,
            local_addr: "127.0.0.1:53".parse().unwrap(),
            remote_addr: None,
            state: HostSocketState::UdpBound,
            owner: Some(SocketOwner::new(53, "resolver", Some(0))),
            native_id: Some(125),
        },
    ]));

    let mut ui_state = UiState {
        selected_tab: 4,
        host_view: HostView::Sockets,
        ..Default::default()
    };
    let connections = app.get_connections();
    let output = render_app(&app, &mut ui_state, &connections, None, 140, 30);

    assert_app_snapshot!(output);
}

fn observed_icmp_error() -> crate::network::types::IcmpError {
    crate::network::types::IcmpError {
        ipv6: false,
        message_type: 3,
        code: 4,
        kind: crate::network::types::NetworkEventKind::PacketTooBig,
        reporter: "192.0.2.1".parse().unwrap(),
        mtu: Some(1400),
    }
}

#[test]
fn host_interface_windows_preserve_os_totals_and_clear_observed_counts() {
    use crate::network::time_window::TimeWindow;
    let app = test_app();
    let now = SystemTime::now();
    let mut stat = InterfaceStats {
        interface_name: "test0".into(),
        is_loopback: false,
        rx_bytes: 0,
        tx_bytes: 0,
        rx_packets: 900,
        tx_packets: 800,
        rx_errors: 100,
        tx_errors: 200,
        rx_dropped: 300,
        tx_dropped: 400,
        collisions: 500,
        timestamp: now - Duration::from_secs(120),
    };
    app.set_interface_stats_for_test("test0", stat.clone());
    stat.rx_errors = 102;
    stat.rx_dropped = 303;
    stat.timestamp = now - Duration::from_secs(90);
    app.set_interface_stats_for_test("test0", stat.clone());
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Interfaces,
        ..Default::default()
    };
    for width in [50, 80, 160] {
        let output = render_app(&app, &mut state, &[], None, width, 28);
        assert!(output.contains("0/102"), "{output}");
        assert!(output.contains("0/303"), "{output}");
    }
    for window in [
        TimeWindow::FiveMinutes,
        TimeWindow::OneHour,
        TimeWindow::SinceStartup,
    ] {
        state.host_window = window;
        let output = render_app(&app, &mut state, &[], None, 100, 28);
        assert!(output.contains("2/102"), "{output}");
        assert!(output.contains("3/303"), "{output}");
    }
    for width in [80, 160] {
        let buffer = render_host_buffer(&app, &mut state, width);
        for (text, color) in [
            ("2/102", theme::err()),
            ("3/303", theme::warn()),
            ("0/200", Color::Reset),
            ("/102", Color::Reset),
        ] {
            assert_eq!(
                style_at_text(&buffer, text).fg,
                Some(color),
                "{text} at {width} columns"
            );
        }
    }
    app.clear_all_connections();
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(output.contains("since clear"), "{output}");
    assert!(output.contains("0/102"), "{output}");
    assert!(output.contains("0/303"), "{output}");
    assert_app_snapshot!(output);
}

#[test]
fn host_sections_with_a_selectable_window_cycle_it() {
    use crate::network::time_window::TimeWindow;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let regions = ClickableRegions::default();
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Sockets,
        ..Default::default()
    };
    for host_view in [HostView::Findings, HostView::Interfaces, HostView::Dns] {
        state.host_view = host_view;
        state.host_window = TimeWindow::OneMinute;
        for expected in [
            TimeWindow::FiveMinutes,
            TimeWindow::OneHour,
            TimeWindow::SinceStartup,
            TimeWindow::OneMinute,
        ] {
            let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
            dispatch_key(
                4,
                KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
                &mut ctx,
            )
            .unwrap();
            assert_eq!(state.host_window, expected);
        }
    }
}

#[test]
fn host_network_events() {
    use crate::network::types::NetworkEventKind;
    let app = test_app();
    let mut packet = ParsedPacket::new(
        Protocol::Icmp,
        "192.0.2.10:0".parse().unwrap(),
        "192.0.2.1:0".parse().unwrap(),
        ProtocolState::Icmp {
            icmp_type: 3,
            icmp_id: None,
            icmp_sequence: None,
            ndp_neighbor: None,
        },
        false,
        56,
        None,
        None,
    );
    for kind in NetworkEventKind::ALL.into_iter().skip(1) {
        packet.icmp_error = Some(Box::new(crate::network::parser::ParsedIcmpError {
            error: crate::network::types::IcmpError {
                kind,
                ..observed_icmp_error()
            },
            quoted_connection: None,
        }));
        app.ingest_packet_at_for_test(&packet, SystemTime::now() - Duration::from_secs(90));
    }
    packet.protocol = Protocol::Tcp;
    packet.protocol_state = ProtocolState::Tcp(TcpState::Unknown);
    packet.local_addr.set_port(8080);
    packet.remote_addr.set_port(49152);
    packet.icmp_error = None;
    packet.tcp_header = Some(crate::network::parser::TcpHeaderInfo {
        seq: 0,
        ack: 1,
        window: 0,
        flags: crate::network::parser::TcpFlags {
            syn: false,
            ack: true,
            fin: false,
            rst: true,
        },
        payload_len: 0,
        window_scale: None,
        mss: None,
    });
    packet.is_outgoing = true;
    app.ingest_packet_at_for_test(&packet, SystemTime::now());
    let mut state = UiState {
        selected_tab: 4,
        expanded_findings: [tabs::health::Finding::Events].into(),
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &[], None, 140, 30);
    assert_app_snapshot!(output);
    let compact = render_app(&app, &mut state, &[], None, 80, 40);
    assert!(compact.contains("Received 0 / 1"), "{compact}");
    state.host_window = crate::network::time_window::TimeWindow::FiveMinutes;
    let history = render_app(&app, &mut state, &[], None, 80, 40);
    assert!(history.contains("Received 1 / 1"), "{history}");
    for width in [50, 80, 140] {
        state.health_scroll.reset();
        render_app(&app, &mut state, &[], None, width, 12);
        assert!(state.health_scroll.can_scroll());
        let regions = ClickableRegions::default();
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char('G'),
                crossterm::event::KeyModifiers::NONE,
            ),
            &mut ctx,
        )
        .unwrap();
        let bottom = render_app(&app, &mut state, &[], None, width, 12);
        assert!(bottom.contains("Capture quality"), "{bottom}");
    }
}

fn evidence_syn(conn: &Connection, seq: u32) -> ParsedPacket {
    use crate::network::parser::{TcpFlags, TcpHeaderInfo};
    let mut syn = ParsedPacket::new(
        conn.protocol,
        conn.local_addr,
        conn.remote_addr,
        ProtocolState::Tcp(TcpState::SynSent),
        true,
        40,
        None,
        None,
    );
    syn.tcp_header = Some(TcpHeaderInfo {
        seq,
        ack: 0,
        window: 100,
        payload_len: 0,
        window_scale: None,
        mss: None,
        flags: TcpFlags {
            syn: true,
            fin: false,
            rst: false,
            ack: false,
        },
    });
    syn
}

#[test]
fn llmnr_refusal_stays_visible_without_raising_the_findings_badge() {
    let app = test_app();
    let now = SystemTime::now();
    let mut conn = local_tcp(50123, "client");
    conn.remote_addr.set_port(5355);
    let mut packet = evidence_syn(&conn, 17);
    packet.tcp_hop_limit = 1;
    app.ingest_packet_at_for_test(&packet, now);
    packet.is_outgoing = false;
    packet.tcp_hop_limit = 64;
    let header = packet.tcp_header.as_mut().unwrap();
    header.flags.syn = false;
    header.flags.rst = true;
    header.flags.ack = true;
    header.ack = 18;
    app.ingest_packet_at_for_test(&packet, now);
    let mut state = UiState {
        selected_tab: 4,
        ..Default::default()
    };
    let rendered = render_app(&app, &mut state, &[], None, 140, 40);
    assert!(rendered.contains("LLMNR refused"), "{rendered}");
    assert_eq!(state.health_badge.get().errors, 0);
    assert_eq!(state.health_badge.get().warnings, 0);

    // An additional uncorrelated reset to the same port still raises a warning.
    packet.local_addr.set_port(50124);
    app.ingest_packet_at_for_test(&packet, now);
    let json = crate::headless::full_snapshot_for_test(&app);
    let events = json["findings"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "resets_and_icmp")
        .unwrap();
    assert_eq!(events["severity"], "warning");
    assert!(events["summary"].as_str().unwrap().contains("2 received"));
}

#[test]
fn findings_tab_and_headless_agree_on_clean_and_incomplete_capture() {
    let app = test_app();
    let mut state = UiState {
        selected_tab: 4,
        ..Default::default()
    };
    let conn = local_tcp(50123, "client");
    let mut packet = evidence_syn(&conn, 17);
    let now = SystemTime::now();
    app.ingest_packet_at_for_test(&packet, now);
    packet.is_outgoing = false;
    packet.protocol_state = ProtocolState::Tcp(TcpState::Closed);
    let header = packet.tcp_header.as_mut().unwrap();
    header.flags.syn = false;
    header.flags.ack = true;
    header.flags.rst = true;
    header.ack = 18;
    app.ingest_packet_at_for_test(&packet, now);

    for (capture_error, tcp_status, tcp_severity, capture_severity) in [
        (None, "degraded", "error", "healthy"),
        (Some("stopped"), "incomplete evidence", "warning", "error"),
    ] {
        app.set_capture_error_for_test(capture_error);
        let rendered = render_app(&app, &mut state, &[], None, 140, 40);
        assert!(
            rendered
                .lines()
                .any(|line| line.contains("TCP handshakes") && line.contains(tcp_status)),
            "{rendered}"
        );
        let json = crate::headless::full_snapshot_for_test(&app);
        let report = &json["findings"];
        let items = report["items"].as_array().unwrap();
        for (id, severity) in [
            ("tcp_handshakes", tcp_severity),
            ("capture_quality", capture_severity),
        ] {
            let item = items.iter().find(|item| item["id"] == id).unwrap();
            assert_eq!(item["severity"], severity);
        }
        let badge = state.health_badge.get();
        assert_eq!(report["summary"]["errors"], badge.errors);
        assert_eq!(report["summary"]["warnings"], badge.warnings);
    }
}

#[test]
fn host_tcp_evidence_links_only_to_the_observed_connection() {
    use crossterm::event::{
        KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };

    let app = test_app();
    let mut conn = local_tcp(50123, "client");
    conn.created_at = SystemTime::now() - Duration::from_secs(20);
    let syn = evidence_syn(&conn, 17);
    app.ingest_packet_at_for_test(&syn, conn.created_at);
    let mut connections = [local_tcp(40000, "other"), conn];
    let key = |code, ctx: &mut HandlerContext<'_>| {
        dispatch_key(4, KeyEvent::new(code, KeyModifiers::NONE), ctx).unwrap()
    };
    let click = |column, row, ctx: &mut HandlerContext<'_>| {
        dispatch_mouse(
            4,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column,
                row,
                modifiers: KeyModifiers::NONE,
            },
            ctx,
        )
        .unwrap()
    };

    for width in [48, 140] {
        let mut state = UiState {
            selected_tab: 4,
            grouping_enabled: true,
            ..Default::default()
        };
        let (closed, regions) = render_app_frame(&app, &mut state, &connections, None, width, 50);
        assert!(closed.contains("▌ ▸ TCP handshakes"));
        if width == 140 {
            assert!(closed.contains("1/1 reset or incomplete"), "{closed}");
        }
        assert!(!closed.contains("Open Details"));
        let mut ctx = HandlerContext {
            connections: &connections,
            ..test_support::empty_ctx(&app, &mut state, &regions)
        };
        if width == 48 {
            let rect = regions.health_rows[0].1;
            assert!(rect.height > 1);
            click(rect.x + 2, rect.bottom() - 1, &mut ctx);
        } else {
            key(KeyCode::Char(' '), &mut ctx);
        }
        let (open, regions) = render_app_frame(&app, &mut state, &connections, None, width, 50);
        assert!(open.contains("no handshake"), "{open}");
        let link = regions
            .health_rows
            .iter()
            .find(|(target, _)| matches!(target, tabs::health::HealthTarget::Attempt { .. }))
            .unwrap()
            .1;
        let badge = regions
            .health_links
            .iter()
            .find(|r| r.y >= link.y && r.y < link.bottom())
            .copied()
            .expect("attempt row should expose a clickable trailing link badge");
        let mut ctx = HandlerContext {
            connections: &connections,
            ..test_support::empty_ctx(&app, &mut state, &regions)
        };
        let effects = if width == 48 {
            click(link.x, link.y, &mut ctx);
            assert_eq!(ctx.ui_state.selected_tab, 4);
            click(badge.x, badge.y, &mut ctx)
        } else {
            key(KeyCode::Down, &mut ctx);
            key(KeyCode::Char('j'), &mut ctx);
            key(KeyCode::Enter, &mut ctx)
        };
        assert!(matches!(effects.as_slice(), [Effect::Regroup]));
        assert_eq!(state.selected_tab, 1);
        assert_eq!(state.selected_group.as_deref(), Some("client"));
        let grouped = compute_grouped_rows(&connections, &state.expanded_groups);
        let (detail_frame, detail_regions) =
            render_app_frame(&app, &mut state, &connections, Some(&grouped), width, 50);
        assert_eq!(state.get_selected_index(&connections), Some(1));
        if width == 140 {
            assert!(detail_frame.contains("esc findings"), "{detail_frame}");
        }
        dispatch_key(
            1,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut test_support::empty_ctx(&app, &mut state, &detail_regions),
        )
        .unwrap();
        assert_eq!(state.selected_tab, 4);
        assert!(
            state
                .expanded_findings
                .contains(&tabs::health::Finding::Tcp)
        );
        assert!(matches!(
            state.health_cursor.borrow().target,
            Some(tabs::health::HealthTarget::Attempt { .. })
        ));

        // The same ports now belong to a different connection. Even an old hit region is harmless.
        connections[1].created_at += Duration::from_secs(1);
        state.jump_to_tab(4);
        let mut ctx = HandlerContext {
            connections: &connections,
            ..test_support::empty_ctx(&app, &mut state, &regions)
        };
        click(badge.x, badge.y, &mut ctx);
        assert_eq!(state.selected_tab, 4);
        let (expired, regions) = render_app_frame(&app, &mut state, &connections, None, width, 50);
        assert!(!expired.contains("Open Details"));
        assert!(
            regions
                .health_rows
                .iter()
                .any(|(t, _)| matches!(t, tabs::health::HealthTarget::Attempt { .. }))
        );
        key(
            KeyCode::Char(' '),
            &mut test_support::empty_ctx(&app, &mut state, &regions),
        );
        assert!(state.expanded_findings.is_empty());
        assert_eq!(
            state.health_cursor.borrow().target,
            Some(tabs::health::HealthTarget::Finding(
                tabs::health::Finding::Tcp
            ))
        );
        connections[1].created_at -= Duration::from_secs(1);
    }
}

#[test]
fn host_tcp_details_opens_each_same_timestamp_generation() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let mut app = test_app();
    let conn = local_tcp(50123, "client");
    let captured = SystemTime::now() - Duration::from_secs(2);
    for seq in [17, 33] {
        let mut packet = evidence_syn(&conn, seq);
        app.ingest_packet_at_for_test(&packet, captured);
        packet.is_outgoing = false;
        packet.protocol_state = ProtocolState::Tcp(TcpState::Closed);
        let header = packet.tcp_header.as_mut().unwrap();
        header.flags.syn = false;
        header.flags.ack = true;
        header.flags.rst = true;
        header.ack = seq + 1;
        app.ingest_packet_at_for_test(&packet, captured);
    }
    app.set_show_historic(true);
    // Publish both real generations through the final snapshot builder.
    assert_eq!(app.stop().panicked_workers, 0);
    let connections = app.get_connections();
    assert_eq!(connections.len(), 2);
    assert!(connections[0].is_historic && connections[0].created_at < connections[1].created_at);
    let mut state = UiState {
        selected_tab: 4,
        expanded_findings: [tabs::health::Finding::Tcp].into(),
        ..Default::default()
    };
    let (_, regions) = render_app_frame(&app, &mut state, &connections, None, 140, 50);
    let links: Vec<_> = regions
        .health_rows
        .iter()
        .filter(|(t, _)| matches!(t, tabs::health::HealthTarget::Attempt { .. }))
        .collect();
    assert_eq!(links.len(), 2);
    for (i, (target, _)) in links.into_iter().enumerate() {
        state.jump_to_tab(4);
        state.health_cursor.get_mut().target = Some(target.clone());
        let mut ctx = HandlerContext {
            connections: &connections,
            ..test_support::empty_ctx(&app, &mut state, &regions)
        };
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
        assert_eq!(state.selected_tab, 1);
        assert_eq!(state.get_selected_index(&connections), Some(i));
    }
}

#[test]
fn host_tcp_findings_t_key_toggles_history_and_enables_details_link() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let mut app = test_app();
    let conn = local_tcp(50124, "client");
    let captured = SystemTime::now() - Duration::from_secs(2);
    // Ingest two SYN+RST generations on the same 4-tuple so the first is archived as historic.
    for seq in [17, 33] {
        let mut packet = evidence_syn(&conn, seq);
        app.ingest_packet_at_for_test(&packet, captured);
        packet.is_outgoing = false;
        packet.protocol_state = ProtocolState::Tcp(TcpState::Closed);
        let header = packet.tcp_header.as_mut().unwrap();
        header.flags.syn = false;
        header.flags.ack = true;
        header.flags.rst = true;
        header.ack = seq + 1;
        app.ingest_packet_at_for_test(&packet, captured);
    }
    // Publish initial snapshot with show_historic = false (only the live generation is present).
    assert_eq!(app.stop().panicked_workers, 0);
    let connections = app.get_connections();
    assert_eq!(connections.len(), 1);

    let mut state = UiState {
        selected_tab: 4,
        expanded_findings: [tabs::health::Finding::Tcp].into(),
        ..Default::default()
    };
    let (_, regions) = render_app_frame(&app, &mut state, &connections, None, 140, 50);
    let attempts: Vec<_> = regions
        .health_rows
        .iter()
        .filter_map(|(t, _)| {
            matches!(t, tabs::health::HealthTarget::Attempt { .. }).then_some(t.clone())
        })
        .collect();
    assert_eq!(attempts.len(), 2);

    // Select the archived (historic) attempt: without history enabled, Details is unavailable.
    let historic_target = attempts
        .into_iter()
        .find(|target| {
            state.health_cursor.get_mut().target = Some(target.clone());
            let (frame, _) = render_app_frame(&app, &mut state, &connections, None, 140, 50);
            frame.contains("press t for history")
        })
        .expect("archived TCP attempt should prompt to press t for history");
    state.health_cursor.get_mut().target = Some(historic_target.clone());
    let (before_toggle, regions) = render_app_frame(&app, &mut state, &connections, None, 140, 50);
    assert!(before_toggle.contains("Details unavailable (press t for history)"));

    // Press `t` directly in Findings: toggles history, refreshes snapshot immediately, and enables Details.
    let mut ctx = HandlerContext {
        connections: &connections,
        ..test_support::empty_ctx(&app, &mut state, &regions)
    };
    let effects = dispatch_key(
        4,
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
        &mut ctx,
    )
    .unwrap();
    assert!(matches!(effects.as_slice(), [Effect::RefreshData]));
    assert!(state.show_historic);

    let refreshed = app.get_connections();
    assert_eq!(refreshed.len(), 2);
    let (after_toggle, regions) = render_app_frame(&app, &mut state, &refreshed, None, 140, 50);
    assert!(after_toggle.contains("[Open Details ↵]"), "{after_toggle}");

    // Pressing Enter now opens the historic connection in Details.
    let mut ctx = HandlerContext {
        connections: &refreshed,
        ..test_support::empty_ctx(&app, &mut state, &regions)
    };
    dispatch_key(
        4,
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &mut ctx,
    )
    .unwrap();
    assert_eq!(state.selected_tab, 1);
    assert!(refreshed[state.get_selected_index(&refreshed).unwrap()].is_historic);

    // Pressing `t` again in Findings turns history back off.
    state.jump_to_tab(4);
    let (_, regions) = render_app_frame(&app, &mut state, &refreshed, None, 140, 50);
    let mut ctx = HandlerContext {
        connections: &refreshed,
        ..test_support::empty_ctx(&app, &mut state, &regions)
    };
    dispatch_key(
        4,
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
        &mut ctx,
    )
    .unwrap();
    assert!(!state.show_historic);
    assert_eq!(app.get_connections().len(), 1);
}

#[test]
fn health_findings_expand_individually_and_report_capture_failure() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = seeded_dns_app();
    app.set_capture_error_for_test(Some("Capture stopped: interface disconnected"));
    let mut state = UiState {
        selected_tab: 4,
        ..Default::default()
    };
    let frame = |state: &mut UiState| render_app_frame(&app, state, &[], None, 80, 50);
    let key = |code, state: &mut UiState, regions: &ClickableRegions| {
        dispatch_key(
            4,
            KeyEvent::new(code, KeyModifiers::NONE),
            &mut test_support::empty_ctx(&app, state, regions),
        )
        .unwrap();
    };
    for (name, evidence) in [
        ("DNS replies", "registry.example.com"),
        ("Capture quality", "Capture backend drops"),
        ("TCP handshakes", "No affected destinations"),
        ("Resets and ICMP", "No resets or ICMP errors observed"),
        ("Interface drops", "No interface samples available"),
    ] {
        let (closed, regions) = frame(&mut state);
        assert!(closed.contains(&format!("▌ ▸ {name}")), "{closed}");
        assert!(closed.contains("Capture failed"));
        key(KeyCode::Char(' '), &mut state, &regions);
        let (open, regions) = frame(&mut state);
        assert!(open.contains(evidence), "{open}");
        key(KeyCode::Char(' '), &mut state, &regions);
        let (closed, regions) = frame(&mut state);
        assert!(!closed.contains(evidence));
        key(KeyCode::Down, &mut state, &regions);
    }
    // Leave two groups open, then walk back to one heading and fold only that group.
    let (_, regions) = frame(&mut state);
    key(KeyCode::Right, &mut state, &regions);
    key(KeyCode::Up, &mut state, &regions);
    key(KeyCode::Right, &mut state, &regions);
    let (open, regions) = frame(&mut state);
    assert!(open.contains("▾ Resets and ICMP") && open.contains("▾ Interface drops"));
    key(KeyCode::Down, &mut state, &regions);
    key(KeyCode::Down, &mut state, &regions);
    key(KeyCode::Left, &mut state, &regions);
    let (heading, regions) = frame(&mut state);
    assert!(heading.contains("▌ ▾ Interface drops"));
    key(KeyCode::Left, &mut state, &regions);
    let (closed, _) = frame(&mut state);
    assert!(closed.contains("▌ ▸ Interface drops") && closed.contains("▾ Resets and ICMP"));
}

fn render_host_buffer(app: &App, state: &mut UiState, width: u16) -> ratatui::buffer::Buffer {
    test_support::render_buffer(width, 32, |f| {
        draw(
            f,
            app,
            state,
            &[],
            None,
            &app.get_stats(),
            &mut ClickableRegions::default(),
        )
        .unwrap();
    })
}

/// Find a rendered ASCII label or value and read the style of its first cell.
fn style_at_text(buffer: &ratatui::buffer::Buffer, text: &str) -> ratatui::style::Style {
    for row in buffer.content.chunks(usize::from(buffer.area.width)) {
        for cells in row.windows(text.len()) {
            if cells
                .iter()
                .flat_map(|cell| cell.symbol().chars())
                .eq(text.chars())
            {
                return cells[0].style();
            }
        }
    }
    panic!(
        "missing {text:?} in {}",
        test_support::buffer_to_string(buffer)
    );
}

#[test]
fn finding_status_and_counts_keep_their_colors_on_the_selected_row() {
    let app = test_app();
    for txid in 1..=3 {
        app.ingest_packet_at_for_test(
            &dns_test_packet(txid, "timeout.example", DnsQueryType::A, false, None),
            SystemTime::now() - Duration::from_secs(20),
        );
    }
    let mut state = UiState {
        selected_tab: 4,
        ..Default::default()
    };
    let buffer = render_host_buffer(&app, &mut state, 96);
    let status = style_at_text(&buffer, "no replies");
    assert_eq!(status.fg, Some(theme::err()));
    assert!(
        status
            .add_modifier
            .contains(theme::row_highlight().add_modifier)
    );
    assert_eq!(style_at_text(&buffer, "3 timeouts").fg, status.fg);
    assert_eq!(
        style_at_text(&buffer, "not observed").fg,
        Some(theme::muted())
    );
    assert_eq!(
        style_at_text(&buffer, "0 reported drops").fg,
        Some(Color::Reset)
    );

    app.set_capture_error_for_test(Some("Capture stopped: interface disconnected"));
    let buffer = render_host_buffer(&app, &mut state, 96);
    for text in ["incomplete evidence", "unknown (capture stopped)"] {
        assert_eq!(style_at_text(&buffer, text).fg, Some(theme::warn()));
    }
    assert_eq!(
        style_at_text(&buffer, "Capture failed").fg,
        Some(theme::err())
    );
}

#[test]
fn dns_timeout_and_inventory_links_keep_the_source_item() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use tabs::health::{Finding, HealthTarget};
    let app = test_app();
    app.ingest_packet_at_for_test(
        &dns_test_packet(42, "build.example", DnsQueryType::A, false, None),
        SystemTime::now() - Duration::from_secs(20),
    );
    seed_dns_lookup(
        &app,
        43,
        "ok.example",
        DnsQueryType::A,
        0,
        SystemTime::now() - Duration::from_secs(2),
        Duration::from_millis(10),
    );
    for width in [60, 140] {
        let mut state = UiState {
            selected_tab: 4,
            ..Default::default()
        };
        let frame = |state: &mut UiState| render_app_frame(&app, state, &[], None, width, 32);
        let key = |code, state: &mut UiState, regions: &ClickableRegions| {
            dispatch_key(
                4,
                KeyEvent::new(code, KeyModifiers::NONE),
                &mut test_support::empty_ctx(&app, state, regions),
            )
            .unwrap();
        };
        let (index, regions) = frame(&mut state);
        assert!(index.contains("1 error"), "{index}");
        assert!(index.contains("✕ responsive"), "{index}");
        assert_eq!(
            state
                .health_cursor
                .borrow()
                .target
                .as_ref()
                .map(HealthTarget::finding),
            Some(Finding::Dns)
        );
        assert!(!index.contains("build.example"));
        key(KeyCode::Char(' '), &mut state, &regions);
        let (reader, regions) = frame(&mut state);
        for text in ["1.1.1.1:53", "build.example", "Recent issues (15m"] {
            assert!(reader.contains(text), "{reader}");
        }
        key(KeyCode::Down, &mut state, &regions);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Enter, &mut state, &regions);
        assert_eq!(state.host_view, HostView::Dns);
        let (inventory, regions) = frame(&mut state);
        assert!(inventory.contains("DNS Outcomes (60s)"), "{inventory}");
        key(KeyCode::Esc, &mut state, &regions);
        assert_eq!(state.host_view, HostView::Findings);
        assert!(matches!(
            state.health_cursor.borrow().target,
            Some(HealthTarget::Resolver(Some(_)))
        ));
        let (_, regions) = frame(&mut state);
        key(KeyCode::Down, &mut state, &regions);
        let (_, regions) = frame(&mut state);
        let issue = state.health_cursor.borrow().target.clone();
        assert!(matches!(issue, Some(HealthTarget::DnsIssue(..))));
        key(KeyCode::Enter, &mut state, &regions);
        assert_eq!(state.host_view, HostView::Dns);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Esc, &mut state, &regions);
        assert_eq!(state.health_cursor.borrow().target, issue);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Char(' '), &mut state, &regions);
        for next in [Finding::Tcp, Finding::Events, Finding::Interfaces] {
            let (_, regions) = frame(&mut state);
            key(KeyCode::Down, &mut state, &regions);
            assert_eq!(
                state
                    .health_cursor
                    .borrow()
                    .target
                    .as_ref()
                    .map(HealthTarget::finding),
                Some(next)
            );
        }
        assert_eq!(
            state
                .health_cursor
                .borrow()
                .target
                .as_ref()
                .map(HealthTarget::finding),
            Some(Finding::Interfaces)
        );
        let (_, regions) = frame(&mut state);
        key(KeyCode::Char(' '), &mut state, &regions);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Char('j'), &mut state, &regions);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Enter, &mut state, &regions);
        assert_eq!(state.host_view, HostView::Interfaces);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Esc, &mut state, &regions);
        assert_eq!(state.host_view, HostView::Findings);
        assert_eq!(
            state
                .health_cursor
                .borrow()
                .target
                .as_ref()
                .map(HealthTarget::finding),
            Some(Finding::Interfaces)
        );
    }
}

#[test]
fn live_finding_order_preserves_the_scrolled_reader_and_return_target() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use tabs::health::{Finding, HealthTarget};
    for (width, height) in [(60, 16), (120, 16)] {
        let app = test_app();
        let captured = SystemTime::now() - Duration::from_secs(20);
        for port in 40000..40016 {
            app.ingest_packet_at_for_test(&evidence_syn(&local_tcp(port, "client"), 17), captured);
        }
        let mut state = UiState {
            selected_tab: 4,
            ..Default::default()
        };
        let frame = |state: &mut UiState| render_app_frame(&app, state, &[], None, width, height);
        let key = |code, state: &mut UiState, regions: &ClickableRegions| {
            dispatch_key(
                4,
                KeyEvent::new(code, KeyModifiers::NONE),
                &mut test_support::empty_ctx(&app, state, regions),
            )
            .unwrap();
        };
        let (_, regions) = frame(&mut state);
        key(KeyCode::Char(' '), &mut state, &regions);
        let (_, regions) = frame(&mut state);
        let attempts: Vec<_> = regions
            .health_rows
            .iter()
            .filter_map(|(t, _)| matches!(t, HealthTarget::Attempt { .. }).then_some(t.clone()))
            .collect();
        assert_eq!(attempts.len(), 16);
        key(KeyCode::Down, &mut state, &regions); // First destination
        for (i, target) in attempts.iter().enumerate() {
            let (_, regions) = frame(&mut state);
            key(
                if i % 2 == 0 {
                    KeyCode::Down
                } else {
                    KeyCode::Char('j')
                },
                &mut state,
                &regions,
            );
            let (_, regions) = frame(&mut state);
            assert_eq!(state.health_cursor.borrow().target.as_ref(), Some(target));
            assert!(
                !regions
                    .health_rows
                    .iter()
                    .find(|(t, _)| t == target)
                    .unwrap()
                    .1
                    .is_empty()
            );
        }
        let focus = state.health_cursor.borrow().target.clone().unwrap();
        let (_, regions) = frame(&mut state);
        let before = regions
            .health_rows
            .iter()
            .find(|(t, _)| t == &focus)
            .unwrap()
            .1;
        app.ingest_packet_at_for_test(
            &dns_test_packet(42, "build.example", DnsQueryType::A, false, None),
            captured,
        );
        let (_, regions) = frame(&mut state);
        assert_eq!(state.health_cursor.borrow().target.as_ref(), Some(&focus));
        assert_eq!(
            regions
                .health_rows
                .iter()
                .find(|(t, _)| t == &focus)
                .unwrap()
                .1,
            before
        );
        for (i, target) in attempts.iter().rev().skip(1).enumerate() {
            let (_, regions) = frame(&mut state);
            key(
                if i % 2 == 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Char('k')
                },
                &mut state,
                &regions,
            );
            assert_eq!(state.health_cursor.borrow().target.as_ref(), Some(target));
        }
        let (_, regions) = frame(&mut state);
        key(KeyCode::Char(' '), &mut state, &regions);
        let (list, regions) = frame(&mut state);
        let order: Vec<_> = regions
            .health_rows
            .iter()
            .filter_map(|(target, _)| match target {
                HealthTarget::Finding(finding) => Some(*finding),
                _ => None,
            })
            .collect();
        assert_eq!(
            order,
            [
                Finding::Dns,
                Finding::Tcp,
                Finding::Events,
                Finding::Interfaces,
                Finding::Capture
            ]
        );
        assert!(list.contains("▌ ▸ TCP handshakes"));
        key(KeyCode::Up, &mut state, &regions);
        assert_eq!(
            state.health_cursor.borrow().target,
            Some(HealthTarget::Finding(Finding::Dns))
        );
    }
}

#[test]
fn host_attempts_and_endpoints_scroll_independently() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
    let app = test_app();
    let captured = SystemTime::now() - Duration::from_secs(20);
    let sockets = (1..=100)
        .map(|port| {
            let conn = local_tcp(port, "client");
            if port <= 32 {
                app.ingest_packet_at_for_test(&evidence_syn(&conn, 17), captured);
            }
            HostSocket {
                protocol: Protocol::Tcp,
                local_addr: conn.local_addr,
                remote_addr: None,
                state: HostSocketState::Tcp(HostTcpState::Listen),
                owner: None,
                native_id: None,
            }
        })
        .collect();
    app.set_socket_snapshot_for_test(SocketSnapshot::new(sockets));
    for (width, height) in [(48, 18), (140, 30)] {
        let mut state = UiState {
            selected_tab: 4,
            host_view: HostView::Sockets,
            ..Default::default()
        };
        let key = |code, state: &mut UiState, regions: &ClickableRegions| {
            dispatch_key(
                state.selected_tab,
                KeyEvent::new(code, KeyModifiers::NONE),
                &mut test_support::empty_ctx(&app, state, regions),
            )
            .unwrap();
        };
        let frame = |state: &mut UiState| render_app_frame(&app, state, &[], None, width, height);
        let (top, regions) = frame(&mut state);
        assert_eq!(top.contains("Local endpoint"), width == 140);
        key(KeyCode::End, &mut state, &regions);
        let (bottom, regions) = frame(&mut state);
        key(KeyCode::Up, &mut state, &regions);
        let (endpoints, regions) = frame(&mut state);
        assert_ne!(endpoints, bottom);
        assert!(regions.health_rows.is_empty());
        assert!(
            dispatch_key(
                4,
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                &mut test_support::empty_ctx(&app, &mut state, &regions)
            )
            .is_none()
        );
        key(KeyCode::Char('V'), &mut state, &regions);
        let (closed, regions) = frame(&mut state);
        assert!(closed.contains("▌ ▸ TCP handshakes"));
        key(KeyCode::Char(' '), &mut state, &regions);
        let (open, regions) = frame(&mut state);
        assert!(open.contains("no handshake"), "{open}");
        assert!(state.health_scroll.can_scroll());
        key(KeyCode::End, &mut state, &regions);
        let (last, regions) = frame(&mut state);
        assert_ne!(last, open);
        let wheel = MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: regions.findings_area.x + 1,
            row: regions.findings_area.y + 2,
            modifiers: KeyModifiers::NONE,
        };
        dispatch_mouse(
            4,
            wheel,
            &mut test_support::empty_ctx(&app, &mut state, &regions),
        )
        .unwrap();
        let (scrolled, regions) = frame(&mut state);
        assert_ne!(scrolled, last);
        key(KeyCode::Char('v'), &mut state, &regions);
        assert_eq!(frame(&mut state).0, endpoints);
        key(KeyCode::Char('V'), &mut state, &regions);
        assert_eq!(frame(&mut state).0, scrolled);
        key(KeyCode::Char('g'), &mut state, &regions);
        let (_, regions) = frame(&mut state);
        key(KeyCode::Char(' '), &mut state, &regions);
        let (collapsed, regions) = frame(&mut state);
        assert!(collapsed.contains("▌ ▸ TCP handshakes"));
        key(KeyCode::Char('v'), &mut state, &regions);
        assert_eq!(state.host_view, HostView::Sockets);
        assert_eq!(frame(&mut state).0, endpoints);
    }
}

#[test]
fn findings_polish_enter_expand_all_copy_badges_and_sidebar_clicks() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = seeded_dns_app();
    let captured = SystemTime::now() - Duration::from_secs(20);
    app.ingest_packet_at_for_test(&evidence_syn(&local_tcp(50123, "client"), 17), captured);

    // Overview shows top-tab severity badge and clickable DNS / TCP sidebar links.
    let mut overview_state = UiState::default();
    let (overview, overview_regions) =
        render_app_frame(&app, &mut overview_state, &[], None, 140, 36);
    assert!(
        overview
            .lines()
            .next()
            .unwrap()
            .contains("5 Health & Host !"),
        "{overview}"
    );
    let mut found_dns_click = false;
    let mut found_tcp_click = false;
    for y in 0..36 {
        for x in 0..140 {
            match overview_regions.hit_test(x, y) {
                Some(ClickAction::OpenFinding(HealthFinding::Dns)) => found_dns_click = true,
                Some(ClickAction::OpenFinding(HealthFinding::Tcp)) => found_tcp_click = true,
                _ => {}
            }
        }
    }
    assert!(found_dns_click && found_tcp_click);

    // open_finding jumps to tab 4, Findings, expands and selects that finding.
    overview_state.open_finding(HealthFinding::Tcp);
    assert_eq!(overview_state.selected_tab, 4);
    assert_eq!(overview_state.host_view, HostView::Findings);
    assert!(
        overview_state
            .expanded_findings
            .contains(&HealthFinding::Tcp)
    );

    let mut state = UiState {
        selected_tab: 4,
        ..Default::default()
    };
    let frame = |state: &mut UiState| render_app_frame(&app, state, &[], None, 120, 32);
    let key = |code, state: &mut UiState, regions: &ClickableRegions| {
        dispatch_key(
            4,
            KeyEvent::new(code, KeyModifiers::NONE),
            &mut test_support::empty_ctx(&app, state, regions),
        )
        .unwrap()
    };

    // Section strip shows Findings (2) and header shows active window and counts.
    let (initial, regions) = frame(&mut state);
    assert!(initial.contains("Findings (2)"), "{initial}");
    assert!(initial.contains("window: 60s"), "{initial}");
    assert!(initial.contains("1 error"), "{initial}");
    assert!(initial.contains("1 warning"), "{initial}");

    // Enter toggles a selected heading; e expands all attention findings and collapses all.
    key(KeyCode::Enter, &mut state, &regions);
    assert!(state.expanded_findings.contains(&HealthFinding::Dns));
    let (_, regions) = frame(&mut state);
    key(KeyCode::Char('e'), &mut state, &regions);
    assert!(state.expanded_findings.contains(&HealthFinding::Dns));
    assert!(state.expanded_findings.contains(&HealthFinding::Tcp));
    assert!(!state.expanded_findings.contains(&HealthFinding::Capture));

    // Selecting a resolver and pressing c emits Effect::Copy with its address.
    let (_, regions) = frame(&mut state);
    key(KeyCode::Down, &mut state, &regions);
    let (selected_resolver, regions) = frame(&mut state);
    assert!(
        selected_resolver.contains("[Open DNS resolvers ↵]"),
        "{selected_resolver}"
    );
    let effects = key(KeyCode::Char('c'), &mut state, &regions);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Copy { value, .. }] if value == "1.1.1.1:53"
    ));

    // Pressing e again collapses all expanded attention findings.
    key(KeyCode::Char('e'), &mut state, &regions);
    assert!(state.expanded_findings.is_empty());

    // Clamping before wheel-up ensures shrinking Findings content scrolls immediately.
    let mut scroll = PaneScroll::default();
    assert_eq!(scroll.clamp_for_render_len(100), 0);
    scroll.scroll_to_bottom();
    assert_eq!(scroll.clamp_for_render_len(10), 10);
    scroll.clamp_offset();
    scroll.scroll_up(1);
    assert_eq!(scroll.clamp_for_render_len(10), 9);
}

#[test]
fn details_network_events() {
    let app = test_app();
    let mut conn = local_tcp(1000, "client");
    let events = conn.network_events.get_or_insert_with(Default::default);
    events.tcp_resets.record(false);
    let error = observed_icmp_error();
    let reporter = error.reporter;
    events.record_icmp(error, false, SystemTime::now());
    let connections = [conn];
    let output = render_details(&app, &connections, 0);
    assert_app_snapshot!(output);
    assert!(output.contains("Advertised MTU"));
    assert!(output.contains("Traffic Statistics"));
    assert!(output.contains(&reporter.to_string()));

    for privacy in [PrivacyMode::Private, PrivacyMode::ExtraPrivate] {
        for (width, height) in [(140, 50), (80, 40)] {
            let mut state = UiState {
                selected_tab: 1,
                details_section: DetailsSection::Health,
                privacy,
                ..Default::default()
            };
            let frame = render_app(&app, &mut state, &connections, None, width, height);
            assert!(!frame.contains(&reporter.to_string()), "{frame}");
            assert!(frame.lines().any(|line| {
                line.contains("Reported By") && line.contains(&privacy.ip(reporter))
            }));
        }
    }

    for (width, height) in [(50, 12), (80, 24), (140, 24)] {
        let mut state = UiState {
            selected_tab: 1,
            details_section: DetailsSection::Health,
            ..Default::default()
        };
        let mut all_pages = render_app(&app, &mut state, &connections, None, width, height);
        for page in 1..state.details_page_count.get() {
            state.details_page.set(page);
            all_pages.push_str(&render_app(
                &app,
                &mut state,
                &connections,
                None,
                width,
                height,
            ));
        }
        for label in [
            "TCP Resets",
            "ICMP Errors",
            "Type / Code",
            "Reported By",
            "Advertised MTU",
        ] {
            assert!(
                all_pages.contains(label),
                "{width}x{height}: missing {label}: {all_pages}"
            );
        }
    }
}

#[test]
fn host_interface_details() {
    let app = test_app();
    app.set_connections_snapshot_for_test(sample_connections());
    app.set_interface_stats_for_test(
        "eth0",
        InterfaceStats {
            interface_name: "eth0".to_string(),
            is_loopback: false,
            rx_bytes: 1_500_000_000,
            tx_bytes: 250_000_000,
            rx_packets: 1_200_000,
            tx_packets: 800_000,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 12,
            tx_dropped: 0,
            collisions: 0,
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        },
    );
    app.set_interface_rates_for_test(
        "eth0",
        InterfaceRates {
            rx_bytes_per_sec: 524_288,
            tx_bytes_per_sec: 131_072,
        },
    );

    let mut ui_state = UiState {
        selected_tab: 4, // Host
        host_view: HostView::Interfaces,
        ..Default::default()
    };
    let connections = app.get_connections();
    let output = render_app(&app, &mut ui_state, &connections, None, 140, 30);

    assert_app_snapshot!(output);
}

fn seeded_dns_app() -> App {
    let app = test_app();
    let started = SystemTime::now() - Duration::from_secs(2);
    seed_dns_lookup(
        &app,
        1,
        "api.example.com",
        DnsQueryType::A,
        0,
        started,
        Duration::from_millis(12),
    );
    seed_dns_lookup(
        &app,
        2,
        "missing.example.com",
        DnsQueryType::AAAA,
        3,
        started + Duration::from_millis(200),
        Duration::from_millis(84),
    );
    seed_dns_lookup(
        &app,
        3,
        "registry.example.com",
        DnsQueryType::A,
        2,
        started + Duration::from_millis(400),
        Duration::from_millis(220),
    );
    seed_dns_lookup(
        &app,
        4,
        "cdn.example.com",
        DnsQueryType::A,
        0,
        started + Duration::from_millis(600),
        Duration::from_millis(25),
    );
    seed_dns_lookup(
        &app,
        5,
        "updates.example.com",
        DnsQueryType::AAAA,
        0,
        started + Duration::from_millis(800),
        Duration::from_millis(45),
    );
    app
}

fn render_host_dns(width: u16, height: u16) -> String {
    let app = seeded_dns_app();
    let mut ui_state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        ..Default::default()
    };
    let connections = app.get_connections();
    render_app(&app, &mut ui_state, &connections, None, width, height)
}

#[test]
fn host_dns_analytics() {
    insta::assert_snapshot!(render_host_dns(140, 32));
}

#[test]
fn host_dns_analytics_compact() {
    insta::assert_snapshot!(render_host_dns(80, 24));
}

#[test]
fn host_dns_retains_old_failure_without_claiming_a_current_outage() {
    let app = test_app();
    seed_dns_lookup(
        &app,
        1,
        "outage.example",
        DnsQueryType::A,
        2,
        SystemTime::now() - Duration::from_secs(90),
        Duration::from_millis(10),
    );
    for (width, height) in [(60, 20), (80, 24), (140, 32)] {
        let mut state = UiState {
            selected_tab: 4,
            host_view: HostView::Dns,
            ..Default::default()
        };
        let output = render_app(&app, &mut state, &[], None, width, height);
        assert!(output.contains("Status not observed"), "{output}");
        assert!(output.contains("SERVFAIL x1"), "{output}");
        assert!(output.contains("outage.example"), "{output}");
    }
}

#[test]
fn host_dns_capture_failure_overrides_old_responsive_health() {
    let app = seeded_dns_app();
    app.set_capture_error_for_test(Some("test capture failure"));
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(
        output.contains("Status unknown (capture stopped)"),
        "{output}"
    );
    assert!(output.contains("1.1.1.1:53 unknown"), "{output}");
    assert!(output.contains("SERVFAIL x1"), "{output}");
}

#[test]
fn host_dns_window_switch_recovers_old_queries_and_preserves_live_health() {
    use crate::network::time_window::TimeWindow;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    for txid in 1..=3 {
        seed_dns_lookup(
            &app,
            txid,
            "earlier-outage.example",
            DnsQueryType::A,
            2,
            SystemTime::now() - Duration::from_secs(90),
            Duration::from_millis(10),
        );
    }
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        ..Default::default()
    };
    let (_, regions) = render_app_frame(&app, &mut state, &[], None, 100, 28);
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    assert_eq!(state.host_window, TimeWindow::FiveMinutes);
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(output.contains("DNS Outcomes (5m)"), "{output}");
    assert!(output.contains("Resolver Evidence (5m)"), "{output}");
    assert!(output.contains("Question Names (5m)"), "{output}");
    assert!(output.contains("Status failing"), "{output}");
    assert!(output.contains("earlier-outage.example"), "{output}");
    assert_eq!(app.get_dns_analytics_snapshot().lookups, 0);
    state.select_section(0);
    state.select_section(HostView::Dns as usize);
    render_app(&app, &mut state, &[], None, 80, 24);
    assert_eq!(state.host_window, TimeWindow::FiveMinutes);
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    assert_eq!(state.host_window, TimeWindow::OneHour);
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(output.contains("DNS Outcomes (1h)"), "{output}");
    assert_eq!(app.get_dns_analytics_snapshot().lookups, 0);
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    assert_eq!(state.host_window, TimeWindow::SinceStartup);
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(output.contains("DNS Outcomes (since startup)"), "{output}");
    assert_eq!(app.get_dns_analytics_snapshot().lookups, 0);
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    assert_eq!(state.host_window, TimeWindow::OneMinute);
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(output.contains("Status not observed"), "{output}");
    state.host_window = TimeWindow::FiveMinutes;
    state.reset_view();
    assert_eq!(state.host_window, TimeWindow::OneMinute);
}

#[test]
fn host_dns_five_minute_window() {
    let app = seeded_dns_app();
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        host_window: crate::network::time_window::TimeWindow::FiveMinutes,
        ..Default::default()
    };
    insta::assert_snapshot!(render_app(&app, &mut state, &[], None, 80, 24));
}

#[test]
fn host_dns_one_hour_window() {
    let app = test_app();
    for txid in 1..=3 {
        seed_dns_lookup(
            &app,
            txid,
            "earlier.example",
            DnsQueryType::A,
            2,
            SystemTime::now() - Duration::from_secs(1_800),
            Duration::from_millis(10),
        );
    }
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        host_window: crate::network::time_window::TimeWindow::OneHour,
        ..Default::default()
    };
    insta::assert_snapshot!(render_app(&app, &mut state, &[], None, 80, 24));
}

#[test]
fn host_dns_since_startup_and_clear() {
    use crate::network::time_window::TimeWindow;
    let app = test_app();
    for txid in 1..=3 {
        seed_dns_lookup(
            &app,
            txid,
            "session.example",
            DnsQueryType::A,
            2,
            SystemTime::now() - Duration::from_secs(7_200),
            Duration::from_millis(10),
        );
    }
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        host_window: TimeWindow::SinceStartup,
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &[], None, 100, 28);
    insta::assert_snapshot!(output);
    assert!(output.contains("~p95"), "{output}");
    app.clear_all_connections();
    let cleared = render_app(&app, &mut state, &[], None, 100, 28);
    assert!(cleared.contains("DNS Outcomes (since clear)"), "{cleared}");
    assert!(
        cleared.contains("Question Names (since clear)"),
        "{cleared}"
    );
    assert!(cleared.contains("Status not observed"), "{cleared}");
    assert!(!cleared.contains("session.example"), "{cleared}");
}

#[test]
fn host_dns_navigation_preserves_scroll_and_sort_across_sections() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};

    let app = test_app();
    let started = SystemTime::now() - Duration::from_secs(2);
    for txid in 0..30 {
        seed_dns_lookup(
            &app,
            txid,
            &format!("name{txid:02}.example.com"),
            DnsQueryType::A,
            0,
            started,
            Duration::from_millis(10),
        );
    }
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Dns,
        ..Default::default()
    };
    let (output, regions) = render_app_frame(&app, &mut state, &[], None, 80, 24);
    assert!(output.contains("name00.example.com"));
    assert!(state.dns_questions_scroll.can_scroll());
    let page = state.dns_questions_scroll.viewport_rows();
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    let output = render_app(&app, &mut state, &[], None, 80, 24);
    assert!(!output.contains("name00.example.com"));
    assert!(output.contains(&format!("name{page:02}.example.com")));
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_mouse(
            4,
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 10,
                row: 16,
                modifiers: KeyModifiers::NONE,
            },
            &mut ctx,
        )
        .unwrap();
    }
    let scrolled = render_app(&app, &mut state, &[], None, 80, 24);
    assert_ne!(scrolled, output);
    state.select_section(0);
    render_app(&app, &mut state, &[], None, 80, 24);
    state.select_section(HostView::Dns as usize);
    assert_eq!(render_app(&app, &mut state, &[], None, 80, 24), scrolled);
    {
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            4,
            KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    let sorted = render_app(&app, &mut state, &[], None, 80, 24);
    assert!(sorted.contains("sort: NXDOMAIN"));
    assert!(sorted.contains("name00.example.com"));
    for (width, height) in [(20, 12), (140, 50), (80, 24)] {
        render_app(&app, &mut state, &[], None, width, height);
        assert_eq!(state.host_view, HostView::Dns);
        assert_eq!(state.dns_sort, DnsSort::Nxdomain);
    }
}

fn seeded_activity_app() -> App {
    let app = test_app();
    let mut connections = sample_connections();
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    app.observe_process_activity_for_test(&connections, now);
    connections[0].bytes_sent += 5_000_000;
    connections[0].bytes_received += 3_000_000;
    connections[1].bytes_sent += 32_000;
    connections[1].bytes_received += 64_000;
    connections[2].bytes_sent += 1_000_000;
    connections[2].bytes_received += 500_000;
    app.observe_process_activity_for_test(&connections, now + Duration::from_secs(2));
    app.set_connections_snapshot_for_test(connections);
    app.set_interface_rates_for_test(
        "eth0",
        InterfaceRates {
            rx_bytes_per_sec: 2_097_152,
            tx_bytes_per_sec: 4_194_304,
        },
    );
    app.set_interface_traffic_window_for_test(
        "eth0",
        InterfaceTrafficWindow {
            rx_bytes: 4_194_304,
            tx_bytes: 8_388_608,
        },
    );
    app
}

fn render_activity(app: &App, direction: ActivityDirection) -> String {
    let mut ui_state = UiState {
        selected_tab: 2,
        activity_direction: direction,
        ..Default::default()
    };
    let connections = app.get_connections();
    render_app(app, &mut ui_state, &connections, None, 150, 40)
}

fn many_process_activity() -> (App, Vec<Connection>) {
    let app = test_app();
    let mut connections: Vec<_> = (0..64)
        .map(|index| {
            let mut connection = local_tcp(2000 + index, &format!("process-{index:02}"));
            connection.pid = Some(1000 + u32::from(index));
            connection.bytes_sent = u64::from(64 - index) * 1000;
            connection.bytes_received = u64::from(index) * 2000;
            connection
        })
        .collect();
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    app.observe_process_activity_for_test(&connections, now);
    for connection in &mut connections {
        connection.bytes_sent *= 2;
        connection.bytes_received *= 2;
    }
    app.observe_process_activity_for_test(&connections, now + Duration::from_secs(2));
    (app, connections)
}

fn activity_key(app: &App, state: &mut UiState, key: crossterm::event::KeyCode) {
    use crossterm::event::{KeyEvent, KeyModifiers};
    let regions = ClickableRegions::default();
    let mut ctx = test_support::empty_ctx(app, state, &regions);
    dispatch_key(2, KeyEvent::new(key, KeyModifiers::NONE), &mut ctx)
        .expect("Activity key handled");
}

#[test]
fn activity_all_processes_are_reachable_at_every_size() {
    use crossterm::event::{KeyCode, KeyModifiers, MouseEvent, MouseEventKind};
    let (app, connections) = many_process_activity();
    for (width, height) in [(50, 12), (80, 24), (110, 32), (150, 40), (200, 50)] {
        let mut state = UiState {
            selected_tab: 2,
            ..Default::default()
        };
        let (output, _) = render_app_frame(&app, &mut state, &connections, None, width, height);
        assert!(output.contains("process-00"), "{output}");
        assert!(output.contains('▐'), "missing scrollbar: {output}");
        let page = state.activity_table.borrow().viewport;
        assert!(page > 0);
        activity_key(&app, &mut state, KeyCode::PageDown);
        assert_eq!(state.activity_table.borrow().selected_index(), page);
        activity_key(&app, &mut state, KeyCode::End);
        let (output, regions) =
            render_app_frame(&app, &mut state, &connections, None, width, height);
        let table = state.activity_table.borrow();
        assert_eq!(table.selected_index(), 63);
        assert!(output.contains("process-63"), "{output}");
        assert!(output.contains("64/64"), "{output}");
        assert_eq!(table.offset + table.viewport, 64);
        for y in 0..table.area.height {
            let Some(ClickAction::SelectActivityProcess(id)) =
                regions.hit_test(table.area.x, table.area.y + y)
            else {
                panic!("missing process hit target")
            };
            assert_eq!(id, &table.rows[table.offset + usize::from(y)]);
        }
        let mouse = MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: table.area.x,
            row: table.area.y,
            modifiers: KeyModifiers::NONE,
        };
        drop(table);
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_mouse(2, mouse, &mut ctx).unwrap();
        assert_eq!(state.activity_table.borrow().selected_index(), 62);
        activity_key(&app, &mut state, KeyCode::Home);
        assert_eq!(state.activity_table.borrow().selected_index(), 0);
    }
}

#[test]
fn activity_selection_tracks_identity_through_sort_updates_and_resize() {
    use crossterm::event::KeyCode;
    let (app, mut connections) = many_process_activity();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 80, 24);
    activity_key(&app, &mut state, KeyCode::End);
    render_app(&app, &mut state, &connections, None, 80, 24);
    let selected = state.activity_table.borrow().selected.clone();
    connections[63].bytes_sent = 100_000_000;
    app.observe_process_activity_for_test(
        &connections,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_004),
    );
    for (width, height) in [(80, 24), (150, 40), (50, 12), (80, 24)] {
        let output = render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.activity_table.borrow().selected, selected);
        assert!(output.contains("process-63"));
    }
    activity_key(&app, &mut state, KeyCode::Char('S'));
    render_app(&app, &mut state, &connections, None, 80, 24);
    assert_eq!(state.activity_table.borrow().selected, selected);
    assert_eq!(state.activity_table.borrow().selected_index(), 63);
    activity_key(&app, &mut state, KeyCode::Char('d'));
    render_app(&app, &mut state, &connections, None, 80, 24);
    assert_eq!(state.activity_table.borrow().selected, selected);
}

#[test]
fn activity_capture_is_complete_scrollable_and_restored_after_resize() {
    use crossterm::event::KeyCode;
    let app = seeded_activity_app();
    let connections = app.get_connections();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    for (width, height) in [(50, 12), (80, 24)] {
        state.activity_section = ActivitySection::Applications;
        render_app(&app, &mut state, &connections, None, width, height);
        activity_key(&app, &mut state, KeyCode::Char('v'));
        let top = render_app(&app, &mut state, &connections, None, width, height);
        assert!(top.contains("Basis: eth0"));
        assert!(top.contains("Captured: 5.85 MiB"));
        assert_eq!(state.activity_capture_scroll.can_scroll(), height < 24);
        let mut all = top;
        for _ in 0..30 {
            activity_key(&app, &mut state, KeyCode::Down);
            all.push_str(&render_app(
                &app,
                &mut state,
                &connections,
                None,
                width,
                height,
            ));
        }
        for metric in [
            "Interface: 8.00 MiB",
            "Interface: 4.00 MiB",
            "Attribution · retained traffic",
            "Mapped: 3.67 MiB",
            "Unknown: 0 B",
            "Retained: 3.67 MiB",
        ] {
            assert!(all.contains(metric), "missing {metric}");
        }
        let before_resize = render_app(&app, &mut state, &connections, None, width, height);
        let wide = render_app(&app, &mut state, &connections, None, 150, 40);
        assert!(!state.section_navigation);
        assert!(!wide.contains("v/V"));
        assert!(wide.contains("Attribution · retained traffic"));
        assert!(!state.activity_capture_scroll.can_scroll());
        let compact = render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.activity_section, ActivitySection::Capture);
        assert_eq!(compact, before_resize);
        assert!(compact.contains("Retained: 3.67 MiB"));
        activity_key(&app, &mut state, KeyCode::Esc);
        assert_eq!(state.activity_section, ActivitySection::Applications);
        state.activity_capture_scroll.reset();
    }
}

#[test]
fn activity_process_inspection_exposes_hidden_fields_and_returns_to_selection() {
    use crossterm::event::KeyCode;
    let app = seeded_activity_app();
    let connections = app.get_connections();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 50, 12);
    let selected = state.activity_table.borrow().selected.clone();
    activity_key(&app, &mut state, KeyCode::Enter);
    assert_eq!(state.activity_view, ActivityView::ApplicationDetails);
    activity_key(&app, &mut state, KeyCode::Enter);
    render_app(&app, &mut state, &connections, None, 50, 12);
    assert_eq!(state.activity_view, ActivityView::Processes);
    activity_key(&app, &mut state, KeyCode::Enter);
    assert_eq!(state.activity_view, ActivityView::ProcessDetails);
    let mut all = render_app(&app, &mut state, &connections, None, 50, 12);
    assert!(state.activity_process_scroll.can_scroll());
    for _ in 0..45 {
        activity_key(&app, &mut state, KeyCode::Down);
        all.push_str(&render_app(&app, &mut state, &connections, None, 50, 12));
    }
    for metric in [
        "PID: 2001",
        "Remote peers:",
        "Egress (TX)",
        "Ingress (RX)",
        "Peak rate:",
        "Last 60s:",
        "Share of retained:",
        "Share of interface 60s:",
        "Top remote peer:",
        "Interface basis:",
    ] {
        assert!(all.contains(metric), "missing {metric}");
    }
    activity_key(&app, &mut state, KeyCode::Esc);
    let output = render_app(&app, &mut state, &connections, None, 50, 12);
    assert_eq!(state.activity_view, ActivityView::Processes);
    activity_key(&app, &mut state, KeyCode::Esc);
    assert_eq!(state.activity_view, ActivityView::ApplicationDetails);
    activity_key(&app, &mut state, KeyCode::Esc);
    assert_eq!(state.activity_view, ActivityView::Applications);
    assert_eq!(state.activity_table.borrow().selected, selected);
    assert!(output.contains("firefox"));
}

#[test]
fn activity_inspector_does_not_silently_switch_to_a_different_process() {
    use crossterm::event::KeyCode;
    let (app, connections) = many_process_activity();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 80, 24);
    activity_key(&app, &mut state, KeyCode::Enter);
    app.observe_process_activity_for_test(
        &connections[1..],
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_004),
    );
    let output = render_app(&app, &mut state, &connections[1..], None, 80, 24);
    assert!(output.contains("No longer retained"));
    activity_key(&app, &mut state, KeyCode::Esc);
    render_app(&app, &mut state, &connections[1..], None, 80, 24);
    assert_eq!(
        state
            .activity_table
            .borrow()
            .selected
            .as_ref()
            .unwrap()
            .name,
        "process-01"
    );
}

#[test]
fn activity_capture_and_process_detail_snapshots() {
    use crossterm::event::KeyCode;
    let app = seeded_activity_app();
    let connections = app.get_connections();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 80, 24);
    activity_key(&app, &mut state, KeyCode::Enter);
    insta::assert_snapshot!(
        "activity_application_details",
        render_app(&app, &mut state, &connections, None, 80, 24)
    );
    activity_key(&app, &mut state, KeyCode::Enter);
    insta::assert_snapshot!(
        "activity_application_processes",
        render_app(&app, &mut state, &connections, None, 80, 24)
    );
    activity_key(&app, &mut state, KeyCode::Enter);
    insta::assert_snapshot!(
        "activity_process_details",
        render_app(&app, &mut state, &connections, None, 80, 24)
    );
    activity_key(&app, &mut state, KeyCode::Char('v'));
    insta::assert_snapshot!(
        "activity_capture_compact",
        render_app(&app, &mut state, &connections, None, 80, 24)
    );
}

#[test]
fn activity_groups_repeated_names_and_keeps_every_pid_reachable() {
    use crossterm::event::KeyCode;
    let (app, mut connections) = many_process_activity();
    for connection in &mut connections {
        connection.process_name = Some("gh".into());
    }
    app.observe_process_activity_for_test(
        &connections,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_004),
    );
    for (width, height) in [(50, 12), (80, 24), (150, 40)] {
        let mut state = UiState {
            selected_tab: 2,
            ..Default::default()
        };
        let output = render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.activity_table.borrow().rows.len(), 1);
        assert!(output.contains("1-1/1"));
        assert!(!output.contains("gh ("));
        activity_key(&app, &mut state, KeyCode::Enter);
        let summary = render_app(&app, &mut state, &connections, None, width, height);
        assert!(summary.contains("Processes: 64"));
        activity_key(&app, &mut state, KeyCode::Enter);
        render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.activity_members.borrow().rows.len(), 64);
        activity_key(&app, &mut state, KeyCode::End);
        let (list, regions) = render_app_frame(&app, &mut state, &connections, None, width, height);
        assert!(list.contains("gh (1063)"));
        assert!(list.contains("64/64"));
        let member = state.activity_members.borrow().selected.clone();
        let table = state.activity_members.borrow();
        let last_y = table.area.bottom() - 1;
        assert!(
            matches!(regions.hit_test(table.area.x, last_y), Some(ClickAction::SelectActivityProcess(id)) if Some(id) == member.as_ref())
        );
        drop(table);
        activity_key(&app, &mut state, KeyCode::Enter);
        let detail = render_app(&app, &mut state, &connections, None, width, height);
        assert!(detail.contains("PID: 1063"));
        activity_key(&app, &mut state, KeyCode::Esc);
        let restored = render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(list, restored);
        assert_eq!(state.activity_members.borrow().selected, member);
    }
}

#[test]
fn activity_groups_unknown_names_without_losing_attribution() {
    let (app, mut connections) = many_process_activity();
    connections.truncate(2);
    connections[0].process_name = None;
    connections[0].pid = None;
    connections[1].process_name = Some(crate::network::types::UNKNOWN_PROCESS_NAME.into());
    app.observe_process_activity_for_test(
        &connections,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_004),
    );
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 80, 24);
    assert_eq!(state.activity_table.borrow().rows.len(), 1);
    activity_key(&app, &mut state, crossterm::event::KeyCode::Enter);
    let output = render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(output.contains("Processes: 2"));
    assert!(output.contains("Attribution: Mixed"));
}

#[test]
fn activity_scope_is_independent_and_overview_drilldown_is_exact() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let (app, mut connections) = many_process_activity();
    connections[0].process_name = Some("Code (Service)".into());
    connections[1].process_name = Some("Code (Service)".into());
    connections[2].process_name = Some("Code (Service)-extra".into());
    app.observe_process_activity_for_test(
        &connections,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_004),
    );
    app.set_connections_snapshot_for_test(connections.clone());
    let mut state = UiState {
        selected_tab: 2,
        filter_query: "port:22".into(),
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &[], None, 80, 24);
    assert!(output.contains("all traffic"));
    assert_eq!(state.activity_table.borrow().rows.len(), 63);
    activity_key(&app, &mut state, KeyCode::Enter);
    let regions = ClickableRegions::default();
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    let effects = dispatch_key(
        2,
        KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
        &mut ctx,
    )
    .unwrap();
    assert!(matches!(effects.as_slice(), [Effect::RefreshData]));
    assert_eq!(state.selected_tab, 0);
    assert!(state.show_historic);
    let filtered = app.get_filtered_connections(&state.filter_query);
    assert_eq!(filtered.len(), 2);
    state.selected_tab = 2;
    activity_key(&app, &mut state, KeyCode::Enter);
    render_app(&app, &mut state, &[], None, 80, 24);
    activity_key(&app, &mut state, KeyCode::End);
    let selected_pid = state
        .activity_members
        .borrow()
        .selected
        .as_ref()
        .unwrap()
        .pid;
    activity_key(&app, &mut state, KeyCode::Char('o'));
    let filtered = app.get_filtered_connections(&state.filter_query);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].pid, selected_pid);
    state.selected_tab = 2;
    state.activity_view = ActivityView::Applications;
    let query = state.filter_query.clone();
    activity_key(&app, &mut state, KeyCode::Esc);
    assert_eq!(state.selected_tab, 0);
    assert_eq!(state.filter_query, query);
}

#[test]
fn activity_summaries_resize_without_losing_table_selection() {
    use crossterm::event::KeyCode;
    let (app, connections) = many_process_activity();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    for (width, height, summaries) in [
        (120, 40, true),
        (150, 40, true),
        (200, 60, true),
        (119, 40, false),
        (150, 30, false),
        (150, 40, true),
    ] {
        let output = render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(output.contains("Application share · TX · 60s"), summaries);
        assert_eq!(output.contains("Interfaces · TX share 60s"), summaries);
        activity_key(&app, &mut state, KeyCode::End);
        let output = render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.activity_table.borrow().selected_index(), 63);
        assert!(output.contains("process-63"));
    }
    activity_key(&app, &mut state, KeyCode::Char('d'));
    let output = render_app(&app, &mut state, &connections, None, 150, 40);
    assert!(output.contains("Application share · RX · 60s"));
    assert!(output.contains("Interfaces · RX share 60s"));
    activity_key(&app, &mut state, KeyCode::Enter);
    let details = render_app(&app, &mut state, &connections, None, 150, 40);
    assert!(!details.contains("Application share"));
    assert!(details.contains("process-63"));
}

#[test]
fn capture_bars_animate_while_numbers_update_and_stop_after_leaving() {
    let app = seeded_activity_app();
    let connections = app.get_connections();
    let mut state = UiState {
        selected_tab: 2,
        activity_section: ActivitySection::Capture,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(!state.bar_animations.is_active());
    app.set_interface_traffic_window_for_test(
        "eth0",
        InterfaceTrafficWindow {
            rx_bytes: 8_388_608,
            tx_bytes: 16_777_216,
        },
    );
    let output = render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(state.bar_animations.is_active());
    assert!(output.contains("Interface: 16.00 MiB"));
    assert!(output.contains("TX 36.6%"));
    state.selected_tab = 4;
    render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(!state.bar_animations.is_active());
}

#[test]
fn activity_tab_process_egress() {
    let app = seeded_activity_app();
    insta::assert_snapshot!(render_activity(&app, ActivityDirection::Egress));
}

#[test]
fn activity_tab_process_ingress() {
    let app = seeded_activity_app();
    insta::assert_snapshot!(render_activity(&app, ActivityDirection::Ingress));
}

#[test]
fn activity_tab_compact_terminal() {
    let app = seeded_activity_app();
    let mut ui_state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    let output = render_app(&app, &mut ui_state, &app.get_connections(), None, 80, 24);
    assert!(output.contains("firefox"));
    assert!(output.contains("Coverage"));
    assert!(!output.contains("Share (60s)"));
    insta::assert_snapshot!(output);
}

#[test]
fn activity_tab_medium_terminal() {
    let app = seeded_activity_app();
    let mut ui_state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    let output = render_app(&app, &mut ui_state, &app.get_connections(), None, 110, 32);
    assert!(output.contains("Top remote peer"));
    assert!(output.contains("firefox"));
    insta::assert_snapshot!(output);
}

#[test]
fn activity_tab_empty_terminal() {
    let app = test_app();
    let mut ui_state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    let output = render_app(&app, &mut ui_state, &[], None, 80, 24);
    assert!(output.contains("n/a"));
    assert!(output.contains("Waiting for application traffic"));
    insta::assert_snapshot!(output);
}

#[test]
fn narrow_tabs_keep_visible_shortcuts_clickable() {
    for has_geoip in [false, true] {
        let last = if has_geoip { MAP_TAB_INDEX } else { 4 };
        for privacy in [PrivacyMode::Normal, PrivacyMode::ExtraPrivate] {
            let state = UiState {
                selected_tab: last,
                has_geoip,
                privacy,
                filter_query: "port:443".into(),
                ..Default::default()
            };
            state.health_badge.set(tabs::health::HealthBadge {
                errors: 1,
                warnings: 0,
            });
            for width in [24, 40, 50, 55, 60, 71, 80, 84, 88, 93] {
                let mut regions = ClickableRegions::default();
                let output = render(width, 2, |f| {
                    draw_tabs(
                        f,
                        &state,
                        &CaptureCluster::default(),
                        has_geoip,
                        f.area(),
                        &mut regions,
                    )
                });
                let row = output.lines().next().unwrap();
                if has_geoip {
                    let suffix = if width >= 55 { "6 Map" } else { "6" };
                    assert!(row.trim_end().ends_with(suffix), "{output}");
                } else {
                    assert!(!row.contains('6'), "{output}");
                }
                for (tab, digit) in "123456".chars().take(last + 1).enumerate() {
                    let x = row.chars().position(|c| c == digit).unwrap() as u16;
                    for y in 0..=1 {
                        assert!(matches!(
                            regions.hit_test(x, y),
                            Some(ClickAction::SwitchTab(i)) if *i == tab
                        ));
                    }
                }
            }
        }
    }
}

#[test]
fn animation_visibility_follows_rendered_graphs_across_tabs_and_sizes() {
    use crate::network::types::ConnectionLifecycleSample;
    let app = test_app();
    let connections = sample_connections();
    let mut state = UiState {
        selected_tab: 3,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 140, 40);
    assert!(!state.graph_animation_visible.get());
    let mut history = TrafficHistory::new(120);
    for _ in 0..3 {
        history.add_sample(
            Some((8192, 4096)),
            ConnectionLifecycleSample::default(),
            0,
            0,
            None,
        );
    }
    app.set_traffic_history_for_test(history);
    for (width, height, section, visible) in [
        (140, 40, GraphSection::Distribution, true),
        (80, 24, GraphSection::Distribution, false),
        (80, 24, GraphSection::Health, false),
        (80, 24, GraphSection::Traffic, true),
        (1, 1, GraphSection::Traffic, false),
        (140, 40, GraphSection::Traffic, true),
    ] {
        state.graph_section = section;
        render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.graph_animation_visible.get(), visible);
    }
    for tab in [0, 1, 2, 4] {
        state.graph_animation_visible.set(true);
        state.selected_tab = tab;
        render_app(&app, &mut state, &connections, None, 140, 40);
        // Details has no connection history here, so its fallback is static.
        assert_eq!(state.graph_animation_visible.get(), tab == 0, "tab {tab}");
    }
    state.selected_tab = 0;
    state.show_system_panel = false;
    render_app(&app, &mut state, &connections, None, 140, 40);
    assert!(!state.graph_animation_visible.get());
    state.show_system_panel = true;
    render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(!state.graph_animation_visible.get());
}

#[test]
fn details_without_live_history_shows_a_static_message() {
    let app = test_app();
    let mut connections = sample_connections();
    let live = render_details(&app, &connections, 0);
    assert!(live.contains("Collecting traffic history..."));
    assert!(!live.chars().any(|c| ('⠁'..='⣿').contains(&c)));
    app.set_connection_rates_for_test(&connections[0], &[(1000, 500), (2000, 750)]);
    connections[0].is_historic = true;
    let closed = render_details(&app, &connections, 0);
    assert!(closed.contains("Closed connection · no live history"));
    assert!(!closed.chars().any(|c| ('⠁'..='⣿').contains(&c)));
}

#[test]
fn details_animates_without_interface_counter_history() {
    let app = test_app();
    let connections = sample_connections();
    assert!(!app.get_traffic_history().has_enough_data());
    app.set_connection_rates_for_test(&connections[0], &[(0, 0), (4096, 2048)]);
    let history = app
        .get_connection_rate_history(&connections[0].key())
        .unwrap();
    assert!(history.scroll_fraction < 1.0);
    let mut state = UiState {
        selected_tab: 1,
        details_section: DetailsSection::Traffic,
        ..Default::default()
    };
    render_app(&app, &mut state, &connections, None, 140, 40);
    assert!(state.graph_animation_visible.get());
    app.set_connection_rates_for_test(&connections[0], &[(4096, 2048)]);
    render_app(&app, &mut state, &connections, None, 140, 40);
    assert!(!state.graph_animation_visible.get());
}

#[test]
fn live_details_traffic_has_room_for_waves_and_aligned_totals() {
    let app = test_app();
    let connections = sample_connections();
    let rates: Vec<_> = (0..120)
        .map(|i| {
            (
                if i % 17 == 5 { 9000 } else { 512 },
                if i % 23 < 3 { 3000 } else { 256 },
            )
        })
        .collect();
    app.set_connection_rates_for_test(&connections[0], &rates);
    for (width, height, minimum_rows) in [(140, 50, 6), (120, 40, 4), (100, 35, 3)] {
        let mut state = UiState {
            selected_tab: 1,
            details_section: DetailsSection::Traffic,
            ..Default::default()
        };
        let (text, regions) = render_app_frame(&app, &mut state, &connections, None, width, height);
        let rows: Vec<_> = text.lines().collect();
        let header = rows
            .iter()
            .position(|row| row.contains("Traffic Statistics"))
            .unwrap();
        assert!(rows[header + 1].contains("Now"));
        assert!(rows[header + 2].contains("Total"));
        assert!(rows[header + 1..].iter().any(|row| row.contains("2s avg")));
        let plots = rows[header + 3..]
            .iter()
            .filter(|row| row.chars().any(|c| ('⠁'..='⣿').contains(&c)))
            .count();
        assert!(plots >= minimum_rows, "{width}x{height}: {text}");
        if clipboard_available(&app) {
            assert!(
                matches!(regions.hit_test(0, (header + 2) as u16), Some(ClickAction::CopyField { label, .. }) if label == "Traffic Total")
            );
        }
    }
}

#[test]
fn traffic_charts_have_no_manual_scale_controls() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let connections = sample_connections();
    for tab in [1, 3] {
        let mut state = UiState {
            selected_tab: tab,
            ..Default::default()
        };
        let (output, regions) = render_app_frame(&app, &mut state, &connections, None, 150, 60);
        for label in ["independent", "locked", "s scale", "z log", "l lock"] {
            assert!(!output.contains(label));
        }
        for key in ['s', 'z', 'l'] {
            let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
            assert!(
                dispatch_key(
                    tab,
                    KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE),
                    &mut ctx
                )
                .is_none()
            );
        }
    }
}

#[test]
fn graph_tab_empty_history() {
    let app = test_app();
    app.set_connections_snapshot_for_test(sample_connections());
    app.set_traffic_history_for_test(TrafficHistory::new(60));

    let mut ui_state = UiState {
        selected_tab: 3, // Graph
        ..Default::default()
    };
    let connections = app.get_connections();
    let output = render_app(&app, &mut ui_state, &connections, None, 140, 40);

    assert_app_snapshot!(output);
}

/// A stock 80x24 terminal shows one section with an explicit switcher.
#[test]
fn graph_tab_compact_traffic() {
    let app = test_app();
    app.set_connections_snapshot_for_test(sample_connections());
    app.set_traffic_history_for_test(TrafficHistory::new(60));

    let mut ui_state = UiState {
        selected_tab: 3, // Graph
        ..Default::default()
    };
    let connections = app.get_connections();
    let output = render_app(&app, &mut ui_state, &connections, None, 80, 24);

    assert_app_snapshot!(output);
}

#[test]
fn loading_screen_via_app() {
    let app = App::new(test_config()).expect("App::new");
    // Leave is_loading=true so draw() takes the loading branch.
    let mut ui_state = UiState::default();
    let output = render_app(&app, &mut ui_state, &[], None, 80, 20);

    insta::assert_snapshot!(output);
}

#[test]
fn overview_viewport_tracks_resize_filter_and_error_banner() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let app = test_app();
    let connections: Vec<_> = (0..50)
        .map(|i| local_tcp(1000 + i, &format!("proc{i:02}")))
        .collect();
    for grouping_enabled in [false, true] {
        for expanded in [false, true] {
            let mut state = UiState {
                grouping_enabled,
                ..Default::default()
            };
            if expanded {
                state.expanded_groups = connections
                    .iter()
                    .filter_map(|c| c.process_name.clone())
                    .collect();
            }
            let rows = compute_grouped_rows(&connections, &state.expanded_groups);
            let grouped = grouping_enabled.then_some(rows.as_slice());
            let total = if grouping_enabled {
                rows.len()
            } else {
                connections.len()
            };
            if grouping_enabled {
                state.set_selected_grouped_by_index(&rows, total - 1);
            } else {
                state.set_selected_by_index(&connections, total - 1);
            }

            // Reuse state across every resize, including shrinking from a tall
            // frame with the last row selected and growing it again.
            for (height, filter, error) in [
                (40, false, false),
                (24, false, false),
                (16, true, true),
                (12, false, true),
                (24, true, false),
                (40, false, false),
            ] {
                state.filter_mode = filter;
                state.filter_query = "proc".to_string();
                app.set_capture_error_for_test(error.then_some(
                    "Capture failed to start: interface unavailable. Check the interface and capture permissions.",
                ));
                let (output, regions) =
                    render_app_frame(&app, &mut state, &connections, grouped, 80, height);
                let expected = usize::from(height) - 8 - usize::from(filter) - usize::from(error);
                assert_eq!(state.visible_rows, expected);
                let offset = if grouping_enabled {
                    state.grouped_scroll_offset
                } else {
                    state.scroll_offset
                };
                assert_eq!(offset, total - expected);
                let selected = if grouping_enabled {
                    state.get_selected_grouped_index(&rows)
                } else {
                    state.get_selected_index(&connections)
                };
                assert_eq!(selected, Some(total - 1));

                // Every painted row maps to that exact data row. Selection and
                // scrollbar both reach the last row above the filter/status area.
                let table = regions.scroll_area.expect("connection table");
                let row_area = connection_table::table_rows_area(table);
                assert_eq!(usize::from(row_area.height), expected);
                for row in 0..row_area.height {
                    assert!(matches!(regions.hit_test(0, row_area.y + row),
                        Some(ClickAction::SelectConnection(i)) if *i == offset + usize::from(row)));
                }
                let bottom = usize::from(row_area.bottom() - 1);
                let line = output.lines().nth(bottom).unwrap();
                assert!(line.starts_with('▌'), "selected row: {line}");
                assert_eq!(line.chars().last(), Some('▐'));
                assert!(!matches!(
                    regions.hit_test(0, row_area.bottom()),
                    Some(ClickAction::SelectConnection(_))
                ));

                // Apply the same key dispatch as the event loop, with filtering
                // exited so the connection navigation handler receives the key.
                state.filter_mode = false;
                let mut ctx = HandlerContext {
                    app: &app,
                    ui_state: &mut state,
                    connections: &connections,
                    grouped_rows: grouped,
                    click_regions: &regions,
                };
                dispatch_key(
                    0,
                    KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
                    &mut ctx,
                )
                .expect("page up handled");
                let selected = if grouping_enabled {
                    ctx.ui_state.get_selected_grouped_index(&rows)
                } else {
                    ctx.ui_state.get_selected_index(&connections)
                };
                assert_eq!(selected, Some(total - 1 - expected));
                dispatch_key(
                    0,
                    KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
                    &mut ctx,
                )
                .expect("page down handled");
            }
        }
    }
}

#[test]
fn compact_graph_sections_remain_reachable_and_survive_resize() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use state::GraphSection;

    let app = test_app();
    let connections = sample_connections();
    let mut state = UiState {
        selected_tab: 3,
        ..Default::default()
    };
    for (section, heading) in [
        (GraphSection::Traffic, "Traffic Over Time"),
        (GraphSection::Health, "Observed Network Health"),
        (GraphSection::Distribution, "Application Distribution"),
    ] {
        let (output, regions) = render_app_frame(&app, &mut state, &connections, None, 80, 24);
        assert_eq!(state.graph_section, section);
        assert!(output.contains(heading));
        assert!(output.contains(sections::SECTION_KEYS));
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            3,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &mut ctx,
        )
        .expect("next section handled");
    }
    assert_eq!(state.graph_section, GraphSection::Traffic);
    state.graph_section = GraphSection::Distribution;
    // The width and height boundaries must independently select compact mode.
    for (width, height, compact) in [
        (99, 40, true),
        (100, 34, true),
        (100, 35, false),
        (100, 36, false),
        (140, 40, false),
        (80, 24, true),
    ] {
        let (output, regions) =
            render_app_frame(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.graph_compact.get(), compact);
        assert!(output.contains("Application Distribution"));
        assert_eq!(output.contains("Traffic Over Time"), !compact);
        assert_eq!(state.graph_section, GraphSection::Distribution);
        if !compact {
            let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
            assert!(
                dispatch_key(
                    3,
                    KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
                    &mut ctx
                )
                .is_none()
            );
            assert_eq!(ctx.ui_state.graph_section, GraphSection::Distribution);
        }
    }
}

#[test]
fn compact_graph_keeps_live_rates_and_all_tcp_states_visible() {
    use crate::network::types::ConnectionLifecycleSample;
    let app = test_app();
    let mut history = TrafficHistory::new(60);
    for _ in 0..60 {
        history.add_sample(
            Some((8192, 4096)),
            ConnectionLifecycleSample::default(),
            100,
            1,
            Some(25.0),
        );
    }
    app.set_traffic_history_for_test(history);
    let connections: Vec<_> = [
        TcpState::Established,
        TcpState::SynSent,
        TcpState::SynReceived,
        TcpState::FinWait1,
        TcpState::FinWait2,
        TcpState::TimeWait,
        TcpState::CloseWait,
        TcpState::LastAck,
        TcpState::Closing,
        TcpState::Closed,
        TcpState::Unknown,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, tcp_state)| {
        let mut conn = local_tcp(1000 + i as u16, "process");
        conn.protocol_state = ProtocolState::Tcp(tcp_state);
        conn
    })
    .collect();
    let mut state = UiState {
        selected_tab: 3,
        ..Default::default()
    };
    let traffic = render_app(&app, &mut state, &connections, None, 80, 24);
    for label in ["RX", "TX", "OPENED", "CLOSED", "8.00 KiB/s", "4.00 KiB/s"] {
        assert!(traffic.contains(label), "{label}: {traffic}");
    }
    // Default mirrored view shares one center time horizon; split view keeps two.
    assert!(traffic.contains("0┼"));
    assert_eq!(traffic.matches("-60s").count(), 1);
    state.graph_mirrored = false;
    let split = render_app(&app, &mut state, &connections, None, 80, 24);
    assert_eq!(split.matches("-60s").count(), 2);
    state.graph_mirrored = true;
    state.graph_section = GraphSection::Health;
    let health = render_app(&app, &mut state, &connections, None, 80, 24);
    for label in [
        "25.0ms",
        "1.00%",
        "ESTAB",
        "SYN_SENT",
        "SYN_RECV",
        "FIN_WAIT1",
        "FIN_WAIT2",
        "TIME_WAIT",
        "CLOSE_WAIT",
        "LAST_ACK",
        "CLOSING",
        "CLOSED",
        "UNKNOWN",
    ] {
        assert!(health.contains(label), "{label}: {health}");
    }
}

#[test]
fn compact_graph_health() {
    let app = test_app();
    let connections = sample_connections();
    let mut state = UiState {
        selected_tab: 3,
        graph_section: state::GraphSection::Health,
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &connections, None, 80, 24);
    assert_app_snapshot!(output);
}

#[test]
fn compact_graph_distribution() {
    let app = test_app();
    let connections = overview_connections();
    let mut state = UiState {
        selected_tab: 3,
        graph_section: state::GraphSection::Distribution,
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &connections, None, 80, 24);
    assert_app_snapshot!(output);
}

#[test]
fn activity_short_terminal_keeps_processes_and_coverage() {
    let app = seeded_activity_app();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    let output = render_app(&app, &mut state, &app.get_connections(), None, 80, 12);
    assert!(output.contains("firefox"));
    assert!(output.contains("Coverage 60s: TX 73.1%"));
    assert!(output.contains("enter details"));
    insta::assert_snapshot!(output);
}

#[test]
fn activity_layout_boundaries_keep_the_process_table() {
    let app = seeded_activity_app();
    let connections = app.get_connections();
    let mut state = UiState {
        selected_tab: 2,
        ..Default::default()
    };
    for (width, height) in [
        (80, 18),
        (80, 19),
        (139, 25),
        (140, 24),
        (140, 25),
        (200, 50),
    ] {
        let output = render_app(&app, &mut state, &connections, None, width, height);
        assert!(output.contains("firefox"), "{width}x{height}: {output}");
        assert!(
            output.to_lowercase().contains("coverage"),
            "{width}x{height}: {output}"
        );
        assert!(output.contains("Retained"));
    }
}

#[test]
fn every_tab_handles_tiny_and_narrow_viewports() {
    let app = seeded_activity_app();
    let connections = app.get_connections();
    for selected_tab in 0..TAB_COUNT {
        let mut state = UiState {
            selected_tab,
            has_geoip: selected_tab == MAP_TAB_INDEX,
            ..Default::default()
        };
        for (width, height) in [(0, 0), (1, 1), (24, 8), (40, 12), (80, 24)] {
            let output = render_app(&app, &mut state, &connections, None, width, height);
            assert_eq!(state.selected_tab, selected_tab);
            if selected_tab == MAP_TAB_INDEX && width >= 24 {
                assert!(output.contains("World Map"), "{output}");
            }
        }
    }
}

#[test]
fn compact_details_pages_preserve_selection_and_expose_every_section() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let connections = overview_connections();
    let mut state = UiState {
        selected_tab: 1,
        ..Default::default()
    };
    state.set_selected_by_index(&connections, 0);
    let selected = state.selected_connection_key.clone();
    for section in DetailsSection::ALL {
        let title = match section {
            DetailsSection::Connection => "Connection",
            DetailsSection::Network => "Network",
            DetailsSection::Process => "Process",
            DetailsSection::Application => "Application",
            DetailsSection::Health => "Health",
            DetailsSection::Traffic => "Traffic",
        };
        let (output, regions) = render_app_frame(&app, &mut state, &connections, None, 80, 24);
        assert_eq!(state.details_section, section);
        assert!(output.contains(title));
        assert!(output.contains(sections::SECTION_KEYS));
        assert_eq!(state.selected_connection_key, selected);
        assert!(
            state.details_page_count.get() == 1,
            "section should fit: {output}"
        );
        insta::with_settings!({filters => time_filters()}, {
            insta::assert_snapshot!(format!("compact_details_{}", title.to_lowercase()), output);
        });
        let mut ctx = HandlerContext {
            app: &app,
            ui_state: &mut state,
            connections: &connections,
            grouped_rows: None,
            click_regions: &regions,
        };
        dispatch_key(
            1,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &mut ctx,
        )
        .expect("section switch handled");
    }
    assert_eq!(state.details_section, DetailsSection::Connection);
    let (_, regions) = render_app_frame(&app, &mut state, &connections, None, 80, 24);
    state.details_section = DetailsSection::Application;
    let mut ctx = HandlerContext {
        app: &app,
        ui_state: &mut state,
        connections: &connections,
        grouped_rows: None,
        click_regions: &regions,
    };
    dispatch_key(
        1,
        KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
        &mut ctx,
    )
    .expect("connection navigation handled");
    assert_eq!(state.get_selected_index(&connections), Some(1));
    assert_eq!(state.details_section, DetailsSection::Application);
    let application = render_app(&app, &mut state, &connections, None, 80, 24);
    assert!(application.contains("DNS Query"));
    assert!(application.contains("example.com"));
}

#[test]
fn details_sections_preserve_connection_navigation_in_flat_and_grouped_views() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
    let app = test_app();
    let connections = vec![
        local_tcp(1000, "browser"),
        local_tcp(1001, "browser"),
        local_tcp(1002, "browser"),
    ];
    for grouped in [false, true] {
        for (width, height) in [(140, 40), (80, 12), (140, 100)] {
            let mut state = UiState {
                selected_tab: 1,
                grouping_enabled: grouped,
                expanded_groups: ["browser".to_string()].into_iter().collect(),
                ..Default::default()
            };
            let rows = grouped.then(|| compute_grouped_rows(&connections, &state.expanded_groups));
            if let Some(rows) = &rows {
                state.set_selected_grouped_by_index(rows, 2);
            } else {
                state.set_selected_by_index(&connections, 1);
            }
            let (_, regions) = render_app_frame(
                &app,
                &mut state,
                &connections,
                rows.as_deref(),
                width,
                height,
            );
            assert_eq!(state.section_navigation, height < 100);
            if state.section_navigation {
                let selected = state.selected_connection_key.clone();
                let mut ctx = HandlerContext {
                    app: &app,
                    ui_state: &mut state,
                    connections: &connections,
                    grouped_rows: rows.as_deref(),
                    click_regions: &regions,
                };
                dispatch_key(
                    1,
                    KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
                    &mut ctx,
                )
                .unwrap();
                render_app(
                    &app,
                    &mut state,
                    &connections,
                    rows.as_deref(),
                    width,
                    height,
                );
                assert_eq!(state.selected_connection_key, selected);
                assert!(
                    state.details_section != DetailsSection::Connection
                        || state.details_page.get() > 0
                );
            }
            for (kind, expected) in [
                (MouseEventKind::ScrollDown, 2),
                (MouseEventKind::ScrollUp, 1),
            ] {
                let mut ctx = HandlerContext {
                    app: &app,
                    ui_state: &mut state,
                    connections: &connections,
                    grouped_rows: rows.as_deref(),
                    click_regions: &regions,
                };
                dispatch_mouse(
                    1,
                    MouseEvent {
                        kind,
                        column: width - 1,
                        row: height / 2,
                        modifiers: KeyModifiers::NONE,
                    },
                    &mut ctx,
                )
                .unwrap();
                assert_eq!(state.get_selected_index(&connections), Some(expected));
                assert_eq!(state.details_page.get(), 0);
            }
            for (key, expected) in [
                (KeyCode::Char('j'), 2),
                (KeyCode::Char('k'), 1),
                (KeyCode::PageDown, 2),
                (KeyCode::PageUp, 0),
            ] {
                let mut ctx = HandlerContext {
                    app: &app,
                    ui_state: &mut state,
                    connections: &connections,
                    grouped_rows: rows.as_deref(),
                    click_regions: &regions,
                };
                dispatch_key(1, KeyEvent::new(key, KeyModifiers::NONE), &mut ctx).unwrap();
                assert_eq!(state.get_selected_index(&connections), Some(expected));
            }
        }
    }
}

#[test]
fn details_dashboard_pages_before_optional_identity_cards_are_clipped() {
    use crate::network::types::{ContainerInfo, ContainerRuntime};
    let app = test_app();
    let base = local_tcp(1000, "browser");
    let mut container = base.clone();
    container.container_info = Some(ContainerInfo {
        runtime: ContainerRuntime::Podman,
        id: "0123456789abcdef".into(),
        name: Some("web-worker".into()),
        cgroup_path: None,
    });
    let cases = vec![(base, 46), (container.clone(), 52)];
    #[cfg(feature = "kubernetes")]
    let cases = {
        let mut cases = cases;
        container.k8s_info = Some(crate::network::types::K8sInfo::default());
        cases.push((container, 59));
        cases
    };
    for (connection, height) in cases {
        let connections = [connection];
        let mut state = UiState {
            selected_tab: 1,
            ..Default::default()
        };
        let paged = render_app(&app, &mut state, &connections, None, 140, height - 1);
        assert!(state.section_navigation, "{paged}");
        let full = render_app(&app, &mut state, &connections, None, 140, height);
        assert!(!state.section_navigation, "{full}");
        for heading in [
            "Network Context",
            "Attribution",
            "Match",
            "Application",
            "Transport Health",
            "Traffic Statistics",
            "Total",
        ] {
            assert!(
                full.contains(heading),
                "{height}: missing {heading}: {full}"
            );
        }
        assert!(!full.contains('▐'));
    }
}

#[test]
fn details_pages_expose_every_field_with_aligned_copy_targets() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::collections::BTreeSet;
    let app = test_app();
    let connections = overview_connections();
    let mut state = UiState {
        selected_tab: 1,
        ..Default::default()
    };
    let labels = |output: &str, regions: &ClickableRegions, width: u16, height: u16| {
        let mut labels = BTreeSet::new();
        for y in 0..height {
            for x in 0..width {
                if let Some(ClickAction::CopyField { label, .. }) = regions.hit_test(x, y)
                    && label != "Traffic Total"
                    && !label.starts_with("Smoothed Avg")
                {
                    assert!(
                        output.lines().nth(usize::from(y)).unwrap().contains(label),
                        "misaligned field {label}"
                    );
                    labels.insert(label.clone());
                }
            }
        }
        labels
    };
    let (full, regions) = render_app_frame(&app, &mut state, &connections, None, 140, 100);
    let expected = labels(&full, &regions, 140, 100);
    for (width, height) in [(80, 24), (50, 12), (140, 24), (140, 40), (80, 12)] {
        state.select_section(0);
        let selected = state.selected_connection_key.clone();
        let mut found = BTreeSet::new();
        let mut views = 0;
        loop {
            let (output, regions) =
                render_app_frame(&app, &mut state, &connections, None, width, height);
            assert!(state.details_compact.get());
            assert!(
                !output.contains('▐'),
                "Details must have no scrollbar: {output}"
            );
            found.extend(labels(&output, &regions, width, height));
            let mut ctx = HandlerContext {
                app: &app,
                ui_state: &mut state,
                connections: &connections,
                grouped_rows: None,
                click_regions: &regions,
            };
            dispatch_key(
                1,
                KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
                &mut ctx,
            )
            .unwrap();
            views += 1;
            assert!(views < 100, "section/page cycle did not wrap");
            assert_eq!(state.selected_connection_key, selected);
            if state.details_section == DetailsSection::Connection && state.details_page.get() == 0
            {
                break;
            }
        }
        assert!(
            expected.is_subset(&found),
            "{width}x{height}: missing {:?}",
            expected.difference(&found).collect::<Vec<_>>()
        );
        if height == 12 {
            assert!(views > DetailsSection::ALL.len());
        }
        // Backward navigation lands on the last page, then walks backwards.
        let (_, regions) = render_app_frame(&app, &mut state, &connections, None, width, height);
        let mut ctx = HandlerContext {
            app: &app,
            ui_state: &mut state,
            connections: &connections,
            grouped_rows: None,
            click_regions: &regions,
        };
        dispatch_key(
            1,
            KeyEvent::new(KeyCode::Char('V'), KeyModifiers::SHIFT),
            &mut ctx,
        )
        .unwrap();
        render_app(&app, &mut state, &connections, None, width, height);
        assert_eq!(state.details_section, DetailsSection::Traffic);
        assert_eq!(state.details_page.get() + 1, state.details_page_count.get());
        state.select_section(DetailsSection::Traffic.index());
        assert_eq!(
            state.details_page.get(),
            0,
            "clicking a section opens its first page"
        );
        render_app(&app, &mut state, &connections, None, 140, 100);
        assert!(!state.details_compact.get());
        assert_eq!(state.details_section, DetailsSection::Traffic);
    }
}

#[test]
fn compact_details_preserve_protocol_fields_from_the_full_layout() {
    use std::collections::BTreeSet;
    let app = test_app();
    let mut connections: Vec<_> = dpi_variants_full()
        .into_iter()
        .map(dpi_details_connection)
        .collect();
    connections.extend([
        arp_details_connection(true),
        icmp_echo_details_connection(),
        icmpv6_ndp_details_connection(),
        igmp_details_connection(),
    ]);
    let labels = |regions: &ClickableRegions, width: u16, height: u16| -> BTreeSet<String> {
        (0..height)
            .flat_map(|y| (0..width).map(move |x| (x, y)))
            .filter_map(|(x, y)| match regions.hit_test(x, y) {
                Some(ClickAction::CopyField { label, .. }) if label != "Traffic Total" => {
                    Some(label.clone())
                }
                _ => None,
            })
            .collect()
    };
    for conn in connections {
        let connections = [conn];
        let mut state = UiState {
            selected_tab: 1,
            ..Default::default()
        };
        let (_, wide) = render_app_frame(&app, &mut state, &connections, None, 140, 100);
        let wide_labels = labels(&wide, 140, 100);
        let mut compact_labels = BTreeSet::new();
        for section in DetailsSection::ALL {
            state.details_section = section;
            let (_, regions) = render_app_frame(&app, &mut state, &connections, None, 80, 24);
            compact_labels.extend(labels(&regions, 80, 24));
        }
        assert!(
            wide_labels.is_subset(&compact_labels),
            "missing fields: {:?}",
            wide_labels.difference(&compact_labels).collect::<Vec<_>>()
        );
    }
}

#[test]
fn overview_system_is_inline_scrollable_and_survives_resize() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let connections = overview_connections();
    for width in [50, 80, 89] {
        let mut state = UiState::default();
        state.set_selected_by_index(&connections, 2);
        let selected = state.selected_connection_key.clone();
        let (_, regions) = render_app_frame(&app, &mut state, &connections, None, width, 24);
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            0,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
        assert_eq!(state.overview_section, OverviewSection::System);
        let (output, regions) = render_app_frame(&app, &mut state, &connections, None, width, 24);
        assert!(output.contains("System"));
        if state.capture_header_visibility.get().0 {
            assert!(output.contains("● eth0"));
            assert!(!output.contains("Interface: eth0"));
        } else {
            assert!(output.contains("Interface: eth0"));
        }
        let divider = "─".repeat(usize::from(width - 2));
        assert!(
            output
                .lines()
                .skip(4)
                .any(|line| line.starts_with(&divider)),
            "{output}"
        );
        assert!(state.system_scroll.can_scroll());
        assert_eq!(state.selected_connection_key, selected);
        if width < 90 {
            assert!(
                regions.scroll_area.is_none(),
                "hidden table must have no mouse targets"
            );
        }
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(0, KeyEvent::new(KeyCode::End, KeyModifiers::NONE), &mut ctx).unwrap();
        let bottom = render_app(&app, &mut state, &connections, None, width, 24);
        assert!(bottom.contains("Security"), "{bottom}");
        assert!(
            bottom
                .lines()
                .skip(4)
                .any(|line| line.starts_with(&divider)),
            "{bottom}"
        );
        assert!(!bottom.contains("(compact)"));
        render_app(&app, &mut state, &connections, None, 140, 45);
        render_app(&app, &mut state, &connections, None, 80, 24);
        assert_eq!(state.overview_section, OverviewSection::System);
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        dispatch_key(
            0,
            KeyEvent::new(KeyCode::Char('V'), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
        assert_eq!(state.overview_section, OverviewSection::Connections);
        assert_eq!(state.selected_connection_key, selected);
    }
}

#[test]
fn shared_section_navigation_and_click_targets_work_at_every_size() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let connections = overview_connections();
    for tab in [0, 1, 2, 3, 4] {
        for (width, height) in [(50, 12), (80, 24), (140, 50)] {
            if tab != 4 && width == 140 {
                continue;
            }
            let mut state = UiState {
                selected_tab: tab,
                ..Default::default()
            };
            let count = state.sections().0.len();
            for index in 0..count {
                let (output, regions) =
                    render_app_frame(&app, &mut state, &connections, None, width, height);
                assert_eq!(state.sections().1, index);
                let mut clicks = 0;
                for x in 0..width {
                    for y in 0..height {
                        if let Some(ClickAction::SelectSection(target)) = regions.hit_test(x, y) {
                            assert!(*target < count);
                            clicks += 1;
                        }
                    }
                }
                assert!(clicks > 0, "{output}");
                assert!(
                    output
                        .lines()
                        .last()
                        .unwrap()
                        .contains(sections::SECTION_KEYS),
                    "{output}"
                );
                for x in 0..width {
                    if let Some(ClickAction::SelectSection(target)) = regions.hit_test(x, 2) {
                        assert!(
                            matches!(regions.hit_test(x, 3), Some(ClickAction::SelectSection(other)) if other == target)
                        );
                    }
                }
                let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
                if tab == 1 {
                    // Details advances through subpages before changing sections.
                    ctx.ui_state
                        .details_page
                        .set(ctx.ui_state.details_page_count.get() - 1);
                }
                dispatch_key(
                    tab,
                    KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
                    &mut ctx,
                )
                .unwrap();
                assert_eq!(ctx.ui_state.selected_tab, tab);
            }
            assert_eq!(state.sections().1, 0);
            let regions = ClickableRegions::default();
            let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
            dispatch_key(
                tab,
                KeyEvent::new(KeyCode::Char('V'), KeyModifiers::NONE),
                &mut ctx,
            )
            .unwrap();
            assert_eq!(ctx.ui_state.sections().1, count - 1);
            ctx.ui_state.select_section(0);
            assert_eq!(ctx.ui_state.sections().1, 0);
            ctx.ui_state.select_section(count);
            assert_eq!(ctx.ui_state.sections().1, 0);
        }
    }
}

#[test]
fn section_controls_respect_help_and_filter_input() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let regions = ClickableRegions::default();
    let mut state = UiState {
        show_help: true,
        ..Default::default()
    };
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    for key in ['v', 'V'] {
        dispatch_key(
            0,
            KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
        assert_eq!(ctx.ui_state.overview_section, OverviewSection::Connections);
    }
    ctx.ui_state.show_help = false;
    ctx.ui_state.filter_mode = true;
    for key in ['v', 'V'] {
        dispatch_key(
            0,
            KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE),
            &mut ctx,
        )
        .unwrap();
    }
    assert_eq!(ctx.ui_state.filter_query, "vV");
    assert_eq!(ctx.ui_state.overview_section, OverviewSection::Connections);
}

#[test]
fn section_hints_follow_the_layout_while_help_stays_open() {
    let app = test_app();
    let connections = overview_connections();
    let mut state = UiState {
        show_help: true,
        ..Default::default()
    };
    for tab in [0, 1, 2, 3] {
        state.selected_tab = tab;
        for (width, height, compact) in [(140, 50, false), (80, 24, true), (140, 50, false)] {
            let output = render_app(&app, &mut state, &connections, None, width, height);
            assert_eq!(
                output.contains(sections::SECTION_KEYS),
                compact,
                "unexpected section hint for tab {tab} at {width}x{height}:\n{output}"
            );
            assert!(state.show_help);
        }
    }
    // Host keeps its selectable sections on a wide terminal.
    state.selected_tab = 4;
    let output = render_app(&app, &mut state, &connections, None, 140, 50);
    assert!(output.contains(sections::SECTION_KEYS));
}

#[test]
fn host_section_keys_are_consumed_while_help_is_open() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let regions = ClickableRegions::default();
    let mut state = UiState {
        selected_tab: 4,
        host_view: HostView::Sockets,
        show_help: true,
        section_navigation: true,
        ..Default::default()
    };
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    for key in ['v', 'V'] {
        assert!(
            dispatch_key(
                4,
                KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE),
                &mut ctx
            )
            .is_some()
        );
        assert_eq!(ctx.ui_state.host_view, HostView::Sockets);
    }
    for code in [KeyCode::Tab, KeyCode::Char('['), KeyCode::Char(']')] {
        assert!(dispatch_key(4, KeyEvent::new(code, KeyModifiers::NONE), &mut ctx).is_none());
    }
}

#[test]
fn wide_dashboards_do_not_add_section_controls_or_depend_on_compact_selection() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let connections = overview_connections();
    for tab in [0, 1, 3] {
        let mut state = UiState {
            selected_tab: tab,
            ..Default::default()
        };
        let count = state.sections().0.len();
        let baseline = render_app(&app, &mut state, &connections, None, 140, 50);
        for index in 0..count {
            state.select_section(index);
            let (output, regions) = render_app_frame(&app, &mut state, &connections, None, 140, 50);
            assert!(!state.section_navigation);
            assert_eq!(
                output, baseline,
                "wide tab {tab} changed with compact section {index}"
            );
            for y in 0..50 {
                for x in 0..140 {
                    assert!(!matches!(
                        regions.hit_test(x, y),
                        Some(ClickAction::SelectSection(_))
                    ));
                }
            }
            let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
            for key in ['v', 'V', '[', ']'] {
                assert!(
                    dispatch_key(
                        tab,
                        KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE),
                        &mut ctx
                    )
                    .is_none()
                );
            }
        }
    }
}

#[test]
fn compact_sections_leave_brackets_for_main_tabs_and_accept_shift_v() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let connections = overview_connections();
    for tab in [0, 1, 2, 3, 4] {
        let mut state = UiState {
            selected_tab: tab,
            ..Default::default()
        };
        let count = state.sections().0.len();
        let (_, regions) = render_app_frame(&app, &mut state, &connections, None, 80, 24);
        let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
        for key in ['[', ']'] {
            assert!(
                dispatch_key(
                    tab,
                    KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE),
                    &mut ctx
                )
                .is_none()
            );
        }
        for key in [
            KeyEvent::new(KeyCode::Char('V'), KeyModifiers::SHIFT),
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::SHIFT),
        ] {
            ctx.ui_state.select_section(0);
            dispatch_key(tab, key, &mut ctx).unwrap();
            assert_eq!(ctx.ui_state.sections().1, count - 1);
        }
    }
}

// --- Application card: fixed per-protocol row sets ---

/// One fully populated instance per `ApplicationProtocol` variant. The
/// match at the bottom is deliberately exhaustive so a new variant fails
/// compilation here until the fixture (and the fixed row-set spec in
/// details.rs) covers it.
fn dpi_variants_full() -> Vec<crate::network::types::ApplicationProtocol> {
    use crate::network::types::{
        ApplicationProtocol, BitTorrentInfo, BitTorrentType, DhcpInfo, DhcpMessageType, DnsInfo,
        DnsQueryType, FtpInfo, FtpMessageType, HttpInfo, HttpVersion, HttpsInfo, LlmnrInfo,
        MdnsInfo, MqttInfo, MqttPacketType, MqttVersion, MySqlInfo, NetBiosInfo, NetBiosOpcode,
        NetBiosResponseStatus, NetBiosService, NtpInfo, NtpMode, OpenVpnInfo, OpenVpnPacketType,
        PostgreSqlInfo, QuicConnectionState, QuicInfo, QuicPacketType, RedisInfo, SnmpInfo,
        SnmpPduType, SnmpVersion, SsdpInfo, SsdpMethod, SshConnectionState, SshInfo, SshVersion,
        StunInfo, StunMessageClass, StunMethod, TlsInfo, TlsVersion, WireGuardInfo,
        WireGuardPacketType,
    };

    let tls_info = TlsInfo {
        version: Some(TlsVersion::Tls13),
        version_from_server: true,
        sni: Some("github.com".to_string()),
        alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        cipher_suite: Some(0x1301),
        alert: None,
        ..TlsInfo::new()
    };
    let mut quic = QuicInfo::new(0x0000_0001);
    quic.packet_type = QuicPacketType::OneRtt;
    quic.connection_state = QuicConnectionState::Connected;
    quic.connection_id_hex = Some("deadbeefcafe".to_string());
    quic.tls_info = Some(tls_info.clone());

    let variants = vec![
        ApplicationProtocol::Http(HttpInfo {
            version: HttpVersion::Http11,
            method: Some("GET".to_string()),
            host: Some("example.com".to_string()),
            path: Some("/index.html".to_string()),
            status_code: Some(200),
            status_token: None,
            user_agent: Some("curl/8.9.0".to_string()),
            has_basic_auth: false,
            has_bearer_auth: false,
            has_proxy_auth: false,
        }),
        ApplicationProtocol::Https(HttpsInfo {
            tls_info: Some(tls_info),
        }),
        ApplicationProtocol::Dns(DnsInfo {
            query_name: Some("example.com".to_string()),
            query_type: Some(DnsQueryType::A),
            response_ips: vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)),
            ],
            is_response: true,
            txid: 0x1234,
            rcode: Some(0),
            nodata: Some(false),
        }),
        ApplicationProtocol::Ssh(SshInfo {
            version: Some(SshVersion::V2),
            client_software: Some("OpenSSH_9.8".to_string()),
            server_software: Some("OpenSSH_9.6p1".to_string()),
            connection_state: SshConnectionState::Established,
            algorithms: vec!["curve25519-sha256".to_string(), "ssh-ed25519".to_string()],
            auth_method: Some("publickey".to_string()),
            negotiated: Some(Box::new(crate::network::types::SshNegotiated {
                kex: Some("curve25519-sha256".to_string()),
                host_key: Some("ssh-ed25519".to_string()),
                cipher_c2s: Some("chacha20-poly1305@openssh.com".to_string()),
                cipher_s2c: Some("chacha20-poly1305@openssh.com".to_string()),
                mac_c2s: None,
                mac_s2c: None,
                strict_kex: true,
            })),
            ..SshInfo::default()
        }),
        ApplicationProtocol::Quic(Box::new(quic)),
        ApplicationProtocol::Ntp(NtpInfo {
            version: 4,
            mode: NtpMode::Server,
            stratum: 2,
            origin_timestamp: 0xAABB,
            transmit_timestamp: 0xCCDD,
        }),
        ApplicationProtocol::Mdns(MdnsInfo {
            query_name: Some("printer.local".to_string()),
            query_type: Some(DnsQueryType::A),
            is_response: true,
            response_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))],
        }),
        ApplicationProtocol::Llmnr(LlmnrInfo {
            query_name: Some("fileserver".to_string()),
            query_type: Some(DnsQueryType::A),
            is_response: true,
            response_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 43))],
            txid: 0x77,
        }),
        ApplicationProtocol::Dhcp(DhcpInfo {
            message_type: DhcpMessageType::Ack,
            hostname: Some("laptop".to_string()),
            client_mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
        }),
        ApplicationProtocol::Snmp(SnmpInfo {
            version: SnmpVersion::V2c,
            community: Some("public".to_string()),
            pdu_type: SnmpPduType::GetRequest,
            v3_security_level: None,
            v3_discovery: false,
        }),
        ApplicationProtocol::Ssdp(SsdpInfo {
            method: SsdpMethod::MSearch,
            service_type: Some("upnp:rootdevice".to_string()),
        }),
        ApplicationProtocol::NetBios(NetBiosInfo {
            service: NetBiosService::NameService,
            opcode: NetBiosOpcode::Response,
            name: Some("FILESERVER".to_string()),
            transaction_id: 0x1234,
            is_response: true,
            response_status: Some(NetBiosResponseStatus::NameService(0)),
        }),
        ApplicationProtocol::BitTorrent(BitTorrentInfo {
            protocol_type: BitTorrentType::Peer,
            info_hash: Some("aabbccddeeff00112233445566778899aabbccdd".to_string()),
            client: Some("qBittorrent 4.6".to_string()),
            dht_method: Some("get_peers".to_string()),
            supports_dht: true,
            supports_extension: true,
            supports_fast: true,
        }),
        ApplicationProtocol::Stun(StunInfo {
            message_class: StunMessageClass::SuccessResponse,
            method: StunMethod::Binding,
            transaction_id: [7u8; 12],
            software: Some("coturn".to_string()),
        }),
        ApplicationProtocol::Mqtt(MqttInfo {
            version: Some(MqttVersion::V311),
            packet_type: MqttPacketType::Publish,
            client_id: Some("sensor-1".to_string()),
            topic: Some("home/temp".to_string()),
            qos: Some(1),
            has_credentials: false,
        }),
        ApplicationProtocol::MySql(MySqlInfo {
            server_version: Some("8.4.0".to_string()),
            connection_id: Some(123),
            tls_supported: Some(true),
            tls_requested: true,
            tls_info: None,
        }),
        ApplicationProtocol::Redis(RedisInfo {
            command: "GET".to_string(),
            requested_version: Some(3),
            requested_database: Some(2),
            has_cleartext_auth: false,
        }),
        ApplicationProtocol::PostgreSql(PostgreSqlInfo {
            protocol_minor: Some(0),
            database: Some("inventory".to_string()),
            application_name: Some("psql".to_string()),
            ..Default::default()
        }),
        ApplicationProtocol::Ftp(FtpInfo {
            message_type: FtpMessageType::Response,
            command: Some("USER".to_string()),
            args: Some("marco".to_string()),
            response_code: Some(230),
            response_message: Some("Login successful".to_string()),
            username: Some("marco".to_string()),
            server_software: Some("vsftpd 3.0.5".to_string()),
            system_type: Some("UNIX".to_string()),
        }),
        ApplicationProtocol::WireGuard(WireGuardInfo {
            packet_type: WireGuardPacketType::HandshakeInitiation,
        }),
        ApplicationProtocol::OpenVpn(OpenVpnInfo {
            packet_type: OpenVpnPacketType::ControlHardResetClientV2,
            key_id: 0,
        }),
    ];

    let mut seen = std::collections::HashSet::new();
    for variant in &variants {
        assert!(
            seen.insert(std::mem::discriminant(variant)),
            "duplicate fixture for {}",
            variant.sort_key()
        );
        // Exhaustive on purpose: extend the fixture list above (and the
        // Details row-set table) when this match stops compiling.
        match variant {
            ApplicationProtocol::Http(_) => {}
            ApplicationProtocol::Https(_) => {}
            ApplicationProtocol::Dns(_) => {}
            ApplicationProtocol::Ssh(_) => {}
            ApplicationProtocol::Quic(_) => {}
            ApplicationProtocol::Ntp(_) => {}
            ApplicationProtocol::Mdns(_) => {}
            ApplicationProtocol::Llmnr(_) => {}
            ApplicationProtocol::Dhcp(_) => {}
            ApplicationProtocol::Snmp(_) => {}
            ApplicationProtocol::Ssdp(_) => {}
            ApplicationProtocol::NetBios(_) => {}
            ApplicationProtocol::BitTorrent(_) => {}
            ApplicationProtocol::Stun(_) => {}
            ApplicationProtocol::Mqtt(_) => {}
            ApplicationProtocol::Ftp(_) => {}
            ApplicationProtocol::MySql(_) => {}
            ApplicationProtocol::Redis(_) => {}
            ApplicationProtocol::PostgreSql(_) => {}
            ApplicationProtocol::WireGuard(_) => {}
            ApplicationProtocol::OpenVpn(_) => {}
        }
    }
    assert_eq!(
        seen.len(),
        21,
        "fixture list out of sync with ApplicationProtocol: update the \
         variants vec (and this count) alongside the match above"
    );
    variants
}

/// A Details-ready connection carrying `app` as its DPI classification,
/// on the transport that protocol actually rides on.
fn dpi_details_connection(app: crate::network::types::ApplicationProtocol) -> Connection {
    use crate::network::types::{ApplicationProtocol, DpiInfo};

    let tcp_based = matches!(
        app,
        ApplicationProtocol::Http(_)
            | ApplicationProtocol::Https(_)
            | ApplicationProtocol::Ssh(_)
            | ApplicationProtocol::BitTorrent(_)
            | ApplicationProtocol::Mqtt(_)
            | ApplicationProtocol::Ftp(_)
            | ApplicationProtocol::MySql(_)
            | ApplicationProtocol::Redis(_)
            | ApplicationProtocol::PostgreSql(_)
    );
    let (protocol, state) = if tcp_based {
        (Protocol::Tcp, ProtocolState::Tcp(TcpState::Established))
    } else {
        (Protocol::Udp, ProtocolState::Udp)
    };
    let mut conn = Connection::new(
        protocol,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 50_000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 4433),
        state,
    );
    conn.process_name = Some("proc".to_string());
    conn.pid = Some(4242);
    conn.dpi_info = Some(DpiInfo { application: app });
    conn
}

fn arp_details_connection(with_vendors: bool) -> Connection {
    use crate::network::types::{ArpInfo, ArpOperation};

    let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let host = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    Connection::new(
        Protocol::Arp,
        SocketAddr::new(host, 0),
        SocketAddr::new(gateway, 0),
        ProtocolState::Arp(ArpInfo {
            operation: ArpOperation::Request,
            sender_mac: "68:5e:dd:09:15:5e".to_string(),
            sender_ip: host,
            target_mac: "00:00:00:00:00:00".to_string(),
            target_ip: gateway,
            sender_vendor: with_vendors.then(|| "Apple, Inc.".to_string()),
            target_vendor: with_vendors.then(|| "ASUSTek COMPUTER INC.".to_string()),
        }),
    )
}

fn icmp_echo_details_connection() -> Connection {
    let mut conn = Connection::new(
        Protocol::Icmp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0),
        ProtocolState::Icmp {
            icmp_type: 8,
            icmp_id: Some(0x1234),
            icmp_sequence: Some(42),
            ndp_neighbor: None,
        },
    );
    conn.process_name = Some("ping".to_string());
    conn.icmp_echo_rtt = Some(Duration::from_micros(8_700));
    conn
}

fn icmpv6_ndp_details_connection() -> Connection {
    use crate::network::types::NdpNeighbor;
    use std::net::Ipv6Addr;

    let local = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let remote = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
    Connection::new(
        Protocol::Icmp,
        SocketAddr::new(local, 0),
        SocketAddr::new(remote, 0),
        ProtocolState::Icmp {
            icmp_type: 136,
            icmp_id: None,
            icmp_sequence: None,
            ndp_neighbor: Some(NdpNeighbor {
                ip: remote,
                mac: "b8:27:eb:12:34:56".to_string(),
                vendor: Some("Raspberry Pi Foundation".to_string()),
            }),
        },
    )
}

fn igmp_details_connection() -> Connection {
    Connection::new(
        Protocol::Igmp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 0),
        ProtocolState::Igmp {
            igmp_type: 0x16,
            group_addr: Some(Ipv4Addr::new(224, 0, 0, 251)),
        },
    )
}

#[test]
fn database_application_cards_show_metadata() {
    use crate::network::types::ApplicationProtocol;
    let app = test_app();
    for variant in dpi_variants_full().into_iter().filter(|variant| {
        matches!(
            variant,
            ApplicationProtocol::MySql(_)
                | ApplicationProtocol::Redis(_)
                | ApplicationProtocol::PostgreSql(_)
        )
    }) {
        let name = variant.sort_key();
        let connections = vec![dpi_details_connection(variant)];
        app.set_connections_snapshot_for_test(connections.clone());
        let output = render_details(&app, &connections, 0);
        assert!(output.contains(&format!("Application: {name}")));
        insta::with_settings!({filters => time_filters()}, {
            insta::assert_snapshot!(format!("details_database_{}", name.to_lowercase()), output);
        });
    }
}

/// Rows between the Application heading and the Transport Health heading
/// in a Details render: the release-mode guard for the Application card's
/// row budget.
fn application_card_height(app: &App, conn: Connection) -> usize {
    let connections = vec![conn];
    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(app, &connections, 0);
    heading_row(&output, "Transport Health") - heading_row(&output, "Application")
}

/// The Application heading and the Transport Health heading must sit the
/// same distance apart for every protocol class, so the dashboard cards
/// never move while flipping through a mixed connection list. The
/// baseline is measured from an unclassified TCP record, not hardcoded.
#[test]
fn application_card_geometry_is_fixed_for_all_protocols() {
    let app = test_app();
    let baseline = {
        let mut sample = sample_connections();
        application_card_height(&app, sample.remove(0))
    };
    assert!(baseline > 0, "baseline render must show both headings");

    for variant in dpi_variants_full() {
        let name = variant.sort_key();
        assert_eq!(
            application_card_height(&app, dpi_details_connection(variant)),
            baseline,
            "Application card height for {name} deviates from the TCP baseline"
        );
    }
    for (name, conn) in [
        ("ARP", arp_details_connection(true)),
        ("ICMP echo", icmp_echo_details_connection()),
        ("ICMPv6 NDP", icmpv6_ndp_details_connection()),
        ("IGMP", igmp_details_connection()),
    ] {
        assert_eq!(
            application_card_height(&app, conn),
            baseline,
            "Application card height for {name} deviates from the TCP baseline"
        );
    }
}

/// Label column of the Application card (heading row through the row
/// before Transport Health), sliced at the card's own x offset since the
/// card lives in the right pane of the split layout.
fn application_card_labels(render: &str) -> Vec<String> {
    let header_row = heading_row(render, "Application");
    let header_line = render.lines().nth(header_row).expect("header line");
    let byte_index = header_line.find("Application").expect("Application x");
    let x = header_line[..byte_index].chars().count();
    let end_row = heading_row(render, "Transport Health");
    render
        .lines()
        .skip(header_row)
        .take(end_row - header_row)
        .map(|line| {
            line.chars()
                .skip(x)
                .take(tabs::details::DETAIL_LABEL_WIDTH)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect()
}

/// The card's label column is a function of the protocol class alone:
/// a fully populated record and an empty one of the same class must
/// render identical labels, with `-` filling the gaps.
#[test]
fn application_card_rows_do_not_depend_on_data() {
    use crate::network::types::{
        ApplicationProtocol, DnsInfo, DnsQueryType, FtpInfo, FtpMessageType, HttpsInfo, QuicInfo,
        SshInfo,
    };

    let app = test_app();
    let full = |matcher: fn(&ApplicationProtocol) -> bool| {
        dpi_variants_full()
            .into_iter()
            .find(matcher)
            .expect("fixture variant")
    };

    let pairs: Vec<(&str, Connection, Connection)> = vec![
        (
            "HTTPS",
            dpi_details_connection(full(|v| matches!(v, ApplicationProtocol::Https(_)))),
            dpi_details_connection(ApplicationProtocol::Https(HttpsInfo { tls_info: None })),
        ),
        (
            "QUIC",
            dpi_details_connection(full(|v| matches!(v, ApplicationProtocol::Quic(_)))),
            dpi_details_connection(ApplicationProtocol::Quic(Box::new(QuicInfo::new(
                0xdead_beef,
            )))),
        ),
        (
            "SSH",
            dpi_details_connection(full(|v| matches!(v, ApplicationProtocol::Ssh(_)))),
            dpi_details_connection(ApplicationProtocol::Ssh(SshInfo::default())),
        ),
        (
            "FTP",
            dpi_details_connection(full(|v| matches!(v, ApplicationProtocol::Ftp(_)))),
            dpi_details_connection(ApplicationProtocol::Ftp(FtpInfo {
                message_type: FtpMessageType::Request,
                command: None,
                args: None,
                response_code: None,
                response_message: None,
                username: None,
                server_software: None,
                system_type: None,
            })),
        ),
        (
            "DNS",
            dpi_details_connection(full(|v| matches!(v, ApplicationProtocol::Dns(_)))),
            dpi_details_connection(ApplicationProtocol::Dns(DnsInfo {
                query_name: Some("example.com".to_string()),
                query_type: Some(DnsQueryType::A),
                response_ips: Vec::new(),
                is_response: false,
                txid: 0x0001,
                rcode: None,
                nodata: None,
            })),
        ),
        (
            "ARP",
            arp_details_connection(true),
            arp_details_connection(false),
        ),
    ];

    for (name, full_conn, empty_conn) in pairs {
        let render_one = |conn: Connection| {
            let connections = vec![conn];
            app.set_connections_snapshot_for_test(connections.clone());
            render_details(&app, &connections, 0)
        };
        let full_labels = application_card_labels(&render_one(full_conn));
        let empty_labels = application_card_labels(&render_one(empty_conn));
        assert!(
            full_labels.len() > 1,
            "{name}: the card must render labeled rows"
        );
        assert_eq!(
            full_labels, empty_labels,
            "{name}: the Application card labels must not depend on data availability"
        );
    }
}

/// Snapshot of one Details render per reworked Application card, so the
/// exact row sets (placeholders included) are pinned and reviewable.
/// The name is explicit because the assertion runs inside this shared
/// helper, where insta cannot derive a per-test name.
fn assert_details_snapshot(name: &str, make_connection: impl FnOnce() -> Connection) {
    let app = test_app();
    // App setup parses embedded databases and can be slow on builders.
    // Start the fixture's activity clock only once setup is complete.
    let connections = vec![make_connection()];
    app.set_connections_snapshot_for_test(connections.clone());
    let output = render_details(&app, &connections, 0);
    insta::with_settings!({
        filters => time_filters(),
    }, {
        insta::assert_snapshot!(name, output);
    });
}

#[test]
fn details_tab_observed_http_status_marks_malformed_tokens() {
    use crate::network::types::ApplicationProtocol;
    let app = test_app();
    for token in ["200", "+200", "0200"] {
        let mut http = dpi_variants_full()
            .into_iter()
            .find(|v| matches!(v, ApplicationProtocol::Http(_)))
            .expect("HTTP fixture");
        let ApplicationProtocol::Http(info) = &mut http else {
            unreachable!();
        };
        info.status_token = Some(token.to_string());
        let connections = vec![dpi_details_connection(http)];
        app.set_connections_snapshot_for_test(connections.clone());
        let output = render_details(&app, &connections, 0);
        let status_row = output
            .lines()
            .find(|line| line.contains("HTTP Status"))
            .unwrap();
        let value = status_row.split_once("HTTP Status").unwrap().1.trim();
        let expected = if token == "200" {
            "200".to_string()
        } else {
            format!("{token} (invalid format)")
        };
        assert_eq!(value, expected);
    }
}

#[test]
fn details_tab_http_application_card() {
    use crate::network::types::ApplicationProtocol;
    let http = dpi_variants_full()
        .into_iter()
        .find(|v| matches!(v, ApplicationProtocol::Http(_)))
        .expect("HTTP fixture");
    assert_details_snapshot("details_tab_http_application_card", || {
        dpi_details_connection(http)
    });
}

#[test]
fn details_tab_https_without_tls_info() {
    use crate::network::types::{ApplicationProtocol, HttpsInfo};
    assert_details_snapshot("details_tab_https_without_tls_info", || {
        dpi_details_connection(ApplicationProtocol::Https(HttpsInfo { tls_info: None }))
    });
}

#[test]
fn details_tab_ssh_application_card() {
    use crate::network::types::ApplicationProtocol;
    let ssh = dpi_variants_full()
        .into_iter()
        .find(|v| matches!(v, ApplicationProtocol::Ssh(_)))
        .expect("SSH fixture");
    assert_details_snapshot("details_tab_ssh_application_card", || {
        dpi_details_connection(ssh)
    });
}

#[test]
fn details_tab_dns_response_application_card() {
    use crate::network::types::ApplicationProtocol;
    let dns = dpi_variants_full()
        .into_iter()
        .find(|v| matches!(v, ApplicationProtocol::Dns(_)))
        .expect("DNS fixture");
    assert_details_snapshot("details_tab_dns_response_application_card", || {
        dpi_details_connection(dns)
    });
}

#[test]
fn details_tab_ntp_application_card() {
    use crate::network::types::ApplicationProtocol;
    let ntp = dpi_variants_full()
        .into_iter()
        .find(|v| matches!(v, ApplicationProtocol::Ntp(_)))
        .expect("NTP fixture");
    assert_details_snapshot("details_tab_ntp_application_card", || {
        dpi_details_connection(ntp)
    });
}

#[test]
fn details_tab_icmp_echo_application_card() {
    assert_details_snapshot(
        "details_tab_icmp_echo_application_card",
        icmp_echo_details_connection,
    );
}

#[test]
fn details_tab_icmpv6_ndp_application_card() {
    assert_details_snapshot(
        "details_tab_icmpv6_ndp_application_card",
        icmpv6_ndp_details_connection,
    );
}

#[test]
fn details_tab_igmp_application_card() {
    assert_details_snapshot("details_tab_igmp_application_card", igmp_details_connection);
}

#[test]
fn details_tab_arp_application_card() {
    assert_details_snapshot("details_tab_arp_application_card", || {
        arp_details_connection(true)
    });
}

// Compare the same fixtures and dimensions on both revisions in release mode.
#[test]
#[ignore = "manual release-mode Details rendering measurement"]
fn profile_details_rendering() {
    fn require_release() {
        #[cfg(debug_assertions)]
        panic!("run with --release");
    }
    require_release();
    let app = test_app();
    for variant in dpi_variants_full() {
        let name = variant.sort_key();
        let connections = vec![dpi_details_connection(variant)];
        app.set_connections_snapshot_for_test(connections.clone());
        for _ in 0..10 {
            std::hint::black_box(render_details(&app, &connections, 0));
        }
        let started = std::time::Instant::now();
        for _ in 0..200 {
            std::hint::black_box(render_details(&app, &connections, 0));
        }
        eprintln!(
            "details protocol={name} ns={}",
            started.elapsed().as_nanos() / 200
        );
    }
}

#[test]
fn alt_arrows_walk_tab_history_from_any_tab() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let app = test_app();
    let regions = ClickableRegions::default();
    // Overview claims plain Left/Right for group folding; Alt+arrows must
    // still reach the history.
    let mut state = UiState {
        grouping_enabled: true,
        ..Default::default()
    };
    let alt = |code, state: &mut UiState| {
        let tab = state.selected_tab;
        dispatch_key(
            tab,
            KeyEvent::new(code, KeyModifiers::ALT),
            &mut test_support::empty_ctx(&app, state, &regions),
        )
        .unwrap();
    };
    state.jump_to_tab(3);
    alt(KeyCode::Left, &mut state);
    assert_eq!(state.selected_tab, 0);
    alt(KeyCode::Right, &mut state);
    assert_eq!(state.selected_tab, 3);

    // macOS terminals (Ghostty, Terminal.app, iTerm2) send Esc b / Esc f for Option+Left/Right.
    alt(KeyCode::Char('b'), &mut state);
    assert_eq!(state.selected_tab, 0);
    alt(KeyCode::Char('f'), &mut state);
    assert_eq!(state.selected_tab, 3);

    state.show_help = true;
    alt(KeyCode::Left, &mut state);
    assert_eq!(state.selected_tab, 0);
    assert!(state.show_help);
    alt(KeyCode::Char('f'), &mut state);
    assert_eq!(state.selected_tab, 3);
    assert!(state.show_help);
    alt(KeyCode::Char('b'), &mut state);
    assert_eq!(state.selected_tab, 0);
    assert!(state.show_help);

    // While typing a filter the arrows belong to the input.
    state.show_help = false;
    state.filter_mode = true;
    let tab = state.selected_tab;
    dispatch_key(
        tab,
        KeyEvent::new(KeyCode::Right, KeyModifiers::ALT),
        &mut test_support::empty_ctx(&app, &mut state, &regions),
    );
    assert_eq!(state.selected_tab, 0);
    dispatch_key(
        tab,
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::ALT),
        &mut test_support::empty_ctx(&app, &mut state, &regions),
    );
    assert_eq!(state.selected_tab, 0);
}

#[test]
fn rate_unit_bits_renders_across_views() {
    use crate::network::types::ConnectionLifecycleSample;

    let app = test_app();
    let mut history = TrafficHistory::new(60);
    for _ in 0..60 {
        history.add_sample(
            Some((125_000, 1_250_000)),
            ConnectionLifecycleSample::default(),
            10,
            1,
            Some(10.0),
        );
    }
    app.set_traffic_history_for_test(history);
    app.set_interface_stats_for_test(
        "eth0",
        InterfaceStats {
            interface_name: "eth0".to_string(),
            is_loopback: false,
            rx_bytes: 1,
            tx_bytes: 1,
            rx_packets: 10,
            tx_packets: 10,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            collisions: 0,
            timestamp: SystemTime::UNIX_EPOCH,
        },
    );
    app.set_interface_rates_for_test(
        "eth0",
        InterfaceRates {
            rx_bytes_per_sec: 125_000,
            tx_bytes_per_sec: 1_250_000,
        },
    );

    let mut conn = local_tcp(443, "curl");
    conn.current_incoming_rate_bps = 125_000.0;
    conn.current_outgoing_rate_bps = 1_250_000.0;
    let connections = vec![conn];

    let default_state = UiState::default();
    assert_eq!(default_state.rate_unit, RateUnit::Bytes);
    let mut default_graph_state = UiState {
        selected_tab: 3,
        ..Default::default()
    };
    let default_graph = render_app(&app, &mut default_graph_state, &connections, None, 100, 35);
    assert!(default_graph.contains("60s · B/s"), "{default_graph}");

    let config = crate::config::UserConfig {
        rate_unit: Some("bits".to_string()),
        ..Default::default()
    };
    let mut state = UiState::from_config(&config);
    assert_eq!(state.rate_unit, RateUnit::Bits);

    let overview_bits = render_app(&app, &mut state, &connections, None, 100, 24);
    assert!(overview_bits.contains("1.0Mb/10Mb"), "{overview_bits}");

    state.selected_tab = 1;
    let details_bits = render_app(&app, &mut state, &connections, None, 160, 48);
    assert!(details_bits.contains("1.00 Mbps"), "{details_bits}");
    assert!(details_bits.contains("10.00 Mbps"), "{details_bits}");
    assert!(details_bits.contains("60s · bps"), "{details_bits}");

    state.selected_tab = 3;
    let graph_bits = render_app(&app, &mut state, &connections, None, 100, 35);
    assert!(graph_bits.contains("60s · bps"), "{graph_bits}");
    assert!(graph_bits.contains("1.00 Mbps"), "{graph_bits}");

    state.selected_tab = 4;
    state.host_view = HostView::Interfaces;
    let iface_bits = render_app(&app, &mut state, &connections, None, 140, 12);
    assert!(iface_bits.contains("1.00 Mbps"), "{iface_bits}");
    assert!(iface_bits.contains("10.00 Mbps"), "{iface_bits}");
}

#[test]
fn map_tab_plots_country_groups_and_ranks_them() {
    let app = test_app();
    let mut state = UiState {
        has_geoip: true,
        ..Default::default()
    };
    state.jump_to_tab(5);
    let mut connections = Vec::new();
    for port in [51001u16, 51002, 51003] {
        let mut conn = local_tcp(port, "firefox");
        conn.geoip_info = Some(GeoIpInfo {
            country_code: Some("DE".to_string()),
            ..Default::default()
        });
        connections.push(conn);
    }
    let mut us = local_tcp(51004, "firefox");
    us.geoip_info = Some(GeoIpInfo {
        country_code: Some("US".to_string()),
        ..Default::default()
    });
    connections.push(us);

    let out = render_app(&app, &mut state, &connections, None, 120, 32);
    assert!(out.lines().next().unwrap().contains("6 Map"), "{out}");
    assert!(out.contains("World Map"), "{out}");
    assert!(out.contains("Connections by Country"), "{out}");
    assert!(out.contains("DE 3"), "{out}");
    assert!(out.contains("US"), "{out}");
}

#[test]
fn map_tab_empty_states() {
    let app = test_app();
    let mut state = UiState {
        has_geoip: true,
        ..Default::default()
    };
    state.jump_to_tab(5);

    let empty = render_app(&app, &mut state, &[], None, 120, 32);
    assert!(empty.contains("No connections yet"), "{empty}");

    let unlocated = vec![local_tcp(51001, "firefox"), local_tcp(51002, "firefox")];
    let out = render_app(&app, &mut state, &unlocated, None, 120, 32);
    assert!(out.contains("No geolocated connections"), "{out}");
    assert!(out.contains("without GeoIP data"), "{out}");
}

#[test]
fn map_tab_hidden_without_geoip_database() {
    let app = test_app();
    // Simulate a stale selection (saved state, direct mutation).
    let mut state = UiState {
        selected_tab: 5,
        ..Default::default()
    };
    let out = render_app(&app, &mut state, &[], None, 120, 32);
    assert!(!out.contains("6 Map"), "{out}");
    assert!(!out.contains("World Map"), "{out}");
    assert_eq!(
        state.selected_tab, 0,
        "a stale Map selection falls back to Overview"
    );
}

#[test]
fn map_tab_explains_why_extra_private_hides_the_map() {
    let app = test_app();
    let mut state = UiState {
        privacy: PrivacyMode::ExtraPrivate,
        has_geoip: true,
        ..Default::default()
    };
    state.jump_to_tab(5);
    let mut conn = local_tcp(51001, "firefox");
    conn.geoip_info = Some(GeoIpInfo {
        country_code: Some("DE".to_string()),
        ..Default::default()
    });
    let connections = [conn];
    for (width, height) in [(24, 12), (120, 32)] {
        let out = render_app(&app, &mut state, &connections, None, width, height);
        assert!(out.contains("Map hidden"), "{out}");
        assert!(out.contains("in Extra Private mode"), "{out}");
        assert!(!out.contains("World Map"), "{out}");
        assert!(!out.contains("DE"), "map content leaked: {out}");
    }
}

#[test]
fn map_status_bar_hides_scroll_hint_under_extra_private() {
    let app = test_app();
    let mut state = UiState {
        has_geoip: true,
        ..Default::default()
    };
    state.jump_to_tab(5);
    // Twenty countries overflow the legend at this height, so the status
    // bar offers the scroll hint while the map is visible.
    let connections: Vec<Connection> = (0..20)
        .map(|i| {
            let mut conn = local_tcp(51000 + i, "firefox");
            conn.geoip_info = Some(GeoIpInfo {
                country_code: Some(format!("C{i:02}")),
                ..Default::default()
            });
            conn
        })
        .collect();
    let out = render_app(&app, &mut state, &connections, None, 120, 12);
    assert!(out.contains("j/k"), "scroll hint missing: {out}");
    state.privacy = PrivacyMode::ExtraPrivate;
    let out = render_app(&app, &mut state, &connections, None, 120, 12);
    assert!(
        !out.contains("j/k"),
        "scroll hint leaked under Extra Private: {out}"
    );
}

#[test]
fn map_scroll_handlers_ignore_input_under_extra_private() {
    use crate::ui::Component;
    use crate::ui::tabs::map::MapTab;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};

    let app = test_app();
    let regions = ClickableRegions::default();
    let scroll = |modifiers| MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: 0,
        row: 0,
        modifiers,
    };
    let key = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);

    let mut state = UiState::default();
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    assert!(MapTab.handle_key(key, &mut ctx).is_some());
    assert!(
        MapTab
            .handle_mouse(scroll(KeyModifiers::NONE), &mut ctx)
            .is_some()
    );

    let mut state = UiState {
        privacy: PrivacyMode::ExtraPrivate,
        ..Default::default()
    };
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    assert!(MapTab.handle_key(key, &mut ctx).is_none());
    assert!(
        MapTab
            .handle_mouse(scroll(KeyModifiers::NONE), &mut ctx)
            .is_none()
    );
}

#[test]
fn sixth_tab_digit_jumps_to_map() {
    let app = test_app();
    let mut state = UiState {
        has_geoip: true,
        ..Default::default()
    };
    let regions = ClickableRegions::default();
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    let handled = dispatch_key(
        0,
        crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('6'),
            crossterm::event::KeyModifiers::NONE,
        ),
        &mut ctx,
    );
    assert!(handled.is_some());
    assert_eq!(ctx.ui_state.selected_tab, 5);

    // Without a GeoIP database the tab is not offered: '6' claims nothing
    // and the selection stays put.
    let app = test_app();
    let mut state = UiState::default();
    let mut ctx = test_support::empty_ctx(&app, &mut state, &regions);
    let handled = dispatch_key(
        0,
        crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('6'),
            crossterm::event::KeyModifiers::NONE,
        ),
        &mut ctx,
    );
    assert!(handled.is_none());
    assert_eq!(ctx.ui_state.selected_tab, 0);
}
