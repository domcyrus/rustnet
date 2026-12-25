//! Details tab: the full record for the selected connection (protocol
//! header, TCP analytics, traffic stats, and protocol-specific DPI
//! info. Also owns the DetailsBuilder / register_detail_clicks
//! helpers that build the label/value lines and the click-to-copy
//! registry.

use crate::accounts::format_user_group;
use anyhow::Result;
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};

/// The DPI application payload of `$conn` when it was classified as the
/// given `ApplicationProtocol` variant.
macro_rules! app_info {
    ($conn:expr, $variant:ident) => {
        $conn
            .dpi_info
            .as_ref()
            .and_then(|dpi| match &dpi.application {
                crate::network::types::ApplicationProtocol::$variant(info) => Some(info),
                _ => None,
            })
    };
}

use crate::network::dns::DnsResolver;
use crate::network::types::{
    AddrKind, Connection, MatchQuality, ProcessLineage, Protocol, ProtocolState, TcpAnalytics,
    WindowSample,
};
use crate::ui::{
    ClickAction, ClickableRegions, Component, ComponentContext, DetailsSection, Effect, GroupedRow,
    HandlerContext, NONE_PLACEHOLDER, RateUnit,
    connection_table::{
        SELECTION_BAR, build_header, cleanup_remaining, column_constraints, connection_row,
        preserve_trend_glyphs_on_selection, select_columns, stale_window,
    },
    dpi_color,
    format::{ellipsize_left, format_bytes, format_countdown, format_rate, format_rtt_compact},
    non_dpi_app_color, section_header, section_title, state_color, theme,
    try_handle_connection_nav,
    widgets::badge::{chip, pill},
    widgets::braille_graph,
};

/// Padded width for detail labels so values line up vertically.
/// Sized for the longest expected label ("Ver. Negotiations (V)" = 21 chars)
/// plus breathing room before the value column.
pub(in crate::ui) const DETAIL_LABEL_WIDTH: usize = 22;

/// Below this terminal width the Details info panes collapse back to a
/// single column. With label width 22 plus reasonable values, ~50 cells
/// per side is the readable floor.
const DETAILS_SPLIT_MIN_WIDTH: u16 = 100;

/// Dashboard traffic includes its heading and two statistic rows. Keep enough
/// plot rows to read the wave without letting it dominate a tall terminal.
const DASHBOARD_TRAFFIC_MIN_ROWS: u16 = 7;
const DASHBOARD_TRAFFIC_MAX_ROWS: u16 = 18;

/// Rows reserved for the Application card before the Transport Health card.
/// The current protocol decoders expose at most seven application fields. The
/// right pane trims the first separator, so twelve buffered rows leave eleven
/// visible rows and align Transport Health with Network Context on the left.
const APPLICATION_CARD_ROWS: usize = 12;

/// Rows reserved for the Transport Health card, including its blank separator
/// and heading. TCP fills all of them with the RTT rows and counters; the
/// shorter QUIC and generic-transport variants pad to the same height so
/// switching between connections of different protocols doesn't resize the
/// dashboard.
const TRANSPORT_CARD_ROWS: usize = 9;

/// Maximum event card height, including its separator, heading, and note.
const NETWORK_EVENT_CARD_MAX_ROWS: usize = 10;

/// Connection metadata and traffic, with section navigation on compact layouts.
pub(in crate::ui) struct DetailsTab;

impl Component for DetailsTab {
    fn draw(
        &mut self,
        f: &mut Frame,
        area: Rect,
        ctx: &ComponentContext<'_>,
        click_regions: &mut ClickableRegions,
    ) -> Result<()> {
        draw_connection_details(f, ctx, area, click_regions)
    }

    fn handle_key(&mut self, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> Option<Vec<Effect>> {
        if key.code == KeyCode::Char('w')
            && key.modifiers == KeyModifiers::NONE
            && (!ctx.ui_state.details_compact.get()
                || ctx.ui_state.details_section == DetailsSection::Traffic)
        {
            ctx.ui_state.graph_window = ctx.ui_state.graph_window.toggle();
            return Some(Vec::new());
        }
        // In grouped mode, flip through the grouped view's connection
        // sequence, skipping group headers, since a header has no record to
        // show on this tab. Falls through to the shared flat-list
        // helper when grouping is off (or the sequence is empty).
        if let Some(effects) = try_handle_grouped_details_nav(key, ctx) {
            return Some(effects);
        }
        // Connection navigation flips which record is shown; 'c'
        // copies its remote address. Shared with OverviewTab via
        // try_handle_connection_nav so both stay in lockstep.
        try_handle_connection_nav(key, ctx)
    }

    fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        ctx: &mut HandlerContext<'_>,
    ) -> Option<Vec<Effect>> {
        let code = match mouse.kind {
            MouseEventKind::ScrollUp => KeyCode::Up,
            MouseEventKind::ScrollDown => KeyCode::Down,
            _ => return None,
        };
        self.handle_key(KeyEvent::new(code, KeyModifiers::NONE), ctx)
    }
}

/// Builder for one Details pane: the rendered lines and the parallel
/// click-to-copy field entries, sharing a single label style. The two
/// vectors stay index-aligned so `register_detail_clicks` can map an
/// on-screen row back to its copyable value.
struct DetailsBuilder<'a> {
    lines: Vec<Line<'a>>,
    fields: Vec<Option<(String, String)>>,
    label_style: Style,
    hide_values: bool,
}

impl<'a> DetailsBuilder<'a> {
    fn new(label_style: Style) -> Self {
        Self {
            lines: Vec::new(),
            fields: Vec::new(),
            label_style,
            hide_values: false,
        }
    }

    /// Number of rows pushed so far; anchors section ranges and padding.
    fn rows(&self) -> usize {
        self.lines.len()
    }

    /// Push a line with no click-to-copy target (custom headings, blank
    /// separators).
    fn plain_line(&mut self, line: Line<'a>) {
        self.lines.push(line);
        self.fields.push(None);
    }

    fn field(&mut self, label: &str, value: String) {
        self.field_styled(label, value, Style::default());
    }

    fn health_count(&mut self, label: &str, count: Option<u64>, color: Color) {
        self.field_styled_opt(
            label,
            count.map(|n| n.to_string()),
            super::count_style(count.unwrap_or(0), color),
        );
    }

    /// Push a label-value line with a custom-styled value span.
    fn field_styled(&mut self, label: &str, value: String, value_style: Style) {
        self.field_with_copy(label, value.clone(), value, value_style);
    }

    /// [`Self::field`] rendering an absent value as [`NONE_PLACEHOLDER`].
    fn field_opt(&mut self, label: &str, value: Option<String>) {
        self.field_styled_opt(label, value, Style::default());
    }

    /// [`Self::field_styled`] rendering an absent value as
    /// [`NONE_PLACEHOLDER`].
    fn field_styled_opt(&mut self, label: &str, value: Option<String>, value_style: Style) {
        self.field_styled(
            label,
            value.unwrap_or_else(|| NONE_PLACEHOLDER.to_string()),
            value_style,
        );
    }

    /// [`Self::field_with_copy`] over an optional `(display, copy)` pair,
    /// rendering an absent value as [`NONE_PLACEHOLDER`].
    fn field_with_copy_opt(
        &mut self,
        label: &str,
        value: Option<(String, String)>,
        value_style: Style,
    ) {
        match value {
            Some((display, copy)) => self.field_with_copy(label, display, copy, value_style),
            None => self.field_styled_opt(label, None, value_style),
        }
    }

    /// Push a label-value line whose rendered value differs from what
    /// click-to-copy yields (a shortened path, say).
    fn field_with_copy(&mut self, label: &str, display: String, copy: String, value_style: Style) {
        let (display, copy) = if self.hide_values {
            (NONE_PLACEHOLDER.to_owned(), None)
        } else {
            (display, Some((label.to_owned(), copy)))
        };
        self.lines.push(Line::from(vec![
            Span::styled(
                format!("{:<width$}", label, width = DETAIL_LABEL_WIDTH),
                self.label_style,
            ),
            Span::styled(display, value_style),
        ]));
        self.fields.push(copy);
    }

    /// Push an RTT field with the value colored by latency
    /// (`theme::rtt_color`), or the "-" placeholder when unmeasured.
    fn rtt_field(&mut self, label: &str, rtt: Option<std::time::Duration>) {
        if let Some(rtt) = rtt {
            let rtt_ms = rtt.as_secs_f64() * 1000.0;
            self.field_styled(
                label,
                format!("{:.1}ms", rtt_ms),
                theme::fg(theme::rtt_color(rtt_ms)),
            );
        } else {
            self.field(label, NONE_PLACEHOLDER.to_string());
        }
    }

    /// Push a muted explanatory line into a card. Unlike a field row this
    /// carries no label/value pair, so it registers no click-to-copy target.
    fn note(&mut self, note: &'a str) {
        self.plain_line(Line::from(Span::styled(note, theme::fg(theme::muted()))));
    }

    /// Push a bold section heading, used to group fields under a common label
    /// (e.g. "Geolocation", "Application: HTTPS"). Headings carry no
    /// click-to-copy target.
    fn section(&mut self, title: impl Into<String>) {
        self.section_styled(title, theme::bold_fg(theme::heading()));
    }

    /// Variant of [`Self::section`] that lets the caller pick the heading
    /// style. Used by the Application section so its title takes the
    /// protocol's own color (HTTPS green, QUIC cyan, etc.) and visually links
    /// to the matching Application cell in the Overview table.
    fn section_styled(&mut self, title: impl Into<String>, style: Style) {
        self.plain_line(Line::from(""));
        self.plain_line(Line::from(Span::styled(title.into(), style)));
    }

    /// Pad a detail section to a stable height. Padding rows deliberately
    /// have no click target and render as whitespace in the borderless card
    /// layout.
    fn pad_section(&mut self, section_start: usize, target_rows: usize) {
        let missing = target_rows.saturating_sub(self.rows().saturating_sub(section_start));
        for _ in 0..missing {
            self.plain_line(Line::from(""));
        }
    }
}

/// Shown when a window was observed but its scale never was.
const UNSCALED_WINDOW: &str = "unknown (no handshake)";

/// Advertised receive windows, rendered as the pair they are: `↓` is the
/// window this host advertised, which bounds inbound data, and `↑` the one
/// the remote advertised, which bounds outbound data. The arrows match the
/// RX/TX ones used for rates. A single last-segment value would instead flip
/// between the two ends' windows on every packet.
///
/// The scale shift is announced only in the handshake (RFC 7323), so on a
/// connection rustnet joined mid-stream the 16-bit header field stands for
/// anything up to 16384 times itself. That is not a size anyone can act on,
/// so it is reported as unknown rather than printed as a number.
fn format_window_sizes(counters: Option<&TcpAnalytics>) -> String {
    let Some(counters) = counters else {
        return NONE_PLACEHOLDER.to_string();
    };
    let side = |sample: Option<WindowSample>| {
        sample
            .filter(|sample| sample.scale_known)
            .map(|sample| format_bytes(sample.bytes()))
    };
    match (
        side(counters.last_window_out),
        side(counters.last_window_in),
    ) {
        // Nothing sizeable in either direction: one line saying so reads
        // better than a pair of placeholders. Which of the two it is still
        // matters: nothing observed at all, or observed but unscalable.
        (None, None) => {
            if counters.last_window_out.is_none() && counters.last_window_in.is_none() {
                NONE_PLACEHOLDER.to_string()
            } else {
                UNSCALED_WINDOW.to_string()
            }
        }
        (out, inbound) => format!(
            "↓ {} · ↑ {}",
            out.as_deref().unwrap_or("unknown"),
            inbound.as_deref().unwrap_or("unknown")
        ),
    }
}

fn request_health_fields(details: &mut DetailsBuilder<'_>, conn: &Connection) {
    let health = &conn.protocol_health;
    details.health_count(
        "Request Retries (R)",
        health
            .request_observed
            .then_some(health.request_retry_count),
        theme::warn(),
    );
    details.health_count(
        "Request Timeouts (T)",
        health
            .request_observed
            .then_some(health.request_timeout_count),
        theme::err(),
    );
}

fn network_event_fields(
    details: &mut DetailsBuilder<'_>,
    conn: &Connection,
    privacy: crate::ui::PrivacyMode,
) {
    if let Some(events) = &conn.network_events {
        details.section("Observed Network Events");
        if events.tcp_resets.sent != 0 || events.tcp_resets.received != 0 {
            details.field(
                "TCP Resets",
                format!(
                    "Sent {} · Received {}",
                    events.tcp_resets.sent, events.tcp_resets.received
                ),
            );
        }
        if events.llmnr_refusals > 0 {
            details.field("LLMNR", "Connection refused".to_string());
        }
        if let Some(last) = events.latest_icmp {
            details.field(
                "ICMP Errors",
                format!(
                    "Sent {} · Received {}",
                    events.icmp_errors.sent, events.icmp_errors.received
                ),
            );
            details.field_styled(
                "Latest Error",
                last.error.kind.to_string(),
                theme::fg(theme::warn()),
            );
            details.field(
                "Type / Code",
                format!(
                    "{} {} / {}",
                    if last.error.ipv6 { "ICMPv6" } else { "ICMPv4" },
                    last.error.message_type,
                    last.error.code
                ),
            );
            details.field("Reported By", privacy.ip(last.error.reporter));
            details.field(
                "Observed",
                format!(
                    "{} · {}",
                    if last.outgoing { "sent" } else { "received" },
                    format_age(last.observed_at.elapsed().unwrap_or_default())
                ),
            );
            if let Some(mtu) = last.error.mtu {
                details.field("Advertised MTU", mtu.to_string());
            }
            if matches!(conn.protocol, Protocol::Tcp | Protocol::Udp) {
                details.note("ICMP matched by quoted endpoints (best effort)");
            }
        }
    }
}

/// Shorten an executable path for a one-row display slot.
///
/// Detail rows are clipped at the pane edge, which for a long path cuts off
/// the basename, its most informative part. Instead drop components from the
/// middle: the leading components say where the binary lives (`/tmp`,
/// `~/Downloads`, `/usr/bin`), the basename says what it is, and both
/// survive. A leading `$HOME` renders as `~`. Display-only; the caller keeps
/// the full path in the click-to-copy field.
fn shorten_executable_path(
    path: &std::path::Path,
    home: Option<&std::path::Path>,
    max_width: usize,
) -> String {
    let display = match home {
        // A root or empty home would swallow every absolute path; both are
        // exactly the homes without a parent.
        Some(home) if home.parent().is_some() => match path.strip_prefix(home) {
            Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        },
        _ => path.display().to_string(),
    };
    fit_path_middle(&display, max_width)
}

/// Compact elapsed-time display: "5s ago", "3m ago", "2h ago".
fn format_age(elapsed: std::time::Duration) -> String {
    let s = elapsed.as_secs();
    if s < 60 {
        format!("{}s ago", s)
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

fn process_tree_value(lineage: &ProcessLineage, owner_name: &str, max_width: usize) -> String {
    let mut names: Vec<&str> = lineage
        .ancestors
        .iter()
        .map(|ancestor| ancestor.name.as_str())
        .collect();
    names.push(owner_name);

    let render = |start: usize, truncated: bool| {
        let chain = names[start..].join(" > ");
        if truncated {
            format!("… > {chain}")
        } else {
            chain
        }
    };

    let full = render(0, lineage.truncated);
    if crate::ui::format::cell_width(&full) <= max_width {
        return full;
    }

    for start in 1..names.len() {
        let candidate = render(start, true);
        if crate::ui::format::cell_width(&candidate) <= max_width {
            return candidate;
        }
    }

    if crate::ui::format::cell_width(owner_name) <= max_width {
        return owner_name.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    crate::ui::format::truncate_with_ellipsis(owner_name, max_width)
}

/// Rendered width of a span run, in terminal cells.
fn span_cells(spans: &[Span<'_>]) -> usize {
    spans.iter().map(Span::width).sum()
}

/// Drop header-band badges right to left until they fit `room` cells,
/// counting the separating space each one is rendered with. The state
/// pill is the last to go, but it goes too: `room` already reserves the
/// trailing hints, so a pill kept past the edge would push them out of
/// the band instead of being dropped itself.
fn fit_badges(mut badges: Vec<Vec<Span<'static>>>, room: usize) -> Vec<Vec<Span<'static>>> {
    let row_cells = |badges: &[Vec<Span<'static>>]| {
        badges
            .iter()
            .map(|badge| span_cells(badge) + 1)
            .sum::<usize>()
    };
    while !badges.is_empty() && row_cells(&badges) > room {
        badges.pop();
    }
    badges
}

/// Component-aware middle ellipsis: `/nix/store/…/bin/hello`.
fn fit_path_middle(display: &str, max_width: usize) -> String {
    let width = crate::ui::format::cell_width;
    if width(display) <= max_width {
        return display.to_string();
    }

    let root = if display.starts_with('/') { "/" } else { "" };
    let components: Vec<&str> = display.split('/').filter(|c| !c.is_empty()).collect();

    let candidate = |head: usize, tail: usize| -> String {
        let mut out = String::from(root);
        for component in &components[..head] {
            out.push_str(component);
            out.push('/');
        }
        out.push('…');
        for component in &components[components.len() - tail..] {
            out.push('/');
            out.push_str(component);
        }
        out
    };

    if components.is_empty() || width(&candidate(0, 1)) > max_width {
        // Not even `…/basename` fits; keep the end of the string, which at
        // least ends in the basename.
        return ellipsize_left(display, max_width);
    }

    // Grow greedily from both ends, leading components first: where the
    // binary lives outranks which intermediate directories it sits under.
    // At least one component must stay elided, or the ellipsis would lie.
    let (mut head, mut tail) = (0, 1);
    while head + tail + 1 < components.len() {
        if width(&candidate(head + 1, tail)) <= max_width {
            head += 1;
        } else if width(&candidate(head, tail + 1)) <= max_width {
            tail += 1;
        } else {
            break;
        }
    }
    candidate(head, tail)
}

/// Format a QUIC idle timeout, as advertised in the peer's transport
/// parameters. Values are whole seconds in practice (30s, 120s), so only sub-
/// second timeouts fall back to milliseconds.
fn format_idle_timeout(timeout: std::time::Duration) -> String {
    if timeout.as_secs() > 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

/// Format a QUIC CONNECTION_CLOSE frame. Frame type 0x1d carries an
/// application-level error code (an HTTP/3 code, say), anything else is a
/// transport-level one, and the two number spaces are unrelated, so the
/// origin has to be shown alongside the code (RFC 9000 §19.19).
fn format_quic_close(close: &crate::network::types::QuicCloseInfo) -> String {
    let origin = if close.frame_type == 0x1d {
        "application"
    } else {
        "transport"
    };
    format!("{} 0x{:x}", origin, close.error_code)
}

/// Endpoint address with a broadcast/multicast annotation when the address
/// is a group or broadcast destination rather than an actual host.
fn annotated_addr(addr: std::net::SocketAddr, kind: AddrKind) -> String {
    match kind {
        AddrKind::Broadcast => format!("{addr} (broadcast)"),
        AddrKind::Multicast => format!("{addr} (multicast)"),
        AddrKind::Unicast => addr.to_string(),
    }
}

/// Remote address annotated like `annotated_addr`, plus a gateway marker when
/// the endpoint is the host's default gateway (router).
fn annotated_remote_addr(addr: std::net::SocketAddr, kind: AddrKind, is_gateway: bool) -> String {
    if is_gateway && kind == AddrKind::Unicast {
        return format!("{addr} (gateway)");
    }
    annotated_addr(addr, kind)
}

/// Scope of the remote endpoint. `bogon::classify` is stateless and cannot
/// recognize subnet-directed broadcasts (it would report the private range),
/// so the connection's parser-derived kind overrides it.
fn remote_scope(conn: &Connection) -> crate::network::bogon::Scope {
    if conn.remote_addr_kind == AddrKind::Broadcast {
        crate::network::bogon::Scope::Broadcast
    } else {
        crate::network::bogon::classify(conn.remote_addr.ip())
    }
}

/// True when a line is empty (used to trim leading separator on the right pane).
fn line_is_blank(line: &Line<'_>) -> bool {
    line.spans.iter().all(|s| s.content.is_empty())
}

/// Register one click-to-copy region per non-empty field row in a Details
/// pane. `inner` is the pane's *content* rect (the panes are borderless,
/// so callers pass the area the text actually renders into). Paginated
/// sections pass only the visible page's fields.
/// `skip_placeholder_values` mirrors the existing connection-info
/// behavior of skipping NONE_PLACEHOLDER / empty values.
fn register_detail_clicks(
    click_regions: &mut ClickableRegions,
    inner: Rect,
    fields: &[Option<(String, String)>],
    skip_placeholder_values: bool,
) {
    for (line_idx, entry) in fields.iter().enumerate() {
        if let Some((label, value)) = entry {
            if skip_placeholder_values && (value == NONE_PLACEHOLDER || value.is_empty()) {
                continue;
            }
            let row_y = inner.y + line_idx as u16;
            if row_y >= inner.y + inner.height {
                break;
            }
            let line_rect = Rect::new(inner.x, row_y, inner.width, 1);
            click_regions.register(
                line_rect,
                ClickAction::CopyField {
                    label: label.clone(),
                    value: value.clone(),
                },
            );
        }
    }
}

/// Height of the continuity strip: column header (1) + header margin (1)
/// + up to [`STRIP_ROWS`] connection rows + a blank separator row.
const STRIP_HEIGHT: u16 = 6;
/// Number of neighbor rows shown in the continuity strip.
const STRIP_ROWS: usize = 3;

/// Connection-row navigation for grouped mode: walks the grouped
/// view's connection sequence directly, skipping group headers. The
/// shared `try_handle_connection_nav` helper moves row-by-row through
/// `grouped_rows`, which is right for Overview but would land on
/// headers here. Claims only the navigation keys; everything else
/// (e.g. 'c' copy) returns `None` for the caller to handle.
fn try_handle_grouped_details_nav(
    key: KeyEvent,
    ctx: &mut HandlerContext<'_>,
) -> Option<Vec<Effect>> {
    if !ctx.ui_state.grouping_enabled {
        return None;
    }
    let rows = ctx.grouped_rows?;
    // Indices of the Connection rows within grouped_rows, in display
    // order (children of collapsed groups are absent, matching the
    // Overview screen the user navigated from).
    let indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(idx, row)| matches!(row, GroupedRow::Connection { .. }).then_some(idx))
        .collect();
    if indices.is_empty() {
        return None;
    }

    let current = ctx.ui_state.selected_connection_key.as_deref().and_then(|key| {
        indices.iter().position(|&idx| {
            matches!(&rows[idx], GroupedRow::Connection { connection, .. } if connection.key() == key)
        })
    });

    let len = indices.len();
    let page = ctx.ui_state.visible_rows.max(1);
    let target = match (key.code, key.modifiers) {
        (KeyCode::Up, _) | (KeyCode::Char('k'), _) => match current {
            Some(0) | None => len - 1, // wrap to bottom
            Some(pos) => pos - 1,
        },
        (KeyCode::Down, _) | (KeyCode::Char('j'), _) => match current {
            Some(pos) if pos + 1 < len => pos + 1,
            _ => 0, // wrap to top
        },
        (KeyCode::PageUp, _) | (KeyCode::Char('b'), KeyModifiers::CONTROL) => {
            current.unwrap_or(0).saturating_sub(page)
        }
        (KeyCode::PageDown, _) | (KeyCode::Char('f'), KeyModifiers::CONTROL) => {
            (current.unwrap_or(0) + page).min(len - 1)
        }
        (KeyCode::Char('g'), KeyModifiers::NONE) => 0,
        (KeyCode::Char('G'), _) | (KeyCode::Char('g'), KeyModifiers::SHIFT) => len - 1,
        _ => return None,
    };
    ctx.ui_state
        .set_selected_grouped_by_index(rows, indices[target]);
    Some(Vec::new())
}

/// Mini connection table at the top of Details: the selected row plus
/// its neighbors, rendered with the exact same columns and styling as
/// the Overview table. This is what makes Details read as a zoom into
/// the list (j/k flips through neighbors without leaving the tab;
/// clicking a strip row selects it). The neighbors come from whatever
/// j/k navigates here: the grouped view's connection sequence when
/// grouping is on, the flat list otherwise.
fn draw_connection_strip(
    f: &mut Frame,
    ctx: &ComponentContext<'_>,
    area: Rect,
    dns_resolver: Option<&DnsResolver>,
    show_location: bool,
    click_regions: &mut ClickableRegions,
) {
    let ui_state = ctx.ui_state;
    let connections = ctx.connections;

    // Grouped mode: window over the grouped connection sequence. Falls
    // back to the flat list when the selection isn't in the sequence
    // (e.g. its group is collapsed).
    let grouped: Option<(Vec<&Connection>, usize)> = if ui_state.grouping_enabled {
        ctx.grouped_rows.and_then(|rows| {
            let sequence: Vec<&Connection> = rows
                .iter()
                .filter_map(|row| match row {
                    GroupedRow::Connection { connection, .. } => Some(*connection),
                    GroupedRow::Group { .. } => None,
                })
                .collect();
            let selected = ui_state
                .selected_connection_key
                .as_deref()
                .and_then(|key| sequence.iter().position(|c| c.key() == key))?;
            Some((sequence, selected))
        })
    } else {
        None
    };
    let (sequence, selected) = grouped.unwrap_or_else(|| {
        (
            connections.iter().collect(),
            ui_state.get_selected_index(connections).unwrap_or(0),
        )
    });

    let len = sequence.len();
    let window_size = STRIP_ROWS.min(len);
    // Center the selection where possible, clamped at the list edges.
    let start = selected
        .saturating_sub(1)
        .min(len.saturating_sub(window_size));
    let window = &sequence[start..start + window_size];

    let columns = select_columns(area.width, show_location);
    let widths = column_constraints(&columns);
    let header = build_header(&columns, ui_state);

    let rows: Vec<ratatui::widgets::Row> = window
        .iter()
        .enumerate()
        .map(|(i, conn)| {
            connection_row(
                conn,
                &columns,
                ui_state,
                dns_resolver,
                None,
                start + i == selected,
            )
        })
        .collect();

    let mut state = ratatui::widgets::TableState::default();
    state.select(Some(selected - start));

    let table = ratatui::widgets::Table::new(rows, &widths)
        .header(header)
        .row_highlight_style(theme::row_highlight())
        .highlight_symbol(Line::styled(SELECTION_BAR, theme::fg(theme::accent())));
    f.render_stateful_widget(table, area, &mut state);
    preserve_trend_glyphs_on_selection(f, area, &columns, &state);

    let header_height = 2_u16; // column header (1) + bottom margin (1)
    for (i, conn) in window.iter().enumerate() {
        let row_y = area.y + header_height + i as u16;
        if row_y >= area.y + area.height {
            break;
        }
        click_regions.register(
            Rect::new(area.x, row_y, area.width, 1),
            ClickAction::SelectConnectionKey(conn.key()),
        );
    }
}

pub(in crate::ui) fn sectioned_layout(area: Rect, conn: Option<&Connection>) -> bool {
    // Connection (11), Network (9), and Attribution (8) have fixed rows.
    // Optional identity cards add a separator, heading, and their fields.
    let mut metadata_rows = 28;
    if conn.is_some_and(|conn| conn.process_exit_status.is_some()) {
        metadata_rows += 1;
    }
    if conn.is_some_and(|conn| conn.container_info.is_some()) {
        metadata_rows += 6;
    }
    #[cfg(feature = "kubernetes")]
    if conn.is_some_and(|conn| conn.k8s_info.is_some()) {
        metadata_rows += 7;
    }
    // The optional event card extends the right column. Reserve its maximum
    // ten rows so it and the traffic plots remain reachable on small screens.
    if conn.is_some_and(|conn| conn.network_events.is_some()) {
        metadata_rows = metadata_rows.max(
            (APPLICATION_CARD_ROWS + TRANSPORT_CARD_ROWS + NETWORK_EVENT_CARD_MAX_ROWS - 1) as u16,
        );
    }
    let dashboard_rows = STRIP_HEIGHT + 1 + metadata_rows + 1 + DASHBOARD_TRAFFIC_MIN_ROWS;
    area.width < DETAILS_SPLIT_MIN_WIDTH || area.height < dashboard_rows
}

fn traffic_details(conn: &Connection, rate_unit: RateUnit) -> DetailsBuilder<'static> {
    let mut traffic = DetailsBuilder::new(theme::fg(theme::label()));
    let rx = theme::fg(theme::rx());
    let tx = theme::fg(theme::tx());
    for (label, value, style) in [
        ("Bytes Sent", format_bytes(conn.bytes_sent), tx),
        ("Bytes Received", format_bytes(conn.bytes_received), rx),
        ("Packets Sent", conn.packets_sent.to_string(), tx),
        ("Packets Received", conn.packets_received.to_string(), rx),
        (
            "Smoothed Avg (In)",
            if conn.is_historic {
                "n/a".to_string()
            } else {
                format_rate(conn.current_incoming_rate_bps, rate_unit).into_owned()
            },
            rx,
        ),
        (
            "Smoothed Avg (Out)",
            if conn.is_historic {
                "n/a".to_string()
            } else {
                format_rate(conn.current_outgoing_rate_bps, rate_unit).into_owned()
            },
            tx,
        ),
    ] {
        traffic.field_styled(label, value, style);
    }
    traffic
}

fn detail_section<'a>(
    details: &DetailsBuilder<'a>,
    range: std::ops::Range<usize>,
) -> DetailsBuilder<'a> {
    let mut section = DetailsBuilder {
        lines: details.lines[range.clone()].to_vec(),
        fields: details.fields[range].to_vec(),
        label_style: details.label_style,
        hide_values: details.hide_values,
    };
    while section.lines.last().is_some_and(line_is_blank) {
        section.lines.pop();
        section.fields.pop();
    }
    while section.lines.first().is_some_and(line_is_blank) {
        section.lines.remove(0);
        section.fields.remove(0);
    }
    section
}

fn draw_detail_section(
    f: &mut Frame,
    area: Rect,
    mut details: DetailsBuilder<'_>,
    state: &crate::ui::UiState,
    skip_placeholder_values: bool,
    click_regions: &mut ClickableRegions,
) {
    let mut heading = details.lines.remove(0);
    details.fields.remove(0);
    let rows = usize::from(area.height.saturating_sub(1).max(1));
    let pages = details.lines.len().div_ceil(rows).max(1);
    let page = state.details_page.get().min(pages - 1);
    state.details_page_count.set(pages);
    state.details_page.set(page);
    if pages > 1 {
        heading.spans.push(Span::styled(
            format!(" · page {}/{}", page + 1, pages),
            theme::fg(theme::muted()),
        ));
    }
    let inner = section_header(f, area, heading);
    let offset = page * rows;
    let lines = details
        .lines
        .into_iter()
        .skip(offset)
        .take(rows)
        .collect::<Vec<_>>();
    f.render_widget(Paragraph::new(lines), inner);
    register_detail_clicks(
        click_regions,
        inner,
        &details.fields[offset..details.fields.len().min(offset + rows)],
        skip_placeholder_values,
    );
}

pub(in crate::ui) fn draw_connection_details(
    f: &mut Frame,
    ctx: &ComponentContext<'_>,
    area: Rect,
    click_regions: &mut ClickableRegions,
) -> Result<()> {
    let ui_state = ctx.ui_state;
    let connections = ctx.connections;
    let resolver = ctx.app.get_dns_resolver();
    let dns_resolver = resolver.as_deref();
    let (has_country_db, _has_asn_db, _has_city_db) = ctx.app.get_geoip_status();

    if connections.is_empty() {
        ui_state.details_page.set(0);
        ui_state.details_page_count.set(1);
        return Ok(());
    }

    let conn_idx = ui_state.get_selected_index(connections).unwrap_or(0);
    let conn = &connections[conn_idx];
    let privacy = ui_state.privacy;

    // Keep the continuity strip and information cards at the top, with a
    // bounded Traffic section anchored above the footer on the dashboard.
    let compact = ui_state.details_compact.get();
    let show_strip = area.width >= DETAILS_SPLIT_MIN_WIDTH && area.height >= 24;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(if show_strip { STRIP_HEIGHT } else { 0 }),
            Constraint::Min(0),
        ])
        .split(area);

    let strip_area = Rect::new(
        chunks[0].x,
        chunks[0].y,
        chunks[0].width,
        chunks[0].height.saturating_sub(1), // trailing blank separator row
    );
    if show_strip {
        draw_connection_strip(
            f,
            ctx,
            strip_area,
            dns_resolver,
            has_country_db,
            click_regions,
        );
    }
    let body = chunks[1];

    // The Executable row shortens its path to the value column, so the pane
    // width must be known while the lines are built. Mirrors the layout
    // derivation further down: outer gutter and the
    // two-column split with its spacing.
    let info_width = body.width;
    let pane_width = if !compact && info_width >= DETAILS_SPLIT_MIN_WIDTH {
        info_width.saturating_sub(4) / 2
    } else {
        info_width.saturating_sub(2)
    };
    let value_width = (pane_width as usize).saturating_sub(DETAIL_LABEL_WIDTH);

    // All sections share a single label_style (muted gray); visual grouping comes
    // from the bold section headings inserted by DetailsBuilder::section.
    let label_style = theme::fg(theme::label());
    let mut details = DetailsBuilder::new(label_style);
    // Index ranges in the details builder that should move to the
    // right pane when the layout splits horizontally (Application fields and
    // Transport Health). Pushed in source order; drained in reverse later.
    let mut right_ranges: Vec<std::ops::Range<usize>> = Vec::new();

    // Unlike regular sections, the first card starts without a blank separator.
    // Together with the fixed nine-row Network Context card below this gives
    // the left dashboard column a 22-row footprint for every protocol, ARP
    // included, so the cards below never move.
    details.plain_line(Line::from(Span::styled(
        "Connection",
        theme::bold_fg(theme::heading()),
    )));

    details.field("Protocol", conn.protocol.to_string());
    if conn.is_historic {
        let closed_display = if let Some(closed_at) = conn.closed_at {
            format!(
                "Closed ({})",
                format_age(closed_at.elapsed().unwrap_or_default())
            )
        } else {
            "Closed".to_string()
        };
        details.field_styled("Status", closed_display, theme::fg(theme::muted()));
    } else {
        // Mirror the historic Status line for active connections so the
        // user can see how recently traffic moved on this connection.
        // Once the row enters its staleness window the line also counts
        // down to cleanup and takes the Overview countdown's yellow-to-red
        // glow, so the cue is consistent across views.
        let age = format_age(conn.last_activity.elapsed().unwrap_or_default());
        let fade = stale_window(conn);
        let active_display = match fade {
            Some(_) => format!(
                "Active (last seen {age}, cleanup in {})",
                format_countdown(cleanup_remaining(conn))
            ),
            None => format!("Active (last seen {age})"),
        };
        let active_style = match fade {
            Some(fade) => theme::countdown_style(fade),
            None => theme::fg(theme::ok()),
        };
        details.field_styled("Status", active_display, active_style);
    }
    details.field_styled(
        "Local Address",
        if privacy.active() {
            privacy.endpoint(conn.local_addr)
        } else {
            annotated_addr(conn.local_addr, conn.local_addr_kind)
        },
        theme::fg(theme::field_local_addr()),
    );
    details.field_styled(
        "Remote Address",
        if privacy.active() {
            privacy.endpoint(conn.remote_addr)
        } else {
            annotated_remote_addr(
                conn.remote_addr,
                conn.remote_addr_kind,
                conn.remote_is_gateway,
            )
        },
        theme::fg(theme::field_remote_addr()),
    );
    details.field_styled(
        "Scope",
        remote_scope(conn).label().to_string(),
        theme::fg(theme::field_remote_addr()),
    );
    details.field_styled(
        "State",
        privacy.state(conn).into_owned(),
        theme::fg(state_color(conn)),
    );
    details.field_styled_opt(
        "Process",
        conn.process_name
            .as_deref()
            .map(|name| privacy.process(name).into_owned()),
        theme::fg(theme::field_process()),
    );
    details.field_opt(
        "PID",
        conn.pid.filter(|_| !privacy.extra()).map(|p| p.to_string()),
    );
    details.field_styled_opt(
        "Service",
        conn.service_name.clone(),
        theme::fg(theme::field_service()),
    );
    details.field_opt(
        "Observed VLANs",
        (!privacy.extra() && !conn.observed_vlan_ids.is_empty()).then(|| {
            conn.observed_vlan_ids
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }),
    );

    // Network enrichment is a fixed card. Fields remain in the same rows even
    // while asynchronous DNS and GeoIP data arrives, which prevents the lower
    // dashboard and traffic section from jumping during connection navigation.
    // Skip ARP (DNS lookups generate ARP traffic) and broadcast/multicast
    // endpoints (including subnet-directed broadcasts).
    let (local_hostname, remote_hostname) = dns_resolver
        .filter(|_| !privacy.active() && conn.protocol != Protocol::Arp)
        .map(|resolver| {
            (
                (conn.local_addr_kind == AddrKind::Unicast)
                    .then(|| resolver.get_hostname(&conn.local_addr.ip()))
                    .flatten(),
                (conn.remote_addr_kind == AddrKind::Unicast)
                    .then(|| resolver.get_hostname(&conn.remote_addr.ip()))
                    .flatten(),
            )
        })
        .unwrap_or((None, None));

    // MAC + vendor from the neighbor cache (learned from ARP and NDP).
    // Present only for on-link addresses that appeared in such an exchange,
    // so a public remote can never show the router's identity.
    let (local_mac, remote_mac) = if privacy.active() {
        (None, None)
    } else {
        (
            ctx.app.lookup_neighbor(conn.local_addr.ip()),
            ctx.app.lookup_neighbor(conn.remote_addr.ip()),
        )
    };
    let format_mac = |entry: crate::network::neighbors::NeighborEntry| {
        if let Some(vendor) = entry.vendor {
            format!("{} ({})", entry.mac, vendor)
        } else if crate::network::oui::is_locally_administered(&entry.mac) {
            format!("{} (locally administered)", entry.mac)
        } else {
            entry.mac
        }
    };

    let country = conn
        .geoip_info
        .as_ref()
        .and_then(|geoip| {
            geoip.country_name.as_ref().map(|name| {
                geoip
                    .country_code
                    .as_ref()
                    .map(|cc| format!("{} ({})", name, cc))
                    .unwrap_or_else(|| name.clone())
            })
        })
        .or_else(|| {
            conn.geoip_info
                .as_ref()
                .and_then(|geoip| geoip.country_code.clone())
        });
    let city = conn
        .geoip_info
        .as_ref()
        .and_then(|geoip| geoip.city.clone());
    let asn = conn.geoip_info.as_ref().and_then(|geoip| {
        geoip.asn.map(|asn| {
            geoip
                .as_org
                .as_ref()
                .map(|org| format!("AS{} ({})", asn, org))
                .unwrap_or_else(|| format!("AS{}", asn))
        })
    });

    let network_start = details.rows();
    details.section("Network Context");
    details.field_styled_opt(
        "Local Hostname",
        local_hostname,
        theme::fg(theme::field_local_addr()),
    );
    // MAC rows always render, with a placeholder when
    // unresolved, so the cards below keep static positions while navigating,
    // for every protocol including ARP. Section pages keep all rows reachable
    // on short terminals.
    details.field_styled_opt(
        "Local MAC",
        local_mac.map(format_mac),
        theme::fg(theme::field_local_addr()),
    );
    details.field_styled_opt(
        "Remote Hostname",
        remote_hostname,
        theme::fg(theme::field_remote_addr()),
    );
    details.field_styled_opt(
        "Remote MAC",
        remote_mac.map(format_mac),
        theme::fg(theme::field_remote_addr()),
    );
    let location_value_style = theme::fg(theme::field_location());
    details.field_styled_opt(
        "Country",
        country.filter(|_| !privacy.extra()),
        location_value_style,
    );
    details.field_styled_opt(
        "City",
        city.filter(|_| !privacy.extra()),
        location_value_style,
    );
    details.field_styled_opt(
        "ASN",
        asn.filter(|_| !privacy.extra()),
        location_value_style,
    );

    // Richer process attribution. Every row renders with a placeholder when
    // the platform's lookup could not resolve it, so the cards below keep
    // static positions while navigating. ARP has no owning process and shows
    // all placeholders, which keeps Traffic Statistics from jumping when the
    // selection moves between an ARP entry and its neighbors in the list.
    // The Kubernetes block below stays conditional: being a k8s workload is
    // a class distinction, not missing data.
    let process_value_style = theme::fg(theme::field_process());
    let attribution_start = details.rows();
    details.hide_values = privacy.extra();
    details.section("Attribution");

    details.field_styled_opt(
        "PID",
        conn.pid.map(|pid| pid.to_string()),
        process_value_style,
    );
    details.field_styled_opt(
        "PPID",
        conn.process_ppid.map(|ppid| ppid.to_string()),
        process_value_style,
    );
    let process_tree = conn
        .process_lineage
        .as_ref()
        .zip(conn.process_name.as_deref())
        .map(|(lineage, owner_name)| {
            (
                process_tree_value(lineage, owner_name, value_width),
                process_tree_value(lineage, owner_name, usize::MAX),
            )
        });
    details.field_with_copy_opt("Process Tree", process_tree, process_value_style);
    let executable = conn.executable.as_ref().map(|executable| {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        (
            shorten_executable_path(executable, home.as_deref(), value_width),
            executable.display().to_string(),
        )
    });
    details.field_with_copy_opt("Executable", executable, process_value_style);
    details.field_opt(
        "User",
        conn.process_uid
            .map(|uid| format_user_group(uid, conn.process_gid)),
    );
    // A relaxed match is a plausible owner, not a proven one, so it
    // reads as a warning rather than as confirmed fact.
    let quality_color = match conn.attribution_quality {
        Some(quality) if quality.is_exact() => theme::ok(),
        Some(MatchQuality::Unspecified) | None => theme::muted(),
        Some(_) => theme::warn(),
    };
    details.field_styled_opt(
        "Match",
        conn.attribution_quality.map(|quality| quality.to_string()),
        theme::fg(quality_color),
    );

    if let Some(status) = conn.process_exit_status {
        details.field("Exit Cleanup", status.to_string());
    }

    if let Some(container) = &conn.container_info {
        details.section("Container");
        details.field_styled(
            "Runtime",
            container.runtime.to_string(),
            process_value_style,
        );
        details.field_styled_opt("Name", container.name.clone(), process_value_style);
        details.field_styled("Container ID", container.id.clone(), process_value_style);
        details.field_opt("Cgroup", container.cgroup_path.clone());
    }

    // Kubernetes attribution (pod / container) when the owning process is in
    // a kubepods cgroup. The card's presence is the class distinction (being
    // a k8s workload); once present, every row renders with a placeholder
    // when unresolved, so the cards below keep static positions while the
    // enrichment thread fills fields in.
    #[cfg(feature = "kubernetes")]
    if let Some(ref k8s) = conn.k8s_info {
        let k8s_value_style = theme::fg(theme::field_process());
        details.section("Kubernetes");
        // Prefer the human-readable pod name over the raw UID; show both when
        // both are present.
        let pod_display = match (&k8s.pod_name, &k8s.pod_namespace) {
            (Some(name), Some(ns)) => format!("{}/{}", ns, name),
            (Some(name), None) => name.clone(),
            (None, _) => NONE_PLACEHOLDER.to_string(),
        };
        details.field_styled("Pod", pod_display, k8s_value_style);
        details.field_styled_opt("Pod UID", k8s.pod_uid.clone(), k8s_value_style);
        details.field_styled_opt("Container", k8s.container_name.clone(), k8s_value_style);
        // Container IDs are 64 hex chars; truncate to the short form
        // typically shown by `kubectl get pod ... -o wide`.
        details.field_styled_opt(
            "Container ID",
            k8s.container_id.as_deref().map(|cid| {
                if cid.len() >= 12 {
                    cid[..12].to_string()
                } else {
                    cid.to_string()
                }
            }),
            k8s_value_style,
        );
        details.field_opt("Cgroup", k8s.cgroup_path.clone());
    }

    // The section heading carries both the label and the protocol, so no
    // redundant "Application: <proto>" field is needed below.
    details.hide_values = false;
    let application_start = details.rows();
    if let Some(dpi) = &conn.dpi_info {
        details.section_styled(
            format!("Application: {}", dpi.application.sort_key()),
            theme::bold_fg(dpi_color(&dpi.application)),
        );
    } else {
        let title = match &conn.protocol_state {
            ProtocolState::Arp(_) => "Application: ARP",
            ProtocolState::Icmp { .. } if conn.local_addr.is_ipv6() => "Application: ICMPv6",
            ProtocolState::Icmp { .. } => "Application: ICMP",
            ProtocolState::Igmp { .. } => "Application: IGMP",
            _ => "Application",
        };
        details.section_styled(title, theme::bold_fg(non_dpi_app_color()));
    }
    crate::connection_details::visit_application_fields(conn, |field| {
        // Packet-supplied strings can contain identifiers even outside the
        // hostname fields. Only expose known protocol metadata in private views.
        if privacy.active()
            && !crate::ui::privacy::safe_metadata(field.label, field.value.as_deref())
        {
            details.field_opt(field.label, None);
        } else if field.value.is_some() {
            if field.warning {
                details.field_styled_opt(field.label, field.value, theme::fg(theme::warn()));
            } else if field.positive {
                details.field_styled_opt(field.label, field.value, theme::fg(theme::ok()));
            } else {
                details.field_opt(field.label, field.value);
            }
        } else {
            details.field_opt(field.label, field.value);
        }
    });

    // Keep attribution at the same position across application protocols.
    details.pad_section(application_start, APPLICATION_CARD_ROWS - 2);

    // Hostname inferred from a DNS response observed on the wire, with
    // its provenance and age so it reads as an inference, not a lookup.
    // Name and provenance on separate rows: a combined value clips at
    // the card boundary for hostnames of ordinary length, hiding the
    // provenance entirely.
    let attributed = conn
        .attributed_hostname
        .as_ref()
        .filter(|_| !privacy.active());
    let (attributed_name, attributed_via) = match attributed {
        Some(att) => {
            let source = match att.source {
                crate::network::types::AttributionSource::CapturedDns => "Captured DNS",
            };
            let age = att
                .observed_at
                .elapsed()
                .ok()
                .map(format_age)
                .unwrap_or_else(|| NONE_PLACEHOLDER.to_string());
            (format!("~{}", att.name), format!("{}, {}", source, age))
        }
        None => (NONE_PLACEHOLDER.to_string(), NONE_PLACEHOLDER.to_string()),
    };
    details.field_styled(
        "Attributed Name",
        attributed_name,
        theme::fg(theme::field_attributed_hostname()),
    );
    details.field_styled(
        "Attributed Via",
        attributed_via,
        theme::fg(theme::field_attributed_hostname()),
    );

    // Short application records keep their whitespace inside the card instead
    // of pulling Transport Health and Traffic Statistics upward. All current
    // row sets fit within this budget, including FTP's and ARP's seven rows.
    debug_assert!(
        details.rows() - application_start <= APPLICATION_CARD_ROWS,
        "Application card overflowed its {APPLICATION_CARD_ROWS}-row budget \
         ({} rows): grow the budget or trim the row set",
        details.rows() - application_start,
    );
    details.pad_section(application_start, APPLICATION_CARD_ROWS);
    right_ranges.push(application_start..details.rows());

    // Transport Health is also a fixed card, but its rows are protocol
    // specific. QUIC has no equivalent of the TCP loss counters: packet numbers
    // are header-protected and ACK frames are encrypted (RFC 9001 §5.4), so
    // they aren't merely unmeasured, they're unobservable from the wire.
    // Rendering them as empty TCP labels read as "rustnet failed to measure
    // this". Each branch pads to TRANSPORT_CARD_ROWS so the geometry still
    // holds still when flipping between connections.
    let is_udp = conn.protocol == Protocol::Udp;
    let quic_info = app_info!(conn, Quic);
    // Unicast UDP DNS is timeable without a handshake: queries and responses
    // pair up by transaction ID. TCP DNS keeps the TCP counters branch.
    let dns_info = app_info!(conn, Dns).filter(|_| is_udp);
    // LLMNR multicast queries and unicast responses share a transaction ID,
    // so the first response provides a resolver timing despite using another
    // connection row.
    let llmnr_info = app_info!(conn, Llmnr).filter(|_| is_udp);
    // NetBIOS requests and responses pair by transaction ID, including
    // broadcast requests answered from a host's unicast address.
    let netbios_info = app_info!(conn, NetBios).filter(|_| is_udp);
    // STUN requests carry a transaction ID their response echoes, so a UDP
    // flow with no handshake still has a timeable exchange.
    let stun_info = app_info!(conn, Stun);
    // NTP responses echo the client's transmit timestamp, so polls are
    // timeable the same way.
    let ntp_info = app_info!(conn, Ntp);
    let icmp_echo_sequence = match &conn.protocol_state {
        crate::network::types::ProtocolState::Icmp {
            icmp_type: 0 | 8 | 128 | 129,
            icmp_sequence,
            ..
        } => *icmp_sequence,
        _ => None,
    };
    let metrics_start = details.rows();
    details.section("Transport Health");
    let show_rtt = conn.protocol == Protocol::Tcp || quic_info.is_some();
    if let Some(dns) = dns_info {
        details.rtt_field("DNS Response Time", conn.dns_response_time);
        if let Some(rcode) = dns.rcode {
            let rcode_color = match rcode {
                0 => theme::ok(),
                3 => theme::warn(), // NXDOMAIN is a valid negative reply.
                _ => theme::err(),
            };
            details.field_styled(
                "Last Response Code",
                crate::network::types::dns_rcode_name(rcode).into_owned(),
                theme::fg(rcode_color),
            );
        } else {
            details.field("Last Response Code", NONE_PLACEHOLDER.to_string());
        }
        request_health_fields(&mut details, conn);
        // Footnote style matching the QUIC branch below.
        details.plain_line(Line::from(""));
        details.note("Timed by pairing query and response IDs");
    } else if llmnr_info.is_some() {
        details.rtt_field("LLMNR Response Time", conn.llmnr_response_time);
        request_health_fields(&mut details, conn);
        details.plain_line(Line::from(""));
        details.note("First response paired by transaction ID");
    } else if let Some(netbios) = netbios_info {
        details.rtt_field("NetBIOS Response Time", conn.netbios_response_time);
        if let Some(status) = netbios.response_status {
            let status_color = if status.is_success() {
                theme::ok()
            } else {
                theme::err()
            };
            details.field_styled(
                "Last Response Status",
                status.to_string(),
                theme::fg(status_color),
            );
        } else {
            details.field("Last Response Status", NONE_PLACEHOLDER.to_string());
        }
        request_health_fields(&mut details, conn);
        details.plain_line(Line::from(""));
        details.note("Timed by pairing request and response IDs");
    } else if stun_info.is_some() {
        // Method and class live in the Application card; this card keeps
        // only the measured outcome.
        details.rtt_field("STUN RTT", conn.stun_rtt);
        request_health_fields(&mut details, conn);
        details.plain_line(Line::from(""));
        details.note("Paired by 96-bit transaction ID");
    } else if ntp_info.is_some() {
        // Stratum lives in the Application card; this card keeps only the
        // measured outcome.
        details.rtt_field("NTP RTT", conn.ntp_rtt);
        request_health_fields(&mut details, conn);
        details.plain_line(Line::from(""));
        details.note("Paired by originate timestamp echo");
    } else if let Some(sequence) = icmp_echo_sequence {
        // The row set depends only on the class (an echo flow), never on
        // direction or measurement, which both resolve asynchronously. An
        // inbound echo keeps the row as a placeholder; the footnote explains
        // that the remote sender is the one timing it.
        let is_responder = conn.connection_direction == Some(false);
        details.rtt_field("Ping RTT", conn.icmp_echo_rtt);
        details.field("Last Sequence", sequence.to_string());
        details.plain_line(Line::from(""));
        details.note(if is_responder {
            "Inbound echo: RTT is timed by the remote sender"
        } else {
            "Paired by echo ID and sequence"
        });
    } else if !show_rtt {
        // Nothing on a bare UDP or non-echo ICMP flow is timeable or
        // countable: there is no handshake or request/reply ID to pair.
        details.note("No transport metrics for this protocol");
    } else {
        details.rtt_field("Initial RTT", conn.initial_rtt);
    }
    if let Some(quic) = quic_info {
        details.health_count(
            "Retry Packets (R)",
            Some(conn.protocol_health.quic_retry_count),
            theme::warn(),
        );
        details.health_count(
            "Ver. Negotiations (V)",
            Some(conn.protocol_health.quic_version_negotiation_count),
            theme::warn(),
        );
        details.field_opt("Idle Timeout", quic.idle_timeout.map(format_idle_timeout));
        details.field_opt(
            "Connection Close",
            quic.connection_close.as_ref().map(format_quic_close),
        );
        // Separated from the fields above so it reads as a footnote on the
        // card rather than another value that failed to resolve.
        details.plain_line(Line::from(""));
        details.note("1-RTT loss counters are encrypted in QUIC");
    } else if conn.protocol == Protocol::Tcp {
        let counters = conn.tcp_analytics.as_ref();
        // Live RTT: EWMA over data-segment round trips, updated for the whole
        // life of the connection (unlike the one-shot handshake RTT above).
        details.rtt_field("Live RTT", counters.and_then(|a| a.smoothed_rtt));
        for (label, value, color) in [
            (
                "TCP Retransmits (R)",
                counters.map(|a| a.retransmit_count),
                theme::err(),
            ),
            (
                "Out-of-Order (O)",
                counters.map(|a| a.out_of_order_count),
                theme::warn(),
            ),
            (
                "Duplicate ACKs",
                counters.map(|a| a.duplicate_ack_count),
                theme::warn(),
            ),
            (
                "Fast Retransmits",
                counters.map(|a| a.fast_retransmit_count),
                theme::err(),
            ),
        ] {
            details.health_count(label, value, color);
        }
        details.field("Window Size", format_window_sizes(counters));
    }
    details.pad_section(metrics_start, TRANSPORT_CARD_ROWS);
    network_event_fields(&mut details, conn, privacy);
    right_ranges.push(metrics_start..details.rows());

    // Continuity: the header band echoes the selected row so users feel
    // like they zoomed into the Overview entry rather than landed on a
    // fresh view. Historic rows keep the faint gray of the connection
    // table; live rows stay plain bold, and the cleanup countdown lives
    // in the Status line instead.
    let process_label = conn
        .process_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("?");
    let process_label = privacy.process(process_label);
    let remote = privacy.endpoint(conn.remote_addr);
    let detail_title = if conn.is_historic {
        format!(" Historic · {process_label} → {remote}")
    } else {
        format!(" {process_label} → {remote}")
    };
    let title_style = if conn.is_historic {
        theme::fg(theme::faint()).add_modifier(Modifier::DIM | Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::BOLD)
    };

    // Badges after the title: the connection state as a solid pill in the
    // state's own color, then quiet chips for the live rates and the
    // measured RTT. They repeat values the cards below carry, so the band
    // answers "how is this flow doing" on every information page.
    // Historic and idle records have no live rates and, once historic, no
    // state color left: they keep the pill on the muted tier and drop the
    // rate chip rather than show a chip full of placeholders.
    let state_bg = if conn.is_historic {
        theme::muted()
    } else {
        state_color(conn)
    };
    let mut badges: Vec<Vec<Span<'static>>> = vec![pill(&privacy.state(conn), state_bg)];
    let moving = conn.current_incoming_rate_bps > 0.0 || conn.current_outgoing_rate_bps > 0.0;
    if !conn.is_historic && moving {
        badges.push(chip(&format!(
            "{} in · {} out",
            format_rate(conn.current_incoming_rate_bps, ui_state.rate_unit),
            format_rate(conn.current_outgoing_rate_bps, ui_state.rate_unit),
        )));
    }
    if let Some(rtt) = conn.current_rtt() {
        badges.push(chip(&format!("RTT {}", format_rtt_compact(rtt))));
    }

    // One header band across the whole info area; the panes below it
    // are borderless. When grouping is on, say so: the strip above and
    // the j/k navigation follow the grouped view's order, mirroring the
    // "Grouped by Process" suffix in the Overview title.
    let mut suffix: Vec<Span<'static>> = Vec::new();
    if ui_state.grouping_enabled {
        suffix.push(Span::styled(
            " · grouped by process",
            theme::fg(theme::muted()),
        ));
    }
    // Same rule as the footer's copy hint: no point pointing at fields whose
    // only outcome would be a clipboard error.
    if !privacy.active() && crate::ui::clipboard_available(ctx.app) {
        suffix.push(Span::styled(
            " · click a field to copy",
            theme::fg(theme::muted()),
        ));
    }

    // The band is a single row, so the badges get whatever the title and
    // the muted hints leave. Two cells go to the "▎ " prefix that
    // section_header prefixes.
    let detail_title = crate::ui::format::truncate_with_ellipsis(
        &detail_title,
        usize::from(body.width).saturating_sub(2 + span_cells(&suffix)),
    );
    let room = (body.width as usize)
        .saturating_sub(2 + crate::ui::format::cell_width(&detail_title) + span_cells(&suffix));
    let badges = fit_badges(badges, room);

    let mut band = vec![Span::styled(detail_title, title_style)];
    for badge in badges {
        band.push(Span::raw(" "));
        band.extend(badge);
    }
    band.extend(suffix);
    let info_area = section_header(f, body, Line::from(band));

    // Drain the Application and Transport Health cards out
    // of the main buffers when we have enough horizontal room to show two
    // columns side by side. The right pane always renders when split, even
    // if the connection has no DPI / TCP analytics, so the layout stays
    // consistent across connection types. Below the width threshold the
    // panel collapses back to a single column so narrow terminals stay
    // readable. The right pane needs no title of its own; its content
    // starts with the bold Application and Transport Health headings.
    if compact {
        if ui_state.details_section == DetailsSection::Traffic
            && info_area.height >= 8
            && info_area.width >= 72
        {
            ui_state.details_page.set(0);
            ui_state.details_page_count.set(1);
            draw_traffic(f, ctx, conn, info_area, click_regions);
            return Ok(());
        }
        let ranges = [
            0..network_start,
            network_start..attribution_start,
            attribution_start..application_start,
            application_start..metrics_start,
            metrics_start..details.rows(),
        ];
        let selected = ui_state.details_section.index();
        let section = if selected == 5 {
            let mut traffic = traffic_details(conn, ui_state.rate_unit);
            traffic
                .lines
                .insert(0, Line::from(section_title("Traffic Statistics")));
            traffic.fields.insert(0, None);
            traffic
        } else {
            detail_section(&details, ranges[selected].clone())
        };
        draw_detail_section(
            f,
            info_area,
            section,
            ui_state,
            selected != 5,
            click_regions,
        );
        return Ok(());
    }

    // The builder is done; the drain below reshuffles raw lines and fields.
    let DetailsBuilder {
        lines: mut details_text,
        fields: mut detail_fields,
        ..
    } = details;
    let mut right_text: Vec<Line> = Vec::new();
    let mut right_fields: Vec<Option<(String, String)>> = Vec::new();
    // Drain in reverse so earlier ranges aren't shifted by later drains.
    for range in right_ranges.iter().rev() {
        let mut sec_text: Vec<Line> = details_text.drain(range.clone()).collect();
        let mut sec_fields: Vec<Option<(String, String)>> =
            detail_fields.drain(range.clone()).collect();
        sec_text.append(&mut right_text);
        sec_fields.append(&mut right_fields);
        right_text = sec_text;
        right_fields = sec_fields;
    }
    // The first surviving entry in right_text is a leading blank from the
    // first section's separator; trim it so the right pane starts clean.
    if right_text.first().map(line_is_blank).unwrap_or(false) {
        right_text.remove(0);
        right_fields.remove(0);
    }

    let content_rows = details_text.len().max(right_text.len());
    let info_h = content_rows as u16;
    // Preserve the outer gutter and split the panes inside the remainder.
    let panes_area = Rect::new(
        info_area.x,
        info_area.y,
        info_area.width.saturating_sub(2),
        info_h,
    );

    let info_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .spacing(2)
        .split(panes_area);

    // Card rows must stay one terminal row tall. Long hostnames, SNI values,
    // and identifiers are clipped at the pane edge instead of wrapping and
    // displacing every anchor below them. The complete value remains available
    // through click-to-copy.
    let left_para = Paragraph::new(details_text).style(Style::default());
    f.render_widget(left_para, info_chunks[0]);
    register_detail_clicks(click_regions, info_chunks[0], &detail_fields, true);

    if info_chunks.len() == 2 && !right_text.is_empty() {
        let right_para = Paragraph::new(right_text).style(Style::default());
        f.render_widget(right_para, info_chunks[1]);
        register_detail_clicks(click_regions, info_chunks[1], &right_fields, true);
    }

    // Prefer one third of the content height, capped for tall terminals.
    // Metadata takes priority, including one blank row before Traffic.
    let traffic_bottom = info_area.y + info_area.height;
    let available = traffic_bottom.saturating_sub(panes_area.bottom().saturating_add(1));
    if available == 0 {
        return Ok(());
    }
    let traffic_height = (area.height / 3)
        .clamp(DASHBOARD_TRAFFIC_MIN_ROWS, DASHBOARD_TRAFFIC_MAX_ROWS)
        .min(available);
    let traffic_full = Rect::new(
        info_area.x,
        traffic_bottom - traffic_height,
        info_area.width,
        traffic_height,
    );
    draw_traffic(f, ctx, conn, traffic_full, click_regions);
    Ok(())
}

fn draw_traffic(
    f: &mut Frame,
    ctx: &ComponentContext<'_>,
    conn: &Connection,
    area: Rect,
    click_regions: &mut ClickableRegions,
) {
    let ui_state = ctx.ui_state;
    let label_style = theme::fg(theme::label());
    let rx_value_style = theme::fg(theme::rx());
    let tx_value_style = theme::fg(theme::tx());
    let current_in_rate = if conn.is_historic {
        "n/a".to_string()
    } else {
        format_rate(conn.current_incoming_rate_bps, ui_state.rate_unit).into_owned()
    };
    let current_out_rate = if conn.is_historic {
        "n/a".to_string()
    } else {
        format_rate(conn.current_outgoing_rate_bps, ui_state.rate_unit).into_owned()
    };
    let graph_window = ui_state.graph_window;
    let traffic_area = section_header(
        f,
        area,
        section_title(format!(
            " Traffic Statistics · {} · {}",
            graph_window.label(),
            ui_state.rate_unit.axis_unit_label()
        )),
    );

    // Match the dashboard's two columns and outer gutter.
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .spacing(2)
        .split(Rect {
            width: traffic_area.width.saturating_sub(2),
            ..traffic_area
        });

    let history = if conn.is_historic {
        None
    } else {
        ctx.app.get_connection_rate_history(&conn.key())
    };
    let fallback_rx = [if conn.is_historic {
        0
    } else {
        conn.current_incoming_rate_bps.max(0.0) as u64
    }];
    let fallback_tx = [if conn.is_historic {
        0
    } else {
        conn.current_outgoing_rate_bps.max(0.0) as u64
    }];
    let (rx, tx): (&[u64], &[u64]) = history
        .as_ref()
        .map(|history| (history.rx.as_slice(), history.tx.as_slice()))
        .unwrap_or((&fallback_rx, &fallback_tx));
    let placeholder = if conn.is_historic {
        Some("Closed connection · no live history")
    } else if rx.len().max(tx.len()) < 2 {
        Some("Collecting traffic history...")
    } else {
        None
    };
    let window = graph_window.sample_window(crate::app::TRAFFIC_HISTORY_CAPACITY);
    let window_seconds = graph_window.seconds();
    let (rx_graph_ceiling, tx_graph_ceiling) = history.as_ref().map_or_else(
        || {
            (
                fallback_rx[0].max(1024) as f64,
                fallback_tx[0].max(1024) as f64,
            )
        },
        |history| history.ceilings_for_window(window, crate::app::TRAFFIC_HISTORY_CAPACITY),
    );

    let rx_total = format_bytes(conn.bytes_received);
    let tx_total = format_bytes(conn.bytes_sent);
    let rx_summary = Line::from(vec![
        Span::styled("Total ", label_style),
        Span::styled(rx_total.clone(), rx_value_style),
        Span::styled("  ·  ", theme::fg(theme::muted())),
        Span::styled(format!("{} packets", conn.packets_received), rx_value_style),
    ]);
    let tx_summary = Line::from(vec![
        Span::styled("Total ", label_style),
        Span::styled(tx_total.clone(), tx_value_style),
        Span::styled("  ·  ", theme::fg(theme::muted())),
        Span::styled(format!("{} packets", conn.packets_sent), tx_value_style),
    ]);

    let rx = &rx[rx.len().saturating_sub(window)..];
    let tx = &tx[tx.len().saturating_sub(window)..];
    let (rx_ceiling, tx_ceiling) =
        braille_graph::rate_ceilings(rx, tx, (rx_graph_ceiling, tx_graph_ceiling));
    // Each connection advances on its own samples, even when interface
    // counters are unavailable. Historic and startup placeholders stay still.
    let frac = history
        .as_ref()
        .map_or(0.0, |history| history.scroll_fraction);
    let sample_count = history
        .as_ref()
        .map_or(rx.len() as u64, |history| history.sample_count);
    let scroll = braille_graph::WaveScroll::new(frac, window, sample_count);
    ui_state
        .graph_animation_visible
        .set(placeholder.is_none() && cols.iter().any(|area| area.height >= 4 && area.width >= 4));
    let average = history.as_ref().and_then(|h| h.recent_average);
    for (area, series, summary) in [
        (
            cols[0],
            braille_graph::RateSeries {
                samples: rx,
                label: "↓ RX",
                max_val: rx_ceiling,
                average: average.map(|rates| rates.0),
                header_color: theme::rx(),
                wave: theme::rx_wave,
            },
            rx_summary,
        ),
        (
            cols[1],
            braille_graph::RateSeries {
                samples: tx,
                label: "↑ TX",
                max_val: tx_ceiling,
                average: average.map(|rates| rates.1),
                header_color: theme::tx(),
                wave: theme::tx_wave,
            },
            tx_summary,
        ),
    ] {
        braille_graph::wave_panel(
            f,
            area,
            series,
            braille_graph::WavePanelOptions::new(scroll)
                .with_summary(summary)
                .with_time_axis(window_seconds)
                .with_placeholder(placeholder)
                .with_rate_unit(ui_state.rate_unit),
        );
    }

    for (area, label, rate, total, packets) in [
        (
            cols[0],
            "Smoothed Avg (In)",
            current_in_rate,
            rx_total,
            conn.packets_received,
        ),
        (
            cols[1],
            "Smoothed Avg (Out)",
            current_out_rate,
            tx_total,
            conn.packets_sent,
        ),
    ] {
        click_regions.register(
            Rect::new(area.x, area.y, area.width, 1),
            ClickAction::CopyField {
                label: label.to_string(),
                value: rate,
            },
        );
        click_regions.register(
            Rect::new(area.x, area.y + 1, area.width, 1),
            ClickAction::CopyField {
                label: "Traffic Total".to_string(),
                value: format!("{total}, {packets} packets"),
            },
        );
    }
}

#[cfg(test)]
mod header_band_tests {
    use super::{fit_badges, span_cells};
    use crate::ui::widgets::badge::{chip, pill};
    use ratatui::style::Color;
    use ratatui::text::Span;

    fn badges() -> Vec<Vec<Span<'static>>> {
        vec![
            pill("ESTABLISHED", Color::Rgb(0x4c, 0xaf, 0x50)),
            chip("1.20 KiB/s in · 340 B/s out"),
            chip("RTT 34ms"),
        ]
    }

    #[test]
    fn a_wide_band_keeps_every_badge() {
        let all = badges();
        let room = all.iter().map(|badge| span_cells(badge) + 1).sum();
        assert_eq!(fit_badges(badges(), room).len(), 3);
    }

    #[test]
    fn a_narrow_band_drops_badges_right_to_left() {
        let all = badges();
        let rtt_cells = span_cells(&all[2]) + 1;
        let room: usize = all.iter().map(|badge| span_cells(badge) + 1).sum();
        assert_eq!(fit_badges(badges(), room - rtt_cells).len(), 2);
        assert_eq!(fit_badges(badges(), 0).len(), 0);
    }

    #[test]
    fn the_state_pill_is_the_last_badge_to_go() {
        let pill_cells = span_cells(&badges()[0]) + 1;
        let fitted = fit_badges(badges(), pill_cells);
        assert_eq!(fitted.len(), 1);
        assert_eq!(span_cells(&fitted[0]), span_cells(&badges()[0]));
        // One cell short of the pill: the band keeps its hints instead.
        assert!(fit_badges(badges(), pill_cells - 1).is_empty());
    }
}

#[cfg(test)]
mod path_shortening_tests {
    use super::{fit_path_middle, process_tree_value, shorten_executable_path};
    use crate::network::types::{ProcessAncestor, ProcessLineage};
    use std::path::{Path, PathBuf};

    fn lineage(truncated: bool) -> ProcessLineage {
        ProcessLineage {
            ancestors: [
                (1, "systemd", "/usr/lib/systemd/systemd"),
                (100, "sshd", "/usr/sbin/sshd"),
                (200, "bash", "/usr/bin/bash"),
            ]
            .into_iter()
            .map(|(pid, name, executable)| ProcessAncestor {
                pid,
                name: name.to_string(),
                executable: Some(PathBuf::from(executable)),
                started_at_unix_ms: None,
            })
            .collect(),
            truncated,
        }
    }

    #[test]
    fn process_tree_runs_from_oldest_ancestor_to_owner() {
        assert_eq!(
            process_tree_value(&lineage(false), "curl", usize::MAX),
            "systemd > sshd > bash > curl"
        );
    }

    #[test]
    fn process_tree_keeps_the_owner_visible_in_narrow_panes() {
        assert_eq!(
            process_tree_value(&lineage(false), "curl", 17),
            "… > bash > curl"
        );
        assert_eq!(
            process_tree_value(&lineage(true), "curl", usize::MAX),
            "… > systemd > sshd > bash > curl"
        );
    }

    #[test]
    fn short_paths_render_unchanged() {
        assert_eq!(
            shorten_executable_path(Path::new("/usr/bin/curl"), None, 46),
            "/usr/bin/curl"
        );
    }

    #[test]
    fn home_prefix_renders_as_tilde() {
        assert_eq!(
            shorten_executable_path(
                Path::new("/Users/marco/bin/tool"),
                Some(Path::new("/Users/marco")),
                46
            ),
            "~/bin/tool"
        );
    }

    #[test]
    fn root_home_never_becomes_a_tilde() {
        assert_eq!(
            shorten_executable_path(Path::new("/usr/bin/curl"), Some(Path::new("/")), 46),
            "/usr/bin/curl"
        );
    }

    #[test]
    fn tilde_shortening_composes_with_the_middle_ellipsis() {
        let path = Path::new("/home/user/.local/share/Steam/steamapps/common/Game/game-bin");
        assert_eq!(
            shorten_executable_path(path, Some(Path::new("/home/user")), 30),
            "~/.local/share/…/Game/game-bin"
        );
    }

    #[test]
    fn location_prefix_and_basename_survive_shortening() {
        assert_eq!(
            fit_path_middle("/Applications/Firefox.app/Contents/MacOS/firefox", 30),
            "/Applications/…/MacOS/firefox"
        );
    }

    #[test]
    fn store_hashes_are_the_first_components_to_go() {
        assert_eq!(
            fit_path_middle(
                "/nix/store/8xkzp1qdcnhmzy4v7c9r2c8dyl4qv8bq-hello-2.12/bin/hello",
                25
            ),
            "/nix/store/…/bin/hello"
        );
    }

    #[test]
    fn the_ellipsis_never_lies_about_a_fitting_path() {
        // Every component fits only without the ellipsis; eliding zero
        // components while showing one would misreport the path.
        let path = "/a/bb/ccc/dddd";
        assert_eq!(fit_path_middle(path, path.len()), path);
        assert_eq!(fit_path_middle(path, path.len() - 1), "/a/bb/…/dddd");
    }

    #[test]
    fn hopeless_widths_keep_the_end_of_the_path() {
        let shortened = fit_path_middle("/usr/libexec/ApplicationFirmwareUpdater", 10);
        assert_eq!(shortened, "…reUpdater");
        assert_eq!(shortened.chars().count(), 10);
    }
}

#[cfg(test)]
mod endpoint_annotation_tests {
    use super::{annotated_addr, annotated_remote_addr, remote_scope};
    use crate::network::bogon::Scope;
    use crate::network::types::{AddrKind, Connection, Protocol, ProtocolState};

    #[test]
    fn addresses_are_annotated_by_kind() {
        let addr = "192.168.0.255:51234".parse().unwrap();
        assert_eq!(
            annotated_addr(addr, AddrKind::Broadcast),
            "192.168.0.255:51234 (broadcast)"
        );
        let addr = "224.0.0.251:5353".parse().unwrap();
        assert_eq!(
            annotated_addr(addr, AddrKind::Multicast),
            "224.0.0.251:5353 (multicast)"
        );
        let addr = "192.168.0.52:60236".parse().unwrap();
        assert_eq!(
            annotated_addr(addr, AddrKind::Unicast),
            "192.168.0.52:60236"
        );
    }

    #[test]
    fn remote_addresses_are_annotated_as_gateway() {
        let addr = "192.168.0.1:34824".parse().unwrap();
        assert_eq!(
            annotated_remote_addr(addr, AddrKind::Unicast, true),
            "192.168.0.1:34824 (gateway)"
        );
        assert_eq!(
            annotated_remote_addr(addr, AddrKind::Unicast, false),
            "192.168.0.1:34824"
        );
        // The kind annotation wins over the gateway marker.
        assert_eq!(
            annotated_remote_addr(addr, AddrKind::Broadcast, true),
            "192.168.0.1:34824 (broadcast)"
        );
    }

    #[test]
    fn scope_reports_broadcast_for_subnet_directed_remote() {
        let mut conn = Connection::new(
            Protocol::Udp,
            "192.168.0.132:138".parse().unwrap(),
            "192.168.0.255:138".parse().unwrap(),
            ProtocolState::Udp,
        );
        // Stateless classification alone would report the private range.
        assert_eq!(remote_scope(&conn), Scope::Private);
        conn.remote_addr_kind = AddrKind::Broadcast;
        assert_eq!(remote_scope(&conn), Scope::Broadcast);
    }
}

#[cfg(test)]
mod window_size_tests {
    use super::format_window_sizes;
    use crate::network::types::{TcpAnalytics, WindowSample};

    fn sample(raw: u16, shift: u8, scale_known: bool) -> Option<WindowSample> {
        Some(WindowSample {
            raw,
            shift,
            scale_known,
        })
    }

    #[test]
    fn reports_each_direction_separately() {
        let mut analytics = TcpAnalytics::new();
        analytics.last_window_out = sample(1100, 7, true);
        analytics.last_window_in = sample(8, 7, true);
        assert_eq!(
            format_window_sizes(Some(&analytics)),
            "↓ 137.50 KiB · ↑ 1.00 KiB"
        );
    }

    #[test]
    fn unknown_when_the_scale_was_never_observed() {
        // Handshake missed, so the raw field stands for anything up to 16384
        // times itself. Reporting it as a size would be reporting garbage.
        let mut analytics = TcpAnalytics::new();
        analytics.last_window_out = sample(1100, 0, false);
        analytics.last_window_in = sample(8, 0, false);
        assert_eq!(
            format_window_sizes(Some(&analytics)),
            "unknown (no handshake)"
        );
    }

    #[test]
    fn one_sizeable_direction_still_reports_its_own() {
        // A captured SYN is exact on its own (SYN windows are never scaled)
        // even when the peer's half of the handshake was missed.
        let mut analytics = TcpAnalytics::new();
        analytics.last_window_out = sample(64240, 0, true);
        analytics.last_window_in = sample(8, 0, false);
        assert_eq!(
            format_window_sizes(Some(&analytics)),
            "↓ 62.73 KiB · ↑ unknown"
        );
    }

    #[test]
    fn placeholder_until_a_window_is_seen() {
        assert_eq!(format_window_sizes(None), "-");
        assert_eq!(format_window_sizes(Some(&TcpAnalytics::new())), "-");
    }

    #[test]
    fn w_key_toggles_details_traffic_window() {
        use super::*;
        use crate::test_support::{local_tcp, test_app};
        use crate::ui::{
            GraphWindow, UiState,
            test_support::{empty_ctx, render},
        };

        let app = test_app();
        let conn = local_tcp(40000, "curl");
        let rates: Vec<_> = (0..120)
            .map(|i| (if i == 10 { 65_536 } else { 4_096 }, 1_024))
            .collect();
        app.set_connection_rates_for_test(&conn, &rates);

        let mut ui_state = UiState {
            selected_tab: 1,
            ..Default::default()
        };
        let stats = app.get_stats();
        let health = crate::ui::tabs::health::HealthInputs::collect(
            &app,
            &stats,
            std::slice::from_ref(&conn),
            ui_state.host_window,
        );
        let draw = |state: &UiState| {
            let mut clicks = ClickableRegions::default();
            render(140, 14, |f| {
                let ctx = ComponentContext {
                    app: &app,
                    connections: std::slice::from_ref(&conn),
                    ui_state: state,
                    grouped_rows: None,
                    stats: &stats,
                    health: &health,
                };
                draw_traffic(f, &ctx, &conn, f.area(), &mut clicks);
            })
        };

        let sixty = draw(&ui_state);
        assert!(sixty.contains("Traffic Statistics · 60s · B/s"), "{sixty}");
        assert!(sixty.contains("-60s"), "{sixty}");
        assert!(sixty.contains("peak 64.00 KiB/s"), "{sixty}");
        assert!(sixty.contains("64Ki│"), "{sixty}");

        let regions = ClickableRegions::default();
        let w_key = KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE);
        let mut ctx = empty_ctx(&app, &mut ui_state, &regions);
        assert!(DetailsTab.handle_key(w_key, &mut ctx).is_some());
        assert_eq!(ui_state.graph_window, GraphWindow::ThirtySeconds);

        let thirty = draw(&ui_state);
        assert!(
            thirty.contains("Traffic Statistics · 30s · B/s"),
            "{thirty}"
        );
        assert!(
            thirty.contains("-30s") && thirty.contains("-15s"),
            "{thirty}"
        );
        assert!(thirty.contains("peak  4.00 KiB/s"), "{thirty}");
        assert!(thirty.contains("4Ki│"), "{thirty}");
        assert!(!thirty.contains("64Ki│"), "{thirty}");

        // Compact non-Traffic sections leave `w` unclaimed.
        ui_state.details_compact.set(true);
        ui_state.details_section = DetailsSection::Network;
        let mut ctx = empty_ctx(&app, &mut ui_state, &regions);
        assert!(DetailsTab.handle_key(w_key, &mut ctx).is_none());
        assert_eq!(ui_state.graph_window, GraphWindow::ThirtySeconds);
    }
}
