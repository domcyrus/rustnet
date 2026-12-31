//! Contextual help overlay for the active tab.

use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Clear, Padding, Paragraph, Wrap},
};

use crate::ui::{
    ClickableRegions, Component, ComponentContext, Effect, HandlerContext, HostView, TAB_COUNT,
    UiState, fade_scroll_edges, panel_block, theme, try_handle_pane_scroll, try_handle_pane_wheel,
    widgets::scrollbar::draw_scrollbar, widgets::tabs_bar::TAB_TITLES,
};

// Compile-time tripwire: adding a tab must also add a `HelpContext`
// variant, `from_state` arm, and key tables, or the new tab would
// silently render another view's help.
const _: () = assert!(TAB_COUNT == 6, "update HelpContext for the new tab");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelpContext {
    Overview,
    Details,
    Activity,
    Graph,
    Map,
    HostSockets,
    Health,
    HostInterfaces,
    HostDns,
}

impl HelpContext {
    fn from_state(ui_state: &UiState) -> Self {
        match ui_state.selected_tab {
            0 => Self::Overview,
            1 => Self::Details,
            2 => Self::Activity,
            3 => Self::Graph,
            4 => match ui_state.host_view {
                HostView::Findings => Self::Health,
                HostView::Sockets => Self::HostSockets,
                HostView::Interfaces => Self::HostInterfaces,
                HostView::Dns => Self::HostDns,
            },
            5 => Self::Map,
            // `selected_tab` is always < TAB_COUNT (jump_to_tab / next_tab
            // enforce it); the tripwire above keeps this match exhaustive.
            _ => Self::Overview,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Overview => TAB_TITLES[0],
            Self::Details => TAB_TITLES[1],
            Self::Activity => TAB_TITLES[2],
            Self::Graph => TAB_TITLES[3],
            Self::Map => TAB_TITLES[5],
            Self::HostSockets => "Health & Host · Sockets",
            Self::Health => "Health & Host · Findings",
            Self::HostInterfaces => "Health & Host · Interfaces",
            Self::HostDns => "Health & Host · DNS resolvers",
        }
    }

    fn introduction(self) -> &'static [&'static str] {
        match self {
            Self::Overview => &[
                "Overview is the connection browser for traffic RustNet has captured.",
                "Find connections by process, address, or protocol, then open one in Details.",
            ],
            Self::Details => &[
                "Details explains the selected connection using captured traffic and metadata.",
                "Inspect its endpoints, process, protocol, timing, and transport health.",
            ],
            Self::Activity => &[
                "Activity compares captured traffic by application and process.",
                "Spot heavy senders or receivers, inspect PIDs and peers, and check capture coverage.",
                "Egress (TX) is outgoing traffic; ingress (RX) is incoming traffic to this device.",
            ],
            Self::Graph => &[
                "Graph shows how traffic and network health change over time.",
                "Compare RX/TX rates, observed RTT and loss, and application protocol share.",
            ],
            Self::Map => &[
                "Map plots the remote endpoints of captured traffic on a world map using GeoIP.",
                "Dots mark country centers (or city locations with a City DB); ○ marks cells shared by multiple countries.",
                "Select a country to inspect its processes, cities, and ASN, or press Enter / o to filter Overview to it.",
            ],
            Self::HostSockets => &[
                "Host shows the operating system's sockets, even without captured packets.",
                "Sockets lists TCP listeners and UDP bound endpoints, plus TCP state totals.",
            ],
            Self::Health => &[
                "Health brings together TCP handshakes, resets and ICMP errors, interface drops, DNS replies, and capture quality.",
                "Space expands evidence inline. Browse each item with j/k or the arrows. v/V switches sections and preserves your place.",
                "TCP attempts cover five minutes. Capture drops are session totals. Other findings use the selected window.",
            ],
            Self::HostInterfaces => &[
                "Host shows the operating system's network interfaces and their counters.",
                "Interfaces lists addresses, traffic rates, packet totals, errors, and drops.",
            ],
            Self::HostDns => &[
                "DNS tracks lookups and replies seen in captured unicast UDP traffic.",
                "Use it to spot slow or failed lookups and the most queried names.",
                "These are passive observations; encrypted DNS and cached answers are not shown.",
            ],
        }
    }
}

/// Help overlay. Its state lives in `UiState` so opening it does not replace
/// the active tab or lose the user's position in that tab.
pub(in crate::ui) struct HelpOverlay;

impl Component for HelpOverlay {
    fn draw(
        &mut self,
        f: &mut Frame,
        area: Rect,
        ctx: &ComponentContext<'_>,
        _click_regions: &mut ClickableRegions,
    ) -> Result<()> {
        draw_help_overlay(f, ctx.ui_state, area)
    }

    fn handle_key(&mut self, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> Option<Vec<Effect>> {
        match (key.code, key.modifiers) {
            (KeyCode::Char('h'), _) | (KeyCode::Esc, _) => {
                ctx.ui_state.show_help = false;
                ctx.ui_state.help_scroll.reset();
                Some(Vec::new())
            }
            // Every key GLOBAL_KEYS advertises must stay live while the
            // overlay is open: quit, clear, and tab navigation fall through
            // to the global fallback in main.rs. Tab switches leave the
            // overlay up and it re-renders for the newly active view.
            (KeyCode::Char('q'), _)
            | (KeyCode::Char('c'), KeyModifiers::CONTROL)
            | (KeyCode::Char('x'), _)
            | (KeyCode::Tab, _)
            | (KeyCode::BackTab, _)
            | (KeyCode::Char('[' | ']'), KeyModifiers::NONE)
            | (KeyCode::Char('1'..='6'), KeyModifiers::NONE)
            | (KeyCode::Left | KeyCode::Right | KeyCode::Char('b' | 'f'), KeyModifiers::ALT) => {
                None
            }
            _ => {
                let page = ctx.ui_state.help_scroll.viewport_rows() as usize;
                try_handle_pane_scroll(key, page, &mut ctx.ui_state.help_scroll)
                    .or_else(|| Some(Vec::new()))
            }
        }
    }

    fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        ctx: &mut HandlerContext<'_>,
    ) -> Option<Vec<Effect>> {
        if let MouseEventKind::Down(_) = mouse.kind {
            // A click anywhere dismisses the overlay (the mouse equivalent
            // of Esc); claiming the event also keeps the click from
            // activating controls in the obscured view. Mirror the
            // click preamble in main.rs that this claim short-circuits:
            // a click cancels pending confirmations everywhere else too.
            ctx.ui_state.show_help = false;
            ctx.ui_state.help_scroll.reset();
            ctx.ui_state.quit_confirmation = false;
            ctx.ui_state.clear_confirmation = false;
            return Some(Vec::new());
        }
        // Wheel scrolling via the shared pane helper; Moved/Drag/Up stay
        // unclaimed so pointer motion does not force redraws.
        try_handle_pane_wheel(mouse, &mut ctx.ui_state.help_scroll)
    }
}

type HelpRow = (&'static str, &'static str);

// Only list keys here that the overlay's `handle_key` lets fall through
// to the global fallback in main.rs, so everything this section
// advertises works while the overlay is open.
const GLOBAL_KEYS_BEFORE_MAP: &[HelpRow] = &[
    ("Tab, ]", "Next tab"),
    ("Shift+Tab, [", "Previous tab"),
    ("Alt+←, Alt+→", "Back or forward through visited tabs"),
    ("x", "Clear all connections (press twice)"),
    ("h, Esc", "Close this help overlay"),
    ("q", "Quit application (press twice to confirm)"),
    ("Ctrl+C", "Quit immediately"),
    ("Shift+P", "Cycle privacy: Normal, Private, Extra Private"),
];

/// Row position of the numbered jump shortcut within [`global_rows`].
const JUMP_KEYS_INDEX: usize = 2;

/// Global help rows in display order. The numbered jump row grows to `1-6`
/// only while the Map tab is offered (a GeoIP database is installed).
fn global_rows(has_geoip: bool) -> Vec<HelpRow> {
    let mut rows = GLOBAL_KEYS_BEFORE_MAP.to_vec();
    let jump = if has_geoip {
        (
            "1-6",
            "Jump to Overview, Details, Activity, Graph, Health & Host, or Map",
        )
    } else {
        (
            "1-5",
            "Jump to Overview, Details, Activity, Graph, or Health & Host",
        )
    };
    rows.insert(JUMP_KEYS_INDEX, jump);
    rows
}

const CONNECTION_NAV_KEYS: &[HelpRow] = &[
    ("↑/k, ↓/j", "Select previous or next connection"),
    ("g, G", "Jump to first or last connection"),
    ("Page Up/Down", "Move by one page"),
    ("Ctrl+B/F", "Move by one page"),
];

const OVERVIEW_KEYS: &[HelpRow] = &[
    ("i", "Show or hide System sidebar on wide terminals"),
    ("Enter", "Open the selected connection in Details"),
    ("/", "Enter filter mode"),
    ("Esc", "Clear the active filter"),
    ("c", "Copy the selected remote address"),
    ("p", "Toggle service names and port numbers"),
    ("d", "Toggle hostnames and IP addresses"),
    ("s, S", "Change sort column or direction"),
    ("a", "Toggle process grouping"),
    ("Space", "Expand or collapse the selected group"),
    ("←/→, l", "Collapse or expand the selected group"),
    ("t", "Toggle historic connections"),
    (
        "System section",
        "Scroll with j/k, Page Up/Down, or the mouse wheel",
    ),
    ("r", "Reset grouping, sorting, filter, and history"),
];

const FILTER_EXAMPLES: &[HelpRow] = &[
    ("/google", "Search all connection fields"),
    ("/port:22", "Match port 22 exactly"),
    ("/src:192.168", "Match a source address prefix"),
    ("/dst:github.com", "Match a destination"),
    ("/process:firefox", "Match a process name"),
    ("/pid:1234", "Match an exact process ID"),
    ("/state:established", "Match connection state"),
    ("/port:/22/", "Regex port match (22, 220, 5522, ...)"),
    (
        "/sni:/.*github.*/",
        "Regex SNI match; /.../ works on any field",
    ),
];

const OVERVIEW_MOUSE: &[HelpRow] = &[
    ("Click row", "Select a connection"),
    ("Double-click row", "Open connection details"),
    ("Double-click group", "Expand or collapse a process group"),
    ("Scroll wheel", "Navigate the connection list"),
];

// Shown for both Overview and Details: the Details tab keeps the
// connection table (and its Health column) above the cards.
const CONNECTION_DISPLAY: &[HelpRow] = &[
    ("Full color", "Active connection"),
    (
        "Countdown",
        "Idle; the ▎ stripe and ↓/↑ countdown run yellow to red until removal",
    ),
    ("Gray", "Historic closed connection"),
    ("~name", "Hostname inferred from an observed DNS response"),
    ("App column", "Application protocol, SNI, or HTTP Host"),
    (
        "R3/O1",
        "Health for TCP: retransmits and out-of-order packets",
    ),
    (
        "R1/V0",
        "Health for QUIC: Retry and Version Negotiation packets",
    ),
    ("R2/T1", "Health for UDP requests: retries and timeouts"),
    ("ok, -", "Healthy connection, or an ungraded protocol"),
    ("R+", "Counts of 10 or more; Details has the exact numbers"),
    (
        "Trend",
        "8s throughput sparkline; color shows RX, TX, or mixed traffic",
    ),
];

const DETAILS_KEYS: &[HelpRow] = &[
    ("↑/k, ↓/j", "Show the previous or next connection"),
    ("g, G", "Show the first or last connection"),
    ("Page Up/Down", "Move through connections by one page"),
    ("Ctrl+B/F", "Move through connections by one page"),
    ("c", "Copy the remote address"),
    ("w", "Toggle 60s and 30s traffic graph window"),
    ("Esc", "Return to the source finding or Overview"),
];

const DETAILS_CONCEPTS: &[HelpRow] = &[
    (
        "Window Size",
        "Advertised receive windows: ↓ this host's, ↑ the remote's",
    ),
    (
        "unknown window",
        "Scaling is announced only in a handshake rustnet did not see",
    ),
    (
        "Initial RTT",
        "Blank without a captured handshake; Live RTT still measures",
    ),
];

const DETAILS_MOUSE: &[HelpRow] = &[
    ("Click field", "Copy that field's value"),
    (
        "Click connection",
        "Select a connection in the continuity strip",
    ),
    ("Scroll wheel", "Previous / next connection"),
];

const ACTIVITY_KEYS: &[HelpRow] = &[
    ("↑/k, ↓/j", "Select a row; scroll Capture or details"),
    ("Page Up/Down", "Move by one visible page (also Ctrl+B/F)"),
    ("Home/End, g/G", "Jump to the first or last row"),
    (
        "Enter",
        "Application summary, then PID list, then process details",
    ),
    (
        "Click / double-click",
        "Select / inspect an application or process",
    ),
    (
        "Scroll wheel",
        "Navigate the table or scroll the pane under the pointer",
    ),
    ("o", "Open scoped Overview connections, including history"),
    ("d", "Toggle Egress (TX) and Ingress (RX)"),
    ("s", "Cycle the traffic sort column"),
    ("S", "Reverse the sort direction"),
    (
        "Esc",
        "Back one level; from applications return to Overview",
    ),
];

const ACTIVITY_CONCEPTS: &[HelpRow] = &[
    (
        "2s Avg TX/RX",
        "Sort and show averaged rates with s for steadier ordering",
    ),
    (
        "Applications",
        "Traffic grouped by process name; PIDs are inside details",
    ),
    (
        "Scope",
        "All captured traffic; Overview filters do not apply",
    ),
    (
        "Attribution",
        "Mapped share of retained traffic, not the 60s window",
    ),
    ("Conns", "Active connections / retained connections"),
    (
        "Interfaces",
        "Browse counters in Health & Host > Interfaces",
    ),
    (
        "60s coverage",
        "Captured connection traffic divided by interface traffic",
    ),
    (
        "Retained",
        "Active traffic plus recently closed connections",
    ),
    (
        "Unknown",
        "Traffic that could not be attributed to a process",
    ),
    (
        "Top remote peer",
        "Highest-volume peer for the selected direction",
    ),
];

/// Keyboard scrolling shared by every Host pane; listed only while the
/// pane's content has actually outgrown its viewport.
const PANE_SCROLL_KEYS: &[HelpRow] = &[
    ("↑/k, ↓/j", "Scroll one line"),
    ("Page Up/Down", "Scroll one page"),
    ("Ctrl+B/F", "Scroll one page"),
    ("g, G", "Jump to the top or bottom"),
];

const HOST_WINDOW_KEY: HelpRow = (
    "w",
    "Cycle observation window: 60s / 5m / 1h / since startup",
);

const HOST_SOCKET_KEYS: &[HelpRow] = &[("Esc", "Return to Overview")];

const FINDING_KEYS: &[HelpRow] = &[
    HOST_WINDOW_KEY,
    (
        "↑/k, ↓/j",
        "Select the previous or next heading or evidence item",
    ),
    ("Page Up/Down", "Move selection by one page (also Ctrl+B/F)"),
    ("g, G", "Jump selection to the first or last item"),
    (
        "Space, Enter",
        "Expand or collapse a heading; open a linked item",
    ),
    ("→, l", "Expand the selected heading"),
    ("←", "Return to the heading, then collapse it"),
    (
        "e",
        "Expand all findings needing attention, or collapse all",
    ),
    ("c", "Copy the selected address, domain, or interface"),
    (
        "t",
        "Toggle historic connections so closed TCP attempts can open in Details",
    ),
    (
        "Click",
        "Toggle a heading, select an item, or follow its trailing link",
    ),
    (
        "Esc",
        "Return from a linked view to the source item, or back to Overview",
    ),
];

const HOST_SOCKET_CONCEPTS: &[HelpRow] = &[
    (
        "LISTEN",
        "TCP socket awaiting connections, from the OS socket table",
    ),
    ("BOUND", "UDP endpoint; UDP has no LISTEN state"),
    (
        "Observed RTT",
        "Measured from captured packets, not the socket table",
    ),
    ("Refresh", "The socket inventory rescans every 5 seconds"),
];

const TCP_HEALTH_CONCEPTS: &[HelpRow] = &[
    (
        "Window & Scope",
        "Outbound SYNs over fixed 5m (ignores Host window/filters; excludes inbound/midstream)",
    ),
    (
        "Outcomes",
        "Established (SYN-ACK + ACK), Reset (peer RST+ACK), No handshake (10s, not proof of loss), Superseded",
    ),
    (
        "Anomalies",
        "Unexpected ACK or invalid SYN-ACK; may still recover (counted as recovered successes)",
    ),
    (
        "Statuses",
        "Not observed, checking (pending != failure), healthy, recovered anomalies, degraded, incomplete evidence",
    ),
    (
        "Incomplete",
        "Capture errors, drops since clear, capacity omissions (not failures), or superseded attempts",
    ),
    (
        "Worst",
        "Highest reset/incomplete fraction, then count and anomalies; healthy IPv6 cannot hide IPv4 issues",
    ),
    (
        "Limits",
        "Missing packets or local cancellation can mislead; does not diagnose NAT, TLS, app, or QUIC",
    ),
    (
        "Details",
        "Full endpoints in Findings > TCP handshakes; recent ACK evidence in tcp_attempts JSON",
    ),
];

const INTERFACE_KEYS: &[HelpRow] = &[
    HOST_WINDOW_KEY,
    ("Esc", "Return to the source finding or Overview"),
];

const INTERFACE_CONCEPTS: &[HelpRow] = &[
    (
        "Errors/drops",
        "Selected-window increments / OS cumulative total",
    ),
    (
        "Baseline",
        "Existing OS errors are excluded from observed increments",
    ),
    (
        "Clear",
        "Resets observed history; OS totals remain unchanged",
    ),
    ("Live", "Rates stay live; packet counts are OS totals"),
];

const DNS_KEYS: &[HelpRow] = &[
    (
        "w",
        "Cycle observation window: 60s / 5m / 1h / since startup",
    ),
    ("o", "Cycle question sort metric"),
    ("Esc", "Return to the source finding or Overview"),
];

const DNS_CONCEPTS: &[HelpRow] = &[
    (
        "Window",
        "Host uses 60s / 5m / 1h / startup; Overview uses 60s",
    ),
    (
        "Session",
        "Cumulative totals since startup/clear; ~percentiles are estimates",
    ),
    (
        "History",
        "Recent issues retain up to 64 observations for 15 minutes",
    ),
    (
        "Health",
        "Recent outcomes and latency; NXDOMAIN alone is not a failure",
    ),
    (
        "Failures",
        "SERVFAIL, REFUSED, other error codes, and timeouts",
    ),
    (
        "NXDOMAIN",
        "The resolver replied that the question name does not exist",
    ),
    (
        "NODATA",
        "The name exists but has no answer of the requested type",
    ),
    (
        "Response time",
        "Outgoing queries paired with replies by transaction ID",
    ),
    (
        "Timeout",
        "An outgoing query had no matching reply within 10 seconds",
    ),
];

const MAP_KEYS: &[HelpRow] = &[
    (
        "↑/k, ↓/j",
        "Select previous or next country (←/→ also step)",
    ),
    ("g, G", "Jump to first or last country (also Home/End)"),
    (
        "Page Up/Down",
        "Scroll one page (also Ctrl+B/F or mouse wheel)",
    ),
    (
        "Enter, o",
        "Filter Overview to the selected country (or double-click)",
    ),
    (
        "m",
        "Cycle metric: connections, traffic bytes, or live rate",
    ),
    (
        "z",
        "Cycle region zoom: World, Europe, Americas, Asia-Pacific",
    ),
    ("Esc", "Back to Overview"),
];

const GRAPH_KEYS: &[HelpRow] = &[
    (
        "Traffic fill",
        "Sampled rates, preserved peaks, automatic linear scales",
    ),
    (
        "2s avg",
        "Time-weighted rate over up to two seconds of observations",
    ),
    (
        "m",
        "Toggle mirrored (RX up / TX down) and split traffic graphs",
    ),
    ("w", "Toggle 60s and 30s graph time window"),
    (
        "j/k, ↑/↓",
        "Scroll TCP states when the Health panel overflows",
    ),
    ("PgUp/PgDn", "Scroll TCP states by one page"),
    ("Esc", "Return to Overview"),
    (
        "Live view",
        "Charts update automatically; larger terminals show all sections",
    ),
];

const ROW_INDENT: &str = "  ";
const COLUMN_GAP: &str = "  ";

fn key_column_width(rows: &[HelpRow]) -> usize {
    rows.iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(0)
}

fn tick_line(title: &'static str) -> Line<'static> {
    Line::from(vec![
        Span::styled("▎", theme::fg(theme::accent())),
        Span::styled(
            format!(" {title}"),
            Style::default().add_modifier(Modifier::BOLD),
        ),
    ])
}

fn column_row(key: &str, description: &'static str, width: usize) -> Line<'static> {
    Line::from(vec![
        Span::raw(ROW_INDENT),
        Span::styled(format!("{key:<width$}"), theme::key_hint()),
        Span::raw(COLUMN_GAP),
        Span::styled(description, theme::key_hint_label()),
    ])
}

/// Action rows for one Host pane: scrolling keys and the wheel row appear
/// only while the pane really scrolls, mirroring the status-bar hints.
fn host_pane_rows(
    actions: &[HelpRow],
    can_scroll: bool,
    wheel_description: &'static str,
) -> Vec<HelpRow> {
    let mut rows = Vec::new();
    if can_scroll {
        rows.extend_from_slice(PANE_SCROLL_KEYS);
    }
    rows.extend_from_slice(actions);
    if can_scroll {
        rows.push(("Scroll wheel", wheel_description));
    }
    rows
}

fn push_section(out: &mut Vec<Line<'static>>, title: &'static str, rows: &[HelpRow]) {
    out.push(Line::from(""));
    out.push(tick_line(title));
    let width = key_column_width(rows);
    out.extend(
        rows.iter()
            .map(|&(key, description)| column_row(key, description, width)),
    );
}

fn help_lines(context: HelpContext, ui_state: &UiState) -> Vec<Line<'static>> {
    let mut lines = context
        .introduction()
        .iter()
        .map(|&text| Line::from(Span::styled(text, theme::key_hint_label())))
        .collect::<Vec<_>>();

    if ui_state.section_navigation {
        let hint = if context == HelpContext::Details {
            (
                crate::ui::sections::SECTION_KEYS,
                "Next/previous information page or section; click a section to select it",
            )
        } else {
            crate::ui::sections::SECTION_HELP
        };
        push_section(&mut lines, "Sections", &[hint]);
    }
    match context {
        HelpContext::Overview => {
            push_section(&mut lines, "Connection Navigation", CONNECTION_NAV_KEYS);
            push_section(&mut lines, "Overview Actions", OVERVIEW_KEYS);
            push_section(&mut lines, "TCP Handshake Health", TCP_HEALTH_CONCEPTS);
            push_section(&mut lines, "Connection Display", CONNECTION_DISPLAY);
            push_section(&mut lines, "Filter Examples", FILTER_EXAMPLES);
            push_section(&mut lines, "Mouse", OVERVIEW_MOUSE);
        }
        HelpContext::Details => {
            push_section(&mut lines, "Details Actions", DETAILS_KEYS);
            push_section(&mut lines, "Transport Health", DETAILS_CONCEPTS);
            push_section(&mut lines, "Connection Display", CONNECTION_DISPLAY);
            push_section(&mut lines, "Mouse", DETAILS_MOUSE);
        }
        HelpContext::Activity => {
            push_section(&mut lines, "Activity Actions", ACTIVITY_KEYS);
            push_section(&mut lines, "Activity Concepts", ACTIVITY_CONCEPTS);
        }
        HelpContext::Graph => {
            push_section(&mut lines, "Graph", GRAPH_KEYS);
        }
        HelpContext::Map => {
            push_section(&mut lines, "Map", MAP_KEYS);
        }
        HelpContext::HostSockets => {
            let rows = host_pane_rows(
                HOST_SOCKET_KEYS,
                ui_state.host_sockets_scroll.can_scroll(),
                "Scroll the endpoint table",
            );
            push_section(&mut lines, "Socket Actions", &rows);
            push_section(&mut lines, "Socket Concepts", HOST_SOCKET_CONCEPTS);
        }
        HelpContext::Health => {
            push_section(&mut lines, "Health Actions", FINDING_KEYS);
            push_section(
                &mut lines,
                "Finding colors (default theme)",
                &[
                    (
                        "Order",
                        "Errors first, then warnings. Ties keep their category order.",
                    ),
                    (
                        "Selection",
                        "Your selected item stays selected when findings change order.",
                    ),
                    ("Green", "Healthy TCP handshakes or responsive DNS"),
                    (
                        "Yellow",
                        "Degraded health, packet drops or incomplete evidence",
                    ),
                    (
                        "Red",
                        "Observed failures, such as DNS timeouts or capture failure",
                    ),
                    ("Muted", "Checking or no observations yet"),
                ],
            );
            if ui_state.health_scroll.can_scroll() {
                push_section(
                    &mut lines,
                    "Scrolling",
                    &[(
                        "wheel",
                        "Scroll the findings list independently of selection",
                    )],
                );
            }
            push_section(&mut lines, "TCP Attempt Health", TCP_HEALTH_CONCEPTS);
        }
        HelpContext::HostInterfaces => {
            let rows = host_pane_rows(
                INTERFACE_KEYS,
                ui_state.interfaces_scroll.can_scroll(),
                "Scroll interface details",
            );
            push_section(&mut lines, "Interface Actions", &rows);
            push_section(&mut lines, "Interface Counts", INTERFACE_CONCEPTS);
        }
        HelpContext::HostDns => {
            let rows = host_pane_rows(
                DNS_KEYS,
                ui_state.dns_questions_scroll.can_scroll(),
                "Scroll question names",
            );
            push_section(&mut lines, "DNS Actions", &rows);
            push_section(&mut lines, "DNS Concepts", DNS_CONCEPTS);
        }
    }
    push_section(&mut lines, "Global", &global_rows(ui_state.has_geoip));
    lines.push(Line::from(""));
    lines
}

/// Popup width: near-full width on small terminals, capped for readability.
fn overlay_width(area: Rect) -> u16 {
    area.width.saturating_sub(4).max(1).min(area.width).min(92)
}

fn overlay_area(area: Rect, width: u16, content_rows: usize) -> Rect {
    if area.width == 0 || area.height == 0 {
        return area;
    }
    let available_height = area.height.saturating_sub(2).max(1).min(area.height);
    let content_rows = u16::try_from(content_rows).unwrap_or(u16::MAX);
    let height = available_height.min(content_rows.saturating_add(2).min(32));
    Rect::new(
        area.x + area.width.saturating_sub(width) / 2,
        area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    )
}

fn help_shadow(
    block: ratatui::widgets::Block<'_>,
    enabled: bool,
    no_color: bool,
) -> ratatui::widgets::Block<'_> {
    if enabled && !no_color {
        block.shadow(
            ratatui::widgets::Shadow::overlay()
                .style(theme::fg(theme::faint()).add_modifier(ratatui::style::Modifier::DIM)),
        )
    } else {
        block
    }
}

pub(in crate::ui) fn draw_help_overlay(
    f: &mut Frame,
    ui_state: &UiState,
    area: Rect,
) -> Result<()> {
    if area.width == 0 || area.height == 0 {
        return Ok(());
    }
    let context = HelpContext::from_state(ui_state);
    let mut lines = help_lines(context, ui_state);
    let total_lines = lines.len();

    let width = overlay_width(area);
    // Room the text really gets: borders (2) + horizontal padding (2) +
    // the gutter (2) that keeps text clear of the scrollbar thumb.
    let text_width = width.saturating_sub(6);
    // Wrap-aware extent: on narrow popups lines wrap, so the popup height
    // and the scroll range must count rendered rows, not source lines,
    // or the tail of the help would be unreachable.
    let content_rows = if text_width == 0 {
        total_lines
    } else {
        Paragraph::new(lines.clone())
            .wrap(Wrap { trim: false })
            .line_count(text_width)
    };
    let popup = overlay_area(area, width, content_rows);
    if popup.width == 0 || popup.height == 0 {
        return Ok(());
    }

    let base_block =
        panel_block(format!(" Help · {} ", context.title())).padding(Padding::horizontal(1));
    let base_block = help_shadow(
        base_block,
        crate::ui::POPUP_SHADOW.load(std::sync::atomic::Ordering::Relaxed),
        crate::ui::NO_COLOR.load(std::sync::atomic::Ordering::Relaxed),
    );
    let inner = base_block.inner(popup);
    let max_scroll = u16::try_from(content_rows)
        .unwrap_or(u16::MAX)
        .saturating_sub(inner.height);
    let scroll = ui_state.help_scroll.clamp_for_render(max_scroll);
    ui_state.help_scroll.record_viewport(inner.height);

    // The edge fade indexes into the source lines, which only lines up
    // with rendered rows while nothing wraps; skip the cosmetic fade
    // otherwise.
    if content_rows == total_lines {
        fade_scroll_edges(&mut lines, scroll, inner.height);
    }

    f.render_widget(Clear, popup);
    f.render_widget(base_block, popup);
    let text_area = Rect {
        width: inner.width.saturating_sub(2),
        ..inner
    };
    let help = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    f.render_widget(help, text_area);
    draw_scrollbar(
        f,
        inner,
        content_rows,
        scroll as usize,
        inner.height as usize,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_app;
    use crate::ui::test_support::{empty_ctx, render};

    fn plain_text(ui_state: &UiState) -> String {
        help_lines(HelpContext::from_state(ui_state), ui_state)
            .iter()
            .flat_map(|line| line.spans.iter())
            .map(|span| span.content.as_ref())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn optional_shadow_preserves_text_and_respects_no_color() {
        use crate::ui::test_support::render_buffer;
        use ratatui::{
            layout::Rect,
            style::Modifier,
            widgets::{Block, Paragraph},
        };
        let render = |enabled, no_color| {
            render_buffer(20, 10, |f| {
                f.render_widget(
                    Paragraph::new(vec![Line::from("abcdefghijklmnopqrst"); 10]),
                    f.area(),
                );
                f.render_widget(
                    super::help_shadow(Block::bordered(), enabled, no_color),
                    Rect::new(2, 2, 10, 4),
                );
            })
        };
        let plain = render(false, false);
        let shadow = render(true, false);
        assert_eq!(plain[(12, 4)].symbol(), shadow[(12, 4)].symbol());
        assert!(!plain[(12, 4)].modifier.contains(Modifier::DIM));
        assert!(shadow[(12, 4)].modifier.contains(Modifier::DIM));
        assert_eq!(plain, render(true, true));
    }

    #[test]
    fn host_help_lists_scroll_keys_only_when_the_pane_scrolls() {
        for host_view in [HostView::Sockets, HostView::Interfaces, HostView::Dns] {
            let mut state = UiState {
                selected_tab: 4,
                host_view,
                section_navigation: true,
                ..UiState::default()
            };
            let fits = plain_text(&state);
            assert!(!fits.contains("Scroll one line"));
            assert!(!fits.contains("Scroll wheel"));
            assert!(fits.contains(crate::ui::sections::SECTION_KEYS));
            assert!(
                fits.contains("Return to Overview")
                    || fits.contains("Return to the source finding or Overview")
            );
            assert!(!fits.contains("Switch Host view"));
            assert!(!fits.contains("Show interface details"));
            assert_eq!(
                fits.contains("Cycle question sort metric"),
                host_view == HostView::Dns
            );

            state.host_scroll_mut().clamp_for_render(3);
            let outgrown = plain_text(&state);
            assert!(outgrown.contains("Scroll one line"));
            assert!(outgrown.contains("Scroll wheel"));
        }
    }

    #[test]
    fn overview_help_contains_filtering() {
        let text = plain_text(&UiState::default());
        assert!(text.contains("Filter Examples"));
        assert!(text.contains("/port:22"));
    }

    #[test]
    fn each_view_introduces_its_purpose() {
        let state = UiState::default();
        for (context, purpose) in [
            (HelpContext::Overview, "connection browser"),
            (HelpContext::Details, "selected connection"),
            (HelpContext::Activity, "compares captured traffic"),
            (HelpContext::Graph, "change over time"),
            (HelpContext::Map, "world map using GeoIP"),
            (HelpContext::Health, "Health brings together"),
            (HelpContext::HostSockets, "operating system's sockets"),
            (HelpContext::HostInterfaces, "network interfaces"),
            (HelpContext::HostDns, "tracks lookups and replies"),
        ] {
            let first_line = &help_lines(context, &state)[0];
            assert!(first_line.spans[0].content.contains(purpose));
        }

        let activity = help_lines(HelpContext::Activity, &state);
        let direction = &activity[2].spans[0].content;
        assert!(direction.contains("Egress (TX) is outgoing traffic"));
        assert!(direction.contains("ingress (RX) is incoming traffic to this device"));

        let dns = help_lines(HelpContext::HostDns, &state);
        assert!(dns[2].spans[0].content.contains("passive observations"));
    }

    #[test]
    fn details_help_excludes_overview_actions() {
        let state = UiState {
            selected_tab: 1,
            ..UiState::default()
        };
        let text = plain_text(&state);
        assert!(text.contains("Details Actions"));
        // The connection table (and its Health column) stays visible on
        // Details, so its display legend is shared with Overview.
        assert!(text.contains("Connection Display"));
        assert!(!text.contains("Filter Examples"));
        assert!(!text.contains("process grouping"));
    }

    #[test]
    fn host_subviews_have_distinct_help() {
        let sockets = UiState {
            selected_tab: 4,
            host_view: HostView::Sockets,
            ..UiState::default()
        };
        let text = plain_text(&sockets);
        assert!(text.contains("Socket Actions"));
        assert!(!text.contains("TCP Attempt Health"));
        assert!(!text.contains("Health Actions"));
        let text = plain_text(&UiState {
            host_view: HostView::Findings,
            ..sockets
        });
        assert!(text.contains("Health Actions"));
        assert!(text.contains("TCP Attempt Health"));
        assert!(text.contains("may still recover"));
        assert!(text.contains("not proof of loss"));
        let overview = plain_text(&UiState::default());
        for (label, description) in TCP_HEALTH_CONCEPTS {
            assert!(text.contains(label) && text.contains(description));
            assert!(overview.contains(label) && overview.contains(description));
        }
        assert!(!text.contains("Interface Actions"));

        let interfaces = UiState {
            selected_tab: 4,
            host_view: HostView::Interfaces,
            ..UiState::default()
        };
        let text = plain_text(&interfaces);
        assert!(text.contains("Interface Actions"));
        assert!(!text.contains("Socket Actions"));
    }

    #[test]
    fn overlay_stays_inside_small_areas() {
        let parent = Rect::new(3, 4, 8, 3);
        let popup = overlay_area(parent, overlay_width(parent), 50);
        assert!(popup.x >= parent.x && popup.y >= parent.y);
        assert!(popup.right() <= parent.right());
        assert!(popup.bottom() <= parent.bottom());
    }

    #[test]
    fn overlay_renders_on_a_minimal_terminal() {
        let ui_state = UiState {
            show_help: true,
            ..UiState::default()
        };
        render(8, 3, |frame| {
            draw_help_overlay(frame, &ui_state, frame.area()).expect("draw help overlay")
        });
    }

    #[test]
    fn closing_help_preserves_the_underlying_view() {
        let app = test_app();
        let mut ui_state = UiState {
            selected_tab: 1,
            show_help: true,
            filter_query: "port:443".to_string(),
            ..UiState::default()
        };
        let click_regions = ClickableRegions::default();
        let mut ctx = empty_ctx(&app, &mut ui_state, &click_regions);

        let effects =
            HelpOverlay.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &mut ctx);

        assert!(matches!(effects, Some(effects) if effects.is_empty()));
        assert!(!ctx.ui_state.show_help);
        assert_eq!(ctx.ui_state.selected_tab, 1);
        assert_eq!(ctx.ui_state.filter_query, "port:443");
    }

    #[test]
    fn overlay_consumes_view_actions_but_keeps_quit_global() {
        let app = test_app();
        let mut ui_state = UiState {
            show_help: true,
            ..UiState::default()
        };
        let click_regions = ClickableRegions::default();
        let mut ctx = empty_ctx(&app, &mut ui_state, &click_regions);

        assert!(
            HelpOverlay
                .handle_key(
                    KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE),
                    &mut ctx,
                )
                .is_some()
        );
        assert!(!ctx.ui_state.filter_mode);
        // Every key the overlay's Global section advertises must fall
        // through (None) so main.rs's global fallback can act on it.
        for key in [
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
            KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE),
            KeyEvent::new(KeyCode::Left, KeyModifiers::ALT),
            KeyEvent::new(KeyCode::Right, KeyModifiers::ALT),
            KeyEvent::new(KeyCode::Char('b'), KeyModifiers::ALT),
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::ALT),
        ] {
            assert!(
                HelpOverlay.handle_key(key, &mut ctx).is_none(),
                "{key:?} should fall through to the global fallback"
            );
        }
        assert!(ctx.ui_state.show_help);
    }

    #[test]
    fn click_dismisses_overlay_and_motion_stays_unclaimed() {
        use crossterm::event::MouseButton;

        let app = test_app();
        let mut ui_state = UiState {
            show_help: true,
            quit_confirmation: true,
            ..UiState::default()
        };
        let click_regions = ClickableRegions::default();
        let mut ctx = empty_ctx(&app, &mut ui_state, &click_regions);

        let motion = MouseEvent {
            kind: MouseEventKind::Moved,
            column: 10,
            row: 10,
            modifiers: KeyModifiers::NONE,
        };
        // Pointer motion must stay unclaimed or every move forces a redraw.
        assert!(HelpOverlay.handle_mouse(motion, &mut ctx).is_none());
        assert!(ctx.ui_state.show_help);

        let click = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            ..motion
        };
        assert!(HelpOverlay.handle_mouse(click, &mut ctx).is_some());
        assert!(!ctx.ui_state.show_help);
        assert!(!ctx.ui_state.quit_confirmation);
    }

    #[test]
    fn narrow_overlay_can_scroll_to_the_last_line() {
        fn render_overlay(ui_state: &UiState) -> String {
            render(46, 20, |frame| {
                draw_help_overlay(frame, ui_state, frame.area()).expect("draw help overlay")
            })
        }

        // At this width several help rows wrap onto two rendered rows, so
        // the scroll range must be computed from wrapped rows or the tail
        // of the Global section becomes unreachable.
        let mut ui_state = UiState {
            show_help: true,
            ..UiState::default()
        };
        let first = render_overlay(&ui_state);
        assert!(!first.contains("Quit immediately"));
        ui_state.help_scroll.scroll_to_bottom();
        let bottom = render_overlay(&ui_state);
        assert!(bottom.contains("Quit immediately"));
    }
}
