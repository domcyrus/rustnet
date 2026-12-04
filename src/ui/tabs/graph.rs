//! Graph tab: traffic chart, connections sparkline, network
//! health, TCP counters, TCP state distribution, application
//! protocol distribution, and top processes by bandwidth.

use std::collections::HashMap;

use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Cell, Paragraph, Row, Table},
};

use crate::app::App;
use crate::network::types::{
    AppProtocolDistribution, Connection, Protocol, ProtocolState, TcpState, TrafficHistory,
};
use crate::ui::{
    ClickableRegions, Component, ComponentContext, Effect, HandlerContext, PaneScroll, RateUnit,
    UiState, draw_placeholder,
    format::{format_rate, truncate_with_ellipsis},
    section_header, section_title,
    state::{GraphSection, GraphWindow},
    theme, try_handle_pane_scroll, try_handle_pane_wheel,
    widgets::{braille_graph, glow_bar},
};

const TCP_STATE_NAMES: [&str; 11] = [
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
];

/// Data used by the connection-derived graph panels. Building it once keeps
/// the render cost to one pass over active connections.
struct GraphAnalytics<'a> {
    app_distribution: AppProtocolDistribution,
    process_traffic: HashMap<&'a str, f64>,
    tcp_state_counts: [usize; TCP_STATE_NAMES.len()],
}

impl<'a> GraphAnalytics<'a> {
    fn from_connections(connections: &'a [Connection]) -> Self {
        let mut analytics = Self {
            app_distribution: AppProtocolDistribution::default(),
            process_traffic: HashMap::new(),
            tcp_state_counts: [0; TCP_STATE_NAMES.len()],
        };

        for conn in connections.iter().filter(|conn| !conn.is_historic) {
            analytics.app_distribution.record_connection(conn);

            let name = crate::ui::process_group_label(conn);
            let traffic = conn.current_incoming_rate_bps + conn.current_outgoing_rate_bps;
            *analytics.process_traffic.entry(name).or_insert(0.0) += traffic;

            if conn.protocol == Protocol::Tcp
                && let ProtocolState::Tcp(state) = &conn.protocol_state
            {
                analytics.tcp_state_counts[tcp_state_index(state)] += 1;
            }
        }

        analytics
    }
}

fn tcp_state_index(state: &TcpState) -> usize {
    match state {
        TcpState::Established => 0,
        TcpState::SynSent => 1,
        TcpState::SynReceived => 2,
        TcpState::FinWait1 => 3,
        TcpState::FinWait2 => 4,
        TcpState::TimeWait => 5,
        TcpState::CloseWait => 6,
        TcpState::LastAck => 7,
        TcpState::Closing => 8,
        TcpState::Closed => 9,
        TcpState::Unknown => 10,
    }
}

/// Graph dashboard with section navigation when the full layout cannot fit.
pub(in crate::ui) struct GraphTab;

impl Component for GraphTab {
    fn draw(
        &mut self,
        f: &mut Frame,
        area: Rect,
        ctx: &ComponentContext<'_>,
        _click_regions: &mut ClickableRegions,
    ) -> Result<()> {
        draw_graph_tab(f, ctx.app, ctx.connections, ctx.ui_state, area);
        Ok(())
    }
    fn handle_key(&mut self, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> Option<Vec<Effect>> {
        if key.modifiers == KeyModifiers::NONE
            && (!ctx.ui_state.graph_compact.get()
                || ctx.ui_state.graph_section == GraphSection::Traffic)
        {
            match key.code {
                KeyCode::Char('m') => {
                    ctx.ui_state.graph_mirrored = !ctx.ui_state.graph_mirrored;
                    return Some(Vec::new());
                }
                KeyCode::Char('w') => {
                    ctx.ui_state.graph_window = ctx.ui_state.graph_window.toggle();
                    return Some(Vec::new());
                }
                _ => {}
            }
        }
        if ctx.ui_state.graph_compact.get() && ctx.ui_state.graph_section != GraphSection::Health {
            return None;
        }
        let scroll = &mut ctx.ui_state.graph_states_scroll;
        try_handle_pane_scroll(key, usize::from(scroll.viewport_rows()), scroll)
    }

    fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        ctx: &mut HandlerContext<'_>,
    ) -> Option<Vec<Effect>> {
        if ctx.ui_state.graph_compact.get() && ctx.ui_state.graph_section != GraphSection::Health {
            return None;
        }
        try_handle_pane_wheel(mouse, &mut ctx.ui_state.graph_states_scroll)
    }
}

pub(in crate::ui) fn compact_layout(area: Rect) -> bool {
    area.width < 100 || area.height < 32
}

fn draw_graph_tab(
    f: &mut Frame,
    app: &App,
    connections: &[Connection],
    ui_state: &UiState,
    area: Rect,
) {
    const WAVE_MIN_ROWS: u16 = 8;
    const HEALTH_ROWS: u16 = 10;
    const DISTRIBUTION_ROWS: u16 = 12;
    let compact = compact_layout(area);
    ui_state.graph_compact.set(compact);
    let traffic_history = app.get_traffic_history();
    let traffic_interface = app.get_traffic_interface();
    let traffic_scope = traffic_interface.as_deref().unwrap_or("all interfaces");
    let analytics = GraphAnalytics::from_connections(connections);

    if compact {
        let inner = area;
        match ui_state.graph_section {
            GraphSection::Traffic => ui_state.graph_animation_visible.set(draw_traffic_panels(
                f,
                &traffic_history,
                traffic_scope,
                ui_state.graph_mirrored,
                ui_state.graph_window,
                ui_state.rate_unit,
                inner,
            )),
            GraphSection::Health => {
                draw_health_panels(f, app, &traffic_history, &analytics, ui_state, inner)
            }
            GraphSection::Distribution => draw_distribution_panels(
                f,
                &analytics,
                inner,
                &ui_state.bar_animations,
                ui_state.rate_unit,
            ),
        }
        return;
    }

    let sections = Layout::vertical([
        Constraint::Min(WAVE_MIN_ROWS),
        Constraint::Length(HEALTH_ROWS),
        Constraint::Length(DISTRIBUTION_ROWS),
    ])
    .spacing(1)
    .split(area);
    ui_state.graph_animation_visible.set(draw_traffic_panels(
        f,
        &traffic_history,
        traffic_scope,
        ui_state.graph_mirrored,
        ui_state.graph_window,
        ui_state.rate_unit,
        sections[0],
    ));
    draw_health_panels(f, app, &traffic_history, &analytics, ui_state, sections[1]);
    draw_distribution_panels(
        f,
        &analytics,
        sections[2],
        &ui_state.bar_animations,
        ui_state.rate_unit,
    );
}

fn draw_traffic_panels(
    f: &mut Frame,
    history: &TrafficHistory,
    scope: &str,
    mirrored: bool,
    graph_window: GraphWindow,
    rate_unit: RateUnit,
    area: Rect,
) -> bool {
    let narrow = area.width < 100;
    let panels = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .spacing(if narrow { 1 } else { 2 })
        .constraints(if narrow {
            [Constraint::Percentage(60), Constraint::Percentage(40)]
        } else {
            [Constraint::Percentage(70), Constraint::Percentage(30)]
        })
        .split(area);
    draw_traffic_chart(
        f,
        history,
        scope,
        mirrored,
        graph_window,
        rate_unit,
        panels[0],
    );
    draw_connection_lifecycle(f, history, graph_window, panels[1]);
    history.has_enough_data()
        && panels
            .iter()
            .any(|panel| panel.height >= 6 && panel.width >= 4)
}

fn draw_health_panels(
    f: &mut Frame,
    app: &App,
    history: &TrafficHistory,
    analytics: &GraphAnalytics<'_>,
    state: &UiState,
    area: Rect,
) {
    let (health, counters, states) = if area.width < 100 {
        let rows = Layout::vertical([Constraint::Length(4), Constraint::Min(0)])
            .spacing(1)
            .split(area);
        let top = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .spacing(2)
            .split(rows[0]);
        (top[0], top[1], rows[1])
    } else {
        let columns = Layout::horizontal([
            Constraint::Percentage(35),
            Constraint::Percentage(35),
            Constraint::Percentage(30),
        ])
        .spacing(2)
        .split(area);
        (columns[0], columns[1], columns[2])
    };
    draw_health_chart(f, history, health, &state.bar_animations);
    draw_tcp_counters(f, app, counters);
    draw_tcp_states(
        f,
        &analytics.tcp_state_counts,
        states,
        &state.graph_states_scroll,
        &state.bar_animations,
    );
}

fn draw_distribution_panels(
    f: &mut Frame,
    analytics: &GraphAnalytics<'_>,
    area: Rect,
    animation: &glow_bar::BarAnimations,
    rate_unit: RateUnit,
) {
    let panels = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
        .spacing(2)
        .split(area);
    draw_app_distribution(f, &analytics.app_distribution, panels[0], animation);
    draw_top_processes(f, &analytics.process_traffic, panels[1], rate_unit);
}

/// Draw the RX/TX traffic waves: mirrored around a shared center time axis
/// (RX up, TX down) or stacked as two separate braille area graphs, with each
/// direction keeping its own header, trend arrow, window peak, and linear scale.
fn draw_traffic_chart(
    f: &mut Frame,
    history: &TrafficHistory,
    scope: &str,
    mirrored: bool,
    graph_window: GraphWindow,
    rate_unit: RateUnit,
    area: Rect,
) {
    let inner = section_header(
        f,
        area,
        section_title(format!(
            " Traffic Over Time · {scope} · {} · {}",
            graph_window.label(),
            rate_unit.axis_unit_label()
        )),
    );

    if !history.has_enough_traffic_data() {
        draw_placeholder(f, inner, "Waiting for traffic data...");
        return;
    }

    let frac = history.scroll_fraction();
    let window = graph_window.sample_window(history.capacity());
    let window_seconds = graph_window.seconds();
    let sample_count = history.sample_count();
    let (rx, tx) = history.get_raw_traffic_data();
    let rx = &rx[rx.len().saturating_sub(window)..];
    let tx = &tx[tx.len().saturating_sub(window)..];
    let (rx_ceiling, tx_ceiling) = braille_graph::rate_ceilings(
        rx,
        tx,
        (
            history.rx_graph_ceiling_for_window(window),
            history.tx_graph_ceiling_for_window(window),
        ),
    );
    let average = history.recent_average();
    if mirrored {
        braille_graph::mirrored_wave_panel(
            f,
            inner,
            braille_graph::MirroredSeries {
                samples: rx,
                label: "↓ RX",
                max_val: rx_ceiling,
                average: average.map(|rates| rates.0),
                header_color: theme::rx(),
                wave: theme::rx_wave,
            },
            braille_graph::MirroredSeries {
                samples: tx,
                label: "↑ TX",
                max_val: tx_ceiling,
                average: average.map(|rates| rates.1),
                header_color: theme::tx(),
                wave: theme::tx_wave,
            },
            braille_graph::MirroredPanelOptions::new(frac, window, window_seconds)
                .with_sample_count(sample_count)
                .with_rate_unit(rate_unit),
        );
        return;
    }

    // Blank row between the halves so the TX header doesn't sit
    // directly on the RX wave's baseline.
    let halves = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(50),
            Constraint::Length(1),
            Constraint::Percentage(50),
        ])
        .split(inner);

    braille_graph::wave_panel(
        f,
        halves[0],
        rx,
        "↓ RX",
        braille_graph::WavePanelOptions::new(frac, window)
            .with_sample_count(sample_count)
            .with_time_axis(window_seconds)
            .with_average(average.map(|rates| rates.0))
            .with_max_val(rx_ceiling)
            .with_header_color(theme::rx())
            .with_rate_unit(rate_unit),
        theme::rx_wave,
    );
    braille_graph::wave_panel(
        f,
        halves[2],
        tx,
        "↑ TX",
        braille_graph::WavePanelOptions::new(frac, window)
            .with_sample_count(sample_count)
            .with_time_axis(window_seconds)
            .with_average(average.map(|rates| rates.1))
            .with_max_val(tx_ceiling)
            .with_header_color(theme::tx())
            .with_rate_unit(rate_unit),
        theme::tx_wave,
    );
}

fn draw_connection_lifecycle(
    f: &mut Frame,
    history: &TrafficHistory,
    graph_window: GraphWindow,
    area: Rect,
) {
    let inner = section_header(f, area, section_title(" Connection Lifecycle"));

    if !history.has_enough_data() {
        draw_placeholder(f, inner, "Waiting for connection data...");
        return;
    }

    if inner.height == 0 {
        return;
    }

    let (active, retained) = history.latest_connection_counts();
    let summary = Line::from(vec![
        Span::styled(
            format!("{active} active"),
            theme::bold_fg(theme::accent_wave(0.8)),
        ),
        Span::styled("  ", theme::fg(theme::muted())),
        Span::styled(format!("{retained} retained"), theme::fg(theme::muted())),
    ]);
    f.render_widget(
        Paragraph::new(summary),
        Rect::new(inner.x, inner.y, inner.width, 1),
    );

    let waves_area = Rect::new(
        inner.x,
        inner.y + 1,
        inner.width,
        inner.height.saturating_sub(1),
    );
    let halves = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(50),
            Constraint::Length(1),
            Constraint::Percentage(50),
        ])
        .split(waves_area);
    let window = graph_window.sample_window(history.capacity());
    let scroll =
        braille_graph::WaveScroll::new(history.scroll_fraction(), window, history.sample_count());
    let opened = history.get_opened_sparkline_data(window);
    let closed = history.get_closed_sparkline_data(window);
    draw_lifecycle_wave(
        f,
        halves[0],
        &opened,
        "OPENED",
        LifecycleWaveOptions {
            max_val: history.opened_graph_ceiling_for_window(window),
            scroll,
            wave: theme::special_wave,
        },
    );
    draw_lifecycle_wave(
        f,
        halves[2],
        &closed,
        "CLOSED",
        LifecycleWaveOptions {
            max_val: history.closed_graph_ceiling_for_window(window),
            scroll,
            wave: theme::muted_wave,
        },
    );
}

struct LifecycleWaveOptions {
    max_val: f64,
    scroll: braille_graph::WaveScroll,
    wave: fn(f64) -> Color,
}

fn draw_lifecycle_wave(
    f: &mut Frame,
    area: Rect,
    samples: &[u64],
    label: &str,
    options: LifecycleWaveOptions,
) {
    if area.height < 2 || samples.is_empty() {
        return;
    }

    let current = samples.last().copied().unwrap_or(0);
    let peak = samples.iter().copied().max().unwrap_or(0);
    let speed_ratio = (current as f64 / options.max_val.max(1.0)).clamp(0.0, 1.0);
    let left = vec![
        Span::styled(format!("{label} "), theme::bold_fg((options.wave)(0.4))),
        Span::styled(
            format_lifecycle_rate(current),
            theme::bold_fg((options.wave)(0.35 + 0.65 * speed_ratio)),
        ),
        Span::styled(
            format!(" {}", braille_graph::trend_glyph(samples)),
            theme::fg(theme::muted()),
        ),
    ];
    let right = Span::styled(
        format!("peak {}", format_lifecycle_rate(peak)),
        theme::fg(theme::muted()),
    );
    f.render_widget(
        Paragraph::new(braille_graph::spread_line(left, right, area.width)),
        Rect::new(area.x, area.y, area.width, 1),
    );

    let graph_area = Rect::new(
        area.x,
        area.y + 1,
        area.width,
        area.height.saturating_sub(1),
    );
    let lines = braille_graph::render_scrolled(
        samples,
        graph_area.width as usize,
        graph_area.height as usize,
        options.max_val.max(1.0),
        options.scroll,
        options.wave,
    );
    f.render_widget(Paragraph::new(lines), graph_area);
}

fn format_lifecycle_rate(rate_tenths: u64) -> String {
    if rate_tenths.is_multiple_of(10) {
        format!("{}/s", rate_tenths / 10)
    } else {
        format!("{}.{}/s", rate_tenths / 10, rate_tenths % 10)
    }
}

fn draw_app_distribution(
    f: &mut Frame,
    dist: &AppProtocolDistribution,
    area: Rect,
    animation: &glow_bar::BarAnimations,
) {
    let inner = section_header(f, area, section_title(" Application Distribution"));

    let percentages = dist.as_percentages();

    // Zero-count protocols are skipped.
    // Layout per row: "{label:6} {bar} {pct:5.1}%", i.e. 6 + 1 + bar + 1 + 6 = 14 + bar.
    // Reserve those 14 cells plus 1 for right padding so bars don't touch
    // the panel edge.
    const LABEL_WIDTH: usize = 6;
    const PCT_WIDTH: usize = 6; // " 99.9%"
    const SPACERS_AND_PAD: usize = 3; // " bar " + 1 right pad
    let bar_width = (inner.width as usize)
        .saturating_sub(LABEL_WIDTH + PCT_WIDTH + SPACERS_AND_PAD)
        .max(1);
    let mut lines: Vec<Line> = Vec::new();

    for (label, count, pct) in percentages {
        if count == 0 {
            continue;
        }
        if lines.len() >= usize::from(inner.height) {
            break;
        }

        let color = match label {
            "HTTPS" => theme::proto_https(),
            "QUIC" => theme::proto_quic(),
            "HTTP" => theme::proto_http(),
            "DNS" => theme::proto_dns(),
            "SSH" => theme::proto_ssh(),
            _ => theme::proto_other(),
        };

        let mut spans = vec![
            Span::styled(
                format!("{:<width$}", label, width = LABEL_WIDTH),
                theme::fg(color),
            ),
            Span::raw(" "),
        ];
        spans.extend(animation.spans(
            format!("graph/protocol/{label}"),
            pct / 100.0,
            if inner.width > 7 { bar_width } else { 0 },
            color,
        ));
        spans.push(Span::raw(format!(" {:>5.1}%", pct)));
        lines.push(Line::from(spans));
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No connections",
            theme::fg(theme::muted()),
        )));
    }

    let paragraph = Paragraph::new(lines);
    f.render_widget(paragraph, inner);
}

fn draw_top_processes(
    f: &mut Frame,
    process_traffic: &HashMap<&str, f64>,
    area: Rect,
    rate_unit: RateUnit,
) {
    let inner = section_header(f, area, section_title(" Top Processes · smoothed 10s avg"));

    let top_processes =
        select_top_processes(process_traffic, usize::from(inner.height.saturating_sub(1)));
    let name_width = usize::from(inner.width.saturating_sub(13));

    // Process name absorbs whatever width is
    // left after the fixed-width Rate column, and Rate is right-aligned so the
    // numbers form a clean right edge.
    let rows: Vec<Row> = top_processes
        .into_iter()
        .map(|(name, rate)| {
            let display_name = truncate_with_ellipsis(name, name_width);
            Row::new(vec![
                Cell::from(display_name),
                Cell::from(Line::from(format_rate(rate, rate_unit)).right_aligned())
                    .style(theme::fg(theme::accent())),
            ])
        })
        .collect();

    if rows.is_empty() {
        draw_placeholder(f, inner, "No active processes");
        return;
    }

    let table = Table::new(rows, [Constraint::Min(0), Constraint::Length(12)]).header(
        Row::new(vec![
            Cell::from("Process"),
            Cell::from(Line::from("Avg RX+TX").right_aligned()),
        ])
        .style(theme::fg(theme::heading())),
    );

    f.render_widget(table, inner);
}

fn select_top_processes<'a>(
    process_traffic: &HashMap<&'a str, f64>,
    limit: usize,
) -> Vec<(&'a str, f64)> {
    let mut processes: Vec<_> = process_traffic
        .iter()
        .filter_map(|(&name, &rate)| (rate > 0.0).then_some((name, rate)))
        .collect();
    let compare = |a: &(&str, f64), b: &(&str, f64)| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0));

    if processes.len() > limit {
        processes.select_nth_unstable_by(limit, compare);
        processes.truncate(limit);
    }
    processes.sort_unstable_by(compare);
    processes
}

fn draw_health_chart(
    f: &mut Frame,
    history: &TrafficHistory,
    area: Rect,
    animation: &glow_bar::BarAnimations,
) {
    let inner = section_header(f, area, section_title(" Observed Network Health"));

    if !history.has_enough_data() {
        draw_placeholder(f, inner, "Waiting for health data...");
        return;
    }

    let (loss_data, rtt_data) = history.get_health_chart_data();

    let current_loss = loss_data.last().map(|(_, v)| *v).unwrap_or(0.0);
    let current_rtt = rtt_data.last().map(|(_, v)| *v);

    let avg_loss = if !loss_data.is_empty() {
        loss_data.iter().map(|(_, v)| v).sum::<f64>() / loss_data.len() as f64
    } else {
        0.0
    };
    let avg_rtt = if !rtt_data.is_empty() {
        Some(rtt_data.iter().map(|(_, v)| v).sum::<f64>() / rtt_data.len() as f64)
    } else {
        None
    };

    const RTT_MAX: f64 = 200.0; // 200ms max scale
    const LOSS_MAX: f64 = 10.0; // 10% max scale

    // Layout per row: "  {label:5}{bar} {value:>9}" with 1 cell of right pad.
    // Reserve 2 (lead) + 5 (label) + 1 (gap) + 9 (value) + 1 (pad) = 18.
    let bar_width = (inner.width as usize).saturating_sub(18).max(1);

    let rtt_line = if let Some(rtt) = current_rtt {
        let rtt_pct = (rtt / RTT_MAX).min(1.0);
        let color = theme::rtt_color(rtt);

        let mut spans = vec![Span::styled(
            "  RTT  ",
            Style::default().add_modifier(Modifier::BOLD),
        )];
        spans.extend(animation.spans(
            "graph/rtt",
            rtt_pct,
            if inner.height > 0 && inner.width > 7 {
                bar_width
            } else {
                0
            },
            color,
        ));
        spans.push(Span::styled(format!(" {:>6.1}ms", rtt), theme::fg(color)));
        Line::from(spans)
    } else {
        let mut spans = vec![Span::styled(
            "  RTT  ",
            Style::default().add_modifier(Modifier::BOLD),
        )];
        spans.extend(animation.spans(
            "graph/rtt",
            0.0,
            if inner.height > 0 && inner.width > 7 {
                bar_width
            } else {
                0
            },
            theme::muted(),
        ));
        spans.push(Span::styled(
            format!(" {:>8}", "--"),
            theme::fg(theme::muted()),
        ));
        Line::from(spans)
    };

    // Keep a positive loss visible without rounding it up to a whole cell.
    let loss_pct = if current_loss > 0.0 {
        (current_loss / LOSS_MAX).clamp(0.125 / bar_width as f64, 1.0)
    } else {
        0.0
    };
    let loss_color = theme::tier_color(current_loss, 1.0, 5.0);

    let mut loss_spans = vec![Span::styled(
        "  Loss ",
        Style::default().add_modifier(Modifier::BOLD),
    )];
    loss_spans.extend(animation.spans(
        "graph/loss",
        loss_pct,
        if inner.height > 1 && inner.width > 7 {
            bar_width
        } else {
            0
        },
        loss_color,
    ));
    loss_spans.push(Span::styled(
        format!(" {:>6.2}%", current_loss),
        theme::fg(loss_color),
    ));
    let loss_line = Line::from(loss_spans);

    let avg_line = Line::from(vec![
        Span::styled("  avg: ", theme::fg(theme::muted())),
        Span::styled(
            avg_rtt
                .map(|r| format!("{:.0}ms", r))
                .unwrap_or_else(|| "--".to_string()),
            theme::fg(theme::muted()),
        ),
        Span::styled(" / ", theme::fg(theme::muted())),
        Span::styled(format!("{:.2}%", avg_loss), theme::fg(theme::muted())),
    ]);

    let paragraph = Paragraph::new(vec![rtt_line, loss_line, avg_line]);
    f.render_widget(paragraph, inner);
}

fn draw_tcp_counters(f: &mut Frame, app: &App, area: Rect) {
    use std::sync::atomic::Ordering;

    let stats = app.get_stats();
    let retransmits = stats.total_tcp_retransmits.load(Ordering::Relaxed);
    let out_of_order = stats.total_tcp_out_of_order.load(Ordering::Relaxed);
    let fast_retransmits = stats.total_tcp_fast_retransmits.load(Ordering::Relaxed);

    let inner = section_header(f, area, section_title(" TCP Counters"));

    // Color based on counts (higher = more concerning): zero is healthy,
    // anything below the error threshold a warning.
    let retrans_color = theme::tier_color(retransmits, 1, 100);
    let ooo_color = theme::tier_color(out_of_order, 1, 50);
    let fast_color = theme::tier_color(fast_retransmits, 1, 50);

    let lines = vec![
        Line::from(vec![
            Span::styled(
                "  Retransmits  ",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{:>8}", retransmits), theme::fg(retrans_color)),
        ]),
        Line::from(vec![
            Span::styled(
                "  Out of Order ",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{:>8}", out_of_order), theme::fg(ooo_color)),
        ]),
        Line::from(vec![
            Span::styled(
                "  Fast Retrans ",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{:>8}", fast_retransmits), theme::fg(fast_color)),
        ]),
    ];

    let paragraph = Paragraph::new(lines);
    f.render_widget(paragraph, inner);
}

fn draw_tcp_states(
    f: &mut Frame,
    state_counts: &[usize; TCP_STATE_NAMES.len()],
    area: Rect,
    scroll: &PaneScroll,
    animation: &glow_bar::BarAnimations,
) {
    let states: Vec<_> = TCP_STATE_NAMES
        .iter()
        .zip(state_counts)
        .filter_map(|(&name, &count)| (count > 0).then_some((name, count)))
        .collect();

    let inner = section_header(f, area, section_title(" Observed TCP States"));

    if states.is_empty() {
        scroll.clamp_for_render(0);
        draw_placeholder(f, inner, "No TCP connections");
        return;
    }

    // Layout per row: "{name:>10} {bar} {count:>4}" with 1 cell of right pad.
    // Reserve 10 (name) + 1 + 1 (count gap) + 4 (count) + 1 (right pad) = 17.
    let max_count = states.iter().map(|(_, c)| *c).max().unwrap_or(1);
    const RESERVED: usize = 19;
    let bar_width = (inner.width as usize).saturating_sub(RESERVED).max(1);

    let offset =
        usize::from(scroll.clamp_for_render((states.len() as u16).saturating_sub(inner.height)));
    let lines: Vec<Line> = states
        .iter()
        .enumerate()
        .map(|(index, (name, count))| {
            let color = match *name {
                "ESTAB" => theme::tcp_established(),
                "SYN_SENT" | "SYN_RECV" => theme::tcp_opening(),
                "TIME_WAIT" | "FIN_WAIT1" | "FIN_WAIT2" => theme::tcp_closing(),
                "CLOSE_WAIT" | "LAST_ACK" | "CLOSING" => theme::tcp_waiting(),
                "CLOSED" => theme::tcp_closed(),
                _ => Color::Reset,
            };

            let mut spans = vec![Span::styled(format!("{:>10} ", name), theme::fg(color))];
            // Keep rare states visible with at least an eighth-cell tip.
            // A shared track width aligns counts across the state rows.
            let fraction = (*count as f64 / max_count as f64).max(0.125 / bar_width as f64);
            spans.extend(
                if inner.width > 11 && (offset..offset + usize::from(inner.height)).contains(&index)
                {
                    animation.spans(format!("graph/tcp/{name}"), fraction, bar_width, color)
                } else {
                    glow_bar::themed_spans(fraction, bar_width, color)
                },
            );
            spans.push(Span::raw(format!(" {:>4}", count)));
            Line::from(spans)
        })
        .collect();

    let paragraph = Paragraph::new(lines);
    crate::ui::widgets::scrollbar::draw_scrolled_text(f, inner, paragraph, scroll);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn missing_counters_leave_connection_lifecycle_visible() {
        use crate::network::types::ConnectionLifecycleSample;
        use crate::test_support::test_app;
        use crate::ui::test_support::render;
        let app = test_app();
        let mut history = TrafficHistory::default();
        for _ in 0..2 {
            history.add_sample(
                None,
                ConnectionLifecycleSample {
                    active: 5,
                    retained: 2,
                    ..Default::default()
                },
                100,
                2,
                Some(12.0),
            );
        }
        app.set_traffic_history_for_test(history);
        let output = render(150, 60, |f| {
            draw_graph_tab(f, &app, &[], &UiState::default(), f.area());
        });
        assert!(output.contains("Waiting for traffic data"));
        assert!(output.contains("5 active"));
        assert!(!output.contains("Waiting for connection data"));
    }

    #[test]
    fn traffic_heading_matches_capture_scope() {
        use crate::test_support::test_app;
        use crate::ui::test_support::render;
        let app = test_app();
        for (interface, expected) in [(Some("lo0"), "lo0"), (Some("any"), "all interfaces")] {
            app.set_current_interface_for_test(interface.map(str::to_owned));
            let output = render(140, 42, |f| {
                draw_graph_tab(f, &app, &[], &UiState::default(), f.area());
            });
            assert!(output.contains(&format!("Traffic Over Time · {expected} · 60s")));
        }
    }

    #[test]
    fn process_panel_uses_available_cells_and_rows() {
        let name = "日本語-e\u{301}-network-service-with-a-long-name";
        let mut traffic = HashMap::from([(name, 999_999.0)]);
        // Stable names make the visible cutoff independent of map iteration.
        const NAMES: [&str; 12] = [
            "p00", "p01", "p02", "p03", "p04", "p05", "p06", "p07", "p08", "p09", "p10", "p11",
        ];
        for (index, name) in NAMES.iter().enumerate() {
            traffic.insert(*name, (12 - index) as f64);
        }
        for width in [28, 80, 160] {
            let output = crate::ui::test_support::render(width, 10, |f| {
                draw_top_processes(f, &traffic, Rect::new(0, 0, width, 10), RateUnit::Bytes);
            });
            assert!(
                output.contains("p06"),
                "the eighth process must use the available row: {output}"
            );
            assert!(!output.contains("p07"));
            let expected = truncate_with_ellipsis(name, usize::from(width - 13));
            let buffer = crate::ui::test_support::render_buffer(width, 10, |f| {
                draw_top_processes(f, &traffic, Rect::new(0, 0, width, 10), RateUnit::Bytes);
            });
            // Compare rendered graphemes, omitting the continuation cells of wide glyphs.
            let mut rendered = String::new();
            let mut x = 0;
            while x < width - 13 {
                let symbol = buffer[(x, 2)].symbol();
                rendered.push_str(symbol);
                x += crate::ui::format::cell_width(symbol).max(1) as u16;
            }
            assert_eq!(rendered.trim_end(), expected);
            assert_eq!(buffer[(width - 1, 1)].symbol(), "X");
            assert_eq!(buffer[(width - 1, 2)].symbol(), "s");
        }
    }

    fn test_connection(
        port: u16,
        process: &str,
        rate: f64,
        state: TcpState,
        historic: bool,
    ) -> Connection {
        let mut connection = Connection::new(
            Protocol::Tcp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
            ProtocolState::Tcp(state),
        );
        connection.process_name = Some(process.to_string());
        connection.current_incoming_rate_bps = rate;
        connection.is_historic = historic;
        connection
    }

    #[test]
    fn analytics_aggregate_active_connections_once() {
        let connections = vec![
            test_connection(1000, "alpha", 10.0, TcpState::Established, false),
            test_connection(1001, "alpha", 20.0, TcpState::TimeWait, false),
            test_connection(1002, "beta", 5.0, TcpState::Established, false),
            test_connection(1003, "old", 100.0, TcpState::Closed, true),
        ];

        let analytics = GraphAnalytics::from_connections(&connections);

        assert_eq!(analytics.app_distribution.total(), 3);
        assert_eq!(analytics.process_traffic.get("alpha"), Some(&30.0));
        assert_eq!(analytics.process_traffic.get("beta"), Some(&5.0));
        assert!(!analytics.process_traffic.contains_key("old"));
        assert_eq!(
            analytics.tcp_state_counts[tcp_state_index(&TcpState::Established)],
            2
        );
        assert_eq!(
            analytics.tcp_state_counts[tcp_state_index(&TcpState::TimeWait)],
            1
        );
        assert_eq!(
            analytics.tcp_state_counts[tcp_state_index(&TcpState::Closed)],
            0
        );
    }

    #[test]
    fn top_process_selection_only_sorts_the_requested_prefix() {
        let traffic = HashMap::from([
            ("one", 1.0),
            ("two", 2.0),
            ("three", 3.0),
            ("four", 4.0),
            ("five", 5.0),
            ("six", 6.0),
            ("seven", 7.0),
            ("eight", 8.0),
        ]);

        let top = select_top_processes(&traffic, 3);

        assert_eq!(top, vec![("eight", 8.0), ("seven", 7.0), ("six", 6.0)]);
        assert!(select_top_processes(&traffic, 0).is_empty());
    }

    #[test]
    fn lifecycle_rates_keep_low_activity_visible() {
        assert_eq!(format_lifecycle_rate(0), "0/s");
        assert_eq!(format_lifecycle_rate(2), "0.2/s");
        assert_eq!(format_lifecycle_rate(20), "2/s");
    }

    #[test]
    fn m_key_toggles_between_mirrored_and_split_traffic_views() {
        use crate::network::types::ConnectionLifecycleSample;
        use crate::test_support::test_app;
        use crate::ui::test_support::{empty_ctx, render};

        let app = test_app();
        let mut history = TrafficHistory::new(60);
        for _ in 0..4 {
            history.add_sample_with_lifecycle(
                8192,
                2048,
                ConnectionLifecycleSample::default(),
                0,
                0,
                None,
            );
        }
        app.set_traffic_history_for_test(history);

        let mut ui_state = UiState {
            selected_tab: 3,
            ..Default::default()
        };
        assert!(ui_state.graph_mirrored);
        let mirrored = render(140, 40, |f| {
            draw_graph_tab(f, &app, &[], &ui_state, f.area());
        });
        assert!(mirrored.contains("0┼"));

        let regions = ClickableRegions::default();
        let m_key = KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE);
        let mut ctx = empty_ctx(&app, &mut ui_state, &regions);
        assert!(GraphTab.handle_key(m_key, &mut ctx).is_some());
        assert!(!ui_state.graph_mirrored);

        let split = render(140, 40, |f| {
            draw_graph_tab(f, &app, &[], &ui_state, f.area());
        });
        assert!(!split.contains("0┼"));
        assert!(split.contains("↓ RX Now"));
        assert!(split.contains("↑ TX Now"));

        // Compact non-Traffic sections leave `m` unclaimed.
        ui_state.graph_compact.set(true);
        ui_state.graph_section = GraphSection::Health;
        let mut ctx = empty_ctx(&app, &mut ui_state, &regions);
        assert!(GraphTab.handle_key(m_key, &mut ctx).is_none());
        assert!(!ui_state.graph_mirrored);
    }

    #[test]
    fn w_key_toggles_between_sixty_and_thirty_second_graph_windows() {
        use std::time::{Duration, Instant};

        use crate::network::types::ConnectionLifecycleSample;
        use crate::test_support::test_app;
        use crate::ui::test_support::{empty_ctx, render};

        let app = test_app();
        let mut history = TrafficHistory::new(120);
        let now = Instant::now();
        // Old spike 54.5s ago (outside the newest 30s), quiet recent traffic.
        for i in 0..120 {
            let timestamp = now - Duration::from_millis((119 - i) as u64 * 500);
            let rx = if i == 10 { 65_536 } else { 4_096 };
            history.add_sample_at(
                timestamp,
                Some((rx, 1_024)),
                ConnectionLifecycleSample::default(),
                0,
                0,
                None,
            );
        }
        app.set_traffic_history_for_test(history);

        let mut ui_state = UiState {
            selected_tab: 3,
            ..Default::default()
        };
        assert_eq!(ui_state.graph_window, GraphWindow::SixtySeconds);
        let sixty = render(140, 40, |f| {
            draw_graph_tab(f, &app, &[], &ui_state, f.area());
        });
        assert!(sixty.contains("60s · B/s"), "{sixty}");
        assert!(sixty.contains("-60s"), "{sixty}");
        assert!(sixty.contains("peak 64.00 KiB/s"), "{sixty}");
        assert!(sixty.contains("64Ki│"), "{sixty}");

        let regions = ClickableRegions::default();
        let w_key = KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE);
        let mut ctx = empty_ctx(&app, &mut ui_state, &regions);
        assert!(GraphTab.handle_key(w_key, &mut ctx).is_some());
        assert_eq!(ui_state.graph_window, GraphWindow::ThirtySeconds);

        let thirty = render(140, 40, |f| {
            draw_graph_tab(f, &app, &[], &ui_state, f.area());
        });
        assert!(thirty.contains("30s · B/s"), "{thirty}");
        assert!(
            thirty.contains("-30s") && thirty.contains("-15s"),
            "{thirty}"
        );
        assert!(thirty.contains("peak  4.00 KiB/s"), "{thirty}");
        assert!(thirty.contains("4Ki│"), "{thirty}");
        assert!(!thirty.contains("64Ki│"), "{thirty}");

        // Compact non-Traffic sections leave `w` unclaimed.
        ui_state.graph_compact.set(true);
        ui_state.graph_section = GraphSection::Health;
        let mut ctx = empty_ctx(&app, &mut ui_state, &regions);
        assert!(GraphTab.handle_key(w_key, &mut ctx).is_none());
        assert_eq!(ui_state.graph_window, GraphWindow::ThirtySeconds);
    }
}
