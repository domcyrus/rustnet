//! Process traffic browser with shared capture context and inline inspection.

use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::Color,
    text::{Line, Span},
    widgets::{Cell, Paragraph, Row, Table, TableState, Wrap},
};

use crate::app::App;
use crate::network::process_activity::{ProcessActivity, ProcessActivitySnapshot};
use crate::ui::{
    ActivityDirection, ActivitySection, ActivitySort, ActivityView, ClickAction, ClickableRegions,
    Component, ComponentContext, Effect, HandlerContext, RateUnit, UiState, draw_placeholder,
    format::{
        cell_width, ellipsize_left, format_bytes, format_rate, format_rate_compact,
        truncate_with_ellipsis,
    },
    section_header, section_title,
    state::Motion,
    theme, try_handle_pane_scroll, try_handle_pane_wheel,
    widgets::{
        glow_bar,
        scrollbar::{draw_scrollbar, draw_scrolled_text},
    },
};

pub(in crate::ui) struct ActivityTab;

fn capture_only(state: &UiState) -> bool {
    state.section_navigation && state.activity_section == ActivitySection::Capture
}

pub(in crate::ui) fn overview_query(state: &UiState) -> Option<String> {
    let selected = if matches!(
        state.activity_view,
        ActivityView::Processes | ActivityView::ProcessDetails
    ) {
        state.activity_members.borrow().selected.clone()
    } else {
        state.activity_table.borrow().selected.clone()
    };
    selected?.connection_filter_query()
}

impl Component for ActivityTab {
    fn draw(
        &mut self,
        f: &mut Frame,
        area: Rect,
        ctx: &ComponentContext<'_>,
        regions: &mut ClickableRegions,
    ) -> Result<()> {
        draw_activity(f, ctx.app, ctx.ui_state, area, regions);
        Ok(())
    }

    fn handle_key(&mut self, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> Option<Vec<Effect>> {
        let state = &mut ctx.ui_state;
        if capture_only(state) {
            if key.code == KeyCode::Esc {
                state.activity_section = ActivitySection::Applications;
                return Some(Vec::new());
            }
            return try_handle_pane_scroll(
                key,
                usize::from(state.activity_capture_scroll.viewport_rows()),
                &mut state.activity_capture_scroll,
            );
        }
        if key.code == KeyCode::Char('o') && key.modifiers == KeyModifiers::NONE {
            if let Some(query) = overview_query(state) {
                state.filter_query = query;
                state.filter_cursor_position = state.filter_query.len();
                state.filter_mode = false;
                state.show_historic = true;
                ctx.app.set_show_historic(true);
                state.overview_section = crate::ui::OverviewSection::Connections;
                state.jump_to_tab(0);
                state.scroll_offset = 0;
                state.grouped_scroll_offset = 0;
                state.selected_group = None;
                state.set_connection_key(None);
                return Some(vec![Effect::RefreshData]);
            }
            return Some(Vec::new());
        }
        if state.activity_is_details() {
            if key.code == KeyCode::Esc {
                state.activity_view = if state.activity_view == ActivityView::ProcessDetails {
                    ActivityView::Processes
                } else {
                    ActivityView::Applications
                };
                return Some(Vec::new());
            }
            if key.code == KeyCode::Enter && state.activity_view == ActivityView::ApplicationDetails
            {
                state.activity_view = ActivityView::Processes;
                return Some(Vec::new());
            }
            let scroll = if state.activity_view == ActivityView::ProcessDetails {
                &mut state.activity_process_scroll
            } else {
                &mut state.activity_details_scroll
            };
            return try_handle_pane_scroll(key, usize::from(scroll.viewport_rows()), scroll);
        }
        match (key.code, key.modifiers) {
            (KeyCode::Char('d'), KeyModifiers::NONE) => {
                state.activity_direction = state.activity_direction.toggle()
            }
            (KeyCode::Char('m'), KeyModifiers::NONE) => {
                state.activity_mirrored = !state.activity_mirrored
            }
            (KeyCode::Char('s'), KeyModifiers::NONE) => {
                state.activity_sort = state.activity_sort.next();
                state.activity_sort_ascending = state.activity_sort == ActivitySort::Process;
            }
            (KeyCode::Char('S'), _) | (KeyCode::Char('s'), KeyModifiers::SHIFT) => {
                state.activity_sort_ascending = !state.activity_sort_ascending
            }
            (KeyCode::Esc, _) => {
                if state.activity_view == ActivityView::Processes {
                    state.activity_view = ActivityView::ApplicationDetails;
                } else {
                    state.jump_to_tab(0);
                }
            }
            (KeyCode::Enter, _) => state.open_activity_details(),
            _ => {
                let page = state.activity_list().borrow().viewport.max(1);
                let motion = match (key.code, key.modifiers) {
                    (KeyCode::Up, _) | (KeyCode::Char('k'), _) => Motion::Up,
                    (KeyCode::Down, _) | (KeyCode::Char('j'), _) => Motion::Down,
                    (KeyCode::PageUp, _) | (KeyCode::Char('b'), KeyModifiers::CONTROL) => {
                        Motion::PageUp(page)
                    }
                    (KeyCode::PageDown, _) | (KeyCode::Char('f'), KeyModifiers::CONTROL) => {
                        Motion::PageDown(page)
                    }
                    (KeyCode::Home, _) | (KeyCode::Char('g'), KeyModifiers::NONE) => Motion::First,
                    (KeyCode::End, _)
                    | (KeyCode::Char('G'), _)
                    | (KeyCode::Char('g'), KeyModifiers::SHIFT) => Motion::Last,
                    _ => return None,
                };
                state.activity_list().borrow_mut().move_selection(motion);
            }
        }
        Some(Vec::new())
    }

    fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        ctx: &mut HandlerContext<'_>,
    ) -> Option<Vec<Effect>> {
        let state = &mut ctx.ui_state;
        let point = (mouse.column, mouse.row).into();
        if state.activity_capture_area.get().contains(point) {
            return try_handle_pane_wheel(mouse, &mut state.activity_capture_scroll);
        }
        if capture_only(state) {
            return None;
        }
        if state.activity_is_details() {
            let scroll = if state.activity_view == ActivityView::ProcessDetails {
                &mut state.activity_process_scroll
            } else {
                &mut state.activity_details_scroll
            };
            return try_handle_pane_wheel(mouse, scroll);
        }
        let mut table = state.activity_list().borrow_mut();
        if !table.area.contains(point) {
            return None;
        }
        // Wheel motion clamps at the ends rather than wrapping across the list.
        let motion = match mouse.kind {
            MouseEventKind::ScrollUp => Motion::PageUp(1),
            MouseEventKind::ScrollDown => Motion::PageDown(1),
            _ => return None,
        };
        table.move_selection(motion);
        Some(Vec::new())
    }
}

/// Leave at least 80 columns for processes, 36 for capture, and a gutter.
/// The full capture summary must fit vertically to avoid a second keyboard focus.
pub(in crate::ui) fn compact_layout(area: Rect) -> bool {
    area.width < 120 || area.height < 25
}

#[derive(Debug, Clone)]
struct InterfaceBasis {
    label: String,
    tx_window_bytes: u64,
    rx_window_bytes: u64,
    exact: bool,
}

fn interface_basis(app: &App) -> InterfaceBasis {
    let windows = app.get_interface_traffic_windows();
    if let Some(name) = app.get_current_interface()
        && name != "any"
        && let Some(window) = windows.get(&name)
    {
        return InterfaceBasis {
            label: name,
            tx_window_bytes: window.tx_bytes,
            rx_window_bytes: window.rx_bytes,
            exact: true,
        };
    }

    let tx_window_bytes = windows.values().map(|window| window.tx_bytes).sum();
    let rx_window_bytes = windows.values().map(|window| window.rx_bytes).sum();
    InterfaceBasis {
        label: "host aggregate".to_string(),
        tx_window_bytes,
        rx_window_bytes,
        exact: false,
    }
}

fn draw_activity(
    f: &mut Frame,
    app: &App,
    state: &UiState,
    area: Rect,
    regions: &mut ClickableRegions,
) {
    let snapshot = app.get_process_activity_snapshot();
    let basis = interface_basis(app);
    state.activity_capture_area.set(Rect::default());
    if capture_only(state) {
        draw_capture(f, &snapshot, &basis, state, area);
        return;
    }
    // Keep room for the browser and capture context before adding dashboard panels.
    let dashboard = !state.section_navigation
        && state.activity_view == ActivityView::Applications
        && area.height >= 34;
    let panels = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(if dashboard { 1 } else { 0 }),
        Constraint::Length(if dashboard { 9 } else { 0 }),
    ])
    .split(area);
    if dashboard {
        let summaries = Layout::horizontal([Constraint::Percentage(50); 2])
            .spacing(2)
            .split(panels[2]);
        draw_application_share(
            f,
            &snapshot,
            state.activity_direction,
            summaries[0],
            &state.bar_animations,
        );
        draw_interface_share(
            f,
            app,
            state.activity_direction,
            state.rate_unit,
            summaries[1],
            &state.bar_animations,
        );
    }
    let main = Layout::vertical([
        Constraint::Length(
            if state.activity_is_details() || state.activity_view == ActivityView::Processes {
                0
            } else if state.section_navigation {
                2
            } else {
                1
            },
        ),
        Constraint::Min(0),
    ])
    .split(panels[0]);
    draw_summary(f, &snapshot, &basis, state, main[0]);
    let columns = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(if state.section_navigation { 0 } else { 36 }),
    ])
    .spacing(if state.section_navigation { 0 } else { 2 })
    .split(main[1]);
    if !state.section_navigation {
        draw_capture(f, &snapshot, &basis, state, columns[1]);
    }
    if state.activity_is_details() {
        draw_process_details(f, &snapshot, &basis, state, columns[0]);
        return;
    }
    draw_process_table(f, &snapshot, state, columns[0], regions);
}

/// The summaries use the same 60-second window as the table's share column.
/// Live rates retain fixed slots while bar lengths follow accumulated traffic.
fn draw_application_share(
    f: &mut Frame,
    snapshot: &ProcessActivitySnapshot,
    direction: ActivityDirection,
    area: Rect,
    animation: &glow_bar::BarAnimations,
) {
    let inner = section_header(
        f,
        area,
        section_title(format!(
            "Application share · {} · 60s",
            direction.rate_label()
        )),
    );
    let inner = Rect::new(
        inner.x + 2,
        inner.y,
        inner.width.saturating_sub(2),
        inner.height,
    );
    let mut applications: Vec<_> = snapshot
        .applications
        .iter()
        .filter(|application| window_bytes(application, direction) > 0)
        .collect();
    applications.sort_by(|a, b| {
        window_bytes(b, direction)
            .cmp(&window_bytes(a, direction))
            .then_with(|| a.identity.name.cmp(&b.identity.name))
    });
    if applications.is_empty() {
        draw_placeholder(f, inner, "No application traffic in the last 60s");
        return;
    }
    let name_width = (inner.width / 3).min(24);
    let bar_width = inner.width.saturating_sub(name_width + 9);
    let rows = applications
        .into_iter()
        .take(usize::from(inner.height))
        .map(|application| {
            let share = window_share(application, direction);
            Row::new(vec![
                Cell::from(truncate_with_ellipsis(
                    &application.identity.name,
                    usize::from(name_width),
                ))
                .style(theme::fg(if application.identity.attributed {
                    theme::text()
                } else {
                    theme::warn()
                })),
                Cell::from(Line::from(animation.spans(
                    format!("activity/share/{direction:?}/{:?}", application.identity),
                    share / 100.0,
                    usize::from(bar_width),
                    direction_color(direction),
                ))),
                right_cell(format!("{share:.1}%")).style(theme::fg(direction_color(direction))),
            ])
        });
    f.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(name_width),
                Constraint::Length(bar_width),
                Constraint::Length(7),
            ],
        )
        .column_spacing(1),
        inner,
    );
}

fn draw_interface_share(
    f: &mut Frame,
    app: &App,
    direction: ActivityDirection,
    rate_unit: RateUnit,
    area: Rect,
    animation: &glow_bar::BarAnimations,
) {
    let inner = section_header(
        f,
        area,
        section_title(format!(
            "Interfaces · {} share 60s · live rates",
            direction.rate_label()
        )),
    );
    let inner = Rect::new(
        inner.x + 2,
        inner.y,
        inner.width.saturating_sub(2),
        inner.height,
    );
    let windows = app.get_interface_traffic_windows();
    let mut rates: Vec<_> = app.get_interface_rates().into_iter().collect();
    if rates.is_empty() {
        draw_placeholder(f, inner, "Waiting for interface counters...");
        return;
    }
    let bytes = |name: &String| {
        windows
            .get(name)
            .map_or(0, |window| direction.pick(window.tx_bytes, window.rx_bytes))
    };
    rates.sort_by(|a, b| bytes(&b.0).cmp(&bytes(&a.0)).then_with(|| a.0.cmp(&b.0)));
    let total: f64 = rates.iter().map(|(name, _)| bytes(name) as f64).sum();
    let name_width = 12;
    let bar_width = inner.width.saturating_sub(name_width + 35);
    let rows = rates
        .into_iter()
        .take(usize::from(inner.height))
        .map(|(name, rate)| {
            let fraction = if total == 0.0 {
                0.0
            } else {
                bytes(&name) as f64 / total
            };
            Row::new(vec![
                Cell::from(truncate_with_ellipsis(&name, usize::from(name_width))),
                Cell::from(Line::from(animation.spans(
                    format!("activity/interface/{direction:?}/{name}"),
                    fraction,
                    usize::from(bar_width),
                    direction_color(direction),
                ))),
                Cell::from(summary_rate("TX", rate.tx_bytes_per_sec as f64, rate_unit))
                    .style(theme::fg(theme::tx())),
                Cell::from(summary_rate("RX", rate.rx_bytes_per_sec as f64, rate_unit))
                    .style(theme::fg(theme::rx())),
            ])
        });
    f.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(name_width),
                Constraint::Length(bar_width),
                Constraint::Length(16),
                Constraint::Length(16),
            ],
        )
        .column_spacing(1),
        inner,
    );
}

fn coverage_text(fraction: Option<f64>, exact: bool) -> String {
    fraction.map_or_else(
        || "n/a".to_string(),
        |f| format!("{}{:.1}%", if exact { "" } else { "~" }, f * 100.0),
    )
}

/// Fixed numeric and unit slots keep both directions anchored as rates cross
/// digit and unit boundaries, including the idle placeholder.
fn summary_rate(label: &str, rate: f64, rate_unit: RateUnit) -> String {
    let formatted = format_rate(rate, rate_unit);
    let (value, unit) = formatted.split_once(' ').unwrap_or((&formatted, ""));
    // Very large giga values use scientific notation instead of widening the slot.
    if value.len() > 7 {
        let value = format!("{:.1e}", rate_unit.giga_value(rate));
        format!("{label} {value:>7} {unit:<5}")
    } else {
        format!("{label} {value:>7} {unit:<5}")
    }
}

fn draw_summary(
    f: &mut Frame,
    snapshot: &ProcessActivitySnapshot,
    basis: &InterfaceBasis,
    state: &UiState,
    area: Rect,
) {
    let mut rates = Line::from(vec![
        Span::styled(
            summary_rate("TX", snapshot.current_tx_bps, state.rate_unit),
            theme::bold_fg(theme::tx()),
        ),
        Span::raw("   "),
        Span::styled(
            summary_rate("RX", snapshot.current_rx_bps, state.rate_unit),
            theme::bold_fg(theme::rx()),
        ),
    ]);
    if state.has_active_filter() {
        rates
            .spans
            .push(Span::styled(" · all traffic", theme::fg(theme::muted())));
    }
    let coverage = |direction| {
        coverage_text(
            coverage_fraction(
                snapshot_window_bytes(snapshot, direction),
                interface_window_bytes(basis, direction),
            ),
            basis.exact,
        )
    };
    let line = Line::styled(
        format!(
            "Coverage 60s: TX {}  RX {}",
            coverage(ActivityDirection::Egress),
            coverage(ActivityDirection::Ingress)
        ),
        theme::fg(theme::muted()),
    );
    f.render_widget(Paragraph::new(vec![rates, line]), area);
}

fn heading(label: &str) -> Line<'static> {
    Line::styled(label.to_owned(), theme::bold_fg(theme::heading()))
}

fn field(label: &str, value: impl std::fmt::Display) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label}: "), theme::fg(theme::muted())),
        Span::raw(value.to_string()),
    ])
}

fn rule(width: u16) -> Line<'static> {
    Line::styled("─".repeat(usize::from(width)), theme::fg(theme::border()))
}

/// Both the sidebar and the compact section render these same lines.
fn draw_capture(
    f: &mut Frame,
    snapshot: &ProcessActivitySnapshot,
    basis: &InterfaceBasis,
    state: &UiState,
    area: Rect,
) {
    state.activity_capture_area.set(area);
    let inner = section_header(f, area, section_title(" Capture"));
    let mut lines = vec![heading("Coverage · last 60s"), field("Basis", &basis.label)];
    let mut bars = Vec::new();
    for direction in [ActivityDirection::Egress, ActivityDirection::Ingress] {
        let captured = snapshot_window_bytes(snapshot, direction);
        let interface = interface_window_bytes(basis, direction);
        let fraction = coverage_fraction(captured, interface);
        let mut coverage = vec![Span::styled(
            format!(
                "{:<12}",
                format!(
                    "{} {}",
                    direction.rate_label(),
                    coverage_text(fraction, basis.exact)
                )
            ),
            theme::bold_fg(direction_color(direction)),
        )];
        if let Some(fraction) = fraction {
            bars.push((lines.len(), direction, fraction));
            coverage.extend(glow_bar::themed_spans(
                fraction,
                usize::from(inner.width.saturating_sub(14)),
                direction_color(direction),
            ));
        }
        lines.push(Line::from(coverage));
        lines.push(field("Captured", format_bytes(captured)));
        lines.push(field("Interface", format_bytes(interface)));
    }
    lines.push(rule(inner.width.saturating_sub(2)));
    lines.push(heading("Attribution · retained traffic"));
    for direction in [ActivityDirection::Egress, ActivityDirection::Ingress] {
        let retained = direction.pick(snapshot.retained_tx_bytes, snapshot.retained_rx_bytes);
        let attributed = direction.pick(snapshot.attributed_tx_bytes, snapshot.attributed_rx_bytes);
        let percentage =
            direction.pick(snapshot.tx_attribution_pct(), snapshot.rx_attribution_pct());
        lines.push(Line::styled(
            format!("{} {percentage:.1}% mapped", direction.rate_label()),
            theme::bold_fg(direction_color(direction)),
        ));
        lines.push(field("Mapped", format_bytes(attributed)));
        lines.push(field(
            "Unknown",
            format_bytes(retained.saturating_sub(attributed)),
        ));
        lines.push(field("Retained", format_bytes(retained)));
    }
    let text_width = inner.width.saturating_sub(2).max(1);
    let wrapped_rows = |lines: &[Line<'_>]| {
        Paragraph::new(lines.to_vec())
            .wrap(Wrap { trim: false })
            .line_count(text_width)
    };
    let offset = usize::from(
        state.activity_capture_scroll.clamp_for_render(
            u16::try_from(wrapped_rows(&lines))
                .unwrap_or(u16::MAX)
                .saturating_sub(inner.height),
        ),
    );
    for (index, direction, fraction) in bars {
        let row = wrapped_rows(&lines[..index]);
        if (offset..offset + usize::from(inner.height)).contains(&row) {
            lines[index].spans.truncate(1);
            lines[index].spans.extend(state.bar_animations.spans(
                format!("activity/coverage/{direction:?}/{}", basis.label),
                fraction,
                usize::from(inner.width.saturating_sub(14)),
                direction_color(direction),
            ));
        }
    }
    draw_scrolled_text(
        f,
        inner,
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        &state.activity_capture_scroll,
    );
}

fn draw_process_details(
    f: &mut Frame,
    snapshot: &ProcessActivitySnapshot,
    basis: &InterfaceBasis,
    state: &UiState,
    area: Rect,
) {
    let individual = state.activity_view == ActivityView::ProcessDetails;
    let selected = if individual {
        state.activity_members.borrow().selected.clone()
    } else {
        state.activity_table.borrow().selected.clone()
    };
    let records = if individual {
        &snapshot.processes
    } else {
        &snapshot.applications
    };
    let scroll = if individual {
        &state.activity_process_scroll
    } else {
        &state.activity_details_scroll
    };
    let title = selected.as_ref().map_or_else(
        || " Activity details".to_string(),
        |id| {
            format!(
                " {} · {}",
                if individual { "Process" } else { "Application" },
                id.display_name()
            )
        },
    );
    let inner = section_header(
        f,
        area,
        section_title(truncate_with_ellipsis(
            &title,
            usize::from(area.width.saturating_sub(1)),
        )),
    );
    let Some(process) = records
        .iter()
        .find(|process| Some(&process.identity) == selected.as_ref())
    else {
        scroll.clamp_for_render(0);
        draw_placeholder(f, inner, "No longer retained. Esc returns to the list.");
        return;
    };
    let members: Vec<_> = snapshot
        .processes
        .iter()
        .filter(|member| member.identity.application_identity() == process.identity)
        .collect();
    let attribution = if individual {
        if process.identity.attributed {
            "Mapped"
        } else {
            "Unknown"
        }
    } else {
        let mapped = members
            .iter()
            .filter(|member| member.identity.attributed)
            .count();
        if mapped == 0 {
            "Unknown"
        } else if mapped == members.len() {
            "Mapped"
        } else {
            "Mixed"
        }
    };
    let mut lines = vec![
        field(
            if individual { "Process" } else { "Application" },
            &process.identity.name,
        ),
        field("Interface basis", &basis.label),
        field("Attribution", attribution),
        field(
            "Connections",
            format!(
                "{} active / {} retained",
                process.active_connections, process.total_connections
            ),
        ),
        field(
            "Remote peers",
            format!(
                "{}{}",
                process.unique_destinations,
                if process.destinations_truncated {
                    "+"
                } else {
                    ""
                }
            ),
        ),
    ];
    if individual {
        lines.insert(
            1,
            field(
                "PID",
                process
                    .identity
                    .pid
                    .map_or_else(|| "-".into(), |pid| pid.to_string()),
            ),
        );
    } else {
        lines.insert(1, field("Processes", members.len()));
    }
    for direction in [ActivityDirection::Egress, ActivityDirection::Ingress] {
        lines.push(rule(inner.width.saturating_sub(2)));
        lines.push(heading(direction.display_name_with_rate()));
        lines.extend([
            field(
                "Current rate",
                format_rate(current_rate(process, direction), state.rate_unit),
            ),
            field(
                "Peak rate",
                format_rate(peak_rate(process, direction), state.rate_unit),
            ),
            field("Last 60s", format_bytes(window_bytes(process, direction))),
            field(
                "Share of captured 60s",
                format!("{:.1}%", window_share(process, direction)),
            ),
            field("Retained", format_bytes(retained_bytes(process, direction))),
            field(
                "Share of retained",
                format!("{:.1}%", retained_share(process, direction)),
            ),
        ]);
        let interface_bytes = interface_window_bytes(basis, direction)
            .max(snapshot_window_bytes(snapshot, direction));
        lines.push(field(
            "Share of interface 60s",
            coverage_text(
                coverage_fraction(window_bytes(process, direction), interface_bytes),
                basis.exact,
            ),
        ));
        if let Some(peer) = top_destination(process, direction) {
            lines.push(field("Top remote peer", peer.display_name()));
            if peer.label.is_some() {
                lines.push(field("Remote address", peer.remote_addr));
            }
        } else {
            lines.push(field("Top remote peer", "-"));
        }
    }
    draw_scrolled_text(
        f,
        inner,
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        scroll,
    );
}

fn coverage_fraction(captured_bytes: u64, interface_bytes: u64) -> Option<f64> {
    (interface_bytes > 0).then(|| (captured_bytes as f64 / interface_bytes as f64).min(1.0))
}

fn direction_color(direction: ActivityDirection) -> Color {
    direction.pick(theme::tx(), theme::rx())
}

fn current_rate(process: &ProcessActivity, direction: ActivityDirection) -> f64 {
    direction.pick(process.current_tx_bps, process.current_rx_bps)
}

fn peak_rate(process: &ProcessActivity, direction: ActivityDirection) -> f64 {
    direction.pick(process.peak_tx_bps, process.peak_rx_bps)
}

fn window_bytes(process: &ProcessActivity, direction: ActivityDirection) -> u64 {
    direction.pick(process.window_tx_bytes, process.window_rx_bytes)
}

fn retained_bytes(process: &ProcessActivity, direction: ActivityDirection) -> u64 {
    direction.pick(process.retained_tx_bytes, process.retained_rx_bytes)
}

fn window_share(process: &ProcessActivity, direction: ActivityDirection) -> f64 {
    direction.pick(process.window_tx_share, process.window_rx_share)
}

fn retained_share(process: &ProcessActivity, direction: ActivityDirection) -> f64 {
    direction.pick(process.retained_tx_share, process.retained_rx_share)
}

fn snapshot_window_bytes(snapshot: &ProcessActivitySnapshot, direction: ActivityDirection) -> u64 {
    direction.pick(snapshot.window_tx_bytes, snapshot.window_rx_bytes)
}

fn interface_window_bytes(basis: &InterfaceBasis, direction: ActivityDirection) -> u64 {
    direction.pick(basis.tx_window_bytes, basis.rx_window_bytes)
}

fn top_destination(
    process: &ProcessActivity,
    direction: ActivityDirection,
) -> Option<&crate::network::process_activity::DestinationActivity> {
    match direction {
        ActivityDirection::Egress => process.top_tx_destination.as_ref(),
        ActivityDirection::Ingress => process.top_rx_destination.as_ref(),
    }
}

fn sort_processes(
    mut processes: Vec<ProcessActivity>,
    sort: ActivitySort,
    ascending: bool,
    direction: ActivityDirection,
) -> Vec<ProcessActivity> {
    processes.sort_by(|a, b| {
        let ordering = match sort {
            ActivitySort::RetainedTx => {
                retained_bytes(a, direction).cmp(&retained_bytes(b, direction))
            }
            ActivitySort::WindowTx => window_bytes(a, direction).cmp(&window_bytes(b, direction)),
            ActivitySort::CurrentTx => {
                current_rate(a, direction).total_cmp(&current_rate(b, direction))
            }
            ActivitySort::AverageTx => direction
                .pick(a.average_tx_bps, a.average_rx_bps)
                .total_cmp(&direction.pick(b.average_tx_bps, b.average_rx_bps)),
            ActivitySort::PeakTx => peak_rate(a, direction).total_cmp(&peak_rate(b, direction)),
            ActivitySort::Connections => a.total_connections.cmp(&b.total_connections),
            ActivitySort::Destinations => a.unique_destinations.cmp(&b.unique_destinations),
            ActivitySort::Process => a
                .identity
                .name
                .to_lowercase()
                .cmp(&b.identity.name.to_lowercase())
                .then_with(|| a.identity.pid.cmp(&b.identity.pid)),
        };
        let ordering = if ascending {
            ordering
        } else {
            ordering.reverse()
        };
        ordering.then_with(|| {
            a.identity
                .name
                .cmp(&b.identity.name)
                .then_with(|| a.identity.pid.cmp(&b.identity.pid))
        })
    });
    processes
}

/// Keep the two readouts even when the terminal cannot fit the bars.
/// The ceiling covers the entire current application or PID list, so
/// scrolling and sorting never rescale the visible rows.
struct MirroredRates {
    half: usize,
    ceiling: f64,
    average: bool,
    unit: RateUnit,
}

impl MirroredRates {
    fn new(processes: &[ProcessActivity], room: u16, state: &UiState) -> Self {
        // Reserve 16 cells for the name, two five-cell rates, two gaps and the axis.
        let half = usize::from(room.saturating_sub(16 + 13) / 2).min(24);
        let average = state.activity_sort == ActivitySort::AverageTx;
        let ceiling = processes
            .iter()
            .map(|p| {
                let (rx, tx) = Self::rates(p, average);
                rx.max(tx)
            })
            .fold(0.0, f64::max);
        Self {
            half: if half >= 3 { half } else { 0 },
            ceiling,
            average,
            unit: state.rate_unit,
        }
    }

    fn rates(process: &ProcessActivity, average: bool) -> (f64, f64) {
        if average {
            (process.average_rx_bps, process.average_tx_bps)
        } else {
            (process.current_rx_bps, process.current_tx_bps)
        }
    }

    fn header(&self) -> Line<'static> {
        let (rx, tx) = if self.average {
            ("RX 2s", "TX 2s")
        } else {
            ("RX/s", "TX/s")
        };
        let axis = if self.half == 0 {
            String::new()
        } else {
            let max = format_rate_compact(self.ceiling, self.unit.compact_zero(), self.unit);
            let width = 2 * self.half + 1;
            let label = if width >= max.len() + 8 && self.ceiling > 0.0 {
                format!("← max {max} →")
            } else {
                "←│→".to_string()
            };
            format!("{label:^width$} ")
        };
        Line::from(format!("{rx:>5} {axis}{tx:>5}"))
    }

    fn cell(
        &self,
        process: &ProcessActivity,
        animation: &glow_bar::BarAnimations,
    ) -> Cell<'static> {
        let (rx, tx) = Self::rates(process, self.average);
        let rate = |value| format_rate_compact(value, "-", self.unit);
        let mut spans = vec![Span::styled(
            format!("{:>5} ", rate(rx)),
            theme::fg(theme::rx()),
        )];
        if self.half > 0 {
            let scale = self.ceiling.max(f64::MIN_POSITIVE);
            spans.extend(animation.mirrored_rates(
                &format!("activity/both/{}/{:?}", self.average, process.identity),
                rx / scale,
                tx / scale,
                self.half,
            ));
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled(
            format!("{:>5}", rate(tx)),
            theme::fg(theme::tx()),
        ));
        Cell::from(Line::from(spans))
    }
}

fn draw_process_table(
    f: &mut Frame,
    snapshot: &ProcessActivitySnapshot,
    state: &UiState,
    area: Rect,
    regions: &mut ClickableRegions,
) {
    let direction = state.activity_direction;
    let application = state.activity_table.borrow().selected.clone();
    let members = state.activity_view == ActivityView::Processes;
    let records = if members {
        snapshot
            .processes
            .iter()
            .filter(|process| Some(process.identity.application_identity()) == application)
            .cloned()
            .collect()
    } else {
        snapshot.applications.clone()
    };
    let processes = sort_processes(
        records,
        state.activity_sort,
        state.activity_sort_ascending,
        direction,
    );
    // Heading and column labels each occupy one row. Reserve the shared scrollbar gutter.
    let rows_area = Rect::new(
        area.x,
        area.y.saturating_add(area.height.min(2)),
        area.width,
        area.height.saturating_sub(2),
    );
    let mut browser = state.activity_list().borrow_mut();
    browser.prepare(
        processes.iter().map(|p| p.identity.clone()).collect(),
        rows_area,
    );
    let offset = browser.offset;
    let end = (offset + browser.viewport).min(processes.len());
    let range = if end > offset {
        format!(" {}-{end}/{} ", offset + 1, processes.len())
    } else {
        format!(" 0/{} ", processes.len())
    };
    let label = if members {
        application.as_ref().map_or_else(
            || "Processes".to_string(),
            |id| format!("{} · Processes", id.name),
        )
    } else {
        "Applications".to_string()
    };
    let both = state.activity_mirrored;
    let mode = if both { "Both" } else { direction.rate_label() };
    let sort = state.activity_sort.display_name(direction);
    let order = if state.activity_sort_ascending {
        "↑"
    } else {
        "↓"
    };
    let title_width = usize::from(area.width).saturating_sub(range.len() + 3);
    let mut title = format!(" {label} · {mode} · {sort} {order}");
    // In narrow mirrored lists the sort label is the only direction indicator.
    if both && cell_width(&title) > title_width {
        title = format!("{sort} {order} · {label}");
    }
    let title = truncate_with_ellipsis(&title, title_width);
    let inner = section_header(f, area, section_title(title));
    // Keep the range visible even when the title is shortened by the viewport.
    if usize::from(area.width) > range.len() + 4 && area.height > 0 {
        let x = area.right() - range.len() as u16;
        f.render_widget(
            Paragraph::new(Line::styled(range.clone(), theme::fg(theme::muted()))),
            Rect::new(x, area.y, range.len() as u16, 1),
        );
    }
    if processes.is_empty() {
        draw_placeholder(
            f,
            inner,
            if members {
                "No retained processes for this application."
            } else {
                "Waiting for application traffic..."
            },
        );
        return;
    }
    let width = inner.width.saturating_sub(2);
    let medium = width >= 100;
    let wide = width >= 130;
    // Leave room for the mirrored tracks before restoring secondary columns.
    let normal = width >= if both { 76 } else { 65 };
    let retained = !both || width >= 60;
    let dir = direction.rate_label();
    let mut headers = vec![Cell::from(if members { "Process" } else { "Application" })];
    let mut widths = vec![Constraint::Min(1)];
    if normal {
        headers.push(right_cell(if both {
            format!("{dir} 60s%")
        } else {
            "60s %".into()
        }));
        widths.push(Constraint::Length(7));
    }
    if retained {
        headers.push(right_cell(if both {
            format!("Retained {dir}")
        } else {
            "Retained".into()
        }));
        widths.push(Constraint::Length(if both { 11 } else { 10 }));
    }
    if normal {
        headers.push(right_cell("Conns"));
        widths.push(Constraint::Length(7));
    }
    if medium {
        if !both {
            headers.push(Cell::from("Share · 60s"));
            widths.push(Constraint::Length(12));
        }
        headers.push(Cell::from(if both {
            format!("Top {dir} peer")
        } else {
            "Top remote peer".into()
        }));
        widths.push(Constraint::Length(22));
    }
    if wide {
        headers.push(right_cell(if both {
            format!("Peak {dir}/s")
        } else {
            "Peak/s".into()
        }));
        widths.push(Constraint::Length(10));
    }
    // Account for the selection marker and all gaps, including the rate column.
    let fixed_width = widths
        .iter()
        .map(|constraint| match constraint {
            Constraint::Length(width) => *width,
            _ => 0,
        })
        .sum::<u16>()
        + widths.len() as u16
        + 2;
    let room = width.saturating_sub(fixed_width);
    let mirrored = both.then(|| MirroredRates::new(&processes, room, state));
    let (rate_header, rate_width) = if let Some(pair) = &mirrored {
        let header = pair.header();
        let len = header.width() as u16;
        (Cell::from(header), len)
    } else {
        let label = if state.activity_sort == ActivitySort::AverageTx {
            "2s Avg/s".to_string()
        } else {
            format!("{dir}/s")
        };
        (right_cell(label), 10)
    };
    headers.insert(1, rate_header);
    widths.insert(1, Constraint::Length(rate_width));
    let name_width = usize::from(room.saturating_sub(rate_width).max(1));
    let rows: Vec<_> = processes
        .iter()
        .enumerate()
        .skip(offset)
        .take(browser.viewport)
        .map(|(index, process)| {
            let name = process.identity.display_name();
            // Members share a name, so keep the PID at the end visible.
            let name = if both && process.identity.pid.is_some() {
                ellipsize_left(&name, name_width)
            } else {
                truncate_with_ellipsis(&name, name_width)
            };
            let mut cells = vec![
                Cell::from(name).style(if process.identity.attributed {
                    theme::fg(theme::text())
                } else {
                    theme::fg(theme::warn())
                }),
                if let Some(pair) = &mirrored {
                    pair.cell(process, &state.bar_animations)
                } else {
                    right_cell(format_rate_compact(
                        if state.activity_sort == ActivitySort::AverageTx {
                            direction.pick(process.average_tx_bps, process.average_rx_bps)
                        } else {
                            current_rate(process, direction)
                        },
                        "-",
                        state.rate_unit,
                    ))
                    .style(theme::fg(direction_color(direction)))
                },
            ];
            if normal {
                cells.push(right_cell(format!(
                    "{:.1}%",
                    window_share(process, direction)
                )));
            }
            if retained {
                cells.push(right_cell(format_bytes(retained_bytes(process, direction))));
            }
            if normal {
                cells.push(right_cell(format!(
                    "{}/{}",
                    process.active_connections, process.total_connections
                )));
            }
            if medium && !both {
                cells.push(Cell::from(Line::from(state.bar_animations.spans(
                    format!("activity/table/{direction:?}/{:?}", process.identity),
                    window_share(process, direction) / 100.0,
                    12,
                    direction_color(direction),
                ))));
            }
            if medium {
                cells.push(Cell::from(
                    top_destination(process, direction)
                        .map(|peer| peer.display_name())
                        .unwrap_or_else(|| "-".into()),
                ));
            }
            if wide {
                cells.push(right_cell(format_rate_compact(
                    peak_rate(process, direction),
                    "-",
                    state.rate_unit,
                )));
            }
            regions.register(
                Rect::new(rows_area.x, rows_area.y + (index - offset) as u16, width, 1),
                ClickAction::SelectActivityProcess(process.identity.clone()),
            );
            Row::new(cells)
        })
        .collect();
    let table = Table::new(rows, widths)
        .header(Row::new(headers).style(theme::bold_fg(theme::heading())))
        .row_highlight_style(theme::row_highlight())
        .highlight_symbol(Line::styled("▌ ", theme::fg(theme::accent())));
    let mut selection =
        TableState::default().with_selected(Some(browser.selected_index().saturating_sub(offset)));
    f.render_stateful_widget(table, Rect { width, ..inner }, &mut selection);
    draw_scrollbar(f, rows_area, processes.len(), offset, browser.viewport);
}

fn right_cell(value: impl Into<std::borrow::Cow<'static, str>>) -> Cell<'static> {
    Cell::from(Line::from(value.into()).right_aligned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::process_activity::ProcessIdentity;

    fn activity(name: &str, tx: u64, rx: u64, connections: u64) -> ProcessActivity {
        ProcessActivity {
            identity: ProcessIdentity {
                pid: Some(connections as u32),
                name: name.to_string(),
                attributed: true,
            },
            current_tx_bps: tx as f64,
            current_rx_bps: rx as f64,
            average_tx_bps: tx as f64,
            average_rx_bps: rx as f64,
            window_tx_bytes: tx,
            window_rx_bytes: rx,
            peak_tx_bps: tx as f64,
            peak_rx_bps: rx as f64,
            retained_tx_bytes: tx,
            retained_rx_bytes: rx,
            active_connections: connections as usize,
            total_connections: connections,
            unique_destinations: connections as usize,
            destinations_truncated: false,
            top_tx_destination: None,
            top_rx_destination: None,
            window_tx_share: 0.0,
            window_rx_share: 0.0,
            retained_tx_share: 0.0,
            retained_rx_share: 0.0,
        }
    }

    #[test]
    fn mirrored_scale_uses_both_directions_across_the_entire_list() {
        let mut rows = [
            activity("upload", 900, 20, 1),
            activity("download", 10, 1200, 2),
        ];
        rows[0].average_tx_bps = 800.0;
        rows[1].average_rx_bps = 300.0;
        let mut state = UiState::default();
        let live = MirroredRates::new(&rows, 60, &state);
        assert_eq!(live.ceiling, 1200.0);
        rows.reverse();
        state.activity_direction = ActivityDirection::Ingress;
        assert_eq!(MirroredRates::new(&rows, 60, &state).ceiling, live.ceiling);
        state.activity_sort = ActivitySort::AverageTx;
        let average = MirroredRates::new(&rows, 60, &state);
        assert_eq!(average.ceiling, 800.0);
        assert_eq!(average.header().width(), live.header().width());
    }

    #[test]
    fn average_sort_uses_the_selected_direction_instead_of_current_rate() {
        let mut burst = activity("burst", 10000, 100, 1);
        let mut steady = activity("steady", 1000, 200, 2);
        burst.average_tx_bps = 100.0;
        burst.average_rx_bps = 1000.0;
        steady.average_tx_bps = 500.0;
        steady.average_rx_bps = 500.0;
        for (direction, expected) in [
            (ActivityDirection::Egress, "steady"),
            (ActivityDirection::Ingress, "burst"),
        ] {
            let sorted = sort_processes(
                vec![burst.clone(), steady.clone()],
                ActivitySort::AverageTx,
                false,
                direction,
            );
            assert_eq!(sorted[0].identity.name, expected);
        }
    }

    #[test]
    fn live_summary_keeps_labels_numbers_and_units_anchored() {
        use crate::ui::test_support::render;
        assert_eq!(
            summary_rate("TX", 100_000.0 * 1024.0_f64.powi(3), RateUnit::Bytes),
            "TX   1.0e5 GiB/s"
        );
        for unit in RateUnit::ALL {
            assert_eq!(summary_rate("RX", f64::MAX, unit).len(), 16, "{unit:?}");
        }
        assert_eq!(
            summary_rate("TX", 12_500_000.0, RateUnit::Bits),
            "TX  100.00 Mbps "
        );
        let basis = InterfaceBasis {
            label: "eth0".into(),
            tx_window_bytes: 1,
            rx_window_bytes: 1,
            exact: true,
        };
        let state = UiState {
            filter_query: "firefox".into(),
            ..Default::default()
        };
        let rates = [
            0.0,
            1.0,
            9.0,
            99.0,
            1023.0,
            1024.0,
            999.99 * 1024.0,
            1024.0_f64.powi(2),
            999.99 * 1024.0_f64.powi(3),
        ];
        for width in [50, 80, 150] {
            for &tx in &rates {
                for &rx in &rates {
                    let snapshot = ProcessActivitySnapshot {
                        current_tx_bps: tx,
                        current_rx_bps: rx,
                        ..Default::default()
                    };
                    let output = render(width, 2, |f| {
                        draw_summary(f, &snapshot, &basis, &state, f.area())
                    });
                    let row = output.lines().next().unwrap();
                    assert_eq!(&row[0..3], "TX ");
                    assert_eq!(&row[19..22], "RX ");
                    assert_eq!(
                        &row[36..],
                        format!("· all traffic{}", " ".repeat(usize::from(width) - 49))
                    );
                    for (rate, value_start, unit_start) in [(tx, 3, 11), (rx, 22, 30)] {
                        let formatted = format_rate(rate, RateUnit::Bytes);
                        let (value, unit) = formatted.split_once(' ').unwrap_or((&formatted, ""));
                        assert_eq!(row[value_start..value_start + 7].trim(), value);
                        assert_eq!(row[unit_start..unit_start + 5].trim(), unit);
                    }
                }
            }
        }
    }

    #[test]
    fn interface_bars_follow_window_traffic_while_live_rates_keep_their_columns() {
        use crate::network::interface_stats::{InterfaceRates, InterfaceTrafficWindow};
        use crate::test_support::test_app;
        use crate::ui::test_support::render_buffer;
        let app = test_app();
        for (name, tx, rx) in [("接口", 75, 25), ("eth0", 25, 75)] {
            app.set_interface_rates_for_test(name, InterfaceRates::default());
            app.set_interface_traffic_window_for_test(
                name,
                InterfaceTrafficWindow {
                    tx_bytes: tx,
                    rx_bytes: rx,
                },
            );
        }
        for width in [59, 74, 100] {
            let before = render_buffer(width, 4, |f| {
                draw_interface_share(
                    f,
                    &app,
                    ActivityDirection::Egress,
                    RateUnit::Bytes,
                    f.area(),
                    &glow_bar::BarAnimations::default(),
                )
            });
            app.set_interface_rates_for_test(
                "接口",
                InterfaceRates {
                    tx_bytes_per_sec: 9_999_999,
                    rx_bytes_per_sec: 1_024,
                },
            );
            let after = render_buffer(width, 4, |f| {
                draw_interface_share(
                    f,
                    &app,
                    ActivityDirection::Egress,
                    RateUnit::Bytes,
                    f.area(),
                    &glow_bar::BarAnimations::default(),
                )
            });
            assert_eq!(after[(2, 1)].symbol(), "接");
            assert_eq!(after[(4, 1)].symbol(), "口");
            for x in 0..width - 33 {
                assert_eq!(before[(x, 1)], after[(x, 1)]);
            }
            for buffer in [&before, &after] {
                assert_eq!(buffer[(width - 33, 1)].symbol(), "T");
                assert_eq!(buffer[(width - 16, 1)].symbol(), "R");
            }
            let rx: String = (width - 16..width)
                .map(|x| after[(x, 1)].symbol())
                .collect();
            assert_eq!(rx, "RX    1.00 KiB/s");
            let ingress = render_buffer(width, 4, |f| {
                draw_interface_share(
                    f,
                    &app,
                    ActivityDirection::Ingress,
                    RateUnit::Bytes,
                    f.area(),
                    &glow_bar::BarAnimations::default(),
                )
            });
            assert_eq!(ingress[(2, 1)].symbol(), "e");
            app.set_interface_rates_for_test("接口", InterfaceRates::default());
        }
    }

    #[test]
    fn process_sorting_honors_metric_and_direction() {
        let processes = vec![activity("small", 1, 20, 9), activity("large", 10, 2, 1)];
        let sorted = sort_processes(
            processes.clone(),
            ActivitySort::RetainedTx,
            false,
            ActivityDirection::Egress,
        );
        assert_eq!(sorted[0].identity.name, "large");
        let sorted = sort_processes(
            processes.clone(),
            ActivitySort::PeakTx,
            false,
            ActivityDirection::Ingress,
        );
        assert_eq!(sorted[0].identity.name, "small");
        let sorted = sort_processes(
            processes.clone(),
            ActivitySort::PeakTx,
            false,
            ActivityDirection::Egress,
        );
        assert_eq!(sorted[0].identity.name, "large");
        let sorted = sort_processes(
            processes,
            ActivitySort::Connections,
            false,
            ActivityDirection::Ingress,
        );
        assert_eq!(sorted[0].identity.name, "small");
    }

    #[test]
    fn coverage_requires_interface_window_data() {
        assert_eq!(coverage_fraction(100, 0), None);
        assert_eq!(coverage_fraction(50, 100), Some(0.5));
        assert_eq!(coverage_fraction(120, 100), Some(1.0));
    }

    #[test]
    fn directional_bar_tips_preserve_the_theme_token() {
        for direction in [ActivityDirection::Egress, ActivityDirection::Ingress] {
            let color = direction_color(direction);
            let spans = glow_bar::themed_spans(0.625, 4, color);
            assert_eq!(spans[2].style, theme::fg(color));
        }
    }
}
