//! Screen-sharing view. Build rows only from aliases, protocol enums and
//! numeric rates. Do not reuse free-form labels or render the normal chrome.
use std::hash::{BuildHasher, Hash, RandomState};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    widgets::{Cell, Paragraph, Row, Table},
};

use super::{
    App, Connection, Effect, PaneScroll, UiState, format::format_rate_compact, theme,
    try_handle_pane_scroll, widgets::scrollbar::draw_scrollbar,
};

#[derive(Default)]
pub(crate) struct PrivateView {
    pub(crate) enabled: bool,
    pub(super) scroll: PaneScroll,
    aliases: RandomState,
}

impl PrivateView {
    // A random key per session avoids a permanent mapping or a growing
    // directory of observed names. Aliases have display purposes only.
    fn alias(&self, category: &str, value: impl Hash) -> String {
        format!(
            "{:010x}",
            self.aliases.hash_one((category, value)) & 0x00ff_ffff_ffff
        )
    }

    pub(super) fn handle(&mut self, key: KeyEvent) -> Option<Vec<Effect>> {
        match (key.code, key.modifiers) {
            (KeyCode::Char('q'), _) | (KeyCode::Char('c'), KeyModifiers::CONTROL) => None,
            _ => {
                // Consume even unrecognized keys so no copy or navigation
                // fallback can act on an invisible underlying selection.
                let rows = usize::from(self.scroll.viewport_rows());
                Some(try_handle_pane_scroll(key, rows, &mut self.scroll).unwrap_or_default())
            }
        }
    }
}

pub(super) fn draw(f: &mut Frame, app: &App, state: &UiState, connections: &[Connection]) {
    let view = &state.private_view;
    let [title, area, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(f.area());
    f.render_widget(
        Paragraph::new(format!(
            " Private view · {} connections · session aliases",
            connections.len()
        ))
        .style(theme::bold_fg(theme::accent())),
        title,
    );
    let message = if state.quit_confirmation {
        " Press q again to quit"
    } else if app.capture_error().is_some() {
        " Capture error · details hidden · F4 reveals normal view"
    } else if app.is_loading() {
        " Loading connections…"
    } else {
        " ↑/↓ scroll · F4 reveals normal view · q quit"
    };
    f.render_widget(
        Paragraph::new(message).style(theme::status_bar_default()),
        footer,
    );

    let rows = area.height.saturating_sub(1);
    view.scroll.record_viewport(rows);
    let limit = usize::from(rows);
    let start = view
        .scroll
        .clamp_for_render_len(connections.len().saturating_sub(limit));
    let wide = area.width >= 68;
    let mut headers = vec!["Protocol", "Remote IP", "Host", "↓ RX", "↑ TX"];
    let mut widths = vec![8, 10, 10, 5, 5];
    if wide {
        headers.extend(["Local IP", "Process"]);
        widths.extend([10, 10]);
    }
    let data = connections.iter().skip(start).take(limit).map(|conn| {
        let host = conn
            .dpi_info
            .as_ref()
            .and_then(|dpi| dpi.application.hostname())
            .or_else(|| conn.attributed_hostname.as_ref().map(|h| h.name.as_str()));
        let mut cells = vec![
            Cell::from(if conn.is_historic {
                "closed"
            } else {
                conn.protocol.as_str()
            }),
            Cell::from(view.alias("ip", conn.remote_addr.ip())),
            Cell::from(host.map_or_else(
                || "—".into(),
                |s| view.alias("host", s.to_ascii_lowercase()),
            )),
            Cell::from(
                format_rate_compact(conn.current_incoming_rate_bps, "—", state.rate_unit)
                    .into_owned(),
            )
            .style(theme::fg(theme::rx())),
            Cell::from(
                format_rate_compact(conn.current_outgoing_rate_bps, "—", state.rate_unit)
                    .into_owned(),
            )
            .style(theme::fg(theme::tx())),
        ];
        if wide {
            cells.push(Cell::from(view.alias("ip", conn.local_addr.ip())));
            cells.push(Cell::from(
                conn.process_name
                    .as_ref()
                    .map_or_else(|| "—".into(), |name| view.alias("process", name)),
            ));
        }
        Row::new(cells)
    });
    let table = Table::new(data, widths.into_iter().map(Constraint::Length))
        .header(Row::new(headers).style(theme::bold_fg(theme::heading())));
    f.render_widget(
        table,
        Rect {
            width: area.width.saturating_sub(2),
            ..area
        },
    );
    if limit > 0 {
        draw_scrollbar(f, area, connections.len(), start, limit);
    }
}
