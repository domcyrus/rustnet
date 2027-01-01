//! Filter input line shown above the status bar while the user is typing
//! a filter. A single borderless row: accent " / " prompt, the query with
//! its cursor, and a muted right-side hint.
//!
//! It is an editing surface, not a status readout: once a query is
//! confirmed the row is gone, and the Connections title chip plus the tab
//! bar's activity dot carry the filter state instead.

use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::network::types::Connection;
use crate::ui::{UiState, theme};

/// Height of the filter line in rows.
pub(crate) const FILTER_INPUT_HEIGHT: u16 = 1;

pub(in crate::ui) fn draw_filter_input(
    f: &mut Frame,
    ui_state: &UiState,
    connections: &[Connection],
    area: Rect,
) {
    let mut query = ui_state.filter_query.clone();
    if ui_state.filter_cursor_position <= query.len() {
        query.insert(ui_state.filter_cursor_position, '|');
    }
    if ui_state.privacy.active() {
        query = query
            .chars()
            .map(|c| if c == '|' { c } else { '*' })
            .collect();
    }
    let hint = "↑↓ navigate · Enter confirm · Esc cancel ";

    let mut line = Line::from(vec![
        Span::styled(
            if ui_state.selected_tab == 0 {
                " / "
            } else {
                " Overview / "
            },
            theme::bold_fg(theme::accent()),
        ),
        Span::raw(query),
    ]);
    if let Some(suffix) = completion(ui_state, connections) {
        line.push_span(Span::styled(suffix, theme::fg(theme::muted())));
        line.push_span(Span::styled("  ⇥ Tab", theme::bold_fg(theme::accent())));
    }
    let hint_line = Line::from(Span::styled(hint, theme::fg(theme::muted()))).right_aligned();

    if line.width() + hint_line.width() < usize::from(area.width) {
        f.render_widget(Paragraph::new(hint_line), area);
    }
    f.render_widget(Paragraph::new(line), area);
}

/// Offer one suffix without changing the live filter or its byte cursor.
pub(in crate::ui) fn completion(state: &UiState, connections: &[Connection]) -> Option<String> {
    const FIELDS: &[&str] = &[
        "process:",
        "sni:",
        "state:",
        "proto:",
        "port:",
        "sport:",
        "dport:",
        "src:",
        "dst:",
        "service:",
        "pid:",
        "app:",
        "runtime:",
        "container:",
        #[cfg(feature = "kubernetes")]
        "pod:",
        #[cfg(feature = "kubernetes")]
        "ns:",
    ];
    if state.filter_cursor_position != state.filter_query.len() {
        return None;
    }
    let token = state.filter_query.rsplit(char::is_whitespace).next()?;
    if token.is_empty() {
        return None;
    }
    let Some((field, prefix)) = token.split_once(':') else {
        return FIELDS
            .iter()
            .find_map(|name| suffix(name, token).map(str::to_owned));
    };
    if prefix.starts_with('/') {
        return None;
    }
    let field = field.to_ascii_lowercase();
    // Keep work bounded even when thousands of connections match the live query.
    for c in connections.iter().take(256) {
        let suggest = |s: &str| suffix(s, prefix).map(str::to_owned);
        let value = match field.as_str() {
            "process" | "proc" => c.process_name.as_deref().and_then(suggest),
            "state" => suggest(&c.state()),
            "proto" | "protocol" => suggest(c.protocol.as_str()),
            "service" | "svc" => c.service_name.as_deref().and_then(suggest),
            "sni" | "host" | "hostname" => c
                .dpi_info
                .as_ref()
                .and_then(|dpi| dpi.application.hostname())
                .and_then(suggest)
                .or_else(|| {
                    c.attributed_hostname
                        .as_ref()
                        .and_then(|h| suggest(&h.name))
                }),
            "app" => c
                .dpi_info
                .as_ref()
                .and_then(|dpi| suggest(&dpi.application.to_string())),
            "src" => suggest(&c.local_addr.ip().to_string()),
            "dst" => suggest(&c.remote_addr.ip().to_string()),
            _ => return None,
        };
        if value.is_some() {
            return value;
        }
    }
    None
}

fn suffix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    if value.len() <= prefix.len()
        || !value.get(..prefix.len())?.eq_ignore_ascii_case(prefix)
        || value.starts_with('/')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    value.get(prefix.len()..)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literals_stay_single_tokens_on_unicode_boundaries() {
        assert_eq!(suffix("éclair", "é"), Some("clair"));
        assert_eq!(suffix("éclair", "e"), None);
        for unsafe_value in ["two words", "line\nbreak", "/regex/", "a\x1b"] {
            assert_eq!(suffix(unsafe_value, ""), None);
        }
    }
}
