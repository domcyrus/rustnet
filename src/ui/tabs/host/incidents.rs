//! Rolling minute buckets over the bounded DNS evidence, independent of summary windows.
use std::{collections::BTreeMap, net::SocketAddr, time::SystemTime};

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::Rect,
    style::Modifier,
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
};

use crate::network::dns_analytics::{
    DNS_ISSUE_WINDOW, DnsAnalyticsSnapshot, DnsIssue, MAX_DNS_ISSUES,
};
use crate::ui::{
    PaneScroll, section_header, section_title, theme, widgets::scrollbar::draw_scrolled_text,
};

const MINUTES: usize = (DNS_ISSUE_WINDOW.as_secs() / 60) as usize;

pub(super) fn navigate(selection: &mut Option<usize>, key: KeyCode) -> bool {
    *selection = match (*selection, key) {
        (None, KeyCode::Char('i')) => Some(0),
        (Some(_), KeyCode::Char('i')) => None,
        (Some(m), KeyCode::Left) => Some((m + 1).min(MINUTES - 1)),
        (Some(m), KeyCode::Right) => Some(m.saturating_sub(1)),
        (Some(_), KeyCode::Char('w' | 'o')) => return true,
        _ => return false,
    };
    true
}

fn lines(issues: &[DnsIssue], minute: usize, now: SystemTime) -> Vec<Line<'static>> {
    let mut buckets: BTreeMap<SocketAddr, [usize; MINUTES]> = BTreeMap::new();
    let mut selected = Vec::new();
    for issue in issues {
        let age = now.duration_since(issue.at).unwrap_or_default();
        if age >= DNS_ISSUE_WINDOW {
            continue;
        }
        let idx = (age.as_secs() / 60) as usize;
        buckets.entry(issue.resolver).or_insert([0; MINUTES])[idx] += 1;
        if idx == minute {
            selected.push(issue);
        }
    }
    let mut result = vec![
        Line::from(format!(
            "Latest {MAX_DNS_ISSUES} issues only   · none  ░ 1  ▒ 2–3  █ 4+"
        )),
        Line::from(format!(
            "{}↓{}  oldest → newest",
            " ".repeat(MINUTES - 1 - minute),
            " ".repeat(minute)
        )),
    ];
    for (resolver, counts) in buckets {
        let mut row = Vec::new();
        for (idx, n) in counts.into_iter().enumerate().rev() {
            let (glyph, color) = match n {
                0 => ("·", theme::muted()),
                1 => ("░", theme::warn()),
                2..=3 => ("▒", theme::err()),
                _ => ("█", theme::err()),
            };
            let mut style = theme::fg(color);
            if idx == minute {
                style = style.add_modifier(Modifier::REVERSED);
            }
            row.push(Span::styled(glyph, style));
        }
        row.push(Span::raw(format!("  {resolver}")));
        result.push(Line::from(row));
    }
    result.push(Line::from(format!(
        "{}–{}m ago · {} retained",
        minute,
        minute + 1,
        selected.len()
    )));
    result.extend(
        selected
            .into_iter()
            .map(|issue| super::dns_issue_line(issue, None)),
    );
    result
}

pub(super) fn draw(
    f: &mut Frame,
    area: Rect,
    snapshot: &DnsAnalyticsSnapshot,
    minute: usize,
    scroll: &PaneScroll,
) {
    let inner = section_header(
        f,
        area,
        section_title(format!(
            " DNS issues · {minute}–{}m ago · ←/→ minute · i summary",
            minute + 1
        )),
    );
    let content = lines(&snapshot.recent_issues, minute, SystemTime::now());
    draw_scrolled_text(
        f,
        inner,
        Paragraph::new(content).wrap(Wrap { trim: false }),
        scroll,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::dns_analytics::DnsIssueKind;
    use std::time::Duration;

    #[test]
    fn rolling_boundaries_and_selected_evidence() {
        let now = SystemTime::now();
        let issue = |seconds, name: &str, addr: &str| DnsIssue {
            resolver: addr.parse().unwrap(),
            at: now - Duration::from_secs(seconds),
            kind: DnsIssueKind::Servfail,
            query_name: Some(name.into()),
        };
        let issues = [
            issue(59, "new", "[::1]:53"),
            issue(60, "old", "[::1]:53"),
            issue(119, "again", "[::1]:53"),
            issue(899, "last", "127.0.0.1:53"),
            issue(900, "expired", "127.0.0.1:53"),
        ];
        let rows = lines(&issues, 1, now);
        assert!(rows[2].to_string().starts_with("░·"));
        assert!(rows[3].to_string().ends_with("▒░  [::1]:53"));
        assert_eq!(rows.len(), 7);
        assert!(rows[5].to_string().contains("SERVFAIL"));
        assert!(rows[5].to_string().ends_with("old"));
        assert!(rows[6].to_string().ends_with("again"));
    }

    #[test]
    fn cursor_stops_at_edges_and_toggles_off() {
        let mut m = None;
        assert!(!navigate(&mut m, KeyCode::Left));
        navigate(&mut m, KeyCode::Char('i'));
        navigate(&mut m, KeyCode::Right);
        assert_eq!(m, Some(0));
        for _ in 0..20 {
            navigate(&mut m, KeyCode::Left);
        }
        assert_eq!(m, Some(14));
        navigate(&mut m, KeyCode::Char('i'));
        assert_eq!(m, None);
    }
}
