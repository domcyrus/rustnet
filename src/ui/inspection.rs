//! A bounded, stationary copy. A moving ring would change the sample under the cursor.
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Paragraph, Sparkline},
};

use super::{HandlerContext, RateUnit, format::format_rate, section_header, section_title, theme};
use crate::network::types::ConnectionLifecycleSample;

struct Point {
    time: Instant,
    rx: u64,
    tx: u64,
    aggregate: Option<(ConnectionLifecycleSample, Option<f64>)>,
}

pub(super) struct Inspection {
    source: String,
    points: Vec<Point>,
    cursor: usize,
}

impl Inspection {
    fn capture(tab: usize, ctx: &HandlerContext<'_>) -> Option<Self> {
        let window = ctx.ui_state.graph_window;
        let (source, points): (String, Vec<Point>) = match tab {
            3 => {
                let history = ctx.app.get_traffic_history();
                let data = history.observations();
                let skip = data
                    .len()
                    .saturating_sub(window.sample_window(history.capacity()));
                (
                    "Graph".into(),
                    data.skip(skip)
                        .map(|s| Point {
                            time: s.timestamp,
                            rx: s.rx,
                            tx: s.tx,
                            aggregate: Some((s.lifecycle, s.rtt_ms)),
                        })
                        .collect(),
                )
            }
            1 => {
                let conn = ctx
                    .connections
                    .get(ctx.ui_state.get_selected_index(ctx.connections)?)?;
                if conn.is_historic {
                    return None;
                }
                let key = conn.key();
                let data = ctx.app.inspect_connection_rates(&key)?;
                let skip = data
                    .len()
                    .saturating_sub(window.sample_window(crate::app::TRAFFIC_HISTORY_CAPACITY));
                (
                    key,
                    data.into_iter()
                        .skip(skip)
                        .map(|(time, rx, tx)| Point {
                            time,
                            rx,
                            tx,
                            aggregate: None,
                        })
                        .collect(),
                )
            }
            _ => return None,
        };
        let cursor = points.len().checked_sub(1)?;
        Some(Self {
            source,
            points,
            cursor,
        })
    }

    fn step(&mut self, key: KeyCode) {
        self.cursor = match key {
            KeyCode::Left => self.cursor.saturating_sub(1),
            KeyCode::Right => (self.cursor + 1).min(self.points.len() - 1),
            KeyCode::Char('p') => self
                .points
                .iter()
                .enumerate()
                .max_by_key(|(_, p)| u128::from(p.rx) + u128::from(p.tx))
                .map_or(0, |(i, _)| i),
            _ => self.cursor,
        }
    }

    pub(super) fn draw(&self, f: &mut Frame, area: Rect, unit: RateUnit) {
        let p = &self.points[self.cursor];
        let age = self.points[self.points.len() - 1]
            .time
            .saturating_duration_since(p.time);
        let inner = section_header(
            f,
            area,
            section_title(format!(
                " History · {}/{} · {:.1}s before end · {}",
                self.cursor + 1,
                self.points.len(),
                age.as_secs_f64(),
                self.source
            )),
        );
        let [rates, metrics, rx, tx] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(u16::from(p.aggregate.is_some())),
            Constraint::Ratio(1, 2),
            Constraint::Ratio(1, 2),
        ])
        .areas(inner);
        f.render_widget(
            Paragraph::new(format!(
                "RX {}   TX {}   ←/→ sample   p peak   Esc live",
                format_rate(p.rx as f64, unit),
                format_rate(p.tx as f64, unit)
            )),
            rates,
        );
        if let Some((c, rtt)) = p.aggregate {
            let rtt = rtt.map_or_else(|| "—".into(), |v| format!("{v:.1}ms"));
            f.render_widget(
                Paragraph::new(format!(
                    "RTT {rtt}   {} active   +{:.1}/s   −{:.1}/s   {} retained",
                    c.active,
                    c.opened_per_sec_tenths as f64 / 10.,
                    c.closed_per_sec_tenths as f64 / 10.,
                    c.retained
                )),
                metrics,
            );
        }
        self.plot(f, rx, " RX", theme::rx(), |s| s.rx);
        self.plot(f, tx, " TX", theme::tx(), |s| s.tx);
    }

    fn plot(&self, f: &mut Frame, area: Rect, label: &str, color: Color, value: fn(&Point) -> u64) {
        let inner = section_header(f, area, section_title(label.to_owned()));
        if inner.is_empty() {
            return;
        }
        let width = usize::from(inner.width);
        // Preserve brief spikes in narrow terminals. The readout always uses the exact sample.
        let count = self.points.len();
        let column = |i: usize| i * width / count;
        let mut data = vec![0; width];
        for (i, point) in self.points.iter().enumerate() {
            let x = column(i);
            // Expand a single sample across its bin on wider displays.
            let end = column(i + 1).max(x + 1);
            let peak = data[x].max(value(point));
            data[x..end].fill(peak);
        }
        f.render_widget(
            Sparkline::default().data(&data).style(theme::fg(color)),
            inner,
        );
        f.buffer_mut().set_style(
            Rect::new(
                inner.x + column(self.cursor) as u16,
                inner.y,
                1,
                inner.height,
            ),
            Style::default().add_modifier(Modifier::REVERSED),
        );
    }
}

pub(super) fn handle(tab: usize, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> bool {
    if key.modifiers == KeyModifiers::NONE
        && matches!(
            key.code,
            KeyCode::Left | KeyCode::Right | KeyCode::Char('p')
        )
    {
        if ctx.ui_state.inspection.is_none() {
            ctx.ui_state.inspection = Inspection::capture(tab, ctx);
        }
        if let Some(view) = &mut ctx.ui_state.inspection {
            view.step(key.code);
            return true;
        }
    }
    if ctx.ui_state.inspection.is_some() {
        match key.code {
            KeyCode::Esc => {
                ctx.ui_state.inspection = None;
                return true;
            }
            KeyCode::Char('q' | 'h' | '[' | ']') | KeyCode::Tab | KeyCode::BackTab => {}
            KeyCode::Char('c') if key.modifiers == KeyModifiers::CONTROL => {}
            _ => return true,
        }
    }
    false
}
