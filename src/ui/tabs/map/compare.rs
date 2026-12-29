//! Temporary same-runner comparison against the renderer on main.

use std::io::Write;
use std::time::Instant;

use ratatui::{
    Terminal,
    backend::TestBackend,
    layout::{Constraint, Direction, Layout},
    style::Color,
    symbols::Marker,
    widgets::canvas::{Canvas, Map, MapResolution},
};

use super::*;
use crate::ui::widgets::scrollbar::draw_scrolled_text;

/// Canvas bounds in degrees. The full world, same as the ratatui example.
const X_BOUNDS: [f64; 2] = [-180.0, 180.0];
const Y_BOUNDS: [f64; 2] = [-90.0, 90.0];
/// Fixed-width columns around the proportional bar in the legend rows.
const LEGEND_CODE_WIDTH: usize = 3; // "US "
const LEGEND_COUNT_WIDTH: usize = 6; // "   123"
const LEGEND_SPACERS: usize = 3; // " bar " + right pad

fn baseline(f: &mut Frame, area: Rect, summary: &GeoSummary<'_>, state: &UiState) {
    let (map_area, legend_area) = if area.width >= 100 {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(0), Constraint::Length(38)])
            .split(area);
        (chunks[0], chunks[1])
    } else {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Min(4)])
            .split(area);
        (chunks[0], chunks[1])
    };
    draw_world_map(f, map_area, summary);
    draw_legend(f, legend_area, summary, state);
}

fn draw_world_map(f: &mut Frame, area: Rect, summary: &GeoSummary<'_>) {
    let inner = section_header(f, area, section_title(" World Map"));
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let no_color = crate::ui::NO_COLOR.load(std::sync::atomic::Ordering::Relaxed);
    let land_color = if no_color {
        Color::Reset
    } else {
        theme::faint()
    };
    let max_count = summary.countries.first().map_or(1, |c| c.count).max(1);
    let labels = place_top_labels(inner, summary);
    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds(X_BOUNDS)
        .y_bounds(Y_BOUNDS)
        .paint(|ctx| {
            ctx.draw(&Map {
                resolution: MapResolution::High,
                color: land_color,
            });
            ctx.layer();
            // Ascending count so the busiest countries paint last (on top).
            for (rank, country) in summary.countries.iter().enumerate().rev() {
                let Some((lon, lat)) = centroid(country.code) else {
                    continue;
                };
                let (glyph, color) = if rank < TOP_LABELS {
                    (MARKER_TOP, theme::fg(theme::accent()))
                } else {
                    let share = country.count as f64 / max_count as f64;
                    let color = if no_color {
                        Color::Reset
                    } else {
                        theme::accent_wave(0.35 + 0.65 * share)
                    };
                    (MARKER_REST, theme::fg(color))
                };
                ctx.print(lon, lat, Line::from(Span::styled(glyph.to_string(), color)));
            }
            for (lon, lat, text) in &labels {
                ctx.print(
                    *lon,
                    *lat,
                    Line::from(Span::styled(text.clone(), theme::fg(theme::accent()))),
                );
            }
        });
    f.render_widget(canvas, inner);
}

/// Place `"CC count"` labels next to the top countries, skipping any
/// label that would overlap an earlier label or a country marker.
/// Works in canvas cells so the collision check matches what the canvas
/// rasterizes; returns canvas-space coordinates (longitude, latitude).
fn place_top_labels(inner: Rect, summary: &GeoSummary<'_>) -> Vec<(f64, f64, String)> {
    let cols = f64::from(inner.width.saturating_sub(1)).max(1.0);
    let rows = f64::from(inner.height.saturating_sub(1)).max(1.0);
    let lon_per_cell = (X_BOUNDS[1] - X_BOUNDS[0]) / cols;
    let lat_per_cell = (Y_BOUNDS[1] - Y_BOUNDS[0]) / rows;
    let to_cell = |lon: f64, lat: f64| -> (i32, i32) {
        (
            (((lon - X_BOUNDS[0]) / lon_per_cell) as i32).clamp(0, cols as i32),
            (((Y_BOUNDS[1] - lat) / lat_per_cell) as i32).clamp(0, rows as i32),
        )
    };
    let to_lon = |x: i32| X_BOUNDS[0] + (f64::from(x) + 0.5) * lon_per_cell;
    let to_lat = |y: i32| Y_BOUNDS[1] - (f64::from(y) + 0.5) * lat_per_cell;
    let mut occupied: Vec<(i32, i32, i32, i32)> = Vec::new();
    // Every country marker occupies its cell.
    for country in &summary.countries {
        if let Some((lon, lat)) = centroid(country.code) {
            let (x, y) = to_cell(lon, lat);
            occupied.push((x, y, x, y));
        }
    }
    let overlaps = |rect: (i32, i32, i32, i32), taken: &[(i32, i32, i32, i32)]| {
        taken
            .iter()
            .any(|t| rect.0 <= t.2 && rect.2 >= t.0 && rect.1 <= t.3 && rect.3 >= t.1)
    };
    let mut out = Vec::new();
    for country in summary.countries.iter().take(TOP_LABELS) {
        let Some((lon, lat)) = centroid(country.code) else {
            continue;
        };
        let (mx, my) = to_cell(lon, lat);
        let text = format!("{} {}", country.code, country.count);
        let len = text.len() as i32;
        if len >= cols as i32 {
            continue;
        }
        let candidates = [
            (mx + 2, my),
            (mx - len - 1, my),
            (mx - len / 2, my - 1),
            (mx - len / 2, my + 1),
        ];
        for (x, y) in candidates {
            if x < 0 || y < 0 || x + len > cols as i32 || y > rows as i32 {
                continue;
            }
            let rect = (x, y, x + len - 1, y);
            if overlaps(rect, &occupied) {
                continue;
            }
            occupied.push(rect);
            out.push((to_lon(x), to_lat(y), text.clone()));
            break;
        }
    }
    out
}

fn draw_legend(f: &mut Frame, area: Rect, summary: &GeoSummary<'_>, ui_state: &UiState) {
    let inner = section_header(f, area, section_title(" Connections by Country"));
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    if summary.countries.is_empty() {
        let message = if summary.unlocated > 0 {
            format!(
                "No geolocated connections\n{} without GeoIP data",
                summary.unlocated
            )
        } else {
            "No connections yet".to_string()
        };
        draw_placeholder(f, inner, &message);
        return;
    }
    let max_count = summary.countries.first().map_or(1, |c| c.count).max(1);
    let bar_width = usize::from(inner.width)
        .saturating_sub(LEGEND_CODE_WIDTH + LEGEND_COUNT_WIDTH + LEGEND_SPACERS)
        .max(1);
    let mut lines: Vec<Line> = Vec::new();
    for country in &summary.countries {
        let fraction = country.count as f64 / max_count as f64;
        let mut spans = vec![
            Span::styled(
                format!("{:<w$}", country.code, w = LEGEND_CODE_WIDTH),
                theme::fg(theme::accent()),
            ),
            Span::raw(" "),
        ];
        spans.extend(ui_state.bar_animations.spans(
            format!("map/country/{}", country.code),
            fraction,
            bar_width,
            theme::accent(),
        ));
        spans.push(Span::raw(format!(
            "{:>w$}",
            country.count,
            w = LEGEND_COUNT_WIDTH
        )));
        lines.push(Line::from(spans));
    }
    if summary.unlocated > 0 {
        lines.push(Line::from(Span::styled(
            format!("- {} without GeoIP data", summary.unlocated),
            theme::fg(theme::muted()),
        )));
    }
    draw_scrolled_text(f, inner, Paragraph::new(lines), &ui_state.map_legend_scroll);
}

#[test]
fn compare_map_renderers() {
    for (width, height, n) in [(80, 24, 12), (120, 32, 12), (160, 48, 12), (160, 48, 200)] {
        let summary = GeoSummary {
            countries: COUNTRY_CENTROIDS[..n]
                .iter()
                .enumerate()
                .map(|(i, &(code, _, _))| CountryCount { code, count: n - i })
                .collect(),
            unlocated: 12,
        };
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let states = [UiState::default(), UiState::default()];
        let area = Rect::new(0, 2, width, height - 3);
        let mut runs = [Vec::new(), Vec::new()];
        for round in 0..10 {
            for j in 0..2 {
                let index = (round + j) % 2;
                let state = &states[index];
                let start = Instant::now();
                for _ in 0..6 {
                    let mut frame = terminal.get_frame();
                    frame.buffer_mut().reset();
                    state.bar_animations.begin_frame(Instant::now());
                    if index == 0 {
                        baseline(&mut frame, area, &summary, state);
                    } else {
                        draw_summary(&mut frame, area, &summary, state);
                    }
                    state.bar_animations.finish_frame();
                    std::hint::black_box(frame.buffer_mut());
                }
                if round > 0 {
                    runs[index].push(start.elapsed().as_nanos() / 6);
                }
            }
        }
        for samples in &mut runs {
            samples.sort_unstable();
        }
        writeln!(
            std::io::stderr().lock(),
            "MAP_RENDER {width}x{height} countries={n} old_ns={} new_ns={}",
            runs[0][4],
            runs[1][4]
        )
        .unwrap();
    }
}
