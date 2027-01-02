//! Map tab: world-map canvas of geolocated remote endpoints.
//!
//! Group enriched connections by country (and City coordinates when a City
//! database is loaded). Only the static geography survives between frames.
//! Markers, labels, selection, and the ranking reflect the current filter,
//! metric mode, and region zoom preset.
//!
//! The tab is available with a Country or City database. Extra Private
//! hides the map and country list.

mod terrain;

use std::collections::HashMap;

use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent};
use ratatui::{
    Frame,
    buffer::Buffer,
    layout::{Alignment, Rect},
    symbols::border,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

pub(crate) use terrain::Terrain;

use crate::network::types::Connection;
use crate::ui::{
    ClickAction, ClickableRegions, Component, ComponentContext, Effect, HandlerContext, MapMetric,
    MapRegion, UiState, draw_placeholder,
    format::{format_bytes, format_rate, truncate_with_ellipsis},
    section_header, section_title, theme, try_handle_pane_scroll, try_handle_pane_wheel,
    widgets::scrollbar::draw_scrollbar,
};

/// Countries with the highest metric labelled directly on the canvas.
const TOP_LABELS: usize = 5;
/// Marker glyphs: selected, top countries, remaining countries, and shared cells.
const MARKER_SELECTED: &str = "◆";
const MARKER_TOP: &str = "●";
const MARKER_REST: &str = "•";
const SHARED: &str = "○";

pub(in crate::ui) struct MapTab;

impl Component for MapTab {
    fn draw(
        &mut self,
        f: &mut Frame,
        area: Rect,
        ctx: &ComponentContext<'_>,
        click_regions: &mut ClickableRegions,
    ) -> Result<()> {
        draw_map_tab(f, area, ctx, click_regions);
        Ok(())
    }

    fn handle_key(&mut self, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> Option<Vec<Effect>> {
        // Extra Private hides the map, legend, and all interactive controls.
        if ctx.ui_state.privacy.extra() {
            return None;
        }
        match (key.code, key.modifiers) {
            (KeyCode::Char('m'), KeyModifiers::NONE) => {
                ctx.ui_state.map_metric = ctx.ui_state.map_metric.next();
                return Some(Vec::new());
            }
            (KeyCode::Char('z'), KeyModifiers::NONE) => {
                ctx.ui_state.map_region = ctx.ui_state.map_region.next();
                return Some(Vec::new());
            }
            (KeyCode::Char('o'), KeyModifiers::NONE) | (KeyCode::Enter, KeyModifiers::NONE) => {
                let selected = selected_visible_country(ctx.ui_state);
                if let Some(code) = selected {
                    ctx.ui_state.open_country_in_overview(&code);
                    return Some(vec![Effect::RefreshData]);
                }
                return Some(Vec::new());
            }
            _ => {}
        }

        let visible = ctx.ui_state.map_visible_countries.borrow().clone();
        let page = usize::from(ctx.ui_state.map_legend_scroll.viewport_rows()).max(1);
        if visible.is_empty() {
            return try_handle_pane_scroll(key, page, &mut ctx.ui_state.map_legend_scroll);
        }

        let cols = ctx.ui_state.map_legend_columns.get().max(1);
        let len = visible.len();
        let current = ctx
            .ui_state
            .map_selected_country
            .borrow()
            .as_deref()
            .and_then(|code| visible.iter().position(|c| c == code));
        let next = match (key.code, key.modifiers) {
            (KeyCode::Up, _) | (KeyCode::Char('k'), KeyModifiers::NONE) => Some(match current {
                Some(0) | None => len - 1,
                Some(i) => i - 1,
            }),
            (KeyCode::Down, _) | (KeyCode::Char('j'), KeyModifiers::NONE) => Some(match current {
                None => 0,
                Some(i) => (i + 1) % len,
            }),
            (KeyCode::Left, KeyModifiers::NONE) => {
                Some(current.map_or(len - 1, |i| i.saturating_sub(1)))
            }
            (KeyCode::Right, KeyModifiers::NONE) => {
                Some(current.map_or(0, |i| (i + 1).min(len - 1)))
            }
            (KeyCode::PageUp, _) | (KeyCode::Char('b'), KeyModifiers::CONTROL) => {
                Some(current.map_or(0, |i| i.saturating_sub(page * cols)))
            }
            (KeyCode::PageDown, _) | (KeyCode::Char('f'), KeyModifiers::CONTROL) => {
                Some(current.map_or(0, |i| (i + page * cols).min(len - 1)))
            }
            (KeyCode::Char('g'), KeyModifiers::NONE) | (KeyCode::Home, _) => Some(0),
            (KeyCode::Char('G'), _)
            | (KeyCode::Char('g'), KeyModifiers::SHIFT)
            | (KeyCode::End, _) => Some(len - 1),
            _ => None,
        };
        if let Some(index) = next {
            let next_code = &visible[index];
            let changed =
                ctx.ui_state.map_selected_country.borrow().as_deref() != Some(next_code.as_str());
            if changed {
                ctx.ui_state.map_selected_row.set(None);
            }
            ctx.ui_state.map_user_scrolled.set(false);
            *ctx.ui_state.map_selected_country.borrow_mut() = Some(next_code.clone());
            return Some(Vec::new());
        }
        None
    }

    fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        ctx: &mut HandlerContext<'_>,
    ) -> Option<Vec<Effect>> {
        if ctx.ui_state.privacy.extra() {
            return None;
        }
        let handled = try_handle_pane_wheel(mouse, &mut ctx.ui_state.map_legend_scroll);
        if handled.is_some() {
            ctx.ui_state.map_user_scrolled.set(true);
        }
        handled
    }
}

fn selected_visible_country(state: &UiState) -> Option<String> {
    let selected = state.map_selected_country.borrow();
    let code = selected.as_deref()?;
    let visible = state.map_visible_countries.borrow();
    visible.iter().any(|c| c == code).then(|| code.to_string())
}

/// One country's aggregated stats. Borrows strings from `Connection`
/// so a render frame does not clone per connection.
#[derive(Debug, PartialEq)]
struct CountryCount<'a> {
    code: &'a str,
    name: Option<&'a str>,
    count: usize,
    bytes: u64,
    rate_bps: f64,
}

impl CountryCount<'_> {
    fn metric_value(&self, metric: MapMetric) -> f64 {
        match metric {
            MapMetric::Connections => self.count as f64,
            MapMetric::Bytes => self.bytes as f64,
            MapMetric::Rate => self.rate_bps,
        }
    }

    fn format_metric(&self, metric: MapMetric, state: &UiState) -> String {
        match metric {
            MapMetric::Connections => self.count.to_string(),
            MapMetric::Bytes => format_bytes(self.bytes),
            MapMetric::Rate => format_rate(self.rate_bps, state.rate_unit).into_owned(),
        }
    }
}

/// A geographic point to plot on the map: either a City DB coordinate cluster
/// or the fallback country centroid.
#[derive(Debug)]
struct PlotPoint {
    rank: usize,
    lon: f64,
    lat: f64,
    count: usize,
    bytes: u64,
    rate_bps: f64,
}

impl PlotPoint {
    fn metric_value(&self, metric: MapMetric) -> f64 {
        match metric {
            MapMetric::Connections => self.count as f64,
            MapMetric::Bytes => self.bytes as f64,
            MapMetric::Rate => self.rate_bps,
        }
    }
}

/// Per-frame aggregation: countries sorted by the active metric desc (ties by
/// code), geographic points to plot, and the count of unlocated connections.
#[derive(Debug)]
struct GeoSummary<'a> {
    countries: Vec<CountryCount<'a>>,
    points: Vec<PlotPoint>,
    unlocated: usize,
}

/// Additional breakdown computed only for the single selected country.
struct CountryDetail<'a> {
    top_processes: Vec<(&'a str, usize)>,
    top_cities: Vec<&'a str>,
    top_asn: Option<(u32, Option<&'a str>)>,
}

fn sanitize_rate(rate: f64) -> f64 {
    if rate.is_finite() && rate > 0.0 {
        rate
    } else {
        0.0
    }
}

/// Map standard two-letter uppercase ISO 3166-1 alpha-2 codes onto a compact
/// 676-slot direct table so aggregation avoids hashing per connection.
fn iso_slot(code: &str) -> Option<usize> {
    let bytes = code.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_uppercase() && bytes[1].is_ascii_uppercase() {
        Some(usize::from(bytes[0] - b'A') * 26 + usize::from(bytes[1] - b'A'))
    } else {
        None
    }
}

struct CountryAccum<'a> {
    orig_idx: usize,
    country: CountryCount<'a>,
    centroid_count: usize,
    centroid_bytes: u64,
    centroid_rate_bps: f64,
}

struct CityBucket {
    orig_idx: usize,
    lon: f64,
    lat: f64,
    count: usize,
    bytes: u64,
    rate_bps: f64,
}

fn geo_summary(connections: &[Connection], metric: MapMetric) -> GeoSummary<'_> {
    const EMPTY: u16 = u16::MAX;
    let mut iso_index = [EMPTY; 26 * 26];
    let mut extra_index: Vec<(&str, usize)> = Vec::new();
    let mut accums: Vec<CountryAccum<'_>> = Vec::new();
    let mut city_buckets: HashMap<u64, CityBucket> = HashMap::new();
    let mut unlocated = 0usize;

    for connection in connections {
        let Some(info) = connection.geoip_info.as_ref() else {
            unlocated += 1;
            continue;
        };
        let Some(code) = info.country_code.as_deref() else {
            unlocated += 1;
            continue;
        };
        let bytes = connection
            .bytes_sent
            .saturating_add(connection.bytes_received);
        let rate_bps = sanitize_rate(connection.current_incoming_rate_bps)
            + sanitize_rate(connection.current_outgoing_rate_bps);

        let orig_idx = if let Some(slot) = iso_slot(code) {
            let idx = iso_index[slot];
            if idx != EMPTY {
                usize::from(idx)
            } else {
                let next = accums.len();
                iso_index[slot] = next as u16;
                accums.push(CountryAccum {
                    orig_idx: next,
                    country: CountryCount {
                        code,
                        name: info.country_name.as_deref(),
                        count: 0,
                        bytes: 0,
                        rate_bps: 0.0,
                    },
                    centroid_count: 0,
                    centroid_bytes: 0,
                    centroid_rate_bps: 0.0,
                });
                next
            }
        } else if let Some(&(_, idx)) = extra_index.iter().find(|&&(k, _)| k == code) {
            idx
        } else {
            let next = accums.len();
            extra_index.push((code, next));
            accums.push(CountryAccum {
                orig_idx: next,
                country: CountryCount {
                    code,
                    name: info.country_name.as_deref(),
                    count: 0,
                    bytes: 0,
                    rate_bps: 0.0,
                },
                centroid_count: 0,
                centroid_bytes: 0,
                centroid_rate_bps: 0.0,
            });
            next
        };

        let accum = &mut accums[orig_idx];
        if accum.country.name.is_none() {
            accum.country.name = info.country_name.as_deref();
        }
        accum.country.count += 1;
        accum.country.bytes = accum.country.bytes.saturating_add(bytes);
        accum.country.rate_bps += rate_bps;

        if let (Some(lon), Some(lat)) = (info.longitude, info.latitude)
            && lon.is_finite()
            && lat.is_finite()
            && (-180.0..=180.0).contains(&lon)
            && (-90.0..=90.0).contains(&lat)
        {
            let bx = (lon * 2.0).round() as i16 as u16;
            let by = (lat * 2.0).round() as i16 as u16;
            let key = ((orig_idx as u64) << 32) | (u64::from(bx) << 16) | u64::from(by);
            let bucket = city_buckets.entry(key).or_insert(CityBucket {
                orig_idx,
                lon,
                lat,
                count: 0,
                bytes: 0,
                rate_bps: 0.0,
            });
            bucket.count += 1;
            bucket.bytes = bucket.bytes.saturating_add(bytes);
            bucket.rate_bps += rate_bps;
        } else {
            accum.centroid_count += 1;
            accum.centroid_bytes = accum.centroid_bytes.saturating_add(bytes);
            accum.centroid_rate_bps += rate_bps;
        }
    }

    accums.sort_by(|a, b| match metric {
        MapMetric::Connections => b
            .country
            .count
            .cmp(&a.country.count)
            .then_with(|| b.country.bytes.cmp(&a.country.bytes))
            .then_with(|| a.country.code.cmp(b.country.code)),
        MapMetric::Bytes => b
            .country
            .bytes
            .cmp(&a.country.bytes)
            .then_with(|| b.country.count.cmp(&a.country.count))
            .then_with(|| a.country.code.cmp(b.country.code)),
        MapMetric::Rate => b
            .country
            .rate_bps
            .total_cmp(&a.country.rate_bps)
            .then_with(|| b.country.bytes.cmp(&a.country.bytes))
            .then_with(|| b.country.count.cmp(&a.country.count))
            .then_with(|| a.country.code.cmp(b.country.code)),
    });

    let mut rank_by_orig = vec![0usize; accums.len()];
    let mut countries = Vec::with_capacity(accums.len());
    let mut points = Vec::with_capacity(accums.len() + city_buckets.len());

    for (rank, accum) in accums.into_iter().enumerate() {
        rank_by_orig[accum.orig_idx] = rank;
        if accum.centroid_count > 0
            && let Some((lon, lat)) = centroid(accum.country.code)
        {
            points.push(PlotPoint {
                rank,
                lon,
                lat,
                count: accum.centroid_count,
                bytes: accum.centroid_bytes,
                rate_bps: accum.centroid_rate_bps,
            });
        }
        countries.push(accum.country);
    }

    for bucket in city_buckets.into_values() {
        points.push(PlotPoint {
            rank: rank_by_orig[bucket.orig_idx],
            lon: bucket.lon,
            lat: bucket.lat,
            count: bucket.count,
            bytes: bucket.bytes,
            rate_bps: bucket.rate_bps,
        });
    }

    GeoSummary {
        countries,
        points,
        unlocated,
    }
}

fn selected_country_detail<'a>(connections: &'a [Connection], code: &str) -> CountryDetail<'a> {
    let mut processes: HashMap<&'a str, usize> = HashMap::new();
    let mut cities: HashMap<&'a str, usize> = HashMap::new();
    let mut asns: HashMap<u32, (usize, Option<&'a str>)> = HashMap::new();

    for conn in connections {
        let Some(info) = conn.geoip_info.as_ref() else {
            continue;
        };
        if info.country_code.as_deref() != Some(code) {
            continue;
        }
        if let Some(proc_name) = conn.process_name.as_deref() {
            *processes.entry(proc_name).or_insert(0) += 1;
        }
        if let Some(city) = info.city.as_deref() {
            *cities.entry(city).or_insert(0) += 1;
        }
        if let Some(asn) = info.asn {
            let entry = asns.entry(asn).or_insert((0, info.as_org.as_deref()));
            entry.0 += 1;
            if entry.1.is_none() {
                entry.1 = info.as_org.as_deref();
            }
        }
    }

    let mut top_processes: Vec<(&'a str, usize)> = processes.into_iter().collect();
    top_processes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    top_processes.truncate(2);

    let mut city_list: Vec<(&'a str, usize)> = cities.into_iter().collect();
    city_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let top_cities = city_list.into_iter().take(2).map(|(c, _)| c).collect();

    let top_asn = asns
        .into_iter()
        .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.0.cmp(&a.0)))
        .map(|(asn, (_, org))| (asn, org));

    CountryDetail {
        top_processes,
        top_cities,
        top_asn,
    }
}

fn draw_map_tab(
    f: &mut Frame,
    area: Rect,
    ctx: &ComponentContext<'_>,
    click_regions: &mut ClickableRegions,
) {
    if ctx.ui_state.privacy.extra() {
        draw_privacy_banner(f, area);
        return;
    }
    let summary = geo_summary(ctx.connections, ctx.ui_state.map_metric);
    draw_summary(
        f,
        area,
        &summary,
        ctx.connections,
        ctx.ui_state,
        click_regions,
    );
}

fn draw_summary(
    f: &mut Frame,
    area: Rect,
    summary: &GeoSummary<'_>,
    connections: &[Connection],
    state: &UiState,
    click_regions: &mut ClickableRegions,
) {
    let (map, legend, columns) = panels(area);
    let selected_code = {
        let selected = state.map_selected_country.borrow();
        selected
            .as_deref()
            .filter(|code| summary.countries.iter().any(|c| c.code == *code))
            .map(str::to_string)
    };
    let shared = draw_world_map(f, map, summary, state, selected_code.as_deref());
    let legend_ctx = LegendContext {
        columns,
        shared,
        selected: selected_code.as_deref(),
        connections,
    };
    draw_legend(f, legend, summary, state, &legend_ctx, click_regions);
}

struct LegendContext<'a> {
    columns: usize,
    shared: bool,
    selected: Option<&'a str>,
    connections: &'a [Connection],
}

/// A terminal cell is typically about twice as tall as it is wide.
/// Aim for four columns per row of a 360° by 180° map. Prefer a sidebar
/// only when it leaves at least 3.2 columns per available map row.
fn panels(area: Rect) -> (Rect, Rect, usize) {
    let Rect {
        x,
        y,
        width,
        height,
    } = area;
    let rows = height.saturating_sub(1);
    if width >= 96 && u32::from(width - 27) * 5 >= u32::from(rows) * 16 {
        let sidebar = (f64::from(width) * 0.24).round().clamp(27.0, 38.0) as u16;
        let map = Rect::new(x, y, width - sidebar, height);
        return (map, Rect::new(map.right(), y, sidebar, height), 1);
    }
    let columns = match width {
        0..48 => 1,
        48..110 => 2,
        _ => 3,
    };
    // Reserve the map heading even when only the ranking fits below it.
    let ranking_rows: u16 = if columns == 3 { 6 } else { 5 };
    let reserve = ranking_rows.min(height.saturating_sub(1));
    let map_rows = (width.saturating_add(2) / 4 + 1).min(height.saturating_sub(reserve));
    let map = Rect::new(x, y, width, map_rows);
    let legend = Rect::new(x, map.bottom(), width, height - map_rows);
    (map, legend, columns)
}

fn map_bounds(area: Rect, region: MapRegion) -> Rect {
    if area.is_empty() {
        return Rect::new(area.x, area.y, 0, 0);
    }
    let (width, height) = if region == MapRegion::World {
        // Limit horizontal stretching in very wide, short panes.
        let limit = (f64::from(area.height) * 5.4).round() as u16;
        let width = area.width.min(limit);
        let height = area.height.min(width.saturating_add(2) / 4);
        (width, height)
    } else {
        let ratio = region.ideal_cols_per_row();
        let limit = (f64::from(area.height) * ratio * 1.35).round().max(1.0) as u16;
        let width = area.width.min(limit);
        let height = area
            .height
            .min((f64::from(width) / ratio).round().max(1.0) as u16);
        (width, height)
    };
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

/// Extra Private hides the whole map: a centered banner takes its place.
fn draw_privacy_banner(f: &mut Frame, area: Rect) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let width = area.width.min(35);
    let height = area.height.min(6);
    let banner = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(border::ROUNDED)
        .border_style(theme::fg(theme::border()));
    let text = Paragraph::new(vec![
        Line::raw(""),
        Line::from(Span::styled("Map hidden", theme::bold_fg(theme::heading()))),
        Line::from(Span::styled(
            "in Extra Private mode",
            theme::fg(theme::muted()),
        )),
        Line::raw(""),
    ])
    .alignment(Alignment::Center)
    .block(block);
    f.render_widget(text, banner);
}

#[derive(Clone, Copy)]
struct PrimaryCell {
    x: u16,
    y: u16,
    metric: f64,
    is_shared: bool,
    is_dominant: bool,
}

fn project_to_cell(bounds: Rect, region: MapRegion, lon: f64, lat: f64) -> Option<(u16, u16)> {
    if !region.contains(lon, lat) {
        return None;
    }
    let [x0, x1] = region.x_bounds();
    let [y0, y1] = region.y_bounds();
    let max_col = f64::from(bounds.width) * 2.0 - 1.0;
    let max_row = f64::from(bounds.height) * 4.0 - 1.0;
    // Match Ratatui's rounded Braille subpixel mapping.
    let col = ((lon - x0) * max_col / (x1 - x0))
        .round()
        .clamp(0.0, max_col);
    let row = ((y1 - lat) * max_row / (y1 - y0))
        .round()
        .clamp(0.0, max_row);
    let x = bounds.x + (col as u32 / 2) as u16;
    let y = bounds.y + (row as u32 / 4) as u16;
    Some((x, y))
}

fn build_map_title(state: &UiState) -> (Line<'static>, usize) {
    let mut spans = vec![section_title(" World Map")];
    if state.map_region != MapRegion::World {
        spans.push(Span::styled(
            format!(" · {}", state.map_region.label()),
            theme::fg(theme::accent()),
        ));
    }
    if state.has_active_filter() {
        spans.push(Span::styled(" · filtered", theme::fg(theme::accent())));
    }
    if state.show_historic {
        spans.push(Span::styled(" · historic", theme::fg(theme::muted())));
    }
    let line = Line::from(spans);
    // Reserve leading "▎ " (2 cells) + at least 2 cells of rule gap.
    let reserved = line.width() + 4;
    (line, reserved)
}

fn format_header_stats(summary: &GeoSummary<'_>, available_width: usize) -> Option<String> {
    let count = summary.countries.len();
    let total: usize = summary.countries.iter().map(|c| c.count).sum();
    let unit = if count == 1 { "country" } else { "countries" };
    let missing = summary.unlocated;

    let full = format!(" {count} {unit} · {total} located · {missing} unlocated ");
    if full.chars().count() <= available_width {
        return Some(full);
    }
    if count > 0 {
        let compact = format!(" {count} {unit} · {total} located ");
        if compact.chars().count() <= available_width {
            return Some(compact);
        }
    }
    if missing > 0 {
        let unlocated = format!(" {missing} unlocated ");
        if unlocated.chars().count() <= available_width {
            return Some(unlocated);
        }
    }
    None
}

fn draw_world_map(
    f: &mut Frame,
    area: Rect,
    summary: &GeoSummary<'_>,
    state: &UiState,
    selected: Option<&str>,
) -> bool {
    let (title_line, reserved_left) = build_map_title(state);
    let inner = section_header(f, area, title_line);
    let buf = f.buffer_mut();

    if area.height > 0 {
        let available = usize::from(area.width).saturating_sub(reserved_left);
        if let Some(stats) = format_header_stats(summary, available) {
            let x = area.right() - stats.chars().count() as u16;
            buf.set_string(x, area.y, stats, theme::fg(theme::text()));
        }
    }

    let region = state.map_region;
    let bounds = map_bounds(inner, region);
    if bounds.is_empty() {
        return false;
    }

    state.map_terrain.borrow_mut().draw(buf, bounds, region);

    let metric = state.map_metric;
    let selected_rank =
        selected.and_then(|code| summary.countries.iter().position(|c| c.code == code));
    let max_metric = summary
        .countries
        .first()
        .map_or(1.0, |c| c.metric_value(metric))
        .max(1e-9);

    // Project all in-view points into a flat sorted Vec: zero HashMaps and
    // 100% deterministic tie-breaking by (y, x) cell coordinates and rank.
    let mut projected: Vec<(u32, usize, f64)> = Vec::with_capacity(summary.points.len());
    for point in &summary.points {
        if let Some((x, y)) = project_to_cell(bounds, region, point.lon, point.lat) {
            let cell_key = (u32::from(y) << 16) | u32::from(x);
            projected.push((cell_key, point.rank, point.metric_value(metric)));
        }
    }
    projected.sort_unstable_by_key(|&(cell, rank, _)| (cell, rank));

    // Merge consecutive entries that share both (cell_key, rank) in place.
    let mut merged_len = 0usize;
    for i in 0..projected.len() {
        let entry = projected[i];
        if merged_len > 0
            && projected[merged_len - 1].0 == entry.0
            && projected[merged_len - 1].1 == entry.1
        {
            projected[merged_len - 1].2 += entry.2;
        } else {
            projected[merged_len] = entry;
            merged_len += 1;
        }
    }
    projected.truncate(merged_len);

    // Track each country's strongest plotted cell (indexed directly by rank).
    let mut primary_cells: Vec<Option<PrimaryCell>> = vec![None; summary.countries.len()];
    let mut shared = false;
    let mut start = 0usize;
    while start < projected.len() {
        let cell_key = projected[start].0;
        let mut end = start + 1;
        while end < projected.len() && projected[end].0 == cell_key {
            end += 1;
        }
        let slice = &projected[start..end];
        start = end;

        let x = (cell_key & 0xffff) as u16;
        let y = (cell_key >> 16) as u16;
        let is_shared = slice.len() > 1;
        if is_shared {
            shared = true;
        }

        // Entries in `slice` are already sorted by ascending `rank`, so
        // strict `>` deterministically prefers better rank on metric ties.
        let best_rank = slice[0].1;
        let mut primary_rank = slice[0].1;
        let mut primary_metric = slice[0].2;
        let mut runner_up_metric = 0.0f64;
        let mut total_metric = 0.0f64;
        let mut contains_selected = false;

        for &(_, rank, val) in slice {
            total_metric += val;
            if selected_rank == Some(rank) {
                contains_selected = true;
            }
            if rank == primary_rank {
                continue;
            }
            if val > primary_metric {
                runner_up_metric = primary_metric;
                primary_rank = rank;
                primary_metric = val;
            } else if val > runner_up_metric {
                runner_up_metric = val;
            }
        }

        let cell = &mut buf[(x, y)];
        if contains_selected {
            cell.set_symbol(MARKER_SELECTED)
                .set_style(theme::bold_fg(theme::accent()));
        } else if is_shared {
            let color = if best_rank < TOP_LABELS {
                theme::accent()
            } else {
                let share = (total_metric / max_metric).clamp(0.0, 1.0);
                theme::accent_wave(0.35 + 0.65 * share)
            };
            cell.set_symbol(SHARED).set_style(theme::fg(color));
        } else if best_rank < TOP_LABELS {
            cell.set_symbol(MARKER_TOP)
                .set_style(theme::fg(theme::accent()));
        } else {
            let share = (total_metric / max_metric).clamp(0.0, 1.0);
            cell.set_symbol(MARKER_REST)
                .set_style(theme::fg(theme::accent_wave(0.35 + 0.65 * share)));
        }

        // Update each country's primary cell. Since `cell_key` is visited in
        // ascending (y, x) order, strict `>` deterministically breaks equal-weight
        // city ties in favor of the northernmost (then westernmost) cell.
        for &(_, rank, val) in slice {
            let is_dominant = is_shared
                && primary_rank == rank
                && runner_up_metric > 0.0
                && primary_metric >= runner_up_metric * 2.0;
            let replace = match primary_cells[rank] {
                None => true,
                Some(prev) => val > prev.metric,
            };
            if replace {
                primary_cells[rank] = Some(PrimaryCell {
                    x,
                    y,
                    metric: val,
                    is_shared,
                    is_dominant,
                });
            }
        }
    }

    // Label the selected country first so it stays clearly identified even if outside top 5.
    let mut labeled_cells: Vec<(u16, u16)> = Vec::with_capacity(TOP_LABELS + 1);
    if let Some(sel_rank) = selected_rank
        && let Some(cell) = primary_cells[sel_rank]
    {
        let country = &summary.countries[sel_rank];
        let placed = if bounds.width >= 90 && bounds.height >= 19 {
            let text = format!("{} {}", country.code, country.format_metric(metric, state));
            place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                &text,
                theme::bold_fg(theme::accent()),
            ) || place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                country.code,
                theme::bold_fg(theme::accent()),
            )
        } else {
            place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                country.code,
                theme::bold_fg(theme::accent()),
            )
        };
        if placed {
            labeled_cells.push((cell.x, cell.y));
        }
    }

    // Place labels for up to TOP_LABELS plotted countries, skipping unplotted
    // codes and ambiguous shared cells without wasting the label budget.
    let mut labels_placed = 0usize;
    for (rank, country) in summary.countries.iter().enumerate() {
        if labels_placed >= TOP_LABELS {
            break;
        }
        let Some(cell) = primary_cells[rank] else {
            continue;
        };
        if labeled_cells.contains(&(cell.x, cell.y)) {
            continue;
        }
        if cell.is_shared {
            if !cell.is_dominant {
                continue;
            }
            let text = format!("{}+", country.code);
            if place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                &text,
                theme::bold_fg(theme::text()),
            ) {
                labeled_cells.push((cell.x, cell.y));
                labels_placed += 1;
            }
            continue;
        }
        let placed = if bounds.width >= 90 && bounds.height >= 19 {
            let text = format!("{} {}", country.code, country.format_metric(metric, state));
            place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                &text,
                theme::bold_fg(theme::text()),
            ) || place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                country.code,
                theme::bold_fg(theme::text()),
            )
        } else {
            place_label(
                buf,
                bounds,
                cell.x,
                cell.y,
                country.code,
                theme::bold_fg(theme::text()),
            )
        };
        if placed {
            labeled_cells.push((cell.x, cell.y));
            labels_placed += 1;
        }
    }
    shared
}

/// Try either side, then above or below. Only overwrite blank or Braille
/// cells, leaving a cell of separation from other labels and markers.
fn place_label(
    buf: &mut Buffer,
    area: Rect,
    x: u16,
    y: u16,
    text: &str,
    style: ratatui::style::Style,
) -> bool {
    let (x, y, len) = (i32::from(x), i32::from(y), text.chars().count() as i32);
    let candidates = [
        (x + 2, y),
        (x - len - 1, y),
        (x - len / 2, y - 1),
        (x - len / 2, y + 1),
        (x + 1, y - 1),
        (x - len, y - 1),
        (x + 1, y + 1),
        (x - len, y + 1),
    ];
    for (left, row) in candidates {
        if left < i32::from(area.x)
            || left + len > i32::from(area.right())
            || row < i32::from(area.y)
            || row >= i32::from(area.bottom())
        {
            continue;
        }
        let (left, row) = (left as u16, row as u16);
        let start = left.saturating_sub(1).max(area.x);
        let end = (left + len as u16).min(area.right() - 1);
        let free = (start..=end).all(|col| {
            matches!(
                buf[(col, row)].symbol().chars().next(),
                Some(' ' | '\u{2800}'..='\u{28ff}')
            )
        });
        if free {
            buf.set_string(left, row, text, style);
            return true;
        }
    }
    false
}

fn draw_legend(
    f: &mut Frame,
    area: Rect,
    summary: &GeoSummary<'_>,
    state: &UiState,
    legend: &LegendContext<'_>,
    click_regions: &mut ClickableRegions,
) {
    let metric = state.map_metric;
    let title = if legend.shared && area.width >= 35 {
        format!(" {} · ○ shared", metric.legend_title())
    } else if legend.shared {
        format!(" {} · ○ shared", metric.short_legend_title())
    } else {
        format!(" {}", metric.legend_title())
    };
    let inner = section_header(f, area, section_title(title));
    let scroll = &state.map_legend_scroll;
    state.map_legend_columns.set(legend.columns.max(1));
    {
        let mut visible = state.map_visible_countries.borrow_mut();
        visible.clear();
        visible.extend(summary.countries.iter().map(|c| c.code.to_string()));
    }

    if inner.is_empty() || summary.countries.is_empty() {
        scroll.record_viewport(inner.height);
        scroll.clamp_for_render(0);
        state.map_selected_row.set(None);
        state.map_user_scrolled.set(false);
        if !inner.is_empty() {
            let message = if summary.unlocated > 0 {
                format!(
                    "No geolocated connections\n{} without GeoIP data",
                    summary.unlocated
                )
            } else if state.has_active_filter() {
                "No matching connections\nPress Esc to clear filter".to_string()
            } else {
                "No connections yet".to_string()
            };
            draw_placeholder(f, inner, &message);
        }
        return;
    }

    let countries = &summary.countries;
    let selected_index = legend
        .selected
        .and_then(|code| countries.iter().position(|c| c.code == code));

    // Build selected-country detail lines up front so we know the exact remaining
    // list height before clamping and following the selected row.
    let detail_lines = selected_index
        .filter(|_| inner.height >= 3)
        .map(|idx| build_selected_detail_lines(&countries[idx], legend.connections, state, inner))
        .unwrap_or_default();
    let detail_rows = detail_lines.len() as u16;
    let (list_area, detail_area) = if detail_rows > 0 && inner.height > detail_rows {
        (
            Rect::new(inner.x, inner.y, inner.width, inner.height - detail_rows),
            Some(Rect::new(
                inner.x,
                inner.bottom() - detail_rows,
                inner.width,
                detail_rows,
            )),
        )
    } else {
        (inner, None)
    };

    scroll.record_viewport(list_area.height);

    let max_val = countries[0].metric_value(metric).max(1e-9);
    let columns = legend.columns.max(1);
    let rows = countries.len().div_ceil(columns);
    let height = usize::from(list_area.height);
    let max_scroll = rows.saturating_sub(height);
    // Update scroll.max before follow_row reads it so newly reduced heights
    // (e.g. when the detail block opens) and live reorderings stay in view.
    scroll.clamp_for_render_len(max_scroll);
    if let Some(idx) = selected_index {
        let selected_row = idx / columns;
        let prev_row = state.map_selected_row.replace(Some(selected_row));
        if !state.map_user_scrolled.get() {
            scroll.follow_row(selected_row, 1, height, prev_row);
        }
    } else {
        state.map_selected_row.set(None);
        state.map_user_scrolled.set(false);
    }
    let offset = scroll.clamp_for_render_len(max_scroll);
    let width = list_area.width / columns as u16;
    let buf = f.buffer_mut();

    for (i, country) in countries
        .iter()
        .enumerate()
        .skip(offset * columns)
        .take(height * columns)
    {
        let x = list_area.x + (i % columns) as u16 * width;
        let y = list_area.y + (i / columns - offset) as u16;
        let is_selected = selected_index == Some(i);
        click_regions.register(
            Rect::new(x, y, width, 1),
            ClickAction::SelectMapCountry(country.code.to_string()),
        );

        let room = width.saturating_sub(2);
        let value_text = country.format_metric(metric, state);
        let value_width = (value_text.chars().count() as u16).min(room);
        let min_value_col = match metric {
            MapMetric::Connections => 6u16,
            MapMetric::Bytes => 9u16,
            MapMetric::Rate => 10u16,
        };
        let value_col = value_width.max(min_value_col).min(room);

        // Show full country name alongside the ISO code when the column is wide enough
        // to still leave a readable proportional bar.
        let show_name = country.name.is_some() && room >= value_col + 18;
        let label_area = if show_name {
            let max_label = (room - value_col).saturating_sub(10).clamp(10, 15);
            let name = country.name.unwrap_or_default();
            let full = format!("{} {}", country.code, name);
            let truncated = truncate_with_ellipsis(&full, usize::from(max_label));
            let style = if is_selected || i < TOP_LABELS {
                theme::bold_fg(theme::accent())
            } else {
                theme::fg(theme::heading())
            };
            buf.set_stringn(x, y, truncated, usize::from(max_label), style);
            max_label + 1
        } else {
            let code_width = room.saturating_sub(value_width + 1);
            let style = if is_selected || i < TOP_LABELS {
                theme::bold_fg(theme::accent())
            } else {
                theme::fg(theme::heading())
            };
            buf.set_stringn(x, y, country.code, usize::from(code_width), style);
            4u16
        };

        buf.set_stringn(
            x + room - value_width,
            y,
            &value_text,
            usize::from(value_width),
            theme::fg(theme::text()),
        );

        let bar_start = x + label_area;
        let bar_end = x + room.saturating_sub(value_col);
        let bar_width = bar_end.saturating_sub(bar_start).saturating_sub(1);
        if bar_width > 0 {
            let fraction = (country.metric_value(metric) / max_val).clamp(0.0, 1.0);
            let spans = state.bar_animations.spans(
                format!("map/country/{}", country.code),
                fraction,
                usize::from(bar_width),
                theme::accent(),
            );
            let mut cursor = bar_start;
            for span in spans {
                for ch in span.content.chars() {
                    if cursor >= bar_start + bar_width {
                        break;
                    }
                    buf[(cursor, y)].set_char(ch).set_style(span.style);
                    cursor += 1;
                }
            }
        }

        if is_selected {
            let sel = theme::selection_row();
            for col in x..x + room {
                buf[(col, y)].set_style(sel);
            }
        }
    }

    draw_scrollbar(f, list_area, rows, offset, height);

    if let Some(strip) = detail_area {
        draw_selected_detail(f, strip, &detail_lines);
    }
}

/// Format selected-country metadata to fit either a wide bottom strip (1 line)
/// or a narrow sidebar (compact stacked lines so cities, processes, and ASN
/// remain visible even at 27–38 columns).
fn build_selected_detail_lines(
    country: &CountryCount<'_>,
    connections: &[Connection],
    state: &UiState,
    inner: Rect,
) -> Vec<String> {
    let detail = selected_country_detail(connections, country.code);
    let heading = match country.name {
        Some(name) => format!("{} {name}", country.code),
        None => country.code.to_string(),
    };
    let conn_word = if country.count == 1 { "conn" } else { "conns" };
    let conn_part = format!("{} {conn_word}", country.count);
    let procs_text = (!detail.top_processes.is_empty()).then(|| {
        detail
            .top_processes
            .iter()
            .map(|(name, n)| format!("{name} ({n})"))
            .collect::<Vec<_>>()
            .join(", ")
    });
    let cities_text = (!detail.top_cities.is_empty()).then(|| detail.top_cities.join(", "));
    let asn_text = detail.top_asn.map(|(asn, org)| match org {
        Some(org) => format!("AS{asn} {org}"),
        None => format!("AS{asn}"),
    });

    if inner.width >= 60 {
        let mut parts = vec![heading, conn_part];
        if country.bytes > 0 {
            parts.push(format_bytes(country.bytes));
        }
        if country.rate_bps > 0.0 {
            parts.push(format_rate(country.rate_bps, state.rate_unit).into_owned());
        }
        if let Some(cities) = cities_text {
            parts.push(cities);
        }
        if let Some(procs) = procs_text {
            parts.push(procs);
        }
        if let Some(asn) = asn_text {
            parts.push(asn);
        }
        return vec![truncate_with_ellipsis(
            &format!("▸ {}", parts.join(" · ")),
            usize::from(inner.width),
        )];
    }

    let max_lines = if inner.height >= 8 {
        usize::from(inner.height / 3).clamp(2, 5)
    } else if inner.height >= 5 {
        2
    } else if inner.height >= 3 {
        1
    } else {
        return Vec::new();
    };

    let width = usize::from(inner.width);
    let mut lines = Vec::with_capacity(5);
    lines.push(truncate_with_ellipsis(
        &format!("▸ {heading} · {conn_part}"),
        width,
    ));

    let mut traffic = Vec::new();
    if country.bytes > 0 {
        traffic.push(format_bytes(country.bytes));
    }
    if country.rate_bps > 0.0 {
        traffic.push(format_rate(country.rate_bps, state.rate_unit).into_owned());
    }
    if !traffic.is_empty() {
        lines.push(truncate_with_ellipsis(
            &format!("  {}", traffic.join(" · ")),
            width,
        ));
    }
    if let Some(cities) = cities_text {
        lines.push(truncate_with_ellipsis(&format!("  City: {cities}"), width));
    }
    if let Some(procs) = procs_text {
        lines.push(truncate_with_ellipsis(&format!("  Proc: {procs}"), width));
    }
    if let Some(asn) = asn_text {
        lines.push(truncate_with_ellipsis(&format!("  ASN: {asn}"), width));
    }
    lines.truncate(max_lines);
    lines
}

fn draw_selected_detail(f: &mut Frame, area: Rect, lines: &[String]) {
    if area.is_empty() {
        return;
    }
    let buf = f.buffer_mut();
    for (idx, line) in lines.iter().take(usize::from(area.height)).enumerate() {
        let style = if idx == 0 {
            theme::fg(theme::heading())
        } else {
            theme::fg(theme::muted())
        };
        buf.set_string(area.x, area.y + idx as u16, line, style);
    }
}

/// Country centroid lookup: binary search over the sorted table below.
fn centroid(code: &str) -> Option<(f64, f64)> {
    COUNTRY_CENTROIDS
        .binary_search_by_key(&code, |entry| entry.0)
        .ok()
        .map(|index| (COUNTRY_CENTROIDS[index].1, COUNTRY_CENTROIDS[index].2))
}

// Country centroids (ISO 3166-1 alpha-2) -> (longitude, latitude) in degrees.
// Source: https://developers.google.com/public-data/docs/canonical/countries_csv (public dataset, 2026-12-22).
// AX/BL/BQ/CW/MF/SS/SX/UM are absent from that dataset: centroids from
// world-countries-centroids (gavinr), except AX from tadast (gist 8827699).
// Sorted by code for binary_search_by_key.
const COUNTRY_CENTROIDS: [(&str, f64, f64); 252] = [
    ("AD", 1.601554, 42.546245),
    ("AE", 53.847818, 23.424076),
    ("AF", 67.709953, 33.93911),
    ("AG", -61.796428, 17.060816),
    ("AI", -63.068615, 18.220554),
    ("AL", 20.168331, 41.153332),
    ("AM", 45.038189, 40.069099),
    ("AN", -69.060087, 12.226079),
    ("AO", 17.873887, -11.202692),
    ("AQ", -0.071389, -75.250973),
    ("AR", -63.616672, -38.416097),
    ("AS", -170.132217, -14.270972),
    ("AT", 14.550072, 47.516231),
    ("AU", 133.775136, -25.274398),
    ("AW", -69.968338, 12.52111),
    ("AX", 19.9, 60.116667),
    ("AZ", 47.576927, 40.143105),
    ("BA", 17.679076, 43.915886),
    ("BB", -59.543198, 13.193887),
    ("BD", 90.356331, 23.684994),
    ("BE", 4.469936, 50.503887),
    ("BF", -1.561593, 12.238333),
    ("BG", 25.48583, 42.733883),
    ("BH", 50.637772, 25.930414),
    ("BI", 29.918886, -3.373056),
    ("BJ", 2.315834, 9.30769),
    ("BL", -62.830516, 17.905617),
    ("BM", -64.75737, 32.321384),
    ("BN", 114.727669, 4.535277),
    ("BO", -63.588653, -16.290154),
    ("BQ", -68.293504, 12.180845),
    ("BR", -51.92528, -14.235004),
    ("BS", -77.39628, 25.03428),
    ("BT", 90.433601, 27.514162),
    ("BV", 3.413194, -54.423199),
    ("BW", 24.684866, -22.328474),
    ("BY", 27.953389, 53.709807),
    ("BZ", -88.49765, 17.189877),
    ("CA", -106.346771, 56.130366),
    ("CC", 96.870956, -12.164165),
    ("CD", 21.758664, -4.038333),
    ("CF", 20.939444, 6.611111),
    ("CG", 15.827659, -0.228021),
    ("CH", 8.227512, 46.818188),
    ("CI", -5.54708, 7.539989),
    ("CK", -159.777671, -21.236736),
    ("CL", -71.542969, -35.675147),
    ("CM", 12.354722, 7.369722),
    ("CN", 104.195397, 35.86166),
    ("CO", -74.297333, 4.570868),
    ("CR", -83.753428, 9.748917),
    ("CU", -77.781167, 21.521757),
    ("CV", -24.013197, 16.002082),
    ("CW", -68.969398, 12.199997),
    ("CX", 105.690449, -10.447525),
    ("CY", 33.429859, 35.126413),
    ("CZ", 15.472962, 49.817492),
    ("DE", 10.451526, 51.165691),
    ("DJ", 42.590275, 11.825138),
    ("DK", 9.501785, 56.26392),
    ("DM", -61.370976, 15.414999),
    ("DO", -70.162651, 18.735693),
    ("DZ", 1.659626, 28.033886),
    ("EC", -78.183406, -1.831239),
    ("EE", 25.013607, 58.595272),
    ("EG", 30.802498, 26.820553),
    ("EH", -12.885834, 24.215527),
    ("ER", 39.782334, 15.179384),
    ("ES", -3.74922, 40.463667),
    ("ET", 40.489673, 9.145),
    ("FI", 25.748151, 61.92411),
    ("FJ", 179.414413, -16.578193),
    ("FK", -59.523613, -51.796253),
    ("FM", 150.550812, 7.425554),
    ("FO", -6.911806, 61.892635),
    ("FR", 2.213749, 46.227638),
    ("GA", 11.609444, -0.803689),
    ("GB", -3.435973, 55.378051),
    ("GD", -61.604171, 12.262776),
    ("GE", 43.356892, 42.315407),
    ("GF", -53.125782, 3.933889),
    ("GG", -2.585278, 49.465691),
    ("GH", -1.023194, 7.946527),
    ("GI", -5.345374, 36.137741),
    ("GL", -42.604303, 71.706936),
    ("GM", -15.310139, 13.443182),
    ("GN", -9.696645, 9.945587),
    ("GP", -62.067641, 16.995971),
    ("GQ", 10.267895, 1.650801),
    ("GR", 21.824312, 39.074208),
    ("GS", -36.587909, -54.429579),
    ("GT", -90.230759, 15.783471),
    ("GU", 144.793731, 13.444304),
    ("GW", -15.180413, 11.803749),
    ("GY", -58.93018, 4.860416),
    ("GZ", 34.308825, 31.354676),
    ("HK", 114.109497, 22.396428),
    ("HM", 73.504158, -53.08181),
    ("HN", -86.241905, 15.199999),
    ("HR", 15.2, 45.1),
    ("HT", -72.285215, 18.971187),
    ("HU", 19.503304, 47.162494),
    ("ID", 113.921327, -0.789275),
    ("IE", -8.24389, 53.41291),
    ("IL", 34.851612, 31.046051),
    ("IM", -4.548056, 54.236107),
    ("IN", 78.96288, 20.593684),
    ("IO", 71.876519, -6.343194),
    ("IQ", 43.679291, 33.223191),
    ("IR", 53.688046, 32.427908),
    ("IS", -19.020835, 64.963051),
    ("IT", 12.56738, 41.87194),
    ("JE", -2.13125, 49.214439),
    ("JM", -77.297508, 18.109581),
    ("JO", 36.238414, 30.585164),
    ("JP", 138.252924, 36.204824),
    ("KE", 37.906193, -0.023559),
    ("KG", 74.766098, 41.20438),
    ("KH", 104.990963, 12.565679),
    ("KI", -168.734039, -3.370417),
    ("KM", 43.872219, -11.875001),
    ("KN", -62.782998, 17.357822),
    ("KP", 127.510093, 40.339852),
    ("KR", 127.766922, 35.907757),
    ("KW", 47.481766, 29.31166),
    ("KY", -80.566956, 19.513469),
    ("KZ", 66.923684, 48.019573),
    ("LA", 102.495496, 19.85627),
    ("LB", 35.862285, 33.854721),
    ("LC", -60.978893, 13.909444),
    ("LI", 9.555373, 47.166),
    ("LK", 80.771797, 7.873054),
    ("LR", -9.429499, 6.428055),
    ("LS", 28.233608, -29.609988),
    ("LT", 23.881275, 55.169438),
    ("LU", 6.129583, 49.815273),
    ("LV", 24.603189, 56.879635),
    ("LY", 17.228331, 26.3351),
    ("MA", -7.09262, 31.791702),
    ("MC", 7.412841, 43.750298),
    ("MD", 28.369885, 47.411631),
    ("ME", 19.37439, 42.708678),
    ("MF", -63.066785, 18.078012),
    ("MG", 46.869107, -18.766947),
    ("MH", 171.184478, 7.131474),
    ("MK", 21.745275, 41.608635),
    ("ML", -3.996166, 17.570692),
    ("MM", 95.956223, 21.913965),
    ("MN", 103.846656, 46.862496),
    ("MO", 113.543873, 22.198745),
    ("MP", 145.38469, 17.33083),
    ("MQ", -61.024174, 14.641528),
    ("MR", -10.940835, 21.00789),
    ("MS", -62.187366, 16.742498),
    ("MT", 14.375416, 35.937496),
    ("MU", 57.552152, -20.348404),
    ("MV", 73.22068, 3.202778),
    ("MW", 34.301525, -13.254308),
    ("MX", -102.552784, 23.634501),
    ("MY", 101.975766, 4.210484),
    ("MZ", 35.529562, -18.665695),
    ("NA", 18.49041, -22.95764),
    ("NC", 165.618042, -20.904305),
    ("NE", 8.081666, 17.607789),
    ("NF", 167.954712, -29.040835),
    ("NG", 8.675277, 9.081999),
    ("NI", -85.207229, 12.865416),
    ("NL", 5.291266, 52.132633),
    ("NO", 8.468946, 60.472024),
    ("NP", 84.124008, 28.394857),
    ("NR", 166.931503, -0.522778),
    ("NU", -169.867233, -19.054445),
    ("NZ", 174.885971, -40.900557),
    ("OM", 55.923255, 21.512583),
    ("PA", -80.782127, 8.537981),
    ("PE", -75.015152, -9.189967),
    ("PF", -149.406843, -17.679742),
    ("PG", 143.95555, -6.314993),
    ("PH", 121.774017, 12.879721),
    ("PK", 69.345116, 30.375321),
    ("PL", 19.145136, 51.919438),
    ("PM", -56.27111, 46.941936),
    ("PN", -127.439308, -24.703615),
    ("PR", -66.590149, 18.220833),
    ("PS", 35.233154, 31.952162),
    ("PT", -8.224454, 39.399872),
    ("PW", 134.58252, 7.51498),
    ("PY", -58.443832, -23.442503),
    ("QA", 51.183884, 25.354826),
    ("RE", 55.536384, -21.115141),
    ("RO", 24.96676, 45.943161),
    ("RS", 21.005859, 44.016521),
    ("RU", 105.318756, 61.52401),
    ("RW", 29.873888, -1.940278),
    ("SA", 45.079162, 23.885942),
    ("SB", 160.156194, -9.64571),
    ("SC", 55.491977, -4.679574),
    ("SD", 30.217636, 12.862807),
    ("SE", 18.643501, 60.128161),
    ("SG", 103.819836, 1.352083),
    ("SH", -10.030696, -24.143474),
    ("SI", 14.995463, 46.151241),
    ("SJ", 23.670272, 77.553604),
    ("SK", 19.699024, 48.669026),
    ("SL", -11.779889, 8.460555),
    ("SM", 12.457777, 43.94236),
    ("SN", -14.452362, 14.497401),
    ("SO", 46.199616, 5.152149),
    ("SR", -56.027783, 3.919305),
    ("SS", 30.385186, 7.657782),
    ("ST", 6.613081, 0.18636),
    ("SV", -88.89653, 13.794185),
    ("SX", -63.068831, 18.039426),
    ("SY", 38.996815, 34.802075),
    ("SZ", 31.465866, -26.522503),
    ("TC", -71.797928, 21.694025),
    ("TD", 18.732207, 15.454166),
    ("TF", 69.348557, -49.280366),
    ("TG", 0.824782, 8.619543),
    ("TH", 100.992541, 15.870032),
    ("TJ", 71.276093, 38.861034),
    ("TK", -171.855881, -8.967363),
    ("TL", 125.727539, -8.874217),
    ("TM", 59.556278, 38.969719),
    ("TN", 9.537499, 33.886917),
    ("TO", -175.198242, -21.178986),
    ("TR", 35.243322, 38.963745),
    ("TT", -61.222503, 10.691803),
    ("TV", 177.64933, -7.109535),
    ("TW", 120.960515, 23.69781),
    ("TZ", 34.888822, -6.369028),
    ("UA", 31.16558, 48.379433),
    ("UG", 32.290275, 1.373333),
    ("UM", 166.638003, 19.302046),
    ("US", -95.712891, 37.09024),
    ("UY", -55.765835, -32.522779),
    ("UZ", 64.585262, 41.377491),
    ("VA", 12.453389, 41.902916),
    ("VC", -61.287228, 12.984305),
    ("VE", -66.58973, 6.42375),
    ("VG", -64.639968, 18.420695),
    ("VI", -64.896335, 18.335765),
    ("VN", 108.277199, 14.058324),
    ("VU", 166.959158, -15.376706),
    ("WF", -177.156097, -13.768752),
    ("WS", -172.104629, -13.759029),
    ("XK", 20.902977, 42.602636),
    ("YE", 48.516388, 15.552727),
    ("YT", 45.166244, -12.8275),
    ("ZA", 22.937506, -30.559482),
    ("ZM", 27.849332, -13.133897),
    ("ZW", 29.154857, -19.015438),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::geoip::GeoIpInfo;
    use crate::network::types::{Protocol, ProtocolState, TcpState};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn connection_with_country(code: Option<&str>) -> Connection {
        let addr = |port: u16| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), port);
        let mut conn = Connection::new(
            Protocol::Tcp,
            addr(40000),
            addr(443),
            ProtocolState::Tcp(TcpState::Established),
        );
        conn.geoip_info = code.map(|code| GeoIpInfo {
            country_code: Some(code.to_string()),
            ..Default::default()
        });
        conn
    }

    #[test]
    fn groups_connections_by_country_and_counts_unlocated() {
        let connections = vec![
            connection_with_country(Some("DE")),
            connection_with_country(Some("DE")),
            connection_with_country(Some("DE")),
            connection_with_country(Some("US")),
            connection_with_country(None),
        ];
        let summary = geo_summary(&connections, MapMetric::Connections);
        assert_eq!(summary.unlocated, 1);
        assert_eq!(summary.countries.len(), 2);
        assert_eq!(summary.countries[0].code, "DE");
        assert_eq!(summary.countries[0].count, 3);
        assert_eq!(summary.countries[1].code, "US");
        assert_eq!(summary.countries[1].count, 1);
    }

    #[test]
    fn ties_break_by_country_code() {
        let connections = vec![
            connection_with_country(Some("US")),
            connection_with_country(Some("DE")),
        ];
        let summary = geo_summary(&connections, MapMetric::Connections);
        assert_eq!(summary.countries[0].code, "DE");
        assert_eq!(summary.countries[1].code, "US");
    }

    #[test]
    fn metric_modes_sort_by_connections_bytes_and_rate() {
        let mut us = connection_with_country(Some("US"));
        us.bytes_received = 100;
        let mut us2 = connection_with_country(Some("US"));
        us2.bytes_received = 100;
        let mut de = connection_with_country(Some("DE"));
        de.bytes_received = 5_000_000;
        de.current_incoming_rate_bps = 1_000.0;
        let mut jp = connection_with_country(Some("JP"));
        jp.bytes_received = 10_000;
        jp.current_outgoing_rate_bps = 500_000.0;
        let connections = [us, us2, de, jp];

        assert_eq!(
            geo_summary(&connections, MapMetric::Connections).countries[0].code,
            "US"
        );
        assert_eq!(
            geo_summary(&connections, MapMetric::Bytes).countries[0].code,
            "DE"
        );
        assert_eq!(
            geo_summary(&connections, MapMetric::Rate).countries[0].code,
            "JP"
        );
    }

    #[test]
    fn centroid_lookup_finds_known_codes_and_skips_unknown() {
        assert_eq!(centroid("US"), Some((-95.712891, 37.09024)));
        assert_eq!(centroid("BM"), Some((-64.75737, 32.321384)));
        assert_eq!(centroid("ZZ"), None);
    }

    #[test]
    fn centroid_table_is_sorted_for_binary_search() {
        assert!(
            COUNTRY_CENTROIDS
                .windows(2)
                .all(|pair| pair[0].0 < pair[1].0),
            "COUNTRY_CENTROIDS must stay strictly sorted by country code"
        );
    }

    #[test]
    fn map_and_ranking_adapt_to_both_dimensions() {
        for (width, height, expected) in [
            (80, 24, (80, 15, 2)),
            (99, 24, (72, 18, 1)),
            (100, 24, (73, 18, 1)),
            (120, 32, (91, 23, 1)),
            (160, 48, (160, 38, 3)),
        ] {
            let area = Rect::new(0, 2, width, height - 3);
            let (mut map, legend, columns) = panels(area);
            assert!(!map.intersects(legend));
            map.height -= 1;
            let bounds = map_bounds(map, MapRegion::World);
            assert_eq!((bounds.width, bounds.height, columns), expected);
        }
    }

    fn render_with_connections(
        width: u16,
        height: u16,
        connections: &[Connection],
        state: &UiState,
    ) -> (String, ClickableRegions) {
        use ratatui::{Terminal, backend::TestBackend};

        let summary = geo_summary(connections, state.map_metric);
        let mut regions = ClickableRegions::default();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| draw_summary(f, f.area(), &summary, connections, state, &mut regions))
            .unwrap();
        let text = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        (text, regions)
    }

    fn render(width: u16, height: u16, summary: &GeoSummary<'_>, state: &UiState) -> String {
        use ratatui::{Terminal, backend::TestBackend};

        let mut regions = ClickableRegions::default();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| draw_summary(f, f.area(), summary, &[], state, &mut regions))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn a_shared_marker_keeps_separate_counts_and_suppresses_tied_labels() {
        let connections = [
            connection_with_country(Some("NL")),
            connection_with_country(Some("CH")),
            connection_with_country(None),
        ];
        let summary = geo_summary(&connections, MapMetric::Connections);
        let state = UiState::default();
        let out = render(80, 21, &summary, &state);
        assert!(out.contains("2 countries · 2 located · 1 unlocated"));
        assert!(out.contains("○ shared"));
        assert_eq!(out.matches("○").count(), 2);
        assert_eq!(out.matches("CH").count(), 1);
        assert_eq!(out.matches("NL").count(), 1);
    }

    #[test]
    fn dominant_country_in_shared_cell_gets_plus_label() {
        let mut connections = Vec::new();
        for _ in 0..10 {
            connections.push(connection_with_country(Some("NL")));
        }
        connections.push(connection_with_country(Some("CH")));
        let state = UiState::default();
        let (out, _) = render_with_connections(80, 21, &connections, &state);
        assert!(out.contains("○ shared"), "{out}");
        assert!(out.contains("NL+"), "{out}");
    }

    #[test]
    fn city_coordinates_plot_separate_points_within_one_country() {
        let mut west = connection_with_country(Some("US"));
        if let Some(info) = west.geoip_info.as_mut() {
            info.country_name = Some("United States".into());
            info.city = Some("San Francisco".into());
            info.latitude = Some(37.7749);
            info.longitude = Some(-122.4194);
        }
        let mut east = connection_with_country(Some("US"));
        if let Some(info) = east.geoip_info.as_mut() {
            info.country_name = Some("United States".into());
            info.city = Some("New York".into());
            info.latitude = Some(40.7128);
            info.longitude = Some(-74.0060);
        }
        let connections = [west, east];
        let summary = geo_summary(&connections, MapMetric::Connections);
        assert_eq!(summary.countries.len(), 1);
        assert_eq!(summary.points.len(), 2);
        let state = UiState::default();
        let (out, _) = render_with_connections(120, 32, &connections, &state);
        assert!(!out.contains("○ shared"), "{out}");
        assert_eq!(out.matches(MARKER_TOP).count(), 2, "{out}");
    }

    #[test]
    fn unplotted_non_iso_codes_do_not_consume_top_label_budget() {
        let mut connections = Vec::new();
        for _ in 0..10 {
            connections.push(connection_with_country(Some("EU")));
        }
        for code in ["US", "JP", "BR", "AU", "ZA"] {
            connections.push(connection_with_country(Some(code)));
        }
        let state = UiState::default();
        let (out, _) = render_with_connections(140, 36, &connections, &state);
        for code in ["US", "JP", "BR", "AU", "ZA"] {
            assert!(
                out.matches(code).count() >= 2,
                "expected {code} to be labelled on the map as well as in the legend: {out}"
            );
        }
    }

    #[test]
    fn narrow_header_prefers_country_and_located_counts_over_zero_unlocated() {
        let connections = [
            connection_with_country(Some("US")),
            connection_with_country(Some("DE")),
        ];
        let summary = geo_summary(&connections, MapMetric::Connections);
        assert_eq!(
            format_header_stats(&summary, 28).as_deref(),
            Some(" 2 countries · 2 located ")
        );
        // When nothing fits for countries and unlocated is zero, omit the stale "0 unlocated".
        assert_eq!(format_header_stats(&summary, 15), None);
    }

    #[test]
    fn selection_detail_strip_zoom_and_overview_drilldown() {
        let mut de = connection_with_country(Some("DE"));
        de.process_name = Some("firefox".into());
        de.bytes_received = 4096;
        if let Some(info) = de.geoip_info.as_mut() {
            info.country_name = Some("Germany".into());
            info.city = Some("Frankfurt".into());
            info.asn = Some(24940);
            info.as_org = Some("HETZNER".into());
        }
        let connections = [de, connection_with_country(Some("US"))];
        let mut state = UiState {
            has_geoip: true,
            selected_tab: 5,
            ..Default::default()
        };
        let (initial, regions) = render_with_connections(120, 32, &connections, &state);
        // Wide sidebar shows country name next to ISO code.
        assert!(initial.contains("DE Germany"), "{initial}");
        // Click region registered for countries.
        assert!(
            (0..32u16).any(|y| (0..120u16).any(|x| matches!(
                regions.hit_test(x, y),
                Some(ClickAction::SelectMapCountry(code)) if code == "DE"
            ))),
            "expected clickable country row for DE"
        );

        let app = crate::test_support::test_app();
        let mut ctx = crate::ui::test_support::empty_ctx(&app, &mut state, &regions);
        // Select first country with 'j', toggle metric with 'm', zoom with 'z'.
        MapTab.handle_key(
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            &mut ctx,
        );
        assert_eq!(
            ctx.ui_state.map_selected_country.borrow().as_deref(),
            Some("DE")
        );
        MapTab.handle_key(
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
            &mut ctx,
        );
        assert_eq!(ctx.ui_state.map_metric, MapMetric::Bytes);
        MapTab.handle_key(
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::NONE),
            &mut ctx,
        );
        assert_eq!(ctx.ui_state.map_region, MapRegion::Europe);

        let (selected_out, _) = render_with_connections(120, 32, &connections, &state);
        assert!(selected_out.contains("Europe"), "{selected_out}");
        assert!(
            selected_out.contains("Traffic by Country"),
            "{selected_out}"
        );
        assert!(selected_out.contains(MARKER_SELECTED), "{selected_out}");
        assert!(selected_out.contains("Frankfurt"), "{selected_out}");
        assert!(selected_out.contains("firefox (1)"), "{selected_out}");

        // Press Enter to filter Overview by the selected country.
        let mut ctx = crate::ui::test_support::empty_ctx(&app, &mut state, &regions);
        let effects =
            MapTab.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &mut ctx);
        assert!(effects.is_some());
        assert_eq!(ctx.ui_state.selected_tab, 0);
        assert_eq!(ctx.ui_state.filter_query, "country:DE");
    }

    #[test]
    fn empty_filtered_state_explains_active_filter() {
        let state = UiState {
            filter_query: "port:9999".into(),
            show_historic: true,
            ..Default::default()
        };
        let (out, _) = render_with_connections(100, 24, &[], &state);
        assert!(out.contains("filtered"), "{out}");
        assert!(out.contains("historic"), "{out}");
        assert!(out.contains("No matching connections"), "{out}");
    }

    #[test]
    fn drilldown_preserves_existing_filters_and_replaces_prior_country() {
        let mut state = UiState {
            has_geoip: true,
            selected_tab: 5,
            filter_query: "port:443".into(),
            ..Default::default()
        };
        state.open_country_in_overview("DE");
        assert_eq!(state.selected_tab, 0);
        assert_eq!(state.filter_query, "port:443 country:DE");

        state.jump_to_tab(5);
        state.open_country_in_overview("US");
        assert_eq!(state.filter_query, "port:443 country:US");

        state.filter_query = "port:443 loc:FR sni:api".into();
        state.open_country_in_overview("JP");
        assert_eq!(state.filter_query, "port:443 sni:api country:JP");
    }

    #[test]
    fn equal_weight_cities_keep_deterministic_label_position() {
        let mut sf = connection_with_country(Some("US"));
        if let Some(info) = sf.geoip_info.as_mut() {
            info.latitude = Some(37.7749);
            info.longitude = Some(-122.4194);
        }
        let mut ny = connection_with_country(Some("US"));
        if let Some(info) = ny.geoip_info.as_mut() {
            info.latitude = Some(40.7128);
            info.longitude = Some(-74.0060);
        }
        let connections = [sf, ny];
        let baseline = render_with_connections(120, 32, &connections, &UiState::default()).0;
        for _ in 0..20 {
            let next = render_with_connections(120, 32, &connections, &UiState::default()).0;
            assert_eq!(next, baseline, "equal-weight city label position flickered");
        }
    }

    #[test]
    fn selecting_last_country_and_live_reordering_keep_selection_visible() {
        let mut connections: Vec<Connection> = COUNTRY_CENTROIDS[..12]
            .iter()
            .map(|&(code, _, _)| connection_with_country(Some(code)))
            .collect();
        let mut state = UiState {
            has_geoip: true,
            selected_tab: 5,
            ..Default::default()
        };
        let (initial, regions) = render_with_connections(80, 21, &connections, &state);
        let last_code = COUNTRY_CENTROIDS[11].0;
        assert!(!initial.contains(last_code));

        // Pressing G selects the last country and opens the detail strip (reducing
        // list height by 1 row). The selected last country must remain visible.
        let app = crate::test_support::test_app();
        let mut ctx = crate::ui::test_support::empty_ctx(&app, &mut state, &regions);
        MapTab.handle_key(
            KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT),
            &mut ctx,
        );
        let (after_end, _) = render_with_connections(80, 21, &connections, &state);
        assert!(
            after_end.contains(last_code),
            "last country disappeared after detail strip reduced height: {after_end}"
        );

        // Live reordering moves that selected country to rank #1; scroll must follow it.
        for _ in 0..5 {
            connections.push(connection_with_country(Some(last_code)));
        }
        let (after_reorder, _) = render_with_connections(80, 21, &connections, &state);
        assert_eq!(state.map_legend_scroll.offset(), 0);
        assert!(
            after_reorder.contains(last_code),
            "selected country disappeared after live reordering: {after_reorder}"
        );
    }

    #[test]
    fn scrolls_by_row_and_clamps_after_resize_or_empty_filter() {
        let mut state = UiState::default();
        let summary = GeoSummary {
            countries: COUNTRY_CENTROIDS[..11]
                .iter()
                .map(|&(code, _, _)| CountryCount {
                    code,
                    name: None,
                    count: 1,
                    bytes: 0,
                    rate_bps: 0.0,
                })
                .collect(),
            points: COUNTRY_CENTROIDS[..11]
                .iter()
                .enumerate()
                .map(|(rank, &(_, lon, lat))| PlotPoint {
                    rank,
                    lon,
                    lat,
                    count: 1,
                    bytes: 0,
                    rate_bps: 0.0,
                })
                .collect(),
            unlocated: 0,
        };
        let first = render(80, 21, &summary, &state);
        assert!(state.map_legend_scroll.can_scroll());
        let last = summary.countries.last().unwrap().code;
        assert!(!first.contains(last));
        state.map_legend_scroll.scroll_to_bottom();
        let scrolled = render(80, 21, &summary, &state);
        assert!(scrolled.contains(last));
        let wide = render(120, 29, &summary, &state);
        assert!(wide.contains("AD"));
        assert!(!state.map_legend_scroll.can_scroll());
        render(80, 21, &summary, &state);
        render(80, 21, &geo_summary(&[], MapMetric::Connections), &state);
        assert!(!state.map_legend_scroll.can_scroll());
        for (width, height) in [(1, 1), (4, 8), (24, 9), (180, 9)] {
            render(width, height, &summary, &state);
        }
    }
}
