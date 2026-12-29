//! Map tab: world-map canvas of geolocated remote endpoints.
//!
//! Group enriched connections by country. Only the static geography survives
//! between frames. Markers, labels and the ranking reflect the current filter.
//!
//! The tab is available with a Country or City database. Extra Private
//! hides the map and country list.

mod terrain;

use std::collections::HashMap;

use anyhow::Result;
use crossterm::event::{KeyEvent, MouseEvent};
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
    ClickableRegions, Component, ComponentContext, Effect, HandlerContext, UiState,
    draw_placeholder, section_header, section_title, theme, try_handle_pane_scroll,
    try_handle_pane_wheel, widgets::scrollbar::draw_scrollbar,
};

/// Countries with the most connections labelled directly on the canvas.
const TOP_LABELS: usize = 5;
/// Marker glyphs: the top countries get a filled glyph, the rest a dot.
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
        _click_regions: &mut ClickableRegions,
    ) -> Result<()> {
        draw_map_tab(f, area, ctx);
        Ok(())
    }

    fn handle_key(&mut self, key: KeyEvent, ctx: &mut HandlerContext<'_>) -> Option<Vec<Effect>> {
        // Extra Private hides the legend and its scroll controls.
        if ctx.ui_state.privacy.extra() {
            return None;
        }
        let page = usize::from(ctx.ui_state.map_legend_scroll.viewport_rows());
        try_handle_pane_scroll(key, page, &mut ctx.ui_state.map_legend_scroll)
    }

    fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        ctx: &mut HandlerContext<'_>,
    ) -> Option<Vec<Effect>> {
        if ctx.ui_state.privacy.extra() {
            return None;
        }
        try_handle_pane_wheel(mouse, &mut ctx.ui_state.map_legend_scroll)
    }
}

/// One country's connection count. Borrows the code from `Connection`
/// so a render frame does not clone strings.
#[derive(Debug, PartialEq, Eq)]
struct CountryCount<'a> {
    code: &'a str,
    count: usize,
}

/// Per-frame aggregation: countries sorted by count desc (ties by code),
/// plus the count of connections without GeoIP data.
#[derive(Debug, PartialEq, Eq)]
struct GeoSummary<'a> {
    countries: Vec<CountryCount<'a>>,
    unlocated: usize,
}

fn geo_summary(connections: &[Connection]) -> GeoSummary<'_> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut unlocated = 0usize;
    for connection in connections {
        match connection
            .geoip_info
            .as_ref()
            .and_then(|info| info.country_code.as_deref())
        {
            Some(code) => *counts.entry(code).or_insert(0) += 1,
            None => unlocated += 1,
        }
    }
    let mut countries: Vec<CountryCount<'_>> = counts
        .into_iter()
        .map(|(code, count)| CountryCount { code, count })
        .collect();
    countries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.code.cmp(b.code)));
    GeoSummary {
        countries,
        unlocated,
    }
}

fn draw_map_tab(f: &mut Frame, area: Rect, ctx: &ComponentContext<'_>) {
    if ctx.ui_state.privacy.extra() {
        draw_privacy_banner(f, area);
        return;
    }
    let summary = geo_summary(ctx.connections);
    draw_summary(f, area, &summary, ctx.ui_state);
}

fn draw_summary(f: &mut Frame, area: Rect, summary: &GeoSummary<'_>, state: &UiState) {
    let (map, legend, columns) = panels(area);
    let shared = draw_world_map(f, map, summary, state);
    draw_legend(f, legend, columns, summary, state, shared);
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

fn map_bounds(area: Rect) -> Rect {
    // Limit horizontal stretching in very wide, short panes.
    let limit = (f64::from(area.height) * 5.4).round() as u16;
    let width = area.width.min(limit);
    let height = area.height.min(width.saturating_add(2) / 4);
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

fn draw_world_map(f: &mut Frame, area: Rect, summary: &GeoSummary<'_>, state: &UiState) -> bool {
    let inner = section_header(f, area, section_title(" World Map"));
    let bounds = map_bounds(inner);
    if bounds.is_empty() {
        return false;
    }
    let countries = &summary.countries;
    let total: usize = countries.iter().map(|c| c.count).sum();
    let count = countries.len();
    let unit = if count == 1 { "country" } else { "countries" };
    let missing = summary.unlocated;
    let mut stats = format!(" {count} {unit} · {total} located · {missing} unlocated ");
    if stats.chars().count() + 14 > usize::from(area.width) {
        stats = format!(" {missing} unlocated ");
    }
    let buf = f.buffer_mut();
    if stats.chars().count() + 14 <= usize::from(area.width) {
        let x = area.right() - stats.chars().count() as u16;
        buf.set_string(x, area.y, stats, theme::fg(theme::text()));
    }
    state.map_terrain.borrow_mut().draw(buf, bounds);

    let mut shared = false;
    let mut labels = Vec::with_capacity(TOP_LABELS);
    let max = countries.first().map_or(1, |c| c.count);
    for (rank, country) in countries.iter().enumerate() {
        let Some((lon, lat)) = centroid(country.code) else {
            continue;
        };
        // Use the same rounded Braille subpixel as the coastline.
        let col = ((lon + 180.0) * (f64::from(bounds.width) * 2.0 - 1.0) / 360.0).round();
        let row = ((90.0 - lat) * (f64::from(bounds.height) * 4.0 - 1.0) / 180.0).round();
        let x = bounds.x + (col as u32 / 2) as u16;
        let y = bounds.y + (row as u32 / 4) as u16;
        let cell = &mut buf[(x, y)];
        let (glyph, color) = if matches!(cell.symbol(), MARKER_TOP | MARKER_REST | SHARED) {
            shared = true;
            (SHARED, theme::accent())
        } else if rank < TOP_LABELS {
            labels.push((x, y, country));
            (MARKER_TOP, theme::accent())
        } else {
            let share = country.count as f64 / max as f64;
            (MARKER_REST, theme::accent_wave(0.35 + 0.65 * share))
        };
        cell.set_symbol(glyph).set_style(theme::fg(color));
    }
    for (x, y, country) in labels {
        if buf[(x, y)].symbol() == SHARED {
            continue;
        }
        if bounds.width >= 90 && bounds.height >= 19 {
            let text = format!("{} {}", country.code, country.count);
            if place_label(buf, bounds, x, y, &text) {
                continue;
            }
        }
        place_label(buf, bounds, x, y, country.code);
    }
    shared
}

/// Try either side, then above or below. Only overwrite blank or Braille
/// cells, leaving a cell of separation from other labels and markers.
fn place_label(buf: &mut Buffer, area: Rect, x: u16, y: u16, text: &str) -> bool {
    let (x, y, len) = (i32::from(x), i32::from(y), text.len() as i32);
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
            buf.set_string(left, row, text, theme::bold_fg(theme::text()));
            return true;
        }
    }
    false
}

fn draw_legend(
    f: &mut Frame,
    area: Rect,
    columns: usize,
    summary: &GeoSummary<'_>,
    state: &UiState,
    shared: bool,
) {
    let title = if shared && area.width >= 35 {
        " Connections by Country · ○ shared"
    } else if shared {
        " Connections · ○ shared"
    } else {
        " Connections by Country"
    };
    let inner = section_header(f, area, section_title(title));
    let scroll = &state.map_legend_scroll;
    scroll.record_viewport(inner.height);
    if inner.is_empty() || summary.countries.is_empty() {
        scroll.clamp_for_render(0);
        if !inner.is_empty() {
            let message = if summary.unlocated > 0 {
                format!(
                    "No geolocated connections\n{} without GeoIP data",
                    summary.unlocated
                )
            } else {
                "No connections yet".to_string()
            };
            draw_placeholder(f, inner, &message);
        }
        return;
    }

    let countries = &summary.countries;
    let max = countries[0].count;
    let rows = countries.len().div_ceil(columns);
    let height = usize::from(inner.height);
    let offset = scroll.clamp_for_render_len(rows.saturating_sub(height));
    let width = inner.width / columns as u16;
    let buf = f.buffer_mut();
    for (i, country) in countries
        .iter()
        .enumerate()
        .skip(offset * columns)
        .take(height * columns)
    {
        let x = inner.x + (i % columns) as u16 * width;
        let y = inner.y + (i / columns - offset) as u16;
        let style = if i < TOP_LABELS {
            theme::bold_fg(theme::accent())
        } else {
            theme::fg(theme::heading())
        };
        let room = width.saturating_sub(2);
        let count = country.count.to_string();
        let count_width = (count.len() as u16).min(room);
        let code_width = room.saturating_sub(count_width + 1);
        buf.set_stringn(x, y, country.code, usize::from(code_width), style);
        buf.set_stringn(
            x + room - count_width,
            y,
            count,
            usize::from(count_width),
            theme::fg(theme::text()),
        );

        let bar_width = width.saturating_sub(6 + count_width.max(6));
        if bar_width > 0 {
            let fraction = state.bar_animations.fraction(
                format!("map/country/{}", country.code),
                country.count as f64 / max as f64,
                usize::from(bar_width),
            );
            let lit = ((fraction * f64::from(bar_width)).round() as u16).max(1);
            let track = theme::fg(theme::faint());
            for j in 0..bar_width {
                let cell = &mut buf[(x + 4 + j, y)];
                if j < lit {
                    let t = if lit == 1 {
                        1.0
                    } else {
                        f64::from(j) / f64::from(lit - 1)
                    };
                    let color = theme::bar_tint(theme::accent(), t);
                    cell.set_char('━').set_style(theme::fg(color));
                } else {
                    cell.set_char('─').set_style(track);
                }
            }
        }
    }
    draw_scrollbar(f, inner, rows, offset, height);
}

/// Country centroid lookup: binary search over the sorted table below.
fn centroid(code: &str) -> Option<(f64, f64)> {
    COUNTRY_CENTROIDS
        .binary_search_by_key(&code, |entry| entry.0)
        .ok()
        .map(|index| (COUNTRY_CENTROIDS[index].1, COUNTRY_CENTROIDS[index].2))
}

// Centroides por país (ISO 3166-1 alpha-2) -> (longitud, latitud) en grados.
// Fuente: https://developers.google.com/public-data/docs/canonical/countries_csv (dataset público, 2026-12-22).
// AX/BL/BQ/CW/MF/SS/SX/UM faltan en ese dataset: centroides de
// world-countries-centroids (gavinr), salvo AX de tadast (gist 8827699).
// Ordenada por código para binary_search_by_key.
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
        let summary = geo_summary(&connections);
        assert_eq!(summary.unlocated, 1);
        assert_eq!(
            summary.countries,
            vec![
                CountryCount {
                    code: "DE",
                    count: 3
                },
                CountryCount {
                    code: "US",
                    count: 1
                },
            ]
        );
    }

    #[test]
    fn ties_break_by_country_code() {
        let connections = vec![
            connection_with_country(Some("US")),
            connection_with_country(Some("DE")),
        ];
        let summary = geo_summary(&connections);
        assert_eq!(summary.countries[0].code, "DE");
        assert_eq!(summary.countries[1].code, "US");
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
            let bounds = map_bounds(map);
            assert_eq!((bounds.width, bounds.height, columns), expected);
        }
    }

    fn render(width: u16, height: u16, summary: &GeoSummary<'_>, state: &UiState) -> String {
        use ratatui::{Terminal, backend::TestBackend};

        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| draw_summary(f, f.area(), summary, state))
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
    fn a_shared_marker_keeps_separate_counts_and_suppresses_labels() {
        let connections = [
            connection_with_country(Some("NL")),
            connection_with_country(Some("CH")),
            connection_with_country(None),
        ];
        let summary = geo_summary(&connections);
        let state = UiState::default();
        let out = render(80, 21, &summary, &state);
        assert!(out.contains("2 countries · 2 located · 1 unlocated"));
        assert!(out.contains("○ shared"));
        assert_eq!(out.matches("○").count(), 2);
        assert_eq!(out.matches("CH").count(), 1);
        assert_eq!(out.matches("NL").count(), 1);
    }

    #[test]
    fn scrolls_by_row_and_clamps_after_resize_or_empty_filter() {
        let mut state = UiState::default();
        let summary = GeoSummary {
            countries: COUNTRY_CENTROIDS[..11]
                .iter()
                .map(|&(code, _, _)| CountryCount { code, count: 1 })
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
        render(80, 21, &geo_summary(&[]), &state);
        assert!(!state.map_legend_scroll.can_scroll());
        for (width, height) in [(1, 1), (4, 8), (24, 9), (180, 9)] {
            render(width, height, &summary, &state);
        }
    }
}
