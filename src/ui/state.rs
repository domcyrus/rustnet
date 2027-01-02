//! UiState, ClickableRegions, ClickAction, SortColumn, GroupedRow, and
//! the selection/scroll helpers: everything tracking what the user is
//! looking at and acting on. No rendering happens here; tabs and widgets
//! read these to know what to draw.

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};

use crate::network::time_window::TimeWindow;
use crate::ui::RateUnit;
use ratatui::layout::Rect;

#[cfg(test)]
use crate::network::process_activity::UNKNOWN_PROCESS_GROUP;
use crate::network::process_activity::{ProcessIdentity, process_group_label};
#[cfg(test)]
use crate::network::types::UNKNOWN_PROCESS_NAME;
use crate::network::types::{Connection, Protocol};

/// Traffic direction emphasized by the process activity view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivityDirection {
    #[default]
    Egress,
    Ingress,
}

impl ActivityDirection {
    pub fn toggle(self) -> Self {
        match self {
            Self::Egress => Self::Ingress,
            Self::Ingress => Self::Egress,
        }
    }

    pub fn display_name_with_rate(self) -> &'static str {
        match self {
            Self::Egress => "Egress (TX)",
            Self::Ingress => "Ingress (RX)",
        }
    }

    pub fn rate_label(self) -> &'static str {
        match self {
            Self::Egress => "TX",
            Self::Ingress => "RX",
        }
    }

    /// Select the transmit or receive value for this direction.
    pub fn pick<T>(self, tx: T, rx: T) -> T {
        match self {
            Self::Egress => tx,
            Self::Ingress => rx,
        }
    }
}

/// A selection movement shared by the flat and grouped connection lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum Motion {
    /// One row up, wrapping to the bottom from the first row.
    Up,
    /// One row down, wrapping to the top from the last row.
    Down,
    /// A page up, clamped at the first row.
    PageUp(usize),
    /// A page down, clamped at the last row.
    PageDown(usize),
    First,
    Last,
}

/// Compute the index a motion lands on in a list of `len` rows.
///
/// `len` must be non-zero; callers guard against empty lists.
fn step_index(current: usize, len: usize, motion: Motion) -> usize {
    let last = len.saturating_sub(1);
    match motion {
        Motion::Up => {
            if current > 0 {
                current - 1
            } else {
                last
            }
        }
        Motion::Down => {
            if current < last {
                current + 1
            } else {
                0
            }
        }
        Motion::PageUp(page) => current.saturating_sub(page),
        Motion::PageDown(page) => (current + page).min(last),
        Motion::First => 0,
        Motion::Last => last,
    }
}

/// Selected Overview panel, preserved when the layout changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverviewSection {
    #[default]
    Connections,
    System,
}

/// Compact Activity section, retained when the sidebar is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivitySection {
    #[default]
    Applications,
    Capture,
}

/// Activity navigation drills into application traffic, then individual processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivityView {
    #[default]
    Applications,
    ApplicationDetails,
    Processes,
    ProcessDetails,
}

/// The identities and viewport of the last rendered process table.
#[derive(Debug, Default)]
pub struct ActivityTableState {
    pub selected: Option<ProcessIdentity>,
    pub rows: Vec<ProcessIdentity>,
    pub offset: usize,
    pub viewport: usize,
    pub area: Rect,
}

impl ActivityTableState {
    pub fn prepare(&mut self, rows: Vec<ProcessIdentity>, area: Rect) {
        let previous = self.selected_index();
        self.rows = rows;
        if !self
            .rows
            .iter()
            .any(|id| Some(id) == self.selected.as_ref())
        {
            self.selected = self
                .rows
                .get(previous.min(self.rows.len().saturating_sub(1)))
                .cloned();
        }
        self.viewport = usize::from(area.height);
        self.area = area;
        self.offset = compute_scroll_offset(
            self.selected_index(),
            self.offset,
            self.viewport,
            self.rows.len(),
        );
    }

    pub fn selected_index(&self) -> usize {
        self.rows
            .iter()
            .position(|id| Some(id) == self.selected.as_ref())
            .unwrap_or(0)
    }

    pub(in crate::ui) fn move_selection(&mut self, motion: Motion) {
        if !self.rows.is_empty() {
            self.selected =
                Some(self.rows[step_index(self.selected_index(), self.rows.len(), motion)].clone());
        }
    }
}

/// Subview shown on the Host tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostView {
    #[default]
    Findings,
    Sockets,
    Interfaces,
    Dns,
}

/// Sort modes for the Host DNS question table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsSort {
    #[default]
    Lookups,
    Nxdomain,
    Failures,
    Latency,
}

impl DnsSort {
    pub fn next(self) -> Self {
        match self {
            Self::Lookups => Self::Nxdomain,
            Self::Nxdomain => Self::Failures,
            Self::Failures => Self::Latency,
            Self::Latency => Self::Lookups,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Lookups => "lookups",
            Self::Nxdomain => "NXDOMAIN",
            Self::Failures => "failures",
            Self::Latency => "p95 latency",
        }
    }
}

/// Metric driving Map tab country ranking and marker intensity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MapMetric {
    #[default]
    Connections,
    Bytes,
    Rate,
}

impl MapMetric {
    pub fn next(self) -> Self {
        match self {
            Self::Connections => Self::Bytes,
            Self::Bytes => Self::Rate,
            Self::Rate => Self::Connections,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Connections => "connections",
            Self::Bytes => "bytes",
            Self::Rate => "rate",
        }
    }

    pub fn legend_title(self) -> &'static str {
        match self {
            Self::Connections => "Connections by Country",
            Self::Bytes => "Traffic by Country",
            Self::Rate => "Live Rate by Country",
        }
    }

    pub fn short_legend_title(self) -> &'static str {
        match self {
            Self::Connections => "Connections",
            Self::Bytes => "Traffic",
            Self::Rate => "Rate",
        }
    }
}

/// Geographic viewport preset for the Map tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MapRegion {
    #[default]
    World,
    Europe,
    Americas,
    AsiaPacific,
}

impl MapRegion {
    pub fn next(self) -> Self {
        match self {
            Self::World => Self::Europe,
            Self::Europe => Self::Americas,
            Self::Americas => Self::AsiaPacific,
            Self::AsiaPacific => Self::World,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::World => "World",
            Self::Europe => "Europe",
            Self::Americas => "Americas",
            Self::AsiaPacific => "Asia-Pacific",
        }
    }

    pub fn x_bounds(self) -> [f64; 2] {
        match self {
            Self::World => [-180.0, 180.0],
            Self::Europe => [-25.0, 55.0],
            Self::Americas => [-140.0, -30.0],
            Self::AsiaPacific => [60.0, 180.0],
        }
    }

    pub fn y_bounds(self) -> [f64; 2] {
        match self {
            Self::World => [-90.0, 90.0],
            Self::Europe => [32.0, 72.0],
            Self::Americas => [-56.0, 72.0],
            Self::AsiaPacific => [-48.0, 62.0],
        }
    }

    /// Approximate terminal columns per row for balanced proportions
    /// (assuming a terminal cell is roughly twice as tall as it is wide).
    pub fn ideal_cols_per_row(self) -> f64 {
        match self {
            Self::World => 4.0,
            Self::Europe => 2.5,
            Self::Americas => 1.75,
            Self::AsiaPacific => 2.2,
        }
    }

    pub fn contains(self, lon: f64, lat: f64) -> bool {
        let [x0, x1] = self.x_bounds();
        let [y0, y1] = self.y_bounds();
        (x0..=x1).contains(&lon) && (y0..=y1).contains(&lat)
    }
}

/// Time window displayed by the Graph tab's scrolling traffic and
/// lifecycle waves (`60s` full history or `30s` zoomed live view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GraphWindow {
    #[default]
    SixtySeconds,
    ThirtySeconds,
}

impl GraphWindow {
    pub fn toggle(self) -> Self {
        match self {
            Self::SixtySeconds => Self::ThirtySeconds,
            Self::ThirtySeconds => Self::SixtySeconds,
        }
    }

    pub fn seconds(self) -> u64 {
        match self {
            Self::SixtySeconds => 60,
            Self::ThirtySeconds => 30,
        }
    }

    /// Number of samples spanning the visible horizontal axis for a
    /// ring buffer of `capacity` samples covering 60 seconds.
    pub fn sample_window(self, capacity: usize) -> usize {
        match self {
            Self::SixtySeconds => capacity,
            Self::ThirtySeconds => crate::network::types::half_window_samples(capacity),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SixtySeconds => "60s",
            Self::ThirtySeconds => "30s",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "60s" | "60" => Some(Self::SixtySeconds),
            "30s" | "30" => Some(Self::ThirtySeconds),
            _ => None,
        }
    }
}

/// Selected Graph section, shown alone when the dashboard does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GraphSection {
    #[default]
    Traffic,
    Health,
    Distribution,
}

/// Selected Details card when the complete dashboard does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DetailsSection {
    #[default]
    Connection,
    Network,
    Process,
    Application,
    Health,
    Traffic,
}

impl DetailsSection {
    pub const ALL: [Self; 6] = [
        Self::Connection,
        Self::Network,
        Self::Process,
        Self::Application,
        Self::Health,
        Self::Traffic,
    ];

    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|section| *section == self)
            .unwrap_or(0)
    }
}

/// Sort modes for the process activity view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivitySort {
    #[default]
    RetainedTx,
    WindowTx,
    CurrentTx,
    AverageTx,
    PeakTx,
    Connections,
    Destinations,
    Process,
}

impl ActivitySort {
    pub fn next(self) -> Self {
        match self {
            Self::RetainedTx => Self::WindowTx,
            Self::WindowTx => Self::CurrentTx,
            Self::CurrentTx => Self::AverageTx,
            Self::AverageTx => Self::PeakTx,
            Self::PeakTx => Self::Connections,
            Self::Connections => Self::Destinations,
            Self::Destinations => Self::Process,
            Self::Process => Self::RetainedTx,
        }
    }

    pub fn display_name(self, direction: ActivityDirection) -> &'static str {
        match self {
            Self::RetainedTx => match direction {
                ActivityDirection::Egress => "Retained TX",
                ActivityDirection::Ingress => "Retained RX",
            },
            Self::WindowTx => match direction {
                ActivityDirection::Egress => "60s TX",
                ActivityDirection::Ingress => "60s RX",
            },
            Self::CurrentTx => match direction {
                ActivityDirection::Egress => "TX Rate",
                ActivityDirection::Ingress => "RX Rate",
            },
            Self::AverageTx => match direction {
                ActivityDirection::Egress => "2s Avg TX",
                ActivityDirection::Ingress => "2s Avg RX",
            },
            Self::PeakTx => match direction {
                ActivityDirection::Egress => "Peak TX",
                ActivityDirection::Ingress => "Peak RX",
            },
            Self::Connections => "Connections",
            Self::Destinations => "Destinations",
            Self::Process => "Process",
        }
    }
}

/// Scroll state for a pane that only learns its content and viewport
/// size at render time (Help overlay, Host tables, Overview system data).
/// Event handlers mutate `offset`; the draw path reports the
/// real maximum through [`Self::clamp_for_render`] (a `Cell`, because
/// drawing only holds `&UiState`), so the next scroll input clamps
/// against what is actually on screen.
#[derive(Debug, Default)]
pub struct PaneScroll {
    offset: Cell<usize>,
    max: Cell<usize>,
    viewport: Cell<u16>,
}

impl PaneScroll {
    pub fn scroll_up(&mut self, lines: u16) {
        self.offset
            .set(self.offset.get().saturating_sub(usize::from(lines)));
    }

    pub fn scroll_down(&mut self, lines: u16) {
        self.offset.set(
            self.offset
                .get()
                .saturating_add(usize::from(lines))
                .min(self.max.get()),
        );
    }

    pub fn scroll_to_top(&mut self) {
        self.offset.set(0);
    }

    pub fn scroll_to_bottom(&mut self) {
        self.offset.set(self.max.get());
    }

    pub fn reset(&mut self) {
        self.offset.set(0);
        // Forget the last render's extent too, so the hint gating does not
        // keep advertising scroll for content that is gone; the next render
        // reports the real extent again.
        self.max.set(0);
    }

    /// Follow a selection through live reordering, or scroll just enough to show a newly selected row.
    pub(super) fn follow_row(
        &self,
        row: usize,
        height: usize,
        viewport: usize,
        previous: Option<usize>,
    ) {
        let offset = self.offset.get().min(self.max.get());
        let anchored =
            previous.map_or(offset, |old| row.saturating_add(offset).saturating_sub(old));
        self.offset.set(
            anchored.clamp(
                row.saturating_add(height.min(viewport))
                    .saturating_sub(viewport),
                row,
            ),
        );
    }

    /// Whether the last render had content beyond the viewport. Drives
    /// hints that would otherwise advertise a key that does nothing.
    pub fn can_scroll(&self) -> bool {
        self.max.get() > 0
    }

    pub(super) fn offset(&self) -> usize {
        self.offset.get()
    }

    pub(super) fn clamp_offset(&mut self) {
        self.offset.set(self.offset.get().min(self.max.get()));
    }

    /// Record this render's maximum scroll offset and return the
    /// (clamped) offset to draw with.
    pub fn clamp_for_render(&self, max: u16) -> u16 {
        self.clamp_for_render_len(usize::from(max)) as u16
    }

    pub(super) fn clamp_for_render_len(&self, max: usize) -> usize {
        self.max.set(max);
        self.offset.get().min(max)
    }

    /// Record this render's viewport height so page-wise scrolling can
    /// step by what is actually on screen. Survives [`Self::reset`]: a
    /// stale height from the previous render beats stepping by one line.
    pub fn record_viewport(&self, rows: u16) {
        self.viewport.set(rows);
    }

    /// Viewport height reported by the last render (0 before the first).
    pub fn viewport_rows(&self) -> u16 {
        self.viewport.get()
    }
}

/// Sort column options for the connections table.
/// Protocol is merged into Application, whose comparator tie-breaks on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    CreatedAt, // Default: creation time (oldest first)
    BandwidthTotal, // Combined up + down bandwidth
    Process,
    LocalAddress,
    RemoteAddress,
    Location, // GeoIP country code (only in cycle when GeoIP is active)
    Application,
    Service,
    State,
    Rtt,    // Best available TCP, QUIC handshake, or ICMP echo RTT
    Health, // Protocol-aware observable health signals
}

impl SortColumn {
    /// Get the next sort column in the cycle (follows left-to-right visual
    /// order: identifying columns first, status columns last). When
    /// `has_location` is true, Location is included after Local Address.
    ///
    /// Columns hidden at narrow widths stay in the cycle: the active sort
    /// is always named in the table's section title, so sorting by an
    /// off-screen column is still discoverable.
    pub fn next(self, has_location: bool) -> Self {
        match self {
            Self::CreatedAt => Self::Process,          // Column 1: Process
            Self::Process => Self::RemoteAddress,      // Column 2: Remote
            Self::RemoteAddress => Self::LocalAddress, // Column 3: Local
            Self::LocalAddress => {
                if has_location {
                    Self::Location // Column 4: Loc (GeoIP)
                } else {
                    Self::Service
                }
            }
            Self::Location => Self::Service,    // Column 5: Service
            Self::Service => Self::Application, // Column 6: App (proto·application)
            Self::Application => Self::State,   // Column 7: State
            Self::State => Self::Rtt,           // Column 8: RTT
            Self::Rtt => Self::Health,          // Column 9: Health
            Self::Health => Self::BandwidthTotal, // Column 10: ↓Rx/Tx↑ (combined total)
            Self::BandwidthTotal => Self::CreatedAt, // Back to default
        }
    }

    /// Get the default sort direction for this column (true = ascending, false = descending)
    pub fn default_direction(self) -> bool {
        match self {
            // Descending by default - show biggest/most active first
            Self::BandwidthTotal => false,
            // Slowest connections first - latency problems surface on top
            Self::Rtt => false,
            // Most severe observable health signals first
            Self::Health => false,

            // Ascending by default - alphabetical or chronological
            Self::Process => true,
            Self::LocalAddress => true,
            Self::RemoteAddress => true,
            Self::Location => true,
            Self::Application => true,
            Self::Service => true,
            Self::State => true,
            Self::CreatedAt => true, // Oldest first (current default behavior)
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::CreatedAt => "Time",
            Self::BandwidthTotal => "Bandwidth Total",
            Self::Process => "Process",
            Self::LocalAddress => "Local Addr",
            Self::RemoteAddress => "Remote Addr",
            Self::Location => "Location",
            Self::Application => "Application",
            Self::Service => "Service",
            Self::State => "State",
            Self::Rtt => "RTT",
            Self::Health => "Health",
        }
    }
}

/// Aggregated stats for a process group
#[derive(Debug, Clone, Default)]
pub struct ProcessGroupStats {
    pub connection_count: usize,
    pub historic_count: usize,
    pub tcp_count: usize,
    pub udp_count: usize,
    pub total_incoming_rate_bps: f64,
    pub total_outgoing_rate_bps: f64,
}

/// A row in the grouped display (either a group header or a connection)
#[derive(Debug, Clone)]
pub enum GroupedRow<'a> {
    /// A collapsed or expanded group header
    Group {
        process_name: String,
        stats: ProcessGroupStats,
        expanded: bool,
    },
    /// An individual connection within an expanded group
    Connection {
        process_name: String,
        connection: &'a Connection,
        is_last_in_group: bool,
    },
}

/// Represents an action that can be triggered by clicking a screen region.
#[derive(Debug, Clone)]
pub enum ClickAction {
    /// Switch to a specific tab (index 0-4).
    SwitchTab(usize),
    /// Select a section in the current tab.
    SelectSection(usize),
    /// Jump to Health & Host > Findings with the given category expanded and selected.
    OpenFinding(super::HealthFinding),
    /// Select a process from the rendered Activity snapshot.
    SelectActivityProcess(ProcessIdentity),
    /// Select a country from the rendered Map ranking.
    SelectMapCountry(String),
    /// Select a connection by index in the current sorted/filtered list
    SelectConnection(usize),
    /// Select a connection by its stable key. Used where an index would
    /// be ambiguous (the Details strip shows flat-list neighbors even
    /// while grouping is enabled, where indices mean grouped rows).
    SelectConnectionKey(String),
    /// Copy a field value to clipboard (label for feedback, value for clipboard)
    CopyField { label: String, value: String },
}

/// Registry of clickable screen regions, rebuilt every frame during render.
/// The event handler reads from this to determine what a mouse click means.
#[derive(Debug, Default)]
pub struct ClickableRegions {
    regions: Vec<(Rect, ClickAction)>,
    pub(super) findings_area: Rect,
    pub(super) health_links: Vec<Rect>,
    pub(super) health_rows: Vec<(super::tabs::health::HealthTarget, Rect)>,
    /// The area of the connections table, used for scroll event targeting
    pub scroll_area: Option<Rect>,
}

impl ClickableRegions {
    pub fn clear(&mut self) {
        self.regions.clear();
        self.health_rows.clear();
        self.findings_area = Rect::default();
        self.health_links.clear();
        self.scroll_area = None;
    }

    pub fn register(&mut self, area: Rect, action: ClickAction) {
        self.regions.push((area, action));
    }

    /// Find the action for a click at (column, row).
    /// Returns the last registered matching region (later registrations take priority).
    pub fn hit_test(&self, column: u16, row: u16) -> Option<&ClickAction> {
        self.regions
            .iter()
            .rev()
            .find(|(rect, _)| {
                column >= rect.x
                    && column < rect.x + rect.width
                    && row >= rect.y
                    && row < rect.y + rect.height
            })
            .map(|(_, action)| action)
    }
}

/// How many earlier tabs Alt+Left can step back through.
const TAB_HISTORY_LEN: usize = 16;

/// UI state for managing the interface
pub struct UiState {
    /// Interface and link-layer fields actually visible in the current header.
    pub capture_header_visibility: Cell<(bool, bool)>,
    pub selected_tab: usize,
    pub privacy: super::PrivacyMode,
    pub selected_connection_key: Option<String>,
    /// Cached positions for the selected key. Each lookup validates the hint
    /// against the current row before using it, so sorting and filtering keep
    /// key-based selection semantics without repeatedly scanning the full list.
    #[doc(hidden)]
    pub selected_connection_index_hint: Cell<Option<usize>>,
    #[doc(hidden)]
    pub selected_grouped_index_hint: Cell<Option<usize>>,
    pub show_help: bool,
    pub quit_confirmation: bool,
    pub clear_confirmation: bool,
    pub clipboard_message: Option<(String, std::time::Instant)>,
    pub filter_mode: bool,
    pub filter_query: String,
    /// Byte offset at a UTF-8 character boundary in `filter_query`.
    pub filter_cursor_position: usize,
    pub show_port_numbers: bool,
    pub sort_column: SortColumn,
    pub sort_ascending: bool,
    /// Show hostnames instead of IP addresses (when DNS resolution is enabled)
    pub show_hostnames: bool,
    /// Whether grouping by process is enabled
    pub grouping_enabled: bool,
    /// Configured grouping preference restored by reset view.
    pub default_grouping_enabled: bool,
    /// Set of expanded process group names
    pub expanded_groups: HashSet<String>,
    /// Selected group name when in grouped view (for group-level selection)
    pub selected_group: Option<String>,
    /// Whether a GeoIP country database is available (enables the Location
    /// sort column and the Map tab)
    pub has_geoip: bool,
    /// Last mouse click position and time, for double-click detection
    pub last_click: Option<(u16, u16, std::time::Instant)>,
    /// Whether to show historic (closed) connections
    pub show_historic: bool,
    pub overview_section: OverviewSection,
    /// Whether this frame needs inline section navigation.
    pub section_navigation: bool,
    /// Wide Overview sidebar visibility.
    pub show_system_panel: bool,
    pub system_scroll: PaneScroll,
    /// Number of visible connection rows, measured before rendering each frame
    pub visible_rows: usize,
    /// Scroll offset for flat connection list (persisted for stable scrolling)
    pub scroll_offset: usize,
    /// Scroll offset for grouped connection list (persisted for stable scrolling)
    pub grouped_scroll_offset: usize,
    pub details_section: DetailsSection,
    /// Page within the selected card, clamped by the rendered viewport.
    pub details_page: Cell<usize>,
    pub details_page_count: Cell<usize>,
    pub details_compact: Cell<bool>,
    /// Scroll state for the contextual help overlay.
    pub help_scroll: PaneScroll,
    /// Scroll state for the Host tab's interface table.
    pub interfaces_scroll: PaneScroll,
    /// Scroll state for the Host tab's socket table.
    pub host_sockets_scroll: PaneScroll,
    pub(super) health_scroll: PaneScroll,
    pub(super) health_cursor: RefCell<super::tabs::health::HealthCursor>,
    pub(super) expanded_findings: HashSet<super::tabs::health::Finding>,
    pub(super) return_to_finding: bool,
    /// Tabs left by user navigation, most recent last.
    pub(super) tab_back: VecDeque<usize>,
    /// Tabs stepped back from; any other tab switch clears it.
    pub(super) tab_forward: Vec<usize>,
    pub(super) health_badge: Cell<super::tabs::health::HealthBadge>,
    /// Selected Graph section, preserved across terminal resizes.
    pub graph_section: GraphSection,
    /// Render the Graph tab's RX/TX traffic waves mirrored around a shared
    /// center time axis (RX up, TX down) instead of stacked separately.
    pub graph_mirrored: bool,
    /// Configured mirrored-graph preference restored by reset view.
    pub default_graph_mirrored: bool,
    /// Active time window (`60s` or `30s`) for the Graph tab's scrolling waves.
    pub graph_window: GraphWindow,
    /// Configured graph-window preference restored by reset view.
    pub default_graph_window: GraphWindow,
    /// Display unit scale for live traffic rates (`bytes` or SI `bits`).
    pub rate_unit: RateUnit,
    pub graph_states_scroll: PaneScroll,
    /// Scroll state for the Map tab's country ranking.
    pub map_legend_scroll: PaneScroll,
    /// Metric driving the Map tab's ranking and marker brightness.
    pub map_metric: MapMetric,
    /// Geographic viewport preset for the Map tab.
    pub map_region: MapRegion,
    /// Selected ISO country code on the Map tab, preserved across live reorderings.
    pub map_selected_country: RefCell<Option<String>>,
    /// Ordered ISO country codes from the most recent Map render.
    pub(crate) map_visible_countries: RefCell<Vec<String>>,
    /// Number of ranking columns rendered on the most recent Map frame.
    pub(crate) map_legend_columns: Cell<usize>,
    /// Visual row of the selected country on the last Map frame (for live-reorder following).
    pub(crate) map_selected_row: Cell<Option<usize>>,
    /// True after manual mouse-wheel scrolling on Map so selection following does not snap back.
    pub(crate) map_user_scrolled: Cell<bool>,
    pub(crate) map_terrain: RefCell<super::tabs::map::Terrain>,
    /// Whether the last Graph frame showed only the selected section.
    pub graph_compact: Cell<bool>,
    /// A scrolling graph was rendered in the current frame.
    pub graph_animation_visible: Cell<bool>,
    pub(crate) bar_animations: super::widgets::glow_bar::BarAnimations,
    /// Per-connection rate history behind the connection tables' Trend
    /// column, sampled from live counters on the one-second UI timer.
    pub(crate) trend_history: super::trend::TrendHistory,
    /// Scroll state for the Host tab's DNS question table.
    pub dns_questions_scroll: PaneScroll,
    /// Active Host tab subview.
    pub host_view: HostView,
    /// Sort mode for the Host DNS question table.
    pub dns_sort: DnsSort,
    /// Selected evidence window, independent of Overview live health.
    pub host_window: TimeWindow,
    /// Process traffic direction emphasized by Activity.
    pub activity_direction: ActivityDirection,
    pub activity_section: ActivitySection,
    pub activity_table: RefCell<ActivityTableState>,
    pub activity_view: ActivityView,
    pub activity_members: RefCell<ActivityTableState>,
    pub activity_process_scroll: PaneScroll,
    pub activity_details_scroll: PaneScroll,
    pub activity_capture_scroll: PaneScroll,
    pub activity_capture_area: Cell<Rect>,
    /// Active process-activity sort mode.
    pub activity_sort: ActivitySort,
    /// Sort direction for the process-activity table.
    pub activity_sort_ascending: bool,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            capture_header_visibility: Cell::new((false, false)),
            selected_tab: 0,
            privacy: super::PrivacyMode::Normal,
            selected_connection_key: None,
            selected_connection_index_hint: Cell::new(None),
            selected_grouped_index_hint: Cell::new(None),
            show_help: false,
            quit_confirmation: false,
            clear_confirmation: false,
            clipboard_message: None,
            filter_mode: false,
            filter_query: String::new(),
            filter_cursor_position: 0,
            show_port_numbers: false,
            sort_column: SortColumn::default(),
            sort_ascending: true, // Default to ascending
            show_hostnames: true, // Show hostnames by default when DNS resolution is enabled
            grouping_enabled: false,
            default_grouping_enabled: false,
            expanded_groups: HashSet::new(),
            selected_group: None,
            has_geoip: false,
            last_click: None,
            show_historic: false,
            overview_section: OverviewSection::default(),
            section_navigation: false,
            show_system_panel: true,
            system_scroll: PaneScroll::default(),
            visible_rows: 10,
            scroll_offset: 0,
            grouped_scroll_offset: 0,
            details_section: DetailsSection::default(),
            details_page: Cell::new(0),
            details_page_count: Cell::new(1),
            details_compact: Cell::new(false),
            help_scroll: PaneScroll::default(),
            interfaces_scroll: PaneScroll::default(),
            host_sockets_scroll: PaneScroll::default(),
            health_scroll: PaneScroll::default(),
            health_cursor: Default::default(),
            expanded_findings: Default::default(),
            return_to_finding: false,
            tab_back: VecDeque::new(),
            tab_forward: Vec::new(),
            health_badge: Cell::new(super::tabs::health::HealthBadge::default()),
            graph_section: GraphSection::default(),
            graph_mirrored: true,
            default_graph_mirrored: true,
            graph_window: GraphWindow::default(),
            default_graph_window: GraphWindow::default(),
            rate_unit: RateUnit::default(),
            graph_states_scroll: PaneScroll::default(),
            map_legend_scroll: PaneScroll::default(),
            map_metric: MapMetric::default(),
            map_region: MapRegion::default(),
            map_selected_country: RefCell::default(),
            map_visible_countries: RefCell::default(),
            map_legend_columns: Cell::new(1),
            map_selected_row: Cell::new(None),
            map_user_scrolled: Cell::new(false),
            map_terrain: RefCell::default(),
            graph_compact: Cell::new(false),
            graph_animation_visible: Cell::new(false),
            bar_animations: Default::default(),
            trend_history: Default::default(),
            dns_questions_scroll: PaneScroll::default(),
            host_view: HostView::default(),
            dns_sort: DnsSort::default(),
            host_window: TimeWindow::default(),
            activity_direction: ActivityDirection::default(),
            activity_section: ActivitySection::default(),
            activity_table: RefCell::default(),
            activity_view: ActivityView::default(),
            activity_members: RefCell::default(),
            activity_process_scroll: PaneScroll::default(),
            activity_details_scroll: PaneScroll::default(),
            activity_capture_scroll: PaneScroll::default(),
            activity_capture_area: Cell::new(Rect::default()),
            activity_sort: ActivitySort::default(),
            activity_sort_ascending: false,
        }
    }
}

/// Compute a stable scroll offset that only adjusts when selection goes out of bounds.
pub fn compute_scroll_offset(
    selected_index: usize,
    current_offset: usize,
    visible_rows: usize,
    total_rows: usize,
) -> usize {
    if total_rows == 0 || visible_rows == 0 {
        return 0;
    }
    let max_offset = total_rows.saturating_sub(visible_rows);
    let mut offset = current_offset.min(max_offset);

    if selected_index < offset {
        offset = selected_index;
    }
    if selected_index >= offset + visible_rows {
        offset = selected_index - visible_rows + 1;
    }

    offset.min(max_offset)
}

impl UiState {
    pub(super) fn host_scroll_mut(&mut self) -> &mut PaneScroll {
        match self.host_view {
            HostView::Findings => &mut self.health_scroll,
            HostView::Sockets => &mut self.host_sockets_scroll,
            HostView::Interfaces => &mut self.interfaces_scroll,
            HostView::Dns => &mut self.dns_questions_scroll,
        }
    }

    pub(crate) fn from_config(config: &crate::config::UserConfig) -> Self {
        let rate_unit = config
            .rate_unit
            .as_deref()
            .and_then(RateUnit::from_name)
            .unwrap_or_default();
        let graph_window = config
            .graph_window
            .as_deref()
            .and_then(GraphWindow::from_name)
            .unwrap_or_default();
        Self {
            grouping_enabled: config.group_by_process,
            default_grouping_enabled: config.group_by_process,
            graph_mirrored: config.mirrored_traffic_graph,
            default_graph_mirrored: config.mirrored_traffic_graph,
            graph_window,
            default_graph_window: graph_window,
            rate_unit,
            ..Self::default()
        }
    }

    /// Keep virtualization, navigation, and hit testing on the current frame's
    /// viewport. Run after layout, before any rows are drawn.
    pub(super) fn prepare_connection_viewport(
        &mut self,
        visible_rows: usize,
        connections: &[Connection],
        grouped_rows: Option<&[GroupedRow<'_>]>,
    ) {
        self.visible_rows = visible_rows;
        if self.grouping_enabled {
            let rows = grouped_rows.unwrap_or_default();
            let selected = self.ensure_valid_grouped_selection(rows).unwrap_or(0);
            self.grouped_scroll_offset = compute_scroll_offset(
                selected,
                self.grouped_scroll_offset,
                visible_rows,
                rows.len(),
            );
        } else {
            let selected = self.ensure_valid_selection(connections).unwrap_or(0);
            self.scroll_offset = compute_scroll_offset(
                selected,
                self.scroll_offset,
                visible_rows,
                connections.len(),
            );
        }
    }

    /// Whether the query changes the displayed connection set.
    pub fn has_active_filter(&self) -> bool {
        !self.filter_query.trim().is_empty()
    }

    /// Whether the connection list is being narrowed right now: a
    /// persisted query, or one currently being typed. Drives the
    /// Overview tab's activity dot in the tab bar.
    pub fn is_filtering(&self) -> bool {
        self.filter_mode || self.has_active_filter()
    }

    /// Whether the filter input row is on screen, claiming a terminal row.
    /// The row is an editing surface only: once a query is confirmed it is
    /// gone and the title chip carries the state. The layout in `ui::draw`
    /// and the page-navigation math in `main` both read this, so the two
    /// cannot disagree about how many rows the chrome occupies.
    pub fn filter_row_visible(&self) -> bool {
        self.filter_mode
    }

    /// Set the selected connection key, starting the current Details section
    /// on its first page when the connection actually changes.
    pub fn set_connection_key(&mut self, key: Option<String>) {
        if self.selected_connection_key != key {
            self.details_page.set(0);
            self.details_page_count.set(1);
            self.selected_connection_index_hint.set(None);
            self.selected_grouped_index_hint.set(None);
        }
        self.selected_connection_key = key;
    }

    pub fn get_selected_index(&self, connections: &[Connection]) -> Option<usize> {
        if let Some(ref selected_key) = self.selected_connection_key {
            if let Some(index) = self.selected_connection_index_hint.get()
                && connections
                    .get(index)
                    .is_some_and(|conn| conn.key() == *selected_key)
            {
                return Some(index);
            }

            let index = connections
                .iter()
                .position(|conn| conn.key() == *selected_key);
            self.selected_connection_index_hint.set(index);
            index
        } else if !connections.is_empty() {
            Some(0) // Default to first connection
        } else {
            None
        }
    }

    pub fn set_selected_by_index(&mut self, connections: &[Connection], index: usize) {
        if let Some(conn) = connections.get(index) {
            self.set_connection_key(Some(conn.key()));
            self.selected_connection_index_hint.set(Some(index));
        }
    }

    /// Apply a motion to the flat connection list selection.
    pub(in crate::ui) fn move_selection(&mut self, connections: &[Connection], motion: Motion) {
        if connections.is_empty() {
            log::debug!("move_selection({motion:?}): connections list is empty");
            return;
        }

        let current_index = self.get_selected_index(connections).unwrap_or(0);
        let old_key = self.selected_connection_key.clone();
        let new_index = step_index(current_index, connections.len(), motion);
        self.set_selected_by_index(connections, new_index);
        log::debug!(
            "move_selection({motion:?}): moved from index {current_index} to {new_index} of {} (key: {old_key:?} -> {:?})",
            connections.len(),
            self.selected_connection_key
        );
    }

    pub fn move_selection_up(&mut self, connections: &[Connection]) {
        self.move_selection(connections, Motion::Up);
    }

    pub fn move_selection_down(&mut self, connections: &[Connection]) {
        self.move_selection(connections, Motion::Down);
    }

    /// Ensure we have a valid selection when connections list changes
    pub fn ensure_valid_selection(&mut self, connections: &[Connection]) -> Option<usize> {
        if connections.is_empty() {
            log::debug!("ensure_valid_selection: connections list is empty, clearing selection");
            self.set_connection_key(None);
            return None;
        }

        let current_index = self.get_selected_index(connections);
        log::debug!(
            "ensure_valid_selection: current_index={:?}, total_connections={}",
            current_index,
            connections.len()
        );

        if self.selected_connection_key.is_none() || current_index.is_none() {
            log::debug!("ensure_valid_selection: selecting first connection (index 0)");
            self.set_selected_by_index(connections, 0);
            Some(0)
        } else {
            current_index
        }
    }

    pub fn enter_filter_mode(&mut self) {
        self.filter_mode = true;
        self.filter_cursor_position = self.filter_query.len();
    }

    pub fn exit_filter_mode(&mut self) {
        if !self.has_active_filter() {
            self.filter_query.clear();
        }
        self.filter_mode = false;
        self.filter_cursor_position = 0;
    }

    pub fn clear_filter(&mut self) {
        self.filter_query.clear();
        self.exit_filter_mode();
    }

    pub fn filter_add_char(&mut self, c: char) {
        self.filter_query.insert(self.filter_cursor_position, c);
        self.filter_cursor_position += c.len_utf8();
    }

    pub fn filter_backspace(&mut self) {
        if self.filter_cursor_position > 0 {
            self.filter_cursor_left();
            self.filter_query.remove(self.filter_cursor_position);
        }
    }

    pub fn filter_cursor_left(&mut self) {
        if let Some(c) = self.filter_query[..self.filter_cursor_position]
            .chars()
            .next_back()
        {
            self.filter_cursor_position -= c.len_utf8();
        }
    }

    pub fn filter_cursor_right(&mut self) {
        if let Some(c) = self.filter_query[self.filter_cursor_position..]
            .chars()
            .next()
        {
            self.filter_cursor_position += c.len_utf8();
        }
    }

    pub(super) fn reset_findings(&mut self) {
        self.health_scroll.reset();
        *self.health_cursor.get_mut() = Default::default();
        self.expanded_findings.clear();
        self.return_to_finding = false;
    }

    /// Jump to `5 Health & Host > Findings`, expanding and selecting `finding`.
    pub fn open_finding(&mut self, finding: super::HealthFinding) {
        self.jump_to_tab(4);
        self.host_view = HostView::Findings;
        self.expanded_findings.insert(finding);
        self.health_cursor
            .get_mut()
            .select(super::tabs::health::HealthTarget::Finding(finding));
    }

    /// Jump directly to a tab by index (0 = Overview, 4 = Host).
    /// Out-of-range indices and tabs that are not offered are ignored.
    pub fn jump_to_tab(&mut self, target: usize) {
        if target >= self.visible_tab_count() {
            return;
        }
        self.record_tab_change(target);
        self.show_tab(target);
    }

    /// Jump to Overview filtered to a single ISO country code (e.g. from Map),
    /// preserving any existing non-country filter terms.
    pub fn open_country_in_overview(&mut self, code: &str) {
        let country_term = format!("country:{code}");
        let mut terms: Vec<&str> = self
            .filter_query
            .split_whitespace()
            .filter(|part| {
                !part.split_once(':').is_some_and(|(kw, _)| {
                    kw.eq_ignore_ascii_case("country")
                        || kw.eq_ignore_ascii_case("loc")
                        || kw.eq_ignore_ascii_case("location")
                })
            })
            .collect();
        terms.push(&country_term);
        self.filter_query = terms.join(" ");
        self.filter_cursor_position = self.filter_query.len();
        self.filter_mode = false;
        self.overview_section = OverviewSection::Connections;
        self.jump_to_tab(0);
        self.scroll_offset = 0;
        self.grouped_scroll_offset = 0;
        self.selected_group = None;
        self.set_connection_key(None);
    }

    /// Remember the current tab for `go_back` before switching to `target`.
    fn record_tab_change(&mut self, target: usize) {
        if target == self.selected_tab {
            return;
        }
        if self.tab_back.len() == TAB_HISTORY_LEN {
            self.tab_back.pop_front();
        }
        self.tab_back.push_back(self.selected_tab);
        self.tab_forward.clear();
    }

    /// Return to the tab shown before the last switch (Alt+Left).
    pub fn go_back(&mut self) {
        if let Some(target) = self.tab_back.pop_back() {
            self.tab_forward.push(self.selected_tab);
            self.show_tab(target);
        }
    }

    /// Undo the last `go_back` (Alt+Right).
    pub fn go_forward(&mut self) {
        if let Some(target) = self.tab_forward.pop() {
            self.tab_back.push_back(self.selected_tab);
            self.show_tab(target);
        }
    }

    fn show_tab(&mut self, target: usize) {
        self.selected_tab = target;
        self.return_to_finding = false;
        if self.show_help {
            self.help_scroll.reset();
        }
    }

    /// Cycle to the next tab, wrapping back to Overview after the last
    /// visible tab.
    pub fn next_tab(&mut self) {
        let count = self.visible_tab_count();
        self.jump_to_tab((self.selected_tab + 1) % count);
    }

    /// Cycle to the previous tab, wrapping from Overview back to the last
    /// visible tab.
    pub fn prev_tab(&mut self) {
        let count = self.visible_tab_count();
        self.jump_to_tab((self.selected_tab + count - 1) % count);
    }

    /// Number of tabs offered: the Map tab (last) needs a GeoIP database.
    fn visible_tab_count(&self) -> usize {
        use crate::ui::TAB_COUNT;
        if self.has_geoip {
            TAB_COUNT
        } else {
            TAB_COUNT - 1
        }
    }

    pub fn cycle_sort_column(&mut self) {
        self.sort_column = self.sort_column.next(self.has_geoip);
        self.sort_ascending = self.sort_column.default_direction();
    }

    pub fn toggle_sort_direction(&mut self) {
        self.sort_ascending = !self.sort_ascending;
    }

    /// The table currently accepting Activity selection and scrolling.
    pub fn activity_list(&self) -> &RefCell<ActivityTableState> {
        if self.activity_view == ActivityView::Processes {
            &self.activity_members
        } else {
            &self.activity_table
        }
    }

    pub fn activity_is_details(&self) -> bool {
        matches!(
            self.activity_view,
            ActivityView::ApplicationDetails | ActivityView::ProcessDetails
        )
    }

    pub fn open_activity_details(&mut self) {
        if self.activity_list().borrow().selected.is_none() {
            return;
        }
        match self.activity_view {
            ActivityView::Applications => {
                self.activity_view = ActivityView::ApplicationDetails;
                self.activity_details_scroll.reset();
                *self.activity_members.borrow_mut() = ActivityTableState::default();
            }
            ActivityView::Processes => {
                self.activity_view = ActivityView::ProcessDetails;
                self.activity_process_scroll.reset();
            }
            _ => {}
        }
    }

    /// Reset all view settings to defaults (grouping, sort, filter, historic).
    pub fn reset_view(&mut self) {
        self.grouping_enabled = self.default_grouping_enabled;
        self.graph_mirrored = self.default_graph_mirrored;
        self.graph_window = self.default_graph_window;
        self.expanded_groups.clear();
        self.selected_group = None;
        self.sort_column = SortColumn::default();
        self.sort_ascending = self.sort_column.default_direction();
        self.filter_query.clear();
        self.filter_mode = false;
        self.filter_cursor_position = 0;
        self.show_historic = false;
        self.scroll_offset = 0;
        self.activity_sort = ActivitySort::default();
        self.activity_sort_ascending = false;
        self.activity_direction = ActivityDirection::default();
        self.dns_sort = DnsSort::default();
        self.host_window = TimeWindow::default();
        self.reset_findings();
        self.dns_questions_scroll.reset();
        self.grouped_scroll_offset = 0;
    }

    pub fn toggle_grouping(&mut self) {
        self.grouping_enabled = !self.grouping_enabled;
        if self.grouping_enabled {
            self.selected_group = None;
            self.grouped_scroll_offset = 0;
        } else {
            self.scroll_offset = 0;
        }
    }

    /// Whether the currently selected group is expanded; `None` when no
    /// group is selected. The single predicate behind the Space key and the
    /// status bar's expand/collapse hint, so the two can never disagree.
    pub fn selected_group_expansion(&self) -> Option<bool> {
        self.selected_group
            .as_ref()
            .map(|group| self.expanded_groups.contains(group))
    }

    pub fn toggle_group_expansion(&mut self) {
        match self.selected_group_expansion() {
            Some(true) => self.collapse_selected_group(),
            Some(false) => self.expand_selected_group(),
            None => {}
        }
    }

    pub fn expand_selected_group(&mut self) {
        if let Some(ref group_name) = self.selected_group {
            self.expanded_groups.insert(group_name.clone());
        }
    }

    pub fn collapse_selected_group(&mut self) {
        if let Some(group_name) = self.selected_group.clone()
            && self.expanded_groups.remove(&group_name)
        {
            self.set_connection_key(None);
        }
    }

    pub fn get_selected_grouped_index(&self, grouped_rows: &[GroupedRow]) -> Option<usize> {
        if grouped_rows.is_empty() {
            self.selected_grouped_index_hint.set(None);
            return None;
        }

        if let Some(index) = self.selected_grouped_index_hint.get()
            && let Some(row) = grouped_rows.get(index)
        {
            let matches = if let Some(ref selected_key) = self.selected_connection_key {
                matches!(row, GroupedRow::Connection { connection, .. } if connection.key() == *selected_key)
            } else if let Some(ref selected_group) = self.selected_group {
                matches!(row, GroupedRow::Group { process_name, .. } if process_name == selected_group)
            } else {
                false
            };
            if matches {
                return Some(index);
            }
        }

        // First check if we have a selected connection that's visible
        if let Some(ref selected_key) = self.selected_connection_key {
            for (idx, row) in grouped_rows.iter().enumerate() {
                if let GroupedRow::Connection { connection, .. } = row
                    && connection.key() == *selected_key
                {
                    self.selected_grouped_index_hint.set(Some(idx));
                    return Some(idx);
                }
            }
        }

        // Then check if we have a selected group
        if let Some(ref selected_group) = self.selected_group {
            for (idx, row) in grouped_rows.iter().enumerate() {
                if let GroupedRow::Group { process_name, .. } = row
                    && process_name == selected_group
                {
                    self.selected_grouped_index_hint.set(Some(idx));
                    return Some(idx);
                }
            }
        }

        // Default to first row
        Some(0)
    }

    /// Set the selection based on a grouped row index
    pub fn set_selected_grouped_by_index(&mut self, grouped_rows: &[GroupedRow], index: usize) {
        if let Some(row) = grouped_rows.get(index) {
            match row {
                GroupedRow::Group { process_name, .. } => {
                    self.selected_group = Some(process_name.clone());
                    self.set_connection_key(None);
                    self.selected_grouped_index_hint.set(Some(index));
                }
                GroupedRow::Connection {
                    process_name,
                    connection,
                    ..
                } => {
                    self.set_connection_key(Some(connection.key()));
                    self.selected_group = Some(process_name.clone());
                    self.selected_grouped_index_hint.set(Some(index));
                }
            }
        }
    }

    /// Apply a motion to the grouped row selection.
    pub(in crate::ui) fn move_selection_grouped(
        &mut self,
        grouped_rows: &[GroupedRow],
        motion: Motion,
    ) {
        if grouped_rows.is_empty() {
            return;
        }

        let current_index = self.get_selected_grouped_index(grouped_rows).unwrap_or(0);
        let new_index = step_index(current_index, grouped_rows.len(), motion);
        self.set_selected_grouped_by_index(grouped_rows, new_index);
    }

    /// Ensure valid selection in grouped view
    pub fn ensure_valid_grouped_selection(&mut self, grouped_rows: &[GroupedRow]) -> Option<usize> {
        if grouped_rows.is_empty() {
            self.selected_group = None;
            self.set_connection_key(None);
            return None;
        }

        // Re-anchor the selection state to the row actually highlighted.
        // `get_selected_grouped_index` falls back to row 0 whenever the
        // selected group or connection vanished from the rows; without this
        // write-back, `selected_group` would keep naming the vanished group
        // and the Space hint and handler would act on a group that is no
        // longer the highlighted row. This also covers first enabling
        // grouping, when nothing is selected yet.
        let index = self.get_selected_grouped_index(grouped_rows).unwrap_or(0);
        self.set_selected_grouped_by_index(grouped_rows, index);
        Some(index)
    }

    pub fn is_group_selected(&self) -> bool {
        self.selected_group.is_some() && self.selected_connection_key.is_none()
    }
}

pub fn compute_grouped_rows<'a>(
    connections: &'a [Connection],
    expanded_groups: &HashSet<String>,
) -> Vec<GroupedRow<'a>> {
    use std::collections::HashMap;

    // Group connections by process name, borrowing the name from each connection
    // to avoid cloning N Strings just to use as HashMap keys.
    let mut groups: HashMap<&'a str, Vec<&'a Connection>> = HashMap::new();
    for conn in connections {
        groups
            .entry(process_group_label(conn))
            .or_default()
            .push(conn);
    }

    // Build stats for each group in a single pass over each group's connections
    let mut group_stats: Vec<(&'a str, ProcessGroupStats, Vec<&'a Connection>)> = groups
        .into_iter()
        .map(|(name, conns)| {
            let mut connection_count = 0usize;
            let mut historic_count = 0usize;
            let mut tcp_count = 0usize;
            let mut udp_count = 0usize;
            let mut total_incoming_rate_bps = 0.0f64;
            let mut total_outgoing_rate_bps = 0.0f64;

            for c in &conns {
                if c.is_historic {
                    historic_count += 1;
                } else {
                    connection_count += 1;
                    if c.protocol == Protocol::Tcp {
                        tcp_count += 1;
                    } else if c.protocol == Protocol::Udp {
                        udp_count += 1;
                    }
                    total_incoming_rate_bps += c.current_incoming_rate_bps;
                    total_outgoing_rate_bps += c.current_outgoing_rate_bps;
                }
            }

            let stats = ProcessGroupStats {
                connection_count,
                historic_count,
                tcp_count,
                udp_count,
                total_incoming_rate_bps,
                total_outgoing_rate_bps,
            };
            (name, stats, conns)
        })
        .collect();

    // Sort groups alphabetically by process name for stable ordering
    // (sorting by bandwidth causes constant reordering as rates fluctuate)
    group_stats.sort_by_key(|a| a.0.to_lowercase());

    // Build the flattened row list
    let mut rows = Vec::new();
    for (name, stats, conns) in group_stats {
        let expanded = expanded_groups.contains(name);
        rows.push(GroupedRow::Group {
            process_name: name.to_owned(),
            stats,
            expanded,
        });

        if expanded {
            let conn_count = conns.len();
            for (idx, conn) in conns.into_iter().enumerate() {
                rows.push(GroupedRow::Connection {
                    process_name: name.to_owned(),
                    connection: conn,
                    is_last_in_group: idx == conn_count - 1,
                });
            }
        }
    }

    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::local_tcp;
    use crate::ui::TAB_COUNT;

    #[test]
    fn configured_grouping_applies_at_startup_and_reset() {
        for group_by_process in [false, true] {
            let config = crate::config::UserConfig {
                group_by_process,
                ..Default::default()
            };
            let mut ui = UiState::from_config(&config);
            assert_eq!(ui.grouping_enabled, group_by_process);
            assert!(ui.expanded_groups.is_empty());

            ui.toggle_grouping();
            assert_eq!(ui.grouping_enabled, !group_by_process);
            ui.expanded_groups.insert("firefox".to_string());
            ui.selected_group = Some("firefox".to_string());
            ui.filter_query = "proto:tcp".to_string();
            ui.reset_view();
            assert_eq!(ui.grouping_enabled, group_by_process);
            assert!(ui.expanded_groups.is_empty());
            assert!(ui.selected_group.is_none());
            assert!(ui.filter_query.is_empty());
        }
    }

    #[test]
    fn configured_rate_unit_applies_at_startup_and_survives_reset() {
        for (configured, expected) in [
            (None, RateUnit::Bytes),
            (Some("bytes"), RateUnit::Bytes),
            (Some("bits"), RateUnit::Bits),
            (Some("iec-bits"), RateUnit::Bytes),
            (Some("unknown"), RateUnit::Bytes),
        ] {
            let config = crate::config::UserConfig {
                rate_unit: configured.map(str::to_string),
                ..Default::default()
            };
            let mut ui = UiState::from_config(&config);
            assert_eq!(ui.rate_unit, expected);

            ui.reset_view();
            assert_eq!(ui.rate_unit, expected);
        }
    }

    #[test]
    fn step_index_wraps_and_clamps() {
        assert_eq!(step_index(0, 5, Motion::Up), 4);
        assert_eq!(step_index(3, 5, Motion::Up), 2);
        assert_eq!(step_index(4, 5, Motion::Down), 0);
        assert_eq!(step_index(1, 5, Motion::Down), 2);
        assert_eq!(step_index(1, 5, Motion::PageUp(10)), 0);
        assert_eq!(step_index(4, 5, Motion::PageUp(2)), 2);
        assert_eq!(step_index(1, 5, Motion::PageDown(10)), 4);
        assert_eq!(step_index(1, 5, Motion::PageDown(2)), 3);
        assert_eq!(step_index(3, 5, Motion::First), 0);
        assert_eq!(step_index(0, 5, Motion::Last), 4);
        // A single row is a fixed point for every motion.
        for motion in [
            Motion::Up,
            Motion::Down,
            Motion::PageUp(3),
            Motion::PageDown(3),
            Motion::First,
            Motion::Last,
        ] {
            assert_eq!(step_index(0, 1, motion), 0);
        }
    }

    #[test]
    fn filter_unicode_insertion_keeps_cursor_at_char_boundary() {
        let mut ui = UiState::default();
        ui.enter_filter_mode();
        for c in "aé中🦀".chars() {
            ui.filter_add_char(c);
            assert_eq!(ui.filter_cursor_position, ui.filter_query.len());
        }
        ui.filter_cursor_left();
        ui.filter_add_char('ß');
        assert_eq!(ui.filter_query, "aé中ß🦀");
        assert_eq!(ui.filter_cursor_position, "aé中ß".len());
    }

    #[test]
    fn filter_unicode_cursor_moves_between_char_boundaries() {
        let mut ui = UiState {
            filter_query: "aé中🦀".to_string(),
            ..UiState::default()
        };
        ui.enter_filter_mode();
        for expected in [6, 3, 1, 0, 0] {
            ui.filter_cursor_left();
            assert_eq!(ui.filter_cursor_position, expected);
        }
        for expected in [1, 3, 6, 10, 10] {
            ui.filter_cursor_right();
            assert_eq!(ui.filter_cursor_position, expected);
        }
    }

    #[test]
    fn filter_unicode_backspace_removes_whole_characters() {
        let mut ui = UiState {
            filter_query: "aé中🦀".to_string(),
            ..UiState::default()
        };
        ui.enter_filter_mode();
        ui.filter_cursor_left();
        for expected in ["aé🦀", "a🦀", "🦀", "🦀"] {
            ui.filter_backspace();
            assert_eq!(ui.filter_query, expected);
            assert!(ui.filter_query.is_char_boundary(ui.filter_cursor_position));
        }
        ui.filter_cursor_right();
        ui.filter_backspace();
        assert!(ui.filter_query.is_empty());
        assert_eq!(ui.filter_cursor_position, 0);
    }

    #[test]
    fn whitespace_only_filter_is_inactive_and_cleared_on_exit() {
        let mut ui = UiState {
            filter_mode: true,
            filter_query: "   ".to_string(),
            filter_cursor_position: 3,
            ..UiState::default()
        };

        assert!(!ui.has_active_filter());
        ui.exit_filter_mode();

        assert!(!ui.filter_mode);
        assert!(ui.filter_query.is_empty());
        assert_eq!(ui.filter_cursor_position, 0);
    }

    #[test]
    fn is_filtering_covers_both_typing_and_a_persisted_query() {
        assert!(!UiState::default().is_filtering());

        // Filter mode with an empty query still counts: the user is typing.
        let typing = UiState {
            filter_mode: true,
            ..UiState::default()
        };
        assert!(typing.is_filtering());

        // A persisted query counts after filter mode is left.
        let persisted = UiState {
            filter_query: "port:443".to_string(),
            ..UiState::default()
        };
        assert!(persisted.is_filtering());

        // Whitespace alone narrows nothing.
        let blank = UiState {
            filter_query: "   ".to_string(),
            ..UiState::default()
        };
        assert!(!blank.is_filtering());
    }

    #[test]
    fn jump_to_tab_preserves_overlay_visibility() {
        // Tab selection and overlay visibility are independent so help can
        // describe the view that remains underneath it.
        for idx in 0..TAB_COUNT {
            let mut ui = UiState {
                show_help: true,
                has_geoip: true,
                ..UiState::default()
            };
            ui.jump_to_tab(idx);
            assert_eq!(
                ui.selected_tab, idx,
                "selected_tab after jump_to_tab({idx})"
            );
            assert!(ui.show_help, "overlay after jump_to_tab({idx})");
        }
    }

    #[test]
    fn jump_to_tab_ignores_out_of_range() {
        // Lock the invariant that the public API does not silently corrupt
        // `selected_tab` to a value outside `0..TAB_COUNT`; `tabs_bar.rs`
        // indexes into `TAB_TITLES` by that value when drawing.
        let mut ui = UiState {
            selected_tab: 2,
            show_help: false,
            ..UiState::default()
        };
        ui.jump_to_tab(TAB_COUNT);
        assert_eq!(ui.selected_tab, 2);
        assert!(!ui.show_help);
        ui.jump_to_tab(99);
        assert_eq!(ui.selected_tab, 2);
        assert!(!ui.show_help);
        // Map (5) is only offered with a GeoIP database.
        ui.jump_to_tab(5);
        assert_eq!(ui.selected_tab, 2);
    }

    #[test]
    fn next_tab_cycles_and_wraps() {
        let mut ui = UiState {
            has_geoip: true,
            ..Default::default()
        };
        assert_eq!(ui.selected_tab, 0);
        for expected in 1..TAB_COUNT {
            ui.next_tab();
            assert_eq!(ui.selected_tab, expected);
        }
        // Past the last tab wraps to the first.
        ui.next_tab();
        assert_eq!(ui.selected_tab, 0);
    }

    #[test]
    fn prev_tab_wraps_from_first_to_last() {
        let mut ui = UiState {
            has_geoip: true,
            ..Default::default()
        };
        ui.prev_tab();
        assert_eq!(ui.selected_tab, TAB_COUNT - 1);
        ui.prev_tab();
        assert_eq!(ui.selected_tab, TAB_COUNT - 2);
    }

    #[test]
    fn tab_cycle_skips_map_without_geoip_database() {
        let mut ui = UiState::default();
        for _ in 0..4 {
            ui.next_tab();
        }
        assert_eq!(ui.selected_tab, 4);
        // The last visible tab wraps to Overview; Map (5) is never selected.
        ui.next_tab();
        assert_eq!(ui.selected_tab, 0);
        // And BackTab from Overview lands on Health & Host, not Map.
        ui.prev_tab();
        assert_eq!(ui.selected_tab, 4);
    }

    #[test]
    fn go_back_and_forward_walk_tab_history() {
        let mut ui = UiState::default();
        ui.jump_to_tab(1);
        ui.next_tab();
        ui.jump_to_tab(4);
        ui.jump_to_tab(4);
        ui.go_back();
        assert_eq!(ui.selected_tab, 2);
        ui.go_back();
        assert_eq!(ui.selected_tab, 1);
        ui.go_forward();
        assert_eq!(ui.selected_tab, 2);
        ui.go_forward();
        assert_eq!(ui.selected_tab, 4);
        // Past either end is a no-op.
        ui.go_forward();
        assert_eq!(ui.selected_tab, 4);
        for _ in 0..4 {
            ui.go_back();
        }
        assert_eq!(ui.selected_tab, 0);
        // A new switch drops the forward history.
        ui.jump_to_tab(3);
        ui.go_forward();
        assert_eq!(ui.selected_tab, 3);
        ui.go_back();
        assert_eq!(ui.selected_tab, 0);
    }

    #[test]
    fn tab_history_drops_return_to_finding() {
        // Like 1-6, a tab reached through history no longer sends Esc back
        // to Findings: the selected connection may have changed since.
        let mut ui = UiState::default();
        ui.jump_to_tab(4);
        ui.jump_to_tab(1);
        ui.return_to_finding = true;
        ui.go_back();
        assert_eq!(ui.selected_tab, 4);
        assert!(!ui.return_to_finding);
        ui.return_to_finding = true;
        ui.go_forward();
        assert_eq!(ui.selected_tab, 1);
        assert!(!ui.return_to_finding);
    }

    #[test]
    fn tab_history_is_bounded() {
        let mut ui = UiState::default();
        for _ in 0..TAB_HISTORY_LEN + 5 {
            ui.next_tab();
        }
        assert_eq!(ui.tab_back.len(), TAB_HISTORY_LEN);
        while !ui.tab_back.is_empty() {
            ui.go_back();
        }
        assert_eq!(ui.tab_forward.len(), TAB_HISTORY_LEN);
    }

    #[test]
    fn pane_scroll_clamps_to_render_reported_max() {
        let mut scroll = PaneScroll::default();
        // Before any render the max is 0, so scrolling down is a no-op.
        scroll.scroll_down(5);
        assert_eq!(scroll.clamp_for_render(10), 0);

        // After a render reported max=10, downward scrolling sticks to it.
        scroll.scroll_down(25);
        assert_eq!(scroll.clamp_for_render(10), 10);

        // A shorter record (smaller max) clamps the draw offset without
        // mutating the handler-side state.
        assert_eq!(scroll.clamp_for_render(3), 3);

        scroll.scroll_up(1);
        assert_eq!(scroll.clamp_for_render(10), 9);

        scroll.scroll_to_bottom();
        assert_eq!(scroll.clamp_for_render(10), 10);
        scroll.scroll_to_top();
        assert_eq!(scroll.clamp_for_render(10), 0);
    }

    #[test]
    fn activity_direction_keeps_semantic_and_counter_names_paired() {
        let direction = ActivityDirection::Egress;
        assert_eq!(direction.display_name_with_rate(), "Egress (TX)");
        assert_eq!(direction.toggle(), ActivityDirection::Ingress);
        assert_eq!(
            ActivitySort::RetainedTx.display_name(ActivityDirection::Ingress),
            "Retained RX"
        );
    }

    #[test]
    fn details_page_resets_only_when_connection_changes() {
        let mut ui = UiState::default();
        ui.set_connection_key(Some("a".to_string()));
        ui.details_page.set(2);
        ui.details_page_count.set(3);
        ui.set_connection_key(Some("a".to_string()));
        assert_eq!(ui.details_page.get(), 2);
        ui.set_connection_key(Some("b".to_string()));
        assert_eq!(ui.details_page.get(), 0);
        assert_eq!(ui.details_page_count.get(), 1);
    }

    #[test]
    fn selection_hint_recovers_after_reordering() {
        let mut connections = vec![local_tcp(1000, "first"), local_tcp(1001, "second")];
        let mut ui = UiState::default();
        ui.set_selected_by_index(&connections, 1);
        assert_eq!(ui.selected_connection_index_hint.get(), Some(1));

        connections.swap(0, 1);

        assert_eq!(ui.get_selected_index(&connections), Some(0));
        assert_eq!(ui.selected_connection_index_hint.get(), Some(0));
    }

    #[test]
    fn grouped_selection_hint_recovers_after_rows_shift() {
        let connections = vec![local_tcp(1000, "alpha"), local_tcp(1001, "beta")];
        let expanded = HashSet::from(["alpha".to_string(), "beta".to_string()]);
        let rows = compute_grouped_rows(&connections, &expanded);
        let mut ui = UiState::default();
        ui.set_selected_grouped_by_index(&rows, 3);
        assert_eq!(ui.selected_grouped_index_hint.get(), Some(3));

        let rows = compute_grouped_rows(&connections, &HashSet::from(["beta".to_string()]));

        assert_eq!(ui.get_selected_grouped_index(&rows), Some(2));
        assert_eq!(ui.selected_grouped_index_hint.get(), Some(2));
    }

    #[test]
    fn vanished_group_is_repaired_to_the_row_actually_highlighted() {
        let mut ui = UiState {
            grouping_enabled: true,
            selected_group: Some("firefox".to_string()),
            ..UiState::default()
        };
        ui.expanded_groups.insert("firefox".to_string());

        // firefox exits while chrome remains: the highlight falls back to
        // row 0, and the selection state must follow it, or Space (and the
        // status bar hint) would keep acting on the vanished group.
        let survivors = vec![local_tcp(1000, "chrome")];
        let rows = compute_grouped_rows(&survivors, &ui.expanded_groups);
        assert_eq!(ui.ensure_valid_grouped_selection(&rows), Some(0));
        assert_eq!(ui.selected_group.as_deref(), Some("chrome"));
        assert_eq!(ui.selected_group_expansion(), Some(false));
    }

    /// Unattributed connections and ones carrying the "Unknown" name
    /// placeholder (e.g. a PID whose name lookup was denied) must share one
    /// group instead of showing "<unknown>" and "Unknown" side by side.
    #[test]
    fn unknown_placeholder_groups_with_unattributed_connections() {
        let mut unattributed = local_tcp(1000, "ignored");
        unattributed.process_name = None;
        let placeholder = local_tcp(1001, UNKNOWN_PROCESS_NAME);
        let named = local_tcp(1002, "firefox");
        let connections = vec![unattributed, placeholder, named];

        let rows = compute_grouped_rows(&connections, &HashSet::new());
        let mut headers: Vec<&str> = rows
            .iter()
            .filter_map(|row| match row {
                GroupedRow::Group {
                    process_name,
                    stats,
                    ..
                } => {
                    assert_eq!(
                        stats.connection_count,
                        if process_name == UNKNOWN_PROCESS_GROUP {
                            2
                        } else {
                            1
                        }
                    );
                    Some(process_name.as_str())
                }
                _ => None,
            })
            .collect();
        headers.sort_unstable();
        assert_eq!(headers, vec![UNKNOWN_PROCESS_GROUP, "firefox"]);
    }

    #[test]
    fn collapsing_group_from_connection_selects_group_header() {
        let connections = vec![local_tcp(1000, "alpha"), local_tcp(1001, "alpha")];
        let mut ui = UiState {
            grouping_enabled: true,
            expanded_groups: HashSet::from(["alpha".to_string()]),
            ..UiState::default()
        };
        let rows = compute_grouped_rows(&connections, &ui.expanded_groups);
        ui.set_selected_grouped_by_index(&rows, 1);
        assert!(!ui.is_group_selected());

        ui.toggle_group_expansion();

        assert!(!ui.expanded_groups.contains("alpha"));
        assert!(ui.is_group_selected());
        let collapsed_rows = compute_grouped_rows(&connections, &ui.expanded_groups);
        assert_eq!(ui.get_selected_grouped_index(&collapsed_rows), Some(0));
    }
}
