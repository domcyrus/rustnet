//! Centralized color palette for cross-terminal consistency.
//!
//! Every color the UI emits routes through this module. A [`ThemeSpec`]
//! (per-token definitions, see `definitions`) resolves into a [`Theme`]
//! (final `Color` per role plus precomputed gradient ramps, see `derive`)
//! with a startup palette and optional per-frame preview. Helper fns read
//! the active theme, so call sites stay theme-agnostic, and every style
//! builder respects the `ui::NO_COLOR` flag.

use std::sync::OnceLock;

use ratatui::style::{Color, Modifier, Style};

mod background;
mod definitions;
mod derive;

pub use background::detect_light_background;
pub use definitions::{ThemePreset, ThemeSpec, TokenColor, detect_truecolor};
pub use derive::Theme;

use derive::{ON_COLOR_DARK, ON_COLOR_LIGHT, walk_ramp};

/// Define `pub(super) fn NAME() -> Color` accessors that read the field of
/// the same name from the active theme. Doc comments on an entry carry over
/// to the generated function.
macro_rules! color_accessors {
    ($($(#[$meta:meta])* $name:ident),* $(,)?) => {
        $(
            $(#[$meta])*
            pub(super) fn $name() -> Color {
                active().$name
            }
        )*
    };
}

/// Define `pub(super) fn NAME(t: f64) -> Color` accessors that walk the
/// named ramp of the active theme at intensity `t`.
macro_rules! ramp_accessors {
    ($($(#[$meta:meta])* $name:ident => $ramp:ident),* $(,)?) => {
        $(
            $(#[$meta])*
            pub(super) fn $name(t: f64) -> Color {
                walk_ramp(&active().$ramp, t)
            }
        )*
    };
}

/// The resolved theme in effect. Set once at startup; reads are lock-free
/// after first use and default to the muted preset (snapshot tests never
/// set a theme, so they keep rendering the muted default).
static ACTIVE: OnceLock<Theme> = OnceLock::new();

mod preview;
pub(super) use preview::Picker;

fn active() -> &'static Theme {
    if let Some(palette) = preview::current() {
        return palette;
    }
    ACTIVE.get_or_init(|| Theme::resolve(&ThemeSpec::builtin(ThemePreset::Muted), false))
}

/// Install the resolved theme. Called once at startup; a repeat call is
/// ignored with a warning.
pub fn set_theme(theme: Theme) {
    if ACTIVE.set(theme).is_err() {
        log::warn!("set_theme called more than once; keeping the active theme");
    }
}

/// Whether the Vivid (full-color) preset mapping is active.
pub(super) fn is_vivid() -> bool {
    active().vivid
}

// --- Base color accessors ---
color_accessors! {
    ok,
    warn,
    err,
    accent,
    muted,
    info,
    /// Dimmest tier: historic rows, disabled chrome.
    faint,
    /// Default body text (the terminal's own foreground on every built-in).
    text,
}

// --- UI element aliases ---
//
// Three-tier hierarchy so the showcase can pick out a clear winner:
//   * primary()  - what the user is acting on right now (active tab,
//     selected row's focus column, sorted column header)
//   * heading()  - structural anchors (table column headers, section titles)
//   * label()    - supporting context (field labels, units, separators)
//
// `primary()` returns a full Style because it always pairs with BOLD;
// the others return raw Colors so callers can compose with `fg()` /
// `bold_fg()` as needed.
pub(super) fn primary() -> Style {
    bold_fg(accent())
}
color_accessors! { label, heading }

// --- Network aliases ---
color_accessors! { rx, tx }

// --- Traffic wave gradients (Graph tab) ---
//
// Truecolor 5-stop ramps for the braille traffic waves, derived from the
// theme's token seeds at resolve time: saturated color at the base and a
// white-hot crest for the glow ramps, a dark-to-bright walk for the signal
// ramps. Callers must wrap the result in `fg()` so NO_COLOR still strips
// these.

/// Staleness ratio at which rows enter their staleness window: halfway
/// through the timeout the stripe and countdown appear and the context
/// cells begin softening toward the muted tier.
const STALE_FADE_START: f32 = 0.5;

ramp_accessors! {
    /// Accent wave gradient for non-directional graphs like the connection
    /// count, at intensity `t` (0 = dim base, 1 = crest).
    accent_wave => accent_ramp,
    /// Green gradient for healthy/success bars (derived from the ok token).
    ok_wave => ok_ramp,
    /// Amber gradient for caution bars.
    warn_wave => warn_ramp,
    /// Red gradient for critical bars.
    err_wave => err_ramp,
    /// Fuchsia gradient for special/distinct bars (DNS).
    special_wave => special_ramp,
    /// Gray gradient for secondary/inactive bars.
    muted_wave => muted_ramp,
    /// Warn-to-err glow at fade intensity `t` (0 = yellow at the start of the
    /// staleness window, 1 = red at removal).
    expiry_glow => expiry_ramp,
}

/// Restrained data-bar shading, derived from the active theme's neutral and
/// direction tokens. The tip stops at the token itself, never at white.
pub(super) fn bar_tint(color: Color, t: f64) -> Color {
    match color {
        Color::Rgb(r, g, b) => {
            let neutral = match faint() {
                Color::Rgb(r, g, b) => (r, g, b),
                _ => active().muted_seed,
            };
            let (r, g, b) = derive::blend(neutral, (r, g, b), 0.35 + 0.65 * t.clamp(0.0, 1.0));
            Color::Rgb(r, g, b)
        }
        // ANSI colours belong to the user's terminal palette. Texture gives
        // those bars depth without guessing the palette's RGB values.
        _ => color,
    }
}

/// Traffic waves respect the terminal's own ANSI palette. RGB themes retain
/// their shading; explicitly configured wave overrides remain independent.
pub(super) fn rx_wave(t: f64) -> Color {
    active()
        .rx_wave_color
        .unwrap_or_else(|| walk_ramp(&active().rx_ramp, t))
}

pub(super) fn tx_wave(t: f64) -> Color {
    active()
        .tx_wave_color
        .unwrap_or_else(|| walk_ramp(&active().tx_ramp, t))
}

/// Wave color for balanced bidirectional traffic (both RX and TX substantial),
/// using the theme's `special` token/ramp so neither direction hides the other.
pub(super) fn mixed_wave(t: f64) -> Color {
    active()
        .mixed_wave_color
        .unwrap_or_else(|| walk_ramp(&active().special_ramp, t))
}

/// Style for the removal countdown of a stale row at fade intensity `t`
/// from [`staleness_fade_intensity`]: the one lifecycle cell that borrows
/// the warn/err hues, because its text ("2m left") says what the color
/// means. It walks yellow through orange to red as removal nears and goes
/// bold for the final stretch. NO_COLOR strips the color via `fg()`, so
/// only the text and the late BOLD remain there.
pub(super) fn countdown_style(t: f64) -> Style {
    let color = expiry_glow(t);
    if t >= COUNTDOWN_BOLD_START {
        bold_fg(color)
    } else {
        fg(color)
    }
}

/// Fade intensity from which the countdown turns bold.
const COUNTDOWN_BOLD_START: f64 = 0.6;

/// Accent shimmer at phase `t` (0 = the accent itself, 1 = its lightest
/// step): a 3-stop lightness walk for animated text. Themes and terminals
/// without truecolor get the plain accent color, so the animation
/// gracefully becomes a static one.
pub(super) fn shimmer_wave(t: f64) -> Color {
    match &active().shimmer_ramp {
        Some(ramp) => walk_ramp(ramp, t),
        None => accent(),
    }
}

/// Map connection staleness to a fade intensity. `None` below half of the
/// timeout (the row stays fully colored); the intensity then walks linearly
/// from 0 at the halfway point to 1 at the timeout, driving [`stale_fade`]
/// and the countdown glow.
pub(super) fn staleness_fade_intensity(staleness: f32) -> Option<f64> {
    (staleness >= STALE_FADE_START).then(|| {
        f64::from(((staleness - STALE_FADE_START) / (1.0 - STALE_FADE_START)).clamp(0.0, 1.0))
    })
}

/// Blend cap: a fully stale row fades only halfway to the muted tier.
/// The three lifecycle looks form a strict ladder: live rows sit above
/// the muted floor, stale rows never drop below it, and historic rows
/// alone use the faint tier. With historic view on, a dying row and a
/// dead one render side by side and must never converge.
const STALE_FADE_MAX: f64 = 0.5;

/// Staircase threshold for foregrounds that cannot blend: once the fade
/// is halfway through, the cell steps down to the muted tier.
const STALE_FADE_STEP: f64 = 0.5;

/// Soften a style's foreground toward the muted tier at fade intensity `t`
/// from [`staleness_fade_intensity`]. Cells keep their own semantic hue
/// (a protocol-tinted Service cell keeps its hue while it softens) so the
/// lifecycle cue is the row uniformly softening, never a color that could
/// read as a health signal. Only context columns pass through this fade:
/// signal cells (State, RTT, Health, Bandwidth) are never handed to it, so
/// their colors always mean a signal. The blend is capped at
/// [`STALE_FADE_MAX`], so a stale row stays above the muted floor and well
/// clear of the faint tier historic rows use.
///
/// Only RGB foregrounds blend. ANSI foregrounds, `Reset` (the terminal's
/// own foreground), and styles with no foreground step down to the muted
/// token once `t` reaches [`STALE_FADE_STEP`]: on ANSI presets the
/// terminal renders its own palette, so synthesizing RGB from a reference
/// table would paint far darker than the live cells around it. NO_COLOR
/// returns the style untouched: DIM stays a historic-only cue there, and
/// the countdown and "closed"/"n/a" cell text carry the lifecycle instead.
pub(super) fn stale_fade(style: Style, t: f64) -> Style {
    if t <= 0.0 || super::NO_COLOR.load(super::Ordering::Relaxed) {
        return style;
    }
    match style.fg {
        Some(Color::Rgb(r, g, b)) => {
            let (r, g, b) = derive::blend((r, g, b), active().muted_seed, STALE_FADE_MAX * t);
            style.fg(Color::Rgb(r, g, b))
        }
        _ if t >= STALE_FADE_STEP => style.fg(muted()),
        _ => style,
    }
}

// --- Threshold tiers ---
//
// Shared ok / warn / err ladders so a value grades the same everywhere it
// appears (the RTT column, the Details card and the Graph gauge).

/// RTT below this many milliseconds reads as healthy.
pub(super) const RTT_OK_MS: f64 = 50.0;
/// RTT below this many milliseconds reads as a warning; anything above is
/// an error.
pub(super) const RTT_WARN_MS: f64 = 150.0;

/// `ok()` below `warn_at`, `warn()` below `err_at`, `err()` otherwise.
pub(super) fn tier_color<T: PartialOrd>(value: T, warn_at: T, err_at: T) -> Color {
    tier(value, warn_at, err_at).0
}

/// The `(color, wave ramp)` pair for a value graded like [`tier_color`].
pub(super) fn tier<T: PartialOrd>(value: T, warn_at: T, err_at: T) -> (Color, fn(f64) -> Color) {
    if value < warn_at {
        (ok(), ok_wave)
    } else if value < err_at {
        (warn(), warn_wave)
    } else {
        (err(), err_wave)
    }
}

/// The `(color, wave ramp)` pair for a round-trip time in milliseconds.
pub(super) fn rtt_tier(ms: f64) -> (Color, fn(f64) -> Color) {
    tier(ms, RTT_OK_MS, RTT_WARN_MS)
}

/// Color for a round-trip time in milliseconds: green below
/// [`RTT_OK_MS`], yellow below [`RTT_WARN_MS`], red above.
pub(super) fn rtt_color(ms: f64) -> Color {
    rtt_tier(ms).0
}

// --- Protocol aliases ---
color_accessors! {
    proto_https,
    proto_quic,
    proto_http,
    proto_dns,
    proto_ssh,
    proto_other,
}

// --- TCP state aliases ---
// Non-vivid themes: ESTABLISHED is the common case and reads as plain
// text; only transitional states (a genuine signal) keep an attention color.
color_accessors! {
    tcp_established,
    tcp_opening,
    tcp_closing,
    tcp_waiting,
    tcp_closed,
}

// --- Field-level aliases (same color used everywhere a field appears) ---
// Non-vivid themes: addresses keep a calm color (they're the data being
// monitored), the other identifying fields render as body text, supporting
// context fades to the muted tier. Same address roles in every theme.
color_accessors! {
    field_local_addr,
    field_remote_addr,
    field_state,
    field_service,
    field_location,
    field_process,
    field_application,
    /// Color for hostnames inferred from a recently observed DNS resolution
    /// (shown with a `~` prefix). Dimmer than `field_remote_addr` so the
    /// inference is visually distinct from authoritative SNI / Host data.
    field_attributed_hostname,
}

// --- Historic (closed) connection rows ---
// Whole-row override; per-cell colors are dropped so the uniform faint
// tier carries the signal. DIM is deliberately NOT used when colors are
// available: terminals disagree wildly on it (invisible on light themes,
// barely-there in WezTerm dark). Under NO_COLOR it returns as the only
// row-level cue, alongside the "closed" state text.
pub(super) fn historic_row() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        Style::default().add_modifier(Modifier::DIM)
    } else {
        Style::default().fg(faint())
    }
}

// --- Panel border ---
color_accessors! { border }

// --- Status bar styles ---
// Every state rides `status_bar_hints()`: the theme's status_bg tint when it
// has one, otherwise the terminal background. The alert states carry their
// meaning in a bold signal color rather than a filled band, the way color is
// used everywhere else in the chrome. `fg(Black).bg(Color)` is deliberately
// avoided (it breaks on dark terminals). Reverse video appears in two roles:
// the whole bar under NO_COLOR, where a band is the only cue the row is a
// status bar, and the active-mode chip's boxed fallback when no RGB tint is
// available (see `active_key_hint`).

/// Base style for the status bar. Reverse video under NO_COLOR, the theme's
/// own band when it has one, and otherwise nothing: the spans carry the
/// contrast, and a REVERSED band would turn each one into a solid block of
/// its own foreground color.
pub(super) fn status_bar_hints() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return Style::default().add_modifier(Modifier::REVERSED);
    }
    match active().status_bg {
        Some(bg) => Style::default().bg(bg),
        None => Style::default(),
    }
}

pub(super) fn status_bar_confirm() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return status_bar_hints();
    }
    status_bar_hints().fg(warn()).add_modifier(Modifier::BOLD)
}
pub(super) fn status_bar_success() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return status_bar_hints();
    }
    status_bar_hints().fg(ok()).add_modifier(Modifier::BOLD)
}
pub(super) fn status_bar_error() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return status_bar_hints().add_modifier(Modifier::BOLD);
    }
    status_bar_hints().fg(err()).add_modifier(Modifier::BOLD)
}
pub(super) fn status_bar_default() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) || !is_vivid() {
        return status_bar_hints();
    }
    status_bar_hints().fg(info())
}

// --- Selection and key hint styles ---

/// Accent-tinted selection band for table rows. Falls back to
/// BOLD | REVERSED (with no fg override, so when REVERSED swaps fg and bg
/// each cell's own color becomes its band and the signal survives)
/// whenever the theme has no truecolor selection tint. Built-ins leave
/// `selection_fg` unset for the same reason: the row's own cell colors
/// survive selection.
pub(super) fn selection_row() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED);
    }
    match active().selection_bg {
        Some(bg) => {
            let mut style = Style::default().bg(bg).add_modifier(Modifier::BOLD);
            if let Some(fg) = active().selection_fg {
                style = style.fg(fg);
            }
            style
        }
        None => Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED),
    }
}

/// The table highlight routes through `selection_row()` so a theme's
/// selection tint reaches every existing call site.
pub(super) fn row_highlight() -> Style {
    selection_row()
}

/// Whether the selection band is a real background tint (rather than the
/// BOLD | REVERSED fallback). Rows whose fg would be unreadable on the
/// tint (the faint historic tier) use this to restyle themselves when
/// selected.
pub(super) fn selection_has_bg() -> bool {
    !super::NO_COLOR.load(super::Ordering::Relaxed) && active().selection_bg.is_some()
}

/// Keycap style for status bar and help key hints.
pub(super) fn key_hint() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return Style::default().add_modifier(Modifier::BOLD);
    }
    Style::default()
        .fg(active().key)
        .add_modifier(Modifier::BOLD)
}

/// Label text following a keycap.
pub(super) fn key_hint_label() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return Style::default();
    }
    Style::default().fg(active().label)
}

/// Selected mode in the status bar. RGB terminals get a quiet box derived
/// from the theme's keycap hue, with a contrast-safe foreground. Elsewhere
/// the chip is a boxed fallback: normal video cut out of the REVERSED band
/// under NO_COLOR, reverse video otherwise. Neither variant carries BOLD,
/// so the current table row remains the strongest focus.
pub(super) fn active_key_hint() -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        // The whole bar is already REVERSED here (see `status_bar_hints`),
        // so adding REVERSED again would be a visual no-op. Un-reversing
        // the chip instead cuts a normal-video box out of the band.
        return Style::default().remove_modifier(Modifier::REVERSED);
    }
    if let Some(bg) = active().key_chip_bg {
        return Style::default().fg(on_color(bg)).bg(bg);
    }
    // `selection_row()`'s tint is deliberately not reused: an ANSI
    // selection_bg with no selection_fg carries no readable-foreground
    // guarantee (see `on_color`), while plain reverse video always does.
    Style::default().add_modifier(Modifier::REVERSED)
}

// --- Style builders (NO_COLOR-aware) ---

/// Apply a foreground color, respecting NO_COLOR.
pub(super) fn fg(color: Color) -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        Style::default()
    } else {
        Style::default().fg(color)
    }
}

/// Apply a foreground color with BOLD, respecting NO_COLOR.
pub(super) fn bold_fg(color: Color) -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }
}

/// Readable foreground for text drawn on `bg`, picking the near-black or
/// near-white candidate with the better contrast. Non-RGB (ANSI)
/// backgrounds return `Color::Black`: callers that cannot guarantee a
/// readable pair on an ANSI terminal render their bracket fallback instead
/// (see the badge widget). NO_COLOR returns `Color::Reset`.
pub(super) fn on_color(bg: Color) -> Color {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return Color::Reset;
    }
    match bg {
        Color::Rgb(r, g, b) => {
            let bg = (r, g, b);
            let (r, g, b) = if derive::contrast_ratio(bg, ON_COLOR_DARK)
                >= derive::contrast_ratio(bg, ON_COLOR_LIGHT)
            {
                ON_COLOR_DARK
            } else {
                ON_COLOR_LIGHT
            };
            Color::Rgb(r, g, b)
        }
        _ => Color::Black,
    }
}

/// Stable per-identity tint for a name (a process or application), so the
/// same name keeps the same hue everywhere it appears. `None` means "no
/// tint available": NO_COLOR, a terminal without truecolor, or the vivid
/// preset, whose palette stays as it always was. Callers keep their own
/// style in that case.
pub(super) fn identity_color(name: &str) -> Option<Color> {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return None;
    }
    let theme = active();
    let hues = theme.identity_hues?;
    let (r, g, b) = derive::identity_rgb(hues, name, theme.identity_lightness);
    Some(Color::Rgb(r, g, b))
}

/// Fade a style toward the faint tier, marking a scroll boundary where
/// content continues past the visible edge. Truecolor foregrounds blend
/// halfway to the faint token; anything else (including a style with no
/// foreground) is substituted with it outright. NO_COLOR returns the style
/// untouched, since the fade is a color-only cue.
pub(super) fn edge_fade(style: Style) -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        return style;
    }
    match (style.fg, faint()) {
        (Some(Color::Rgb(r, g, b)), Color::Rgb(fr, fg, fb)) => {
            let (r, g, b) = derive::blend_half((r, g, b), (fr, fg, fb));
            style.fg(Color::Rgb(r, g, b))
        }
        _ => style.fg(faint()),
    }
}

/// Apply a foreground color with BOLD + UNDERLINED, respecting NO_COLOR.
pub(super) fn bold_underline_fg(color: Color) -> Style {
    if super::NO_COLOR.load(super::Ordering::Relaxed) {
        Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
    } else {
        Style::default()
            .fg(color)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // These tests read the module-level default (muted) theme; none of
    // them may call set_theme, since ACTIVE is process-wide.

    #[test]
    fn primary_wave_ramps_match_flow_direction_colors() {
        let white = Color::Rgb(0xFF, 0xFF, 0xFF);

        assert_eq!(rx_wave(0.0), rx());
        assert_eq!(tx_wave(0.0), tx());
        assert_eq!(rx_wave(1.0), rx());
        assert_eq!(tx_wave(1.0), tx());
        assert_eq!(accent_wave(1.0), white);
        assert_eq!(ok_wave(1.0), white);
    }

    #[test]
    fn tiers_grade_against_their_thresholds() {
        assert_eq!(tier_color(0u64, 1, 100), ok());
        assert_eq!(tier_color(1u64, 1, 100), warn());
        assert_eq!(tier_color(100u64, 1, 100), err());
        assert_eq!(rtt_color(RTT_OK_MS - 0.1), ok());
        assert_eq!(rtt_color(RTT_OK_MS), warn());
        assert_eq!(rtt_color(RTT_WARN_MS), err());
        assert_eq!(rtt_tier(10.0).1(0.5), ok_wave(0.5));
    }

    #[test]
    fn heading_outranks_label_in_default_theme() {
        // The heading tier (Reset, terminal default fg) must not collapse
        // into the label tier (Gray).
        assert_ne!(heading(), label());
        assert_eq!(heading(), Color::Reset);
        assert_eq!(label(), Color::Gray);
    }

    #[test]
    fn default_theme_uses_reversed_fallbacks_for_bg_styles() {
        let reversed_bold = Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED);
        assert_eq!(selection_row(), reversed_bold);
        assert_eq!(row_highlight(), reversed_bold);
    }

    #[test]
    fn status_bar_alerts_are_colored_text_rather_than_a_filled_band() {
        // No status_bg on the default theme, so the row rides the terminal
        // background and the signal color lands on the text. A REVERSED band
        // here would paint the whole row in the alert color instead.
        assert_eq!(status_bar_hints(), Style::default());
        assert_eq!(
            status_bar_confirm(),
            Style::default().fg(warn()).add_modifier(Modifier::BOLD)
        );
        assert_eq!(
            status_bar_error(),
            Style::default().fg(err()).add_modifier(Modifier::BOLD)
        );
    }

    #[test]
    fn key_hints_use_key_and_label_tokens() {
        assert_eq!(
            key_hint(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        );
        assert_eq!(key_hint_label(), Style::default().fg(Color::Gray));
        // The default theme resolves without truecolor, so no chip tint:
        // the active mode falls back to an unbolded reverse-video box.
        assert_eq!(
            active_key_hint(),
            Style::default().add_modifier(Modifier::REVERSED)
        );
    }

    #[test]
    fn on_color_picks_the_readable_foreground() {
        // Dark badge background: near-white text; light one: near-black.
        assert_eq!(
            on_color(Color::Rgb(0x33, 0x46, 0x7C)),
            Color::Rgb(240, 240, 240)
        );
        assert_eq!(
            on_color(Color::Rgb(0x00, 0x00, 0x00)),
            Color::Rgb(240, 240, 240)
        );
        assert_eq!(
            on_color(Color::Rgb(0xF9, 0xE2, 0xAF)),
            Color::Rgb(26, 26, 26)
        );
        assert_eq!(
            on_color(Color::Rgb(0xFF, 0xFF, 0xFF)),
            Color::Rgb(26, 26, 26)
        );
        // ANSI backgrounds cannot be measured; callers render their
        // bracket fallback instead of a filled badge.
        assert_eq!(on_color(Color::Green), Color::Black);
        assert_eq!(on_color(Color::Reset), Color::Black);
    }

    #[test]
    fn shimmer_wave_is_static_accent_without_truecolor() {
        // The default (muted, ANSI) theme has no shimmer ramp.
        for t in [0.0, 0.25, 0.5, 1.0] {
            assert_eq!(shimmer_wave(t), accent());
        }
    }

    #[test]
    fn identity_color_is_absent_without_truecolor() {
        // The default theme resolves against a non-truecolor terminal.
        assert_eq!(identity_color("firefox"), None);
    }

    #[test]
    fn edge_fade_substitutes_faint_for_ansi_foregrounds() {
        let style = Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD);
        let faded = edge_fade(style);
        assert_eq!(faded.fg, Some(faint()));
        assert_eq!(faded.add_modifier, Modifier::BOLD);
        // A style with no foreground still picks up the faint tier.
        assert_eq!(edge_fade(Style::default()).fg, Some(faint()));
        // Backgrounds are untouched: only the text fades.
        let banded = edge_fade(Style::default().bg(Color::Blue));
        assert_eq!(banded.bg, Some(Color::Blue));
    }

    #[test]
    fn countdown_glow_walks_warn_to_err() {
        // Endpoints of the muted theme's derived warn-to-err expiry ramp.
        assert_eq!(expiry_glow(0.0), Color::Rgb(250, 164, 65));
        assert_eq!(expiry_glow(0.5), Color::Rgb(247, 108, 59));
        assert_eq!(expiry_glow(1.0), Color::Rgb(244, 52, 52));
        assert_eq!(countdown_style(0.0), fg(Color::Rgb(250, 164, 65)));
        assert_eq!(countdown_style(0.59).add_modifier, Modifier::empty());
        assert_eq!(countdown_style(0.6), bold_fg(expiry_glow(0.6)));
        assert_eq!(countdown_style(1.0), bold_fg(Color::Rgb(244, 52, 52)));
    }

    #[test]
    fn stale_fade_softens_toward_the_muted_tier() {
        // Zero intensity leaves the style untouched.
        let style = fg(Color::Red);
        assert_eq!(stale_fade(style, 0.0), style);

        // RGB foregrounds blend toward the muted default's muted seed
        // (#6B7280), capped halfway: a fully stale live row stays above
        // the muted floor and never touches the faint historic tier.
        assert_eq!(
            stale_fade(fg(Color::Rgb(0, 0, 0)), 1.0).fg,
            Some(Color::Rgb(54, 57, 64))
        );
        assert_eq!(
            stale_fade(fg(Color::Rgb(0, 0, 0)), 0.5).fg,
            Some(Color::Rgb(27, 29, 32))
        );

        // ANSI foregrounds never synthesize RGB: the terminal paints its
        // own palette, so they step down to the muted token instead.
        for ansi in [Color::Red, Color::LightGreen, Color::Gray, Color::Reset] {
            assert_eq!(stale_fade(fg(ansi), 0.3), fg(ansi));
            assert_eq!(stale_fade(fg(ansi), 0.49), fg(ansi));
            let faded = stale_fade(fg(ansi), 0.5).fg;
            assert_eq!(faded, Some(muted()));
            assert!(!matches!(faded, Some(Color::Rgb(..))));
            assert_eq!(stale_fade(fg(ansi), 1.0).fg, Some(muted()));
        }
        assert_eq!(stale_fade(Style::default(), 0.4).fg, None);
        assert_eq!(stale_fade(Style::default(), 1.0).fg, Some(muted()));

        // Modifiers ride through the fade.
        let faded_bold = stale_fade(bold_fg(Color::Red), 1.0);
        assert_eq!(faded_bold.add_modifier, Modifier::BOLD);
    }

    #[test]
    fn default_theme_keeps_semantic_palette_and_matches_graph_directions() {
        assert_eq!(accent(), Color::Cyan);
        assert_eq!(ok(), Color::Green);
        assert_eq!(warn(), Color::Yellow);
        assert_eq!(err(), Color::Red);
        assert_eq!(info(), Color::Blue);
        // The special token has no accessor of its own; DNS is its role.
        assert_eq!(proto_dns(), Color::Magenta);
        assert_eq!(muted(), Color::Gray);
        assert_eq!(faint(), Color::DarkGray);
        assert_eq!(text(), Color::Reset);
        assert_eq!(border(), Color::DarkGray);
        assert_eq!(rx(), Color::Green);
        assert_eq!(tx(), Color::Blue);
        assert!(!is_vivid());
    }
}
