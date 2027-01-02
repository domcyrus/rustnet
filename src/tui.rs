//! Interactive event loop and rendering orchestration.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use log::{error, info};

use crate::{app, network, ui};
use ui::{clear_all_with_confirmation, copy_to_clipboard, sort_connections};

// Keep sampling independent from animation. Only visible scrolling graphs need
// a 20 fps heartbeat; settled bars retain the lower terminal repaint cost.
// Keep the heartbeat running while the Help overlay is open because the modal
// leaves surrounding graphs visible behind it.
fn redraw_interval(loading: bool, state: &ui::UiState) -> Duration {
    if loading {
        Duration::from_millis(100)
    } else if state.graph_animation_visible.get() || state.bar_animations.is_active() {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(500)
    }
}

pub(crate) fn run<B: ratatui::prelude::Backend>(
    terminal: &mut ui::Terminal<B>,
    app: &app::App,
    shutdown_requested: &AtomicBool,
    user_config: &crate::config::UserConfig,
) -> Result<()>
where
    <B as ratatui::prelude::Backend>::Error: Send + Sync + 'static,
{
    let tick_rate = Duration::from_millis(200);
    let mut last_tick = Instant::now();
    let mut last_draw = Instant::now();
    let mut needs_redraw = true; // first frame
    let mut ui_state = ui::UiState::from_config(user_config);
    let (has_country_db, _, _) = app.get_geoip_status();
    ui_state.has_geoip = has_country_db;
    let mut click_regions = ui::ClickableRegions::default();

    // Data state persists across loop iterations; only refreshed on timer tick
    // or when an event changes the underlying data (filter, sort, historic toggle, etc.)
    let mut connections: Vec<network::types::Connection> = Vec::new();
    let mut grouped_rows: Vec<ui::GroupedRow<'_>> = Vec::new();
    let mut stats = app.get_stats();
    let mut needs_data_refresh = true;
    let mut needs_regroup = false;
    let mut last_seen_generation = u64::MAX; // force the first refresh

    'main: loop {
        if shutdown_requested.load(Ordering::Relaxed) {
            info!("Termination signal received, shutting down");
            break 'main;
        }

        // Refresh connection data only when needed:
        // - On timer tick (every 200ms), but only if the snapshot actually
        //   changed since we last consumed it (it rebuilds every
        //   refresh-interval ms, so most ticks would re-clone and re-sort
        //   identical data)
        // - When an event changes filter, sort, or data source
        let tick_elapsed = last_tick.elapsed() >= tick_rate;
        let snapshot_generation = app.snapshot_generation();
        if tick_elapsed {
            // Keep counters (packets processed/dropped, etc.) live on every
            // tick even when the connection list is unchanged.
            stats = app.get_stats();
            last_tick = Instant::now();
        }
        let refresh =
            needs_data_refresh || (tick_elapsed && snapshot_generation != last_seen_generation);
        if refresh || needs_regroup {
            if refresh {
                connections = if !ui_state.has_active_filter() && !ui_state.filter_mode {
                    app.get_connections()
                } else {
                    app.get_filtered_connections(&ui_state.filter_query)
                };
                sort_connections(
                    &mut connections,
                    ui_state.sort_column,
                    ui_state.sort_ascending,
                );
                last_seen_generation = snapshot_generation;
                needs_data_refresh = false;
            }
            // Expand/collapse and grouping toggles reuse the sorted connections.
            grouped_rows = if ui_state.grouping_enabled {
                ui::compute_grouped_rows(&connections, &ui_state.expanded_groups)
            } else {
                Vec::new()
            };
            needs_regroup = false;
            needs_redraw = true;
        }

        let sampled = ui_state.trend_history.record(
            Instant::now(),
            SystemTime::now(),
            &ui_state.filter_query,
            |visit| {
                app.visit_live_connections(&ui_state.filter_query, visit);
            },
        );
        needs_redraw |= sampled && ui_state.selected_tab <= 1 && !ui_state.show_help;

        // Draw the UI, but only when something warrants it: immediately
        // after input or a data change, otherwise at the idle heartbeat.
        // The sidebar counters are live atomics read at render time, so
        // an unconditional draw here would emit fresh cells (and force a
        // terminal repaint) on every 200ms tick even with nothing going on.
        // The startup splash animates faster than the idle heartbeat, so
        // it gets a shorter redraw interval for its ~1s lifetime.
        let idle_redraw = redraw_interval(app.is_loading(), &ui_state);
        if needs_redraw || last_draw.elapsed() >= idle_redraw {
            terminal.draw(|f| {
                let grouped = ui_state.grouping_enabled.then_some(grouped_rows.as_slice());
                if let Err(err) = ui::draw(
                    f,
                    app,
                    &mut ui_state,
                    &connections,
                    grouped,
                    &stats,
                    &mut click_regions,
                ) {
                    error!("UI draw error: {}", err);
                }
            })?;
            last_draw = Instant::now();
            needs_redraw = false;
        }

        // Wake for the next data tick, trend sample, redraw, or input event.
        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or(Duration::from_secs(0))
            .min(redraw_interval(app.is_loading(), &ui_state).saturating_sub(last_draw.elapsed()))
            .min(ui_state.trend_history.time_until_sample(Instant::now()));

        if let Some((_, time)) = &ui_state.clipboard_message
            && time.elapsed().as_secs() >= 3
        {
            ui_state.clipboard_message = None;
            needs_redraw = true;
        }

        // Handle input events, draining any queued burst (mouse motion,
        // key auto-repeat) before the next iteration so a flood of
        // events costs one redraw instead of one redraw per event.
        let rendered_tab = ui_state.selected_tab;
        let mut poll_timeout = timeout;
        'events: while crossterm::event::poll(poll_timeout)? {
            // Evidence links and pane bounds come from the last frame. Rebuild them
            // before a queued click or key can act on a different view or folded tree.
            if needs_redraw
                && (ui_state.selected_tab != rendered_tab
                    || (ui_state.selected_tab == 4 && ui_state.host_view == ui::HostView::Findings))
            {
                break 'events;
            }
            poll_timeout = Duration::ZERO;
            let event = crossterm::event::read()?;
            // Give the active component first chance at both mouse and key input.
            let tab = ui_state.selected_tab;
            let mut ctx = ui::HandlerContext {
                app,
                grouped_rows: ui_state.grouping_enabled.then_some(grouped_rows.as_slice()),
                ui_state: &mut ui_state,
                connections: &connections,
                click_regions: &click_regions,
            };
            let effects = match event {
                Event::Mouse(mouse) => ui::dispatch_mouse(tab, mouse, &mut ctx),
                Event::Key(key) => {
                    // Windows reports Release events too. Only handle presses.
                    if key.kind != KeyEventKind::Press {
                        continue 'events;
                    }
                    needs_redraw = true;
                    // A second q or x confirms the pending action. Any other
                    // key cancels it, even if the component claims the key.
                    if key.code != KeyCode::Char('q') {
                        ctx.ui_state.quit_confirmation = false;
                    }
                    if key.code != KeyCode::Char('x') {
                        ctx.ui_state.clear_confirmation = false;
                    }
                    ui::dispatch_key(tab, key, &mut ctx)
                }
                Event::Resize(..) => {
                    needs_redraw = true;
                    // Rebuild the viewport and hit regions before consuming more input.
                    break 'events;
                }
                _ => continue 'events,
            };
            if let Some(effects) = effects {
                let outcome = ui::apply_effects(effects, &mut ui_state, app);
                needs_data_refresh |= outcome.needs_data_refresh;
                needs_regroup |= outcome.needs_regroup;
                needs_redraw = true;
            } else {
                // Only unclaimed events reach global click targets and shortcuts.
                match event {
                    Event::Mouse(mouse)
                        if mouse.kind == MouseEventKind::Down(MouseButton::Left) =>
                    {
                        needs_redraw = true;
                        ui_state.quit_confirmation = false;
                        ui_state.clear_confirmation = false;

                        // Detect double-click (two clicks within 400ms at the same row)
                        let prev_click = ui_state.last_click;
                        let is_double_click = if let Some((_, prev_row, prev_time)) = prev_click {
                            prev_row == mouse.row && prev_time.elapsed().as_millis() < 400
                        } else {
                            false
                        };
                        ui_state.last_click = Some((mouse.column, mouse.row, Instant::now()));

                        if let Some(action) = click_regions.hit_test(mouse.column, mouse.row) {
                            match action.clone() {
                                ui::ClickAction::SelectSection(index) => {
                                    ui_state.select_section(index);
                                }
                                ui::ClickAction::OpenFinding(finding) => {
                                    ui_state.open_finding(finding);
                                }
                                ui::ClickAction::SelectActivityProcess(identity) => {
                                    ui_state.activity_list().borrow_mut().selected = Some(identity);
                                    if is_double_click {
                                        ui_state.open_activity_details();
                                    }
                                }
                                ui::ClickAction::SelectMapCountry(code) => {
                                    let same_country_double_click = prev_click.is_some_and(
                                        |(prev_col, prev_row, prev_time)| {
                                            prev_row == mouse.row
                                                && prev_time.elapsed().as_millis() < 400
                                                && matches!(
                                                    click_regions.hit_test(prev_col, prev_row),
                                                    Some(ui::ClickAction::SelectMapCountry(prev))
                                                        if prev == &code
                                                )
                                        },
                                    );
                                    let changed = ui_state.map_selected_country.borrow().as_deref()
                                        != Some(code.as_str());
                                    if changed {
                                        ui_state.map_selected_row.set(None);
                                    }
                                    ui_state.map_user_scrolled.set(false);
                                    *ui_state.map_selected_country.borrow_mut() =
                                        Some(code.clone());
                                    if same_country_double_click {
                                        ui_state.open_country_in_overview(&code);
                                        needs_data_refresh = true;
                                    }
                                }
                                ui::ClickAction::SwitchTab(tab_idx) => {
                                    ui_state.jump_to_tab(tab_idx);
                                }
                                ui::ClickAction::SelectConnection(conn_idx) => {
                                    if ui_state.grouping_enabled {
                                        ui_state
                                            .set_selected_grouped_by_index(&grouped_rows, conn_idx);
                                        if is_double_click
                                            && let Some(row) = grouped_rows.get(conn_idx)
                                        {
                                            match row {
                                                ui::GroupedRow::Group { .. } => {
                                                    // Double-click group header: toggle expand/collapse
                                                    ui_state.toggle_group_expansion();
                                                    needs_regroup = true;
                                                }
                                                ui::GroupedRow::Connection { .. } => {
                                                    // Double-click connection: open Details tab
                                                    ui_state.jump_to_tab(1);
                                                }
                                            }
                                        }
                                    } else {
                                        ui_state.set_selected_by_index(&connections, conn_idx);
                                        if is_double_click {
                                            // Double-click connection in flat view: open Details tab
                                            ui_state.jump_to_tab(1);
                                        }
                                    }
                                }
                                ui::ClickAction::SelectConnectionKey(key) => {
                                    // Keep the grouped selection coherent: adopt the
                                    // clicked connection's group when grouping is on.
                                    if ui_state.grouping_enabled {
                                        for row in &grouped_rows {
                                            if let ui::GroupedRow::Connection {
                                                process_name,
                                                connection,
                                                ..
                                            } = row
                                                && connection.key() == key
                                            {
                                                ui_state.selected_group =
                                                    Some(process_name.clone());
                                                break;
                                            }
                                        }
                                    }
                                    ui_state.set_connection_key(Some(key));
                                }
                                ui::ClickAction::CopyField { label, value } => {
                                    copy_to_clipboard(
                                        &value,
                                        &format!("{}: {}", label, value),
                                        &mut ui_state,
                                        app,
                                    );
                                }
                            }
                        }
                    }
                    Event::Key(key) => {
                        match (key.code, key.modifiers) {
                            (KeyCode::Char('q'), _) => {
                                if ui_state.quit_confirmation {
                                    info!("User confirmed application exit");
                                    break 'main;
                                } else {
                                    info!("User requested quit - showing confirmation");
                                    ui_state.quit_confirmation = true;
                                }
                            }

                            (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                                info!("User requested immediate exit with Ctrl+C");
                                break 'main;
                            }

                            (KeyCode::Tab, KeyModifiers::NONE)
                            | (KeyCode::Char(']'), KeyModifiers::NONE) => {
                                ui_state.next_tab();
                            }

                            (KeyCode::BackTab, _)
                            | (KeyCode::Tab, KeyModifiers::SHIFT)
                            | (KeyCode::Char('['), KeyModifiers::NONE) => {
                                ui_state.prev_tab();
                            }

                            // Help overlay, kept because `h` is the universal
                            // mnemonic for help across less / man / vim / tmux.
                            (KeyCode::Char('h'), _) => {
                                ui_state.show_help = true;
                                ui_state.help_scroll.reset();
                            }

                            // x and Esc keep cross-tab fallbacks here so
                            // clear / filter-clear / tab-back still work
                            // from Details / Activity / Graph / Host
                            // (OverviewTab only claims them on Overview).
                            (KeyCode::Char('x'), _)
                                if clear_all_with_confirmation(&mut ui_state, app) =>
                            {
                                needs_data_refresh = true;
                            }

                            (KeyCode::Esc, _) => {
                                if !ui_state.filter_query.is_empty() {
                                    ui_state.clear_filter();
                                    needs_data_refresh = true;
                                } else if ui_state.selected_tab != 0 {
                                    ui_state.jump_to_tab(0);
                                }
                            }

                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        } // end event drain
    } // end loop

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_bars_use_fast_redraws_only_until_they_settle() {
        let state = ui::UiState::default();
        let start = Instant::now();
        state.bar_animations.begin_frame(start);
        state
            .bar_animations
            .spans("bar", 0.2, 20, ratatui::style::Color::Reset);
        state.bar_animations.finish_frame();
        assert_eq!(redraw_interval(false, &state), Duration::from_millis(500));
        state.bar_animations.begin_frame(start);
        state
            .bar_animations
            .spans("bar", 0.8, 20, ratatui::style::Color::Reset);
        state.bar_animations.finish_frame();
        assert_eq!(redraw_interval(false, &state), Duration::from_millis(50));
        state
            .bar_animations
            .begin_frame(start + Duration::from_millis(300));
        state
            .bar_animations
            .spans("bar", 0.8, 20, ratatui::style::Color::Reset);
        state.bar_animations.finish_frame();
        assert_eq!(redraw_interval(false, &state), Duration::from_millis(500));
    }

    #[test]
    fn help_overlay_keeps_graph_animation_smooth_while_loading_uses_splash_cadence() {
        let mut state = ui::UiState::default();
        assert_eq!(redraw_interval(false, &state), Duration::from_millis(500));
        state.graph_animation_visible.set(true);
        assert_eq!(redraw_interval(false, &state), Duration::from_millis(50));
        state.show_help = true;
        assert_eq!(redraw_interval(false, &state), Duration::from_millis(50));
        assert_eq!(redraw_interval(true, &state), Duration::from_millis(100));
    }
}
