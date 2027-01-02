//! CLI startup, privileged resource preparation, and frontend dispatch.
//!
//! Capture and process lookup prepare synchronously before sandboxing.
//! Only the sandbox handoff permits long-lived workers to start.

use crate::{app, cli, config, doctor, network, ui};
use anyhow::{Context, Result};
use log::{LevelFilter, info, warn};
use simplelog::{ConfigBuilder, WriteLogger};
use std::fs;
use std::io::{self, IsTerminal};
use std::path::Path;
use std::time::Duration;

/// Parse CLI options and initialize the selected frontend.
pub fn run() -> Result<()> {
    let matches = cli::build_cli().get_matches();
    if let Some(args) = matches.subcommand_matches("geoip") {
        return crate::geoip_update::run(args);
    }
    if matches.get_flag("list-interfaces") {
        #[cfg(target_os = "windows")]
        initialize_windows_npcap()?;
        let interfaces: Vec<_> = pcap::Device::list()?
            .into_iter()
            .map(|device| serde_json::json!({
                "name": device.name,
                "description": device.desc,
                "addresses": device.addresses.iter().map(|address| address.addr.to_string()).collect::<Vec<_>>()
            }))
            .collect();
        serde_json::to_writer(io::stdout().lock(), &interfaces)?;
        return Ok(());
    }
    if matches.get_flag("doctor") {
        use std::io::Write as _;

        #[cfg(target_os = "windows")]
        let windows_npcap_error = try_initialize_windows_npcap()
            .err()
            .map(|e| format!("{e:#}"));

        let format = matches
            .get_one::<String>("doctor-format")
            .and_then(|s| doctor::DoctorFormat::parse(s))
            .unwrap_or(doctor::DoctorFormat::Text);
        let no_color =
            matches.get_flag("no-color") || std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());

        let opts = doctor::DoctorOptions {
            interface: matches.get_one::<String>("interface").cloned(),
            bpf_filter: matches
                .get_one::<String>("bpf-filter")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            geoip_country: matches.get_one::<String>("geoip-country").cloned(),
            geoip_asn: matches.get_one::<String>("geoip-asn").cloned(),
            geoip_city: matches.get_one::<String>("geoip-city").cloned(),
            no_geoip: matches.get_flag("no-geoip"),
            no_sandbox: matches.get_flag("no-sandbox"),
            sandbox_strict: matches.get_flag("sandbox-strict"),
            no_uid_drop: {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
                {
                    matches.get_flag("no-uid-drop")
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
                {
                    false
                }
            },
            #[cfg(feature = "kubernetes")]
            kubernetes_mode: matches
                .get_one::<String>("kubernetes")
                .cloned()
                .unwrap_or_else(|| "auto".to_string()),
            no_color,
            format,
            #[cfg(target_os = "windows")]
            windows_npcap_error,
        };

        let report = doctor::collect_report(&opts);
        let rendered = match opts.format {
            doctor::DoctorFormat::Text => {
                let use_color = !opts.no_color && io::stdout().is_terminal();
                doctor::format_text(&report, use_color)
            }
            doctor::DoctorFormat::Json => format!("{}\n", doctor::format_json(&report)?),
        };
        let mut stdout = io::stdout().lock();
        stdout.write_all(rendered.as_bytes())?;
        stdout.flush()?;

        if !report.ready {
            std::process::exit(report.exit_code());
        }
        return Ok(());
    }
    let headless = matches.get_flag("headless");
    #[cfg(unix)]
    let trust_any_output_dir = matches.get_flag("trust-any-output-dir");

    // Never start terminal control or privileged capture accidentally from a
    // pipe, scheduler, or service. Machine consumers must opt in explicitly.
    if !headless && (!io::stdin().is_terminal() || !io::stdout().is_terminal()) {
        anyhow::bail!(
            "interactive mode requires a terminal; use --headless for scripts and services"
        );
    }

    let mut config = app::Config {
        capture_accounting: matches.get_flag("capture-accounting"),
        json_log_file: matches.get_one::<String>("json-log").cloned(),
        pcap_export_file: matches.get_one::<String>("pcap-export").cloned(),
        pcapng_export_file: matches.get_one::<String>("pcapng-export").cloned(),
        ..app::Config::default()
    };
    // Validate before logging, Npcap loading, privilege checks, or output
    // creation so a bad combination cannot truncate an existing destination,
    // including a regular file inherited as stdout for headless snapshots.
    app::validate_output_paths(&config).context("invalid output paths")?;

    // Clap handles --help and --version before this point, so both remain
    // available even when Npcap is not installed. The Npcap DLLs are
    // delay-loaded so Windows can enter main() before resolving those imports.
    #[cfg(target_os = "windows")]
    initialize_windows_npcap()?;

    // Initialize the system timezone before filesystem sandboxing or workers.
    // The local clock may still be unavailable on some platforms.
    let _ = time::UtcOffset::current_local_offset();

    if let Some(log_level_str) = matches.get_one::<String>("log-level") {
        let log_level = log_level_str
            .parse::<LevelFilter>()
            .map_err(|_| anyhow::anyhow!("Invalid log level: {}", log_level_str))?;
        setup_logging(
            log_level,
            #[cfg(unix)]
            trust_any_output_dir,
        )?;
    }

    // Check privileges BEFORE initializing TUI (so error messages are visible)
    check_privileges_early()?;

    if let Some(interface) = matches.get_one::<String>("interface") {
        config.interface = Some(interface.to_string());
        info!("Using interface: {}", interface);
    }

    if matches.get_flag("no-localhost") {
        config.filter_localhost = true;
        info!("Filtering localhost connections");
    }

    if matches.get_flag("show-localhost") {
        config.filter_localhost = false;
        info!("Showing localhost connections");
    }

    if let Some(interval) = matches.get_one::<u64>("refresh-interval") {
        config.refresh_interval = *interval;
        info!("Using refresh interval: {}ms", interval);
    }

    if matches.get_flag("no-dpi") {
        config.enable_dpi = false;
        info!("Deep packet inspection disabled");
    }

    if let Some(json_log_path) = matches.get_one::<String>("json-log") {
        info!("JSON logging enabled: {}", json_log_path);
    }

    if let Some(pcap_path) = matches.get_one::<String>("pcap-export") {
        info!("PCAP export enabled: {}", pcap_path);
    }

    if let Some(pcapng_path) = matches.get_one::<String>("pcapng-export") {
        info!("PCAPNG export enabled: {}", pcapng_path);
    }

    if let Some(bpf_filter) = matches.get_one::<String>("bpf-filter") {
        let filter = bpf_filter.trim();
        if !filter.is_empty() {
            config.bpf_filter = Some(filter.to_string());
            info!("Using BPF filter: {}", filter);
        }
    }

    if matches.get_flag("no-resolve-dns") {
        config.resolve_dns = false;
        info!("Reverse DNS resolution disabled");
    }

    if matches.get_flag("show-ptr-lookups") {
        config.show_ptr_lookups = true;
        info!("PTR lookup connections will be shown in UI");
    }

    let mut user_config = config::UserConfig::default();
    if !headless {
        // Check NO_COLOR environment variable and --no-color flag (https://no-color.org)
        let no_color =
            matches.get_flag("no-color") || std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
        if no_color {
            info!("Colors disabled (NO_COLOR)");
            ui::set_no_color(true);
        }

        // Color theme: CLI --theme > config file > muted default. Warnings go
        // to stderr here, before the terminal enters raw mode.
        user_config = config::load();
        ui::set_popup_shadow(user_config.popup_shadow);
        let theme_name = matches
            .get_one::<String>("theme")
            .map(String::as_str)
            .or(user_config.theme.as_deref())
            .unwrap_or("muted");
        let preset = ui::ThemePreset::from_name(theme_name).unwrap_or_else(|| {
            // Only reachable via the config file; clap validates the CLI value.
            eprintln!("rustnet: unknown theme {theme_name:?} in config, using \"muted\"");
            ui::ThemePreset::Muted
        });
        let mut spec = ui::ThemeSpec::builtin(preset);
        for (token, value) in &user_config.overrides {
            if let Err(e) = spec.set_token(token, value) {
                eprintln!("rustnet: ignoring theme override {token:?}: {e}");
            }
        }
        info!("Using {preset:?} color theme");
        // ANSI Gray (the muted/label text tier) is nearly unreadable on light
        // backgrounds, so ask the terminal for its background (OSC 11) and
        // darken those tiers when it reports a light one.
        if !no_color && ui::detect_light_background() == Some(true) {
            info!("Light terminal background detected; darkening gray text tiers");
            spec.adapt_to_light_background();
        }
        ui::set_theme(ui::Theme::resolve(&spec, ui::detect_truecolor()));

        // Rate display units: CLI --rate-unit > config file > bytes default.
        let rate_unit_name = matches
            .get_one::<String>("rate-unit")
            .map(String::as_str)
            .or(user_config.rate_unit.as_deref())
            .unwrap_or("bytes");
        let rate_unit = ui::RateUnit::from_name(rate_unit_name).unwrap_or_else(|| {
            // Only reachable via the config file; clap validates the CLI value.
            eprintln!("rustnet: unknown rate_unit {rate_unit_name:?} in config, using \"bytes\"");
            ui::RateUnit::Bytes
        });
        user_config.rate_unit = Some(rate_unit.as_str().to_string());
        info!("Using {rate_unit:?} rate units");

        if let Some(window_name) = user_config.graph_window.as_deref()
            && ui::GraphWindow::from_name(window_name).is_none()
        {
            eprintln!("rustnet: unknown graph_window {window_name:?} in config, using \"60s\"");
            user_config.graph_window = None;
        }
    }

    if matches.get_flag("no-geoip") {
        config.disable_geoip = true;
        info!("GeoIP lookups disabled");
    }

    if let Some(country_path) = matches.get_one::<String>("geoip-country") {
        config.geoip_country_path = Some(country_path.to_string());
        info!("Using GeoIP Country database: {}", country_path);
    }

    if let Some(asn_path) = matches.get_one::<String>("geoip-asn") {
        config.geoip_asn_path = Some(asn_path.to_string());
        info!("Using GeoIP ASN database: {}", asn_path);
    }

    if let Some(city_path) = matches.get_one::<String>("geoip-city") {
        config.geoip_city_path = Some(city_path.to_string());
        info!("Using GeoIP City database: {}", city_path);
    }

    // Kubernetes pod/container attribution mode (values validated by clap)
    #[cfg(feature = "kubernetes")]
    if let Some(mode) = matches.get_one::<String>("kubernetes")
        && let Some(parsed) = network::kubernetes::KubernetesMode::parse(mode)
    {
        config.kubernetes_mode = parsed;
        info!("Kubernetes attribution mode: {}", mode);
    }

    // Resolve the identity to drop root to after privileged init (Linux,
    // macOS, and FreeBSD): the invoking sudo user, or nobody when started as
    // plain root.
    // Resolved before output files are opened so they can be chowned to the
    // target user. Retained descriptors remain usable after the drop, and the
    // resulting files have ownership consistent with the runtime identity.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let uid_drop_target = if matches.get_flag("no-uid-drop") {
        info!("Root uid drop disabled by --no-uid-drop");
        None
    } else {
        rustnet_sandbox::privdrop::resolve_drop_target()
    };

    // Open every destination without truncating it, compare the descriptors'
    // identities and stdout, then truncate capture outputs only after the
    // entire group passes the authoritative opened-handle check.
    // Retaining these descriptors also avoids reopening paths after the UID
    // drop or granting pathname write access through the sandbox.
    #[cfg(unix)]
    let prepared = app::prepare_output_handles_for_invoking_uid(
        &config,
        invoking_output_uid(),
        trust_any_output_dir,
    );
    #[cfg(not(unix))]
    let prepared = app::prepare_output_handles(&config);
    let (output_handles, pcap_export_file) =
        prepared.context("failed to prepare runtime outputs")?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    {
        for (label, path, file) in [
            (
                "JSON log",
                config.json_log_file.as_deref(),
                output_handles.json_log.as_ref(),
            ),
            (
                "PCAP",
                config.pcap_export_file.as_deref(),
                pcap_export_file.as_ref(),
            ),
            (
                "PCAPNG",
                config.pcapng_export_file.as_deref(),
                output_handles.pcapng_export.as_ref(),
            ),
        ] {
            if let (Some(path), Some(file)) = (path, file) {
                chown_to_uid_drop_target(file, uid_drop_target, label, path);
            }
        }
        if let (Some(path), Some(file)) = (
            &config.pcap_export_file,
            output_handles.pcap_sidecar.as_ref(),
        ) {
            chown_to_uid_drop_target(
                file,
                uid_drop_target,
                "sidecar JSONL",
                &format!("{path}.connections.jsonl"),
            );
        }
    }

    let mut app =
        app::App::new_with_preopened_pcap(config.clone(), output_handles, pcap_export_file)?;
    let (process_status, capture_status) = app.start()?;
    info!("Application started");

    // Process attribution initialization, including eBPF loading, completed
    // synchronously. The prepared lookup is moved into its worker only after
    // the sandbox is applied.
    match process_status {
        app::InitStatus::Ready => info!("process detection initialized, safe to apply sandbox"),
        app::InitStatus::Failed(message) => {
            warn!("process detection initialization failed: {}", message)
        }
    }

    // Capture initialization ran synchronously and returned a typed result.
    // The TUI deliberately preserves its process-only fallback on failure.
    match capture_status {
        app::InitStatus::Ready => info!("packet capture initialized, safe to apply sandbox"),
        app::InitStatus::Failed(message) => {
            if headless {
                let stop_report = app.stop();
                ensure_clean_shutdown(stop_report)?;
                anyhow::bail!("packet capture initialization failed: {message}");
            }
            warn!("packet capture initialization failed: {}", message)
        }
    }

    // Apply the sandbox (rustnet-sandbox crate: Landlock + capability drops
    // on Linux, uid drop + Seatbelt on macOS, token privilege removal + job object
    // on Windows, uid drop on FreeBSD).
    // This must be done AFTER process detection and capture init because:
    // - eBPF programs need to be loaded first (requires CAP_BPF + CAP_PERFMON)
    // - Packet capture handles need to be opened first (raw sockets, /dev/bpf*)
    // - Log files need to be created first
    let worker_startup_permit = {
        use rustnet_sandbox::{SandboxConfig, SandboxMode};
        use std::path::PathBuf;

        let sandbox_mode = SandboxMode::from_flags(
            matches.get_flag("no-sandbox"),
            matches.get_flag("sandbox-strict"),
        );

        // Collect read paths (GeoIP databases). Exclude the bare current-directory
        // entry: a Landlock PathBeneath rule on "." grants recursive read access to
        // the entire CWD subtree (e.g. all of $HOME when rustnet is launched from
        // there), which defeats the point of the read-path whitelist. The concrete
        // GeoIP locations (resources/geoip2, XDG/system dirs) stay covered.
        //
        // When Kubernetes attribution is enabled (Linux), the resolver also reads
        // pod and container names from the kubelet log directories; these need
        // explicit read access or the periodic metadata refresh would be denied
        // once Landlock applies.
        #[cfg(target_os = "linux")]
        let read_paths: Vec<PathBuf> = {
            use network::geoip::GeoIpResolver;
            let paths: Vec<PathBuf> = GeoIpResolver::get_search_paths()
                .into_iter()
                .filter(|p| p.exists() && p.as_os_str() != ".")
                .collect();
            #[cfg(feature = "kubernetes")]
            let paths = {
                let mut paths = paths;
                if config.kubernetes_mode.enabled() {
                    for dir in ["/var/log/containers", "/var/log/pods"] {
                        let pb = PathBuf::from(dir);
                        if pb.exists() {
                            paths.push(pb);
                        }
                    }
                }
                paths
            };
            paths
        };

        // On macOS user-specified GeoIP paths take priority; otherwise include
        // auto-discovery search paths so the file-read deny on /Users doesn't
        // block them.
        #[cfg(target_os = "macos")]
        let read_paths: Vec<PathBuf> = {
            use network::geoip::GeoIpResolver;
            let mut paths: Vec<PathBuf> = [
                &config.geoip_country_path,
                &config.geoip_asn_path,
                &config.geoip_city_path,
            ]
            .into_iter()
            .flatten()
            .map(PathBuf::from)
            .collect();
            if paths.is_empty() && !config.disable_geoip {
                // Use auto-discovery search paths (directories, not individual files)
                paths.extend(
                    GeoIpResolver::get_search_paths()
                        .into_iter()
                        .filter(|p| p.exists()),
                );
            }
            paths
        };

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let read_paths: Vec<PathBuf> = Vec::new();

        let sandbox_config = SandboxConfig {
            mode: sandbox_mode,
            block_network: true, // RustNet is passive, doesn't need TCP
            read_paths,
            ..SandboxConfig::default()
        };
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        let sandbox_config = SandboxConfig {
            drop_uid: uid_drop_target,
            ..sandbox_config
        };

        app.apply_sandbox(&sandbox_config)?
    };

    // Before this point the platform default remains in effect, so SIGTERM or
    // SIGHUP can still terminate a slow synchronous capture/process setup.
    install_signal_handlers()?;

    // Now that the sandbox has been applied on the main thread, start the worker
    // threads (DPI packet processors, enrichment, snapshot, cleanup, collectors).
    // On Linux these inherit the Landlock domain and the dropped capabilities, so
    // a compromise in a DPI parser is contained even when running as root.
    app.start_workers(worker_startup_permit)?;

    if matches.get_flag("stop-on-stdin-close") {
        // Created after the sandbox transition so this thread inherits the
        // same restrictions as the capture workers. EOF also covers a crashed
        // supervising process, including when no packets are arriving.
        std::thread::Builder::new()
            .name("stdin-shutdown".into())
            .spawn(|| {
                request_shutdown_on_eof(io::stdin().lock(), &SHUTDOWN_REQUESTED);
            })?;
    }

    if headless {
        return run_headless(&matches, &mut app);
    }

    let backend = ui::SynchronizedBackend::new(io::stdout());
    let mut terminal = ui::setup_terminal(backend)?;
    info!("Terminal UI initialized");

    let res = crate::tui::run(&mut terminal, &app, &SHUTDOWN_REQUESTED, &user_config);

    let stop_report = app.stop();
    ui::restore_terminal(&mut terminal)?;

    ensure_clean_shutdown(stop_report)?;
    res.context("terminal UI failed")?;

    info!("RustNet Monitor shutting down");
    Ok(())
}

fn run_headless(matches: &clap::ArgMatches, app: &mut app::App) -> Result<()> {
    let format = matches
        .get_one::<String>("output")
        .map(|value| value.parse::<crate::headless::HeadlessFormat>())
        .transpose()
        .map_err(anyhow::Error::msg)?
        .unwrap_or_default();
    let options = crate::headless::HeadlessOptions {
        full_details: matches
            .get_one::<String>("headless-details")
            .is_some_and(|level| level == "full"),
        format,
        duration: matches
            .get_one::<u64>("duration")
            .map(|seconds| Duration::from_secs(*seconds)),
        filter_query: matches.get_one::<String>("filter").cloned(),
        include_historic: matches.get_flag("include-historic"),
    };
    let stop_report = match crate::headless::run(app, io::stdout(), &options, &SHUTDOWN_REQUESTED) {
        Ok(outcome) => outcome,
        Err(error) => {
            let stop_report = app.stop();
            if let Err(shutdown_error) = ensure_clean_shutdown(stop_report) {
                return Err(anyhow::anyhow!("{error}; {shutdown_error}"));
            }
            return Err(error);
        }
    };
    ensure_clean_shutdown(stop_report)
}

fn ensure_clean_shutdown(report: app::StopReport) -> Result<()> {
    if report.timed_out_workers > 0 || report.panicked_workers > 0 || report.output_errors > 0 {
        anyhow::bail!(
            "runtime shutdown failed: {} worker(s) timed out, {} worker(s) panicked, {} output operation(s) failed",
            report.timed_out_workers,
            report.panicked_workers,
            report.output_errors
        );
    }
    Ok(())
}

fn setup_logging(level: LevelFilter, #[cfg(unix)] trust_any_output_dir: bool) -> Result<()> {
    let log_dir = Path::new("logs");
    #[cfg(not(unix))]
    if !log_dir.exists() {
        fs::create_dir_all(log_dir)?;
    }

    let timestamp = crate::timestamps::log_filename_time(std::time::SystemTime::now());
    let log_file_path = log_dir.join(format!("rustnet_{}.log", timestamp));

    #[cfg(unix)]
    let log_file = (0..32)
        .find_map(|suffix| {
            let path = if suffix == 0 {
                log_file_path.clone()
            } else {
                log_dir.join(format!("rustnet_{timestamp}_{suffix}.log"))
            };
            match app::create_private_diagnostic_file(
                &path,
                invoking_output_uid(),
                trust_any_output_dir,
            ) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                result => Some(result),
            }
        })
        .ok_or_else(|| anyhow::anyhow!("could not allocate a unique diagnostic log name"))??;
    #[cfg(not(unix))]
    let log_file = app::precreate_private_file(&log_file_path)?;

    // `target` names the emitting subsystem (e.g. `network::dpi::dns`); the
    // banner below identifies the binary.
    let config = ConfigBuilder::new()
        .set_target_level(LevelFilter::Error)
        .build();

    WriteLogger::init(level, config, log_file)?;

    // Startup banner: one identifying header so a user grepping a
    // long-lived log file can immediately see which binary, which
    // version, and which pid produced these lines. The `pkg_name` is
    // the cargo package name (`rustnet-monitor`), not `argv[0]`, so it
    // stays correct when the binary is renamed or symlinked.
    info!(
        "{} v{} starting (pid {})",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        std::process::id()
    );

    Ok(())
}

#[cfg(unix)]
fn invoking_output_uid() -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    {
        rustnet_sandbox::privdrop::invoking_uid()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        None
    }
}

/// Hand an output file over to the uid-drop target.
///
/// Retained descriptors remain usable regardless of path traversal, but the
/// resulting file should still belong to the runtime identity. Best-effort:
/// failure does not prevent the privilege drop.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn chown_to_uid_drop_target(
    file: &fs::File,
    target: Option<rustnet_sandbox::privdrop::DropTarget>,
    label: &str,
    path: &str,
) {
    if let Some(target) = target
        && let Err(e) = rustnet_sandbox::privdrop::chown_to_target(file, target)
    {
        warn!(
            "Failed to chown {} file '{}' to the runtime identity: {} (the file may not be writable after the root uid drop)",
            label, path, e
        );
    }
}

/// Set from the signal handler; the UI loop exits through its normal
/// cleanup path (flush outputs, restore the terminal) when it flips.
static SHUTDOWN_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Route termination signals through the regular shutdown path so output is
/// flushed and an interactive terminal can be restored.
#[cfg(unix)]
fn install_signal_handlers() -> io::Result<()> {
    extern "C" fn on_signal(_sig: libc::c_int) {
        // Only async-signal-safe work here: set the flag, nothing else.
        SHUTDOWN_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let handler: extern "C" fn(libc::c_int) = on_signal;
    // SAFETY: installing a handler that only stores to an atomic.
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: installing a handler that only stores to an atomic.
        if unsafe { libc::signal(signal, handler as libc::sighandler_t) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn install_signal_handlers() -> io::Result<()> {
    use windows::Win32::Foundation::TRUE;
    use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
    use windows::core::BOOL;

    unsafe extern "system" fn on_console_control(control: u32) -> BOOL {
        if matches!(control, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            SHUTDOWN_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
            TRUE
        } else {
            BOOL(0)
        }
    }

    // SAFETY: the process-lifetime callback only stores to an atomic.
    unsafe { SetConsoleCtrlHandler(Some(on_console_control), true) }
        .map_err(|error| io::Error::other(format!("failed to install console handler: {error}")))
}

#[cfg(not(any(unix, windows)))]
fn install_signal_handlers() -> io::Result<()> {
    Ok(())
}

/// Check if we have privileges for packet capture before starting the TUI
fn check_privileges_early() -> Result<()> {
    match network::privileges::check_packet_capture_privileges() {
        Ok(status) if !status.has_privileges => {
            eprintln!(
                "\n╔═══════════════════════════════════════════════════════════════════════════╗"
            );
            eprintln!(
                "║                   INSUFFICIENT PRIVILEGES                                 ║"
            );
            eprintln!(
                "╚═══════════════════════════════════════════════════════════════════════════╝"
            );
            eprintln!();
            eprintln!("{}", status.error_message());
            eprintln!("Tip: Run 'rustnet --doctor' for a full environment and setup check.");

            return Err(anyhow::anyhow!(
                "Insufficient privileges for packet capture"
            ));
        }
        Err(e) => {
            eprintln!("Warning: Failed to check privileges: {}", e);
            eprintln!("Continuing anyway, but packet capture may fail...\n");
        }
        _ => {}
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn try_initialize_windows_npcap() -> Result<()> {
    use anyhow::{Context, anyhow};
    use windows::Win32::System::LibraryLoader::{LoadLibraryW, SetDllDirectoryW};
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows::core::{PCWSTR, w};

    // Windows paths can exceed MAX_PATH when long-path support is enabled.
    // The system directory is normally short, but a full-size UTF-16 buffer
    // avoids depending on that configuration detail.
    let mut system_directory = vec![0u16; 32_768];
    let length = unsafe { GetSystemDirectoryW(Some(&mut system_directory)) } as usize;
    if length == 0 {
        return Err(anyhow!(windows::core::Error::from_thread()))
            .context("Failed to locate the Windows system directory");
    }
    if length >= system_directory.len() {
        return Err(anyhow!(
            "Windows system directory path exceeds the supported length"
        ));
    }

    system_directory.truncate(length);
    if system_directory.last() != Some(&u16::from(b'\\')) {
        system_directory.push(u16::from(b'\\'));
    }
    system_directory.extend("Npcap".encode_utf16());
    system_directory.push(0);

    let npcap_directory =
        String::from_utf16_lossy(&system_directory[..system_directory.len().saturating_sub(1)]);

    if let Err(error) = unsafe { SetDllDirectoryW(PCWSTR(system_directory.as_ptr())) } {
        return Err(anyhow!(error)).with_context(|| {
            format!("Failed to add the Npcap directory '{npcap_directory}' to the DLL search path")
        });
    }

    // Keep the module loaded for the life of the process. When the first pcap
    // function is called, the delay-load helper reuses this module by name.
    if let Err(error) = unsafe { LoadLibraryW(w!("wpcap.dll")) } {
        return Err(anyhow!(
            "Could not load wpcap.dll from {npcap_directory}: {error}"
        ));
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn initialize_windows_npcap() -> Result<()> {
    use anyhow::anyhow;

    if let Err(error) = try_initialize_windows_npcap() {
        eprintln!(
            "\n╔═══════════════════════════════════════════════════════════════════════════╗"
        );
        eprintln!("║                          MISSING DEPENDENCY                               ║");
        eprintln!("╚═══════════════════════════════════════════════════════════════════════════╝");
        eprintln!();
        eprintln!("RustNet requires Npcap for packet capture on Windows.");
        eprintln!();
        eprintln!("  ✗ {error}");
        eprintln!();
        eprintln!("To fix this:");
        eprintln!();
        eprintln!("  1. Download Npcap from: https://npcap.com/dist/");
        eprintln!("  2. Run the installer");
        eprintln!("  3. Complete the installation with the default settings");
        eprintln!();
        eprintln!("After installation, restart your terminal and try again.");
        eprintln!();

        return Err(anyhow!(
            "Npcap is not installed or its runtime could not be loaded"
        ));
    }

    Ok(())
}

/// Consume the controller pipe without interpreting any commands or buffering
/// its contents. Closing it requests the ordinary flushing shutdown path.
fn request_shutdown_on_eof(mut reader: impl io::Read, shutdown: &std::sync::atomic::AtomicBool) {
    let mut buffer = [0_u8; 256];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
mod stdin_shutdown_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn controller_eof_requests_shutdown_after_consuming_input() {
        let shutdown = AtomicBool::new(false);
        request_shutdown_on_eof(io::Cursor::new(vec![42; 1024]), &shutdown);
        assert!(shutdown.load(Ordering::Relaxed));
    }
}
