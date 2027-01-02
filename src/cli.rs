use clap::{Arg, Command};

/// Built-in theme preset names. Spelled out as literals because build.rs
/// `include!`s this file and cannot reach `crate::ui`; a unit test in
/// `ui::theme::definitions` asserts the list stays in sync with
/// `ThemePreset::ALL`.
pub const THEME_PRESETS: [&str; 6] = [
    "muted",
    "vivid",
    "catppuccin-mocha",
    "tokyo-night",
    "gruvbox",
    "nord",
];

/// Supported rate display unit names. Spelled out as literals because build.rs
/// `include!`s this file and cannot reach `crate::ui`; a unit test in
/// `ui::format` asserts the list stays in sync with `RateUnit::ALL`.
pub const RATE_UNITS: [&str; 2] = ["bytes", "bits"];

#[cfg(target_os = "linux")]
const INTERFACE_HELP: &str = "Network interface to monitor (use \"any\" to capture all interfaces)";

#[cfg(not(target_os = "linux"))]
const INTERFACE_HELP: &str = "Network interface to monitor";

#[cfg(target_os = "macos")]
const BPF_HELP: &str = "BPF filter expression for packet capture (e.g., \"tcp port 443\"). Note: Using a BPF filter disables PKTAP (process info falls back to lsof)";

#[cfg(not(target_os = "macos"))]
const BPF_HELP: &str =
    "BPF filter expression for packet capture (e.g., \"tcp port 443\", \"dst port 80\")";

pub fn build_cli() -> Command {
    let cmd = Command::new("rustnet")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Network Monitor")
        .args_conflicts_with_subcommands(true)
        .subcommand(
            Command::new("geoip")
                .about("Manage offline GeoIP databases")
                .subcommand_required(true)
                .subcommand(Command::new("status").about("Show auto-discovered GeoIP databases"))
                .subcommand(
                    Command::new("update")
                        .about("Download DB-IP Lite Country and ASN via curl as a regular user")
                        .arg(
                            Arg::new("city")
                                .long("city")
                                .action(clap::ArgAction::SetTrue)
                                .help("Download City instead of Country (includes country data)"),
                        ),
                ),
        )
        .about("Cross-platform network monitoring tool")
        .arg(
            Arg::new("interface")
                .short('i')
                .long("interface")
                .value_name("INTERFACE")
                .help(INTERFACE_HELP)
                .required(false),
        )
        .arg(
            Arg::new("no-localhost")
                .long("no-localhost")
                .help("Filter out localhost connections")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("show-localhost")
                .long("show-localhost")
                .help("Show localhost connections (overrides default filtering)")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("headless")
                .long("headless")
                .help("Run without the interactive terminal UI")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("list-interfaces")
                .long("list-interfaces")
                .help("List capture interfaces as JSON and exit without starting capture")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("doctor")
                .long("doctor")
                .help("Check capture privileges, process attribution, sandboxing, and setup, then exit")
                .conflicts_with_all(["headless", "list-interfaces"])
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("doctor-format")
                .long("doctor-format")
                .value_name("FORMAT")
                .help("Doctor output format: text (default) or json")
                .value_parser(["text", "json"])
                .default_value("text")
                .requires("doctor"),
        )
        .arg(
            Arg::new("stop-on-stdin-close")
                .long("stop-on-stdin-close")
                .help("Stop headless capture when the controlling stdin pipe closes")
                .requires("headless")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("include-historic")
                .long("include-historic")
                .help("Include retained closed connections in headless snapshots")
                .requires("headless")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("headless-details")
                .long("headless-details")
                .value_name("LEVEL")
                .help("Headless detail level: basic or full protocol, health and network metadata")
                .value_parser(["basic", "full"])
                .default_value("basic")
                .requires("headless"),
        )
        .arg(
            Arg::new("capture-accounting")
                .long("capture-accounting")
                .help("Collect lifetime capture and process-attribution coverage in headless output")
                .requires("headless")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .value_name("SECONDS")
                .help("Stop headless monitoring after this many seconds")
                .value_parser(clap::value_parser!(u64).range(1..))
                .requires("headless")
                .required(false),
        )
        .arg(
            Arg::new("output")
                .long("output")
                .value_name("FORMAT")
                .help(
                    "Headless output format: jsonl (snapshots), jsonl-delta (incremental), or json (final snapshot)",
                )
                .value_parser(["jsonl", "jsonl-delta", "json"])
                .requires("headless")
                .required(false),
        )
        .arg(
            Arg::new("filter")
                .long("filter")
                .value_name("QUERY")
                .help("Filter headless output using the shared connection filter syntax")
                .requires("headless")
                .required(false),
        )
        .arg(
            Arg::new("refresh-interval")
                .short('r')
                .long("refresh-interval")
                .value_name("MILLISECONDS")
                .help("Snapshot and UI refresh interval in milliseconds")
                .value_parser(clap::value_parser!(u64).range(1..))
                .default_value("500")
                .required(false),
        )
        .arg(
            Arg::new("no-dpi")
                .long("no-dpi")
                .help("Disable deep packet inspection")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("log-level")
                .short('l')
                .long("log-level")
                .value_name("LEVEL")
                .help("Set the log level (if not provided, no logging will be enabled)")
                .required(false),
        )
        .arg(
            Arg::new("json-log")
                .long("json-log")
                .value_name("FILE")
                .help("Enable JSON logging of connection events to specified file")
                .required(false),
        )
        .arg(
            Arg::new("pcap-export")
                .long("pcap-export")
                .value_name("FILE")
                .help("Export captured packets to PCAP file for Wireshark analysis")
                .required(false),
        )
        .arg(
            Arg::new("pcapng-export")
                .long("pcapng-export")
                .value_name("FILE")
                .help("Export captured packets to annotated PCAPNG file for Wireshark analysis")
                .required(false),
        )
        .arg(
            Arg::new("bpf-filter")
                .short('f')
                .long("bpf-filter")
                .value_name("FILTER")
                .help(BPF_HELP)
                .required(false),
        )
        .arg(
            Arg::new("no-resolve-dns")
                .long("no-resolve-dns")
                .help("Disable reverse DNS resolution for IP addresses (enabled by default; shows hostnames instead of IPs)")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("show-ptr-lookups")
                .long("show-ptr-lookups")
                .help("Show PTR lookup connections in UI (hidden by default when DNS resolution is enabled)")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .help("Disable all colors in the UI (also respects NO_COLOR env var)")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("theme")
                .long("theme")
                .value_name("PRESET")
                .help("Color theme: muted (default), vivid, catppuccin-mocha, tokyo-night, gruvbox, nord. Overrides the theme set in the config file (~/.config/rustnet/config.toml)")
                .value_parser(THEME_PRESETS)
                .required(false),
        )
        .arg(
            Arg::new("rate-unit")
                .long("rate-unit")
                .value_name("UNIT")
                .help("Traffic rate display units: bytes (default: B/s, KiB/s, MiB/s) or bits (SI: bps, kbps, Mbps, Gbps). Overrides [view] rate_unit in the config file (~/.config/rustnet/config.toml)")
                .value_parser(RATE_UNITS)
                .required(false),
        )
        .arg(
            Arg::new("geoip-country")
                .long("geoip-country")
                .value_name("PATH")
                .help(
                    "Country MMDB (GeoLite2, IP2Location LITE DB1 or DB-IP Lite). \
                     Any explicit path disables auto-discovery. Search paths: \
                     ./resources/geoip2, ., %LOCALAPPDATA%\\rustnet\\geoip (Windows), \
                     $XDG_DATA_HOME/{rustnet/geoip,GeoIP}, ~/.local/share/{rustnet/geoip,GeoIP}, \
                     /usr/share/GeoIP, /usr/local/share/GeoIP, /opt/homebrew/share/GeoIP, \
                     /var/lib/GeoIP, %ProgramData%\\GeoIP (Windows)",
                )
                .required(false),
        )
        .arg(
            Arg::new("geoip-asn")
                .long("geoip-asn")
                .value_name("PATH")
                .help(
                    "ASN MMDB (GeoLite2, IP2Location LITE ASN or DB-IP Lite). \
                     Same search paths as --geoip-country",
                )
                .required(false),
        )
        .arg(
            Arg::new("geoip-city")
                .long("geoip-city")
                .value_name("PATH")
                .help(
                    "City MMDB including country (GeoLite2, IP2Location LITE DB11 or DB-IP Lite). \
                     Same search paths as --geoip-country",
                )
                .required(false),
        )
        .arg(
            Arg::new("no-geoip")
                .long("no-geoip")
                .help("Disable GeoIP lookups entirely")
                .action(clap::ArgAction::SetTrue),
        );

    #[cfg(feature = "kubernetes")]
    let cmd = cmd.arg(
        Arg::new("kubernetes")
            .long("kubernetes")
            .value_name("MODE")
            .help(
                "Kubernetes pod/container attribution: \"auto\" (enable only when running inside a pod), \"on\" (always), or \"off\"",
            )
            .value_parser(["auto", "on", "off"])
            .default_value("auto")
            .required(false),
    );

    // Sandbox flags exist on every platform: rustnet-sandbox has a backend
    // for each (Linux Landlock/caps, macOS Seatbelt, Windows token privilege
    // removal/job object, and the uid-drop-only FreeBSD backend).
    let cmd = cmd
        .arg(
            Arg::new("no-sandbox")
                .long("no-sandbox")
                .help("Disable sandboxing (on Linux, PR_SET_NO_NEW_PRIVS is still set)")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            Arg::new("sandbox-strict")
                .long("sandbox-strict")
                .help("Require full sandbox enforcement or exit")
                .action(clap::ArgAction::SetTrue)
                .conflicts_with("no-sandbox"),
        );

    // Which fallback attribution loses cross-user visibility after the drop
    // differs per platform; only the help text changes.
    #[cfg(target_os = "linux")]
    const NO_UID_DROP_HELP: &str = "Keep running as root instead of dropping to SUDO_UID/SUDO_GID (or nobody) \
         after initialization. Keeping root lets the procfs fallback attribute \
         other users' processes when eBPF is unavailable";
    #[cfg(target_os = "macos")]
    const NO_UID_DROP_HELP: &str = "Keep running as root instead of dropping to SUDO_UID/SUDO_GID (or nobody) \
         after initialization. Keeping root lets the lsof fallback attribute other \
         users' processes when PKTAP is unavailable";
    #[cfg(target_os = "freebsd")]
    const NO_UID_DROP_HELP: &str = "Keep running as root instead of dropping to SUDO_UID/SUDO_GID (or nobody) \
         after initialization. Keeping root lets sockstat attribute other users' \
         processes";

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let cmd = cmd.arg(
        Arg::new("no-uid-drop")
            .long("no-uid-drop")
            .help(NO_UID_DROP_HELP)
            .action(clap::ArgAction::SetTrue),
    );

    #[cfg(unix)]
    let cmd = cmd.arg(
        Arg::new("trust-any-output-dir")
            .long("trust-any-output-dir")
            .help("Skip ownership and write-permission checks on output directories")
            .action(clap::ArgAction::SetTrue),
    );

    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn geoip_commands_are_explicit_and_separate_from_capture() {
        for args in [
            vec!["geoip"],
            vec!["geoip", "status", "--city"],
            vec!["--no-geoip", "geoip", "update"],
        ] {
            let result = build_cli().try_get_matches_from(["rustnet"].into_iter().chain(args));
            assert!(result.is_err());
        }
        let matches = build_cli().get_matches_from(["rustnet", "geoip", "update", "--city"]);
        let geoip = matches.subcommand_matches("geoip").unwrap();
        assert!(geoip.subcommand_matches("update").unwrap().get_flag("city"));
    }

    #[test]
    fn refresh_interval_defaults_to_500ms() {
        let matches = build_cli()
            .try_get_matches_from(["rustnet"])
            .expect("default CLI arguments should parse");

        assert_eq!(matches.get_one::<u64>("refresh-interval"), Some(&500));
    }

    #[test]
    fn refresh_interval_rejects_busy_loop_values() {
        let error = build_cli()
            .try_get_matches_from(["rustnet", "--refresh-interval", "0"])
            .expect_err("a zero refresh interval should be rejected");
        assert_eq!(error.kind(), ErrorKind::ValueValidation);

        let matches = build_cli()
            .try_get_matches_from(["rustnet", "--refresh-interval", "1"])
            .expect("1ms remains valid for interactive compatibility");
        assert_eq!(matches.get_one::<u64>("refresh-interval"), Some(&1));
    }

    #[test]
    fn theme_has_no_default_and_accepts_all_presets() {
        // No default: an absent --theme must defer to the config file.
        let matches = build_cli()
            .try_get_matches_from(["rustnet"])
            .expect("no --theme should parse");
        assert_eq!(matches.get_one::<String>("theme"), None);

        for name in THEME_PRESETS {
            let matches = build_cli()
                .try_get_matches_from(["rustnet", "--theme", name])
                .unwrap_or_else(|e| panic!("--theme {name} should parse: {e}"));
            assert_eq!(
                matches.get_one::<String>("theme").map(String::as_str),
                Some(name)
            );
        }

        assert!(
            build_cli()
                .try_get_matches_from(["rustnet", "--theme", "bogus"])
                .is_err()
        );
    }

    #[test]
    fn rate_unit_has_no_default_and_accepts_all_modes() {
        // No default: an absent --rate-unit must defer to the config file.
        let matches = build_cli()
            .try_get_matches_from(["rustnet"])
            .expect("no --rate-unit should parse");
        assert_eq!(matches.get_one::<String>("rate-unit"), None);

        for name in RATE_UNITS {
            let matches = build_cli()
                .try_get_matches_from(["rustnet", "--rate-unit", name])
                .unwrap_or_else(|e| panic!("--rate-unit {name} should parse: {e}"));
            assert_eq!(
                matches.get_one::<String>("rate-unit").map(String::as_str),
                Some(name)
            );
        }

        for invalid in ["iec-bits", "bogus"] {
            assert!(
                build_cli()
                    .try_get_matches_from(["rustnet", "--rate-unit", invalid])
                    .is_err(),
                "--rate-unit {invalid} should be rejected"
            );
        }
    }

    #[test]
    fn headless_controls_are_absent_by_default() {
        let matches = build_cli()
            .try_get_matches_from(["rustnet"])
            .expect("default CLI arguments should parse");

        assert!(!matches.get_flag("headless"));
        assert!(!matches.get_flag("include-historic"));
        assert_eq!(matches.get_one::<u64>("duration"), None);
        assert_eq!(matches.get_one::<String>("output"), None);
        assert_eq!(matches.get_one::<String>("filter"), None);
    }

    #[test]
    fn extended_headless_options_are_explicit_and_independent() {
        let defaults = build_cli().try_get_matches_from(["rustnet"]).unwrap();
        assert!(!defaults.get_flag("capture-accounting"));
        assert_eq!(
            defaults.get_one::<String>("headless-details").unwrap(),
            "basic"
        );
        for args in [
            vec!["--capture-accounting"],
            vec!["--headless-details", "full"],
            vec!["--headless-details", "basic"],
        ] {
            let error = build_cli()
                .try_get_matches_from(std::iter::once("rustnet").chain(args.iter().copied()))
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
            build_cli()
                .try_get_matches_from(["rustnet", "--headless"].into_iter().chain(args))
                .unwrap();
        }
        assert!(
            build_cli()
                .try_get_matches_from(["rustnet", "--headless", "--headless-details", "verbose"])
                .is_err()
        );
    }

    #[test]
    fn headless_controls_parse_together() {
        let matches = build_cli()
            .try_get_matches_from([
                "rustnet",
                "--headless",
                "--include-historic",
                "--duration",
                "30",
                "--output",
                "jsonl",
                "--filter",
                "proto:tcp process:curl",
            ])
            .expect("valid headless arguments should parse");

        assert!(matches.get_flag("headless"));
        assert!(matches.get_flag("include-historic"));
        assert_eq!(matches.get_one::<u64>("duration"), Some(&30));
        assert_eq!(
            matches.get_one::<String>("output").map(String::as_str),
            Some("jsonl")
        );
        assert_eq!(
            matches.get_one::<String>("filter").map(String::as_str),
            Some("proto:tcp process:curl")
        );
    }

    #[test]
    fn headless_output_accepts_each_supported_format() {
        for format in ["jsonl", "jsonl-delta", "json"] {
            let matches = build_cli()
                .try_get_matches_from(["rustnet", "--headless", "--output", format])
                .unwrap_or_else(|e| panic!("--output {format} should parse: {e}"));

            assert_eq!(
                matches.get_one::<String>("output").map(String::as_str),
                Some(format)
            );
        }
    }

    #[test]
    fn history_output_requires_headless() {
        let error = build_cli()
            .try_get_matches_from(["rustnet", "--include-historic"])
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn headless_only_controls_require_headless_mode() {
        for args in [
            ["rustnet", "--duration", "30"],
            ["rustnet", "--output", "json"],
            ["rustnet", "--filter", "port:443"],
        ] {
            let error = build_cli()
                .try_get_matches_from(args)
                .expect_err("headless-only control should require --headless");

            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn duration_must_be_a_positive_integer() {
        for value in ["0", "1.5", "forever"] {
            let error = build_cli()
                .try_get_matches_from(["rustnet", "--headless", "--duration", value])
                .unwrap_err();

            assert_eq!(error.kind(), ErrorKind::ValueValidation);
        }

        let error = build_cli()
            .try_get_matches_from(["rustnet", "--headless", "--duration=-1"])
            .expect_err("negative durations should be rejected");
        assert_eq!(error.kind(), ErrorKind::ValueValidation);

        let matches = build_cli()
            .try_get_matches_from(["rustnet", "--headless", "--duration", "1"])
            .expect("one second is the minimum valid duration");
        assert_eq!(matches.get_one::<u64>("duration"), Some(&1));
    }

    #[test]
    fn headless_output_rejects_unknown_formats() {
        let error = build_cli()
            .try_get_matches_from(["rustnet", "--headless", "--output", "yaml"])
            .expect_err("unsupported output formats should be rejected");

        assert_eq!(error.kind(), ErrorKind::InvalidValue);
    }

    #[test]
    fn existing_sandbox_conflict_is_still_enforced_in_headless_mode() {
        let error = build_cli()
            .try_get_matches_from(["rustnet", "--headless", "--no-sandbox", "--sandbox-strict"])
            .expect_err("strict and disabled sandboxing should conflict");

        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn doctor_flag_and_format_parse_and_enforce_conflicts() {
        let default = build_cli().try_get_matches_from(["rustnet"]).unwrap();
        assert!(!default.get_flag("doctor"));
        assert_eq!(
            default
                .get_one::<String>("doctor-format")
                .map(String::as_str),
            Some("text")
        );

        let text = build_cli()
            .try_get_matches_from(["rustnet", "--doctor"])
            .unwrap();
        assert!(text.get_flag("doctor"));
        assert_eq!(
            text.get_one::<String>("doctor-format").map(String::as_str),
            Some("text")
        );

        let json = build_cli()
            .try_get_matches_from(["rustnet", "--doctor", "--doctor-format", "json"])
            .unwrap();
        assert!(json.get_flag("doctor"));
        assert_eq!(
            json.get_one::<String>("doctor-format").map(String::as_str),
            Some("json")
        );

        let missing_doctor = build_cli()
            .try_get_matches_from(["rustnet", "--doctor-format", "json"])
            .unwrap_err();
        assert_eq!(missing_doctor.kind(), ErrorKind::MissingRequiredArgument);

        for conflict_args in [
            ["rustnet", "--doctor", "--headless"],
            ["rustnet", "--doctor", "--list-interfaces"],
        ] {
            let err = build_cli().try_get_matches_from(conflict_args).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        }
    }
}
