//! Environment and setup diagnostics for `rustnet --doctor`.
//!
//! Performs read-only checks covering packet capture privileges, interface
//! discovery, process attribution, sandboxing, configuration, and optional
//! enrichment (GeoIP, Kubernetes) without opening a live packet capture or
//! mutating process privileges.

use crate::{config, network};
use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Output format for `--doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DoctorFormat {
    #[default]
    Text,
    Json,
}

impl DoctorFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// CLI options relevant to the read-only doctor checks.
#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub interface: Option<String>,
    pub bpf_filter: Option<String>,
    pub geoip_country: Option<String>,
    pub geoip_asn: Option<String>,
    pub geoip_city: Option<String>,
    pub no_geoip: bool,
    pub no_sandbox: bool,
    pub no_uid_drop: bool,
    #[cfg(feature = "kubernetes")]
    pub kubernetes_mode: String,
    pub no_color: bool,
    pub format: DoctorFormat,
    /// Pre-flight Npcap load error on Windows (when `wpcap.dll` cannot be loaded).
    #[cfg(target_os = "windows")]
    pub windows_npcap_error: Option<String>,
}

/// Outcome severity for a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Info => "info",
        }
    }

    fn ansi_code(self) -> &'static str {
        match self {
            Self::Ok => "\x1b[32m",
            Self::Warn => "\x1b[33m",
            Self::Fail => "\x1b[31m",
            Self::Info => "\x1b[36m",
        }
    }
}

/// One diagnostic check entry in a [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
}

/// Complete machine- and human-readable doctor report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub features: Vec<&'static str>,
    pub ready: bool,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let ready = !checks.iter().any(|c| c.status == CheckStatus::Fail);
        Self {
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            features: compiled_features(),
            ready,
            checks,
        }
    }
}

fn compiled_features() -> Vec<&'static str> {
    vec![
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        "ebpf",
        #[cfg(all(target_os = "linux", feature = "landlock"))]
        "landlock",
        #[cfg(all(target_os = "macos", feature = "macos-sandbox"))]
        "macos-sandbox",
        #[cfg(all(target_os = "linux", feature = "kubernetes"))]
        "kubernetes",
    ]
}

/// Collect all read-only diagnostic checks for the current host.
pub fn collect_report(opts: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::new();

    checks.push(check_environment());

    #[cfg(target_os = "windows")]
    let npcap_ok = {
        let npcap_check = check_windows_npcap(opts.windows_npcap_error.as_deref());
        let ok = npcap_check.status != CheckStatus::Fail;
        checks.push(npcap_check);
        ok
    };
    #[cfg(not(target_os = "windows"))]
    let npcap_ok = true;

    let privileges_ok = if npcap_ok {
        let priv_check = check_capture_privileges();
        let ok = priv_check.status != CheckStatus::Fail;
        checks.push(priv_check);
        ok
    } else {
        checks.push(DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Warn,
            summary: "Skipped because Npcap runtime is unavailable".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        });
        false
    };

    if npcap_ok {
        checks.push(check_capture_interface(
            opts.interface.as_deref(),
            privileges_ok,
        ));
    } else {
        checks.push(DoctorCheck {
            id: "capture_interface",
            category: "capture",
            title: "Capture interface",
            status: CheckStatus::Warn,
            summary: "Skipped because Npcap runtime is unavailable".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        });
    }

    checks.push(check_process_attribution(opts, privileges_ok));
    checks.push(check_sandbox(opts));
    checks.push(check_config());
    checks.push(check_geoip(opts));

    #[cfg(feature = "kubernetes")]
    checks.push(check_kubernetes(&opts.kubernetes_mode));

    DoctorReport::from_checks(checks)
}

/// Render the report in human-readable text format.
pub fn format_text(report: &DoctorReport, use_color: bool) -> String {
    use std::fmt::Write as _;

    let reset = if use_color { "\x1b[0m" } else { "" };
    let bold = if use_color { "\x1b[1m" } else { "" };
    let dim = if use_color { "\x1b[2m" } else { "" };

    let mut out = String::new();
    let features = if report.features.is_empty() {
        "none".to_string()
    } else {
        report.features.join(", ")
    };

    let _ = writeln!(
        out,
        "{bold}RustNet Doctor{reset} {dim}(v{} · {}/{} · features: {}){reset}",
        report.version, report.os, report.arch, features
    );
    out.push('\n');

    for check in &report.checks {
        let color = if use_color {
            check.status.ansi_code()
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {color}[{:^4}]{reset} {bold}{}{reset}: {}",
            check.status.tag(),
            check.title,
            check.summary
        );
        for detail in &check.details {
            let _ = writeln!(out, "         {dim}{detail}{reset}");
        }
    }

    // Collect deduplicated actionable hints from failed and warning checks.
    let mut seen_hints = HashSet::new();
    let mut hints = Vec::new();
    for check in &report.checks {
        if matches!(check.status, CheckStatus::Fail | CheckStatus::Warn) {
            for hint in &check.hints {
                if seen_hints.insert(hint.as_str()) {
                    hints.push(hint.as_str());
                }
            }
        }
    }

    if !hints.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "{bold}Suggested next steps:{reset}");
        for (idx, hint) in hints.iter().enumerate() {
            let mut lines = hint.lines();
            if let Some(first) = lines.next() {
                let _ = writeln!(out, "  {}. {first}", idx + 1);
                for continuation in lines {
                    let _ = writeln!(out, "     {}", continuation.trim_start());
                }
            }
        }
    }

    out.push('\n');
    let fail_count = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let warn_count = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();

    if report.ready {
        let color = if use_color { "\x1b[32m" } else { "" };
        if warn_count == 0 {
            let _ = writeln!(
                out,
                "{color}Ready:{reset} packet capture and optimal diagnostics are available."
            );
        } else {
            let plural = if warn_count == 1 { "" } else { "s" };
            let _ = writeln!(
                out,
                "{color}Ready:{reset} packet capture is available ({warn_count} warning{plural} — some optimal features may degrade)."
            );
        }
    } else {
        let color = if use_color { "\x1b[31m" } else { "" };
        let plural = if fail_count == 1 { "" } else { "s" };
        let _ = writeln!(
            out,
            "{color}Not ready:{reset} {fail_count} blocking check{plural} failed."
        );
    }

    out
}

/// Render the report as pretty-printed JSON.
pub fn format_json(report: &DoctorReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn check_environment() -> DoctorCheck {
    let mut details = Vec::new();

    #[cfg(unix)]
    let summary = {
        let euid = network::privileges::effective_uid();
        if euid == 0 {
            match (
                std::env::var("SUDO_USER").ok().filter(|v| !v.is_empty()),
                std::env::var("SUDO_UID").ok().filter(|v| !v.is_empty()),
            ) {
                (Some(user), Some(uid)) => {
                    format!("Running as root via sudo (invoking user: {user}, uid {uid})")
                }
                (Some(user), None) => format!("Running as root via sudo (invoking user: {user})"),
                _ => "Running as root (euid 0)".to_string(),
            }
        } else {
            format!("Running as non-root user (euid {euid})")
        }
    };

    #[cfg(target_os = "windows")]
    let summary = if crate::is_admin() {
        "Running with Administrator privileges".to_string()
    } else {
        "Running as standard user (not elevated)".to_string()
    };

    #[cfg(not(any(unix, target_os = "windows")))]
    let summary = format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH);

    if let Ok(exe) = std::env::current_exe() {
        details.push(format!("Binary: {}", exe.display()));
    }

    #[cfg(target_os = "linux")]
    {
        if is_running_in_container() {
            details.push("Container environment detected (Docker/Kubernetes/LXC)".to_string());
        }
    }

    DoctorCheck {
        id: "environment",
        category: "environment",
        title: "Environment",
        status: CheckStatus::Info,
        summary,
        details,
        hints: Vec::new(),
    }
}

#[cfg(target_os = "windows")]
fn check_windows_npcap(npcap_error: Option<&str>) -> DoctorCheck {
    match npcap_error {
        None => DoctorCheck {
            id: "npcap",
            category: "capture",
            title: "Npcap runtime",
            status: CheckStatus::Ok,
            summary: "Loaded wpcap.dll successfully".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        },
        Some(err) => DoctorCheck {
            id: "npcap",
            category: "capture",
            title: "Npcap runtime",
            status: CheckStatus::Fail,
            summary: "Could not load wpcap.dll".to_string(),
            details: vec![err.to_string()],
            hints: vec![
                "Install Npcap from https://npcap.com/dist/ using default settings, then restart your terminal"
                    .to_string(),
            ],
        },
    }
}

fn check_capture_privileges() -> DoctorCheck {
    match network::privileges::check_packet_capture_privileges() {
        Ok(status) if status.has_privileges => {
            #[cfg(target_os = "linux")]
            let summary = if network::privileges::effective_uid() == 0 {
                "Packet capture allowed (root)".to_string()
            } else {
                "Packet capture allowed (CAP_NET_RAW present)".to_string()
            };

            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            let summary = if network::privileges::effective_uid() == 0 {
                "Packet capture allowed (root)".to_string()
            } else {
                "Packet capture allowed (readable /dev/bpf* device found)".to_string()
            };

            #[cfg(target_os = "windows")]
            let summary = "Packet capture device enumeration succeeded via Npcap".to_string();

            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows",
                target_os = "freebsd"
            )))]
            let summary = "Packet capture privileges assumed available".to_string();

            DoctorCheck {
                id: "capture_privileges",
                category: "capture",
                title: "Capture privileges",
                status: CheckStatus::Ok,
                summary,
                details: Vec::new(),
                hints: Vec::new(),
            }
        }
        Ok(status) => {
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            let mut details = status.missing;
            #[cfg(target_os = "linux")]
            if let Some(mount_point) = current_exe_nosuid_mount() {
                details.push(format!(
                    "Binary is on a nosuid mount ({mount_point}); Linux ignores setcap file capabilities there"
                ));
            }

            DoctorCheck {
                id: "capture_privileges",
                category: "capture",
                title: "Capture privileges",
                status: CheckStatus::Fail,
                summary: "Insufficient privileges for packet capture".to_string(),
                details,
                hints: status.instructions,
            }
        }
        Err(err) => DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Warn,
            summary: format!("Could not verify privileges: {err}"),
            details: Vec::new(),
            hints: Vec::new(),
        },
    }
}

fn check_capture_interface(requested: Option<&str>, privileges_ok: bool) -> DoctorCheck {
    let devices = match pcap::Device::list() {
        Ok(devices) => devices,
        Err(err) => {
            return DoctorCheck {
                id: "capture_interface",
                category: "capture",
                title: "Capture interface",
                status: if privileges_ok {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Warn
                },
                summary: format!("Could not enumerate network interfaces: {err}"),
                details: Vec::new(),
                hints: if privileges_ok {
                    vec![
                        "Verify libpcap/Npcap is healthy and try specifying an interface with -i <name>"
                            .to_string(),
                    ]
                } else {
                    Vec::new()
                },
            };
        }
    };

    let device_count = devices.len();
    let sample_names: Vec<String> = devices.iter().take(6).map(|d| d.name.clone()).collect();
    let mut details = Vec::new();
    if !sample_names.is_empty() {
        let suffix = if device_count > sample_names.len() {
            format!(", … ({device_count} total)")
        } else {
            String::new()
        };
        details.push(format!("Visible: {}{}", sample_names.join(", "), suffix));
    }

    match rustnet_capture::detect_capture_interface(requested) {
        Ok(selected) => {
            let summary = match requested {
                Some(_) => format!("Requested interface '{selected}' is available"),
                None => format!("Auto-selected '{selected}' ({device_count} interfaces visible)"),
            };
            DoctorCheck {
                id: "capture_interface",
                category: "capture",
                title: "Capture interface",
                status: CheckStatus::Ok,
                summary,
                details,
                hints: Vec::new(),
            }
        }
        Err(err) => DoctorCheck {
            id: "capture_interface",
            category: "capture",
            title: "Capture interface",
            status: if requested.is_some() || privileges_ok {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            summary: err.to_string(),
            details,
            hints: vec![
                "Run 'rustnet --list-interfaces' to inspect available interfaces and pass -i <name>"
                    .to_string(),
            ],
        },
    }
}

fn check_process_attribution(opts: &DoctorOptions, privileges_ok: bool) -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let _ = (opts, privileges_ok);
        check_linux_process_attribution()
    }

    #[cfg(target_os = "macos")]
    {
        check_macos_process_attribution(opts, privileges_ok)
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (opts, privileges_ok);
        check_windows_process_attribution()
    }

    #[cfg(target_os = "freebsd")]
    {
        let _ = (opts, privileges_ok);
        check_freebsd_process_attribution()
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )))]
    {
        let _ = (opts, privileges_ok);
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Info,
            summary: "Platform process attribution support is unverified".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        }
    }
}

#[cfg(target_os = "linux")]
fn check_linux_process_attribution() -> DoctorCheck {
    if !cfg!(feature = "ebpf") {
        return DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "Built without eBPF feature; using procfs fallback".to_string(),
            details: vec!["procfs polling works but may miss short-lived connections".to_string()],
            hints: Vec::new(),
        };
    }

    let is_root = network::privileges::effective_uid() == 0;
    let cap_eff = read_linux_cap_eff();
    const CAP_SYS_ADMIN: u64 = 21;
    const CAP_PERFMON: u64 = 38;
    const CAP_BPF: u64 = 39;

    let has_cap = |bit: u64| cap_eff.is_some_and(|v| (v & (1u64 << bit)) != 0);
    let has_bpf = is_root || has_cap(CAP_BPF) || has_cap(CAP_SYS_ADMIN);
    let has_perfmon = is_root || has_cap(CAP_PERFMON) || has_cap(CAP_SYS_ADMIN);
    let has_btf = Path::new("/sys/kernel/btf/vmlinux").exists();

    let mut details = Vec::new();
    let mut hints = Vec::new();

    if has_btf {
        details.push("Kernel BTF: available (/sys/kernel/btf/vmlinux)".to_string());
    } else {
        details.push("Kernel BTF: unavailable (/sys/kernel/btf/vmlinux missing)".to_string());
    }

    if !is_root && (!has_bpf || !has_perfmon) {
        if let Some(mount_point) = current_exe_nosuid_mount() {
            details.push(format!(
                "Binary is on a nosuid mount ({mount_point}); file capabilities are ignored by the kernel"
            ));
            hints.push(
                "Move the rustnet binary to a mount without nosuid (e.g. /usr/local/bin) before running setcap"
                    .to_string(),
            );
        }
    }

    if has_bpf && has_perfmon && has_btf {
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Ok,
            summary: "eBPF prerequisites met (fentry/fexit or kprobe + procfs fallback)"
                .to_string(),
            details,
            hints,
        }
    } else {
        let mut reasons = Vec::new();
        if !has_btf {
            reasons.push("kernel BTF missing");
        }
        if !has_bpf && !has_perfmon {
            reasons.push("missing CAP_BPF and CAP_PERFMON");
        } else if !has_bpf {
            reasons.push("missing CAP_BPF");
        } else if !has_perfmon {
            reasons.push("missing CAP_PERFMON");
        }

        if !has_bpf || !has_perfmon {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "$(which rustnet)".to_string());
            hints.push(format!(
                "Enable eBPF without root: sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' {exe}"
            ));
        }

        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: format!("Will fall back to procfs ({})", reasons.join(", ")),
            details,
            hints,
        }
    }
}

#[cfg(target_os = "macos")]
fn check_macos_process_attribution(opts: &DoctorOptions, privileges_ok: bool) -> DoctorCheck {
    let is_root = network::privileges::effective_uid() == 0;
    let mut details = Vec::new();
    let mut hints = Vec::new();

    if opts.interface.is_some() {
        details.push("PKTAP only runs on the default capture path (not with -i)".to_string());
        return DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "PKTAP disabled by -i; will fall back to lsof".to_string(),
            details,
            hints: vec![
                "Omit -i to allow PKTAP per-packet process attribution when running with sudo"
                    .to_string(),
            ],
        };
    }

    if opts.bpf_filter.is_some() {
        details.push("BPF filters (-f) are incompatible with Apple PKTAP linktype 149".to_string());
        return DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "PKTAP disabled by -f; will fall back to lsof".to_string(),
            details,
            hints: vec![
                "Use RustNet's interactive '/' filter instead of -f to keep PKTAP enabled"
                    .to_string(),
            ],
        };
    }

    if is_root {
        details.push("Root privileges are dropped after PKTAP initialization".to_string());
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Ok,
            summary: "PKTAP ready (per-packet process metadata)".to_string(),
            details,
            hints,
        }
    } else {
        details.push(
            "lsof polling works with /dev/bpf* access, but may miss short-lived processes"
                .to_string(),
        );
        if privileges_ok {
            hints.push(
                "Run with 'sudo rustnet' for PKTAP process attribution (root is dropped after init)"
                    .to_string(),
            );
        }
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "PKTAP requires root; non-root capture falls back to lsof".to_string(),
            details,
            hints,
        }
    }
}

#[cfg(target_os = "windows")]
fn check_windows_process_attribution() -> DoctorCheck {
    if crate::is_admin() {
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Ok,
            summary: "Kernel ETW + IP Helper API available (elevated)".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        }
    } else {
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "IP Helper API fallback (may miss short-lived processes)".to_string(),
            details: vec![
                "Kernel ETW network tracing requires Administrator privileges".to_string(),
            ],
            hints: vec![
                "Run from an elevated Administrator terminal to enable kernel ETW attribution"
                    .to_string(),
            ],
        }
    }
}

#[cfg(target_os = "freebsd")]
fn check_freebsd_process_attribution() -> DoctorCheck {
    let has_sockstat = find_in_path("sockstat").is_some();
    if has_sockstat {
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Ok,
            summary: "sockstat + sysctl process attribution available".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        }
    } else {
        DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "sockstat not found in PATH; process attribution may be unavailable"
                .to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        }
    }
}

fn check_sandbox(opts: &DoctorOptions) -> DoctorCheck {
    if opts.no_sandbox {
        return DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Warn,
            summary: "Disabled by --no-sandbox".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        };
    }

    let mut details = Vec::new();

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    if network::privileges::effective_uid() == 0 {
        if opts.no_uid_drop {
            details.push("Root UID drop disabled by --no-uid-drop".to_string());
        } else if let Some(target) = rustnet_sandbox::privdrop::resolve_drop_target() {
            details.push(format!(
                "Post-init root drop target: uid {} gid {}",
                target.uid, target.gid
            ));
        } else {
            details.push("Post-init root drop target could not be resolved".to_string());
        }
    }

    #[cfg(target_os = "linux")]
    {
        if !cfg!(feature = "landlock") {
            return DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Warn,
                summary: "Built without landlock feature (PR_SET_NO_NEW_PRIVS still applies)"
                    .to_string(),
                details,
                hints: Vec::new(),
            };
        }

        if rustnet_sandbox::is_landlock_available() {
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Ok,
                summary: "Linux Landlock + capability drops available".to_string(),
                details,
                hints: Vec::new(),
            }
        } else {
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Warn,
                summary:
                    "Landlock unavailable on this kernel (requires Linux 5.13+ with Landlock LSM)"
                        .to_string(),
                details,
                hints: Vec::new(),
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if cfg!(feature = "macos-sandbox") {
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Ok,
                summary: "macOS Seatbelt profile + root UID drop available".to_string(),
                details,
                hints: Vec::new(),
            }
        } else {
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Warn,
                summary: "Built without macos-sandbox feature".to_string(),
                details,
                hints: Vec::new(),
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Ok,
            summary: "Windows token privilege reduction + Job Object sandbox available".to_string(),
            details,
            hints: Vec::new(),
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Info,
            summary: "Root UID drop available (full Capsicum sandboxing is planned)".to_string(),
            details,
            hints: Vec::new(),
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )))]
    {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Info,
            summary: "Sandboxing is not implemented on this platform".to_string(),
            details,
            hints: Vec::new(),
        }
    }
}

fn check_config() -> DoctorCheck {
    match config::inspect() {
        config::ConfigInspection::NoPath => DoctorCheck {
            id: "config",
            category: "config",
            title: "Configuration",
            status: CheckStatus::Info,
            summary: "No config directory found in environment (using defaults)".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        },
        config::ConfigInspection::NotFound { path } => DoctorCheck {
            id: "config",
            category: "config",
            title: "Configuration",
            status: CheckStatus::Info,
            summary: "Using built-in defaults (no config.toml)".to_string(),
            details: vec![format!("Optional path: {}", path.display())],
            hints: Vec::new(),
        },
        config::ConfigInspection::Valid { path, config } => {
            let mut details = vec![format!("Path: {}", path.display())];
            if let Some(theme) = config.theme {
                details.push(format!("Theme: {theme}"));
            }
            if let Some(rate_unit) = config.rate_unit {
                details.push(format!("Rate unit: {rate_unit}"));
            }
            DoctorCheck {
                id: "config",
                category: "config",
                title: "Configuration",
                status: CheckStatus::Ok,
                summary: "Loaded valid config.toml".to_string(),
                details,
                hints: Vec::new(),
            }
        }
        config::ConfigInspection::Unreadable { path, error } => DoctorCheck {
            id: "config",
            category: "config",
            title: "Configuration",
            status: CheckStatus::Warn,
            summary: format!("Cannot read config.toml ({error})"),
            details: vec![format!("Path: {}", path.display())],
            hints: vec![format!(
                "Check ownership and permissions on {}",
                path.display()
            )],
        },
        config::ConfigInspection::Invalid { path, error } => DoctorCheck {
            id: "config",
            category: "config",
            title: "Configuration",
            status: CheckStatus::Warn,
            summary: format!("Invalid config.toml ({error})"),
            details: vec![format!("Path: {}", path.display())],
            hints: vec![format!(
                "Fix the TOML syntax error in {} (defaults will be used until fixed)",
                path.display()
            )],
        },
    }
}

fn check_geoip(opts: &DoctorOptions) -> DoctorCheck {
    if opts.no_geoip {
        return DoctorCheck {
            id: "geoip",
            category: "enrichment",
            title: "GeoIP databases",
            status: CheckStatus::Info,
            summary: "Disabled via --no-geoip".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        };
    }

    let mut found = Vec::new();
    let mut missing_explicit = Vec::new();

    let explicit = [
        ("City", opts.geoip_city.as_deref()),
        ("Country", opts.geoip_country.as_deref()),
        ("ASN", opts.geoip_asn.as_deref()),
    ];

    for (label, maybe_path) in explicit {
        if let Some(raw_path) = maybe_path {
            let path = Path::new(raw_path);
            if path.is_file() {
                found.push(format!("{label}: {}", path.display()));
            } else {
                missing_explicit.push(format!("{label} path not found: {}", path.display()));
            }
        }
    }

    let search_paths = network::geoip::GeoIpResolver::get_search_paths();
    let auto_targets = [
        ("City", "GeoLite2-City.mmdb", opts.geoip_city.is_some()),
        (
            "Country",
            "GeoLite2-Country.mmdb",
            opts.geoip_country.is_some(),
        ),
        ("ASN", "GeoLite2-ASN.mmdb", opts.geoip_asn.is_some()),
    ];

    for (label, filename, has_explicit) in auto_targets {
        if has_explicit {
            continue;
        }
        if let Some(path) = find_file_in_dirs(&search_paths, filename) {
            found.push(format!("{label}: {}", path.display()));
        }
    }

    if !missing_explicit.is_empty() {
        let mut details = missing_explicit;
        details.extend(found);
        DoctorCheck {
            id: "geoip",
            category: "enrichment",
            title: "GeoIP databases",
            status: CheckStatus::Warn,
            summary: "One or more configured --geoip-* paths were not found".to_string(),
            details,
            hints: Vec::new(),
        }
    } else if !found.is_empty() {
        DoctorCheck {
            id: "geoip",
            category: "enrichment",
            title: "GeoIP databases",
            status: CheckStatus::Ok,
            summary: format!("{} database(s) available", found.len()),
            details: found,
            hints: Vec::new(),
        }
    } else {
        DoctorCheck {
            id: "geoip",
            category: "enrichment",
            title: "GeoIP databases",
            status: CheckStatus::Info,
            summary: "Not installed (optional; remote IP country/ASN enrichment inactive)"
                .to_string(),
            details: vec![
                "Searched ~/.local/share/rustnet/geoip, /usr/share/GeoIP, /opt/homebrew/share/GeoIP, etc."
                    .to_string(),
            ],
            hints: Vec::new(),
        }
    }
}

#[cfg(feature = "kubernetes")]
fn check_kubernetes(mode: &str) -> DoctorCheck {
    let in_pod = std::env::var_os("KUBERNETES_SERVICE_HOST").is_some();
    let summary = match (mode, in_pod) {
        ("off", _) => "Disabled via --kubernetes off".to_string(),
        ("on", true) => {
            "Enabled (--kubernetes on; Kubernetes pod environment detected)".to_string()
        }
        ("on", false) => "Enabled (--kubernetes on; running outside a Kubernetes pod)".to_string(),
        (_, true) => "Active (--kubernetes auto; Kubernetes pod environment detected)".to_string(),
        (_, false) => "Idle (--kubernetes auto; not running inside a Kubernetes pod)".to_string(),
    };

    DoctorCheck {
        id: "kubernetes",
        category: "enrichment",
        title: "Kubernetes attribution",
        status: CheckStatus::Info,
        summary,
        details: Vec::new(),
        hints: Vec::new(),
    }
}

fn find_file_in_dirs(dirs: &[PathBuf], filename: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(filename))
        .find(|candidate| candidate.is_file())
}

#[cfg(target_os = "freebsd")]
fn find_in_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

#[cfg(target_os = "linux")]
fn is_running_in_container() -> bool {
    if std::fs::metadata("/.dockerenv").is_ok() {
        return true;
    }
    std::fs::read_to_string("/proc/self/cgroup")
        .is_ok_and(|c| c.contains("docker") || c.contains("kubepods") || c.contains("lxc"))
}

#[cfg(target_os = "linux")]
fn read_linux_cap_eff() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_cap_eff_from_status(&status)
}

#[cfg(any(test, target_os = "linux"))]
fn parse_cap_eff_from_status(status: &str) -> Option<u64> {
    status
        .lines()
        .find(|line| line.starts_with("CapEff:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
}

#[cfg(target_os = "linux")]
fn current_exe_nosuid_mount() -> Option<String> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    find_nosuid_mount_for_path(&mountinfo, &exe)
}

#[cfg(any(test, target_os = "linux"))]
fn find_nosuid_mount_for_path(mountinfo: &str, path: &Path) -> Option<String> {
    let mut best_match: Option<(usize, String, bool)> = None;

    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        // mountinfo format: mount_id parent_id major:minor root mount_point mount_options ...
        let mount_point = fields[4].replace("\\040", " ");
        let mount_options = fields[5];
        let mp_path = Path::new(&mount_point);
        if path.starts_with(mp_path) {
            let depth = mount_point.len();
            let is_nosuid = mount_options.split(',').any(|opt| opt == "nosuid");
            if best_match
                .as_ref()
                .is_none_or(|(best_depth, _, _)| depth > *best_depth)
            {
                best_match = Some((depth, mount_point, is_nosuid));
            }
        }
    }

    best_match.and_then(|(_, mount_point, is_nosuid)| is_nosuid.then_some(mount_point))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report(status: CheckStatus) -> DoctorReport {
        DoctorReport::from_checks(vec![
            DoctorCheck {
                id: "environment",
                category: "environment",
                title: "Environment",
                status: CheckStatus::Info,
                summary: "Running as non-root user (euid 1000)".to_string(),
                details: vec!["Binary: /usr/bin/rustnet".to_string()],
                hints: Vec::new(),
            },
            DoctorCheck {
                id: "capture_privileges",
                category: "capture",
                title: "Capture privileges",
                status,
                summary: "Test summary".to_string(),
                details: vec!["Detail line".to_string()],
                hints: vec![
                    "Run with sudo: sudo rustnet".to_string(),
                    "Run with sudo: sudo rustnet".to_string(),
                ],
            },
        ])
    }

    #[test]
    fn report_ready_reflects_presence_of_fail_checks() {
        assert!(sample_report(CheckStatus::Ok).ready);
        assert!(sample_report(CheckStatus::Warn).ready);
        assert!(sample_report(CheckStatus::Info).ready);
        assert!(!sample_report(CheckStatus::Fail).ready);
    }

    #[test]
    fn format_text_deduplicates_hints_and_omits_ansi_when_no_color() {
        let report = sample_report(CheckStatus::Fail);
        let rendered = format_text(&report, false);

        assert!(!rendered.contains("\x1b["));
        assert!(rendered.contains("RustNet Doctor"));
        assert!(rendered.contains("[fail] Capture privileges: Test summary"));
        assert!(rendered.contains("Suggested next steps:"));
        assert_eq!(rendered.matches("Run with sudo: sudo rustnet").count(), 1);
        assert!(rendered.contains("Not ready: 1 blocking check failed."));
    }

    #[test]
    fn format_json_serializes_structured_report() {
        let report = sample_report(CheckStatus::Warn);
        let json = format_json(&report).expect("doctor JSON serialization should succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("doctor JSON output should parse");

        assert_eq!(parsed["ready"], serde_json::Value::Bool(true));
        assert_eq!(parsed["checks"][1]["status"], "warn");
        assert_eq!(parsed["checks"][1]["id"], "capture_privileges");
    }

    #[test]
    fn parse_cap_eff_extracts_hex_capability_mask() {
        let status = "Name:\trustnet\nCapPrm:\t0000000000002000\nCapEff:\t000000c000002000\n";
        let mask = parse_cap_eff_from_status(status).expect("CapEff should parse");
        assert_ne!(mask & (1u64 << 13), 0); // CAP_NET_RAW
        assert_ne!(mask & (1u64 << 38), 0); // CAP_PERFMON
        assert_ne!(mask & (1u64 << 39), 0); // CAP_BPF
    }

    #[test]
    fn find_nosuid_mount_picks_deepest_matching_mount() {
        let mountinfo = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
45 22 8:2 / /home rw,nosuid,nodev,relatime - ext4 /dev/sda2 rw
46 45 8:3 / /home/user/bin rw,relatime - ext4 /dev/sda3 rw
";
        assert_eq!(
            find_nosuid_mount_for_path(mountinfo, Path::new("/home/user/.cargo/bin/rustnet")),
            Some("/home".to_string())
        );
        assert_eq!(
            find_nosuid_mount_for_path(mountinfo, Path::new("/home/user/bin/rustnet")),
            None
        );
        assert_eq!(
            find_nosuid_mount_for_path(mountinfo, Path::new("/usr/bin/rustnet")),
            None
        );
    }
}
