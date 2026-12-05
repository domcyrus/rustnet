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
#[cfg(any(test, target_os = "linux"))]
use std::path::Path;
#[cfg(target_os = "freebsd")]
use std::path::PathBuf;

#[cfg(any(test, target_os = "linux"))]
const CAP_SETGID: u64 = 6;
#[cfg(any(test, target_os = "linux"))]
const CAP_SETUID: u64 = 7;
#[cfg(any(test, target_os = "linux"))]
const CAP_NET_RAW: u64 = 13;
#[cfg(any(test, target_os = "linux"))]
const CAP_SYS_ADMIN: u64 = 21;
#[cfg(any(test, target_os = "linux"))]
const CAP_PERFMON: u64 = 38;
#[cfg(any(test, target_os = "linux"))]
const CAP_BPF: u64 = 39;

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
    pub sandbox_strict: bool,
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
    Unverified,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Info => "info",
            Self::Unverified => "unverified",
        }
    }

    fn ansi_code(self) -> &'static str {
        match self {
            Self::Ok => "\x1b[32m",
            Self::Warn | Self::Unverified => "\x1b[33m",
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
        let ready = !checks
            .iter()
            .any(|c| matches!(c.status, CheckStatus::Fail | CheckStatus::Unverified));
        Self {
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            features: compiled_features(),
            ready,
            checks,
        }
    }

    /// Distinguish a known blocker from access that a read-only check cannot verify.
    pub fn exit_code(&self) -> i32 {
        if self.ready {
            0
        } else if self.checks.iter().any(|c| c.status == CheckStatus::Fail) {
            1
        } else {
            2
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
        if matches!(
            check.status,
            CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Unverified
        ) {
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
    } else if fail_count == 0 {
        let _ = writeln!(
            out,
            "Capture access unverified. Start a capture on the selected adapter to confirm access."
        );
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

#[cfg(any(test, target_os = "linux"))]
fn cap_is_set(mask: u64, bit: u64) -> bool {
    (mask & (1u64 << bit)) != 0
}

#[cfg(any(test, target_os = "linux"))]
fn evaluate_linux_capture_privileges(
    is_root: bool,
    cap_eff: Option<u64>,
    in_container: bool,
    nosuid_mount: Option<&str>,
    exe_hint: &str,
) -> DoctorCheck {
    let Some(mask) = cap_eff else {
        return DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Warn,
            summary: "Could not read effective capabilities from /proc/self/status".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        };
    };

    if cap_is_set(mask, CAP_NET_RAW) {
        let summary = if is_root {
            "Packet capture allowed (root with CAP_NET_RAW)".to_string()
        } else {
            "Packet capture allowed (CAP_NET_RAW present)".to_string()
        };
        return DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Ok,
            summary,
            details: Vec::new(),
            hints: Vec::new(),
        };
    }

    let mut details = vec!["CAP_NET_RAW capability (required for packet capture)".to_string()];
    let mut hints = Vec::new();

    if is_root {
        if in_container {
            hints.push(
                "If running in Docker/Kubernetes, add capabilities:\n  \
                 --cap-add=NET_RAW --cap-add=BPF --cap-add=PERFMON --net=host --pid=host"
                    .to_string(),
            );
        } else {
            hints.push(
                "Grant CAP_NET_RAW in the process capability set (UID 0 alone is not sufficient when capabilities are dropped)"
                    .to_string(),
            );
        }
        DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Fail,
            summary:
                "Running as root (euid 0), but CAP_NET_RAW is missing from effective capabilities"
                    .to_string(),
            details,
            hints,
        }
    } else {
        if let Some(mount_point) = nosuid_mount {
            details.push(format!(
                "Binary is on a nosuid mount ({mount_point}); Linux ignores setcap file capabilities there"
            ));
        }
        hints.push("Run with sudo: sudo rustnet".to_string());
        hints.push(format!(
            "Set capabilities (modern Linux 5.8+, with eBPF): sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' {exe_hint}"
        ));
        hints.push(format!(
            "Set capabilities (packet capture only, no eBPF): sudo setcap 'cap_net_raw+eip' {exe_hint}"
        ));
        if in_container {
            hints.push(
                "If running in Docker, add these flags:\n  \
                 --cap-add=NET_RAW --cap-add=BPF --cap-add=PERFMON --net=host --pid=host"
                    .to_string(),
            );
        }
        DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Fail,
            summary: "Insufficient privileges for packet capture".to_string(),
            details,
            hints,
        }
    }
}

fn check_capture_privileges() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let is_root = network::privileges::effective_uid() == 0;
        let cap_eff = read_linux_cap_eff();
        let in_container = is_running_in_container();
        let nosuid_mount = if is_root {
            None
        } else {
            current_exe_nosuid_mount()
        };
        let exe_hint = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "$(which rustnet)".to_string());
        evaluate_linux_capture_privileges(
            is_root,
            cap_eff,
            in_container,
            nosuid_mount.as_deref(),
            &exe_hint,
        )
    }

    #[cfg(windows)]
    {
        // Interface enumeration is checked separately. Even a visible Npcap
        // adapter can reject this token when the live capture handle is opened.
        DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Unverified,
            summary: "Npcap verifies capture access when the adapter is opened".to_string(),
            details: Vec::new(),
            hints: Vec::new(),
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    match network::privileges::check_packet_capture_privileges() {
        Ok(status) if status.has_privileges => {
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            let summary = if network::privileges::effective_uid() == 0 {
                "Packet capture allowed (root)".to_string()
            } else {
                "Packet capture allowed (readable /dev/bpf* device found)".to_string()
            };

            #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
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
        Ok(status) => DoctorCheck {
            id: "capture_privileges",
            category: "capture",
            title: "Capture privileges",
            status: CheckStatus::Fail,
            summary: "Insufficient privileges for packet capture".to_string(),
            details: status.missing,
            hints: status.instructions,
        },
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

#[cfg(any(test, target_os = "linux"))]
struct LinuxAttributionInput<'a> {
    ebpf_compiled: bool,
    is_root: bool,
    cap_eff: Option<u64>,
    has_btf: bool,
    in_container: bool,
    nosuid_mount: Option<&'a str>,
    exe_hint: &'a str,
}

#[cfg(any(test, target_os = "linux"))]
fn evaluate_linux_process_attribution(input: &LinuxAttributionInput<'_>) -> DoctorCheck {
    if !input.ebpf_compiled {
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

    let mut details = Vec::new();
    let mut hints = Vec::new();

    if input.has_btf {
        details.push("Kernel BTF: available (/sys/kernel/btf/vmlinux)".to_string());
    } else {
        details.push("Kernel BTF: unavailable (/sys/kernel/btf/vmlinux missing)".to_string());
    }

    let Some(mask) = input.cap_eff else {
        return DoctorCheck {
            id: "process_attribution",
            category: "attribution",
            title: "Process attribution",
            status: CheckStatus::Warn,
            summary: "Could not read effective capabilities; eBPF availability unknown".to_string(),
            details,
            hints,
        };
    };

    // Always inspect CapEff directly, even for UID 0 (containers frequently
    // run as uid 0 without CAP_BPF / CAP_PERFMON).
    let has_bpf = cap_is_set(mask, CAP_BPF) || cap_is_set(mask, CAP_SYS_ADMIN);
    let has_perfmon = cap_is_set(mask, CAP_PERFMON) || cap_is_set(mask, CAP_SYS_ADMIN);

    if !input.is_root
        && (!has_bpf || !has_perfmon)
        && let Some(mount_point) = input.nosuid_mount
    {
        details.push(format!(
            "Binary is on a nosuid mount ({mount_point}); file capabilities are ignored by the kernel"
        ));
        hints.push(
            "Move the rustnet binary to a mount without nosuid (e.g. /usr/local/bin) before running setcap"
                .to_string(),
        );
    }

    if has_bpf && has_perfmon && input.has_btf {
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
        if !input.has_btf {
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
            if input.is_root {
                if input.in_container {
                    hints.push(
                        "Enable eBPF in containers by adding --cap-add=BPF --cap-add=PERFMON"
                            .to_string(),
                    );
                } else {
                    hints.push(
                        "Grant CAP_BPF and CAP_PERFMON to enable eBPF process attribution"
                            .to_string(),
                    );
                }
            } else {
                hints.push(format!(
                    "Enable eBPF without root: sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' {}",
                    input.exe_hint
                ));
            }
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

#[cfg(target_os = "linux")]
fn check_linux_process_attribution() -> DoctorCheck {
    let is_root = network::privileges::effective_uid() == 0;
    let cap_eff = read_linux_cap_eff();
    let has_btf = Path::new("/sys/kernel/btf/vmlinux").exists();
    let in_container = is_running_in_container();
    let nosuid_mount = if is_root {
        None
    } else {
        current_exe_nosuid_mount()
    };
    let exe_hint = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "$(which rustnet)".to_string());

    evaluate_linux_process_attribution(&LinuxAttributionInput {
        ebpf_compiled: cfg!(feature = "ebpf"),
        is_root,
        cap_eff,
        has_btf,
        in_container,
        nosuid_mount: nosuid_mount.as_deref(),
        exe_hint: &exe_hint,
    })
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
        if opts.no_sandbox {
            details.push(
                "Root privileges retained because --no-sandbox disables post-init UID drop"
                    .to_string(),
            );
        } else if opts.no_uid_drop {
            details.push("Root privileges retained because --no-uid-drop is set".to_string());
        } else {
            details.push("Root privileges are dropped after PKTAP initialization".to_string());
        }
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

#[cfg(any(test, target_os = "linux"))]
struct LinuxSandboxInput {
    no_sandbox: bool,
    sandbox_strict: bool,
    no_uid_drop: bool,
    landlock_compiled: bool,
    landlock_abi: Option<u8>,
    is_root: bool,
    cap_eff: Option<u64>,
    drop_target: Option<(u32, u32)>,
}

#[cfg(any(test, target_os = "linux"))]
fn evaluate_linux_sandbox(input: &LinuxSandboxInput) -> DoctorCheck {
    if input.no_sandbox {
        let mut details = Vec::new();
        if input.is_root {
            details.push("Root UID drop is skipped when --no-sandbox is set".to_string());
        }
        return DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Warn,
            summary: "Disabled by --no-sandbox (PR_SET_NO_NEW_PRIVS still applies)".to_string(),
            details,
            hints: Vec::new(),
        };
    }

    let mut details = Vec::new();
    let mut hints = Vec::new();

    if input.is_root {
        if input.no_uid_drop {
            details
                .push("Root UID drop disabled by --no-uid-drop (process stays uid 0)".to_string());
        } else {
            let Some((uid, gid)) = input.drop_target else {
                return DoctorCheck {
                    id: "sandbox",
                    category: "security",
                    title: "Sandboxing",
                    status: CheckStatus::Fail,
                    summary: "Post-init root UID/GID drop target could not be resolved".to_string(),
                    details,
                    hints: vec![
                        "Pass --no-uid-drop only if retaining root is explicitly required"
                            .to_string(),
                    ],
                };
            };

            if let Some(mask) = input.cap_eff {
                let has_setuid = cap_is_set(mask, CAP_SETUID);
                let has_setgid = cap_is_set(mask, CAP_SETGID);
                if !has_setuid || !has_setgid {
                    let missing = match (has_setuid, has_setgid) {
                        (false, false) => "CAP_SETUID and CAP_SETGID",
                        (false, true) => "CAP_SETUID",
                        (true, false) => "CAP_SETGID",
                        (true, true) => unreachable!(),
                    };
                    details.push(format!(
                        "Resolved drop target uid {uid} gid {gid}, but effective capabilities lack {missing}"
                    ));
                    return DoctorCheck {
                        id: "sandbox",
                        category: "security",
                        title: "Sandboxing",
                        status: CheckStatus::Fail,
                        summary: format!(
                            "Post-init root UID/GID drop will fail ({missing} missing)"
                        ),
                        details,
                        hints: vec![
                            "Grant CAP_SETUID and CAP_SETGID, or run with --no-uid-drop to keep uid 0"
                                .to_string(),
                        ],
                    };
                }
            }

            details.push(format!("Post-init root drop target: uid {uid} gid {gid}"));
        }
    }

    if !input.landlock_compiled {
        let status = if input.sandbox_strict {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        };
        let summary = if input.sandbox_strict {
            "Strict sandbox requested, but RustNet was built without Landlock support".to_string()
        } else {
            "Built without landlock feature (PR_SET_NO_NEW_PRIVS still applies)".to_string()
        };
        return DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status,
            summary,
            details,
            hints,
        };
    }

    match input.landlock_abi {
        None => {
            let status = if input.sandbox_strict {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            let summary = if input.sandbox_strict {
                "Strict sandbox requires Landlock ABI v6+, but Landlock is unavailable on this kernel"
                    .to_string()
            } else {
                "Landlock unavailable on this kernel (requires Linux 5.13+ with Landlock LSM)"
                    .to_string()
            };
            if input.sandbox_strict {
                hints.push(
                    "Omit --sandbox-strict for best-effort sandboxing, or enable Landlock on Linux 6.12+"
                        .to_string(),
                );
            }
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status,
                summary,
                details,
                hints,
            }
        }
        Some(abi) if abi < 6 => {
            let scope_note = if abi < 4 {
                format!(
                    "Landlock ABI v{abi} supports filesystem rules only (TCP network requires ABI v4+, scope requires ABI v6+)"
                )
            } else {
                format!(
                    "Landlock ABI v{abi} supports filesystem + TCP network rules (scope restrictions require ABI v6+ / Linux 6.12+)"
                )
            };
            details.push(scope_note);

            if input.sandbox_strict {
                hints.push(
                    "Omit --sandbox-strict for partial Landlock enforcement, or run on Linux 6.12+ (Landlock ABI v6+)"
                        .to_string(),
                );
                DoctorCheck {
                    id: "sandbox",
                    category: "security",
                    title: "Sandboxing",
                    status: CheckStatus::Fail,
                    summary: format!(
                        "Strict sandbox requires full Landlock ABI v6+ enforcement (kernel supports ABI v{abi})"
                    ),
                    details,
                    hints,
                }
            } else {
                DoctorCheck {
                    id: "sandbox",
                    category: "security",
                    title: "Sandboxing",
                    status: CheckStatus::Warn,
                    summary: format!(
                        "Partial Linux Landlock enforcement available (ABI v{abi}; full strict policy needs ABI v6+)"
                    ),
                    details,
                    hints,
                }
            }
        }
        Some(abi) => {
            if input.is_root && input.no_uid_drop {
                DoctorCheck {
                    id: "sandbox",
                    category: "security",
                    title: "Sandboxing",
                    status: CheckStatus::Warn,
                    summary: format!(
                        "Linux Landlock ABI v{abi} (filesystem, TCP network, and scope) + capability drops available; root UID drop disabled (--no-uid-drop)"
                    ),
                    details,
                    hints,
                }
            } else {
                DoctorCheck {
                    id: "sandbox",
                    category: "security",
                    title: "Sandboxing",
                    status: CheckStatus::Ok,
                    summary: format!(
                        "Linux Landlock ABI v{abi} (filesystem, TCP network, and scope) + capability drops available"
                    ),
                    details,
                    hints,
                }
            }
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
struct MacosSandboxInput {
    no_sandbox: bool,
    sandbox_strict: bool,
    no_uid_drop: bool,
    seatbelt_compiled: bool,
    is_root: bool,
    drop_target: Option<(u32, u32)>,
}

#[cfg(any(test, target_os = "macos"))]
fn evaluate_macos_sandbox(input: &MacosSandboxInput) -> DoctorCheck {
    if input.no_sandbox {
        let mut details = Vec::new();
        if input.is_root {
            details.push("Root UID drop is skipped when --no-sandbox is set".to_string());
        }
        return DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Warn,
            summary: "Disabled by --no-sandbox".to_string(),
            details,
            hints: Vec::new(),
        };
    }

    let mut details = Vec::new();
    if input.is_root {
        if input.no_uid_drop {
            details
                .push("Root UID drop disabled by --no-uid-drop (process stays uid 0)".to_string());
        } else if let Some((uid, gid)) = input.drop_target {
            details.push(format!("Post-init root drop target: uid {uid} gid {gid}"));
        } else {
            return DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Fail,
                summary: "Post-init root UID/GID drop target could not be resolved".to_string(),
                details,
                hints: Vec::new(),
            };
        }
    }

    if !input.seatbelt_compiled {
        let status = if input.sandbox_strict {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        };
        let summary = if input.sandbox_strict {
            "Strict sandbox requested, but RustNet was built without macOS Seatbelt support"
                .to_string()
        } else {
            "Built without macos-sandbox feature".to_string()
        };
        return DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status,
            summary,
            details,
            hints: Vec::new(),
        };
    }

    if input.is_root && input.no_uid_drop {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Warn,
            summary: "macOS Seatbelt profile available; root UID drop disabled (--no-uid-drop)"
                .to_string(),
            details,
            hints: Vec::new(),
        }
    } else if input.is_root {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Ok,
            summary: "macOS Seatbelt profile + post-init root UID drop available".to_string(),
            details,
            hints: Vec::new(),
        }
    } else {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Ok,
            summary: "macOS Seatbelt profile available (running as non-root)".to_string(),
            details,
            hints: Vec::new(),
        }
    }
}

#[cfg(any(test, target_os = "windows"))]
fn evaluate_windows_sandbox(no_sandbox: bool) -> DoctorCheck {
    if no_sandbox {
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

    DoctorCheck {
        id: "sandbox",
        category: "security",
        title: "Sandboxing",
        status: CheckStatus::Ok,
        summary: "Windows token privilege removal + Job Object child-process restriction available"
            .to_string(),
        details: vec![
            "Note: Windows sandboxing does not restrict filesystem/network ACLs or drop Administrator group membership"
                .to_string(),
        ],
        hints: Vec::new(),
    }
}

#[cfg(any(test, target_os = "freebsd"))]
fn evaluate_freebsd_sandbox(
    no_sandbox: bool,
    sandbox_strict: bool,
    no_uid_drop: bool,
    is_root: bool,
    drop_target: Option<(u32, u32)>,
) -> DoctorCheck {
    if no_sandbox {
        let mut details = Vec::new();
        if is_root {
            details.push("Root UID drop is skipped when --no-sandbox is set".to_string());
        }
        return DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Warn,
            summary: "Disabled by --no-sandbox".to_string(),
            details,
            hints: Vec::new(),
        };
    }

    let mut details = Vec::new();
    if sandbox_strict {
        details.push(
            "FreeBSD currently enforces post-init root UID drop only (Capsicum is planned)"
                .to_string(),
        );
    }

    if is_root {
        if no_uid_drop {
            details
                .push("Root UID drop disabled by --no-uid-drop (process stays uid 0)".to_string());
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Warn,
                summary:
                    "No FreeBSD sandbox yet (Capsicum planned); root UID drop disabled (--no-uid-drop)"
                        .to_string(),
                details,
                hints: Vec::new(),
            }
        } else if let Some((uid, gid)) = drop_target {
            details.push(format!("Post-init root drop target: uid {uid} gid {gid}"));
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Info,
                summary: "Post-init root UID drop available (full Capsicum sandboxing is planned)"
                    .to_string(),
                details,
                hints: Vec::new(),
            }
        } else {
            DoctorCheck {
                id: "sandbox",
                category: "security",
                title: "Sandboxing",
                status: CheckStatus::Fail,
                summary: "Post-init root UID/GID drop target could not be resolved".to_string(),
                details,
                hints: Vec::new(),
            }
        }
    } else {
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Info,
            summary: "No FreeBSD sandbox yet (Capsicum planned; running as non-root)".to_string(),
            details,
            hints: Vec::new(),
        }
    }
}

fn check_sandbox(opts: &DoctorOptions) -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let is_root = network::privileges::effective_uid() == 0;
        let drop_target = if is_root && !opts.no_uid_drop {
            rustnet_sandbox::privdrop::resolve_drop_target().map(|t| (t.uid, t.gid))
        } else {
            None
        };
        let landlock_abi = if opts.no_sandbox {
            None
        } else {
            rustnet_sandbox::probe_landlock_abi()
        };
        evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: opts.no_sandbox,
            sandbox_strict: opts.sandbox_strict,
            no_uid_drop: opts.no_uid_drop,
            landlock_compiled: cfg!(feature = "landlock"),
            landlock_abi,
            is_root,
            cap_eff: read_linux_cap_eff(),
            drop_target,
        })
    }

    #[cfg(target_os = "macos")]
    {
        let is_root = network::privileges::effective_uid() == 0;
        let drop_target = if is_root && !opts.no_uid_drop {
            rustnet_sandbox::privdrop::resolve_drop_target().map(|t| (t.uid, t.gid))
        } else {
            None
        };
        evaluate_macos_sandbox(&MacosSandboxInput {
            no_sandbox: opts.no_sandbox,
            sandbox_strict: opts.sandbox_strict,
            no_uid_drop: opts.no_uid_drop,
            seatbelt_compiled: cfg!(feature = "macos-sandbox"),
            is_root,
            drop_target,
        })
    }

    #[cfg(target_os = "windows")]
    {
        evaluate_windows_sandbox(opts.no_sandbox)
    }

    #[cfg(target_os = "freebsd")]
    {
        let is_root = network::privileges::effective_uid() == 0;
        let drop_target = if is_root && !opts.no_uid_drop {
            rustnet_sandbox::privdrop::resolve_drop_target().map(|t| (t.uid, t.gid))
        } else {
            None
        };
        evaluate_freebsd_sandbox(
            opts.no_sandbox,
            opts.sandbox_strict,
            opts.no_uid_drop,
            is_root,
            drop_target,
        )
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )))]
    {
        let _ = opts;
        DoctorCheck {
            id: "sandbox",
            category: "security",
            title: "Sandboxing",
            status: CheckStatus::Info,
            summary: "Sandboxing is not implemented on this platform".to_string(),
            details: Vec::new(),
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

    use network::geoip::{GeoIpConfig, GeoIpResolver};

    let config = GeoIpConfig::from_paths(
        opts.geoip_country.as_deref(),
        opts.geoip_asn.as_deref(),
        opts.geoip_city.as_deref(),
    );
    let mut details = Vec::new();
    let mut invalid = false;
    for (label, path) in [
        ("City", config.city_db_path),
        ("Country", config.country_db_path),
        ("ASN", config.asn_db_path),
    ] {
        if let Some(path) = path {
            match GeoIpResolver::validate_database(&path) {
                Ok(()) => details.push(format!("{label}: {}", path.display())),
                Err(err) => {
                    invalid = true;
                    details.push(format!("{label}: {} ({err})", path.display()));
                }
            }
        }
    }
    let (status, summary) = if invalid {
        (
            CheckStatus::Warn,
            "One or more GeoIP databases could not be opened".to_string(),
        )
    } else if details.is_empty() {
        details.extend(
            GeoIpResolver::get_search_paths()
                .iter()
                .map(|dir| format!("Searched {}", dir.display())),
        );
        (
            CheckStatus::Info,
            "No GeoIP databases found (optional)".to_string(),
        )
    } else {
        (
            CheckStatus::Ok,
            format!("{} database(s) available", details.len()),
        )
    };
    DoctorCheck {
        id: "geoip",
        category: "enrichment",
        title: "GeoIP databases",
        status,
        summary,
        details,
        hints: Vec::new(),
    }
}

#[cfg(feature = "kubernetes")]
fn check_kubernetes(mode: &str) -> DoctorCheck {
    let in_pod = network::kubernetes::running_in_pod();
    let summary = match (mode, in_pod) {
        ("off", _) => "Disabled via --kubernetes off".to_string(),
        _ if !cfg!(target_os = "linux") => {
            "Kubernetes process attribution requires Linux".to_string()
        }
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

    #[cfg(windows)]
    #[test]
    fn windows_capture_access_stays_unverified_until_a_live_open() {
        let capture = check_capture_privileges();
        assert_eq!(capture.status, CheckStatus::Unverified);
        let report = DoctorReport::from_checks(vec![capture.clone()]);
        assert!(!report.ready);
        assert_eq!(report.exit_code(), 2);
        assert!(format_text(&report, false).contains("Capture access unverified"));
        let blocked =
            DoctorReport::from_checks(vec![capture, check_windows_npcap(Some("missing DLL"))]);
        assert_eq!(blocked.exit_code(), 1);
        assert!(format_text(&blocked, false).contains("1 blocking check failed"));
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
        assert!(cap_is_set(mask, CAP_NET_RAW));
        assert!(cap_is_set(mask, CAP_PERFMON));
        assert!(cap_is_set(mask, CAP_BPF));
    }

    #[test]
    fn linux_uid0_without_cap_net_raw_fails_capture_readiness() {
        let check =
            evaluate_linux_capture_privileges(true, Some(0), true, None, "/usr/bin/rustnet");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.summary.contains("CAP_NET_RAW"));
        assert!(!DoctorReport::from_checks(vec![check]).ready);
    }

    #[test]
    fn linux_uid0_with_cap_net_raw_passes_capture_but_warns_without_bpf_caps() {
        let mask = 1u64 << CAP_NET_RAW;
        let capture =
            evaluate_linux_capture_privileges(true, Some(mask), true, None, "/usr/bin/rustnet");
        assert_eq!(capture.status, CheckStatus::Ok);

        let attribution = evaluate_linux_process_attribution(&LinuxAttributionInput {
            ebpf_compiled: true,
            is_root: true,
            cap_eff: Some(mask),
            has_btf: true,
            in_container: true,
            nosuid_mount: None,
            exe_hint: "/usr/bin/rustnet",
        });
        assert_eq!(attribution.status, CheckStatus::Warn);
        assert!(attribution.summary.contains("CAP_BPF"));
        assert!(DoctorReport::from_checks(vec![capture, attribution]).ready);
    }

    #[test]
    fn linux_sandbox_fails_when_uid0_cannot_drop_root() {
        let cap_without_setuid = 1u64 << CAP_NET_RAW;
        let check = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: false,
            no_uid_drop: false,
            landlock_compiled: true,
            landlock_abi: Some(6),
            is_root: true,
            cap_eff: Some(cap_without_setuid),
            drop_target: Some((1000, 1000)),
        });
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.summary.contains("CAP_SETUID"));
        assert!(!DoctorReport::from_checks(vec![check]).ready);
    }

    #[test]
    fn linux_sandbox_honors_strict_mode_and_landlock_abi() {
        let drop_caps = (1u64 << CAP_SETUID) | (1u64 << CAP_SETGID);

        // Missing Landlock: Warn in best-effort, Fail in strict mode.
        let best_effort_missing = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: false,
            no_uid_drop: false,
            landlock_compiled: true,
            landlock_abi: None,
            is_root: false,
            cap_eff: Some(0),
            drop_target: None,
        });
        assert_eq!(best_effort_missing.status, CheckStatus::Warn);

        let strict_missing = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: true,
            no_uid_drop: false,
            landlock_compiled: true,
            landlock_abi: None,
            is_root: false,
            cap_eff: Some(0),
            drop_target: None,
        });
        assert_eq!(strict_missing.status, CheckStatus::Fail);
        assert!(!DoctorReport::from_checks(vec![strict_missing]).ready);

        // Partial Landlock (ABI v4: no scope v6): Warn in best-effort, Fail in strict mode.
        let best_effort_partial = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: false,
            no_uid_drop: false,
            landlock_compiled: true,
            landlock_abi: Some(4),
            is_root: false,
            cap_eff: Some(0),
            drop_target: None,
        });
        assert_eq!(best_effort_partial.status, CheckStatus::Warn);

        let strict_partial = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: true,
            no_uid_drop: false,
            landlock_compiled: true,
            landlock_abi: Some(4),
            is_root: false,
            cap_eff: Some(0),
            drop_target: None,
        });
        assert_eq!(strict_partial.status, CheckStatus::Fail);
        assert!(!DoctorReport::from_checks(vec![strict_partial]).ready);

        // Full Landlock (ABI v6) + drop caps: Ok in strict mode.
        let strict_full = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: true,
            no_uid_drop: false,
            landlock_compiled: true,
            landlock_abi: Some(6),
            is_root: true,
            cap_eff: Some(drop_caps),
            drop_target: Some((1000, 1000)),
        });
        assert_eq!(strict_full.status, CheckStatus::Ok);
        assert!(DoctorReport::from_checks(vec![strict_full]).ready);

        // --no-uid-drop as root must warn rather than claim root drop.
        let no_uid_drop = evaluate_linux_sandbox(&LinuxSandboxInput {
            no_sandbox: false,
            sandbox_strict: false,
            no_uid_drop: true,
            landlock_compiled: true,
            landlock_abi: Some(6),
            is_root: true,
            cap_eff: Some(0),
            drop_target: None,
        });
        assert_eq!(no_uid_drop.status, CheckStatus::Warn);
        assert!(no_uid_drop.summary.contains("--no-uid-drop"));
    }

    #[test]
    fn macos_sandbox_honors_strict_mode_and_does_not_overstate_uid_drop() {
        let strict_missing = evaluate_macos_sandbox(&MacosSandboxInput {
            no_sandbox: false,
            sandbox_strict: true,
            no_uid_drop: false,
            seatbelt_compiled: false,
            is_root: false,
            drop_target: None,
        });
        assert_eq!(strict_missing.status, CheckStatus::Fail);

        let non_root = evaluate_macos_sandbox(&MacosSandboxInput {
            no_sandbox: false,
            sandbox_strict: true,
            no_uid_drop: false,
            seatbelt_compiled: true,
            is_root: false,
            drop_target: None,
        });
        assert_eq!(non_root.status, CheckStatus::Ok);
        assert!(!non_root.summary.contains("root UID drop"));

        let root_no_drop = evaluate_macos_sandbox(&MacosSandboxInput {
            no_sandbox: false,
            sandbox_strict: false,
            no_uid_drop: true,
            seatbelt_compiled: true,
            is_root: true,
            drop_target: None,
        });
        assert_eq!(root_no_drop.status, CheckStatus::Warn);
        assert!(root_no_drop.summary.contains("--no-uid-drop"));
    }

    #[test]
    fn windows_and_freebsd_sandbox_report_limitations_accurately() {
        let win_default = evaluate_windows_sandbox(false);
        assert_eq!(win_default.status, CheckStatus::Ok);
        assert!(
            win_default
                .details
                .iter()
                .any(|d| d.contains("does not restrict filesystem/network"))
        );
        assert_eq!(evaluate_windows_sandbox(true).status, CheckStatus::Warn);

        let fbsd_root_drop = evaluate_freebsd_sandbox(false, true, false, true, Some((1000, 1000)));
        assert_eq!(fbsd_root_drop.status, CheckStatus::Info);
        assert!(
            fbsd_root_drop
                .details
                .iter()
                .any(|d| d.contains("Capsicum is planned"))
        );

        let fbsd_root_no_drop = evaluate_freebsd_sandbox(false, false, true, true, None);
        assert_eq!(fbsd_root_no_drop.status, CheckStatus::Warn);
        assert!(fbsd_root_no_drop.summary.contains("--no-uid-drop"));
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
