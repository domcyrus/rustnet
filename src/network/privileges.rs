//! Network privilege detection for packet capture.

use anyhow::Result;
#[cfg(target_os = "linux")]
use anyhow::anyhow;
#[cfg(any(
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )),
    target_os = "windows"
))]
use log::warn;
use log::{debug, info};

/// Privilege check result with detailed information
#[derive(Debug, Clone)]
pub struct PrivilegeStatus {
    /// Whether sufficient privileges are available
    pub has_privileges: bool,
    /// Missing capabilities or permissions
    pub missing: Vec<String>,
    /// Platform-specific instructions to gain privileges
    pub instructions: Vec<String>,
}

impl PrivilegeStatus {
    /// Create a status indicating sufficient privileges
    pub fn sufficient() -> Self {
        Self {
            has_privileges: true,
            missing: Vec::new(),
            instructions: Vec::new(),
        }
    }

    /// Create a status indicating insufficient privileges
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd",
        test
    ))]
    pub fn insufficient(missing: Vec<String>, instructions: Vec<String>) -> Self {
        Self {
            has_privileges: false,
            missing,
            instructions,
        }
    }

    /// Get a human-readable error message
    pub fn error_message(&self) -> String {
        if self.has_privileges {
            return String::new();
        }

        let mut msg = String::from("Insufficient privileges for network packet capture.\n\n");

        if !self.missing.is_empty() {
            msg.push_str("Missing:\n");
            for item in &self.missing {
                msg.push_str(&format!("  • {}\n", item));
            }
            msg.push('\n');
        }

        if !self.instructions.is_empty() {
            msg.push_str("How to fix:\n");
            for (i, instruction) in self.instructions.iter().enumerate() {
                msg.push_str(&format!("  {}. {}\n", i + 1, instruction));
            }
        }

        msg
    }
}

/// Check if the current process has sufficient privileges for packet capture
pub fn check_packet_capture_privileges() -> Result<PrivilegeStatus> {
    #[cfg(target_os = "linux")]
    {
        check_linux_privileges()
    }

    #[cfg(target_os = "macos")]
    {
        check_macos_privileges()
    }

    #[cfg(target_os = "windows")]
    {
        check_windows_privileges()
    }

    #[cfg(target_os = "freebsd")]
    {
        check_freebsd_privileges()
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )))]
    {
        warn!("Privilege check not implemented for this platform");
        Ok(PrivilegeStatus::sufficient())
    }
}

/// Linux `CAP_NET_RAW` capability bit (required for read-only packet capture).
#[cfg(any(test, target_os = "linux"))]
pub(crate) const CAP_NET_RAW: u64 = 13;

/// Parse the hexadecimal `CapEff` bitmask from Linux `/proc/self/status` contents.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn parse_cap_eff_from_status(status: &str) -> Option<u64> {
    status
        .lines()
        .find(|line| line.starts_with("CapEff:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|cap_hex| u64::from_str_radix(cap_hex, 16).ok())
}

/// Read the current process's effective Linux capability mask from `/proc/self/status`.
#[cfg(target_os = "linux")]
pub(crate) fn read_linux_cap_eff() -> Result<u64> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| anyhow!("Failed to read /proc/self/status: {}", e))?;
    parse_cap_eff_from_status(&status)
        .ok_or_else(|| anyhow!("Failed to parse effective capabilities"))
}

#[cfg(any(test, target_os = "linux"))]
fn evaluate_linux_privileges(is_root: bool, cap_value: u64, in_container: bool) -> PrivilegeStatus {
    // Always verify CAP_NET_RAW in CapEff, even for UID 0: containers
    // frequently run as root with raw-socket capabilities dropped.
    if (cap_value & (1u64 << CAP_NET_RAW)) != 0 {
        return PrivilegeStatus::sufficient();
    }

    if is_root {
        let missing = vec![
            "CAP_NET_RAW capability (required for packet capture; running as UID 0 without CAP_NET_RAW)"
                .to_string(),
        ];
        let instructions = if in_container {
            vec![
                "If running in Docker/Kubernetes, add capabilities:\n  \
                 --cap-add=NET_RAW --cap-add=BPF --cap-add=PERFMON \
                 --net=host --pid=host"
                    .to_string(),
            ]
        } else {
            vec![
                "Grant CAP_NET_RAW in the process capability set (UID 0 alone is not sufficient when capabilities are dropped)"
                    .to_string(),
            ]
        };
        return PrivilegeStatus::insufficient(missing, instructions);
    }

    let missing = vec!["CAP_NET_RAW capability (required for packet capture)".to_string()];
    let mut instructions = vec![
        "Run with sudo: sudo rustnet".to_string(),
        "Set capabilities (modern Linux 5.8+, with eBPF): sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' $(which rustnet)".to_string(),
        "Set capabilities (packet capture only, no eBPF): sudo setcap 'cap_net_raw+eip' $(which rustnet)".to_string(),
    ];

    if in_container {
        instructions.push(
            "If running in Docker, add these flags:\n  \
             --cap-add=NET_RAW --cap-add=BPF --cap-add=PERFMON \
             --net=host --pid=host"
                .to_string(),
        );
    }

    PrivilegeStatus::insufficient(missing, instructions)
}

#[cfg(target_os = "linux")]
fn check_linux_privileges() -> Result<PrivilegeStatus> {
    let is_root = is_root_user();
    let cap_value = read_linux_cap_eff()?;

    debug!("Current effective capabilities: 0x{:x}", cap_value);

    let status = evaluate_linux_privileges(is_root, cap_value, is_running_in_container());
    if status.has_privileges {
        if is_root {
            info!("Running as root with CAP_NET_RAW - packet capture privileges available");
        } else {
            debug!("CAP_NET_RAW: present");
        }
    } else {
        debug!("CAP_NET_RAW: missing (is_root={})", is_root);
    }

    Ok(status)
}

#[cfg(target_os = "linux")]
pub(crate) fn is_running_in_container() -> bool {
    use std::fs;

    if fs::metadata("/.dockerenv").is_ok() {
        return true;
    }

    if let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup")
        && (cgroup.contains("docker") || cgroup.contains("kubepods") || cgroup.contains("lxc"))
    {
        return true;
    }

    false
}

/// Shared macOS/FreeBSD check: root always suffices; otherwise packet capture
/// requires access to BPF devices, so probe `/dev/bpf0..9` for open access.
/// The platform-specific remediation instructions come from the caller.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn check_bpf_privileges(instructions: Vec<String>) -> Result<PrivilegeStatus> {
    use std::fs;

    if is_root_user() {
        info!("Running as root - all privileges available");
        return Ok(PrivilegeStatus::sufficient());
    }

    debug!("Not running as root, checking BPF device permissions");

    let bpf_devices = (0..10)
        .map(|i| format!("/dev/bpf{}", i))
        .collect::<Vec<_>>();

    let mut can_access_bpf = false;
    for bpf_device in &bpf_devices {
        if fs::metadata(bpf_device).is_ok() {
            debug!("Checking BPF device: {}", bpf_device);

            // Try to actually open it (this is the real test)
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(bpf_device)
                .is_ok()
            {
                can_access_bpf = true;
                debug!("Successfully opened BPF device: {}", bpf_device);
                break;
            }
        }
    }

    if can_access_bpf {
        return Ok(PrivilegeStatus::sufficient());
    }

    let missing = vec!["Access to BPF devices (/dev/bpf*)".to_string()];

    Ok(PrivilegeStatus::insufficient(missing, instructions))
}

#[cfg(target_os = "macos")]
fn check_macos_privileges() -> Result<PrivilegeStatus> {
    let instructions = vec![
        "Run with sudo: sudo rustnet".to_string(),
        "Change BPF device permissions (temporary):\n  \
         sudo chmod o+rw /dev/bpf*"
            .to_string(),
        "Install BPF permission helper (persistent):\n  \
         brew install wireshark && sudo /usr/local/bin/install-bpf"
            .to_string(),
    ];

    check_bpf_privileges(instructions)
}

#[cfg(target_os = "windows")]
fn check_windows_privileges() -> Result<PrivilegeStatus> {
    use pcap::Device;

    debug!("Checking Windows privileges by attempting to list network interfaces");

    // Device enumeration itself fails without sufficient privileges.
    match Device::list() {
        Ok(devices) => {
            info!(
                "Successfully listed {} network devices - privileges sufficient",
                devices.len()
            );
            Ok(PrivilegeStatus::sufficient())
        }
        Err(e) => {
            debug!("Failed to list network devices: {}", e);

            let error_str = e.to_string().to_lowercase();
            if error_str.contains("access")
                || error_str.contains("denied")
                || error_str.contains("permission")
            {
                let missing = vec!["Administrator privileges".to_string()];

                let instructions = vec![
                    "Run as Administrator: Right-click the terminal and select 'Run as Administrator'".to_string(),
                    "If using Npcap: Ensure its packet-capture service is running".to_string(),
                ];

                Ok(PrivilegeStatus::insufficient(missing, instructions))
            } else {
                // Some other error - assume it's not a privilege issue
                warn!(
                    "Network device enumeration failed but error doesn't indicate privilege issue: {}",
                    e
                );
                Ok(PrivilegeStatus::sufficient())
            }
        }
    }
}

#[cfg(target_os = "freebsd")]
fn check_freebsd_privileges() -> Result<PrivilegeStatus> {
    let instructions = vec![
        "Run with sudo: sudo rustnet".to_string(),
        "Add your user to the bpf group:\n  \
         sudo pw groupmod bpf -m $(whoami)\n  \
         Then logout and login again"
            .to_string(),
        "Change BPF device permissions (temporary):\n  \
         sudo chmod o+rw /dev/bpf*"
            .to_string(),
    ];

    check_bpf_privileges(instructions)
}

#[cfg(unix)]
fn is_root_user() -> bool {
    effective_uid() == 0
}

/// Return the effective UID of the current process on Unix systems
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_privilege_status_error_message() {
        let status = PrivilegeStatus::insufficient(
            vec!["CAP_NET_RAW".to_string()],
            vec!["Run with sudo".to_string()],
        );

        let msg = status.error_message();
        assert!(msg.contains("Insufficient privileges"));
        assert!(msg.contains("CAP_NET_RAW"));
        assert!(msg.contains("Run with sudo"));
    }

    #[test]
    fn test_sufficient_privileges() {
        let status = PrivilegeStatus::sufficient();
        assert!(status.has_privileges);
        assert!(status.error_message().is_empty());
    }

    #[test]
    fn linux_uid0_without_cap_net_raw_is_insufficient() {
        let container = evaluate_linux_privileges(true, 0, true);
        assert!(!container.has_privileges);
        assert!(container.missing.iter().any(|m| m.contains("UID 0")));
        assert!(
            container
                .instructions
                .iter()
                .any(|i| i.contains("--cap-add=NET_RAW"))
        );

        let host = evaluate_linux_privileges(true, 0, false);
        assert!(!host.has_privileges);
        assert!(
            host.instructions
                .iter()
                .any(|i| i.contains("UID 0 alone is not sufficient"))
        );
    }

    #[test]
    fn linux_cap_net_raw_allows_capture_for_root_and_non_root() {
        let cap_net_raw = 1u64 << CAP_NET_RAW;
        assert!(evaluate_linux_privileges(true, cap_net_raw, true).has_privileges);
        assert!(evaluate_linux_privileges(false, cap_net_raw, false).has_privileges);

        let non_root_missing = evaluate_linux_privileges(false, 0, false);
        assert!(!non_root_missing.has_privileges);
        assert!(
            non_root_missing
                .instructions
                .iter()
                .any(|i| i.contains("sudo setcap"))
        );
    }

    #[test]
    fn parse_cap_eff_handles_valid_and_missing_lines() {
        let status = "Name:\trustnet\nCapEff:\t0000000000002000\n";
        assert_eq!(parse_cap_eff_from_status(status), Some(1u64 << CAP_NET_RAW));
        assert_eq!(parse_cap_eff_from_status("Name:\trustnet\n"), None);
    }
}
