use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::net::{IpAddr, SocketAddr};

use anyhow::{Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::Action;
use crate::input::{Flow, Process, Security};

const LIMITS: &str = "Unauthenticated, partial evidence. Verify the host, executable and scope before import. Null container or Kubernetes metadata cannot exclude workloads. Kubernetes detection is optional. A rule affects every matching connection regardless of TLS, SSH or PQC, including other users of a shared executable or CDN IP. Review defaults and existing priority rules. SNI is not a firewall hostname.";

#[derive(Serialize)]
pub struct Report {
    limitations: &'static str,
    pub gaps: bool,
    pub missing_security: bool,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Serialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Conditions {
    pub executable: Option<String>,
    pub ip: IpAddr,
    pub port: u16,
    pub protocol: String,
}

#[derive(Serialize)]
pub struct Entry {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    pub conditions: Conditions,
    attribution: BTreeSet<String>,
    #[serde(serialize_with = "serialize_restrictions", rename = "report_only")]
    restrictions: BTreeSet<&'static str>,
    includes_historic: bool,
    #[serde(skip)]
    outbound: bool,
    pub first_seen: String,
    last_seen: String,
    findings: BTreeSet<String>,
    cryptography: BTreeSet<String>,
    remediation: BTreeSet<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

fn serialize_restrictions<S: serde::Serializer>(
    reasons: &BTreeSet<&str>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if reasons.is_empty() {
        serializer.serialize_none()
    } else {
        serializer.serialize_str(&reasons.iter().copied().collect::<Vec<_>>().join(", "))
    }
}

fn restrict(reasons: &mut BTreeSet<&'static str>, flow: &Flow, p: &Process) {
    let r = &flow.remote;
    if flow.container || flow.kubernetes {
        reasons.insert("container or Kubernetes scope");
    }
    if flow.ambiguous {
        reasons.insert("changed identity or direction");
    }
    if r.port == 0
        || flow.local.ip.is_ipv4() != r.ip.is_ipv4()
        || r.address_kind != "unicast"
        || r.ip.is_unspecified()
        || r.ip.is_multicast()
        || matches!(r.ip, IpAddr::V4(ip) if ip.is_broadcast())
        || matches!(r.ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() || ip.is_unicast_link_local())
    {
        reasons.insert("ambiguous destination");
    }
    if !matches!(
        p.attribution_match.as_deref(),
        Some("exact-tuple" | "procfs-exact" | "startup-snapshot")
    ) {
        reasons.insert("missing or inexact attribution");
    }
    let path = p.executable.as_deref().unwrap_or("");
    if !path.starts_with('/')
        || path.contains(['\u{fffd}', '…'])
        || path.ends_with(" (deleted)")
        || path.ends_with("...")
        || path.chars().any(char::is_control)
        || path[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        reasons.insert("missing, deleted, truncated or ambiguous executable");
    }
}

impl Entry {
    pub fn rule_name(&self, action: Action) -> String {
        let basename = self
            .conditions
            .executable
            .as_deref()
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or_default();
        let label: String = basename
            .chars()
            .take(40)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!(
            "rustnet-{}-{label}-{}-{}",
            action.as_str(),
            self.conditions.port,
            self.id
        )
    }

    fn observe(&mut self, security: Security) {
        for finding in security.findings {
            self.remediation.insert(match finding.as_str() {
                "tls_alert" => "Check the alert and handshake failure before changing policy.",
                "ssh_terrapin" => "Possible Terrapin (CVE-2023-48795). Patch both peers and enable strict key exchange.",
                id if id.starts_with("ssh_") => "Upgrade both SSH peers and disable legacy protocol and algorithm choices.",
                id if id.starts_with("tls_") || id.starts_with("quic_") => "Upgrade the client and server. Review TLS versions, cipher suites and key exchange.",
                _ => "Verify the finding, require encrypted transport and rotate credentials exposed in plaintext.",
            });
            self.findings.insert(finding);
        }
        if let Some(t) = security.tls {
            let source = if t.version_from_server {
                "server selection"
            } else {
                "offer or incomplete record"
            };
            let group = if t.group_from_server {
                "selected"
            } else {
                "offered or unknown"
            };
            self.cryptography.insert(format!(
                "TLS ({source}) {} / {} / group ({group}) {} {}",
                t.version.as_deref().unwrap_or("?"),
                t.cipher.as_deref().unwrap_or("?"),
                t.group.as_deref().unwrap_or("?"),
                t.group_kind.as_deref().unwrap_or("")
            ));
        }
        if let Some(s) = security.ssh {
            self.cryptography.insert(if s.negotiated {
                format!(
                    "SSH KEX inferred from KEXINIT ({})",
                    s.kex_kind.as_deref().unwrap_or("unknown")
                )
            } else {
                "SSH incomplete or legacy exchange".into()
            });
        }
    }
}

#[derive(Default)]
pub struct Recording {
    groups: BTreeMap<Conditions, Entry>,
    pub gaps: bool,
    pub missing_security: bool,
}

impl Recording {
    pub fn observe(&mut self, mut f: Flow) -> Result<()> {
        if f.direction.as_deref() == Some("inbound")
            || !matches!(f.protocol.as_str(), "TCP" | "UDP")
        {
            return Ok(());
        }
        let p = f.process.take().unwrap_or_default();
        let mut protocol = f.protocol.to_ascii_lowercase();
        if f.remote.ip.is_ipv6() {
            protocol.push('6');
        }
        let conditions = Conditions {
            executable: p.executable.clone(),
            ip: f.remote.ip,
            port: f.remote.port,
            protocol,
        };
        let entry = self
            .groups
            .entry(conditions)
            .or_insert_with_key(|key| Entry {
                id: String::new(),
                conditions: key.clone(),
                attribution: BTreeSet::new(),
                restrictions: BTreeSet::new(),
                includes_historic: false,
                outbound: false,
                first_seen: f.created_at.clone(),
                last_seen: f.last_activity.clone(),
                findings: BTreeSet::new(),
                cryptography: BTreeSet::new(),
                remediation: BTreeSet::new(),
                action: None,
                file: None,
            });
        restrict(&mut entry.restrictions, &f, &p);
        entry.includes_historic |= f.historic;
        entry.outbound |= f.direction.as_deref() == Some("outbound");
        entry
            .attribution
            .insert(p.attribution_match.unwrap_or_else(|| "unknown".into()));
        if f.created_at < entry.first_seen {
            entry.first_seen = f.created_at;
        }
        if f.last_activity > entry.last_seen {
            entry.last_seen = f.last_activity;
        }
        if let Some(s) = f.security {
            entry.observe(s);
        }
        ensure!(
            entry.cryptography.len() <= 128
                && entry.attribution.len() <= 32
                && entry.findings.len() <= 64,
            "too many distinct evidence values for tuple"
        );
        ensure!(
            self.groups.len() <= 10_000,
            "more than 10000 distinct tuples, split recording"
        );
        Ok(())
    }

    pub fn finish(self, findings_only: bool) -> Result<Report> {
        let mut entries = Vec::new();
        let mut ids = BTreeSet::new();
        for mut entry in self.groups.into_values() {
            // Filtering individual flows could hide a restriction on another
            // observation of exactly the same firewall conditions.
            if (findings_only || !entry.outbound) && entry.findings.is_empty() {
                continue;
            }
            if !entry.outbound {
                entry.restrictions.insert("unknown initiator");
            }
            if entry.remediation.is_empty() {
                entry.remediation.insert("Verify application ownership and business need. Observed traffic is not evidence of trust.");
            }
            let digest = Sha256::digest(serde_json::to_vec(&entry.conditions)?);
            let prefix = u64::from_be_bytes(digest[..8].try_into()?);
            entry.id = format!("{prefix:016x}");
            ensure!(ids.insert(entry.id.clone()), "ambiguous selection ID");
            entries.push(entry);
        }
        Ok(Report {
            limitations: LIMITS,
            gaps: self.gaps,
            missing_security: self.missing_security,
            entries,
        })
    }
}

impl Report {
    /// Resolve the whole batch against the original report before dropping any entries.
    pub fn select(&mut self, choices: Vec<(String, Action)>) -> Result<()> {
        ensure!(!choices.is_empty(), "empty selection");
        let ids: BTreeMap<_, _> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id.as_str(), i))
            .collect();
        let mut selected = BTreeMap::new();
        for (prefix, action) in choices {
            ensure!(
                (6..=16).contains(&prefix.len()) && prefix.bytes().all(|b| b.is_ascii_hexdigit()),
                "expected 6 to 16 hexadecimal digits for selection ID"
            );
            let prefix = prefix.to_ascii_lowercase();
            let mut matches = ids
                .range(prefix.as_str()..)
                .take_while(|(id, _)| id.starts_with(&prefix));
            let Some((_, &index)) = matches.next() else {
                anyhow::bail!("unknown or filtered selection ID {prefix}");
            };
            ensure!(matches.next().is_none(), "ambiguous selection ID {prefix}");
            let entry = &self.entries[index];
            ensure!(
                entry.restrictions.is_empty(),
                "{} is report only ({:?})",
                entry.id,
                entry.restrictions
            );
            ensure!(
                selected.insert(index, action).is_none(),
                "duplicate selection for {}",
                entry.id
            );
        }
        for (index, action) in selected {
            let entry = &mut self.entries[index];
            entry.action = Some(action);
            entry.file = Some(format!("rules/{}.json", entry.rule_name(action)));
        }
        self.entries.retain(|e| e.action.is_some());
        Ok(())
    }

    /// Keep decisions in memory until all prompts complete. Quit or EOF cancels the batch.
    pub fn prompt(
        &self,
        mut input: impl BufRead,
        mut out: impl Write,
    ) -> Result<Vec<(String, Action)>> {
        self.header(&mut out)?;
        let mut choices = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            write!(out, "\n[{}/{}] ", index + 1, self.entries.len())?;
            entry.print(&mut out)?;
            if !entry.restrictions.is_empty() {
                continue;
            }
            loop {
                write!(
                    out,
                    "  Stage disabled rule? [s]kip / [d]eny / [a]llow / [q]uit (default skip) "
                )?;
                out.flush()?;
                let mut line = String::new();
                if input.read_line(&mut line)? == 0 {
                    return Ok(Vec::new());
                }
                match line.trim().to_ascii_lowercase().as_str() {
                    "" | "s" | "skip" => break,
                    "d" | "deny" => choices.push((entry.id.clone(), Action::Deny)),
                    "a" | "allow" => choices.push((entry.id.clone(), Action::Allow)),
                    "q" | "quit" => return Ok(Vec::new()),
                    _ => continue,
                }
                break;
            }
        }
        Ok(choices)
    }

    fn header(&self, mut out: impl Write) -> Result<()> {
        writeln!(out, "{}", self.limitations)?;
        if self.gaps {
            writeln!(
                out,
                "Warning: capture loss, failure or snapshot gaps detected."
            )?;
        }
        if self.missing_security {
            writeln!(
                out,
                "Security evidence unavailable for some flows. Record with a current --headless-details full build."
            )?;
        }
        if self.entries.is_empty() {
            writeln!(out, "No matching outbound TCP/UDP observations.")?;
        }
        Ok(())
    }

    pub fn print(&self, mut out: impl Write) -> Result<()> {
        self.header(&mut out)?;
        for entry in &self.entries {
            write!(out, "\n{}  ", entry.id)?;
            entry.print(&mut out)?;
        }
        Ok(())
    }
}

impl Entry {
    fn print(&self, mut out: impl Write) -> Result<()> {
        let c = &self.conditions;
        writeln!(
            out,
            "{:?} -> {} ({})  [{}]",
            c.executable.as_deref().unwrap_or("<unknown>"),
            SocketAddr::new(c.ip, c.port),
            c.protocol,
            self.attribution
                .iter()
                .map(|s| s.escape_debug().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )?;
        writeln!(out, "  {} to {}", self.first_seen, self.last_seen)?;
        for info in &self.cryptography {
            writeln!(out, "  {info}")?;
        }
        for id in &self.findings {
            writeln!(out, "  Finding: {}", id.replace('_', " "))?;
        }
        for advice in &self.remediation {
            writeln!(out, "  {advice}")?;
        }
        if self.includes_historic {
            writeln!(out, "  Includes historic observations.")?;
        }
        if !self.restrictions.is_empty() {
            for reason in &self.restrictions {
                writeln!(out, "  Report only ({reason})")?;
            }
        } else if let Some(file) = &self.file {
            writeln!(out, "  Staged disabled rule in {file}")?;
        } else if self.findings.iter().any(|id| id != "tls_alert") {
            writeln!(
                out,
                "  Review a destination-specific deny only if the entire tuple should be blocked."
            )?;
        }
        Ok(())
    }
}
