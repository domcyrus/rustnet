//! Read only the fields used for review. Never retain UI details or payloads.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read};
use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::report::Recording;

const MAX_RECORD: u64 = 16 * 1024 * 1024;
const MAX_ACTIVE: usize = 10_000;

#[derive(Deserialize)]
struct Record {
    schema_version: u8,
    #[serde(rename = "type")]
    kind: String,
    timestamp: String,
    runtime: Runtime,
    stats: Stats,
    sequence: Option<u64>,
    base_sequence: Option<u64>,
    removed_connection_ids: Option<Vec<String>>,
    connection_count: usize,
    connections: Vec<Flow>,
}

#[derive(Deserialize)]
struct Runtime {
    snapshot_generation: u64,
    capture_status: String,
}

#[derive(Deserialize)]
struct Stats {
    packets_dropped: u64,
    capture_packets_dropped: u64,
    interface_packets_dropped: u64,
}

#[derive(Deserialize, PartialEq)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
    pub address_kind: String,
}

#[derive(Deserialize, Default)]
pub struct Process {
    pub executable: Option<String>,
    pub attribution_match: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Deserialize)]
pub struct Security {
    pub findings: BTreeSet<String>,
    pub tls: Option<Tls>,
    pub ssh: Option<Ssh>,
}

#[derive(Deserialize)]
pub struct Tls {
    pub version: Option<String>,
    pub version_from_server: bool,
    pub cipher: Option<String>,
    pub group: Option<String>,
    pub group_kind: Option<String>,
    pub group_from_server: bool,
}

#[derive(Deserialize)]
pub struct Ssh {
    pub negotiated: bool,
    pub kex_kind: Option<String>,
}

// Require both wire keys. Null means no detection, including when detection is disabled.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<IgnoredAny>::deserialize(d)?.is_some())
}

#[derive(Deserialize)]
pub struct Flow {
    id: String,
    pub local: Endpoint,
    pub remote: Endpoint,
    pub protocol: String,
    pub direction: Option<String>,
    pub process: Option<Process>,
    #[serde(deserialize_with = "present")]
    pub container: bool,
    #[serde(deserialize_with = "present")]
    pub kubernetes: bool,
    pub historic: bool,
    pub created_at: String,
    pub last_activity: String,
    pub security: Option<Security>,
    #[serde(skip)]
    pub ambiguous: bool,
}

fn timestamp(value: &str) -> Result<OffsetDateTime> {
    ensure!(
        value.len() == 24 && value.ends_with('Z'),
        "expected RustNet UTC timestamp"
    );
    OffsetDateTime::parse(value, &Rfc3339).context("invalid timestamp")
}

fn changed<T: PartialEq>(old: &Option<T>, new: &Option<T>) -> bool {
    old.is_some() && old != new
}

impl Flow {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.id.is_empty() && self.id.len() <= 256,
            "invalid connection ID"
        );
        ensure!(
            timestamp(&self.created_at)? <= timestamp(&self.last_activity)?,
            "inverted activity times"
        );
        ensure!(
            matches!(
                self.protocol.as_str(),
                "TCP" | "UDP" | "ICMP" | "ARP" | "IGMP"
            ),
            "unsupported protocol"
        );
        ensure!(
            matches!(
                self.direction.as_deref(),
                None | Some("inbound" | "outbound")
            ),
            "invalid direction"
        );
        for endpoint in [&self.local, &self.remote] {
            ensure!(
                matches!(
                    endpoint.address_kind.as_str(),
                    "unicast" | "broadcast" | "multicast"
                ),
                "unsupported address kind"
            );
        }
        if let Some(p) = &self.process {
            ensure!(
                p.executable.as_ref().is_none_or(|s| s.len() <= 4096)
                    && p.attribution_match.as_ref().is_none_or(|s| s.len() <= 64),
                "oversized process metadata"
            );
        }
        if let Some(s) = &self.security {
            let token = |v: &String| {
                !v.is_empty()
                    && v.len() <= 128
                    && v.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            };
            ensure!(
                s.findings.len() <= 32
                    && s.findings.iter().all(|v| token(v)
                        && v.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')),
                "invalid security finding IDs"
            );
            if let Some(t) = &s.tls {
                ensure!(
                    [&t.version, &t.cipher, &t.group, &t.group_kind]
                        .into_iter()
                        .flatten()
                        .all(token),
                    "invalid TLS metadata"
                );
            }
            ensure!(
                s.ssh
                    .as_ref()
                    .and_then(|s| s.kex_kind.as_ref())
                    .is_none_or(token),
                "invalid SSH metadata"
            );
        }
        Ok(())
    }

    fn update(&mut self, old: Self) -> Result<()> {
        ensure!(
            self.remote == old.remote
                && self.local == old.local
                && self.protocol == old.protocol
                && self.created_at == old.created_at,
            "connection ID changed tuple or creation time"
        );
        let owner_changed = match (&old.process, &self.process) {
            (Some(a), Some(b)) => {
                changed(&a.pid, &b.pid)
                    || changed(&a.executable, &b.executable)
                    || changed(&a.attribution_match, &b.attribution_match)
            }
            (Some(_), None) => true,
            _ => false,
        };
        self.ambiguous = old.ambiguous || owner_changed || changed(&old.direction, &self.direction);
        self.container |= old.container;
        self.kubernetes |= old.kubernetes;
        self.historic |= old.historic;
        if let Some(previous) = old.security {
            if let Some(current) = &mut self.security {
                current.findings.extend(previous.findings);
                ensure!(
                    current.findings.len() <= 64,
                    "too many findings for connection"
                );
            } else {
                self.security = Some(previous);
            }
        }
        Ok(())
    }
}

pub fn read(mut input: impl BufRead) -> Result<Recording> {
    let mut recording = Recording::default();
    let mut stream = Stream::default();
    let mut buf = Vec::new();
    for line in 1.. {
        buf.clear();
        let n = (&mut input)
            .take(MAX_RECORD + 1)
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("reading record {line}"))?;
        if n == 0 {
            break;
        }
        ensure!(n as u64 <= MAX_RECORD, "record {line} exceeds 16 MiB");
        let r: Record = serde_json::from_slice(&buf).map_err(|e| {
            // Avoid echoing arbitrary input or credentials in diagnostics.
            anyhow::anyhow!(
                "record {line}, column {}: invalid JSON or headless fields ({:?})",
                e.column(),
                e.classify()
            )
        })?;
        stream
            .apply(r, &mut recording)
            .with_context(|| format!("record {line}"))?;
    }
    ensure!(stream.version.is_some(), "empty recording");
    for flow in stream.active.into_values() {
        recording.observe(flow)?;
    }
    Ok(recording)
}

#[derive(Default)]
struct Stream {
    active: BTreeMap<String, Flow>,
    previous: Option<u64>,
    generation: Option<u64>,
    version: Option<u8>,
}

impl Stream {
    fn apply(&mut self, r: Record, recording: &mut Recording) -> Result<()> {
        timestamp(&r.timestamp)?;
        ensure!(
            matches!(r.schema_version, 1 | 2),
            "unsupported schema version {}",
            r.schema_version
        );
        ensure!(
            self.version
                .replace(r.schema_version)
                .is_none_or(|v| v == r.schema_version),
            "mixed schema versions"
        );
        let current = r.runtime.snapshot_generation;
        recording.gaps |= self
            .generation
            .is_some_and(|g| current < g || current > g.saturating_add(1))
            || r.runtime.capture_status != "healthy"
            || r.stats.packets_dropped != 0
            || r.stats.capture_packets_dropped != 0
            || r.stats.interface_packets_dropped != 0;
        self.generation = Some(current);
        let removed = match (
            r.schema_version,
            r.kind.as_str(),
            r.sequence,
            r.base_sequence,
            r.removed_connection_ids,
        ) {
            (1, "snapshot", None, None, None) => Vec::new(),
            (2, "snapshot", Some(seq), None, Some(ids)) if seq > 0 && ids.is_empty() => {
                recording.gaps |= self.previous.unwrap_or(0u64).checked_add(1) != Some(seq);
                self.previous = Some(seq);
                ids
            }
            (2, "delta", Some(seq), Some(base), Some(ids)) => {
                ensure!(
                    self.previous == Some(base) && base.checked_add(1) == Some(seq),
                    "delta gap or missing baseline"
                );
                self.previous = Some(seq);
                ids
            }
            _ => bail!("unsupported record type or inconsistent sequence fields"),
        };
        // A full snapshot implicitly ends any omitted flow. Keep only active
        // IDs for updates. Completed observations go straight into tuple groups.
        let full = r.kind == "snapshot";
        let mut prior = if full {
            std::mem::take(&mut self.active)
        } else {
            BTreeMap::new()
        };
        let mut touched = BTreeSet::new();
        for id in removed {
            recording.observe(
                self.active
                    .remove(&id)
                    .context("unknown or duplicate removal")?,
            )?;
            touched.insert(id);
        }
        for mut flow in r.connections {
            flow.validate()?;
            ensure!(
                touched.insert(flow.id.clone()),
                "duplicate or removed connection ID"
            );
            recording.missing_security |= flow.security.is_none();
            let previous = if full { &mut prior } else { &mut self.active };
            if let Some(old) = previous.remove(&flow.id) {
                flow.update(old)?;
            }
            self.active.insert(flow.id.clone(), flow);
            ensure!(
                self.active.len() <= MAX_ACTIVE,
                "more than 10000 active flows"
            );
        }
        for flow in prior.into_values() {
            recording.observe(flow)?;
        }
        ensure!(
            self.active.len() == r.connection_count,
            "connection_count mismatch"
        );
        Ok(())
    }
}
