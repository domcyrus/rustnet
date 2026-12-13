//! Offline review only. There is deliberately no daemon client.
#[cfg(target_os = "linux")]
mod stage;

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use rustnet_opensnitch::{Action, review};

#[derive(Parser)]
#[command(
    version,
    about = "Review outbound RustNet observations. No traffic is trusted automatically.",
    after_help = "Exports are disabled. Rules affect all matching connections regardless of TLS, SSH or PQC. Review shared IPs, existing priorities and firewall defaults before manual import."
)]
struct Args {
    /// RustNet JSON or JSONL recording (use --headless-details full)
    #[arg(long)]
    input: PathBuf,
    /// Report only (default)
    #[arg(long, conflicts_with = "output")]
    dry_run: bool,
    /// Only show observations with per-connection findings
    #[arg(long)]
    security_findings: bool,
    /// Emit a machine-readable review
    #[arg(long)]
    json: bool,
    /// New or empty private staging directory on Linux
    #[arg(long, requires_all = ["action", "select"])]
    output: Option<PathBuf>,
    /// Explicit action for the selected tuples
    #[arg(long, requires = "output")]
    action: Option<Action>,
    /// Reviewed ID to export (repeat for additional tuples)
    #[arg(long, requires = "output")]
    select: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let file = File::open(&args.input).with_context(|| format!("cannot open {:?}", args.input))?;
    let mut report = review(BufReader::new(file), args.security_findings)?;
    if let (Some(path), Some(action)) = (args.output, args.action) {
        report.select(&args.select, action)?;
        #[cfg(target_os = "linux")]
        stage::export(&path, &report).with_context(|| format!("cannot stage in {path:?}"))?;
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("export to {path:?} requires Linux for atomic staging");
    }
    let mut out = io::stdout().lock();
    if args.json {
        serde_json::to_writer_pretty(&mut out, &report)?;
        writeln!(out)?;
    } else {
        report.print(out)?;
    }
    Ok(())
}
