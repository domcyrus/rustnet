//! Offline review only. There is deliberately no daemon client.
#[cfg(target_os = "linux")]
mod stage;
#[cfg(target_os = "linux")]
use stage::export;

use std::fs::File;
use std::io::{self, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use rustnet_opensnitch::{Action, review};

#[derive(Parser)]
#[command(
    version,
    about = "Review outbound RustNet observations. No traffic is trusted automatically.",
    after_help = "Staged rules are disabled. Rules affect all matching connections regardless of TLS, SSH or PQC. Review shared IPs, existing priorities and firewall defaults before manual import."
)]
struct Args {
    /// RustNet JSON or JSONL recording, or - for report-only stdin
    input: PathBuf,
    /// Report only (default)
    #[arg(long, conflicts_with = "output")]
    dry_run: bool,
    /// Only show observations with per-connection findings
    #[arg(long)]
    security_findings: bool,
    /// Emit a machine-readable review (staging requires explicit selections)
    #[arg(long)]
    json: bool,
    /// Stage disabled rules in a new or empty private Linux directory. Prompts on a terminal unless IDs are given
    #[arg(short, long, value_name = "DIR")]
    output: Option<PathBuf>,
    /// Deny one reviewed tuple (repeatable, unique hex prefix of at least 6 digits)
    #[arg(long, requires = "output", value_name = "ID")]
    deny: Vec<String>,
    /// Allow one reviewed tuple (repeatable, unique hex prefix of at least 6 digits)
    #[arg(long, requires = "output", value_name = "ID")]
    allow: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut report = if args.input == Path::new("-") {
        ensure!(
            args.output.is_none(),
            "stdin is report only. Use a recording file for staging"
        );
        review(io::stdin().lock(), args.security_findings)?
    } else {
        let file =
            File::open(&args.input).with_context(|| format!("cannot open {:?}", args.input))?;
        review(BufReader::new(file), args.security_findings)?
    };
    let mut out = io::stdout().lock();
    if let Some(path) = args.output {
        let interactive = args.deny.is_empty() && args.allow.is_empty();
        let choices = if interactive {
            ensure!(
                !args.json && io::stdin().is_terminal() && out.is_terminal(),
                "interactive review requires a terminal and text output. Use --deny ID or --allow ID"
            );
            ensure!(cfg!(target_os = "linux"), "staging requires Linux");
            let choices = report.prompt(io::stdin().lock(), &mut out)?;
            if choices.is_empty() {
                writeln!(out, "No rules staged.")?;
                return Ok(());
            }
            choices
        } else {
            args.deny
                .into_iter()
                .map(|id| (id, Action::Deny))
                .chain(args.allow.into_iter().map(|id| (id, Action::Allow)))
                .collect()
        };
        report.select(choices)?;
        export(&path, &report).with_context(|| format!("cannot stage in {path:?}"))?;
        if interactive {
            writeln!(
                out,
                "Staged {} disabled rules in {path:?} for manual review.",
                report.entries.len()
            )?;
            return Ok(());
        }
    }
    if args.json {
        serde_json::to_writer_pretty(&mut out, &report)?;
        writeln!(out)?;
    } else {
        report.print(out)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn export(_: &Path, _: &rustnet_opensnitch::Report) -> Result<()> {
    anyhow::bail!("staging requires Linux for atomic publication")
}
