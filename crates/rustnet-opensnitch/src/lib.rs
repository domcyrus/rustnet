//! Offline RustNet recording reader shared by the CLI and producer contract tests.
mod input;
mod report;

use clap::ValueEnum;
pub use report::{Entry, Report};
use serde::Serialize;

#[derive(Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Validate a complete recording before offering any selection.
pub fn review(input: impl std::io::BufRead, findings_only: bool) -> anyhow::Result<Report> {
    input::read(input)?.finish(findings_only)
}
