//! Core data model: findings, severity, and the overall report.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Severity label for a finding. Ordered so CRITICAL sorts first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    /// A check that could not run (e.g. needed root, tool missing).
    Skipped,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
            Severity::Skipped => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
            Severity::Skipped => "SKIPPED",
        }
    }

    /// ANSI color code for terminal output.
    pub fn color(self) -> &'static str {
        match self {
            Severity::Critical => "\x1b[1;37;41m", // white on red, bold
            Severity::High => "\x1b[1;31m",        // bold red
            Severity::Medium => "\x1b[1;33m",      // bold yellow
            Severity::Low => "\x1b[36m",           // cyan
            Severity::Info => "\x1b[0;37m",        // gray
            Severity::Skipped => "\x1b[2;37m",     // dim gray
        }
    }
}

/// A single observation. `title` is a short stable key used for diffing;
/// `detail` carries the specifics that may change run to run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    /// Which check produced this (e.g. "users", "ports").
    pub category: String,
    /// Short, stable description. Keep specifics in `detail`.
    pub title: String,
    /// Specifics: the port number, the username, the file path, etc.
    #[serde(default)]
    pub detail: String,
    /// Optional remediation hint shown to the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl Finding {
    pub fn new(
        severity: Severity,
        category: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Finding {
            severity,
            category: category.to_string(),
            title: title.into(),
            detail: detail.into(),
            remediation: None,
        }
    }

    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        self.remediation = Some(fix.into());
        self
    }

    /// Stable identity for diffing: category + title + detail.
    pub fn key(&self) -> String {
        format!("{}\u{1f}{}\u{1f}{}", self.category, self.title, self.detail)
    }
}

/// Sort in place: by severity, then category, then title, then detail.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.detail.cmp(&b.detail))
    });
}

/// Metadata about the host and run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os_id: String,
    pub os_pretty: String,
    pub os_version: String,
    pub kernel: String,
    pub family: String,
    pub running_as_root: bool,
    pub timestamp_unix: u64,
    pub timestamp_human: String,
}

/// The full report: host info plus all findings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool_version: String,
    pub host: HostInfo,
    pub findings: Vec<Finding>,
}

impl Report {
    /// Count findings at each severity rank, for the summary line.
    pub fn counts(&self) -> [usize; 6] {
        let mut c = [0usize; 6];
        for f in &self.findings {
            c[f.severity.rank() as usize] += 1;
        }
        c
    }
}

// Identity for the diff subcommand is the stable key only.
impl PartialEq for Finding {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}
impl Eq for Finding {}
impl PartialOrd for Finding {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Finding {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}
