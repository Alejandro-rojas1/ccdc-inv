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
