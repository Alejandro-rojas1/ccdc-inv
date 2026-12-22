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
