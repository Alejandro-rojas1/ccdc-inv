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
