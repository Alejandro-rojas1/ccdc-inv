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
