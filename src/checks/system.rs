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
