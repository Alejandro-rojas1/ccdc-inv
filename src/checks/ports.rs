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
