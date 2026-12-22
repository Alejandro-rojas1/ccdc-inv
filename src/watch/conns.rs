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
