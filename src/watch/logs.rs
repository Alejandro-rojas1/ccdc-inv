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
