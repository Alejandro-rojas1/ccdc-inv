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
