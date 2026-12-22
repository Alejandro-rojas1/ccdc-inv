//! Running services (systemd or OpenRC) and container runtimes.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::osdetect::Family;
use crate::util;
use std::time::Duration;

const T: Duration = Duration::from_secs(5);

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    match ctx.family {
        Family::Alpine => openrc(out),
        _ => {
            if util::have("systemctl") {
                systemd(out)
            } else if util::exists("/sbin/openrc") || util::have("rc-status") {
                openrc(out)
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
