//! Security-relevant configuration: sshd, host firewall, SELinux/AppArmor.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::osdetect::Family;
use crate::util;
use std::time::Duration;

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    sshd(out);
    firewall(ctx, out);
    mac(ctx, out);
}

/// Collect effective sshd settings from the main file and any drop-ins.
/// Last occurrence wins, matching sshd's own precedence within a file set is
/// approximate but good enough to flag obviously risky values.
fn sshd(out: &mut Vec<Finding>) {
    let mut texts = Vec::new();
    if let Some(t) = util::read_file("/etc/ssh/sshd_config") {
        texts.push(t);
    }
    for name in util::list_dir("/etc/ssh/sshd_config.d") {
        if name.ends_with(".conf") {
            if let Some(t) = util::read_file(format!("/etc/ssh/sshd_config.d/{}", name)) {
                texts.push(t);
            }
        }
    }
    if texts.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "config",
            "No sshd_config found",
            "SSH server may not be installed".to_string(),
        ));
        return;
    }

    let mut permit_root: Option<String> = None;
    let mut pass_auth: Option<String> = None;
    let mut empty_pw: Option<String> = None;
    let mut port: Option<String> = None;
    for t in &texts {
        for raw in t.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(k), Some(v)) = (it.next(), it.next()) else {
                continue;
            };
            match k.to_lowercase().as_str() {
                "permitrootlogin" => permit_root = Some(v.to_string()),
                "passwordauthentication" => pass_auth = Some(v.to_string()),
                "permitemptypasswords" => empty_pw = Some(v.to_string()),
                "port" => port = Some(v.to_string()),
                _ => {}
            }
        }
    }

    if let Some(p) = &port {
        out.push(Finding::new(Severity::Info, "config", "SSH port", p.clone()));
    }
    match permit_root.as_deref() {
        Some("yes") => out.push(
            Finding::new(
                Severity::High,
                "config",
                "SSH PermitRootLogin yes",
                "root can log in over SSH".to_string(),
            )
            .with_fix("Set PermitRootLogin prohibit-password or no".to_string()),
        ),
        None => out.push(Finding::new(
            Severity::Low,
            "config",
            "SSH PermitRootLogin not set",
            "default varies by distro; set it explicitly".to_string(),
        )),
        _ => {}
    }
    if empty_pw.as_deref() == Some("yes") {
        out.push(
            Finding::new(
                Severity::Critical,
                "config",
                "SSH PermitEmptyPasswords yes",
                "accounts with blank passwords can log in".to_string(),
            )
            .with_fix("Set PermitEmptyPasswords no".to_string()),
        );
    }
    if pass_auth.as_deref() == Some("yes") || pass_auth.is_none() {
        out.push(Finding::new(
            Severity::Info,
            "config",
            "SSH password authentication enabled",
            "consider keys-only once your team's keys are deployed".to_string(),
        ));
    }
}

fn firewall(ctx: &Ctx, out: &mut Vec<Finding>) {
    const T: Duration = Duration::from_secs(5);

    // firewalld (RHEL family)
    if util::have("firewall-cmd") {
        if let Some(o) = util::run("firewall-cmd", &["--state"], T) {
            let state = o.stdout.trim();
            if state == "running" {
                out.push(Finding::new(
                    Severity::Info,
                    "config",
                    "firewalld running",
                    String::new(),
                ));
                return;
            }
        }
    }
    // ufw (Debian family)
    if util::have("ufw") {
        if let Some(o) = util::run("ufw", &["status"], T) {
            let active = o.stdout.to_lowercase().contains("status: active");
            if active {
                out.push(Finding::new(Severity::Info, "config", "ufw active", String::new()));
            } else {
                out.push(
                    Finding::new(
                        Severity::Medium,
                        "config",
                        "ufw installed but inactive",
                        String::new(),
                    )
                    .with_fix("Define a ruleset before enabling, or manage nftables directly"
                        .to_string()),
                );
            }
            return;
        }
    }
    // Raw nftables / iptables rule count.
    if util::have("nft") {
        if let Some(o) = util::run("nft", &["list", "ruleset"], T) {
            let rules = o.stdout.lines().filter(|l| l.trim().starts_with("rule")).count();
            report_raw_fw(rules, "nftables", out);
            return;
        }
    }
    if util::have("iptables") {
        if let Some(o) = util::run("iptables", &["-S"], T) {
            let rules = o.stdout.lines().filter(|l| l.starts_with("-A")).count();
            report_raw_fw(rules, "iptables", out);
            return;
        }
    }
    let _ = ctx;
    out.push(Finding::new(
        Severity::Medium,
        "config",
        "No host firewall detected",
        "neither firewalld/ufw nor nft/iptables rules found".to_string(),
    ));
}

fn report_raw_fw(rules: usize, engine: &str, out: &mut Vec<Finding>) {
    if rules == 0 {
        out.push(
            Finding::new(
                Severity::Medium,
                "config",
                format!("{}: no filter rules", engine),
                "firewall is effectively open".to_string(),
            )
            .with_fix("Add a default-deny inbound policy that still permits scored services"
                .to_string()),
        );
    } else {
        out.push(Finding::new(
            Severity::Info,
            "config",
            format!("{} rules present", engine),
            format!("{} rule(s)", rules),
        ));
    }
}

fn mac(ctx: &Ctx, out: &mut Vec<Finding>) {
    // SELinux (RHEL family).
    if let Some(s) = util::read_file("/sys/fs/selinux/enforce") {
        let mode = if s.trim() == "1" { "enforcing" } else { "permissive" };
        let sev = if mode == "enforcing" { Severity::Info } else { Severity::Medium };
        let mut f = Finding::new(sev, "config", "SELinux", mode.to_string());
        if mode != "enforcing" {
            f = f.with_fix("Prefer enforcing; fix AVCs with ausearch rather than disabling"
                .to_string());
        }
        out.push(f);
        return;
    }
    // AppArmor (Debian family).
    if util::exists("/sys/module/apparmor") {
        let enabled = util::read_file("/sys/module/apparmor/parameters/enabled")
            .map(|v| v.trim() == "Y")
            .unwrap_or(false);
        let sev = if enabled { Severity::Info } else { Severity::Low };
        out.push(Finding::new(
            sev,
            "config",
            "AppArmor",
            if enabled { "enabled" } else { "present but not enabled" }.to_string(),
        ));
        return;
    }
    if ctx.family == Family::Rhel {
        out.push(Finding::new(
            Severity::Medium,
            "config",
            "SELinux not active",
            "expected on this distro".to_string(),
        ));
    }
}
