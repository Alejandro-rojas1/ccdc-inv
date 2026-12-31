//! User/account checks: UID-0 accounts, password state, sudoers, SSH keys.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

/// A parsed /etc/passwd row (fields we care about).
pub(super) struct PwEnt {
    pub(super) name: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) home: String,
    pub(super) shell: String,
}

pub(super) fn parse_passwd() -> Vec<PwEnt> {
    let mut v = Vec::new();
    let Some(text) = util::read_file("/etc/passwd") else {
        return v;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else {
            continue;
        };
        v.push(PwEnt {
            name: f[0].to_string(),
            uid,
            gid,
            home: f[5].to_string(),
            shell: f[6].to_string(),
        });
    }
    v
}

/// Shells considered "interactive login" shells.
pub(super) fn is_login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or(shell);
    matches!(
        base,
        "bash" | "sh" | "ash" | "zsh" | "ksh" | "dash" | "fish" | "tcsh" | "csh"
    )
}

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let pw = parse_passwd();

    // --- UID 0 accounts other than root ---
    for e in pw.iter().filter(|e| e.uid == 0 && e.name != "root") {
        out.push(
            Finding::new(
                Severity::Critical,
                "users",
                "Non-root account with UID 0",
                format!("{} (uid=0, shell={})", e.name, e.shell),
            )
            .with_fix(format!(
                "Backdoor-style account. Verify intent, then remove: userdel {}",
                e.name
            )),
        );
    }

    // --- Duplicate UIDs ---
    let mut seen: Vec<(u32, String)> = Vec::new();
    for e in &pw {
        if let Some((_, other)) = seen.iter().find(|(u, n)| *u == e.uid && *n != e.name) {
            out.push(Finding::new(
                Severity::High,
                "users",
                "Duplicate UID",
                format!("{} and {} share uid={}", e.name, other, e.uid),
            ));
        }
        seen.push((e.uid, e.name.clone()));
    }

    // --- Interactive accounts (uid 0 or >=1000) for awareness ---
    let logins: Vec<&PwEnt> = pw
        .iter()
        .filter(|e| (e.uid == 0 || e.uid >= 1000) && is_login_shell(&e.shell))
        .collect();
    if !logins.is_empty() {
        let names: Vec<String> = logins.iter().map(|e| e.name.clone()).collect();
        out.push(Finding::new(
            Severity::Info,
            "users",
            "Interactive user accounts",
            names.join(", "),
        ));
    }

    // --- /etc/shadow: empty or missing password hashes ---
    match util::read_file("/etc/shadow") {
        None => out.push(Finding::new(
            Severity::Skipped,
            "users",
            "Password state unreadable",
            if ctx.is_root {
                "/etc/shadow missing".to_string()
            } else {
                "need root to read /etc/shadow".to_string()
            },
        )),
        Some(shadow) => {
            for line in shadow.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() < 2 {
                    continue;
                }
                let (user, hash) = (f[0], f[1]);
                if hash.is_empty() {
                    out.push(
                        Finding::new(
                            Severity::Critical,
                            "users",
                            "Account has empty password",
                            user.to_string(),
                        )
                        .with_fix(format!("Set or lock: passwd -l {}", user)),
                    );
                } else if hash == "!" || hash == "*" || hash.starts_with('!') {
                    // locked / no-login; fine.
                } else if !hash.starts_with('$') {
                    out.push(Finding::new(
                        Severity::Medium,
                        "users",
                        "Non-standard password hash",
                        format!("{} (hash does not start with $)", user),
                    ));
                }
            }
        }
    }

    // --- sudoers: NOPASSWD and overly broad grants ---
    check_sudoers(out);

    // --- authorized_keys across home dirs ---
    for e in pw.iter().filter(|e| e.uid == 0 || e.uid >= 1000) {
        let ak = format!("{}/.ssh/authorized_keys", e.home.trim_end_matches('/'));
        if let Some(content) = util::read_file(&ak) {
            let keys: Vec<&str> = content
                .lines()
                .filter(|l| {
                    let l = l.trim();
                    !l.is_empty() && !l.starts_with('#')
                })
                .collect();
            if !keys.is_empty() {
                out.push(
                    Finding::new(
                        Severity::High,
                        "users",
                        "SSH authorized_keys present",
                        format!("{}: {} key(s) in {}", e.name, keys.len(), ak),
                    )
                    .with_fix("Confirm each key is yours; red team plants keys for persistence"
                        .to_string()),
                );
            }
        }
    }
}

fn check_sudoers(out: &mut Vec<Finding>) {
    let mut files = vec!["/etc/sudoers".to_string()];
    for name in util::list_dir("/etc/sudoers.d") {
        files.push(format!("/etc/sudoers.d/{}", name));
    }
    let mut readable_any = false;
    for path in files {
        let Some(text) = util::read_file(&path) else {
            continue;
        };
        readable_any = true;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("Defaults") {
                continue;
            }
            if line.contains("NOPASSWD") {
                out.push(
                    Finding::new(
                        Severity::High,
                        "users",
                        "Passwordless sudo (NOPASSWD)",
                        format!("{}: {}", path, line),
                    )
                    .with_fix("Require a password unless an inject needs otherwise".to_string()),
                );
            }
            // crude catch for "<who> ALL=(ALL...) ALL"
            if line.contains("ALL=(ALL") && line.contains(") ALL") && !line.starts_with("root ")
            {
                out.push(Finding::new(
                    Severity::Medium,
                    "users",
                    "Broad sudo grant",
                    format!("{}: {}", path, line),
                ));
            }
        }
    }
    if !readable_any {
        out.push(Finding::new(
            Severity::Skipped,
            "users",
            "Sudoers unreadable",
            "need root to read /etc/sudoers".to_string(),
        ));
    }
}
