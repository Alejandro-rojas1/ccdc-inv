//! Local account and group inventory: one finding per account and per group,
//! so `diff` and `monitor` show exactly which one changed. Also flags group
//! membership that is equivalent to root.
//!
//! Only local files are read (`/etc/passwd`, `group`, `shadow`, `gshadow`);
//! LDAP/SSSD users are out of scope. `users.rs` covers UID-0 clones, empty
//! passwords, sudoers and SSH keys, so those are not repeated here.
//!
//! Caller: `checks::run_all` and `watch::snapshot::collect`.

use super::Ctx;
use super::users::{PwEnt, is_login_shell, parse_passwd};
use crate::model::{Finding, Severity};
use crate::util;
use std::collections::HashMap;

/// Members of these groups can become root (directly or in one step).
const ROOT_EQUIVALENT: &[&str] = &[
    "root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow",
];

struct Group {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn parse_group(text: &str) -> Vec<Group> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 {
                return None;
            }
            Some(Group {
                name: f[0].to_string(),
                gid: f[2].parse().ok()?,
                members: f[3]
                    .split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string)
                    .collect(),
            })
        })
        .collect()
}

/// A person's account, as opposed to one created for a daemon.
fn is_human(e: &PwEnt) -> bool {
    e.uid == 0 || (e.uid >= 1000 && e.uid != 65534)
}

/// Describe the password fields of a shadow row without revealing the hash.
/// Including the change date makes a password reset visible to `diff`.
fn password_state(hash: &str, last_change_days: &str) -> String {
    match hash {
        "" => "EMPTY".to_string(),
        h if h.starts_with('!') || h.starts_with('*') => "locked".to_string(),
        _ => match last_change_days.parse::<u64>() {
            Ok(d) if d > 0 => {
                let when = util::fmt_unix(d.saturating_mul(86_400));
                format!("set {}", when.split(' ').next().unwrap_or(""))
            }
            _ => "set".to_string(),
        },
    }
}

fn parse_shadow(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 3 {
                return None;
            }
            Some((f[0].to_string(), password_state(f[1], f[2])))
        })
        .collect()
}

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let users = parse_passwd();
    let groups = parse_group(&util::read_file("/etc/group").unwrap_or_default());
    let shadow = util::read_file("/etc/shadow").map(|t| parse_shadow(&t));

    if users.is_empty() {
        out.push(skipped("Local accounts unreadable", "/etc/passwd missing or empty"));
    }
    if groups.is_empty() {
        out.push(skipped("Local groups unreadable", "/etc/group missing or empty"));
    }

    list_accounts(&users, &groups, shadow.as_ref(), out);
    list_groups(&groups, out);
    flag_groups(&users, &groups, out);

    match util::read_file("/etc/gshadow") {
        Some(text) => flag_group_passwords(&text, out),
        // Alpine ships no gshadow, so only an unreadable one is worth noting.
        None if !ctx.is_root && util::exists("/etc/gshadow") => {
            out.push(skipped("Group passwords unreadable", "need root to read /etc/gshadow"))
        }
        None => {}
    }
}

fn skipped(title: &str, detail: &str) -> Finding {
    Finding::new(Severity::Skipped, "accounts", title, detail)
}

fn list_accounts(
    users: &[PwEnt],
    groups: &[Group],
    shadow: Option<&HashMap<String, String>>,
    out: &mut Vec<Finding>,
) {
    for e in users {
        let password = match shadow {
            None => "unknown (need root)",
            Some(s) => s.get(&e.name).map(String::as_str).unwrap_or("no shadow entry"),
        };
        if is_human(e) {
            let primary = groups
                .iter()
                .find(|g| g.gid == e.gid)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| e.gid.to_string());
            let mut member_of = vec![primary];
            for g in groups.iter().filter(|g| g.members.contains(&e.name)) {
                if !member_of.contains(&g.name) {
                    member_of.push(g.name.clone());
                }
            }
            out.push(Finding::new(
                Severity::Info,
                "accounts",
                "Local user account",
                format!(
                    "{} uid={} groups={} shell={} home={} password={}",
                    e.name,
                    e.uid,
                    member_of.join(","),
                    e.shell,
                    e.home,
                    password
                ),
            ));
            continue;
        }
        out.push(Finding::new(
            Severity::Info,
            "accounts",
            "System account",
            format!("{}({})", e.name, e.uid),
        ));
        // Service accounts have no reason to accept a password login.
        if is_login_shell(&e.shell) && password.starts_with("set") {
            out.push(
                Finding::new(
                    Severity::Medium,
                    "accounts",
                    "System account can log in with a password",
                    format!("{} uid={} shell={}", e.name, e.uid, e.shell),
                )
                .with_fix(format!("If unexpected, lock it: passwd -l {}", e.name)),
            );
        }
    }
}

fn list_groups(groups: &[Group], out: &mut Vec<Finding>) {
    for g in groups {
        let (title, detail) = if g.members.is_empty() {
            ("Local group without members", format!("{}({})", g.name, g.gid))
        } else {
            ("Local group", format!("{}({}): {}", g.name, g.gid, g.members.join(",")))
        };
        out.push(Finding::new(Severity::Info, "accounts", title, detail));
    }
}

fn flag_groups(users: &[PwEnt], groups: &[Group], out: &mut Vec<Finding>) {
    for (i, g) in groups.iter().enumerate() {
        if let Some(other) = groups[..i].iter().find(|o| o.gid == g.gid) {
            out.push(Finding::new(
                Severity::Medium,
                "accounts",
                "Duplicate GID",
                format!("{} and {} share gid={}", g.name, other.name, g.gid),
            ));
        }

        if g.gid != 0 && !ROOT_EQUIVALENT.contains(&g.name.as_str()) {
            continue;
        }
        // Membership can come from /etc/group or from the primary GID. Stock
        // distros give a few system accounts primary GID 0 (sync, operator),
        // so that route only counts for human accounts.
        let mut members = g.members.clone();
        for e in users.iter().filter(|e| e.gid == g.gid && is_human(e)) {
            if !members.contains(&e.name) {
                members.push(e.name.clone());
            }
        }
        for m in members.iter().filter(|m| *m != "root") {
            // A daemon that can use sudo or docker is never normal; a person
            // often is. Group root itself grants file access rather than a
            // shell, and some packages (brltty) join it, so it stays MEDIUM.
            let daemon = users.iter().any(|e| e.name == *m && !is_human(e));
            let sev = if daemon && g.gid != 0 { Severity::High } else { Severity::Medium };
            out.push(
                Finding::new(
                    sev,
                    "accounts",
                    "Member of root-equivalent group",
                    format!("{} in {}", m, g.name),
                )
                .with_fix(format!("If unexpected, remove: gpasswd -d {} {}", m, g.name)),
            );
        }
    }
}

fn flag_group_passwords(gshadow: &str, out: &mut Vec<Finding>) {
    for line in gshadow.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(hash)) = (f.next(), f.next()) else { continue };
        if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
            continue;
        }
        out.push(
            Finding::new(
                Severity::Medium,
                "accounts",
                "Group has a password",
                format!("{} (anyone who knows it can join with newgrp)", name),
            )
            .with_fix(format!("Remove it: gpasswd -r {}", name)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, uid: u32, gid: u32) -> PwEnt {
        PwEnt {
            name: name.to_string(),
            uid,
            gid,
            home: "/".to_string(),
            shell: "/bin/bash".to_string(),
        }
    }

    #[test]
    fn parses_groups_and_ignores_malformed_rows() {
        let g = parse_group("sudo:x:27:alice,bob\nbad:x:notnum:\nshort:x\nempty:x:50:\n");
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].members, ["alice", "bob"]);
        assert!(g[1].members.is_empty());
    }

    #[test]
    fn password_state_never_leaks_the_hash() {
        assert_eq!(password_state("", "1"), "EMPTY");
        assert_eq!(password_state("!$6$abc", "1"), "locked");
        assert_eq!(password_state("*", ""), "locked");
        assert_eq!(password_state("$6$abc", "19723"), "set 2024-01-01");
        assert_eq!(password_state("$6$abc", ""), "set");
    }

    #[test]
    fn rates_daemon_in_privileged_group_above_person() {
        let users = [user("root", 0, 0), user("www-data", 33, 33), user("alice", 1000, 1000)];
        let groups = parse_group("root:x:0:root\nsudo:x:27:alice,www-data\ngames:x:60:alice\n");
        let mut out = Vec::new();
        flag_groups(&users, &groups, &mut out);
        let got: Vec<_> = out.iter().map(|f| (f.severity, f.detail.as_str())).collect();
        assert_eq!(
            got,
            [(Severity::Medium, "alice in sudo"), (Severity::High, "www-data in sudo")]
        );
    }

    #[test]
    fn primary_gid_zero_counts_for_people_only() {
        let users = [user("root", 0, 0), user("sync", 5, 0), user("eve", 1001, 0)];
        let mut out = Vec::new();
        flag_groups(&users, &parse_group("root:x:0:\n"), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detail, "eve in root");
    }

    #[test]
    fn packaged_daemon_in_group_root_is_not_high() {
        let mut out = Vec::new();
        flag_groups(&[user("brltty", 957, 957)], &parse_group("root:x:0:brltty\n"), &mut out);
        assert_eq!(out[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_only_usable_group_passwords() {
        let mut out = Vec::new();
        flag_group_passwords("a:!::\nb:*::\nc:::\nd:$6$x::\n", &mut out);
        assert_eq!(out.len(), 1);
        assert!(out[0].detail.starts_with("d "));
    }
}
