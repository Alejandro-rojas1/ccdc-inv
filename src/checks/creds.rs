//! Default / weak credential checks, all local (no login attempts):
//!  1. /etc/shadow hashes tested against a small wordlist.
//!  2. Database configs that allow passwordless / trust auth.
//!  3. Plaintext secrets in common app config files.
//!
//! Caller: `checks::run_all`.

use super::Ctx;
use crate::model::{Finding, Severity};
use crate::util;

/// True if a plaintext password is empty or in the weak wordlist.
/// Shared with `checks::apps` for app-config default-credential checks.
pub(crate) fn looks_weak(pw: &str) -> bool {
    pw.is_empty() || WORDLIST.iter().any(|w| w.eq_ignore_ascii_case(pw))
}

/// Small wordlist of competition-typical weak passwords. The username itself
/// is also tested per-account (added at runtime).
pub(crate) const WORDLIST: &[&str] = &[
    "password", "Password1", "Password123", "password123", "changeme", "admin",
    "administrator", "root", "toor", "letmein", "welcome", "Welcome1", "qwerty",
    "123456", "12345678", "P@ssw0rd", "passw0rd", "cyberpatriot", "ccdc",
    "default", "guest", "test", "user", "abc123", "iloveyou", "monkey",
    "dragon", "football", "secret", "summer", "winter", "spring", "autumn",
];

/// Verify a crypt() hash against a candidate password, dispatching by prefix.
/// Returns true on match. Unsupported schemes return false (reported as skip).
fn hash_matches(hash: &str, candidate: &str) -> bool {
    if hash.starts_with("$y$") || hash.starts_with("$7$") {
        // yescrypt
        use yescrypt::{PasswordVerifier, Yescrypt};
        Yescrypt::default()
            .verify_password(candidate.as_bytes(), hash)
            .is_ok()
    } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        pwhash::bcrypt::verify(candidate, hash)
    } else if hash.starts_with("$6$")
        || hash.starts_with("$5$")
        || hash.starts_with("$1$")
    {
        // sha512, sha256, md5-crypt, DES — pwhash recognizes the format.
        pwhash::unix::verify(candidate, hash)
    } else {
        // $gy$ (gost-yescrypt) and others: not supported here.
        false
    }
}

fn weak_passwords(ctx: &Ctx, out: &mut Vec<Finding>) {
    let Some(shadow) = util::read_file("/etc/shadow") else {
        out.push(Finding::new(
            Severity::Skipped,
            "creds",
            "Weak-password check skipped",
            if ctx.is_root {
                "/etc/shadow not found".to_string()
            } else {
                "need root to read /etc/shadow".to_string()
            },
        ));
        return;
    };

    let mut unsupported = 0usize;
    for line in shadow.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 2 {
            continue;
        }
        let (user, hash) = (f[0], f[1]);
        // Skip locked / disabled / empty (empty handled by users.rs).
        if hash.is_empty() || hash == "!" || hash == "*" || hash.starts_with('!') {
            continue;
        }
        if !hash.starts_with('$') {
            continue;
        }
        // Scheme we cannot verify?
        let supported = ["$y$", "$7$", "$6$", "$5$", "$1$", "$2a$", "$2b$", "$2y$"]
            .iter()
            .any(|p| hash.starts_with(p));
        if !supported {
            unsupported += 1;
            continue;
        }

        let mut found: Option<String> = None;
        // Candidate list: wordlist + the username itself + username+"123".
        let user_pw = user.to_string();
        let user_pw2 = format!("{}123", user);
        let candidates = WORDLIST
            .iter()
            .map(|s| s.to_string())
            .chain([user_pw, user_pw2]);
        for cand in candidates {
            if hash_matches(hash, &cand) {
                found = Some(cand);
                break;
            }
        }
        if let Some(pw) = found {
            out.push(
                Finding::new(
                    Severity::Critical,
                    "creds",
                    "Weak/default password",
                    format!("{} : \"{}\"", user, pw),
                )
                .with_fix(format!("Change immediately: passwd {}", user)),
            );
        }
    }
    if unsupported > 0 {
        out.push(Finding::new(
            Severity::Info,
            "creds",
            "Some password hashes not tested",
            format!("{} account(s) use an unsupported hash scheme", unsupported),
        ));
    }
}

fn database_auth(out: &mut Vec<Finding>) {
    // PostgreSQL pg_hba.conf with 'trust'.
    for base in ["/etc/postgresql", "/var/lib/pgsql", "/var/lib/postgresql"] {
        find_and_check(base, "pg_hba.conf", out, |path, text, out| {
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if l.split_whitespace().last() == Some("trust") {
                    out.push(
                        Finding::new(
                            Severity::High,
                            "creds",
                            "PostgreSQL trust auth",
                            format!("{}: {}", path, l),
                        )
                        .with_fix("Replace 'trust' with scram-sha-256 or md5".to_string()),
                    );
                }
            }
        });
    }

    // MySQL/MariaDB: a config that sets an empty root password or skip-grant.
    for path in [
        "/etc/mysql/my.cnf",
        "/etc/my.cnf",
        "/etc/mysql/mariadb.conf.d/50-server.cnf",
    ] {
        if let Some(text) = util::read_file(path) {
            if text.lines().any(|l| l.trim().replace(' ', "").starts_with("skip-grant-tables")) {
                out.push(
                    Finding::new(
                        Severity::Critical,
                        "creds",
                        "MySQL skip-grant-tables set",
                        path.to_string(),
                    )
                    .with_fix("Remove skip-grant-tables; it disables all authentication"
                        .to_string()),
                );
            }
        }
    }
}

/// Recursively (shallow) find a filename under base and run a checker on it.
fn find_and_check(
    base: &str,
    filename: &str,
    out: &mut Vec<Finding>,
    checker: impl Fn(&str, &str, &mut Vec<Finding>) + Copy,
) {
    fn walk(
        dir: &str,
        filename: &str,
        depth: u32,
        out: &mut Vec<Finding>,
        checker: impl Fn(&str, &str, &mut Vec<Finding>) + Copy,
    ) {
        if depth > 4 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = p.symlink_metadata() else { continue };
            if md.is_dir() {
                walk(&p.to_string_lossy(), filename, depth + 1, out, checker);
            } else if p.file_name().map(|n| n == filename).unwrap_or(false) {
                if let Some(text) = util::read_file(&p) {
                    checker(&p.to_string_lossy(), &text, out);
                }
            }
        }
    }
    if util::exists(base) {
        walk(base, filename, 0, out, checker);
    }
}

/// Look for plaintext secrets in generic `.env` files. App-specific config
/// files (WordPress, Gitea, Grafana, …) are handled in `checks::apps`.
fn plaintext_secrets(out: &mut Vec<Finding>) {
    for root in ["/var/www", "/srv", "/opt", "/home"] {
        scan_env(root, 0, out);
    }
}

fn scan_env(dir: &str, depth: u32, out: &mut Vec<Finding>) {
    if depth > 3 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = p.symlink_metadata() else { continue };
        if md.is_dir() {
            scan_env(&p.to_string_lossy(), depth + 1, out);
        } else if p.file_name().map(|n| n == ".env").unwrap_or(false) {
            if let Some(text) = util::read_file(&p) {
                let has_secret = text.lines().any(|l| {
                    let low = l.to_lowercase();
                    (low.contains("pass") || low.contains("secret") || low.contains("key") || low.contains("token"))
                        && l.contains('=')
                        && l.split_once('=').map(|(_, v)| !v.trim().is_empty()).unwrap_or(false)
                });
                if has_secret {
                    out.push(
                        Finding::new(
                            Severity::Medium,
                            "creds",
                            "Secrets in .env file",
                            p.to_string_lossy().into_owned(),
                        )
                        .with_fix("Restrict perms (chmod 600) and rotate if exposed".to_string()),
                    );
                }
            }
        }
    }
}

pub fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    weak_passwords(ctx, out);
    database_auth(out);
    plaintext_secrets(out);
}
