//! Shared helpers: safe file reads, bounded command execution, time, perms.
//!
//! Callers: `osdetect.rs` and every module under `src/checks/`.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Read a whole file to a String, returning None on any error (missing,
/// permission denied, non-UTF8). Read-only; never creates or modifies.
pub fn read_file(path: impl AsRef<Path>) -> Option<String> {
    fs::read(path.as_ref()).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// True if the path exists (file, dir, or symlink).
pub fn exists(path: impl AsRef<Path>) -> bool {
    path.as_ref().symlink_metadata().is_ok()
}

/// List directory entry names (not full paths). Empty on error.
pub fn list_dir(path: impl AsRef<Path>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(path.as_ref()) {
        for e in rd.flatten() {
            if let Ok(n) = e.file_name().into_string() {
                out.push(n);
            }
        }
    }
    out
}

/// Result of a bounded command run.
pub struct CmdOut {
    /// Process exited 0. Kept for callers that care about exit status.
    #[allow(dead_code)]
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Run a command with a wall-clock timeout, capturing stdout/stderr.
/// If it overruns, the child is killed and `timed_out` is set.
/// Never runs a shell; args are passed directly (no injection surface).
pub fn run(cmd: &str, args: &[&str], timeout: Duration) -> Option<CmdOut> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }

    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut o) = child.stdout.take() {
        let mut buf = Vec::new();
        let _ = o.read_to_end(&mut buf);
        stdout = String::from_utf8_lossy(&buf).into_owned();
    }
    if let Some(mut e) = child.stderr.take() {
        let mut buf = Vec::new();
        let _ = e.read_to_end(&mut buf);
        stderr = String::from_utf8_lossy(&buf).into_owned();
    }
    // Re-check status; after kill, wait was already called.
    let ok = !timed_out
        && child
            .wait()
            .map(|s| s.success())
            .unwrap_or(false);
    Some(CmdOut { ok, stdout, stderr, timed_out })
}

/// True if a program is found on PATH.
pub fn have(cmd: &str) -> bool {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            if exists(dir.join(cmd)) {
                return true;
            }
        }
    }
    false
}

/// Seconds since the Unix epoch.
pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Format a Unix timestamp as "YYYY-MM-DD HH:MM:SS" in UTC.
/// Uses the civil-from-days algorithm; no external crate.
pub fn fmt_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", y, mo, d, h, mi, s)
}

/// Convert days-since-epoch to (year, month, day). Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Recursively find files named `filename` under `base`, up to `max_depth`
/// directory levels. Skips symlinks. Returns full paths. Read-only.
pub fn find_files(base: &str, filename: &str, max_depth: u32) -> Vec<String> {
    let mut found = Vec::new();
    fn walk(dir: &Path, filename: &str, depth: u32, max: u32, out: &mut Vec<String>) {
        if depth > max || out.len() >= 100 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = p.symlink_metadata() else { continue };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                walk(&p, filename, depth + 1, max, out);
            } else if p.file_name().map(|n| n == filename).unwrap_or(false) {
                out.push(p.to_string_lossy().into_owned());
            }
        }
    }
    if exists(base) {
        walk(Path::new(base), filename, 0, max_depth, &mut found);
    }
    found
}

/// Current effective UID (0 == root).
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// File mode bits (permission + type) via lstat, or None.
pub fn mode_of(path: impl AsRef<Path>) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    path.as_ref().symlink_metadata().ok().map(|m| m.mode())
}

/// True if the file is world-writable (other-write bit set) and not a symlink.
pub fn world_writable(path: impl AsRef<Path>) -> bool {
    match mode_of(&path) {
        Some(m) => (m & 0o002) != 0 && (m & libc::S_IFMT as u32) != libc::S_IFLNK as u32,
        None => false,
    }
}
