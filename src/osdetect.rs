//! Detect the distribution from /etc/os-release and classify its family.
//!
//! Caller: `main.rs` builds `HostInfo` from this, and check modules branch
//! on `Family` to pick the right package manager / init system.

use crate::model::HostInfo;
use crate::util;

/// Package-manager / init family that most checks branch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Debian, Ubuntu, Mint, Lubuntu (apt / dpkg, systemd).
    Debian,
    /// Rocky, Fedora, Alma, RHEL, CentOS (dnf / rpm, systemd).
    Rhel,
    /// Alpine (apk, OpenRC, busybox).
    Alpine,
    /// Arch (pacman, systemd).
    Arch,
    /// Anything else: generic checks only.
    Unknown,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Debian => "debian",
            Family::Rhel => "rhel",
            Family::Alpine => "alpine",
            Family::Arch => "arch",
            Family::Unknown => "unknown",
        }
    }
}

/// Parse a KEY=VALUE os-release-style string into (id, id_like, version, pretty).
fn parse_os_release(text: &str) -> (String, String, String, String) {
    let mut id = String::new();
    let mut id_like = String::new();
    let mut version = String::new();
    let mut pretty = String::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match k.trim() {
            "ID" => id = v,
            "ID_LIKE" => id_like = v,
            "VERSION_ID" => version = v,
            "PRETTY_NAME" => pretty = v,
            _ => {}
        }
    }
    (id, id_like, version, pretty)
}

/// Map an ID / ID_LIKE pair to a Family.
fn classify(id: &str, id_like: &str) -> Family {
    let hay = format!("{} {}", id, id_like).to_lowercase();
    // Order matters: check specific tokens.
    const DEB: &[&str] = &["debian", "ubuntu", "linuxmint", "mint", "lubuntu", "pop", "kali"];
    const RH: &[&str] = &["rhel", "fedora", "rocky", "almalinux", "alma", "centos", "ol"];
    if hay.split_whitespace().any(|t| DEB.contains(&t)) {
        Family::Debian
    } else if hay.split_whitespace().any(|t| RH.contains(&t)) {
        Family::Rhel
    } else if hay.split_whitespace().any(|t| t == "alpine") {
        Family::Alpine
    } else if hay.split_whitespace().any(|t| t == "arch" || t == "archarm") {
        Family::Arch
    } else {
        Family::Unknown
    }
}

/// Read kernel release from /proc/sys/kernel/osrelease (fallback: uname).
fn kernel() -> String {
    if let Some(k) = util::read_file("/proc/sys/kernel/osrelease") {
        return k.trim().to_string();
    }
    if let Some(o) = util::run("uname", &["-r"], std::time::Duration::from_secs(2)) {
        return o.stdout.trim().to_string();
    }
    "unknown".to_string()
}

/// Read the hostname.
fn hostname() -> String {
    for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Some(h) = util::read_file(p) {
            let h = h.trim();
            if !h.is_empty() {
                return h.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// Build HostInfo and return it together with the Family.
pub fn detect() -> (HostInfo, Family) {
    // /etc/os-release is the standard; /usr/lib/os-release is the fallback.
    let text = util::read_file("/etc/os-release")
        .or_else(|| util::read_file("/usr/lib/os-release"))
        .unwrap_or_default();
    let (id, id_like, version, pretty) = parse_os_release(&text);
    let family = classify(&id, &id_like);

    let os_id = if id.is_empty() { "unknown".to_string() } else { id };
    let os_pretty = if pretty.is_empty() {
        os_id.clone()
    } else {
        pretty
    };

    let now = util::now_unix();
    let info = HostInfo {
        hostname: hostname(),
        os_id,
        os_pretty,
        os_version: version,
        kernel: kernel(),
        family: family.as_str().to_string(),
        running_as_root: util::euid() == 0,
        timestamp_unix: now,
        timestamp_human: util::fmt_unix(now),
    };
    (info, family)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_distros() {
        assert_eq!(classify("ubuntu", "debian"), Family::Debian);
        assert_eq!(classify("linuxmint", "ubuntu debian"), Family::Debian);
        assert_eq!(classify("rocky", "rhel centos fedora"), Family::Rhel);
        assert_eq!(classify("fedora", ""), Family::Rhel);
        assert_eq!(classify("alpine", ""), Family::Alpine);
        assert_eq!(classify("arch", ""), Family::Arch);
        assert_eq!(classify("nixos", ""), Family::Unknown);
    }

    #[test]
    fn parses_os_release() {
        let s = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04\"\n";
        let (id, like, ver, pretty) = parse_os_release(s);
        assert_eq!(id, "ubuntu");
        assert_eq!(like, "debian");
        assert_eq!(ver, "22.04");
        assert_eq!(pretty, "Ubuntu 22.04");
    }
}
