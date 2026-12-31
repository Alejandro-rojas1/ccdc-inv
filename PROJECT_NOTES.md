# ccdc-inv — Project Notes & Capabilities

A complete record of what this tool does, why it exists, how it was built and
tested, and how to pick the work back up later. Companion file `SOURCE.md`
contains the full source code. User-facing quickstart is in `README.md`.

---

## 1. Context — why this exists

Built as a competition-day tool for CCDC-style blue-team work: on each Linux box
it takes a fast, **read-only** inventory and triages what to harden first, then
(via `monitor`) watches the box live for changes and intrusions.

It targets the Linux distros most common in CCDC:

- Ubuntu 22.04 & 24.04, Rocky 9, Alpine 3.23, Fedora 44, Debian 13 (plus
  Mint/Lubuntu spins; Arch / NixOS / TinyCore fall back to generic checks).

### Design decisions (agreed up front)
- **One static binary with OS detection**, not a script per distro. Detects the
  distro from `/etc/os-release` and branches internally. One file to copy, one
  code path to trust under pressure.
- **Read-only.** It never changes users, services, firewall rules, or files —
  changing config is how teams break their own scored services. It only writes
  its own JSON report. Hardening stays a human decision; each finding carries a
  `fix:` hint.
- **Static musl build** (`x86_64-unknown-linux-musl`) so a binary compiled on
  one machine runs on Ubuntu/Alpine/etc. A default glibc build would not.
- **Labeled findings** (CRITICAL / HIGH / MEDIUM / LOW / INFO / SKIPPED) so the
  operator fixes the worst things first. Missing-privilege checks report
  SKIPPED, never silently drop.

---

## 2. What it is

- Language: **Rust** (edition 2024), ~2,000 lines across 15 files.
- Output: **~850 KB** statically-linked binary, zero runtime dependencies.
- Dependencies: `serde`/`serde_json` (report JSON), `libc` (euid, file modes),
  `yescrypt` + `pwhash` (verify `/etc/shadow` hashes against a weak wordlist).
- Runs as any user; **run as root** for full coverage (shadow, other users'
  processes, package integrity). Without root those checks return SKIPPED.

---

## 3. Capabilities — everything it identifies

Each check module adds findings to one report. Modules live in `src/checks/`.

### system (`system.rs`)
OS/version, kernel, hostname, IPv4 addresses (from `/proc/net/fib_trie`),
uptime, active login sessions.

### users (`users.rs`)
- Non-root UID-0 accounts (backdoors) — **CRITICAL**
- Empty-password accounts — **CRITICAL**
- Duplicate UIDs — **HIGH**
- sudoers `NOPASSWD` (**HIGH**) and broad `ALL=(ALL) ALL` grants (**MEDIUM**)
- SSH `authorized_keys` in any home dir — **HIGH**
- Interactive accounts list; non-standard hash formats

### accounts (`accounts.rs`) — local files only, no LDAP/SSSD
- One INFO finding per account (groups, shell, home, password state + last
  change date, never the hash) and per group (members), so `diff` is precise
- Member of a root-equivalent group (sudo, wheel, docker, lxd, libvirt, disk,
  shadow, gid 0…) — **MEDIUM**; **HIGH** for a service account (gid 0: MEDIUM)
- Service account with a login shell and a usable password — **MEDIUM**
- Duplicate GIDs, group passwords in `gshadow` — **MEDIUM**

### creds (`creds.rs`) — local only, no login attempts
- `/etc/shadow` hashes cracked against a weak-password wordlist + the username
  — supports **yescrypt `$y$`, bcrypt, sha512/256, md5-crypt** — **CRITICAL**
- PostgreSQL `pg_hba.conf` `trust` auth — **HIGH**
- MySQL/MariaDB `skip-grant-tables` — **CRITICAL**
- Secrets in `.env` files under web roots / home — **MEDIUM**

### ports (`ports.rs`) — no dependency on ss/netstat
- Listening TCP/UDP read straight from `/proc/net/{tcp,tcp6,udp,udp6}`, mapped
  to the owning PID/comm via `/proc/<pid>/fd` socket inodes
- Sockets that cannot be attributed to a process — **MEDIUM**
- Well-known ports INFO, others LOW

### services (`services.rs`)
- Running **systemd** units or **OpenRC** services (Alpine)
- Enabled services, sockets and path units; enabled-but-not-active and
  active-but-not-enabled (INFO)
- Docker/Podman containers, Kubernetes tooling
- Risky services: telnet, rsh/rlogin, vsftpd/proftpd, tftp, xinetd/inetd, NFS,
  rpcbind — **MEDIUM**

### persistence (`persistence.rs`)
- `/etc/ld.so.preload` non-empty (rootkit hook) — **CRITICAL**; `LD_PRELOAD` in
  profiles — **HIGH**
- Cron (system, drop-ins, user spools, Alpine periodic) — **HIGH** if a job
  pulls from the network or spawns a shell, else LOW
- `rc.local` / Alpine `local.d` startup commands
- `/etc/profile.d` scripts (INFO)
- Unexpected SUID/SGID binaries vs a baseline whitelist — **CRITICAL** for
  SUID shells/interpreters, **MEDIUM** otherwise
- World-writable sensitive files (passwd, shadow, sudoers, sshd_config, keys) —
  **HIGH**

### schedule (`schedule.rs`)
- Enabled or active systemd timers, system and per-user, with schedule and
  command, parsed from unit files + drop-ins — **HIGH** if the command pulls
  from the network or spawns a shell, LOW if hand-made, INFO if packaged
- Queued `at` jobs — **HIGH** / LOW by the same rule

### integrity (`integrity.rs`) — per family, 45s timeout
Files that differ from what the package manager shipped:
`dpkg --verify` (Debian), `rpm -Va` (RHEL), `apk audit` (Alpine),
`pacman -Qkk` (Arch). Changes to hot paths (`/bin`, `/sbin`, `/etc/pam`,
`/etc/ssh`, sudoers) — **HIGH**; others LOW.

### config (`config.rs`)
- sshd: `PermitRootLogin yes` (**HIGH**), `PermitEmptyPasswords yes`
  (**CRITICAL**), password-auth enabled, port
- Host firewall: firewalld / ufw / nftables / iptables — flags no-rules /
  inactive as **MEDIUM**
- SELinux (enforcing vs permissive) / AppArmor state

### settings (`settings.rs`) — passing values are listed as INFO
- `core_pattern` handler in a user-writable directory — **CRITICAL**
- sudo `!authenticate`, world-readable shadow files — **HIGH**
- Weak sysctls — **MEDIUM** if no distro ships that value, else LOW
- Password expiry / hash method (`login.defs`), PAM quality + lockout, auditd

### apps (`apps.rs`) — default creds & insecure settings, + INFO "detected" per app
WordPress, MediaWiki, **Gitea**, **Keycloak**, Grafana, Magento, Tomcat,
Jenkins, phpMyAdmin, Nextcloud, Joomla, Drupal, Redis, MongoDB, Elasticsearch,
Samba, NFS exports, vsftpd/proftpd, Docker daemon, **Graylog**, **minIO**,
**ntopng**, **jFrog Artifactory**. Highlights:
- Gitea `INSTALL_LOCK=false` (**CRITICAL**), run-as-root, weak SECRET_KEY/DB
- Keycloak / Grafana / minIO default admin passwords (**CRITICAL**)
- Tomcat `tomcat/tomcat` manager creds, Jenkins security disabled, Docker API on
  `tcp://0.0.0.0:2375` (**CRITICAL**)
- Redis no `requirepass` / `protected-mode no`, MongoDB auth off,
  Elasticsearch security off
- NFS `no_root_squash` / world export, Samba guest, anonymous FTP
- WordPress default salts + weak DB password
- ntopng `--disable-login`, running as root
- Artifactory weak DB password in `system.yaml`, leftover `bootstrap.creds`

### monitor (`watch/`) — live change & intrusion detection
A `ccdc-inv monitor` subcommand that loops (default 15s), records a silent
baseline on tick 1, then alerts only on new activity. Detect-and-alert only;
never changes the system. Alerts stream to the terminal and append as JSON lines
to `ccdc-monitor_<host>.jsonl`. A per-alert cooldown (default 600s) suppresses
repeats.
- **snapshot delta** (`watch/snapshot.rs`) — re-runs the state checks (users,
  accounts, ports, services, persistence, schedule, config, settings, apps; integrity skipped for speed) and
  diffs against the previous tick by `Finding::key()`: new users / UID-0 /
  sudoers / authorized_keys, new cron / SUID / world-writable, new listeners,
  changed service config, new app misconfig.
- **processes** (`watch/procs.rs`) — new PIDs each tick; flags netcat/ncat/socat/
  nmap/masscan/hydra/… , reverse-shell command lines (`/dev/tcp`, `bash -i`,
  `mkfifo`, `nc -e`…), and ELFs executing from `/tmp`, `/dev/shm`, `/var/tmp`.
- **connections** (`watch/conns.rs`) — rapid sub-sampling of `/proc/net/tcp*` +
  `/proc/net/nf_conntrack`; flags one remote IP touching ≥20 distinct local
  (sub-ephemeral) ports within 30s as a port scan. Ephemeral local ports
  (our outbound) are excluded, so a busy client is not mistaken for a scan.
- **logs** (`watch/logs.rs`) — offset-tailing of auth logs (auth.log / secure /
  messages) and web access logs (nginx/apache/httpd): SSH brute force (≥8 fails/
  IP in 120s), SSH login from a new source IP, web-scanner User-Agents (nmap,
  nikto, sqlmap, gobuster, masscan, nuclei, wpscan…), and 4xx bursts (≥25/IP).

---

## 4. Usage

```sh
./ccdc-inv                 # summary + findings, writes inv_<host>_<ts>.json
./ccdc-inv --no-save       # print only
./ccdc-inv -o base.json    # choose output path
./ccdc-inv --timeout 180   # raise the package-integrity budget (default 45s)
./ccdc-inv --no-color      # plain text
./ccdc-inv --help
./ccdc-inv diff OLD NEW    # compare two saved reports (NEW / GONE findings)
./ccdc-inv monitor         # live watch (every 15s); alerts to terminal + JSONL log
./ccdc-inv monitor -i 5    # check every 5s
./ccdc-inv monitor --once  # baseline + one detection pass, then exit
```

The package-integrity check is capped at 45s (`--timeout <seconds>` to change
it); if cut short it reports SKIPPED rather than hanging. The cap matters on slow
boxes like Arch, where `pacman -Qkk` re-hashes every packaged file.

**Baseline / diff workflow** — catch red-team changes:
```sh
./ccdc-inv -o base.json              # at 09:00
./ccdc-inv -o now.json               # later
./ccdc-inv diff base.json now.json   # exits nonzero if new HIGH/CRITICAL appear
```

**Exit codes:** 10 = a CRITICAL present, 11 = a HIGH present, 0 = neither.

**Deploy** (one static file):
```sh
scp ccdc-inv user@box:/tmp/ccdc-inv
cat ccdc-inv | ssh user@box 'cat > /tmp/ccdc-inv && chmod +x /tmp/ccdc-inv'  # scp-less
```

---

## 5. Build

Toolchain: rustup + the `x86_64-unknown-linux-musl` target
(`rustup target add x86_64-unknown-linux-musl`).

```sh
cd ccdc-inv
cargo build --release --target x86_64-unknown-linux-musl
# -> target/x86_64-unknown-linux-musl/release/ccdc-inv
```

Release profile: `strip=true, lto=true, codegen-units=1, panic="abort"`.

---

## 6. Testing — methodology & results

Tested in Podman containers for all six target distros (images: ubuntu:22.04,
ubuntu:24.04, rockylinux:9, alpine:3.23, fedora:44, debian:13).

**Harness** (dev-only test scripts, not shipped in the repo):
- `plant.sh` — runs inside a container, plants **34 known findings** (system +
  app), starts a listener (`tlisten`, a tiny helper binary) on tcp/12345, then
  runs the tool. Each plant echoes a `PLANT <id> <token>` ground-truth line.
- `run_tests.sh` — for each image: run `plant.sh`, score the tool's output
  against the 34 ground-truth signals (recall); then run on a **clean** image
  and count CRITICAL/HIGH (false positives). Also a secure-install test where
  every app is configured *correctly* and must emit only INFO.

**Results (final):**
- **Recall: 204/204 = 100%** (34 findings × 6 distros).
- **False positives: 0** CRITICAL/HIGH on clean images, on a real Linux host,
  and on securely-configured app installs (Ubuntu/Rocky/Alpine).
- Unit tests: 2/2 (os-release parsing, distro classification). Clippy: 0 errors
  (39 cosmetic style lints remain).

**Harness bug found & fixed (important for trust):** an early run reported 100%
but was partly false — the tool binaries were mounted read-only *at* `/opt`, so
plants writing under `/opt` (Tomcat, jFrog) failed to create files, and the
scorer was matching its own `PLANT` echo lines. Fixed by (a) mounting binaries
at `/tools` so `/opt` is writable (real Tomcat/jFrog/Gitea/Keycloak live in
`/opt`), and (b) scoring only the tool's output after the `=== RUNNING TOOL ===`
marker. That exposed one real miss (minIO on Alpine, no `/etc/default/`), fixed
by adding Alpine's `/etc/conf.d/minio` path. Re-run from scratch: genuine 100%.

**Monitor harness** (`monitor_plant.sh` + `monitor_test.sh`, dev-only, not shipped):
runs the live monitor inside each container, plants **13 timed events** after the
baseline (new UID-0 user, new user, authorized_keys, malicious cron, SUID shell,
new listener, `/tmp` ELF process, reverse-shell command line, SSH brute force,
SSH login from new IP, web-scanner UA, web 4xx burst, port scan), waits a few
ticks, stops the monitor, and scores the JSON-line log. Also runs each image
idle (no events) to count false positives.
- **Recall: 78/78 = 100%** (13 events × 6 distros).
- **False positives: 0** on an idle box (all six) and on a real Linux host.
- Unit tests for the scan-table parser (completed + conntrack half-open) and the
  log parsers (sshd IP extraction, HTTP status, bad-octet rejection).
- One cross-shell gotcha fixed during testing: a reverse-shell test using
  `sh -c 'exec …/dev/tcp…'` exited instantly (failed `exec` redirection) and, on
  bash/busybox, `sh -c 'sleep' '<marker>'` exec-replaced itself with `sleep`
  (dropping the `$0` marker). Using a compound `-c` string that carries the
  marker made the process persist and be detected on all six distros.

---

## 7. Known limits / caveats

- **Read-only.** It recommends; it does not harden. Fix things yourself using
  the `fix:` lines.
- **Root needed** for shadow cracking, full port→process mapping, and package
  integrity; otherwise those are SKIPPED.
- **systemd** service detection was proven on a real Linux host, not inside
  containers (no init as PID 1 there). Worth a final check on a real VM.
- App admin passwords that live in a database/Redis (Keycloak, Graylog admin,
  Artifactory admin, ntopng admin/admin1) can't be verified from disk — the tool
  flags the on-disk signals (auth-disabled flags, DB creds, bootstrap files) and
  leaves a reminder, rather than guessing.
- "100% / 0 FP" is against the planted fixtures and secure-config checks — a real
  box with an unusual config path could still miss or misfire.
- **Competition rule check:** confirm with coach / Black Team that pre-built
  tooling is allowed and that this doesn't trip the packet's AI-on-injects rule
  (that rule targets injects, but worth clearing).

---

## 8. File map

```
ccdc-inv/
  Cargo.toml                 deps + release profile
  README.md                  user-facing quickstart
  PROJECT_NOTES.md           this file
  SOURCE.md                  full source dump
  src/
    main.rs                  CLI, report printing, JSON save, diff + monitor dispatch
    model.rs                 Finding / Severity / Report types, sorting
    util.rs                  file reads, bounded command run, time, perms, find_files
    osdetect.rs              /etc/os-release parsing + Family classification
    checks/
      mod.rs                 Ctx + run_all registry
      system.rs  users.rs  accounts.rs  creds.rs  ports.rs  services.rs
      persistence.rs  schedule.rs  integrity.rs  config.rs  settings.rs  apps.rs
    watch/
      mod.rs                 monitor loop, baseline, cooldown, terminal + JSONL alerts
      snapshot.rs            fast state snapshot (reuses checks, skips integrity)
      procs.rs               suspicious new-process detection
      conns.rs               port-scan detection from /proc/net + conntrack
      logs.rs                SSH brute force / new-login / web-scanner log tailing
  examples/
    tlisten.rs               test-only helper: binds TCP ports (not shipped)
    tconnect.rs              test-only helper: holds connections for scan tests (not shipped)
```

---

## 9. Possible next steps (not yet done)

- Add: jFrog `access.config` join/master key exposure, osTicket, Mastodon/Matrix
  chat, WordPress/Magento plugin-version exposure.
- Optional separate **opt-in hardening binary** (deliberate, reversible changes).
- Live MySQL/Postgres socket auth probe — strictly within your own team range.
- Tidy the 39 clippy style lints (collapsible `if let`) — cosmetic only.
- Final validation on a real VM of each target distro with services running.
