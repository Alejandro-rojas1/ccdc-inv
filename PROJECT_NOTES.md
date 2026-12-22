# ccdc-inv — Project Notes & Capabilities

A complete record of what this tool does, why it exists, how it was built and
tested, and how to pick the work back up later. Companion file `SOURCE.md`
contains the full source code. User-facing quickstart is in `README.md`.

---

## 1. Context — why this exists

Built for a school CCDC team (Western Regional CCDC invitationals). The next
invitational is **Jan 9, 2027**. The three prior team packets in the parent
folder were analyzed to forecast which Linux distros are most likely to appear
(see `../linux_os_forecast.md`):

- **Top likely boxes:** Ubuntu 22.04 & 24.04, Rocky 9, Alpine 3.23, Fedora 44,
  Debian 13 (plus Mint/Lubuntu spins; Arch/NixOS/TinyCore as curveballs).

`ccdc-inv` is the competition-day tool: on each Linux box it takes a fast,
**read-only** inventory and triages what to harden first.

### Design decisions (agreed up front)
- **One static binary with OS detection**, not a script per distro. Detects the
  distro from `/etc/os-release` and branches internally. One file to copy, one
  code path to trust under pressure.
- **Read-only.** It never changes users, services, firewall rules, or files —
  changing config is how teams break their own scored services. It only writes
  its own JSON report. Hardening stays a human decision; each finding carries a
  `fix:` hint.
- **Static musl build** (`x86_64-unknown-linux-musl`) so a binary compiled on
  the Arch workstation runs on Ubuntu/Alpine/etc. A default glibc build would
  not.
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

Toolchain (already installed on the Arch workstation): rustup + the
`x86_64-unknown-linux-musl` target.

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

**Harness** (in the session scratchpad, not shipped):
- `plant.sh` — runs inside a container, plants **34 known findings** (system +
  app), starts a listener (`tlisten`, a tiny helper binary) on tcp/12345, then
  runs the tool. Each plant echoes a `PLANT <id> <token>` ground-truth line.
- `run_tests.sh` — for each image: run `plant.sh`, score the tool's output
  against the 34 ground-truth signals (recall); then run on a **clean** image
  and count CRITICAL/HIGH (false positives). Also a secure-install test where
  every app is configured *correctly* and must emit only INFO.

**Results (final):**
- **Recall: 204/204 = 100%** (34 findings × 6 distros).
- **False positives: 0** CRITICAL/HIGH on clean images, on the real Arch host,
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

---

## 7. Known limits / caveats

- **Read-only.** It recommends; it does not harden. Fix things yourself using
  the `fix:` lines.
- **Root needed** for shadow cracking, full port→process mapping, and package
  integrity; otherwise those are SKIPPED.
- **systemd** service detection was proven on the real Arch host, not inside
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
    main.rs                  CLI, report printing, JSON save, diff mode
    model.rs                 Finding / Severity / Report types, sorting
    util.rs                  file reads, bounded command run, time, perms, find_files
    osdetect.rs              /etc/os-release parsing + Family classification
    checks/
      mod.rs                 Ctx + run_all registry
      system.rs  users.rs  creds.rs  ports.rs  services.rs
      persistence.rs  integrity.rs  config.rs  apps.rs
  examples/
    tlisten.rs               test-only helper: binds TCP ports (not shipped)
```

---

## 9. Possible next steps (not yet done)

- Add: jFrog `access.config` join/master key exposure, osTicket, Mastodon/Matrix
  chat, WordPress/Magento plugin-version exposure.
- Optional separate **opt-in hardening binary** (deliberate, reversible changes).
- Live MySQL/Postgres socket auth probe — strictly within your own team range.
- Tidy the 39 clippy style lints (collapsible `if let`) — cosmetic only.
- Final validation on a real VM of each target distro with services running.
