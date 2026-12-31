# ccdc-inv — read-only Linux inventory & hardening triage

[![build](https://github.com/Alejandro-rojas1/ccdc-inv/actions/workflows/build.yml/badge.svg)](https://github.com/Alejandro-rojas1/ccdc-inv/actions/workflows/build.yml)

One **static** binary for CCDC. It detects the distro from `/etc/os-release` and
runs the matching checks. It **only reads** the system and writes its own JSON
report — it never changes users, services, firewall rules, or files.

Built and tested for the Linux distros most common in CCDC:
Ubuntu 22.04 / 24.04, Rocky 9, Alpine 3.23, Fedora 44, Debian 13 (Arch and
others fall back to generic checks).

## What it reports (each finding is labeled CRITICAL / HIGH / MEDIUM / LOW / INFO / SKIPPED)

- **users** — UID-0 backdoor accounts, empty/duplicate passwords, sudoers
  NOPASSWD / broad grants, SSH `authorized_keys`.
- **accounts** — every local account (UID, groups, shell, password state and
  last change) and every local group with its members; flags members of
  root-equivalent groups (sudo, wheel, docker, disk…), service accounts that can
  log in with a password, duplicate GIDs and group passwords.
- **creds** — `/etc/shadow` hashes cracked against a weak-password wordlist
  (supports yescrypt `$y$`, bcrypt, sha512/256, md5-crypt), Postgres `trust`
  auth, MySQL `skip-grant-tables`, plaintext secrets in `.env` / app configs.
- **ports** — listening TCP/UDP read straight from `/proc/net` and mapped to the
  owning process via `/proc/<pid>/fd` (no dependency on `ss`/`netstat`).
- **services** — running and enabled systemd or OpenRC units (and mismatches:
  enabled but not active, active but not enabled), containers (Docker/Podman),
  and risky services (telnet, ftp, rsh, nfs…).
- **persistence** — cron (flags network/shell payloads), `ld.so.preload`,
  `rc.local`, Alpine `local.d`, `/etc/profile.d`, unexpected SUID/SGID binaries,
  world-writable sensitive files.
- **schedule** — systemd timers (system and per-user) with the command each one
  runs, and queued `at` jobs; flags network/shell payloads.
- **config** — sshd (PermitRootLogin, PermitEmptyPasswords, port), host firewall
  (firewalld/ufw/nft/iptables), SELinux/AppArmor state.
- **settings** — kernel sysctls (ASLR, ptrace, IP forwarding…), core-dump
  handler, password policy (`login.defs`, PAM), sudo `Defaults`, auditd, and
  shadow-file permissions.
- **apps** — application configs for services common in CCDC, flagging default
  credentials and insecure settings (and an INFO "detected" line per app):
  WordPress, MediaWiki, Gitea, Keycloak, Grafana, Magento, Tomcat, Jenkins,
  phpMyAdmin, Nextcloud, Joomla, Drupal, Redis, MongoDB, Elasticsearch, Samba,
  NFS exports, vsftpd/proftpd, Docker daemon, Graylog, minIO, ntopng, jFrog
  Artifactory. Examples: Gitea `INSTALL_LOCK=false`, Keycloak/Grafana/minIO
  default admin passwords, Tomcat `tomcat/tomcat`, Redis with no `requirepass`,
  NFS `no_root_squash`, Docker API on `tcp://0.0.0.0:2375`, ntopng
  `--disable-login`, Artifactory weak DB password / leftover `bootstrap.creds`.
- **system** — hostname, kernel, IPv4 addresses, uptime, active logins.

## Run it (on each box, as root for full coverage)

```sh
./ccdc-inv                 # print summary + findings, write inv_<host>_<ts>.json
./ccdc-inv --no-save       # print only
./ccdc-inv -o base.json    # choose the output path
./ccdc-inv --timeout 180   # raise the package-integrity budget (default 45s)
./ccdc-inv --help
```

The package-integrity scan (`dpkg --verify` / `rpm -Va` / `apk audit` /
`pacman -Qkk`) is capped at **45s** by default so it can't hang while red team is
active; if it's cut short it reports SKIPPED. On a slow box (e.g. Arch, where
`pacman -Qkk` re-hashes every packaged file) pass `--timeout <seconds>` to let it
finish.

### Baseline-and-diff workflow (catch red team changes)

At 9:00 save a baseline, then re-run every ~30 min and diff:

```sh
./ccdc-inv -o base.json              # at start of competition
./ccdc-inv -o now.json               # later
./ccdc-inv diff base.json now.json   # shows NEW / GONE findings
```

`diff` exits nonzero if anything **new** appears at HIGH/CRITICAL — handy in a
watch loop:

```sh
watch -n 300 './ccdc-inv -o /tmp/now.json --no-color >/dev/null; ./ccdc-inv diff /tmp/base.json /tmp/now.json'
```

## Live monitor (`ccdc-inv monitor`)

The same binary can also **watch the box live** and alert on changes and attacks
as they happen — a running complement to the one-shot inventory. It stays
**read-only**: it reports, it never kills processes or blocks IPs.

```sh
./ccdc-inv monitor                      # watch every 15s, log to ccdc-monitor_<host>.jsonl
./ccdc-inv monitor -i 5                  # check every 5 seconds
./ccdc-inv monitor --log /tmp/mon.jsonl  # choose the alert log
./ccdc-inv monitor --once                # baseline + one pass, then exit (for testing)
```

The first tick records a **silent baseline** (so it doesn't alert on everything
already present); after that it alerts only on new activity. Each alert prints to
the terminal and is appended as one JSON line to the log. It detects:

- **new accounts / privilege** — new or changed users and groups, new UID-0 backdoors, new sudoers
  NOPASSWD, new `authorized_keys`;
- **new persistence** — new cron jobs, systemd timers, `at` jobs and enabled
  services, weakened security settings, new SUID binaries, new world-writable
  sensitive files;
- **new listeners & app misconfig** — a port that wasn't open before, a service
  config that changed to an insecure state;
- **suspicious processes** — netcat/socat/nmap/masscan, reverse-shell command
  lines (`/dev/tcp`, `bash -i`…), binaries running out of `/tmp` or `/dev/shm`;
- **scans & brute force** — inbound port scans (one source hitting many local
  ports, via `/proc/net` + conntrack), SSH brute force and logins from new IPs
  (from auth logs), and web scanners (Nmap/nikto/sqlmap/gobuster User-Agents and
  4xx bursts in access logs).

A `--cooldown` (default 600s) stops the same alert repeating every tick. Run as
root for full coverage. Higher-fidelity scan detection (firewall LOG rules,
auditd) needs a config change and so is out of this read-only tool's scope; the
startup banner notes if conntrack is unavailable.

## Getting it onto the boxes

It's one static file, so just copy it:

```sh
scp ccdc-inv user@box:/tmp/ccdc-inv          # normal case
cat ccdc-inv | ssh user@box 'cat > /tmp/ccdc-inv && chmod +x /tmp/ccdc-inv'   # if scp missing (Alpine/TinyCore)
```

## Build it yourself

You need a Rust toolchain and the musl target:

```sh
# one-time toolchain setup (if you don't already have Rust)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup target add x86_64-unknown-linux-musl

# build the static binary
cargo build --release --target x86_64-unknown-linux-musl
# -> target/x86_64-unknown-linux-musl/release/ccdc-inv  (~1 MB, statically linked)
```

Build the **musl** target, not the default glibc one — a glibc binary built on
one distro will not necessarily run on another (e.g. Alpine). The musl build is
fully static and runs anywhere.

Prefer not to build at all? Every push is built in CI (see
`.github/workflows/build.yml`), which refreshes the ready-to-run `dist/ccdc-inv`
in the repo — so you can just clone and run it.

## Accuracy

Automated tests plant **34 known findings** per distro — system-level (backdoor
UID-0 user, weak/empty passwords, SUID shell, malicious cron, `ld.so.preload`,
NOPASSWD sudo, bad sshd, world-writable passwd, rc.local, authorized_keys,
`.env` secret, Postgres trust, listening port) and app-level (WordPress default
salts + weak DB pass, MediaWiki, Gitea unlocked installer + run-as-root,
Keycloak/Grafana/minIO default admin, Tomcat creds, Redis no-auth, NFS
no_root_squash, Samba guest, anonymous FTP, Docker TCP, Graylog default admin,
ntopng login disabled, Artifactory weak DB password + bootstrap.creds):

- **Recall: 204/204 = 100%** across Ubuntu 22.04/24.04, Rocky 9, Alpine 3.23,
  Fedora 44, Debian 13. (Scoring reads only the tool's own output, and app
  configs are planted under real paths like `/opt` and `/etc`.)
- **False positives: 0** CRITICAL/HIGH on clean images, on a real Linux host,
  and on securely-configured app installs (strong passwords → only INFO
  "detected").

The **monitor** has its own harness that plants 13 live events per distro (new
UID-0 user, new user, `authorized_keys`, malicious cron, SUID shell, new
listener, `/tmp` process, reverse-shell command line, SSH brute force, SSH login
from a new IP, web-scanner UA, web 4xx scan, and a port scan) and scores the
JSON-line alert log:

- **Recall: 78/78 = 100%** across Ubuntu 22.04/24.04, Rocky 9, Alpine 3.23,
  Fedora 44, Debian 13.
- **False positives: 0** alerts on an idle box (baseline suppresses pre-existing
  state; only genuinely new activity alerts).

## Scope / limits

- Read-only by design. Hardening is left to you — the `fix:` line on each
  finding tells you what to change.
- Run as root for the credential, process-ownership, and integrity checks;
  without root those are reported as SKIPPED, not silently dropped.
- Package-integrity verification (`dpkg --verify`, `rpm -Va`, `apk audit`) has a
  45s timeout so it can't hang on a busy box.
