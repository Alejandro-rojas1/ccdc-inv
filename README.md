# ccdc-inv — read-only Linux inventory & hardening triage

One **static** binary for CCDC. It detects the distro from `/etc/os-release` and
runs the matching checks. It **only reads** the system and writes its own JSON
report — it never changes users, services, firewall rules, or files.

Built and tested for the distros forecast for the Jan 9 invitational:
Ubuntu 22.04 / 24.04, Rocky 9, Alpine 3.23, Fedora 44, Debian 13 (Arch & others
fall back to generic checks).

## What it reports (each finding is labeled CRITICAL / HIGH / MEDIUM / LOW / INFO / SKIPPED)

- **users** — UID-0 backdoor accounts, empty/duplicate passwords, sudoers
  NOPASSWD / broad grants, SSH `authorized_keys`.
- **creds** — `/etc/shadow` hashes cracked against a weak-password wordlist
  (supports yescrypt `$y$`, bcrypt, sha512/256, md5-crypt), Postgres `trust`
  auth, MySQL `skip-grant-tables`, plaintext secrets in `.env` / app configs.
- **ports** — listening TCP/UDP read straight from `/proc/net` and mapped to the
  owning process via `/proc/<pid>/fd` (no dependency on `ss`/`netstat`).
- **services** — running systemd or OpenRC units, containers (Docker/Podman),
  and risky services (telnet, ftp, rsh, nfs…).
- **persistence** — cron (flags network/shell payloads), `ld.so.preload`,
  `rc.local`, Alpine `local.d`, `/etc/profile.d`, unexpected SUID/SGID binaries,
  world-writable sensitive files.
- **config** — sshd (PermitRootLogin, PermitEmptyPasswords, port), host firewall
  (firewalld/ufw/nft/iptables), SELinux/AppArmor state.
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

## Getting it onto the boxes

It's one static file, so just copy it:

```sh
scp ccdc-inv user@box:/tmp/ccdc-inv          # normal case
cat ccdc-inv | ssh user@box 'cat > /tmp/ccdc-inv && chmod +x /tmp/ccdc-inv'   # if scp missing (Alpine/TinyCore)
```

## Rebuild it on your Arch machine

The toolchain is already installed (rustup + the musl target). To rebuild the
static binary:

```sh
cd ccdc-inv
cargo build --release --target x86_64-unknown-linux-musl
# -> target/x86_64-unknown-linux-musl/release/ccdc-inv  (~850 KB, statically linked)
```

Build **musl**, not the default glibc target — a glibc binary built on Arch
will not run on Ubuntu 22.04 or Alpine.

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
- **False positives: 0** CRITICAL/HIGH on clean images, on a real Arch host, and
  on securely-configured app installs (strong passwords → only INFO "detected").

## Scope / limits

- Read-only by design. Hardening is left to you — the `fix:` line on each
  finding tells you what to change.
- Run as root for the credential, process-ownership, and integrity checks;
  without root those are reported as SKIPPED, not silently dropped.
- Package-integrity verification (`dpkg --verify`, `rpm -Va`, `apk audit`) has a
  45s timeout so it can't hang on a busy box.
