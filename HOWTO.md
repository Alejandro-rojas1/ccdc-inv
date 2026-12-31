# How to Use ccdc-inv (Plain-English Guide)

This guide is for anyone on the team who just wants to **run the tool**, not
build it. No Rust, no compiler, no setup — you download one file and run it.

> The ready-to-run program lives in the repo at `dist/ccdc-inv` and is rebuilt
> automatically by CI on every change, so you can clone and run it with no build
> tools. (If you forked it to a different location, swap the repo URL below.)

---

## 1. What is this thing?

`ccdc-inv` is a single small program you run on a Linux box during the
competition. In a few seconds it tells you:

- who can log in and whether any passwords are weak or blank,
- what ports are open and which program owns each one,
- what services and containers are running,
- common attacker hiding spots (bad cron jobs, rootkit hooks, sneaky SUID
  files),
- misconfigured apps (default admin passwords, open installers, etc.),
- and whether the firewall, SSH, and SELinux are set up safely.

It **only looks** — it never changes anything on the system. The only file it
writes is its own report (and only if you ask it to). Think of it as a fast
"what's wrong here and what should I fix first?" scanner.

Every result is tagged with a severity so you fix the scariest things first:

`CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `INFO` → `SKIPPED`

(`SKIPPED` just means "I couldn't run this check" — usually because you didn't
run it as root.)

---

## 2. Get it WITHOUT installing Rust or a compiler

The program is a **single self-contained file**. It already has everything baked
in, so you don't need Rust, `cargo`, libraries, or anything else. Pick one of the
two ways below.

### Option A — Download just the one file (fastest)

```sh
# Download the ready-to-run program
curl -L -o ccdc-inv https://raw.githubusercontent.com/Alejandro-rojas1/ccdc-inv/master/dist/ccdc-inv

# Make it runnable
chmod +x ccdc-inv

# Run it (use sudo for the full picture — see section 5)
sudo ./ccdc-inv
```

No `curl`? Use `wget` instead:

```sh
wget -O ccdc-inv https://raw.githubusercontent.com/Alejandro-rojas1/ccdc-inv/master/dist/ccdc-inv
chmod +x ccdc-inv
sudo ./ccdc-inv
```

### Option B — Clone the whole repo

```sh
git clone https://github.com/Alejandro-rojas1/ccdc-inv.git
cd ccdc-inv
chmod +x dist/ccdc-inv      # prebuilt program lives in the dist/ folder
sudo ./dist/ccdc-inv
```

That's it. Because the program is **statically linked**, the same downloaded
file runs on Ubuntu, Debian, Rocky, Fedora, Alpine, and more — no per-distro
versions to worry about.

---

## 3. Run it — the basics

```sh
sudo ./ccdc-inv
```

You'll see a short header (which machine, which OS), a one-line **summary** of
how many issues were found at each severity, then the findings themselves
sorted worst-first. Each finding has three parts:

```
[CRITICAL] Non-root account with UID 0   (users)      <- what and how bad
           backdoor (uid=0, shell=/bin/bash)          <- the specifics
           fix: Backdoor-style account. ... userdel backdoor   <- what to do
```

By default it also saves a report file named like `inv_<hostname>_<number>.json`
in the current folder. Use `--no-save` if you don't want that.

---

## 4. Flags — what each one does

| Flag | Plain-English meaning |
|------|-----------------------|
| *(no flags)* | Scan the machine, print results, and save a `.json` report. |
| `--no-save` | Scan and print, but **don't** write a report file. |
| `-o <file>` or `--output <file>` | Save the report to a filename **you** choose, e.g. `-o base.json`. |
| `-t <seconds>` or `--timeout <seconds>` | How long to allow the slow "package integrity" check (default **45**). Raise it on a slow machine so that check can finish instead of being skipped. |
| `--no-color` | Plain text with no colors — good for saving output to a file or log. |
| `--color` | Force colors on, even when sending output to a file. |
| `-h` or `--help` | Show the built-in help and exit. |
| `diff <old> <new>` | Compare two saved reports and show what **changed** (see section 6). |

Examples:

```sh
sudo ./ccdc-inv --no-save                 # just show me, don't save a file
sudo ./ccdc-inv -o start.json             # save the report as start.json
sudo ./ccdc-inv --timeout 300             # let the slow check run up to 5 min
sudo ./ccdc-inv --no-color > report.txt   # save a plain-text copy
./ccdc-inv --help                         # see all options
```

---

## 5. Run it as `root` (important)

Some of the most useful checks need root to read protected files like
`/etc/shadow` (where password hashes live). If you run it as a normal user, those
checks show up as **SKIPPED** instead of giving answers. So on a real box:

```sh
sudo ./ccdc-inv
```

Running as root is safe here — remember, the tool never changes anything.

---

## 6. The "what changed?" trick (baseline + diff)

This is the tool's best feature during a competition. Take a snapshot at the
start, then compare against it later to **spot what the attackers changed**.

```sh
# At the very start of the round:
sudo ./ccdc-inv -o base.json

# Any time later:
sudo ./ccdc-inv -o now.json

# See what's new or gone since the start:
./ccdc-inv diff base.json now.json
```

The diff prints two lists: **NEW** findings (appeared since your baseline — a new
user, a new open port, a new cron job = likely red team) and **GONE** findings
(things that disappeared). It's the fastest way to catch someone tampering with
a box.

You can even run it on a loop so it re-checks every 5 minutes:

```sh
watch -n 300 'sudo ./ccdc-inv -o /tmp/now.json --no-color >/dev/null; ./ccdc-inv diff /tmp/base.json /tmp/now.json'
```

---

## 6b. Live monitor (watch the box while you work)

Instead of taking snapshots by hand, you can leave the monitor running and it
will **alert you the moment something changes or an attack happens**:

```sh
sudo ./ccdc-inv monitor
```

Leave that running in a terminal (or a `tmux` pane) for the whole round. The
first few seconds it quietly learns what "normal" looks like, then it prints a
line every time it sees something new, and also writes each alert to a file
(`ccdc-monitor_<host>.jsonl`) so you have a timestamped record.

What it shouts about:

- someone **adds a user** (especially a UID-0 backdoor), a **sudo rule**, or an
  **SSH key**;
- a new **cron job**, a new **SUID program**, or a new **open port**;
- a **suspicious program** starts — netcat, nmap, a reverse shell
  (`bash -i`, `/dev/tcp/...`), or anything running out of `/tmp`;
- someone **scans your ports**, **brute-forces SSH**, logs in from a **new IP**,
  or points a **web scanner** (nmap, nikto, sqlmap, gobuster) at you.

Useful options:

```sh
sudo ./ccdc-inv monitor -i 5                 # check every 5 seconds (default 15)
sudo ./ccdc-inv monitor --log /tmp/mon.jsonl # choose where the alert log goes
sudo ./ccdc-inv monitor --once               # one check then exit (just to try it)
```

It **never changes anything** — it only tells you what it sees, so you decide
what to do. Run it with `sudo` so it can see every process and log.

---

## 7. Putting it on the competition boxes

It's one file, so copying it over is easy:

```sh
# Normal copy over SSH:
scp ccdc-inv user@THE-BOX:/tmp/ccdc-inv

# If scp isn't available (e.g. minimal Alpine):
cat ccdc-inv | ssh user@THE-BOX 'cat > /tmp/ccdc-inv && chmod +x /tmp/ccdc-inv'

# Then on that box:
ssh user@THE-BOX 'sudo /tmp/ccdc-inv -o /tmp/base.json'
```

---

## 8. What it uncovers (full list, plain English)

**Accounts & passwords**
- Extra accounts that secretly have root powers (UID 0) — classic backdoor
- Accounts with **blank** passwords
- Accounts whose password is weak or a common default (it actually tests the
  password hashes against a wordlist)
- Two accounts sharing the same ID
- `sudo` rules that let someone become root with no password
- SSH login keys sitting in people's accounts (attackers plant these to get back
  in)
- Every local account and group, who is in which group, and who has root-like
  power through a group such as `sudo` or `docker`

**Open ports & running programs**
- Every port that's listening, and **which program** is behind it
- Ports it can't trace back to a program (possible hidden process)
- Running services (systemd or Alpine's OpenRC) and any Docker/Podman containers
- Services set to start at boot, and any that should be running but aren't
- Dangerous legacy services like telnet or anonymous FTP

**Attacker persistence (how they stay in)**
- Scheduled jobs (cron) — flagged loudly if a job downloads from the internet or
  launches a shell
- Other scheduled tasks: systemd timers and queued `at` jobs
- Rootkit-style library hooks (`/etc/ld.so.preload`)
- Startup scripts (`rc.local`, Alpine `local.d`)
- Sneaky **SUID** files — especially a shell or scripting language set to run as
  root (an instant takeover trick)
- Critical files (like the password file) that everyone can write to

**System & config safety**
- SSH settings: can root log in? are empty passwords allowed? what port?
- Is there a firewall, and does it actually have rules?
- Is SELinux/AppArmor turned on?
- Kernel protections, password rules, audit logging, and sudo settings
- Files that were changed from what the OS originally installed (tampering)

**Misconfigured apps** (flags default/weak credentials and insecure settings, and
notes which apps it found):
WordPress, MediaWiki, Gitea, Keycloak, Grafana, Magento, Tomcat, Jenkins,
phpMyAdmin, Nextcloud, Joomla, Drupal, Redis, MongoDB, Elasticsearch, Samba,
NFS shares, FTP, Docker, Graylog, minIO, ntopng, and jFrog Artifactory.
Examples it catches: a Gitea install left open for takeover, Grafana/Keycloak/
minIO still on their default admin password, Tomcat with `tomcat/tomcat`, Redis
with no password, NFS shares exported to everyone, the Docker remote API left
wide open, and an ntopng web UI with login turned off.

**System facts** (just-so-you-know info): hostname, OS, kernel, IP addresses,
uptime, who's logged in.

---

## 9. Good to know

- **It never changes the system.** It reads and reports; fixing is up to you
  (each finding tells you how).
- **0 doesn't mean perfect.** It catches a lot, but a box with an unusual setup
  could still hide something. Use it as a fast first pass, not the final word.
- **SKIPPED = run it as root.** If you see SKIPPED lines, re-run with `sudo`.
- **Check the rules.** Before the event, confirm with your coach that bringing a
  pre-made tool is allowed.

---

## 10. (For maintainers) How the prebuilt binary stays current

You don't have to build or upload anything by hand. A GitHub Actions workflow
(`.github/workflows/build.yml`) runs on every push: it builds the static musl
binary and commits the refreshed `dist/ccdc-inv` back to the repo. So the
download links in section 2 always serve the latest build, and `git clone`
users always get a ready-to-run binary.

To change the code: edit the Rust sources, push, and let CI update `dist/`. To
build locally instead (optional), see "Build it yourself" in the README.

That's the whole point of the static build: it's compiled once, in CI, and
everyone else just downloads and runs — no Rust needed on their end.
