# Sentinel Agent — CVE Protection and Suspicious Behaviour Detection

This document describes the agent's security layer: how it detects
**exploitation of vulnerabilities (CVEs)** and **suspicious behaviour** on
monitored hosts, what each detection reports, which attacks it covers and how
it keeps false alarms down.

The philosophy is deliberately **detection, not prevention**. By default the
agent does not interfere with the system — it observes and reports. The goal
is to catch the *traces* of a successful (or ongoing) exploitation as early as
possible, even when the exploit itself ran unobserved. The optional automatic
response (`checks.security.auto_response`) is described in the README and is
`dry_run` by default.

---

## 1. Threat model

A typical attack chain against a small infrastructure:

```text
  [1] Entry            [2] Privilege escalation  [3] Persistence          [4] Abuse
  ------------------   -----------------------   ----------------------   ------------------
  SSH brute force      local CVE exploit         new SSH key              cryptominer
  vulnerable service   (Dirty Pipe, nf_tables)   cron job / systemd timer reverse shell
  stolen password      SUID binary               new UID 0 account        packet sniffing
                       sudo misconfiguration     LKM rootkit / LD_PRELOAD data exfiltration
```

The agent has detection in **each** of these phases. An attacker who slips
past one layer typically trips over another — e.g. a Dirty Pipe exploit
(phase 2) rewrites `/etc/passwd`, which the critical file integrity check
catches even if the agent never saw the exploit run.

---

## 2. Severity model

Severity is applied centrally when events are sent (`apply_severity_policy`
in `checks/__init__.py`), so no single check or config entry can bypass it:

- **CRITICAL** only for signs of an attack: suspicious processes (reverse
  shell, miner, execution from a temp directory, deleted binary), an active
  `/etc/ld.so.preload`, a non-root UID 0 account, SUID binaries in temp
  directories.
- **WARNING** for everything else that needs attention (operations, hardware,
  file changes).
- **INFO** for maintenance (pending updates, reboot required, needrestart,
  unattended-upgrades, kernel CVE ranges, certificate expiry, zombies, kernel
  taint). Sentinel puts these into the daily summary.

---

## 3. CVE protection

### 3.1 Kernel version against known LPE exploits
**Plugin:** `agent_security_kernel_cve` · **Switch:** `security.scan_cves`

The agent compares the running kernel version (`uname -r`) with a static table
of known, actively exploited **local privilege escalation** vulnerabilities.

| CVE | Nickname | Vulnerable ranges (major.minor.patch) |
|-----|----------|---------------------------------------|
| CVE-2016-5195 | Dirty COW | 2.6.22 – 4.4.25, 4.5 – 4.7.8, 4.8 – 4.8.2 |
| CVE-2021-3493 | OverlayFS cap abuse (Ubuntu) | 3.13 – 5.10.x |
| CVE-2022-0847 | Dirty Pipe | 5.8 – 5.10.101, 5.11 – 5.15.24, 5.16 – 5.16.10 |
| CVE-2024-1086 | nf_tables UAF | 3.15 – 6.1.75, 6.2 – 6.6.14, 6.7 – 6.7.2 |

Distributions fix these CVEs by *backporting* into their kernel without
raising the upstream version, so a match is a risk notice ("verify that your
distribution backported the fix"), not a confirmed vulnerability.
Distribution kernels (`.el*`) skip the range check entirely.

New CVEs are added to `KERNEL_LPE_CVES` in `checks/security_kernel.py`. Format:
`(id, nickname, [(first_affected, first_fixed), ...])`.

### 3.2 Pending security updates
**Plugin:** `agent_security_vulnerability_scan` · **Switches:** `security.scan_cves`, `security.check_system_updates`

- **Debian/Ubuntu** (`apt-get -s upgrade`): apt has no severity and
  unattended-upgrades usually runs once a day, so a pending security update is
  reported only after `security.update_grace_hours` (default 48). The message
  lists the packages.
- **RHEL family** (`dnf check-update --security` + `dnf updateinfo`): severity
  comes from the advisory (Critical / Important / Moderate / Low); only
  packages that really have an update pending are counted. An unreachable
  repository is skipped and a dnf error is never reported as "up to date".

### 3.3 Pending reboot
**Plugin:** `agent_security_reboot_required` · **Switch:** `security.check_system_updates`

An installed kernel or core library fix (glibc, openssl) **does not protect
until the system restarts**. The agent reports when `/var/run/reboot-required`
exists (Debian) or when a newer kernel is installed than the one running
(RHEL), and lists the packages that asked for the restart.

### 3.4 Package integrity and outdated libraries
- `agent_security_package_integrity` (`security.pkg_integrity`): installed
  files against the distribution manifest (`debsums -c` / `rpm -Va`), on a
  configurable cadence.
- `agent_security_needrestart` (`security.check_needrestart`): services still
  running old libraries after an update.

---

## 4. Suspicious behaviour

The detections below report under the plugin
`agent_security_suspicious_activity` and the switch
**`security.monitor_suspicious`**. Each one reports under its own `target`,
so Sentinel shows them separately.

There are two kinds:
- **Event-style** — compares against a *baseline*; on a change it reports
  and moves the baseline. Baselines are **persisted to the state file**, so an
  agent restart does not open a window in which an attacker's change would be
  silently accepted as the new normal.
- **Persistent state** — reports the current state (e.g. "a UID 0 account
  exists") for as long as the problem lasts.

### 4.1 Critical authentication files `[critical_files]`
**Kind:** event-style · **Severity:** WARNING

SHA-256 baseline of `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`. The report
says what changed (accounts added/removed, changed UID or shell; for shadow
only the account names, never the content), when, and who was logged in.
Changes made by the package manager or by Ansible move the baseline silently.

**Covers:** **Dirty COW (CVE-2016-5195)** and **Dirty Pipe (CVE-2022-0847)**
class exploits typically gain root by rewriting `/etc/passwd` or
`/etc/sudoers`. Even without seeing the exploit, the agent sees its *result*.

### 4.2 Persistence: SSH keys, cron, at, timers `[persistence_files]`
**Kind:** event-style · **Severity:** WARNING

Baseline of `authorized_keys` (root and users in `/home`), cron entries
(`/etc/crontab`, `/etc/cron.d`, user crontabs, periodic directories),
`cron.allow/deny`, `at` jobs and systemd timers in `/etc/systemd/system`.
The report carries fingerprints of added/removed keys with their comment.
At the moment of the change the agent collects evidence (who was logged in,
from where, what was running) — see `checks.security.evidence`.

Where `security.forbid_user_ssh_keys` is set, the mere existence of user keys
is a finding (`agent_security_user_ssh_keys`); accounts listed in
`forbid_user_ssh_keys_allow` are not reported, but their keys stay watched.

### 4.3 LD_PRELOAD rootkit `[ld_preload]`
**Kind:** persistent state · **Severity:** CRITICAL

A non-empty `/etc/ld.so.preload`. A system-wide LD_PRELOAD hook is the classic
signature of a **userland rootkit**, which can hide processes, files and
connections from `ps`, `ls`, `ss`.

### 4.4 Unauthorised UID 0 accounts `[uid0_accounts]`
**Kind:** persistent state · **Severity:** CRITICAL

Any account with UID 0 other than `root` — a common **backdoor** that gives
root rights under a less conspicuous name.

### 4.5 Suspicious processes `[processes]`
**Kind:** persistent state · **Severity:** CRITICAL

Walks `/proc` and reports processes:

- **running from temp directories** (`/tmp`, `/var/tmp`, `/dev/shm`);
- **fileless (memfd)** executables;
- **deleted binary** outside system paths (self-deleting payload); package
  upgrades under `/usr`, `/opt`, `/lib`, … are excluded;
- **known cryptominers** by process name (`xmrig`, `xmr-stak`, `minerd`,
  `cpuminer`, `kinsing`, `kdevtmpfsi`);
- **reverse-shell patterns** in the command line (`/dev/tcp` used as input,
  `nc -e`, `socat exec`, `pty.spawn`, perl/php/ruby/python one-liners,
  `exec N<>/dev/tcp`, `msfvenom`/`meterpreter`). A plain port test such as
  `echo > /dev/tcp/host/22` is not a shell and is not reported.

`security.suspicious_ignore` lists substrings of command lines to skip.

### 4.6 SUID binaries in temp directories `[suid_binaries]`
**Kind:** persistent state · **Severity:** CRITICAL

A SUID binary in a temp directory is almost always **exploit staging**.

### 4.7 System-wide SUID/SGID baseline `[suid_baseline]`
**Kind:** event-style · **Severity:** WARNING · **Cadence:** every 10 cycles

Inventory of SUID/SGID files on the whole filesystem (`find / -xdev`). A new
binary is reported; removals are absorbed silently.

### 4.8 sudo/su failure burst `[auth_failures]`
**Kind:** event-style · **Severity:** WARNING · **Threshold:** `security.sudo_fail_threshold` (default 3)

Reads `sudo`/`su` journal entries incrementally (persistent cursor) and
reports when the failures per cycle reach the threshold.

Failed SSH logins are a separate check, `agent_security_auth_failures`
(`security.auth_failures`): judged per connection, so keys refused before a
successful one are not failures; the message names the most frequent source,
the most tried key and its owner from `authorized_keys`.

### 4.9 Promiscuous interfaces `[promisc_interfaces]`
**Kind:** persistent state · **Severity:** WARNING

`IFF_PROMISC` on an interface usually means a **packet sniffer**. Bridge ports
are excluded; `security.promisc_allowed` lists interfaces that are promiscuous
on purpose (e.g. an IDS sensor).

### 4.10 Kernel module baseline `[kernel_modules]`
**Kind:** event-style · **Severity:** WARNING

A newly loaded module is reported (**LKM rootkits** load as kernel modules).

### 4.11 Other checks
- `[immutable_files]` — `chattr +i` on files in temp or persistence paths.
- `[raw_sockets]` (`security.monitor_raw_sockets`) — processes holding raw
  sockets outside an allowlist.
- `agent_security_outbound_monitor` (`security.monitor_outbound`) —
  established connections to ports typical for reverse shells and mining pools.
- `agent_security_priv_groups` (`security.monitor_priv_groups`) — new members
  of sudo, wheel, docker, adm, lxd, root.

---

## 5. Configuration

The relevant part of `/etc/sentinel/agent_config.yaml`:

```yaml
checks:
  security:
    monitor_suspicious: true    # the whole suspicious behaviour module (section 4)
    sudo_fail_threshold: 3      # sudo/su failures per cycle (4.8)
    scan_cves: true             # kernel LPE table (3.1) + security updates (3.2)
    check_system_updates: true  # pending updates (3.2) + reboot required (3.3)
    update_grace_hours: 48      # Debian: grace period before reporting (3.2)
    monitor_root_logins: true   # SSH root sessions
    root_login_ignore_ips: []   # addresses whose root sessions are ignored
```

The agent reads its config at start and on `SIGHUP`. Configuration is not
distributed with the package — set it per host (e.g. with Ansible) and send
`SIGHUP` or restart the service.

---

## 6. Keeping false alarms down

- **Delta filter** — a message is sent only when it *changes*. A persistent
  state is reported once, not every minute. Messages never carry numbers that
  change every cycle (counts are reported as ranges).
- **Event-style baselines** — a legitimate admin change produces *one* report
  and becomes the new baseline; package manager and Ansible changes produce none.
- **Baselines survive restarts** — an attacker cannot "launder" a change by
  waiting for a service restart.
- **System path exclusions** — deleted binaries under `/usr`, `/opt`, `/lib`
  are not reported; reverse-shell patterns target language + socket, not the
  interpreter name.
- **Burst thresholds** — single password typos do not raise an alarm.

---

## 7. Limits

- **Detection first** — without an enabled automatic response nothing is
  blocked.
- **Relies on an intact system** — an advanced kernel rootkit can hide modules
  even from `/proc/modules`. Combine with central logging off the monitored host.
- **Name-based detection** (miners, tunnels) can be defeated by renaming; the
  network signals (ports, connections, interfaces) are the second line.
