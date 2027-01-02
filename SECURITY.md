# Sentinel Agent — CVE Protection and Suspicious Behaviour Detection

This document describes the agent's security layer: how it detects
**exploitation of vulnerabilities (CVEs)** and **suspicious behaviour** on
monitored hosts, what each detection reports, which attacks it covers and how
it keeps false alarms down.

The philosophy is deliberately **detection, not prevention**. By default the
agent does not interfere with the system — it observes and reports. The goal
is to catch the *traces* of a successful (or ongoing) exploitation as early as
possible, even when the exploit itself ran unobserved. The optional automatic
response (`checks.security.auto_response`) is described in [REFERENCE.md](REFERENCE.md#7-evidence-collection--automatic-response) and is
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
  directories, a web shell, a read of the decoy file, changed files of the
  agent or somebody attached to it, truncated logs, an altered record of
  reactions, banned brute force sources and account escalation.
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
Distribution kernels (`.el*`, Debian and Ubuntu) skip the range check entirely.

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
  Without root, dnf runs in a root unit of its own, so repositories only root
  can reach are checked too. It is the one root helper unit with network access:
  dnf, as root, reads data from the configured repositories, as it does when the
  administrator runs it. It accepts no input from the agent, installs nothing,
  imports no key, writes only to `/var/cache/sentinel-agent-dnf`
  (`ProtectSystem=strict`), keeps the capability `CAP_DAC_READ_SEARCH` only and
  is limited in memory, CPU and time. A compromised agent can ask for the result,
  not choose what runs, and asking again does not run dnf again.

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

### 4.1 Critical system files `[critical_files]`
**Kind:** event-style · **Severity:** WARNING

SHA-256 baseline of `/etc/passwd`, `shadow`, `group`, `gshadow`, `sudoers` and
`sudoers.d`, `sshd_config(.d)`, `pam.d`, `security`, `login.defs`,
`nsswitch.conf`, `profile(.d)`, `environment`, `ld.so.preload`, `ld.so.conf(.d)`,
systemd services, timers, drop-ins, `.path` and `.socket` units in
`/etc/systemd/system`, `/etc/rc.local`, udev rules, root's and the system bash
startup files and the journald, rsyslog and auditd configuration; apt
configuration and sources, `yum.repos.d`; `modprobe.d`, `modules-load.d`, polkit
rules, NetworkManager `dispatcher.d`, `update-motd.d`, `bashrc` and zsh startup
files; `/etc/systemd/user`, units under `/usr/local/lib/systemd` and lingering
(`/var/lib/systemd/linger`); `/etc/hosts`, `fstab`, `shells`, `hosts.allow` and
`hosts.deny`. A new file in
a watched directory is a change; a new one in `yum.repos.d` or
`sources.list.d` is reported only if it is still there at the next check (one
added and removed between two checks is not seen in the report).
`security.extra_critical_files` adds patterns,
`security.critical_files_ignore` leaves paths out. The report
says what changed (accounts added/removed, changed UID or shell; for shadow
only the account names, never the content), when, and who was logged in.
A change made by the package manager moves the baseline silently, but only where the package can prove it: rpm does not
compare the content of `passwd`, `shadow`, `group`, `gshadow` or `ld.so.conf`, so their changes are always reported. A
change made by Ansible is reported; the finding says that the file carries its comment.

**Covers:** **Dirty COW (CVE-2016-5195)** and **Dirty Pipe (CVE-2022-0847)**
class exploits typically gain root by rewriting `/etc/passwd` or
`/etc/sudoers`. Even without seeing the exploit, the agent sees its *result*.

### 4.2 Persistence: SSH keys, cron, at, timers `[persistence_files]`
**Kind:** event-style · **Severity:** WARNING

Baseline of `authorized_keys` (root, users in `/home` and local accounts with a login shell and a home elsewhere), cron entries
(`/etc/crontab`, `/etc/cron.d`, user crontabs, periodic directories),
`cron.allow/deny`, `at` jobs and systemd timers in `/etc/systemd/system`; the units, drop-ins and enabling links users
keep in `~/.config/systemd/user` and `~/.local/share/systemd/user` (a directory reached through a link is left out; at
most 100 per account and 1000 in all, shared evenly, the homes not watched whole are named in `persistence_coverage`;
a unit over 64 KiB is compared by size and change time); and
what `sshd -T` names besides the default places: other `AuthorizedKeysFile` paths and the `AuthorizedKeysCommand`
program. `sshd` is asked again only when its configuration changed, otherwise hourly. A change of a user unit or of a
file only `sshd -T` names is reported, never reacted on (key files named `authorized_keys*` excepted).
The report carries fingerprints of added/removed keys with their comment.
At the moment of the change the agent collects evidence (who was logged in,
from where, what was running) — see `checks.security.evidence`. Keys and crontabs of others are read by the root
helper: watched persistence files only, secrets redacted.

To say whose key an open SSH session used, the agent asks the helper (`key_comments`) for the comments of given key
fingerprints in the key files of given accounts; it gets fingerprint and comment back, never a key or another line. The
comment is text the editor of that file chose: control characters are removed and it is cut to 60 characters. A key is
named only from sshd's record of the session's own process.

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
- **fileless (memfd)** executables; `lxc-attach` (every `pct exec` on Proxmox) runs from memory by design and is left out
  when its content is that of the installed `/usr/bin/lxc-attach`;
- **deleted binary** outside system paths (self-deleting payload); package
  upgrades under `/usr`, `/opt`, `/lib`, … are excluded;
- **known cryptominers** by process name (`xmrig`, `xmr-stak`, `minerd`,
  `cpuminer`, `kinsing`, `kdevtmpfsi`);
- **reverse-shell patterns** in the command line (`/dev/tcp` used as input,
  `nc -e`, `socat exec`, `pty.spawn`, perl/php/ruby/python one-liners,
  `exec N<>/dev/tcp`, `msfvenom`/`meterpreter`). A plain port test such as
  `echo > /dev/tcp/host/22` is not a shell and is not reported. The first 4096
  characters are searched line by line; code given to a shell or Python with `-c`
  is searched whole (up to 64 kB), also across its lines, for an interactive shell
  on `/dev/tcp` and for a socket put in place of stdin (`dup2`).

A program started through the dynamic loader (`ld-linux*.so`) counts as that program when it is given by an absolute path.
**Not covered:** a script in a temp directory run by an interpreter (package installation and administration tools do
that all the time), a relative path or a path through `/proc/<pid>/root` given to the loader, encoded code and code read from a file or from stdin.

`security.suspicious_ignore` lists processes to skip. An entry that is an **absolute path without spaces** names a
program, or a directory with everything under it. It is compared with the executable of the process, or with the script
an interpreter installed under `/usr`, `/opt`, … was given (only harmless options may stand before the script), never
with other arguments.

**Any other entry** (a name, a fragment, a command with arguments) is still a substring of the command line (for the
`escalation:*` triggers also of the executable). A local user chooses their own command line, so anyone who knows or
guesses such an entry can hide a process. The agent reports these entries (`agent_self_config` / `suspicious_ignore`);
replace them with paths.

What a path entry still trusts: whoever can write to that path can put a program there (avoid `/tmp`, `/var/tmp`,
`/dev/shm` and homes); somebody who runs an ignored script can inject code into its interpreter (`BASH_ENV`,
`PYTHONPATH`); and a process may rewrite its own command line. Give the resolved path, not a symlink to it.

### 4.6 SUID binaries in temp directories `[suid_binaries]`
**Kind:** persistent state · **Severity:** CRITICAL

A SUID binary in a temp directory is almost always **exploit staging**. Directories closed to others (0700) are searched
by the root helper every 10 cycles.

### 4.7 System-wide SUID/SGID baseline `[suid_baseline]`
**Kind:** event-style · **Severity:** WARNING · **Cadence:** every 10 cycles

Inventory of SUID/SGID files on the root file system and, taking turns, on the other local file systems mounted without
`nosuid`. A new binary is reported and the finding stays open for a day; removals are absorbed silently.

### File capabilities `[file_capabilities]`
**Kind:** event-style · **Severity:** WARNING

Files with the `security.capability` attribute (`setcap`), found on the same walk as the SUID/SGID files and reported
when one is new or its capabilities differ. Only files somebody may execute are looked at; capabilities of the root of a
user namespace are left out. The first scan of a file system is its baseline.

### 4.8 sudo/su failure burst `[auth_failures]`
**Kind:** event-style · **Severity:** WARNING · **Threshold:** `security.sudo_fail_threshold` (default 3)

Reads the journal entries written by `sudo` and `su` themselves (not those that only carry their name) incrementally (persistent cursor) and
reports when the failures per cycle reach the threshold.

Failed SSH logins are a separate check, `agent_security_auth_failures`
(`security.auth_failures`): judged per connection, so keys refused before a
successful one are not failures. Only journal entries of root's `sshd` count towards a ban; a log file (no journal)
is reported and never banned from. The message names the most frequent source,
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
  and becomes the new baseline; a change the package manager can prove as its own produces none. Changes made by
  Ansible are reported (4.1).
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
- **I/O hang** (`kernel.monitor_io_hangs`) counts processes in state D over two rounds. A process that only waits for its
  own child after `vfork()` is left out when the root helper can tell; without it such processes are reported as before.
  A user who can mount a file system of their own (FUSE) can still make processes really wait.
- **Failed logins** are kept in memory for the window, counted per source and 10 seconds: beyond 50,000 such entries the
  sources of the oldest are forgotten (the number of failures is not).
- **Name-based detection** (miners, tunnels) can be defeated by renaming; the
  network signals (ports, connections, interfaces) are the second line.

---

### What the services themselves may do

| Unit | Runs as | Limits |
|---|---|---|
| `sentinel-agent` | its own account | no capability, no new privileges, files it creates are closed to other accounts |
| `sentinel-agent-root@` (reads) | root | read-only file system, no network, only the capabilities reading needs, system calls limited to `@system-service` |
| `sentinel-agent-updates@` | root | read-only file system except its cache, network for dnf, one capability |
| `sentinel-agent-act@`, `sentinel-agent-decoy@` (interventions) | root | no network, no capability for modules, hardware, clock, device nodes or reboot |

The limits of the root units stop mistakes and simple exploits. They are not a wall around somebody who already runs
their own code in one of them: root can ask systemd for a unit without limits. That is why the helpers accept only a
fixed list of requests.

The agent's own unit deliberately leaves out options that would blind a check: a private `/tmp` or `/dev` (programs in
temporary directories, graphics cards and sensors), hidden processes (`ProtectProc`), a closed `/home`, a read-only file
system (every file system would look read-only to the check that watches for it). It has no address list, because the
server may be anywhere; where it is known, a drop-in with `IPAddressDeny=any` and `IPAddressAllow=` for the server, DNS
and everything the checks connect to adds one.

## 8. Approvals and limits: what is enforced where

The agent process is unprivileged; whatever needs root is asked from the root helper, which builds its own plan from
the root-owned configuration and finds the offence itself. What the helper does **not** take from that process, and
what it does:

| Reaction | Offence verified by the helper | Approval (`approval.mode: require`) | Hourly limit held by the helper |
|---|---|---|---|
| lock an account (`compromised_account`) | yes | verified by the helper **only with** `/etc/sentinel/approval.pub`; otherwise the agent alone guards it | 30 actions, not `limits.*` |
| ban of failed logins (`auth_failures_ban`) | yes, counted in the log | **never waits** | 30 actions and `max_per_hour` if set; `limits.*` do not apply |
| end AI sessions (`ai_processes`) | yes, own scan | verified by the helper **only with** `/etc/sentinel/approval.pub`; a signature covers one account | 30 actions |

### Signed approvals

- **Attacker it stops:** somebody who controls the agent process (user `sentinel-agent`) or its state directory and
  asks the helper to lock an account, or end the AI sessions of one, that nobody approved. A proposal to end the sessions
  of several accounts at once is not signed by the server, so with the key installed it is refused.
- **Key:** ECDSA P-256. The server creates `approval_signing.key` (0600) in its data directory on the first report of
  an agent; `approval_signing.pub` lies beside it. A broken key is not replaced. It is not part of the backups: after a
  reinstall of the server a new one is made and the public half has to be distributed again.
- **Public key on a host:** `/etc/sentinel/approval.pub`, a plain file owned by root, neither it nor its directory
  writable by group or others. An administrator or configuration management puts it there. The agent never downloads
  or writes it, so there is no trust on first use.
- **Verification:** `openssl dgst -sha256 -verify` in the root helper (present on all supported systems, nothing new in
  Python). The signature is checked before the signed text is parsed.
- **Signed text:** purpose, host, proposal id, kind, trigger, account, steps, time of the proposal, of the decision and
  of expiry (24 h after the decision). Only the signed steps run. The account is shown to the person who decides.
- **Single use:** the hash of the signed text is kept in `/var/lib/sentinel-agent-root` until it expires.
- **Clocks:** 300 s of difference is accepted.
- **Late approval:** `approval.max_age_hours` (24) limits the age of the proposal; with a verified signature the helper
  looks for the offence back to that time. Offences that only exist while they run (reverse shell, `memfd` program)
  must still be there.
- **Rollout:** an older server or agent ignores the new fields. Without the public key the helper acts as before and
  the agent reports `agent_approval_key`; **with** the key, an unsigned approval is refused, so install it only once
  the server is new enough. `immediate_triggers` and `mode: auto` need no signature.

**Not covered:** a compromised Sentinel server can sign what it likes (still limited by the offence check, `never_lock`,
`live_triggers` and protected accounts). An agent still running as root has no helper and verifies nothing.
