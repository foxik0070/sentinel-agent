# Change history

## 2027.01.004

### New checks

- `/etc/hosts`, `fstab`, `shells`, `hosts.allow` and `hosts.deny` are watched files.
- A new IPv6 default gateway, and with systemd-resolved a new upstream resolver, are changes of the network
  configuration.
- File system errors recorded by ext4 (on by default), ZFS pools and btrfs device counters (with
  `storage.monitor_raid`), growing errors of network interfaces (on by default), the last SMART self-test of a disk.
- Pressure stall (PSI) as metrics, with optional limits `system.pressure_warn_percent`; systemd timers that stopped
  running (`system.timers`); the certificate a local service presents (`security.ssl_ports`).
- Kernel settings that give root (`core_pattern`, `modprobe`, unprivileged BPF switched back on), a program on port 22,
  80 or 443 that did not serve it before, a changed server address or approval key (by fingerprints).
- Web roots also watch `.htaccess`, `.user.ini`, `.py`, `.pl` and `.sh`.

### Fixes

- The root helper that walks many files (the SUID/SGID search) is no longer killed for lack of memory: the kernel's
  file cache counted to its 128 MB. Above 96 MB the kernel now takes the cache back during the walk (`MemoryHigh`,
  systems with cgroup v2); the limit itself is unchanged.
- Proxmox: audit rules left behind by a removed container no longer report reads of its decoy. Such a rule matches by
  inode, so it hits an unrelated file that got the number later.
- Debian security updates are told by their source, not by "security" anywhere in the line.
- Root sessions by the exact account name; PTR names of IPv6 addresses are verified against AAAA records.
- RAID resync only from a progress line, the SMART verdict only from its result line, a disk that does not answer no
  longer ends the metrics of the others, the UPS finding no longer changes with the charge.
- The primary IP address survives a restart. A service in `checks.services` that does not exist is a WARNING. A list
  entry without its name, path or URL is skipped alone and named.
- Intervals are bounded; a DNS test that does not answer no longer holds the cycle; CPU use of users on a cluster node
  is of the time since the last run; a failing update scan is logged and told in the coverage.
- A cut log is excused only by the rotation of that file; only a process of root counts as a package manager.
- A temporary program with an outbound connection is told in one finding.
- The copy runc runs from memory before it enters a container is no longer reported as a fileless executable. The
  name proves nothing: the copy has to be, byte by byte, an installed runc of root; anything else is still reported.
- The later web root types have their own file limit, so they cannot push scripts out of the examined ones. A socket
  held by systemd for a unit is not another program on a standard port; loading of modules switched off
  (`modprobe=/bin/false`) is no finding; timers in a container are measured by the clock of systemd.

### Changes

- Security checks the breaker pauses come back after 10 minutes (`pause_security_min`), and paused checks are told in
  the coverage. `reactions.log` is rotated at 5 MB with the chain kept, and read line by line.
- Web shell verdicts survive a restart; a script is read again also when only its change time moved.
- Conntrack has hysteresis and configurable limits, fans can be ignored (`hardware.ignore_fans`), temperature and
  memory findings name the threshold and its setting.
- Fewer processes: rpm is asked about a newer kernel only after a package change, logging services in one call, failed
  address lookups are remembered for ten minutes (the name cache is bounded).
- `--check-config` checks ranges, `--doctor` says what a container or VM does not check, `--issues` adds advice and the
  setting. Buffered findings carry the time they were made.

## 2027.01.003

### Fixes

- Users' systemd units: a unit over 64 KiB is compared by size and change time instead of being read, so that an
  account cannot make each check read gigabytes. Where there are more units than are watched (100 per account, 1000 in
  all, now shared evenly), a finding names the homes that are not watched whole.
- A new package repository file that is renamed between checks is reported at once instead of waiting again under each
  new name.

## 2027.01.002

### Fixes

- A new file in a package repository directory (`/etc/yum.repos.d`, `/etc/apt/sources.list.d`) is reported only when it
  is still there at the next check, with the time, people and logins of when it was first seen. A configuration run that
  copies a repository file and deletes it a minute later no longer reports it every hour. Changes of existing files and
  new files in other watched places are reported at once, as before.

## 2027.01.001

### Fixes

- On Debian 13, where `who` writes `sshd pts/3`, the notice about a stopped AI tool reaches the user's terminal again
  and the terminal is named correctly in the report of who stopped the agent.
- A Proxmox host no longer reports a read of a container's decoy when the audit record is of an open that made a new
  file: an audit rule left over from a destroyed container matched files of a new one with the same inode numbers.
- A finding about a changed watched file names the SSH key and the person also when the login is older than 15 minutes:
  for each SSH session open at the change, how it logged in, the key fingerprint, the comment of that key in the
  account's `authorized_keys` and the time of the login, or that the login is not in the log.
- A container no longer reports the fans, UPS, ECC memory errors, kernel taint or kernel CVEs of its host; findings
  already open are closed.
- Nothing queued is lost while the server is unreachable: metrics, AI sessions, posture, cluster host data and packages
  stay until delivered, and a full package list or posture counts as sent only when confirmed.
- An AI session getting older is no longer a new report.
- Events read from the journal are read again when the agent is stopped before it saved them.
- A backup repository the agent may not read is read by the root helper, or told as one that cannot be checked, instead
  of "no backup run found".
- A command output cut by the root helper is not compared with a baseline; of `dmesg` the newest part is kept.
- A failed `systemctl list-units` no longer closes the finding about failed units.
- A switched off check closes its findings also for suspicious activity, the agent's self-protection and login bans.

### Security

- File capabilities (`setcap`) are watched next to SUID files.
- Watched now: users' systemd units, lingering, `/etc/systemd/user`, `/usr/local/lib/systemd`, apt and yum
  repositories and configuration, `modprobe.d`, `modules-load.d`, polkit rules, NetworkManager dispatcher scripts,
  `update-motd.d`, `bashrc` and zsh startup files, and the key files and key command `sshd` is configured with.

## 2026.12.133

### Fixes

- A container no longer reports the temperature or the power state of the machine it runs on: one hot machine raised the
  same finding once for every container. Only the physical or virtual machine reports it; findings already open in
  containers are closed. Virtual machines are unchanged.

## 2026.12.132

### Improvements

- Less CPU for the root helper, which starts anew for every connection: the package compiles the agent's modules at
  installation instead of every start doing it again. What is checked, how often and with what rights is unchanged.

## 2026.12.131

### Fixes

- RHEL: a repository with signed metadata is no longer reported as `signature not verified` only because root's dnf
  cache holds no key for it. The key is taken from the file under `/etc/pki/rpm-gpg` that the repository names with
  `gpgkey=`, when only root can write it. A missing or bad signature is still reported.

## 2026.12.130

### Documentation

- Reference, security notes and unlocking match the released checks, severities and watched files.

## 2026.12.129

### Security

- Watched now too: systemd drop-ins, `.path` and `.socket` units, `/etc/rc.local`, udev rules, root's and the system
  bash startup files, and SSH keys of local accounts whose home is outside `/home`. What is there now is the baseline.
- A new or changed script in a web directory is a change of watched files that only a person closes (it closed itself
  after a minute).
- An emptied firewall, routing table or resolver file is told.
- What the `lock_shell` reaction does not stop is described in UNLOCK.md.

### Fixes

- Debian and Ubuntu: a pending kernel update (a new package) was reported as "up to date".
- A RAID array that was not assembled was reported as healthy; a failed member is told.
- A change of firewall, routes or DNS no longer stays open for ever: it is shown for a day.
- A check that is switched off no longer leaves its finding open (network configuration, containers, backups, web
  directories, failed logins, updates and others).
- AI API connections were never found; held packages were missing from the inventory; SSD wear of more vendors is read;
  a missing program of an rpm package is reported; no permanent kernel CVE finding on Debian and Ubuntu kernels; "no
  restart needed" is not said where it is unknown; newer and older systems in the end-of-support table.

## 2026.12.128

### Improvements

- `--issues` lists the worst first and since when a finding lasts, `--json` for scripts; without the right to read the state
  it says to use sudo instead of a traceback.
- New `--version` and `--list-checks` (switched on, without its program, paused).
- `--test` sends a warning instead of a critical finding, has `--no-wait`, works without a terminal and says when nothing
  was delivered.
- The CPU temperature is read from a sensor of the processor; `checks.temperature.sensor` names another one. On a machine
  where another sensor was read before, the value can differ.
- Services are asked in one `systemctl` call; one that does not answer no longer ends the whole check.
- The root helper costs less CPU: one process answers all questions of a check cycle over one connection, instead of a
  new process for each. What may be asked and the sandbox are unchanged.

### Fixes

- A software RAID whose name has `_` was reported as degraded; SMART health skipped disks from `sdaa` on.

## 2026.12.127

### Security

- `--dry-run` really changes nothing: no reaction is carried out, no journal cursor, ban list or baseline moves.
- The agent without root checks the rights of containers and collects the evidence of a finding (changed keys, crontab)
  through the root helper. Before, the container check found nothing and the evidence was empty. When containers cannot be
  read, a finding says so.
- A connection to the server without verification (`verify_tls: false`, `allow_insecure_http`) is a finding (INFO).
- A state file that cannot be read is a finding: the agent started with new baselines. The state is synced to the disk.
- Without root, needrestart and unreadable package files are reported as not checked instead of as in order.
- The hourly limit of reactions holds for callers at the same moment, and a damaged counter no longer resets it. A damaged
  counter of bans is replaced instead of refusing every ban for ever.

### Fixes

- A wrong configuration at a reload (SIGHUP) no longer ends the agent: the old configuration stays.
- Findings about an OOM kill, a changed primary address and an mDNS conflict stay open for a day instead of being closed by
  the next cycle.
- HTTP, ping and throughput checks no longer report a change in every cycle because of the measured number.
- The firewall check no longer reports packet counters, sets filled at run time and the chains of fail2ban.
- `CRIT` in the severities of routes, DNS and VPN is understood.
- An HTTP check can expect a redirect or an error status.
- A running time service alone no longer counts as a synchronized clock.
- The baselines of listening ports and web scripts survive a restart: a new port is no longer accepted by it.
- The package check no longer holds the cycle and does not start again after every restart.
- Ping and HTTP targets are probed side by side.
- The state file is written only when something changed.

### Improvements

- `--check-config` warns about unknown, mistyped and wrongly typed settings; the same warnings are in the journal at start and in
  `--doctor`. A commented example is installed as `/opt/sentinel-agent/agent_config.example.yaml`.
- A configuration that is not valid YAML, has no token or a wrong section says so in one sentence and ends with code 78: the
  service no longer restarts every 10 seconds.
- A service can be expected to run (`expect: active`); a failing or restarting service brings its last journal lines, with
  secrets masked (`checks.service_journal_lines`).
- `--doctor` run as root tests with the rights of the service and also shows the version, the service, the four root helpers and
  programs that switched on checks lack.
- `--dry-run` ends with a summary per check (time, number of events); `--check <name>` runs one.
- The load of a user is what was used since the previous round, not the average over the life of the processes.
- A ping that cannot be run is told as not checked, not as an unreachable target.
- With a report the agent says what it watches and what it cannot (for the server to show).

## 2026.12.126

### Security

- An upgrade never switches the agent to root by itself any more. When its user cannot read what it needs, the installation says
  what is missing and the agent stays without root. A drop-in that an earlier package wrote is removed, one of yours stays.
- The agent never writes its state or token through a link found in its directory.
- When the server is given by name, the part that carries out bans knows its addresses too and refuses to ban the server. While it
  does not know them, it bans nobody and says why.
- Every login of root over SSH is reported to Sentinel, also of a command without a terminal, with the address and the
  fingerprint of the key. Equal ones are counted together. Sentinel 2026.12.198 tells about an address or a key it does not know.
- On a file system mounted with `noatime` a read of the decoy file is noticed from the audit log. Where that is not possible
  either, a finding says once that the decoy cannot work there.
- The agent without root no longer gets the passwords written in crontabs and system units: they are masked before the text of a
  changed file is handed over, and in what an earlier version kept. A changed password still shows as a changed line, a value
  ends where a shell ends it, and sudoers is never masked.
- An account whose lock had no effect (it had removed its startup files) is no longer reported as locked.
- An administrator is not locked for a new key of their own, as with the other triggers.
- When `/etc/passwd`, `/etc/shadow` or `/etc/sudoers` cannot be read, a finding says that their changes are not watched.

### Improvements

- A new finding (`agent_package_rights`) tells what the installation of a Sentinel package on the host could not give to its service.

## 2026.12.125

### Fixes

- A finding about SUID files in a temporary directory that only root can enter ends within a minute after the files are gone,
  also on a busy host. Until now it could last for a day and came back after it was marked as resolved.
- In a container the load is compared with the processors of the whole host. A container with one processor looked busy for
  ever, and its large scans (SUID files, integrity of packages) ran only once a day.

## 2026.12.124

### Improvements

- The agent can reach Sentinel by an ordered list of routes (`sentinel_api.routes`), for instance through a relay in a separated
  network. When a route is down the next one is used, and the agent returns to the first one by itself. Only listed addresses
  are used, and each route has its own CA and certificate pin. A single `url` works as before.
- A finding of low severity says that the first route has not worked for more than an hour; `--doctor` checks every route.
- The relays are never banned by an automatic reaction, just as the server.

### Fixes

- The journal says why a report could not be sent; with waiting events it showed one of them instead of the reason.
- An answer that comes byte by byte or without end no longer holds the agent: one report ends after 30 seconds at most.

## 2026.12.123

### Security

- The root helper that reads for the agent keeps only the capabilities reading needs and a limited set of system calls. The helpers that intervene have no capability to load modules, reboot, set the clock or touch hardware. SECURITY.md says what each service may do and why the agent itself is not closed further.
- Files the agent creates are closed to other accounts.

### Fixes

- A change of the agent's configuration that a person closed is not raised again for the same change (with server 194).
- `monitor_outbound`: a client of a local service that happens to use one of the watched port numbers is not reported.
- The checks of zombies and I/O hangs no longer run `ps`. The one of procps 4 (RHEL 10, Debian 13) opens the environment of
  every process; on a machine with an audit rule for refused access each cycle wrote hundreds of audit records.
- A list of processes that could not be read no longer closes an open finding about zombies or an I/O hang.
- The escalation scan says when `sudo -l` does not work; without it nobody is locked.
- Zombies are counted also where `/proc` is restricted (`hidepid`).

## 2026.12.122

### Fixes

- `lxc-attach`, which LXC runs from memory with every command in a container, is no longer reported as a fileless program. Its content is compared with the installed one, so another program under that name still is.

### Improvements

- Repeated SSH logins with one key are listed once with a changed file, so that they do not push another login out of the list.
- The time of a changed file can no longer be set back to hide who was logged in when it was changed.
- A new kernel module comes with the facts the server needs to announce it once for all containers of one machine.
- The journal no longer gets two lines for every question to the root helper (several thousand a day; systemd of RHEL 8 may keep them). Errors and the output of the helper stay.

## 2026.12.121

### Fixes

- A process waiting for the disk is reported as an I/O hang only when it still waits in the next round; a momentary wait of kernel threads raised a false alarm.
- Promiscuous mode is reported only when it lasts to the next round; a short network scan (such as the one of Sentinel Alert) raised a false alarm.
- Processes that only wait for their own child are no longer reported as an I/O hang.
- SECURITY.md: changes made by Ansible are reported; the text said otherwise in one place.

### Improvements

- The check of failed logins reads only new journal lines instead of the whole window every minute.

### Security

- Reverse shells written over several lines or behind a long padding, and programs in temporary directories started through the dynamic loader, are recognised; the limits are described in SECURITY.md.

## 2026.12.120

### Security

- What a local user can inflate no longer stops the agent or its root helper: sizes of key files, command lines, environments, journal records, findings and the buffer of unsent findings are bounded.
- SUID files are also found in closed temporary directories and on other local file systems than the root one (`suid_scan_exclude` leaves mount points out).
- RHEL: changes of `passwd`, `shadow`, `group`, `gshadow` and `ld.so.conf` are reported.
- The owner of a port and failed `sudo`/`su` attempts can no longer be forged by a local user.

### Changes

- A new SUID file, kernel module, member of a privileged group or a burst of failed `sudo` stays open for a day instead of ending with the next cycle.
- Security settings in the wrong section of the configuration are reported. The template in the README had some of them there: check yours.
- A web shell is reported as CRITICAL, as documented; web directories the agent may not read are a warning.

### Fixes

- The first report after a start keeps the open findings and tells an unclean stop, so an agent that keeps crashing no longer looks healthy.
- A hung network mount in `storage.paths` no longer stops the agent; it is reported.
- A full disk no longer empties the state file.
- A failing `apt-get` is no longer "up to date".
- Many files in `/tmp` no longer hide immutable cron and key files, and the check starts no process per file.
- `monitor_outbound` works again with current `ss`.

## 2026.12.119

### Changes

- `suspicious_ignore`: an absolute path now matches only the program that runs, not any text on the command line. Other entries work as before and are reported as a low-severity finding.

### Security

- Quoting an ignored path in the arguments no longer hides a process.

## 2026.12.118

- Zombie processes are reported only when the limit is reached in `zombie_cycles` cycles in a row (default 3,
  `checks.kernel`), so short peaks of starting and stopping containers no longer create findings. The warning names up to
  three parent processes with their counts.

## 2026.12.117

- Brute force: a source whose ban ran out is banned again while it keeps failing (it used to be skipped for 24 hours).

## 2026.12.116

- **Security (high): a local user could stop the monitoring with long command lines.** Secrets were masked in the whole
  command line before it was cut, which took seconds per process. Now at most 4096 characters are read (a secret lying
  across that limit is dropped whole), masking of private key blocks is no longer quadratic, and only a limited number
  of AI sessions (30 per account and tool, 200 in total) and reverse-shell command lines (50) are described per cycle.
- **AI processes are recognised by the program, not by any argument.** `tail /var/log/ollama`, `su - gemini` or
  `vim mcp-server.md` are no longer AI sessions (and can no longer be ended by the response). Counted are the process
  name, the executable, `argv[0]`, the script or module of an interpreter, the jar of `java -jar` and the package of `npx`/`uvx`.
- **Security: a local user can no longer have an address banned with `logger`.** The ssh journal is read with the fields
  journald fills in itself (`_UID=0 _COMM=sshd`). **A change for hosts whose source is a log file** (rsyslog only, or a
  quiet journal with `log_path`): failed logins are still reported, but **no address is banned automatically**.
  The sentence saying that an address was not banned counts only attempts inside the time window.
- With `response.approval.mode: require` and `/etc/sentinel/approval.pub` installed the root helper ends AI sessions only
  with a signed approval (one account per approval).
- A shell file larger than 1 MiB is backed up whole before a lock (before, undo would have cut it); above 64 MiB it is
  not locked.
- The decoy file is looked at every four minutes instead of every cycle, which saves a start of the root helper.

## 2026.12.115

- **Security (critical): a compromised agent account could run code as root.** The unit gave root's commands (the
  `state_dir.py` step before every start, and the whole service where it falls back to root) a `HOME` in the agent's own
  directory, so Python executed a `.pth` file planted in `HOME/.local`. `HOME` now points nowhere. Upgrade all hosts;
  where the package warns that `/var/lib/sentinel-agent/.local` exists, inspect the host before removing it.
- **Security (high): the install scripts could be tricked into changing the owner of another file.** `chown`/`chmod`
  in directories other users write now run from inside the directory `find` holds open (`-execdir`).
- **Root (uid 0) and system accounts (uid below 1000, nobody, names without a passwd entry) are never locked**,
  whatever the configuration says; checked when the plan is made, again when it is carried out, and in the root helper.
- **`authorized_keys2` is watched like `authorized_keys`** (sshd reads both). A file that already exists is reported
  once as changed after the upgrade: check who put it there.

## 2026.12.114

- **The root helper verifies the approval of an account lock**: with `response.approval.mode: require` and the server's
  public key in `/etc/sentinel/approval.pub` (owned by root, copied by an administrator, never fetched by the agent)
  the helper locks only with an approval the server signed for this host, account and trigger, not expired and used
  once. A compromised agent process can no longer lock an account on its own. Needs Sentinel 2026.12.181. Without the
  file nothing changes and the finding `agent_approval_key` says so. The package now depends on `openssl`.
- **An approval that comes later than an hour after the offence is carried out**, where the key is installed: the
  helper looks back to the time the proposal was made (refused sudo/su attempts are still counted per hour).
- **Optional hourly cap of bans** of failed logins: `playbooks.auth_failures_ban.max_per_hour`, with a counter of its
  own, held by the root helper too. Without it nothing changes; `limits.max_per_host_per_hour` and
  `max_total_per_hour` do not apply to these bans.
- Correction of an earlier entry about approvals: bans of failed logins do not wait for an approval.

## 2026.12.113

- **A repository that could not be downloaded is tried again after an hour** (once), instead of keeping an incomplete
  result for six hours. A missing key is not retried sooner: it does not fix itself.
- **The update check in the root helper works on RHEL 8**: dnf 4.7 opens its history database for writing, the unit
  may not write there, and the check failed there (the agent then asked dnf with its own account, as before). The helper
  now gives dnf a state directory of its own in its cache. The enabled module streams, excludes and the rest of the
  configuration stay the administrator's, and the module data dnf keeps with its state is copied on every run.
  systemd older than 245 logs `Unknown lvalue` for `ProtectClock` and `ProtectHostname` of the unit; it ignores the two
  lines and the unit runs.
- **Signed repositories are loaded on RHEL 10**: there root's accepted keys are kept as one `<KEYID>.pub` file each
  instead of a keyring, so none was copied into the private cache and such repositories stayed `signature not
  verified`. These files are now handled as the keyrings are: only those nobody but root could have written, and a key
  root no longer has is removed.

## 2026.12.112

- **The update check on RHEL sees what the administrator sees**: the unprivileged agent could not reach a repository
  that only root can (an internal mirror, a key or certificate readable by root only), so its updates were not seen.
  dnf now runs in the root helper, in a unit of its own (`sentinel-agent-updates`): fixed read-only questions, nothing
  taken from the caller, its own cache in `/var/cache/sentinel-agent-dnf` and the rest of the file system read-only, so
  the administrator's `/var/cache/dnf`, repositories and keys stay untouched. The unit is limited to 1.5 GB of memory
  and one CPU and runs at the lowest priority; dnf runs as often as before. The agent does not wait for it, and where
  the helper gives no result it checks with its own account as before. The agent's former cache is removed.
- **The update check needs less memory**: with large repositories (EPEL) dnf read tens of thousands of advisories of
  all kinds although only the security ones are asked about. In the agent's private cache it now gets just those; the
  downloaded file stays as it was, and if anything goes wrong dnf reads the whole of it as before.

## 2026.12.111

- **Repositories with signed metadata are no longer invisible to the update check**: on RHEL the agent's private dnf
  cache had no key for a repository with `repo_gpgcheck=1`, so dnf asked, got no answer and left the repository out -
  its updates (the agent's own among them) were not seen, and the prompt got into the finding (`kernel (Important Is)`
  instead of the advisory). The agent now uses the keys root already accepted for that repository, never imports or
  accepts one itself, and reports a repository that could not be loaded.
- **The update check on RHEL costs less**: dnf read the file lists of every repository on each check. The agent now
  starts dnf without them; the check needs package versions and advisories only, and the result is the same. On an el9
  host with EPEL the check took about a third of the CPU time. Memory drops where file lists are what takes it; on that
  host the peak (about 0.9 GB) comes from EPEL's advisories and stays. Where dnf cannot be started that way, and for an
  agent running as root (it shares the system's dnf cache), dnf runs as before. Partial files left by a killed dnf are
  removed.

## 2026.12.110

- **OOM kills are watched in containers**: a container has no kernel log of its own, so the check fell back to `dmesg`
  through the root helper in every cycle, and where `dmesg` failed it still reported OK. The agent now reads the
  `oom_kill` counter of the container's cgroup (cgroup v2), without root.
- **A kernel log that cannot be read is said**: after three failures in a row one INFO says that OOM is not monitored,
  and `dmesg` is tried once an hour instead of every cycle.

## 2026.12.109

- **The root helper costs less CPU**: every question to it starts a new process. The questions of each cycle (listening
  sockets, kernel log, log files, readers of the token, fail2ban, file integrity, established connections) now go in one
  request (`batch`, read socket only, a fixed list of operations and commands). Each process still ends after its answer,
  and the sandbox and the allow-list are unchanged. With a helper that does not know `batch` the agent asks one by one.
- **The helpers no longer load the whole agent to read the configuration**, which was most of the cost of the decoy
  check and of the check of the log files.
- **Time synchronisation is checked every 10 minutes** instead of every cycle (each check started `systemd-timedated`).

## 2026.12.108

- **Locked audit rules are reported**: with `auditctl -e 2` the watch of the decoy file cannot be added, and reads were
  reported without the reader with nothing saying why in advance. Now one WARNING (`agent_decoy_watch`) says so and how
  to add the rule, OK once the watch is there or no longer wanted. Only where the decoy file is in use with
  `checks.decoy.audit` on.
- **`ignore_exe` works for AIDE on Debian**: `dailyaidecheck` runs `aide` as `_aide`, not as root. A listed
  `/usr/bin/aide` (that exact path, that system account) now counts too; every other program still only as root, and all
  other conditions are unchanged, including that `aide` is still running when the agent notices the read.

## 2026.12.107

- **A certificate that cannot be checked is reported**: a path listed in `checks.security.ssl_certs` that is missing,
  not a regular file, not readable or holds no certificate is now a WARNING instead of being skipped. Nothing changes
  without a listed path. Note that the agent runs as `sentinel-agent`, which usually cannot read
  `/etc/letsencrypt/live`: list a readable copy of `fullchain.pem`.

## 2026.12.106

- **Certificate expiry thresholds are configurable**: `checks.security.ssl_warn_days` (default 14) and
  `checks.security.ssl_crit_days` (default 3). A value that is not a positive whole number keeps the default; a warning
  threshold below the critical one is raised to it.

## 2026.12.105

- **Root helper: standard streams first**: stdin, stdout and stderr of all processes are read before anybody's other
  open files. On a host with very many open files the limit could leave later processes without them, and the reverse
  shell check did not see those.
- **New check `check_config_copies`**: a WARNING when `/etc/sentinel` or `/etc/sentinel-overwatch` holds a copy of
  the agent or reporter configuration or token (a `.bak`, an editor's leftover, ...) that every user can read. Only
  names and modes are looked at, once an hour; no file is opened.
  Switch off with `checks.agent_protect.config_copies: false`.

## 2026.12.104

- **New check `check_audit_log_writing`**: a WARNING when auditd is enabled and running but its log has not been written
  for more than 7 days (or does not exist). Only the time of the file is taken, once an hour. Nothing is reported in
  containers, with `write_logs = no`, `log_format = NOLOG` or `local_events = no`.
  Switch off with `checks.agent_protect.audit_writing: false`.
- **Fixed a false "attribution fails" finding**: an `ausearch` that ends with 1 and prints nothing (4.0.2) means no
  match, not a failure. The same for the check of who read the agent configuration.

## 2026.12.103

- **Decoy files of containers** (Proxmox host with audit rules `decoy_ct<vmid>`): the host's agent reports who read
  the decoy (time, program, command line with secrets masked, uid, pid). A container's finding no longer advises
  installing auditd inside the container; "no record" says to check that auditd is writing.
- **`checks.decoy.ignore_exe`** (empty by default): reads by listed backup daemons are not reported, only when the
  audit log proves that every read was made by that program of the host, run by root and still running.
- **Hosts with very many processes**: when the answer of the root helper has no room for all command lines and open
  files, this is now reported (after three cycles in a row, and ended the same way). Users take turns, so one user with
  thousands of processes no longer takes the details of everybody else.
- **Fewer harmless things masked** in command lines: `--no-auth --port 8`, `--two-pass --epochs 3`, `google-auth`,
  `rsync -u a:/b`, `sudo -u user:group`.

## 2026.12.102

- **Hosts with a restricted `/proc` (`hidepid=`)**: an agent without root saw only its own processes, so the process
  checks were silently blind. The read root helper now supplies the other processes, once a cycle; `ps` runs through it
  there. New check `check_process_visibility` reports when other processes cannot be seen.
- **Secrets in command lines** are masked in every finding and process list: more option forms (`--db-password x`,
  `sshpass -p`, `curl -u name:password`, `DB_PASS=`, a token in a web address), values with spaces, the model address
  of an AI session.
- **Redaction stays fast** on a long text full of web addresses.
- **Names that are not valid UTF-8** (process names, command lines, file names, command output) no longer hide a
  process from the checks and no longer stop a check; such bytes are shown as `\xNN`.
- **A long comment in `authorized_keys` or a long crontab line no longer stalls the agent**; reported lines are cut to
  2000 characters.
- **The process inventory of the root helper stays below the answer limit** however many processes and long paths there
  are; details are left out before processes are, and processes left out are reported.
- **Scan of network file systems**: only a `.snapshot` / `.snapshots` directory owned by root and writable by nobody
  else is skipped.

## 2026.12.101

- **Scan of network file systems after an agent restart**: the next slice comes when it is due, not up to a whole
  interval later.
- **RHEL: a restart of the agent no longer runs dnf again**: the result of the update check is kept in the state
  directory and reused under the same conditions as in memory (at most 6 h, same packages, same repository
  configuration, same agent version).
- **RHEL: dnf of the update check runs at the lowest CPU priority and idle IO class**. If it then does not finish
  within its time limit, further attempts of that run of the agent use normal priority.

## 2026.12.100

- **Scan of network file systems**: the scanning process itself runs at the lowest CPU and idle IO priority and no
  longer burns processor time on a long queue of waiting directories. A directory that cannot be opened for any reason
  other than being gone (for example an unreachable server) is counted as not readable. When a configured path is a link
  and its target changes, the findings and coverage of the old target are dropped.

## 2026.12.099

- **SUID/SGID files on network file systems mounted without `nosuid`** (NFS, GPFS, DPC, ...): new check, off by default
  (`checks.network_suid.enabled`), report only. It scans in small paced slices from a cursor, never waits for a hung
  mount, stays within fixed memory limits whatever users put on the share, and says how much it covered. The read root helper has a state directory of its own for the cursor
  (`/var/lib/sentinel-agent-netsuid`).

## 2026.12.098

- **Tighter units of the root helpers**: no namespaces, native system calls only, host name protected; the action and
  decoy helpers also cannot read the kernel log, and the decoy helper gets a system call filter.
- **Changed SSH keys, cron jobs and system files say who**: sessions with source address, SSH logins around the change
  (user, address, key fingerprint) and Ansible modules run as root, from
  root's journal records only. A pure reorder of authorized_keys or a crontab
  is reported as information, without evidence or automatic response. Changed key options are named. Public keys are
  replaced by their fingerprints.
- **RHEL: the dnf metadata of the unprivileged agent has one place** (`dnf-cache` in the state directory) instead of
  `/var/tmp/dnf-sentinel-agent-*`, which is removed. The files dnf builds from it are dropped after each check, and
  the check runs every 6 hours or when packages change. The metadata is refreshed after 6 hours even where the system
  has `metadata_expire=never` (the update check kept using its first download).

## 2026.12.097

- **The "banned after repeated failed logins" finding says who, what and whether it still holds**: for each address the
  reverse name, targeted accounts, key fingerprints and whether they are authorized here, number of attempts, when it was
  banned, for how long, and whether the ban is still in force. A user name tried fewer than three times that is not an
  account here is only counted (it may be a mistyped password). After the bans are a day old and over, the finding is no
  longer re-sent.
- **PBS backup check no longer says "no datastore found" for lack of permission**: it reads the datastore list and the
  snapshot names through the root helper (`pbs_scan`, no arguments). What it may not read is reported as an access
  problem (`agent_backup_pbs_access`), not as a failed backup.
- **No "stopped and started again by hand" right after an upgrade** restarted by somebody else (for example Overwatch
  after an rpm upgrade): another version at start, or a package installed in the last 10 minutes, means an upgrade.
- Ban and restart reports name their events, so Sentinel 2026.12.167 does not raise a finding a person closed again.
- The root helper names an operation that runs longer than 120 s (its unit ends it at 180 s without saying which).
- The unit files are installed 0644: systemd no longer logs "marked world-inaccessible".

## 2026.12.096

- The ssh log is read line by line: under a very large attack the failed-login check no longer loads it into memory
  as a whole, and a read slower than the limit counts what it got (limit now 90 s).
- **The root helper bans an address only when it finds the failed logins itself** (same parser, same window and
  `threshold`), not on the unprivileged agent's word. A refused ban request no longer counts against the hourly limit of
  reactions.
- **The root helper ignores `undo_dir`** from the configuration: undo scripts and backups go to
  `/var/lib/sentinel-agent-root`.
- **No more "stopped and started by hand" after an upgrade** run by a tool whose package manager is not visible
  (ansible's `dnf`): the drop-in the package scripts create around their restart is recognised.
- A finding about an HTTP check, ping target, service, mount, storage path or certificate removed from the
  configuration is closed instead of being sent forever.
- Account escalation: one finding per host naming everything of the last hour, then reported OK. Before, findings were
  never closed and overwrote each other on the server.

## 2026.12.095

- New triggers of the account lock for breaking the rules: `escalation:new_uid0`, `suid`, `reverse_shell`,
  `exploit`, `sudo_denied` and `authorized_keys` (where user keys are forbidden). Nothing changes until they are
  listed in the playbook's `triggers`; each then runs in `dry_run` until it is also listed in `live_triggers`. The
  account is taken from the kernel's data, never from log text. A crontab still locks nobody. A deleted or memfd
  program locks only when it runs as root for an ordinary login, a SUID file only when the audit log shows who set
  it; the rest is only reported. Accounts with full sudo rights are never locked.
- **`persistence:authorized_keys` now needs `live_triggers` too**, and the root helper verifies every trigger itself
  before it locks: a compromised agent can no longer have an account locked by naming a trigger.
- A long command line can no longer stall the search for reverse shells.
- Every report says which rights the process really runs with, measured on the host: `root`, `limited` (capabilities
  or the root helper answers) or `none`. Sentinel 163 shows it; older servers ignore it. Overwatch reports it too
  once the host has this agent version.
- The root helpers no longer end as failed units when the client is gone before the answer (the reporter restarted
  during an upgrade, or it stopped waiting): one line in the journal instead of a traceback. A failed instance is
  also collected by systemd, so it does not stay listed for good.
- Overwatch no longer reports its own unit as "RefuseManualStop is off": its unit never had that setting. The agent's
  unit is still held to it.

## 2026.12.094

- **Failed logins are watched on Debian and Ubuntu again.** The empty answer of the `sshd` unit kept the `ssh` unit
  from being read, so neither the finding nor the ban of a brute-force source ever happened there. After the upgrade
  both work again, including `auth_failures_ban` where it is set to `execute`.
- **An `Ansible managed` comment no longer hides a change** of a watched file. Changes made by Ansible are now
  reported too (the finding says the file carries the comment) and count for the configured reaction.
- **The `compromised_account` playbook runs.** The root helper read another configuration section than the agent
  (`checks.security.auto_response`), so the plan was always empty.
- **It locks only where switched on for itself.** Without its own `mode` the playbook stays in `dry_run`, even when
  `auto_response.mode` is `execute`. Set `playbooks.compromised_account.mode: execute` to have accounts locked, and
  check `never_lock.users` and `never_lock.uid_below` first.
- **A crontab never locks anyone**: its change is reported, the `persistence:cron` trigger is ignored.

## 2026.12.093

- **A user name can no longer choose the address that gets banned.** The address of a failed login is taken only
  from where sshd and PAM write it; a name containing "Accepted " no longer hides a connection.
- The root helper answers a request whose operation is not a name, or whose JSON is nested thousands of levels
  deep, with an error instead of failing.
- Tests no longer write into the real state directories when run as root.

## 2026.12.092

- A reporter without root (Overwatch) can keep the decoy file: a socket of its own that knows the decoy check and
  nothing else. Where the agent runs on the same host, the decoy stays the agent's.

## 2026.12.091

- A configuration handed back to `root:root` (by a provisioning tool) no longer stops the agent after a restart:
  the pre-start step gives the agent's group read access again and says so in the journal.

## 2026.12.090

- **The root helper hands out and does less.** Password files leave it only as per-account hashes, never as
  content. It ends only AI sessions it finds itself under the root-owned configuration (the playbook must be
  enabled and the process start time must match). It bans only when the ban playbook is configured, and never the
  Sentinel server.
- **Account lock backups** are kept in the response's own directory, with the owner and mode of the original; the
  unlock script replaces the target file instead of writing into it.
- **Large answers are no longer lost:** the limit is higher, and lists that local users can inflate are cut, with
  the cut stated.
- The token file stays readable where an ACL grants it to the Aegis sensor. The check for immutable files still
  looks at temporary directories when the key list is not available. An empty read of a key file no longer breaks
  the key inventory. The package also removes group write from the agent configuration.
- **Decoy file finding** gives the time of the read to the minute and, when the reader cannot be named, says why.

## 2026.12.089

- **A root helper that does not answer is no longer read as an empty system.** The file integrity check, the
  SUID/SGID scan, the key inventory and the log integrity check skip the cycle and keep their baseline; after three
  failures in a row a `WARNING` (`agent_root_helper`) says which check is not running. The SUID scan now waits long
  enough for it (client 150 s, unit `RuntimeMaxSec=180`).
- **The read-only helper operations work on a host without `agent_config.yaml`** (only Overwatch installed): the
  defaults apply. Operations that change something still require the config.
- **`check_token_reads` works without root** (new helper operation `token_reads`) and never reports OK when the
  audit log could not be read.
- **A changed file in `/root`, the crontabs or `sudoers.d` is no longer reported as removed** by the unprivileged
  agent. Content that cannot be read is reported as unknown and the previous snapshot is kept.
- **A pipe, device or huge file in place of a watched file cannot stall or exhaust the scan.** A pipe or device
  is reported as a change and not read; more than 16 MiB is not hashed. Symlinks are still not followed by the file
  integrity check; the key inventory follows them (as sshd does), to regular files only, up to 1 MiB.

## 2026.12.088

- **New check `check_reporter_unit` (A11b): a reporter built on this code (kind set, e.g. Overwatch) now judges
  its own systemd unit** (`sentinel-<kind>.service`), including the `10-package-run-as-root.conf` fallback drop-in
  added by its packaging. `check_agent_unit` (A11) always skipped this for a reporter, since it only ever looked
  at `sentinel-agent.service` - the wrong unit for one. Lets Sentinel show whether an Overwatch reporter runs
  unprivileged the same way it already does for the agent.

## 2026.12.087

- **Packaging only: the postinst now fixes `/etc/sentinel/agent_config.yaml`'s group (and the ACL on
  `/etc/sentinel` where that directory is `0750`) itself, on every install and upgrade**, instead of only
  relying on whatever provisions the file (ansible, typically). Found live (2026-12-23): a host fixed by hand
  flipped straight back to the root fallback on its very next package upgrade, because that external
  provisioning reset the group to `root` again in between. The package no longer depends on that timing.

## 2026.12.086

- **`check_log_integrity` (A27) was still calling `os.stat()` directly on the login/audit log files**, missed by
  the 085 capability removal. Found live (2026-12-23, first unprivileged host in production): `/var/log/audit`
  is typically `0700` root:root on RHEL, so the unprivileged agent's `os.stat()` raised `PermissionError`,
  indistinguishable from the file actually being deleted - a false CRITICAL "audit.log deleted (covering
  tracks?)" on a host where nothing happened. New root helper operation `log_stat()` (stats the configured
  log files as root, returns inode/size or `None` per path); the check delegates to it when not root.

## 2026.12.085

- **The agent no longer carries `CAP_DAC_READ_SEARCH` at all; everything that needed it is now delegated to
  `root_helper.py`.** The capability covered more than its one documented use (a compat token read for an older
  Aegis): critical-file and persistence-file integrity (`/etc/shadow`-adjacent files, `sudoers`, cron/at spools,
  systemd timers, home-directory `authorized_keys`), a full-filesystem SUID/SGID scan, SSH key fingerprinting, and
  SMART. New root helper operations `fim_scan` (one round trip per cycle for the whole discovery+hash pass -
  home directories, `/root`, the crontabs directory and the at spool are not even listable by the unprivileged
  account), `file_content` (only for a path the helper itself currently watches - never trusted from the
  caller), `suid_files`, `home_ssh_keys`; SMART now goes through the existing generic `command` allowlist.
  `AmbientCapabilities=CAP_DAC_READ_SEARCH` removed from the unit and from the packaging install/upgrade
  self-test (a host whose config is not yet group/world-readable falls back to running the service as root,
  same mechanism already used for an old Aegis). Also found and fixed while verifying this: `audit_chain`
  (checks the root helper's own tamper-evident reaction log) was never wired into the helper's operations, so an
  unprivileged agent silently never verified it.

## 2026.12.084

- **The decoy file's auditd watch is re-armed every cycle, not just at creation.** On an already-existing,
  untouched decoy file, `ensure_audit_watch` was never called after the file's creation cycle — an upgrade that
  adds this feature, a reboot, or an auditd restart (its own non-persisted `auditctl -w` rules do not survive
  one) left the file without a rule and no read would ever be attributed. Idempotent, so no extra cost.

## 2026.12.083

- **The decoy file now names who read it, when auditd can say.** `checks.decoy.audit` (on by default) adds an
  auditd watch rule when auditd is present, running and unlocked; a read is then attributed in the finding's
  message to a uid, the login uid (survives `su`/`sudo`), a pid and a command name. Silent and harmless without
  auditd, or with `audit: false`.

## 2026.12.082

- **The state directory moves off the old shared path on an Aegis sensor too, once Aegis is 2026.12.006+.** Found
  live: after 081 the agent ran as its own user but the directory stayed `root:root`, so it kept running, kept
  pushing, but silently stopped saving its local state. The same version check as the packaging fix in 081, now
  in the code that actually moves the files.

## 2026.12.081

- **Packaging only: the agent can run as its own user on an Aegis sensor too.** Aegis 2026.12.006+ has its own
  `CAP_DAC_READ_SEARCH`, which bypasses the token file's permission bits regardless of who owns it — verified
  against a real mode-600 file owned by another unprivileged account. Only an older Aegis, without that
  capability, still needs the agent kept on root so it can read the token.

## 2026.12.080

- **The root helper trusts a shared group, not just its own account.** Another local service (Sentinel Overwatch,
  on a management node) can ask it too, once that service joins `sentinel-helper-clients` in its own package —
  the helper never has to know its name. The read socket is group-readable to match (it was owner-only before,
  so this previously had no effect even once the group existed); the socket units now restart on every
  install/upgrade so a permission change actually takes on an already-running one.
- **Exposes the process's login user and SSH source** (`loginuid`, narrowly the address out of `SSH_CONNECTION`,
  nothing else of the environment) for Overwatch's "AI agent under root" check.

## 2026.12.079

- **Cluster host data (`checks.cluster_host`, off by default):** CPU load and uptime, the users above a
  configurable share of total CPU or RAM, IPMI sensor readings outside ok/ns, and the result of a configurable site
  test script, for the Sentinel Supervisor's cluster summary. Every section carries its own state
  (ok/fail/unknown) and timestamp; a missing tool or unconfigured script reads as unknown, never as fine.

## 2026.12.078

- **Fixed: an unclear ownership of the state directory could crash the service start in a loop.** The check that
  hands `/var/lib/sentinel-agent` to the unprivileged user now only logs when the owner is neither root nor that
  user and leaves the directory alone, instead of raising and taking the whole agent down every restart. Found
  live, on work infrastructure, after an unrelated mistake on our side left the directory owned by a stray number;
  the service recovered once that number was fixed by hand, but the check itself should never have been fatal.

## 2026.12.077

- **Fixed (packaging only, no code change):** the rpm `%pre` scriptlet that creates the account runs as its own
  separate script from `%post` and could not see the account-creation function defined only over there — the rpm
  upgrade failed outright (exit 127) everywhere it was tried. 2026.12.076 fixed this for the `.deb` only; this
  release carries the same fix for `.rpm`, verified with a real `rpm -U` end to end this time, not just `dpkg`.

## 2026.12.076

- **Fixed:** installation could abort partway (a half-configured package) whenever the chosen UID/GID for the
  service account was already taken on that host; the fallback path itself tripped the script's own safety net
  under a rare combination of conditions. Found before any work machine was touched.
- **Fixed UID/GID safety:** the check that a number is free is now by NUMBER (`getent passwd`/`getent group`), not
  by the account's name — a directory service (LDAP/SSSD) can expose an identity under any name at that number,
  invisible to a check that only asks for "sentinel-agent". Moved the fixed numbers into the system range (below
  1000), which a directory service never hands out, and verified free (not just on our own machines) on five
  infrastructure hosts and three SSSD-backed login nodes before release.

## 2026.12.075

- **The service no longer runs as root.** It runs as its own user `sentinel-agent` with a single capability
  (`CAP_DAC_READ_SEARCH`, read-only). A small root helper, installed by the package and started only on demand by
  systemd sockets, carries out what still needs root: reading `/etc/shadow`, `sshd -T`, SMART, firewall/`fail2ban`
  listings, another process's executable/working directory/open files, banning an address, locking a shell and the
  decoy file. Checks that cannot do something themselves ask the helper automatically; nothing else changes. If the
  user or the helper's socket cannot be set up, the package falls back to running as root, as before, and says why.
- **Tested:** every check compared, root against the new unprivileged setup, with zero difference in the full
  reported content (not just status) on Debian 13, Rocky 9 and a real Raspberry Pi 5 instance; a penetration test
  (`tools/pentest-agent.sh` in the monorepo) confirmed detections and that the helper rejects a stranger, malformed
  requests and a flood.
- **State moved:** the agent's own files (token, state, logs, undo scripts, the decoy marker) now live in
  `/var/lib/sentinel-agent`, not in the Sentinel server's own directory; moved once, automatically, on upgrade.
  An Aegis sensor (which still reads the agent's token) is left untouched.
- **Fixed:** the tamper-evidence check of the local reaction log only looked at the agent's own (now empty) copy;
  it also asks the root helper for its chain when the agent delegates reactions to it.

## 2026.12.074

- **Decoy file, on by default:** `/root/.recovery-api.conf` (root only) looks like access data of an emergency recovery API. A read is a CRITICAL finding. Nothing listens or runs, a foreign file of that name is never touched, `checks.decoy.enabled: false` removes it. Backups and antivirus scans of `/root` need an exception.

## 2026.12.073

- **No more "no source was blocked":** the check that bans brute-force sources no longer reports that nothing was blocked once the 24 hour hold ends. That message changed the text of a finding that only a person can close and so sent a high-priority notification for nothing. A finding raised earlier stays until it is closed; if a source is banned again, it is reported again.

## 2026.12.072

- No change in behaviour. A release to prove the whole chain: the packages are signed with the release key and the Ansible roles now verify the detached signature of the `.deb` (or the signature inside the `.rpm`) before they install a new version.

## 2026.12.071

- **Documentation:** the README has a table that says, for every one of the 64 checks, which key under `checks:` switches it off and whether it runs without configuration; a test fails when a check has no row or a key is never read by the code.

## 2026.12.070

- **Report after an update:** the state file now keeps the agent version. When the version differs at start (a package update), the first check cycle also sends one `agent_upgrade` event: old and new version, how many checks ran and which ones failed (`OK`, or `WARNING` with the names). Nothing on a fresh install or when the version is unchanged; the first update to this version cannot be reported because the previous state has no version yet.
- **`--doctor`:** `sentinel_agent.py --doctor` diagnoses the installation in plain words: configuration (also a broken one), permissions of the file with the token, state directory, server address (plain HTTP, pin), connection (certificate, timeout, firewall) and the clock from the server's `Date` header. The token is never printed; exit code 1 on a failure.
- **Container privileges:** new check `agent_containers` (off; `checks.containers.enabled: true`) names Docker or Podman containers that are privileged, mount the container socket, use the host network or PID namespace or have `SYS_ADMIN`; `allow` lists the intended ones.
- **Backup age of restic, borg and rsnapshot:** new check `agent_backup_repos` (off; `checks.backup.repos`) reads the time of the last run of local repositories from the files the tool touches, no password needed. Size is not checked.
- **Repeated service restarts:** new check `agent_service_restarts` (off; `checks.system.monitor_service_restarts: true`) names the services systemd restarted `service_restarts_warn` (5) or more times; one `systemctl show` call.
- **Administrator is not locked out by a ban:** with `auth_failures_ban` in `execute` mode the agent checks hourly the addresses of current remote sessions and reports `agent_self_admin` when one is not protected (own address, gateway, DNS, Sentinel server, `protected_networks`).
- **Wrong clock no longer cuts the agent off:** after a refusal for clock skew the agent signs with Sentinel's time and reports the finding `agent_clock` (check NTP); it closes when the clock is right. Needs Sentinel 2026.12.150.
- **Failed logins find their log by themselves:** without `unit` the journal is read for `sshd` and then `ssh` (Debian); without a journal the file `log_path`, or `/var/log/auth.log` and `/var/log/secure`, is read. The same data feed the ban playbook `auth_failures_ban`.
- **No finding for the restart an upgrade causes:** the note `agent_self_restart` about a restart by a package manager (INFO) is off by default, so every deployment no longer opens a finding that has to be closed by hand. `checks.agent_protect.package_restart_note: true` brings it back. A restart by hand and an unclean stop are reported as before.

## 2026.12.069

- **Own load as metrics:** each cycle the agent sends `agent_cpu_pct` (share of one core since the previous cycle), `agent_rss_mb` and `agent_threads`.
- **Heavy checks no longer load the host:** the package verification (`rpm -Va`, `debsums`) and the SUID/SGID scan (`find /`) run at the lowest CPU and IO priority (`nice`, `ionice -c3`) and wait while the 1-minute load per core is above `intervals.load_shed_ratio` (default 0.8, 0 = off). A check that keeps waiting runs anyway after `intervals.load_shed_max_defer` cycles (default 1440).
- **Systemd unit:** `Nice=5`, `CPUWeight=50`, `IOWeight=50` (only matter when the machine is busy).

## 2026.12.068

- **Systemd unit:** system call filter `@system-service`, `ProtectHostname`, `RemoveIPC` (`systemd-analyze security` 5.9 → 4.6). Capabilities are unchanged (the response code and SMART need them), so automatic reactions work as before.

## 2026.12.067

- **New check `check_web_roots` (off by default)**: `security.monitor_web_roots: true` watches the web directories (`web_roots`, default `/var/www`) for new or changed scripts (WARNING) and for scripts with the traits of a web shell, such as `eval($_POST[..])` or `eval(base64_decode(..))` (CRITICAL, kept while the file exists). The first run is a silent baseline; limit `web_root_max_files` (5000); symlinks are not followed.

## 2026.12.066

- **`never_lock.users` accepts wildcards**, like `never_lock.hosts` already did: `["root", "svc-*"]` protects `svc-backup` and every other account of that family from the automatic lock. Until now only exact names matched, so a family of service accounts with UID 1000 or higher had to be listed one by one. A plain name still matches only itself. README: the `agent_version` in a report is the version from the package, not a git SHA (and the samples show it).

## 2026.12.065

- Fix for 064: on Debian and Ubuntu the resident `unattended-upgrade` daemon made every restart by hand look like a package update. Only a running dpkg, apt, rpm, dnf, yum or zypper counts now (found by stopping the agent by hand on a live machine).

## 2026.12.064

- **A restart of the agent is reported.** At the stop the agent works out why: the machine shuts down (silent), a package manager is running (INFO after the start: *restarted by a package update*, old and new version) or neither (WARNING for a day: *stopped and started again by hand*, with who was logged in at that moment). The reason is also sent to the server with the stop announcement, so an offline finding says what happened. The run record (`agent_run.json`) keeps the reason and the version. Agents before 064 do not write it, so the first upgrade to 064 stays silent.

## 2026.12.063

- **RHEL update check no longer slows every cycle.** `dnf check-update` and `dnf updateinfo` (three calls, 120 s each) were retried in every cycle when a repository was unreachable or slow, so on such a login node one run lasted over two minutes, the circuit breaker paused `check_security_metrics` for an hour and raised `agent_check_breaker` again and again. Now the three calls share one 100 s budget, and after a timeout or a dnf failure the next attempt waits 4 hours (the last known result is shown meanwhile; a success clears the wait).

## 2026.12.062

- `checks/security.py` (2 129 lines) and `checks/response.py` (979) are split by topic into `security_*.py` and `response_*.py` modules; the checks, their order, messages and behaviour are unchanged (the list of registered checks and the methods of the agent are identical before and after).
- The README is rewritten from the code: installation as a package only, a catalogue of all 58 registered checks (a test fails when one is missing), the real unit.
- Removed: the old interactive installer `sentinel_agent_init.py` (never part of the package) and its tests, the watchdog drop-in for such installations, and a stray `resume.sh`.
- Redaction: the assignment pattern is skipped when no keyword is present (long inputs were slow).

## 2026.12.061

- A reporter built on the agent code (Overwatch) now closes a stale "agent unit" warning with one OK. The warning had been raised before it was recognised as a reporter and stayed open for good, because the check returned nothing instead of saying OK.

## 2026.12.060

- A changed agent configuration is reported for one hour (was 24 hours) and then the finding closes by itself. A day-long warning kept re-opening what a person had just closed, and the change is usually the deployment tool's own. A change nobody expected is still reported when it first appears.

## 2026.12.059

- `checks.security.critical_files_ignore` (glob patterns): paths that something else keeps creating and removing are no longer reported as a change of watched files; the rest of the directory stays watched.

## 2026.12.058

- **Security posture for the Security Center of Sentinel** (`checks.posture`, on by default, read-only): operating system and the end of its support, kernel, restart waiting, firewall, fail2ban, the effective SSH settings (`sshd -T`) and the names of accounts with an empty password or with UID 0 besides root (never a password or a hash). Sent when it changed and once a day, otherwise a hash; creates no finding.

## 2026.12.057

- **Fix: the memory check did not run since 2026.12.054.** The swap helper had taken over the registration of `check_memory_usage`, so RAM and swap were not monitored and the helper failed in every cycle. A new test checks that every check method is registered and no helper is.

## 2026.12.056

- **Banning brute-force sources** (playbook `auth_failures_ban`, off unless configured, `dry_run` first): an address with `threshold` failed logins (default 100) in the window is banned into the fail2ban jails. Own, gateway, DNS, Sentinel-server and protected-network addresses are never banned. It does not need `never_lock.users`. A **critical** finding `agent_security_auth_ban` names the sources banned in the last 24 hours; the server never closes it by itself.

## 2026.12.055

- **Package inventory for the vulnerability window of Sentinel** (`checks.inventory.enabled`, off by default). The agent only lists what is installed (rpm and dpkg, with the source package on Debian and Ubuntu) and sends the list when it changed, after a start and once a day, otherwise just a hash. It changes nothing on the machine and creates no finding.

## 2026.12.054

- **Fix: false positive of the unit self-check.** A stopped unit (the agent unit on an Overwatch host is installed but disabled, its watchdog value is `infinity`) is no longer judged, and a reporter built on the agent code (`kind`, such as Overwatch) does not check the agent unit at all.
- **A full swap is a finding only when it matters:** when less than 20 % of memory is available, or pages move to and from the swap faster than 100 per second right now (`checks.memory.swap_low_memory_percent`, `swap_active_pages_per_sec`). Idle pages of a quiet daemon can fill the swap of a machine with plenty of free memory; that raised a critical finding for nothing.

## 2026.12.053

Hardening of the agent (all on by default except where noted, all read-only; settings in `checks.agent_protect`, see the documentation page of the agent).

- **Tampering with the agent:** reports another process attached with `ptrace`, executable code mapped into the agent from `/tmp`, `/dev/shm`, a home directory, a memfd or a deleted non-system file, and `LD_PRELOAD`. These stay CRITICAL.
- **Logs and logging:** reports `wtmp`, `btmp`, `lastlog` and the auth/secure/audit logs truncated or deleted in place (logrotate is recognised), and a logging service (journald, rsyslog, syslog-ng, auditd) that was running and is stopped or disabled.
- **Reading of the token:** with an auditd watch on the configuration file (`-k sentinel_agent_cfg`) the agent reports reads by programs other than itself and its children. Silent without the rule.
- **Wider critical-file watch:** `group`, `gshadow`, `sudoers.d`, `sshd_config(.d)`, `pam.d`, `security`, `login.defs`, `nsswitch.conf`, `profile(.d)`, `environment`, `ld.so.preload` and `ld.so.conf*`, local systemd units and the journald/rsyslog/auditd configuration. A new file in a watched directory is a change; a pattern added by this upgrade is taken as the baseline once, silently. `critical_files_extended: false` and `extra_critical_files` adjust it.
- **Tamper-evident record of reactions** (`reactions.log`, a hash chain; the hourly report carries the head hash so the server holds a fingerprint). A broken chain is CRITICAL.
- **Bans never touch the default gateway, the DNS servers or the Sentinel server.**
- **Circuit breaker:** every check runs on its own; one that fails or is too slow three times in a row is paused for an hour and reported. Before, an exception in one check ended the whole cycle, heartbeat included.
- Redaction: the assignment pattern was quadratic on long identifier-like strings (5000 characters took 4 seconds); fixed, with a hard input cap. Three parsers that could raise on hostile input (the audit record, a circular YAML reference in the configuration, a non-finite number in the breaker settings) now cannot. Found by new fuzz tests of every parser.

## 2026.12.052

- **Fix of the fix.** 2026.12.051 used `-E -s`, but on RHEL `-s` also drops `/usr/local/lib*/site-packages` (RHEL counts it as the user site), so a host with pyyaml installed there by pip still did not start. The unit now uses `-E` only (checked on that host: it is the one flag that keeps the directory). **Skip 051; 048 to 051 are affected on such hosts.**

## 2026.12.051

- **Fix: the agent did not start on hosts whose pyyaml lives in `/usr/local`.** Versions 2026.12.048 to 050 started Python with `-I`, which on RHEL also drops `/usr/local/lib*/site-packages`; a host with pyyaml installed there by pip ended in a restart loop ("Missing critical dependency 'pyyaml'"). The unit now uses `-E -s` (still no `PYTHONPATH` and no user site packages, which is what the isolation was for). **If you installed 048-050 on a host, upgrade to this one.**
- Secret redaction by the SHAPE of a value: more providers (Hugging Face, SendGrid, Stripe, Azure keys, Docker/PyPI/Grafana tokens), PGP private key blocks, a key block that is cut off (evidence is truncated, so the end is often missing), and a cautious entropy pass for long mixed tokens that are not checksums, fingerprints, UUIDs or paths.

## 2026.12.050

- **Reactions can wait for an administrator.** With `response.approval.mode: require` (default `auto`, nothing changes) a reaction in `execute` mode (ending AI processes, locking a shell; bans of failed logins were never held back) is not run at once: the plan is sent to Sentinel as a proposal and run only after an administrator approves it there, through all the usual checks. `immediate_triggers` lists certain detections that never wait; a rejected plan is not proposed again for `max_age_hours`; an approval older than that is not run. Without a server that supports approvals nothing is run.
- Read-only system images (composefs, squashfs, erofs) are no longer reported as full or read-only, so an ostree system (Bazzite, Silverblue) needs no special configuration. `checks.storage.include_image_filesystems: true` brings them back.

## 2026.12.049

Protocol between the agent and the server (all of it needs the matching Sentinel, 2026.12.119; against an older Sentinel the agent keeps working as before).

- **Signed requests.** Every report carries `X-Sentinel-Signature`: an HMAC-SHA256 of the exact bytes sent, the path, a timestamp and a one-time nonce, keyed with the agent token. The server refuses a changed, old or repeated request. `sentinel_api.sign_requests`: `auto` (default: signature and bearer token), `only` (no token on the wire at all, set it only when the server is on 119 or later) or `off`.
- **Certificate pin.** `sentinel_api.server_cert_sha256` (SHA-256 of the server certificate): the agent talks only to a server that presents it, whatever CA signed another certificate. A value that is not a fingerprint stops the start instead of silently turning the pin off.
- **Token rotation.** A server that is configured for it hands out a new token; the agent stores it and the old one works for another hour. Only agents that announce the capability are rotated.
- **Pause from the server.** The answer can carry `pause_reactions`: the agent still plans and reports, but runs nothing until the switch is off again.
- **Lost events are reported.** When the offline buffer overflows during an outage, the agent says how many events were dropped once the server is reachable (`agent_event_loss`, a day).
- Every report announces what the agent can do (`capabilities`), so the server uses a feature only with an agent that understands it.

## 2026.12.048

- **Plain HTTP is refused.** `sentinel_api.url` with `http://` to another machine used to only warn while the bearer token travelled in clear text. Now the agent does not start (exit code 78, which the unit does not restart in a loop) unless `sentinel_api.allow_insecure_http: true` is set; `http://127.0.0.1` stays fine. **Upgrade note:** check that no agent is configured with a plain `http://` address to a remote server before upgrading.
- **The agent watches itself** (once an hour, read-only, all on by default; `checks.agent_protect.integrity/config/unit/restart`): the files of its own package against `rpm -V` / `dpkg --verify` (a change is CRITICAL), its configuration (changes reported by key name, never by value; permissions wider than 0640), its systemd unit (`RefuseManualStop`, watchdog, unexpected drop-ins; `allowed_dropins` lists expected ones), and whether the previous run ended uncleanly.
- **Narrower unit.** Python runs isolated (`-I -u`; the agent adds its own directory to `sys.path`), capabilities the agent never uses are dropped (setuid, chown, mount, module loading, time setting, …), only UNIX/IPv4/IPv6/netlink sockets are allowed, no new namespaces, no core dumps, and memory, CPU and tasks are limited (1 GB, one core, 512).

## 2026.12.047

- The packaged unit has a light sandbox: NoNewPrivileges, kernel-module, kernel-tunable, cgroup and clock protection, no SUID, no realtime. The filesystem is left writable on purpose (the agent inspects `/tmp` and changes the firewall). No change in behaviour.

## 2026.12.046

- Pending security updates are no longer lowered to INFO. An update with a Critical advisory (typically a kernel) is sent as WARNING with severity high, Important as WARNING; only low advisories and a long list of ordinary updates stay INFO. CRITICAL remains reserved for signs of an attack.

## 2026.12.045

- Code, comments, log messages and tests in English (identifiers included). Config keys, payload fields, finding keys and the state file format are unchanged; an existing state file loads as before.
- A few message fragments are now English: address notes `(no PTR)` and `PTR mismatch`, the VPN finding `(process, user=…, from …)` and tunnel labels, `(unknown tool)` in the AI session report, and the files written by the automatic response (backup suffix `.before-lock-`, undo script `unlock-<account>-*.sh`, lock marker). Sentinel renders findings in the UI language.
- `sentinel_agent_init.py` picks the prompt language from `$LANG` when `--lang` is not given.
- SECURITY.md rewritten in English and brought in line with the current checks and severity model.
