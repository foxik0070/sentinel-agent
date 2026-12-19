# Change history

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

- **Reactions can wait for an administrator.** With `response.approval.mode: require` (default `auto`, nothing changes) a reaction in `execute` mode (ending AI processes, banning addresses, locking a shell) is not run at once: the plan is sent to Sentinel as a proposal and run only after an administrator approves it there, through all the usual checks. `immediate_triggers` lists certain detections that never wait; a rejected plan is not proposed again for `max_age_hours`; an approval older than that is not run. Without a server that supports approvals nothing is run.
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
