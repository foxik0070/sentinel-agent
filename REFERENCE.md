# Sentinel Agent — reference

Every check, setting and protocol detail of the agent. What the agent is, how to install it and the first steps are in the
[README](README.md). The security model is in [SECURITY.md](SECURITY.md), unlocking an account in [UNLOCK.md](UNLOCK.md).

---

## 1. System Architecture Deep Dive

The agent is a service that runs under its own account without root and only sends: it opens no listening port on the monitored machine.

```text
+---------------------------------------------------------------------------------------+
|                                     MONITORED NODE                                    |
|                                                                                       |
|   +-------------------------------------------------------------------------------+   |
|   |                           Kernel Space & Subsystems                           |   |
|   |   (/sys/class/thermal, /proc/mdstat, /dev/kmsg, netfilter, statvfs syscall)   |   |
|   +---------------------------------------+---------------------------------------+   |
|                                           |                                           |
|                                           v Raw Metric Ingestion                      |
|   +-------------------------------------------------------------------------------+   |
|   |                        Sentinel Agent Monolithic Daemon                       |   |
|   |   * Runs as the user sentinel-agent; root helpers answer a fixed list         |   |
|   |   * Runs the registered checks one after another in every cycle               |   |
|   +---------------------------------------+---------------------------------------+   |
|                                           |                                           |
|                                           v Discrete Status + Formatted String        |
|   +-------------------------------------------------------------------------------+   |
|   |                         Stateful Delta Filter Engine                          |   |
|   |   * In-memory key-value lookups (`self.last_reported_states`)                 |   |
|   |   * Suppresses redundant data streams directly at the source                  |   |
|   +---------------------------------------+---------------------------------------+   |
|                                           |                                           |
+-------------------------------------------|-------------------------------------------+
                                            |
                                            | On Message Mutation (State Transition)
                                            v Outbound HTTPS POST (JSON Payload)
    +-----------------------------------------------------------------------------------+
    |                               Central Sentinel API                                |
    |   * Processes incoming delta vectors                                              |
    |   * Mutates central cluster UI state and triggers incident notification matrices  |
    +-----------------------------------------------------------------------------------+
```

### What needs root

The agent itself has no capability and runs as `sentinel-agent` (groups `adm`, `systemd-journal`, `video`). What only root can read
or do goes through `root_helper.py`, one short process per connection, without network, started by systemd from a socket. The agent asks the
questions of one check cycle over one connection to the read socket; the other sockets answer one request per process.

| Socket | Who may ask | What it does |
|---|---|---|
| `sentinel-agent-root` | the agent and members of `sentinel-helper-clients` | reads a fixed list of things: keys, crontabs, `sudoers.d`, SUID files, SMART, `sshd -T`, accounts, processes, the audit log, the rights of containers (names and reasons only), evidence of a finding from watched files (redacted) |
| `sentinel-agent-act` | the agent | the reactions you switched on, and the decoy file; at most 30 actions per hour |
| `sentinel-agent-decoy` | members of `sentinel-helper-clients` | only places and checks the decoy file |
| `sentinel-agent-updates` | the agent | the check of available updates (RHEL and derivatives) |

No request can carry a command or name an arbitrary file.

The package never switches the service to root. When the user cannot read something, the installation says what, and the agent does
not start until it is corrected; Sentinel reports the host as offline. What the packages of Alert, Aegis, Overwatch or the server
could not give to their services is in `/var/lib/sentinel-packages` and the agent reports it as `agent_package_rights`. A drop-in
`10-package-run-as-root.conf` written by an earlier package is removed by the upgrade. If you want the service to run as root, use
a drop-in of your own (`systemctl edit sentinel-agent`), which the package leaves alone.

A server given by name is looked up before every start and the addresses are kept for the root helper, which has no network. While
it does not know the address of the server, it bans nobody.

---

## 2. The Stateful Delta Pipeline & Initialization Guards

The foundational design principle of the Sentinel Agent is **Network Quietness**. Instead of flooding the network with repetitive status packets, the agent determines state changes locally before transmitting anything.

### Detailed State Transition Flowchart

```text
       [ Start Metrics Engine Iteration ]
                       |
                       v
       [ Execute Local Gathering Function ] ----> Reads raw data from OS subsystem
                       |
                       v
       [ Map Raw Values to Logical States ] ----> Maps values to OK, WARNING, or CRITICAL
                       |
                       v
       [ Compile Precise Message String ] ------> Creates message with dynamic system values
                       |
                       v
          /---------------------------\
         /    Is compiled message      \
        <  identical to the string stored >
         \   in the local cache?       /
          \---------------------------/
                       |
                       +---> YES ---> [ Terminate Routine Execution ]
                       |              (nothing is sent; an active problem is confirmed in every cycle)
                       |
                       +---> NO  ---> [ Mutate Local Cache Buffer ]
                                              |
                                              v
                                     [ Append Event to Batch ]
                                              |
                                              v
                                     [ Dispatch JSON Payload to API ]
```

### The Post-Boot Stabilization Window (`boot_delay_sec`)
To eliminate race conditions and prevent post-reboot false positives, the agent implements a mandatory startup guard window. 

When a server reboots, services initialize asynchronously. For example, a heavy database engine might take 45 seconds to bind to its TCP port, network interfaces might delay setting up target routes, or secondary storage units might wait on slow automount parameters. 

If the agent compiled its baseline matrix immediately upon startup, it would capture a transient, uninitialized system state. This would trigger a flood of critical alerts. The `boot_delay_sec` parameter forces the agent to sleep (default: `90` seconds) during initialization. This allows all system layers to settle down into a trusted, stable operational baseline before monitoring begins.

---

## 3. Wire Protocol & Communication Specification

The agent communicates with the Central Sentinel API using a stateless, asynchronous transaction model over standard HTTP/HTTPS.

### Protocol Rules:
1.  **Authentication:** Every transmission must include the HTTP header: `Authorization: Bearer <secure_token>`.
2.  **Content Negotiation:** Payloads are transmitted inside the HTTP request body using `Content-Type: application/json`.
3.  **Timestamp Enforcements:** Timestamps use the ISO 8601 format with explicit UTC time zone offsets (`YYYY-MM-DDTHH:MM:SS.ffffff+00:00`).
4.  **Outage Resilience (Retry Buffer):** Events from failed pushes are buffered in memory, persisted into the state file (surviving agent restarts mid-outage), and replayed on the next successful push. Exact duplicates (identical re-affirmations) are deduplicated; the buffer is capped at `agent_core.max_pending_events` (default `500`, oldest dropped first).

### Message Exchange Sequence Matrix

```text
Sentinel Monitored Node                                                       Central Sentinel API
          |                                                                             |
          | 1. POST /api/v1/agent/ingest (Boot Registration Event)                     |
          |---------------------------------------------------------------------------->|
          | 2. HTTP 200 OK (Node is registered as ONLINE in UI)                        |
          |<----------------------------------------------------------------------------|
          |                                                                             |
          | <-- Executing Loop Every 60s: Local metrics remain in trusted matrix.  --> |
          | <-- Delta Filter drops all matching payloads. No network traffic.      --> |
          |                                                                             |
          | 3. POST /api/v1/agent/ingest (Delta Event: OOM Intercepted)                |
          |---------------------------------------------------------------------------->|
          | 4. HTTP 200 OK (UI Dashboard transitions to CRITICAL red alert state)       |
          |<----------------------------------------------------------------------------|
          |                                                                             |
          | <-- Next Loop: the problem lasts, so the event is confirmed: the same   --> |
          | <-- event goes again in every cycle and Sentinel keeps one finding.     --> |
          |                                                                             |
          | 5. POST /api/v1/agent/ingest (Resolution Event: OOM counter cleared)       |
          |---------------------------------------------------------------------------->|
          | 6. HTTP 200 OK (UI Dashboard falls back into healthy green status)          |
          |<----------------------------------------------------------------------------|
```

### Wire-Format Payload Examples

#### Payload A: Initial Post-Boot Registration Block
Sent exactly once after the initialization stabilization delay expires. Every payload carries `agent_version` (the version from the package's `VERSION` file, e.g. `2026.12.065`) so the server can flag nodes running stale code.

```json
{
  "timestamp": "2026-05-18T16:20:00.001234+00:00",
  "hostname": "hpc-node-04.example.org",
  "agent_version": "2026.12.065",
  "events": [
    {
      "plugin": "agent_core_updater",
      "target": "auto_update",
      "status": "OK",
      "message": "Agent service successfully started and running clean."
    }
  ]
}
```

#### Payload B: Multi-Incident Delta Trigger Block
Sent immediately if one or more sub-modules detect a state mutation during the same collection pass.

```json
{
  "timestamp": "2026-05-18T17:04:15.118942+00:00",
  "hostname": "hpc-node-04.example.org",
  "agent_version": "2026.12.065",
  "events": [
    {
      "plugin": "agent_services_monitor",
      "target": "fail2ban",
      "status": "WARNING",
      "message": "Systemd service 'fail2ban' shifted to unexpected state: inactive."
    },
    {
      "plugin": "agent_storage_capacity_monitor",
      "target": "/",
      "status": "CRITICAL",
      "message": "Storage target '/' has exceeded critical capacity threshold. Space Used: 96.2%, Inodes Used: 14.8%."
    }
  ]
}
```

---

## 4. Comprehensive Module Specification

The agent runs **83 registered checks** (`@register_check`, in the order of the table); each emits events with a `plugin` name that Sentinel turns into findings.
The first table is the catalogue of the checks as the code registers them (a test, `tests/test_readme_catalog.py`, fails when a check is missing here);
the detailed sections below describe the older, larger modules.

| Order | Check | Area | What it watches |
|---|---|---|---|
| 10-20 | `check_services`, `check_mounts` | services | systemd services that must run; mount points (with a time limit, a hung NFS does not freeze the agent) |
| 30-60 | `check_network_ports`, `check_security_metrics`, `check_package_integrity`, `check_needrestart`, `check_unattended_upgrades`, `check_auth_failures`, `check_root_logins`, `check_outbound_connections`, `check_suspicious_activity`, `check_account_escalation`, `check_immutable_flags`, `check_raw_sockets`, `check_privileged_groups`, `check_kernel_settings`, `check_kernel_cves`, `check_web_roots` | security | listening ports against a baseline, root sessions and every login of root over SSH, changed system files, packages that fail verification, services running old libraries, failing automatic updates, brute-force sources, suspicious outbound ports, reverse shells and tampering, `chattr +i`, raw sockets, privileged groups, kernel settings that give root (`core_pattern`, `modprobe`, unprivileged BPF), kernel versions with known privilege escalations, new scripts and web shells in web directories (off by default) |
| 45 | `check_user_load` | system | who uses up the machine |
| 47-50 | `check_firewall_drift`, `check_route_drift`, `check_dns_drift`, `check_vpn_tunnels` | network configuration | firewall rules, routes and name resolution against a baseline; a user's own VPN or tunnel |
| 56 | `check_ai_sessions` | AI | running AI agents, local LLM runtimes and MCP servers (who, which model, what command) |
| 62 | `check_network_suid` | security | SUID/SGID files on network file systems mounted without `nosuid`, scanned in slices, report only (off by default) |
| 70-87 | `check_temperature`, `check_rpi_throttling`, `check_ups_nut`, `check_fan_speed`, `check_readonly_remount` | hardware | temperature, Raspberry Pi throttling, UPS (NUT), fans, a filesystem remounted read-only |
| 90-120 | `check_storage_capacity`, `check_raid_arrays`, `check_filesystem_errors`, `check_pools`, `check_ssd_wearout`, `check_disk_health` | storage | capacity and inodes, mdraid, errors recorded by ext4, ZFS pools and btrfs device counters, SSD wear and failing sectors, SMART verdict and the last self-test |
| 161-163 | `check_interface_errors`, `check_pressure`, `check_timers` | network, system | growing errors of network interfaces, pressure stall (PSI) above optional limits, listed systemd timers that stopped running |
| 130-200 | `check_oom_killer_events`, `check_zombie_processes`, `check_uninterruptible_processes`, `check_conntrack_pressure`, `check_kernel_taint` | kernel | OOM kills, zombies, processes stuck in I/O, conntrack table, kernel taint |
| 150-160 | `check_time_synchronization`, `check_network_reachability`, `check_http_health`, `check_ip_change`, `check_bandwidth`, `check_mdns_conflict`, `check_dns_resolution_health` | network health | time sync, reachability of targets and the gateway, HTTP health, change of the outbound address, throughput, mDNS conflicts, DNS resolution |
| 170, 210, 220 | `check_global_systemd_failures`, `check_containers`, `check_ssl_cert_expiration`, `check_memory_usage` | system | failed units, certificate expiry, memory and swap pressure |
| 230-240 | `check_backup_repos`, `check_pbs_backups`, `collect_hw_metrics` | backup, metrics | Proxmox Backup Server backups (runs on the PBS host); numeric hardware metrics for the trends in Sentinel |
| 400-440 | `check_agent_integrity`, `check_agent_settings`, `check_agent_config`, `check_config_copies`, `check_package_rights`, `check_agent_unit`, `check_reporter_unit`, `check_agent_restart`, `check_agent_event_loss`, `check_clock_offset`, `check_server_route`, `check_admin_protected`, `check_service_restarts` | the agent itself | package files against the package manager, a connection to the server without verification (`verify_tls: false`, plain HTTP; `INFO`) and a state file that could not be read, a changed configuration (reported for an hour), a copy of the configuration or token in `/etc/sentinel` or `/etc/sentinel-overwatch` that every user can read (names and modes only), what an installation of a Sentinel package could not give to its service, the unit losing its protection (a reporter built on this code, e.g. Overwatch, judges its own unit instead), an unclean stop or a stop by hand (the package scripts' own restart during an upgrade is recognised and is not one), events that never reached the server |
| 450-490 | `check_approved_reactions`, `check_agent_audit_log`, `check_agent_tamper`, `check_log_integrity`, `check_audit_log_writing`, `check_token_reads` | reactions and tamper | reactions approved in Sentinel, the local tamper-evident record of what the agent did, ptrace / `LD_PRELOAD` against the agent, logs cut or rotated suspiciously, auditd running without writing its log for a week, who read the configuration (the token) |
| 500-510 | `check_package_inventory`, `check_security_posture` | for Sentinel | package list for the vulnerability window, posture for the Security Center (never findings of their own) |
| 515 | `check_cluster_host` | for the Supervisor | HPC login/management node data: load/uptime, top CPU/RAM users, IPMI sensors, a site test script (never a finding of its own) |
| 520 | `check_decoy_file` | security | a decoy file (`/root/.recovery-api.conf`, root only) that looks like access data of an emergency recovery API; a read is a CRITICAL finding, nothing listens or runs; a WARNING when locked audit rules refuse its watch |
| 521 | `check_ct_decoy_readers` | security | Proxmox host only: who read the decoy file of a container (time, program, command line), from the host's audit log |
| 530 | `check_process_visibility` | self-protection | says when the process checks do not see other users' processes |

**User load** (`check_user_load`) compares the CPU time of every process with the previous round, so it shows what is used now, not the average over the life of a process.

**What is watched** goes to the server with a report when it changes and once a day (`coverage`: switched on checks, those whose program is not installed, those that cannot read their data).

### How to switch a check off

There is no single switch by check name; every check reads its own key under `checks:` in `agent_config.yaml`. "Default" says whether the check runs without any configuration. A check that is off by default needs its key set to `true` (or a list) to start.

| Check | Key under `checks:` | Default | To switch off |
|---|---|---|---|
| `check_services` | `services: [..]` | off (needs entries) | empty list (no service is watched) |
| `check_mounts` | `mounts: [..]` | off (needs entries) | empty list |
| `check_network_ports` | `security.monitor_ports` | off | `false` |
| `check_security_metrics` | `security.monitor_root_logins, check_system_updates, scan_cves, fail2ban_stats` | off | each part separately, `false` |
| `check_package_integrity` | `security.pkg_integrity` | off | `false` |
| `check_needrestart` | `security.check_needrestart` | off | `false` |
| `check_unattended_upgrades` | `security.check_unattended_upgrades` | off | `false` |
| `check_auth_failures` | `security.auth_failures.enabled` | off | `false` |
| `check_root_logins` | `security.monitor_root_logins, root_logins_all` | with `monitor_root_logins` | `root_logins_all: false` |
| `check_user_load` | `user_load.enabled` | off | `false` |
| `check_outbound_connections` | `security.monitor_outbound` | off | `false` |
| `check_firewall_drift` | `netconfig.firewall` | off | `false` |
| `check_route_drift` | `netconfig.routes` | off | `false` |
| `check_dns_drift` | `netconfig.dns` | off | `false` |
| `check_suspicious_activity` | `security.monitor_suspicious` | off | `false` |
| `check_account_escalation` | `security.auto_response.playbooks.compromised_account.triggers` | off | no `escalation:*` entry |
| `check_vpn_tunnels` | `netconfig.vpn` | off | `false` |
| `check_immutable_flags` | `security.monitor_suspicious` | off | `false` (shares the switch with `check_suspicious_activity`) |
| `check_web_roots` | `security.monitor_web_roots` | off | `false` |
| `check_raw_sockets` | `security.monitor_raw_sockets` | off | `false` |
| `check_privileged_groups` | `security.monitor_priv_groups` | off | `false` |
| `check_ai_sessions` | `ai.monitor_sessions` | off | `false` |
| `check_kernel_settings` | `security.monitor_suspicious` | off | `false` (shares the switch with `check_suspicious_activity`) |
| `check_kernel_cves` | `security.scan_cves` | off | `false` |
| `check_network_suid` | `network_suid.enabled` | off | `false` |
| `check_temperature` | `temperature.enabled` | off | `false` |
| `check_rpi_throttling` | `hardware.monitor_rpi_throttling` | off | `false` |
| `check_ups_nut` | `hardware.nut_ups` | off | empty string |
| `check_fan_speed` | `hardware.monitor_fans` | off | `false` |
| `check_readonly_remount` | `hardware.monitor_readonly_remount` | on | `false` |
| `check_storage_capacity` | `storage.enabled` | off | `false` |
| `check_raid_arrays` | `storage.monitor_raid` | off | `false` |
| `check_filesystem_errors` | `storage.monitor_fs_errors` | on | `false` |
| `check_pools` | `storage.monitor_raid` | off | `false` |
| `check_interface_errors` | `network.monitor_interface_errors` | on | `false` |
| `check_pressure` | `system.pressure_warn_percent` | off (needs limits) | remove the limits |
| `check_timers` | `system.timers: [..]` | off (needs entries) | empty list |
| `check_ssd_wearout` | `storage.monitor_wearout` | off | `false` |
| `check_disk_health` | `storage.monitor_disk_health` | off | `false` |
| `check_oom_killer_events` | `kernel.monitor_oom` | off | `false` |
| `check_zombie_processes` | `kernel.monitor_zombies` | off | `false` |
| `check_time_synchronization` | `system.monitor_time_sync` | off | `false` |
| `check_network_reachability` | `network.monitor_reachability` | off | `false` |
| `check_http_health` | `network.http_checks: [..]` | off (needs entries) | empty list |
| `check_ip_change` | `network.monitor_ip_change` | off | `false` |
| `check_bandwidth` | `network.bandwidth_warn_mbps` | off | `0` |
| `check_mdns_conflict` | `network.monitor_mdns_conflict` | off | `false` |
| `check_dns_resolution_health` | `network.monitor_dns` | off | `false` |
| `check_global_systemd_failures` | `system.monitor_global_systemd` | off | `false` |
| `check_service_restarts` | `system.monitor_service_restarts` | off | `false` |
| `check_containers` | `containers.enabled` | off | `false` |
| `check_uninterruptible_processes` | `kernel.monitor_io_hangs` | off | `false` |
| `check_conntrack_pressure` | `network.monitor_conntrack` | off | `false` |
| `check_kernel_taint` | `kernel.monitor_taint` | off | `false` |
| `check_ssl_cert_expiration` | `security.ssl_certs: [..]` | off (needs entries) | empty list |
| `check_memory_usage` | `memory.enabled` | off | `false` |
| `check_pbs_backups` | `backup.pbs.enabled` | off | `false` |
| `check_backup_repos` | `backup.repos.enabled` | off | `false` |
| `collect_hw_metrics` | `hw_metrics.enabled` | on | `false` |
| `check_agent_integrity` | `agent_protect.integrity` | on | `false` |
| `check_agent_settings` | `agent_protect.settings` | on | `false` |
| `check_agent_config` | `agent_protect.config` | on | `false` |
| `check_config_copies` | `agent_protect.config_copies` | on | `false` |
| `check_package_rights` | `agent_protect.package_rights` | on | `false` |
| `check_agent_unit` | `agent_protect.unit` | on | `false` |
| `check_reporter_unit` | `agent_protect.unit` | on | `false` |
| `check_agent_restart` | `agent_protect.restart` | on | `false` |
| `check_agent_event_loss` | `agent_protect.event_loss` | on | `false` |
| `check_agent_tamper` | `agent_protect.tamper` | on | `false` |
| `check_log_integrity` | `agent_protect.log_integrity` | on | `false` |
| `check_audit_log_writing` | `agent_protect.audit_writing` | on | `false` |
| `check_token_reads` | `agent_protect.token_reads` | on | `false` |
| `check_package_inventory` | `inventory.enabled` | off | `false` |
| `check_security_posture` | `posture.enabled` | on | `false` |
| `check_cluster_host` | `cluster_host.enabled` | off | `false` |
| `check_decoy_file` | `decoy.enabled` | on | `false` |
| `check_ct_decoy_readers` | `decoy.containers` | on (does something only with `decoy_ct<vmid>` audit rules) | `false` |
| `check_process_visibility` | none | on | cannot be switched off (self-protection of the agent, or part of the approval flow) |
| `check_clock_offset` | none | on | cannot be switched off (self-protection of the agent, or part of the approval flow) |
| `check_server_route` | none | on | cannot be switched off (does something only with `sentinel_api.routes`) |
| `check_admin_protected` | none | on | cannot be switched off (self-protection of the agent, or part of the approval flow) |
| `check_approved_reactions` | none | on | cannot be switched off (self-protection of the agent, or part of the approval flow) |
| `check_agent_audit_log` | none | on | cannot be switched off (self-protection of the agent, or part of the approval flow) |

**Containers** do not report what belongs to their host: temperature, fans, power and UPS, ECC memory errors, kernel
taint and kernel CVEs. A finding opened before is closed once.

**Delivery:** metrics, AI sessions, posture, cluster host data and the package list stay queued until Sentinel takes a
report (after three error answers in a row they are given up, so that they cannot hold up the findings). The journal
position moves only after the events read are saved. A backup repository the agent may not read is read by the root
helper (times of files only) and otherwise told as one that cannot be checked; a firewall ruleset too large to be read
whole is not compared and is told (`agent_netconfig_firewall`, target `size`).

**New repository files:** a file that appears in `/etc/yum.repos.d` or `/etc/apt/sources.list.d` is reported only if it
is still there at the next check, with the time, people and logins of when it was first seen; a configuration run that
copies a repository file and deletes it again is not reported; if another new file stands in that directory instead (a
rename), that one is reported at once. A file added and removed between two checks is therefore
not reported. Changes and removals of existing files, and new files in other watched places, are reported at once.

When the data a check needs from the root helper cannot be read (file integrity, SUID/SGID scan, login and audit
logs, token reads), the check keeps its baseline and concludes nothing; after three failures in a row it reports
`agent_root_helper` (`WARNING`) until it runs again.

**Restricted `/proc` (`hidepid=`)**: where the agent's account sees only its own processes, the process checks take
owner, name, command line, times, memory and control group of the other processes from the read root helper (one
request per cycle, only there; `ps` runs through it as well). The helper therefore hands the command lines of all
processes to the agent and to members of `sentinel-helper-clients`. If the helper does not supply them,
`check_process_visibility` reports `agent_root_helper` (`WARNING`).
The answer is limited in size: users take turns, and processes left out, or command lines and open files there was no
room for (three cycles in a row), are reported as `agent_root_helper` (`WARNING`) too.

### Cluster host data (HPC login/management nodes)

`checks.cluster_host` is off by default. When on, it fills a `cluster_host` section of the periodic report: CPU
load (`load1/5/15`, `cpus`, `uptime_s`), the users above `top_users_threshold_pct` (default 25) of total CPU or RAM
(`[{user, cpu_pct, mem_mb}]`, largest first, at most 5), IPMI sensor readings outside ok/ns (`ipmi: false` turns
this off), and the result of a site test script (`easybuild_test_script`, e.g.
`/apps/easybuild/bin/all-test.sh`; not set = `unknown`). Every part carries its own `state` (`ok`/`fail`/`unknown`)
and `checked` timestamp, so a missing tool or device reads as "not known", never as "fine". `interval_sec`
(default 300) paces how often it runs.

### SUID files on network file systems

The SUID/SGID inventory (`check_suspicious_activity`) stays on the local file systems. A network mount **without
`nosuid`** (NFS, GPFS, DPC, Lustre, CIFS, ...) is another way to get a SUID file onto the host, for example from a
client of an export with `no_root_squash`. `checks.network_suid` looks for such files and **only reports them**
(`agent_security_network_suid`, `WARNING`): nothing is changed, removed or locked.

```yaml
checks:
  network_suid:
    enabled: false            # off by default
    paths: []                 # empty = every network mount without nosuid; else only these directories
    exclude: []               # directories not to enter
    fs_types: []              # further file system types to treat as network ones
    interval_minutes: 60      # one slice this often
    time_budget_sec: 30       # at most 90
    max_entries: 50000        # directory entries per slice
    entries_per_second: 2000  # pace, to spare the metadata servers; 0 = no limit
    max_pending_dirs: 20000   # directories remembered for later
```

* **A pass takes long.** With the defaults one host looks at about 1.2 million entries a day, so tens of millions of
  files take weeks. The finding says for every file system what was covered: the last full pass (if any), the current
  one, and how much could not be read, did not answer or was left out over a limit. "Nothing found" never means
  clean unless a full pass had no such gaps. The report is sent again when the files found change, a first full pass
  ends, or once a week.
* **Who sees what.** The scan runs in the root helper. Where the server squashes root (the NFS default) it sees only what
  "nobody" sees, so closed home directories are counted as not readable. With `no_root_squash` or on GPFS it sees all.
* **A hung mount** does not stop the agent: the mounts are touched only by a separate worker process, which is given up
  after 15 s of silence. While a killed worker is still stuck in the kernel, nothing further is scanned.
* **Nothing can hold the scan up for good.** Mounts take turns, the one that waited longest first. A mount, a
  directory or a known file is noted as attempted before it is touched, so after a hang, a crash or a kill something
  else comes first; a directory or file that fails three times in a row is left out and said. A dead mount is still
  tried again in its turn (15 s of that slice).
* **Limits**, because users of a share decide what is in it. **At most about 20,000 entries of one directory are
  covered** with the defaults (a third of `time_budget_sec` at `entries_per_second`); the finding names up to three
  such directories per file system. Further limits of one directory: 200,000 entries, 10,000 subdirectories, 100 files of root and 100 of others. Paths over
  2048 bytes are not entered; the list holds 500 files, where one of root pushes out one of somebody else. The same
  part of an oversized directory is left out in every pass. A directory the scan process dies in is skipped after three attempts. All of it
  is counted in the finding. No link is followed below the scanned top, neither when listing nor when a known file is
  checked again.
* **Shared file systems:** enable it on one or two hosts that mount them, not on every node.
* Snapshot directories (`.snapshot`, `.snapshots` owned by root and writable by nobody else; a directory of that name
  made by a user is scanned), other mounts below a scanned one (judged by their own options) and
  unmounted automounts are not entered.

### Decoy file for attackers

`checks.decoy` is on by default: the agent writes `/root/.recovery-api.conf` (mode 0600) with a made up recovery URL and token. It never reads the file and never touches a file of that name it did not write. A read is noticed by the access time, looked at every four minutes (every cycle with `ignore_exe`); backups or antivirus scans of `/root` read it too, so exclude the file there. With `checks.decoy.url` set to the HTTP honeypot of Sentinel Alert (`http://alert.example.org:8080/recover`), using the token is reported by Alert and names the host. `enabled: false` removes the file.

A file system mounted with `noatime` keeps no access times. There the reads are taken from the audit log (the rule `sentinel_decoy`
below, with a running auditd). Without it, and in a container on such a file system, a read cannot be noticed; the finding
`agent_decoy_watch` (INFO) says so once.

A reporter built on the agent that runs without root (Sentinel Overwatch) asks for the decoy through a socket of its
own, `/run/sentinel-agent-decoy.sock` (group `sentinel-helper-clients`). It knows this one operation and takes no
arguments; the settings come from `checks.decoy` in the reporter's root-owned configuration. Where the agent itself is
enabled or running, this channel does nothing.

When auditd is present, running and its rules are not locked, `checks.decoy.audit` (default on) adds a watch rule
on the file; a read is then attributed in the finding's message to a uid, the login uid (survives `su`/`sudo`),
a pid and a command name, taken from the matching audit record at the moment of the access. Silent and harmless
without auditd, or with `audit: false`: the read is still reported, just without who.

Locked rules (`auditctl -e 2`) refuse a new watch: that is one WARNING (`agent_decoy_watch`), OK once the watch exists or
`audit`/`enabled` is `false`. Put `-w /root/.recovery-api.conf -p r -k sentinel_decoy` into `/etc/audit/rules.d/` before
the lock and reboot.

**Programs that may read the decoy.** `ignore_exe` lists programs (typically a backup daemon) by the exact absolute path, as the
audit record's `exe=` gives it (resolved, not a symbolic link; the command name is never used). Empty by default.

```yaml
checks:
  decoy:
    ignore_exe: []
    # for example a backup daemon:
    # ignore_exe:
    #   - /usr/sbin/bareos-fd
```

A read is then not reported (one line in the journal, the file is armed again) only when **every** read since the last
check has an audit record with uid 0 and a listed `exe` (a listed `/usr/bin/aide` also with the uid of the system account
`_aide`, under which Debian's `dailyaidecheck` runs it; it must still be running when the agent notices the read), the program file and its directories are root's and writable
by root alone, and the reading process is still running that very file of the host, under the host's root directory and
user namespace. Anything else is reported as before: no auditd or `audit: false`, a missing or damaged record, another
reader, a container or mount namespace with its own program at the same path, a process that has already ended (so this
works for long running daemons, not for a `tar` started by a backup job), a read noticed more than 9 minutes late. It
does not apply to the decoys of containers.

**Containers on a Proxmox host.** A container cannot use auditd, its decoy finding says so. When the host has audit
rules with the keys `decoy_ct<vmid>` for the containers' decoys (set up outside the agent; successful reads, `perm=r`),
`check_ct_decoy_readers` of the host's agent reports one finding (`agent_decoy_read`, target `containers`) with the container, the time, program, command line (secrets
masked, the kernel keeps at most 128 bytes of it), uid and pid. It is a finding of the host beside the one of the
container; Sentinel keeps one such finding per host. The audit log is searched at most every 4 minutes and only when such a rule is loaded; `containers: false`
switches it off. An open that made the file (`O_CREAT|O_EXCL`, with nothing but the new name and its directory in the
record) is no read: the rule of a destroyed container can match files of a new one that got the same inode numbers.

> The severities named below are what a check emits. The [severity model](#severity-model) then lowers every `CRITICAL`
> that is not a sign of an attack to `WARNING` and sends maintenance findings (certificates, kernel taint, zombies,
> reboot required, needrestart, unattended-upgrades, kernel CVE ranges) as `INFO`.

### 1. `agent_services_monitor`
*   **Mechanism:** Executes `systemctl is-active <service_name>`.
*   **Logic:** If the output is `active` or `inactive`, it evaluates to `OK`; with `expect: active` on the entry only `active` does, so a stopped unit is reported too. A new report of a failing unit (and of a unit that keeps restarting) carries its last journal lines with secrets masked: `checks.service_journal_lines` (default `5`, `0` = none). Any other state (`failed`, `activating`, etc.) triggers the configured severity. To prevent false positives from transient restarts, a service must fail **N consecutive checks** before an alert is dispatched. N is controlled by `checks.service_confirm_count` (default: `2`).

### 2. `agent_mounts_monitor`
*   **Mechanism:** Calls `os.path.ismount(path)` **in a worker thread with a time limit** (`checks.mount_timeout_seconds`, default `30`). All mounts are probed at the same time, so the whole check takes at most this limit however many mounts hang; a probe still hanging from an earlier cycle is not waited for again.
*   **Logic:** Distinguishes three outcomes, because the cause and the fix differ:
    *   mounted → `OK`
    *   not mounted → configured severity, "missing or detached"
    *   **did not answer within the limit → configured severity, "present but hung"**
*   **Why the thread:** `ismount` calls `stat()`, and on a hung network share `stat()` blocks in an uninterruptible syscall. Without the limit such a share would not only go unreported — it would block the thread that runs the checks, and with it every other check. The hung thread cannot be killed, so while it is alive no new one is started for the same path; otherwise one would be added every cycle.
*   A hung share is worse for users than a missing one: their work stalls instead of failing with an error.

### 3. `agent_network_port_security`
*   **Mechanism:** Parses outputs from the network socket inspection utility: `ss -tulpn`.
*   **Logic:** Once the machine has been up for `security.baseline_settle_seconds` (default 900), the listening sockets become the baseline (it survives a restart). A new TCP port that appears later is a `WARNING`; UDP is not reported.

### 4. `agent_security_root_monitor`
*   **Mechanism:** Reads the logged-in users file subsystem using the `who` command binary.
*   **Logic:** Iterates line-by-line over terminal attachments. Only SSH sessions are captured (lines with 5+ fields where the source field is a valid IP or IPv6 address). Local console and tmux sessions are filtered out. IPs listed in `security.root_login_ignore_ips` are silently skipped. Each active session generates a `WARNING` with TTY, IP, and login timestamp.

### 5. `agent_security_vulnerability_scan`
*   **Mechanism:** Evaluates target OS package trees. On Debian/Ubuntu systems, it runs `apt-get -s upgrade --with-new-pkgs` (a simulation; a new kernel is a new package). On RedHat-based systems, it runs `dnf check-update --security`, without the repositories' file lists (not needed for this check, and costly in CPU and memory). An agent running as root shares the system's dnf cache and keeps the file lists.
*   **Root helper (RedHat):** an agent without root has dnf run by `sentinel-agent-updates@.service` (socket `/run/sentinel-agent-updates.sock`, only the agent and root), so it sees the repositories root sees. The unit takes nothing from the caller, asks `check-update` and `updateinfo` with `--assumeno`, without the `subscription-manager` and `product-id` plugins, and can write only to its own cache `/var/cache/sentinel-agent-dnf` (the system's cache, repositories and keys are read-only for it). It runs at most as often as the check above (the result is kept 6 hours, a failure waits 4), with `MemoryMax=1536M`, `CPUQuota=100%`, `Nice=19`, idle disk priority and at most 900 s; the agent does not wait for it. If the socket is missing or the run fails (and there is no result of the last 24 hours), the agent checks with its own account, in its private cache.
*   **Repositories (RedHat):** dnf runs without an input and with `--assumeno`: it never imports a key. A repository it could not load is reported as `INFO` by `agent_package_repository` and clears once it loads again (checked with the next dnf run, at most 6 hours). For repositories with `repo_gpgcheck=1` the root helper (or, without it, an unprivileged agent) copies the keyring root already accepted (`/var/cache/dnf/<repo>/pubring`, only when nobody but root can write it) into its private cache, and drops the copy when root's is gone. Without such a keyring, the one key accepted is from a file under `/etc/pki/rpm-gpg` that the repository names with `gpgkey=file://…` and that nobody but root can write (dnf 4); any other key is refused. A missing or bad signature, or a key from elsewhere, is reported.
*   **Logic:** On Debian systems, it parses lines starting with `Inst `. If the string contains the tokens `security` or `cve`, it increments the critical counter. If any unpatched security updates are found, it sets the system status to `CRITICAL`.

### 6. `agent_security_firewall_fail2ban`
*   **Mechanism:** Communicates with the local brute-force engine via `fail2ban-client status`.
*   **Logic:** Uses regular expressions to extract active jails from the output. It then queries each jail individually to parse the `Currently banned:` integer metric. If the sum of all active bans exceeds `50`, it returns a `WARNING`.

### 7. `agent_temperature_monitor`
*   **Mechanism:** Natively reads sysfs files from `/sys/class/thermal/thermal_zone*/temp` and `/sys/class/hwmon/hwmon*/temp1_input`. A sensor of the processor (`coretemp`, `k10temp`, `cpu_thermal`, `x86_pkg_temp`, ...) is preferred; `checks.temperature.sensor` names another one by its hwmon name, zone type or folder (`hwmon2`, `thermal_zone1`).
*   **Logic:** Divides the raw integer string by `1000.0` to calculate the current temperature in Celsius. It then compares this float value directly against your configured `warning` and `critical` thresholds.

### 8. `agent_storage_capacity_monitor`
*   **Mechanism:** Issues an `os.statvfs(path)` system call to interact with the underlying filesystem.
*   **Logic:** Calculates the current disk space and inode use percentages using these equations:
    $$\text{Space Used \%} = \frac{\text{f\_blocks} - \text{f\_bavail}}{\text{f\_blocks}} \times 100$$
    $$\text{Inodes Used \%} = \frac{\text{f\_files} - \text{f\_favail}}{\text{f\_files}} \times 100$$
    It uses the higher of these two percentages to evaluate the configured disk warning or critical limits.

### 9. `agent_raid_monitor`
*   **Mechanism:** Natively streams and parses lines from the kernel software RAID pseudo-file: `/proc/mdstat`.
*   **Logic:** Scans for the down-array recovery flag character (`_`) or the explicit literal sub-string `degraded`. If found, it triggers a `CRITICAL` alert. If it finds the tokens `resync` or `recovery`, it returns a `WARNING`.

### 10. `agent_ssd_wearout_monitor`
*   **Mechanism:** Scans for physical device nodes in `/sys/block/` and queries them via `smartctl -A /dev/XX`.
*   **Logic:** For NVMe drives, it extracts the `Percentage Used` metric and subtracts it from 100. For SATA drives, it parses attributes like `Media_Wearout_Indicator` or `Remaining_Lifetime_Perc`. Remaining life $\le 20\%$ is a `WARNING`, $\le 10\%$ `CRITICAL` (target `/dev/XX`).
*   **Sector health (target `/dev/XX:sectors`):** From the same SMART output it parses `Reallocated_Sector_Ct`, `Current_Pending_Sector`, `Offline_Uncorrectable` (SATA) and `Media and Data Integrity Errors` (NVMe). Any non-zero count triggers a `CRITICAL` alert — failing sectors predict drive death earlier than the overall SMART health verdict.

### 11. `agent_kernel_oom_monitor`
*   **Mechanism:** Primary: reads the kernel journal incrementally via `journalctl -k --cursor-file`. The persistent cursor (stored next to the state file) guarantees each log line is examined exactly once — counting survives ring buffer rotation and agent restarts. Fallback for non-systemd hosts: `dmesg` occurrence count delta. A container has no kernel log of its own: there the agent reads `oom_kill` from its cgroup (`/sys/fs/cgroup/memory.events`, cgroup v2, no root needed), which counts the container's own processes only. Where nothing can be read, one `INFO` says OOM is not monitored and `dmesg` is tried just once an hour.
*   **Logic:** Uses regular expressions to match `Out of memory: Kill process` (old kernels) and `Killed process ... total-vm` (new kernels). Any new kill event triggers an immediate `CRITICAL` alert with the exact count.

### 12. `agent_process_zombie_monitor`
*   **Mechanism:** Scans the process table using `ps -eo state,pid,ppid,comm`.
*   **Logic:** Counts all process lines matching the execution state character `Z` (Defunct/Zombie). If the count exceeds your configured `max_zombies` threshold, and stays there for `zombie_cycles` cycles in a row (default 3, so short peaks are not reported), it returns a `WARNING` naming the parent processes, to prevent process ID starvation.

### 13. `agent_system_time_sync`
*   **Mechanism:** Parses outputs from the system clock daemon controller: `timedatectl`.
*   **Logic:** Checks for the presence of the exact synchronization confirmation sub-strings: `System clock synchronized: yes` or `NTP service: active`. What `timedatectl` says about the clock counts; the running service counts only where it says nothing about it. An unsynchronized clock is a `WARNING`.

### 14. `agent_network_dns_monitor`
*   **Mechanism:** Triggers a standard network name resolution lookup using `socket.gethostbyname()` of `network.dns_test_domain` (default `one.one.one.one`).
*   **Logic:** If the system environment fails to resolve the host and throws a `socket.gaierror` exception, it flags a `WARNING` to indicate a local DNS resolver failure.

### 15. `agent_systemd_global_monitor`
*   **Mechanism:** Queries systemd globally for failed units using: `systemctl list-units --state=failed --no-legend`.
*   **Logic:** Collects all failed units into an active list. If the list contains any entries, it bypasses individual service configs and triggers a `CRITICAL` alert containing the names of all crashed units.

### 16. `agent_kernel_io_monitor`
*   **Mechanism:** Evaluates process schedulers via `ps -eo state,pid,comm`.
*   **Logic:** Counts processes stuck in state `D` (Uninterruptible Sleep). This state usually indicates unresolvable hardware I/O hangs or frozen NFS shares. It is reported (`CRITICAL`) only when $\ge 2$ processes are stuck in this state and still are in the next round.

### 17. `agent_netfilter_monitor`
*   **Mechanism:** Reads the netfilter connection state metrics from `/proc/sys/net/netfilter/nf_conntrack_count` and `nf_conntrack_max`.
*   **Logic:** Tracks connection limit saturation using this equation:
    $$\text{Conntrack Saturation \%} = \frac{\text{nf\_conntrack\_count}}{\text{nf\_conntrack\_max}} \times 100$$
    If usage reaches $\ge 90\%$, it triggers a `CRITICAL` alert, because the kernel will soon begin dropping new incoming network packets.

### 18. `agent_disk_health_monitor`
*   **Mechanism:** Enumerates physical drives (`/sys/block/sd*`, `nvme*N*`) and runs `smartctl -H /dev/XX` on each, and every six hours `smartctl -l selftest /dev/XX`.
*   **Logic:** Only the result line of SMART counts: a failure triggers a `CRITICAL` alert, `PASSED` or `OK` clears it. A newest self-test that failed is `CRITICAL` too. Skipped automatically on virtual machines (LXC, QEMU, KVM). Controlled by `storage.monitor_disk_health`.

### 19. `agent_kernel_taint_monitor`
*   **Mechanism:** Reads the integer taint flag from `/proc/sys/kernel/tainted`.
*   **Logic:** A non-zero value indicates the kernel has been tainted (e.g., proprietary/unsigned module loaded, MCE hardware error, kernel crash). Any non-zero value triggers a `WARNING` with the raw taint bitmask. Controlled by `kernel.monitor_taint`.

### 20. `agent_ssl_cert_monitor`
*   **Mechanism:** Runs `openssl x509 -enddate -noout -in <cert_path>` for each configured certificate file.
*   **Logic:** Calculates days remaining until expiry. Triggers `WARNING` if $\le 14$ days remain, and `CRITICAL` if $\le 3$ days remain. Certificate paths are listed under `security.ssl_certs`, ports of services on this machine under `security.ssl_ports` (`443`, or `name:443` to send the name as SNI; the certificate the running service presents is read); the two thresholds are set by `security.ssl_warn_days` and `security.ssl_crit_days` (positive whole numbers; anything else keeps the default, and a warning threshold below the critical one is raised to it). A listed path that is missing, not a regular file, not readable by the agent's user or holds no certificate is a `WARNING` of its own. The agent runs as `sentinel-agent`: `/etc/letsencrypt/live` is usually readable by root only, so list a copy of `fullchain.pem` (public) made by the renewal deploy hook instead.

### 21. `agent_memory_monitor`
*   **Mechanism:** Reads `/proc/meminfo` directly — no external tools required.
*   **Logic:** Reports two independent targets: `ram` and `swap`. For RAM, it uses `MemAvailable` (not just `MemFree`) to account for page cache that the kernel can reclaim, giving a realistic picture of actual memory pressure. Swap monitoring is optional via `memory.monitor_swap`. Each target reports independently against the configured `warn_percent` / `crit_percent` thresholds.

### 22. `agent_security_suspicious_activity`
*   **Mechanism:** Independent sub-detections targeting post-exploit footprints. Controlled by `security.monitor_suspicious`.
*   **Logic:**
    *   **critical_files:** SHA-256 baseline of the [watched system files](SECURITY.md#41-critical-system-files-critical_files): accounts and sudo, SSH and PAM, what is loaded into every process, systemd units (also for users, and lingering), boot, login and network hooks, package manager configuration and sources, kernel modules, polkit rules, logging and audit configuration. A change is reported (`WARNING`) and the new state becomes the baseline. `security.extra_critical_files` adds patterns, `security.critical_files_ignore` leaves paths out, `security.critical_files_extended: false` keeps to `passwd`, `shadow` and `sudoers`.
    *   **persistence_files:** SHA-256 baseline of SSH `authorized_keys` (root, every `/home` user and local login accounts with a home elsewhere) and cron entries (`/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/*`), users' systemd units and the key files and key command `sshd -T` names elsewhere. Added, removed, or modified files are reported (`WARNING`) — these are the classic persistence mechanisms planted after CVE exploitation.
    *   **file_capabilities:** files that got capabilities (`setcap`) since the first scan, found on the SUID/SGID walk (`WARNING`).
    *   **ld_preload:** A non-empty `/etc/ld.so.preload` triggers `CRITICAL` — system-wide LD_PRELOAD hooks are the signature of userland rootkits.
    *   **uid0_accounts:** Parses `/etc/passwd` for non-root accounts with UID 0 (privilege escalation backdoor). Persistent `CRITICAL` while present.
    *   **processes:** Walks `/proc` and flags processes executing from `/tmp`, `/var/tmp`, `/dev/shm`, fileless (memfd) executables, processes running from deleted binaries outside system paths (self-deleting payloads; `/usr`, `/opt`, `/lib`, ... are excluded to avoid package-upgrade false positives), known cryptominer names (xmrig, kinsing, kdevtmpfsi, ...), and reverse-shell patterns in command lines (`/dev/tcp/` & `/dev/udp/`, `nc -e`, `socat exec`, `pty.spawn`, perl/php/ruby/python one-liners, `exec N<>/dev/tcp`, msfvenom/meterpreter).
    *   **suid_binaries:** SUID files in the temp directories (exploit staging artifacts), those of root first. Open directories are searched in every cycle, closed ones (0700) by the root helper every 10 cycles.
    *   **suid_baseline:** SUID/SGID inventory of the root file system (every 10 cycles) and of the other local file systems mounted without `nosuid`, which take turns: each scan is limited to 45 seconds and followed by a pause 200 times as long as it took. A file system that is too large for that is named in the finding `suid_coverage` (INFO); `security.suid_scan_exclude` leaves mount points out. A file system scanned for the first time only adds to the baseline. A newly appeared SUID/SGID binary triggers `WARNING` — LPE exploits and backdoored packages plant SUID shells for persistence. Removals are absorbed silently. The baseline persists across restarts.
    *   **auth_failures:** Reads `sudo`/`su` journal entries incrementally (persistent cursor). If authentication failures since the last cycle reach `security.sudo_fail_threshold` (default `3`), it triggers a `WARNING` with sample lines — a burst signals a privilege-escalation attempt.
    *   **promisc_interfaces:** Reads the `IFF_PROMISC` flag (bit `0x100`) from `/sys/class/net/*/flags`. An interface in promiscuous mode (`WARNING`) usually means a packet sniffer is running. Interfaces that capture on purpose (e.g. an IDS sensor on a bridge) are listed in `security.promisc_allowed`.
    *   **kernel_modules:** Baselines the loaded module set from `/proc/modules`. A newly loaded module triggers a `WARNING` — loadable kernel module (LKM) rootkits install themselves this way. Unloads are absorbed silently. The baseline persists across restarts.

### 23. `agent_security_kernel_cve`
*   **Mechanism:** Parses `os.uname().release` into a `(major, minor, patch)` tuple and compares it against a static table of well-known, actively-abused local privilege escalation CVE ranges. Controlled by `security.scan_cves`.
*   **Logic:** Covers Dirty COW (CVE-2016-5195), OverlayFS capability abuse (CVE-2021-3493), Dirty Pipe (CVE-2022-0847), and nf_tables UAF (CVE-2024-1086). A kernel inside a vulnerable range triggers a `WARNING` with a note to verify the distribution backported the fix — distro kernels patch without bumping the upstream version, so this is a heads-up, not a confirmed vulnerability.

### 24. `agent_security_reboot_required`
*   **Mechanism:** Checks for the `/var/run/reboot-required` flag file (Debian/Ubuntu). Controlled by `security.check_system_updates`.
*   **Logic:** An installed kernel or core library security patch is not effective until the machine restarts. If the flag exists, it triggers a `WARNING` listing the packages that requested the reboot (from `reboot-required.pkgs`).

### 25. `agent_rpi_power_monitor`
*   **Mechanism:** Queries the Raspberry Pi firmware via `vcgencmd get_throttled` and decodes the bitmask. Automatically skipped on non-RPi hardware (binary absent). Controlled by `hardware.monitor_rpi_throttling`.
*   **Logic:** Bits 0–3 are active conditions, bits 16–19 are since-boot history. Active under-voltage (bit 0) triggers `CRITICAL` — it is the most common cause of mysterious RPi instability (bad PSU or cable). Frequency capping, active throttling, soft temperature limits, and all historical flags trigger `WARNING`. Historical flags persist until reboot, keeping an unstable power supply visible.

### 26. `agent_ai_session_monitor`
*   **Mechanism:** Walks `/proc` and classifies every process into one of three groups: interactive CLI agents (Claude Code, Codex, Aider, Gemini CLI, Cursor Agent, Goose, OpenCode, Crush, Amp, Copilot CLI), local LLM runtimes (Ollama, llama.cpp, vLLM, LocalAI, LM Studio, TGI, SGLang) and MCP servers. Matching is not done on `comm` alone — most of these agents run as `node` or `python3`, so for an interpreter (`node`, `python`, `bun`, `deno`, a shell) the script or `-m` module it runs is matched too (`node /usr/bin/claude` → `claude`), and for `npx`, `uvx`, `npm exec` and `uv run` the package (MCP servers). Other arguments never count: `tail /var/log/ollama` or `su - gemini` are not AI and are never ended. At most 30 sessions per account and tool and 200 in total are described in a cycle (the message says how many were left out), and a command line is read up to 4096 characters. With `ai.check_api_connections` on, established connections from `ss -tnp` are additionally matched against the resolved IPs of known provider APIs (anthropic, openai, gemini, mistral, groq, deepseek, openrouter, cohere, x.ai), which catches a tool that is not recognised by name. Controlled by `ai.monitor_sessions`.
*   **Reported per session:** owning user, tool, PID, model (see below), working directory, run time and the full command line.
*   **Logic:** The inventory is sent with status `OK`. This is deliberate: the Sentinel ingest treats every status other than `ok`/`resolved` as an **active issue**, so an informational status would leave one hanging per AI session forever. A `WARNING` is raised only when a CLI agent or MCP server runs as `root`, or as a user outside `ai.allowed_users` when that list is non-empty. Long-lived system runtimes such as `ollama serve` are exempt from that rule — a service account running a model daemon is not somebody starting an agent as root. The session count also goes out as the numeric `ai_sessions` metric, which Sentinel stores as telemetry and graphs.
*   **Model detection:** read from `/proc/<pid>/environ` through a **name whitelist** (`ANTHROPIC_MODEL`, `OPENAI_MODEL`, `OLLAMA_HOST`, …). The environment block also holds API keys, so it is never forwarded wholesale.
*   **Privacy note:** the command line is reported in full and an agent's command line usually contains the prompt (`claude -p "…"`) and internal project paths. That text ends up in the Sentinel database and in the chat context. Values following `--api-key`/`--token`/`--password`/`--secret` and bare `sk-`/`ghp_`-style keys are replaced with `<redacted>`, each command line is capped at 300 characters and the whole message at 4000. The check is **off by default** for this reason; `ai.ignore_tools` can mute individual tools.

### 27. `agent_security_outbound_monitor`
*   **Mechanism:** Parses `ss -tnp state established` and matches remote ports against a built-in list of ports associated with reverse shells and mining pools, extended by `security.suspicious_remote_ports`. Controlled by `security.monitor_outbound`.
*   **Logic:** Any established outbound connection to such a port raises a `WARNING` naming the peer and the owning process. Outbound traffic is the step an intruder cannot avoid — the payload may be unknown, the destination port rarely is.

### 28. `agent_security_priv_groups`
*   **Mechanism:** Baselines the membership of privilege-granting groups (`sudo`, `wheel`, `docker`, `adm`, `lxd`, `root`). Controlled by `security.monitor_priv_groups`.

#### Hardware metrics for trends (`hw_metrics`)
*   **Purpose:** Wear shows over weeks, not in one reading. This check reports nothing itself — every `interval_sec` (600) it adds numbers to the payload (`metrics`), and Sentinel keeps a daily summary for 180 days and evaluates the trend.
*   **Metrics:** `disk_used_pct:<path>` (paths from `storage.paths`), `smart_realloc:`, `smart_pending:`, `smart_media_errors:`, `smart_wear_used_pct:<disk>` (physical hosts with `smartctl`), `edac_ce:<controller>` (correctable ECC errors), `temp_cpu`. Controlled by `hw_metrics.enabled` (default on), `hw_metrics.smart`, `hw_metrics.edac`.

#### Targets removed from the configuration
A finding about an HTTP check, ping target, service, mount, storage path or certificate that is no longer listed is closed by the agent.

#### Severity model
*   **CRITICAL** only for signs of an attack: interactive reverse shell, crypto miner, binary executed from `/tmp` or deleted, `/etc/ld.so.preload` rootkit, non-root UID 0 account, SUID binary in a temp directory.
*   **WARNING** at most for everything else, including hardware and service outages (a `CRITICAL` set for a service or mount in the config is capped).
*   **INFO** for maintenance: pending updates, reboot needed, needrestart, unattended-upgrades, kernel CVEs, certificates, zombie processes, kernel taint.
*   Applied centrally when events are sent (`checks.apply_severity_policy`).

#### File changes (`authorized_keys`, cron, `passwd`, `shadow`, `sudoers`)
*   The report says **what** changed: added/removed key fingerprints, added/removed cron or sudoers lines, accounts added/removed or with a changed UID/shell; for `shadow` only the account names, never the content. Plus the time of the change and who was logged in.
*   **Which key and whose:** for every SSH session `who` shows that was there at the time of the change, also one logged in days ago, the agent says how it logged in, the key fingerprint and the time of the login, and as the person's name the comment of that key in the account's own `authorized_keys` (the files `sshd -T` names). Only sshd's records of that session's own processes count (PID from utmp, with user, address and start time checked); without such a record the finding says `SSH login not found in the log`. The journal is read by PID; `/var/log/auth.log` or `/var/log/secure` (the last 4 MB) only where the journal has no sshd records at all. The comment is a label written by whoever may edit that file, not proof. A session that has logged out before the check is not in this list, and a command without a terminal is found only near the change.
*   Changes made by the package manager (file matches its package) are not reported; the baseline moves silently. Changes made by Ansible are reported: the `Ansible managed` comment proves nothing (anyone who can change the file can write it), so the finding only says the file carries it.
*   A file that starts being watched (an account added to `forbid_user_ssh_keys_allow`) is not reported as a change.

#### Account escalation (`agent_security_escalation`)
*   **Purpose:** An account trying to get rights it does not have. A crontab is allowed and is not among the triggers.
*   **Mechanism:** Runs only for the `escalation:*` triggers listed in the `compromised_account` playbook (see 7.2). The account is taken from what the kernel vouches for, never from the text of a log line. The unprivileged agent asks the root helper, and the helper repeats the scan before it locks anybody.
*   **Logic:** One finding per host, naming everything found in the last hour: `CRITICAL` while it holds something that may lock an account, `WARNING` for what is only reported. After an hour without a new offence the agent reports OK; a `CRITICAL` one then still waits for a person.

#### PBS backups (`agent_backup_pbs`)
*   **Purpose:** On a Proxmox Backup Server, check that backups keep arriving — not just that a job finished.
*   **Mechanism:** For every datastore (from `proxmox-backup-manager datastore list`, or `paths`) and every group (`ct/<id>`, `vm/<id>`, `host/<name>`, namespaces included) it takes the newest snapshot from the datastore directory and compares its age with `max_age_hours` (default 30). Limits can be set per datastore — a copy filled by a sync job is usually a day behind its source. The message lists stale groups with the time of their last snapshot (no moving numbers, so the delta filter stays quiet). Controlled by `backup.pbs.enabled` (default off). An agent without root reads the datastore list and snapshot names through its root helper (`pbs_scan`, no arguments). Missing permission is reported separately (`agent_backup_pbs_access`), never as a backup failure.

#### User SSH keys (`agent_security_user_ssh_keys`)
*   **Purpose:** On hosts where users must not keep their own SSH keys, the mere presence of `~/.ssh/authorized_keys` in a home directory is a finding.
*   **Mechanism:** Lists users under `/home` that have `authorized_keys`; one report with the list, changes only when the list changes. While enabled, user keys are no longer tracked as persistence changes (they would be reported twice). Changes to root's `authorized_keys` name the fingerprints of added keys. Controlled by `security.forbid_user_ssh_keys` (default off).
*   **Logic:** A new member triggers a `WARNING`. Membership in `docker` or `lxd` is effectively root — a quiet addition there is a privilege escalation that no sudoers audit would show.

### 29. `agent_security_package_integrity`
*   **Mechanism:** Verifies installed packages against the package manager's own checksums (`rpm -Va` / `debsums -c`). Controlled by `security.pkg_integrity`; cadence in cycles via `security.pkg_integrity_cadence_cycles` (default weekly).
*   **Logic:** A modified binary belonging to a package is a strong rootkit signal. The check is expensive, so it runs on a cadence rather than every cycle.

### 30. `agent_security_needrestart`
*   **Mechanism:** Runs `needrestart -b` (Debian/Ubuntu) to list services still running against deleted libraries. Controlled by `security.check_needrestart`.
*   **Logic:** A patched library takes effect only once every process using it restarts. Until then the machine reports as updated while still running the vulnerable code.

### 31. `agent_security_unattended_upgrades`
*   **Mechanism:** Checks that `unattended-upgrades` is enabled and that its last run succeeded. Controlled by `security.check_unattended_upgrades`.
*   **Logic:** Silent failure of automatic updates is the dangerous case — the machine looks maintained and is not.

### 32. `agent_network_reachability`
*   **Mechanism:** Pings `network.ping_targets` and, with `network.ping_gateway`, the default gateway; latency above `network.ping_max_latency_ms` is flagged. Controlled by `network.monitor_reachability`.
*   **Cannot run:** when `ping` is missing or not permitted for the agent's user, the finding says that the target is not checked instead of 100% loss.
*   **Logic:** Separates "the host is down" from "the path to it is down" — the agent reports from inside the segment, so a failure here narrows the fault to the local network.

### 33. `agent_network_http_monitor`
*   **Mechanism:** Requests each entry in `network.http_checks` (`url`, `expect_status`, `max_latency_ms`) and compares status and latency.
*   **Logic:** A service can listen on its port and still answer wrong. This is the one check that looks at the answer, not just the socket.

### 34. `agent_network_ip_monitor`
*   **Mechanism:** Baselines the host's addresses and reports changes. Controlled by `network.monitor_ip_change`.
*   **Logic:** An address that changes under a server breaks DNS, firewall rules and certificates at once, usually after a DHCP lease change nobody watched.

### 35. `agent_network_mdns_monitor`
*   **Mechanism:** Watches for mDNS name conflicts (`hostname-2.local` style renames). Controlled by `network.monitor_mdns_conflict`.
*   **Logic:** A conflict means two machines claim one name — the renamed one silently stops being reachable under the name everything else uses.

### 36. `agent_network_bandwidth_monitor`
*   **Mechanism:** Reads interface counters and computes throughput; interfaces from `network.bandwidth_ifaces` (autodetected when empty). Enabled by setting `network.bandwidth_warn_mbps` above zero.
*   **Logic:** Sustained saturation is reported as a `WARNING` — it explains latency complaints that look like application faults.

### 37. `agent_filesystem_readonly_monitor`
*   **Mechanism:** Checks the mounts in `hardware.readonly_mounts` (default `/`) for a read-only remount. Controlled by `hardware.monitor_readonly_remount` (on by default).
*   **Logic:** The kernel remounts read-only to protect a failing device. On an SD-card machine it is the classic symptom of a dying card, and services keep running while every write quietly fails.

### 38. `agent_fan_monitor`
*   **Mechanism:** Reads fan tachometers from `hwmon`. Controlled by `hardware.monitor_fans`.
*   **Logic:** Headers without a fan are listed in `hardware.ignore_fans` (`hwmon2/fan1` or `chipname/fan1`). A stopped fan is reported before the temperature check has anything to say — by the time the thermal alert fires, the throttling has already happened.

### 39. `agent_ups_monitor`
*   **Mechanism:** Queries NUT via `upsc` for the UPS named in `hardware.nut_ups`.
*   **Logic:** Reports on-battery, low-battery and charge level. The window between a power cut and an unclean shutdown is exactly as long as the battery lasts, and nothing else on the host knows about it.


### Further settings of newer checks
*   `network.conntrack_warn_percent` (75), `conntrack_crit_percent` (90), `conntrack_hysteresis` (5): connection tracking table; it goes down only below the threshold minus the hysteresis.
*   `network.interface_errors_warn` (100): errors gained in ten minutes by a physical interface.
*   `system.pressure_warn_percent: {memory: 40, io: 60, cpu: 80}`: limits of the five-minute PSI average; without them the values are metrics only.
*   `system.timers: [{name: backup.timer, max_age_hours: 48}]`: a timer that is missing, not active or did not run within the time.
*   `security.monitor_web_roots` also watches `.htaccess`, `.user.ini` and `.py`, `.pl`, `.sh`; what an older version did not look at is taken as the baseline once.
*   `agent_core.check_breaker.pause_security_min` (10): a paused check that looks for an attack runs again after this time, the others after `pause_min` (60).

> **Not a check:** the agent reports `agent_core_updater` once at start ("started and
> running clean"). It runs no monitoring of its own.
>
> **Updates:** the agent is updated only with its package (`apt`/`dnf`, typically via
> Ansible). It no longer updates itself from git; `agent_core.git_auto_update` is
> ignored and should be removed from existing configs.

---

## 5. Configuration Schema Blueprint

The entire configuration for the agent is managed within a single structured file located at `/etc/sentinel/agent_config.yaml`. Write it by hand or with your deployment tool; it holds a token, so it is owned by `root:sentinel-agent`
with mode `0640` (the package sets the group; the service account has to read it).

```yaml
# ==========================================================================
# Agent Core
# ==========================================================================
agent_core:
  state_file: /var/lib/sentinel/state.json  # Active issue registry (printed by --issues).
                                  # Also persists reported states, file-integrity baselines and
                                  # the retry buffer and the baselines (listening ports too)
                                  # across agent restarts.
  max_pending_events: 500         # Retry buffer cap for events from failed pushes
  max_self_rss_mb: 0              # Self-restart if agent RSS exceeds this many MB (0 = disabled)

# ==========================================================================
# Central Sentinel API Authorization Credentials
# ==========================================================================
sentinel_api:
  url: https://sentinel.example.org # plain http:// to another machine is refused (allow_insecure_http: true allows it)
  token: CHANGE_ME
  hostname: myserver                # Logical name shown in dashboard — must be unique per host
  source_ip: ""                     # Bind outgoing requests to this IP (leave empty = automatic).
                                    # Set to eth0 IP when device has multiple interfaces to
                                    # prevent duplicate reports on the Sentinel server.
  verify_tls: true                  # Verify the server TLS certificate (https only)
  ca_bundle: ""                     # Path to a custom CA bundle (empty = system trust store)
  sign_requests: auto               # off = the token only, auto = the token and a signature, only = the signature,
                                    # the token is never sent (recommended, a must behind a relay)
  server_cert_sha256: ""            # Pin: SHA-256 fingerprint of the server's certificate (empty = the CA decides)
  # routes:                         # Instead of url: ways to the server in order, see "Routes to the server" below
  #   - url: https://relay.example.org:8443
  #     ca_bundle: /etc/sentinel/relay-ca.pem
  #     server_cert_sha256: ""
  #   - url: https://sentinel.example.org
  gzip: false                       # gzip the JSON payload (server must accept Content-Encoding: gzip)
  plain_messages: false             # Strip stylized filler ("matrix", "structural") from messages

# ==========================================================================
# Daemon Core Timing
# ==========================================================================
intervals:
  metrics_push_sec: 60    # How often to run all checks and push results (seconds)
  boot_delay_sec: 90      # Post-boot grace period before monitoring starts (seconds)
  cycle_warn_sec: 150     # Report when one round of checks takes longer (0 = off); keep below the server's heartbeat timeout

# ==========================================================================
# Sub-Module Flags & Thresholds
# ==========================================================================
checks:
  service_confirm_count: 2  # How many consecutive failures before a service alert is sent
  service_journal_lines: 5  # Last journal lines sent with a failing or restarting service, secrets masked (0 = none)

  services:
    - name: nginx
      severity: CRITICAL
    - name: fail2ban
      severity: WARNING
      confirm_count: 3    # Per-service override of service_confirm_count
      expect: active      # A stopped unit is a finding too (without it only a failed one)

  mounts:
    - path: /mnt/data
      severity: CRITICAL

  mount_timeout_seconds: 30 # A mount that does not answer in this time is
                            # reported as hung, not as missing

  user_load:                # Who is consuming shared resources — for hosts
    enabled: false          # with shared user access. Off by default.
    cpu_percent: 200        # Sum of %CPU across one user's processes
    rss_mb: 16384           # Sum of RSS across one user's processes
    ignore_users:           # Service accounts that consume resources legitimately
      - root
    severity: WARNING

  temperature:
    enabled: true
    warning: 75.0
    critical: 85.0
    # hysteresis: 5.0           # see "Threshold hysteresis" below

  hardware:
    monitor_rpi_throttling: true  # RPi undervoltage/throttling via vcgencmd (skipped elsewhere)

  storage:
    enabled: true
    paths:
      - /
      - /var
    warn_percent: 85
    crit_percent: 95
    monitor_wearout: true       # SSD/NVMe wear via SMART attributes
    monitor_raid: true          # mdadm software RAID health (/proc/mdstat)
    monitor_disk_health: false  # SMART overall health (smartctl -H); skipped on VMs

  memory:
    enabled: true
    warn_percent: 85            # RAM and swap warning threshold
    crit_percent: 95
    monitor_swap: true          # Also report swap utilization independently
    # Threshold hysteresis (storage, memory and temperature sections):
    # hysteresis: 5             # clear only below threshold minus this margin
    # confirm_count: 2          # raise only after this many readings in a row

  kernel:
    taint_ignore_bits: [12, 13, 16]  # out-of-tree / unsigned module / auxiliary —
                                # permanent on nodes with vendor GPU or InfiniBand
                                # drivers, so alerting on them never resolves.
                                # MCE (4), bad page (5) and soft lockup (14) stay.
    monitor_oom: true           # OOM killer events from dmesg
    monitor_zombies: true
    max_zombies: 5
    zombie_cycles: 3          # cycles in a row over the limit before it is reported
    monitor_io_hangs: true      # Processes stuck in D state (uninterruptible sleep)
    monitor_taint: true         # Kernel taint flag (/proc/sys/kernel/tainted)

  system:
    monitor_time_sync: true     # NTP synchronization via timedatectl, every 10 minutes
    monitor_global_systemd: true # systemctl list-units --state=failed
    systemd_ignore_units:       # Units whose failure is not a system fault.
      - 'session-*.scope'       # user sessions fail routinely on login nodes
      - 'user@*.service'        # and their numbers change every time, so the
      - 'user-*.slice'          # delta filter reported them over and over
    systemd_severity:           # Severity of a failed unit (low/medium/high/critical).
      low: ['bluemap-*.service']   # Patterns here are tried first and EXTEND the
      critical: ['munge.service']  # built-in ones: critical = ssh, journald, logind,
                                   # dbus, network; high = *.mount, cron, time,
                                   # firewall, containers and units listed under
                                   # `services`; low = routine one-shots such as
                                   # dnf-makecache, apt-daily, man-db, logrotate.
                                   # Everything else is medium. The report carries
                                   # the highest level and lists units per level.

  network:
    monitor_dns: true           # DNS resolution test (one.one.one.one)
    dns_test_domain: one.one.one.one  # Name to resolve; use an internal name on isolated networks
    monitor_conntrack: true     # Netfilter conntrack table utilization

  security:
    monitor_root_logins: true   # SSH root logins only (tmux/console filtered out)
    root_logins_all: true       # also commands without a terminal, from sshd's records in the journal, every two
                                # minutes, equal ones counted together; Sentinel says which address and key are new
    root_login_ignore_ips:      # Root logins from these IPs are silently ignored
      - 192.0.2.1
    monitor_ports: true         # Alert on new TCP ports vs. startup baseline
                                # (loopback-only listeners, UDP and the ephemeral range, usually
                                # 32768-60999, are never reported)
    allowed_ports:              # Extra ports never reported as new;
      - 8090                    # single numbers or ranges ("5900-5999" for VNC)
      - 5900-5999
    allowed_port_owners:        # Ports of these processes are never reported:
      - exampled                # process name as shown by `ss -tlpn`, or
      - user:appsvc             # "user:<account>" for services with changing ports
    baseline_settle_seconds: 900 # Wait this long after boot before taking the baseline,
                                # otherwise late-starting services look like new ports
    boot_low_seconds: 3600      # A new port first seen within this time after boot is
                                # reported with low severity (likely a slow service)
    check_system_updates: true  # Pending apt/dnf packages + reboot-required flag
    forbid_user_ssh_keys: false  # Users must not have ~/.ssh/authorized_keys (shared login hosts)
    forbid_user_ssh_keys_allow: []  # Accounts allowed to keep keys (service accounts); their keys are still tracked for changes
    update_grace_hours: 48      # Debian: pending security updates are reported (WARNING) only after this long
    scan_cves: true             # Security-tagged packages in pending updates + kernel LPE CVE ranges
    fail2ban_stats: true        # Alert when the active ban count exceeds the threshold;
                                # the message names the jails that are blocking someone
    fail2ban_threshold: 50      # Ban count above which it is reported
    auth_failures:              # Repeated failed logins — for hosts users log in to
      enabled: false            # Off by default
      window_minutes: 60
      threshold: 20             # Failures in the window before it is reported
      unit: sshd                # Journal unit to read
      log_path: /var/log/secure # Fallback for systems without a journal: reported, never banned from
      severity: WARNING
    monitor_web_roots: false    # Web shells (off): new or changed scripts (.php .jsp .asp(x) ...) in the web
                                # directories, and scripts with web shell traits (eval($_POST[..]), system($_GET[..]),
                                # eval(base64_decode(..)), a JSP running a request parameter) as CRITICAL.
    web_roots: [/var/www]       # directories to walk (recursive, symlinks are not followed)
    web_root_max_files: 5000    # at most this many scripts per run; the message says when the limit cut the walk
    monitor_suspicious: true    # Exploit footprints: critical file & authorized_keys/cron integrity,
                                # LD_PRELOAD rootkits, UID 0 backdoors, processes from /tmp,
                                # cryptominers, reverse shells, SUID in temp dirs, system-wide
                                # SUID/SGID baseline, sudo/su auth-failure bursts
    sudo_fail_threshold: 3      # sudo/su auth failures per cycle before a WARNING is raised
    ssl_certs:
      - /etc/ssl/sentinel-watch/example.org.pem   # must be readable by the user sentinel-agent
    ssl_warn_days: 14           # WARNING when a certificate expires within this many days
    ssl_crit_days: 3            # CRITICAL when it expires within this many days
    suid_scan_exclude: []       # mount points left out of the SUID/SGID inventory, e.g. [/var/lib/docker]

  hw_metrics: {enabled: true, interval_sec: 600, smart: true, edac: true}   # numbers for wear trends in Sentinel
  backup:
    pbs:
      enabled: false              # only on a Proxmox Backup Server
      max_age_hours: 30           # newest snapshot of every group must be younger
      datastores: {}              # per-datastore limits, e.g. {copy-store: 54}
      ignore_groups: []           # e.g. ['ct/999']

  ai:
    monitor_sessions: false     # OFF by default: the reported command line contains the prompt
    check_api_connections: true # Also flag unrecognised processes talking to provider APIs
    allowed_users:              # Empty list = anybody but root may run an agent
      - developer
    ignore_tools:               # Tool names to leave out of the inventory
      - Ollama
```

---

### Routes to the server

A machine in a separated network reaches Sentinel through a relay (Sentinel Proxy). `sentinel_api.routes` is an ordered list of
the ways the agent may use: a relay first, then for instance a second relay or the server itself.

```yaml
sentinel_api:
  token: CHANGE_ME
  sign_requests: only
  routes:
    - url: https://relay.example.org:8443
      ca_bundle: /etc/sentinel/relay-ca.pem
      server_cert_sha256: ""          # the certificate of the relay, not of Sentinel
    - url: https://sentinel.example.org
```

- **Only what is listed is used.** With `routes` the agent does not use `url` at all (it says so at start when `url` is not in the
  list). Where machines must not see Sentinel, do not list it. A redirect is never followed. Without `routes` nothing changes.
- **The next route is tried** when one cannot be connected to (a wrong certificate counts too), does not answer in time or answers
  502, 503 or 504. Any other answer, such as 401 or 403, is the answer and no other route is tried.
- **Return.** The agent stays on the route that works and tries the first one again every 10 minutes, with the report itself and at most
  2 seconds for the connection. There are no extra requests.
- **Time.** All attempts of one report together take about 10 seconds at most, also when an answer comes byte by byte. When that is not
  enough for all routes, the next report goes on with the one that is next. A single `url` has 30 seconds, looking up its name included.
  An answer over 1 MB is refused. Events wait in the agent until the server has taken them; a relay that stored a report says so with
  503 and the agent keeps the events as well.
- **CA and pin belong to a route** and are never used for another. `ca_bundle` or `server_cert_sha256` next to `routes` is refused, as is an
  unknown key in a route or an address without a valid host name and port. The other settings (`source_ip`, `verify_tls`, `allow_insecure_http`) apply to all routes.
- **Use `sign_requests: only`.** A relay ends the TLS connection, so in the modes `off` and `auto` every relay in use reads the token
  and could report as this machine. The agent warns about it at start. Sentinel Proxy refuses requests without a signature. One gap
  remains: a token that the server issues (registration with the shared token, rotation) travels through the relay in the answer.
  Register such machines with a token of their own.
- A report that timed out may have been stored and then comes twice. Each attempt has its own signature; the server only confirms the same
  findings again.
- The metric `agent_route` (1 = the first) says which route carried the report. After an hour without the first one the agent reports
  `agent_server_route` (low severity). `--doctor` checks every route.
- A change of `routes` applies after a restart of the agent, not after `SIGHUP`.

## 6. Systemd Supervision & Production Deployment

The daemon runs inside an isolated systemd execution wrapper. This setup enforces clean directory parameters and automatically restarts the process if it encounters a runtime exception.

```text
+-------------------------------------------------------------+
|               Systemd Service Lifecycle Matrix              |
|                                                             |
|   1. OS boot triggers multi-user.target dependency tracking |
|   2. Network layer validates network-online.target is active|
|   3. Systemd spawns the simple script process wrapper       |
|   4. If process drops out, systemd cools down for 5s        |
|   5. Force invocation loop executes indefinitely            |
+-------------------------------------------------------------+
```

### Production Unit

The package installs `/usr/lib/systemd/system/sentinel-agent.service` (do not copy it to `/etc`: a unit there overrides the packaged one and is
reported by the agent). Its important properties:

- `Type=notify` with `WatchdogSec=1200s`: a hung agent is restarted; `Restart=always`.
- `RefuseManualStop=yes`: `systemctl restart/stop sentinel-agent` is refused on purpose (an intruder with root would first stop the agent). The package scripts lift the
  protection for their own restart; by hand use `systemctl kill -s TERM sentinel-agent` (restart) and `kill -s HUP` (reload the configuration).
- `RestartPreventExitStatus=78`: a configuration the agent refuses (plain HTTP to another machine) does not restart in a loop.
- A restricted set of capabilities and address families, `RestrictNamespaces`, `LimitCORE=0`, `MemoryMax`, `CPUQuota`, `TasksMax`, and `python3 -E` (no environment influence).

### Essential Administration Command Matrix
Use these commands on the terminal to manage production systems:

```bash
# Send a test warning to verify connectivity with the Sentinel server; ENTER closes it (--no-wait: at once)
python3 sentinel_agent.py --test

# The version; every check, what is switched on, what cannot work and what is paused
python3 sentinel_agent.py --version
python3 sentinel_agent.py --list-checks

# Unknown or mistyped settings and wrong types (warnings); exits 78 when the agent would not start
python3 sentinel_agent.py --check-config

# Installation: configuration, connection, clock, service, root helpers, missing programs. Started as root it takes
# the rights of the service first.
sudo python3 sentinel_agent.py --doctor

# Active issues from the state file, the worst first, with since when (--json for scripts)
sudo python3 sentinel_agent.py --issues

# Run every check once and print the events as JSON: nothing is sent, blocked or written, no cursor moves (safe preview)
python3 sentinel_agent.py --dry-run

# The same for one check (the name without "check_"; an unknown name lists them)
python3 sentinel_agent.py --check user_load

# Run with 5s intervals for manual testing
python3 sentinel_agent.py --fast

# Reload check thresholds without restarting (connection settings need a restart)
sudo systemctl reload sentinel-agent

# Force reload of unit configuration after manual edits
sudo systemctl daemon-reload

# Restart the daemon (refused by the unit on purpose)
sudo systemctl kill -s TERM sentinel-agent

# Stream live daemon logs
sudo journalctl -u sentinel-agent.service -f --output cat
```

### Testing

The decoding logic, the checks, the response decisions, the protocol (signing, rotation) and the self-protection are covered by a pytest suite that runs
without a configuration file or root privileges (parsers are also fed random and mutated input, `tests/test_fuzz_parsers.py`):

```bash
pip install -r requirements-dev.txt
python3 -m pytest
```

### Continuous Integration

`.gitea/workflows/ci.yaml` runs the compile check (`compileall` over the agent and the `checks/` package), `ruff` (unused and undefined names, `ruff.toml`) and the pytest suite on every push and on pull requests.
Packages are built and signed by the release scripts of the monorepo, never by hand.

## 7. Evidence Collection & Automatic Response

Both run **in the agent, locally** — deliberately not from the server over SSH.
The agent is already on the host, needs no credentials to act, and keeps working
when the server cannot reach the node, which is exactly when a response matters
most.

### 7.1 Evidence collection (read-only)

A finding on its own only says *something changed*. Who was logged in, from
where, what was running and how the file actually looks are the facts that
decide whether it was a legitimate change — and they disappear within minutes.
Collection therefore runs at detection time, on the host where the finding
appeared.

It **changes nothing**: no writes, no shell, a single wrapper for running
programs and only read-only ones (`ps`, `ss`, `last`, `crontab`). A failure of
collection must never take down the report of the finding itself, so errors come
back as text inside the evidence, never as an exception.

All text passes through the shared secret redaction (`checks/redact.py`).
Pattern-based redaction is best-effort, so the size limits are deliberately
low: the less text leaves the host, the smaller the surface for a leak.

```yaml
checks:
  security:
    evidence:
      enabled: true
      collect: [files, processes, connections, logins, crontab]
```

### 7.2 Automatic response

Split into two parts that must not be mixed:

- **Decision** (`build_plan`, `is_protected`, `rate_ok`) is pure — it runs
  nothing and changes nothing, so it is fully testable.
- **Execution** (`apply_plan`) has a **single gate**: without
  `mode: execute` nothing happens beyond a journal entry.

```yaml
checks:
  security:
    auto_response:
      mode: dry_run            # log_only | dry_run | propose | execute

      limits:
        max_per_host_per_hour: 3
        max_total_per_hour: 10

      never_lock:
        uid_below: 1000
        users: []              # FILL IN before switching to execute; names or wildcards ("root", "svc-*")
        hosts: []              # e.g. management patterns: ["mgmt*"]

      undo_dir: /var/lib/sentinel

      # Jails that ban_source_ips writes to. Default: every fail2ban jail on the
      # host with "ssh" in its name (e.g. ssh-remote + ssh-local). A jail whose
      # action propagates further (a network blackhole service) does so through fail2ban.
      fail2ban_jails: [ssh-remote, ssh-local]

      playbooks:
        compromised_account:
          mode: dry_run            # its own: the general mode does not switch account locking on
          triggers:
            - "persistence:authorized_keys"
            - "escalation:authorized_keys"   # a key written where user keys are forbidden
            - "escalation:new_uid0"
            - "escalation:suid"
            - "escalation:reverse_shell"
            - "escalation:exploit"
            - "escalation:sudo_denied"
          live_triggers: []        # no trigger locks anybody until it is listed here too
          sudo_denied_per_hour: 3  # refused sudo/su attempts by one account
          steps:
            - ban_source_ips        # bans IPs of the user's active sessions
            - lock_shell            # notice + exit 1 in shell startup files; NOT a system lock (see UNLOCK.md)
            - kill_user_processes    # kills ALL the user's processes
          message: |
            This account has been locked due to suspicious behaviour.
            Please contact your system administrator.
```

### 7.3 Safeguards, and why each exists

**`mode: dry_run` is the default.** Everything is evaluated and logged, nothing
runs. Move to `execute` only once dry-run has shown how often it would trigger
and against whom.

**`compromised_account` needs its own `mode`.** Without it the playbook stays in
`dry_run`, even when `auto_response.mode` is `execute` (for bans, say): locking a
person out has to be switched on deliberately.

**A crontab never locks anyone.** Users may keep one; its change is reported as a
finding, and `persistence:cron` among the triggers is ignored.

**An empty `never_lock.users` refuses `execute` outright.** Locking a service
account would blind monitoring at the exact moment of an incident, so the list
is a required, conscious entry rather than a default someone forgot to review.

**The rate limit survives an agent restart** (it is part of the persisted
state), so a crash loop cannot be used to get around it.

**An account whose UID cannot be resolved is treated as protected.** If we
cannot tell what kind of account it is, we do not lock it.

**Every trigger is switched on by itself.** `mode: execute` alone locks nobody:
the trigger must also be in `live_triggers`. That holds for `persistence:*` too.
The root helper verifies the offence itself before it locks. The escalation
triggers look one hour back. An account that may run anything as root with `sudo`
(asked with `sudo -l`; a rule for another account does not count) or whose rights cannot be told is never locked, only reported.

| Trigger | Locks | Only reported |
|---|---|---|
| `escalation:sudo_denied` | refusals logged by the real `sudo`/`su` program (`sudo_denied_per_hour`); a wrong password counts only for accounts with no sudo rule | fewer refusals |
| `escalation:reverse_shell` | a shell whose input and output are one connection to another machine | a command line that only looks like it |
| `escalation:exploit` | a `memfd` program, or one deleted from `/tmp`, `/var/tmp`, `/dev/shm`, running **as root** for an ordinary login; exclude known programs with `suspicious_ignore` | the same without root's rights |
| `escalation:suid` | a new SUID file of root or of another account whose `chmod` is in the audit log under this login (needs an audit rule, e.g. `-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset`) | the account's own SUID files (also subordinate-uid files of a rootless container); a root SUID file in its home with no audit record. Local file systems only |
| `escalation:new_uid0` | a second UID 0 account created by `useradd`/`usermod` (needs `auditd`) | an account written into `/etc/passwd` by hand (by the general finding) |
| `escalation:authorized_keys` | a key file of the account written in the last hour, where `forbid_user_ssh_keys` is on - also when management or a restore wrote it | homes outside `/home` are not seen |

**A ban of failed logins is verified too.** For `auth_failures_ban` the root helper reads the log itself, with the
same parser as `auth_failures`, and bans only an address that has at least the playbook's `threshold` failures within
`window_minutes`; protected and own addresses stay protected.

**Bans need the journal.** Only entries that journald itself marks as written by `sshd` running as root are read
(`_UID=0`, `_COMM=sshd` or `sshd-session`), so a local user cannot write failures of an innocent address with `logger`.
A log file has no such marks: where it is the source (the journal is missing, unreadable, has never seen `sshd`, or is
quiet and `log_path` is set), failed logins are **reported but never banned**, and the finding says so. A host where
`sshd` logs through `rsyslog` only therefore needs the journal to receive the ssh log to have automatic bans again, or
`fail2ban` of its own.

**Limits and approvals do not cover bans.** `limits.max_per_host_per_hour` and `max_total_per_hour` count the
playbooks that act on accounts, not bans of failed logins, and `response.approval` never holds such a ban back. What
bounds bans is `threshold`, `max_per_cycle`, the helper's 30 actions per hour and, optionally, their own cap:
`auth_failures_ban.max_per_hour` (addresses per hour, own counter; not set = no cap).

**Approved locks are verified by the root helper** once the server's public key is in `/etc/sentinel/approval.pub`:
copy `approval_signing.pub` from the data directory of the Sentinel server there, owned by root, mode 0644 (by hand or
with configuration management). Design and limits: [SECURITY.md](SECURITY.md#8-approvals-and-limits-what-is-enforced-where).

**The root helper ignores `undo_dir`.** Its undo scripts and backups go to root's own
`/var/lib/sentinel-agent-root`; the option applies only to an agent that runs as root.

**No other suspicious finding triggers the playbook:** routine events would lock
users out.

### 7.4 Consequences to be aware of

- **The lock does not expire on its own.** A false positive keeps the user
  locked out until somebody runs the undo script.
- **`kill_user_processes` kills batch jobs too.** On a compute login node that
  can mean losing hours of work that the attacker did not cost.
- **Banning the IP of an active session can affect others** when the user comes
  through NAT.
- **If the user is not logged in, no IP is banned** and the remaining steps run
  anyway.

These are deliberate trade-offs, chosen for a strong-signal trigger. Review them
against your own environment before enabling `execute`.

### 7.5 Reversing a lock

Locking backs up the original shell files and writes an unlock script to
`undo_dir` (with the root helper: `/var/lib/sentinel-agent-root`). Every executed intervention is additionally recorded in the
server's permanent security history with the trigger, the account and the path
to that script — so the person taking the user's call can see what happened
instead of guessing.

See `UNLOCK.md` for the procedure.

## Project layout

```text
sentinel_agent.py        # core: configuration, state, signed push, run loop
signing.py               # request signing (protocol v1)
config_check.py          # unknown and mistyped settings
agent_config.example.yaml  # commented example, installed with the package
checks/
  __init__.py            # @register_check registry (ordered run_loop discovery), severity normalisation
  services.py            # services, mount points
  coverage.py            # what is watched: switched on checks, missing programs
  security.py            # SecurityChecks: composed from the security_*.py mixins below (kept as the one import point)
  security_ports.py      # listening ports against a baseline
  security_metrics.py    # root logins, system files, pending updates and advisories
  dnf_cache.py dnf_root.py  # dnf metadata cache of the agent; the update check carried out by the root helper
  security_auth.py       # failed logins and the ban playbook
  security_kernel.py     # kernel versions with known privilege escalations
  security_suspicious.py # suspicious activity: reverse shells, tampering
  security_pkgs.py       # package integrity, needrestart, unattended upgrades
  security_hardening.py  # outbound ports, privileged groups, immutable flags, raw sockets, certificates
  security_files.py      # critical files, SSH keys, persistence
  security_common.py     # helpers shared by the above
  response.py            # decisions and execution of the automatic response (bans, locks); pure decision functions come first
  response_ai.py         # response to AI sessions (plan and apply)
  response_lock.py       # account lock block and the undo script
  storage.py kernel.py system.py netconfig.py   # capacity/RAID/SMART; OOM/zombies/taint; temperature/time/DNS/reachability; firewall, routes, DNS drift
  ai.py                  # AI session inventory
  selfprotect.py tamper.py tokenwatch.py audit_log.py approvals.py breaker.py evidence.py redact.py filediff.py
  posture.py inventory.py hwmetrics.py backup.py
tests/                   # pytest suite (runs without configuration or root)
UNLOCK.md  SECURITY.md   # how to unlock an account the response locked; the security model
```

The check mixins are composed onto `SentinelAgent` by inheritance, so every check shares `self.config`, `self.should_report` and the persisted baselines unchanged. Adding a
check is a decorated method in the relevant mixin: no edit to `run_loop`. The order of the checks is the number in `@register_check`; the catalogue above lists all of them
(`tests/test_readme_catalog.py` keeps it complete).

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
