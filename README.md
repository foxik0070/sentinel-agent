# Sentinel Agent Infrastructure Specification
## Enterprise Stateful Delta Monitoring & Communication Protocol

This document serves as the definitive technical reference for the Sentinel Agent subsystem. It describes the runtime architecture, stateful data filter pipeline, network wire-protocol mechanics, and exhaustive sub-module metrics criteria.

> **Security layer:** a detailed description of CVE protection and suspicious behaviour detection (threat model, individual detections, keeping false alarms down) is in [`SECURITY.md`](SECURITY.md).

---

## Installation

The agent is installed **only as a package** (`.deb` / `.rpm`, signed, from the Sentinel release or the package registry); there is no git checkout,
no virtual environment and no self-update. The package installs the code in `/opt/sentinel-agent`, the unit
`sentinel-agent.service` and a minimal state directory, and restarts the agent on every upgrade.

1. In Sentinel create a token (manual registration) or use the shared `auto_register_token`.
2. Install the package (`apt install ./sentinel-agent_*.deb` / `dnf install ./sentinel-agent-*.rpm`, or from the repository).
3. Write `/etc/sentinel/agent_config.yaml` (see section 5): at least `sentinel_api.url` and `sentinel_api.token`. The file holds a token: mode `0600`, owner root.
4. `systemctl enable --now sentinel-agent`.

Upgrade = a newer package. The configuration is re-read on `SIGHUP` (`systemctl kill -s HUP sentinel-agent`).

---

## 1. System Architecture Deep Dive

The Sentinel Agent operates as a persistent, high-privilege background daemon within the host operating system user space. It handles telemetry strictly via an asymmetric **Push-Only (Outbound)** model. This eliminates the security risks associated with exposing listening ports on monitored production nodes and minimizes network attack surfaces.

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
|   |   * Runs as Root User (Required for smartctl, dmesg, and privilege syscalls)  |   |
|   |   * Executes 25 localized collection routines sequentially every X seconds    |   |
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

### Root Privilege Justification
The agent must execute under the `root` user context. This is required due to restricted operating system boundaries:
*   Reading the kernel ring buffer (`dmesg`) is restricted via `kernel.dmesg_restrict`.
*   Querying low-level hardware registers and disk sector health maps via `smartctl` requires direct block-device access (`/dev/sdX`, `/dev/nvmeX`).
*   Inspecting connected user terminals (`who`) and monitoring cross-namespace listening sockets (`ss -tulpn`) require administrative networking privileges.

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
                       |              (Network packet is dropped locally)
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
          | <-- Next Loop: OOM state persists but message is identical.           --> |
          | <-- Network packet is dropped locally. No duplicate spam sent to API.   --> |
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
  "hostname": "hpc-node-04.hpc.cz",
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
  "hostname": "hpc-node-04.hpc.cz",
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

The agent runs **59 registered checks** (`@register_check`, in the order of the table); each emits events with a `plugin` name that Sentinel turns into findings.
The first table is the catalogue of the checks as the code registers them (a test, `tests/test_readme_catalog.py`, fails when a check is missing here);
the detailed sections below describe the older, larger modules.

| Order | Check | Area | What it watches |
|---|---|---|---|
| 10-20 | `check_services`, `check_mounts` | services | systemd services that must run; mount points (with a time limit, a hung NFS does not freeze the agent) |
| 30-60 | `check_network_ports`, `check_security_metrics`, `check_package_integrity`, `check_needrestart`, `check_unattended_upgrades`, `check_auth_failures`, `check_outbound_connections`, `check_suspicious_activity`, `check_immutable_flags`, `check_raw_sockets`, `check_privileged_groups`, `check_kernel_cves`, `check_web_roots` | security | listening ports against a baseline, root logins, changed system files, packages that fail verification, services running old libraries, failing automatic updates, brute-force sources, suspicious outbound ports, reverse shells and tampering, `chattr +i`, raw sockets, privileged groups, kernel versions with known privilege escalations, new scripts and web shells in web directories (off by default) |
| 45 | `check_user_load` | system | who uses up the machine |
| 47-50 | `check_firewall_drift`, `check_route_drift`, `check_dns_drift`, `check_vpn_tunnels` | network configuration | firewall rules, routes and name resolution against a baseline; a user's own VPN or tunnel |
| 56 | `check_ai_sessions` | AI | running AI agents, local LLM runtimes and MCP servers (who, which model, what command) |
| 70-87 | `check_temperature`, `check_rpi_throttling`, `check_ups_nut`, `check_fan_speed`, `check_readonly_remount` | hardware | temperature, Raspberry Pi throttling, UPS (NUT), fans, a filesystem remounted read-only |
| 90-120 | `check_storage_capacity`, `check_raid_arrays`, `check_ssd_wearout`, `check_disk_health` | storage | capacity and inodes, RAID, SSD wear, SMART |
| 130-200 | `check_oom_killer_events`, `check_zombie_processes`, `check_uninterruptible_processes`, `check_conntrack_pressure`, `check_kernel_taint` | kernel | OOM kills, zombies, processes stuck in I/O, conntrack table, kernel taint |
| 150-160 | `check_time_synchronization`, `check_network_reachability`, `check_http_health`, `check_ip_change`, `check_bandwidth`, `check_mdns_conflict`, `check_dns_resolution_health` | network health | time sync, reachability of targets and the gateway, HTTP health, change of the outbound address, throughput, mDNS conflicts, DNS resolution |
| 170, 210, 220 | `check_global_systemd_failures`, `check_ssl_cert_expiration`, `check_memory_usage` | system | failed units, certificate expiry, memory and swap pressure |
| 230-240 | `check_pbs_backups`, `collect_hw_metrics` | backup, metrics | Proxmox Backup Server backups (runs on the PBS host); numeric hardware metrics for the trends in Sentinel |
| 400-440 | `check_agent_integrity`, `check_agent_config`, `check_agent_unit`, `check_agent_restart`, `check_agent_event_loss` | the agent itself | package files against the package manager, a changed configuration (reported for an hour), the unit losing its protection, an unclean stop, events that never reached the server |
| 450-490 | `check_approved_reactions`, `check_agent_audit_log`, `check_agent_tamper`, `check_log_integrity`, `check_token_reads` | reactions and tamper | reactions approved in Sentinel, the local tamper-evident record of what the agent did, ptrace / `LD_PRELOAD` against the agent, logs cut or rotated suspiciously, who read the configuration (the token) |
| 500-510 | `check_package_inventory`, `check_security_posture` | for Sentinel | package list for the vulnerability window, posture for the Security Center (never findings of their own) |

### 1. `agent_services_monitor`
*   **Mechanism:** Executes `systemctl is-active <service_name>`.
*   **Logic:** If the output is `active` or `inactive`, it evaluates to `OK`. Any other state (`failed`, `activating`, etc.) triggers the configured severity. To prevent false positives from transient restarts, a service must fail **N consecutive checks** before an alert is dispatched. N is controlled by `checks.service_confirm_count` (default: `2`).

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
*   **Logic:** Filters out standard infrastructure fallback ports (e.g., 22, 53, 123, 443). When the boot delay expires, it compiles an initial baseline set of open sockets. If any unassigned socket bindings appear in later runs, it triggers a `WARNING`.

### 4. `agent_security_root_monitor`
*   **Mechanism:** Reads the logged-in users file subsystem using the `who` command binary.
*   **Logic:** Iterates line-by-line over terminal attachments. Only SSH sessions are captured (lines with 5+ fields where the source field is a valid IP or IPv6 address). Local console and tmux sessions are filtered out. IPs listed in `security.root_login_ignore_ips` are silently skipped. Each active session generates a `WARNING` with TTY, IP, and login timestamp.

### 5. `agent_security_vulnerability_scan`
*   **Mechanism:** Evaluates target OS package trees. On Debian/Ubuntu systems, it runs `apt-get -s upgrade`. On RedHat-based systems, it runs `dnf check-update --security`.
*   **Logic:** On Debian systems, it parses lines starting with `Inst `. If the string contains the tokens `security` or `cve`, it increments the critical counter. If any unpatched security updates are found, it sets the system status to `CRITICAL`.

### 6. `agent_security_firewall_fail2ban`
*   **Mechanism:** Communicates with the local brute-force engine via `fail2ban-client status`.
*   **Logic:** Uses regular expressions to extract active jails from the output. It then queries each jail individually to parse the `Currently banned:` integer metric. If the sum of all active bans exceeds `50`, it returns a `WARNING`.

### 7. `agent_temperature_monitor`
*   **Mechanism:** Natively reads sysfs files from `/sys/class/thermal/thermal_zone*/temp` and `/sys/class/hwmon/hwmon*/temp1_input`.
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
*   **Logic:** For NVMe drives, it extracts the `Percentage Used` metric and subtracts it from 100. For SATA drives, it parses attributes like `Media_Wearout_Indicator` or `Remaining_Lifetime_Perc`. If remaining life falls $\le 10\%$, it triggers a `CRITICAL` alert (target `/dev/XX`).
*   **Sector health (target `/dev/XX:sectors`):** From the same SMART output it parses `Reallocated_Sector_Ct`, `Current_Pending_Sector`, `Offline_Uncorrectable` (SATA) and `Media and Data Integrity Errors` (NVMe). Any non-zero count triggers a `CRITICAL` alert — failing sectors predict drive death earlier than the overall SMART health verdict.

### 11. `agent_kernel_oom_monitor`
*   **Mechanism:** Primary: reads the kernel journal incrementally via `journalctl -k --cursor-file`. The persistent cursor (stored next to the state file) guarantees each log line is examined exactly once — counting survives ring buffer rotation and agent restarts. Fallback for non-systemd hosts: `dmesg` occurrence count delta.
*   **Logic:** Uses regular expressions to match `Out of memory: Kill process` (old kernels) and `Killed process ... total-vm` (new kernels). Any new kill event triggers an immediate `CRITICAL` alert with the exact count.

### 12. `agent_process_zombie_monitor`
*   **Mechanism:** Scans the active process execution tree using `ps -eo state`.
*   **Logic:** Counts all process lines matching the execution state character `Z` (Defunct/Zombie). If the count exceeds your configured `max_zombies` threshold, it returns a `WARNING` to prevent process ID starvation.

### 13. `agent_system_time_sync`
*   **Mechanism:** Parses outputs from the system clock daemon controller: `timedatectl`.
*   **Logic:** Checks for the presence of the exact synchronization confirmation sub-strings: `System clock synchronized: yes` or `NTP service: active`. If both strings are missing, it triggers a `WARNING`.

### 14. `agent_network_dns_monitor`
*   **Mechanism:** Triggers a standard network name resolution lookup using `socket.gethostbyname("one.one.one.one")`.
*   **Logic:** If the system environment fails to resolve the host and throws a `socket.gaierror` exception, it flags a `WARNING` to indicate a local DNS resolver failure.

### 15. `agent_systemd_global_monitor`
*   **Mechanism:** Queries systemd globally for failed units using: `systemctl list-units --state=failed --no-legend`.
*   **Logic:** Collects all failed units into an active list. If the list contains any entries, it bypasses individual service configs and triggers a `CRITICAL` alert containing the names of all crashed units.

### 16. `agent_kernel_io_monitor`
*   **Mechanism:** Evaluates process schedulers via `ps -eo state,pid,comm`.
*   **Logic:** Counts processes stuck in state `D` (Uninterruptible Sleep). This state usually indicates unresolvable hardware I/O hangs or frozen NFS shares. If $\ge 2$ processes get stuck in this state simultaneously, it triggers a `CRITICAL` alert.

### 17. `agent_netfilter_monitor`
*   **Mechanism:** Reads the netfilter connection state metrics from `/proc/sys/net/netfilter/nf_conntrack_count` and `nf_conntrack_max`.
*   **Logic:** Tracks connection limit saturation using this equation:
    $$\text{Conntrack Saturation \%} = \frac{\text{nf\_conntrack\_count}}{\text{nf\_conntrack\_max}} \times 100$$
    If usage reaches $\ge 90\%$, it triggers a `CRITICAL` alert, because the kernel will soon begin dropping new incoming network packets.

### 18. `agent_disk_health_monitor`
*   **Mechanism:** Enumerates physical drives (`/sys/block/sd*`, `nvme*N*`) and runs `smartctl -H /dev/XX` on each.
*   **Logic:** If SMART reports `FAILED`, it triggers a `CRITICAL` alert. If SMART reports `PASSED` or `OK`, it clears the state. Skipped automatically on virtual machines (LXC, QEMU, KVM). Controlled by `storage.monitor_disk_health`.

### 19. `agent_kernel_taint_monitor`
*   **Mechanism:** Reads the integer taint flag from `/proc/sys/kernel/tainted`.
*   **Logic:** A non-zero value indicates the kernel has been tainted (e.g., proprietary/unsigned module loaded, MCE hardware error, kernel crash). Any non-zero value triggers a `WARNING` with the raw taint bitmask. Controlled by `kernel.monitor_taint`.

### 20. `agent_ssl_cert_monitor`
*   **Mechanism:** Runs `openssl x509 -enddate -noout -in <cert_path>` for each configured certificate file.
*   **Logic:** Calculates days remaining until expiry. Triggers `WARNING` if $\le 14$ days remain, and `CRITICAL` if $\le 3$ days remain. Certificate paths are listed under `security.ssl_certs`.

### 21. `agent_memory_monitor`
*   **Mechanism:** Reads `/proc/meminfo` directly — no external tools required.
*   **Logic:** Reports two independent targets: `ram` and `swap`. For RAM, it uses `MemAvailable` (not just `MemFree`) to account for page cache that the kernel can reclaim, giving a realistic picture of actual memory pressure. Swap monitoring is optional via `memory.monitor_swap`. Each target reports independently against the configured `warn_percent` / `crit_percent` thresholds.

### 22. `agent_security_suspicious_activity`
*   **Mechanism:** Six independent sub-detections targeting post-exploit footprints. Controlled by `security.monitor_suspicious`.
*   **Logic:**
    *   **critical_files:** SHA-256 baseline of `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`. Any change triggers `CRITICAL` — Dirty COW / Dirty Pipe class exploits rewrite these files to escalate privileges. Baseline re-compiles after the alert (event-style, like OOM).
    *   **persistence_files:** SHA-256 baseline of SSH `authorized_keys` (root + every `/home` user) and cron entries (`/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/*`). Added, removed, or modified files trigger `CRITICAL` — these are the classic persistence mechanisms planted after CVE exploitation.
    *   **ld_preload:** A non-empty `/etc/ld.so.preload` triggers `CRITICAL` — system-wide LD_PRELOAD hooks are the signature of userland rootkits.
    *   **uid0_accounts:** Parses `/etc/passwd` for non-root accounts with UID 0 (privilege escalation backdoor). Persistent `CRITICAL` while present.
    *   **processes:** Walks `/proc` and flags processes executing from `/tmp`, `/var/tmp`, `/dev/shm`, fileless (memfd) executables, processes running from deleted binaries outside system paths (self-deleting payloads; `/usr`, `/opt`, `/lib`, ... are excluded to avoid package-upgrade false positives), known cryptominer names (xmrig, kinsing, kdevtmpfsi, ...), and reverse-shell patterns in command lines (`/dev/tcp/` & `/dev/udp/`, `nc -e`, `socat exec`, `pty.spawn`, perl/php/ruby/python one-liners, `exec N<>/dev/tcp`, msfvenom/meterpreter).
    *   **suid_binaries:** Runs `find` over temp directories for SUID-root files (exploit staging artifacts).
    *   **suid_baseline:** Full-filesystem SUID/SGID inventory (single device, rescanned every 10 cycles). A newly appeared SUID/SGID binary triggers `CRITICAL` — LPE exploits and backdoored packages plant SUID shells for persistence. Removals are absorbed silently. The baseline persists across restarts.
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
*   **Mechanism:** Walks `/proc` and classifies every process into one of three groups: interactive CLI agents (Claude Code, Codex, Aider, Gemini CLI, Cursor Agent, Goose, OpenCode, Crush, Amp, Copilot CLI), local LLM runtimes (Ollama, llama.cpp, vLLM, LocalAI, LM Studio, TGI, SGLang) and MCP servers. Matching is not done on `comm` alone — most of these agents run as `node` or `python3`, so the basenames of the first few `argv` entries are matched too (`node …/claude/cli.js` → `claude`). With `ai.check_api_connections` on, established connections from `ss -tnp` are additionally matched against the resolved IPs of known provider APIs (anthropic, openai, gemini, mistral, groq, deepseek, openrouter, cohere, x.ai), which catches a tool that is not recognised by name. Controlled by `ai.monitor_sessions`.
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

#### Severity model
*   **CRITICAL** only for signs of an attack: interactive reverse shell, crypto miner, binary executed from `/tmp` or deleted, `/etc/ld.so.preload` rootkit, non-root UID 0 account, SUID binary in a temp directory.
*   **WARNING** at most for everything else, including hardware and service outages (a `CRITICAL` set for a service or mount in the config is capped).
*   **INFO** for maintenance: pending updates, reboot needed, needrestart, unattended-upgrades, kernel CVEs, certificates, zombie processes, kernel taint.
*   Applied centrally when events are sent (`checks.apply_severity_policy`).

#### File changes (`authorized_keys`, cron, `passwd`, `shadow`, `sudoers`)
*   The report says **what** changed: added/removed key fingerprints, added/removed cron or sudoers lines, accounts added/removed or with a changed UID/shell; for `shadow` only the account names, never the content. Plus the time of the change and who was logged in.
*   Changes made by the package manager (file matches its package) or by Ansible (`Ansible managed` marker) are not reported; the baseline moves silently.
*   A file that starts being watched (an account added to `forbid_user_ssh_keys_allow`) is not reported as a change.

#### PBS backups (`agent_backup_pbs`)
*   **Purpose:** On a Proxmox Backup Server, check that backups keep arriving — not just that a job finished.
*   **Mechanism:** For every datastore (from `proxmox-backup-manager datastore list`, or `paths`) and every group (`ct/<id>`, `vm/<id>`, `host/<name>`, namespaces included) it takes the newest snapshot from the datastore directory and compares its age with `max_age_hours` (default 30). Limits can be set per datastore — a copy filled by a sync job is usually a day behind its source. The message lists stale groups with the time of their last snapshot (no moving numbers, so the delta filter stays quiet). Controlled by `backup.pbs.enabled` (default off).

#### User SSH keys (`agent_security_user_ssh_keys`)
*   **Purpose:** On hosts where users must not keep their own SSH keys, the mere presence of `~/.ssh/authorized_keys` in a home directory is a finding.
*   **Mechanism:** Lists users under `/home` that have `authorized_keys`; one report with the list, changes only when the list changes. While enabled, user keys are no longer tracked as persistence changes (they would be reported twice). Changes to root's `authorized_keys` name the fingerprints of added keys. Controlled by `security.forbid_user_ssh_keys` (default off).
*   **Logic:** A new member triggers a `WARNING`. Membership in `docker` or `lxd` is effectively root — a quiet addition there is a privilege escalation that no sudoers audit would show.

### 29. `agent_security_package_integrity`
*   **Mechanism:** Verifies installed packages against the package manager's own checksums (`rpm -Va` / `dpkg --verify`). Controlled by `security.pkg_integrity`; cadence in cycles via `security.pkg_integrity_cadence_cycles` (default weekly).
*   **Logic:** A modified binary belonging to a package is a strong rootkit signal. The check is expensive, so it runs on a cadence rather than every cycle.

### 30. `agent_security_needrestart`
*   **Mechanism:** Runs `needrestart -b` (Debian/Ubuntu) to list services still running against deleted libraries. Controlled by `security.check_needrestart`.
*   **Logic:** A patched library takes effect only once every process using it restarts. Until then the machine reports as updated while still running the vulnerable code.

### 31. `agent_security_unattended_upgrades`
*   **Mechanism:** Checks that `unattended-upgrades` is enabled and that its last run succeeded. Controlled by `security.check_unattended_upgrades`.
*   **Logic:** Silent failure of automatic updates is the dangerous case — the machine looks maintained and is not.

### 32. `agent_network_reachability`
*   **Mechanism:** Pings `network.ping_targets` and, with `network.ping_gateway`, the default gateway; latency above `network.ping_max_latency_ms` is flagged. Controlled by `network.monitor_reachability`.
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
*   **Logic:** A stopped fan is reported before the temperature check has anything to say — by the time the thermal alert fires, the throttling has already happened.

### 39. `agent_ups_monitor`
*   **Mechanism:** Queries NUT via `upsc` for the UPS named in `hardware.nut_ups`.
*   **Logic:** Reports on-battery, low-battery and charge level. The window between a power cut and an unclean shutdown is exactly as long as the battery lasts, and nothing else on the host knows about it.


> **Not a check:** the agent reports `agent_core_updater` once at start ("started and
> running clean"). It runs no monitoring of its own.
>
> **Updates:** the agent is updated only with its package (`apt`/`dnf`, typically via
> Ansible). It no longer updates itself from git; `agent_core.git_auto_update` is
> ignored and should be removed from existing configs.

---

## 5. Configuration Schema Blueprint

The entire configuration for the agent is managed within a single structured file located at `/etc/sentinel/agent_config.yaml`. Write it by hand or with your deployment tool; keep it `0600`.

```yaml
# ==========================================================================
# Agent Core
# ==========================================================================
agent_core:
  state_file: /var/lib/sentinel/state.json  # Active issue registry (read by agent_issues).
                                  # Also persists reported states, file-integrity baselines and
                                  # the retry buffer across agent restarts (port baseline
                                  # intentionally resets).
  max_pending_events: 500         # Retry buffer cap for events from failed pushes
  max_self_rss_mb: 0              # Self-restart if agent RSS exceeds this many MB (0 = disabled)

# ==========================================================================
# Central Sentinel API Authorization Credentials
# ==========================================================================
sentinel_api:
  url: http://192.168.1.100:5050    # Use https:// so the bearer token is encrypted
  token: secure_agent_token_abc123
  hostname: myserver                # Logical name shown in dashboard — must be unique per host
  source_ip: ""                     # Bind outgoing requests to this IP (leave empty = automatic).
                                    # Set to eth0 IP when device has multiple interfaces to
                                    # prevent duplicate reports on the Sentinel server.
  verify_tls: true                  # Verify the server TLS certificate (https only)
  ca_bundle: ""                     # Path to a custom CA bundle (empty = system trust store)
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

  services:
    - name: nginx
      severity: CRITICAL
    - name: fail2ban
      severity: WARNING
      confirm_count: 3    # Per-service override of service_confirm_count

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
    monitor_io_hangs: true      # Processes stuck in D state (uninterruptible sleep)
    monitor_taint: true         # Kernel taint flag (/proc/sys/kernel/tainted)

  system:
    monitor_time_sync: true     # NTP synchronization via timedatectl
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
    root_login_ignore_ips:      # Root logins from these IPs are silently ignored
      - 192.168.1.1
    monitor_ports: true         # Alert on new TCP ports vs. startup baseline
                                # (loopback-only listeners and the ephemeral range are ignored)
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
  hw_metrics: {enabled: true, interval_sec: 600, smart: true, edac: true}   # numbers for wear trends in Sentinel
  backup:
    pbs:
      enabled: false              # only on a Proxmox Backup Server
      max_age_hours: 30           # newest snapshot of every group must be younger
      datastores: {}              # per-datastore limits, e.g. {copy-store: 54}
      ignore_groups: []           # e.g. ['ct/999']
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
      log_path: /var/log/secure # Fallback for systems without a journal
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
      - /etc/letsencrypt/live/example.com/fullchain.pem

  ai:
    monitor_sessions: false     # OFF by default: the reported command line contains the prompt
    check_api_connections: true # Also flag unrecognised processes talking to provider APIs
    allowed_users:              # Empty list = anybody but root may run an agent
      - developer
    ignore_tools:               # Tool names to leave out of the inventory
      - Ollama
```

---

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
# View all currently active issues on this host
agent_issues

# Send a test alert to verify connectivity with the Sentinel server
python3 sentinel_agent.py --test

# Print active issues from state file (the same as agent_issues)
python3 sentinel_agent.py --issues

# Run every check once, print events as JSON, push nothing (safe preview)
python3 sentinel_agent.py --dry-run

# Run with 5s intervals for manual testing
python3 sentinel_agent.py --fast

# Reload check thresholds without restarting (connection settings need a restart)
sudo systemctl kill -s HUP sentinel-agent

# Force reload of unit configuration after manual edits
sudo systemctl daemon-reload

# Restart the daemon (refused by the unit on purpose; also resets the port security baseline)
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

`.gitea/workflows/ci.yaml` runs the compile check (`compileall` over the agent and the `checks/` package) and the pytest suite on every push and on pull requests.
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
          triggers:
            - "persistence:authorized_keys"
            - "persistence:cron"
          steps:
            - ban_source_ips        # bans IPs of the user's active sessions
            - lock_shell            # notice + exit 1 in shell startup files
            - kill_user_processes    # kills ALL the user's processes
          message: |
            This account has been locked due to suspicious behaviour.
            Please contact your system administrator.
```

### 7.3 Safeguards, and why each exists

**`mode: dry_run` is the default.** Everything is evaluated and logged, nothing
runs. Move to `execute` only once dry-run has shown how often it would trigger
and against whom.

**An empty `never_lock.users` refuses `execute` outright.** Locking a service
account would blind monitoring at the exact moment of an incident, so the list
is a required, conscious entry rather than a default someone forgot to review.

**The rate limit survives an agent restart** (it is part of the persisted
state), so a crash loop cannot be used to get around it.

**An account whose UID cannot be resolved is treated as protected.** If we
cannot tell what kind of account it is, we do not lock it.

**Why only key and cron changes trigger the playbook:** they are a strong
signal. Firing on every suspicious-behaviour finding would include routine
events, and each one would lock a user out.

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
`undo_dir`. Every executed intervention is additionally recorded in the
server's permanent security history with the trigger, the account and the path
to that script — so the person taking the user's call can see what happened
instead of guessing.

See `UNLOCK.md` for the procedure.

## Project layout

```text
sentinel_agent.py        # core: configuration, state, signed push, run loop
signing.py               # request signing (protocol v1)
checks/
  __init__.py            # @register_check registry (ordered run_loop discovery), severity normalisation
  services.py            # services, mount points
  security.py            # SecurityChecks: composed from the security_*.py mixins below (kept as the one import point)
  security_ports.py      # listening ports against a baseline
  security_metrics.py    # root logins, system files, pending updates and advisories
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
