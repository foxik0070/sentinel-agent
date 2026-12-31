# Sentinel Agent

![Sentinel Agent](assets/banner.gif)

A small service for monitored Linux machines. It checks the machine about once a minute and tells
[Sentinel Commander](https://github.com/foxik0070/Sentinel-Commander) what is wrong with it. It opens no port, needs only
`python3`, `requests` and `PyYAML` from the distribution, and runs without root.

- [How it works](#how-it-works) · [What it catches](#what-it-catches-and-what-it-does-then) · [Installation](#installation) ·
  [Configuration](#configuration) · [Security](#security) · [Limits](#limits)
- Every check, setting and protocol detail: [REFERENCE.md](REFERENCE.md). Detection of attacks in depth: [SECURITY.md](SECURITY.md).
  Unlocking an account the agent locked: [UNLOCK.md](UNLOCK.md).

## How it works

```
 the machine                                                          the server
┌───────────────────────────────────────────────┐
│ disks, services, logs, processes, files, …    │
│        │                                      │
│        ▼                                      │
│ checks ──► severity ──► what has changed? ────┼── HTTPS, outbound ──► Sentinel: findings,
│   ▲                     what still lasts?     │                       notifications, trends
│   └─ root helper (a fixed list of reads)      │
└───────────────────────────────────────────────┘
```

1. Every 60 seconds the agent runs the checks you switched on. Heavy ones (package checksums, SUID files) run less often, at the lowest
   priority, and wait while the machine is busy.
2. It sends what has changed and confirms the problems that last. The same problem stays one finding; when it is gone, the finding closes.
3. When Sentinel does not answer, the agent keeps up to 500 events, also over its own restart, and sends them later.
4. When the agent falls silent, Sentinel notices by itself (3 minutes by default).

A machine in a separated network can use several ways to the server in order, see
[Routes to the server](REFERENCE.md#routes-to-the-server).

## What it catches and what it does then

| Area | Examples | By itself |
|---|---|---|
| Signs of an attack (critical) | reverse shell, crypto mining, a program from `/tmp` or a deleted file, `/etc/ld.so.preload`, a second account with UID 0, a web shell, a [decoy file](REFERENCE.md#decoy-file-for-attackers) that was read, changed files of the agent, truncated logs | reports |
| Access | failed logins by source, root logins, changed `authorized_keys` and cron, new members of privileged groups | collects evidence; **optional** ban of the source in fail2ban, **optional** lock of the account |
| Exposure | new listening ports, pending security updates, kernels with known holes, containers with too many rights | reports |
| Operation | services, mounts, disk space, RAID, SMART, memory, temperature, time, DNS, certificates, backups | reports |
| Use of AI tools | who runs AI assistants and local models | reports; **optional** end of forbidden ones |

Nothing is banned, locked or ended until you switch it on. Reactions start as a dry run that only writes down what would happen, and
have protected accounts and addresses, hourly limits and a script that takes the lock back. See
[Evidence and automatic response](REFERENCE.md#7-evidence-collection--automatic-response).

## Installation

The agent is installed only as a package. Signed packages (the last three versions) are in the package repository
<https://repo.foxik-iot.cz/sentinel>. Add it once; updates then come with the usual system upgrade.

```bash
# RHEL and derivatives
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -m 644 sentinel-release.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sentinel-release
sudo curl -fsSo /etc/yum.repos.d/sentinel.repo https://repo.foxik-iot.cz/sentinel.repo
sudo dnf install sentinel-agent

# Debian and Ubuntu
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -D -m 644 sentinel-release.asc /etc/apt/keyrings/sentinel-release.asc
echo "deb [signed-by=/etc/apt/keyrings/sentinel-release.asc] https://repo.foxik-iot.cz/sentinel/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/sentinel.list
sudo apt update && sudo apt install sentinel-agent
```

Fingerprint of the release key:

```
A221 EB81 4566 FCCE 99B1  9EBF 240E E2E1 1D07 03AC
```

### First steps

1. In Sentinel create a token for the machine (*Agents*), or use the shared `auto_register_token`. A machine that registers itself with
   the shared token waits until a superadmin approves it.
2. Start from the commented example (or write the configuration below):

   ```bash
   sudo install -m 640 -g sentinel-agent /opt/sentinel-agent/agent_config.example.yaml /etc/sentinel/agent_config.yaml
   sudoedit /etc/sentinel/agent_config.yaml
   ```
3. Check it and start:

   ```bash
   sudo python3 /opt/sentinel-agent/sentinel_agent.py --check-config   # mistyped or unknown settings
   sudo python3 /opt/sentinel-agent/sentinel_agent.py --doctor     # configuration, connection, clock, service, helpers
   sudo python3 /opt/sentinel-agent/sentinel_agent.py --dry-run    # runs the checks; sends, blocks and writes nothing
   sudo systemctl enable --now sentinel-agent
   ```

The machine shows up in Sentinel at once; the first checks run 90 seconds after the start.

## Configuration

`/etc/sentinel/agent_config.yaml`. Only `url` and `token` are required. **Most checks are off until you switch them on**; a good start:

```yaml
sentinel_api:
  url: https://sentinel.example.org
  token: <token of this machine>
  hostname: web1                    # the name shown in Sentinel

checks:
  services:
    - {name: sshd, severity: CRITICAL}
  storage: {enabled: true, paths: [/, /var], monitor_raid: true, monitor_disk_health: true}
  memory: {enabled: true}
  kernel: {monitor_oom: true}
  system: {monitor_global_systemd: true, monitor_time_sync: true}
  security:
    monitor_suspicious: true        # changed files, reverse shells, mining, SUID files
    monitor_root_logins: true
    monitor_ports: true
    check_system_updates: true
    auth_failures: {enabled: true}
```

| Setting | Meaning |
|---|---|
| `sentinel_api.sign_requests: only` | requests are signed and the token is never sent; recommended, necessary behind a relay |
| `sentinel_api.ca_bundle`, `server_cert_sha256` | your own certificate authority, a pinned certificate |
| `intervals.metrics_push_sec` | pause between two rounds (60 s) |
| `checks.decoy` | the decoy file, on by default; leave the file out of backups and antivirus scans |
| `checks.security.auto_response` | reactions, `mode: dry_run` unless you change it |

All keys with their defaults: [the template](REFERENCE.md#5-configuration-schema-blueprint). How to
[switch a check off](REFERENCE.md#how-to-switch-a-check-off).

`sudo systemctl reload sentinel-agent` (packages from 2026.12.128; before that `sudo systemctl kill -s HUP sentinel-agent`) loads a
changed configuration. Changes of the connection need a restart:
`sudo systemctl kill -s TERM sentinel-agent`. Plain `systemctl restart` and `stop` are refused on purpose, because an intruder would
stop the agent first.

`--list-checks` shows every check, whether it is on and what it is missing; `--issues` lists the open findings (`--json` for
scripts); `--version` tells the version ([all commands](REFERENCE.md#essential-administration-command-matrix), from 2026.12.128).

## Security

- **Outbound only.** The agent listens nowhere. Plain `http://` to another machine is refused.
- **No root in the service.** It runs as `sentinel-agent` without any capability. What only root can read goes through short helper
  processes without network, which accept a fixed list of requests, never a command. The package never switches the service to root: when
  the account cannot be created the installation fails, and missing rights are printed and reported.
- **The server cannot run commands on the machine.** It can approve a reaction the agent itself proposed, nothing more.
- **It watches itself:** changed files, configuration, unit and logs, somebody attached to its process, a stop by hand.
- **What leaves the machine:** messages, numbers, process command lines where a finding needs them. Secrets are masked and long texts are
  cut, but a command line can still hold something private.
- The configuration holds a token: `root:sentinel-agent`, mode `0640`.

## Limits

- It detects, it does not prevent. Whoever is root on the machine can switch it off; Sentinel then reports the silence.
- Checks that compare with a baseline (files, SUID programs, ports) take the first run as good. Install it on a clean machine.
- In a container it does not see the hardware and the kernel log, and SMART is skipped on virtual machines.
- Python 3.6 or newer from RHEL 8, 3.9 or newer from Debian: the deb package needs Debian 11 or Ubuntu 22.04 and newer, it does
  not install on Debian 10 or Ubuntu 20.04. Linux with systemd only.

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
