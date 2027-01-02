"""System & network health: temperature, RPi throttling, time sync,
DNS, systemd failures, conntrack, memory, plus network reachability,
HTTP health, IP change, bandwidth, UPS and mDNS conflict checks."""
import json, os, re, socket, subprocess, threading, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

from checks import config_entries, helper_health, norm_severity, privileged, register_check
from checks.decoy import in_container
from checks.services import journal_tail
import fnmatch
import glob

# Units whose failure is not a system fault. session-*.scope comes and goes
# with every login; on a login host thousands of them fail.
_DEFAULT_SYSTEMD_IGNORE = ['session-*.scope', 'user@*.service', 'user-*.slice']

# Severity of a failed unit. Every failed unit used to be equally serious, so
# a routine dnf-makecache was reported like sshd. The first match wins; custom
# patterns from the config (checks.system.systemd_severity) are tried before
# the defaults and do not replace them.
_SYSTEMD_SEVERITY = [
    ("critical", ["sshd.service", "ssh.service", "systemd-journald.service", "systemd-logind.service",
                  "dbus.service", "dbus-broker.service", "NetworkManager.service",
                  "systemd-networkd.service", "systemd-resolved.service"]),
    ("low", ["dnf-makecache.service", "packagekit*.service", "apt-daily*.service", "man-db*.service",
             "logrotate.service", "fstrim.service", "systemd-tmpfiles-clean.service", "*updatedb.service",
             "e2scrub*.service", "mdcheck*.service", "motd-news.service", "sysstat*.service",
             "NetworkManager-wait-online.service", "systemd-networkd-wait-online.service"]),
    ("high", ["*.mount", "crond.service", "cron.service", "chronyd.service", "chrony.service",
              "ntpd.service", "firewalld.service", "docker.service", "containerd.service"]),
]
_LEVELS = ("critical", "high", "medium", "low")

PROBE_THREADS = 8            # targets probed at the same time; each keeps its own time limit


# names of hwmon chips and types of thermal zones that measure the processor, the best first
_CPU_SENSORS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "x86_pkg_temp", "soc_thermal", "soc-thermal")


def _side_by_side(probe, items):
    """[probe(item)] in the order of the items, so one silent target does not delay the others."""
    if len(items) < 2:
        return [probe(i) for i in items]
    with ThreadPoolExecutor(max_workers=min(PROBE_THREADS, len(items))) as pool:
        return list(pool.map(probe, items))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def unit_severity(unit, own=None, services=()):
    """low / medium / high / critical for a failed systemd unit."""
    for level in _LEVELS:
        if any(fnmatch.fnmatch(unit, v) for v in ((own or {}).get(level) or [])):
            return level
    for level, patterns in _SYSTEMD_SEVERITY:
        if level == "high" and unit in services:
            return "high"
        if any(fnmatch.fnmatch(unit, v) for v in patterns):
            return level
    return "high" if unit in services else "medium"




def _container_powers(c):
    hc = c.get("HostConfig") or {}
    why = []
    if hc.get("Privileged"):
        why.append("privileged")
    if any(str(m.get("Source", "")).endswith(("docker.sock", "podman.sock")) for m in c.get("Mounts") or []):
        why.append("container socket")
    if hc.get("NetworkMode") == "host":
        why.append("host network")
    if hc.get("PidMode") == "host":
        why.append("host PID")
    if "SYS_ADMIN" in [str(x).upper().replace("CAP_", "") for x in hc.get("CapAdd") or []]:
        why.append("SYS_ADMIN")
    return why


def risky_containers(runtimes):
    """{"present": a runtime is installed, "containers": [[name, [reasons]], ...] of those with too much power, or
    None when no runtime answered}. Nothing else of `inspect` leaves this function: it holds the environment of the
    containers, passwords included. Runs in the agent, or in the root helper for an agent without root."""
    present, data = False, None
    for rt in ([runtimes] if isinstance(runtimes, str) else runtimes):
        try:
            ids = subprocess.run([rt, "ps", "-q"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 universal_newlines=True, errors="backslashreplace", timeout=15)
            present = True
            if ids.returncode != 0:
                continue
            cids = ids.stdout.split()
            if not cids:
                data = []
                break
            ins = subprocess.run([rt, "inspect"] + cids[:200], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 universal_newlines=True, errors="backslashreplace", timeout=30)
            if ins.returncode == 0:
                data = json.loads(ins.stdout)
                break
        except FileNotFoundError:
            continue
        except (OSError, subprocess.SubprocessError, ValueError):
            present = True
    if data is None:
        return {"present": present, "containers": None}
    found = [[str(c.get("Name", "")).lstrip("/") or str(c.get("Id", "?"))[:12], _container_powers(c)] for c in data]
    return {"present": True, "containers": [x for x in found if x[1]]}


def swap_under_pressure(avail_pct, rate, cfg):
    """True when a high swap usage matters: little memory left, or pages are moving to and from the swap right now.
    `memory.swap_low_memory_percent` (default 20) and `memory.swap_active_pages_per_sec` (default 100)."""
    try:
        low = float((cfg or {}).get('swap_low_memory_percent', 20))
        busy = float((cfg or {}).get('swap_active_pages_per_sec', 100))
    except (TypeError, ValueError):
        low, busy = 20.0, 100.0
    return avail_pct < low or (rate is not None and rate > busy)


def _ping_cannot_run(target, why):
    return f"Ping cannot be run on this machine ({why}): target '{target}' is not checked."


_SPAN_UNITS = {"y": 31557600, "month": 2629800, "w": 604800, "d": 86400, "h": 3600, "min": 60, "s": 1,
               "ms": 1e-3, "us": 1e-6}


def _span_seconds(text):
    """Seconds of a time span as systemctl writes it ("1w 2d 3h 4min 5.6s"); 0 for none."""
    return sum(float(n) * _SPAN_UNITS[u]
               for n, u in re.findall(r"(\d+(?:\.\d+)?)\s*(month|min|ms|us|y|w|d|h|s)", text or ""))


def _threshold_hint(status, warn, crit):
    """Which threshold of checks.memory the value passed."""
    if status == "OK":
        return ""
    return " Threshold %s %% (checks.memory.%s)." % ((crit, "crit_percent") if status == "CRITICAL" else (warn, "warn_percent"))


class SystemChecks:
    def _default_gateway(self):
        """Returns the IPv4 default gateway address from /proc/net/route, or None."""
        try:
            with open('/proc/net/route', 'r') as f:
                for line in f.readlines()[1:]:
                    fields = line.split()
                    if len(fields) >= 3 and fields[1] == '00000000':
                        gw = int(fields[2], 16)
                        return ".".join(str((gw >> (8 * i)) & 0xff) for i in range(4))
        except Exception:
            return None
        return None

    # Ranges for reporting load. A message must not carry a number that changes
    # every cycle — the delta filter compares text, so "310 %" and "315 %" are
    # two different findings and would be reported endlessly.
    LOAD_BUCKETS = ((200, "over threshold"), (400, "heavy"),
                    (800, "very heavy"), (None, "extreme"))

    @staticmethod
    def _load_bucket(value):
        for limit, descr in SystemChecks.LOAD_BUCKETS:
            if limit is None or value < limit:
                return descr
        return "extreme"

    @staticmethod
    def _user_usage():
        """(time of the sample, {pid: (user, CPU seconds used so far, resident KiB)}), None when ps fails. `pcpu` of
        ps is the average over the whole life of a process, not what it uses now."""
        try:
            proc = subprocess.run(
                ["ps", "-eo", "pid,user:32,cputimes,rss", "--no-headers"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, errors="backslashreplace", timeout=20)
            if proc.returncode != 0 or getattr(proc, "cut", False) is True:      # a part would show a user below the limit
                return None
        except Exception:
            return None
        processes = {}
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                processes[parts[0]] = (parts[1], float(parts[-2]), float(parts[-1]))
            except ValueError:
                continue
        return time.monotonic(), processes

    @register_check(45)
    def check_user_load(self):
        """Who is using up the machine.

        Meant for hosts with shared access where heavy computing is not
        allowed: the machine's total load is reported elsewhere, but it does
        not tell whose it is.

        Disabled by default — on a single-user machine it would be noise.
        """
        events = []
        cfg = self.config.get('checks', {}).get('user_load', {})
        if not cfg.get('enabled', False):
            return events

        cpu_threshold = float(cfg.get('cpu_percent', 200))
        rss_threshold = float(cfg.get('rss_mb', 16384))
        except_ = set(cfg.get('ignore_users', []) or [])

        sample = self._user_usage()
        if sample is None:
            return events
        if getattr(self, "dry", False) and not getattr(self, "_user_cpu", None):
            self._user_cpu = sample                 # a single run has no previous cycle: measure over a second
            time.sleep(1)
            sample = self._user_usage()
            if sample is None:
                return events
        previous, self._user_cpu = getattr(self, "_user_cpu", None), sample
        if previous is None:
            return events            # nothing to compare with yet: not a reason to say that anybody is back to normal
        elapsed = sample[0] - previous[0]
        if elapsed <= 0:
            return events

        cpu = {}
        rss = {}
        for pid, (user, seconds, kib) in sample[1].items():
            if user in except_:
                continue
            before = previous[1].get(pid)
            if before and before[0] == user and before[1] <= seconds:
                seconds -= before[1]
            else:                               # a new process: all its time is of this interval
                seconds = min(seconds, elapsed * (os.cpu_count() or 1))
            cpu[user] = cpu.get(user, 0.0) + 100.0 * seconds / elapsed
            rss[user] = rss.get(user, 0.0) + kib / 1024.0

        for user in sorted(set(cpu) | set(rss)):
            u_cpu = cpu.get(user, 0.0)
            u_rss = rss.get(user, 0.0)
            # The key is per user, so the finding concerns that user and closes
            # by itself when they stop.
            state_key = "user_load:%s" % user

            over_cpu = u_cpu >= cpu_threshold
            over_rss = u_rss >= rss_threshold

            if not (over_cpu or over_rss):
                # A user BELOW the threshold is only tracked when they were
                # already reported above it — then a recovery message is sent
                # and the key is dropped.
                #
                # Without this condition state was created for EVERY account on
                # the machine including system ones (postfix, rpc, slurm...), so
                # on a shared host there were hundreds of keys and a burst of
                # "back to normal" reports for accounts that never exceed the limit.
                if state_key in self.last_reported_states:
                    msg = ("User '%s' is back within shared resource limits."
                           % user)
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_user_load",
                            "target": user,
                            "status": "OK",
                            "message": msg,
                        })
                    self.last_reported_states.pop(state_key, None)
                continue

            causes = []
            if over_cpu:
                causes.append("CPU %s" % self._load_bucket(u_cpu))
            if over_rss:
                causes.append("memory %s" % self._load_bucket(u_rss / 16.0))
            msg = ("User '%s' is consuming shared resources above the limit "
                   "(%s)." % (user, ", ".join(causes)))

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_user_load",
                    "target": user,
                    "status": norm_severity(cfg.get('severity'), 'WARNING'),
                    "message": msg,
                })
        return events

    @register_check(155)
    def check_network_reachability(self):
        """Pings configured targets plus the default gateway; reports unreachable
        hosts and high latency."""
        events = []
        net = self.config.get('checks', {}).get('network', {})
        if not net.get('monitor_reachability', False):
            return events
        targets = list(net.get('ping_targets', []))
        if net.get('ping_gateway', True):
            gw = self._default_gateway()
            if gw and gw not in targets:
                targets.append(gw)
        max_latency = net.get('ping_max_latency_ms', 200)

        def probe(target):
            detail = ""                        # measured values stay out of the text the delta filter compares
            try:
                proc = subprocess.run(["ping", "-c", "3", "-W", "2", target],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, errors="backslashreplace", timeout=15)
                # without the right to make the socket ping never asks the target anything
                if proc.returncode != 0 and re.search(r"not permitted|permission denied", proc.stderr or "", re.I):
                    current_status, msg = "WARNING", _ping_cannot_run(target, "not permitted for the agent's user")
                elif proc.returncode != 0:
                    current_status, msg = "WARNING", f"Ping target '{target}' unreachable (100% packet loss)."
                else:
                    m = re.search(r"= [\d.]+/([\d.]+)/", proc.stdout)
                    avg = float(m.group(1)) if m else 0.0
                    if avg > max_latency:
                        current_status = "WARNING"
                        msg = f"Ping target '{target}' high latency (limit {max_latency}ms)."
                        detail = f" Average {avg:.0f} ms."
                    else:
                        current_status = "OK"
                        msg = f"Ping target '{target}' reachable."
                        detail = f" Average {avg:.0f} ms."
            except FileNotFoundError:
                current_status, msg = "WARNING", _ping_cannot_run(target, "the program ping is not installed")
            except PermissionError:
                current_status, msg = "WARNING", _ping_cannot_run(target, "not permitted for the agent's user")
            except Exception as e:
                current_status, msg = "WARNING", f"Ping target '{target}' check error: {e}"
            return current_status, msg, detail

        for target, (current_status, msg, detail) in zip(targets, _side_by_side(probe, targets)):
            state_key = f"network:ping:{target}"
            if self.should_report(state_key, msg):
                events.append({"plugin": "agent_network_reachability", "target": target,
                               "status": current_status, "message": msg + detail})
        return events

    @register_check(156)
    def check_http_health(self):
        """HTTP(S) health check of configured URLs: status code + latency."""
        events = []
        checks = self.config.get('checks', {}).get('network', {}).get('http_checks', [])
        checks, events = config_entries(self, "checks.network.http_checks", checks, "url")

        def probe(entry):
            url = entry['url']
            expect = entry.get('expect_status', 200)
            max_ms = entry.get('max_latency_ms', 5000)
            detail = ""
            try:
                start = time.monotonic()
                req = urllib.request.Request(url, method="GET", headers={"User-Agent": "sentinel-agent"})
                # An expected redirect must not be followed.
                fetch = urllib.request.urlopen
                if isinstance(expect, int) and 300 <= expect < 400:
                    fetch = urllib.request.build_opener(_NoRedirect).open
                try:
                    with fetch(req, timeout=10) as resp:
                        code = resp.status
                except urllib.error.HTTPError as e:
                    if e.code != expect:
                        raise
                    code = e.code
                    e.close()
                elapsed = (time.monotonic() - start) * 1000
                if code != expect:
                    current_status, msg = "WARNING", f"HTTP check '{url}' returned {code} (expected {expect})."
                elif elapsed > max_ms:
                    current_status, msg = "WARNING", f"HTTP check '{url}' slow (limit {max_ms}ms)."
                    detail = f" Response time {elapsed:.0f} ms."
                else:
                    current_status, msg = "OK", f"HTTP check '{url}' healthy ({code})."
                    detail = f" Response time {elapsed:.0f} ms."
            except Exception as e:
                current_status, msg = "WARNING", f"HTTP check '{url}' failed: {type(e).__name__}: {e}"
            return current_status, msg, detail

        entries = [e for e in checks if e.get('url')]
        for entry, (current_status, msg, detail) in zip(entries, _side_by_side(probe, entries)):
            url = entry['url']
            state_key = f"network:http:{url}"
            if self.should_report(state_key, msg):
                events.append({"plugin": "agent_network_http_monitor", "target": url,
                               "status": current_status, "message": msg + detail})
        return events

    @register_check(157)
    def check_ip_change(self):
        """Alerts when the node's primary outbound IP changes."""
        events = []
        if not self.config.get('checks', {}).get('network', {}).get('monitor_ip_change', False):
            return events
        current_ip = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))  # TEST-NET-1, no packets sent
            current_ip = s.getsockname()[0]
            s.close()
        except Exception:
            return events

        if not hasattr(self, '_ip_baseline') or self._ip_baseline is None:
            self._ip_baseline = current_ip
            return events
        state_key = "network:primary_ip"
        if current_ip != self._ip_baseline:
            changes, ids = self.note_event(state_key, [f"from {self._ip_baseline} to {current_ip}"])
            msg = f"Primary IP address changed {', then '.join(changes)}."
            self._ip_baseline = current_ip
            self.last_reported_states[state_key] = msg
            events.append({"plugin": "agent_network_ip_monitor", "target": "primary_ip",
                           "status": "WARNING", "message": msg, "event_ids": ids})
        else:
            msg = f"Primary IP address stable at {current_ip}."
            if not self.event_shown(state_key) and self.should_report(state_key, msg):
                events.append({"plugin": "agent_network_ip_monitor", "target": "primary_ip",
                               "status": "OK", "message": msg})
        return events

    @register_check(158)
    def check_bandwidth(self):
        """Interface throughput; WARNING above a configured rate (exfiltration /
        saturation)."""
        events = []
        net = self.config.get('checks', {}).get('network', {})
        warn_mbps = net.get('bandwidth_warn_mbps', 0)
        if not warn_mbps:
            return events
        ifaces = net.get('bandwidth_ifaces', []) or [
            d for d in os.listdir('/sys/class/net') if d != 'lo']
        if not hasattr(self, '_bw_last'):
            self._bw_last = {}
        now = time.monotonic()
        for iface in ifaces:
            try:
                with open(f"/sys/class/net/{iface}/statistics/rx_bytes") as f:
                    rx = int(f.read())
                with open(f"/sys/class/net/{iface}/statistics/tx_bytes") as f:
                    tx = int(f.read())
            except Exception:
                continue
            prev = self._bw_last.get(iface)
            self._bw_last[iface] = (rx, tx, now)
            if not prev:
                continue
            dt = now - prev[2]
            if dt <= 0:
                continue
            rx_mbps = (rx - prev[0]) * 8 / dt / 1e6
            tx_mbps = (tx - prev[1]) * 8 / dt / 1e6
            peak = max(rx_mbps, tx_mbps)
            state_key = f"network:bandwidth:{iface}"
            if peak > warn_mbps:
                current_status = "WARNING"
                msg = f"Interface '{iface}' throughput exceeds threshold {warn_mbps} Mbps."
                detail = f" Now {peak:.0f} Mbps (rx {rx_mbps:.0f}/tx {tx_mbps:.0f})."
            else:
                current_status = "OK"
                msg = f"Interface '{iface}' throughput within limits."
                detail = f" Now {peak:.0f} Mbps."
            if self.should_report(state_key, msg):
                events.append({"plugin": "agent_network_bandwidth_monitor", "target": iface,
                               "status": current_status, "message": msg + detail})
        return events

    @register_check(86)
    def check_fan_speed(self):
        """Reads hwmon fan tachometers; a fan reading 0 RPM while present means a
        stopped/failed fan and imminent overheating."""
        events = []
        if not self.config.get('checks', {}).get('hardware', {}).get('monitor_fans', False):
            return events
        if in_container():
            return self._host_sensors_only("hardware:fans", "agent_fan_monitor", "fans", "fans")
        stopped = []
        present = 0
        # an empty header reads 0 RPM for ever: "hwmon2/fan1", or by chip name "nct6775/fan1" (numbers move at boot)
        ignored = {str(f) for f in (self.config.get('checks', {}).get('hardware', {}).get('ignore_fans') or [])}
        try:
            for hw in os.listdir('/sys/class/hwmon'):
                base = f"/sys/class/hwmon/{hw}"
                try:
                    with open(os.path.join(base, "name")) as f:
                        chip = f.read().strip()
                except (OSError, UnicodeError):
                    chip = hw
                for entry in os.listdir(base):
                    m = re.match(r'^fan(\d+)_input$', entry)
                    if not m or "%s/fan%s" % (hw, m.group(1)) in ignored or "%s/fan%s" % (chip, m.group(1)) in ignored:
                        continue
                    present += 1
                    try:
                        with open(os.path.join(base, entry)) as f:
                            rpm = int(f.read().strip())
                        if rpm == 0:
                            stopped.append(f"{hw}/fan{m.group(1)}")
                    except Exception:
                        continue
        except Exception:
            return events
        if present == 0:
            return events  # no tachometer-reporting fans on this host
        state_key = "hardware:fans"
        current_status = "WARNING" if stopped else "OK"
        msg = (f"Fan(s) reporting 0 RPM (stopped/failed, overheating risk): {', '.join(stopped)}"
               if stopped else f"All {present} monitored fan(s) spinning.")
        if self.should_report(state_key, msg):
            events.append({"plugin": "agent_fan_monitor", "target": "fans",
                           "status": current_status, "message": msg})
        return events

    @register_check(87)
    def check_readonly_remount(self):
        """Detects a filesystem that has been remounted read-only - on a Pi this is
        the classic symptom of a dying SD card."""
        events = []
        if not self.config.get('checks', {}).get('hardware', {}).get('monitor_readonly_remount', True):
            return events
        watch = self.config.get('checks', {}).get('hardware', {}).get('readonly_mounts', ['/'])
        ro_found = []
        mounts = None
        # The system's view (PID 1), not our own: a sandboxed service
        # (ProtectSystem=strict) sees / read-only in its private mount namespace.
        for path in ('/proc/1/mounts', '/proc/mounts'):
            try:
                with open(path, 'r', errors="backslashreplace") as f:
                    mounts = f.readlines()
                break
            except Exception:
                continue
        if mounts is None:
            return events
        for line in mounts:
            parts = line.split()
            if len(parts) >= 4 and parts[1] in watch:
                if parts[2] in ("composefs", "squashfs", "erofs"):
                    continue          # a read-only system image is read-only by design (ostree: / is composefs)
                opts = parts[3].split(',')
                if 'ro' in opts:
                    ro_found.append(parts[1])
        state_key = "hardware:readonly_remount"
        current_status = "CRITICAL" if ro_found else "OK"
        msg = (f"Filesystem(s) remounted READ-ONLY (likely failing SD card / disk): {', '.join(ro_found)}"
               if ro_found else "Monitored filesystems are read-write.")
        if self.should_report(state_key, msg):
            events.append({"plugin": "agent_filesystem_readonly_monitor", "target": "mounts",
                           "status": current_status, "message": msg})
        return events

    @register_check(85)
    def check_ups_nut(self):
        """UPS status via NUT (upsc): on-battery / low-battery / charge."""
        events = []
        ups = self.config.get('checks', {}).get('hardware', {}).get('nut_ups', '')
        if not ups:
            return events
        if in_container():
            return self._host_sensors_only("hardware:ups", "agent_ups_monitor", ups, "UPS and its power")
        try:
            proc = subprocess.run(["upsc", ups], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
        except FileNotFoundError:
            return events
        except Exception as e:
            print(f"[-] UPS (NUT) check failure: {e}", flush=True)
            return events
        if proc.returncode != 0:
            return events
        status = re.search(r"ups\.status:\s*(.+)", proc.stdout)
        # no charge and no CHRG/DISCHRG: both change all the time, and the finding would be sent every cycle
        st = " ".join(f for f in status.group(1).split() if f not in ("CHRG", "DISCHRG")) if status else ""
        state_key = "hardware:ups"
        if "OB" in st or "LB" in st:
            current_status = "CRITICAL" if "LB" in st else "WARNING"
            msg = f"UPS '{ups}' on battery / low (status: {st}). Mains power lost."
        elif st:
            current_status = "OK"
            msg = f"UPS '{ups}' on mains power (status: {st})."
        else:
            return events
        if self.should_report(state_key, msg):
            events.append({"plugin": "agent_ups_monitor", "target": ups,
                           "status": current_status, "message": msg})
        return events

    @register_check(159)
    def check_mdns_conflict(self):
        """Detects Avahi/mDNS hostname conflicts (duplicate hostname on the LAN)
        from the journal."""
        events = []
        if not self.config.get('checks', {}).get('network', {}).get('monitor_mdns_conflict', False):
            return events
        lines = self._journal_delta("avahi_journal.cursor", ["-t", "avahi-daemon"])
        if lines is None:
            return events
        conflicts = [l for l in lines if re.search(r"conflict|withdrawing|Host name.*already", l, re.IGNORECASE)]
        state_key = "network:mdns_conflict"
        if conflicts:
            msg = f"mDNS/Avahi hostname conflict detected (duplicate hostname on network): {conflicts[-1].strip()[:120]}"
            self.last_reported_states[state_key] = msg
            events.append({"plugin": "agent_network_mdns_monitor", "target": "hostname",
                           "status": "WARNING", "message": msg, "event_ids": self.note_event(state_key)[1]})
        else:
            msg = "No mDNS/Avahi hostname conflicts."
            if not self.event_shown(state_key) and self.should_report(state_key, msg):
                events.append({"plugin": "agent_network_mdns_monitor", "target": "hostname",
                               "status": "OK", "message": msg})
        return events


    SYSFS = "/sys/class"
    NET_SYSFS = "/sys/class/net"
    PRESSURE = "/proc/pressure"
    IFACE_COUNTERS = ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")

    def _interface_counters(self):
        """{interface: {counter: value}} of the physical network interfaces (those with a device behind them)."""
        out = {}
        try:
            names = sorted(os.listdir(self.NET_SYSFS))
        except OSError:
            return out
        for name in names:
            folder = os.path.join(self.NET_SYSFS, name)
            if not os.path.exists(os.path.join(folder, "device")):
                continue
            counters = {}
            for counter in self.IFACE_COUNTERS:
                try:
                    with open(os.path.join(folder, "statistics", counter)) as f:
                        counters[counter] = int(f.read().strip())
                except (OSError, ValueError):
                    pass
            out[name] = counters
        return out

    @register_check(161)
    def check_interface_errors(self):
        """Growing receive and transmit errors (a bad cable, port or card), looked at every ten minutes. Dropped packets
        are only a metric: they are normal on many networks."""
        net = self.config.get('checks', {}).get('network', {}) or {}
        if net.get('monitor_interface_errors', True) is False:
            return []
        now = time.monotonic()
        last = getattr(self, '_iface_errors', None)
        if last is not None and now - last[0] < 600:
            return []
        current = {n: c.get("rx_errors", 0) + c.get("tx_errors", 0) for n, c in self._interface_counters().items()}
        self._iface_errors = (now, current)
        if last is None:
            return []
        limit = float(net.get('interface_errors_warn', 100) or 100)
        bad = [n for n, total in current.items() if total - last[1].get(n, total) >= limit]
        key = "network:interface_errors"
        if not bad and key not in self.last_reported_states:
            return []
        if bad:
            status = "WARNING"
            msg = ("Network interface errors are growing on %s (%d or more in ten minutes, "
                   "checks.network.interface_errors_warn). Check the cable, the switch port and the card."
                   % (", ".join(bad), limit))
        else:
            status, msg = "OK", "Network interface errors are no longer growing."
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_network_interface_monitor", "target": "errors", "status": status, "message": msg}]

    def _pressure(self):
        """{"cpu"|"io"|"memory": percent of the last five minutes in which some task waited for it}; empty in a container."""
        out = {}
        if in_container():
            return out
        for name in ("cpu", "io", "memory"):
            try:
                with open(os.path.join(self.PRESSURE, name)) as f:
                    found = re.search(r"^some .*?avg300=([\d.]+)", f.read(), re.MULTILINE)
            except OSError:
                continue
            if found:
                out[name] = float(found.group(1))
        return out

    @register_check(162)
    def check_pressure(self):
        """PSI above checks.system.pressure_warn_percent (a number per resource; not set: metrics only)."""
        limits = (self.config.get('checks', {}).get('system', {}) or {}).get('pressure_warn_percent')
        if not isinstance(limits, dict) or not limits:
            return []
        events = []
        for name, value in sorted(self._pressure().items()):
            limit = limits.get(name)
            if not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit <= 0:
                continue
            key = "system:pressure_" + name
            status = self.threshold_status(key, value, limit, float("inf"))
            if status == "OK" and key not in self.last_reported_states:
                continue
            msg = ("Tasks wait for %s: pressure is above %g %% of the time (checks.system.pressure_warn_percent.%s)."
                   % (name, limit, name)) if status != "OK" else "Pressure on %s is back below the limit." % name
            if status != "OK":
                msg = "Warning: " + msg                     # threshold_status reads the level from the text
            if self.should_report(key, msg):
                events.append({"plugin": "agent_pressure_monitor", "target": name, "status": status, "message": msg})
        return events

    @register_check(163)
    def check_timers(self):
        """Listed systemd timers (checks.system.timers) that did not run for too long: a dead backup or certificate
        renewal never shows up as "failed". Looked at every ten minutes, one systemctl call for all."""
        listed = (self.config.get('checks', {}).get('system', {}) or {}).get('timers')
        if not listed:
            return []
        now = time.monotonic()
        if getattr(self, '_timers_at', None) is not None and now - self._timers_at < 600:
            return []
        listed, events = config_entries(self, "checks.system.timers", listed, "name")
        if not listed:
            return events
        names = [str(t["name"]) if str(t["name"]).endswith(".timer") else str(t["name"]) + ".timer" for t in listed]
        try:
            proc = subprocess.run(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState",
                                   "-p", "LastTriggerUSecMonotonic"] + names, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
                                  timeout=20)
        except (OSError, subprocess.SubprocessError):
            return events
        blocks = [dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
                  for block in proc.stdout.split("\n\n") if block.strip()]
        if len(blocks) != len(names):
            return events
        self._timers_at = now
        uptime = self._uptime()
        for entry, name, fields in zip(listed, names, blocks):
            try:
                hours = float(entry.get("max_age_hours", 48))
            except (TypeError, ValueError):
                hours = 48.0
            key = "system:timer:" + name
            if fields.get("LoadState") == "not-found":
                why = "does not exist on this machine"
            elif fields.get("ActiveState") != "active":
                why = "is not active"
            else:
                # not yet run since the start of the machine: only its uptime is known to have passed
                last = _span_seconds(fields.get("LastTriggerUSecMonotonic", ""))
                # the time of the last run is of the host's clock, a container's uptime is its own
                now_on_that_clock = time.monotonic() if last and in_container() else uptime
                why = "has not run for more than %g hours (max_age_hours)" % hours \
                    if uptime and now_on_that_clock - last > hours * 3600 else ""
            if not why and key not in self.last_reported_states:
                continue
            status = "WARNING" if why else "OK"
            msg = ("Timer '%s' %s. Check: systemctl list-timers %s." % (name, why, name)) if why \
                else "Timer '%s' runs again." % name
            if self.should_report(key, msg):
                events.append({"plugin": "agent_timer_monitor", "target": name, "status": status, "message": msg})
        return events

    def _temperature_sensors(self):
        """[(names, path)] of the sensors of this machine: hwmon chips and thermal zones, names in lower case."""
        out = []
        for kind, name_file, value in (("hwmon", "name", "temp1_input"), ("thermal", "type", "temp")):
            for folder in sorted(glob.glob(os.path.join(self.SYSFS, kind, "*"))):
                try:
                    with open(os.path.join(folder, name_file)) as stream:
                        name = stream.read().strip().lower()
                except (OSError, UnicodeError):
                    name = ""
                out.append(((name, os.path.basename(folder)), os.path.join(folder, value)))
        return out

    def _get_cpu_temperature(self):
        """Temperature of the CPU in degrees: of the sensor named by checks.temperature.sensor, else of a sensor known
        to belong to the CPU, else of the first one that can be read. None in a container: the sensors it sees are
        the host's, and the host measures them itself."""
        if in_container():
            return None
        wanted = str((self.config.get('checks', {}).get('temperature') or {}).get('sensor') or "").strip().lower()
        sensors = self._temperature_sensors()
        if wanted:
            order = [path for names, path in sensors if wanted in names]
        else:
            order = [path for cpu in _CPU_SENSORS for names, path in sensors if names[0] == cpu]
            order += [os.path.join(self.SYSFS, rel) for rel in (
                "thermal/thermal_zone0/temp", "thermal/thermal_zone1/temp",
                "hwmon/hwmon0/temp1_input", "hwmon/hwmon1/temp1_input")]
        for path in order:
            try:
                with open(path) as stream:
                    return float(stream.read().strip()) / 1000.0
            except (OSError, ValueError):
                continue
        return None

    def _host_sensors_only(self, state_key, plugin, target, what="thermal sensors"):
        """In a container: one OK, which closes a finding reported before (all containers of a hot machine reported it)."""
        msg = "Not measured in a container: the %s belong to the host." % what
        if not self.should_report(state_key, msg):
            return []
        return [{"plugin": plugin, "target": target, "status": "OK", "message": msg}]

    @register_check(70)
    def check_temperature(self):
        events = []
        temp_config = self.config.get('checks', {}).get('temperature', {})
        if not temp_config.get('enabled', False):
            return events

        if in_container():
            return self._host_sensors_only("hardware:temperature", "agent_temperature_monitor", "cpu_thermal")

        temp = self._get_cpu_temperature()
        if temp is None:
            return events
            
        warning_thresh = temp_config.get('warning', 75.0)
        critical_thresh = temp_config.get('critical', 85.0)
        
        state_key = "hardware:temperature"
        current_status = self.threshold_status(state_key, temp, warning_thresh, critical_thresh, temp_config)
        if current_status == "CRITICAL":
            msg = "CPU thermal crisis! Architecture operating above critical threshold."
        elif current_status == "WARNING":
            msg = "CPU thermal pressure! Architecture operating above warning threshold."
        else:
            msg = "CPU thermal profile returned back to trusted operational baseline matrix."

        if self.should_report(state_key, msg):
            full_msg = f"{msg} Current temperature: {temp:.1f}C."
            if current_status != "OK":
                limit = critical_thresh if current_status == "CRITICAL" else warning_thresh
                full_msg += " Sensor %s, threshold %g C (checks.temperature.%s)." % (
                    temp_config.get('sensor') or "chosen automatically", float(limit),
                    "critical" if current_status == "CRITICAL" else "warning")
            events.append({
                "plugin": "agent_temperature_monitor",
                "target": "cpu_thermal",
                "status": current_status,
                "message": full_msg
            })
        return events

    # vcgencmd get_throttled bitmask (Raspberry Pi firmware).
    # Bits 0-3 = active conditions, bits 16-19 = occurred since boot.
    RPI_THROTTLE_BITS = [
        (0,  "CRITICAL", "under-voltage detected NOW"),
        (1,  "WARNING",  "ARM frequency capped NOW"),
        (2,  "WARNING",  "currently throttled NOW"),
        (3,  "WARNING",  "soft temperature limit active NOW"),
        (16, "WARNING",  "under-voltage occurred since boot"),
        (17, "WARNING",  "ARM frequency capping occurred since boot"),
        (18, "WARNING",  "throttling occurred since boot"),
        (19, "WARNING",  "soft temperature limit occurred since boot"),
    ]

    @register_check(80)
    def check_rpi_throttling(self):
        """Raspberry Pi undervoltage/throttling via vcgencmd get_throttled.
        Undervoltage is the most common cause of mysterious RPi instability
        (bad PSU/cable) - often more important than the temperature itself."""
        events = []
        if not self.config.get('checks', {}).get('hardware', {}).get('monitor_rpi_throttling', False):
            return events

        if in_container():
            return self._host_sensors_only("hardware:rpi_throttling", "agent_rpi_power_monitor", "firmware_throttling")

        try:
            proc = subprocess.run(["vcgencmd", "get_throttled"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
        except FileNotFoundError:
            return events  # not a Raspberry Pi
        except Exception as e:
            print(f"[-] vcgencmd execution failure: {e}", flush=True)
            return events

        match = re.search(r'throttled=(0x[0-9a-fA-F]+)', proc.stdout)
        if not match:
            return events
        value = int(match.group(1), 16)

        flags = [(sev, desc) for bit, sev, desc in self.RPI_THROTTLE_BITS if value & (1 << bit)]
        state_key = "hardware:rpi_throttling"

        if flags:
            current_status = "CRITICAL" if any(sev == "CRITICAL" for sev, _ in flags) else "WARNING"
            msg = f"Power/thermal firmware flags active ({hex(value)}): {'; '.join(d for _, d in flags)}. Check PSU/cable and cooling."
        else:
            current_status = "OK"
            msg = "Firmware power and thermal profile clean (no undervoltage or throttling flags)."

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_rpi_power_monitor",
                "target": "firmware_throttling",
                "status": current_status,
                "message": msg
            })
        return events

    @register_check(150)
    def check_time_synchronization(self):
        events = []
        if not self.config.get('checks', {}).get('system', {}).get('monitor_time_sync', False):
            return events
        # Every ten minutes: each call of timedatectl starts systemd-timedated, and the state changes rarely.
        last = getattr(self, '_time_sync_at', None)
        if last is not None and time.monotonic() - last < 600:
            return events
        self._time_sync_at = time.monotonic()

        try:
            proc = subprocess.run(["timedatectl"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
            state_key = "system:time_sync"
            # What timedatectl says about the clock counts; a running service only where it says nothing about it.
            said = re.findall(r"(?:System clock|NTP) synchronized: (\w+)", proc.stdout)
            if "yes" in said or (not said and "NTP service: active" in proc.stdout):
                current_status = "OK"
                msg = "System reference clock synchronized with upstream network time clusters."
            else:
                current_status = "WARNING"
                msg = "System reference clock drift warning! Local timestamp is unsynchronized."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_system_time_sync",
                    "target": "ntp_clock",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Time synchronization status validation failure: {e}")
        return events

    DNS_TIMEOUT = 10

    def _resolves(self, name):
        """gethostbyname has no time limit of its own: it runs in a thread, and a resolver that does not answer within
        DNS_TIMEOUT counts as failed. A lookup still hanging is not started a second time."""
        running = getattr(self, "_dns_lookup", None)
        if running is None or running[0] != name or not running[1].is_alive():
            answer = []

            def look():
                try:
                    socket.gethostbyname(name)
                    answer.append(True)
                except (OSError, UnicodeError):
                    pass

            thread = threading.Thread(target=look, name="dns-test", daemon=True)
            running = self._dns_lookup = (name, thread, answer)
            thread.start()
        running[1].join(self.DNS_TIMEOUT)
        return bool(running[2])

    @register_check(160)
    def check_dns_resolution_health(self):
        events = []
        if not self.config.get('checks', {}).get('network', {}).get('monitor_dns', False):
            return events

        state_key = "network:dns_resolution"
        # From an internal network public names may not resolve; there it makes
        # sense to test a name the machine actually depends on.
        test_domain = (self.config.get('checks', {}).get('network', {}) or {}).get('dns_test_domain') or "one.one.one.one"
        if self._resolves(test_domain):
            current_status = "OK"
            msg = "Network resolver loops functioning normally. DNS resolution online."
        else:
            current_status = "WARNING"
            msg = f"Network socket resolution exception. Unable to resolve test target domain '{test_domain}'."

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_network_dns_monitor",
                "target": "resolver",
                "status": current_status,
                "message": msg
            })
        return events

    @register_check(170)
    def check_global_systemd_failures(self):
        events = []
        if not self.config.get('checks', {}).get('system', {}).get('monitor_global_systemd', False):
            return events

        try:
            proc = subprocess.run(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
            if proc.returncode != 0:            # no list says nothing about the units: an open finding stays
                print(f"[-] systemctl list-units failed (exit {proc.returncode}): failed units not judged.", flush=True)
                return events
            # User sessions (session-NNNNN.scope) on login hosts fail routinely
            # and carry a different number each time. The delta filter compares
            # the message text, so every new number = new message = new report —
            # and a real finding (e.g. NetworkManager-wait-online) gets lost.
            ignore_patterns = self.config.get('checks', {}).get('system', {}).get(
                'systemd_ignore_units', _DEFAULT_SYSTEMD_IGNORE)
            failed_units = []
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                unit = parts[1] if parts[0] == '●' else parts[0]
                if not unit or '.' not in unit:
                    continue
                if any(fnmatch.fnmatch(unit, pat) for pat in (ignore_patterns or [])):
                    continue
                failed_units.append(unit)

            state_key = "systemd:global_failures"
            sys_cfg = self.config.get('checks', {}).get('system', {})
            services = {(s.get('name') if isinstance(s, dict) else str(s)) for s in
                      (self.config.get('checks', {}).get('services') or [])}
            services = {s if '.' in s else s + '.service' for s in services if s}
            by = {}
            for unit in failed_units:
                by.setdefault(unit_severity(unit, sys_cfg.get('systemd_severity'), services), []).append(unit)
            highest = next((u for u in _LEVELS if u in by), None)
            if failed_units:
                current_status = "WARNING"
                msg = "Failed systemd units: " + "; ".join(
                    "%s: %s" % (u, ", ".join(by[u])) for u in _LEVELS if u in by)
            else:
                current_status = "OK"
                msg = "All systemd units operating within expected runtime parameters."

            if self.should_report(state_key, msg):
                evt = {
                    "plugin": "agent_systemd_global_monitor",
                    "target": "unit_matrix",
                    "status": current_status,
                    "message": msg
                }
                if highest:
                    evt["severity"] = highest
                    evt["code"] = "failed_units"
                    evt["params"] = {"units": {u: by[u] for u in _LEVELS if u in by}}
                events.append(evt)
        except Exception as e:
            print(f"[-] Global systemd failure check exception: {e}")
        return events

    @register_check(175)
    def check_service_restarts(self):
        """Services that systemd keeps starting again (NRestarts since their last manual start). The message lists
        names only, so a growing count does not make a new report every cycle. Off unless
        checks.system.monitor_service_restarts is true."""
        cfg = self.config.get('checks', {}).get('system', {}) or {}
        if not cfg.get('monitor_service_restarts', False):
            return []
        try:
            warn = int(cfg.get('service_restarts_warn', 5))
        except (TypeError, ValueError):
            warn = 5
        ignore = cfg.get('service_restarts_ignore') or []
        try:
            proc = subprocess.run(["systemctl", "show", "*.service", "-p", "Id", "-p", "NRestarts"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=15)
        except (OSError, subprocess.SubprocessError):
            return []
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        bad = []
        for block in proc.stdout.split("\n\n"):
            fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            unit, n = fields.get("Id", ""), fields.get("NRestarts", "")
            if not unit.endswith(".service") or not n.isdigit() or int(n) < warn:
                continue
            if any(fnmatch.fnmatch(unit, pat) for pat in ignore):
                continue
            bad.append(unit)
        bad.sort()
        key = "systemd:service_restarts"
        if bad:
            shown = ", ".join(bad[:8]) + (" and %d more" % (len(bad) - 8) if len(bad) > 8 else "")
            status, msg = "WARNING", "Services restarted by systemd %d or more times: %s" % (warn, shown)
        else:
            status, msg = "OK", "No service keeps restarting."
        if self.should_report(key, msg):
            for unit in bad[:3]:
                tail = journal_tail(self.config, unit, most=3)
                if tail:
                    msg += " [%s]%s" % (unit, tail)
            return [{"plugin": "agent_service_restarts", "target": "services", "status": status, "message": msg}]
        return []

    @register_check(178)
    def check_containers(self):
        """Docker or Podman containers that run with more power than they need: privileged, with the container
        socket mounted, on the host network or PID namespace, or with SYS_ADMIN. Off unless checks.containers.enabled
        is true; `allow` lists container names that are meant to be so. Names and reasons only in the message."""
        cfg = self.config.get('checks', {}).get('containers', {}) or {}
        if not cfg.get('enabled', False):
            return []
        allow = {str(x) for x in (cfg.get('allow') or [])}
        # without root the runtime socket is out of reach: the root helper looks and says only what is wrong
        answer = privileged("containers", timeout=60)
        if answer is None:
            answer = risky_containers(cfg.get('runtime') or ["docker", "podman"])
        if not answer["present"]:
            return []
        if answer["containers"] is None:
            return helper_health(self, "containers", "The check of container rights", False)
        events = helper_health(self, "containers", "The check of container rights", True)
        bad = sorted("%s (%s)" % (name, ", ".join(why)) for name, why in answer["containers"] if name not in allow)
        key = "containers:risky"
        if not bad and key not in self.last_reported_states:
            return events
        if bad:
            status = "WARNING"
            msg = "Containers with excessive privileges: %s%s" % ("; ".join(bad[:10]), " ..." if len(bad) > 10 else "")
        else:
            status, msg = "OK", "No container runs with excessive privileges."
        if self.should_report(key, msg):
            events.append({"plugin": "agent_containers", "target": "containers", "status": status, "message": msg})
        return events

    @register_check(190)
    def check_conntrack_pressure(self):
        events = []
        if not self.config.get('checks', {}).get('network', {}).get('monitor_conntrack', False):
            return events

        count_path = "/proc/sys/net/netfilter/nf_conntrack_count"
        max_path = "/proc/sys/net/netfilter/nf_conntrack_max"

        if os.path.exists(count_path) and os.path.exists(max_path):
            try:
                with open(count_path, 'r') as c_file, open(max_path, 'r') as m_file:
                    count = int(c_file.read().strip())
                    maximum = int(m_file.read().strip())
                
                pct_used = (count / maximum) * 100 if maximum > 0 else 0
                state_key = "network:conntrack_table"

                net = self.config.get('checks', {}).get('network', {}) or {}
                warn = float(net.get('conntrack_warn_percent', 75) or 75)
                crit = float(net.get('conntrack_crit_percent', 90) or 90)
                # down only with a margin (hysteresis), up at once; the level survives a restart in the message
                told = str(self.last_reported_states.get(state_key, ""))
                self.__dict__.setdefault("_threshold_state", {}).setdefault(
                    state_key, "CRITICAL" if "Emergency" in told else "WARNING" if "Pressure." in told else "OK")
                self.__dict__.setdefault("_threshold_count", {})
                level = self.threshold_status(state_key, pct_used, warn, crit,
                                              {"hysteresis": net.get('conntrack_hysteresis', 5), "confirm_count": 1})
                if level == "CRITICAL":
                    current_status = "CRITICAL"
                    msg = ("Network Firewall Emergency! Netfilter conntrack table is near exhaustion."
                           " Threshold %g %% (checks.network.conntrack_crit_percent)." % crit)
                elif level == "WARNING":
                    current_status = "WARNING"
                    msg = ("Network Firewall Pressure. High connection tracking table utilization detected."
                           " Threshold %g %% (checks.network.conntrack_warn_percent)." % warn)
                else:
                    current_status = "OK"
                    msg = "Netfilter connection tracking table metrics inside safe structural baselines."

                if self.should_report(state_key, msg):
                    full_msg = f"{msg} Current usage: {pct_used:.1f}% ({count}/{maximum})."
                    events.append({
                        "plugin": "agent_netfilter_monitor",
                        "target": "conntrack_subsystem",
                        "status": current_status,
                        "message": full_msg
                    })
            except Exception as e:
                print(f"[-] Conntrack reading metrics exception: {e}")
        return events

    def _swap_rate(self):
        """Pages swapped in and out per second since the previous cycle (None the first time or when unreadable)."""
        try:
            with open('/proc/vmstat') as f:
                v = {k: int(n) for k, n in (l.split() for l in f if l.startswith(('pswpin ', 'pswpout ')))}
            total = v.get('pswpin', 0) + v.get('pswpout', 0)
        except (OSError, ValueError):
            return None
        now, prev = time.monotonic(), getattr(self, '_swap_prev', None)
        self._swap_prev = (now, total)
        if not prev or now - prev[0] < 1 or total < prev[1]:
            return None
        return (total - prev[1]) / (now - prev[0])

    @register_check(220)
    def check_memory_usage(self):
        events = []
        mem_config = self.config.get('checks', {}).get('memory', {})
        if not mem_config.get('enabled', False):
            return events

        warn_pct = mem_config.get('warn_percent', 85)
        crit_pct = mem_config.get('crit_percent', 95)
        monitor_swap = mem_config.get('monitor_swap', True)

        try:
            meminfo = {}
            with open('/proc/meminfo', 'r') as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) == 2:
                        meminfo[parts[0].strip()] = int(parts[1].strip().split()[0])

            mem_total = meminfo.get('MemTotal', 0)
            mem_available = meminfo.get('MemAvailable', 0)
            if mem_total > 0:
                used_pct = ((mem_total - mem_available) / mem_total) * 100
                state_key = "memory:ram"
                current_status = self.threshold_status(state_key, used_pct, warn_pct, crit_pct, mem_config)
                if current_status == "CRITICAL":
                    msg = "RAM utilization has exceeded critical threshold."
                elif current_status == "WARNING":
                    msg = "RAM utilization has exceeded warning threshold."
                else:
                    msg = "RAM utilization within safe limits."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_memory_monitor",
                        "target": "ram",
                        "status": current_status,
                        "message": f"{msg} Used: {used_pct:.1f}% ({(mem_total - mem_available) // 1024} MB / {mem_total // 1024} MB)."
                                   + _threshold_hint(current_status, warn_pct, crit_pct)
                    })

            if monitor_swap:
                swap_total = meminfo.get('SwapTotal', 0)
                swap_free = meminfo.get('SwapFree', 0)
                if swap_total > 0:
                    swap_used_pct = ((swap_total - swap_free) / swap_total) * 100
                    state_key = "memory:swap"
                    # A full swap is a problem only when the machine is short of memory or is swapping NOW. Idle pages
                    # of a quiet daemon (a backup agent, say) can fill the swap of a machine with 80 GB free.
                    rate = self._swap_rate()
                    avail_pct = (mem_available / mem_total * 100) if mem_total else 100.0
                    judged = swap_used_pct if swap_under_pressure(avail_pct, rate, mem_config) else 0.0
                    current_status = self.threshold_status(state_key, judged, warn_pct, crit_pct, mem_config)
                    if current_status == "CRITICAL":
                        msg = "Swap space utilization has exceeded critical threshold."
                    elif current_status == "WARNING":
                        msg = "Swap space utilization has exceeded warning threshold."
                    else:
                        msg = "Swap space utilization within safe limits."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_memory_monitor",
                            "target": "swap",
                            "status": current_status,
                            "message": f"{msg} Used: {swap_used_pct:.1f}% ({(swap_total - swap_free) // 1024} MB / {swap_total // 1024} MB)."
                                       + _threshold_hint(current_status, warn_pct, crit_pct)
                        })

        except Exception as e:
            print(f"[-] Memory utilization read failure: {e}", flush=True)
        return events
