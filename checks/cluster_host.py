"""Cluster host data for the Sentinel Supervisor's cluster summary API (HPC login/management nodes): CPU/RAM
load, who is using it, hardware sensors and a site test script. Off by default (checks.cluster_host.enabled):
none of this is useful on a general-purpose host, and ipmitool/the test script are site-specific.

Fills pending_cluster_host; never a finding — this is reporting data, not an alert."""
import os
import time

from checks import procfs, register_check

HOUR = 3600


def load_and_uptime():
    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        return {"state": "unknown", "checked": _now()}
    try:
        with open("/proc/uptime") as f:
            uptime_s = int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        uptime_s = None
    return {"state": "ok", "checked": _now(), "load1": round(load1, 2), "load5": round(load5, 2),
            "load15": round(load15, 2), "cpus": os.cpu_count() or 0, "uptime_s": uptime_s}


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def top_users(threshold_pct=25.0, limit=5, previous=None):
    """Users over `threshold_pct` of total CPU or total RAM, largest first. "unknown" when /proc cannot be read at
    all (hidepid=2 and similar); a single unreadable process is just skipped, same as for any other user's /proc
    entry elsewhere in the agent.

    CPU is what was used since the previous call: `previous` is a dict the caller keeps between them (filled here). The
    first call has nothing to compare with and counts no CPU."""
    import pwd
    try:
        pids = procfs.pids()
    except OSError:
        return {"state": "unknown", "checked": _now()}
    if procfs.restricted() and not procfs.table():
        return {"state": "unknown", "checked": _now()}
    try:
        with open("/proc/meminfo") as f:
            total_kb = int(f.readline().split()[1])
    except (OSError, ValueError, IndexError):
        total_kb = 0
    clk = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    usage, names = {}, {}
    previous = {} if previous is None else previous
    now, seen = time.monotonic(), {}
    elapsed = now - previous["at"] if "at" in previous else 0
    before = previous.get("cpu", {})
    for pid in pids:
        try:
            fields = procfs.read(pid, "stat").rsplit(")", 1)[-1].split()
            utime, stime, start = int(fields[11]), int(fields[12]), fields[19]
            status = procfs.read(pid, "status")
            uid = int(next(l for l in status.splitlines() if l.startswith("Uid:")).split()[1])
            rss_kb = int(next(l for l in status.splitlines() if l.startswith("VmRSS:")).split()[1])
        except (OSError, ValueError, IndexError, StopIteration):
            continue
        name = names.get(uid)
        if name is None:
            try:
                name = names[uid] = pwd.getpwuid(uid).pw_name
            except KeyError:
                name = names[uid] = "uid:%d" % uid
        u = usage.setdefault(name, {"cpu_s": 0.0, "mem_kb": 0})
        key, total_s = (str(pid), start), (utime + stime) / clk
        seen[key] = total_s
        # a process not seen before started since then: all its time is of this period
        u["cpu_s"] += max(0.0, total_s - before.get(key, 0.0))
        u["mem_kb"] += rss_kb
    previous.update(at=now, cpu=seen)
    out = []
    for name, u in usage.items():
        cpu_pct = min(100.0, 100.0 * u["cpu_s"] / elapsed) if elapsed > 0 else 0.0
        mem_pct = 100.0 * u["mem_kb"] / total_kb if total_kb else 0.0
        if cpu_pct > threshold_pct or mem_pct > threshold_pct:
            out.append({"user": name, "cpu_pct": round(cpu_pct, 1), "mem_mb": round(u["mem_kb"] / 1024, 1)})
    out.sort(key=lambda e: max(e["cpu_pct"], e["mem_mb"]), reverse=True)
    return {"state": "ok", "checked": _now(), "users": out[:limit]}


def ipmi_sensors():
    """Sensor readings outside ok/ns (nominal/not supported): "unknown" with no ipmitool or no device, never OK.

    Plain subprocess call on purpose: an agent without root has `subprocess.run` itself redirected to the root
    helper for commands on its allow-list (see privileged_shim.py / root_helper.COMMANDS), same as smartctl
    elsewhere in the agent."""
    import subprocess
    try:
        p = subprocess.run(["ipmitool", "sdr"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return {"state": "unknown", "checked": _now()}
    if p.returncode != 0 or not p.stdout.strip():
        return {"state": "unknown", "checked": _now()}
    bad = []
    for line in p.stdout.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        sensor, value, status = parts[0], parts[1], parts[2]
        if status.lower() not in ("ok", "ns"):
            bad.append({"sensor": sensor, "value": value, "status": status})
    return {"state": "fail" if bad else "ok", "checked": _now(), "sensors": bad}


def easybuild_test(script):
    if not script:
        return {"state": "unknown", "checked": _now()}
    if not os.path.isfile(script) or not os.access(script, os.X_OK):
        return {"state": "unknown", "checked": _now(), "output": "script not found or not executable: %s" % script}
    import subprocess
    try:
        p = subprocess.run([script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, errors="backslashreplace",
                           timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        return {"state": "unknown", "checked": _now(), "output": "%s: %s" % (type(e).__name__, e)}
    return {"state": "ok" if p.returncode == 0 else "fail", "checked": _now(), "output": (p.stdout or "")[:4000]}


class ClusterHostChecks:
    @register_check(515)
    def check_cluster_host(self):
        cfg = (self.config.get("checks", {}) or {}).get("cluster_host", {}) or {}
        if not cfg.get("enabled", False):
            return []
        every = max(300, int(cfg.get("interval_sec", 300) or 300))
        now = time.monotonic()
        if getattr(self, "_cluster_host_next", 0) > now:
            return []
        self._cluster_host_next = now + every
        out = {"load": load_and_uptime(), "top_users": top_users(float(cfg.get("top_users_threshold_pct", 25) or 25),
                                                                   previous=self.__dict__.setdefault("_cpu_seen", {}))}
        if cfg.get("ipmi", True):
            out["ipmi"] = ipmi_sensors()
        out["easybuild_test"] = easybuild_test(cfg.get("easybuild_test_script") or "")
        self.pending_cluster_host = out
        return []
