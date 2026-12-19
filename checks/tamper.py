"""Somebody working against the agent or against the logs that would record him (A26, A27).

A26  agent_self_tamper: another process attached to the agent with ptrace (TracerPid), `LD_PRELOAD` in its
     environment, or an executable library mapped into it from a place an attacker can write (/tmp, /dev/shm, a home
     directory, a memfd, a deleted file). Cheap, runs every cycle.
A27  agent_log_integrity: the log files an intruder cleans first (wtmp, btmp, auth/secure, audit) truncated or deleted in
     place, and a logging service that was enabled and has been stopped or disabled. Rotation by logrotate is recognised.

Everything is read-only. Messages name the thing, not numbers that change every cycle.
"""
import os
import re
import subprocess
import time

from checks import register_check

# Executable file mappings under these prefixes are normal for a Python daemon.
_MAP_OK = ("/usr/", "/lib/", "/lib64/", "/opt/sentinel-agent/", "/opt/sentinel-overwatch/", "/usr/local/",
           "/var/lib/sentinel", "/etc/", "/run/", "/dev/zero", "/dev/null", "/dev/urandom", "/dev/shm/ffi", "/proc/", "/sys/",
           "/snap/", "/nix/store/", "/var/lib/snapd/")
_MAP_BAD = re.compile(r"^(/tmp/|/var/tmp/|/dev/shm/|/home/|/root/|/mnt/|/media/|/memfd:|/run/user/)")


def suspicious_maps(maps_text, allow=()):
    """Executable mappings of a file from a place that is not a system location, from the text of /proc/<pid>/maps."""
    out = []
    for line in (maps_text or "").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or "x" not in parts[1]:
            continue
        path = parts[5].strip()
        deleted = path.endswith("(deleted)")
        p = path[:-9].strip() if deleted else path
        if not p.startswith("/"):
            continue                                  # [vdso], [heap], anonymous
        if any(p.startswith(a) for a in allow):
            continue
        if _MAP_BAD.match(p) or (deleted and not p.startswith(_MAP_OK)):
            out.append(path)
    return sorted(set(out))


def tracer_pid(status_text):
    m = re.search(r"^TracerPid:\s*(\d+)", status_text or "", re.M)
    return int(m.group(1)) if m else 0


def _read(path, limit=2_000_000):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def truncated(prev, cur):
    """prev, cur = (inode, size) or None. 'truncated' (same file, much smaller), 'deleted', or ''. A new inode is a
    rotation, not a tamper."""
    if not prev:
        return ""
    if cur is None:
        return "deleted"
    if prev[0] == cur[0] and prev[1] >= 4096 and cur[1] < prev[1] // 2:
        return "truncated"
    return ""


LOG_FILES = ("/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/auth.log", "/var/log/secure",
             "/var/log/audit/audit.log", "/var/log/messages", "/var/log/syslog")
LOG_SERVICES = ("systemd-journald", "rsyslog", "syslog-ng", "auditd")
_ROTATE_STATUS = ("/var/lib/logrotate/status", "/var/lib/logrotate.status")


class TamperChecks:
    # ── A26 ──────────────────────────────────────────────────────────────────────
    @register_check(470)
    def check_agent_tamper(self):
        cfg = (self.config.get("checks", {}) or {}).get("agent_protect", {}) or {}
        if cfg.get("tamper", True) is False:
            return []
        allow = tuple(str(x) for x in (cfg.get("allowed_mapped_paths") or []))
        events = []
        tp = tracer_pid(_read("/proc/self/status"))
        if tp:
            name = _read("/proc/%d/comm" % tp).strip() or "?"
            msg = "The agent is being traced (ptrace) by PID %d (%s): somebody is reading or changing its memory." % (tp, name)
            status = "CRITICAL"
        else:
            msg, status = "No other process is attached to the agent.", "OK"
        if self.should_report("tamper:tracer", msg):
            events.append({"plugin": "agent_self_tamper", "target": "tracer", "status": status, "message": msg})
        bad = suspicious_maps(_read("/proc/self/maps"), allow)
        if bad:
            msg = ("Executable code from a writable or deleted location is mapped into the agent: %s%s."
                   % (", ".join(bad[:5]), " ..." if len(bad) > 5 else ""))
            status = "CRITICAL"
        else:
            msg, status = "The agent has only system libraries mapped.", "OK"
        if self.should_report("tamper:maps", msg):
            events.append({"plugin": "agent_self_tamper", "target": "injected", "status": status, "message": msg})
        pre = os.environ.get("LD_PRELOAD", "")
        if pre:
            msg, status = "The agent was started with LD_PRELOAD=%s." % pre[:120], "CRITICAL"
        else:
            msg, status = "The agent has no LD_PRELOAD.", "OK"
        if self.should_report("tamper:preload", msg):
            events.append({"plugin": "agent_self_tamper", "target": "preload", "status": status, "message": msg})
        return events

    # ── A27 ──────────────────────────────────────────────────────────────────────
    def _rotated_recently(self, minutes=30):
        for p in _ROTATE_STATUS:
            try:
                if time.time() - os.stat(p).st_mtime < minutes * 60:
                    return True
            except OSError:
                continue
        return False

    @register_check(480)
    def check_log_integrity(self):
        cfg = (self.config.get("checks", {}) or {}).get("agent_protect", {}) or {}
        if cfg.get("log_integrity", True) is False:
            return []
        state = self._sp_load("agent_logs.json")
        files_prev = state.get("files", {})
        files_now, problems = {}, []
        for p in (cfg.get("log_files") or LOG_FILES):
            try:
                st = os.stat(p)
                files_now[p] = [st.st_ino, st.st_size]
            except OSError:
                files_now[p] = None
        for p, cur in files_now.items():
            what = truncated(files_prev.get(p), cur)
            if what and not self._rotated_recently():
                problems.append("%s %s" % (p, what))
        # A file that was never there is not "deleted": only paths we have seen before count.
        svc_prev = set(state.get("services", []))
        svc_now = set()
        down = []
        for s in (cfg.get("log_services") or LOG_SERVICES):
            try:
                en = subprocess.run(["systemctl", "is-enabled", s], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    universal_newlines=True, timeout=10).stdout.strip()
                act = subprocess.run(["systemctl", "is-active", s], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     universal_newlines=True, timeout=10).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                continue
            if en in ("enabled", "static", "alias", "indirect", "generated") and act == "active":
                svc_now.add(s)
            elif s in svc_prev:
                down.append(s)
        state["files"] = {k: v for k, v in files_now.items() if v}
        state["services"] = sorted(svc_prev | svc_now) if not down else sorted(svc_prev)
        self._sp_save("agent_logs.json", state)
        events = []
        if problems:
            msg = "Log files that record logins were truncated or removed (covering tracks?): %s." % "; ".join(sorted(problems))
            status = "CRITICAL"
        else:
            msg, status = "The login and audit logs are intact.", "OK"
        if self.should_report("logs:files", msg):
            events.append({"plugin": "agent_log_integrity", "target": "files", "status": status, "message": msg})
        if down:
            msg, status = "A logging service that was running is stopped or disabled: %s." % ", ".join(sorted(down)), "WARNING"
        else:
            msg, status = "The logging services are running.", "OK"
        if self.should_report("logs:services", msg):
            events.append({"plugin": "agent_log_integrity", "target": "services", "status": status, "message": msg})
        return events
