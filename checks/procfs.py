"""/proc of every process, also on a host where the agent's account sees only its own ones (hidepid=).

The files are read directly. Only when /proc is restricted for this account, what it cannot read comes from the root
helper: one inventory per cycle, shared by all checks, the same request that already supplies the links of other
users' processes (privileged_shim)."""
import os
import time

from checks import helper_health, register_check

DETAIL_CYCLES = 3                   # cycles in a row before "details are cut" is reported, and before it ends
MAX_READ = 65536                    # characters of one file: the owner of a process can make its command line gigabytes long
MAX_AGE = 120                       # for a user of this code that never calls reset() (Overwatch)
_cache = {"at": None, "data": {}, "ok": True, "restricted": None}


def reset():
    """At the start of a cycle: the next question reads again."""
    _cache.update(at=None, data={}, ok=True, restricted=None)


def restricted():
    """True when this account cannot read other users' processes: not even process 1."""
    if _cache["restricted"] is None:
        try:
            with open("/proc/1/stat", "rb") as f:
                f.read(1)
            _cache["restricted"] = False
        except OSError:
            _cache["restricted"] = True
    return _cache["restricted"]


def table(timeout=60):
    """{pid: entry} from the root helper; {} for root (which reads /proc itself) and when the helper does not answer."""
    if _cache["at"] is None or time.monotonic() - _cache["at"] > MAX_AGE:
        from checks import privileged
        data, ok = {}, True
        if os.geteuid() != 0:
            hidden = restricted()
            answer = privileged("process_table" if hidden else "processes", timeout=timeout)
            data = answer or {}
            ok = answer is not None and (not hidden or "1" in data)    # the helper may be restricted as well
        _cache.update(at=time.monotonic(), data=data, ok=ok)
    return _cache["data"]


def answered():
    """False when what this account cannot read of other users' processes could not be had from the root helper."""
    return _cache["ok"]


def pids(proc="/proc"):
    found = [p for p in os.listdir(proc) if p.isdigit()]
    if proc == "/proc" and os.geteuid() != 0 and restricted():
        found = sorted(set(found) | {p for p in table() if p.isdigit()}, key=int)
    return found


def read(pid, name, proc="/proc"):
    """The text of /proc/<pid>/<name>. Bytes that are not UTF-8 come out as \\xNN: the owner of a process chooses its
    name and command line, and neither may hide it. At most MAX_READ characters. Raises OSError like open()."""
    try:
        with open("%s/%s/%s" % (proc, pid, name), encoding="utf-8", errors="backslashreplace") as f:
            return f.read(MAX_READ)
    except OSError:
        if proc == "/proc" and os.geteuid() != 0 and restricted():
            value = table().get(str(pid), {}).get(name)
            if value is not None:
                return value
        raise


def uid(pid):
    try:
        return os.stat("/proc/%s" % pid).st_uid
    except OSError:
        if os.geteuid() != 0 and restricted():
            value = table().get(str(pid), {}).get("uid")
            if value is not None:
                return value
        raise


class ProcessVisibilityChecks:
    @register_check(530)
    def check_process_visibility(self):
        """Says when the process checks do not see other users' processes. Runs after them and asks nothing of its
        own, unless /proc is restricted."""
        if os.geteuid() == 0 or (_cache["at"] is None and not restricted()):
            return []
        data = table()
        events = helper_health(self, "processes", "Monitoring of other users' processes", _cache["ok"])
        if _cache["ok"]:
            events += self._process_details_finding(bool((data.get("_meta") or {}).get("trimmed")))
        left_out = (data.get("_meta") or {}).get("omitted", 0)
        key = "helper:processes_limit"
        if left_out:
            status = "WARNING"
            msg = "Not every process is inspected: the host runs more than the root helper can hand out."
        elif _cache["ok"] and "Not every" in str(getattr(self, "last_reported_states", {}).get(key, "")):
            status, msg = "OK", "Every process is inspected again."
        else:
            return events
        if self.should_report(key, msg):
            events.append({"plugin": "agent_root_helper", "target": "process_limit", "status": status, "message": msg})
        return events

    def _process_details_finding(self, cut):
        """Command lines or open files the root helper had no room for. A host at the edge of the limit is cut in one
        cycle and not in the next, so both the finding and its end wait for DETAIL_CYCLES cycles in a row."""
        key = "helper:process_details"
        reported = "Not every" in str(getattr(self, "last_reported_states", {}).get(key, ""))
        self._details_streak = getattr(self, "_details_streak", 0) + 1 if cut != reported else 0
        if self._details_streak < DETAIL_CYCLES:
            return []
        self._details_streak = 0
        if cut:
            status = "WARNING"
            msg = ("Not every process detail is inspected: there are more command lines and open files than the root "
                   "helper can hand out.")
        else:
            status, msg = "OK", "All process details are inspected again."
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_root_helper", "target": "process_details", "status": status, "message": msg}]
