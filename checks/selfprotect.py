"""Protection of the agent itself: somebody with root on the machine would first blind or change the agent.

  agent_self_integrity  the files of the agent package differ from what the package installed (rpm -V / dpkg --verify)
  agent_self_config     the agent configuration changed, or is readable/writable by others
  agent_self_config_copies  a copy of the configuration or the token that every user can read
  agent_self_unit       the systemd unit lost its protection (RefuseManualStop, watchdog) or got a drop-in
  agent_package_rights  the install script of a Sentinel package left a note that something is missing for its service
  agent_server_route    Sentinel has not been reached by the first of `sentinel_api.routes` for an hour
  agent_self_restart    the agent was stopped uncleanly (crash, SIGKILL, power loss) before this start

Each runs at most once an hour (restart: once per start). Everything is read-only. Messages carry NO values from the
configuration, only the names of keys that changed.
"""
import hashlib
import json
import os
import re
import stat
import subprocess
import time

import yaml

from checks import procfs, register_check
from checks.filediff import who_row
from state_dir import open_new

PACKAGE = "sentinel-agent"
UNIT = "sentinel-agent.service"
HOUR = 3600
# Programs whose presence at the moment of the stop means "a package manager is working" (an upgrade restarts the agent).
# `packagekitd` and `unattended-upgr` are left out on purpose: both stay resident on Debian and Ubuntu, so they would make every
# manual restart look like an upgrade; a real upgrade through them runs dpkg, apt or rpm anyway.
PACKAGE_MANAGERS = {"dpkg", "apt", "apt-get", "aptitude", "dnf", "yum", "rpm", "zypper"}
# The package scripts create this drop-in (root only, /run) around their own restart and remove it right after. The
# process list cannot show every upgrade: ansible's dnf module runs the transaction inside its own Python.
UPGRADE_MARKER = "/run/systemd/system/sentinel-agent.service.d/zz-balicek.conf"
# The packages never put a service back to root; what its user is missing they write here, one file for each package.
PACKAGE_PROBLEMS = "/var/lib/sentinel-packages"
MARKER_MAX_AGE = 600                 # a marker left behind by a broken upgrade must not hide later manual restarts
# Installed by the packages. Their ctime (only root can set it, and rpm keeps the build's mtime) says when a package was
# last put in place: a restart right after an upgrade belongs to it, also where the upgrade itself did not restart this
# service (a reporter such as Overwatch runs the agent's code and is restarted by the administrator or a deployment).
UPGRADE_FILES = ("/opt/sentinel-agent/VERSION", "/opt/sentinel-overwatch/VERSION")
SHOW_CHANGE_FOR = 24 * HOUR          # a change stays visible for a day, then the finding closes
# A changed config is reported for an hour only: the deployment tool that wrote it is usually the cause, and every cycle that
# still says WARNING re-opens the finding a person has just closed. An hour is enough for it to be seen and for the change to
# be recognised as one's own; a change nobody expected is still caught (the notification goes out when it first appears).
SHOW_CONFIG_CHANGE_FOR = 1 * HOUR

# Where a copy of the configuration or of the token is looked for, and whose names the directory holds.
CONFIG_DIRS = (("/etc/sentinel", "agent"), ("/etc/sentinel-overwatch", "reporter"))

# rpm -V:   "S.5....T.  c /etc/x"  /  "missing   c /etc/x"          dpkg --verify:  "??5?????? c /etc/x"
_VERIFY_LINE = re.compile(r"^(?P<flags>missing|\S{9})\s+(?:(?P<attr>[cdglr])\s+)?(?P<path>/.*)$")
# Content of the package files only: digest (5), size (S), link target (L), or a file that is gone. Mode and
# owner of a directory are changed by the package's own post-install script and are not tampering.
_CONTENT_FLAGS = ("5", "S", "L")


def _uid_of(pid, proc):
    """The real UID of a process. From status: /proc/<pid> itself belongs to root for a process that made itself
    undumpable. Raises OSError."""
    try:
        return int(re.search(r"^Uid:\s+(\d+)", procfs.read(pid, "status", proc), re.MULTILINE).group(1))
    except (OSError, AttributeError):
        return procfs.uid(pid) if proc == "/proc" else os.stat("%s/%s" % (proc, pid)).st_uid


def parse_verify(output):
    """Files whose CONTENT differs from the package, from the output of rpm -V or dpkg --verify.
    Configuration files, documentation, byte-code caches and mode/owner-only differences are left out."""
    bad = []
    for line in (output or "").splitlines():
        m = _VERIFY_LINE.match(line.strip())
        if not m:
            continue
        path, attr, flags = m.group("path"), m.group("attr") or "", m.group("flags")
        if attr in ("c", "d", "g") or "__pycache__" in path or path.endswith(".pyc"):
            continue
        if flags == "missing" or any(f in flags for f in _CONTENT_FLAGS):
            bad.append(path)
    return bad


def verify_package(os_family, run=subprocess.run):
    """Modified files of the agent package, or None when this machine cannot tell (not installed from a package)."""
    try:
        if os_family == "rhel":
            if run(["rpm", "-q", PACKAGE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode:
                return None
            p = run(["rpm", "-V", "--nomtime", PACKAGE], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    universal_newlines=True, errors="backslashreplace", timeout=60)
        elif os_family == "debian":
            if run(["dpkg", "-s", PACKAGE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode:
                return None
            p = run(["dpkg", "--verify", PACKAGE], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    universal_newlines=True, errors="backslashreplace", timeout=60)
        else:
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_verify(p.stdout)


def _is_config_copy(name, kind):
    """A copy by its name only; the files are never opened. The live configuration and templates are not copies."""
    low = name.lower()
    if "example" in low or "sample" in low:
        return False
    if "agent_token" in low:
        return True
    if kind == "agent":
        return "agent_config" in low and name != "agent_config.yaml"
    return name != "config.yaml" and (low.startswith("config.") or "config.y" in low)


def readable_config_copies():
    """[(path, mode)] of copies that every user can read, or None when a directory cannot be listed."""
    found = []
    for folder, kind in CONFIG_DIRS:
        try:
            st = os.stat(folder)
            # Without the search bit nobody else reaches the files, whatever their own mode says.
            if not stat.S_ISDIR(st.st_mode) or not st.st_mode & stat.S_IXOTH:
                continue
            names = os.listdir(folder)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        for name in names:
            if not _is_config_copy(name, kind):
                continue
            path = os.path.join(folder, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_IROTH:
                found.append((path.encode("utf-8", "backslashreplace").decode("utf-8"), st.st_mode & 0o777))
    return sorted(found)


def config_fingerprint(path):
    """{leaf key path: hash of its value}, never the values. Secrets must not end up on the disk a second time."""
    try:
        with open(path, "r") as f:
            data = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        return None
    out = {}

    def walk(node, prefix, depth=0):
        if isinstance(node, dict) and depth < 20:
            for k, v in node.items():
                walk(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
        else:
            try:
                raw = json.dumps(node, sort_keys=True, default=str)
            except (ValueError, TypeError, RecursionError):
                raw = "unhashable"            # a circular YAML reference or a key that cannot be sorted: still a stable value
            out[prefix] = hashlib.sha256(raw.encode()).hexdigest()[:16]
    try:
        walk(data, "")
    except RecursionError:
        return None
    return out


def endpoint_fingerprints(path, approval_key):
    """{"server address": hash, "approval key": hash or "none"}: where the agent reports and whose approvals it obeys.
    None when the configuration cannot be read."""
    try:
        with open(path, "r") as f:
            api = (yaml.safe_load(f) or {}).get("sentinel_api") or {}
        urls = [r.get("url") for r in api.get("routes") or [] if isinstance(r, dict)] or [api.get("url")]
    except (OSError, yaml.YAMLError, AttributeError, TypeError):
        return None
    try:
        with open(approval_key, "rb") as f:
            key = hashlib.sha256(f.read(65536)).hexdigest()[:16]
    except OSError:
        key = "none"
    return {"server address": hashlib.sha256(" ".join(str(u) for u in urls).encode()).hexdigest()[:16],
            "approval key": key}


def diff_keys(old, new):
    """Names of the keys that were added, removed or changed."""
    keys = set(old) | set(new)
    return sorted(k for k in keys if old.get(k) != new.get(k))


def parse_show(output):
    d = {}
    for line in (output or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def declares_refuse_manual_stop(fragment):
    """True when the unit file itself asks for RefuseManualStop."""
    try:
        with open(fragment) as f:
            return any(re.match(r"\s*RefuseManualStop\s*=\s*(yes|true|on|1)\s*$", line, re.I) for line in f)
    except (OSError, UnicodeDecodeError):
        return False


def unit_problems(props, allowed_dropins=(), allowed_unit_paths=(), require_refuse_stop=True):
    """What is wrong with the unit, from `systemctl show` properties."""
    out = []
    if props.get("LoadState") not in (None, "loaded"):
        return out
    if props.get("ActiveState") not in (None, "active", "activating", "reloading"):
        # Not running: this process is not that service (a reporter built on the agent code, such as Overwatch, or a
        # manual run). A stopped unit has no watchdog value to judge.
        return out
    frag = props.get("FragmentPath", "")
    if frag and frag not in set(allowed_unit_paths) and not frag.startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/")):
        out.append(f"the unit is not the packaged one ({frag})")
    if require_refuse_stop and props.get("RefuseManualStop", "yes") != "yes":
        out.append("RefuseManualStop is off")
    wd = props.get("WatchdogUSec", "")
    if wd in ("0", "infinity", "0us"):
        out.append("the watchdog is off")
    drop = [p for p in props.get("DropInPaths", "").split() if p and p not in set(allowed_dropins)]
    if drop:
        out.append("drop-in: " + ", ".join(drop))
    return out


def package_problems(directory=None):
    """[(package, text)] left by the install scripts, or None when the directory cannot be trusted or read."""
    directory = directory or PACKAGE_PROBLEMS
    out = []
    try:
        st = os.lstat(directory)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return None
        for name in sorted(os.listdir(directory)):
            if not re.match(r"sentinel-[a-z0-9-]{1,40}\.problem$", name):
                continue
            fd = os.open(os.path.join(directory, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "r", encoding="utf-8", errors="backslashreplace") as f:
                text = " ".join(f.read(2000).split())
            if text:
                out.append((name[:-len(".problem")], text))
    except FileNotFoundError:
        return out
    except OSError:
        return None
    return out


class SelfProtectChecks:
    def _sp_cfg(self, key):
        c = (self.config.get("checks", {}) or {}).get("agent_protect", {}) or {}
        if key in ("allowed_dropins", "allowed_unit_paths"):
            return c.get(key) or []
        return c.get(key, True)

    def _sp_due(self, name, every=HOUR):
        last = getattr(self, "_sp_last", None)
        if last is None:
            last = self._sp_last = {}
        now = time.monotonic()
        if name in last and now - last[name] < every:
            return False
        last[name] = now
        return True

    def _sp_dir(self):
        return os.path.dirname(self.config.get("agent_core", {}).get("state_file", "/var/lib/sentinel/state.json")) or "."

    def _sp_load(self, name):
        try:
            with open(os.path.join(self._sp_dir(), name)) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _sp_save(self, name, data):
        if getattr(self, "dry", False):
            return
        d = self._sp_dir()
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            tmp = os.path.join(d, name + ".tmp")
            with os.fdopen(open_new(tmp), "w") as f:          # 0600
                json.dump(data, f)
            os.replace(tmp, os.path.join(d, name))
        except OSError:
            pass

    # ── A9 ───────────────────────────────────────────────────────────────────────
    @register_check(400)
    def check_agent_integrity(self):
        if not self._sp_cfg("integrity") or not self._sp_due("integrity"):
            return []
        bad = verify_package(getattr(self, "os_family", ""))
        if bad is None:
            return []
        if bad:
            msg = ("Files of the agent package were changed outside the package manager (%d): %s%s. "
                   "Reinstall the package and look for the cause." % (len(bad), ", ".join(bad[:8]), " ..." if len(bad) > 8 else ""))
            status = "CRITICAL"
        else:
            msg, status = "Agent package files match what the package installed.", "OK"
        if self.should_report("selfprotect:integrity", msg):
            return [{"plugin": "agent_self_integrity", "target": "files", "status": status, "message": msg}]
        return []

    # ── A10 ──────────────────────────────────────────────────────────────────────
    @register_check(410)
    def check_agent_config(self):
        if not self._sp_cfg("config") or not self._sp_due("config"):
            return []
        from sentinel_agent import CONFIG_FILE
        events = []
        fp = config_fingerprint(CONFIG_FILE)
        state = self._sp_load("agent_self.json")
        base, changed_at, changed = state.get("config"), state.get("config_changed_at", 0), state.get("config_changed", [])
        now = time.time()
        if fp is not None:
            if base is None:
                state["config"] = fp
            elif fp != base:
                state.update(config=fp, config_changed_at=now, config_changed=diff_keys(base, fp)[:30])
                changed_at, changed = now, state["config_changed"]
            self._sp_save("agent_self.json", state)
        if changed_at and now - changed_at < SHOW_CONFIG_CHANGE_FOR:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(changed_at))
            msg = ("The agent configuration changed at %s (keys: %s). Check that the change was made by you or your "
                   "automation; values are not reported." % (when, ", ".join(changed[:12]) + (" ..." if len(changed) > 12 else "")))
            status = "WARNING"
        else:
            msg, status = "The agent configuration is unchanged.", "OK"
        if self.should_report("selfprotect:config", msg):
            event = {"plugin": "agent_self_config", "target": "changes", "status": status, "message": msg}
            if status != "OK":
                event["event_ids"] = ["config@%d" % changed_at]     # closed by a person: not raised again for this change
            events.append(event)
        events += self._sp_endpoints(CONFIG_FILE)
        try:
            mode = os.stat(CONFIG_FILE).st_mode & 0o777
        except OSError:
            mode = None
        bad_mode = mode is not None and mode & 0o027
        msg = ("The agent configuration %s has mode %04o: it holds the token and must not be readable by other users "
               "(chmod 600)." % (CONFIG_FILE, mode)) if bad_mode else "The agent configuration has safe permissions."
        if self.should_report("selfprotect:config_mode", msg):
            events.append({"plugin": "agent_self_config", "target": "permissions",
                           "status": "WARNING" if bad_mode else "OK", "message": msg})
        return events

    def _sp_endpoints(self, config_file):
        """A redirected agent says so before it stops reporting here: old and new fingerprint, never the values."""
        from checks import approvals
        now_fp = endpoint_fingerprints(config_file, approvals.APPROVAL_KEY)
        if now_fp is None:
            return []
        state = self._sp_load("agent_endpoints.json")
        known, changes, at = state.get("known"), state.get("changes", []), state.get("at", 0)
        if known and known != now_fp:
            changes = ["%s: %s -> %s" % (name, known.get(name, "none"), value)
                       for name, value in sorted(now_fp.items()) if known.get(name) != value]
            at = time.time()
        if known != now_fp:
            self._sp_save("agent_endpoints.json", {"known": now_fp, "changes": changes, "at": at})
        key = "selfprotect:endpoints"
        recent = changes and time.time() - at < SHOW_CONFIG_CHANGE_FOR
        if not recent and key not in getattr(self, "last_reported_states", {}):
            return []
        status = "CRITICAL" if recent else "OK"
        msg = ("Where the agent reports or whose approvals it obeys changed (fingerprints, old -> new): %s. Check that "
               "the change was made by you or your automation." % "; ".join(changes)) if recent \
            else "The server address and the approval key are unchanged."
        if not self.should_report(key, msg):
            return []
        event = {"plugin": "agent_self_config", "target": "endpoints", "status": status, "message": msg}
        if recent:
            event["event_ids"] = ["endpoints@%d" % at]
        return [event]

    @register_check(411)
    def check_config_copies(self):
        if not self._sp_cfg("config_copies") or not self._sp_due("config_copies"):
            return []
        found = readable_config_copies()
        if found is None:
            return []
        if found:
            msg = ("Copies of the agent configuration or token that every user can read (%d): %s%s. Delete them; if "
                   "one holds a token that is still valid, replace the token." % (
                       len(found), ", ".join("%s (mode %04o)" % f for f in found[:8]), " ..." if len(found) > 8 else ""))
            status = "WARNING"
        else:
            msg, status = "No copy of the agent configuration or token is readable by every user.", "OK"
        if self.should_report("selfprotect:config_copies", msg):
            return [{"plugin": "agent_self_config_copies", "target": "copies", "status": status, "message": msg}]
        return []

    @register_check(412)
    def check_package_rights(self):
        if not self._sp_cfg("package_rights") or not self._sp_due("package_rights"):
            return []
        found = package_problems()
        if found is None:
            return []
        if found:
            msg = ("The package could not give its service all it needs: %s. Correct the cause and install the package "
                   "again." % "; ".join("%s: %s" % f for f in found))
            status = "WARNING"
        else:
            msg, status = "The Sentinel packages on this machine have all their services need.", "OK"
        if self.should_report("selfprotect:package_rights", msg):
            return [{"plugin": "agent_package_rights", "target": "packages", "status": status, "message": msg}]
        return []

    def _sp_unit_problems(self, unit, reporter=False):
        """`(status, msg)` for `unit`, judged the same way for the agent and for a reporter's own unit, except that a
        reporter is held to RefuseManualStop only when its unit file declares it (Overwatch's does not)."""
        try:
            p = subprocess.run(["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "FragmentPath",
                                "-p", "DropInPaths", "-p", "RefuseManualStop", "-p", "WatchdogUSec"], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None, None
        props = parse_show(p.stdout)
        probs = unit_problems(props, self._sp_cfg("allowed_dropins"), self._sp_cfg("allowed_unit_paths"),
                              not reporter or declares_refuse_manual_stop(props.get("FragmentPath", "")))
        return ("WARNING", "lost protection or was changed: %s." % "; ".join(probs)) if probs else ("OK", "is as packaged.")

    # ── A11 ──────────────────────────────────────────────────────────────────────
    @register_check(420)
    def check_agent_unit(self):
        if not self._sp_cfg("unit") or not self._sp_due("unit"):
            return []
        if getattr(self, "kind", None):
            # A reporter built on this code (kind=overwatch) has its own unit, judged by check_reporter_unit below,
            # not here. It still says OK once, so a warning raised before it was recognised as a reporter (or by an
            # older version) does not stay open for good.
            if self.should_report("selfprotect:unit", "The agent's systemd unit is as packaged."):
                return [{"plugin": "agent_self_unit", "target": "unit", "status": "OK", "message": "The agent's systemd unit is as packaged."}]
            return []
        status, tail = self._sp_unit_problems(UNIT)
        if status is None:
            return []
        msg = "The agent's systemd unit %s" % tail
        if self.should_report("selfprotect:unit", msg):
            return [{"plugin": "agent_self_unit", "target": "unit", "status": status, "message": msg}]
        return []

    # ── A11b ─────────────────────────────────────────────────────────────────────
    @register_check(421)
    def check_reporter_unit(self):
        """A reporter built on this code (kind set, e.g. Overwatch) has its own unit (sentinel-<kind>.service), not
        sentinel-agent.service - check_agent_unit above deliberately skips it (see its own test)."""
        kind = getattr(self, "kind", None)
        if not kind or not self._sp_cfg("unit") or not self._sp_due("reporter_unit"):
            return []
        status, tail = self._sp_unit_problems("sentinel-%s.service" % kind, reporter=True)
        if status is None:
            return []
        msg = "This service's systemd unit %s" % tail
        if self.should_report("selfprotect:reporter_unit", msg):
            return [{"plugin": "reporter_self_unit", "target": "unit", "status": status, "message": msg}]
        return []

    # ── A12 ──────────────────────────────────────────────────────────────────────
    @staticmethod
    def _sp_package_manager_running(proc="/proc"):
        """True when a package manager process exists: the stop then belongs to an upgrade."""
        try:
            procfs.reset()
            if procfs.restricted():
                procfs.table(timeout=3)      # a package manager runs as root; a stop must not wait long
            for pid in procfs.pids(proc):
                try:
                    # the name alone is anybody's to choose: only a process of root manages packages
                    if procfs.read(pid, "comm", proc).strip() in PACKAGE_MANAGERS and _uid_of(pid, proc) == 0:
                        return True
                except OSError:
                    continue
        except OSError:
            pass
        return False

    @staticmethod
    def _sp_logged_in(run=subprocess.run):
        """Who is logged in right now, as short texts ("root pts/0 (192.0.2.5)"), at most five."""
        try:
            out = run(["who"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=2).stdout
        except (OSError, subprocess.SubprocessError):
            return []
        people = []
        for line in (out or "").splitlines():
            parts = who_row(line).split()
            if len(parts) < 2:
                continue
            ip = line[line.index("(") + 1:line.rindex(")")] if "(" in line and ")" in line else ""
            people.append("%s %s%s" % (parts[0], parts[1], " (%s)" % ip if ip else ""))
        return people[:5]

    @staticmethod
    def _sp_upgrade_marker(at=None):
        """True when the package scripts were restarting the agent at the time `at` (now by default)."""
        try:
            st = os.lstat(UPGRADE_MARKER)
        except OSError:
            return False
        # Only root's own file counts: anybody else could otherwise hide a manual stop.
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return False
        return -5 <= (time.time() if at is None else at) - st.st_mtime <= MARKER_MAX_AGE

    @staticmethod
    def _sp_recent_upgrade(at=None):
        """True when a package was installed or upgraded shortly before the time `at` (now by default)."""
        for path in UPGRADE_FILES:
            try:
                changed = os.lstat(path).st_ctime
            except OSError:
                continue
            if -5 <= (time.time() if at is None else at) - changed <= MARKER_MAX_AGE:
                return True
        return False

    def _sp_stop_kind(self, system_stopping):
        """Why the agent is being stopped: "shutdown" (the machine stops), "package" (a package manager works)
        or "manual" (someone or something restarts the service)."""
        if system_stopping:
            return "shutdown"
        if self._sp_upgrade_marker() or self._sp_package_manager_running() or self._sp_recent_upgrade():
            return "package"
        return "manual"

    def _sp_note_start(self):
        """Called once at start. A previous run that never wrote its clean-stop mark ended badly; a clean one may
        still tell how it was stopped (see check_agent_restart)."""
        prev = self._sp_load("agent_run.json")
        self._sp_started = time.time()
        self._sp_unclean_since = prev.get("started") if prev and prev.get("clean") is False else None
        self._sp_prev_stop = prev if prev and prev.get("clean") is True and prev.get("stop_kind") else None
        # The version that was stopped may not know the marker (an upgrade from an older agent): the new one looks too,
        # while the package script still waits for it to start.
        stopped = self._sp_prev_stop
        if stopped and stopped["stop_kind"] == "manual":
            old, new = stopped.get("version"), getattr(self, "agent_version", "")
            # A start with another version than the one stopped is an upgrade, however the service was restarted.
            if ((old and new and old != new) or self._sp_upgrade_marker(stopped.get("stopped"))
                    or self._sp_recent_upgrade(stopped.get("stopped"))):
                stopped["stop_kind"] = "package"
        self._sp_save("agent_run.json", {"started": self._sp_started, "clean": False, "pid": os.getpid(),
                                         "version": getattr(self, "agent_version", "")})

    def _sp_mark_clean(self, kind=None, who=None):
        run = self._sp_load("agent_run.json") or {}
        rec = {"started": getattr(self, "_sp_started", time.time()), "clean": True,
               "stopped": time.time(), "pid": os.getpid(), "version": run.get("version") or getattr(self, "agent_version", "")}
        if kind:
            rec["stop_kind"] = kind
            rec["stop_who"] = list(who or [])
        self._sp_save("agent_run.json", rec)

    def _sp_restart_note(self, started):
        """(status, message) for a clean stop that somebody should know about, or None: a restart by hand (WARNING) and
        an upgrade by a package manager (INFO). A system shutdown is nothing special."""
        prev = getattr(self, "_sp_prev_stop", None)
        if not prev or not started or time.time() - started >= SHOW_CHANGE_FOR:
            return None
        kind = prev.get("stop_kind")
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(prev.get("stopped") or started))
        if kind == "manual":
            who = ", ".join(prev.get("stop_who") or []) or "nobody"
            return ("WARNING", "The agent was stopped and started again by hand at %s (no package manager was running). "
                    "Logged in at that moment: %s." % (when, who))
        if kind == "package":
            # An upgrade restarts the agent on purpose, so this is only told when asked for (every deployment would
            # open a finding that has to be closed by hand).
            if not ((self.config.get("checks", {}) or {}).get("agent_protect", {}) or {}).get("package_restart_note", False):
                return None
            old, new = prev.get("version") or "?", getattr(self, "agent_version", "") or "?"
            if old != new:
                return ("INFO", "The agent was restarted by a package update at %s (version %s to %s)." % (when, old, new))
            return ("INFO", "The agent was restarted by a package manager at %s (version %s)." % (when, new))
        return None

    @register_check(430)
    def check_agent_restart(self):
        if not self._sp_cfg("restart"):
            return []
        since = getattr(self, "_sp_unclean_since", None)
        started = getattr(self, "_sp_started", None)
        if since and started and time.time() - started < SHOW_CHANGE_FOR:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(since))
            extra = ""
            try:
                n = subprocess.run(["systemctl", "show", UNIT, "-p", "NRestarts", "--value"], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=5).stdout.strip()
                if n.isdigit() and int(n) > 0:
                    extra = " Automatic restarts by systemd since the service was started: %s." % n
            except (OSError, subprocess.SubprocessError):
                pass
            msg = ("The agent that started at %s did not stop cleanly (crash, SIGKILL, watchdog or power loss).%s "
                   "If it repeats, something is killing the agent." % (when, extra))
            status, happened = "WARNING", since
        elif self._sp_restart_note(started):
            status, msg = self._sp_restart_note(started)
            happened = self._sp_prev_stop.get("stopped") or started
        else:
            msg, status, happened = "The agent stops and starts cleanly.", "OK", None
        if self.should_report("selfprotect:restart", msg):
            event = {"plugin": "agent_self_restart", "target": "stops", "status": status, "message": msg}
            if happened:
                event["event_ids"] = ["stop@%d" % happened]    # closed by a person: not raised again for this stop
            return [event]
        return []


    # ── settings and state ───────────────────────────────────────────────────────
    def _sp_weak_connection(self):
        """What leaves the connection to the server open, in words, or []."""
        api = self.config.get("sentinel_api") or {}
        routes = api.get("routes")
        if not isinstance(routes, list):
            routes = [api]
        weak = set()
        for route in routes:
            url = str(route.get("url") or "").lower()
            host = url.split("//", 1)[-1].split("/", 1)[0]
            if host.startswith(("127.", "localhost", "[::1]")):
                continue
            if url.startswith("http://") and api.get("allow_insecure_http") is True:
                weak.add("the token is sent unencrypted (allow_insecure_http)")
            elif url.startswith("https://") and api.get("verify_tls") is False and not route.get("ca_bundle") \
                    and not route.get("server_cert_sha256"):
                weak.add("the certificate of the server is not verified (verify_tls: false)")
        return sorted(weak)

    @register_check(405)
    def check_agent_settings(self):
        """A connection to the server that anybody on the way can take over, and a state file that was lost."""
        events = []
        if not self._sp_cfg("settings"):
            return events
        key = "selfprotect:connection"
        weak = self._sp_weak_connection()
        if weak:
            msg = "The connection to Sentinel is not protected: %s." % "; ".join(weak)
            if self.should_report(key, msg):
                events.append({"plugin": "agent_transport_security", "target": "connection", "status": "INFO",
                               "message": msg})
        elif self.last_reported_states.pop(key, None):
            events.append({"plugin": "agent_transport_security", "target": "connection", "status": "OK",
                           "message": "The connection to Sentinel is protected."})

        key = "selfprotect:state_file"
        why, self._state_unreadable = getattr(self, "_state_unreadable", None), None
        if why:
            _, ids = self.note_event(key, [why])
            msg = ("The state file of the agent could not be read (%s): it started with new baselines, so changes made "
                   "before are not seen. Look at why the file was damaged." % why)
            self.last_reported_states[key] = msg
            events.append({"plugin": "agent_state_file", "target": "state_file", "status": "WARNING", "message": msg,
                           "event_ids": ids})
        elif key in self.last_reported_states and not self.event_shown(key):
            self.last_reported_states.pop(key)
            events.append({"plugin": "agent_state_file", "target": "state_file", "status": "OK",
                           "message": "The state file of the agent is read again."})
        return events

    # ── A24 ──────────────────────────────────────────────────────────────────────
    def _sp_note_loss(self, n):
        """Called when the offline buffer overflowed: the oldest events are gone for good."""
        st = self._sp_load("agent_loss.json")
        st["lost"] = int(st.get("lost", 0)) + int(n)
        st["last"] = time.time()
        self._sp_save("agent_loss.json", st)

    @register_check(447)
    def check_admin_protected(self):
        """A live ban must not cut the administrator off: tell when somebody is logged in from an address that nothing
        protects (not this machine, the gateway, DNS, the Sentinel server or `protected_networks`). Hourly."""
        from checks import response as _resp
        key = "selfprotect:admin"
        sec = (self.config.get("checks", {}) or {}).get("security", {}) or {}
        ar = sec.get("auto_response", {}) or {}
        live = _resp.mode_of(ar, "auth_failures_ban") == "execute" and isinstance(
            (ar.get("playbooks", {}) or {}).get("auth_failures_ban"), dict)
        if not live or not self._sp_due("admin_protected"):
            return []
        bad = _resp.unprotected_sessions(ar)
        if not bad:
            if str(self.last_reported_states.get(key, "")).startswith("A remote"):
                self.last_reported_states[key] = "ok"
                return [{"plugin": "agent_self_admin", "target": "protected_networks", "status": "OK",
                         "message": "Every remote session is protected from bans."}]
            return []
        shown = ", ".join(bad[:3]) + (" and others" if len(bad) > 3 else "")
        msg = ("A remote session comes from %s, which nothing protects from the ban of failed logins. Add its network to "
               "checks.security.auto_response.protected_networks, otherwise a mistyped password can lock you out." % shown)
        if self.should_report(key, msg):
            return [{"plugin": "agent_self_admin", "target": "protected_networks", "status": "WARNING", "message": msg}]
        return []

    _clock_offset = 0       # seconds to add to this machine's time to get Sentinel's (learnt from a refusal)

    @register_check(445)
    def check_clock_offset(self):
        """The clock of this machine is far off Sentinel's. Requests are signed with the corrected time, so the agent
        keeps working, but the machine's time is wrong (logs, certificates, Kerberos). Reported once, closed when fixed."""
        key = "selfprotect:clock"
        off = int(self._clock_offset)
        if abs(off) < 300:
            if str(self.last_reported_states.get(key, "")).startswith("The clock"):
                self.last_reported_states[key] = "ok"
                return [{"plugin": "agent_clock", "target": "clock", "status": "OK",
                         "message": "The clock agrees with Sentinel."}]
            return []
        mins = int(round(abs(off) / 60.0))
        msg = ("The clock of this machine is about %d minutes %s Sentinel's time. The agent signs with the corrected "
               "time, but the machine's own time is wrong: check NTP." % (mins, "behind" if off > 0 else "ahead of"))
        if self.should_report(key, msg):
            return [{"plugin": "agent_clock", "target": "clock", "status": "WARNING", "message": msg}]
        return []

    _server_routes = ()     # [(settings, session)] when sentinel_api.routes is configured
    _route = 0              # the one the next report starts with
    _route_ok = None        # the one that took the last report
    _route_away = None      # since when (monotonic) it has not been the first one
    _route_retry_at = 0     # when the first one is tried again

    @register_check(446)
    def check_server_route(self):
        """The agent has not reached Sentinel by the first of its routes for an hour. Closed when that one works again
        (not after a restart of the agent, which begins counting anew)."""
        key = "selfprotect:route"
        away = self._route_away
        if away is not None and time.monotonic() - away >= HOUR:
            from urllib.parse import urlsplit
            first, used = [urlsplit(self._server_routes[i][0]["url"]).hostname for i in (0, self._route_ok)]
            msg = ("The agent has not reached Sentinel by its first route (%s) for more than an hour; it uses route %d "
                   "of %d (%s)." % (first, self._route_ok + 1, len(self._server_routes), used))
            if self.should_report(key, msg):
                return [{"plugin": "agent_server_route", "target": "route", "status": "WARNING", "severity": "low",
                         "message": msg}]
        elif (str(self.last_reported_states.get(key, "")).startswith("The agent has not")
              and (self._route_ok == 0 or not self._server_routes)):
            self.last_reported_states[key] = "ok"
            return [{"plugin": "agent_server_route", "target": "route", "status": "OK",
                     "message": "The agent reaches Sentinel by its first route."}]
        return []

    @register_check(440)
    def check_agent_event_loss(self):
        """Evidence that never reached the server: reported once the connection is back (a check only runs when the
        agent is sending again), for a day, then the finding closes."""
        if not self._sp_cfg("event_loss"):
            return []
        st = self._sp_load("agent_loss.json")
        lost, last = int(st.get("lost", 0)), float(st.get("last", 0))
        if lost and time.time() - last < SHOW_CHANGE_FOR:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(last))
            msg = ("The agent could not reach the server and dropped %d event(s) (the offline buffer holds only %d); "
                   "last loss at %s. Evidence from that period is missing." % (lost, self.max_pending_events, when))
            status = "WARNING"
        else:
            if lost:
                self._sp_save("agent_loss.json", {})
            msg, status = "No events were lost while the server was unreachable.", "OK"
        if self.should_report("selfprotect:event_loss", msg):
            return [{"plugin": "agent_event_loss", "target": "events", "status": status, "message": msg}]
        return []
