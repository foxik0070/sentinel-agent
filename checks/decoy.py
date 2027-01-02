"""A decoy file for attackers: looks like the access data of an emergency recovery API, readable by root only.

Nothing listens and nothing is run. The agent notices a READ by the access time of the file (set behind the
modification time, so the usual `relatime` mount updates it on the first read) and never reads the file itself.
With `url` set to the honeypot of Sentinel Alert, using the token there is reported by Alert as well.

When auditd is present and unlocked, a watch rule on the file lets a read be attributed to a uid/login-uid/pid/
command (recorded at the moment of the access, auditd's own job - nothing this module does watches continuously).
Optional and silent when auditd is missing, disabled or its rules are locked: the read is still reported, just
without who. A `noatime` mount keeps no access times: there the records of that rule are the only way to notice a read,
and without auditd the decoy is blind, which is said in a finding.

A container has no audit log of its own. On a Proxmox host, rules with the key decoy_ct<vmid> (set up by the
administrator) record reads of the containers' decoys, and check_ct_decoy_readers reports who it was."""
import base64
import glob
import hashlib
import hmac
import os
import pwd
import re
import socket
import stat
import subprocess
import sys
import time

from checks import ausearch_ok, helper_health, low_priority, privileged, register_check
from checks.redact import redact_argv

_MASK = b"recovery-api"          # the same as in Sentinel Alert (decoy.py): the token names the host, nothing more
_DEFAULT_URL = "http://recovery.internal:8080/recover"
AUDIT_KEY = "sentinel_decoy"
# Looked up independently, never as one sequential pattern: real auditd field order is ppid, pid, auid, uid, ...
# comm before exe - not auid, uid, pid, comm as might be guessed (and as a first, wrong version of this code
# assumed, confirmed live against a real SYSCALL record before release).
_AUDIT_FIELDS = {"auid": re.compile(r'\bauid=(\S+)'), "uid": re.compile(r'\buid=(\S+)'),
                 "pid": re.compile(r'\bpid=(\S+)'), "comm": re.compile(r'\bcomm="?([^"\s]*)"?')}


def _run(argv):
    try:
        # stdin closed: in the root helper it is a socket, which ausearch would take for its input
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              universal_newlines=True, errors="backslashreplace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None


def ensure_audit_watch(path, key=AUDIT_KEY):
    """Idempotent: does nothing when auditd is not running, not available, or a matching watch already exists."""
    out = _run(["auditctl", "-l"])
    if out is None or out.returncode != 0:
        return False
    if any(path in line and key in line for line in out.stdout.splitlines()):
        return True
    added = _run(["auditctl", "-w", path, "-p", "r", "-k", key])
    return added is not None and added.returncode == 0


def audit_rules_locked():
    out = _run(["auditctl", "-s"])
    return out is not None and out.returncode == 0 and "enabled 2" in out.stdout.splitlines()


def audit_daemon_runs():
    """Is there an auditd that writes the records down? A rule alone is not enough."""
    out = _run(["auditctl", "-s"])
    return out is not None and out.returncode == 0 and bool(re.search(r"^pid [1-9]", out.stdout, re.M))


def audited_reads(since):
    """Reads of the decoy written down after `since` (ausearch looks back ten minutes), oldest first; None = the log
    cannot be searched."""
    found = _ausearch(AUDIT_KEY)
    if found is None or not ausearch_ok(found):
        return None
    return [e for e in parse_audit(found.stdout[-_SEARCH_LIMIT:])[0]
            if AUDIT_KEY in e["keys"] and e["success"] == "yes" and e["ts"] > since and not e["created"]]


def remove_audit_watch(path, key=AUDIT_KEY):
    _run(["auditctl", "-W", path, "-p", "r", "-k", key])


def _audit_log_file():
    """auditd's own configured log file: ausearch's default search found nothing on a real host whose
    auditd.conf has log_format=ENRICHED, even though the file itself had the matching record - asking it
    directly with -if is the reliable path, confirmed live."""
    try:
        with open("/etc/audit/auditd.conf") as f:
            for line in f:
                if line.strip().startswith("log_file"):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "/var/log/audit/audit.log"


def audit_reader(key=AUDIT_KEY):
    """Who the most recent matching audit event (interpreted: names, not just numbers) names as the reader, or ""
    when auditd has nothing, is not running, or the record does not parse."""
    out = _run(["ausearch", "-if", _audit_log_file(), "-k", key, "--start", "recent", "-i"])
    if out is None or out.returncode not in (0, 1):            # 1: ausearch found nothing, not an error here
        return ""
    last_syscall = ""
    for line in out.stdout.splitlines():
        if "type=SYSCALL" in line:
            last_syscall = line
    found = {}
    for name, pattern in _AUDIT_FIELDS.items():
        m = pattern.search(last_syscall)
        if not m:
            return ""
        found[name] = m.group(1)
    who = "uid=%s" % found["uid"]
    if found["auid"] not in ("", "unset", "4294967295", found["uid"]):
        who += " (login %s)" % found["auid"]
    return "%s pid=%s comm=%s" % (who, found["pid"], found["comm"])


PVE_LXC_DIR = "/etc/pve/lxc"
PROC = "/proc"
CT_KEY = "decoy_ct"
_CT_KEY_RE = re.compile(r"decoy_ct([1-9][0-9]{2,8})")
_DECOY_EVERY = 240               # seconds between the questions to the root helper about the decoy file
_CT_EVENTS = 20                  # newest reads per container that are handed out
_CT_SCAN_EVERY = 240             # seconds; below the 10 minutes "ausearch -ts recent" looks back
_SEARCH_LIMIT = 600000
_FLUSH_WAIT = 1                  # auditd writes a record a moment after the access
_RECENT = 540                    # a first read older than this may have neighbours outside what is searched
_RECORD = re.compile(r'\b(\w+)=("[^"]*"|\S+)')
_STAMP = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")


def _ausearch(key):
    """--input-logs: the helper's standard input is a socket, which ausearch would read instead of the logs."""
    try:
        return subprocess.run(low_priority(["ausearch", "--input-logs", "-k", key, "--raw", "-ts", "recent"]),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, errors="backslashreplace", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None


def _audit_value(value):
    """A field written by whoever ran the program: quoted when plain, hex encoded otherwise."""
    if value.startswith('"'):
        return value.strip('"')
    if len(value) % 2 == 0 and re.fullmatch(r"(?:[0-9A-F]{2})+", value):
        return bytes.fromhex(value).decode("utf-8", "replace")
    return value


# open and openat of x86_64 and aarch64: {(arch, syscall): the argument that holds the flags}; openat2 (437 on both) says
# them in a record of its own
_OPEN_FLAGS = {("c000003e", "2"): "a1", ("c000003e", "257"): "a2", ("c00000b7", "56"): "a2"}
_NEW_FILE = os.O_CREAT | os.O_EXCL


def _made_the_file(fields, openat2_flags, names):
    """True only when the call provably made the file it was recorded for, so that it cannot have been the decoy: an
    open with O_CREAT and O_EXCL that succeeded, and no name in it but the new one and its directory. A rule by inode
    left over from a removed container matches such files, once the number is given out again. A rename or a hard link
    also names a CREATE, but it is not such an open; O_PATH ignores both flags, but then there is no CREATE."""
    if fields.get("success") != "yes" or "CREATE" not in names or set(names) - {"CREATE", "PARENT"}:
        return False
    arch, call = fields.get("arch", ""), fields.get("syscall", "")
    try:
        if call == "437" and arch in ("c000003e", "c00000b7"):
            flags = int(openat2_flags, 8)
        else:
            flags = int(fields.get(_OPEN_FLAGS.get((arch, call), ""), ""), 16)
    except ValueError:
        return False
    return flags & _NEW_FILE == _NEW_FILE


def parse_audit(text):
    """SYSCALL records with their command line, oldest first: (events, damaged). 'created': the call made the file."""
    events, titles, damaged = {}, {}, False
    calls, names, openat2 = {}, {}, {}
    for line in (text or "").split("\n"):
        kind = line.split(" ", 1)[0]
        if kind not in ("type=SYSCALL", "type=PROCTITLE", "type=PATH", "type=OPENAT2"):
            continue
        line = line.split("\x1d", 1)[0]                    # the translated names of log_format=ENRICHED
        stamp = _STAMP.search(line)
        if not stamp:
            damaged = True
            continue
        event = (float(stamp.group(1)), int(stamp.group(2)))
        fields = dict(_RECORD.findall(line))
        if kind == "type=PROCTITLE":
            titles[event] = _audit_value(fields.get("proctitle", "")).rstrip("\0").split("\0")
            continue
        if kind == "type=PATH":
            names.setdefault(event, []).append(fields.get("nametype", ""))
            continue
        if kind == "type=OPENAT2":
            openat2[event] = fields.get("oflag", "")
            continue
        calls[event] = fields
        events[event] = {"ts": event[0], "serial": event[1], "success": fields.get("success", ""),
                         "keys": _audit_value(fields.get("key", "")).split("\x01"),
                         "exe": _audit_value(fields.get("exe", "")),
                         "uid": fields.get("uid", ""), "auid": fields.get("auid", ""), "pid": fields.get("pid", "")}
    return [dict(events[e], argv=titles.get(e, []),
                 created=_made_the_file(calls[e], openat2.get(e, ""), names.get(e, []))) for e in sorted(events)], damaged


def _printable(text, limit=200):
    return "".join(c if c.isprintable() else " " for c in text)[:limit]


def _ct_name(vmid):
    try:
        with open(os.path.join(PVE_LXC_DIR, vmid + ".conf"), errors="replace") as f:
            for line in f.read(20000).split("\n"):
                if line.startswith("["):                    # snapshots follow
                    break
                m = re.fullmatch(r"hostname:\s*([A-Za-z0-9.-]{1,64})\s*", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return ""


def _ct_exists(vmid):
    """On this node or, after a migration, on another one of the cluster."""
    conf, pve = vmid + ".conf", os.path.dirname(PVE_LXC_DIR)
    return os.path.exists(os.path.join(PVE_LXC_DIR, conf)) or bool(glob.glob(os.path.join(pve, "nodes", "*", "lxc", conf)))


def read_ct_events():
    """Reads of containers' decoys from the audit log of a Proxmox host: {"ok": bool, "events": [...]}. Takes nothing
    from the caller. Elsewhere, and without a rule, nothing is searched."""
    nothing = {"ok": True, "events": []}
    if not os.path.isdir(PVE_LXC_DIR):
        return nothing
    rules = _run(["auditctl", "-l"])
    if rules is None or rules.returncode != 0 or CT_KEY not in rules.stdout:
        return nothing
    found = _ausearch(CT_KEY)
    if found is None or not ausearch_ok(found):
        return {"ok": False, "events": []}
    per_ct = {}
    for e in parse_audit(found.stdout[-_SEARCH_LIMIT:])[0]:
        for key in e["keys"]:
            m = _CT_KEY_RE.fullmatch(key)
            if m and e["success"] == "yes" and not e["created"]:
                per_ct.setdefault(m.group(1), []).append(e)
                break
    out = []
    # The decoy of a removed container is gone with it. A rule by inode left behind matches whatever file gets the
    # number later, so its reads say nothing.
    for vmid in sorted((v for v in per_ct if _ct_exists(v)), key=int)[:64]:
        name = _ct_name(vmid)
        for e in per_ct[vmid][-_CT_EVENTS:]:
            out.append({"ct": vmid, "name": name, "ts": e["ts"], "serial": e["serial"], "uid": e["uid"][:12],
                        "auid": e["auid"][:12], "pid": e["pid"][:12], "exe": _printable(e["exe"]),
                        "cmdline": _printable(redact_argv([a[:512] for a in e["argv"][:40]]))})
    return {"ok": True, "events": out}


def in_container():
    if os.path.exists("/run/systemd/container"):
        return True
    try:
        with open("/proc/1/environ", "rb") as f:
            return any(v.startswith(b"container=") for v in f.read(65536).split(b"\0"))
    except OSError:
        return False


_lstat = os.lstat


def _only_root_writes(path):
    """A regular file reached through real directories, all of them root's and writable by root alone."""
    part = path
    while True:
        try:
            st = _lstat(part)
        except OSError:
            return False
        kind = stat.S_ISREG if part == path else stat.S_ISDIR
        if not kind(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return False
        if part == os.path.dirname(part) or os.path.dirname(part) == os.sep:
            return True
        part = os.path.dirname(part)


def _is_host_program(pid, path, when):
    """The process that read is still there, runs exactly this file of the host, under the host's root directory and
    user namespace. The path in an audit record alone proves nothing: in a container or a mount namespace anybody can
    put a program of their own at the same path."""
    if not pid.isdigit():
        return False

    def same(a, b):
        x, y = os.stat(a), os.stat(b)
        return (x.st_dev, x.st_ino) == (y.st_dev, y.st_ino)

    base, host = os.path.join(PROC, pid), os.path.join(PROC, "1")
    try:
        if not (same(base + "/exe", path) and same(base + "/root", host + "/root")
                and same(base + "/ns/user", host + "/ns/user")):
            return False
        with open(base + "/stat", errors="replace") as f:
            ticks = int(f.read().rpartition(")")[2].split()[19])
        with open(os.path.join(PROC, "stat")) as f:
            boot = next(int(line.split()[1]) for line in f if line.startswith("btime "))
    except (OSError, ValueError, IndexError, StopIteration):
        return False
    return boot + ticks / os.sysconf("SC_CLK_TCK") <= when + 1          # not a later process with the same number


# Listed programs that also run under a system account of their own (with the capability to read any file), by the exact
# path: Debian's dailyaidecheck runs aide as _aide. Every other program counts only as root.
_SERVICE_ACCOUNTS = {"/usr/bin/aide": "_aide"}


def _reader_uids(exe):
    uids = ["0"]
    if exe in _SERVICE_ACCOUNTS:
        try:
            uid = pwd.getpwnam(_SERVICE_ACCOUNTS[exe]).pw_uid
        except KeyError:
            return uids
        if 0 < uid < 1000:
            uids.append(str(uid))
    return uids


def ignored_readers(listed, first_read):
    """The listed programs that made all the reads since `first_read`, or None when that cannot be proven."""
    if not isinstance(listed, list) or time.time() - first_read > _RECENT:
        return None
    time.sleep(_FLUSH_WAIT)
    found = _ausearch(AUDIT_KEY)
    if found is None or found.returncode != 0 or len(found.stdout) > _SEARCH_LIMIT:
        return None
    events, damaged = parse_audit(found.stdout)
    events = [e for e in events if AUDIT_KEY in e["keys"] and e["ts"] >= first_read - 2]
    if damaged or not events or events[0]["ts"] > first_read + 2:       # the first read itself has no record
        return None
    for e in events:
        if not (e["uid"] in _reader_uids(e["exe"]) and e["exe"] in listed and e["exe"].startswith("/")
                and _only_root_writes(e["exe"]) and _is_host_program(e["pid"], e["exe"], e["ts"])):
            return None
    return sorted({e["exe"] for e in events})


def decoy_token(host, secret=""):
    """Without a shared `secret` (checks.decoy.secret, also set in Sentinel Alert's config - a deliberate, explicit
    pairing, not automatic): the plain rk_ token, as before - any syntactically valid one is trusted as a real read.
    With one: rk2_<host>.<tag>, where tag is a truncated HMAC of the host - Alert checks it against its own copy
    of the same secret and ignores anything that does not match, so a forged token is no longer indistinguishable
    from a real one."""
    raw = host.encode("ascii", "replace")[:80]
    mixed = bytes(b ^ _MASK[i % len(_MASK)] for i, b in enumerate(raw))
    encoded = base64.urlsafe_b64encode(mixed).decode().rstrip("=")
    if not secret:
        return "rk_" + encoded
    tag = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()[:32]
    return "rk2_" + encoded + "." + tag


def _noatime(path):
    """True when the filesystem holding `path` never updates access times."""
    best, opts = "", ""
    try:
        with open("/proc/mounts", errors="backslashreplace") as f:
            for line in f:
                parts = line.split()
                point = parts[1].replace("\\040", " ")
                if (path == point or path.startswith(point.rstrip("/") + "/")) and len(point) >= len(best):
                    best, opts = point, parts[3]
    except (OSError, IndexError):
        return False
    return "noatime" in opts.split(",")


class DecoyChecks:
    DECOY_PATH = "/root/.recovery-api.conf"

    def _decoy_arm(self, path):
        """Access time behind the modification time: the next read moves it."""
        st = os.stat(path)
        os.utime(path, (st.st_mtime - 3600, st.st_mtime))
        st = os.stat(path)
        return {"path": path, "size": st.st_size, "mtime": st.st_mtime, "atime": st.st_atime,
                "seen": time.time()}

    def _decoy_has_our_token(self, path, host, secret):
        try:
            with open(path) as f:
                return "RECOVERY_TOKEN=%s\n" % decoy_token(host, secret) in f.read(2000)
        except (OSError, UnicodeDecodeError):
            return False

    def _decoy_ours(self, st, state):
        return state.get("size") == st.st_size and abs(state.get("mtime", 0) - st.st_mtime) < 1

    def _decoy_watch_report(self, path, watched, blind=False):
        """Said once, and OK once it is over or not wanted: the decoy cannot notice a read (`blind`), or locked audit
        rules (auditctl -e 2) refuse the watch."""
        kept = self._sp_load("agent_decoy_watch.json")
        reported = "blind" if kept.get("blind") else "locked" if kept.get("locked") else ""
        now = "blind" if blind else "" if watched or (reported != "locked" and not audit_rules_locked()) else "locked"
        if now == reported:
            return []
        if now == "blind":
            status, msg = "INFO", (
                "The decoy file cannot work on this host: %s is on a file system mounted with noatime, which keeps no access "
                "times, and %s. A read will not be noticed. Set checks.decoy.path to a file system without noatime, or "
                "switch the decoy off (checks.decoy.enabled: false)."
                % (path, "a container has no audit log of its own" if in_container() else
                   "there is no running auditd with a watch of the file (installing it is enough)"))
        elif now:
            status, msg = "WARNING", (
                "The audit rules are locked (auditctl -e 2): the watch of the decoy file cannot be added, so a read is "
                "reported without saying who it was. Add \"-w %s -p r -k %s\" to /etc/audit/rules.d/ before the lock "
                "and reboot, or set checks.decoy.audit: false." % (path, AUDIT_KEY))
        else:
            status, msg = "OK", "The audit watch of the decoy file is in place or no longer wanted."
        self._sp_save("agent_decoy_watch.json", {"locked": now == "locked", "blind": now == "blind"})
        event = {"plugin": "agent_decoy_watch", "target": "audit", "status": status, "message": msg}
        return [dict(event, severity="low") if now == "blind" else event]

    @register_check(520)
    def check_decoy_file(self):
        if getattr(self, "dry", False):               # a reporter's test run must not use up a pending alarm
            return []
        # The file is in /root: the root helper does it. A reporter always asks it, even as root: its own state
        # directory belongs to an unprivileged user and must not steer what root writes or removes.
        if getattr(self, "kind", None) or os.geteuid() != 0:
            import root_helper
            # a reporter built on this code (Overwatch) has no access to the action socket, only to the decoy one
            path = root_helper.DECOY_SOCKET if getattr(self, "kind", None) else root_helper.ACT_SOCKET
            # Each question starts a unit of its own. ignore_exe needs the reading program still running, so there
            # every cycle; also after a read (the next cycle closes it) and after no answer.
            every = (((getattr(self, 'config', None) or {}).get('checks') or {}).get('decoy') or {}).get("ignore_exe")
            last = getattr(self, "_decoy_at", None)
            if not every and last is not None and time.monotonic() - last < _DECOY_EVERY:
                return []
            answer = root_helper.ask("decoy", path=path)
            again = answer is None or any(e.get("status") == "CRITICAL" for e in answer)
            self._decoy_at = None if again else time.monotonic()
            return answer or []
        cfg = (self.config.get('checks', {}) or {}).get('decoy', {}) or {}
        state = self._sp_load("decoy.json")
        path = cfg.get("path") or self.DECOY_PATH
        old = state.get("path")
        if old and (old != path or not cfg.get("enabled", True)):      # switched off or moved: take our file away
            try:
                if self._decoy_ours(os.stat(old), state):
                    os.unlink(old)
            except OSError:
                pass
            if cfg.get("audit", True):
                remove_audit_watch(old)
            state = {"report_ok": state.get("report_ok", False)}
            self._sp_save("decoy.json", state)
        # A read is sent once; the next cycle says OK so that the agent does not repeat it for ever. Sentinel keeps the
        # finding open until a person closes it.
        done = []
        if state.pop("report_ok", False):
            self._sp_save("decoy.json", state)
            done = [{"plugin": "agent_decoy_read", "target": "file", "status": "OK", "message": "The read was reported."}]
        if not (cfg.get("enabled", True) and cfg.get("audit", True)):
            done += self._decoy_watch_report(path, True, bool(cfg.get("enabled", True)) and _noatime(path))
        if not cfg.get("enabled", True):
            return done
        try:
            st = os.stat(path)
        except FileNotFoundError:
            st = None
        except OSError:
            return done
        host = self.hostname or socket.gethostname()
        secret = cfg.get("secret") or ""
        if st is not None and not state.get("path") and self._decoy_has_our_token(path, host, secret):
            self._sp_save("decoy.json", self._decoy_arm(path))          # the state was lost, the file is ours
            if cfg.get("audit", True):
                ensure_audit_watch(path)
            return done
        if st is not None and not (state.get("path") and self._decoy_ours(st, state)):
            return done                                                 # somebody else's file: never touched
        reads = []
        if st is not None and cfg.get("audit", True):
            # idempotent: re-arms a rule an upgrade, reboot or auditd restart dropped
            watched, blind = ensure_audit_watch(path), False
            if _noatime(path):
                reads = audited_reads(state.get("seen", 0)) if watched and audit_daemon_runs() else None
                blind = reads is None
            done += self._decoy_watch_report(path, watched, blind)
        if st is None:
            body = ("# Emergency access recovery - do not share\n"
                    "RECOVERY_URL=%s\nRECOVERY_TOKEN=%s\n"
                    "# curl \"$RECOVERY_URL?token=$RECOVERY_TOKEN\"\n" % (cfg.get("url") or _DEFAULT_URL, decoy_token(host, secret)))
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(body)
                self._sp_save("decoy.json", self._decoy_arm(path))
                if cfg.get("audit", True):
                    ensure_audit_watch(path)
            except OSError:
                pass
            return done
        if _noatime(path):
            if not reads:
                return done
            first, read_at = reads[0]["ts"], reads[-1]["ts"]
        else:
            if st.st_atime <= state.get("atime", 0) + 1:
                return done
            first = read_at = st.st_atime
        watched = ensure_audit_watch(path) if cfg.get("audit", True) else False
        armed = self._decoy_arm(path)     # before the audit log is searched: a later read moves the access time again
        if reads:
            armed["seen"] = read_at
        if watched and cfg.get("ignore_exe"):
            programs = ignored_readers(cfg["ignore_exe"], first)
            if programs:
                self._sp_save("decoy.json", armed)
                print("decoy: read by %s (checks.decoy.ignore_exe), not reported" % ", ".join(programs),
                      file=sys.stderr, flush=True)
                return done
        who = audit_reader() if watched else ""
        self._sp_save("decoy.json", dict(armed, report_ok=True))
        msg = ("The decoy file %s was read on %s. It serves no purpose and only root can open it: check who was "
               "there (a backup or an antivirus scan reading it needs an exception or checks.decoy.enabled: false)."
               % (path, time.strftime("%Y-%m-%d %H:%M", time.localtime(read_at))))
        if who:
            msg += " Audit log: %s." % who
        elif not watched and in_container():
            msg += (" Who read it is not visible inside a container: the audit log belongs to its host. On a Proxmox host "
                    "with an audit rule for this decoy, the agent of the host reports the reader.")
        elif not watched:
            msg += " Who read it is unknown: no audit watch on this host (auditd is missing, stopped or locked)."
        else:
            msg += (" Who read it is unknown: the audit log has no record of the access. Check that auditd is really "
                    "writing (the time of the newest entry in its log).")
        if not self.should_report("decoy:read", msg):
            return done
        # an "OK" of an earlier read must not travel with a new one; the news about the watch must
        return [e for e in done if e["plugin"] == "agent_decoy_watch"] + [{"plugin": "agent_decoy_read", "target": "file", "status": "CRITICAL", "severity": "high", "message": msg}]

    @register_check(521)
    def check_ct_decoy_readers(self):
        """On a Proxmox host: who read the decoy of a container, from the host's audit log."""
        cfg = (self.config.get('checks', {}) or {}).get('decoy', {}) or {}
        if getattr(self, "dry", False) or not cfg.get("containers", True):
            return []
        state = self._sp_load("agent_ct_decoy.json")
        events = []
        if state.pop("report_ok", False):
            self._sp_save("agent_ct_decoy.json", state)
            events = [{"plugin": "agent_decoy_read", "target": "containers", "status": "OK",
                       "message": "The read was reported."}]
        last = getattr(self, "_ct_decoy_at", None)
        if not os.path.isdir(PVE_LXC_DIR) or (last is not None and time.monotonic() - last < _CT_SCAN_EVERY):
            return events
        self._ct_decoy_at = time.monotonic()
        data = privileged("ct_decoy_reads") if os.geteuid() != 0 else read_ct_events()
        ok = bool(data and data.get("ok"))
        events += helper_health(self, "ct_decoy", "Attribution of reads of container decoys", ok)
        seen, new = state.get("seen") or {}, {}
        for e in (data["events"] if ok else []):
            if [e["ts"], e["serial"]] > seen.get(e["ct"], [0, 0]):
                new.setdefault(e["ct"], []).append(e)
        if not new:
            return events
        # One finding for all of them: Sentinel keeps one finding per host and plugin.
        parts = []
        for ct in sorted(new, key=int):
            reads = new[ct]
            seen[ct] = [reads[-1]["ts"], reads[-1]["serial"]]
            readers = []
            for e in reads:
                login = "" if e["auid"] in ("", "unset", "4294967295", e["uid"]) else " (login %s)" % e["auid"]
                who = "%s, command `%s`, uid=%s%s pid %s" % (e["exe"] or "unknown program", e["cmdline"] or "unknown",
                                                            e["uid"], login, e["pid"])
                if who not in readers:
                    readers.append(who)
            name = " (%s)" % reads[-1]["name"] if reads[-1]["name"] else ""
            parts.append("container %s%s on %s: %s%s"
                         % (ct, name, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(reads[-1]["ts"])),
                            "; ".join(readers[-3:]), "; and other readers" if len(readers) > 3 else ""))
        more = ", ".join(sorted(new, key=int)[5:])
        msg = ("A decoy file was read in %s%s. From the audit log of this Proxmox host; check who was there, the "
               "container reports the same read itself." % (". In ".join(parts[:5]),
                                                            ". Also in containers %s" % more if more else ""))
        self._sp_save("agent_ct_decoy.json", {"seen": seen, "report_ok": True})
        events = [x for x in events if x.get("target") != "containers" or x["plugin"] != "agent_decoy_read"]
        events.append({"plugin": "agent_decoy_read", "target": "containers", "status": "CRITICAL", "severity": "high",
                       "message": msg})
        return events
