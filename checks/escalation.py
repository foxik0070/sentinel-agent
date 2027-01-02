"""Accounts that try to break the rules: the `escalation:*` triggers of the compromised_account playbook.

Who did it is taken only from what the kernel vouches for - the uid of a process, the trusted fields journald adds to a
message (_EXE, _UID, _AUDIT_LOGINUID), the owner of a file, the audit uid in an auditd record - never from the text of
a log line, which anybody can write with `logger`. A crontab is not here: it is allowed.

The scan looks one hour back and keeps no state, so the root helper can repeat it before it locks anybody: an account
the helper does not find itself is not locked, whatever the agent asks.
"""
import grp
import json
import os
import pwd
import re
import stat
import subprocess
import threading
import time

from checks import HelperUnavailable, helper_health, low_priority, privileged, register_check

WINDOW = 3600
HEAVY_EVERY = 600
FIND_TIMEOUT = 90                 # with the rest of a scan it stays under the helper's RuntimeMaxSec (180 s)
MAX_CMDLINE = 4096
SCAN_BUDGET = 150                 # seconds for a whole scan, sources and `sudo -l` together
RIGHTS_RESERVE = 30               # seconds of the budget kept for asking sudo after the SUID step
MAX_SUID = 5000                   # files looked at in one scan; more is reported, not silently dropped
SUBUID = "/etc/subuid"
PREFIX = "escalation:"
# The server keeps one finding per plugin and host, so there is one, naming everything found in the last WINDOW; then
# it is reported OK and can be closed.
PLUGIN = "agent_security_escalation"
TARGET = "accounts"
MAX_LISTED = 10
# The triggers found by the slow part of the scan (the file system and the homes).
HEAVY_TRIGGERS = ("escalation:suid", "escalation:authorized_keys")

TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
HOME_ROOT = "/home"
HOST_ROOT = "/proc/1/root"
PASSWD = "/etc/passwd"
PROC = "/proc"
SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish")
INTERPRETERS = re.compile(r"(python[0-9.]*|perl|ruby|php[0-9.]*)$")
SUDO_EXES = ("/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo", "/usr/libexec/sudo/sudo")
SU_EXES = ("/usr/bin/su", "/bin/su")
ADMIN_GROUPS = ("sudo", "wheel", "admin", "root")

_NOT_ENTITLED = re.compile(r"(user NOT in sudoers|command not allowed|user NOT authorized on host)$")
_WRONG_PASSWORD = re.compile(r"\d+ incorrect password attempts?$")
_FAILED_SU = re.compile(r"\s*FAILED SU ")
# (audit arch) -> {syscall number: the argument holding the new mode} for chmod and its variants
_CHMOD = {"c000003e": {"90": "a1", "91": "a1", "268": "a2", "452": "a2"},
          "c00000b7": {"52": "a1", "53": "a2", "452": "a2"}}
_AUDIT_HEAD = re.compile(r"^type=(?:ADD_USER|USER_MGMT|USER_CHAUTHTOK) msg=audit\((\d+)\.\d+:\d+\):")


def _playbook(cfg):
    security = ((cfg or {}).get("checks", {}) or {}).get("security", {}) or {}
    ar = security.get("auto_response", {}) or {}
    return security, ar, (ar.get("playbooks", {}) or {}).get("compromised_account", {}) or {}


def configured(cfg):
    """The escalation triggers the playbook lists; none listed = nothing is scanned."""
    return [t for t in (_playbook(cfg)[2].get("triggers") or []) if str(t).startswith(PREFIX)]


def regular_account(uid, cfg):
    """The name of a person's account, or None for system accounts, nobody and unknown uids."""
    ar = _playbook(cfg)[1]
    try:
        floor = max(1000, int((ar.get("never_lock", {}) or {}).get("uid_below") or 0))
        uid = int(uid)
        if uid < floor or uid in (65534, 4294967295):
            return None
        return pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _add(found, trigger, user, evidence, lock=True):
    """lock=False: it is only reported (found["report"]), the account can never be locked for it."""
    if user:
        target = found if lock else found.setdefault("report", {})
        items = target.setdefault(trigger, {}).setdefault(user, [])
        if evidence not in items and len(items) < 5:
            items.append(evidence[:200])


def _read(path):
    try:
        with open(path, "rb") as f:
            return f.read(1024 * 1024).decode("utf-8", "replace")
    except OSError:
        return ""


def _proc_ids(base):
    """(real uid, effective uid, login uid) of a process; None for what cannot be read."""
    m = re.search(r"^Uid:\s+(\d+)\s+(\d+)", _read(base + "/status"), re.M)
    login = _read(base + "/loginuid").strip()
    return (int(m.group(1)) if m else None), (int(m.group(2)) if m else None), (int(login) if login.isdigit() else None)


def _remote_peer(base, inode):
    """Is the socket an established TCP connection to another machine?"""
    for name in ("tcp", "tcp6"):
        for line in _read("%s/net/%s" % (base, name)).splitlines()[1:]:
            f = line.split()
            if len(f) > 9 and f[9] == inode and f[3] == "01":
                address = f[2].split(":")[0].upper()
                if len(address) == 8:
                    return not address.endswith("7F")                    # 127.0.0.0/8, little endian
                return not (address == "0" * 24 + "01000000"
                            or (address.startswith("0" * 16 + "FFFF0000") and address.endswith("7F")))
    return False


def _scan_processes(cfg, wanted, found):
    from checks.security_suspicious import is_ignored, is_revshell
    ignore = _playbook(cfg)[0].get("suspicious_ignore", []) or []
    for pid in os.listdir(PROC):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        base = "%s/%s" % (PROC, pid)
        uid, euid, login = _proc_ids(base)
        # The person the process runs as; for a root or service process, the person who logged in and got there.
        user = regular_account(uid, cfg) or regular_account(login, cfg)
        if not user:
            continue
        comm = _read(base + "/comm").strip()
        argv = [a for a in _read(base + "/cmdline")[:MAX_CMDLINE].split("\x00") if a]
        cmdline = " ".join(argv).strip()
        try:
            exe = os.readlink(base + "/exe")
        except OSError:
            continue
        if exe.startswith("/memfd:"):
            import root_helper
            try:
                exe = root_helper._program_of(base + "/exe")       # lxc-attach runs from memory by design
            except OSError:
                continue
        if is_ignored(ignore, exe, argv, legacy_exe=True):
            continue
        if "escalation:exploit" in wanted:
            path = exe[:-len(" (deleted)")] if exe.endswith(" (deleted)") else ""
            what = ""
            if exe.startswith(("/memfd:", "memfd:")):
                what = "memfd executable %s (PID %s)" % (comm, pid)
            elif path.startswith(TEMP_DIRS):             # elsewhere it is usually a program rebuilt while running
                what = "deleted executable %s (PID %s)" % (path, pid)
            if what:
                # Such a program alone proves nothing (a shared binary somebody else deleted, a rebuild). It is an
                # offence when the person who logged in as an ordinary user runs it with root's rights.
                raised = regular_account(login, cfg) if euid == 0 else None
                if raised:
                    _add(found, "escalation:exploit", raised, what + " running as root")
                else:
                    _add(found, "escalation:exploit", user, what, lock=False)
        if "escalation:reverse_shell" in wanted:
            if comm not in SHELLS and not (INTERPRETERS.match(comm) and is_revshell(cmdline)):
                continue
            try:
                stdin, stdout = os.readlink(base + "/fd/0"), os.readlink(base + "/fd/1")
            except OSError:
                continue
            # A command line alone proves nothing (grep for "pty.spawn"): the shell must really talk to the network.
            if stdin == stdout and stdin.startswith("socket:[") and _remote_peer(base, stdin[8:-1]):
                _add(found, "escalation:reverse_shell", user, "%s with a network socket as stdin/stdout (PID %s)"
                     % (comm, pid))


def _journal(window=WINDOW):
    try:
        p = subprocess.run(["journalctl", "-q", "--no-pager", "-o", "json", "--since", "%d minutes ago" % (window // 60),
                            "SYSLOG_IDENTIFIER=sudo", "SYSLOG_IDENTIFIER=su"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    return p.stdout.splitlines() if p.returncode == 0 else []


def _sudo_list(user):
    """What `sudo -l` says about the account; None when sudo is not installed, "" when it gave no usable answer."""
    try:
        p = subprocess.run(["sudo", "-n", "-l", "-U", user], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=10, env=dict(os.environ, LC_ALL="C"))
    except FileNotFoundError:
        return None
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout if p.returncode == 0 or "not allowed" in p.stdout else ""


def _rights(user):
    """"full" (may run anything as somebody else), "some" (has a sudo rule), "none" or "unknown"."""
    try:
        primary = pwd.getpwnam(user).pw_gid
    except KeyError:
        return "unknown"
    for name in ADMIN_GROUPS:
        try:
            g = grp.getgrnam(name)
        except KeyError:
            continue
        if user in g.gr_mem or primary == g.gr_gid:
            return "full"
    out = _sudo_list(user)
    if out == "":
        _RIGHTS[None] = "unknown"                             # no answer: see offenders()
    if out is None or "not allowed to run sudo" in out:
        return "none"
    if "may run the following" not in out:
        return "unknown"
    rules = out.split("may run the following", 1)[1].splitlines()[1:]
    for line in rules:
        m = re.match(r"\s*\(([^)]*)\)\s*(.*)$", line)        # "(who : group) commands"
        if not m:
            continue
        who = [w.strip() for w in m.group(1).split(":")[0].split(",")]
        if not ({"ALL", "root", "#0"} & set(who)) or {"!root", "!#0"} & set(who):
            continue                                        # "(svcacct) ALL" is not a way to become root
        commands = re.sub(r"^(\s*[A-Z_]+:\s*)+", "", m.group(2))
        if any(c.strip() == "ALL" for c in commands.split(",")):
            return "full"
    return "some"


_RIGHTS = {}


def rights_of(user, deadline):
    """_rights(), once per account and scan; past the time budget nothing is known (and nobody is locked)."""
    if user not in _RIGHTS:
        if time.monotonic() > deadline:
            return "unknown"
        _RIGHTS[user] = _rights(user)
    return _RIGHTS[user]


def _exempt(found, deadline):
    """Somebody who may become root anyway is not escalating: their offence is only reported. An account whose rights
    cannot be told is not locked either."""
    for trigger in [t for t in found if t.startswith(PREFIX)]:
        for user in list(found[trigger]):
            rights = rights_of(user, deadline)
            if rights in ("full", "unknown"):
                for evidence in found[trigger].pop(user):
                    _add(found, trigger, user, "%s (sudo rights: %s)" % (evidence, rights), lock=False)
        if not found[trigger]:
            del found[trigger]


def _scan_denied(cfg, found, deadline, window=WINDOW):
    try:
        limit = max(2, int(_playbook(cfg)[2].get("sudo_denied_per_hour", 3)))
    except (TypeError, ValueError):
        limit = 3
    times = {}
    for line in _journal(window) if window != WINDOW else _journal():
        try:
            rec = json.loads(line)
            exe, message = rec.get("_EXE"), rec.get("MESSAGE")
        except (ValueError, AttributeError):
            continue
        # _EXE is added by journald: `logger`, or a copy of it named "sudo", is not the real program.
        if exe not in SUDO_EXES + SU_EXES or not isinstance(message, str):
            continue
        not_entitled = False
        if exe in SUDO_EXES:
            # "who : reason ; TTY=... ; COMMAND=...": only the reason counts, the command is the user's own text.
            head = message.split(" ; ")[0]
            reason = head.split(" : ", 1)[1].strip() if " : " in head else ""
            not_entitled = bool(_NOT_ENTITLED.match(reason))
            if not not_entitled and not _WRONG_PASSWORD.match(reason):
                continue
        elif not _FAILED_SU.match(message):
            continue
        user = regular_account(rec.get("_UID"), cfg) or regular_account(rec.get("_AUDIT_LOGINUID"), cfg)
        if not user or (not not_entitled and rights_of(user, deadline) != "none"):   # a sudo user mistyping is not an attempt
            continue
        try:
            at = int(rec["__REALTIME_TIMESTAMP"]) / 1000000.0
        except (KeyError, ValueError, TypeError):
            at = time.time()
        times.setdefault(user, []).append(at)
    for user, at in times.items():
        at.sort()
        # The limit is per hour, however far back the helper looks: the most refusals within any one hour.
        n = max(sum(1 for t in at[i:] if t - first <= WINDOW) for i, first in enumerate(at))
        if n >= limit:
            _add(found, "escalation:sudo_denied", user, "%d refused sudo/su attempts in the last hour" % n)


def _audit_records(window=WINDOW):
    try:
        p = subprocess.run(["ausearch", "--input-logs", "--raw", "-m", "ADD_USER,USER_MGMT,USER_CHAUTHTOK",
                            "-ts", "today" if window <= WINDOW else "yesterday" if window <= 86400 else "week-ago"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    return p.stdout.splitlines()


def _scan_new_uid0(cfg, found, now, window=WINDOW):
    rogue = {p[0] for p in (line.split(":") for line in _read(PASSWD).splitlines())
             if len(p) > 2 and p[2] == "0" and p[0] != "root"}
    if not rogue:
        return
    # /etc/passwd does not say who did it; the audit record of useradd/usermod does (auid = who logged in).
    for line in _audit_records(window) if window != WINDOW else _audit_records():
        m = _AUDIT_HEAD.match(line)
        if not m or now - int(m.group(1)) > window:
            continue
        auid = re.search(r"\sauid=(\d+)", line)
        acct = re.search(r'\sacct="([^"]+)"', line)
        exe = re.search(r'\sexe="([^"]+)"', line)
        if auid and acct and exe and acct.group(1) in rogue and os.path.basename(exe.group(1)) in ("useradd", "usermod"):
            _add(found, "escalation:new_uid0", regular_account(auid.group(1), cfg),
                 "created the UID 0 account %s" % acct.group(1))


def _find_suid(timeout, window=WINDOW):
    """New or newly changed SUID files (ctime cannot be set back by a user) on the local file system and in the
    temporary directories. Network file systems are not walked. A scan that does not finish raises: it is not "none"."""
    # The root helper has a private /tmp (PrivateTmp): the host's one is reached through the first process.
    seen = HOST_ROOT if os.path.isdir(HOST_ROOT + "/tmp") else ""
    p = subprocess.run(low_priority(["find", "/"] + [seen + d.rstrip("/") for d in TEMP_DIRS]
                                    + ["-xdev", "-type", "f", "-perm", "-4000", "-cmin", "-%d" % (window // 60),
                                       "-print0"]),
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    paths = {x.decode("utf-8", "replace") for x in p.stdout.split(b"\0") if x}
    return {x[len(seen):] if seen and x.startswith(seen + "/") else x for x in paths}


def _audit_syscalls(timeout, window=WINDOW):
    """The lines of today's successful syscall events (around midnight also yesterday's), one at a time."""
    since = "today" if time.localtime().tm_hour >= 1 else "yesterday"
    if window > WINDOW:
        since = "yesterday" if window <= 86400 else "week-ago"
    try:
        p = subprocess.Popen(low_priority(["ausearch", "--input-logs", "--raw", "-m", "SYSCALL", "-sv", "yes",
                                           "-ts", since]),
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                             errors="replace")
    except OSError:
        return                                          # no auditd: nobody is attributed
    late = []
    timer = threading.Timer(timeout, lambda: (late.append(True), p.kill()))
    timer.start()
    try:
        for line in p.stdout:
            yield line
    finally:
        timer.cancel()
        p.stdout.close()
        p.kill()
        p.wait()
    if late:
        raise subprocess.TimeoutExpired("ausearch", timeout)


def _who_set_suid(wanted, now, timeout, window=WINDOW):
    """{(device, inode): audit uid} of the LATEST chmod that set the SUID bit on each wanted file. A file is matched
    by device and inode as the kernel recorded them: a path can be anybody's by now. wanted = {(device, inode): ctime}:
    an inode number is reused at once, so only the event that made the file what it is now (same moment as its ctime)
    counts."""
    best, current, records = {}, None, []

    def close():
        if current is None or now - current[0] > window:
            return
        auid, files = None, []
        for kind, line in records:
            fields = dict(re.findall(r'\s(arch|syscall|success|a1|a2|auid|dev|inode)=([^"\s]+)', line))
            if kind == "SYSCALL" and fields.get("success") == "yes":
                arg = _CHMOD.get(fields.get("arch"), {}).get(fields.get("syscall"))
                try:
                    if arg and int(fields.get(arg, "0"), 16) & stat.S_ISUID:
                        auid = int(fields["auid"])
                except (KeyError, ValueError):
                    pass
            elif kind == "PATH":
                try:
                    major, minor = fields["dev"].split(":")
                    files.append((os.makedev(int(major, 16), int(minor, 16)), int(fields["inode"])))
                except (KeyError, ValueError):
                    pass
        for key in files:
            if auid is not None and key in wanted and abs(current[0] + current[1] / 1000.0 - wanted[key]) <= 2 \
                    and (key not in best or current > best[key][0]):
                best[key] = (current, auid)

    for line in _audit_syscalls(timeout, window) if window != WINDOW else _audit_syscalls(timeout):
        m = re.match(r"type=(SYSCALL|PATH) msg=audit\((\d+)\.(\d+):(\d+)\):", line)
        if not m:
            continue
        event = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
        if event != current:
            close()
            current, records = event, []
        records.append((m.group(1), line))
    close()
    return {key: auid for key, (_, auid) in best.items()}


def _another_identity(uid):
    """root or a real account. A subordinate uid (a file of a rootless container) is its owner's own, not somebody's."""
    if uid == 0:
        return True
    for line in _read(SUBUID).splitlines():
        parts = line.strip().split(":")
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit() \
                and int(parts[1]) <= uid < int(parts[1]) + int(parts[2]):
            return False
    try:
        pwd.getpwuid(uid)
    except (KeyError, OverflowError):
        return False
    return uid != 65534


def _scan_suid(cfg, found, now, deadline, window=WINDOW):
    temp = HOST_ROOT if os.path.isdir(HOST_ROOT + "/tmp") else ""
    files = []
    timeout = max(5, min(FIND_TIMEOUT, deadline - time.monotonic()))
    for path in _find_suid(timeout, window) if window != WINDOW else _find_suid(timeout):
        try:
            st = os.lstat(temp + path if path.startswith(TEMP_DIRS) else path)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_ISUID:
            files.append((path, st))
    # Files of root and of others first: a flood of one's own SUID files must not push them out.
    files.sort(key=lambda f: (regular_account(f[1].st_uid, cfg) is not None, f[0]))
    if len(files) > MAX_SUID:
        found.setdefault("errors", []).append("escalation:suid")
        del files[MAX_SUID:]
    if not files:
        return
    setters, failure = {}, None
    try:
        setters = _who_set_suid({(st.st_dev, st.st_ino): st.st_ctime for _, st in files}, now,
                                max(5, deadline - time.monotonic() - RIGHTS_RESERVE), window)
    except Exception as e:                              # the files are still reported
        failure = e
    for path, st in files:
        auid = setters.get((st.st_dev, st.st_ino))
        user = regular_account(auid, cfg)
        if user and st.st_uid != auid and _another_identity(st.st_uid):
            _add(found, "escalation:suid", user, "SUID file %s of uid %d, set by this login" % (path, st.st_uid))
            continue
        owner = regular_account(st.st_uid, cfg)
        if owner:                               # one's own file (an unpacked archive, say): only reported
            _add(found, "escalation:suid", owner, "own SUID file %s" % path, lock=False)
        elif st.st_uid == 0 and path.startswith(HOME_ROOT + "/"):
            try:
                home = os.lstat("/".join(path.split("/")[:HOME_ROOT.count("/") + 2]))
            except OSError:
                continue
            _add(found, "escalation:suid", regular_account(home.st_uid, cfg),
                 "root SUID file %s in the home, who made it is unknown" % path, lock=False)
    if failure:
        raise failure


def _scan_keys(cfg, found, now, window=WINDOW):
    """A key file a user wrote in the last hour, where user keys are forbidden (their change is not tracked there)."""
    security = _playbook(cfg)[0]
    if not security.get("forbid_user_ssh_keys"):
        return
    allowed = set(security.get("forbid_user_ssh_keys_allow") or [])
    try:
        homes = os.listdir(HOME_ROOT)
    except OSError:
        return
    for name in homes:
        for leaf in ("authorized_keys", "authorized_keys2"):
            path = "%s/%s/.ssh/%s" % (HOME_ROOT, name, leaf)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            user = regular_account(st.st_uid, cfg)
            # The owner of the file, and only in their own home: a directory name alone accuses nobody.
            if stat.S_ISREG(st.st_mode) and user == name and user not in allowed and now - st.st_ctime <= window:
                _add(found, "escalation:authorized_keys", user, "wrote %s" % path)


def wrote_keys(user, now=None, window=WINDOW):
    """Did the account's own authorized_keys change in the last hour? The helper's check of persistence:authorized_keys."""
    now = time.time() if now is None else now
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return False
    if entry.pw_uid < 1000 or entry.pw_uid in (65534, 4294967295):      # root and system accounts are never locked
        return False
    for leaf in ("authorized_keys", "authorized_keys2"):
        try:
            st = os.lstat("%s/.ssh/%s" % (entry.pw_dir, leaf))
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_uid == entry.pw_uid and now - st.st_ctime <= window:
            return True
    return False


def offenders(cfg, heavy=True, now=None, window=WINDOW):
    """{trigger: {account: [evidence]}} for the configured triggers, over the last hour (`window` seconds); "report" holds what is only
    reported, "errors" the triggers whose source did not answer. Changes nothing."""
    now = time.time() if now is None else now
    wanted = set(configured(cfg))
    deadline = time.monotonic() + SCAN_BUDGET
    _RIGHTS.clear()
    found = {}
    steps = []
    if wanted & {"escalation:reverse_shell", "escalation:exploit"}:
        steps.append(("escalation:exploit", lambda: _scan_processes(cfg, wanted, found)))
    if "escalation:sudo_denied" in wanted:
        steps.append(("escalation:sudo_denied", lambda: _scan_denied(cfg, found, deadline, window)))
    if "escalation:new_uid0" in wanted:
        steps.append(("escalation:new_uid0", lambda: _scan_new_uid0(cfg, found, now, window)))
    if heavy and "escalation:suid" in wanted:
        steps.append(("escalation:suid", lambda: _scan_suid(cfg, found, now, deadline, window)))
    if heavy and "escalation:authorized_keys" in wanted:
        steps.append(("escalation:authorized_keys", lambda: _scan_keys(cfg, found, now, window)))
    for trigger, step in steps:
        try:
            step()
        except Exception as e:                   # one broken source must not silence the others
            print("[-] escalation scan failure (%s): %s: %s" % (trigger, type(e).__name__, e), flush=True)
            found.setdefault("errors", []).append(trigger)
    _exempt(found, deadline)
    # Without an answer from sudo nobody is locked and some offences are not even reported: that must be seen. One
    # account may be unknown to sudo; when it does not answer about root either, it does not work here at all.
    if None in _RIGHTS and _sudo_list("root") == "":
        found.setdefault("errors", []).append("sudo")
    return found


class EscalationChecks:
    def _escalation_report(self, new, now):
        """The events of the one finding: what was live before (kept in the active issue) plus `new`, a list of
        (key, status, text, auto_response)."""
        issues = getattr(self, "active_issues", {})
        old = issues.get("%s:%s" % (PLUGIN, TARGET)) or {}
        live = {k: v for k, v in (old.get("escalation") or {}).items() if now - v[0] < WINDOW}
        # Findings of a version that had one per account: the single one replaces them.
        legacy = [k for k, i in issues.items() if i.get("plugin") == PLUGIN and i.get("target") != TARGET]
        for key in legacy:
            issues.pop(key)
        for key, status, text, _ in new:
            live[key] = [now, status, text]
        if not live:
            if not (old or legacy):
                return []
            return [{"plugin": PLUGIN, "target": TARGET, "status": "OK",
                     "message": "No account broke the rules in the last hour."}]
        if not new and len(live) == len(old.get("escalation") or {}) and not legacy:
            return []
        # Locks first, the newest first.
        entries = sorted(live.values(), key=lambda v: (v[1] != "CRITICAL", -v[0], v[2]))
        message = " | ".join(v[2] for v in entries[:MAX_LISTED])
        if len(entries) > MAX_LISTED:
            message += " | and %d more" % (len(entries) - MAX_LISTED)
        event = {"plugin": PLUGIN, "target": TARGET, "status": "CRITICAL" if entries[0][1] == "CRITICAL" else "WARNING",
                 "message": message, "escalation": live}
        # One event per reaction of this cycle (the server records each); otherwise the last one stays attached.
        reactions = [n[3] for n in new if n[3]]
        if not reactions and old.get("auto_response"):
            reactions = [old["auto_response"]]
        return [dict(event, auto_response=r) for r in reactions] or [event]

    @register_check(52)
    def check_account_escalation(self):
        """Accounts trying to get rights they do not have (the `escalation:*` triggers), with the response to it."""
        now = time.time()
        if not configured(self.config):
            return self._escalation_report([], now) if getattr(self, "active_issues", None) else []
        from checks import response as _resp
        ar_cfg = _playbook(self.config)[1]
        heavy = time.monotonic() - getattr(self, "_escalation_heavy", -HEAVY_EVERY) >= HEAVY_EVERY
        if os.geteuid() == 0:
            found = offenders(self.config, heavy)
        else:
            found = privileged("escalation", {"heavy": heavy}, timeout=200)
            if found is None:
                try:
                    raise HelperUnavailable("escalation")
                except HelperUnavailable:
                    return helper_health(self, "escalation", "The account escalation scan", False)
        if heavy:
            self._escalation_heavy = time.monotonic()
        events = helper_health(self, "escalation", "The account escalation scan", True)
        events += helper_health(self, "escalation_sudo", "The check of sudo rights in the account escalation scan",
                                "sudo" not in found.get("errors", []))
        if heavy:
            events += helper_health(self, "escalation_suid", "The SUID scan of the escalation triggers",
                                    "escalation:suid" not in found.get("errors", []))
        done = self.__dict__.setdefault("_escalation_done", {})
        new = []
        for key in [k for k, at in done.items() if now - at > WINDOW]:
            done.pop(key)
        report = found.get("report", {})
        for trigger in sorted(report):
            for user in sorted(report[trigger]):
                if (trigger, user, "report") in done or user in found.get(trigger, {}):
                    continue
                done[(trigger, user, "report")] = now
                new.append(("%s:%s:seen" % (trigger[len(PREFIX):], user), "WARNING",
                            "Account %s, only reported (%s): %s"
                            % (user, trigger[len(PREFIX):], "; ".join(report[trigger][user])), None))
        for trigger in sorted(t for t in found if t.startswith(PREFIX)):
            for user in sorted(found[trigger]):
                if (trigger, user, "lock") in done:
                    continue
                done[(trigger, user, "lock")] = now
                evidence = "; ".join(found[trigger][user])
                reaction = None
                try:
                    hist = getattr(self, "response_history", [])
                    ok, reason = _resp.rate_ok(hist, self.hostname, ar_cfg)
                    if not ok:
                        reaction = {"refused": reason}
                    else:
                        plan = _resp.build_plan(trigger, [], user, self.hostname, ar_cfg)
                        res = None
                        if _resp.plan_mode(ar_cfg, plan) == "execute":
                            res = self.approval_gate("persistence", trigger, plan, ar_cfg)
                        if res is None:
                            res = _resp.apply_plan(plan, ar_cfg, reference="%s|%s" % (self.hostname, trigger))
                        reaction = {"plan": plan, "result": res}
                        if res.get("executed"):
                            hist.append((now, self.hostname))
                except Exception as e:
                    print("[-] Automatic response failed: %s" % e, flush=True)
                new.append(("%s:%s" % (trigger[len(PREFIX):], user), "CRITICAL",
                            "Account %s broke the rules (%s): %s" % (user, trigger[len(PREFIX):], evidence), reaction))
        return events + self._escalation_report(new, now)
