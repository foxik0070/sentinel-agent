"""The part of the agent that may run as root: a fixed set of operations, nothing else.

The main process runs as an unprivileged user and asks this helper over a local socket. A request is one JSON
line {"op": "<name>"} or {"op": "<name>", "args": {...}} for the few operations that need one; every "args" field
is validated against an explicit pattern or an independently recomputed set before use, so a caller cannot name
an arbitrary file, command or account, only one from an already-fixed list. The answer is derived data (a hash,
a status, parsed output), never the raw content of an arbitrary file; the text of a changed system file is handed out
with the secrets in it masked (file_content).

Started by systemd for each connection (service/sentinel-agent-root@.service), the socket is its standard input. A
connection of the read socket may carry several requests, one after another (the agent: those of one cycle).
"""
import fcntl
import ipaddress
import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

from checks import posture

SOCKET = "/run/sentinel-agent-root.sock"
ACT_SOCKET = "/run/sentinel-agent-act.sock"      # the operations that change something: its own unit, its own socket
CONFIG_FILE = "/etc/sentinel/agent_config.yaml"
# The narrow channel for a reporter that runs without root (Overwatch): its socket knows the decoy check and nothing
# else, so a member of TRUSTED_GROUP gets no right to ban, kill or read anything through it.
DECOY_SOCKET = "/run/sentinel-agent-decoy.sock"
# The update check on RHEL (checks/dnf_root.py): its own unit, because dnf needs the network and about 1 GB of memory.
UPDATES_SOCKET = "/run/sentinel-agent-updates.sock"
REPORTER_CONFIG_FILE = "/etc/sentinel-overwatch/config.yaml"
ACTIONS_PER_HOUR = 30
SLOW_AFTER = 120                                 # below the unit's RuntimeMaxSec=180
# A connection of the read socket: no further request is taken when the instance is older than this (the operation must
# still fit into RuntimeMaxSec), or when none comes for this long (it holds one of the MaxConnections).
SESSION_AGE = 45
SESSION_IDLE = 30
# A request that may take longer than what is left of RuntimeMaxSec gets a helper of its own.
SESSION_REQUEST_MAX = 100
# Root's own directory (audit log, undo scripts, decoy state). NOT the agent's state directory: that one belongs to the
# unprivileged user, who could plant a link there and have root write through it.
OWN_DIR = "/var/lib/sentinel-agent-root"
# The one directory the reading unit may write (StateDirectory)
KEY_DIR = "/var/lib/sentinel-agent-netsuid"
MAX_REQUEST = 4096
MAX_ANSWER = 8 * 1024 * 1024
_KEYS_PER_ACCOUNT = 200
ALLOWED_USER = "sentinel-agent"
# Trust anchor for OTHER local services that need the same read-only data (today: Sentinel Overwatch on a
# management node). A service joins this group in its own package; the agent never has to know its name. The
# group itself grants nothing on the filesystem, it is only ever checked here, against SO_PEERCRED.
TRUSTED_GROUP = "sentinel-helper-clients"
# On the asking side: {pid of a helper process that answered us: when}. The helper reads the agent config to answer, so
# the check of who read the token (checks/tokenwatch.py) has to know these processes are ours.
HELPER_PIDS = {}

def _output(argv):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def listening():
    """Listening sockets with the owning process (other users' processes are visible to root only)."""
    return _output(["ss", "-tulpn"])


def fail2ban_status():
    """Output of `fail2ban-client status` and of each jail; {} when fail2ban does not answer."""
    top = _output(["fail2ban-client", "status"])
    if top is None:
        return {}
    out = {"": top}
    for line in top.splitlines():
        if "Jail list:" in line:
            for jail in [j.strip() for j in line.split(":", 1)[1].split(",") if j.strip()][:30]:
                out[jail] = _output(["fail2ban-client", "status", jail]) or ""
    return out


def _loginuid(pid):
    """The UID that originally logged in (survives su/sudo), or None. Never raises."""
    try:
        with open("/proc/%s/loginuid" % pid) as f:
            uid = int(f.read().strip())
        return uid if 0 <= uid < 4294967295 else None
    except (OSError, ValueError):
        return None


def _ssh_source(pid):
    """Only the address out of SSH_CONNECTION in the process environment, nothing else of it."""
    try:
        with open("/proc/%s/environ" % pid, "rb") as f:
            for chunk in f.read(_ENVIRON_MAX).split(b"\0"):
                if chunk.startswith(b"SSH_CONNECTION="):
                    return chunk.split(b"=", 1)[1].decode("utf-8", "replace").split(" ")[0][:64]
    except OSError:
        pass
    return ""


_PROC_BUDGET = 6 * 1024 * 1024      # of MAX_ANSWER: an answer over that limit would be lost as a whole
_PID_LIMIT = 5000
_FD_LINKS = 8000                     # open files besides stdin, stdout and stderr
_STD_MAX = 64                       # a target of stdin, stdout or stderr
_ENVIRON_MAX = 131072               # the owner of a process can make its environment gigabytes long
_CMDLINE_MAX = 4096                 # what the reverse shell patterns look at


def _short(path, limit):
    """The start of a path, keeping the mark of a deleted file."""
    if len(path) <= limit:
        return path
    return path[:limit] + (" (deleted)" if path.endswith(" (deleted)") else "")


def _proc_text(pid, name, limit=65536):
    with open("/proc/%s/%s" % (pid, name), "rb") as f:
        return f.read(limit).decode("utf-8", "backslashreplace")


def _proc_identity(pid):
    """What an agent behind hidepid= cannot read about another user's process: owner, name, times, memory."""
    status = _proc_text(pid, "status")
    lines = [l for l in status.splitlines() if l.startswith(("Uid:", "VmRSS:"))]
    fields = _proc_text(pid, "stat").rpartition(")")[2].split()[:20]
    return {"uid": os.stat("/proc/%s" % pid).st_uid, "comm": _proc_text(pid, "comm"),
            "status": "\n".join(lines) + "\n", "stat": "%s (x) %s" % (pid, " ".join(fields))}


def _owner(pid):
    try:
        return os.stat("/proc/%s" % pid).st_uid
    except OSError:
        return -1


def _in_turns(pids):
    """One process of every user, then the second one of every user, and so on: whatever runs out (the process limit,
    the size of the answer, the number of links), one user with thousands of processes cannot use it up first."""
    turns, keyed = {}, []
    for index, pid in enumerate(pids):
        uid = _owner(pid)
        turns[uid] = turns.get(uid, 0) + 1
        keyed.append((turns[uid], index, pid))
    return [pid for _turn, _index, pid in sorted(keyed)]


# Programs that run a copy of themselves from memory by design (CVE-2019-5736): LXC, and runc before it enters a
# container. The installed programs such a copy may be of.
_IN_MEMORY = {"/memfd:lxc-attach": "/usr/bin/lxc-attach",
              "/memfd:runc_cloned:/proc/self/exe": ("/usr/bin/runc", "/usr/sbin/runc", "/usr/local/sbin/runc",
                                                    "/usr/local/bin/runc")}
_LARGEST_COPY = 64 << 20
_COMPARISONS_A_MINUTE = 16       # anybody can start copies under these names: the reading for them has an end
_verdicts = {}                   # (copy, installed program) -> same content; a running program cannot be written to
_compared = []                   # when the last comparisons were made


def _same_content(a, b):
    a.seek(0)
    b.seek(0)
    while True:
        block = a.read(1 << 20)
        if block != b.read(1 << 20):
            return False
        if not block:
            return True


def _is_copy_of(running, program):
    """Is the open file `running` the installed `program`, byte by byte? Only a program of root that others may not
    write counts. False also when it cannot be told."""
    try:
        with open(program, "rb") as installed:
            own, copy = os.fstat(installed.fileno()), os.fstat(running.fileno())
            if own.st_uid != 0 or own.st_mode & 0o022 or own.st_size != copy.st_size or own.st_size > _LARGEST_COPY:
                return False
            key = (copy.st_dev, copy.st_ino, copy.st_size, copy.st_ctime_ns,
                   own.st_dev, own.st_ino, own.st_mtime_ns, own.st_ctime_ns)
            if key not in _verdicts:
                now = time.monotonic()
                _compared[:] = [t for t in _compared if now - t < 60]
                if len(_compared) >= _COMPARISONS_A_MINUTE:
                    return False
                _compared.append(now)
                if len(_verdicts) >= 256:
                    _verdicts.clear()
                _verdicts[key] = _same_content(running, installed)
            return _verdicts[key]
    except OSError:
        return False


def _program_of(link):
    """Target of /proc/<pid>/exe. A program that runs from memory under the name of a system one is reported as that one
    only when it is the same, byte by byte: anybody can choose the name."""
    exe = os.readlink(link)
    programs = _IN_MEMORY.get(exe.replace(" (deleted)", ""))
    if programs:
        try:
            with open(link, "rb") as running:
                for program in (programs,) if isinstance(programs, str) else programs:
                    if _is_copy_of(running, program):
                        return program
        except OSError:
            pass
    return exe


def processes(full=False):
    """What an unprivileged agent (or Overwatch, over the shared trust group) cannot read of other users'
    processes: executable, working directory, open files (the link targets only), the model variable (a fixed
    list of names), the UID that originally logged in and the address of an SSH_CONNECTION — nothing else of the
    environment, and never a value of the environment itself besides those two narrow, named exceptions.

    full (operation "process_table", asked when /proc is restricted for the caller): also owner, name, command line,
    times, memory and control group.

    The answer has a size limit, so it is filled in rounds over all processes: first what tells a process apart (every
    process gets it), then the details, then stdin/stdout/stderr, other open files last. A user with many long paths costs
    details, not the list.
    Users take turns, and "_meta" says how many processes were left out and how many lack some of their details."""
    from checks.ai import AIChecks
    out, later, used, links, trimmed = {}, [], 0, 0, set()
    pids = [p for p in os.listdir("/proc") if p.isdigit()]
    omitted = max(0, len(pids) - _PID_LIMIT)
    for pid in _in_turns(pids)[:_PID_LIMIT]:
        try:
            exe = _program_of("/proc/%s/exe" % pid)
            entry = {"exe": _short(exe, 100), "cwd": None, "fd": {}, "model": None, "loginuid": _loginuid(pid),
                     "ssh_src": ""}
            cmdline = ""
            if full:
                entry.update(_proc_identity(pid))
                cmdline = _proc_text(pid, "cmdline", _CMDLINE_MAX)
                entry["cmdline"] = ""
        except OSError:
            continue                                  # kernel threads and processes that just ended
        cost = len(json.dumps({pid: entry}))
        if used + cost > _PROC_BUDGET:
            omitted += 1
            continue
        used += cost
        out[pid] = entry
        later.append((pid, _short(exe, 300), cmdline))

    def put(pid, key, value):
        nonlocal used
        entry = out[pid]
        cost = len(json.dumps(value)) - len(json.dumps(entry.get(key))) + (0 if key in entry else len(key) + 6)
        if used + cost <= _PROC_BUDGET:
            entry[key] = value
            used += cost
        else:
            trimmed.add(pid)

    for pid, exe, cmdline in later:
        put(pid, "exe", exe)
        if full:
            put(pid, "cmdline", cmdline[:512])
    for pid, _exe, cmdline in later:
        try:
            put(pid, "cwd", os.readlink("/proc/%s/cwd" % pid)[:200])
        except OSError:
            pass
        model = AIChecks._proc_model(AIChecks, pid)
        if model:
            put(pid, "model", model[:200])
        put(pid, "ssh_src", _ssh_source(pid))
        if full:
            try:
                put(pid, "cgroup", _proc_text(pid, "cgroup", 500))
            except OSError:
                pass

    def link(pid, fd, limit=200):
        """One open file into the answer, within its size. True when it went in."""
        nonlocal used
        target = _short(os.readlink("/proc/%s/fd/%s" % (pid, fd)), limit)
        cost = len(json.dumps({fd: target}))
        if used + cost <= _PROC_BUDGET:
            out[pid]["fd"][fd] = target
            used += cost
            return True
        trimmed.add(pid)
        return False

    # stdin, stdout and stderr of everybody before anybody's other files: they show a reverse shell. Kept short, so
    # that they leave the size of the answer to the rest: a socket, a pipe or a terminal is a few bytes. Their number
    # is bounded by the process limit and does not count in _FD_LINKS, or 2700 processes would use that up alone.
    for pid, _exe, _cmdline in later:
        for fd in ("0", "1", "2"):
            try:
                link(pid, fd, _STD_MAX)
            except OSError:
                pass                                  # closed
    # Long command lines and open files in one pass: whoever's turn comes first gets both.
    for pid, _exe, cmdline in later:
        if full and len(cmdline) > 512:
            put(pid, "cmdline", cmdline)
        try:
            for fd in os.listdir("/proc/%s/fd" % pid)[:200]:
                if links >= _FD_LINKS:
                    break
                if used >= _PROC_BUDGET:
                    trimmed.add(pid)
                    break
                if fd not in out[pid]["fd"]:
                    links += link(pid, fd)
        except OSError:
            pass
    meta = {key: value for key, value in (("omitted", omitted), ("trimmed", len(trimmed))) if value}
    if meta:
        out["_meta"] = meta
    return out


def process_table():
    return processes(full=True)


# Commands the agent's checks run that need root: the exact arguments, nothing free except a disk or a jail name.
_DISK = r"/dev/(sd[a-z]{1,2}|nvme\d{1,3}n\d{1,3}|hd[a-z]|vd[a-z]|xvd[a-z])"
COMMANDS = {
    "smartctl": [["-A", _DISK], ["-H", _DISK], ["-l", "selftest", _DISK]],
    "nft": [["list", "ruleset"]],
    "iptables": [["-S"], ["-S", "-t", r"(filter|nat|mangle|raw|security)"]],
    "ufw": [["status"]],
    "firewall-cmd": [["--list-all-zones"]],
    "ss": [["-tulpn"], ["-tnp"], ["-tnp", "state", "established"]],
    "fail2ban-client": [["status"], ["status", r"[A-Za-z0-9_-]{1,64}"],
                        ["get", r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}", "bantime"]],
    "sshd": [["-T"]],
    "auditctl": [["-l"]],
    "dmesg": [[]],
    "ps": [["-eo", "state"], ["-eo", "state,pid,comm"], ["-eo", "state,pid,ppid,comm"], ["-eo", "pid,ppid,wchan:32"], ["-eo", "pid,user:32,cputimes,rss", "--no-headers"],
           ["-eo", "pid,user,etime,cmd"], ["-u", r"[a-z_][a-z0-9_.-]{0,31}\$?", "-o", "pid,ppid,etime,cmd"]],
    "ipmitool": [["sdr"]],
    "vcgencmd": [["get_throttled"]],
}


def command_allowed(argv):
    if not argv or not all(isinstance(a, str) for a in argv):
        return False
    name = argv[0]
    if name.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")):
        name = name.rsplit("/", 1)[1]
    return any(len(argv) - 1 == len(p) and all(re.fullmatch(x, a) for x, a in zip(p, argv[1:])) for p in COMMANDS.get(name, []))


_COMMAND_OUT = 600000                # characters of a command's output that are handed out


def command(args):
    """{"argv": [...]} -> {"rc", "out"} for a command on the list."""
    argv = args.get("argv")
    if set(args) != {"argv"} or not isinstance(argv, list) or not command_allowed(argv):
        raise ValueError("command")
    name = argv[0].rsplit("/", 1)[-1]
    # COLUMNS bounds what ps prints per process: its owner chooses the length of a command line
    env = dict(os.environ, PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", COLUMNS="4096")
    try:
        p = subprocess.run([name] + argv[1:], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
                           timeout=60, env=env)
    except FileNotFoundError:
        return {"rc": 127, "out": ""}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "out": ""}
    if name == "dmesg":                 # the newest records are at the end
        return {"rc": p.returncode, "out": p.stdout[-_COMMAND_OUT:]}
    answer = {"rc": p.returncode, "out": p.stdout[:_COMMAND_OUT]}
    if len(p.stdout) > _COMMAND_OUT:
        answer["cut"] = True            # a part: nothing may be compared with it or concluded from what it lacks
    return answer


def backup_repos():
    """[[time of the last run, not allowed]] of the repositories in the root-owned configuration: nothing of them is
    read but the times of the files each tool touches on every run."""
    from checks.backup import repo_scan
    backup = (_read_config().get("checks") or {}).get("backup") or {}
    return repo_scan(backup.get("repos") or {})


def audit_chain():
    """Read-only: head and line count of the root helper's own reaction log (checked by the unprivileged agent,
    which has no reactions of its own left to verify once it delegates them here)."""
    from checks import audit_log
    file = os.path.join(OWN_DIR, audit_log.NAME)
    ok, n, why = audit_log.verify(file)
    return {"ok": ok, "lines": n, "head": audit_log.head(file)[:12], "why": why}


def fim_scan():
    """Critical/persistence file-integrity discovery (S0b, BEZPECNOST-2026-12): home directories, /root, the
    crontabs directory and the at spool are not readable/searchable by the unprivileged account at all, no
    matter how it asks - one round trip here instead of one failed attempt per path. Independently recomputed
    from this process's OWN copy of the config, never from anything the caller claims."""
    from checks.security_files import (
        _collect_persistence_files_cfg,
        _critical_hashes_cfg,
        _extra_persistence_paths,
        _hash_file_path,
        _user_ssh_keys_cfg,
        units_left_out,
    )
    cfg = _read_config()
    critical_hashes, critical_patterns = _critical_hashes_cfg(cfg)
    persistence_paths = _collect_persistence_files_cfg(cfg, _sshd_cache())
    return {
        "critical_hashes": critical_hashes,
        "critical_patterns": sorted(critical_patterns),
        "persistence_hashes": {p: _hash_file_path(p) for p in persistence_paths},
        "user_ssh_keys": _user_ssh_keys_cfg(cfg),
        # those of them an older agent did not watch: taken as the baseline once
        "persistence_extra": _extra_persistence_paths(_sshd_cache()),
        "units_left_out": list(units_left_out),
    }


def _sshd_cache():
    """Where the answer of `sshd -T` is kept between the helper processes (the unit's state directory)."""
    return os.path.join(KEY_DIR, "sshd_keys.json")


def _fim_watched_paths(cfg):
    """Every path fim_scan() would look at right now - the only paths file_content() ever reads."""
    from checks import security as _security
    from checks.security_files import (
        _collect_persistence_files_cfg,
        _critical_hashes_cfg,
    )
    hashes, _ = _critical_hashes_cfg(cfg)
    return set(hashes) | set(_collect_persistence_files_cfg(cfg, _sshd_cache())) | {_security.ROOT_KEYS}


def _mask_key():
    """Root's own key for the digests of masked lines: without it a password could be guessed from its digest. None
    when it cannot be kept; the digests are then plain."""
    path = os.path.join(KEY_DIR, "mask.key")
    try:
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(os.urandom(32))
        except FileExistsError:
            pass
        with open(path, "rb") as f:
            return f.read(64) or None
    except OSError:
        return None


def file_content(args):
    """{"path": ...} -> {"text": ..., "mtime": ...} for a path that is, right now, one fim_scan() would itself
    report - recomputed fresh here, never trusted from the caller. Used for the small, already-known subset of
    watched paths that changed since the last cycle (checks/filediff.py), not as a general file-read primitive."""
    path = args.get("path")
    if set(args) != {"path"} or not isinstance(path, str):
        raise ValueError("path")
    if path not in _fim_watched_paths(_read_config()):
        return {"text": None, "mtime": None}
    from checks import filediff
    try:
        mtime = filediff.last_change(os.lstat(path))
    except OSError:
        mtime = None
    kind = filediff._kind(path)
    if kind == "shadow":
        return {"text": None, "mtime": mtime, "snapshot": filediff.snapshot(path)}
    snapshot = filediff.snapshot(path, key=_mask_key()) if kind == "lines" else None
    try:
        with filediff.open_regular(path) as f:
            text = (f.read(filediff._MAX) or b"").decode("utf-8", errors="replace")
        if filediff._kind(path) == "lines":          # crontabs, units: passwords stand there, and only root may read them
            text = "\n".join(filediff.masked(text.split("\n"), path))
        return {"text": text, "mtime": mtime, "snapshot": snapshot}
    except OSError:
        return {"text": None, "mtime": mtime}


def suid_files(args):
    """{"mount": "/", another local file system or "temp" (the temporary directories)} -> its SUID/SGID files, as root: an unprivileged `find` silently
    skips every directory it cannot search (other users' homes, /root, service directories) - exactly where a planted
    SUID binary would be hidden. Which file systems there are is read here from the kernel's mount table."""
    from checks import security_files
    if set(args) != {"mount"} or not isinstance(args["mount"], str):
        raise ValueError("mount")
    if args["mount"] not in ("/", "temp") and args["mount"] not in security_files.local_mounts():
        raise ValueError("mount")
    return security_files.suid_scan(args["mount"])


def home_ssh_keys():
    """{fingerprint: [account, comment]} from every authorized_keys on the host (root + every home) - the same
    data checks/security_auth.py computes locally when it runs as root."""
    import base64
    import glob
    import hashlib

    from checks.filediff import read_keys_file
    out, per_account = {}, {}
    files = [f for name in ("authorized_keys", "authorized_keys2")
             for f in ["/root/.ssh/" + name] + glob.glob("/home/*/.ssh/" + name)]
    for path in files:
        account = "root" if path.startswith("/root/") else path.split("/")[2]
        try:
            lines = read_keys_file(path)
        except OSError:
            continue
        for r in lines:
            parts = r.strip().split()
            if not parts or parts[0].startswith("#"):
                continue
            for i, c in enumerate(parts):
                if c.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(parts):
                    try:
                        blob = base64.b64decode(parts[i + 1])
                    except Exception:
                        break
                    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                    if fingerprint in out:                      # repeats of one key do not use up the budget
                        break
                    per_account[account] = per_account.get(account, 0) + 1
                    if per_account[account] > _KEYS_PER_ACCOUNT:
                        out["truncated:%s" % account] = [account, "(list truncated: more than %d keys)" % _KEYS_PER_ACCOUNT]
                        break
                    out[fingerprint] = [account, " ".join(parts[i + 2:])[:80]]
                    break
    return out


def key_comments(args):
    """{"accounts": {user: [fingerprint]}} -> {user: {fingerprint: comment}} from that account's own key files
    (checks/sessionkeys.py): whose key a session was logged in with. Neither keys nor other lines are returned."""
    from checks import sessionkeys
    accounts = args.get("accounts")
    if (set(args) != {"accounts"} or not isinstance(accounts, dict)
            or not all(isinstance(v, list) and all(isinstance(k, str) for k in v) for v in accounts.values())):
        raise ValueError("accounts")
    return sessionkeys.comments_of(accounts, _sshd_cache())


def log_stat():
    """{path: [inode, size] or None} for the configured login/audit log files (checks/tamper.py's
    check_log_integrity) - as root, since a directory like /var/log/audit is typically 0700 root:root and an
    unprivileged os.stat() there raises PermissionError, indistinguishable from the file actually being gone
    (found live, 2026-12-23: a host just moved off the capability reported audit.log "deleted" every cycle)."""
    from checks.tamper import LOG_FILES, log_states
    cfg = (_read_config().get("checks", {}) or {}).get("agent_protect", {}) or {}
    return log_states(cfg.get("log_files") or LOG_FILES)


def audit_log_state():
    """Whether auditd is meant to write a log and when it last did (checks/tamper.py); takes nothing."""
    from checks.tamper import audit_log_state as state
    return state()


def token_reads():
    from checks.tokenwatch import read_events
    return read_events()


def pbs_scan():
    """Datastores, backup groups and the time of each group's newest snapshot: names only, never content. Where to
    look comes from this process's own read of the root owned configuration and of datastore.cfg."""
    from checks import backup
    cfg = ((_read_config().get("checks") or {}).get("backup") or {}).get("pbs") or {}
    if not cfg.get("enabled", False):
        return {"datastores": {}, "denied": []}
    return backup.pbs_scan(cfg)


def netsuid():
    """One slice of the SUID/SGID scan of network file systems (checks/netsuid.py), where and how far to look is read
    from the root owned configuration."""
    from checks import netsuid as scan
    return scan.scan_slice(_read_config())


def ct_decoy_reads():
    """Who read the decoy of a container, from the audit log of this Proxmox host (checks/decoy.py)."""
    from checks.decoy import read_ct_events
    return read_ct_events()


def containers():
    """Names of containers with too much power and why (checks/system.py), when the root owned configuration asks for
    the check. Only docker and podman are run, whatever else the configuration names."""
    from checks.system import risky_containers
    cfg = (_read_config().get("checks") or {}).get("containers") or {}
    if not cfg.get("enabled", False):
        return {"present": False, "containers": None}
    wanted = cfg.get("runtime") or ["docker", "podman"]
    return risky_containers([r for r in ([wanted] if isinstance(wanted, str) else wanted) if r in ("docker", "podman")])


def evidence(args):
    """{"paths": [...]} -> {"files": {path: redacted content}, "crontab": str} for evidence of a finding
    (checks/evidence.py). Only paths watched for persistence right now, recomputed here; others are left out. The
    crontab is the watched spool file of the account those paths belong to."""
    from checks import evidence as ev
    from checks import filediff
    from checks.security_files import _collect_persistence_files_cfg
    paths = args.get("paths")
    if set(args) != {"paths"} or not isinstance(paths, list) or not 0 < len(paths) <= 5 \
            or not all(isinstance(p, str) for p in paths):
        raise ValueError("paths")
    cfg = _read_config()
    security = ((cfg.get("checks") or {}).get("security") or {})
    if not (security.get("evidence") or {}).get("enabled", True):
        return {}
    watched = set(_collect_persistence_files_cfg(cfg, _sshd_cache()))

    def read(path):
        text = ev._file(path)
        return "\n".join(filediff.masked(text.split("\n"), path)) if filediff._kind(path) == "lines" else text

    out = {"files": {p: read(p) for p in paths if p in watched}}
    user = next((u for u in (ev.username_from_path(p) for p in out["files"]) if u), None)
    if user:
        spool = [p for p in ("/var/spool/cron/crontabs/" + user, "/var/spool/cron/" + user) if p in watched]
        out["crontab"] = read(spool[0]) if spool else "<no crontab>"
    return out


def escalation(args):
    """{"heavy": bool} -> accounts trying to get rights they do not have, found by checks/escalation.py under the
    root-owned config (an unprivileged agent cannot see other users' processes, the audit log or the homes)."""
    if set(args) != {"heavy"} or not isinstance(args["heavy"], bool):
        raise ValueError("heavy")
    from checks import escalation as scan
    return scan.offenders(_read_config(), args["heavy"])


# The questions the agent asks in every cycle. They may come in one request, so that one process answers them all instead
# of one process each. Only these: nothing that changes something, and no operation or command the list does not name.
_BATCH_OPERATIONS = ("listening", "fail2ban_status", "log_stat", "token_reads", "fim_scan")
_BATCH_COMMANDS = (["dmesg"], ["ss", "-tnp", "state", "established"])
_BATCH_MAX = 8


def batchable(operation, args):
    if operation == "command":
        return isinstance(args, dict) and set(args) == {"argv"} and args["argv"] in _BATCH_COMMANDS
    return operation in _BATCH_OPERATIONS and args is None


def batch(args):
    """{"requests": [{"op": ...}, ...]} -> [{"ok": ..., "data": ...}, ...] in the same order. One refused request refuses
    the whole batch; one that fails or does not fit into the answer is marked, the asker then asks it on its own."""
    requests = args.get("requests")
    if set(args) != {"requests"} or not isinstance(requests, list) or not 0 < len(requests) <= _BATCH_MAX:
        raise ValueError("requests")
    for r in requests:
        if not (isinstance(r, dict) and isinstance(r.get("op"), str) and set(r) <= {"op", "args"}
                and ("args" in r) == (r["op"] == "command") and batchable(r["op"], r.get("args"))):
            raise ValueError("request")
    out, room = [], MAX_ANSWER - 65536
    for r in requests:
        answer = handle(json.dumps(r))
        size = len(json.dumps(answer))
        if size > room:
            answer, size = {"ok": False, "error": "too large"}, 0
        room -= size
        out.append(answer)
    return out


OPERATIONS = {
    "batch": batch,
    "listening": listening,
    "backup_repos": backup_repos,
    "fail2ban_status": fail2ban_status,
    "processes": processes,
    "process_table": process_table,
    "command": command,
    "ping": lambda: "pong",
    "ssh_settings": posture.ssh_state,          # sshd -T: root login, password login, port
    "accounts": posture.accounts_state,         # names of accounts without a password or with uid 0, never a hash
    "firewall": posture.firewall_state,
    "fail2ban": posture.fail2ban_state,
    "fim_scan": fim_scan,
    "file_content": file_content,
    "suid_files": suid_files,
    "home_ssh_keys": home_ssh_keys,
    "key_comments": key_comments,
    "escalation": escalation,
    "audit_chain": audit_chain,
    "log_stat": log_stat,
    "audit_log_state": audit_log_state,
    "token_reads": token_reads,
    "pbs_scan": pbs_scan,
    "netsuid": netsuid,
    "ct_decoy_reads": ct_decoy_reads,
    "containers": containers,
    "evidence": evidence,
}


# ── operations that change something ──────────────────────────────────────────
# The caller names only WHAT happened (addresses, or a trigger and an account). The plan is built here from the root
# owned configuration and goes through the same gate as in the agent (response.apply_plan): mode, never_lock,
# protected addresses, pause. The caller cannot hand over steps, files or commands.

_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
_TRIGGER = re.compile(r"[a-z_]{1,40}(:[a-z0-9_]{1,40})?")


def _config():
    import yaml

    from checks import normalize_sections  # light: sentinel_agent loads everything
    with open(CONFIG_FILE) as f:
        cfg = yaml.safe_load(f) or {}
    normalize_sections(cfg)
    return cfg


def _read_config():
    """For the read-only operations: a host without an agent config (only a reporter built on this code runs there)
    means the defaults. A config that exists and cannot be read or parsed is still an error, and the operations that
    change something keep requiring one."""
    try:
        return _config()
    except FileNotFoundError:
        return {}


def _hostname(cfg):
    return (cfg.get("sentinel_api") or {}).get("hostname") or socket.gethostname()


def _own_dir():
    """Created for root, readable by the agent's group (it verifies the audit log and shows the undo scripts)."""
    os.makedirs(OWN_DIR, mode=0o750, exist_ok=True)
    st = os.lstat(OWN_DIR)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise RuntimeError("%s is not root's own directory" % OWN_DIR)
    try:
        import grp
        os.chown(OWN_DIR, -1, grp.getgrnam(ALLOWED_USER).gr_gid)
    except (KeyError, PermissionError):
        pass
    return OWN_DIR


def _read_times(path, now):
    """(the times of the last hour, whether the file is damaged). No file means no action yet."""
    try:
        with open(path) as f:
            times = json.load(f)
        if not isinstance(times, list):
            raise ValueError("not a list")
        return [t for t in times if now - t < 3600], False
    except FileNotFoundError:
        return [], False
    except (ValueError, TypeError) as e:
        print("root helper: %s is damaged and is replaced (%s)" % (path, e), file=sys.stderr, flush=True)
        return [], True


def _write_times(path, times):
    """Complete or not at all: a full disk must not leave half a file."""
    with open(path + ".tmp", "w") as f:
        json.dump(times, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def _within_limit(directory, now=None):
    now = time.time() if now is None else now
    path = os.path.join(directory, "agent_act_times.json")
    with open(path + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        times, damaged = _read_times(path, now)
        if damaged:                 # how many actions there were is not known: none for an hour
            times = [now] * ACTIONS_PER_HOUR
            _write_times(path, times)
        if len(times) >= ACTIONS_PER_HOUR:
            return False
        _write_times(path, times + [now])
    return True


def _failed_logins(cfg, ips):
    """{address: failed logins in the window}, read and parsed here by the rules of checks/security_auth.py."""
    from checks.security_auth import AuthChecks

    class Scan(AuthChecks):
        config = cfg

    return Scan().recent_failures(set(ips))


def _ban_within_cap(args, cfg, rcfg, host, directory):
    """The plan of a ban, built and carried out under a lock, so that `max_per_hour` also holds for callers that ask
    at the same moment. The counter is root's own: the agent's is in a directory the unprivileged user writes."""
    from checks import response
    path = os.path.join(directory, "agent_ban_times.json")
    with open(path + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = time.time()
        times, damaged = _read_times(path, now)
        if damaged:
            _write_times(path, times)
        # The caller's word is never enough to ban anybody: the helper counts the failures in the log itself.
        failures = _failed_logins(cfg, args["ips"])
        plan = response.build_ban_plan({ip: failures.get(ip, 0) for ip in args["ips"]}, host, rcfg, recent=len(times))
        if not plan["steps"]:
            return {"executed": False, "steps": [], "refused": "the root helper does not find enough failed logins "
                    "from these addresses, or they are protected" + "".join("; " + s for s in plan["skipped"])}
        # Counted only now: a refused request must not use up the hourly limit of real reactions.
        if not _within_limit(directory):
            return {"executed": False, "steps": [], "refused": "too many actions in the last hour"}
        result = response.apply_plan(plan, rcfg, reference="%s|auth_failures_ban|helper" % host, undo_dir=directory)
        times += [now] * len(response.banned_ips(result)[0])
        _write_times(path, times)
    return result


def respond(args):
    """Carry out a playbook. args: {"playbook": "auth_failures_ban", "ips": [...]} or
    {"playbook": "compromised_account", "trigger": ..., "user": ...} with, for an approved one, "approval": the
    server's signed approval."""
    from checks import approvals, audit_log, response
    playbook = args.get("playbook")
    if playbook == "auth_failures_ban" and set(args) == {"playbook", "ips"}:
        ips = args["ips"]
        if not isinstance(ips, list) or not 0 < len(ips) <= 20:
            raise ValueError("ips")
        ips = [str(ipaddress.ip_address(i)) for i in ips]
    elif playbook == "compromised_account" and set(args) - {"approval"} == {"playbook", "trigger", "user"}:
        if not (isinstance(args["user"], str) and _USER.fullmatch(args["user"])
                and isinstance(args["trigger"], str) and _TRIGGER.fullmatch(args["trigger"])):
            raise ValueError("user or trigger")
    else:
        raise ValueError("playbook")
    cfg = _config()
    security = ((cfg.get("checks") or {}).get("security") or {})
    rcfg = security.get("auto_response") or {}                 # the section the agent's own checks read
    directory = _own_dir()
    response.set_server_url(response.server_urls(cfg.get("sentinel_api")),    # never banned
                            response.read_server_addresses(os.path.join(directory, response.SERVER_ADDRESSES)))
    audit_log.set_dir(directory)
    response.UNDO_DIR_DEFAULT = directory
    limited = {"executed": False, "steps": [], "refused": "too many actions in the last hour"}
    host = _hostname(cfg)
    if playbook == "auth_failures_ban":
        pb = (rcfg.get("playbooks") or {}).get(playbook)
        if not isinstance(pb, dict):                # the same gate as the agent's own check
            return {"executed": False, "steps": [], "refused": "the auth_failures_ban playbook is not configured"}
        return _ban_within_cap({"ips": ips}, cfg, rcfg, host, directory)
    trigger, user = args["trigger"], args["user"]
    # Where the configuration asks for an approval, the helper checks it itself once the server's key is installed.
    resp_cfg = cfg.get("response") or {}
    required = approvals.needs_approval(resp_cfg, trigger)
    claims, no_key = None, False
    if required:
        state = approvals.key_state()
        no_key = state == "absent"
        if state and not no_key:
            return {"executed": False, "steps": [], "refused": "approval: unsafe public key, %s %s" % (approvals.APPROVAL_KEY, state)}
        if not no_key:
            claims, why = approvals.verify_approval(args.get("approval"), directory, host, trigger, user,
                                                    approvals.approval_cfg(resp_cfg)["max_age"])
            if claims is None:
                return {"executed": False, "steps": [], "refused": "approval: " + why}
    # The caller's word is never enough to lock anybody: the helper must find the offence itself.
    if not _within_limit(directory):                # before the scan, which is expensive
        return limited
    from checks import escalation as scan
    # An approval may come hours after the offence: look back to the (signed) time it was proposed, never on the
    # caller's word alone.
    window = {}
    if claims:
        window = {"window": scan.WINDOW + int(max(0, time.time() - claims["proposed"]))}
    if trigger.startswith("escalation:"):
        proven = user in scan.offenders(cfg, trigger in scan.HEAVY_TRIGGERS, **window).get(trigger, {})
    else:
        # an administrator is never locked, as with the other triggers, and neither is an account of unknown rights
        proven = (trigger == "persistence:authorized_keys" and scan.wrote_keys(user, **window)
                  and scan.rights_of(user, time.monotonic() + scan.RIGHTS_RESERVE) in ("none", "some"))
    if not proven:
        return {"executed": False, "steps": [], "refused": "the root helper does not find this offence"
                + (" in the last hour (without %s it cannot verify a later approval)" % approvals.APPROVAL_KEY if no_key else "")}
    plan = response.build_plan(trigger, [], user, host, rcfg)
    if claims:
        plan["steps"] = [s for s in plan["steps"] if s["step"] in claims["steps"]]
        if plan["steps"] and response.plan_mode(rcfg, plan) == "execute" and not approvals.use_once(directory, claims):
            return {"executed": False, "steps": [], "refused": "approval: it was already used"}
    # Undo scripts and backups go to root's own directory, whatever the configuration says: an `undo_dir` owned by
    # another user would let that user redirect what root writes.
    result = response.apply_plan(plan, rcfg, reference="%s|%s|helper" % (host, playbook), undo_dir=directory)
    if no_key:
        result["approval"] = "not verified: no public key at %s" % approvals.APPROVAL_KEY
    return result


def _ai_sessions(cfg):
    """The AI sessions running now, found by the helper itself with the same code and config as the agent's check."""
    from checks.ai import AIChecks

    class Scan(AIChecks):
        config = cfg

    scan = Scan()
    ai_cfg = (cfg.get("checks") or {}).get("ai") or {}
    skip = set(ai_cfg.get("ignore_tools") or []), Scan._tool_labels(ai_cfg.get("allowed_tools") or [])
    return [s for s in scan._scan_proc() if s["tool"] not in skip[0] and s["tool"] not in skip[1]]


def kill_ai(args):
    """End AI-tool sessions. args: {"steps": [{"pid": int, "start_ticks": num}, ...], "grace": num|None} with, for an
    approved one, "approval": the server's signed approval. The caller
    only narrows the choice: what may be ended is what the helper's own scan finds now under the root-owned config
    (playbook enabled, categories, allowed tools), with the same process start time."""
    from checks import approvals, response, response_ai
    steps = args.get("steps")
    if not isinstance(steps, list) or not 0 < len(steps) <= 50:
        raise ValueError("steps")
    wanted = {}
    for s in steps:
        if not isinstance(s, dict):
            raise ValueError("step")
        pid, start_ticks = s.get("pid"), s.get("start_ticks")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            raise ValueError("pid")
        if not isinstance(start_ticks, (int, float)):
            raise ValueError("start_ticks")
        wanted[pid] = start_ticks
    grace = args.get("grace")
    if grace is not None and not isinstance(grace, (int, float)):
        raise ValueError("grace")
    cfg = _config()
    security = (cfg.get("checks") or {}).get("security") or {}
    rcfg = cfg.get("response") or security.get("response") or {}
    directory = _own_dir()
    from checks import audit_log
    audit_log.set_dir(directory)
    if not _within_limit(directory):
        return {"executed": False, "steps": [], "refused": "too many actions in the last hour"}
    plan = response.build_ai_plan(_ai_sessions(cfg), _hostname(cfg), rcfg)
    plan["steps"] = [s for s in plan["steps"] if wanted.get(s["pid"]) == s["start_ticks"]]
    # The same rule as for an account lock: where an approval is required and the server's key is installed, only
    # what a person approved. The signature names one account.
    resp_cfg = cfg.get("response") or {}
    no_key = False
    if approvals.needs_approval(resp_cfg, "ai_processes"):
        state = approvals.key_state()
        no_key = state == "absent"
        if state and not no_key:
            return {"executed": False, "steps": [], "refused": "approval: unsafe public key, %s %s" % (approvals.APPROVAL_KEY, state)}
        if not no_key:
            claims, why = approvals.verify_approval(args.get("approval"), directory, _hostname(cfg), "ai_processes",
                                                    None, approvals.approval_cfg(resp_cfg)["max_age"], kind="ai")
            if claims is None:
                return {"executed": False, "steps": [], "refused": "approval: " + why}
            plan["steps"] = [s for s in plan["steps"] if s["user"] == claims["account"] and s["step"] in claims["steps"]]
            if plan["steps"] and response.mode_of(rcfg, "ai_processes") == "execute" \
                    and not approvals.use_once(directory, claims):
                return {"executed": False, "steps": [], "refused": "approval: it was already used"}
    result = response_ai.apply_ai_plan(plan, rcfg, grace=grace)
    if no_key:
        result["approval"] = "not verified: no public key at %s" % approvals.APPROVAL_KEY
    return result


def decoy_file(cfg=None):
    """The decoy check as root (the file is in /root); returns its events."""
    from checks.decoy import DecoyChecks
    from checks.selfprotect import SelfProtectChecks
    cfg = _config() if cfg is None else cfg
    directory = _own_dir()

    class Decoy(DecoyChecks):
        _sp_dir = SelfProtectChecks._sp_dir
        _sp_load = SelfProtectChecks._sp_load
        _sp_save = SelfProtectChecks._sp_save
        config = dict(cfg, agent_core={"state_file": os.path.join(directory, "state.json")})
        hostname = _hostname(cfg)

        def should_report(self, key, message):
            return True                      # a read is reported once anyway: the access time is set back

    return Decoy().check_decoy_file()


def _agent_runs_here():
    for question in ("is-active", "is-enabled"):
        try:
            if subprocess.run(["systemctl", question, "--quiet", "sentinel-agent.service"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            return True                  # not known: leave the decoy alone
    return False


def _reporter_config():
    """The reporter's configuration, only when root owns it and nobody else can write it (it names the file that
    root creates); without such a file the agent's, or the defaults."""
    try:
        st = os.lstat(REPORTER_CONFIG_FILE)
    except FileNotFoundError:
        return _read_config()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        # Not replaced by defaults: that would ignore "enabled: false" or another path without a word.
        print("decoy: %s must be a root-owned file nobody else can write; nothing done" % REPORTER_CONFIG_FILE,
              file=sys.stderr, flush=True)
        raise ValueError("%s must be a root-owned file nobody else can write" % REPORTER_CONFIG_FILE)
    import yaml

    from checks import normalize_sections
    with open(REPORTER_CONFIG_FILE) as f:
        cfg = yaml.safe_load(f) or {}
    normalize_sections(cfg)
    return cfg


def reporter_decoy():
    """The decoy for a reporter. Where the agent runs too, the file and its reports are the agent's."""
    if _agent_runs_here():
        return []
    return decoy_file(_reporter_config())


ACTIONS = {"respond": respond, "decoy": decoy_file, "kill_ai": kill_ai}
DECOY_ONLY = {"decoy": reporter_decoy}


def updates():
    """The package update check as root: fixed dnf questions, nothing from the caller (checks/dnf_root.py)."""
    from checks import dnf_root
    return dnf_root.updates()


UPDATES_ONLY = {"updates": updates}


def handle(line, actions=False, decoy=False, updates=False):
    """One request line -> the answer as a dictionary. Never raises."""
    if len(line) > MAX_REQUEST:
        return {"ok": False, "error": "request too long"}
    try:
        request = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
    except (ValueError, UnicodeDecodeError, RecursionError):   # RecursionError: nested thousands of levels deep
        return {"ok": False, "error": "not JSON"}
    with_args = set() if decoy or updates else {"respond", "kill_ai"} if actions else {"batch", "command", "file_content", "escalation", "suid_files", "evidence",
                                                                            "key_comments"}
    op = request.get("op") if isinstance(request, dict) else None
    if not isinstance(op, str) or set(request) != ({"op", "args"} if op in with_args else {"op"}):
        return {"ok": False, "error": "expected {\"op\": name}"}
    operation = (UPDATES_ONLY if updates else DECOY_ONLY if decoy else ACTIONS if actions else OPERATIONS).get(request["op"])
    if operation is None:
        return {"ok": False, "error": "unknown operation"}
    try:
        if "args" in request:
            if not isinstance(request["args"], dict):
                return {"ok": False, "error": "args"}
            return {"ok": True, "data": operation(request["args"])}
        return {"ok": True, "data": operation()}
    except Exception as e:                                    # noqa: BLE001 - the reason, not a traceback, goes back
        return {"ok": False, "error": type(e).__name__}


def allowed_uids(user=ALLOWED_USER, group=TRUSTED_GROUP):
    import grp
    import pwd
    out = {0}
    try:
        out.add(pwd.getpwnam(user).pw_uid)
    except KeyError:
        pass
    try:
        g = grp.getgrnam(group)
        for name in g.gr_mem:
            try:
                out.add(pwd.getpwnam(name).pw_uid)
            except KeyError:
                pass
    except KeyError:
        pass
    return out


def serve(conn, uids=None, actions=False, decoy=False, updates=False):
    """Answers one connection. Who is on the other side comes from the kernel, not from the request.

    The read socket answers request after request until the other side closes; the others answer one."""
    started = time.monotonic()
    conn.settimeout(10)
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    if uids is None:
        uids = allowed_uids(group="") if updates else allowed_uids()      # dnf: only the agent and root
    if uid not in uids:
        _reply(conn, {"ok": False, "error": "not allowed"})
        return
    first = True
    while True:
        data = b""
        try:
            while b"\n" not in data and len(data) <= MAX_REQUEST:
                chunk = conn.recv(MAX_REQUEST)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, ConnectionError) as e:
            if first:
                _client_gone("no request", e)
            return
        if not data and not first:
            return
        line = data.split(b"\n", 1)[0]
        # RuntimeMaxSec ends the instance without saying what it was doing: name a slow operation before that.
        slow = threading.Timer(SLOW_AFTER, _slow, [line])
        slow.daemon = True
        if not updates:                                  # dnf may well run longer; its unit allows for it
            slow.start()
        try:
            answer = handle(line, actions, decoy, updates)
        finally:
            slow.cancel()
        conn.settimeout(10)
        if not _reply(conn, answer) or actions or decoy or updates or time.monotonic() - started > SESSION_AGE:
            return
        first = False
        conn.settimeout(SESSION_IDLE)


def _reply(conn, answer):
    answer["pid"] = os.getpid()
    try:
        conn.sendall((json.dumps(answer) + "\n").encode())
    except (socket.timeout, ConnectionError) as e:
        _client_gone("answer not delivered", e)
        return False
    return True


def _slow(line):
    try:
        op = str(json.loads(line.decode("utf-8"))["op"])[:40]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        op = "?"
    sys.stderr.write("root helper: operation %r is still running after %d s\n" % (op, SLOW_AFTER))
    sys.stderr.flush()


def _client_gone(what, error):
    """The other side was stopped (a restart during an upgrade) or stopped waiting: one line in the journal, not a
    traceback and a failed unit - the helper did nothing wrong."""
    sys.stderr.write("root helper: %s, the client went away (%s)\n" % (what, type(error).__name__))


# The agent says where its cycle begins and ends (next_cycle, end_cycle). Its questions to the read socket go over one
# connection meanwhile, so one helper process answers them, and what it asked in the previous cycle is fetched in one
# request and handed out from here. Without cycles (a reporter built on this code) every question has its own.
_BATCH_RETRY = 3600                              # after a batch without an answer (an older helper): one by one
BATCH_TIMEOUT = 45                               # a home on a dead network mount: the cycle must not wait long, then one by one
_cycle = {"asked": None, "ready": {}, "off_until": 0.0, "open": False, "sock": None}
_session_lock = threading.Lock()                  # one question at a time over the connection; others get their own


def forget_cycle():
    end_cycle()
    _cycle.update(asked=None, ready={}, off_until=0.0)


def end_cycle():
    """At the end of a cycle: the connection is closed, the helper process ends."""
    _cycle["open"] = False
    sock, _cycle["sock"] = _cycle["sock"], None
    if sock is not None:
        sock.close()


def next_cycle():
    """At the start of a cycle: drops what was not used and fetches the questions of the last cycle together."""
    end_cycle()
    _cycle["open"] = True
    asked, _cycle["asked"], _cycle["ready"] = _cycle["asked"] or {}, {}, {}
    requests = list(asked.values())[:_BATCH_MAX]
    if len(requests) < 2 or time.monotonic() < _cycle["off_until"]:
        return
    answers = _send("batch", SOCKET, BATCH_TIMEOUT, {"requests": requests})
    if not isinstance(answers, list) or len(answers) != len(requests):
        _cycle["off_until"] = time.monotonic() + _BATCH_RETRY
        return
    for request, answer in zip(requests, answers):
        if answer.get("ok"):
            _cycle["ready"][json.dumps(request, sort_keys=True)] = answer.get("data")


def ask(operation, path=SOCKET, timeout=30, args=None):
    """For the unprivileged side: the data, or None when the helper is not there or refuses."""
    if path == ACT_SOCKET and operation != "decoy":
        _cycle["ready"] = {}                     # a reaction changes the system: nothing read before it holds
    elif path == SOCKET and _cycle["asked"] is not None and batchable(operation, args):
        request = {"op": operation} if args is None else {"op": operation, "args": args}
        key = json.dumps(request, sort_keys=True)
        _cycle["asked"][key] = request
        if key in _cycle["ready"]:
            return _cycle["ready"][key]
    return _send(operation, path, timeout, args)


def _exchange(path, line, timeout, keep):
    """One request line -> the bytes of the answer. keep: over the connection of the cycle, which stays open."""
    while True:
        sock, reused = None, False
        if keep:
            sock, _cycle["sock"] = _cycle["sock"], None
            reused = sock is not None
        data, chunk = bytearray(), b""
        try:
            if sock is None:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect(path)
            sock.settimeout(timeout)
            sock.sendall(line)
            while b"\n" not in chunk and len(data) < MAX_ANSWER:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        except BaseException as e:
            if sock is not None:
                sock.close()
            if reused and isinstance(e, ConnectionError):
                continue                          # the helper had ended: ask a new one
            raise
        if keep and data.endswith(b"\n"):
            _cycle["sock"] = sock
        else:
            sock.close()
            if reused and not data:
                continue
        return data


def _send(operation, path, timeout, args):
    request = {"op": operation} if args is None else {"op": operation, "args": args}
    keep = path == SOCKET and timeout <= SESSION_REQUEST_MAX and _cycle["open"] and _session_lock.acquire(blocking=False)
    try:
        answer = json.loads(_exchange(path, (json.dumps(request) + "\n").encode(), timeout, keep).decode())
    except (OSError, ValueError):
        return None
    finally:
        if keep:
            _session_lock.release()
    if isinstance(answer.get("pid"), int):
        now = time.time()
        HELPER_PIDS[answer["pid"]] = now
        for pid in [p for p, at in list(HELPER_PIDS.items()) if now - at > 1200]:      # ausearch looks 10 minutes back
            HELPER_PIDS.pop(pid, None)
    return answer.get("data") if answer.get("ok") else None


def main():
    conn = socket.socket(fileno=sys.stdin.fileno())
    try:
        serve(conn, actions="--act" in sys.argv[1:], decoy="--decoy" in sys.argv[1:], updates="--updates" in sys.argv[1:])
    finally:
        conn.close()


if __name__ == "__main__":
    main()
