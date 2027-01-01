"""Which key the SSH sessions open at the time of a file change were logged in with, and whose key it is.

checks/filediff.py looks at the journal only around the change; a session may be hours or days old. Here every session
of `who` is followed from the process in utmp to its sshd processes, and only their own "Accepted" lines are read (the
journal finds them by PID, so this costs little however long the journal is). A line counts only when its PID, user,
address and time fit the running process; otherwise nothing is said about the key. The person is the comment of that
key in the account's own authorized_keys: a label its owner wrote, not proof."""
import base64
import binascii
import collections
import hashlib
import os
import pwd
import re
import subprocess
import time
from datetime import datetime, timezone

from checks import filediff, privileged, procfs

_MAX_SESSIONS = 20
_MAX_USERS, _MAX_KEYS_ASKED = 20, 20
_NAME_LENGTH = 60
_GRACE = 600                          # from the start of sshd's process to "Accepted" (LoginGraceTime is 120 s)
_FILE_TAIL = 4 * 1024 * 1024
_NOT_FOUND = "SSH login not found in the log"

# `who -u`: user, terminal, time of login, idle, PID, (host)
_WHO = re.compile(r'^(\S+)\s+(\S+)\s.*\s(\d+)(?:\s+\(([^()]*)\))?\s*$')
_LOGIN = (r'sshd(?:-session)?\[(\d+)\]: Accepted (\S+) for (\S+) from ([0-9A-Fa-f:.]+)(?:%\w+)? port \d+ ssh2'
          r'(?:: \S+ (SHA256:[A-Za-z0-9+/]+))?')
_JOURNAL = re.compile(r'^(\d+)\.\d+ \S+ ' + _LOGIN)
_FILE = re.compile(r'^(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ' + _LOGIN)


# ── sessions and their processes ─────────────────────────────────────────────
def _who_rows():
    try:
        p = subprocess.run(["who", "-u"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    rows = []
    for line in p.stdout.splitlines() if p.returncode == 0 else []:
        m = _WHO.match(filediff.who_row(line))
        if m:
            rows.append((m.group(1), m.group(2), int(m.group(3)), m.group(4) or ""))
    return rows


def _boot_time():
    """The kernel's boot, which the start times in /proc count from. Not btime of /proc/stat: a container may be shown
    its own start there (lxcfs). 7 is CLOCK_BOOTTIME, which Python 3.6 does not name."""
    return time.time() - time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", 7))


def _sshd_chain(pid, boot, proc="/proc"):
    """{pid: start} of the sshd processes at and above `pid` (the session's own ones, not the listener's parents)."""
    found = {}
    for _ in range(8):
        if pid <= 1:
            break
        try:
            comm = procfs.read(pid, "comm", proc).strip()
            fields = procfs.read(pid, "stat", proc).rpartition(")")[2].split()
            parent, start = int(fields[1]), boot + int(fields[19]) / os.sysconf("SC_CLK_TCK")
        except (OSError, ValueError, IndexError):
            break
        if comm in ("sshd", "sshd-session"):
            found[pid] = start
        elif found:
            break
        pid = parent
    return found


# ── sshd's records of exactly these processes ────────────────────────────────
def _records(starts):
    """[(time, pid, method, user, address, fingerprint)] of the processes in {pid: start}."""
    since = "@%d" % (min(starts.values()) - 5)
    # only root's records of sshd (see filediff.around); matches of one field are alternatives
    sshd = ["_UID=0", "_COMM=sshd", "_COMM=sshd-session"]
    lines = filediff._journal(["--since", since, "-o", "short-unix"] + sshd + ["_PID=%d" % p for p in sorted(starts)])
    out = []
    for line in lines:
        m = _JOURNAL.match(line)
        if m:
            out.append((int(m.group(1)), int(m.group(2))) + m.groups()[2:])
    # a host whose sshd writes only to a file; where the journal knows sshd, a file anybody can add to is not asked
    return out if out or filediff._journal(["-n", "1"] + sshd) else _file_records(starts)


def _file_records(starts):
    from checks.security_auth import AUTH_LOG_FILES, AuthChecks
    path = next((p for p in AUTH_LOG_FILES if os.path.isfile(p)), None)
    if not path:
        return []
    try:
        with filediff.open_regular(path) as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - _FILE_TAIL))
            lines = f.read(_FILE_TAIL).decode("utf-8", errors="replace").split("\n")
    except OSError:
        return []
    out, now = [], time.time()
    for line in lines:
        if " Accepted " not in line:
            continue
        m = _FILE.match(line)
        if m and int(m.group(1)) in starts:
            at = AuthChecks._line_time(line, now)
            if at is not None:
                out.append((int(at), int(m.group(1))) + m.groups()[1:])
    return out


def _address(text):
    import ipaddress
    try:
        a = ipaddress.ip_address(str(text).partition("%")[0])
    except ValueError:
        return None
    return getattr(a, "ipv4_mapped", None) or a


def _login_of(user, host, chain, records):
    """The one login of the session with the sshd processes `chain`, or None: no record, or records that disagree."""
    source = _address(host)
    found = collections.OrderedDict()
    for at, pid, method, who, ip, key in records:
        if (pid in chain and who == user and chain[pid] - 5 <= at <= chain[pid] + _GRACE
                and (source is None or _address(ip) == source)):
            found[(method, ip, key)] = at
    if len(found) != 1:
        return None
    (method, ip, key), at = next(iter(found.items()))
    return {"at": at, "user": user[:64], "method": method[:40], "key": key or ""}


class Sessions:
    """The sessions of one round of changes: looked up once, whatever the number of changed files."""

    def __init__(self):
        self._found = None

    def _look(self):
        sessions, starts, boot = [], {}, _boot_time()
        for user, tty, pid, host in _who_rows()[:_MAX_SESSIONS]:
            chain = _sshd_chain(pid, boot)
            starts.update(chain)
            if chain or _address(host) is not None:                 # a console or a terminal multiplexer is not SSH
                text = "%s (%s)" % (user, ", ".join(x for x in (host, tty) if x))    # as filediff._who() says it
                sessions.append((text, user, host, chain))
        records = _records(starts) if starts else []
        return [(text, chain, _login_of(user, host, chain, records)) for text, user, host, chain in sessions]

    def at(self, epoch):
        """{session as _who() says it: [its logins or None]} of the SSH sessions there at `epoch` (None: now). A session
        that began later is left out. Several sessions may be said the same way (no terminal): each key is kept."""
        if self._found is None:
            self._found = self._look()
        # the time of a file is told to the minute
        end = (time.time() if epoch is None else epoch) + 60
        out = collections.OrderedDict()
        for text, chain, login in self._found:
            if login["at"] <= end if login else not chain or min(chain.values()) <= end:
                kept = out.setdefault(text, [])
                # the same key in the same way: once
                if not any((x and (x["method"], x["key"])) == (login and (login["method"], login["key"])) for x in kept):
                    kept.append(login)
        return out


# ── whose key ────────────────────────────────────────────────────────────────
def clean_name(comment):
    """A key comment is text anybody with the file chose: one line, printable, short, without what separates texts."""
    text = "".join(c if c.isprintable() and c not in '|"' else " " for c in str(comment)[:4 * _NAME_LENGTH])
    return " ".join(text.split())[:_NAME_LENGTH]


def _fingerprint(blob):
    try:
        raw = base64.b64decode(blob)
    except (ValueError, binascii.Error):
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _key_files(user, cache=None):
    """The files sshd reads keys of this account from."""
    from checks import security_files
    account = pwd.getpwnam(user)
    patterns = security_files.sshd_key_settings(cache)["files"] or [".ssh/authorized_keys", ".ssh/authorized_keys2"]
    values = {"%": "%", "h": account.pw_dir, "u": account.pw_name, "U": str(account.pw_uid)}
    out = []
    for pattern in patterns[:8]:
        if pattern == "none":
            continue
        path = re.sub(r"%([%huU])", lambda m: values[m.group(1)], pattern)
        out.append(path if path.startswith("/") else os.path.join(account.pw_dir, path))
    return out


def comments_of(accounts, cache=None):
    """{user: {fingerprint: comment}} for the asked {user: [fingerprint]}, from the account's own key files only.
    Nothing else of the files is returned."""
    out = {}
    for user, asked in list(accounts.items())[:_MAX_USERS]:
        wanted = set(asked[:_MAX_KEYS_ASKED])
        try:
            files = _key_files(user, cache)
        except (KeyError, ValueError):                                # no such account
            continue
        found = {}
        for path in files:
            try:
                lines = filediff.read_keys_file(path)
            except (OSError, ValueError):
                continue
            for line in lines:
                parts = line.strip().split()
                if not wanted or not parts or parts[0].startswith("#"):
                    continue
                for i, word in enumerate(parts[:-1]):
                    if word.startswith(("ssh-", "ecdsa-", "sk-")) and parts[i + 1].startswith("AAAA"):
                        fingerprint = _fingerprint(parts[i + 1])
                        if fingerprint in wanted:                     # the first line counts, as for sshd
                            wanted.discard(fingerprint)
                            found[fingerprint] = clean_name(" ".join(parts[i + 2:]))
                        break
        out[user] = found
    return out


def names(logins):
    """{(user, fingerprint): comment} for the logins [{'user', 'key'}] that have one."""
    accounts = {}
    for x in logins:
        if x.get("key"):
            keys = accounts.setdefault(x["user"], [])
            if x["key"] not in keys:
                keys.append(x["key"])
    if not accounts:
        return {}
    if os.geteuid() == 0:
        answer = comments_of(accounts)
    else:
        answer = privileged("key_comments", {"accounts": accounts}) or {}
    return {(user, key): clean_name(name) for user, found in answer.items() for key, name in found.items() if name}


# ── for the finding ──────────────────────────────────────────────────────────
def annotate(logged_in, window_logins, sessions, epoch):
    """The `who` texts of SSH sessions with the key, the person and the time of their login; 'name' is added to the
    logins of the journal around the change. The part before the comma stays as it was: the server reads the address."""
    at = sessions.at(epoch) if logged_in else {}
    found = [x for logins in at.values() for x in logins if x]
    known = names(window_logins + found)
    for x in window_logins:
        name = known.get((x["user"], x["key"]))
        if name:
            x["name"] = name
    if logged_in is None:
        return None
    out = []
    for text in logged_in:
        if text not in at:
            out.append(text)
        for login in at.get(text, []):
            if login is None:
                out.append("%s: %s" % (text, _NOT_FOUND))
                continue
            name = known.get((login["user"], login["key"]))
            how = " ".join(x for x in (login["method"], login["key"]) if x)
            out.append("%s: %s%s %s" % (text, '"%s" ' % name if name else "", how,
                                        datetime.fromtimestamp(login["at"], timezone.utc).strftime('%Y-%m-%d %H:%M UTC')))
    return out[:_MAX_SESSIONS]
