"""Local, tamper-evident record of what the agent did (A19).

Every reaction that was carried out (or refused in `execute` mode) is appended to `reactions.log` in the state
directory, one JSON line per action: when, what trigger, which steps against whom, the result, the approval id and
the hash of the PREVIOUS line. Changing, deleting or inserting a line breaks the chain, and the agent says so once an
hour (`agent_audit_log`, CRITICAL). The record survives when the server is unreachable.

Limit of a chain: the newest line has nothing after it to vouch for it, and a line changed BEFORE the next one is
appended is simply built on. The report therefore carries the number of entries and the head hash, so the server keeps a
fingerprint of the record that an attacker on this machine cannot rewrite.

It is not `chattr +a`: that needs CAP_LINUX_IMMUTABLE, which the agent's unit deliberately does not have. A hash chain
does not stop somebody with root from deleting the file, but it makes any edit visible, and every entry also travels to
the server in the finding of the reaction.
"""
import fcntl
import hashlib
import json
import os
import time

from checks import privileged, register_check

NAME = "reactions.log"
MAX_SIZE = 5 * 1024 * 1024            # then the file is renamed to <name>.1 and the chain goes on in a new one
GENESIS = "0" * 64
_DIR = "/var/lib/sentinel"


def set_dir(path):
    global _DIR
    _DIR = path or _DIR


def path():
    return os.path.join(_DIR, NAME)


def _line_hash(body):
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _last_hash(f):
    """Hash of the last complete line of the open file (GENESIS for an empty file)."""
    f.seek(0, os.SEEK_END)
    size = f.tell()
    if not size:
        return GENESIS
    f.seek(max(0, size - 65536))
    lines = f.read().decode("utf-8", "replace").splitlines()
    for line in reversed(lines):
        if line.strip():
            return _line_hash(line)
    return GENESIS


def _previous(f, file):
    """The hash the next line of `file` (open as f) has to carry: of its last line, or, when it is new, of the last line
    of the rotated one."""
    last = _last_hash(f)
    if last == GENESIS:
        try:
            with open(file + ".1", "rb") as old:
                return _last_hash(old)
        except OSError:
            pass
    return last


def _open_locked(file):
    """The record open for appending and locked; opened again when somebody rotated it while this one waited."""
    while True:
        fd = os.open(file, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        f = os.fdopen(fd, "r+b")
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            if os.stat(file).st_ino == os.fstat(f.fileno()).st_ino:
                return f
        except FileNotFoundError:
            pass
        f.close()


def append(entry, file=None):
    """Adds one entry. Never raises: a record that cannot be written must not stop the reaction it describes
    (the failure is printed, and the missing line is itself visible as a gap in the server's findings)."""
    file = file or path()
    try:
        os.makedirs(os.path.dirname(file), mode=0o700, exist_ok=True)
        f = _open_locked(file)
        if f.seek(0, os.SEEK_END) > MAX_SIZE:
            os.replace(file, file + ".1")
            f.close()
            f = _open_locked(file)
        with f:
            prev = _previous(f, file)
            rec = dict(entry, ts=time.strftime("%Y-%m-%dT%H:%M:%S%z"), prev=prev)
            f.seek(0, os.SEEK_END)
            f.write((json.dumps(rec, sort_keys=True, default=str) + "\n").encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        return True
    except Exception as e:
        print("[-] reaction audit not written: %s: %s" % (type(e).__name__, e), flush=True)
        return False


def head(file=None):
    """Hash of the last line: a fingerprint of the whole record up to now (GENESIS when empty)."""
    try:
        with open(file or path(), "rb") as f:
            return _previous(f, file or path())
    except OSError:
        return GENESIS


def verify(file=None):
    """(ok, lines, problem): problem names the first broken line. Read line by line, the rotated file first."""
    file = file or path()
    prev, n = None, 0
    for part, name in ((file + ".1", "line %d of the rotated file"), (file, "line %d")):
        try:
            with open(part, "rb") as f:
                for i, raw in enumerate(f, 1):
                    line = raw.decode("utf-8", "replace").rstrip("\n")
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                        told = rec.get("prev")
                    except (ValueError, AttributeError):
                        return False, n, name % i + " is not valid"
                    # the first line of the rotated file follows one that is gone with the rotation before
                    if told != (prev or GENESIS) and not (prev is None and part != file):
                        return False, n, name % i + (" does not follow the previous one (a line was changed, removed or "
                                                     "inserted)")
                    prev = _line_hash(line)
                    n += 1
        except FileNotFoundError:
            continue
        except OSError as e:
            return False, n, "cannot read: %s" % e
    return True, n, ""


def audited(kind):
    """Decorator for the functions that carry out a reaction: records the outcome of every call in `execute` mode."""
    def deco(fn):
        def wrapper(plan, cfg, *a, **k):
            result = fn(plan, cfg, *a, **k)
            try:
                if isinstance(result, dict) and (result.get("executed") or result.get("mode") == "execute") and plan.get("steps"):
                    append({"kind": kind, "trigger": plan.get("trigger") or plan.get("playbook"),
                            "user": plan.get("user"), "host": plan.get("host"),
                            "steps": [{k2: v for k2, v in st.items() if k2 != "message"} for st in plan.get("steps", [])][:20],
                            "executed": bool(result.get("executed")), "refused": result.get("refused"),
                            "reference": k.get("reference", "")})
            except Exception as e:
                print("[-] reaction audit failed: %s" % e, flush=True)
            return result
        wrapper.__name__ = fn.__name__
        wrapper.__doc__ = fn.__doc__
        wrapper.__wrapped__ = fn
        return wrapper
    return deco


class AuditLogChecks:
    @register_check(460)
    def check_agent_audit_log(self):
        """Hourly: is the chain of the local record intact.

        Without root the agent delegates every reaction to the root helper, which keeps ITS OWN chain (the agent's own
        directory stays empty): that one is asked over the read socket instead.
        """
        last = getattr(self, "_audit_checked", 0.0)
        if time.monotonic() - last < 3600 and last:
            return []
        self._audit_checked = time.monotonic()
        ok, n, why = verify()
        where = path()
        if ok and os.geteuid() != 0:
            remote = privileged("audit_chain")
            if remote is not None:
                ok, n, why = remote["ok"], n + remote["lines"], remote["why"]
                where = "root helper"
        if ok:
            # The count and the head hash go to the server with the report: a copy of the record's fingerprint outside this
            # machine, which is what covers the one thing a chain cannot (the newest line, changed before another follows).
            msg, status = ("The local record of reactions is intact (%d entries, head %s)." % (n, head()[:12])), "OK"
        else:
            status = "CRITICAL"
            msg = ("The local record of the agent's reactions (%s) was tampered with or damaged: %s." % (where, why))
        if self.should_report("audit:log", msg):
            return [{"plugin": "agent_audit_log", "target": "reactions", "status": status, "message": msg}]
        return []
