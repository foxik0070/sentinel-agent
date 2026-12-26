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


def append(entry, file=None):
    """Adds one entry. Never raises: a record that cannot be written must not stop the reaction it describes
    (the failure is printed, and the missing line is itself visible as a gap in the server's findings)."""
    file = file or path()
    try:
        os.makedirs(os.path.dirname(file), mode=0o700, exist_ok=True)
        fd = os.open(file, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            prev = _last_hash(f)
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
            return _last_hash(f)
    except OSError:
        return GENESIS


def verify(file=None):
    """(ok, lines, problem): problem names the first broken line."""
    file = file or path()
    try:
        with open(file, "rb") as f:
            data = f.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return True, 0, ""
    except OSError as e:
        return False, 0, "cannot read: %s" % e
    prev, n = GENESIS, 0
    for i, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            return False, n, "line %d is not valid" % i
        if rec.get("prev") != prev:
            return False, n, "line %d does not follow the previous one (a line was changed, removed or inserted)" % i
        prev = _line_hash(line)
        n += 1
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
