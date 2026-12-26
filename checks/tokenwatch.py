"""Who read the agent configuration, which holds the token (A25).

A read leaves no trace in the file, so the only witness is the kernel's audit subsystem. The administrator adds a watch
once (the key below is what this check looks for):

    auditctl -w /etc/sentinel/agent_config.yaml -p r -k sentinel_agent_cfg
    # permanent: the same line in /etc/audit/rules.d/sentinel-agent.rules

The agent then reads the events with `ausearch`. A read by the agent itself, by its own child processes (it runs `rpm -V`
on itself) and by the programs listed in `checks.agent_protect.token_readers` is normal; anything else is reported with
the program and the user. Without that rule (or without auditd) the check says nothing at all: it must not open a finding
that can never be closed.
"""
import os
import re
import subprocess
import time

from checks import ausearch_ok, helper_health, register_check

KEY = "sentinel_agent_cfg"
_FIELD = re.compile(r'\b(\w+)=("[^"]*"|\S+)')


def _num(v):
    """An integer field of an audit record; a damaged or hostile value is 0, never an exception."""
    return int(v) if v and str(v).isdigit() else 0


def parse_events(text):
    """SYSCALL records of `ausearch --raw` for our key: [{'ts','serial','pid','ppid','uid','auid','exe','comm'}]."""
    out = []
    for line in (text or "").splitlines():
        if not line.startswith("type=SYSCALL"):
            continue
        m = re.search(r"audit\((\d+)\.\d+:(\d+)\)", line)
        if not m:
            continue
        f = {k: v.strip('"') for k, v in _FIELD.findall(line)}
        if f.get("key", "").strip('"') != KEY:
            continue
        out.append({"ts": int(m.group(1)), "serial": m.group(2), "pid": _num(f.get("pid")),
                    "ppid": _num(f.get("ppid")), "uid": f.get("uid", ""), "auid": f.get("auid", ""),
                    "exe": f.get("exe", ""), "comm": f.get("comm", ""), "success": f.get("success", "yes")})
    return out


def foreign_readers(events, own_pid, since, allowed_exes=(), helper_pids=()):
    """Readers that are not the agent, its children, its root helper, or an allowed program, newer than `since`."""
    allowed = set(allowed_exes)
    found = {}
    for e in events:
        if e["ts"] < since or e["pid"] == own_pid or e["ppid"] == own_pid or e["exe"] in allowed or e["pid"] in helper_pids:
            continue
        who = "uid %s" % e["uid"] if e["auid"] in ("4294967295", "unset", "-1", "") else "login uid %s" % e["auid"]
        found[(e["exe"] or e["comm"], who)] = found.get((e["exe"] or e["comm"], who), 0) + 1
    return found


def read_events():
    """{"watch": bool, "raw": text or None}; None means the audit log could not be read, never "nobody". Also run by
    the root helper, whose standard input is its socket: ausearch must not take that for its input."""
    try:
        rules = subprocess.run(["auditctl", "-l"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
    except FileNotFoundError:
        return {"watch": False, "raw": None}            # no auditd on this host
    except (OSError, subprocess.SubprocessError):
        return {"watch": True, "raw": None}
    if rules.returncode != 0 or KEY not in rules.stdout:     # no working audit here (containers) or no rule
        return {"watch": False, "raw": None}
    try:
        p = subprocess.run(["ausearch", "--input-logs", "-k", KEY, "--raw", "-ts", "recent"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, errors="backslashreplace", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return {"watch": True, "raw": None}
    return {"watch": True, "raw": p.stdout[-600000:] if ausearch_ok(p) else None}


class TokenWatchChecks:
    @register_check(490)
    def check_token_reads(self):
        cfg = (self.config.get("checks", {}) or {}).get("agent_protect", {}) or {}
        if cfg.get("token_reads", True) is False:
            return []
        if not hasattr(self, "_tw_start"):
            self._tw_start = int(time.time())
        if os.geteuid() != 0:
            from checks import privileged
            answer = privileged("token_reads")          # ausearch needs root
        else:
            answer = read_events()
        what = "The check of who read the agent configuration"
        if answer is None or (answer["watch"] and answer["raw"] is None):
            return helper_health(self, "token_reads", what, False)
        health = helper_health(self, "token_reads", what, True)
        if not answer["watch"]:
            return health                               # no watch configured: nothing to report on
        raw = answer["raw"]
        import root_helper
        readers = foreign_readers(parse_events(raw), os.getpid(), self._tw_start, cfg.get("token_readers") or (),
                                  root_helper.HELPER_PIDS)
        if readers:
            who = "; ".join("%s (%s)" % k for k in sorted(readers))
            msg = ("The agent configuration, which holds the token, was read by another program: %s. If that was not you or "
                   "your automation, treat the token as stolen and rotate it." % who)
            status = "WARNING"
        else:
            msg, status = "Nobody else has read the agent configuration.", "OK"
        if self.should_report("tamper:token_reads", msg):
            health.append({"plugin": "agent_self_tamper", "target": "token_reads", "status": status, "message": msg})
        return health
