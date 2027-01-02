"""Circuit breaker for the checks (A23).

Before: an exception in ANY check ended the whole cycle (nothing was sent, not even the heartbeat) and came back every
minute; a check that hangs for minutes delayed all the others and made the server see the agent as offline. Now every
check runs on its own: one that fails or is too slow several times in a row is paused for a while, the rest carries on,
and the pause is reported once as a finding (check names only, so the delta filter does not see a new message each time).

A check that looks for an attack is paused for a much shorter time (pause_security_min): whoever can slow it down with
a flood of processes or files must not switch it off for an hour.

    agent_core:
      check_breaker: {enabled: true, slow_sec: 120, failures: 3, pause_min: 60, pause_security_min: 10}
"""
import time

DEFAULTS = {"enabled": True, "slow_sec": 120.0, "failures": 3, "pause_min": 60.0, "pause_security_min": 10.0}
# modules whose checks detect attacks
SECURITY_MODULES = ("checks.security", "checks.tamper", "checks.selfprotect", "checks.tokenwatch", "checks.netconfig",
                    "checks.rootlogins", "checks.escalation", "checks.decoy", "checks.netsuid", "checks.ai")


def settings(config):
    c = ((config or {}).get("agent_core") or {}).get("check_breaker") or {}
    out = dict(DEFAULTS)
    import math
    for k, cast in (("slow_sec", float), ("failures", int), ("pause_min", float), ("pause_security_min", float)):
        try:
            v = cast(c.get(k, out[k]))
            if v > 0 and math.isfinite(v):
                out[k] = v
        except (TypeError, ValueError, OverflowError):
            pass
    out["enabled"] = c.get("enabled", True) is not False
    return out


class Breaker:
    def __init__(self, cfg=None, clock=time.monotonic):
        self.cfg = cfg or dict(DEFAULTS)
        self.clock = clock
        self.bad = {}            # check -> consecutive bad runs
        self.until = {}          # check -> paused until (clock time)
        self.why = {}            # check -> "failed" | "too slow"

    def paused(self, name):
        if not self.cfg["enabled"]:
            return False
        end = self.until.get(name)
        if end is None:
            return False
        if self.clock() < end:
            return True
        del self.until[name]      # the pause is over: it gets one run, and is paused again at once if it is still bad
        self.bad[name] = self.cfg["failures"] - 1
        return False

    def record(self, name, seconds, failed, security=False):
        """Called after every run of a check."""
        if not self.cfg["enabled"]:
            return
        slow = seconds > self.cfg["slow_sec"]
        if not (failed or slow):
            self.bad[name] = 0
            self.why.pop(name, None)
            return
        self.bad[name] = self.bad.get(name, 0) + 1
        if self.bad[name] >= self.cfg["failures"]:
            minutes = self.cfg["pause_min"]
            if security:
                minutes = min(minutes, self.cfg.get("pause_security_min", DEFAULTS["pause_security_min"]))
            self.until[name] = self.clock() + minutes * 60
            self.why[name] = "failed" if failed else "too slow"
            self.bad[name] = 0

    def paused_names(self):
        now = self.clock()
        return sorted(n for n, end in self.until.items() if now < end)

    def finding(self):
        """(status, message) for the report. The text names the checks and nothing that changes from cycle to cycle."""
        names = self.paused_names()
        if names:
            return "WARNING", ("Checks paused after repeatedly failing or running too slow: %s. The other checks carry on; "
                               "they run again after the pause." % ", ".join(names))
        return "OK", "All checks are running."
