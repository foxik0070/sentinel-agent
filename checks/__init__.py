"""Check registry for the Sentinel Agent.

Check mixin modules (security, storage, kernel, system, services) decorate their
top-level check methods with @register_check(order). SentinelAgent.run_loop then
iterates registered_check_names() instead of a hand-maintained list, so adding a
check is a one-line decorator, not an edit in three places.
"""

import os
import shutil

CHECK_REGISTRY = []


def register_check(order):
    """Register a check method to run in run_loop at the given order position."""
    def decorator(func):
        CHECK_REGISTRY.append((order, func.__name__))
        return func
    return decorator


def registered_check_names():
    """Check method names sorted by their registered order."""
    return [name for _, name in sorted(CHECK_REGISTRY)]


_SEVERITIES = {"CRIT": "CRITICAL", "CRITICAL": "CRITICAL", "WARN": "WARNING", "WARNING": "WARNING",
               "INFO": "INFO", "OK": "OK"}


def norm_severity(value, default="WARNING"):
    """Normalise a configured severity to the form the agent sends to the server.

    The config also accepts aliases (CRIT, WARN). They used to reach the server
    verbatim as status "CRIT", which the server did not recognise as critical —
    an outage of a critical mount looked like an ordinary report."""
    return _SEVERITIES.get(str(value or default).strip().upper(), default)


# ── Severity policy (strict model) ──────────────────────────────────────────
# CRITICAL only for signs of an attack. Hardware and operations at most
# WARNING. Maintenance INFO. Applied centrally when sending, so individual
# checks (or a service/mount config with CRITICAL) cannot bypass the model.
# Pending security updates are NOT in this set: an update with a Critical or Important advisory
# (typically a kernel) is a real exposure until it is installed, so it keeps WARNING (a Critical
# advisory arrives as CRITICAL and is lowered to WARNING below; CRITICAL stays reserved for attacks).
# Updates that are merely pending (low advisories, a long list) are sent as INFO by the check itself.
MAINTENANCE = {
    "agent_security_reboot_required",
    "agent_security_needrestart", "agent_security_unattended_upgrades",
    "agent_security_kernel_cve", "agent_ssl_cert_monitor",
    "agent_process_zombie_monitor", "agent_kernel_taint_monitor",
}
# (plugin, target) — where CRITICAL stays: signs of an attack
_ATTACK = {
    ("agent_security_suspicious_activity", "processes"),       # reverse shell, mining, exec from /tmp, deleted binary
    ("agent_security_suspicious_activity", "ld_preload"),      # rootkit (/etc/ld.so.preload)
    ("agent_security_suspicious_activity", "uid0_accounts"),   # UID 0 other than root
    ("agent_security_suspicious_activity", "suid_binaries"),   # SUID in /tmp
    ("agent_self_integrity", "files"),                         # the agent's own files were changed
    ("agent_self_tamper", "tracer"),                           # somebody is attached to the agent with ptrace
    ("agent_self_tamper", "injected"),                         # a library from a writable place is mapped into the agent
    ("agent_self_tamper", "preload"),                          # LD_PRELOAD in the agent's environment
    ("agent_security_auth_ban", "blocked"),                    # sources banned for brute force: a human closes it
    ("agent_audit_log", "reactions"),                          # the record of the agent's reactions was altered
    ("agent_log_integrity", "files"),                          # wtmp/btmp/auth log truncated or deleted (covering tracks)
}


def apply_severity_policy(event):
    """Return the event with severity per the model (OK and INFO are unchanged)."""
    st = str(event.get("status", "")).upper()
    if st not in ("CRITICAL", "WARNING"):
        return event
    plugin = event.get("plugin", "")
    if plugin in MAINTENANCE:
        new_status = "INFO"
    elif st == "CRITICAL" and (plugin, event.get("target")) not in _ATTACK:
        new_status = "WARNING"
    else:
        new_status = st
    if new_status != st:
        event = dict(event, status=new_status)
    if plugin == "agent_security_vulnerability_scan" and st == "CRITICAL" and "severity" not in event:
        # A Critical advisory (typically a kernel) is lowered from CRITICAL (reserved for attacks)
        # to WARNING, but it must not read as a low-priority maintenance item on the server.
        event = dict(event, severity="high")
    return event


# ── Load on the host ────────────────────────────────────────────
# Heavy checks (whole-filesystem find, rpm -Va, debsums) must not slow down the machine they watch: they run at the
# lowest CPU and IO priority and wait while the host is busy (1-minute load per core above intervals.load_shed_ratio,
# default 0.8; 0 switches it off). A check that keeps waiting runs anyway after intervals.load_shed_max_defer cycles
# (default 1440, about a day), so a permanently busy host is still checked.
def low_priority(cmd):
    """The command prefixed with nice and ionice (idle class) where they exist; an unknown command stays as it is, so
    the caller still gets FileNotFoundError for a tool that is not installed."""
    cmd = list(cmd)
    if not shutil.which(cmd[0]):
        return cmd
    prefix = []
    if shutil.which("nice"):
        prefix += ["nice", "-n", "19"]
    if shutil.which("ionice"):
        prefix += ["ionice", "-c3"]
    return prefix + cmd


def host_busy(config):
    limit = float(((config or {}).get('intervals') or {}).get('load_shed_ratio', 0.8) or 0)
    if limit <= 0:
        return False
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        return False
    return load / float(os.cpu_count() or 1) > limit


def defer_heavy(agent, key):
    """True = the heavy check `key` should wait for the next cycle."""
    cfg = getattr(agent, 'config', None) or {}
    waited = getattr(agent, '_heavy_deferred', None)
    if waited is None:
        waited = agent._heavy_deferred = {}
    if not host_busy(cfg):
        waited.pop(key, None)
        return False
    maximum = int((cfg.get('intervals') or {}).get('load_shed_max_defer', 1440))
    if waited.get(key, 0) >= maximum:
        waited.pop(key, None)
        return False
    waited[key] = waited.get(key, 0) + 1
    return True
