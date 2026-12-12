"""Check registry for the Sentinel Agent.

Check mixin modules (security, storage, kernel, system, services) decorate their
top-level check methods with @register_check(order). SentinelAgent.run_loop then
iterates registered_check_names() instead of a hand-maintained list, so adding a
check is a one-line decorator, not an edit in three places.
"""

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
MAINTENANCE = {
    "agent_security_vulnerability_scan", "agent_security_reboot_required",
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
    return event
