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


_ZAVAZNOSTI = {"CRIT": "CRITICAL", "CRITICAL": "CRITICAL", "WARN": "WARNING", "WARNING": "WARNING",
               "INFO": "INFO", "OK": "OK"}


def norm_severity(value, default="WARNING"):
    """Zavaznost z configu na tvar, kterym ji agent posila serveru.

    Config bere i zkratky (CRIT, WARN). Driv sly serveru doslova jako stav
    "CRIT", ktery server nepoznal jako kriticky — vypadek kritickeho svazku
    se tvaril jako bezne hlaseni."""
    return _ZAVAZNOSTI.get(str(value or default).strip().upper(), default)


# ── Politika zavaznosti (prisny model, 2026-12-04) ──────────────────────────
# CRITICAL jen znamky utoku. Hardware a provoz nejvys WARNING. Udrzba INFO.
# Uplatni se centralne pri odesilani, aby jednotlive kontroly (i config
# sluzeb/mountu s CRITICAL) model nemohly obejit.
UDRZBA = {
    "agent_security_vulnerability_scan", "agent_security_reboot_required",
    "agent_security_needrestart", "agent_security_unattended_upgrades",
    "agent_security_kernel_cve", "agent_ssl_cert_monitor",
    "agent_process_zombie_monitor", "agent_kernel_taint_monitor",
}
# (plugin, target) — kde CRITICAL zustava: znamky utoku
_UTOK = {
    ("agent_security_suspicious_activity", "processes"),       # reverse shell, tezba, exec z /tmp, smazany binar
    ("agent_security_suspicious_activity", "ld_preload"),      # rootkit (/etc/ld.so.preload)
    ("agent_security_suspicious_activity", "uid0_accounts"),   # UID 0 mimo roota
    ("agent_security_suspicious_activity", "suid_binaries"),   # SUID v /tmp
}


def apply_severity_policy(event):
    """Vrati udalost se zavaznosti podle modelu (OK a INFO se nemeni)."""
    st = str(event.get("status", "")).upper()
    if st not in ("CRITICAL", "WARNING"):
        return event
    plugin = event.get("plugin", "")
    if plugin in UDRZBA:
        nove = "INFO"
    elif st == "CRITICAL" and (plugin, event.get("target")) not in _UTOK:
        nove = "WARNING"
    else:
        nove = st
    if nove != st:
        event = dict(event, status=nove)
    return event
