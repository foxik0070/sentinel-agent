"""Check registry for the Sentinel Agent.

Check mixin modules (security, storage, kernel, system, services) decorate their
top-level check methods with @register_check(order). SentinelAgent.run_loop then
iterates registered_check_names() instead of a hand-maintained list, so adding a
check is a one-line decorator, not an edit in three places.
"""

import os
import shutil
import time

class HelperUnavailable(Exception):
    """The root helper gave no answer. Not the same as an empty answer: nothing may be concluded from it."""


# Config sections that are dictionaries. An empty section in YAML (`agent_core:`
# with no content) loads as None and every self.config.get('agent_core', {}).get(...)
# then fails with AttributeError — the agent ended in a restart loop when a tool
# removed the last key of a section from the config.
_SECTIONS = {
    'agent_core', 'sentinel_api', 'intervals', 'checks', 'response', 'playbooks',
    'temperature', 'hardware', 'storage', 'memory', 'kernel', 'system', 'ai',
    'network', 'security', 'netconfig', 'user_load', 'auth_failures', 'backup', 'pbs', 'hw_metrics',
    'auto_response', 'evidence', 'limits', 'never_lock', 'ai_processes',
    'compromised_account', 'decoy', 'cluster_host', 'network_suid',
}


def normalize_sections(cfg):
    """Replace empty sections (None) with {} — at every depth, in place."""
    if not isinstance(cfg, dict):
        return cfg
    for k, v in list(cfg.items()):
        if v is None and k in _SECTIONS:
            cfg[k] = {}
        elif isinstance(v, dict):
            normalize_sections(v)
    return cfg


def privileged(operation, args=None, timeout=30):
    """For an agent that does not run as root: the answer of the root helper, else None (then ask the system directly)."""
    if os.geteuid() == 0:
        return None
    import root_helper
    if timeout == 30:
        return root_helper.ask(operation, args=args)
    return root_helper.ask(operation, args=args, timeout=timeout)


def ausearch_ok(result):
    """True when the search was made. Exit 1 means no match: ausearch says "<no matches>" or (4.0.2 with
    --input-logs --raw) nothing at all; an error comes with its reason on stderr."""
    if result.returncode != 1:
        return result.returncode == 0
    return "<no matches>" in result.stderr or not (result.stdout or result.stderr.strip())


PRIVILEGE_TTL = 600
_privilege = {"at": 0.0, "value": None}


def has_capabilities(status_path="/proc/self/status"):
    """True when this process holds any effective capability (ambient ones are among them)."""
    try:
        with open(status_path) as f:
            for line in f:
                if line.startswith("CapEff:"):
                    return int(line.split()[1], 16) != 0
    except (OSError, ValueError, IndexError):
        pass
    return False


def measure_privilege():
    """The rights this process really runs with, sent with every report: "root" (uid 0), "limited" (not root, but it
    holds capabilities or the root helper answers it) or "none"."""
    if os.geteuid() == 0:
        return "root"
    now = time.time()
    if _privilege["value"] is None or now - _privilege["at"] > PRIVILEGE_TTL:
        limited = has_capabilities()
        if not limited:
            try:
                import root_helper
                limited = root_helper.ask("ping", timeout=5) == "pong"
            except Exception:                                 # noqa: BLE001 - a report is never lost over this
                limited = False
        _privilege.update(at=now, value="limited" if limited else "none")
    return _privilege["value"]


HELPER_FAIL_LIMIT = 3


def helper_health(agent, part, what, ok):
    """The finding "this check is not running" after repeated failures to get its data, and its end."""
    fails = agent.__dict__.setdefault("_helper_fails", {})
    key = "helper:" + part
    if ok:
        fails[part] = 0
        if "not running" not in str(getattr(agent, "last_reported_states", {}).get(key, "")):
            return []
        status, msg = "OK", "%s is running again." % what
    else:
        fails[part] = fails.get(part, 0) + 1
        if fails[part] < HELPER_FAIL_LIMIT:
            return []
        status = "WARNING"
        msg = "%s is not running: the data it needs could not be read (see journalctl -u 'sentinel-agent-root@*')." % what
    if not agent.should_report(key, msg):
        return []
    return [{"plugin": "agent_root_helper", "target": part, "status": status, "message": msg}]


def config_entries(agent, section, entries, field):
    """(the entries of a configured list that are mappings with `field`, the events to report). An entry that is not
    (plain text, a missing name) is skipped alone and named in a finding, so it does not stop the whole check."""
    items = entries if isinstance(entries, list) else ([entries] if entries else [])
    good, bad = [], []
    for number, item in enumerate(items, 1):
        if isinstance(item, dict) and isinstance(item.get(field), (str, int)) and str(item.get(field)):
            good.append(item)
        else:
            bad.append(str(number))
    key = "config:entries:" + section
    if not bad and key not in agent.last_reported_states:
        return good, []
    status = "WARNING" if bad else "OK"
    msg = ("%s: entry number %s has no \"%s\" and is not checked." % (section, ", ".join(bad), field)) if bad else \
        "%s: every entry is checked." % section
    if not agent.should_report(key, msg):
        return good, []
    return good, [{"plugin": "agent_config_entries", "target": section, "status": status, "message": msg}]


# intervals.<key>: (default, lowest, highest). Text would end the agent in time.sleep, zero would keep a processor busy.
INTERVALS = {"metrics_push_sec": (60, 5, 3600), "boot_delay_sec": (90, 0, 900)}


def interval_setting(config, key):
    """The seconds of intervals.<key>: the default for what is no number, bounded otherwise."""
    default, low, high = INTERVALS[key]
    value = ((config or {}).get('intervals') or {}).get(key, default)
    try:
        value = float(value)
    except (TypeError, ValueError):
        return default
    if value != value or isinstance(((config or {}).get('intervals') or {}).get(key), bool):
        return default
    return min(high, max(low, value))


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
    ("agent_security_web_roots", "web_roots"),                 # a script with the traits of a web shell
    ("agent_decoy_read", "file"),                              # somebody read the decoy file
    ("agent_security_auth_ban", "blocked"),                    # sources banned for brute force: a human closes it
    ("agent_audit_log", "reactions"),                          # the record of the agent's reactions was altered
    ("agent_log_integrity", "files"),                          # wtmp/btmp/auth log truncated or deleted (covering tracks)
}


# plugins whose every CRITICAL target is one (the target carries the account name or the container number)
_ATTACK_PLUGINS = {"agent_security_escalation", "agent_decoy_read"}


def apply_severity_policy(event):
    """Return the event with severity per the model (OK and INFO are unchanged)."""
    st = str(event.get("status", "")).upper()
    if st not in ("CRITICAL", "WARNING"):
        return event
    plugin = event.get("plugin", "")
    if plugin in MAINTENANCE:
        new_status = "INFO"
    elif st == "CRITICAL" and (plugin, event.get("target")) not in _ATTACK and plugin not in _ATTACK_PLUGINS:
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


def cpu_total():
    """Processors of the machine the load belongs to. A container sees the load of its whole host, but only its own
    processors: one with a single core would look overloaded for ever."""
    count = os.cpu_count() or 1
    try:
        with open("/sys/devices/system/cpu/present") as f:
            return max(count, sum(int(b or a) - int(a) + 1 for a, _, b in (x.partition("-") for x in f.read().strip().split(","))))
    except (OSError, ValueError):
        return count


def host_busy(config):
    limit = float(((config or {}).get('intervals') or {}).get('load_shed_ratio', 0.8) or 0)
    if limit <= 0:
        return False
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        return False
    return load / float(cpu_total()) > limit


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
