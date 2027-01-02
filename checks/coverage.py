"""What this agent actually watches: the checks switched on, those whose tool is not installed and those that keep
failing to read their data. Sent to Sentinel when it changes (and once a day), and shown by --doctor."""
import hashlib
import json
import shutil
import time

HOUR, DAY = 3600, 86400
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# (section, switch, on when not set, programs of which one is needed)
TOOLS = (
    ("storage", "monitor_wearout", False, ("smartctl",)),
    ("storage", "monitor_disk_health", False, ("smartctl",)),
    ("network", "monitor_reachability", False, ("ping",)),
    ("netconfig", "firewall", False, ("nft", "iptables")),
    ("security", "monitor_ports", False, ("ss",)),
    ("security", "fail2ban_stats", False, ("fail2ban-client",)),
    ("security", "check_needrestart", False, ("needrestart",)),
    ("security", "ssl_certs", False, ("openssl",)),
    ("system", "monitor_time_sync", False, ("timedatectl",)),
    ("decoy", "audit", True, ("ausearch",)),
)
# checks that run although the configuration says nothing about them
_DEFAULT_ON = ("agent_protect", "decoy", "hw_metrics", "posture")
_LISTS = (("services",), ("mounts",), ("security", "ssl_certs"), ("network", "http_checks"), ("network", "ping_targets"))


def _section(checks, name):
    value = checks.get(name)
    return value if isinstance(value, dict) else {}


def enabled(config):
    checks = (config or {}).get("checks") or {}
    out = {name for name in _DEFAULT_ON if _section(checks, name).get("enabled", True) is not False}
    for name, section in checks.items():
        if isinstance(section, dict):
            out.update("%s.%s" % (name, key) for key, value in section.items() if value is True and key != "enabled")
            if section.get("enabled") is True:
                out.add(name)
    for path in _LISTS:
        value = checks
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
        if value:
            out.add(".".join(path))
    return sorted(out)


def missing_tools(config, virtual=False):
    """{check: "a, b is not installed"} for the switched on checks that have none of their programs."""
    checks = (config or {}).get("checks") or {}
    out = {}
    for section, switch, default, tools in TOOLS:
        if section == "decoy" and _section(checks, section).get("enabled", True) is False:
            continue
        if not _section(checks, section).get(switch, default) or (virtual and tools == ("smartctl",)):
            continue
        if not any(shutil.which(tool, path=_PATH) for tool in tools):
            out["%s.%s" % (section, switch)] = "%s is not installed" % " or ".join(tools)
    return out


def payload(agent):
    """The report when it is due (changed, or a day old), else None. `sent(agent)` confirms the delivery."""
    now = time.monotonic()
    if now - getattr(agent, "_coverage_at", -HOUR) >= HOUR:      # looking for programs once an hour is enough
        agent._coverage_at = now
        agent._coverage_tools = missing_tools(agent.config, getattr(agent, "is_virtual", False))
    from checks import HELPER_FAIL_LIMIT
    breaker = getattr(agent, "_breaker", None)
    paused = breaker.paused_names() if breaker is not None else []
    body = {"enabled": enabled(agent.config), "missing": getattr(agent, "_coverage_tools", {}),
            # a paused check does not watch anything either
            "failing": sorted([k for k, n in getattr(agent, "_helper_fails", {}).items() if n >= HELPER_FAIL_LIMIT]
                              + paused)}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    last = getattr(agent, "_coverage_sent", None)
    if last and last[0] == digest and now - last[1] < DAY:
        return None
    return dict(body, hash=digest)


def sent(agent, report):
    agent._coverage_sent = (report["hash"], time.monotonic())
