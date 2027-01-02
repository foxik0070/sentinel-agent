"""Unknown and mistyped keys of agent_config.yaml.

A key the agent does not know is ignored by the checks, so a typo switches a check off without a word. What is found
here is only ever a warning: nothing in this module stops the agent."""
import difflib

B, N, S, L, D = "true or false", "a number", "text", "a list", "a mapping"
ANY = "any"


def _items(**keys):
    """A list of mappings with these keys (a plain text item is left alone)."""
    return [keys]


_PROTECT = ("allowed_dropins", "allowed_unit_paths")
_RESPONSE = {"approval": {"mode": S, "max_age_hours": N, "immediate_triggers": L}, "mode": S, "playbooks": D,
             "limits": D, "never_lock": D, "undo_dir": S, "fail2ban_jails": L, "fail2ban_jail": S,
             "protected_networks": L}

_SECURITY = dict(
    {k: B for k in (
        "monitor_root_logins", "root_logins_all", "monitor_ports", "check_system_updates", "forbid_user_ssh_keys",
        "scan_cves", "fail2ban_stats", "monitor_web_roots", "monitor_suspicious", "critical_files_extended",
        "pkg_integrity", "check_needrestart", "check_unattended_upgrades", "monitor_outbound", "monitor_priv_groups",
        "monitor_raw_sockets")},
    **{k: L for k in (
        "root_login_ignore_ips", "allowed_ports", "allowed_port_owners", "forbid_user_ssh_keys_allow", "web_roots",
        "ssl_certs", "ssl_ports", "suid_scan_exclude", "extra_critical_files", "critical_files_ignore", "suspicious_ignore",
        "suspicious_remote_ports", "promisc_allowed", "raw_socket_allow")})
_SECURITY.update({k: N for k in (
    "baseline_settle_seconds", "boot_low_seconds", "update_grace_hours", "fail2ban_threshold", "sudo_fail_threshold",
    "web_root_max_files", "ssl_warn_days", "ssl_crit_days", "pkg_integrity_cadence_cycles")})
_SECURITY.update({
    "auth_failures": {"enabled": B, "window_minutes": N, "threshold": N, "unit": S, "log_path": S, "severity": S,
                      "ignore_ips": L},
    "evidence": {"enabled": B, "collect": L},
    "auto_response": _RESPONSE,
    "response": _RESPONSE,
})

_THRESHOLD = {"hysteresis": N, "confirm_count": N}

_CHECKS = {
    "service_confirm_count": N, "service_transient_limit": N, "mount_timeout_seconds": N, "service_journal_lines": N,
    "services": _items(name=S, severity=S, confirm_count=N, transient_limit=N, expect=S),
    "mounts": _items(path=S, severity=S),
    "user_load": {"enabled": B, "cpu_percent": N, "rss_mb": N, "ignore_users": L, "severity": S},
    "temperature": dict(_THRESHOLD, enabled=B, warning=N, critical=N, sensor=S),
    "hardware": {"monitor_rpi_throttling": B, "monitor_fans": B, "monitor_readonly_remount": B, "readonly_mounts": L,
                 "nut_ups": S, "ignore_fans": L},
    "storage": dict(_THRESHOLD, enabled=B, paths=L, warn_percent=N, crit_percent=N, monitor_wearout=B, monitor_raid=B, monitor_fs_errors=B,
                    monitor_disk_health=B, include_image_filesystems=B),
    "memory": dict(_THRESHOLD, enabled=B, warn_percent=N, crit_percent=N, monitor_swap=B, swap_low_memory_percent=N,
                   swap_active_pages_per_sec=N),
    "kernel": {"taint_ignore_bits": L, "monitor_oom": B, "monitor_zombies": B, "max_zombies": N, "zombie_cycles": N,
               "monitor_io_hangs": B, "monitor_taint": B},
    "system": {"monitor_time_sync": B, "monitor_global_systemd": B, "systemd_ignore_units": L, "systemd_severity": D,
               "monitor_service_restarts": B, "service_restarts_warn": N, "service_restarts_ignore": L, "timers": _items(name=S, max_age_hours=N),
               "pressure_warn_percent": {"cpu": N, "io": N, "memory": N}},
    "network": {"monitor_dns": B, "dns_test_domain": S, "monitor_conntrack": B, "monitor_reachability": B,
                "ping_targets": L, "ping_gateway": B, "ping_max_latency_ms": N, "monitor_ip_change": B,
                "monitor_mdns_conflict": B, "bandwidth_warn_mbps": N, "bandwidth_ifaces": L,
                "monitor_interface_errors": B, "interface_errors_warn": N, "conntrack_warn_percent": N,
                "conntrack_crit_percent": N, "conntrack_hysteresis": N,
                "http_checks": _items(url=S, expect_status=N, max_latency_ms=N)},
    "netconfig": {"firewall": B, "routes": B, "vpn": B, "dns": B, "severity": S, "severity_default_route": S,
                  "severity_nameserver": S, "vpn_severity": S, "vpn_allowed_interfaces": L, "vpn_allowed_users": L,
                  "vpn_allowed_tools": L, "resolv_path": S},
    "security": _SECURITY,
    "containers": {"enabled": B, "allow": L, "runtime": ANY},
    "decoy": {"enabled": B, "path": S, "secret": S, "url": S, "audit": B, "ignore_exe": L, "containers": B},
    "network_suid": {"enabled": B, "paths": L, "exclude": L, "fs_types": L, "interval_minutes": N, "time_budget_sec": N,
                     "max_entries": N, "entries_per_second": N, "max_pending_dirs": N},
    "agent_protect": dict({k: (L if k in _PROTECT else B) for k in _PROTECT + (
        "config", "config_copies", "event_loss", "integrity", "package_rights", "restart", "settings", "unit",
        "tamper", "log_integrity", "audit_writing", "token_reads", "package_restart_note")},
        allowed_mapped_paths=L, log_files=L, log_services=L, token_readers=L),
    "posture": {"enabled": B, "interval_hours": N},
    "inventory": {"enabled": B, "interval_hours": N},
    "cluster_host": {"enabled": B, "interval_sec": N, "top_users_threshold_pct": N, "ipmi": B,
                     "easybuild_test_script": S},
    "hw_metrics": {"enabled": B, "interval_sec": N, "smart": B, "edac": B},
    "backup": {"pbs": {"enabled": B, "max_age_hours": N, "datastores": D, "ignore_groups": L, "paths": D},
               "repos": {"enabled": B, "max_age_hours": N, "repos": L}},
    "ai": {"monitor_sessions": B, "check_api_connections": B, "allowed_users": L, "ignore_tools": L,
           "allowed_tools": L},
}

SCHEMA = {
    "agent_core": {"state_file": S, "max_pending_events": N, "max_self_rss_mb": N, "git_auto_update": ANY,
                   "check_breaker": {"enabled": B, "failures": N, "slow_sec": N, "pause_min": N,
                                     "pause_security_min": N}},
    "sentinel_api": {"url": S, "token": S, "hostname": S, "source_ip": S, "verify_tls": B, "ca_bundle": S,
                     "sign_requests": ANY, "server_cert_sha256": S, "routes": _items(url=S, ca_bundle=S,
                     server_cert_sha256=S), "gzip": B, "plain_messages": B, "allow_insecure_http": B},
    "intervals": {"metrics_push_sec": N, "boot_delay_sec": N, "cycle_warn_sec": N, "load_shed_ratio": N,
                  "load_shed_max_defer": N},
    "checks": _CHECKS,
    "response": _RESPONSE,
}

_TYPES = {B: (bool,), N: (int, float), S: (str,), L: (list,), D: (dict,)}


def _walk(value, spec, where, out):
    if value is None or spec == ANY:
        return
    if isinstance(spec, list):                  # a list of mappings
        if not isinstance(value, list):
            out.append("%s must be a list" % where)
            return
        for i, item in enumerate(value):
            if isinstance(item, dict):
                _walk(item, spec[0], "%s[%d]" % (where, i), out)
        return
    if isinstance(spec, dict):
        if not isinstance(value, dict):
            out.append("%s must be a mapping" % where)
            return
        for key, item in value.items():
            name = "%s.%s" % (where, key) if where else str(key)
            if key in spec:
                _walk(item, spec[key], name, out)
                continue
            near = difflib.get_close_matches(str(key), list(spec), 1)
            out.append("%s is not a known setting and is ignored%s" % (name, " (did you mean %s?)" % near[0] if near else ""))
        return
    ok = isinstance(value, _TYPES[spec]) and not (spec == N and isinstance(value, bool))
    if not ok:
        out.append("%s should be %s" % (where, spec))


# key -> (lowest, highest or None)
_PERCENT = (0, 100)
RANGES = {
    "intervals.metrics_push_sec": (5, 3600), "intervals.boot_delay_sec": (0, 900),
    "intervals.cycle_warn_sec": (0, None), "checks.mount_timeout_seconds": (1, None),
    "checks.storage.warn_percent": _PERCENT, "checks.storage.crit_percent": _PERCENT,
    "checks.memory.warn_percent": _PERCENT, "checks.memory.crit_percent": _PERCENT,
    "checks.memory.swap_low_memory_percent": _PERCENT,
    "checks.network.conntrack_warn_percent": _PERCENT, "checks.network.conntrack_crit_percent": _PERCENT,
    "checks.temperature.warning": (0, 150), "checks.temperature.critical": (0, 150),
    "checks.service_confirm_count": (1, None), "checks.security.ssl_warn_days": (1, None),
    "checks.security.ssl_crit_days": (1, None), "checks.security.auth_failures.window_minutes": (1, None),
    "checks.security.auth_failures.threshold": (1, None),
}
# (lower one, higher one): the warning has to come before the critical
ORDERED = (("checks.storage.warn_percent", "checks.storage.crit_percent"),
           ("checks.memory.warn_percent", "checks.memory.crit_percent"),
           ("checks.temperature.warning", "checks.temperature.critical"),
           ("checks.network.conntrack_warn_percent", "checks.network.conntrack_crit_percent"),
           ("checks.security.ssl_crit_days", "checks.security.ssl_warn_days"))


def _number_at(cfg, dotted):
    for key in dotted.split("."):
        cfg = cfg.get(key) if isinstance(cfg, dict) else None
    return cfg if isinstance(cfg, (int, float)) and not isinstance(cfg, bool) else None


def _range_problems(cfg):
    out = []
    for key, (low, high) in RANGES.items():
        value = _number_at(cfg, key)
        if value is not None and not (value >= low and (high is None or value <= high)):
            out.append("%s is %s, allowed is %s" % (key, value, "%s to %s" % (low, high) if high is not None
                                                     else "at least %s" % low))
    for lower, higher in ORDERED:
        a, b = _number_at(cfg, lower), _number_at(cfg, higher)
        if a is not None and b is not None and a >= b:
            out.append("%s (%s) should be below %s (%s)" % (lower, a, higher, b))
    return out


def problems(cfg):
    """List of sentences, empty when every key is known and has the expected type."""
    out = []
    _walk(cfg, SCHEMA, "", out)
    for i, svc in enumerate(((cfg or {}).get("checks") or {}).get("services") or []
                            if isinstance((cfg or {}).get("checks"), dict) else []):
        if isinstance(svc, dict) and svc.get("expect") not in (None, "active"):
            out.append("checks.services[%d].expect can only be 'active'" % i)
    return out + _range_problems(cfg)
