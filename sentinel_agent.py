#!/usr/bin/env python3
"""
Sentinel Agent Daemon - Stateful Delta Edition
==============================================
This daemon monitors critical system metrics (services, mounts, ports, root logins,
vulnerabilities, fail2ban pressure, hardware temperature, storage, RAID arrays,
SSD wearout, OOM events, zombie processes, time sync, DNS health, global systemd 
failures, uninterruptible sleep states, conntrack pressure, kernel taint, and SSL certs).
It strictly reports changes (deltas) based on exact message content to ensure 
the central UI always matches reality without spamming the network.

To eliminate post-reboot false positives (race conditions), it features a built-in
startup warm-up delay (boot grace period) ensuring all system daemons have fully 
bound their network interfaces before compiling the baseline matrices.
"""

import os
import sys
import time
import socket
import subprocess
import argparse
import re
import json
import gzip
import shutil
import signal
import hashlib
import platform
import threading
from datetime import datetime, timezone

# --- Dynamic Dependency Checks ---
try:
    import requests
    from requests.adapters import HTTPAdapter
except ImportError:
    print("[!] Missing critical dependency 'requests'. Execution aborted.", flush=True)
    sys.exit(1)

try:
    import yaml
except ImportError:
    print("[!] Missing critical dependency 'pyyaml'. Execution aborted.", flush=True)
    sys.exit(1)

# Central configuration path
CONFIG_FILE = "/etc/sentinel/agent_config.yaml"
INGEST_PATH = "/api/v1/agent/ingest"      # signed as a constant: a proxy in front of Sentinel may change the path
# Local users choose how many files and processes a finding names and how long the names are; the server refuses a report
# over 16 MiB, and a buffer that holds such a finding would never be delivered.
MAX_MESSAGE = 16000                       # characters of one finding's text
MAX_PENDING_BYTES = 4 * 1024 * 1024       # of findings waiting for the server
EVENT_SHOWN_SEC = 86400                   # a finding about something that happened stays open this long
MAX_CLOCK_OFFSET = 86400                  # seconds; bounds an unauthenticated server_time hint, see _post_ingest
MAX_ANSWER = 1024 * 1024                  # bytes of the server's answer to a report; a real one has a few kB
REFUSALS_BEFORE_DROP = 3                  # answers with an error in a row before the queued data is given up
ROUTE_KEYS = ('url', 'ca_bundle', 'server_cert_sha256')   # of one entry of sentinel_api.routes
ROUTE_CONNECT_SEC = 2                     # a route that does not take the connection within this is down
ROUTE_RETURN_SEC = 600                    # while another route is in use, the first one is tried again this often
# What this agent can do, sent with every report so the server uses a feature only with an agent that understands it
# (an old agent that does not know token rotation must never be rotated into a lock-out).
CAPABILITIES = ["signature_v1", "token_rotation", "pause_reactions", "approvals", "inventory", "posture"]

# plugin -> (section, switch[, default]) in checks.* of agent_config; a dot in the section goes one level deeper, a
# tuple of switches means any of them. Active issues are kept in state.json and re-affirmed every cycle; a DISABLED
# check never sends OK, so its last issue would hang in Sentinel forever. Only plugins with an unambiguous switch —
# shared ones (agent_security_suspicious_activity) and those without a switch are deliberately not here.
PLUGIN_GATES = {
    "agent_security_network_suid": ("network_suid", "enabled"),
    "agent_kernel_taint_monitor": ("kernel", "monitor_taint"),
    "agent_kernel_oom_monitor": ("kernel", "monitor_oom"),
    "agent_kernel_io_monitor": ("kernel", "monitor_io_hangs"),
    "agent_process_zombie_monitor": ("kernel", "monitor_zombies"),
    "agent_network_port_security": ("security", "monitor_ports"),
    "agent_network_port_owner": ("security", "monitor_ports"),
    "agent_security_root_monitor": ("security", "monitor_root_logins"),
    "agent_security_reboot_required": ("security", "check_system_updates"),
    "agent_security_firewall_fail2ban": ("security", "fail2ban_stats"),
    "agent_security_kernel_cve": ("security", "scan_cves"),
    "agent_security_kernel_settings": ("security", "monitor_suspicious"),
    "agent_security_package_integrity": ("security", "pkg_integrity"),
    "agent_security_needrestart": ("security", "check_needrestart"),
    "agent_security_unattended_upgrades": ("security", "check_unattended_upgrades"),
    "agent_security_outbound_monitor": ("security", "monitor_outbound"),
    "agent_security_priv_groups": ("security", "monitor_priv_groups"),
    "agent_storage_capacity_monitor": ("storage", "enabled"),
    "agent_raid_monitor": ("storage", "monitor_raid"),
    "agent_pool_monitor": ("storage", "monitor_raid"),
    "agent_filesystem_errors": ("storage", "monitor_fs_errors", True),
    "agent_network_interface_monitor": ("network", "monitor_interface_errors", True),
    "agent_ssd_wearout_monitor": ("storage", "monitor_wearout"),
    "agent_disk_health_monitor": ("storage", "monitor_disk_health"),
    "agent_network_reachability": ("network", "monitor_reachability"),
    "agent_network_ip_monitor": ("network", "monitor_ip_change"),
    "agent_network_mdns_monitor": ("network", "monitor_mdns_conflict"),
    "agent_network_dns_monitor": ("network", "monitor_dns"),
    "agent_netfilter_monitor": ("network", "monitor_conntrack"),
    "agent_fan_monitor": ("hardware", "monitor_fans"),
    "agent_rpi_power_monitor": ("hardware", "monitor_rpi_throttling"),
    "agent_temperature_monitor": ("temperature", "enabled"),
    "agent_memory_monitor": ("memory", "enabled"),
    "agent_ai_session_monitor": ("ai", "monitor_sessions"),
    "agent_system_time_sync": ("system", "monitor_time_sync"),
    "agent_systemd_global_monitor": ("system", "monitor_global_systemd"),
    "agent_netconfig_firewall": ("netconfig", "firewall"),
    "agent_netconfig_routes": ("netconfig", "routes"),
    "agent_netconfig_dns": ("netconfig", "dns"),
    "agent_netconfig_vpn": ("netconfig", "vpn"),
    "agent_containers": ("containers", "enabled"),
    "agent_user_load": ("user_load", "enabled"),
    "agent_service_restarts": ("system", "monitor_service_restarts"),
    "agent_backup_pbs": ("backup.pbs", "enabled"),
    "agent_backup_pbs_access": ("backup.pbs", "enabled"),
    "agent_backup_repos": ("backup.repos", "enabled"),
    "agent_network_bandwidth_monitor": ("network", "bandwidth_warn_mbps"),
    "agent_ups_monitor": ("hardware", "nut_ups"),
    "agent_filesystem_readonly_monitor": ("hardware", "monitor_readonly_remount", True),
    "agent_security_web_roots": ("security", "monitor_web_roots"),
    "agent_security_auth_failures": ("security.auth_failures", "enabled"),
    "agent_security_user_ssh_keys": ("security", "forbid_user_ssh_keys"),
    "agent_security_vulnerability_scan": ("security", ("check_system_updates", "scan_cves")),
    "agent_package_repository": ("security", ("check_system_updates", "scan_cves")),
}


# The same for plugins whose findings do not share one switch: (plugin, target) -> (section, switch, default, what the
# check remembered about it). That is forgotten with the finding, so a check switched on again reports what it still sees.
_SUSPICIOUS, _PROTECT = "agent_security_suspicious_activity", "agent_protect"
TARGET_GATES = {
    (_SUSPICIOUS, target): ("security", switch, False, ("security:" + key,))
    for switch, targets in (
        ("monitor_suspicious", (("critical_files", "critical_files"), ("persistence_files", "persistence_files"),
                                ("persistence_coverage", "persistence_coverage"),
                                ("ld_preload", "ld_preload"), ("uid0_accounts", "uid0_accounts"),
                                ("processes", "susp_processes"), ("suid_binaries", "suid_tmp"),
                                ("suid_baseline", "suid_baseline"), ("file_capabilities", "file_caps"),
                                ("auth_failures", "auth_failures"), ("promisc_interfaces", "promisc"),
                                ("kernel_modules", "kernel_modules"), ("immutable_files", "immutable"))),
        ("monitor_raw_sockets", (("raw_sockets", "raw_sockets"),)),
        ("monitor_web_roots", (("web_roots", "web_root_changes"),)),
    ) for target, key in targets
}
TARGET_GATES.update({
    (plugin, target): (_PROTECT, switch, True, keys) for plugin, target, switch, keys in (
        ("agent_self_integrity", "files", "integrity", ("selfprotect:integrity",)),
        ("agent_self_config", "changes", "config", ("selfprotect:config",)),
        ("agent_self_config", "permissions", "config", ("selfprotect:config_mode",)),
        ("agent_self_config_copies", "copies", "config_copies", ("selfprotect:config_copies",)),
        ("agent_package_rights", "packages", "package_rights", ("selfprotect:package_rights",)),
        ("agent_self_unit", "unit", "unit", ("selfprotect:unit",)),
        ("reporter_self_unit", "unit", "unit", ("selfprotect:reporter_unit",)),
        ("agent_self_restart", "stops", "restart", ("selfprotect:restart",)),
        ("agent_transport_security", "connection", "settings", ("selfprotect:connection",)),
        ("agent_state_file", "state_file", "settings", ("selfprotect:state_file",)),
        ("agent_event_loss", "events", "event_loss", ("selfprotect:event_loss",)),
        ("agent_self_tamper", "tracer", "tamper", ("tamper:tracer",)),
        ("agent_self_tamper", "injected", "tamper", ("tamper:maps",)),
        ("agent_self_tamper", "preload", "tamper", ("tamper:preload",)),
        ("agent_self_tamper", "token_reads", "token_reads", ("tamper:token_reads",)),
        ("agent_log_integrity", "files", "log_integrity", ("logs:files",)),
        ("agent_log_integrity", "services", "log_integrity", ("logs:services",)),
        ("agent_audit_writing", "audit_log", "audit_writing", ("logs:audit_writing",)),
    )
})
TARGET_GATES.update({
    ("agent_security_auth_ban", "blocked"): ("security.auth_failures", "enabled", False, ("security:auth_ban",)),
    ("agent_security_auth_ban_failed", "failed"): ("security.auth_failures", "enabled", False, ()),
    # looked at only as a part of the suspicious activity check
    ("agent_security_user_ssh_keys", "user_ssh_keys"): ("security", "monitor_suspicious", False,
                                                        ("security:user_ssh_keys",)),
})


# what to do about a finding (--issues); findings that say it themselves are not here
ADVICE = {
    "agent_services_monitor": "systemctl status <service>; journalctl -u <service>",
    "agent_mounts_monitor": "findmnt <path>; check the storage it comes from",
    "agent_storage_capacity_monitor": "du -xsh <path>/* shows what takes the space",
    "agent_memory_monitor": "ps aux --sort=-%mem | head shows who uses the memory",
    "agent_temperature_monitor": "check the cooling and the load",
    "agent_systemd_global_monitor": "systemctl --failed",
    "agent_network_port_security": "ss -tulpn; an expected port goes to allowed_ports or allowed_port_owners",
    "agent_network_port_owner": "ss -tlpn shows the program",
    "agent_security_suspicious_activity": "verify that you or your automation made the change",
    "agent_security_vulnerability_scan": "install the updates with the package manager",
    "agent_security_reboot_required": "restart the machine when it suits",
    "agent_raid_monitor": "cat /proc/mdstat; mdadm --detail <array>",
    "agent_disk_health_monitor": "smartctl -a <disk>; back up first",
    "agent_ssl_cert_monitor": "renew the certificate and reload the service",
}
# findings whose switch is not named after the plugin
ADVICE_SWITCHES = {"agent_timer_monitor": "checks.system.timers", "agent_pressure_monitor":
                   "checks.system.pressure_warn_percent", "agent_services_monitor": "checks.services",
                   "agent_mounts_monitor": "checks.mounts", "agent_ssl_cert_monitor": "checks.security.ssl_certs, ssl_ports"}


def advice_lines(issue):
    """What to do about a finding and which setting steers its check, for --issues."""
    plugin = issue.get('plugin')
    out = []
    if plugin in ADVICE:
        out.append("What to do: " + ADVICE[plugin])
    gate = TARGET_GATES.get((plugin, issue.get('target'))) or PLUGIN_GATES.get(plugin)
    key = ADVICE_SWITCHES.get(plugin)
    if not key and gate:
        switches = gate[1] if isinstance(gate[1], tuple) else (gate[1],)
        key = ", ".join("checks.%s.%s" % (gate[0], s) for s in switches)
    if key:
        out.append("Setting: " + key)
    return out


def _switched_off(checks, gate):
    section = checks
    for part in gate[0].split('.'):
        section = (section or {}).get(part) or {}
    switches = gate[1] if isinstance(gate[1], tuple) else (gate[1],)
    return not any(section.get(s, gate[2] if len(gate) > 2 else False) for s in switches)

# Started with `python3 -E` (PYTHON* environment variables are ignored); the script's own directory is the first
# entry of sys.path anyway, and it is put there explicitly so the agent also works when it is imported or run otherwise.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config_check
import state_dir
from checks import coverage, filediff, interval_setting, normalize_sections, registered_check_names
from checks.services import ServicesChecks
from checks.security import SecurityChecks
from checks.netconfig import NetConfigChecks
from checks.storage import StorageChecks
from checks.kernel import KernelChecks
from checks.system import SystemChecks
from checks.ai import AIChecks
from checks.backup import BackupChecks
from checks.hwmetrics import HwMetricsChecks
from checks.selfprotect import SelfProtectChecks
from checks.inventory import InventoryChecks
from checks.posture import PostureChecks
from checks.cluster_host import ClusterHostChecks
from checks.approvals import ApprovalChecks
from checks.audit_log import AuditLogChecks
from checks.tamper import TamperChecks
from checks.tokenwatch import TokenWatchChecks
from checks.decoy import DecoyChecks
from checks import procfs
from checks.procfs import ProcessVisibilityChecks
import signing


class _Late(BaseException):
    """The time of one report is over (raised by SIGALRM). Not an Exception: no library on the way may swallow it."""


class SessionAdapter(HTTPAdapter):
    """Connection options of the agent's session: a local source address and/or a pinned server certificate."""
    def __init__(self, source_address=None, fingerprint=None, **kwargs):
        self.source_address = source_address
        self.fingerprint = fingerprint
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self.source_address:
            kwargs['source_address'] = (self.source_address, 0)
        if self.fingerprint:
            # urllib3 compares the SHA-256 of the certificate the server presents; a mismatch ends the connection
            # whatever the CA says, so a certificate from another authority cannot stand in for the server's.
            kwargs['assert_fingerprint'] = self.fingerprint
        super().init_poolmanager(*args, **kwargs)


class SourceAddressAdapter(SessionAdapter):
    """Binds outgoing HTTP requests to a specific local IP address."""
    def __init__(self, source_address, **kwargs):
        super().__init__(source_address=source_address, **kwargs)


def normalize_fingerprint(value):
    """SHA-256 fingerprint as 64 lower-case hex digits from `AB:CD:…` / `abcd…` / with spaces; None if it is not one."""
    h = re.sub(r"[\s:]", "", str(value or "")).lower()
    return h if re.fullmatch(r"[0-9a-f]{64}", h) else None

def insecure_http_refused(api):
    """True when the server address is plain http:// to a machine other than this one and nobody allowed it."""
    url = str((api or {}).get('url') or '').strip()
    if not url.lower().startswith('http://'):
        return False
    if (api or {}).get('allow_insecure_http') is True:
        return False
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(url).hostname or '').lower()
    except ValueError:
        return True
    return not (host in ('localhost', '::1') or host.startswith('127.'))


def _possible_address(url):
    """True when the URL names a host and a port that can exist."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or '', parts.port
        if '[' in parts.netloc:
            import ipaddress
            ipaddress.IPv6Address(host.split('%')[0])
            return port != 0
    except ValueError:
        return False
    return port != 0 and re.fullmatch(r"[\w-]{1,63}(\.[\w-]{1,63})*\.?", host) is not None


def api_routes(api):
    """The ways to the server in the order they are tried, each in the shape of `sentinel_api`. The CA and the pin of
    one route never reach another. Without `routes` it is `sentinel_api` itself."""
    if api.get('routes') is None:
        return [api]
    return [dict(api, url=r['url'], ca_bundle=r.get('ca_bundle'), server_cert_sha256=r.get('server_cert_sha256'))
            for r in api['routes']]


def routes_problem(api):
    """What is wrong with sentinel_api.routes, in words, or None. An unknown key is refused too: a misspelt pin would
    silently switch pinning off."""
    routes = api.get('routes')
    if routes is None:
        return None
    if not isinstance(routes, list) or not routes:
        return "sentinel_api.routes must be a list of at least one {url, ca_bundle, server_cert_sha256}"
    for key in ('ca_bundle', 'server_cert_sha256'):
        if api.get(key):
            return f"sentinel_api.{key} cannot be used together with routes: write it to the route it belongs to"
    for n, r in enumerate(routes, 1):
        where = f"sentinel_api.routes, entry {n}"
        if not isinstance(r, dict):
            return f"{where} is not a mapping with a url"
        unknown = sorted(str(k) for k in r if k not in ROUTE_KEYS)
        if unknown:
            return f"{where} has unknown key(s): {', '.join(unknown)} (known: {', '.join(ROUTE_KEYS)})"
        if not isinstance(r.get('url'), str) or not re.fullmatch(r"https?://[^\s/]\S*", r['url']):
            return f"{where}: url must be an https:// address"
        if not _possible_address(r['url']):
            return f"{where}: url ({r['url']}) has no valid host name or port"
        if not isinstance(r.get('ca_bundle') or '', str):
            return f"{where}: ca_bundle must be a path"
        if r.get('server_cert_sha256') not in (None, '') and normalize_fingerprint(r['server_cert_sha256']) is None:
            return f"{where}: server_cert_sha256 is not a SHA-256 fingerprint (64 hex digits, colons allowed)"
        if insecure_http_refused(dict(api, url=r['url'])):
            return (f"{where} ({r['url']}) is plain HTTP to another machine. Use https://, or set "
                    f"sentinel_api.allow_insecure_http: true if you really mean it")
    return None


def tls_verify(api):
    return api.get('ca_bundle') or api.get('verify_tls', True)      # default on; optional custom CA bundle


def make_session(api):
    """HTTP session of one way to the server (optional source IP binding to prevent multi-IP duplicates, pin)."""
    session = requests.Session()
    source_ip = (api.get('source_ip') or '').strip()
    pin = normalize_fingerprint(api.get('server_cert_sha256'))
    if source_ip or pin:
        adapter = SessionAdapter(source_address=source_ip or None, fingerprint=pin)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
    return session


def _keep_acl_readable(path):
    """Where an ACL grants another service (Aegis) the token, mode 0600 would mask that grant out: allow group read,
    which then is the ACL mask. Without an ACL the file stays 0600."""
    try:
        if any(a.startswith("system.posix_acl") for a in os.listxattr(path)):
            os.chmod(path, 0o640)
    except (OSError, AttributeError):
        pass


def _clip(text):
    if not isinstance(text, str) or len(text) <= MAX_MESSAGE:
        return text
    return "%s ... (cut, %d characters)" % (text[:MAX_MESSAGE - 40], len(text))


def _utf8(value):
    """The same structure with every string valid UTF-8. Names of files and links read from the system carry bytes that
    are not as lone surrogates, which the server cannot store: one such name would cost the whole report."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {_utf8(k): _utf8(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_utf8(v) for v in value]
    return value


EXAMPLE_CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_config.example.yaml")
CONFIG_HINT = "A commented example is in %s." % EXAMPLE_CONFIG


def read_config(path):
    """The parsed configuration, else the end of the program with one sentence: 1 for a file that may still appear or
    become readable (systemd tries again), 78 for one that a restart cannot mend."""
    try:
        with open(path, 'r') as stream:
            return yaml.safe_load(stream)
    except OSError as e:
        print(f"[!] Configuration {path} cannot be read: {e.strerror or e}. {CONFIG_HINT}", flush=True)
        sys.exit(1)
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        # only the line and the parser's own words: the text of the file holds the token
        mark = getattr(e, 'problem_mark', None)
        where = " at line %d" % (mark.line + 1) if mark else ""
        print(f"[!] Configuration {path} is not valid YAML{where}: {getattr(e, 'problem', None) or 'cannot be parsed'}. "
              f"Not starting.", flush=True)
        sys.exit(78)


class SentinelAgent(ServicesChecks, SecurityChecks, NetConfigChecks, StorageChecks,
                    KernelChecks, SystemChecks, AIChecks, BackupChecks, HwMetricsChecks, SelfProtectChecks, ApprovalChecks, AuditLogChecks, TamperChecks, TokenWatchChecks, InventoryChecks, PostureChecks, DecoyChecks, ClusterHostChecks, ProcessVisibilityChecks):
    dry = False          # --dry-run: nothing is run, sent or written (see run_dry)

    def __init__(self, fast_mode=False):
        """Initializes the agent, loads configuration, and prepares state trackers."""
        # Right at the start, before anything spawns a subprocess (see _sd_notify).
        self._notify_addr = os.environ.pop('NOTIFY_SOCKET', None)
        self.fast_mode = fast_mode
        
        self.config = read_config(CONFIG_FILE)
        self._validate_config()

        # API Connection Setup
        api = self.config['sentinel_api']
        ways = api_routes(api)
        self.api_url = ways[0]['url'].rstrip('/')
        if any(w['url'].startswith('http://') for w in ways):
            # only reached with allow_insecure_http (or a loopback address): see _validate_config
            print("[!] WARNING: Sentinel API URL is plaintext HTTP — the bearer token "
                  "is sent unencrypted. Use https:// (see sentinel_api.verify_tls/ca_bundle).", flush=True)
        if api.get('routes') is not None:
            if str(api.get('sign_requests', 'auto')).lower() != 'only':
                print("[!] WARNING: sentinel_api.routes is used without sign_requests: only — a relay on the way reads "
                      "the bearer token of this machine.", flush=True)
            if api.get('url') and api['url'].rstrip('/') not in [w['url'].rstrip('/') for w in ways]:
                print(f"[*] sentinel_api.url ({api['url']}) is not among sentinel_api.routes and is not used.", flush=True)
        self.token = self.config['sentinel_api']['token']
        self.hostname = self.config['sentinel_api'].get('hostname', socket.gethostname())
        # The agent's own token issued by Sentinel at auto-registration takes
        # precedence over the token from the config (that one is the shared
        # registration token and Ansible rewrites it on every run). The shared
        # token stops being valid for this host once it reports with its own.
        self.token_file = os.path.join(
            os.path.dirname(self.config.get('agent_core', {}).get('state_file', '/var/lib/sentinel/state.json'))
            or '/var/lib/sentinel', 'agent_token')
        try:
            with open(self.token_file) as _tf:
                _issued = _tf.read().strip()
            if _issued:
                self.token = _issued
                _keep_acl_readable(self.token_file)
        except OSError:
            pass
        self.headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json"
        }
        
        self.os_family = self._detect_os_family()
        self.os_name, self.os_id = self._detect_os_release()
        self.is_virtual = self._is_virtual_environment()
        self.agent_version = self._detect_agent_version()

        # --- Stateful Tracking Memory ---
        self.last_reported_states = {}
        self.last_oom_count = 0
        self.oom_initialized = False
        
        # --- Network Baseline Matrices ---
        self.baseline_ports = set()
        self.ports_initialized = False

        # --- Active Issue Registry & Service Flap Tracking ---
        self.active_issues = {}
        self.flap_counts = {}

        # --- Numeric metrics for the current cycle (Sentinel stores them in telemetry) ---
        self.pending_metrics = {}
        # History of automatic interventions [(time, host)] for the hourly cap.
        # Persisted, otherwise an agent restart would reset the cap.
        self.response_history = []

        # --- Structured AI sessions of the cycle (Sentinel stores them in ai_sessions) ---
        # None = the detector did not run this cycle, the key is left out of the payload.
        # An empty list already claims "nothing runs" and ends recorded sessions.
        self.pending_ai_sessions = None
        # Package inventory of the cycle (checks/inventory.py): {hash, kind, os_id, os_version, kernel[, items]}.
        self.pending_packages = None
        self.pending_posture = None          # security posture (checks/posture.py): {hash[, data]}
        self.pending_cluster_host = None     # load/top users/IPMI/easybuild (checks/cluster_host.py): {section: {...}}
        self.pending_root_logins = None      # logins of root over SSH (checks/rootlogins.py)

        # --- Retry Buffer (events from failed pushes, replayed on next success) ---
        self.pending_events = []
        self.max_pending_events = self.config.get('agent_core', {}).get('max_pending_events', 500)

        # --- Suspicious Activity Baselines (critical file integrity) ---
        self.critical_file_hashes = {}
        self.critical_files_initialized = False

        # --- Persistence Files Baseline (authorized_keys, cron) ---
        self.persistence_file_hashes = {}
        self.persistence_files_initialized = False

        # --- System-wide SUID/SGID Baseline (scanned every N cycles) ---
        self.suid_baseline = set()
        self.suid_baseline_initialized = False
        self.suid_cycle_counter = 0

        # --- Kernel Module Baseline (rootkit detection) ---
        self.module_baseline = set()
        self.module_baseline_initialized = False

        # --- Privileged Group Membership Baseline ---
        self.priv_groups_baseline = {}
        self.priv_groups_initialized = False
        self.state_file = self.config.get('agent_core', {}).get('state_file', '/var/lib/sentinel/state.json')
        # Where the tamper-evident record of reactions goes, and the addresses a ban must never touch.
        from checks import audit_log as _al, response as _rs
        _al.set_dir(os.path.dirname(self.state_file))
        _rs.set_server_url(_rs.server_urls(api))

        # --- HTTP Session (with routes one for each: connections, CA and pin are never shared) ---
        sessions = [make_session(w) for w in ways]
        self.session = sessions[0]
        if api.get('routes') is not None:
            self._server_routes = list(zip(ways, sessions))

        # Restore persisted state so a restart neither re-spams OK transitions nor
        # opens a re-baseline window an attacker could use to launder file changes.
        self._prev_version = None
        self._load_state()

    def _load_state(self):
        try:
            if not os.path.exists(self.state_file):
                return
            with open(self.state_file, 'r') as f:
                state = json.load(f)
            if state.get('hostname') != self.hostname:
                return
            self.active_issues = state.get('issues', {})
            self._prev_version = state.get('agent_version') or None
            self.last_reported_states = state.get('reported_states', {})
            _rh = state.get('response_history', [])
            if isinstance(_rh, list):
                self.response_history = [tuple(x) for x in _rh
                                         if isinstance(x, (list, tuple)) and len(x) == 2]
            self.pending_events = state.get('pending_events', [])
            self._escalation_done = {tuple(x[:3]): x[3] for x in (state.get('escalation_done') or [])
                                     if isinstance(x, list) and len(x) == 4}
            self.apt_pending_since = dict(state.get('apt_pending_since') or {})
            self.oom_cgroup_kills = state.get('oom_cgroup_kills')
            self.pkg_integrity_last = state.get('pkg_integrity_last')
            self.events_shown = dict(state.get('events_shown') or {})
            baselines = state.get('baselines', {})
            checks = (self.config.get('checks') or {}).get('security') or {}
            # Kept only while the check is on: switched off and on again, it takes a new baseline.
            if checks.get('monitor_ports') and isinstance(baselines.get('ports'), list):
                self.baseline_ports = set(baselines['ports'])
                self.ports_initialized = True
                if isinstance(baselines.get('standard_owners'), dict):
                    self.standard_owners = {str(k): list(v) for k, v in baselines['standard_owners'].items()}
                # when a port was first seen decides its severity; uptimes above the present one are from before a reboot
                now_up = self._uptime()
                self._port_first_uptime = {p: u for p, u in (state.get('port_first_uptime') or {}).items() if u <= now_up}
            if checks.get('monitor_web_roots') and isinstance(baselines.get('web_scripts'), dict):
                self._wr_known = {p: tuple(sig) for p, sig in baselines['web_scripts'].items()}
                self._wr_types = baselines.get('web_types') or 1
                self._wr_verdicts = {p: (tuple(v[0]), v[1]) for p, v in (baselines.get('web_verdicts') or {}).items()}
            if ((self.config.get('checks') or {}).get('network') or {}).get('monitor_ip_change'):
                self._ip_baseline = baselines.get('primary_ip')
            self.suid_mounts = dict(baselines.get('suid_mounts') or {})
            if baselines.get('critical_files'):
                self.critical_file_hashes = baselines['critical_files']
                self.critical_files_initialized = True
                if baselines.get('critical_patterns') is not None:
                    self.critical_patterns_seen = set(baselines['critical_patterns'])
            self.critical_pending = dict(baselines.get('critical_pending') or {})
            self.persistence_other_homes = bool(baselines.get('persistence_other_homes'))
            self.persistence_extra_seen = bool(baselines.get('persistence_extra_seen'))
            self.persistence_extra_paths = list(baselines.get('persistence_extra_paths') or [])
            self.file_caps = dict(baselines.get('file_caps') or {})
            if baselines.get('persistence_files'):
                self.persistence_file_hashes = baselines['persistence_files']
                self.persistence_files_initialized = True
            if baselines.get('suid_files'):
                self.suid_baseline = set(baselines['suid_files'])
                self.suid_baseline_initialized = True
            if baselines.get('kernel_modules'):
                self.module_baseline = set(baselines['kernel_modules'])
                self.module_baseline_initialized = True
            if baselines.get('priv_groups'):
                self.priv_groups_baseline = {g: set(m) for g, m in baselines['priv_groups'].items()}
                self.priv_groups_initialized = True
            # Network configuration: without persisting it, every restart would
            # take the current form as correct, so a change made before the
            # restart would go unnoticed.
            if baselines.get('firewall'):
                self.firewall_baseline = list(baselines['firewall'])
                self.firewall_baseline_initialized = True
            for name, attr in (("routes6", "routes6_seen"), ("dns_upstream", "dns_upstream_seen")):
                if isinstance(baselines.get(name), list):
                    setattr(self, attr, list(baselines[name]))
            if baselines.get('routes'):
                self.routes_baseline = list(baselines['routes'])
                self.routes_baseline_initialized = True
            if isinstance(baselines.get('file_snapshots'), dict):
                self.file_snapshots = baselines['file_snapshots']
                for path, kept in self.file_snapshots.items():      # an older version kept passwords of crontabs here
                    if isinstance(kept, dict) and kept.get('k') == 'lines' and isinstance(kept.get('v'), list):
                        kept['v'] = filediff.masked(kept['v'], path)
            if baselines.get('dns'):
                self.dns_baseline = list(baselines['dns'])
                self.dns_baseline_initialized = True
            print(f"[*] Restored persisted state: {len(self.active_issues)} active issues, "
                  f"{len(self.last_reported_states)} reported states, integrity baselines "
                  f"{'restored' if self.critical_files_initialized else 'fresh'}.", flush=True)
        except Exception as e:
            print(f"[-] State restore failure (starting fresh): {e}", flush=True)
            self._state_unreadable = type(e).__name__          # told by check_agent_settings

    def _detect_os_family(self):
        """Heuristically detects the underlying Linux distribution family."""
        if os.path.exists("/etc/debian_version"): return "debian"
        elif os.path.exists("/etc/redhat-release") or os.path.exists("/etc/centos-release"): return "rhel"
        return "generic"

    def _detect_os_release(self):
        """Reads PRETTY_NAME and ID from /etc/os-release for Commander AI context."""
        os_name = os_id = ""
        try:
            with open('/etc/os-release') as f:
                for line in f:
                    if line.startswith('PRETTY_NAME='):
                        os_name = line.split('=', 1)[1].strip().strip('"')
                    elif line.startswith('ID='):
                        os_id = line.split('=', 1)[1].strip().strip('"')
        except Exception:
            os_name = platform.system()
        return os_name, os_id

    def _is_virtual_environment(self):
        """Returns True if running inside a VM or container (LXC, QEMU, KVM, etc.)."""
        try:
            result = subprocess.run(
                ["systemd-detect-virt"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10
            )
            return result.stdout.strip() != "none"
        except Exception:
            return False

    def _detect_agent_version(self):
        """Agent version from the VERSION file shipped in the package — so the
        server recognises a host running old code (it used to show "unknown")."""
        repo_dir = os.path.dirname(os.path.abspath(__file__))
        # VERSION file only: the agent is deployed exclusively as a package; a git
        # commit hash would give incomparable versions (83bd835 vs 2026.12.018).
        for path in (os.path.join(repo_dir, "VERSION"),
                      "/opt/sentinel-agent/VERSION"):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    v = f.read().strip()
                if v:
                    return v
            except OSError:
                continue
        return "unknown"

    def _warn_legacy_auto_update(self):
        """Git self-update was removed — the agent is updated only through the
        package (ansible/manually). The config key is ignored; this is logged
        once so it is visible that the config needs cleaning up."""
        if self.config.get('agent_core', {}).get('git_auto_update'):
            print("[!] agent_core.git_auto_update is no longer supported and is ignored — "
                  "update the agent with the package (apt/dnf). Remove the key from the config.", flush=True)

    def should_report(self, unique_check_key, current_message):
        """
        Stateful validation engine (Delta Filter).
        Returns True ONLY if the exact message payload has changed since the last execution.
        """
        current_message = _clip(current_message)
        last_message = self.last_reported_states.get(unique_check_key)
        if last_message != current_message:
            self.last_reported_states[unique_check_key] = current_message
            return True
        return False

    def note_event(self, key, items=()):
        """A finding about something that happened (not about a state that lasts) is due under `key`. Returns
        everything of this kind from the last day (a later event must not replace an earlier one) and the names of the
        events, by which the server knows what a person has already closed."""
        shown = self.__dict__.setdefault('events_shown', {})
        now = time.time()
        old = shown.get(key) if self.event_shown(key) else None
        names = list((old or {}).get("items") or [])
        names += [_clip(i) for i in items if i not in names]
        ids = ((old or {}).get("ids") or []) + ["%s@%d" % (key, now)]
        shown[key] = {"at": now, "items": names[:50], "ids": ids[-50:]}
        return names, ids[-50:]

    def event_shown(self, key):
        """True while the last event under `key` is still told: until then no "ok" closes its finding."""
        at = (getattr(self, 'events_shown', {}).get(key) or {}).get("at", 0)
        return 0 <= time.time() - at < EVENT_SHOWN_SEC

    _LEVELS = {"OK": 0, "WARNING": 1, "CRITICAL": 2}

    def threshold_status(self, state_key, value, warn, crit, cfg=None):
        """State of a value against thresholds with hysteresis.

        A single value flaps against a threshold when measured right around it
        (disk 84/86 %, temperature 74/76 C) — every crossing is a new report
        and then its resolution. Therefore:
          - up only after `confirm_count` readings in a row (default 2),
          - down only below the threshold minus `hysteresis` (default 5 units).
        The previous state survives a restart: it is derived from the last reported message.
        """
        cfg = cfg or {}
        margin = float(cfg.get("hysteresis", 5))
        confirm = max(1, int(cfg.get("confirm_count", 2)))
        if not hasattr(self, "_threshold_state"):
            self._threshold_state, self._threshold_count = {}, {}
        prev = self._threshold_state.get(state_key)
        if prev is None:
            last = str(self.last_reported_states.get(state_key, "")).lower()
            prev = "CRITICAL" if "critical" in last else "WARNING" if "warning" in last else "OK"

        if value >= crit:
            new = "CRITICAL"
        elif value >= warn:
            new = "WARNING"
        else:
            new = "OK"
        u = self._LEVELS
        if u[new] < u[prev]:
            # Down only with a margin: hold the previous level until the value
            # drops below its threshold minus the margin.
            if prev == "CRITICAL" and value >= crit - margin:
                new = "CRITICAL"
            elif value >= warn - margin:
                new = "WARNING"
        if u[new] > u[prev]:
            n = self._threshold_count.get(state_key, 0) + 1
            if n < confirm:
                self._threshold_count[state_key] = n
                return prev
        self._threshold_count[state_key] = 0
        self._threshold_state[state_key] = new
        return new

    def _cursor_option(self, cursor_file):
        """How journalctl is told where to go on. A dry run reads from the stored place without moving it. Otherwise
        journalctl moves a copy, which replaces the stored place only when the events read are saved (_commit_cursors):
        an agent stopped in the middle of a cycle reads them again."""
        if not self.dry:
            staged = self.__dict__.setdefault('_cursors', {})
            if cursor_file not in staged:
                copy = cursor_file[:-len('.cursor')] + '.next.cursor'
                shutil.copyfile(cursor_file, copy)
                staged[cursor_file] = copy
            return f"--cursor-file={staged[cursor_file]}"
        with open(cursor_file) as f:
            return "--after-cursor=" + f.read().strip()

    def _commit_cursors(self):
        staged = self.__dict__.get('_cursors') or {}
        for cursor_file, copy in list(staged.items()):
            try:
                os.replace(copy, cursor_file)
                del staged[cursor_file]
            except OSError as e:
                print(f"[-] Journal position cannot be stored: {e}", flush=True)

    def _journal_delta(self, cursor_filename, journal_args):
        """Returns journal lines new since the last call (persistent cursor next to
        the state file), [] when nothing new, or None if the journal is unavailable."""
        cursor_file = os.path.join(os.path.dirname(self.state_file) or "/var/lib/sentinel", cursor_filename)
        try:
            if not os.path.exists(cursor_file):
                if self.dry:
                    return []                        # as at the first start, which only sets the place
                os.makedirs(os.path.dirname(cursor_file), exist_ok=True)
                init_proc = subprocess.run(
                    ["journalctl"] + journal_args + ["-n", "1", "-o", "cat", f"--cursor-file={cursor_file}"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30
                )
                if init_proc.returncode == 0 and os.path.exists(cursor_file):
                    return []
                return None
            proc = subprocess.Popen(
                ["journalctl"] + journal_args + ["-o", "cat", self._cursor_option(cursor_file), "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            timer = threading.Timer(30, proc.kill)
            timer.start()
            try:
                # Any user can write records of any size: the first 2 MB count, the rest is only read to the end, so
                # that the cursor moves past it.
                text = proc.stdout.read(2 * 1024 * 1024)
                while proc.stdout.read(65536):
                    pass
                code = proc.wait()
            finally:
                timer.cancel()
                proc.stdout.close()
                proc.kill()
                proc.wait()
            if code != 0:
                return None
            return text.decode("utf-8", "backslashreplace").splitlines()
        except Exception:
            return None

    def _save_state(self):
        directory = os.path.dirname(self.state_file)
        try:
            if directory:
                os.makedirs(directory, exist_ok=True)
            # The state carries active findings, baselines and what was reported
            # from where. On a host with users it must not be readable from user
            # space: a user could learn what monitoring knows and whether it
            # noticed their activity. The new file has its permissions from the
            # start. It replaces the old one only when it is complete: on a full
            # disk the old baselines stay.
            tmp = self.state_file + ".tmp"
            body = json.dumps({
                    "hostname": self.hostname,
                    "agent_version": self.agent_version,
                    "issues": self.active_issues,
                    "reported_states": self.last_reported_states,
                    "pending_events": self.pending_events,
                    "response_history": self.response_history,
                    "escalation_done": [list(k) + [at] for k, at in getattr(self, "_escalation_done", {}).items()],
                    "apt_pending_since": getattr(self, 'apt_pending_since', {}),
                    "oom_cgroup_kills": getattr(self, 'oom_cgroup_kills', None),
                    "pkg_integrity_last": getattr(self, 'pkg_integrity_last', None),
                    "port_first_uptime": getattr(self, '_port_first_uptime', {}),
                    "events_shown": getattr(self, 'events_shown', {}),
                    "baselines": {
                        "critical_files": self.critical_file_hashes,
                        "critical_patterns": sorted(getattr(self, 'critical_patterns_seen', set())),
                        "critical_pending": getattr(self, 'critical_pending', {}),
                        "persistence_files": self.persistence_file_hashes,
                        "persistence_other_homes": getattr(self, 'persistence_other_homes', False),
                        "persistence_extra_seen": getattr(self, 'persistence_extra_seen', False),
                        "persistence_extra_paths": getattr(self, 'persistence_extra_paths', []),
                        "file_caps": getattr(self, 'file_caps', {}),
                        "suid_files": sorted(self.suid_baseline),
                        "suid_mounts": getattr(self, 'suid_mounts', {}),
                        "kernel_modules": sorted(self.module_baseline),
                        "priv_groups": {g: sorted(m) for g, m in self.priv_groups_baseline.items()},
                        "firewall": list(getattr(self, 'firewall_baseline', [])),
                        "routes": list(getattr(self, 'routes_baseline', [])),
                        "routes6": getattr(self, 'routes6_seen', None),
                        "dns_upstream": getattr(self, 'dns_upstream_seen', None),
                        "dns": list(getattr(self, 'dns_baseline', [])),
                        "file_snapshots": getattr(self, 'file_snapshots', {}) or {},
                        "ports": sorted(self.baseline_ports) if getattr(self, 'ports_initialized', False) else None,
                        "web_scripts": getattr(self, '_wr_known', None),
                        "web_types": getattr(self, '_wr_types', None),
                        "web_verdicts": getattr(self, '_wr_verdicts', {}),
                        "standard_owners": getattr(self, 'standard_owners', None),
                        "primary_ip": getattr(self, '_ip_baseline', None)
                    }
                }, separators=(',', ':'))
            # Rewritten only when something changed (SD cards), or when the file is no longer what was written.
            digest = hashlib.sha256(body.encode('utf-8', 'backslashreplace')).digest()
            if getattr(self, '_state_written', None) == (digest, self._state_file_stat()):
                return True
            with os.fdopen(state_dir.open_new(tmp), 'w') as f:          # 0600
                f.write('{"updated":%s,' % json.dumps(datetime.now(timezone.utc).isoformat()) + body[1:])
                f.flush()
                os.fsync(f.fileno())        # after a power cut the file must not be there and empty
            os.replace(tmp, self.state_file)
            self._state_written = (digest, self._state_file_stat())
            try:
                fd = os.open(directory or '.', os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                pass
            try:
                d = os.path.dirname(self.state_file)
                if d:
                    os.chmod(d, 0o750)
            except OSError:
                pass
            return True
        except Exception as e:
            print(f"[-] State file write failure: {e}", flush=True)
            try:
                os.unlink(self.state_file + ".tmp")
            except OSError:
                pass
            return False

    @staticmethod
    def _uptime():
        try:
            with open('/proc/uptime') as f:
                return float(f.read().split()[0])
        except (OSError, ValueError, IndexError):
            return 0.0

    def _state_file_stat(self):
        try:
            st = os.stat(self.state_file)
        except OSError:
            return None
        return (st.st_ino, st.st_size, st.st_mtime_ns)

    def print_issues(self, as_json=False):
        """Active issues from the state file, the worst first. The exit code."""
        try:
            with open(self.state_file, 'r') as f:
                state = json.load(f)
        except FileNotFoundError:
            print(f"No state file found at {self.state_file}. Is sentinel-agent running?")
            return 1
        except PermissionError:
            print(f"The state file {self.state_file} can be read by the agent and root only: run this with sudo.")
            return 1
        except (OSError, ValueError) as e:
            print(f"The state file {self.state_file} cannot be read: {e}")
            return 1
        hostname = state.get('hostname', 'unknown')
        updated = state.get('updated', 'unknown')
        issues = sorted(state.get('issues', {}).items(),
                        key=lambda kv: ({"CRITICAL": 0, "WARNING": 1}.get(kv[1].get('status'), 2), kv[0]))
        if as_json:
            print(json.dumps({"hostname": hostname, "updated": updated, "issues": [i for _, i in issues]}, indent=2))
            return 0
        print(f"Active issues on {hostname}  (last change: {updated})")
        print("-" * 60)
        if not issues:
            print("  No active issues.")
        for _, issue in issues:
            since = issue.get('since') or issue.get('updated')
            print(f"  [{issue['status']}] {issue['target']} ({issue['plugin']})"
                  + (f"  since {since[:16].replace('T', ' ')} UTC" if since else ""))
            print(f"    {issue['message']}")
            for line in advice_lines(issue):
                print(f"    {line}")
            print()
        return 0

    def _system_stopping(self):
        try:
            r = subprocess.run(["systemctl", "is-system-running"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, errors="backslashreplace", timeout=2)
            return r.stdout.strip() == "stopping"
        except Exception:
            return False

    def _stop_reason(self, kind=None, who=None):
        """Why the agent stops, in words for the server: system shutdown, package update, or a stop by hand
        (with who was logged in)."""
        kind = kind or self._sp_stop_kind(self._system_stopping())
        if kind == "shutdown":
            return "system shutdown"
        if kind == "package":
            return "package update"
        people = ", ".join(who or []) or "nobody logged in"
        return "SIGTERM (systemctl stop/restart by hand; logged in: %s)" % people

    def _announce_stop(self, signum=None, frame=None):
        """SIGTERM: a last "stopping" report so Sentinel can tell a manual stop
        from vanishing without a goodbye (crash, network, machine off). Short
        limit — stopping the service must not be delayed by an unreachable server."""
        from checks import measure_privilege
        self._post_until = None              # the report it came into no longer matters; its alarm must not end the stop
        self._sd_notify("STOPPING=1")
        kind = self._sp_stop_kind(self._system_stopping())
        who = self._sp_logged_in() if kind == "manual" else []
        self._sp_mark_clean(kind, who)       # without this mark the next start reports an unclean stop
        try:
            self._post_ingest({"timestamp": datetime.now(timezone.utc).isoformat(),
                               "hostname": self.hostname, "agent_version": self.agent_version,
                               "privilege": measure_privilege(),
                               "capabilities": CAPABILITIES,
                               "events": [], "stopping": {"reason": self._stop_reason(kind, who)}}, timeout=3)
        except Exception:
            pass
        sys.exit(0)

    def push_to_sentinel(self, events):
        """
        Send the data frame to the central server.
        The heartbeat is sent every cycle, even without events.
        Events from failed pushes are buffered and resent when the connection recovers.
        """
        from checks import apply_severity_policy, measure_privilege
        # clipped here too: what an older version buffered or kept may be larger than the server takes
        self.pending_events = [dict(e, message=_clip(e['message'])) for e in self.pending_events]
        events = [apply_severity_policy(dict(e, message=_clip(e['message']))) for e in events]
        # Replay buffered events from previous failed pushes. Exact duplicates are
        # dropped (re-affirmations repeat identically every cycle) while distinct
        # state transitions are preserved in original order. A stale intermediate
        # state surviving dedup is corrected by the next re-affirmation cycle.
        if self.pending_events:
            print(f"[{datetime.now().isoformat()}] Replaying {len(self.pending_events)} buffered events from failed pushes.", flush=True)
            merged, seen = [], set()
            for evt in self.pending_events + list(events):
                # reactions of one finding differ only in auto_response: each has to reach the server's record
                key = (evt['plugin'], evt['target'], evt['status'], evt['message'],
                       json.dumps(evt.get('auto_response'), sort_keys=True))
                if key in seen:
                    continue
                seen.add(key)
                merged.append(evt)
            events = merged

        api = self.config.get('sentinel_api', {})
        if api.get('plain_messages', False):
            events = [{**e, "message": self._plainify(e["message"])} for e in events]

        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": self.hostname,
            "agent_version": self.agent_version,
            "privilege": measure_privilege(),
            "os_name": self.os_name,
            "os_id": self.os_id,
            "capabilities": CAPABILITIES,
            "events": events
        }
        # Reactions that wait for an administrator, and the outcome of those that were decided.
        _props, _results = self.proposals_payload()
        if _props:
            payload["proposals"] = _props
        if _results:
            payload["proposal_results"] = _results
        # Reporter kind (e.g. "overwatch" — a reporter built on the agent code). The
        # agent itself does not send it; Sentinel uses it to list the host apart from agents.
        if getattr(self, 'kind', None):
            payload["kind"] = self.kind
        # Numeric cycle metrics; Sentinel takes them from the "metrics" key into telemetry.
        # What is queued below is dropped only when the server has it (_drop_sent), so an outage loses none of it.
        if self.pending_metrics:
            payload["metrics"] = dict(self.pending_metrics)
        # List of AI sessions. Sent even when empty, otherwise Sentinel could not
        # tell "nothing runs" from "the detector is disabled" and sessions would
        # stay active forever.
        if self.pending_ai_sessions is not None:
            payload["ai_sessions"] = list(self.pending_ai_sessions)
        _post = getattr(self, "pending_posture", None)
        if _post is not None:
            payload["posture"] = _post
        _ch = getattr(self, "pending_cluster_host", None)
        if _ch is not None:
            payload["cluster_host"] = _ch
        _logins = getattr(self, "pending_root_logins", None)      # kept until the server has them
        if _logins is not None:
            payload["root_logins"] = _logins
        _pkgs = getattr(self, "pending_packages", None)
        if _pkgs is not None:
            payload["packages"] = _pkgs

        _cov = None
        try:
            _cov = None if getattr(self, 'kind', None) else coverage.payload(self)      # a reporter has other checks
        except Exception as e:                  # a report is never lost over this
            print(f"[-] Coverage of the checks cannot be told: {e}", flush=True)
        if _cov is not None:
            payload["coverage"] = _cov

        try:
            # gzip of the JSON body is optional (the server must accept Content-Encoding: gzip), off by default
            resp = self._post_ingest(payload, timeout=5, gzip_body=api.get('gzip', False))
            resp.raise_for_status()
            self._refused = 0
            self._drop_sent(payload, delivered=True)
            if _cov is not None:
                coverage.sent(self, _cov)
            self.pending_events = []
            if _logins is not None:
                self.pending_root_logins = None
                self.root_logins_sent()
            try:
                answer = resp.json()
            except ValueError:
                answer = {}
            if isinstance(answer, dict):
                self._adopt_token(answer.get("issued_token"))
                # The server can stop the agent from acting (a wrong detection must not have to be fixed on every
                # machine one by one): the plans are still made and reported, nothing is run.
                from checks import response as _resp
                _resp.set_paused(bool(answer.get("pause_reactions")))
                self.note_server_answer(answer)

            if events:
                print(f"[{datetime.now().isoformat()}] Pushed {len(events)} state updates.", flush=True)
            else:
                print(f"[{datetime.now().isoformat()}] Pushed heartbeat matrix (0 state updates).", flush=True)
            return True

        except requests.exceptions.RequestException as e:
            # A server that answers and keeps refusing may be refusing what is queued: then that goes, as it must not
            # hold up the findings for good. An outage, a relay or a limit of requests does not count.
            status = getattr(getattr(e, 'response', None), 'status_code', None)
            if status is not None and status not in (401, 403, 429, 502, 503, 504):
                self._refused = getattr(self, '_refused', 0) + 1
                if self._refused >= REFUSALS_BEFORE_DROP:
                    self._drop_sent(payload, delivered=False)
            if events:
                kept, size = [], 0
                now = datetime.now(timezone.utc).isoformat()
                for evt in events:
                    evt.setdefault('observed_at', now)          # when it happened, not when it is delivered
                for evt in reversed(events[-self.max_pending_events:]):
                    size += len(json.dumps(evt))
                    if size > MAX_PENDING_BYTES:
                        break
                    kept.append(evt)
                self.pending_events = kept[::-1]
                dropped = len(events) - len(kept)
                if dropped > 0:
                    self._sp_note_loss(dropped)      # reported as a finding once the server is reachable again
                buffer_note = f" Buffered {len(self.pending_events)} events for retry"
                buffer_note += f" ({dropped} oldest dropped, buffer full)." if dropped > 0 else "."
            else:
                buffer_note = ""
            print(f"[{datetime.now().isoformat()}] Failed to push package streams: {e}.{buffer_note}", flush=True)
            if self.pending_events:
                self._save_state()  # persist the buffer now - a restart mid-outage must not lose it
            return False

    def _drop_sent(self, payload, delivered):
        """Takes out of the queues what this report carried. A full package list and posture count as sent only when
        delivered: otherwise the next run of their check sends them whole again."""
        if "metrics" in payload:
            self.pending_metrics.clear()
        for key in ("ai_sessions", "posture", "cluster_host", "packages"):
            if key in payload:
                setattr(self, "pending_" + key, None)
        if not delivered:
            return
        for key, full, state in (("packages", "items", "_inv_state"), ("posture", "data", "_post_state")):
            if full in (payload.get(key) or {}):
                setattr(self, state, {"hash": payload[key]["hash"], "sent": time.time()})

    def _post_ingest(self, payload, timeout, gzip_body=False):
        """One report to the ingest endpoint, by the routes when they are configured."""
        if self._server_routes:
            return self._post_by_routes(payload, timeout, gzip_body)
        verify = tls_verify(self.config.get('sentinel_api', {}))
        # far more than a working server needs: a slow name lookup (dead DNS servers) counts into it too
        return self._within(6 * timeout, lambda: self._post_to(
            self.session, self.api_url, payload, gzip_body, lambda: {'timeout': timeout, 'verify': verify}))

    _post_until = None         # when (monotonic) the request being made has to end
    _reloading = False

    def _within(self, seconds, send):
        """send(), ended after `seconds` whatever the other side does: the timeout of requests is for one read, so an
        answer that comes byte by byte would hold the agent for ever. A timer signal needs no thread; Python hands
        signals to the main thread only, which is where the agent reports from."""
        if threading.current_thread() is not threading.main_thread():
            return send()
        try:
            signal.signal(signal.SIGALRM, self._on_alarm)
            self._post_until = time.monotonic() + seconds
            signal.setitimer(signal.ITIMER_REAL, seconds)
            try:
                return send()
            finally:
                self._post_until = None        # an alarm from here on does nothing
                signal.setitimer(signal.ITIMER_REAL, 0)
        except _Late:
            raise requests.exceptions.ReadTimeout("no complete answer within %d s" % seconds) from None

    def _on_alarm(self, signum, frame):
        if self._post_until is None:
            return
        if self._reloading:                    # SIGHUP came during the request: let the configuration be read
            signal.setitimer(signal.ITIMER_REAL, 0.5)
            return
        self._post_until = None
        raise _Late()

    def _post_by_routes(self, payload, timeout, gzip_body):
        """The report by the route in use; when that one is down, by the ones after it in turn. A route is down when it
        cannot be connected to, does not answer in time or says 502/503/504; any other answer is the answer. The first
        route is tried again every ROUTE_RETURN_SEC, with the report itself. All attempts together get twice the
        timeout, which is what one address may take without routes (connecting and answering each have their own).
        A report that timed out may have been stored and then arrives twice: the server keys findings, sessions and
        proposals by what they are about, so that only confirms them once more."""
        start = time.monotonic()
        order = [(self._route + n) % len(self._server_routes) for n in range(len(self._server_routes))]
        if self._route and start >= self._route_retry_at:
            order.remove(0)
            order.insert(0, 0)
        failed, following = [], 0             # nothing works: the next report starts from the first route
        for i in order:
            left = start + 2 * timeout - time.monotonic()
            if failed and left < 1:
                following = i                 # no time for this one: the next report starts with it
                break
            if i == 0:
                self._route_retry_at = time.monotonic() + ROUTE_RETURN_SEC
            way, session = self._server_routes[i]
            if 'metrics' in payload:
                payload = dict(payload, metrics=dict(payload['metrics'], agent_route=i + 1))

            def options():
                rest = max(0.5, start + 2 * timeout - time.monotonic())
                connect = min(ROUTE_CONNECT_SEC, rest)
                # a redirect would lead to an address nobody listed
                return {'timeout': (connect, max(0.5, min(timeout, rest - connect))), 'verify': tls_verify(way),
                        'allow_redirects': False}
            try:
                resp = self._within(sum(options()['timeout']), lambda: self._post_to(
                    session, way['url'].rstrip('/'), payload, gzip_body, options))
            except (OSError, ValueError) as e:       # also a CA bundle that cannot be read and an impossible address
                if isinstance(e, requests.exceptions.RequestException) and not isinstance(
                        e, (requests.exceptions.ConnectionError, requests.exceptions.Timeout,
                            requests.exceptions.ChunkedEncodingError, ValueError)):
                    raise
                failed.append(f"route {i + 1}: {str(e)[:300]}")
                continue
            if resp.status_code in (502, 503, 504):
                try:
                    stored = resp.json().get('status') == 'stored'
                except (ValueError, AttributeError):
                    stored = False
                failed.append(f"route {i + 1}: " + ("the relay cannot reach Sentinel and has stored the report" if stored
                                                    else f"HTTP {resp.status_code}"))
                continue
            if 300 <= resp.status_code < 400:
                raise requests.exceptions.HTTPError(f"route {i + 1} answered with a redirect (HTTP {resp.status_code})")
            if resp.status_code < 300:
                if i != (self._route_ok or 0):
                    print(f"[{datetime.now().isoformat()}] Sentinel is reached by route {i + 1} of "
                          f"{len(self._server_routes)} ({way['url']}). {'; '.join(failed)}", flush=True)
                self._route = self._route_ok = i
                if i == 0:
                    self._route_away = None
                elif self._route_away is None:
                    self._route_away = time.monotonic()
            return resp
        self._route = following
        raise requests.exceptions.ConnectionError("no route to Sentinel works: " + "; ".join(failed))

    def _post_to(self, session, url, payload, gzip_body, options):
        """One POST: optional gzip and the request signature, a new one for every attempt (the server takes each once).
        The signature covers the bytes that are sent; with sign_requests: only the bearer token is not sent at all.
        `options()` gives the timeout and the TLS settings."""
        api = self.config.get('sentinel_api', {})
        body = json.dumps(_utf8(payload), allow_nan=False).encode('utf-8')
        headers = dict(self.headers)
        if gzip_body:
            body = gzip.compress(body)
            headers["Content-Encoding"] = "gzip"
        mode = str(api.get('sign_requests', 'auto')).lower()
        if mode != 'off':
            if mode == 'only':
                headers.pop('Authorization', None)

        def post():
            if mode != 'off':
                headers[signing.HEADER] = signing.sign(self.token, 'POST', INGEST_PATH, body,
                                                       ts=int(time.time()) + self._clock_offset)
            resp = session.post(f"{url}{INGEST_PATH}", headers=headers, data=body, stream=True, **options())
            if isinstance(resp, requests.Response):
                self._read_answer(resp)
            return resp
        r = post()
        # A clock that is far off makes every signature too old or too new. The refusal carries the server's time;
        # the agent signs with the corrected time from then on (once per refusal, no loop).
        if mode != 'off' and getattr(r, 'status_code', 200) == 401:
            try:
                j = r.json()
                if j.get('reason') == 'skew' and isinstance(j.get('server_time'), int):
                    # server_time is unauthenticated (this response is what the 401 itself is about): clamped so
                    # that someone answering in its place cannot push the offset far enough to make every future,
                    # genuinely-signed request look skewed to the real server too - a quiet, persistent DoS.
                    offset = j['server_time'] - int(time.time())
                    self._clock_offset = max(-MAX_CLOCK_OFFSET, min(MAX_CLOCK_OFFSET, offset))
                    r = post()
            except (ValueError, AttributeError):
                pass
        return r

    @staticmethod
    def _read_answer(resp):
        """The body of the answer, at most MAX_ANSWER; a longer one is not an answer of the server."""
        parts, size = [], 0
        for part in resp.iter_content(8192):
            size += len(part)
            if size > MAX_ANSWER:
                resp.close()
                raise requests.exceptions.ConnectionError("the answer is longer than %d bytes" % MAX_ANSWER)
            parts.append(part)
        resp._content = b"".join(parts)        # where requests keeps a body that was read

    def _adopt_token(self, new):
        """Store the agent's own token issued by Sentinel (0600) and start using it."""
        new = (new or "").strip()
        if not new or new == self.token or len(new) < 32:
            return
        d = os.path.dirname(self.token_file)
        os.makedirs(d, mode=0o700, exist_ok=True)
        tmp = self.token_file + ".tmp"
        with os.fdopen(state_dir.open_new(tmp), "w") as f:          # 0600
            f.write(new + "\n")
        os.replace(tmp, self.token_file)
        _keep_acl_readable(self.token_file)
        self.token = new
        self.headers["Authorization"] = f"Bearer {new}"
        print(f"[{datetime.now().isoformat()}] Adopted the agent's own token from Sentinel.", flush=True)

    def send_test_issue(self, wait=True):
        """Sends a test finding and its end. The exit code."""
        print(f"Connecting to Sentinel central API at {self.api_url} as identity '{self.hostname}'...", flush=True)
        events = [{
            "plugin": "agent_test",
            "target": "connectivity",
            "status": "WARNING",
            "message": "This is an automated stateful delta TUI validation run testing structural alert pipelines."
        }]
        if not self.push_to_sentinel(events):
            return self._test_not_delivered()
        print("\n" + "="*65)
        print("🚨 SIMULATED TELEMETRY DISPATCHED.")
        print("Check the UI dashboard. You must observe the active warning.")
        print("="*65 + "\n", flush=True)
        if wait and sys.stdin.isatty():
            try:
                input("Press [ENTER] to dispatch an OK clear packet and close the issue context...")
            except EOFError:
                pass
        events_resolved = [{
            "plugin": "agent_test",
            "target": "connectivity",
            "status": "OK",
            "message": "Simulated structural test completed clean."
        }]
        return 0 if self.push_to_sentinel(events_resolved) else self._test_not_delivered()

    def _test_not_delivered(self):
        # the daemon must not send the test finding later
        self.pending_events = [e for e in self.pending_events if e.get('plugin') != 'agent_test']
        self._save_state()
        print("\n[!] The test was NOT delivered to Sentinel, see the error above. --doctor tells more.", flush=True)
        return 1

    def _validate_config(self):
        """Fails fast with a clear message on a malformed config instead of a
        cryptic KeyError deep in a check."""
        if not isinstance(self.config, dict):
            print(f"[!] Config root of {CONFIG_FILE} is not a mapping. Not starting. {CONFIG_HINT}", flush=True)
            sys.exit(78)
        normalize_sections(self.config)
        for section in ('agent_core', 'sentinel_api', 'intervals', 'checks'):
            if not isinstance(self.config.get(section, {}), dict):
                print(f"[!] Config {CONFIG_FILE}: {section} is not a mapping. Not starting.", flush=True)
                sys.exit(78)
        # every reader of agent_core.state_file (also after a reload) gets the agent's own directory
        if isinstance(self.config, dict):
            core = self.config.get('agent_core') or {}
            configured = core.get('state_file') or os.path.join(state_dir.LEGACY, 'state.json')
            own = state_dir.resolve(os.path.dirname(configured))
            if own == state_dir.NEW:
                core['state_file'] = os.path.join(own, os.path.basename(configured))
                self.config['agent_core'] = core
                from checks import audit_log, response as _resp
                audit_log.set_dir(own)
                _resp.UNDO_DIR_DEFAULT = own
        missing = []
        api = self.config.get('sentinel_api')
        if not isinstance(api, dict) or not api.get('url') and api.get('routes') is None:
            missing.append('sentinel_api.url')
        if not isinstance(api, dict) or not api.get('token') or api.get('token') == 'CHANGE_ME':
            missing.append('sentinel_api.token')
        if missing:
            print(f"[!] Config {CONFIG_FILE} missing required key(s): {', '.join(missing)}. "
                  f"{CONFIG_HINT}", flush=True)
            sys.exit(78)
        for problem in config_check.problems(self.config)[:20]:
            print(f"[!] Config: {problem}.", flush=True)
        # A server-ROTATED token must be at least this long to be adopted (_adopt_token); an operator-typed one
        # at first boot was never held to the same bar and silently becomes the HMAC key for every signed request.
        # A warning, not a refusal: an existing, shorter token already in production must keep working.
        if isinstance(api.get('token'), str) and len(api['token']) < 32:
            print(f"[!] sentinel_api.token is only {len(api['token'])} characters; 32+ (as a rotated token "
                  f"already must be) is recommended for a key used to sign every request.", flush=True)
        # The bearer token would travel in clear text: refuse, unless the operator said so on purpose or the
        # server is this machine. Exit code 78 (EX_CONFIG) is on the unit's RestartPreventExitStatus, so
        # systemd does not restart the agent in a loop that only fills the journal.
        pin = api.get('server_cert_sha256')
        if pin not in (None, '') and normalize_fingerprint(pin) is None:
            print("[!] sentinel_api.server_cert_sha256 is not a SHA-256 fingerprint (64 hex digits, colons allowed): "
                  "a wrong pin must not silently switch pinning off. Not starting.", flush=True)
            sys.exit(78)
        if str(api.get('sign_requests', 'auto')).lower() not in ('off', 'auto', 'only'):
            print("[!] sentinel_api.sign_requests must be off, auto or only. Not starting.", flush=True)
            sys.exit(78)
        problem = routes_problem(api)
        if problem:
            print(f"[!] {problem}. Not starting.", flush=True)
            sys.exit(78)
        if api.get('routes') is None and insecure_http_refused(api):      # with routes `url` is not used
            print(f"[!] sentinel_api.url ({api.get('url')}) is plain HTTP to another machine: the token would be "
                  f"sent unencrypted. Use https:// (and verify_tls / ca_bundle), or set "
                  f"sentinel_api.allow_insecure_http: true if you really mean it. Not starting.", flush=True)
            sys.exit(78)

    # Flowery filler -> plain wording for the optional plain_messages mode.
    _PLAIN_SUBS = [
        (r"\s*configuration matrix", ""),
        (r"\s*baseline matrix", " baseline"),
        (r"\s*structural ", " "),
        (r"\s*architecture ", " system "),
        (r"\s*matrix\b", ""),
        (r"\s{2,}", " "),
    ]

    def _plainify(self, msg):
        out = msg
        for pat, repl in self._PLAIN_SUBS:
            out = re.sub(pat, repl, out)
        return out.strip()

    def _sd_notify(self, state):
        """Best-effort sd_notify to systemd (READY/WATCHDOG/STOPPING). No-op when
        not run under a systemd notify unit."""
        # The address is taken from the environment on first use and removed, so
        # check subprocesses do not inherit it — otherwise systemd logged
        # "notification from PID …, but reception only permitted for main PID".
        if not hasattr(self, '_notify_addr'):
            self._notify_addr = os.environ.pop('NOTIFY_SOCKET', None)
        addr = self._notify_addr
        if not addr:
            return
        try:
            if addr.startswith('@'):
                addr = '\0' + addr[1:]
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sock.connect(addr)
            sock.sendall(state.encode())
            sock.close()
        except Exception:
            pass

    def _reload_config(self, signum, frame):
        """SIGHUP handler: reload check thresholds without a restart. Connection
        settings (url/routes/token) still require a restart."""
        old = self.config
        before = old.get('sentinel_api') or {}
        self._reloading = True
        try:
            self.config = read_config(CONFIG_FILE)
            self._validate_config()
            if self.config['sentinel_api'].get('routes') != before.get('routes'):
                # half of it (the CA, signing) would apply to the connections made at start
                self.config['sentinel_api'] = before
                print("[!] sentinel_api.routes changed: the section applies after a restart of the agent.", flush=True)
            print(f"[{datetime.now().isoformat()}] Config reloaded via SIGHUP.", flush=True)
        except (Exception, SystemExit) as e:          # _validate_config ends a start with sys.exit
            if isinstance(e, SystemExit) and e.code == 0:
                raise                                    # SIGTERM during the reload: the stop goes on
            self.config = old
            print(f"[-] SIGHUP config reload failed (keeping old config): {e}", flush=True)
        finally:
            self._reloading = False

    def _check_self_resources(self):
        """Self-restart if the agent's own RSS exceeds a configured limit, letting
        systemd restart it clean (guards against slow leaks)."""
        limit_mb = self.config.get('agent_core', {}).get('max_self_rss_mb', 0)
        if not limit_mb:
            return
        try:
            with open('/proc/self/status', 'r') as f:
                for line in f:
                    if line.startswith('VmRSS:'):
                        rss_mb = int(line.split()[1]) / 1024
                        if rss_mb > limit_mb:
                            print(f"[!] Agent RSS {rss_mb:.0f}MB exceeds limit {limit_mb}MB — "
                                  f"exiting for a clean systemd restart.", flush=True)
                            self._sd_notify("STOPPING=1")
                            sys.exit(0)
                        break
        except Exception:
            pass

    def run_cycle(self):
        """Runs every registered check once and returns the collected events."""
        from checks import breaker as _brk
        self._fim_scan_cache = None    # one root_helper round trip per cycle, not one per path (see _fim_scan)
        procfs.reset()                 # and one process inventory per cycle
        if os.geteuid() != 0:          # one root helper process answers a whole cycle, the usual questions at once
            import root_helper
            root_helper.next_cycle()
        events, durations, failed_names = [], {}, []
        brk = getattr(self, '_breaker', None)
        if brk is None:
            brk = self._breaker = _brk.Breaker(_brk.settings(self.config))
        t0 = time.monotonic()
        only, counts = getattr(self, '_only', None), {}
        for check_name in registered_check_names():
            if brk.paused(check_name) or (only and check_name != only):
                continue
            t = time.monotonic()
            failed = False
            before = len(events)
            try:
                events.extend(getattr(self, check_name)())
            except Exception as e:
                # One failing check must not take the whole cycle (and the heartbeat) with it.
                failed = True
                failed_names.append(check_name)
                print(f"[{datetime.now().isoformat()}] Check {check_name} failed: {type(e).__name__}: {e}", flush=True)
            durations[check_name] = time.monotonic() - t
            counts[check_name] = len(events) - before
            module = getattr(getattr(self, check_name), "__module__", "") or ""
            brk.record(check_name, durations[check_name], failed, security=module.startswith(_brk.SECURITY_MODULES))
        if os.geteuid() != 0:
            root_helper.end_cycle()
        self._last_run = [(name, durations[name], counts[name], name in failed_names) for name in durations]
        if only:
            return events
        status, msg = brk.finding()
        if (status == "WARNING" or "paused" in str(self.last_reported_states.get("agent:breaker", ""))) and self.should_report("agent:breaker", msg):
            events.append({"plugin": "agent_check_breaker", "target": "checks", "status": status, "message": msg})
        events.extend(self._cycle_duration(time.monotonic() - t0, durations))
        events.extend(self._upgrade_selftest(len(durations), failed_names))
        return events

    def _upgrade_selftest(self, ran, failed):
        """Once after the package changed the version: reports old and new version and how the first cycle went (a
        check that raised is named). Nothing on a fresh install, an unchanged version or a state file from before this."""
        prev = getattr(self, '_prev_version', None)
        if getattr(self, '_upgrade_reported', False):
            return []
        self._upgrade_reported = True
        now = getattr(self, 'agent_version', None)
        if not prev or not now or prev == now or now == "unknown":
            return []
        msg = f"Agent updated from {prev} to {now}: the first cycle ran {ran} checks, {len(failed)} failed"
        if failed:
            msg += ": " + ", ".join(sorted(failed)[:10])
        return [{"plugin": "agent_upgrade", "target": "agent", "status": "WARNING" if failed else "OK", "message": msg}]

    def _self_usage(self):
        """Own load as metrics: CPU share since the previous cycle (percent of one core), resident memory, threads."""
        out = {}
        now, t = time.monotonic(), os.times()
        cpu = t.user + t.system
        prev = getattr(self, '_self_cpu_prev', None)
        self._self_cpu_prev = (now, cpu)
        if prev and now > prev[0]:
            out['agent_cpu_pct'] = round(100.0 * (cpu - prev[1]) / (now - prev[0]), 1)
        try:
            with open('/proc/self/status', 'r') as f:
                for line in f:
                    if line.startswith('VmRSS:'):
                        out['agent_rss_mb'] = int(int(line.split()[1]) / 1024)
                    elif line.startswith('Threads:'):
                        out['agent_threads'] = int(line.split()[1])
        except (OSError, ValueError, IndexError):
            pass
        return out

    def _cycle_duration(self, total, durations):
        """Cycle duration as a metric, and a report when it exceeds the limit.

        The agent sends data only after all checks have finished. When one takes
        minutes, the server sees the agent offline meanwhile — and on a host
        without SSH the cause cannot be found. The report text is stable (check
        names only); the numbers go to metrics.
        """
        limit = float(self.config.get('intervals', {}).get('cycle_warn_sec', 150) or 0)
        self.pending_metrics['agent_cycle_sec'] = round(total)
        self.pending_metrics.update(self._self_usage())
        slow = sorted(((s, n) for n, s in durations.items() if s >= 10), reverse=True)[:3]
        for s, n in slow:
            self.pending_metrics['agent_check_sec:' + n] = round(s)
        key = 'agent:cycle'
        if limit > 0 and total > limit:
            status = 'WARNING'
            msg = ("Agent check cycle is slower than the limit (%d s); slowest checks: %s."
                   % (limit, ', '.join(n for _, n in slow) or '-'))
        elif 'slower' in str(self.last_reported_states.get(key, '')):
            status, msg = 'OK', "Agent check cycle is back within the limit."
        else:
            return []
        if not self.should_report(key, msg):
            return []
        if status == 'WARNING':
            msg += " Last cycle %d s: %s." % (total, ', '.join('%s %d s' % (n, s) for s, n in slow))
        return [{"plugin": "agent_cycle_monitor", "target": "cycle", "status": status, "message": msg}]

    def _disabled_check_clears(self):
        """OK events for active issues whose check is disabled in the config.
        Note: after re-enabling, the issue is reported again only on a state
        change (last_reported_states remembers the last message)."""
        checks = self.config.get('checks', {})
        clears = []
        for info in self.active_issues.values():
            gate = PLUGIN_GATES.get(info.get('plugin'))
            own = TARGET_GATES.get((info.get('plugin'), info.get('target')))
            off = bool(gate) and _switched_off(checks, gate)
            if own and _switched_off(checks, own):
                off = True
                for key in own[3]:
                    self.last_reported_states.pop(key, None)
                    getattr(self, 'events_shown', {}).pop(key, None)
            if off:
                clears.append({
                    "plugin": info['plugin'],
                    "target": info['target'],
                    "status": "OK",
                    "message": "Check disabled in agent config - issue cleared.",
                })
        return clears

    def _listed_targets(self):
        """{plugin: (targets now in the config, state key prefixes)} for the checks that walk a configured list."""
        checks = self.config.get('checks', {}) or {}
        net = checks.get('network', {}) or {}
        storage = checks.get('storage', {}) or {}
        security = checks.get('security', {}) or {}

        def names(items, field):
            return {x.get(field) for x in (items or []) if isinstance(x, dict)}

        out = {
            "agent_network_http_monitor": (names(net.get('http_checks'), 'url'), ("network:http:",)),
            "agent_services_monitor": (names(checks.get('services'), 'name'), ("service:", "transient:")),
            "agent_mounts_monitor": (names(checks.get('mounts'), 'path'), ("mount:",)),
            "agent_storage_capacity_monitor": (set(storage.get('paths') or []), ("storage:space:",)),
            "agent_ssl_cert_monitor": (set(security.get('ssl_certs') or []) |
                                       {"port:%s" % p for p in (security.get('ssl_ports') or [])},
                                       ("security:ssl_expire:",)),
            "agent_timer_monitor": ({str(n) if str(n).endswith(".timer") else "%s.timer" % n for n in
                                     names((checks.get('system') or {}).get('timers'), 'name')}, ("system:timer:",)),
        }
        pings = set(net.get('ping_targets') or [])
        gateway = self._default_gateway() if net.get('ping_gateway', True) else None
        # Without a default route the gateway is not known: its finding must not be cleared then.
        if gateway or not net.get('ping_gateway', True):
            out["agent_network_reachability"] = (pings | ({gateway} if gateway else set()), ("network:ping:",))
        return out

    def _removed_target_clears(self):
        """OK events for active issues whose target was removed from the configuration (nothing measures it any more,
        so it would be sent forever). What the agent remembered about the target is forgotten."""
        if not self.active_issues:
            return []
        try:
            listed = self._listed_targets()
        except Exception as e:                  # a malformed list: nothing may be concluded from it
            print(f"[-] Configured targets cannot be read: {e}", flush=True)
            return []
        gone = [(k, i) for k, i in self.active_issues.items()
                if i.get('plugin') in listed and i.get('target') not in listed[i['plugin']][0]]
        clears = []
        for key, info in gone:
            plugin, target = info['plugin'], info['target']
            for prefix in listed[plugin][1]:
                self.last_reported_states.pop(prefix + target, None)
                getattr(self, 'flap_counts', {}).pop(prefix + target, None)
            # The server keeps one finding per plugin: while another target of it is still failing, that one's report
            # replaces the text, and an OK here would only close and re-open it.
            if any(i.get('plugin') == plugin and i.get('target') in listed[plugin][0]
                   for i in self.active_issues.values()):
                self.active_issues.pop(key)
                continue
            clears.append({"plugin": plugin, "target": target, "status": "OK",
                           "message": "Removed from the agent config - issue cleared."})
        return clears

    def _apply_and_push(self, events):
        """Updates the active-issue registry, persists state, and pushes deltas
        plus re-affirmations of still-active issues."""
        events = list(events) + self._disabled_check_clears()
        events += self._removed_target_clears()
        events = [dict(e, message=_clip(e['message'])) for e in events]
        for evt in events:
            issue_key = f"{evt['plugin']}:{evt['target']}"
            if evt['status'] == 'OK':
                self.active_issues.pop(issue_key, None)
            else:
                # The whole event (incl. code/params): the re-affirmation below
                # sends it again and the server overwrites stored details on every report.
                now = datetime.now(timezone.utc).isoformat()
                before = self.active_issues.get(issue_key)
                since = (before.get('since') or before.get('updated')) if before else None
                self.active_issues[issue_key] = dict(evt, updated=now, since=since or now)
        if self._save_state():
            self._commit_cursors()

        push_events = list(events)
        _delta_keys = {f"{e['plugin']}:{e['target']}" for e in events}
        for _k, _info in self.active_issues.items():
            if _k not in _delta_keys:
                push_events.append({k: v for k, v in _info.items() if k not in ('updated', 'since')})
        self.push_to_sentinel(push_events)

    def run_dry(self, only=None):
        """Runs all checks (or the one named) once and prints the resulting events as JSON and a summary, without
        touching the server or the state: no reaction is carried out and no cursor, ban list or baseline moves."""
        names = registered_check_names()
        if only:
            only = only if only in names else "check_" + only
            if only not in names:
                print("[!] No such check. The checks are: " + ", ".join(n[len("check_"):] for n in names), flush=True)
                return 2
            self._only = only
        from checks import response as _resp
        self.dry, _resp.DRY_RUN = True, True
        try:
            events = self.run_cycle()
        finally:
            _resp.DRY_RUN = False
        print(json.dumps(events, indent=2))
        print("\n%-42s %8s %7s" % ("check", "time", "events"))
        for name, seconds, count, failed in getattr(self, '_last_run', []):
            print("%-42s %7.2fs %7s" % (name[len("check_"):], seconds, "failed" if failed else count))
        print(f"\n[dry-run] {len(events)} event(s) from {len(getattr(self, '_last_run', []))} checks. "
              f"Nothing pushed, blocked or written.", flush=True)
        return 0

    def run_loop(self):
        self._sp_note_start()          # remembers whether the previous run ended cleanly (see checks/selfprotect.py)
        if self.fast_mode:
            boot_delay = 5
            interval = 5
            print(f"[*] FAST MODE ACTIVE: Enforcing short stabilization grace period ({boot_delay}s)...", flush=True)
        else:
            boot_delay = interval_setting(self.config, 'boot_delay_sec')
            interval = interval_setting(self.config, 'metrics_push_sec')
            print(f"[*] Enforcing system stabilization grace period ({boot_delay}s). Waiting for OS layers to settle...", flush=True)
            
        # Notify systemd we are up (Type=notify units) and install SIGHUP reload.
        self._sd_notify("READY=1")
        try:
            signal.signal(signal.SIGHUP, self._reload_config)
            signal.signal(signal.SIGTERM, self._announce_stop)
        except (ValueError, OSError):
            pass  # not in main thread / unsupported platform

        # First report right after start, not after boot_delay: a restart during
        # a package upgrade is back before Sentinel declares the agent offline
        # (180 s), so no false finding is created. It carries the open findings: an
        # agent that is killed before its first cycle ends sends nothing but this
        # report, and the server closes what three reports in a row leave out.
        # For the same reason an unclean stop is told here, not in the first cycle.
        boot_event = self.check_agent_restart() + [{
            "plugin": "agent_core_updater",
            "target": "auto_update",
            "status": "OK",
            "message": "Agent service started after a stop that was not clean." if self._sp_unclean_since
                       else "Agent service successfully started and running clean."
        }]
        self._apply_and_push(boot_event)

        time.sleep(boot_delay)

        print(f"Starting Stateful Sentinel Agent on {self.hostname}. Cadence: {interval}s.", flush=True)

        self._warn_legacy_auto_update()
        while True:
            try:
                # Re-affirmation of still-active issues happens inside _apply_and_push;
                # the central server auto-resolves AGENT issues absent from a report.
                self._apply_and_push(self.run_cycle())
                self._check_self_resources()
                self._sd_notify("WATCHDOG=1")
            except Exception as loop_err:
                print(f"[{datetime.now().isoformat()}] Internal runtime processing loop error: {loop_err}", flush=True)

            time.sleep(interval)

def check_config(path):
    """--check-config: 0 when the agent would start (warnings included), else the exit code of the start."""
    probe = SentinelAgent.__new__(SentinelAgent)
    probe.config = read_config(path)
    probe._validate_config()                # prints the warnings, ends the program on what it refuses
    count = len(config_check.problems(probe.config))
    print(f"{path}: the agent starts with it" + (f", {count} warning(s) above." if count else ", no problem found."))
    return 0


def look_only_agent(path):
    """An agent that only knows its configuration and where its state is, for the commands that just look: no token,
    no connection and no state is loaded or written."""
    probe = SentinelAgent.__new__(SentinelAgent)
    probe.config = normalize_sections(read_config(path) or {})
    core = probe.config.get('agent_core') or {}
    configured = core.get('state_file') or os.path.join(state_dir.LEGACY, 'state.json')
    own = state_dir.resolve(os.path.dirname(configured))
    probe.state_file = os.path.join(own, os.path.basename(configured)) if own == state_dir.NEW else configured
    return probe


def list_checks(path):
    """Every check in the order it runs, what the configuration switches on and what cannot work."""
    probe = look_only_agent(path)
    print("Checks in the order they run: " + ", ".join(n[len("check_"):] if n.startswith("check_") else n
                                                       for n in registered_check_names()))
    print("\nSwitched on by the configuration: " + (", ".join(coverage.enabled(probe.config)) or "nothing"))
    for name, why in sorted(coverage.missing_tools(probe.config, probe._is_virtual_environment()).items()):
        print(f"Cannot work: {name} ({why})")
    try:
        with open(probe.state_file) as f:
            paused = str(json.load(f).get('reported_states', {}).get('agent:breaker', ''))
    except (OSError, ValueError, AttributeError):
        print("Whether a check is paused is not known: the state file cannot be read (run with sudo).")
    else:
        print(paused if "paused" in paused else "No check is paused.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Sentinel Agent Configuration Suite")
    parser.add_argument("--test", action="store_true", help="Send a test delta execution and exit")
    parser.add_argument("--fast", action="store_true", help="Run loop with 5s boot delay and 5s interval for quick manual testing")
    parser.add_argument("--issues", action="store_true", help="Print active issues from state file and exit")
    parser.add_argument("--json", action="store_true", help="With --issues: as JSON")
    parser.add_argument("--no-wait", action="store_true", help="With --test: close the test finding at once")
    parser.add_argument("--version", action="store_true", help="Print the version and exit")
    parser.add_argument("--list-checks", action="store_true",
                        help="List the checks, what is switched on, without its program or paused, and exit")
    parser.add_argument("--doctor", action="store_true", help="Diagnose this installation (configuration, token file, state directory, connection, clock) and exit")
    parser.add_argument("--check-config", action="store_true",
                        help="Check the configuration (unknown or mistyped settings, types) and exit")
    parser.add_argument("--check", metavar="NAME", help="Like --dry-run, for one check only (an unknown name lists them)")
    parser.add_argument("--dry-run", action="store_true", help="Run all checks once, print events as JSON, push nothing")
    args = parser.parse_args()
    if args.version:
        print(SentinelAgent.__new__(SentinelAgent)._detect_agent_version())
        sys.exit(0)
    if args.list_checks:
        sys.exit(list_checks(CONFIG_FILE))
    if args.issues:
        sys.exit(look_only_agent(CONFIG_FILE).print_issues(args.json))
    if args.doctor:
        # before the agent is built: it has to work with a broken configuration
        import doctor
        sys.exit(doctor.main(CONFIG_FILE))
    if args.check_config:
        sys.exit(check_config(CONFIG_FILE))

    args.dry_run = args.dry_run or bool(args.check)
    if os.geteuid() == 0 and not args.dry_run:      # a dry run only looks
        try:
            with open(CONFIG_FILE) as f:
                core = (yaml.safe_load(f) or {}).get('agent_core') or {}
        except Exception:
            core = {}
        moved = state_dir.migrate(os.path.dirname(core.get('state_file') or os.path.join(state_dir.LEGACY, 'state.json')))
        if moved:
            print("[*] State files moved to %s: %s" % (state_dir.NEW, ", ".join(moved)), flush=True)
    if os.geteuid() != 0:
        import privileged_shim
        privileged_shim.install()
    agent = SentinelAgent(fast_mode=args.fast)
    if args.dry_run:
        sys.exit(agent.run_dry(args.check))
    elif args.test:
        sys.exit(agent.send_test_issue(wait=not args.no_wait))
    else:
        agent.run_loop()
