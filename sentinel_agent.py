#!/usr/bin/env python3
"""
Sentinel Agent Daemon - Stateful Delta Edition & Autonomous Git Auto-Update
==========================================================================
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
import signal
import hashlib
import platform
import datetime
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

# plugin -> (sekce, prepinac) v checks.* agent_configu, vse s vychozim False
# (stejne jako gate v samotnych kontrolach). Aktivni problemy se drzi ve
# state.json a kazdy cyklus znovu potvrzuji; VYPNUTA kontrola nikdy neposle OK,
# takze jeji posledni problem by v Sentinelu visel navzdy (stalo se 2026-09-24
# s monitor_taint). Jen pluginy s jednoznacnym prepinacem — sdilene
# (agent_security_suspicious_activity) a bez prepinace tu zamerne nejsou.
PLUGIN_GATES = {
    "agent_kernel_taint_monitor": ("kernel", "monitor_taint"),
    "agent_kernel_oom_monitor": ("kernel", "monitor_oom"),
    "agent_kernel_io_monitor": ("kernel", "monitor_io_hangs"),
    "agent_process_zombie_monitor": ("kernel", "monitor_zombies"),
    "agent_network_port_security": ("security", "monitor_ports"),
    "agent_security_root_monitor": ("security", "monitor_root_logins"),
    "agent_security_reboot_required": ("security", "check_system_updates"),
    "agent_security_firewall_fail2ban": ("security", "fail2ban_stats"),
    "agent_security_kernel_cve": ("security", "scan_cves"),
    "agent_security_package_integrity": ("security", "pkg_integrity"),
    "agent_security_needrestart": ("security", "check_needrestart"),
    "agent_security_unattended_upgrades": ("security", "check_unattended_upgrades"),
    "agent_security_outbound_monitor": ("security", "monitor_outbound"),
    "agent_security_priv_groups": ("security", "monitor_priv_groups"),
    "agent_storage_capacity_monitor": ("storage", "enabled"),
    "agent_raid_monitor": ("storage", "monitor_raid"),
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
}

from checks import registered_check_names
from checks.services import ServicesChecks
from checks.security import SecurityChecks
from checks.netconfig import NetConfigChecks
from checks.storage import StorageChecks
from checks.kernel import KernelChecks
from checks.system import SystemChecks
from checks.ai import AIChecks
from checks.backup import BackupChecks
from checks.hwmetrics import HwMetricsChecks


# Sekce configu, ktere jsou slovniky. Prazdna sekce v YAML (`agent_core:` bez
# obsahu) se nacte jako None a kazde self.config.get('agent_core', {}).get(...)
# pak spadne na AttributeError — agent skoncil v restartovaci smycce, kdyz
# nastroj z configu odebral posledni klic sekce.
_SEKCE = {
    'agent_core', 'sentinel_api', 'intervals', 'checks', 'response', 'playbooks',
    'temperature', 'hardware', 'storage', 'memory', 'kernel', 'system', 'ai',
    'network', 'security', 'netconfig', 'user_load', 'auth_failures', 'backup', 'pbs', 'hw_metrics',
    'auto_response', 'evidence', 'limits', 'never_lock', 'ai_processes',
    'compromised_account',
}


def normalize_sections(cfg):
    """Prazdne sekce (None) nahradi {} — v cele hloubce, na miste."""
    if not isinstance(cfg, dict):
        return cfg
    for k, v in list(cfg.items()):
        if v is None and k in _SEKCE:
            cfg[k] = {}
        elif isinstance(v, dict):
            normalize_sections(v)
    return cfg


class SourceAddressAdapter(HTTPAdapter):
    """Binds outgoing HTTP requests to a specific local IP address."""
    def __init__(self, source_address, **kwargs):
        self.source_address = source_address
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs['source_address'] = (self.source_address, 0)
        super().init_poolmanager(*args, **kwargs)

class SentinelAgent(ServicesChecks, SecurityChecks, NetConfigChecks, StorageChecks,
                    KernelChecks, SystemChecks, AIChecks, BackupChecks, HwMetricsChecks):
    def __init__(self, fast_mode=False):
        """Initializes the agent, loads configuration, and prepares state trackers."""
        self.fast_mode = fast_mode
        
        if not os.path.exists(CONFIG_FILE):
            print(f"[!] Configuration file target missing: {CONFIG_FILE}", flush=True)
            sys.exit(1)
            
        with open(CONFIG_FILE, 'r') as stream:
            self.config = yaml.safe_load(stream)

        self._validate_config()

        # API Connection Setup
        self.api_url = self.config['sentinel_api']['url'].rstrip('/')
        if self.api_url.startswith('http://'):
            print("[!] WARNING: Sentinel API URL is plaintext HTTP — the bearer token "
                  "is sent unencrypted. Use https:// (see sentinel_api.verify_tls/ca_bundle).", flush=True)
        self.token = self.config['sentinel_api']['token']
        self.hostname = self.config['sentinel_api'].get('hostname', socket.gethostname())
        # Vlastni token vydany Sentinelem pri automaticke registraci ma
        # prednost pred tokenem z configu (ten je sdileny registracni a
        # Ansible ho pri kazdem behu prepise). Sdileny token po prvnim
        # ohlaseni vlastnim tokenem pro tento stroj prestane platit.
        self.token_file = os.path.join(
            os.path.dirname(self.config.get('agent_core', {}).get('state_file', '/var/lib/sentinel/state.json'))
            or '/var/lib/sentinel', 'agent_token')
        try:
            with open(self.token_file) as _tf:
                _vydany = _tf.read().strip()
            if _vydany:
                self.token = _vydany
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

        # --- Numeric metrics for the current cycle (Sentinel ukláda do telemetry) ---
        self.pending_metrics = {}
        # Historie automatickych zasahu [(cas, stroj)] pro strop za hodinu.
        # Persistuje se, jinak by restart agenta strop vynuloval.
        self.response_history = []

        # --- Strukturovana AI sezeni cyklu (Sentinel je uklada do ai_sessions) ---
        # None = detektor v tomhle cyklu nebezel, klic se do payloadu neda vubec.
        # Prazdny seznam uz je tvrzeni "nic nebezi" a ukonci evidovana sezeni.
        self.pending_ai_sessions = None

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

        # --- HTTP Session (optional source IP binding to prevent multi-IP duplicates) ---
        self.session = requests.Session()
        source_ip = self.config.get('sentinel_api', {}).get('source_ip', '').strip()
        if source_ip:
            adapter = SourceAddressAdapter(source_ip)
            self.session.mount('http://', adapter)
            self.session.mount('https://', adapter)

        # Restore persisted state so a restart neither re-spams OK transitions nor
        # opens a re-baseline window an attacker could use to launder file changes.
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
            self.last_reported_states = state.get('reported_states', {})
            _rh = state.get('response_history', [])
            if isinstance(_rh, list):
                self.response_history = [tuple(x) for x in _rh
                                         if isinstance(x, (list, tuple)) and len(x) == 2]
            self.pending_events = state.get('pending_events', [])
            self.apt_pending_since = dict(state.get('apt_pending_since') or {})
            baselines = state.get('baselines', {})
            if baselines.get('critical_files'):
                self.critical_file_hashes = baselines['critical_files']
                self.critical_files_initialized = True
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
            # Sitova konfigurace: bez ulozeni by se po kazdem restartu brala
            # soucasna podoba za spravnou, takze zmena udelana pred restartem
            # by zustala nepovsimnuta.
            if baselines.get('firewall'):
                self.firewall_baseline = list(baselines['firewall'])
                self.firewall_baseline_initialized = True
            if baselines.get('routes'):
                self.routes_baseline = list(baselines['routes'])
                self.routes_baseline_initialized = True
            if isinstance(baselines.get('file_snapshots'), dict):
                self.file_snapshots = baselines['file_snapshots']
            if baselines.get('dns'):
                self.dns_baseline = list(baselines['dns'])
                self.dns_baseline_initialized = True
            print(f"[*] Restored persisted state: {len(self.active_issues)} active issues, "
                  f"{len(self.last_reported_states)} reported states, integrity baselines "
                  f"{'restored' if self.critical_files_initialized else 'fresh'}.", flush=True)
        except Exception as e:
            print(f"[-] State restore failure (starting fresh): {e}", flush=True)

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
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10
            )
            return result.stdout.strip() != "none"
        except Exception:
            return False

    def _detect_agent_version(self):
        """Verze agenta ze souboru VERSION, ktery veze balicek — aby server
        poznal uzel se starym kodem (bez toho hlasil "unknown")."""
        repo_dir = os.path.dirname(os.path.abspath(__file__))
        # Jen soubor VERSION: agent se nasazuje vyhradne balickem, hash commitu
        # z gitu by ukazoval nesrovnatelne verze (83bd835 vs 2026.12.018).
        for cesta in (os.path.join(repo_dir, "VERSION"),
                      "/opt/sentinel-agent/VERSION"):
            try:
                with open(cesta, "r", encoding="utf-8") as f:
                    v = f.read().strip()
                if v:
                    return v
            except OSError:
                continue
        return "unknown"

    def _warn_legacy_auto_update(self):
        """Samoaktualizace z gitu byla odstranena — agent se aktualizuje jen
        balickem (ansible/rucne). Klic v configu se ignoruje; jednou se to
        zaloguje, aby bylo videt, ze config je potreba docistit."""
        if self.config.get('agent_core', {}).get('git_auto_update'):
            print("[!] agent_core.git_auto_update is no longer supported and is ignored — "
                  "update the agent with the package (apt/dnf). Remove the key from the config.", flush=True)

    def should_report(self, unique_check_key, current_message):
        """
        Stateful validation engine (Delta Filter).
        Returns True ONLY if the exact message payload has changed since the last execution.
        """
        last_message = self.last_reported_states.get(unique_check_key)
        if last_message != current_message:
            self.last_reported_states[unique_check_key] = current_message
            return True
        return False

    _UROVNE = {"OK": 0, "WARNING": 1, "CRITICAL": 2}

    def threshold_status(self, state_key, value, warn, crit, cfg=None):
        """Stav hodnoty proti prahum s hysterezi.

        Jedna hodnota proti prahu kmita, kdyz se meri tesne kolem nej (disk
        84/86 %, teplota 74/76 C) — kazdy prechod je nove hlaseni a pak jeho
        vyreseni. Proto:
          - nahoru az po `confirm_count` merenich po sobe (vychozi 2),
          - dolu az pod prah minus `hysteresis` (vychozi 5 jednotek).
        Predchozi stav prezije restart: odvozuje se z posledni nahlasene zpravy.
        """
        cfg = cfg or {}
        okraj = float(cfg.get("hysteresis", 5))
        potvrdit = max(1, int(cfg.get("confirm_count", 2)))
        if not hasattr(self, "_prah_stav"):
            self._prah_stav, self._prah_pocet = {}, {}
        prev = self._prah_stav.get(state_key)
        if prev is None:
            posledni = str(self.last_reported_states.get(state_key, "")).lower()
            prev = "CRITICAL" if "critical" in posledni else "WARNING" if "warning" in posledni else "OK"

        if value >= crit:
            novy = "CRITICAL"
        elif value >= warn:
            novy = "WARNING"
        else:
            novy = "OK"
        u = self._UROVNE
        if u[novy] < u[prev]:
            # Dolu jen s rezervou: drz predchozi uroven, dokud hodnota
            # neklesne pod jeji prah minus okraj.
            if prev == "CRITICAL" and value >= crit - okraj:
                novy = "CRITICAL"
            elif value >= warn - okraj:
                novy = "WARNING"
        if u[novy] > u[prev]:
            n = self._prah_pocet.get(state_key, 0) + 1
            if n < potvrdit:
                self._prah_pocet[state_key] = n
                return prev
        self._prah_pocet[state_key] = 0
        self._prah_stav[state_key] = novy
        return novy

    def _journal_delta(self, cursor_filename, journal_args):
        """Returns journal lines new since the last call (persistent cursor next to
        the state file), [] when nothing new, or None if the journal is unavailable."""
        cursor_file = os.path.join(os.path.dirname(self.state_file) or "/var/lib/sentinel", cursor_filename)
        try:
            if not os.path.exists(cursor_file):
                os.makedirs(os.path.dirname(cursor_file), exist_ok=True)
                init_proc = subprocess.run(
                    ["journalctl"] + journal_args + ["-n", "1", "-o", "cat", f"--cursor-file={cursor_file}"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30
                )
                if init_proc.returncode == 0 and os.path.exists(cursor_file):
                    return []
                return None
            proc = subprocess.run(
                ["journalctl"] + journal_args + ["-o", "cat", f"--cursor-file={cursor_file}", "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30
            )
            if proc.returncode != 0:
                return None
            return proc.stdout.splitlines()
        except Exception:
            return None

    def _save_state(self):
        state_dir = os.path.dirname(self.state_file)
        try:
            if state_dir:
                os.makedirs(state_dir, exist_ok=True)
            # Stav nese aktivni nalezy, baseline a odkud se co hlasilo. Na
            # uzlu s uzivateli to nesmi byt citelne z user space: uzivatel by
            # z toho poznal, co monitoring vi a jestli si jeho cinnost vsiml.
            # Prava se nastavuji PRED zapisem, aby obsah nebyl ani chvilku
            # citelny; open('w') u existujiciho souboru prava nemeni, takze
            # je potreba je nastavit i pote pro pripad nove vytvoreneho.
            try:
                if os.path.exists(self.state_file):
                    os.chmod(self.state_file, 0o600)
            except OSError:
                pass
            with open(self.state_file, 'w') as f:
                json.dump({
                    "updated": datetime.now(timezone.utc).isoformat(),
                    "hostname": self.hostname,
                    "issues": self.active_issues,
                    "reported_states": self.last_reported_states,
                    "pending_events": self.pending_events,
                    "response_history": self.response_history,
                    "apt_pending_since": getattr(self, 'apt_pending_since', {}),
                    "baselines": {
                        "critical_files": self.critical_file_hashes,
                        "persistence_files": self.persistence_file_hashes,
                        "suid_files": sorted(self.suid_baseline),
                        "kernel_modules": sorted(self.module_baseline),
                        "priv_groups": {g: sorted(m) for g, m in self.priv_groups_baseline.items()},
                        "firewall": list(getattr(self, 'firewall_baseline', [])),
                        "routes": list(getattr(self, 'routes_baseline', [])),
                        "dns": list(getattr(self, 'dns_baseline', [])),
                        "file_snapshots": getattr(self, 'file_snapshots', {}) or {}
                    }
                }, f, indent=2)
            try:
                os.chmod(self.state_file, 0o600)
                d = os.path.dirname(self.state_file)
                if d:
                    os.chmod(d, 0o750)
            except OSError:
                pass
        except Exception as e:
            print(f"[-] State file write failure: {e}", flush=True)

    def print_issues(self):
        if not os.path.exists(self.state_file):
            print(f"No state file found at {self.state_file}. Is sentinel-agent running?")
            return
        with open(self.state_file, 'r') as f:
            state = json.load(f)
        issues = state.get('issues', {})
        hostname = state.get('hostname', 'unknown')
        updated = state.get('updated', 'unknown')
        print(f"Active issues on {hostname}  (last update: {updated})")
        print("-" * 60)
        if not issues:
            print("  No active issues.")
            return
        for _, issue in sorted(issues.items()):
            print(f"  [{issue['status']}] {issue['target']} ({issue['plugin']})")
            print(f"    {issue['message']}")
            print()

    def push_to_sentinel(self, events):
        """
        Odesila datovy ramec na centralni server.
        Odstranena blokovaci podminka udrzuje heartbeat aktivni.
        Eventy z neuspesnych pushu se bufferuji a preposlou pri obnoveni spojeni.
        """
        from checks import apply_severity_policy
        events = [apply_severity_policy(e) for e in events]
        # Replay buffered events from previous failed pushes. Exact duplicates are
        # dropped (re-affirmations repeat identically every cycle) while distinct
        # state transitions are preserved in original order. A stale intermediate
        # state surviving dedup is corrected by the next re-affirmation cycle.
        if self.pending_events:
            print(f"[{datetime.now().isoformat()}] Replaying {len(self.pending_events)} buffered events from failed pushes.", flush=True)
            merged, seen = [], set()
            for evt in self.pending_events + list(events):
                key = (evt['plugin'], evt['target'], evt['status'], evt['message'])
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
            "os_name": self.os_name,
            "os_id": self.os_id,
            "events": events
        }
        # Ciselne metriky cyklu; Sentinel je bere z klice "metrics" do telemetry.
        if self.pending_metrics:
            payload["metrics"] = dict(self.pending_metrics)
            self.pending_metrics.clear()
        # Seznam AI sezeni. Posila se i prazdny, jinak by Sentinel nepoznal
        # rozdil mezi "nic nebezi" a "detektor je vypnuty" a sezeni by zustala
        # viset jako aktivni navzdy.
        if self.pending_ai_sessions is not None:
            payload["ai_sessions"] = list(self.pending_ai_sessions)
            self.pending_ai_sessions = None

        # TLS verification (#43): default on; optional custom CA bundle.
        verify = api.get('ca_bundle') or api.get('verify_tls', True)

        try:
            post_kwargs = {"timeout": 5, "verify": verify}
            headers = dict(self.headers)
            if api.get('gzip', False):
                # Optional gzip of the JSON body (#44); server must accept
                # Content-Encoding: gzip. Off by default for compatibility.
                body = gzip.compress(json.dumps(payload).encode('utf-8'))
                headers["Content-Encoding"] = "gzip"
                post_kwargs["data"] = body
            else:
                post_kwargs["json"] = payload

            resp = self.session.post(
                f"{self.api_url}/api/v1/agent/ingest",
                headers=headers,
                **post_kwargs
            )
            resp.raise_for_status()
            self.pending_events = []
            try:
                self._prevezmi_token(resp.json().get("issued_token"))
            except ValueError:
                pass

            if events:
                print(f"[{datetime.now().isoformat()}] Pushed {len(events)} state updates.", flush=True)
            else:
                print(f"[{datetime.now().isoformat()}] Pushed heartbeat matrix (0 state updates).", flush=True)

        except requests.exceptions.RequestException as e:
            if events:
                dropped = len(events) - self.max_pending_events
                self.pending_events = events[-self.max_pending_events:]
                buffer_note = f" Buffered {len(self.pending_events)} events for retry"
                buffer_note += f" ({dropped} oldest dropped, buffer full)." if dropped > 0 else "."
            else:
                buffer_note = ""
            print(f"[{datetime.now().isoformat()}] Failed to push package streams: {e}.{buffer_note}", flush=True)
            if self.pending_events:
                self._save_state()  # persist the buffer now - a restart mid-outage must not lose it

    def _prevezmi_token(self, novy):
        """Ulozi vlastni token vydany Sentinelem (0600) a zacne ho pouzivat."""
        novy = (novy or "").strip()
        if not novy or novy == self.token or len(novy) < 32:
            return
        d = os.path.dirname(self.token_file)
        os.makedirs(d, mode=0o700, exist_ok=True)
        tmp = self.token_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(novy + "\n")
        os.replace(tmp, self.token_file)
        self.token = novy
        self.headers["Authorization"] = f"Bearer {novy}"
        print(f"[{datetime.now().isoformat()}] Prevzat vlastni token agenta od Sentinelu.", flush=True)

    def send_test_issue(self):
        print(f"Connecting to Sentinel central API at {self.api_url} as identity '{self.hostname}'...", flush=True)
        events = [{
            "plugin": "agent_test",
            "target": "connectivity",
            "status": "CRITICAL",
            "message": "This is an automated stateful delta TUI validation run testing structural alert pipelines."
        }]
        self.push_to_sentinel(events)
        print("\n" + "="*65)
        print("🚨 SIMULATED TELEMETRY DISPATCHED.")
        print("Check the UI dashboard. You must observe the active error.")
        print("="*65 + "\n", flush=True)
        input("Press [ENTER] to dispatch an OK clear packet and close the issue context...")
        events_resolved = [{
            "plugin": "agent_test",
            "target": "connectivity",
            "status": "OK",
            "message": "Simulated structural test completed clean."
        }]
        self.push_to_sentinel(events_resolved)

    def _validate_config(self):
        """Fails fast with a clear message on a malformed config instead of a
        cryptic KeyError deep in a check (todo #29)."""
        if not isinstance(self.config, dict):
            print(f"[!] Config root of {CONFIG_FILE} is not a mapping. Aborting.", flush=True)
            sys.exit(1)
        normalize_sections(self.config)
        missing = []
        api = self.config.get('sentinel_api')
        if not isinstance(api, dict) or not api.get('url'):
            missing.append('sentinel_api.url')
        if not isinstance(api, dict) or not api.get('token'):
            missing.append('sentinel_api.token')
        if missing:
            print(f"[!] Config {CONFIG_FILE} missing required key(s): {', '.join(missing)}. "
                  f"Run sentinel_agent_init.py to regenerate it.", flush=True)
            sys.exit(1)

    # Flowery filler -> plain wording for the optional plain_messages mode (#48).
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
        not run under a systemd notify unit (todo #25)."""
        addr = os.environ.get('NOTIFY_SOCKET')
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
        settings (url/token) still require a restart (todo #28)."""
        try:
            with open(CONFIG_FILE, 'r') as stream:
                self.config = yaml.safe_load(stream)
            self._validate_config()
            print(f"[{datetime.now().isoformat()}] Config reloaded via SIGHUP.", flush=True)
        except Exception as e:
            print(f"[-] SIGHUP config reload failed (keeping old config): {e}", flush=True)

    def _check_self_resources(self):
        """Self-restart if the agent's own RSS exceeds a configured limit, letting
        systemd restart it clean (guards against slow leaks) (todo #26)."""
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
        events, casy = [], {}
        t0 = time.monotonic()
        for check_name in registered_check_names():
            t = time.monotonic()
            events.extend(getattr(self, check_name)())
            casy[check_name] = time.monotonic() - t
        events.extend(self._doba_cyklu(time.monotonic() - t0, casy))
        return events

    def _doba_cyklu(self, celkem, casy):
        """Doba cyklu jako metrika a hlaseni, kdyz je delsi nez limit.

        Agent posila data az po dobehnuti vsech kontrol. Kdyz jedna trva minuty,
        server ho mezi tim vidi offline — a na stroji bez SSH se pricina neda
        zjistit. Text hlaseni je staly (jen jmena kontrol), cisla jdou do metrik.
        """
        limit = float(self.config.get('intervals', {}).get('cycle_warn_sec', 150) or 0)
        self.pending_metrics['agent_cycle_sec'] = round(celkem)
        pomale = sorted(((s, n) for n, s in casy.items() if s >= 10), reverse=True)[:3]
        for s, n in pomale:
            self.pending_metrics['agent_check_sec:' + n] = round(s)
        key = 'agent:cycle'
        if limit > 0 and celkem > limit:
            status = 'WARNING'
            msg = ("Agent check cycle is slower than the limit (%d s); slowest checks: %s."
                   % (limit, ', '.join(n for _, n in pomale) or '-'))
        elif 'slower' in str(self.last_reported_states.get(key, '')):
            status, msg = 'OK', "Agent check cycle is back within the limit."
        else:
            return []
        if not self.should_report(key, msg):
            return []
        if status == 'WARNING':
            msg += " Last cycle %d s: %s." % (celkem, ', '.join('%s %d s' % (n, s) for s, n in pomale))
        return [{"plugin": "agent_cycle_monitor", "target": "cycle", "status": status, "message": msg}]

    def _disabled_check_clears(self):
        """OK udalosti pro aktivni problemy, jejichz kontrola je v configu vypnuta.
        Pozn.: po opetovnem zapnuti se problem nahlasi az pri zmene stavu
        (last_reported_states si pamatuje posledni zpravu)."""
        checks = self.config.get('checks', {})
        clears = []
        for info in self.active_issues.values():
            gate = PLUGIN_GATES.get(info.get('plugin'))
            if gate and not checks.get(gate[0], {}).get(gate[1], False):
                clears.append({
                    "plugin": info['plugin'],
                    "target": info['target'],
                    "status": "OK",
                    "message": "Check disabled in agent config - issue cleared.",
                })
        return clears

    def _apply_and_push(self, events):
        """Updates the active-issue registry, persists state, and pushes deltas
        plus re-affirmations of still-active issues."""
        events = list(events) + self._disabled_check_clears()
        for evt in events:
            issue_key = f"{evt['plugin']}:{evt['target']}"
            if evt['status'] == 'OK':
                self.active_issues.pop(issue_key, None)
            else:
                # Cela udalost (vc. code/params): potvrzeni nize ji posila znovu
                # a server pri kazdem hlaseni prepise ulozene detaily.
                self.active_issues[issue_key] = dict(evt, updated=datetime.now(timezone.utc).isoformat())
        self._save_state()

        push_events = list(events)
        _delta_keys = {f"{e['plugin']}:{e['target']}" for e in events}
        for _k, _info in self.active_issues.items():
            if _k not in _delta_keys:
                push_events.append({k: v for k, v in _info.items() if k != 'updated'})
        self.push_to_sentinel(push_events)

    def run_dry(self):
        """Runs all checks once and prints the resulting events as JSON without
        touching the server or the state file (todo #30)."""
        events = self.run_cycle()
        print(json.dumps(events, indent=2))
        print(f"\n[dry-run] {len(events)} event(s) from {len(registered_check_names())} checks. "
              f"Nothing pushed, state file untouched.", flush=True)

    def run_loop(self):
        if self.fast_mode:
            boot_delay = 5
            interval = 5
            print(f"[*] FAST MODE ACTIVE: Enforcing short stabilization grace period ({boot_delay}s)...", flush=True)
        else:
            boot_delay = self.config.get('intervals', {}).get('boot_delay_sec', 90)
            interval = self.config.get('intervals', {}).get('metrics_push_sec', 60)
            print(f"[*] Enforcing system stabilization grace period ({boot_delay}s). Waiting for OS layers to settle...", flush=True)
            
        # Notify systemd we are up (Type=notify units) and install SIGHUP reload.
        self._sd_notify("READY=1")
        try:
            signal.signal(signal.SIGHUP, self._reload_config)
        except (ValueError, OSError):
            pass  # not in main thread / unsupported platform

        time.sleep(boot_delay)

        print(f"Starting Stateful Sentinel Agent on {self.hostname}. Cadence: {interval}s.", flush=True)

        boot_event = [{
            "plugin": "agent_core_updater",
            "target": "auto_update",
            "status": "OK",
            "message": "Agent service successfully started and running clean."
        }]
        self.push_to_sentinel(boot_event)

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

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Sentinel Agent Configuration Suite")
    parser.add_argument("--test", action="store_true", help="Send a test delta execution and exit")
    parser.add_argument("--fast", action="store_true", help="Run loop with 5s boot delay and 5s interval for quick manual testing")
    parser.add_argument("--issues", action="store_true", help="Print active issues from state file and exit")
    parser.add_argument("--dry-run", action="store_true", help="Run all checks once, print events as JSON, push nothing")
    args = parser.parse_args()

    agent = SentinelAgent(fast_mode=args.fast)
    if args.issues:
        agent.print_issues()
    elif args.dry_run:
        agent.run_dry()
    elif args.test:
        agent.send_test_issue()
    else:
        agent.run_loop()
