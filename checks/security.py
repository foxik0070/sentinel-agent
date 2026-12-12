"""Security & intrusion-detection checks: ports, root logins,
vulnerabilities/CVE, suspicious activity, SSL certificates."""
import errno, hashlib, os, re, socket, subprocess, time
from datetime import datetime, timezone

from checks import register_check, norm_severity
from checks import filediff


def _parse_allowed_ports(values):
    """Split allowed_ports into single ports and ranges.

    Originally only a list of numbers was accepted, which for services with a
    dynamic display number (VNC 5901, 5902, 5921...) meant listing dozens of
    values. Ranges such as "5900-5999" are therefore accepted too. An invalid
    entry is skipped so that a typo in the config does not break the check.
    """
    singles, ranges = set(), []
    for v in values or []:
        text = str(v).strip()
        if '-' in text:
            lo, _, hi = text.partition('-')
            try:
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                continue
            if lo_i <= hi_i:
                ranges.append((lo_i, hi_i))
        elif text:
            singles.add(text)
    return singles, ranges



ROOT_KEYS = "/root/.ssh/authorized_keys"
_KEY_TYPES = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")


def _key_fingerprints(path):
    """Fingerprints (SHA256, as printed by ssh-keygen -l) of the keys in
    authorized_keys, with their comment. Lines with options (from=...,
    command=...) are handled."""
    try:
        text = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        return []
    return _key_fingerprints_text(text)


def _key_fingerprints_text(text):
    import base64
    import hashlib
    result = []
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts or parts[0].startswith('#'):
            continue
        for i, c in enumerate(parts[:-1]):
            if c.startswith(_KEY_TYPES):
                try:
                    blob = base64.b64decode(parts[i + 1])
                except Exception:
                    break
                fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                comment = " ".join(parts[i + 2:])
                result.append(fingerprint + (" (%s)" % comment if comment else ""))
                break
    return result


DNF_CACHE_SEC = 1800
_ADV_SEVERITIES = ("Critical", "Important", "Moderate", "Low")



def _change_messages(items):
    """English fallback message (Sentinel renders CS/EN from code and params)."""
    parts = []
    for z in items:
        d = []
        if z.get("details", 1) is None:
            d.append("content before the change unknown")
        for key, descr in (("added", "added"), ("removed", "removed"), ("changed", "changed")):
            if z.get(key):
                d.append("%s: %s" % (descr, ", ".join(str(x) for x in z[key][:5])))
        when = (" at %s" % z["mtime"]) if z.get("mtime") else ""
        who = ("; logged in: %s" % ", ".join(z["logged_in"])) if z.get("logged_in") else ""
        parts.append("%s%s (%s%s)" % (z["path"], when, "; ".join(d) or "content changed", who))
    return " | ".join(parts)

class _Done(Exception):
    """The branch has already handled the event; skip the rest of the block."""


def _rpm_name(nevra, arch=False):
    """Package name from a NEVRA (kernel-core-5.14.0-1.el9.x86_64 -> kernel-core).
    arch=True: the input is name.arch without a version (dnf check-update output)."""
    if arch:
        return nevra.rsplit('.', 1)[0]
    no_arch = nevra.rsplit('.', 1)[0]
    return no_arch.rsplit('-', 2)[0]


def _parse_updateinfo(text, pending_pkgs):
    """From `dnf updateinfo list --security` keep only packages that really have
    an update pending (check-update). updateinfo alone on RHEL 8 also lists
    advisories for older kernels kept installed while a newer one runs, which
    would be false reports. Returns {package: (severity, advisory)} with the
    highest severity per package."""
    order = {z: i for i, z in enumerate(_ADV_SEVERITIES)}
    result = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        sev = next((z for z in _ADV_SEVERITIES if any(c.startswith(z) for c in parts[1:-1])), "Unknown")
        name = _rpm_name(parts[-1])
        if name not in pending_pkgs:
            continue
        old = result.get(name)
        if old is None or order.get(sev, 9) < order.get(old[0], 9):
            result[name] = (sev, parts[0])
    return result


def _summarize_advisories(pending_pkgs, advisory, update_count):
    """(status, message). Critical -> CRITICAL, Important -> WARNING, else INFO.
    Each package once, most severe first."""
    if not pending_pkgs:
        if update_count > 20:
            return "WARNING", "System software array is drifting out of date. Found %d pending updates." % update_count
        return "OK", "All core software distribution binaries up to date."
    order = {z: i for i, z in enumerate(_ADV_SEVERITIES)}
    items = sorted(((advisory.get(n, ("Unknown", ""))[0], n, advisory.get(n, ("", ""))[1]) for n in pending_pkgs),
                     key=lambda x: (order.get(x[0], 9), x[1]))
    counts = {}
    for sev, _, _ in items:
        counts[sev] = counts.get(sev, 0) + 1
    summary = ", ".join("%d %s" % (counts[z], z) for z in _ADV_SEVERITIES + ("Unknown",) if counts.get(z))
    top = ", ".join("%s (%s%s)" % (n, z, (" " + a) if a else "") for z, n, a in items[:10])
    if counts.get("Critical"):
        status = "CRITICAL"
    elif counts.get("Important"):
        status = "WARNING"
    else:
        status = "INFO"
    msg = "Security updates pending for %d package(s): %s. Top: %s%s" % (
        len(items), summary, top, " ..." if len(items) > 10 else "")
    return status, msg


def _newer_kernel():
    """RHEL has no /var/run/reboot-required. Returns the version of the newest
    installed kernel if a different one is running; otherwise None."""
    for pkg in ("kernel-core", "kernel"):
        try:
            p = subprocess.run(["rpm", "-q", "--last", pkg], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, timeout=20)
        except Exception:
            return None
        line = (p.stdout.splitlines() or [""])[0].split()
        if p.returncode == 0 and line:
            version = line[0][len(pkg) + 1:]
            return version if version and version != os.uname().release else None
    return None

class SecurityChecks:
    @staticmethod
    def _ephemeral_range():
        """Dynamic port range (net.ipv4.ip_local_port_range). Ports in it are short-lived
        client/helper sockets, never a deliberately exposed service."""
        try:
            lo, hi = open("/proc/sys/net/ipv4/ip_local_port_range").read().split()
            return int(lo), int(hi)
        except Exception:
            return 32768, 60999

    def _get_listening_ports(self):
        """Ports reachable from the network. Loopback-only listeners (local helper ports
        of user apps - AI CLIs, model runners, editors) and the ephemeral range are
        skipped, as are ports in checks.security.allowed_ports."""
        active_ports = set()
        self._port_owner = {}
        ignored_ports = {"123", "53", "68", "111", "22", "80", "443"}
        sec_config = self.config.get('checks', {}).get('security', {})
        allow_single, allow_ranges = _parse_allowed_ports(sec_config.get('allowed_ports', []))
        ignored_ports |= allow_single
        allowed_owners = [str(o) for o in (sec_config.get('allowed_port_owners') or [])]
        eph_lo, eph_hi = self._ephemeral_range()
        try:
            proc = subprocess.run(["ss", "-tulpn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
            lines = proc.stdout.splitlines()
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    protocol = "tcp" if "tcp" in parts[0].lower() else "udp"
                    local_addr = parts[4]
                    if ":" in local_addr:
                        host, port = local_addr.rsplit(":", 1)
                        host = host.strip("[]").split("%")[0]
                        if host.startswith("127.") or host == "::1":
                            continue
                        if port.isdigit() and eph_lo <= int(port) <= eph_hi:
                            continue
                        if port.isdigit() and any(lo <= int(port) <= hi for lo, hi in allow_ranges):
                            continue
                        if port not in ignored_ports:
                            active_ports.add(f"{protocol}:{port}")
                            m_proc = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
                            if m_proc:
                                if self._owner_allowed(m_proc.group(1), m_proc.group(2), allowed_owners):
                                    active_ports.discard(f"{protocol}:{port}")
                                    continue
                                self._port_owner[f"{protocol}:{port}"] = (m_proc.group(1), m_proc.group(2))
        except Exception as e:
            print(f"[-] Listening sockets scanning failure: {e}", flush=True)
        return active_ports

    @staticmethod
    def _owner_allowed(process, pid, allowed_owners):
        """True when the listening process matches checks.security.allowed_port_owners.

        An entry is a process name as shown by ss (e.g. "exampled") or
        "user:<account>" (e.g. "user:appsvc") for services with changing ports."""
        if not allowed_owners:
            return False
        if process in allowed_owners:
            return True
        users = {o[5:] for o in allowed_owners if o.startswith("user:")}
        if not users:
            return False
        try:
            import pwd
            with open("/proc/%s/status" % pid) as f:
                for r in f:
                    if r.startswith("Uid:"):
                        return pwd.getpwuid(int(r.split()[1])).pw_name in users
        except Exception:
            pass
        return False

    @staticmethod
    def _process_owner(pid):
        """(user, systemd unit, unit_from_package) of a process.

        From a package = the unit is enabled and its file is in
        /usr/lib/systemd/system or /lib/systemd/system, where the package
        manager puts it. Anyone with root can create a unit in
        /etc/systemd/system, so such a unit is not treated as a known service."""
        user = unit = ""
        packaged = False
        try:
            import pwd
            with open("/proc/%s/status" % pid) as f:
                for r in f:
                    if r.startswith("Uid:"):
                        user = pwd.getpwuid(int(r.split()[1])).pw_name
                        break
        except Exception:
            pass
        try:
            with open("/proc/%s/cgroup" % pid) as f:
                for r in f:
                    for part in r.strip().split("/"):
                        if part.endswith(".service"):
                            unit = part
        except Exception:
            pass
        if unit:
            try:
                p = subprocess.run(["systemctl", "show", "-p", "FragmentPath", "-p", "UnitFileState", unit],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   universal_newlines=True, timeout=10)
                props = dict(r.split("=", 1) for r in p.stdout.splitlines() if "=" in r)
                packaged = (props.get("UnitFileState") == "enabled"
                             and props.get("FragmentPath", "").startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/")))
            except Exception:
                pass
        return user, unit, packaged

    @register_check(30)
    def check_network_ports(self):
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_ports', False):
            return events
            
        current_ports = self._get_listening_ports()
        state_key = "network:ports_drift"
        
        sec_cfg = self.config.get('checks', {}).get('security', {})
        try:
            uptime = float(open("/proc/uptime").read().split()[0])
        except Exception:
            uptime = 1e9
        if not self.ports_initialized:
            # Right after boot services are still starting. A baseline taken now would
            # flag every late service as "new". Ports opened during the settle window
            # end up in the baseline without a report.
            settle = int(sec_cfg.get('baseline_settle_seconds', 900))
            if uptime < settle:
                return events
            self.baseline_ports = current_ports
            self.ports_initialized = True
            print(f"[*] Sockets Baseline compiled. Tracked ports list: {list(self.baseline_ports)}", flush=True)
            return events

        unassigned_ports = current_ports - self.baseline_ports
        # UDP ports are expected (DNS, NTP, mDNS, etc.) — only flag new TCP ports
        suspicious = sorted(p for p in unassigned_ports if p.startswith('tcp:'))
        # Uptime when each new port was first seen: a port that showed up within
        # boot_low_seconds after boot is most likely a slow service -> low severity.
        first_seen = getattr(self, '_port_first_uptime', {})
        for p in suspicious:
            first_seen.setdefault(p, uptime)
        self._port_first_uptime = {p: u for p, u in first_seen.items() if p in suspicious}
        boot_low = int(sec_cfg.get('boot_low_seconds', 3600))
        current_status = "WARNING" if suspicious else "OK"

        severity = None
        if current_status == "WARNING":
            msg = f"Security Alert! Unregistered listening ports identified after initialization: {suspicious}"
            # Who holds the port — without the PID, so the text does not change every cycle.
            descrs, all_packaged = [], True
            for port in suspicious:
                proc, pid = getattr(self, "_port_owner", {}).get(port, ("", ""))
                user, unit, packaged = self._process_owner(pid) if pid else ("", "", False)
                late_boot = self._port_first_uptime.get(port, 1e9) < boot_low
                all_packaged = all_packaged and (packaged or late_boot)
                detail = ", ".join(x for x in ("user " + user if user else "",
                                               unit, "packaged service" if packaged else "",
                                               "shortly after boot" if late_boot else "") if x)
                descrs.append("%s %s%s" % (port, proc or "unknown process", " (%s)" % detail if detail else ""))
            msg += ". Owners: " + "; ".join(descrs)
            # A port of an enabled packaged service, or one that appeared shortly
            # after boot, is most likely a late service: low. Anything else stays high.
            severity = "low" if all_packaged else "high"
        else:
            msg = "Network architecture returned back to trusted baseline configurations matrix."
            
        if self.should_report(state_key, msg):
            evt = {
                "plugin": "agent_network_port_security",
                "target": "sockets",
                "status": current_status,
                "message": msg
            }
            if severity:
                evt["severity"] = severity
            events.append(evt)
        return events

    @register_check(40)
    def check_security_metrics(self):
        events = []
        sec_config = self.config.get('checks', {}).get('security', {})

        # --- 1. Real-time Root Logins Tracking ---
        if sec_config.get('monitor_root_logins', False):
            state_key = "security:root_logins"
            ignore_ips = sec_config.get('root_login_ignore_ips', [])
            try:
                who_proc = subprocess.run(["who"], stdout=subprocess.PIPE, universal_newlines=True, timeout=10)
                root_sessions = []
                sessions = []
                for line in who_proc.stdout.splitlines():
                    if line.startswith("root"):
                        parts = line.split()
                        if len(parts) < 4:
                            continue
                        tty = parts[1]
                        # Newer utmp (systemd in Debian 13 / Ubuntu 24.04) also lists
                        # NON-interactive SSH (commands, sftp, multiplexing) with tty
                        # "sshd". The monitor is for interactive logins (pts/N) — older
                        # `who` did not list these at all; otherwise every Ansible run
                        # and every persistent collector connection would report a
                        # "root session".
                        if tty == "sshd":
                            # An interactive session has its terminal in the next column:
                            # "root  sshd pts/0  Dec  9 17:18 (IP)". It used to be
                            # skipped as well, so with newer `who` a root login with
                            # a shell was never reported.
                            if len(parts) > 2 and parts[2].startswith("pts/"):
                                tty = parts[2]
                            else:
                                continue
                        # IP is always in parentheses — extract by regex regardless of column count
                        ip_match = re.search(r'\(([^)]+)\)', line)
                        if not ip_match:
                            continue
                        ip = ip_match.group(1)
                        # Skip non-SSH sessions (no valid IP/hostname in parentheses)
                        if not re.match(r'^\d+\.\d+\.\d+\.\d+$', ip) and ':' not in ip:
                            continue
                        # time_str: everything between tty and the parenthesised IP
                        time_str = line[line.index(tty) + len(tty):line.index('(')].strip()
                        # Skip whitelisted IPs
                        if ip in ignore_ips:
                            continue
                        # The bare address does not say where someone logged in from.
                        who = self._describe_address(ip) if sec_config.get(
                            'root_login_resolve', True) else ip
                        root_sessions.append(f"🟢 [ACTIVE] {tty} from {who} (since {time_str})")
                        sessions.append(dict({"tty": tty, "ip": ip, "since": time_str},
                                           **self._root_login_info(ip, time_str)))

                current_status = "WARNING" if root_sessions else "OK"
                msg = " | ".join(root_sessions) if current_status == "WARNING" else "Root access session cleared. Normal state restored."

                if self.should_report(state_key, msg):
                    evt = {
                        "plugin": "agent_security_root_monitor",
                        "target": "root_users",
                        "status": current_status,
                        "message": msg
                    }
                    # Structured sessions for the root audit (login method, key
                    # and its owner). The text stays for older servers.
                    if sessions:
                        evt["sessions"] = sessions
                    events.append(evt)
            except Exception as e:
                print(f"[-] Root monitor error: {e}")

        # --- 2. System Architecture Upgrades & CVE Profiling ---
        if sec_config.get('check_system_updates', False) or sec_config.get('scan_cves', False):
            state_key = "security:vulnerabilities"
            update_count, sec_update_count = 0, 0
            sec_packages = []
            try:
                if self.os_family == "debian":
                    # apt-get -s upgrade costs ~1 s of CPU and used to run every 60 s
                    # on every host. The result only changes with the dpkg state or
                    # the apt lists, so it is re-run only when their mtime changes.
                    apt_key = tuple(os.stat(f).st_mtime_ns if os.path.exists(f) else 0
                                    for f in ("/var/lib/dpkg/status", "/var/lib/apt/lists"))
                    if getattr(self, '_apt_sim_key', None) != apt_key:
                        apt_proc = subprocess.run(["apt-get", "-s", "upgrade"], stdout=subprocess.PIPE, universal_newlines=True, timeout=120)
                        self._apt_sim_out, self._apt_sim_key = apt_proc.stdout, apt_key
                    upgrade_lines = [l for l in self._apt_sim_out.splitlines() if l.startswith("Inst ")]
                    update_count = len(upgrade_lines)
                    sec_lines = [l for l in upgrade_lines if "security" in l.lower() or "cve" in l.lower()]
                    sec_update_count = len(sec_lines)
                    sec_packages = [l.split()[1] for l in sec_lines if len(l.split()) > 1]
                elif self.os_family == "rhel" and getattr(self, '_dnf_cache', None) and \
                        time.time() - self._dnf_cache[0] < DNF_CACHE_SEC:
                    # dnf (including updateinfo) is expensive and the result only
                    # changes with repository metadata; no reason to run it every cycle.
                    rhel_result = self._dnf_cache[1]
                elif self.os_family == "rhel":
                    # An unreachable repository is skipped (otherwise dnf exits with 1
                    # and the check would report "up to date" without checking anything).
                    # stderr is captured: otherwise every cycle filled the journal with
                    # repository errors and python/gpg warnings.
                    dnf = ["dnf", "-q", "--setopt=skip_if_unavailable=True", "check-update"]
                    dnf_proc = subprocess.run(dnf + ["--security"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                    if dnf_proc.returncode not in (0, 100):
                        # A dnf failure is not "up to date": report nothing this cycle.
                        if not getattr(self, '_dnf_err_logged', False):
                            print(f"[-] dnf check-update failed (rc {dnf_proc.returncode}): "
                                  f"{(dnf_proc.stderr or '').strip().splitlines()[-1:] or ''}", flush=True)
                            self._dnf_err_logged = True
                        raise RuntimeError("dnf check-update failed")
                    self._dnf_err_logged = False
                    pending_pkgs = set()
                    if dnf_proc.returncode == 100:
                        pending_pkgs = {_rpm_name(l.split()[0], arch=True) for l in dnf_proc.stdout.splitlines()
                                    if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3}
                    dnf_all = subprocess.run(dnf, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                    if dnf_all.returncode == 100:
                        update_count = len({l.split()[0] for l in dnf_all.stdout.splitlines() if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3})
                    advisory = {}
                    if pending_pkgs:
                        ui = subprocess.run(["dnf", "-q", "--setopt=skip_if_unavailable=True", "updateinfo", "list", "--security"],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                        advisory = _parse_updateinfo(ui.stdout, pending_pkgs)
                    rhel_result = _summarize_advisories(pending_pkgs, advisory, update_count)
                    self._dnf_cache = (time.time(), rhel_result)

                if self.os_family == "rhel":
                    current_status, msg = rhel_result
                    if self.should_report(state_key, msg):
                        events.append({"plugin": "agent_security_vulnerability_scan", "target": "packages",
                                       "status": current_status, "message": msg})
                    raise _Done()
                if self.os_family == "debian":
                    current_status, msg = self._apt_with_grace(sec_packages, update_count, sec_config)
                    if self.should_report(state_key, msg):
                        events.append({"plugin": "agent_security_vulnerability_scan", "target": "packages",
                                       "status": current_status, "message": msg})
                    raise _Done()
                current_status = "CRITICAL" if sec_update_count > 0 else ("WARNING" if update_count > 20 else "OK")
                if current_status == "CRITICAL":
                    pkg_list = ", ".join(sec_packages[:10]) + ("..." if len(sec_packages) > 10 else "")
                    msg = f"System is vulnerable! Found {sec_update_count} unpatched security updates/CVE vectors. Affected: {pkg_list}"
                elif current_status == "WARNING":
                    msg = f"System software array is drifting out of date. Found {update_count} pending updates."
                else:
                    msg = "All core software distribution binaries up to date."
                    
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_vulnerability_scan",
                        "target": "packages",
                        "status": current_status,
                        "message": msg
                    })
            except _Done:
                pass
            except Exception: pass

        # --- 2b. Pending Reboot (installed kernel/libc patch not effective yet) ---
        if sec_config.get('check_system_updates', False):
            state_key = "security:reboot_required"
            reboot_flag = "/var/run/reboot-required"
            pending = os.path.exists(reboot_flag)
            kernel = _newer_kernel() if self.os_family == "rhel" else None
            if kernel:
                current_status = "WARNING"
                msg = ("Reboot required! Newer kernel installed (%s) but %s is running; "
                       "kernel security fixes are not effective until restart." % (kernel, os.uname().release))
            elif pending:
                pkgs = ""
                try:
                    with open("/var/run/reboot-required.pkgs", 'r') as f:
                        pkg_names = sorted(set(l.strip() for l in f if l.strip()))
                        pkgs = f" Triggered by: {', '.join(pkg_names[:10])}."
                except Exception:
                    pass
                current_status = "WARNING"
                msg = f"Reboot required! Installed security patches (kernel/libraries) are not effective until restart.{pkgs}"
            else:
                current_status = "OK"
                msg = "No pending reboot. All installed patches are active."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_reboot_required",
                    "target": "reboot",
                    "status": current_status,
                    "message": msg
                })

        # --- 3. Fail2ban Brute-Force Pressure Statistics ---
        if sec_config.get('fail2ban_stats', False):
            state_key = "security:fail2ban"
            try:
                f2b_proc = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=15)
                if f2b_proc.returncode == 0:
                    jails = re.findall(r"Jail list:\s+(.*)", f2b_proc.stdout)
                    if jails:
                        jail_list = [j.strip() for j in jails[0].split(",")]
                        total_banned = 0
                        # Count per jail: without it you could not see what is under pressure.
                        per_jail = {}
                        for jail in jail_list:
                            j_stat = subprocess.run(["fail2ban-client", "status", jail], stdout=subprocess.PIPE, universal_newlines=True, timeout=15)
                            banned_match = re.search(r"Currently banned:\s+(\d+)", j_stat.stdout)
                            count = int(banned_match.group(1)) if banned_match else 0
                            per_jail[jail] = count
                            total_banned += count
                                
                        ban_threshold = int(sec_config.get('fail2ban_threshold', 50))
                        current_status = "WARNING" if total_banned > ban_threshold else "OK"

                        if current_status == "WARNING":
                            # A range instead of the exact count, plus the jails that
                            # block someone. The exact count changes with every ban,
                            # so the message would be reported over and over; the
                            # list of jails only changes on a real change.
                            active = sorted(k for k, v in per_jail.items() if v)
                            msg = ("High brute-force pressure detected. Fail2ban "
                                   "blocking %s attackers across: %s."
                                   % (self._bucket(total_banned),
                                      ", ".join(active) or "no jail"))
                        else:
                            msg = "Firewall traffic profile inside baseline levels."

                        if self.should_report(state_key, msg):
                            events.append({
                                "plugin": "agent_security_firewall_fail2ban",
                                "target": "bans",
                                "status": current_status,
                                "message": msg
                            })
            except Exception: pass

        return events

    # Ranges for reporting counters. A message must not carry a number that
    # changes every cycle: the delta filter compares TEXT, so "47 attempts" and
    # "48 attempts" are two different findings and would be reported endlessly.
    # A range only changes when the order of magnitude of the problem changes.
    COUNT_BUCKETS = ((10, "under 10"), (50, "10-50"), (100, "50-100"),
                     (500, "100-500"), (None, "over 500"))

    @staticmethod
    def _bucket(n):
        for limit, label in SecurityChecks.COUNT_BUCKETS:
            if limit is None or n < limit:
                return label
        return "over 500"

    # Failed login patterns. Deliberately only clear cases — "error" or
    # "warning" would also match operational messages.
    AUTH_FAIL_PATTERNS = (
        r"Failed password for",
        r"Invalid user",
        r"authentication failure",
        r"Failed publickey for",
        r"maximum authentication attempts exceeded",
    )

    # Key fingerprint that sshd logs for a failed public key login:
    #   "Failed publickey for u from 192.0.2.5 port 22 ssh2: RSA SHA256:xxxx"
    # It is the best attacker identifier the log gives us — it says WHICH key
    # was tried, so the same attacker can be recognised from another address.
    _KEY_FP_RE = re.compile(r"\b(SHA256:[A-Za-z0-9+/=]{20,})")
    # PID of the sshd process (sshd[123] or sshd-session[123]) — one connection.
    _PID_RE = re.compile(r"sshd(?:-session)?\[(\d+)\]")

    @staticmethod
    def _authorized_key_fingerprints():
        """{SHA256 fingerprint: (account, comment)} from every authorized_keys on the host.
        Fingerprint = base64(sha256(key blob)) without padding, same as ssh-keygen -l."""
        import base64
        import glob
        import hashlib
        out = {}
        files = ["/root/.ssh/authorized_keys"] + glob.glob("/home/*/.ssh/authorized_keys")
        for path in files:
            account = "root" if path.startswith("/root/") else path.split("/")[2]
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for r in lines:
                parts = r.strip().split()
                if not parts or parts[0].startswith("#"):
                    continue
                # optional options before the key type (command=…, from=…)
                for i, c in enumerate(parts):
                    if c.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(parts):
                        try:
                            blob = base64.b64decode(parts[i + 1])
                        except Exception:
                            break
                        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                        out.setdefault(fingerprint, (account, " ".join(parts[i + 2:])[:80]))
                        break
        return out

    def _key_owner(self, fingerprint):
        """' (Jane Doe, authorized for account jdoe)' or ' (unknown key)'."""
        try:
            hit = self._authorized_key_fingerprints().get(fingerprint)
        except Exception:
            return ""
        if not hit:
            return " (unknown key — not in any authorized_keys on this host)"
        account, comment = hit
        return " (%s, authorized for account %s)" % (comment or "no comment", account)

    @staticmethod
    def _forward_addresses(name):
        """Addresses the name points to. Used to VERIFY a PTR record: whoever
        controls the reverse zone of their address can put anything in it,
        even the name of one of our own hosts."""
        if not name:
            return []
        try:
            v = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", name.rstrip(".")],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=6)
            return [r.strip() for r in v.stdout.split() if re.match(r'^\d+\.\d+\.\d+\.\d+$', r.strip())]
        except Exception:
            return []

    _ACCEPTED_RE = re.compile(
        r"Accepted (?P<m>\S+) for root from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+) ssh2"
        r"(?:: (?P<typ>\S+) (?P<fp>SHA256:[A-Za-z0-9+/=]+))?")

    def _root_login_info(self, ip, since):
        """How root logged in from the given address: the sshd record 'Accepted …
        for root from IP' around the login time (±3 min around the `who` time).

        Returns {auth, key_type, key_fp, key_owner, key_account}, or {} when the
        journal has no record. The result is cached per session — looked up once."""
        cache = getattr(self, "_root_auth_cache", None)
        if cache is None:
            cache = self._root_auth_cache = {}
        if (ip, since) in cache:
            return cache[(ip, since)]
        import datetime as _dt
        from_ = until_ = None
        for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M"):
            try:
                t = _dt.datetime.strptime(" ".join(since.split()), fmt)
                if fmt == "%b %d %H:%M":
                    # `who` without a year (Debian 13): this year, or last year around New Year
                    t = t.replace(year=_dt.datetime.now().year)
                    if t > _dt.datetime.now() + _dt.timedelta(days=1):
                        t = t.replace(year=t.year - 1)
                from_, until_ = t - _dt.timedelta(minutes=3), t + _dt.timedelta(minutes=3)
                break
            except ValueError:
                continue
        cmd = ["journalctl", "--no-pager", "-o", "cat", "_COMM=sshd", "_COMM=sshd-session"]
        cmd += ["--since", from_.strftime("%Y-%m-%d %H:%M:%S"), "--until", until_.strftime("%Y-%m-%d %H:%M:%S")] \
            if from_ else ["--since", "-24h"]
        result = {}
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, timeout=15)
            last = None
            for line in p.stdout.splitlines():
                m = self._ACCEPTED_RE.search(line)
                if m and m.group("ip") == ip:
                    last = m
            if last:
                result = {"auth": last.group("m")}
                if last.group("fp"):
                    result["key_type"] = last.group("typ")
                    result["key_fp"] = last.group("fp")
                    try:
                        props = self._authorized_key_fingerprints().get(last.group("fp"))
                    except Exception:
                        props = None
                    if props:
                        result["key_account"], result["key_owner"] = props[0], props[1]
        except Exception:
            return {}
        if result:
            cache[(ip, since)] = result
        return result

    def _describe_address(self, address):
        """The address together with what can be learned about it.

        The result is CACHED and on failure the last known name is returned.
        Without that a single unanswered resolver query would change the text
        of the report, the delta filter would treat it as new and it would be
        reported again and again — just like changing numbers in a report.
        """
        if not address:
            return address
        cache = getattr(self, "_name_cache", None)
        if cache is None:
            cache = self._name_cache = {}
        if address in cache:
            return cache[address]

        name = self._reverse_name(address)
        if not name:
            # Not cached: it may succeed next time.
            return "%s (no PTR)" % address

        name = name.rstrip(".")
        back = self._forward_addresses(name)
        if back and address not in back:
            descr = "%s (%s, PTR mismatch)" % (address, name)
        else:
            descr = "%s (%s)" % (address, name)
        cache[address] = descr
        return descr

    @staticmethod
    def _reverse_name(address):
        """Host name for the address, or an empty string.

        `dig` is used because it has a FIXED TIMEOUT. The library call
        `socket.gethostbyaddr` has none and with an unreachable resolver it
        would block the whole check — like `stat()` on a hung mount point.
        """
        if not address:
            return ""
        try:
            v = subprocess.run(
                ["dig", "-x", address, "+short", "+time=2", "+tries=1"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=6)
        except Exception:
            return ""
        if v.returncode != 0:
            return ""
        for line in (v.stdout or "").splitlines():
            name = line.strip().rstrip(".")
            if name and not name.startswith(";"):
                return name[:120]
        return ""

    @register_check(44)
    def check_auth_failures(self):
        """Repeated failed logins within the last window.

        Meant for hosts users log in to: there it is the main security signal
        and no other check watches it.

        The journal is read first; the file is a fallback for systems without it.
        """
        events = []
        cfg = (self.config.get('checks', {}).get('security', {})
               .get('auth_failures', {}))
        if not cfg.get('enabled', False):
            return events

        window = int(cfg.get('window_minutes', 60))
        threshold = int(cfg.get('threshold', 20))
        # Mind the key name: `security:auth_failures` is already used by the
        # sudo/su failure burst check. Two checks on one delta filter key
        # override each other — each cycle one overwrites the other's value,
        # the other sees a change and reports, so BOTH report endlessly.
        state_key = "security:login_failures"

        lines = []
        try:
            proc = subprocess.run(
                ["journalctl", "-u", cfg.get('unit', 'sshd'),
                 "--since", "%d minutes ago" % window, "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip():
                lines = proc.stdout.splitlines()
        except Exception:
            lines = []

        if not lines:
            path = cfg.get('log_path')
            if path:
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        # Only the end of the file: the whole log can be hundreds of MB.
                        lines = f.readlines()[-20000:]
                except OSError:
                    return events
            else:
                return events

        pattern = re.compile("|".join(self.AUTH_FAIL_PATTERNS), re.I)
        # Optional exceptions (e.g. a security scanner). Trusted sources are
        # deliberately NOT ignored: a failed login from a management host is a
        # problem too (broken key, script) and should be reported.
        ignore_set = {str(x).strip() for x in (cfg.get('ignore_ips') or [])}
        # Failures are judged per CONNECTION (sshd PID). A client with several keys
        # in its agent first offers the other keys — sshd logs each as "Failed
        # publickey" — and then gets in with the right one. That connection is
        # not a failed login.
        succeeded = set()
        for line in lines:
            if "Accepted " in line:
                m_pid = self._PID_RE.search(line)
                if m_pid:
                    succeeded.add(m_pid.group(1))
        count = 0
        addresses = {}
        accounts = {}
        key_fps = {}
        for line in lines:
            if not pattern.search(line):
                continue
            m_pid = self._PID_RE.search(line)
            if m_pid and m_pid.group(1) in succeeded:
                continue
            m_ip = re.search(r"from ([0-9a-fA-F:.]{3,45})", line)
            if m_ip and m_ip.group(1) in ignore_set:
                continue
            count += 1
            if m_ip:
                addresses[m_ip.group(1)] = addresses.get(m_ip.group(1), 0) + 1
            m_account = re.search(r"(?:for(?: invalid user)?|user) ([A-Za-z0-9._-]{1,32})",
                               line)
            if m_account:
                accounts[m_account.group(1)] = accounts.get(m_account.group(1), 0) + 1
            m_fp = self._KEY_FP_RE.search(line)
            if m_fp:
                key_fps[m_fp.group(1)] = key_fps.get(m_fp.group(1), 0) + 1

        if count < threshold:
            msg = "Authentication failures below threshold."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_auth_failures",
                    "target": "logins", "status": "OK", "message": msg,
                })
            return events

        # The message carries a range, not the exact count, and only the MOST
        # FREQUENT source and key — otherwise the text changes with every
        # attempt and the delta filter would report endlessly.
        top_source = max(addresses.items(), key=lambda x: x[1])[0] if addresses else "unknown"
        name = self._reverse_name(top_source) if addresses else ""
        source = "%s (%s)" % (top_source, name) if name else top_source

        msg = ("Repeated failed logins in the last %dm (%s attempts), "
               "most from %s." % (window, self._bucket(count), source))
        if key_fps:
            # The key fingerprint says WHICH key was tried — so the same
            # attacker is recognised from another address too.
            key = max(key_fps.items(), key=lambda x: x[1])[0]
            msg += " Most tried key: %s%s." % (key, self._key_owner(key))
        if accounts:
            msg += " Most targeted account: %s." % max(accounts.items(), key=lambda x: x[1])[0]
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_auth_failures",
                "target": "logins",
                "status": norm_severity(cfg.get('severity'), 'WARNING'),
                "message": msg,
            })
        return events

    # Critical files whose unexpected change signals privilege-escalation abuse
    # (Dirty COW / Dirty Pipe exploits typically rewrite /etc/passwd or sudoers).
    CRITICAL_FILES = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]

    TMP_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")

    # Deleted binaries under these prefixes are normal after package upgrades;
    # anywhere else (typically /home, /root, /var) it signals a self-deleting payload.
    SYSTEM_EXEC_PREFIXES = ("/usr/", "/opt/", "/lib", "/bin/", "/sbin/", "/snap/", "/nix/")

    MINER_NAMES = {"xmrig", "xmr-stak", "minerd", "cpuminer", "kinsing", "kdevtmpfsi"}

    REVSHELL_PATTERNS = [
        # /dev/tcp alone is not a shell: `echo > /dev/tcp/host/22` tests whether
        # a port is open. A shell also needs the socket as INPUT or an
        # interactive shell — otherwise ordinary reachability tests were reported.
        r">&\s*/dev/(tcp|udp)/",
        r"/dev/(tcp|udp)/\S+\s+0>&1",
        r"\b(ba|z|da)?sh\s+-i\b.*/dev/(tcp|udp)/",
        r"0<&\s*\d+.*/dev/(tcp|udp)/|/dev/(tcp|udp)/.*0<&\s*\d+",
        r"\bnc(at)?\b.*\s-e\s",
        r"\bsocat\b.*\bexec\b",
        r"pty\.spawn",
        r"\bsh -i\b.*\d+\.\d+\.\d+\.\d+",
        # perl reverse shell: perl -e '...socket...exec...'
        r"perl\b.*-e.*socket.*(exec|/bin/sh)",
        # php reverse shell: php -r 'fsockopen ... exec'
        r"php\b.*-r.*fsockopen",
        # ruby reverse shell: ruby -rsocket ... TCPSocket ... exec
        r"ruby\b.*(-rsocket|TCPSocket).*exec",
        # python socket-based shell without pty.spawn
        r"python[0-9.]*\b.*-c.*socket.*(subprocess|/bin/sh|/bin/bash)",
        # bash /dev/tcp redirect via exec
        r"exec\s+\d+<>/dev/tcp/",
        # msfvenom / meterpreter staging artifacts
        r"\b(msfvenom|meterpreter)\b",
    ]

    # Well-known local privilege escalation kernel CVEs actively abused in the wild.
    # Format: (cve_id, nickname, [(first_affected_incl, fixed_in_excl), ...]).
    # Distro kernels backport fixes without bumping upstream version, hence WARNING
    # severity with a "verify backport" note instead of CRITICAL.
    KERNEL_LPE_CVES = [
        ("CVE-2016-5195", "Dirty COW", [((2, 6, 22), (4, 4, 26)), ((4, 5, 0), (4, 7, 9)), ((4, 8, 0), (4, 8, 3))]),
        ("CVE-2021-3493", "OverlayFS cap abuse (Ubuntu)", [((3, 13, 0), (5, 11, 0))]),
        ("CVE-2022-0847", "Dirty Pipe", [((5, 8, 0), (5, 10, 102)), ((5, 11, 0), (5, 15, 25)), ((5, 16, 0), (5, 16, 11))]),
        ("CVE-2024-1086", "nf_tables UAF", [((3, 15, 0), (6, 1, 76)), ((6, 2, 0), (6, 6, 15)), ((6, 7, 0), (6, 7, 3))]),
    ]

    def _kernel_version(self):
        """Returns the running kernel version as a (major, minor, patch) tuple, or None."""
        match = re.match(r'^(\d+)\.(\d+)\.(\d+)', os.uname().release)
        if not match:
            return None
        return tuple(int(g) for g in match.groups())

    def _is_distro_kernel(self):
        """RHEL/CentOS/Rocky/Alma kernels backport CVE fixes into a stable
        base version without bumping the upstream major.minor.patch, so
        upstream version-range checks produce false positives."""
        release = os.uname().release
        return bool(re.search(r'\.el\d', release))

    @register_check(60)
    def check_kernel_cves(self):
        """Compares the running kernel version against known local privilege
        escalation CVE ranges (Dirty COW, Dirty Pipe, ...)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('scan_cves', False):
            return events

        kver = self._kernel_version()
        if kver is None:
            return events

        state_key = "security:kernel_lpe_cves"
        release = os.uname().release

        if self._is_distro_kernel():
            msg = f"Kernel {release} is a distribution-patched kernel (backported fixes); upstream CVE range check skipped."
            current_status = "OK"
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_kernel_cve",
                    "target": "kernel",
                    "status": current_status,
                    "message": msg
                })
            return events

        hits = []
        for cve_id, nickname, ranges in self.KERNEL_LPE_CVES:
            if any(lo <= kver < hi for lo, hi in ranges):
                hits.append(f"{cve_id} ({nickname})")

        if hits:
            current_status = "WARNING"
            msg = (f"Kernel {release} version falls into known privilege-escalation CVE ranges: "
                   f"{', '.join(hits)}. Verify your distribution backported the fixes, or update/reboot the kernel.")
        else:
            current_status = "OK"
            msg = f"Kernel {release} is outside known local privilege-escalation CVE ranges."

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_kernel_cve",
                "target": "kernel",
                "status": current_status,
                "message": msg
            })
        return events

    def _hash_file(self, path):
        """Hash of a file WITHOUT following symlinks.

        Watched paths also live in users' home directories, which users can
        write to, and the agent runs as root. A plain open() would turn it into
        an oracle for changes in any file on the host. A symlink is therefore
        hashed as itself, not as its target — replacing a file with a symlink
        stays detectable as a change.
        """
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            if getattr(e, 'errno', None) in (errno.ELOOP, errno.EMLINK):
                try:
                    return 'symlink:' + hashlib.sha256(
                        os.readlink(path).encode()).hexdigest()
                except OSError:
                    return 'symlink:?'
            return None
        try:
            with os.fdopen(fd, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            return None

    def _scan_suid_files(self):
        """Full-filesystem SUID/SGID inventory (single device, /proc etc. excluded)."""
        proc = subprocess.run(
            ["find", "/", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=120
        )
        return set(l for l in proc.stdout.splitlines() if l.strip())

    def _newly_allowed_paths(self):
        """authorized_keys paths of accounts added to the exceptions since last
        time (right after agent start: all allowed ones — the previous state is unknown)."""
        now = {f"/home/{u}/.ssh/authorized_keys" for u in self._ssh_keys_allow()}
        before = getattr(self, '_allow_paths_prev', None)
        self._allow_paths_prev = now
        return now if before is None else now - before

    def _describe_changes(self, changed):
        """Change details; changes made by the package manager / Ansible are left
        out (baseline moves only). Content snapshots live in self.file_snapshots
        (persisted)."""
        snapshots = getattr(self, 'file_snapshots', None)
        if snapshots is None:
            snapshots = self.file_snapshots = {}
        items = []
        for path in sorted(changed):
            new = filediff.snapshot(path) if os.path.lexists(path) else None
            old = snapshots.get(path)
            snapshots[path] = new
            managed = filediff.managed_by(path) if new is not None else None
            if managed:
                continue
            mtime, who = filediff.who_and_when(path)
            record = {"path": path, "mtime": mtime, "logged_in": who}
            if old is None and path not in getattr(self, '_snapshots_known', set()):
                record["details"] = None          # first change after an agent upgrade — old content unknown
            else:
                record.update(filediff.diff(old, new))
            items.append(record)
        return items

    def _fill_snapshots(self, paths):
        """Take a content snapshot for watched paths that have none yet (no report)."""
        snapshots = getattr(self, 'file_snapshots', None)
        if snapshots is None:
            snapshots = self.file_snapshots = {}
        known = getattr(self, '_snapshots_known', None)
        if known is None:
            known = self._snapshots_known = set(snapshots)
        for c in paths:
            if c not in snapshots:
                snapshots[c] = filediff.snapshot(c)
            known.add(c)

    def _added_root_keys(self):
        """Fingerprints of keys added to root's authorized_keys since last time."""
        now = _key_fingerprints(ROOT_KEYS)
        old_keys = getattr(self, '_root_keys', None)
        self._root_keys = set(now)
        if old_keys is None:
            return []
        return [k for k in now if k not in old_keys]

    def _apt_with_grace(self, sec_packages, update_count, sec_config):
        """Debian: apt has no severity and unattended-upgrades usually runs once
        a day. A pending security update is therefore a finding only after a
        grace period (security.update_grace_hours, default 48) and only as
        WARNING. When a package first appeared is remembered across restarts
        (state file)."""
        now = time.time()
        grace = float(sec_config.get('update_grace_hours', 48)) * 3600
        from_ = getattr(self, 'apt_pending_since', None)
        if from_ is None:
            from_ = self.apt_pending_since = {}
        pending_pkgs = sorted(set(sec_packages))
        for p in list(from_):
            if p not in pending_pkgs:
                del from_[p]
        for p in pending_pkgs:
            from_.setdefault(p, now)
        old = [p for p in pending_pkgs if now - from_[p] >= grace]
        if old:
            days = int(max(now - from_[p] for p in old) // 86400)
            return "WARNING", ("Security updates pending longer than %d h for %d package(s) (oldest %d d): %s%s" % (
                grace // 3600, len(old), days, ", ".join(old[:10]), " ..." if len(old) > 10 else ""))
        if update_count > 20:
            return "WARNING", "System software array is drifting out of date. Found %d pending updates." % update_count
        return "OK", "All core software distribution binaries up to date."

    def _forbid_user_keys(self):
        cfg = getattr(self, 'config', None) or {}
        return bool(cfg.get('checks', {}).get('security', {}).get('forbid_user_ssh_keys', False))

    def _ssh_keys_allow(self):
        """Accounts allowed to have keys (e.g. a tool's service account)."""
        cfg = getattr(self, 'config', None) or {}
        return set(cfg.get('checks', {}).get('security', {}).get('forbid_user_ssh_keys_allow') or [])

    def _user_ssh_keys(self):
        """Users with authorized_keys in their home directory (except allowed accounts)."""
        allowed_accounts = self._ssh_keys_allow()
        who = []
        try:
            homes = sorted(os.listdir('/home'))
        except Exception:
            return who
        for u in homes:
            if u in allowed_accounts:
                continue
            for name in ("authorized_keys", "authorized_keys2"):
                if os.path.isfile(f"/home/{u}/.ssh/{name}"):
                    who.append(u)
                    break
        return who

    def check_user_ssh_keys(self):
        """On hosts where users must not have their own SSH keys
        (checks.security.forbid_user_ssh_keys) their mere existence is a finding.
        The message carries only the list of users — it changes only when the list does."""
        if not self._forbid_user_keys():
            return []
        who = self._user_ssh_keys()
        if who:
            shown = ", ".join(who[:30]) + (" (+%d)" % (len(who) - 30) if len(who) > 30 else "")
            status = "WARNING"
            msg = ("User SSH keys present where they are not allowed: %d user(s) with "
                   "~/.ssh/authorized_keys: %s" % (len(who), shown))
        else:
            status = "OK"
            msg = "No user SSH keys in home directories."
        if self.should_report("security:user_ssh_keys", msg):
            return [{"plugin": "agent_security_user_ssh_keys", "target": "user_ssh_keys",
                     "status": status, "message": msg}]
        return []

    def _collect_persistence_files(self):
        """Returns paths of files attackers modify for post-exploit persistence:
        SSH authorized_keys (root + users) and cron entries."""
        paths = ["/root/.ssh/authorized_keys", "/etc/crontab",
                 # Who may schedule at all. Adding yourself to cron.allow is a
                 # quieter way to get the scheduler than writing a job.
                 "/etc/cron.allow", "/etc/cron.deny",
                 "/etc/at.allow", "/etc/at.deny"]
        # Where user keys are forbidden, their EXISTENCE is reported
        # (check_user_ssh_keys); tracking changes as well would report it twice.
        if not self._forbid_user_keys():
            try:
                for home in os.listdir('/home'):
                    paths.append(f"/home/{home}/.ssh/authorized_keys")
            except Exception:
                pass
        else:
            # Allowed accounts are not reported as a finding, but their keys are
            # still WATCHED — an exception must not create a blind spot.
            for u in sorted(self._ssh_keys_allow()):
                paths.append(f"/home/{u}/.ssh/authorized_keys")
        cron_dirs = (
            "/etc/cron.d",
            # User crontabs: RHEL has /var/spool/cron/<user>,
            # Debian /var/spool/cron/crontabs/<user>.
            "/var/spool/cron/crontabs", "/var/spool/cron",
            # Periodic directories — a classic persistence spot: dropping an
            # executable is enough, no cron syntax needed.
            "/etc/cron.hourly", "/etc/cron.daily",
            "/etc/cron.weekly", "/etc/cron.monthly",
            # One-off `at` jobs. They run once and disappear, so they would
            # not show up anywhere else.
            "/var/spool/at", "/var/spool/atjobs",
            # Systemd timers are today's cron. The failed unit monitor does
            # not catch them: a new timer does not fail, it runs.
            "/etc/systemd/system",
        )
        for cron_dir in cron_dirs:
            try:
                for entry in os.listdir(cron_dir):
                    # /etc/systemd/system holds hundreds of files; only
                    # timers matter here.
                    if cron_dir == "/etc/systemd/system" and not entry.endswith(".timer"):
                        continue
                    full = os.path.join(cron_dir, entry)
                    if os.path.isfile(full):
                        paths.append(full)
            except Exception:
                continue
        return [p for p in paths if os.path.exists(p)]

    def _scan_suspicious_processes(self):
        """Walks /proc for processes executing from tmp dirs, known miners and reverse-shell patterns."""
        findings = []
        # User-defined allowlist of substrings; a process whose cmdline or exe
        # matches is skipped (e.g. a legitimate CI runner script under /tmp).
        ignore = self.config.get('checks', {}).get('security', {}).get('suspicious_ignore', [])
        for pid in os.listdir('/proc'):
            if not pid.isdigit() or int(pid) == os.getpid():
                continue
            base = f"/proc/{pid}"
            try:
                with open(f"{base}/comm", 'r') as f:
                    comm = f.read().strip()
                with open(f"{base}/cmdline", 'rb') as f:
                    cmdline = f.read().replace(b'\x00', b' ').decode(errors='replace').strip()
            except Exception:
                continue  # process vanished mid-scan
            if any(pat and pat in cmdline for pat in ignore):
                continue
            try:
                exe = os.readlink(f"{base}/exe")
            except Exception:
                exe = ""

            deleted = exe.endswith(" (deleted)")
            exe_path = exe[:-len(" (deleted)")] if deleted else exe

            if exe_path.startswith(self.TMP_EXEC_DIRS):
                findings.append(f"'{comm}' (PID {pid}) executing from temp dir: {exe}")
            elif exe_path.startswith("/memfd:") or exe_path.startswith("memfd:"):
                findings.append(f"fileless (memfd) executable '{comm}' (PID {pid}): {exe}")
            elif deleted and exe_path and not exe_path.startswith(self.SYSTEM_EXEC_PREFIXES):
                findings.append(f"'{comm}' (PID {pid}) running from deleted binary: {exe} (self-deleting payload?)")
            elif comm in self.MINER_NAMES:
                findings.append(f"known cryptominer process '{comm}' (PID {pid})")
            elif cmdline and any(re.search(p, cmdline) for p in self.REVSHELL_PATTERNS):
                findings.append(f"reverse-shell pattern in '{comm}' (PID {pid}): {cmdline[:100]}")
        return findings

    @register_check(50)
    def check_suspicious_activity(self):
        """Detects suspicious user behavior and processes: critical file tampering
        (Dirty COW/Dirty Pipe footprint), rogue UID 0 accounts, processes running
        from temp dirs / miners / reverse shells, and SUID binaries in temp dirs."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events

        # --- 1. Critical file integrity (event-style, like OOM) ---
        current_hashes = {p: self._hash_file(p) for p in self.CRITICAL_FILES}
        if self.critical_files_initialized:
            self._fill_snapshots([c for c in self.CRITICAL_FILES if current_hashes.get(c) == self.critical_file_hashes.get(c)])
        if not self.critical_files_initialized:
            self.critical_file_hashes = current_hashes
            self.critical_files_initialized = True
        else:
            changed = [p for p in self.CRITICAL_FILES
                       if current_hashes.get(p) != self.critical_file_hashes.get(p)]
            state_key = "security:critical_files"
            items = self._describe_changes(changed) if changed else []
            self.critical_file_hashes = current_hashes if changed else self.critical_file_hashes
            if items:
                msg = "Authentication files changed: " + _change_messages(items)
                self.last_reported_states[state_key] = msg
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "critical_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": items},
                })
            else:
                msg = "Critical auth file integrity matches trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "critical_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1b. Persistence file integrity: authorized_keys + cron (event-style) ---
        events.extend(self.check_user_ssh_keys())
        persist_hashes = {p: self._hash_file(p) for p in self._collect_persistence_files()}
        if self.persistence_files_initialized:
            self._fill_snapshots([c for c in persist_hashes if persist_hashes.get(c) == self.persistence_file_hashes.get(c)])
        if not hasattr(self, '_root_keys'):
            self._root_keys = set(_key_fingerprints(ROOT_KEYS))
        if not self.persistence_files_initialized:
            self.persistence_file_hashes = persist_hashes
            self.persistence_files_initialized = True
        else:
            changed = [p for p in set(persist_hashes) | set(self.persistence_file_hashes)
                       if persist_hashes.get(p) != self.persistence_file_hashes.get(p)]
            # The file of an account just added to the SSH key exceptions starts
            # being watched — that is not a file change, only a change of what we watch.
            newly_allowed = self._newly_allowed_paths()
            changed = [c for c in changed if not (c in newly_allowed and c not in self.persistence_file_hashes)]
            state_key = "security:persistence_files"
            items = self._describe_changes(changed) if changed else []
            if changed and not items:
                self.persistence_file_hashes = persist_hashes   # managed changes only
            if items:
                changed = [x["path"] for x in items]
                msg = "SSH keys / scheduled jobs changed: " + _change_messages(items)
                self._added_root_keys()   # move the root key baseline
                self.persistence_file_hashes = persist_hashes
                self.last_reported_states[state_key] = msg
                event = {
                    "plugin": "agent_security_suspicious_activity",
                    "target": "persistence_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": items},
                }
                # Evidence is collected RIGHT AWAY: who was logged in, from where
                # and what was running disappears soon. Collection is read-only
                # and must not break reporting the finding itself, hence the try.
                ev_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('evidence', {}) or {})
                if ev_cfg.get('enabled', True):
                    try:
                        from checks import evidence as _ev
                        event["evidence"] = _ev.collect(
                            changed_paths=sorted(changed),
                            items=ev_cfg.get('collect'))
                    except Exception as e:
                        print(f"[-] Evidence collection failed: {e}", flush=True)

                # Automatic response. The default mode is dry_run, so nothing
                # runs until an administrator deliberately enables it. A failed
                # response must not break reporting the finding — hence the try.
                ar_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('auto_response', {}) or {})
                if ar_cfg:
                    try:
                        from checks import response as _resp
                        usr = None
                        # Several changed paths of different kinds are possible.
                        # Keys are a stronger signal than cron, so when both
                        # changed, the keys decide. This used to be
                        # any('cron' in ...), which matched cron paths even
                        # when the change was about keys.
                        _keys = [c for c in changed if 'authorized_keys' in c]
                        trigger = ('persistence:authorized_keys' if _keys
                                    else 'persistence:cron')
                        # The user is taken from the same path that chose the trigger.
                        for _p in sorted(_keys or changed):
                            from checks.evidence import username_from_path
                            usr = username_from_path(_p)
                            if usr:
                                break
                        hist = getattr(self, 'response_history', [])
                        ok, reason = _resp.rate_ok(hist, self.hostname, ar_cfg)
                        if not ok:
                            event["auto_response"] = {'refused': reason}
                        else:
                            plan = _resp.build_plan(trigger, sorted(changed),
                                                    usr, self.hostname, ar_cfg)
                            res = _resp.apply_plan(
                                plan, ar_cfg,
                                reference=f"{self.hostname}|persistence_files")
                            event["auto_response"] = {'plan': plan, 'result': res}
                            if res.get('executed'):
                                hist.append((time.time(), self.hostname))
                    except Exception as e:
                        print(f"[-] Automatic response failed: {e}", flush=True)

                events.append(event)
            if not items:
                self.persistence_file_hashes = persist_hashes
                msg = "SSH authorized_keys and cron entries match trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "persistence_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1c. LD_PRELOAD rootkit hook (persistent condition) ---
        try:
            preload_content = ""
            if os.path.exists('/etc/ld.so.preload'):
                with open('/etc/ld.so.preload', 'r') as f:
                    preload_content = f.read().strip()
            state_key = "security:ld_preload"
            current_status = "CRITICAL" if preload_content else "OK"
            msg = f"Userland rootkit suspected! /etc/ld.so.preload is active with: {preload_content[:200]}" if preload_content else "No system-wide LD_PRELOAD hooks present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "ld_preload",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] ld.so.preload check failure: {e}", flush=True)

        # --- 2. Rogue UID 0 accounts (persistent condition) ---
        try:
            rogue_uid0 = []
            with open('/etc/passwd', 'r') as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) >= 3 and parts[2] == '0' and parts[0] != 'root':
                        rogue_uid0.append(parts[0])
            state_key = "security:uid0_accounts"
            current_status = "CRITICAL" if rogue_uid0 else "OK"
            msg = f"Privilege escalation backdoor suspected! Non-root accounts with UID 0: {', '.join(rogue_uid0)}" if rogue_uid0 else "No unauthorized UID 0 accounts present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "uid0_accounts",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] UID 0 account scan failure: {e}", flush=True)

        # --- 3. Suspicious processes (persistent condition) ---
        try:
            findings = self._scan_suspicious_processes()
            state_key = "security:susp_processes"
            current_status = "CRITICAL" if findings else "OK"
            msg = f"Suspicious process activity detected: {' | '.join(findings)}" if findings else "Process behavioral scan clean."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "processes",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Suspicious process scan failure: {e}", flush=True)

        # --- 4. SUID binaries in temp dirs (persistent condition) ---
        try:
            proc = subprocess.run(
                ["find", "/tmp", "/var/tmp", "/dev/shm", "-xdev", "-type", "f", "-perm", "-4000"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30
            )
            suid_files = [l for l in proc.stdout.splitlines() if l.strip()]
            state_key = "security:suid_tmp"
            current_status = "CRITICAL" if suid_files else "OK"
            msg = f"SUID binaries planted in temp dirs (exploit staging): {', '.join(suid_files)}" if suid_files else "No SUID binaries in temp dirs."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "suid_binaries",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] SUID temp dir scan failure: {e}", flush=True)

        # --- 5. System-wide SUID/SGID baseline (event-style, scanned every 10 cycles) ---
        # Kernel LPE exploits and package backdoors typically plant a SUID shell.
        # Full-filesystem find is too heavy for every cycle, hence the reduced cadence.
        try:
            if self.suid_cycle_counter % 10 == 0:
                current_suid = self._scan_suid_files()
                if not self.suid_baseline_initialized:
                    self.suid_baseline = current_suid
                    self.suid_baseline_initialized = True
                    print(f"[*] SUID/SGID baseline compiled: {len(current_suid)} files tracked.", flush=True)
                else:
                    new_files = sorted(current_suid - self.suid_baseline)
                    state_key = "security:suid_baseline"
                    if new_files:
                        msg = f"New SUID/SGID binaries appeared since baseline: {', '.join(new_files[:10])}{'...' if len(new_files) > 10 else ''}. Verify this was a legitimate package install (exploits plant SUID shells for persistence)."
                        self.suid_baseline = current_suid
                        self.last_reported_states[state_key] = msg
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "suid_baseline",
                            "status": "CRITICAL",
                            "message": msg
                        })
                    else:
                        self.suid_baseline = current_suid  # absorb removals silently
                        msg = "System-wide SUID/SGID inventory matches trusted baseline."
                        if self.should_report(state_key, msg):
                            events.append({
                                "plugin": "agent_security_suspicious_activity",
                                "target": "suid_baseline",
                                "status": "OK",
                                "message": msg
                            })
            self.suid_cycle_counter += 1
        except Exception as e:
            print(f"[-] SUID baseline scan failure: {e}", flush=True)

        # --- 6. sudo/su authentication failure burst (event-style, journal cursor) ---
        try:
            lines = self._journal_delta("auth_journal.cursor", ["-t", "sudo", "-t", "su"])
            if lines is not None:
                fails = [l for l in lines if re.search(
                    r"authentication failure|FAILED SU|NOT in sudoers|incorrect password attempt", l, re.IGNORECASE)]
                threshold = self.config.get('checks', {}).get('security', {}).get('sudo_fail_threshold', 3)
                state_key = "security:auth_failures"
                if len(fails) >= threshold:
                    sample = " | ".join(f.strip()[:90] for f in fails[:3])
                    msg = f"Privilege escalation attempts! {len(fails)} sudo/su authentication failures since last cycle. Samples: {sample}"
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "auth_failures",
                        "status": "WARNING",
                        "message": msg
                    })
                else:
                    msg = "Local sudo/su authentication activity within normal limits."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "auth_failures",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Auth failure journal scan error: {e}", flush=True)

        # --- 7. Promiscuous network interfaces (packet sniffing) ---
        try:
            promisc_ifaces = self._promisc_interfaces(
                self.config.get('checks', {}).get('security', {}).get('promisc_allowed') or ())
            state_key = "security:promisc"
            current_status = "WARNING" if promisc_ifaces else "OK"
            msg = f"Network interface(s) in promiscuous mode (possible packet sniffing): {', '.join(promisc_ifaces)}" if promisc_ifaces else "No network interfaces in promiscuous mode."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "promisc_interfaces",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Promiscuous mode check failure: {e}", flush=True)

        # --- 8. Kernel module baseline (rootkit / unexpected module load) ---
        try:
            current_modules = set()
            with open('/proc/modules', 'r') as f:
                for line in f:
                    name = line.split()
                    if name:
                        current_modules.add(name[0])
            state_key = "security:kernel_modules"
            if not self.module_baseline_initialized:
                self.module_baseline = current_modules
                self.module_baseline_initialized = True
            else:
                new_modules = sorted(current_modules - self.module_baseline)
                if new_modules:
                    msg = f"New kernel module(s) loaded since baseline: {', '.join(new_modules)}. Verify this was legitimate (LKM rootkits load as kernel modules)."
                    self.module_baseline = current_modules
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "kernel_modules",
                        "status": "WARNING",
                        "message": msg
                    })
                else:
                    self.module_baseline = current_modules  # absorb unloads silently
                    msg = "Loaded kernel module set matches trusted baseline."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "kernel_modules",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Kernel module baseline check failure: {e}", flush=True)

        return events

    @register_check(41)
    def check_package_integrity(self):
        """Verifies installed system packages against their manifest checksums
        (debsums / rpm -V). Heavy, so it runs on a configurable cadence."""
        events = []
        sec = self.config.get('checks', {}).get('security', {})
        if not sec.get('pkg_integrity', False):
            return events
        cadence = sec.get('pkg_integrity_cadence_cycles', 10080)  # ~weekly at 60s
        if not hasattr(self, 'pkg_integrity_counter'):
            self.pkg_integrity_counter = 0
        run_now = self.pkg_integrity_counter % cadence == 0
        self.pkg_integrity_counter += 1
        if not run_now:
            return events

        modified = []
        try:
            if self.os_family == "debian":
                proc = subprocess.run(["debsums", "-c"], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, universal_newlines=True, timeout=600)
                modified = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
            elif self.os_family == "rhel":
                proc = subprocess.run(["rpm", "-Va", "--nomtime", "--nordev"], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, universal_newlines=True, timeout=600)
                # only flag checksum (5) mismatches on binaries, not config files (c)
                modified = [l for l in proc.stdout.splitlines()
                            if l and l[0:9].find('5') != -1 and ' c ' not in l]
        except FileNotFoundError:
            return events  # debsums/rpm not installed
        except Exception as e:
            print(f"[-] Package integrity check failure: {e}", flush=True)
            return events

        state_key = "security:pkg_integrity"
        current_status = "WARNING" if modified else "OK"
        msg = (f"System package files modified vs. distribution manifest ({len(modified)}): {', '.join(modified[:10])}{'...' if len(modified) > 10 else ''}"
               if modified else "Installed system package files match distribution manifest.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_package_integrity",
                "target": "packages",
                "status": current_status,
                "message": msg,
            })
        return events

    @register_check(42)
    def check_needrestart(self):
        """Detects services running with old (already-patched) libraries still
        mapped in memory - the patch is installed but not effective."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('check_needrestart', False):
            return events
        try:
            proc = subprocess.run(["needrestart", "-b"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, timeout=60)
        except FileNotFoundError:
            return events
        except Exception as e:
            print(f"[-] needrestart check failure: {e}", flush=True)
            return events

        svcs = re.findall(r"NEEDRESTART-SVC:\s*(\S+)", proc.stdout)
        svc_count = len(svcs)
        state_key = "security:needrestart"
        current_status = "WARNING" if svc_count > 0 else "OK"
        msg = (f"{svc_count} service(s) still running old libraries after an update - restart them so the patch takes effect: {', '.join(svcs[:10])}"
               if svc_count else "No services running outdated libraries.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_needrestart",
                "target": "services",
                "status": current_status,
                "message": msg,
            })
        return events

    @staticmethod
    def _promisc_interfaces(allowed=()):
        """Interfaces in promiscuous mode, without bridge ports: a container veth,
        VM tap or uplink in a bridge is promiscuous by design (the bridge must
        see every frame). `allowed` lists interfaces that are promiscuous on
        purpose (an IDS sensor capturing on a bridge)."""
        found = []
        for iface in os.listdir('/sys/class/net'):
            if iface in allowed:
                continue
            flags_path = f"/sys/class/net/{iface}/flags"
            if not os.path.exists(flags_path):
                continue
            if os.path.exists(f"/sys/class/net/{iface}/brport"):
                continue
            with open(flags_path, 'r') as f:
                flags = int(f.read().strip(), 16)
            if flags & 0x100:  # IFF_PROMISC
                found.append(iface)
        return found

    @register_check(43)
    def check_unattended_upgrades(self):
        """Alerts when automatic security updates (unattended-upgrades) are failing
        or stale, so a node does not silently stop patching itself."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('check_unattended_upgrades', False):
            return events
        if self.os_family != "debian":
            return events
        log = "/var/log/unattended-upgrades/unattended-upgrades.log"
        if not os.path.exists(log):
            return events
        state_key = "security:unattended_upgrades"
        try:
            import time as _time
            age_days = (_time.time() - os.path.getmtime(log)) / 86400
            tail = subprocess.run(["tail", "-n", "50", "--", log], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10).stdout
            failed = re.search(r"(ERROR|Traceback|failed to|Exception)", tail, re.IGNORECASE)
            if failed:
                current_status = "WARNING"
                msg = "Automatic security updates (unattended-upgrades) are reporting errors - node may not be patching itself."
            elif age_days > 14:
                current_status = "WARNING"
                msg = f"unattended-upgrades has not run for {age_days:.0f} days - automatic patching may be stalled."
            else:
                current_status = "OK"
                msg = "Automatic security updates running normally."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_unattended_upgrades",
                    "target": "auto_updates",
                    "status": current_status,
                    "message": msg,
                })
        except Exception as e:
            print(f"[-] unattended-upgrades check failure: {e}", flush=True)
        return events

    # Remote ports strongly associated with reverse shells and mining pools.
    SUSPICIOUS_REMOTE_PORTS = {
        "1337", "3333", "4028", "4040", "4444", "4445", "5555", "6666",
        "6667", "7777", "9999", "14444", "14433", "45560",
    }

    @register_check(46)
    def check_outbound_connections(self):
        """Flags established outbound TCP connections to ports associated with
        reverse shells / mining pools."""
        events = []
        sec = self.config.get('checks', {}).get('security', {})
        if not sec.get('monitor_outbound', False):
            return events
        ports = set(self.SUSPICIOUS_REMOTE_PORTS) | {str(p) for p in sec.get('suspicious_remote_ports', [])}
        try:
            proc = subprocess.run(["ss", "-tnp", "state", "established"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
        except Exception as e:
            print(f"[-] Outbound connection scan failure: {e}", flush=True)
            return events

        hits = []
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            peer = parts[4]
            rport = peer.rsplit(":", 1)[-1]
            if rport in ports:
                pinfo = re.search(r'\("([^"]+)",pid=(\d+)', line)
                who = f" [{pinfo.group(1)} PID {pinfo.group(2)}]" if pinfo else ""
                hits.append(f"{peer}{who}")

        state_key = "security:outbound"
        current_status = "WARNING" if hits else "OK"
        msg = (f"Outbound connection(s) to suspicious ports (reverse shell / mining pool): {', '.join(sorted(set(hits)))}"
               if hits else "No outbound connections to suspicious ports.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_outbound_monitor",
                "target": "connections",
                "status": current_status,
                "message": msg,
            })
        return events

    PRIVILEGED_GROUPS = ("sudo", "wheel", "docker", "adm", "lxd", "root")

    @register_check(55)
    def check_privileged_groups(self):
        """Baselines membership of privilege-granting groups; a new member is a
        WARNING (docker/lxd membership is effectively root)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_priv_groups', False):
            return events
        current = {}
        try:
            with open('/etc/group', 'r') as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) >= 4 and parts[0] in self.PRIVILEGED_GROUPS:
                        members = set(m for m in parts[3].strip().split(',') if m)
                        current[parts[0]] = members
        except Exception as e:
            print(f"[-] Privileged group scan failure: {e}", flush=True)
            return events

        state_key = "security:priv_groups"
        if not self.priv_groups_initialized:
            self.priv_groups_baseline = current
            self.priv_groups_initialized = True
            return events

        added = []
        for grp, members in current.items():
            new_members = members - self.priv_groups_baseline.get(grp, set())
            for m in sorted(new_members):
                added.append(f"{m} -> {grp}")
        if added:
            self.priv_groups_baseline = current
            msg = f"New member(s) added to privilege-granting groups: {', '.join(added)}. docker/lxd/sudo membership grants root-equivalent access - verify this was intentional."
            self.last_reported_states[state_key] = msg
            events.append({
                "plugin": "agent_security_priv_groups",
                "target": "group_members",
                "status": "WARNING",
                "message": msg,
            })
        else:
            self.priv_groups_baseline = current
            msg = "Privileged group membership matches trusted baseline."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_priv_groups",
                    "target": "group_members",
                    "status": "OK",
                    "message": msg,
                })
        return events

    @register_check(52)
    def check_immutable_flags(self):
        """Detects the immutable attribute (chattr +i) on files in temp dirs or on
        tracked persistence files - attackers set it to protect a backdoor."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events
        targets = []
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            try:
                for entry in os.listdir(d):
                    full = os.path.join(d, entry)
                    if os.path.isfile(full):
                        targets.append(full)
            except Exception:
                continue
        targets += self._collect_persistence_files()

        immutable = []
        # `--` separates paths from options. Commands run as an argument list,
        # so there is no shell injection; a path starting with a dash could
        # still be read as an OPTION. None of the paths comes from user input
        # today — when one does, it must not depend on someone noticing.
        for path in targets[:500]:  # cap to bound runtime
            try:
                proc = subprocess.run(["lsattr", "-d", "--", path], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
                if proc.returncode == 0 and proc.stdout and 'i' in proc.stdout.split()[0]:
                    immutable.append(path)
            except Exception:
                continue

        state_key = "security:immutable"
        current_status = "WARNING" if immutable else "OK"
        msg = (f"Immutable (chattr +i) files in temp/persistence paths (backdoor protection?): {', '.join(immutable)}"
               if immutable else "No unexpected immutable files in temp/persistence paths.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_suspicious_activity",
                "target": "immutable_files",
                "status": current_status,
                "message": msg,
            })
        return events

    @register_check(53)
    def check_raw_sockets(self):
        """Flags processes holding raw IP sockets outside an expected daemon
        allowlist - possible scanner or backdoor."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_raw_sockets', False):
            return events
        allow = set(self.config.get('checks', {}).get('security', {}).get(
            'raw_socket_allow', ['dhclient', 'dhcpcd', 'NetworkManager', 'ping', 'ping6', 'systemd-network']))
        try:
            with open('/proc/net/raw', 'r') as f:
                raw_lines = f.readlines()[1:]
            with open('/proc/net/raw6', 'r') as f:
                raw_lines += f.readlines()[1:]
        except Exception:
            return events
        raw_inodes = set()
        for line in raw_lines:
            parts = line.split()
            if len(parts) >= 10:
                raw_inodes.add(parts[9])
        if not raw_inodes:
            state_key = "security:raw_sockets"
            if self.should_report(state_key, "No raw sockets open."):
                events.append({"plugin": "agent_security_suspicious_activity", "target": "raw_sockets",
                               "status": "OK", "message": "No raw sockets open."})
            return events

        offenders = []
        for pid in os.listdir('/proc'):
            if not pid.isdigit():
                continue
            try:
                comm = open(f"/proc/{pid}/comm").read().strip()
                if comm in allow:
                    continue
                for fd in os.listdir(f"/proc/{pid}/fd"):
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                    m = re.search(r'socket:\[(\d+)\]', link)
                    if m and m.group(1) in raw_inodes:
                        offenders.append(f"{comm} (PID {pid})")
                        break
            except Exception:
                continue

        state_key = "security:raw_sockets"
        current_status = "WARNING" if offenders else "OK"
        msg = (f"Process(es) holding raw sockets outside allowlist (scanner/backdoor?): {', '.join(sorted(set(offenders)))}"
               if offenders else "Raw socket holders all within expected daemon allowlist.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_suspicious_activity",
                "target": "raw_sockets",
                "status": current_status,
                "message": msg,
            })
        return events

    @register_check(210)
    def check_ssl_cert_expiration(self):
        events = []
        cert_config = self.config.get('checks', {}).get('security', {}).get('ssl_certs', [])
        if not cert_config:
            return events

        for cert_path in cert_config:
            if not os.path.exists(cert_path):
                continue
            try:
                proc = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", cert_path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
                if proc.returncode != 0:
                    continue
                
                date_str = proc.stdout.replace("notAfter=", "").strip()
                exp_date = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_date - datetime.now(timezone.utc)).days

                state_key = f"security:ssl_expire:{cert_path}"
                if days_left <= 3:
                    current_status = "CRITICAL"
                    msg = f"SSL Certificate target '{cert_path}' is about to expire immediately!"
                elif days_left <= 14:
                    current_status = "WARNING"
                    msg = f"SSL Certificate target '{cert_path}' approaching expiration parameters."
                else:
                    current_status = "OK"
                    msg = f"SSL Certificate target '{cert_path}' cryptographic validity window is safe."

                if self.should_report(state_key, msg):
                    full_msg = f"{msg} Days remaining: {days_left} days (Expires: {date_str})."
                    events.append({
                        "plugin": "agent_ssl_cert_monitor",
                        "target": cert_path,
                        "status": current_status,
                        "message": full_msg
                    })
            except Exception as e:
                print(f"[-] SSL certificate parsing exception for {cert_path}: {e}")
        return events
