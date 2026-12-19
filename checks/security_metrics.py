"""Security checks: system security metrics (updates, reboot, root logins,
fail2ban, ...) and the package update helpers (mixin of SecurityChecks)."""
import os, re, subprocess, time

from checks import register_check


DNF_CACHE_SEC = 1800
# A failed or timed-out dnf is not retried every cycle (that kept the check slow and the circuit breaker pausing it):
# the next attempt comes after this many seconds, and one run of all dnf calls shares a single time budget.
DNF_RETRY_SEC = 4 * 3600
DNF_BUDGET_SEC = 100
_ADV_SEVERITIES = ("Critical", "Important", "Moderate", "Low")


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
            return "INFO", "System software array is drifting out of date. Found %d pending updates." % update_count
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



class MetricsChecks:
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
                elif self.os_family == "rhel" and time.time() < getattr(self, '_dnf_retry_at', 0):
                    # The last attempt failed or ran out of time: wait before trying again, show what is known.
                    cached = getattr(self, '_dnf_cache', None)
                    if not cached:
                        raise _Done()
                    rhel_result = cached[1]
                elif self.os_family == "rhel":
                    dnf_deadline = time.time() + DNF_BUDGET_SEC
                    def _dnf_left():
                        return max(10, dnf_deadline - time.time())
                    # An unreachable repository is skipped (otherwise dnf exits with 1
                    # and the check would report "up to date" without checking anything).
                    # stderr is captured: otherwise every cycle filled the journal with
                    # repository errors and python/gpg warnings.
                    dnf = ["dnf", "-q", "--setopt=skip_if_unavailable=True", "check-update"]
                    try:
                        dnf_proc = subprocess.run(dnf + ["--security"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=_dnf_left())
                    except subprocess.TimeoutExpired:
                        self._dnf_retry_at = time.time() + DNF_RETRY_SEC
                        print("[-] dnf check-update timed out; the update check is retried in %d h" % (DNF_RETRY_SEC // 3600), flush=True)
                        raise RuntimeError("dnf check-update timed out")
                    if dnf_proc.returncode not in (0, 100):
                        # A dnf failure is not "up to date": report nothing this cycle.
                        if not getattr(self, '_dnf_err_logged', False):
                            print(f"[-] dnf check-update failed (rc {dnf_proc.returncode}): "
                                  f"{(dnf_proc.stderr or '').strip().splitlines()[-1:] or ''}", flush=True)
                            self._dnf_err_logged = True
                        self._dnf_retry_at = time.time() + DNF_RETRY_SEC
                        raise RuntimeError("dnf check-update failed")
                    self._dnf_err_logged = False
                    pending_pkgs = set()
                    if dnf_proc.returncode == 100:
                        pending_pkgs = {_rpm_name(l.split()[0], arch=True) for l in dnf_proc.stdout.splitlines()
                                    if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3}
                    try:
                        dnf_all = subprocess.run(dnf, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=_dnf_left())
                    except subprocess.TimeoutExpired:
                        self._dnf_retry_at = time.time() + DNF_RETRY_SEC
                        raise RuntimeError("dnf check-update timed out")
                    if dnf_all.returncode == 100:
                        update_count = len({l.split()[0] for l in dnf_all.stdout.splitlines() if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3})
                    advisory = {}
                    if pending_pkgs:
                        try:
                            ui = subprocess.run(["dnf", "-q", "--setopt=skip_if_unavailable=True", "updateinfo", "list", "--security"],
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=_dnf_left())
                        except subprocess.TimeoutExpired:
                            self._dnf_retry_at = time.time() + DNF_RETRY_SEC
                            raise RuntimeError("dnf updateinfo timed out")
                        advisory = _parse_updateinfo(ui.stdout, pending_pkgs)
                    rhel_result = _summarize_advisories(pending_pkgs, advisory, update_count)
                    self._dnf_cache = (time.time(), rhel_result)
                    self._dnf_retry_at = 0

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
                current_status = "CRITICAL" if sec_update_count > 0 else ("INFO" if update_count > 20 else "OK")
                if current_status == "CRITICAL":
                    pkg_list = ", ".join(sec_packages[:10]) + ("..." if len(sec_packages) > 10 else "")
                    msg = f"System is vulnerable! Found {sec_update_count} unpatched security updates/CVE vectors. Affected: {pkg_list}"
                elif current_status == "INFO":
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
            return "INFO", "System software array is drifting out of date. Found %d pending updates." % update_count
        return "OK", "All core software distribution binaries up to date."
