"""Security checks: system security metrics (updates, reboot, root logins,
fail2ban, ...) and the package update helpers (mixin of SecurityChecks)."""
import os, re, shutil, subprocess, time

from checks import dnf_cache, dnf_root, privileged, register_check
from checks.filediff import who_row
# The result is kept this long, or until the rpm database changes (building dnf's solver files again costs CPU); a
# failed or timed-out dnf is not retried every cycle. The same for the root helper.
from checks.dnf_root import DNF_CACHE_SEC, DNF_RETRY_SEC


# One run of all dnf calls of the agent's own check shares a single time budget.
DNF_BUDGET_SEC = 100
APT_RETRY_SEC = 600                   # after an apt-get that failed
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


# No question of dnf can be answered "yes" (assumeyes in dnf.conf would win over --assumeno), so no key is ever
# imported. --errorlevel=3 instead of -q: -q hides the warning that a repository was skipped.
_DNF_OPTIONS = ["--assumeno", "--setopt=assumeyes=False", "--debuglevel=0", "--errorlevel=3",
                "--setopt=skip_if_unavailable=True"]


def _dnf_options():
    """dnf5 (Fedora 41+) refuses --errorlevel and --debuglevel; there -q is the way to stay quiet."""
    if os.path.realpath(shutil.which("dnf") or "").endswith("dnf5"):
        return ["-q"] + [o for o in _DNF_OPTIONS if not o.startswith(("--errorlevel", "--debuglevel"))]
    return list(_DNF_OPTIONS)


_PROMPT = re.compile(r"Is this ok \[[yYnN]/[yYnN]\]:[ \t]*")


def _run_dnf(cmd, timeout):
    """One dnf call without an input, in English; a prompt printed anyway is cut out of the output it is glued to."""
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, errors="backslashreplace", timeout=timeout,
                          env=dict(os.environ, LC_ALL="C.UTF-8", LANGUAGE="C"))
    proc.stdout = _PROMPT.sub("", proc.stdout or "")
    return proc


def _skipped_repos(*errors):
    """{repository: its signature was the problem} from what dnf wrote about repositories it left out."""
    skipped = {}
    text = "\n".join(e or "" for e in errors)
    for line in re.findall(r"^Ignoring repositories: (.+)$", text, re.M):
        for name in line.split(", "):
            if re.match(r"[\w.:-]+$", name.strip()):
                skipped[name.strip()] = False
    for name, reason in re.findall(r"^Error: Failed to download metadata for repo '([^']+)': (.+)$", text, re.M):
        if name in skipped and "GPG" in reason:
            skipped[name] = True
    return skipped


def _repo_finding(skipped):
    if not skipped:
        return "OK", "All enabled package repositories are loaded."
    names = ", ".join(n + (" (signature not verified)" if signature else "") for n, signature in skipped[:10])
    return "INFO", "Update check incomplete, repositories not loaded: %s. Their updates are not visible." % names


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
        advisory_id, kind, nevra = parts[-3:]      # from the end: whatever got glued in front is not the advisory
        sev = next((z for z in _ADV_SEVERITIES if kind.startswith(z)), "Unknown")
        name = _rpm_name(nevra)
        if name not in pending_pkgs:
            continue
        old = result.get(name)
        if old is None or order.get(sev, 9) < order.get(old[0], 9):
            result[name] = (sev, advisory_id)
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


class DnfFailed(RuntimeError):
    def __init__(self, message, timed_out=False):
        RuntimeError.__init__(self, message)
        self.timed_out = timed_out


def run_dnf_check(base, budget):
    """((status, message), [(repository not loaded, signature)]) from `base` (dnf with its options). The calls share one
    time budget. DnfFailed: nothing is known - never "up to date".

    An unreachable repository is skipped (otherwise dnf exits with 1 and the check would report "up to date" without
    checking anything). stderr is captured: otherwise every run filled the journal with repository errors and
    python/gpg warnings."""
    deadline = time.time() + budget

    def call(args, name):
        try:
            return _run_dnf(base + args, max(10, deadline - time.time()))
        except subprocess.TimeoutExpired:
            raise DnfFailed("dnf %s timed out" % name, timed_out=True)

    dnf_proc = call(["check-update", "--security"], "check-update")
    if dnf_proc.returncode not in (0, 100):
        raise DnfFailed("dnf check-update failed (rc %s): %s"
                        % (dnf_proc.returncode, (dnf_proc.stderr or '').strip().splitlines()[-1:] or ''))
    pending_pkgs = set()
    if dnf_proc.returncode == 100:
        pending_pkgs = {_rpm_name(l.split()[0], arch=True) for l in dnf_proc.stdout.splitlines()
                        if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3}
    update_count = 0
    dnf_all = call(["check-update"], "check-update")
    if dnf_all.returncode == 100:
        update_count = len({l.split()[0] for l in dnf_all.stdout.splitlines()
                            if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3})
    advisory = {}
    errors = [dnf_proc.stderr, dnf_all.stderr]
    if pending_pkgs:
        ui = call(["updateinfo", "list", "--security"], "updateinfo")
        advisory = _parse_updateinfo(ui.stdout, pending_pkgs)
        errors.append(ui.stderr)
    return (_summarize_advisories(pending_pkgs, advisory, update_count),
            sorted(_skipped_repos(*errors).items()))


def _newer_kernel():
    """RHEL has no /var/run/reboot-required. Returns the version of the newest
    installed kernel if a different one is running; otherwise None."""
    for pkg in ("kernel-core", "kernel"):
        try:
            p = subprocess.run(["rpm", "-q", "--last", pkg], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=20)
        except Exception:
            return None
        line = (p.stdout.splitlines() or [""])[0].split()
        if p.returncode == 0 and line:
            version = line[0][len(pkg) + 1:]
            return version if version and version != os.uname().release else None
    return None



def _from_security_source(line):
    """An `Inst` line of apt: `Inst name [old] (version Origin:release/suite [arch]) ...`. Only the sources say that it is
    a security update: a package may have "security" in its name."""
    m = re.search(r"\(\S+ ([^)\[]*)", line)
    return bool(m) and "security" in m.group(1).lower()


class MetricsChecks:
    def _newer_kernel_cached(self):
        """rpm is asked again only when the package database changed; "no newer kernel" is not kept for more than a day."""
        stamp = dnf_cache.rpm_database_stamp()
        cached = getattr(self, "_newer_kernel_seen", None)
        if stamp and cached and cached[0] == stamp and time.time() - cached[1] < 86400:
            return cached[2]
        kernel = _newer_kernel()
        self._newer_kernel_seen = (stamp, time.time(), kernel)
        return kernel

    def _vuln_scan_answered(self):
        # a wait after a failed attempt (dnf) ends in the same place and says nothing about the scan
        if time.time() >= getattr(self, "_dnf_retry_at", 0):
            self.__dict__.setdefault("_helper_fails", {})["vulnerability_scan"] = 0
            self._vuln_error = None

    @register_check(40)
    def check_security_metrics(self):
        events = []
        sec_config = self.config.get('checks', {}).get('security', {})

        # --- 1. Real-time Root Logins Tracking ---
        if sec_config.get('monitor_root_logins', False):
            state_key = "security:root_logins"
            ignore_ips = sec_config.get('root_login_ignore_ips', [])
            try:
                who_proc = subprocess.run(["who"], stdout=subprocess.PIPE, universal_newlines=True, errors="backslashreplace", timeout=10)
                root_sessions = []
                sessions = []
                for line in who_proc.stdout.splitlines():
                    if line.split(None, 1)[:1] == ["root"]:
                        line = who_row(line)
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
                dnf_state = os.path.dirname(getattr(self, 'state_file', '') or '')
                if self.os_family == "rhel" and not getattr(self, '_dnf_cache', None):
                    # after a restart: the saved result, while it is as good as the one kept in memory
                    saved = dnf_cache.load_result(dnf_state, getattr(self, 'agent_version', ''), DNF_CACHE_SEC)
                    if saved:
                        self._dnf_cache, self._dnf_rpm_stamp = (saved[0], saved[2]), saved[1]
                        self._dnf_skipped = saved[3]
                if self.os_family == "debian":
                    # apt-get -s upgrade costs ~1 s of CPU and used to run every 60 s
                    # on every host. --with-new-pkgs: a new kernel is a new package name, a plain
                    # upgrade only lists it as "kept back". The result only changes with the dpkg state or
                    # the apt lists, so it is re-run only when their mtime changes.
                    apt_key = tuple(os.stat(f).st_mtime_ns if os.path.exists(f) else 0
                                    for f in ("/var/lib/dpkg/status", "/var/lib/apt/lists"))
                    if getattr(self, '_apt_sim_key', None) != apt_key and time.time() >= getattr(self, '_apt_retry_at', 0):
                        apt_proc = subprocess.run(["apt-get", "-s", "upgrade", "--with-new-pkgs"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                  universal_newlines=True, errors="backslashreplace", timeout=120)
                        if apt_proc.returncode == 0:
                            self._apt_sim_out, self._apt_sim_key = apt_proc.stdout, apt_key
                        else:
                            self._apt_retry_at = time.time() + APT_RETRY_SEC
                        events.extend(self._apt_check_health(apt_proc))
                    if getattr(self, '_apt_sim_out', None) is None:
                        raise _Done()                        # never answered: "up to date" cannot be said
                    upgrade_lines = [l for l in self._apt_sim_out.splitlines() if l.startswith("Inst ")]
                    update_count = len(upgrade_lines)
                    sec_lines = [l for l in upgrade_lines if _from_security_source(l)]
                    sec_update_count = len(sec_lines)
                    sec_packages = [l.split()[1] for l in sec_lines if len(l.split()) > 1]
                elif self.os_family == "rhel" and getattr(self, '_dnf_cache', None) and \
                        time.time() - self._dnf_cache[0] < DNF_CACHE_SEC and \
                        getattr(self, '_dnf_rpm_stamp', None) == dnf_cache.rpm_database_stamp():
                    # dnf (including updateinfo) is expensive and the result only
                    # changes with repository metadata; no reason to run it every cycle.
                    rhel_result = self._dnf_cache[1]
                elif self.os_family == "rhel" and dnf_root.from_helper(self, dnf_state):
                    # The root helper has a result, or is still working on one.
                    cached = getattr(self, '_dnf_cache', None)
                    if not cached:
                        raise _Done()
                    rhel_result = cached[1]
                elif self.os_family == "rhel" and time.time() < getattr(self, '_dnf_retry_at', 0):
                    # The last attempt failed or ran out of time: wait before trying again, show what is known.
                    cached = getattr(self, '_dnf_cache', None)
                    if not cached:
                        raise _Done()
                    rhel_result = cached[1]
                elif self.os_family == "rhel":
                    # Low priority - unless that once cost the whole budget on this busy host: the result matters more.
                    nice = [] if getattr(self, '_dnf_normal_priority', False) else dnf_cache.low_priority()
                    repos = dnf_cache.repo_stamp()
                    base = nice + dnf_cache.command() + _dnf_options() + dnf_cache.options(dnf_state)
                    try:
                        rhel_result, skipped = run_dnf_check(base, DNF_BUDGET_SEC)
                    except DnfFailed as e:
                        self._dnf_retry_at = time.time() + DNF_RETRY_SEC
                        if e.timed_out:
                            self._dnf_normal_priority = True
                            print("[-] %s; the update check is retried in %d h" % (e, DNF_RETRY_SEC // 3600), flush=True)
                        elif not getattr(self, '_dnf_err_logged', False):
                            print("[-] %s" % e, flush=True)
                            self._dnf_err_logged = True
                        raise
                    finally:
                        dnf_cache.trim(dnf_state)
                    self._dnf_err_logged = False
                    self._dnf_cache = (time.time(), rhel_result)
                    self._dnf_rpm_stamp = dnf_cache.rpm_database_stamp()
                    self._dnf_retry_at = 0
                    self._dnf_skipped = skipped
                    if not getattr(self, 'dry', False):
                        dnf_cache.save_result(dnf_state, getattr(self, 'agent_version', ''), self._dnf_cache[0],
                                              self._dnf_rpm_stamp, repos, rhel_result,
                                              self._dnf_skipped)

                if self.os_family == "rhel":
                    current_status, msg = rhel_result
                    if self.should_report(state_key, msg):
                        events.append({"plugin": "agent_security_vulnerability_scan", "target": "packages",
                                       "status": current_status, "message": msg})
                    repo_status, repo_msg = _repo_finding(getattr(self, '_dnf_skipped', []))
                    if self.should_report("security:repositories", repo_msg):
                        # its own check name: the server keeps one finding per host and check, and only findings of
                        # the vulnerability scan may start an automatic update
                        events.append({"plugin": "agent_package_repository", "target": "repositories",
                                       "status": repo_status, "message": repo_msg})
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
                self._vuln_scan_answered()
            except Exception as e:
                # counted for the coverage report ("failing" after several in a row), said in the log once per error
                fails = self.__dict__.setdefault("_helper_fails", {})
                fails["vulnerability_scan"] = fails.get("vulnerability_scan", 0) + 1
                error = "%s: %s" % (type(e).__name__, e)
                if error != getattr(self, "_vuln_error", None):
                    self._vuln_error = error
                    print("[-] The scan for pending updates failed: %s" % error, flush=True)
            else:
                self._vuln_scan_answered()

        # --- 2b. Pending Reboot (installed kernel/libc patch not effective yet) ---
        if sec_config.get('check_system_updates', False):
            state_key = "security:reboot_required"
            reboot_flag = "/var/run/reboot-required"
            pending = os.path.exists(reboot_flag)
            kernel = self._newer_kernel_cached() if self.os_family == "rhel" else None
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
                answers = privileged("fail2ban_status")     # without root the fail2ban socket is closed to us

                def f2b(*jail):
                    if answers is not None:
                        key = jail[0] if jail else ""
                        return subprocess.CompletedProcess([], 0 if key in answers else 1, answers.get(key, ""))
                    return subprocess.run(["fail2ban-client", "status"] + list(jail), stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=15)

                f2b_proc = f2b()
                if f2b_proc.returncode == 0:
                    jails = re.findall(r"Jail list:\s+(.*)", f2b_proc.stdout)
                    if jails:
                        jail_list = [j.strip() for j in jails[0].split(",")]
                        total_banned = 0
                        # Count per jail: without it you could not see what is under pressure.
                        per_jail = {}
                        for jail in jail_list:
                            j_stat = f2b(jail)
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

    def _apt_check_health(self, answer):
        """An apt-get that fails (broken dependencies, an unreadable source) is not "no updates". Reported when it
        fails three times in a row: during an upgrade one failure is normal."""
        key = "security:repositories"
        if answer.returncode == 0:
            self._apt_fails = 0
            if "apt-get" not in str(self.last_reported_states.get(key, "")):
                return []
            status, msg = "OK", "The check for package updates works again."
        else:
            self._apt_fails = getattr(self, '_apt_fails', 0) + 1
            if self._apt_fails < 3:
                return []
            reason = next((l for l in (answer.stderr or "").splitlines() if l.startswith("E: ")), "")
            status, msg = "WARNING", ("Package updates cannot be checked: apt-get ended with an error (exit code %d). %s"
                                      % (answer.returncode, reason[:300])).strip()
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_package_repository", "target": "repositories", "status": status, "message": msg}]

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
