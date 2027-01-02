"""Security checks: package integrity, needrestart, unattended upgrades
(mixin of SecurityChecks)."""
import os, re, shutil, subprocess, threading, time

from checks import defer_heavy, interval_setting, low_priority, register_check

PKG_WAIT_SEC = 5            # a verification that takes longer goes on beside the cycles and is read by a later one


def _missing_binary(line):
    """A line of `rpm -V` about a missing program or library ("missing     /usr/sbin/x")."""
    part = line.split()
    return (len(part) > 1 and part[0] == "missing" and "__pycache__" not in line
            and re.match(r"/(usr/)?(s?bin|lib|lib64|libexec)/", part[1]) is not None)


def _verify_packages(os_family):
    """(modified files, files that could not be read), None when the verification cannot be run."""
    try:
        if os_family == "debian":
            proc = subprocess.run(low_priority(["debsums", "-c"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True, errors="backslashreplace", timeout=600)
            modified = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
            unread = [l for l in (proc.stderr or "").splitlines() if "Permission denied" in l]
        elif os_family == "rhel":
            proc = subprocess.run(low_priority(["rpm", "-Va", "--nomtime", "--nordev"]), stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=600)
            lines = [l for l in proc.stdout.splitlines() if l and ' c ' not in l]     # not config files
            # "?" instead of the digest, or a file said to be missing only because it cannot be reached
            unread = [l for l in lines if l[2:3] == "?" or "Permission denied" in l]
            # checksum mismatches, and programs or libraries that are gone (not documentation, byte code, ghosts)
            modified = [l for l in lines if l[0:9].find('5') != -1 or l not in unread and _missing_binary(l)]
        else:
            return [], []
    except FileNotFoundError:
        return None  # debsums/rpm not installed
    except Exception as e:
        print(f"[-] Package integrity check failure: {e}", flush=True)
        return None
    return modified, unread


class PackageChecks:
    @register_check(41)
    def check_package_integrity(self):
        """Verifies installed system packages against their manifest checksums
        (debsums / rpm -V). Heavy, so it runs on a configurable cadence."""
        events = []
        sec = self.config.get('checks', {}).get('security', {})
        if not sec.get('pkg_integrity', False):
            return events
        job = getattr(self, '_pkg_job', None)
        if job is None:
            # The time of the last run is kept in the state, so a restart does not start the verification again.
            cadence = sec.get('pkg_integrity_cadence_cycles', 10080)  # ~weekly at 60s
            every = cadence * interval_setting(self.config, 'metrics_push_sec')
            last = getattr(self, 'pkg_integrity_last', None)
            if not self.dry and last and 0 <= time.time() - last < every:
                return events
            if defer_heavy(self, 'pkg_integrity'):
                return events
            found, family = [], self.os_family
            thread = threading.Thread(target=lambda: found.append(_verify_packages(family)), daemon=True)
            job = self._pkg_job = (thread, found)
            thread.start()
        thread, found = job
        thread.join(None if self.dry else PKG_WAIT_SEC)
        if thread.is_alive():
            return events
        self._pkg_job = None
        self.pkg_integrity_last = time.time()
        if not found or found[0] is None:
            return events
        modified, unread = found[0]

        state_key = "security:pkg_integrity"
        current_status = "WARNING" if modified or unread else "OK"
        if modified:
            msg = (f"System package files modified vs. distribution manifest ({len(modified)}): "
                   f"{', '.join(modified[:10])}{'...' if len(modified) > 10 else ''}")
            if unread:
                msg += f". {len(unread)} file(s) could not be read and were not checked."
        elif unread:
            msg = (f"Package files were not fully checked: {len(unread)} file(s) cannot be read by the user of the "
                   f"agent.")
        else:
            msg = "Installed system package files match distribution manifest."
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
        state_key = "security:needrestart"
        if os.geteuid() != 0:           # needrestart without root looks only at the processes of its own user
            msg = "Services running old libraries are not checked: needrestart needs root and the agent runs without it."
            if shutil.which("needrestart") and self.should_report(state_key, msg):
                events.append({"plugin": "agent_security_needrestart", "target": "services", "status": "WARNING",
                               "message": msg})
            return events
        try:
            proc = subprocess.run(["needrestart", "-b"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=60)
        except FileNotFoundError:
            return events
        except Exception as e:
            print(f"[-] needrestart check failure: {e}", flush=True)
            return events

        svcs = re.findall(r"NEEDRESTART-SVC:\s*(\S+)", proc.stdout)
        svc_count = len(svcs)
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
                                  stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10).stdout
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
