"""Security checks: kernel local-privilege-escalation CVEs (mixin of SecurityChecks)."""
import os, re

from checks import register_check
from checks.decoy import in_container


class KernelChecks:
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
        if re.search(r'\.el\d', release):
            return True
        # Debian ("6.1.0-18-amd64") and Ubuntu ("5.15.0-91-generic") number their kernels x.y.0-ABI: the fixes are
        # there, the upstream patch level is not.
        return self.os_family == "debian" and re.match(r'\d+\.\d+\.0-\d+', release) is not None

    @register_check(60)
    def check_kernel_cves(self):
        """Compares the running kernel version against known local privilege
        escalation CVE ranges (Dirty COW, Dirty Pipe, ...)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('scan_cves', False):
            return events

        if in_container():
            msg = "Not judged in a container: the kernel belongs to the host."
            if self.should_report("security:kernel_lpe_cves", msg):
                events.append({"plugin": "agent_security_kernel_cve", "target": "kernel", "status": "OK",
                               "message": msg})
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
