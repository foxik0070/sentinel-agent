"""Package inventory for vulnerability matching.

The agent only LISTS what is installed (name, version, architecture, source package for deb); the matching against
vulnerability data happens in Sentinel. Nothing here changes the machine. Opt-in: `checks.inventory.enabled`.

The list goes out when it changed since the last send, on the first cycle after a start and at least once a day;
otherwise only its hash is sent, so an unchanged machine costs a few bytes.
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import time

from checks import register_check

HOUR = 3600
DAY = 24 * HOUR
_RPM_QF = "%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{ARCH}\n"
_DEB_QF = "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"


def _run(cmd):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def parse_rpm(text):
    out = []
    for line in (text or "").splitlines():
        p = line.split("\t")
        if len(p) != 3 or not p[0] or p[0] == "gpg-pubkey":
            continue
        out.append([p[0], p[1], p[2], "", ""])
    return out


def parse_deb(text):
    out = []
    for line in (text or "").splitlines():
        p = line.split("\t")
        if len(p) != 6 or not p[0] or not p[5].startswith("ii"):        # installed and configured only
            continue
        src = p[3] or p[0]
        out.append([p[0], p[1], p[2], src, p[4] or p[1]])
    return out


def collect():
    """-> (kind, items) or (None, []) when no package manager is found."""
    if shutil.which("rpm") and (os.path.isdir("/var/lib/rpm") or os.path.isdir("/usr/lib/sysimage/rpm")):
        t = _run(["rpm", "-qa", "--qf", _RPM_QF])
        items = parse_rpm(t) if t is not None else []
        if items:                                    # an empty rpm database (rpm installed on a Debian machine) is no inventory
            return "rpm", items
    if shutil.which("dpkg-query"):
        t = _run(["dpkg-query", "-W", "-f", _DEB_QF])
        if t is not None:
            return "deb", parse_deb(t)
    return None, []


def inventory_hash(items, kernel):
    h = hashlib.sha256()
    h.update(kernel.encode())
    for it in sorted(items):
        h.update(("\x00".join(it) + "\n").encode())
    return h.hexdigest()[:32]


class InventoryChecks:
    def _inv_cfg(self):
        return (self.config.get("checks", {}) or {}).get("inventory", {}) or {}

    @register_check(500)
    def check_package_inventory(self):
        """Fills pending_packages; never produces a finding (the finding, if any, is Sentinel's)."""
        cfg = self._inv_cfg()
        if not cfg.get("enabled", False):
            return []
        every = max(HOUR, int(cfg.get("interval_hours", 6) or 6) * HOUR)
        now = time.monotonic()
        if getattr(self, "_inv_next", 0) > now:
            return []
        self._inv_next = now + every
        kind, items = collect()
        if not kind or not items:
            return []
        kernel = platform.release()
        digest = inventory_hash(items, kernel)
        d = getattr(self, "_inv_state", None)
        if d is None:
            d = self._inv_state = {"hash": None, "sent": 0.0}
        full = digest != d["hash"] or time.time() - d["sent"] >= DAY
        pkg = {"hash": digest, "kind": kind, "os_id": getattr(self, "os_id", ""), "os_version": self._os_version(), "kernel": kernel}
        if full:
            pkg["items"] = items
            d["hash"], d["sent"] = digest, time.time()
        self.pending_packages = pkg
        return []

    def _os_version(self):
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    if line.startswith("VERSION_ID="):
                        return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            pass
        return ""
