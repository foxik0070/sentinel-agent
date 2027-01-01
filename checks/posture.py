"""Security posture of the machine, for the Security Center of Sentinel.

Read-only: operating system and its end of life, kernel, uptime, whether a restart is waiting, firewall, fail2ban,
the effective SSH settings and accounts without a password. Names of accounts are sent, never a password or a hash.
Never produces a finding itself (Sentinel judges the picture); `checks.posture.enabled` (default true).
Sent when it changed and at least once a day, otherwise only its hash.
"""
import datetime
import hashlib
import json
import os
import platform
import shutil
import subprocess
import time

from checks import privileged, register_check

HOUR = 3600
DAY = 24 * HOUR

# (os id, version prefix) -> end of standard support (YYYY-MM-DD). Unknown systems are "unknown", never "supported".
EOL = {
    ("debian", "9"): "2022-06-30", ("debian", "10"): "2024-06-30", ("debian", "11"): "2026-08-31", ("debian", "12"): "2028-06-30", ("debian", "13"): "2030-06-30",
    ("ubuntu", "18.04"): "2023-05-31", ("ubuntu", "20.04"): "2025-05-31", ("ubuntu", "22.04"): "2027-04-30",
    ("ubuntu", "24.04"): "2029-04-30", ("ubuntu", "26.04"): "2031-04-30",
    ("ubuntu", "22.10"): "2023-07-20", ("ubuntu", "23.04"): "2024-01-20", ("ubuntu", "23.10"): "2024-07-12",
    ("ubuntu", "24.10"): "2025-07-10", ("ubuntu", "25.04"): "2026-01-15", ("ubuntu", "25.10"): "2026-07-09",
    ("ubuntu", "26.10"): "2027-07-15",
    ("rhel", "7"): "2024-06-30", ("rhel", "8"): "2029-05-31", ("rhel", "9"): "2032-05-31", ("rhel", "10"): "2035-05-31",
    ("rocky", "8"): "2029-05-31", ("rocky", "9"): "2032-05-31", ("rocky", "10"): "2035-05-31",
    ("almalinux", "8"): "2029-03-01", ("almalinux", "9"): "2032-05-31", ("almalinux", "10"): "2035-05-31",
    ("centos", "7"): "2024-06-30", ("fedora", "40"): "2025-05-13", ("fedora", "41"): "2025-12-15", ("fedora", "42"): "2026-05-27",
    ("fedora", "43"): "2026-12-02", ("fedora", "44"): "2027-06-02", ("fedora", "45"): "2027-12-08",
}


def eol_status(os_id, version, today=None):
    """-> (status, date) with status supported / ending (within 180 days) / eol / unknown."""
    today = today or datetime.date.today()
    v = str(version or "")
    key = None
    for n in (2, 1):                                   # 22.04 before 22; 8.10 -> 8
        cand = (str(os_id or "").lower(), ".".join(v.split(".")[:n]))
        if cand in EOL:
            key = cand
            break
    if not key:
        return "unknown", ""
    d = datetime.datetime.strptime(EOL[key], "%Y-%m-%d").date()
    if d < today:
        return "eol", EOL[key]
    return ("ending" if (d - today).days <= 180 else "supported"), EOL[key]


def _run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None, ""
    return r.returncode, r.stdout.decode("utf-8", "replace")


def _active(unit):
    rc, out = _run(["systemctl", "is-active", unit], 5)
    return out.strip() == "active"


def read_os():
    out = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    out[k] = v.strip().strip('"')
    except OSError:
        pass
    return out


def firewall_state():
    """'firewalld', 'ufw', 'nftables', 'iptables' or 'none' (the first that is really in force)."""
    answer = privileged("firewall")
    if answer is not None:
        return answer
    if shutil.which("firewall-cmd") and _active("firewalld"):
        return "firewalld"
    if shutil.which("ufw"):
        rc, out = _run(["ufw", "status"], 8)
        if "Status: active" in out:
            return "ufw"
    if shutil.which("nft"):
        rc, out = _run(["nft", "list", "ruleset"], 8)
        if rc == 0 and ("chain " in out and ("drop" in out or "reject" in out)):
            return "nftables"
    if shutil.which("iptables"):
        rc, out = _run(["iptables", "-S"], 8)
        if rc == 0 and any(l.startswith("-A ") for l in out.splitlines()):
            return "iptables"
    return "none"


def fail2ban_state():
    """{running, jails, banned} or {running: False}."""
    answer = privileged("fail2ban")
    if answer is not None:
        return answer
    if not shutil.which("fail2ban-client"):
        return {"running": False, "jails": 0, "banned": 0}
    rc, out = _run(["fail2ban-client", "status"], 10)
    if rc != 0:
        return {"running": False, "jails": 0, "banned": 0}
    jails = []
    for line in out.splitlines():
        if "Jail list:" in line:
            jails = [j.strip() for j in line.split(":", 1)[1].split(",") if j.strip()]
    banned = 0
    for j in jails[:30]:
        rc, o = _run(["fail2ban-client", "status", j], 10)
        for line in o.splitlines():
            if "Currently banned:" in line:
                try:
                    banned += int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
    return {"running": True, "jails": len(jails), "banned": banned}


def ssh_state():
    """Effective sshd settings (sshd -T), or {} when sshd is not there or cannot be asked."""
    answer = privileged("ssh_settings")
    if answer is not None:
        return answer
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
    if not sshd:
        return {}
    rc, out = _run([sshd, "-T"], 10)
    if rc != 0:
        return {}
    cfg = {}
    for line in out.splitlines():
        p = line.split(None, 1)
        if len(p) == 2 and p[0] in ("permitrootlogin", "passwordauthentication", "permitemptypasswords", "port"):
            cfg.setdefault(p[0], p[1].strip())
    return {"permit_root_login": cfg.get("permitrootlogin", ""), "password_auth": cfg.get("passwordauthentication", ""),
            "empty_passwords": cfg.get("permitemptypasswords", ""), "port": cfg.get("port", "")}


def accounts_state():
    """Names of accounts with an EMPTY password field and of accounts with uid 0 other than root."""
    answer = privileged("accounts")
    if answer is not None:
        return answer
    nopass, uid0 = [], []
    try:
        with open("/etc/shadow", errors="backslashreplace") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) > 1 and p[1] == "":
                    nopass.append(p[0])
    except OSError:
        pass
    try:
        with open("/etc/passwd", errors="backslashreplace") as f:
            for line in f:
                p = line.split(":")
                if len(p) > 2 and p[2] == "0" and p[0] != "root":
                    uid0.append(p[0])
    except OSError:
        pass
    return {"no_password": sorted(nopass)[:20], "uid0": sorted(uid0)[:20]}


def reboot_required():
    """True / False, or None when the system gives no answer."""
    if os.path.exists("/var/run/reboot-required"):
        return True
    if shutil.which("needs-restarting"):
        rc, out = _run(["needs-restarting", "-r"], 30)
        if rc in (0, 1):
            return rc == 1
    # Only dpkg systems leave the flag file; elsewhere its absence says nothing.
    return False if shutil.which("dpkg") else None


def uptime_seconds():
    try:
        with open("/proc/uptime") as f:
            return int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def collect(today=None):
    o = read_os()
    status, eol_date = eol_status(o.get("ID", ""), o.get("VERSION_ID", ""), today)
    return {
        "os": {"id": o.get("ID", ""), "version": o.get("VERSION_ID", ""), "name": o.get("PRETTY_NAME", "")[:80],
               "eol": status, "eol_date": eol_date},
        "kernel": platform.release(),
        "uptime_s": uptime_seconds(),
        "reboot_required": reboot_required(),
        "firewall": firewall_state(),
        "fail2ban": fail2ban_state(),
        "ssh": ssh_state(),
        "accounts": accounts_state(),
    }


def posture_hash(data):
    d = dict(data)
    d.pop("uptime_s", None)                           # changes every minute and says nothing about the posture
    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()[:32]


class PostureChecks:
    def _posture_cfg(self):
        return (self.config.get("checks", {}) or {}).get("posture", {}) or {}

    @register_check(510)
    def check_security_posture(self):
        """Fills pending_posture; never a finding."""
        cfg = self._posture_cfg()
        if not cfg.get("enabled", True):
            return []
        every = max(HOUR, int(cfg.get("interval_hours", 6) or 6) * HOUR)
        now = time.monotonic()
        if getattr(self, "_post_next", 0) > now:
            return []
        self._post_next = now + every
        data = collect()
        digest = posture_hash(data)
        st = getattr(self, "_post_state", None)
        if st is None:
            st = self._post_state = {"hash": None, "sent": 0.0}
        full = digest != st["hash"] or time.time() - st["sent"] >= DAY
        out = {"hash": digest}
        if full:
            out["data"] = data              # counted as sent once the server has it (_drop_sent)
        self.pending_posture = out
        return []
