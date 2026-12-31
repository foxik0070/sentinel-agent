"""RPi throttle bitmask (todo #38), OOM regex (todo #27), promisc flag (todo #6)."""
import re

import pytest

from sentinel_agent import SentinelAgent


# --- RPi vcgencmd get_throttled bitmask decoding ---
def _throttle_status(value):
    flags = [(sev, d) for bit, sev, d in SentinelAgent.RPI_THROTTLE_BITS if value & (1 << bit)]
    if not flags:
        return "OK"
    return "CRITICAL" if any(s == "CRITICAL" for s, _ in flags) else "WARNING"


@pytest.mark.parametrize("value,expected", [
    (0x0, "OK"),
    (0x1, "CRITICAL"),       # under-voltage now
    (0x50000, "WARNING"),    # capping + throttling since boot
    (0xe0000, "WARNING"),    # capping + throttling + soft-temp since boot
    (0x50005, "CRITICAL"),   # under-voltage now + history
])
def test_rpi_throttle_decode(value, expected):
    assert _throttle_status(value) == expected


# --- OOM kill regex (old + new kernel formats) ---
@pytest.mark.parametrize("line,hits", [
    ("Out of memory: Kill process 1234 (stress) score 900 or sacrifice child", 1),
    ("Out of memory: Killed process 5678 (stress) total-vm:8000kB, anon-rss:100kB", 1),
    ("oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null)", 0),
    ("systemd[1]: Started session", 0),
])
def test_oom_regex(line, hits):
    assert len(re.findall(SentinelAgent.OOM_REGEX, line, re.IGNORECASE)) == hits


# --- Promiscuous mode flag (IFF_PROMISC = 0x100) ---
@pytest.mark.parametrize("flags,promisc", [
    (0x1003, False),   # UP + BROADCAST + MULTICAST
    (0x1103, True),    # + PROMISC
    (0x100, True),
    (0x9, False),      # loopback
])
def test_promisc_bit(flags, promisc):
    assert bool(flags & 0x100) is promisc


def test_bridge_ports_are_not_reported_as_promiscuous(agent, monkeypatch, tmp_path):
    """Container veth / VM tap in a bridge is promiscuous by design."""
    import os as _os
    real_exists, real_listdir = _os.path.exists, _os.listdir
    flags = {"eth0": "0x1003", "veth0": "0x1103", "eth1": "0x1103"}
    monkeypatch.setattr(_os, "listdir", lambda p: list(flags) if p == "/sys/class/net" else real_listdir(p))

    def exists(p):
        if p.startswith("/sys/class/net/"):
            iface, leaf = p.split("/")[4], p.split("/")[-1]
            return leaf == "flags" or (leaf == "brport" and iface == "veth0")
        return real_exists(p)
    monkeypatch.setattr(_os.path, "exists", exists)
    import builtins, io
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: io.StringIO(flags[p.split("/")[4]])
                        if str(p).startswith("/sys/class/net/") else real_open(p, *a, **k))
    assert agent._promisc_interfaces() == ["eth1"]
    # an IDS sensor capturing on purpose is listed in security.promisc_allowed
    assert agent._promisc_interfaces(["eth1"]) == []


def test_readonly_check_reads_system_mount_view(agent, monkeypatch):
    """A sandboxed service sees / read-only in its own namespace; PID 1's view decides."""
    import builtins, io
    real_open = builtins.open
    views = {"/proc/1/mounts": "/dev/sda1 / xfs rw,relatime 0 0\n",
             "/proc/mounts": "/dev/sda1 / xfs ro,relatime 0 0\n"}
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: io.StringIO(views[p]) if p in views else real_open(p, *a, **k))
    agent.config = {"checks": {"hardware": {}}}
    agent.last_reported_states = {"hardware:readonly_remount": "x"}
    ev = agent.check_readonly_remount()
    assert ev and ev[0]["status"] == "OK"
