"""Port monitoring: only ports reachable from the network are reported and
the baseline is taken only after the system settles after boot.

Previously things not visible from the network were reported too (loopback
listeners of user apps, ports from the ephemeral range), and after a reboot
every service that came up after the agent.
"""
import builtins
import io
import subprocess

import pytest

SS = """Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    127.0.0.1:43129    0.0.0.0:*  users:(("claude",pid=1,fd=3))
tcp   LISTEN 0      128    [::1]:25           [::]:*     users:(("exim4",pid=2,fd=3))
tcp   LISTEN 0      128    0.0.0.0:4533       0.0.0.0:*  users:(("navidrome",pid=3,fd=3))
tcp   LISTEN 0      128    0.0.0.0:44705      0.0.0.0:*  users:(("nmap",pid=4,fd=3))
tcp   LISTEN 0      128    [::]:8090          [::]:*     users:(("open-webui",pid=5,fd=3))
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*  users:(("sshd",pid=6,fd=3))
"""


@pytest.fixture
def sec(agent, monkeypatch):
    agent.config = {"checks": {"security": {"monitor_ports": True}}}
    agent.ports_initialized = False
    agent.baseline_ports = set()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=SS))
    return agent


def _fake_open(monkeypatch, uptime="10000.0 1.0", rng="32768\t60999"):
    """Podstrci /proc/uptime a dynamicky rozsah portu, zbytek cte normalne."""
    real = builtins.open

    def fake(path, *a, **k):
        if path == "/proc/uptime":
            return io.StringIO(uptime)
        if path == "/proc/sys/net/ipv4/ip_local_port_range":
            return io.StringIO(rng)
        return real(path, *a, **k)
    monkeypatch.setattr(builtins, "open", fake)


def test_loopback_and_ephemeral_skipped(sec, monkeypatch):
    """Only services open to the network outside the ephemeral range remain."""
    _fake_open(monkeypatch)
    assert sec._get_listening_ports() == {"tcp:4533", "tcp:8090"}


def test_allowed_ports_from_config(sec, monkeypatch):
    """Vlastni vyjimky z agent_config.yaml."""
    _fake_open(monkeypatch)
    sec.config["checks"]["security"]["allowed_ports"] = [4533]
    assert sec._get_listening_ports() == {"tcp:8090"}


def test_baseline_waits_for_settle(sec, monkeypatch):
    """A minute after boot the baseline is not taken yet — services are still starting."""
    _fake_open(monkeypatch, uptime="60.0 1.0")
    assert sec.check_network_ports() == []
    assert sec.ports_initialized is False


def test_baseline_after_settle(sec, monkeypatch):
    _fake_open(monkeypatch)
    assert sec.check_network_ports() == []
    assert sec.ports_initialized is True
    assert sec.baseline_ports == {"tcp:4533", "tcp:8090"}


def test_ephemeral_range_falls_back(sec, monkeypatch):
    """When /proc returns no value, the kernel default range applies."""
    real = builtins.open

    def fake(path, *a, **k):
        if path == "/proc/sys/net/ipv4/ip_local_port_range":
            raise OSError("no such file")
        return real(path, *a, **k)
    monkeypatch.setattr(builtins, "open", fake)
    assert sec._ephemeral_range() == (32768, 60999)


def _new_port(sec, monkeypatch, fragment, state, uid="1001", cgroup="0::/system.slice/navidrome.service\n",
               uptime="10000.0 1.0"):
    """Baseline without tcp:4533, then it appears. Injects /proc/<pid> and systemctl show."""
    import pwd
    real = builtins.open

    def fake(path, *a, **k):
        if path == "/proc/uptime":
            return io.StringIO(uptime)
        if path == "/proc/sys/net/ipv4/ip_local_port_range":
            return io.StringIO("32768\t60999")
        if path == "/proc/3/status":
            return io.StringIO("Name:\tnavidrome\nUid:\t%s\t%s\t%s\t%s\n" % (uid, uid, uid, uid))
        if path == "/proc/3/cgroup":
            return io.StringIO(cgroup)
        return real(path, *a, **k)
    monkeypatch.setattr(builtins, "open", fake)
    monkeypatch.setattr(pwd, "getpwuid", lambda u: type("P", (), {"pw_name": "music" if u == 1001 else "root"})())

    def run(cmd, *a, **k):
        if cmd[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="FragmentPath=%s\nUnitFileState=%s\n" % (fragment, state))
        return subprocess.CompletedProcess(cmd, 0, stdout=SS)
    monkeypatch.setattr(subprocess, "run", run)
    sec.ports_initialized = True
    sec.baseline_ports = {"tcp:8090"}
    sec.last_reported_states = {}
    return sec.check_network_ports()


def test_port_of_packaged_service_low_severity(sec, monkeypatch):
    ev = _new_port(sec, monkeypatch, "/usr/lib/systemd/system/navidrome.service", "enabled")
    assert ev and ev[0]["status"] == "WARNING"
    assert ev[0]["severity"] == "low"
    assert "Owners: tcp:4533 navidrome (user music, navidrome.service, packaged service)" in ev[0]["message"]
    assert "pid" not in ev[0]["message"]


def test_port_of_unit_in_etc_stays_high(sec, monkeypatch):
    """Jednotku v /etc/systemd/system muze zalozit kdokoli s rootem."""
    ev = _new_port(sec, monkeypatch, "/etc/systemd/system/navidrome.service", "enabled", uid="0")
    assert ev[0]["severity"] == "high"
    assert "tcp:4533 navidrome (user root, navidrome.service)" in ev[0]["message"]


def test_port_of_process_outside_service_high(sec, monkeypatch):
    ev = _new_port(sec, monkeypatch, "", "", cgroup="0::/user.slice/user-1001.slice/session-3.scope\n")
    assert ev[0]["severity"] == "high"
    assert "tcp:4533 navidrome (user music)" in ev[0]["message"]


def test_port_list_in_original_form(sec, monkeypatch):
    """Sentinel z textu cte porty (katalog vet, navrh allowed_ports)."""
    ev = _new_port(sec, monkeypatch, "/usr/lib/systemd/system/navidrome.service", "enabled")
    assert "initialization: ['tcp:4533']. Owners:" in ev[0]["message"]


def test_default_settle_is_15_minutes(sec, monkeypatch):
    """Ten minutes after boot services may still be starting: no baseline yet."""
    _fake_open(monkeypatch, uptime="600.0 1.0")
    assert sec.check_network_ports() == []
    assert sec.ports_initialized is False


def test_port_shortly_after_boot_is_low(sec, monkeypatch):
    """A port first seen within boot_low_seconds after boot is a slow service: low."""
    ev = _new_port(sec, monkeypatch, "", "", cgroup="0::/user.slice/user-1001.slice/session-3.scope\n",
                    uptime="2000.0 1.0")
    assert ev[0]["severity"] == "low"
    assert "tcp:4533 navidrome (user music, shortly after boot)" in ev[0]["message"]


def test_late_boot_flag_remembers_first_sighting(sec, monkeypatch):
    """The port keeps its 'shortly after boot' status even after the window ends."""
    _new_port(sec, monkeypatch, "", "", cgroup="0::/user.slice/user-1001.slice/session-3.scope\n",
               uptime="2000.0 1.0")
    first = dict(sec._port_first_uptime)
    ev = _new_port(sec, monkeypatch, "", "", cgroup="0::/user.slice/user-1001.slice/session-3.scope\n",
                    uptime="9000.0 1.0")
    assert sec._port_first_uptime == first
    assert ev[0]["severity"] == "low" and "shortly after boot" in ev[0]["message"]


def test_allowed_port_owner_by_process(sec, monkeypatch):
    _fake_open(monkeypatch)
    sec.config["checks"]["security"]["allowed_port_owners"] = ["navidrome"]
    assert sec._get_listening_ports() == {"tcp:8090"}


def test_allowed_port_owner_by_user(sec, monkeypatch):
    import pwd
    real = builtins.open

    def fake(path, *a, **k):
        if path == "/proc/uptime":
            return io.StringIO("10000.0 1.0")
        if path == "/proc/sys/net/ipv4/ip_local_port_range":
            return io.StringIO("32768\t60999")
        if path == "/proc/5/status":
            return io.StringIO("Name:\topen-webui\nUid:\t1002\t1002\t1002\t1002\n")
        if path.startswith("/proc/") and path.endswith("/status"):
            return io.StringIO("Uid:\t0\t0\t0\t0\n")
        return real(path, *a, **k)
    monkeypatch.setattr(builtins, "open", fake)
    monkeypatch.setattr(pwd, "getpwuid", lambda u: type("P", (), {"pw_name": "webui" if u == 1002 else "root"})())
    sec.config["checks"]["security"]["allowed_port_owners"] = ["user:webui"]
    assert sec._get_listening_ports() == {"tcp:4533"}
