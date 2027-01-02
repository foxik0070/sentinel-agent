"""Findings of the review before 2027.01.004."""
import subprocess


def _done(out="", code=0):
    return subprocess.CompletedProcess([], code, stdout=out, stderr="")


def test_later_web_types_do_not_take_the_place_of_the_scripts(agent, tmp_path):
    (tmp_path / "a.py").write_text("x")
    (tmp_path / "b.sh").write_text("x")
    (tmp_path / "z.php").write_text("x")
    found, truncated, _ = agent._web_scan([str(tmp_path)], 1)
    assert str(tmp_path / "z.php") in found and truncated


def _ports(agent, monkeypatch, rows):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _done("State Local Peer\n" + rows))
    agent.config = {"checks": {"security": {"monitor_ports": True}}}
    agent._get_listening_ports()
    return agent._standard_port_events()


def _row(port, users):
    return "tcp LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* %s\n" % (port, users)


def test_a_socket_systemd_holds_for_a_unit_is_not_another_program(agent, monkeypatch):
    agent.events_shown = {}
    assert _ports(agent, monkeypatch, _row(22, 'users:(("systemd",pid=1,fd=90))')
                  + _row(80, 'users:(("nginx",pid=9,fd=3))')) == []
    # the first login starts sshd, which gets the socket that systemd goes on holding
    assert _ports(agent, monkeypatch, _row(22, 'users:(("sshd",pid=800,fd=3),("systemd",pid=1,fd=90))')
                  + _row(80, 'users:(("nginx",pid=9,fd=3))')) == []


def test_no_baseline_of_standard_ports_while_owners_cannot_be_seen(agent, monkeypatch):
    agent.events_shown = {}
    assert _ports(agent, monkeypatch, _row(80, "") + _row(5000, "")) == []
    assert _ports(agent, monkeypatch, _row(80, 'users:(("nginx",pid=9,fd=3))')) == []     # the baseline
    events = _ports(agent, monkeypatch, _row(80, 'users:(("nc",pid=10,fd=3))'))
    assert "tcp:80 nc (before: nginx)" in events[0]["message"]


def test_module_loading_switched_off_is_no_finding(agent, tmp_path, monkeypatch):
    monkeypatch.setattr("checks.security_hardening.in_container", lambda: False)
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}}
    agent.KERNEL_SYS = str(tmp_path)
    for value in ("/bin/false", "/bin/true", "/usr/bin/false", "/dev/null"):
        (tmp_path / "modprobe").write_text(value + "\n")
        assert agent.check_kernel_settings() == []


def test_timer_in_a_container_is_measured_by_the_clock_of_systemd(agent, monkeypatch):
    # a container has its own /proc/uptime, while systemd counts the last run on the host's monotonic clock
    monkeypatch.setattr("checks.system.in_container", lambda: True)
    monkeypatch.setattr("checks.system.time.monotonic", lambda: 100 * 86400.0)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _done(
        "LoadState=loaded\nActiveState=active\nLastTriggerUSecMonotonic=13w 1d\n"))
    monkeypatch.setattr(agent, "_uptime", lambda: 3600.0)
    agent.config = {"checks": {"system": {"timers": [{"name": "backup", "max_age_hours": 48}]}}}
    assert agent.check_timers()[0]["status"] == "WARNING"
