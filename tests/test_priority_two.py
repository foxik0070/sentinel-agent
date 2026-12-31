"""Current user load, journal lines of a failing unit, ping that cannot run, coverage, --doctor and --check."""
import subprocess
from unittest import mock

import pytest

import doctor
import sentinel_agent as m
from checks import coverage, services, system


def _agent(config):
    agent = m.SentinelAgent.__new__(m.SentinelAgent)
    agent.config = config
    agent.flap_counts, agent.last_reported_states, agent.hostname = {}, {}, "host"
    return agent


def _done(out="", rc=0, err=""):
    return subprocess.CompletedProcess([], rc, out, err)


def test_user_load_is_what_was_used_since_the_previous_cycle(monkeypatch):
    agent = _agent({"checks": {"user_load": {"enabled": True, "cpu_percent": 150}}})
    samples = ["1 idle 90000 100\n2 busy 10 100\n", "1 idle 90000 100\n2 busy 110 100\n3 busy 100 100\n"]
    clock = iter([100.0, 160.0])
    monkeypatch.setattr(system.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(system.subprocess, "run", lambda *a, **k: _done(samples.pop(0)))
    agent.last_reported_states["user_load:busy"] = "over"
    assert agent.check_user_load() == []          # the first sample says nothing, also no "back to normal"
    events = agent.check_user_load()              # 200 CPU seconds in 60: a long idle process does not count
    assert [e["target"] for e in events] == ["busy"]


def test_a_failing_service_brings_redacted_journal_lines(monkeypatch):
    def run(argv, **kw):
        if argv[0] == "journalctl":
            return _done("start\nfailed: password=abc~def\n")
        return _done("failed\n", 3)
    monkeypatch.setattr(services.subprocess, "run", run)
    agent = _agent({"checks": {"services": [{"name": "example"}], "service_confirm_count": 1}})
    event = agent.check_services()[0]
    assert "Last journal lines: start | failed: password" + "=" in event["message"] and "abc~def" not in event["message"]
    assert agent.check_services() == []           # the lines are not part of what is compared
    agent.config["checks"]["service_journal_lines"] = 0
    assert services.journal_tail(agent.config, "example") == ""


@pytest.mark.parametrize("answer", [_done(rc=2, err="ping: socket: Operation not permitted"), FileNotFoundError()])
def test_ping_that_cannot_run_is_not_an_unreachable_target(monkeypatch, answer):
    def run(*a, **k):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(system.subprocess, "run", run)
    agent = _agent({"checks": {"network": {"monitor_reachability": True, "ping_gateway": False,
                                           "ping_targets": ["192.0.2.7"]}}})
    message = agent.check_network_reachability()[0]["message"]
    assert "cannot be run" in message and "unreachable" not in message


def test_coverage_is_sent_when_it_changes(monkeypatch):
    monkeypatch.setattr(coverage.shutil, "which", lambda tool, path=None: None if tool == "smartctl" else tool)
    agent = _agent({"checks": {"storage": {"enabled": True, "monitor_disk_health": True}, "services": [{"name": "a"}]}})
    report = coverage.payload(agent)
    assert {"storage", "storage.monitor_disk_health", "services", "decoy"} <= set(report["enabled"])
    assert report["missing"] == {"storage.monitor_disk_health": "smartctl is not installed"}
    assert coverage.payload(agent)["hash"] == report["hash"]          # until it is delivered
    coverage.sent(agent, report)
    assert coverage.payload(agent) is None
    agent._helper_fails = {"containers": 3}
    assert coverage.payload(agent)["failing"] == ["containers"]


def test_doctor_as_root_takes_the_rights_of_the_service(monkeypatch):
    calls = []
    monkeypatch.setattr(doctor.os, "geteuid", lambda: 0)
    for name in ("initgroups", "setgid", "setuid"):
        monkeypatch.setattr(doctor.os, name, lambda *a, _n=name: calls.append(_n))
    with mock.patch("pwd.getpwnam", return_value=mock.Mock(pw_uid=999, pw_gid=999)):
        assert doctor.become_service_user(run=lambda *a, **k: _done("sentinel-agent\n"))
        assert calls == ["initgroups", "setgid", "setuid"]
        del calls[:]
        assert not doctor.become_service_user(run=lambda *a, **k: _done("root\n"))      # the service runs as root
        assert calls == []


def test_doctor_names_missing_programs_and_silent_helpers(monkeypatch):
    monkeypatch.setattr(coverage.shutil, "which", lambda tool, path=None: None)
    monkeypatch.setattr(doctor, "_helper_answers", lambda path: "act" not in path)
    monkeypatch.setattr(doctor, "_service", lambda: (doctor.OK, "service", "running"))
    found = {name: level for level, name, _ in doctor.installation({"checks": {"security": {"monitor_ports": True}}}, False)}
    assert found["root helper read"] == "OK" and found["root helper act"] == "WARN"
    assert found["check security.monitor_ports"] == "WARN" and "version" in found


def test_one_check_alone(monkeypatch, capsys):
    agent = _agent({})
    monkeypatch.setattr(m, "registered_check_names", lambda: ["check_one", "check_two"])
    agent.check_one = lambda: [{"plugin": "p", "target": "t", "status": "OK", "message": "m"}]
    agent.check_two = lambda: pytest.fail("not asked for")
    agent.pending_metrics = {}
    assert agent.run_dry("one") == 0
    out = capsys.readouterr().out
    assert '"plugin": "p"' in out and "1 event(s) from 1 checks" in out
    assert agent.run_dry("nothing") == 2
    assert "one, two" in capsys.readouterr().out
