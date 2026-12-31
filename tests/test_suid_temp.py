"""Findings about SUID files in temporary directories closed to the agent: only root sees when they are gone."""
import os
from unittest import mock

import pytest

import root_helper as h
from checks import cpu_total, host_busy, security_files
from test_load_shed import _suspicious_agent

NONE = {"files": [], "complete": True, "left_out": 0}
SEEN = {"files": [[1000, 5, "/tmp/closed/sh"]], "complete": True, "left_out": 0}


@pytest.fixture
def busy(agent, monkeypatch):
    """An agent without root on a busy host; `there` says whether the file still exists."""
    _suspicious_agent(agent)
    agent.suid_cycle_counter, agent.suid_baseline_initialized = 1, True
    there, asked, real = [True], [], os.lstat

    def lstat(path, *a, **k):
        if str(path).startswith("/tmp/closed"):
            raise PermissionError(13, "closed", path)
        return real(path, *a, **k)

    def privileged(command, args=None, timeout=None):
        if command == "suid_files":
            asked.append(args)
        return None if there[0] is None else {"temp": SEEN if there[0] else NONE}
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr("checks.privileged", privileged)
    monkeypatch.setattr("checks.host_busy", lambda config: True)
    monkeypatch.setattr(security_files, "find_suid", lambda *a, **k: dict(NONE))
    return agent, there, asked


def _status(agent):
    return [e["status"] for e in agent.check_suspicious_activity() if e["target"] == "suid_binaries"]


def test_the_finding_ends_in_the_next_cycle_also_on_a_busy_host(busy):
    agent, there, asked = busy
    agent._suid_temp = SEEN
    assert _status(agent) == ["CRITICAL"]
    there[0] = False
    assert _status(agent) == ["OK"]
    asked.clear()
    _status(agent)
    assert asked == []                                          # nothing to ask root about any more


def test_a_silent_helper_ends_nothing(busy):
    agent, there, _asked = busy
    agent._suid_temp = SEEN
    there[0] = None
    assert agent._suid_in_temp()[0] == ["/tmp/closed/sh"]


def test_a_busy_host_puts_off_the_large_scan_only(busy):
    agent, _there, asked = busy
    agent.suid_cycle_counter = 0
    for _ in range(11):
        agent._suid_temp = None
        agent.check_suspicious_activity()
    agent._scan_suid_files.assert_not_called()
    assert asked == [{"mount": "temp"}] * 2                     # in the first and the eleventh cycle


def test_the_helper_looks_only_where_it_was_asked(monkeypatch):
    seen = []
    monkeypatch.setattr(security_files, "HOST_ROOT", "")
    monkeypatch.setattr(security_files, "find_suid", lambda roots, limit, **k: seen.append((roots, k)) or dict(NONE))
    assert h.suid_files({"mount": "temp"})["temp"] == NONE
    assert seen == [(list(security_files.TEMP_DIRS), {"modes": ("4000",)})]
    with pytest.raises(ValueError):
        h.suid_files({"mount": "/tmp"})


def test_find_is_asked_for_the_real_bits(monkeypatch):
    argv = []
    monkeypatch.setattr(security_files, "low_priority", lambda a: argv.extend(a) or ["true"])
    security_files.find_suid(["/x"], 5)
    assert "-4000" in argv and "-2000" in argv


def test_a_container_compares_the_load_with_the_processors_of_its_host():
    with mock.patch("checks.os.cpu_count", return_value=1), mock.patch("checks.os.getloadavg", return_value=(4.2, 4, 4)):
        for present, count, is_busy in (("0-5\n", 6, False), ("0,2-3\n", 3, True), ("junk", 1, True)):
            with mock.patch("builtins.open", mock.mock_open(read_data=present)):
                assert (cpu_total(), host_busy({})) == (count, is_busy)
