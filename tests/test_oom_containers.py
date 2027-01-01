"""OOM in containers: the kernel log is not there, the cgroup counts the kills itself (issue #34)."""
import json
import subprocess

import pytest

import checks.kernel as k

KILL = "Out of memory: Killed process 42 (x) total-vm:1kB\n"


@pytest.fixture
def host(agent, monkeypatch, tmp_path):
    """A host whose journal has no kernel lines; `h.dmesg` is (returncode, output), `h.ran` what was started."""
    class H:
        dmesg, ran, now, container = (1, ""), [], 1000.0, False
        events = tmp_path / "memory.events"

        def cycle(self):
            return agent.check_oom_killer_events()

        def kills(self, n):
            self.events.write_text("low 0\nhigh 0\nmax 7\noom 3\noom_kill %d\noom_group_kill 0\n" % n)
    h = H()
    h.ran, h.agent = [], agent

    def run(argv, **kw):
        h.ran.append(argv[0])
        if argv[0] == "dmesg":
            return subprocess.CompletedProcess(argv, h.dmesg[0], h.dmesg[1])
        return subprocess.CompletedProcess(argv, 0, "")        # journalctl -k: success, nothing, no cursor
    monkeypatch.setattr(k.subprocess, "run", run)
    monkeypatch.setattr(k, "in_container", lambda: h.container)
    monkeypatch.setattr(k, "CGROUP_MEMORY_EVENTS", str(h.events))
    monkeypatch.setattr(k.time, "monotonic", lambda: h.now)
    agent.config = {"checks": {"kernel": {"monitor_oom": True}}, "agent_core": {"state_file": str(tmp_path / "state.json")}}
    agent.state_file = str(tmp_path / "state.json")
    agent.last_oom_count, agent.oom_initialized = 0, False
    return h


def _statuses(events):
    return [e["status"] for e in events]


def test_container_counts_from_the_cgroup_and_starts_nothing(host):
    host.container = True
    host.kills(2)
    assert host.cycle() == []                                  # first look is the baseline
    assert _statuses(host.cycle()) == ["OK"]
    assert host.cycle() == []
    host.kills(5)
    events = host.cycle()
    assert _statuses(events) == ["CRITICAL"] and "3 processes" in events[0]["message"]
    assert host.cycle() == []                                  # the finding stays for a day
    host.agent.events_shown["kernel:oom_events"]["at"] -= 90000
    assert _statuses(host.cycle()) == ["OK"]
    assert host.ran == []


def test_container_restart_resets_the_counter(host):
    host.container = True
    host.agent.oom_cgroup_kills = 9
    host.kills(1)
    events = host.cycle()
    assert _statuses(events) == ["CRITICAL"] and "1 processes" in events[0]["message"]


def test_bare_metal_ignores_the_cgroup_file(host):
    host.kills(5)
    host.dmesg = (0, "")
    host.cycle()
    host.kills(9)
    assert _statuses(host.cycle()) == ["OK"]
    assert "dmesg" in host.ran


def test_dmesg_still_counts_where_it_works(host):
    host.dmesg = (0, "")
    assert host.cycle() == []
    host.dmesg = (0, KILL)
    assert _statuses(host.cycle()) == ["CRITICAL"]


@pytest.mark.parametrize("container", [False, True])           # in a container: without a readable counter
def test_unreadable_kernel_log_is_said_once_and_asked_hourly(host, container):
    host.container = container
    assert host.cycle() == [] and host.cycle() == []           # never "OK" for a log nobody read
    events = host.cycle()
    assert _statuses(events) == ["INFO"] and "not monitored" in events[0]["message"]
    for _ in range(5):
        host.now += 60
        assert host.cycle() == []
    assert host.ran.count("dmesg") == 3
    host.now += 3600
    assert host.cycle() == []
    assert host.ran.count("dmesg") == 4
    host.dmesg = (0, "")                                       # it can be read again: say so
    host.now += 3600
    host.cycle()
    assert _statuses(host.cycle()) == ["OK"]


def test_one_failure_does_not_stop_the_asking(host):
    host.dmesg = (0, "")
    host.cycle()
    for _ in range(4):
        host.dmesg = (1, "")
        host.cycle()
        host.cycle()
        host.dmesg = (0, "")
        host.cycle()
    assert host.ran.count("dmesg") == 13


def test_counter_survives_an_agent_restart(host):
    from sentinel_agent import SentinelAgent
    host.container = True
    host.kills(4)
    host.cycle()
    a = host.agent
    a.hostname, a.agent_version, a.active_issues, a.response_history = "h", "1", {}, []
    for name in ("critical_file_hashes", "persistence_file_hashes", "priv_groups_baseline"):
        setattr(a, name, {})
    a.suid_baseline, a.module_baseline = set(), set()
    a._save_state()
    with open(a.state_file) as f:
        assert json.load(f)["oom_cgroup_kills"] == 4
    b = SentinelAgent.__new__(SentinelAgent)
    b.state_file, b.hostname = a.state_file, "h"
    b._load_state()
    assert b.oom_cgroup_kills == 4
