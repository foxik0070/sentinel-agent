"""The agent reports its own CPU share, memory and threads as metrics, so a misbehaving agent shows up on the server."""
import os
from unittest import mock

import sentinel_agent


def _times(user, system):
    return os.times_result((user, system, 0.0, 0.0, 0.0))


def test_cpu_share_is_taken_between_two_cycles(agent):
    with mock.patch("sentinel_agent.time.monotonic", side_effect=[100.0, 160.0]), \
         mock.patch("sentinel_agent.os.times", side_effect=[_times(1.0, 0.5), _times(7.0, 3.5)]):
        assert "agent_cpu_pct" not in agent._self_usage()          # nothing to compare with yet
        # 60 s later the process used 9 s of CPU -> 15 % of one core
        assert agent._self_usage()["agent_cpu_pct"] == 15.0


def test_memory_and_threads_come_from_proc_status(agent):
    status = "Name:\tpython3\nVmRSS:\t   51200 kB\nThreads:\t3\n"
    with mock.patch("builtins.open", mock.mock_open(read_data=status)):
        m = agent._self_usage()
    assert m["agent_rss_mb"] == 50 and m["agent_threads"] == 3


def test_unreadable_proc_status_gives_no_metrics_and_no_error(agent):
    with mock.patch("builtins.open", side_effect=OSError):
        m = agent._self_usage()
    assert "agent_rss_mb" not in m and "agent_threads" not in m


def test_cycle_sends_the_metrics(agent):
    agent.config = {"intervals": {}}
    agent.pending_metrics = {}
    agent.last_reported_states = {}
    with mock.patch.object(sentinel_agent.SentinelAgent, "_self_usage", return_value={"agent_cpu_pct": 4.2, "agent_rss_mb": 40}):
        agent._cycle_duration(3.0, {})
    assert agent.pending_metrics["agent_cpu_pct"] == 4.2 and agent.pending_metrics["agent_rss_mb"] == 40
