"""The agent reports when the check cycle takes longer than the limit, and which check.

On one host the cycle took ~7 min: the server saw the agent "newly connected"
every 7 min and offline in between, and the cause could not be found."""
from unittest import mock


def _cycle(agent, durations, limit=150):
    agent.config = {"intervals": {"cycle_warn_sec": limit}}
    agent.pending_metrics = {}
    clock = {"t": 0.0}
    names = list(durations)

    def check(name_):
        def f():
            clock["t"] += durations[name_]
            return []
        return f
    for name_ in names:
        setattr(agent, name_, check(name_))
    with mock.patch("sentinel_agent.registered_check_names", return_value=names), \
         mock.patch("sentinel_agent.time.monotonic", side_effect=lambda: clock["t"]):
        return agent.run_cycle()


def _event(ev):
    return [e for e in ev if e["plugin"] == "agent_cycle_monitor"]


def test_slow_cycle_reports_slowest(agent):
    agent.last_reported_states = {}
    ev = _cycle(agent, {"check_a": 2, "check_b": 380, "check_c": 45})
    u = _event(ev)
    assert len(u) == 1 and u[0]["status"] == "WARNING"
    assert "check_b" in u[0]["message"] and u[0]["message"].index("check_b") < u[0]["message"].index("check_c")
    assert agent.pending_metrics["agent_cycle_sec"] == 427
    assert agent.pending_metrics["agent_check_sec:check_b"] == 380


def test_same_cause_not_sent_again(agent):
    agent.last_reported_states = {}
    _cycle(agent, {"check_a": 2, "check_b": 380})
    ev = _cycle(agent, {"check_a": 3, "check_b": 395})   # jina cisla, stejna pricina
    assert _event(ev) == []


def test_fast_cycle_after_slow_reports_ok(agent):
    agent.last_reported_states = {}
    _cycle(agent, {"check_a": 2, "check_b": 380})
    ev = _cycle(agent, {"check_a": 2, "check_b": 5})
    assert [e["status"] for e in _event(ev)] == ["OK"]
    assert "agent_check_sec:check_b" not in agent.pending_metrics


def test_fast_cycle_from_start_sends_nothing(agent):
    agent.last_reported_states = {}
    assert _event(_cycle(agent, {"check_a": 2})) == []
