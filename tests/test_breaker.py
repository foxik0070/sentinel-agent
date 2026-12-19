"""A failing or hanging check must not take the others (or the heartbeat) with it."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks.breaker import Breaker, settings


class Clock:
    t = 0.0
    def __call__(self): return self.t


def mk(**o):
    c = Clock()
    return Breaker(dict(enabled=True, slow_sec=10, failures=3, pause_min=60, **o), clock=c), c


def test_three_failures_in_a_row_pause_the_check():
    b, c = mk()
    for _ in range(2):
        b.record("x", 0.1, True)
    assert not b.paused("x")
    b.record("x", 0.1, True)
    assert b.paused("x") and b.paused_names() == ["x"]
    assert b.why["x"] == "failed"


def test_one_good_run_resets_the_count():
    b, c = mk()
    b.record("x", 0.1, True); b.record("x", 0.1, True)
    b.record("x", 0.1, False)                         # a good run
    b.record("x", 0.1, True); b.record("x", 0.1, True)
    assert not b.paused("x")


def test_slow_runs_count_but_a_rare_slow_one_does_not():
    b, c = mk()
    b.record("heavy", 300, False)                     # a weekly job that is slow once
    b.record("heavy", 0.0, False)                     # skipped (fast) in between
    b.record("heavy", 300, False)
    assert not b.paused("heavy")
    for _ in range(3):
        b.record("hang", 300, False)
    assert b.paused("hang") and b.why["hang"] == "too slow"


def test_pause_ends_and_the_check_gets_one_more_chance():
    b, c = mk()
    for _ in range(3):
        b.record("x", 0.1, True)
    c.t = 3599
    assert b.paused("x")
    c.t = 3601
    assert not b.paused("x")                          # runs again
    b.record("x", 0.1, True)                          # still bad: paused again at once
    assert b.paused("x")
    c.t = 3601 + 3601
    assert not b.paused("x")
    b.record("x", 0.1, False)                         # recovered
    assert not b.paused("x") and b.paused_names() == []


def test_disabled_breaker_never_pauses():
    b = Breaker(dict(enabled=False, slow_sec=1, failures=1, pause_min=1))
    for _ in range(5):
        b.record("x", 100, True)
    assert not b.paused("x")


def test_finding_names_the_checks_and_nothing_that_changes():
    b, c = mk()
    assert b.finding()[0] == "OK"
    for n in ("b_check", "a_check"):
        for _ in range(3):
            b.record(n, 0, True)
    s, m = b.finding()
    assert s == "WARNING" and "a_check, b_check" in m
    c.t = 10
    assert b.finding() == (s, m)                      # same text a cycle later: the delta filter stays quiet


def test_settings_are_validated():
    assert settings({})["failures"] == 3
    s = settings({"agent_core": {"check_breaker": {"failures": "x", "slow_sec": -5, "pause_min": 5, "enabled": False}}})
    assert s["failures"] == 3 and s["slow_sec"] == 120.0 and s["pause_min"] == 5.0 and s["enabled"] is False


def test_agent_cycle_survives_a_check_that_raises(monkeypatch):
    import sentinel_agent as m
    from checks import registered_check_names
    a = m.SentinelAgent.__new__(m.SentinelAgent)
    a.config = {}
    a.last_reported_states = {}
    a.pending_metrics = {}
    a.should_report = lambda k, msg: True
    names = registered_check_names()
    for n in names:
        monkeypatch.setattr(m.SentinelAgent, n, lambda self: [], raising=False)
    monkeypatch.setattr(m.SentinelAgent, names[0], lambda self: (_ for _ in ()).throw(RuntimeError("boom")), raising=False)
    monkeypatch.setattr(m.SentinelAgent, names[1], lambda self: [{"plugin": "p", "target": "t", "status": "OK", "message": "m"}], raising=False)
    for _ in range(3):
        ev = a.run_cycle()                            # does not raise, the second check still delivers
        assert any(e["plugin"] == "p" for e in ev)
    ev = a.run_cycle()
    assert any(e["plugin"] == "agent_check_breaker" and names[0] in e["message"] for e in ev) or names[0] in a._breaker.paused_names()
