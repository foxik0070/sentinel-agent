"""Transient systemd states: a short "activating" (oneshot from a timer) is not
an outage, but a permanent "activating" (crash/restart loop) is."""
from unittest import mock


def _run(state):
    return mock.Mock(stdout=state + "\n", stderr="", returncode=0)


def _cycle(agent, states, cfg=None):
    agent.config = {"checks": {"services": [{"name": "x.service", **(cfg or {})}],
                               "service_confirm_count": 2}}
    agent.flap_counts = {}
    results = []
    with mock.patch("checks.services.subprocess.run") as run, \
         mock.patch.object(agent, "should_report", return_value=True):
        for st in states:
            run.return_value = _run(st)
            results.append([e["status"] for e in agent.check_services()])
    return results


def test_short_activating_reports_nothing(agent):
    v = _cycle(agent, ["active", "activating", "active", "activating", "active"])
    assert all(s in ([], ["OK"]) for s in v)
    assert not any("CRITICAL" in s for s in v)


def test_trvale_activating_se_nahlasi(agent):
    v = _cycle(agent, ["activating"] * 8)
    assert any("CRITICAL" in s for s in v), "a restart loop must not get lost"


def test_limit_can_be_set(agent):
    v = _cycle(agent, ["activating"] * 3, {"transient_limit": 2})
    assert any("CRITICAL" in s for s in v)
