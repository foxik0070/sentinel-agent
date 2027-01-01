"""A service that keeps restarting (systemd's NRestarts) is a finding of its own, with the name of the service."""
import subprocess
from unittest import mock

from checks.system import SystemChecks

OUT = ("Id=nginx.service\nNRestarts=0\n\n"
       "Id=worker.service\nNRestarts=12\n\n"
       "Id=cron.service\nNRestarts=5\n\n"
       "Id=session-1.scope\nNRestarts=99\n\n"
       "Id=odd.service\nNRestarts=\n")


def _run(out=OUT, code=0):
    return mock.patch("checks.system.subprocess.run",
                      return_value=subprocess.CompletedProcess([], code, out, ""))


def _cfg(agent, **kw):
    agent.config = {"checks": {"system": dict({"monitor_service_restarts": True}, **kw)}}
    agent.last_reported_states = {}
    return agent


def test_off_by_default(agent):
    agent.config = {"checks": {"system": {}}}
    assert SystemChecks.check_service_restarts(agent) == []


def test_lists_services_at_or_over_the_threshold(agent):
    with _run():
        ev = SystemChecks.check_service_restarts(_cfg(agent))
    assert ev[0]["plugin"] == "agent_service_restarts" and ev[0]["status"] == "WARNING"
    assert "worker.service" in ev[0]["message"] and "cron.service" in ev[0]["message"]
    assert "nginx.service" not in ev[0]["message"] and "session-1" not in ev[0]["message"]


def test_threshold_and_ignore_are_configurable(agent):
    with _run():
        ev = SystemChecks.check_service_restarts(_cfg(agent, service_restarts_warn=10, service_restarts_ignore=["worker.*"]))
    assert [e["status"] for e in ev] == ["OK"]


def test_the_message_does_not_change_with_the_count(agent):
    a = _cfg(agent)
    with _run():
        first = SystemChecks.check_service_restarts(a)[0]["message"]
    a.last_reported_states = {}
    with _run(OUT.replace("NRestarts=12", "NRestarts=40")):
        assert SystemChecks.check_service_restarts(a)[0]["message"] == first


def test_same_state_is_not_sent_again_and_recovery_closes_it(agent):
    a = _cfg(agent)
    with _run():
        assert SystemChecks.check_service_restarts(a)
        assert SystemChecks.check_service_restarts(a) == []
    with _run("Id=nginx.service\nNRestarts=0\n"):
        ev = SystemChecks.check_service_restarts(a)
    assert ev[0]["status"] == "OK"


def test_a_failing_systemctl_reports_nothing(agent):
    with _run("", code=1):
        assert SystemChecks.check_service_restarts(_cfg(agent)) == []
