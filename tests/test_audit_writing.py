"""auditd runs but writes nothing, and ausearch that finds nothing without saying so."""
import os
import sys
import time
from types import SimpleNamespace
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import root_helper as h
from checks import apply_severity_policy, decoy, tokenwatch
from checks import tamper as t

DAY = 86400


# ── ausearch without a match ────────────────────────────────────────────────
# ausearch 4.0.2 with --input-logs, --raw and -ts recent ends with 1 and says nothing at all (found live)
@pytest.mark.parametrize("rc,err,ok", [(1, "", True), (1, "<no matches>\n", True), (0, "", True),
                                       (1, "Error opening config file (Permission denied)\n", False),
                                       (2, "", False), (-9, "", False)])
def test_ausearch_without_matches_is_not_a_failure(tmp_path, rc, err, ok):
    result = SimpleNamespace(returncode=rc, stdout="", stderr=err)
    rules = SimpleNamespace(returncode=0, stdout="-w /x -k decoy_ct101 -k sentinel_agent_cfg\n")
    with mock.patch.object(decoy, "PVE_LXC_DIR", str(tmp_path)), \
            mock.patch.object(decoy, "_run", return_value=rules), \
            mock.patch.object(decoy, "_ausearch", return_value=result):
        assert decoy.read_ct_events() == {"ok": ok, "events": []}
    with mock.patch.object(tokenwatch.subprocess, "run",
                           lambda argv, **kw: rules if argv[0] == "auditctl" else result):
        assert (tokenwatch.read_events()["raw"] is not None) is ok


# ── what the configuration and the file say ─────────────────────────────────
def state_of(tmp_path, conf, age=10, log=True):
    path = tmp_path / "audit.log"
    if log:
        path.write_text("x")
        os.utime(str(path), (time.time() - age, time.time() - age))
    conf_file = tmp_path / "auditd.conf"
    conf_file.write_text("# log_file = /nowhere\nlog_file = %s\n%s" % (path, conf))
    with mock.patch.object(t, "AUDIT_CONF", str(conf_file)):
        return t.audit_log_state()


def test_state_reads_the_configured_file(tmp_path):
    s = state_of(tmp_path, "write_logs = yes\nlog_format = ENRICHED\n", age=100)
    assert s["judge"] and s["path"] == str(tmp_path / "audit.log")
    assert 90 < time.time() - s["mtime"] < 200


def test_state_of_a_missing_log(tmp_path):
    s = state_of(tmp_path, "", log=False)
    assert s["judge"] and s["mtime"] is None


@pytest.mark.parametrize("conf", ["write_logs = no\n", "write_logs=NO\n", "log_format = NOLOG\n",
                                  "local_events = no\n"])
def test_a_daemon_told_not_to_write_is_not_judged(tmp_path, conf):
    assert state_of(tmp_path, conf, age=900 * DAY)["judge"] is False


def test_no_configuration_is_not_judged(tmp_path):
    with mock.patch.object(t, "AUDIT_CONF", str(tmp_path / "none")):
        assert t.audit_log_state()["judge"] is False


def test_an_unreadable_configuration_is_unknown(tmp_path):
    with mock.patch.object(t, "open", side_effect=PermissionError, create=True):
        assert t.audit_log_state() is None


def test_the_helper_offers_the_state():
    assert h.OPERATIONS["audit_log_state"] is h.audit_log_state


# ── the check ───────────────────────────────────────────────────────────────
class Host:
    """The check on a made up host: one call is one hourly look."""

    def __init__(self, agent, tmp_path):
        self.agent, self.clock = agent, 1000.0
        agent.config = {"checks": {}, "agent_core": {"state_file": str(tmp_path / "state.json")}}
        self.running, self.container, self.uid = True, False, 0
        self.state = {"judge": True, "path": "/var/log/audit/audit.log", "mtime": time.time()}

    def look(self, after=3600):
        self.clock += after
        with mock.patch.object(t, "_unit_running", lambda unit: self.running), \
                mock.patch.object(t, "in_container", lambda: self.container), \
                mock.patch.object(t, "audit_log_state", lambda: self.state), \
                mock.patch.object(t.time, "monotonic", lambda: self.clock), \
                mock.patch.object(os, "geteuid", lambda: self.uid), \
                mock.patch("checks.privileged", lambda op: self.state):
            return [(e["plugin"], e["status"], e["message"]) for e in self.agent.check_audit_log_writing()]


@pytest.fixture
def host(agent, tmp_path):
    return Host(agent, tmp_path)


def silent(host, age=30 * DAY):
    host.state = dict(host.state, mtime=time.time() - age)


def test_a_week_of_silence_is_not_yet_a_finding(host):
    silent(host, 6 * DAY)
    assert [s for _, s, _ in host.look() + host.look()] == ["OK"]


def test_silence_is_reported_once_after_a_second_look(host):
    silent(host)
    assert host.look() == []
    (plugin, status, message), = host.look()
    assert (plugin, status) == ("agent_audit_writing", "WARNING")
    assert "/var/log/audit/audit.log has not been written since " in message
    assert host.look() == [] and host.look() == []
    assert apply_severity_policy({"plugin": plugin, "target": "audit_log", "status": status})["status"] == "WARNING"


def test_a_clock_that_jumped_does_not_alarm(host):
    """A host without a real time clock: the file looks old until the next record is written."""
    silent(host)
    assert host.look() == []
    host.state = dict(host.state, mtime=time.time())
    assert [s for _, s, _ in host.look()] == ["OK"]


def test_it_looks_once_an_hour(host):
    silent(host)
    host.look()
    assert host.look(after=60) == []
    assert [s for _, s, _ in host.look(after=3600)] == ["WARNING"]


def test_writing_again_ends_the_finding(host):
    silent(host)
    host.look(), host.look()
    host.state = dict(host.state, mtime=time.time())
    (_, status, message), = host.look()
    assert status == "OK" and "is being written" in message


def test_a_missing_log_is_reported(host):
    host.state = dict(host.state, mtime=None)
    host.look()
    assert "does not exist" in host.look()[0][2]


@pytest.mark.parametrize("change", [{"running": False}, {"container": True},
                                    {"state": {"judge": False, "path": "", "mtime": None}}])
def test_not_judged_says_nothing_and_ends_an_open_finding(host, change):
    silent(host)
    before = dict(vars(host))
    for k, v in change.items():
        setattr(host, k, v)
    assert host.look() == [] and host.look() == []
    host.running, host.container, host.state = before["running"], before["container"], before["state"]
    host.look(), host.look()
    for k, v in change.items():
        setattr(host, k, v)
    (_, status, message), = host.look()
    assert status == "OK" and "no longer checked" in message
    assert host.look() == []


def test_no_answer_of_the_helper_judges_nothing(host):
    host.uid, host.state = 999, None
    seen = [e for _ in range(4) for e in host.look()]
    assert [(p, s) for p, s, _ in seen] == [("agent_root_helper", "WARNING")]


def test_it_can_be_switched_off(host):
    silent(host)
    host.agent.config["checks"] = {"agent_protect": {"audit_writing": False}}
    assert host.look() == [] and host.look() == []


@pytest.mark.parametrize("enabled,active,running", [("enabled", "active", True), ("disabled", "active", False),
                                                    ("enabled", "inactive", False)])
def test_unit_running(enabled, active, running):
    answers = {"is-enabled": enabled, "is-active": active}
    with mock.patch.object(t.subprocess, "run", lambda argv, **kw: SimpleNamespace(stdout=answers[argv[1]] + "\n")):
        assert t._unit_running("auditd") is running
