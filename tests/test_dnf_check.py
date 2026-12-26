"""Update check on RHEL: a dnf error must not mean "up to date"."""
from unittest import mock


def _run(rc, out="", err=""):
    return mock.Mock(returncode=rc, stdout=out, stderr=err)


def _updates(agent, answers):
    agent.os_family = "rhel"
    agent.config = {"checks": {"security": {"check_system_updates": True}}}
    def fake_run(cmd, **kw):
        if "updateinfo" in cmd:
            return answers.get("ui", _run(0))
        if cmd[:2] == ["rpm", "-q"]:
            return _run(1)
        return answers["sec"] if "--security" in cmd else answers["all"]
    with mock.patch("checks.security.subprocess.run", side_effect=fake_run) as run, \
         mock.patch.object(agent, "should_report", return_value=True):
        ev = [e for e in agent.check_security_metrics() if e["plugin"] == "agent_security_vulnerability_scan"]
    return ev, run


def test_dnf_error_reports_nothing(agent):
    ev, _ = _updates(agent, {"sec": _run(1, err="Failed to download metadata for repo 'x'"), "all": _run(1)})
    assert ev == [], "a dnf error must not pass for OK"


def test_unreachable_repo_skipped_and_errors_not_in_journal(agent):
    ev, run = _updates(agent, {"sec": _run(0), "all": _run(0)})
    assert ev and ev[0]["status"] == "OK"
    for c in run.call_args_list:
        if c.args[0][0] != "dnf":
            continue
        assert "--setopt=skip_if_unavailable=True" in c.args[0]
        assert c.kwargs.get("stderr") is not None, "stderr is captured"


LINES_OUT = "openssl.x86_64  1:3.0.7-28.el9  baseos\nkernel-core.x86_64  5.14.0-570.el9  baseos\nkernel-core.x86_64  5.14.0-570.el9  appstream\n"
UI = ("RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n"
      "RLSA-2026:2 Moderate/Sec.  kernel-core-5.14.0-570.el9.x86_64\n"
      "RLSA-2026:3 Critical/Sec.  kernel-core-5.14.0-570.el9.x86_64\n"
      "RLSA-2025:9 Critical/Sec.  glibc-2.34-1.el9.x86_64\n")   # glibc necekaji -> ignorovat


def test_severity_from_advisory(agent):
    ev, _ = _updates(agent, {"sec": _run(100, LINES_OUT), "all": _run(100, LINES_OUT), "ui": _run(0, UI)})
    m = ev[0]["message"]
    assert ev[0]["status"] == "CRITICAL"
    assert "for 2 package(s): 1 Critical, 1 Important" in m
    assert m.index("kernel-core (Critical RLSA-2026:3)") < m.index("openssl (Important RLSA-2026:1)")
    assert "glibc" not in m and m.count("kernel-core") == 1


def test_important_only_is_warning_moderate_only_info(agent):
    ui = "RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n"
    r = "openssl.x86_64  1:3.0.7-28.el9  baseos\n"
    ev, _ = _updates(agent, {"sec": _run(100, r), "all": _run(100, r), "ui": _run(0, ui)})
    assert ev[0]["status"] == "WARNING"
    agent._dnf_cache = None
    ev, _ = _updates(agent, {"sec": _run(100, r), "all": _run(100, r), "ui": _run(0, ui.replace("Important", "Moderate"))})
    assert ev[0]["status"] == "INFO"


def test_result_is_kept_in_cache(agent):
    ev, run = _updates(agent, {"sec": _run(100, LINES_OUT), "all": _run(100, LINES_OUT), "ui": _run(0, UI)})
    ev2, run2 = _updates(agent, {"sec": _run(1), "all": _run(1)})
    assert not any(c.args[0][0] == "dnf" for c in run2.call_args_list)
    assert ev2 and ev2[0]["message"] == ev[0]["message"]


def test_older_kernel_running_reports_reboot(agent):
    from checks import security as sec
    with mock.patch("checks.security.subprocess.run", return_value=_run(0, "kernel-core-9.9.9-1.el9.x86_64  Fri 04 Dec 2026\n")), \
         mock.patch("checks.security.os.uname", return_value=mock.Mock(release="5.14.0-1.el9.x86_64")):
        assert sec._newer_kernel() == "9.9.9-1.el9.x86_64"
    with mock.patch("checks.security.subprocess.run", return_value=_run(0, "kernel-core-5.14.0-1.el9.x86_64  Fri\n")), \
         mock.patch("checks.security.os.uname", return_value=mock.Mock(release="5.14.0-1.el9.x86_64")):
        assert sec._newer_kernel() is None


# ── a slow or failing dnf is not retried every cycle ───────────────────────
import subprocess as _sp
import time as _time


def _timeout_run(cmd, **kw):
    if cmd[:2] == ["rpm", "-q"]:
        return _run(1)
    raise _sp.TimeoutExpired(cmd, kw.get("timeout", 0))


def _check(agent, fake):
    agent.os_family = "rhel"
    agent.config = {"checks": {"security": {"check_system_updates": True}}}
    with mock.patch("checks.security.subprocess.run", side_effect=fake) as run, \
            mock.patch.object(agent, "should_report", return_value=True):
        ev = [e for e in agent.check_security_metrics() if e["plugin"] == "agent_security_vulnerability_scan"]
    return ev, run


def _dnf_calls(run):
    return [c for c in run.call_args_list if c.args[0][0] == "dnf"]


def test_a_timeout_is_not_retried_in_the_next_cycle(agent):
    agent._dnf_cache = None
    agent._dnf_retry_at = 0
    ev, run = _check(agent, _timeout_run)
    assert ev == [] and len(_dnf_calls(run)) == 1, "the first dnf timed out: the others are not tried"
    assert agent._dnf_retry_at > _time.time() + 3 * 3600
    ev, run = _check(agent, _timeout_run)
    assert ev == [] and _dnf_calls(run) == [], "inside the retry window dnf is not started at all"


def test_after_the_window_it_tries_again_and_success_clears_the_mark(agent):
    agent._dnf_cache = None
    agent._dnf_retry_at = _time.time() - 1
    ok = lambda cmd, **kw: _run(0) if cmd[0] == "dnf" else _run(1)      # noqa: E731
    ev, run = _check(agent, ok)
    assert ev and ev[0]["status"] == "OK" and _dnf_calls(run)
    assert agent._dnf_retry_at == 0


def test_inside_the_window_the_last_known_result_is_shown(agent):
    r = "openssl.x86_64  1:3.0.7-28.el9  baseos\n"
    answers = {"sec": _run(100, r), "all": _run(100, r), "ui": _run(0, "RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n")}
    agent._dnf_cache = None
    agent._dnf_retry_at = 0
    ev, _ = _updates(agent, answers)
    assert ev and ev[0]["status"] == "WARNING"
    agent._dnf_cache = (_time.time() - 99999, agent._dnf_cache[1])        # the cache is old, dnf would run again
    agent._dnf_retry_at = _time.time() + 3600
    ev, run = _check(agent, _timeout_run)
    assert ev and ev[0]["status"] == "WARNING" and _dnf_calls(run) == []


def test_a_dnf_failure_also_starts_the_wait(agent):
    agent._dnf_cache = None
    agent._dnf_retry_at = 0
    _updates(agent, {"sec": _run(1, err="Failed"), "all": _run(1)})
    assert agent._dnf_retry_at > _time.time() + 3 * 3600


def test_the_dnf_calls_share_one_time_budget(agent):
    agent._dnf_cache = None
    agent._dnf_retry_at = 0
    seen = []

    def fake(cmd, **kw):
        if cmd[:2] == ["rpm", "-q"]:
            return _run(1)
        seen.append(kw.get("timeout"))
        return _run(100, "openssl.x86_64  1:3.0.7-28.el9  baseos\n") if "updateinfo" not in cmd else _run(0)
    _check(agent, fake)
    assert seen and max(seen) <= 100 + 1, "no single call may get the old 120 s"


# ── the result survives a restart; dnf runs at low priority ────────────────
import json
import os

import pytest

from checks import dnf_cache
from conftest import REAL_LOW_PRIORITY

PENDING = "openssl.x86_64  1:3.0.7-28.el9  baseos\n"


@pytest.fixture
def saved(agent, tmp_path, monkeypatch):
    """An agent with a state directory whose update check has run once; returns a "restart and check again"."""
    stamps = {"rpm": 1000.5, "repos": "a.repo 1"}
    monkeypatch.setattr(dnf_cache, "rpm_database_stamp", lambda: stamps["rpm"])
    monkeypatch.setattr(dnf_cache, "repo_stamp", lambda: stamps["repos"])
    monkeypatch.setattr(dnf_cache, "options", lambda d: [])
    monkeypatch.setattr(dnf_cache, "trim", lambda d: None)
    agent.state_file = str(tmp_path / "state.json")
    agent.agent_version = "1.0"
    answers = {"sec": _run(100, PENDING), "all": _run(100, PENDING),
               "ui": _run(0, "RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n")}
    first, _ = _updates(agent, answers)

    def restart():
        agent._dnf_cache = None
        agent._dnf_rpm_stamp = None
        ev, run = _updates(agent, answers)
        assert [(e["status"], e["message"]) for e in ev] == [(e["status"], e["message"]) for e in first]
        return len(_dnf_calls(run))

    restart.stamps, restart.path = stamps, tmp_path / "dnf-result.json"
    return restart


def test_a_restart_reuses_the_saved_result(saved):
    assert saved() == 0


@pytest.mark.parametrize("change", ["rpm", "repos", "version", "old", "future", "format", "status", "cut", "deep",
                                    "list", "link", "fifo", "owner"])
def test_the_saved_result_is_not_used_when_invalid(agent, saved, monkeypatch, change):
    path = saved.path
    data = json.loads(path.read_text())
    if change == "rpm":
        saved.stamps["rpm"] = 2000.0
    elif change == "repos":
        saved.stamps["repos"] = "a.repo 2"
    elif change == "version":
        agent.agent_version = "1.1"
    elif change in ("old", "future", "format", "status"):
        data.update({"old": {"time": _time.time() - 7 * 3600}, "future": {"time": _time.time() + 3600},
                     "format": {"format": 99}, "status": {"result": ["FINE", "x"]}}[change])
        path.write_text(json.dumps(data))
    elif change in ("cut", "deep", "list"):
        path.write_text({"cut": '{"format": 1', "deep": "[" * 60000, "list": "[1]"}[change])
    elif change == "link":
        os.rename(str(path), str(path) + ".real")
        os.symlink(str(path) + ".real", str(path))
    elif change == "fifo":
        path.unlink()
        os.mkfifo(str(path))
    elif change == "owner":
        uid = os.geteuid()
        monkeypatch.setattr(dnf_cache.os, "geteuid", lambda: uid + 1)
    assert saved() == 3


def test_dnf_runs_at_low_priority_until_that_costs_the_budget(agent, monkeypatch):
    monkeypatch.setattr(dnf_cache, "low_priority", REAL_LOW_PRIORITY)
    monkeypatch.setattr(dnf_cache.shutil, "which", lambda name: "/usr/bin/" + name)
    before = os.getpriority(os.PRIO_PROCESS, 0)
    seen = []

    def slow(cmd, **kw):
        if cmd[:2] == ["rpm", "-q"]:
            return _run(1)
        seen.append(cmd[:cmd.index("dnf")])
        raise _sp.TimeoutExpired(cmd, kw.get("timeout", 0))
    agent._dnf_cache = None
    for _ in range(2):
        agent._dnf_retry_at = 0
        _check(agent, slow)
    assert seen == [["nice", "-n", "19", "ionice", "-c3", "-t"], []]
    assert os.getpriority(os.PRIO_PROCESS, 0) == before


@pytest.fixture(autouse=True)
def _plain_dnf_argv(monkeypatch):
    """The same argv on a machine with dnf as on one without (the wrapper has its own tests, test_dnf_light.py)."""
    monkeypatch.setattr(dnf_cache, "command", lambda: ["dnf"])
