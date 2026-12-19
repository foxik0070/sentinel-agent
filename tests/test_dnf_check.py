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
