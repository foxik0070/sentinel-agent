"""The failed-login check finds its log by itself: the ssh service is `sshd` on Red Hat and `ssh` on Debian, and a
machine without the journal keeps the log in /var/log/auth.log (Debian) or /var/log/secure (Red Hat)."""
import subprocess
from unittest import mock

from checks.security import SecurityChecks

FAIL = [f"sshd[{i}]: Failed password for root from 192.0.2.5 port 22 ssh2" for i in range(1, 5)]


def _agent(agent, **auth):
    cfg = {"enabled": True, "window_minutes": 60, "threshold": 3}
    cfg.update(auth)
    agent.config = {"checks": {"security": {"auth_failures": cfg}}}
    return agent


def _journal(units):
    """journalctl that has lines only for the listed units; records which units were asked for."""
    asked = []

    def run(cmd, **kw):
        named = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-u"]
        asked.extend(u for u in named if u not in asked)
        return subprocess.CompletedProcess(cmd, 0, "\n".join(FAIL) if units & set(named) else "", "")
    return run, asked


def test_debian_unit_is_found_when_sshd_has_no_log(agent):
    run, asked = _journal({"ssh"})
    with mock.patch("checks.security_auth.subprocess.run", run):
        ev = SecurityChecks.check_auth_failures(_agent(agent))
    assert asked == ["sshd", "ssh"] and ev and ev[0]["status"] == "WARNING"


def test_the_configured_unit_is_the_only_one_asked(agent):
    run, asked = _journal({"mysshd"})
    with mock.patch("checks.security_auth.subprocess.run", run):
        ev = SecurityChecks.check_auth_failures(_agent(agent, unit="mysshd"))
    assert asked == ["mysshd"] and ev and ev[0]["status"] == "WARNING"


def test_without_the_journal_the_usual_log_file_is_read(agent, tmp_path):
    f = tmp_path / "auth.log"
    f.write_text("\n".join(FAIL) + "\n")
    run, _ = _journal(set())
    with mock.patch("checks.security_auth.subprocess.run", run), \
         mock.patch("checks.security_auth.AUTH_LOG_FILES", [str(tmp_path / "missing"), str(f)]):
        ev = SecurityChecks.check_auth_failures(_agent(agent))
    assert ev and ev[0]["status"] == "WARNING"


def test_a_configured_log_path_wins_over_the_usual_files(agent, tmp_path):
    mine = tmp_path / "mine.log"
    mine.write_text("sshd[1]: Failed password for root from 192.0.2.5 port 22 ssh2\n")      # below the threshold
    usual = tmp_path / "auth.log"
    usual.write_text("\n".join(FAIL) + "\n")
    run, _ = _journal(set())
    with mock.patch("checks.security_auth.subprocess.run", run), \
         mock.patch("checks.security_auth.AUTH_LOG_FILES", [str(usual)]):
        ev = SecurityChecks.check_auth_failures(_agent(agent, log_path=str(mine)))
    assert ev and ev[0]["status"] == "OK"


def test_no_source_at_all_stays_silent(agent):
    run, _ = _journal(set())
    with mock.patch("checks.security_auth.subprocess.run", run), \
         mock.patch("checks.security_auth.AUTH_LOG_FILES", ["/nonexistent/a", "/nonexistent/b"]):
        assert SecurityChecks.check_auth_failures(_agent(agent)) == []
