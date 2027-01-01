"""Every reader of `who` takes the terminal from the same column, also where Debian 13 writes the service before it."""
from unittest import mock

import pytest

from checks import filediff, response, response_ai, security_metrics, selfprotect

# what coreutils 9.7 with systemd-logind writes (Debian 13): an SSH session with a terminal, one without, a console
DEBIAN_13 = ("alice    sshd pts/4   Jan  1 13:16 (192.0.2.7)\n"
             "root     sshd         Jan  1 13:17 (192.0.2.5)\n"
             "root     sshd pts/3   Jan  1 13:16 (192.0.2.5)\n"
             "bob      login tty1   Jan  1 13:00\n")
OLDER = ("alice    pts/4        2027-01-01 13:16 (192.0.2.7)\n"
         "bob      tty1         2027-01-01 13:00\n")


def _who(out):
    return mock.Mock(return_value=mock.Mock(returncode=0, stdout=out))


@pytest.mark.parametrize("out", [DEBIAN_13, OLDER])
def test_the_notice_reaches_the_users_terminal(out):
    with mock.patch.object(response_ai.subprocess, "run", _who(out)):
        assert response.user_ttys("alice") == ["/dev/pts/4"]
        assert response.user_ttys("bob") == ["/dev/tty1"]


def test_a_session_without_a_terminal_gets_no_notice():
    with mock.patch.object(response_ai.subprocess, "run", _who("root     sshd         Jan  1 13:17 (192.0.2.5)\n")):
        assert response.user_ttys("root") == []


def test_who_stopped_the_agent_is_told_with_the_terminal():
    people = selfprotect.SelfProtectChecks._sp_logged_in(_who(DEBIAN_13))
    assert people == ["alice pts/4 (192.0.2.7)", "root sshd (192.0.2.5)", "root pts/3 (192.0.2.5)", "bob tty1"]


def test_the_root_monitor_reports_interactive_sessions_only():
    agent = object.__new__(security_metrics.MetricsChecks)
    agent.config = {"checks": {"security": {"monitor_root_logins": True, "root_login_resolve": False}}}
    agent.should_report = lambda *_a: True
    agent._root_login_info = lambda *_a: {}
    with mock.patch.object(security_metrics.subprocess, "run", _who(DEBIAN_13)):
        events = agent.check_security_metrics()
    assert [(s["tty"], s["ip"], s["since"]) for s in events[0]["sessions"]] == [("pts/3", "192.0.2.5", "Jan  1 13:16")]


def test_the_parser_leaves_an_ordinary_row_alone():
    for row in OLDER.splitlines():
        assert filediff.who_row(row) == row
