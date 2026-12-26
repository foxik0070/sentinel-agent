"""A certificate named in security.ssl_certs that cannot be checked is reported, not skipped."""
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import security_hardening as sh


class Agent(sh.HardeningChecks):
    def __init__(self, certs):
        self.config = {"checks": {"security": {} if certs is None else {"ssl_certs": certs}}}
        self.seen = {}

    def should_report(self, key, msg):
        if self.seen.get(key) == msg:
            return False
        self.seen[key] = msg
        return True

    def run(self, returncode=0, days=90):
        end = datetime.now(timezone.utc) + timedelta(days=days, hours=1)
        out = "" if returncode else end.strftime("notAfter=%b %d %H:%M:%S %Y GMT\n")
        with mock.patch.object(sh.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], returncode, stdout=out)):
            return self.check_ssl_cert_expiration()


@pytest.fixture
def cert(tmp_path):
    path = tmp_path / "cert.pem"
    path.write_text("x")
    return str(path)


def one(events):
    (event,) = events
    assert event["plugin"] == "agent_ssl_cert_monitor"
    return event["target"], event["status"], event["message"]


def test_missing_file_is_reported_once(tmp_path):
    path = str(tmp_path / "none.pem")
    agent = Agent([path])
    target, status, msg = one(agent.run())
    assert (target, status) == (path, "WARNING")
    assert "does not exist" in msg
    assert agent.run() == []


def test_unreadable_file_is_reported(cert):
    with mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied")):
        _, status, msg = one(Agent([cert]).run())
    assert status == "WARNING" and "Permission denied" in msg


def test_unsearchable_directory_is_reported(cert):
    with mock.patch.object(sh.os, "stat", side_effect=PermissionError(13, "Permission denied")):
        _, status, msg = one(Agent([cert]).run())
    assert status == "WARNING" and "Permission denied" in msg


@pytest.mark.parametrize("make", [lambda p: p.mkdir(), lambda p: os.mkfifo(str(p))])
def test_not_a_regular_file_is_reported(tmp_path, make):
    path = tmp_path / "x.pem"
    make(path)
    _, status, msg = one(Agent([str(path)]).run())
    assert status == "WARNING" and "not a regular file" in msg


def test_file_without_a_certificate_is_reported(cert):
    _, status, msg = one(Agent([cert]).run(returncode=1))
    assert status == "WARNING" and "no certificate" in msg


def test_recovery_is_reported(tmp_path):
    path = tmp_path / "late.pem"
    agent = Agent([str(path)])
    assert one(agent.run())[1] == "WARNING"
    path.write_text("x")
    assert one(agent.run())[1] == "OK"


def test_one_bad_path_does_not_stop_the_others(tmp_path, cert):
    events = Agent([str(tmp_path / "none.pem"), cert]).run()
    assert [e["status"] for e in events] == ["WARNING", "OK"]


@pytest.mark.parametrize("certs", [None, [], "/etc/ssl/none.pem", [None, "", 0]])
def test_nothing_configured_stays_quiet(certs):
    assert Agent(certs).run() == []
