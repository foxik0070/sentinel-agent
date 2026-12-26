"""Warning thresholds of the certificate expiry check (security.ssl_warn_days / ssl_crit_days)."""
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import security_hardening as sh


class Agent(sh.HardeningChecks):
    def __init__(self, cert, **cfg):
        self.config = {"checks": {"security": dict({"ssl_certs": [cert]}, **cfg)}}
        self.seen = {}

    def should_report(self, key, msg):
        if self.seen.get(key) == msg:
            return False
        self.seen[key] = msg
        return True

    def run(self, days):
        end = datetime.now(timezone.utc) + timedelta(days=days, hours=1)
        out = end.strftime("notAfter=%b %d %H:%M:%S %Y GMT\n")
        with mock.patch.object(sh.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=out)):
            return self.check_ssl_cert_expiration()


@pytest.fixture
def cert(tmp_path):
    path = tmp_path / "cert.pem"
    path.write_text("x")
    return str(path)


def status(cert, days, **cfg):
    (event,) = Agent(cert, **cfg).run(days)
    return event["status"]


@pytest.mark.parametrize("days,expected", [(15, "OK"), (14, "WARNING"), (4, "WARNING"), (3, "CRITICAL"),
                                           (-2, "CRITICAL")])
def test_defaults(cert, days, expected):
    assert status(cert, days) == expected


@pytest.mark.parametrize("days,expected", [(31, "OK"), (30, "WARNING"), (8, "WARNING"), (7, "CRITICAL")])
def test_configured(cert, days, expected):
    assert status(cert, days, ssl_warn_days=30, ssl_crit_days=7) == expected


@pytest.mark.parametrize("bad", [None, "30", "soon", 0, -5, 30.5, True, [30], {"days": 30}, float("inf")])
def test_invalid_values_keep_the_default(cert, bad):
    cfg = {"ssl_warn_days": bad, "ssl_crit_days": bad}
    assert [status(cert, d, **cfg) for d in (15, 14, 4, 3)] == ["OK", "WARNING", "WARNING", "CRITICAL"]


def test_one_invalid_value_does_not_drop_the_other(cert):
    assert status(cert, 25, ssl_warn_days=30, ssl_crit_days="x") == "WARNING"


def test_critical_above_warning_raises_the_warning(cert):
    assert status(cert, 30, ssl_crit_days=30) == "CRITICAL"
    assert status(cert, 31, ssl_crit_days=30) == "OK"


def test_finding_is_reported_once_per_state(cert):
    agent = Agent(cert, ssl_warn_days=30)
    assert [e["status"] for e in agent.run(20)] == ["WARNING"]
    assert agent.run(19) == []
    assert agent.run(18) == []
