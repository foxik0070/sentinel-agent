"""A ban that is live must not be able to cut the administrator off: the agent says so when an address somebody is
logged in from right now is not protected."""
from unittest import mock

from checks import response as R
from checks.selfprotect import SelfProtectChecks

WHO = ("alice    pts/0        2026-12-19 08:00 (192.0.2.10)\n"
       "bob      pts/1        2026-12-19 08:05 (198.51.100.7)\n"
       "carol    pts/2        2026-12-19 08:06 (10.1.2.3)\n"
       "root     tty1         2026-12-19 07:00\n"
       "dave     :0           2026-12-19 07:00 (:0)\n")


def _who(out=WHO):
    return mock.patch.object(R.subprocess, "run", return_value=mock.Mock(stdout=out))


CFG = {"protected_networks": ["10.0.0.0/8"], "playbooks": {"auth_failures_ban": {"mode": "execute"}}}


def _no_infra():
    return mock.patch.multiple(R, own_addresses=lambda: frozenset(), infra_addresses=lambda: frozenset())


def test_logged_in_addresses_skip_the_console():
    with _who():
        assert R.logged_in_addresses() == ["10.1.2.3", "192.0.2.10", "198.51.100.7"]


def test_only_the_unprotected_ones_are_returned():
    with _who(), _no_infra():
        assert R.unprotected_sessions(CFG) == ["192.0.2.10", "198.51.100.7"]


class _A(SelfProtectChecks):
    def __init__(self, cfg):
        self.config = {"checks": {"security": {"auto_response": cfg}}}
        self.last_reported_states = {}

    def should_report(self, key, msg):
        if self.last_reported_states.get(key) == msg:
            return False
        self.last_reported_states[key] = msg
        return True

    def _sp_due(self, *a, **k):
        return True


def test_warning_when_the_ban_is_live_and_an_admin_address_is_unprotected():
    a = _A(CFG)
    with _who(), _no_infra():
        ev = a.check_admin_protected()
    assert ev[0]["plugin"] == "agent_self_admin" and ev[0]["status"] == "WARNING"
    assert "192.0.2.10" in ev[0]["message"] and "10.1.2.3" not in ev[0]["message"]
    with _who(), _no_infra():
        assert a.check_admin_protected() == []                      # same fact, not sent again


def test_silent_when_the_ban_is_not_live():
    for cfg in ({"playbooks": {"auth_failures_ban": {"mode": "dry_run"}}}, {}):
        with _who(), _no_infra():
            assert _A(cfg).check_admin_protected() == []


def test_closes_when_the_networks_are_added():
    a = _A(CFG)
    with _who(), _no_infra():
        a.check_admin_protected()
    a.config["checks"]["security"]["auto_response"]["protected_networks"] = ["10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24"]
    with _who(), _no_infra():
        ev = a.check_admin_protected()
    assert ev[0]["status"] == "OK"
