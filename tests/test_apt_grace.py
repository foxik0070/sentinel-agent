"""Debian: security updates are reported only after the grace period and only as WARNING."""
from unittest import mock


def _apt(agent, lines, now, cfg=None):
    agent.os_family = "debian"
    agent.config = {"checks": {"security": dict({"check_system_updates": True}, **(cfg or {}))}}
    agent._apt_sim_key = None
    out = "".join("Inst %s [1.0] (1.1 Debian-Security:13/stable-security [amd64])\n" % p for p in lines)
    with mock.patch("checks.security.subprocess.run", return_value=mock.Mock(returncode=0, stdout=out, stderr="")), \
         mock.patch("checks.security.os.stat", side_effect=lambda p: mock.Mock(st_mtime_ns=now)), \
         mock.patch("checks.security.time.time", return_value=now), \
         mock.patch.object(agent, "should_report", return_value=True):
        return [e for e in agent.check_security_metrics() if e["plugin"] == "agent_security_vulnerability_scan"]


def test_within_grace_ok_after_grace_warning(agent):
    agent.apt_pending_since = {}
    ev = _apt(agent, ["chromium", "util-linux"], 1_000_000)
    assert ev[0]["status"] == "OK"
    ev = _apt(agent, ["chromium", "util-linux"], 1_000_000 + 47 * 3600)
    assert ev[0]["status"] == "OK"
    ev = _apt(agent, ["chromium", "util-linux"], 1_000_000 + 49 * 3600)
    assert ev[0]["status"] == "WARNING" and "2 package(s)" in ev[0]["message"]


def test_installed_package_is_forgotten(agent):
    agent.apt_pending_since = {}
    _apt(agent, ["chromium"], 1_000_000)
    _apt(agent, [], 1_000_000 + 3600)
    assert agent.apt_pending_since == {}
    ev = _apt(agent, ["chromium"], 1_000_000 + 60 * 3600)   # only now again -> the grace period starts over
    assert ev[0]["status"] == "OK"


def test_custom_grace(agent):
    agent.apt_pending_since = {}
    _apt(agent, ["openssl"], 1_000_000, {"update_grace_hours": 1})
    ev = _apt(agent, ["openssl"], 1_000_000 + 2 * 3600, {"update_grace_hours": 1})
    assert ev[0]["status"] == "WARNING"
