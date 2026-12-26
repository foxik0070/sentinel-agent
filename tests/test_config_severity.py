"""Severity from the config: aliases CRIT/WARN are sent as CRITICAL/WARNING."""
from unittest import mock

from checks import norm_severity


def test_aliases_and_invalid():
    assert norm_severity("CRIT") == "CRITICAL"
    assert norm_severity("crit") == "CRITICAL"
    assert norm_severity("WARN") == "WARNING"
    assert norm_severity(None, "CRITICAL") == "CRITICAL"
    assert norm_severity("nesmysl", "WARNING") == "WARNING"


def test_missing_mount_with_crit_is_critical(agent):
    agent.config = {"checks": {"mounts": [{"path": "/home", "severity": "CRIT"}]}}
    agent.flap_counts = {}
    with mock.patch("checks.services._mount_result", return_value=False), \
         mock.patch.object(agent, "should_report", return_value=True):
        ev = agent.check_mounts() if hasattr(agent, "check_mounts") else agent.check_mount_points()
    assert ev and ev[0]["status"] == "CRITICAL"


def test_dns_test_domain_from_config(agent):
    agent.config = {"checks": {"network": {"monitor_dns": True, "dns_test_domain": "sentinel.example.org"}}}
    with mock.patch("checks.system.socket.gethostbyname", return_value="10.0.0.1") as g, \
         mock.patch.object(agent, "should_report", return_value=True):
        agent.check_dns_resolution_health()
    assert g.call_args.args[0] == "sentinel.example.org"
