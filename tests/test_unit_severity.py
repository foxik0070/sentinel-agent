"""Failed systemd units are reported by severity (low/medium/high/critical)."""
from unittest import mock

from checks.system import unit_severity


def test_default_levels():
    assert unit_severity("dnf-makecache.service") == "low"
    assert unit_severity("apt-daily-upgrade.service") == "low"
    assert unit_severity("sshd.service") == "critical"
    assert unit_severity("mnt-proj1.mount") == "high"
    assert unit_severity("moje-aplikace.service") == "medium"


def test_watched_services_from_config_are_high():
    assert unit_severity("munge.service", services={"munge.service"}) == "high"


def test_custom_patterns_take_precedence():
    own = {"critical": ["munge.service"], "low": ["bluemap-*.service"]}
    assert unit_severity("munge.service", own, {"munge.service"}) == "critical"
    assert unit_severity("bluemap-render.service", own) == "low"
    assert unit_severity("sshd.service", own) == "critical", "defaults stay"


def _cycle(agent, units, cfg=None):
    agent.config = {"checks": {"system": dict({"monitor_global_systemd": True}, **(cfg or {})),
                               "services": [{"name": "munge"}]}}
    agent.last_reported_states = {}
    out = "".join("%s loaded failed failed x\n" % u for u in units)
    with mock.patch("checks.system.subprocess.run", return_value=mock.Mock(stdout=out, returncode=0)):
        return agent.check_global_systemd_failures()


def test_event_carries_highest_severity(agent):
    ev = _cycle(agent, ["dnf-makecache.service", "munge.service"])
    assert ev[0]["severity"] == "high" and ev[0]["status"] == "WARNING"
    assert ev[0]["params"]["units"] == {"high": ["munge.service"], "low": ["dnf-makecache.service"]}
    assert ev[0]["message"] == "Failed systemd units: high: munge.service; low: dnf-makecache.service"


def test_routine_job_only_is_low(agent):
    ev = _cycle(agent, ["dnf-makecache.service"])
    assert ev[0]["severity"] == "low"
