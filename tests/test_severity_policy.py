"""Strict severity model: CRITICAL only for signs of an attack, operations at most WARNING, maintenance INFO."""
import pytest

from checks import apply_severity_policy as p


@pytest.mark.parametrize("plugin,target,st,exp", [
    ("agent_security_suspicious_activity", "processes", "CRITICAL", "CRITICAL"),
    ("agent_security_suspicious_activity", "ld_preload", "CRITICAL", "CRITICAL"),
    ("agent_security_suspicious_activity", "uid0_accounts", "CRITICAL", "CRITICAL"),
    ("agent_security_suspicious_activity", "suid_binaries", "CRITICAL", "CRITICAL"),
    ("agent_security_suspicious_activity", "persistence_files", "CRITICAL", "WARNING"),
    ("agent_security_suspicious_activity", "suid_baseline", "CRITICAL", "WARNING"),
    ("agent_services_monitor", "munge", "CRITICAL", "WARNING"),
    ("agent_disk_health_monitor", "/dev/sda", "CRITICAL", "WARNING"),
    ("agent_filesystem_readonly_monitor", "/", "CRITICAL", "WARNING"),
    ("agent_security_vulnerability_scan", "packages", "CRITICAL", "INFO"),
    ("agent_security_reboot_required", "reboot", "WARNING", "INFO"),
    ("agent_ssl_cert_monitor", "x", "CRITICAL", "INFO"),
    ("agent_temperature_monitor", "cpu", "WARNING", "WARNING"),
    ("agent_services_monitor", "munge", "OK", "OK"),
])
def test_model(plugin, target, st, exp):
    assert p({"plugin": plugin, "target": target, "status": st, "message": "m"})["status"] == exp


def test_original_event_unchanged():
    e = {"plugin": "agent_services_monitor", "target": "x", "status": "CRITICAL"}
    p(e)
    assert e["status"] == "CRITICAL"
