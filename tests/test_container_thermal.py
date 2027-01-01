"""Temperature and power state in containers: the sensors are the host's, only the host reports them."""
import subprocess

import pytest

from checks import system


@pytest.fixture
def hot(agent, monkeypatch, tmp_path):
    """An agent that remembers a hot CPU, on sensors reading 90 degrees."""
    zone = tmp_path / "thermal" / "thermal_zone0"
    zone.mkdir(parents=True)
    (zone / "type").write_text("x86_pkg_temp\n")
    (zone / "temp").write_text("90000\n")
    agent.SYSFS = str(tmp_path)
    agent.config = {"checks": {"temperature": {"enabled": True, "confirm_count": 1}, "hardware": {"monitor_rpi_throttling": True}}}
    return agent


def test_machine_with_sensors_reports_as_before(hot):
    assert hot._get_cpu_temperature() == 90.0
    assert [e["status"] for e in hot.check_temperature()] == ["CRITICAL"]


def test_container_closes_the_open_finding_once(hot, monkeypatch):
    hot.check_temperature()
    monkeypatch.setattr(system, "in_container", lambda: True)
    events = hot.check_temperature()
    assert [(e["plugin"], e["target"], e["status"]) for e in events] == [
        ("agent_temperature_monitor", "cpu_thermal", "OK")]
    assert hot.check_temperature() == []
    assert hot._get_cpu_temperature() is None          # nor in the telemetry the server draws trends from


def test_container_does_not_ask_the_firmware(hot, monkeypatch):
    monkeypatch.setattr(system, "in_container", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("vcgencmd was started"))
    events = hot.check_rpi_throttling()
    assert [(e["target"], e["status"]) for e in events] == [("firmware_throttling", "OK")]
    assert hot.check_rpi_throttling() == []


def test_disabled_checks_stay_silent_in_a_container(hot, monkeypatch):
    monkeypatch.setattr(system, "in_container", lambda: True)
    hot.config = {"checks": {}}
    assert hot.check_temperature() == [] and hot.check_rpi_throttling() == []
