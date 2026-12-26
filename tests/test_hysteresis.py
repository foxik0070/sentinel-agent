"""Thresholds with hysteresis: a value around a threshold must not open and close reports."""
from unittest import mock


def _series(agent, values, cfg=None):
    return [agent.threshold_status("k", v, 85, 95, cfg) for v in values]


def test_single_reading_above_threshold_nothing(agent):
    assert _series(agent, [86, 84, 86, 84]) == ["OK"] * 4


def test_two_consecutive_readings_open(agent):
    assert _series(agent, [86, 86]) == ["OK", "WARNING"]


def test_closes_only_below_threshold_minus_margin(agent):
    assert _series(agent, [90, 90, 84, 81, 79.9]) == ["OK", "WARNING", "WARNING", "WARNING", "OK"]


def test_critical_drops_through_warning(agent):
    assert _series(agent, [96, 96, 92, 89]) == ["OK", "CRITICAL", "CRITICAL", "WARNING"]


def test_settings_from_config(agent):
    cfg = {"hysteresis": 0, "confirm_count": 1}
    assert _series(agent, [86, 84], cfg) == ["WARNING", "OK"]


def test_restart_continues_from_last_message(agent):
    agent.last_reported_states = {"k": "Storage target '/' has exceeded warning capacity threshold."}
    assert agent.threshold_status("k", 83, 85, 95) == "WARNING", "must not falsely resolve after a restart"


def test_disk_check_uses_hysteresis(agent):
    agent.config = {"checks": {"storage": {"enabled": True, "paths": ["/"]}}}
    st = mock.Mock(f_blocks=100, f_frsize=1, f_bavail=14, f_files=100, f_favail=90)
    states = []
    with mock.patch("checks.storage.os.path.exists", return_value=True), \
         mock.patch("checks.storage.os.statvfs", return_value=st), \
         mock.patch.object(agent, "should_report", return_value=True):
        for _ in range(2):
            states += [e["status"] for e in agent.check_storage_capacity()]
    assert states == ["OK", "WARNING"]
