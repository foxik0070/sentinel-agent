import json
import subprocess
from unittest import mock

import pytest

import sentinel_agent
from checks import services, storage
from sentinel_agent import SentinelAgent


@pytest.mark.parametrize("line,status", [("md_home : active raid1 sda1[0] sdb1[1]\n  10 blocks [2/2] [UU]\n", "OK"),
                                         ("md0 : active raid1 sda1[0]\n  10 blocks [2/1] [U_]\n", "CRITICAL")])
def test_raid_degraded_by_member_map_only(agent, line, status):
    agent.config = {"checks": {"storage": {"monitor_raid": True}}}
    agent.is_virtual = False
    with mock.patch.object(storage.os.path, "exists", return_value=True), \
            mock.patch("builtins.open", mock.mock_open(read_data=line)):
        assert agent.check_raid_arrays()[0]["status"] == status


def test_smart_health_covers_long_disk_names(agent):
    agent.config = {"checks": {"storage": {"monitor_disk_health": True}}}
    agent.is_virtual = False
    with mock.patch.object(storage.os, "listdir", return_value=["sdaa", "sda1x"]), \
            mock.patch.object(storage, "_smartctl", return_value="SMART overall-health self-assessment test result: PASSED"):
        assert [e["target"] for e in agent.check_disk_health()] == ["/dev/sdaa"]


def _systemctl(args, **kwargs):
    units = args[2:]
    if "hung" in units:
        raise subprocess.TimeoutExpired(args, 10)
    return subprocess.CompletedProcess(args, 0, "".join("active\n" for _ in units), "")


def test_services_asked_at_once_and_a_hung_one_alone(agent):
    with mock.patch.object(services.subprocess, "run", side_effect=_systemctl) as run:
        assert services._is_active(["a", "b"]) == {"a": "active", "b": "active"}
        assert run.call_count == 1
        assert services._is_active(["a", "hung", "b"]) == {"a": "active", "b": "active"}


def test_cpu_sensor_is_preferred_and_can_be_named(agent, tmp_path):
    for folder, name_file, name, value_file, value in (
            ("hwmon/hwmon0", "name", "nvme", "temp1_input", "30000"),
            ("hwmon/hwmon1", "name", "coretemp", "temp1_input", "55000"),
            ("thermal/thermal_zone0", "type", "acpitz", "temp", "27800")):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / name_file).write_text(name + "\n")
        (tmp_path / folder / value_file).write_text(value + "\n")
    agent.SYSFS = str(tmp_path)
    agent.config = {"checks": {}}
    assert agent._get_cpu_temperature() == 55.0
    agent.config = {"checks": {"temperature": {"sensor": "nvme"}}}
    assert agent._get_cpu_temperature() == 30.0
    agent.config = {"checks": {"temperature": {"sensor": "gone"}}}
    assert agent._get_cpu_temperature() is None


def _issue_agent(tmp_path, issues):
    probe = SentinelAgent.__new__(SentinelAgent)
    probe.state_file = str(tmp_path / "state.json")
    (tmp_path / "state.json").write_text(json.dumps({"hostname": "h", "issues": issues}))
    return probe


def test_issues_worst_first_with_since(tmp_path, capsys):
    base = {"plugin": "p", "message": "m"}
    probe = _issue_agent(tmp_path, {
        "a": dict(base, target="warn", status="WARNING", since="2026-01-02T03:04:05+00:00"),
        "b": dict(base, target="crit", status="CRITICAL")})
    assert probe.print_issues() == 0
    out = capsys.readouterr().out
    assert out.index("crit") < out.index("warn") and "since 2026-01-02 03:04 UTC" in out
    assert probe.print_issues(as_json=True) == 0
    assert [i["target"] for i in json.loads(capsys.readouterr().out)["issues"]] == ["crit", "warn"]


def test_issues_without_the_right_to_read(tmp_path, capsys):
    probe = _issue_agent(tmp_path, {})
    with mock.patch("builtins.open", side_effect=PermissionError):
        assert probe.print_issues() == 1
    assert "sudo" in capsys.readouterr().out


def test_since_is_kept_and_not_sent(agent):
    agent.config = {"checks": {}}
    agent.active_issues = {"p:t": {"plugin": "p", "target": "t", "status": "WARNING", "message": "a",
                                   "updated": "2026-01-01T00:00:00+00:00"}}
    pushed = []
    agent._save_state = lambda: None
    agent.push_to_sentinel = lambda ev: pushed.extend(ev)
    agent._apply_and_push([{"plugin": "p", "target": "t", "status": "CRITICAL", "message": "b"}])
    assert agent.active_issues["p:t"]["since"] == "2026-01-01T00:00:00+00:00"
    agent._apply_and_push([])
    assert all("since" not in e and "updated" not in e for e in pushed)


@pytest.mark.parametrize("delivered,code", [(True, 0), (False, 1)])
def test_test_finding_is_a_warning_and_failure_is_told(agent, capsys, delivered, code):
    agent.hostname, agent.api_url, agent.pending_events = "h", "https://example.org", []
    agent._save_state = lambda: None
    sent = []
    agent.push_to_sentinel = lambda ev: sent.extend(ev) or delivered
    assert agent.send_test_issue(wait=False) == code
    assert sent[0]["status"] == "WARNING"
    assert ("NOT delivered" in capsys.readouterr().out) is (not delivered)


def test_list_checks_without_token(tmp_path, capsys):
    config = tmp_path / "c.yaml"
    config.write_text("agent_core:\n  state_file: %s\nchecks:\n  kernel:\n    monitor_taint: true\n" % (tmp_path / "s.json"))
    with mock.patch.object(sentinel_agent.state_dir, "resolve", side_effect=lambda d: d):
        assert sentinel_agent.list_checks(str(config)) == 0
    out = capsys.readouterr().out
    assert "kernel.monitor_taint" in out and "raid_arrays" in out and "not known" in out
