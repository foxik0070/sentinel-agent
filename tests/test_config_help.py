"""Configuration mistakes are said in one sentence (exit 78), unknown settings are warned about."""
import os
import re

import pytest
import yaml

import config_check
import sentinel_agent as m

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _write(tmp_path, text):
    path = tmp_path / "agent_config.yaml"
    path.write_text(text)
    return str(path)


def _config(tmp_path, extra=""):
    return _write(tmp_path, "sentinel_api:\n  url: https://sentinel.example.org\n  token: %s\n%s" % ("t~" * 20, extra))


@pytest.mark.parametrize("text", [
    "sentinel_api:\n  url: https://sentinel.example.org\n  token: a~b: c\n",       # broken YAML
    "sentinel_api:\n  url: https://sentinel.example.org\n",                        # no token
    "sentinel_api:\n  url: https://sentinel.example.org\n  token: CHANGE_ME\n",
    "- a\n- b\n",
    "sentinel_api:\n  url: https://sentinel.example.org\n  token: x~y\nchecks: [a]\n",
])
def test_a_configuration_a_restart_cannot_mend_ends_with_78(tmp_path, capsys, text):
    with pytest.raises(SystemExit) as end:
        m.check_config(_write(tmp_path, text))
    assert end.value.code == 78
    out = capsys.readouterr().out
    assert "Traceback" not in out and "a~b" not in out


def test_broken_yaml_names_the_line(tmp_path, capsys):
    with pytest.raises(SystemExit):
        m.read_config(_write(tmp_path, "sentinel_api:\n  url: x\n   token: y\n"))
    assert "at line 3" in capsys.readouterr().out


def test_a_missing_file_is_tried_again_and_names_the_example(tmp_path, capsys):
    with pytest.raises(SystemExit) as end:
        m.read_config(str(tmp_path / "none.yaml"))
    assert end.value.code == 1
    assert "agent_config.example.yaml" in capsys.readouterr().out


def test_unknown_and_mistyped_settings_are_warnings(tmp_path, capsys):
    path = _config(tmp_path, "checks:\n  security:\n    monitor_port: true\n    monitor_ports: 'false'\n")
    assert m.check_config(path) == 0
    out = capsys.readouterr().out
    assert "checks.security.monitor_port is not a known setting" in out and "did you mean monitor_ports" in out
    assert "checks.security.monitor_ports should be true or false" in out
    assert "2 warning(s)" in out


def test_documented_configurations_have_no_warning():
    with open(os.path.join(ROOT, "agent_config.example.yaml")) as f:
        assert config_check.problems(yaml.safe_load(f)) == []
    with open(os.path.join(ROOT, "REFERENCE.md")) as f:
        blocks = re.findall(r"```yaml\n(.*?)```", f.read(), re.S)
    assert blocks
    for block in blocks:
        assert config_check.problems(yaml.safe_load(block)) == []


def test_the_example_is_refused_until_the_token_is_filled_in(tmp_path):
    with pytest.raises(SystemExit) as end:
        m.check_config(os.path.join(ROOT, "agent_config.example.yaml"))
    assert end.value.code == 78


@pytest.mark.parametrize("expect,status", [(None, None), ("active", "CRITICAL")])
def test_a_stopped_service_is_reported_only_when_it_has_to_run(monkeypatch, expect, status):
    import subprocess
    agent = m.SentinelAgent.__new__(m.SentinelAgent)
    svc = {"name": "example.service", "expect": expect}
    agent.config = {"checks": {"services": [svc], "service_confirm_count": 1}}
    agent.flap_counts, agent.last_reported_states = {}, {}
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 3, "inactive\n", ""))
    events = [e for e in agent.check_services() if e["status"] != "OK"]
    assert [e["status"] for e in events] == ([status] if status else [])
