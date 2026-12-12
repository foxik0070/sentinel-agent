"""The agent is updated only via its package — git self-update is gone."""
import os
import re
from unittest import mock

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _src(*path):
    return open(os.path.join(ROOT_DIR, *path), encoding="utf-8").read()


def test_agent_does_not_run_git():
    for f in ["sentinel_agent.py"] + [os.path.join("checks", x) for x in os.listdir(os.path.join(ROOT_DIR, "checks")) if x.endswith(".py")]:
        s = _src(f)
        assert not re.search(r"""\[\s*["']git["']""", s), f"{f} spousti git"
        assert "check_for_git_updates" not in s, f


def test_installer_does_not_place_key_and_removes_old():
    s = _src("sentinel_agent_init.py")
    assert '"git_auto_update": False' not in s
    assert 'pop("git_auto_update"' in s


def test_old_key_is_only_logged(agent, capsys):
    agent.config = {"agent_core": {"git_auto_update": True}}
    agent._warn_legacy_auto_update()
    assert "no longer supported" in capsys.readouterr().out
    agent.config = {"agent_core": {}}
    agent._warn_legacy_auto_update()
    assert capsys.readouterr().out == ""
