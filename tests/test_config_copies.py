"""Copies of the agent/reporter configuration or token that every user can read."""
import os
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import selfprotect as sp


class Agent(sp.SelfProtectChecks):
    def __init__(self, cfg=None):
        self.config = {"checks": {"agent_protect": cfg or {}}}
        self.seen = {}

    def should_report(self, key, msg):
        if self.seen.get(key) == msg:
            return False
        self.seen[key] = msg
        return True

    def run(self):
        self._sp_last = {}                                   # as if the hour had passed
        return self.check_config_copies()


@pytest.fixture
def dirs(tmp_path):
    agent, watch = tmp_path / "sentinel", tmp_path / "sentinel-overwatch"
    for d in (agent, watch):
        d.mkdir()
        os.chmod(str(d), 0o755)
    with mock.patch.object(sp, "CONFIG_DIRS", ((str(agent), "agent"), (str(watch), "reporter"))):
        yield agent, watch


def put(path, mode):
    path.write_text("x")
    os.chmod(str(path), mode)


@pytest.mark.parametrize("name", ["agent_config.yaml.bak", "agent_config.yaml~", "agent_config.yml.2026-05-22",
                                  ".agent_config.yaml.swp", "old-Agent_Config.yaml", "agent_token.bak",
                                  "agent_config.yaml.dpkg-old"])
def test_a_readable_copy_is_reported(dirs, name):
    put(dirs[0] / name, 0o644)
    (e,) = Agent().run()
    assert (e["plugin"], e["target"], e["status"]) == ("agent_self_config_copies", "copies", "WARNING")
    assert "%s (mode 0644)" % (dirs[0] / name) in e["message"]


@pytest.mark.parametrize("name", ["config.yaml.bak", "config.yaml~", "config.bak", "config.yml", "agent_token"])
def test_copies_of_the_reporter_configuration(dirs, name):
    put(dirs[1] / name, 0o604)
    (e,) = Agent().run()
    assert e["status"] == "WARNING" and str(dirs[1] / name) in e["message"]


def test_what_is_not_reported(dirs):
    agent, watch = dirs
    put(agent / "agent_config.yaml", 0o644)                  # the live ones have their own check
    put(watch / "config.yaml", 0o644)
    put(agent / "agent_config.yaml.bak", 0o640)              # not readable by others
    put(agent / "agent_config.example.yaml", 0o644)          # a template holds no token
    put(watch / "config.example.yaml", 0o644)
    put(agent / "sentinel.conf.bak", 0o644)                  # not the agent's
    put(agent / "config.yaml.bak", 0o644)                    # not the agent's name in this directory
    (agent / "agent_config.d").mkdir()
    put(agent / "secret", 0o600)
    os.symlink(str(agent / "secret"), str(agent / "agent_config.link"))
    (e,) = Agent().run()
    assert e["status"] == "OK"


def test_a_closed_directory_hides_its_files(dirs):
    put(dirs[0] / "agent_config.yaml.bak", 0o644)
    os.chmod(str(dirs[0]), 0o750)
    assert Agent().run()[0]["status"] == "OK"


def test_no_directories(tmp_path):
    with mock.patch.object(sp, "CONFIG_DIRS", ((str(tmp_path / "none"), "agent"),)):
        assert Agent().run()[0]["status"] == "OK"


def test_the_message_is_stable_and_the_finding_ends(dirs):
    for n in ("b", "a"):
        put(dirs[0] / ("agent_config.yaml." + n), 0o644)
    a = Agent()
    (e,) = a.run()
    assert "(2)" in e["message"] and e["message"].index("yaml.a ") < e["message"].index("yaml.b ")
    assert a.run() == []
    for n in ("a", "b"):
        os.chmod(str(dirs[0] / ("agent_config.yaml." + n)), 0o600)
    assert a.run()[0]["status"] == "OK"


def test_many_copies_are_cut(dirs):
    for n in range(12):
        put(dirs[0] / ("agent_config.yaml.%02d" % n), 0o644)
    (e,) = Agent().run()
    assert "(12)" in e["message"] and "yaml.07" in e["message"] and "yaml.08" not in e["message"]


def test_an_unlistable_directory_says_nothing(dirs):
    with mock.patch.object(sp.os, "listdir", side_effect=PermissionError):
        assert Agent().run() == []


def test_once_an_hour_and_switch_off(dirs):
    put(dirs[0] / "agent_config.yaml.bak", 0o644)
    assert Agent({"config_copies": False}).run() == []
    a = Agent()
    a.run()
    with mock.patch.object(sp.os, "listdir", side_effect=AssertionError):
        assert a.check_config_copies() == []


def test_the_directories():
    assert [d for d, _ in sp.CONFIG_DIRS] == ["/etc/sentinel", "/etc/sentinel-overwatch"]
