"""Klice v domovskych adresarich (zakazane) a otisky pridanych root klicu."""
import subprocess
from unittest import mock

import pytest

import checks.security as sec
from conftest import needs_ssh_keygen
from sentinel_agent import normalize_sections


def test_empty_config_sections_are_not_none():
    cfg = {"agent_core": None, "checks": {"security": None, "services": None}, "sentinel_api": {"source_ip": None}}
    normalize_sections(cfg)
    assert cfg["agent_core"] == {} and cfg["checks"]["security"] == {}
    assert cfg["checks"]["services"] is None          # no such section, unchanged
    assert cfg["sentinel_api"]["source_ip"] is None   # hodnota, ne sekce


def _home(monkeypatch, tmp_path, users_with_keys, without=()):
    home = tmp_path / "home"
    for u in list(users_with_keys) + list(without):
        (home / u / ".ssh").mkdir(parents=True)
    for u in users_with_keys:
        (home / u / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA x\n")
    real_listdir, real_isfile = sec.os.listdir, sec.os.path.isfile
    monkeypatch.setattr(sec.os, "listdir", lambda p: real_listdir(str(home)) if p == "/home" else real_listdir(p))
    monkeypatch.setattr(sec.os.path, "isfile",
                        lambda p: real_isfile(p.replace("/home/", str(home) + "/", 1)) if p.startswith("/home/") else real_isfile(p))


@pytest.mark.usefixtures("as_root")
def test_existence_of_keys_is_a_finding(agent, monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path, ["bob", "alice"], without=["carol"])
    agent.config = {"checks": {"security": {"forbid_user_ssh_keys": True}}}
    with mock.patch.object(agent, "should_report", return_value=True):
        ev = agent.check_user_ssh_keys()
    assert ev[0]["status"] == "WARNING" and ev[0]["plugin"] == "agent_security_user_ssh_keys"
    assert "2 user(s)" in ev[0]["message"] and "alice, bob" in ev[0]["message"] and "carol" not in ev[0]["message"]
    # when forbidden, user keys are not also tracked as changes
    assert not any(p.startswith("/home/") for p in agent._collect_persistence_files())


def test_without_ban_not_reported(agent, monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path, ["bob"])
    agent.config = {"checks": {"security": {}}}
    assert agent.check_user_ssh_keys() == []


@needs_ssh_keygen
def test_fingerprint_of_added_root_key(agent, tmp_path, monkeypatch):
    key_file = tmp_path / "ak"
    key_file.write_text("")
    monkeypatch.setattr(sec, "ROOT_KEYS", str(key_file))
    agent._root_keys = set(sec._key_fingerprints(str(key_file)))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "admin@test", "-f", str(tmp_path / "tk")], check=True)
    pub = (tmp_path / "tk.pub").read_text().strip()
    key_file.write_text('from="10.0.0.1",no-pty ' + pub + "\n")
    added = agent._added_root_keys()
    expected = subprocess.run(["ssh-keygen", "-lf", str(tmp_path / "tk.pub")], stdout=subprocess.PIPE,
                               universal_newlines=True).stdout.split()[1]
    assert added == [expected + " (admin@test)"]
    assert agent._added_root_keys() == []     # nothing new the second time



@pytest.mark.usefixtures("as_root")
def test_allowed_account_not_reported_but_watched(agent, monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path, ["svc-backup", "bob"])
    agent.config = {"checks": {"security": {"forbid_user_ssh_keys": True,
                                            "forbid_user_ssh_keys_allow": ["svc-backup"]}}}
    with mock.patch.object(agent, "should_report", return_value=True):
        ev = agent.check_user_ssh_keys()
    assert "bob" in ev[0]["message"] and "svc-backup" not in ev[0]["message"]
    with mock.patch("checks.security.os.path.exists", return_value=True):
        paths = agent._collect_persistence_files()
    assert "/home/svc-backup/.ssh/authorized_keys" in paths
    assert "/home/bob/.ssh/authorized_keys" not in paths
