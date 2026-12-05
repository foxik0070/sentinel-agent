"""Klice v domovskych adresarich (zakazane) a otisky pridanych root klicu."""
import subprocess
from unittest import mock

import pytest

import checks.security as sec
from sentinel_agent import normalize_sections


def test_prazdne_sekce_configu_nejsou_none():
    cfg = {"agent_core": None, "checks": {"security": None, "services": None}, "sentinel_api": {"source_ip": None}}
    normalize_sections(cfg)
    assert cfg["agent_core"] == {} and cfg["checks"]["security"] == {}
    assert cfg["checks"]["services"] is None          # neni sekce, nemeni se
    assert cfg["sentinel_api"]["source_ip"] is None   # hodnota, ne sekce


def _home(monkeypatch, tmp_path, uzivatele_s_klicem, bez=()):
    home = tmp_path / "home"
    for u in list(uzivatele_s_klicem) + list(bez):
        (home / u / ".ssh").mkdir(parents=True)
    for u in uzivatele_s_klicem:
        (home / u / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA x\n")
    real_listdir, real_isfile = sec.os.listdir, sec.os.path.isfile
    monkeypatch.setattr(sec.os, "listdir", lambda p: real_listdir(str(home)) if p == "/home" else real_listdir(p))
    monkeypatch.setattr(sec.os.path, "isfile",
                        lambda p: real_isfile(p.replace("/home/", str(home) + "/", 1)) if p.startswith("/home/") else real_isfile(p))


def test_existence_klicu_je_nalez(agent, monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path, ["bob", "alice"], bez=["carol"])
    agent.config = {"checks": {"security": {"forbid_user_ssh_keys": True}}}
    with mock.patch.object(agent, "should_report", return_value=True):
        ev = agent.check_user_ssh_keys()
    assert ev[0]["status"] == "WARNING" and ev[0]["plugin"] == "agent_security_user_ssh_keys"
    assert "2 user(s)" in ev[0]["message"] and "alice, bob" in ev[0]["message"] and "carol" not in ev[0]["message"]
    # pri zakazu se uzivatelske klice nesleduji i jako zmeny
    assert not any(p.startswith("/home/") for p in agent._collect_persistence_files())


def test_bez_zakazu_se_nehlasi(agent, monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path, ["bob"])
    agent.config = {"checks": {"security": {}}}
    assert agent.check_user_ssh_keys() == []


def test_otisk_pridaneho_root_klice(agent, tmp_path, monkeypatch):
    kl = tmp_path / "ak"
    kl.write_text("")
    monkeypatch.setattr(sec, "ROOT_KEYS", str(kl))
    agent._root_keys = set(sec._key_fingerprints(str(kl)))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "admin@test", "-f", str(tmp_path / "tk")], check=True)
    pub = (tmp_path / "tk.pub").read_text().strip()
    kl.write_text('from="10.0.0.1",no-pty ' + pub + "\n")
    pridane = agent._added_root_keys()
    ocekavany = subprocess.run(["ssh-keygen", "-lf", str(tmp_path / "tk.pub")], stdout=subprocess.PIPE,
                               universal_newlines=True).stdout.split()[1]
    assert pridane == [ocekavany + " (admin@test)"]
    assert agent._added_root_keys() == []     # podruhe uz nic noveho



def test_povoleny_ucet_se_nehlasi_ale_sleduje(agent, monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path, ["svc-backup", "bob"])
    agent.config = {"checks": {"security": {"forbid_user_ssh_keys": True,
                                            "forbid_user_ssh_keys_allow": ["svc-backup"]}}}
    with mock.patch.object(agent, "should_report", return_value=True):
        ev = agent.check_user_ssh_keys()
    assert "bob" in ev[0]["message"] and "svc-backup" not in ev[0]["message"]
    with mock.patch("checks.security.os.path.exists", return_value=True):
        cesty = agent._collect_persistence_files()
    assert "/home/svc-backup/.ssh/authorized_keys" in cesty
    assert "/home/bob/.ssh/authorized_keys" not in cesty
