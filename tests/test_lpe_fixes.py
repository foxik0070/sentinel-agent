"""authorized_keys2 is watched like authorized_keys; uid 0 and system accounts are never locked."""
import pwd
from unittest import mock

import pytest

import root_helper
from checks import escalation, response, security_files

CFG = {"mode": "execute", "never_lock": {"users": ["svc-*"]},
       "playbooks": {"compromised_account": {"mode": "execute", "triggers": ["persistence:authorized_keys"],
                                             "live_triggers": ["persistence:authorized_keys"],
                                             "steps": ["kill_user_processes"]}}}


def _pw(uid):
    return pwd.struct_passwd(("x", "x", uid, uid, "", "/home/x", "/bin/sh"))


@pytest.mark.parametrize("uid", [0, 1, 999, 65534, None])
def test_system_accounts_are_protected_without_any_configuration(uid):
    with mock.patch.object(response, "_uid_of", lambda u: uid):
        assert response.is_protected("toor", "node1", {})
        assert response.is_protected("toor", "node1", {"never_lock": {"uid_below": 0}})


def test_a_person_is_not_protected():
    with mock.patch.object(response, "_uid_of", lambda u: 5001):
        assert response.is_protected("alice", "node1", {}) is None


@pytest.mark.parametrize("uid", [0, 33])
def test_the_execution_gate_refuses_a_hand_made_plan(uid):
    plan = {"playbook": "compromised_account", "trigger": "persistence:authorized_keys", "user": "toor",
            "steps": [{"step": "kill_user_processes", "user": "toor"}], "skipped": []}
    with mock.patch.object(response, "_uid_of", lambda u: uid), mock.patch.object(response.os, "geteuid", lambda: 0), \
            mock.patch("checks.audit_log.append", lambda *a, **k: True), mock.patch.object(response, "_run") as run:
        result = response.apply_plan(plan, CFG)
    run.assert_not_called()
    assert not result["executed"] and "system account" in result["refused"]


@pytest.mark.parametrize("uid", [0, 33, 65534])
def test_wrote_keys_never_proves_anything_against_a_system_account(uid):
    with mock.patch.object(escalation.pwd, "getpwnam", lambda u: _pw(uid)), \
            mock.patch.object(escalation.os, "lstat") as lstat:
        lstat.return_value = mock.Mock(st_mode=0o100600, st_uid=uid, st_ctime=1000)
        assert escalation.wrote_keys("toor", now=1001) is False


KEYS2 = {"/root/.ssh/authorized_keys2", "/home/alice/.ssh/authorized_keys2"}


@pytest.mark.parametrize("forbid", [False, True])
def test_authorized_keys2_is_watched(forbid):
    cfg = {"checks": {"security": {"forbid_user_ssh_keys": forbid, "forbid_user_ssh_keys_allow": ["alice"]}}}
    with mock.patch.object(security_files.os, "listdir", lambda p: ["alice"] if p == "/home" else []), \
            mock.patch.object(security_files.os.path, "exists", lambda p: True):
        assert KEYS2 <= set(security_files._collect_persistence_files_cfg(cfg))

        class Agent(security_files.FileChecks):
            config = cfg

            def _fim_scan(self):
                return None

        agent = Agent()
        assert KEYS2 <= set(agent._collect_persistence_files())
        if forbid:                          # a newly allowed account: watching starts, that is not a change
            assert "/home/alice/.ssh/authorized_keys2" in agent._newly_allowed_paths()


def test_key_owner_lookup_reads_authorized_keys2(monkeypatch):
    import glob

    from checks import filediff
    from checks.security_auth import AuthChecks
    monkeypatch.setattr(glob, "glob", lambda p: [p.replace("*", "bob")])
    monkeypatch.setattr(filediff, "read_keys_file",
                        lambda p: ["ssh-ed25519 AAAA %s" % p] if p.endswith("authorized_keys2") else [])
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert any(v[0] in ("root", "bob") for v in AuthChecks._authorized_key_fingerprints().values())
    assert any(v[0] in ("root", "bob") for v in root_helper.home_ssh_keys().values())


def test_added_root_key_in_authorized_keys2(monkeypatch, tmp_path):
    from checks import security
    seen = {}
    monkeypatch.setattr(security_files, "_key_fingerprints", lambda p: seen.get(p, []))
    agent = security_files.FileChecks()
    assert agent._added_root_keys() == []
    seen[security.ROOT_KEYS + "2"] = ["SHA256:new"]
    assert agent._added_root_keys() == ["SHA256:new"]
