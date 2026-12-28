"""097: PBS check without permission, details of the ban finding, a restart right after an upgrade."""
import json
import os
import sys
import tempfile
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import root_helper  # noqa: E402
from checks import backup, selfprotect  # noqa: E402
from checks import response as R  # noqa: E402
from checks.security import SecurityChecks  # noqa: E402
from checks.selfprotect import SelfProtectChecks  # noqa: E402

PBS = {"checks": {"backup": {"pbs": {"enabled": True}}}}


def _pbs(agent, scan, answer):
    agent.config = PBS
    with mock.patch.object(agent, "should_report", return_value=True), mock.patch.object(backup, "pbs_scan", return_value=scan), \
            mock.patch.object(backup, "privileged", return_value=answer), mock.patch("os.geteuid", return_value=999):
        return {e["plugin"]: e for e in agent.check_pbs_backups()}


DENIED = {"datastores": {}, "denied": ["the datastore list"]}


def test_no_permission_is_not_a_backup_failure(agent):
    ev = _pbs(agent, DENIED, None)
    assert list(ev) == ["agent_backup_pbs_access"]
    assert "not a backup failure" in ev["agent_backup_pbs_access"]["message"]


def test_the_root_helper_reads_what_the_agent_may_not(agent):
    fresh = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    ev = _pbs(agent, DENIED, {"datastores": {"ds0": [["ct/1", fresh]]}, "denied": []})
    assert list(ev) == ["agent_backup_pbs"] and ev["agent_backup_pbs"]["status"] == "OK"


def test_datastore_cfg_and_denied_directory(tmp_path, monkeypatch):
    cfg = tmp_path / "datastore.cfg"
    cfg.write_text("datastore: ds0\n\tcomment x\n\tpath %s\n\ndatastore: ds1\n\tpath /nonexistent-pbs\n" % (tmp_path / "a"))
    (tmp_path / "a" / "ct" / "1" / "2026-12-01T00:00:00Z").mkdir(parents=True)
    monkeypatch.setattr(backup, "DATASTORE_CFG", str(cfg))
    scan = backup.pbs_scan({})
    assert scan == {"datastores": {"ds0": [["ct/1", "2026-12-01T00:00:00Z"]], "ds1": []}, "denied": []}
    with mock.patch.object(backup, "_groups", side_effect=PermissionError):
        assert backup.pbs_scan({})["denied"] == ["datastore ds0", "datastore ds1"]


def test_the_helper_operation_takes_no_arguments_and_needs_the_check_enabled():
    with mock.patch.object(root_helper, "_read_config", return_value={}):
        assert root_helper.handle(b'{"op": "pbs_scan"}')["data"] == {"datastores": {}, "denied": []}
    assert not root_helper.handle(b'{"op": "pbs_scan", "args": {"paths": {"x": "/root"}}}')["ok"]
    assert root_helper.command_allowed(["fail2ban-client", "get", "sshd", "bantime"])
    assert not root_helper.command_allowed(["fail2ban-client", "get", "--help", "bantime"])
    assert not root_helper.command_allowed(["fail2ban-client", "get", "sshd", "actions"])


class Agent(SecurityChecks, SelfProtectChecks):
    def __init__(self, tmp):
        self.hostname = "h"
        self.agent_version = "2026.12.097"
        self.config = {"agent_core": {"state_file": os.path.join(tmp, "state.json")}, "checks": {"security": {
            "auth_failures": {"enabled": True},
            "auto_response": {"playbooks": {"auth_failures_ban": {"mode": "execute", "threshold": 4}}}}}}
        self.last_reported_states = {}
        self.active_issues = {}

    def should_report(self, key, msg):
        changed = self.last_reported_states.get(key) != msg
        self.last_reported_states[key] = msg
        return changed


def _line(n, user, extra=""):
    return "Dec 24 10:00:00 h sshd[%d]: Failed %s for %s from 203.0.113.5 port 1 ssh2%s" % (
        n, "publickey" if extra else "password", user, extra)


def test_ban_finding_says_who_what_and_whether_it_holds(tmp_path):
    lines = [_line(i, "root") for i in range(3)] + [_line(10, "Hunter2secret"), _line(11, "invalid user adm1n")]
    lines.append(_line(12, "root", ": ED25519 SHA256:" + "A" * 43))
    banned = {"list": "203.0.113.5"}

    def f2b(args):
        return "600\n" if args[0] == "get" else "`- Banned IP list:\t%s\n" % banned["list"]

    a = Agent(str(tmp_path))
    res = {"executed": True, "steps": [{"step": "ban_source_ips", "ip": "203.0.113.5", "jail": "sshd", "rc": 0}]}
    with mock.patch.object(R, "apply_plan", return_value=res), mock.patch.object(R, "protected_reason", return_value=""), \
            mock.patch.object(a, "_journal_stream", side_effect=lambda args, st: (st.update(any=True, ok=True), iter(lines))[1]), \
            mock.patch.object(a, "_fail2ban", side_effect=f2b), mock.patch.object(a, "_authorized_key_fingerprints", return_value={}), \
            mock.patch.object(a, "_reverse_name", return_value=""):
        ev = a._auth_ban({"203.0.113.5": 6})[0]
        m = ev["message"]
        assert "1 still banned" in m and "for 10 min" in m and "still banned" in m and "6 failed logins" in m
        assert "root (4)" in m and "not authorized here" in m and "Hunter2secret" not in m + json.dumps(ev["params"])
        assert ev["code"] == "auth_ban" and ev["event_ids"][0].startswith("203.0.113.5@")
        assert a._auth_ban({}) == []                                     # nothing changed: no new report
        banned["list"] = ""
        later = a._auth_ban({})[0]
        assert "ban ended" in later["message"] and "0 still banned" in later["message"]
        assert later["event_ids"] == ev["event_ids"]                     # the same ban, not a new one
        d = json.load(open(str(tmp_path / "auth_bans.json")))
        d["bans"]["203.0.113.5"] -= 25 * 3600
        json.dump(d, open(str(tmp_path / "auth_bans.json"), "w"))
        a.active_issues[a.BAN_ISSUE] = later
        assert a._auth_ban({}) == [] and a.active_issues == {}            # over: no longer re-affirmed


def test_restart_after_an_upgrade_is_not_by_hand(tmp_path, monkeypatch):
    marker = tmp_path / "VERSION"
    marker.write_text("x")
    a = Agent(str(tmp_path))
    monkeypatch.setattr(selfprotect, "UPGRADE_FILES", (str(marker),))
    assert a._sp_recent_upgrade() and not a._sp_recent_upgrade(time.time() + 3600)
    monkeypatch.setattr(selfprotect, "UPGRADE_FILES", ())
    for version, kind in (("2026.12.096", "package"), ("2026.12.097", "manual")):
        a._sp_save("agent_run.json", {"clean": True, "stop_kind": "manual", "stopped": time.time(),
                                      "started": 1, "version": version})
        a._sp_note_start()
        assert a._sp_prev_stop["stop_kind"] == kind
    assert a.check_agent_restart()[0]["event_ids"][0].startswith("stop@")


def test_a_fingerprint_typed_as_the_user_name_is_not_an_offered_key():
    from checks.security_auth import AuthChecks as cls
    fake = "SHA256:" + "A" * 43
    line = "Failed password for invalid user %s from 192.0.2.5 port 22 ssh2" % fake
    assert not cls._KEY_FP_RE.search(line.rpartition(" ssh2:")[2] if " ssh2:" in line else "")
