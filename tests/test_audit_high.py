"""Audit 2026-12-23: ssh journal on Debian, the "Ansible managed" comment, the compromised_account playbook."""
from unittest import mock

import root_helper
from checks import filediff, response
from checks.security_auth import AuthChecks
from checks.security_common import _change_messages


def _auth_run(monkeypatch, tmp_path, output, rc=0, unit=None, older=None):
    seen = []

    def run(cmd, **kwargs):
        if cmd[0] != "journalctl":
            return mock.Mock(returncode=1, stdout="")
        seen.append(cmd)
        # what real journalctl does: the units are OR-ed, and without -q an empty result is a line of text
        units = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-u"]
        source = output if "--since" in cmd or older is None else older
        text = "".join(source.get(u, "") for u in units)
        return mock.Mock(returncode=rc, stdout=text or ("" if "-q" in cmd else "-- No entries --\n"))

    class Auth(AuthChecks):
        config = {"checks": {"security": {"auth_failures": dict({"enabled": True, "threshold": 3},
                                                              **({"unit": unit} if unit else {}))}}}
        hostname = "h"

        def should_report(self, key, msg):
            return True

        def _auth_ban(self, addresses):
            self.addresses = addresses
            return []

        def _key_owner(self, key):
            return ""

        def _reverse_name(self, address):
            return ""

    monkeypatch.setattr("checks.security_auth.subprocess.run", run)
    monkeypatch.setattr("checks.security_auth.AUTH_LOG_FILES", [str(tmp_path / "auth.log")])
    (tmp_path / "auth.log").write_text("Dec 23 10:00:00 h sshd[9]: Failed password for x from 203.0.113.9 port 1 ssh2\n" * 9)
    check = Auth()
    return check, check.check_auth_failures(), seen


LINES = "".join("Dec 23 10:00:0%d h sshd[%d]: Failed password for root from 192.0.2.5 port 22 ssh2\n" % (i, i)
                for i in range(1, 5))


def test_debian_unit_is_read(monkeypatch, tmp_path):
    check, events, _ = _auth_run(monkeypatch, tmp_path, {"ssh": LINES})
    assert events[0]["status"] == "WARNING" and check.addresses == {"192.0.2.5": 4}


def test_quiet_journal_is_quiet_not_the_old_file(monkeypatch, tmp_path):
    check, events, _ = _auth_run(monkeypatch, tmp_path, {}, older={"ssh": LINES})
    assert events[0]["status"] == "OK" and check.addresses == {}


def test_file_is_read_when_the_journal_never_saw_ssh(monkeypatch, tmp_path):
    check, events, _ = _auth_run(monkeypatch, tmp_path, {})
    # read and reported, but never handed to the ban: any local user can write the file
    assert events[0]["status"] == "WARNING" and "203.0.113.9" in events[0]["message"] and check.addresses == {}


def test_file_is_read_when_the_journal_fails(monkeypatch, tmp_path):
    check, events, _ = _auth_run(monkeypatch, tmp_path, {}, rc=1)
    # read and reported, but never handed to the ban: any local user can write the file
    assert events[0]["status"] == "WARNING" and "203.0.113.9" in events[0]["message"] and check.addresses == {}


def test_configured_unit_only(monkeypatch, tmp_path):
    _, _, seen = _auth_run(monkeypatch, tmp_path, {"other": LINES}, unit="other")
    assert seen[0].count("-u") == 1 and "other" in seen[0]


def test_ansible_comment_hides_nothing_and_is_named(tmp_path):
    f = tmp_path / "authorized_keys"
    f.write_text("# Ansible managed\nssh-ed25519 AAAA attacker\n")
    with mock.patch("checks.filediff.subprocess.run", return_value=mock.Mock(returncode=1, stdout="")):
        assert filediff.managed_by(str(f)) is None
    assert filediff.has_ansible_marker(str(f))
    text = _change_messages([{"path": str(f), "added": ["k"], "ansible_marker": True}])
    assert "Ansible managed" in text


def test_helper_reads_the_same_response_section_as_the_agent(tmp_path, monkeypatch):
    cfg = {"checks": {"security": {"auto_response": {
        "mode": "dry_run", "never_lock": {"users": ["svc"]},
        "playbooks": {"compromised_account": {"triggers": ["persistence:authorized_keys"], "steps": ["kill_user_processes"]}}}}}}
    monkeypatch.setattr(root_helper, "_config", lambda: cfg)
    monkeypatch.setattr(root_helper, "_own_dir", lambda: str(tmp_path))
    built = []
    monkeypatch.setattr(response, "apply_plan", lambda plan, rcfg, **kw: built.append((plan, rcfg)) or {})
    monkeypatch.setattr(response, "UNDO_DIR_DEFAULT", response.UNDO_DIR_DEFAULT)
    from checks import audit_log
    monkeypatch.setattr(audit_log, "set_dir", lambda d: None)
    from checks import escalation
    monkeypatch.setattr(escalation, "wrote_keys", lambda user, now=None: True)
    monkeypatch.setattr(escalation, "rights_of", lambda user, deadline: "none")
    monkeypatch.setattr(response, "_uid_of", lambda u: 5001)
    root_helper.respond({"playbook": "compromised_account", "trigger": "persistence:authorized_keys", "user": "bob"})
    agent_cfg = cfg["checks"]["security"]["auto_response"]
    plan, rcfg = built[0]
    agent_plan = response.build_plan("persistence:authorized_keys", [], "bob", plan["host"], agent_cfg)
    assert rcfg == agent_cfg and plan["steps"] and plan["steps"] == agent_plan["steps"]


def test_a_crontab_never_locks_anyone():
    cfg = {"mode": "execute", "never_lock": {"users": ["svc"]}, "playbooks": {"compromised_account": {
        "mode": "execute", "triggers": ["persistence:cron"], "steps": ["lock_shell", "kill_user_processes"]}}}
    plan = response.build_plan("persistence:cron", [], "bob", "h", cfg)
    assert plan["steps"] == [] and "crontab is allowed" in plan["skipped"][0]


def test_general_execute_does_not_switch_account_locking_on():
    cfg = {"mode": "execute", "playbooks": {"compromised_account": {}, "auth_failures_ban": {}}}
    assert response.mode_of(cfg, "compromised_account") == "dry_run"
    assert response.mode_of({"mode": "execute"}, "compromised_account") == "dry_run"
    assert response.mode_of(cfg, "auth_failures_ban") == "execute"
    cfg["playbooks"]["compromised_account"]["mode"] = "execute"
    assert response.mode_of(cfg, "compromised_account") == "execute"
