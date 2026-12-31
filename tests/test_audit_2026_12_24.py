"""Fixes of the 2026-12-24 audit: the helper verifies failed logins before a ban, the upgrade marker, findings of
removed targets and of the escalation triggers, and the helper's undo directory."""
import json
import os
import subprocess
import time
from unittest import mock

import pytest

import root_helper as h
from checks import escalation, response, selfprotect
from checks.security_auth import AuthChecks
from checks.selfprotect import SelfProtectChecks
from conftest import REAL_JOURNAL_STREAM

ATTACKER, OTHER = "203.0.113.5", "198.51.100.7"


def _line(ip, pid, at=None):
    at = time.time() if at is None else at
    return "%s host sshd[%d]: Failed password for root from %s port 22 ssh2" % (
        time.strftime("%b %d %H:%M:%S", time.localtime(at)), pid, ip)


def _cfg(tmp_path, **auth):
    cfg = {"enabled": True, "window_minutes": 60}
    cfg.update(auth)
    return {"checks": {"security": {"auth_failures": cfg, "auto_response": {
        "mode": "execute", "undo_dir": str(tmp_path / "theirs"), "fail2ban_jails": ["j1"],
        "protected_networks": ["192.0.2.0/24"],
        "playbooks": {"auth_failures_ban": {"mode": "execute", "threshold": 3}}}}}}


@pytest.fixture
def helper(monkeypatch, tmp_path):
    own, ran = tmp_path / "own", []
    monkeypatch.setattr(h, "OWN_DIR", str(own))
    monkeypatch.setattr(response, "_run", lambda argv: ran.append(argv) or (0, ""))
    monkeypatch.setattr(response, "_jail_exists", lambda j: True)
    monkeypatch.setattr(response, "F2B_WRAPPER", str(tmp_path / "no-wrapper"))
    monkeypatch.setattr(response, "own_addresses", lambda: {"198.51.100.200"})
    monkeypatch.setattr(response, "infra_addresses", lambda ttl=300: frozenset())
    real_geteuid, real_own_dir = os.geteuid, h._own_dir

    def own_dir():
        # the ownership check of the helper's directory stays real: it compares with who really created it
        with monkeypatch.context() as m:
            m.setattr(os, "geteuid", real_geteuid)
            return real_own_dir()
    monkeypatch.setattr(h, "_own_dir", own_dir)
    monkeypatch.setattr(response.os, "geteuid", lambda: 0)

    def act(cfg, ips, journal=()):
        monkeypatch.setattr(h, "_config", lambda: cfg)
        with mock.patch("checks.security_auth.subprocess.run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "\n".join(journal), "")):
            return h.handle(json.dumps({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ips}})
                            .encode(), actions=True)
    act.ran, act.own = ran, own
    return act


def _banned(ran):
    return [argv[-1] for argv in ran]


def test_the_helper_bans_only_what_it_counts_itself(helper, tmp_path):
    journal = [_line(ATTACKER, i) for i in range(3)] + [_line(OTHER, 10), _line(OTHER, 11)]
    out = helper(_cfg(tmp_path), [ATTACKER, OTHER, "203.0.113.99"], journal)
    assert out["ok"] and out["data"]["executed"], out
    assert _banned(helper.ran) == [ATTACKER]


def test_a_refused_request_does_not_use_up_the_limit(helper, tmp_path):
    out = helper(_cfg(tmp_path), [OTHER], [_line(ATTACKER, i) for i in range(3)])
    assert out["ok"] and not out["data"]["executed"] and "does not find" in out["data"]["refused"]
    assert helper.ran == [] and not (helper.own / "agent_act_times.json").exists()


@pytest.mark.parametrize("auth", [{"enabled": False}, {"ignore_ips": [ATTACKER]}])
def test_the_helper_refuses_when_the_check_would_not_count(helper, tmp_path, auth):
    out = helper(_cfg(tmp_path, **auth), [ATTACKER], [_line(ATTACKER, i) for i in range(5)])
    assert not out["data"]["executed"] and helper.ran == []


def test_a_forged_user_name_and_a_successful_connection_prove_nothing(helper, tmp_path):
    forged = ["sshd[%d]: Invalid user a from %s from 192.0.2.77 port 22" % (i, OTHER) for i in range(5)]
    good = [_line(OTHER, 50) for _ in range(5)] + ["sshd[50]: Accepted publickey for u from %s port 22 ssh2" % OTHER]
    out = helper(_cfg(tmp_path), [OTHER], forged + good)
    assert not out["data"]["executed"] and helper.ran == []


def test_protected_and_own_addresses_stay_protected(helper, tmp_path):
    ips = ["192.0.2.9", "198.51.100.200"]
    out = helper(_cfg(tmp_path), ips, [_line(ip, n * 10 + i) for n, ip in enumerate(ips) for i in range(5)])
    assert not out["data"]["executed"] and helper.ran == []


def test_the_helper_never_bans_from_a_log_file(helper, tmp_path):
    log = tmp_path / "secure"                                          # any local user can write it with logger
    log.write_text("".join(_line(ATTACKER, i) + "\n" for i in range(9)))
    out = helper(_cfg(tmp_path, log_path=str(log)), [ATTACKER])
    assert not out["data"]["executed"] and helper.ran == []


def test_the_helper_ignores_a_configured_undo_dir(helper, tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(response, "apply_plan", lambda plan, rcfg, **kw: seen.append(kw) or {})
    helper(_cfg(tmp_path), [ATTACKER], [_line(ATTACKER, i) for i in range(3)])
    assert seen[0]["undo_dir"] == str(helper.own)


def test_a_connection_that_logs_in_later_is_not_counted(monkeypatch):
    lines = [_line(ATTACKER, i % 7) for i in range(60)] + [_line(OTHER, 100 + i) for i in range(5)]
    lines += ["sshd[3]: Accepted password for u from %s port 22 ssh2" % ATTACKER, _line(ATTACKER, 3)]
    failed_of_3 = len([i for i in range(60) if i % 7 == 3])
    count, addresses, accounts, _ = AuthChecks()._scan(iter(lines), {})
    assert addresses == {ATTACKER: 60 - failed_of_3, OTHER: 5} and count == 65 - failed_of_3
    assert accounts == {"root": count}
    assert AuthChecks()._scan(iter(lines), {}, {OTHER})[1] == {OTHER: 5}
    monkeypatch.setattr("checks.security_auth.MAX_PENDING", 3)           # settled early, nothing lost
    assert sum(AuthChecks()._scan(iter(lines[:65]), {})[1].values()) == 65


# ── the real streamed read, with a journalctl of our own ────────────────────
def _fake_journal(monkeypatch, tmp_path, script):
    tool = tmp_path / "journalctl"
    tool.write_text("#!/bin/sh\n" + script + "\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (tmp_path, os.environ["PATH"]))
    monkeypatch.setattr(AuthChecks, "_journal_stream", staticmethod(REAL_JOURNAL_STREAM))
    log = tmp_path / "secure"
    log.write_text("".join(_line(OTHER, i) + "\n" for i in range(4)))
    return {"log_path": str(log)}


FIVE = "for i in 1 2 3 4 5; do echo \"sshd[$i]: Failed password for root from %s port 22 ssh2\"; done" % ATTACKER


@pytest.mark.parametrize("script,found", [
    (FIVE, {ATTACKER: 5}),
    (FIVE + "; exit 1", {OTHER: 4}),                                   # a failed journal: the file
    (FIVE + "; exec sleep 30", {ATTACKER: 5}),                         # too slow: what was read counts
    ("exec sleep 30", {OTHER: 4}),                                     # hangs without a line: the file
    ('case "$*" in *--since*) ;; *) echo old;; esac', {OTHER: 4}),     # quiet window with a configured file
])
def test_the_streamed_read_chooses_its_source_as_before(monkeypatch, tmp_path, script, found):
    cfg = _fake_journal(monkeypatch, tmp_path, script)
    monkeypatch.setattr("checks.security_auth.STREAM_TIMEOUT", 1)
    assert AuthChecks()._auth_scan(cfg)[1] == found


def test_a_quiet_window_without_a_configured_file_is_quiet(monkeypatch, tmp_path):
    _fake_journal(monkeypatch, tmp_path, 'case "$*" in *--since*) ;; *) echo old;; esac')
    assert AuthChecks()._auth_scan({}) == (0, {}, {}, {})


def test_buffered_reactions_of_one_finding_are_all_replayed(agent):
    base = {"plugin": escalation.PLUGIN, "target": escalation.TARGET, "status": "CRITICAL", "message": "m"}
    agent.pending_events = [dict(base, auto_response={"user": u}) for u in ("alice", "bob")]
    agent.pending_ai_sessions, agent.hostname, agent.agent_version = None, "h", "1"
    agent.os_name = agent.os_id = "x"
    agent.response_history, sent = [], []

    class Answer:
        def raise_for_status(self):
            pass

        def json(self):
            return {}
    agent._post_ingest = lambda payload, **kw: sent.append(payload) or Answer()
    agent.proposals_payload = lambda: ([], [])
    agent.note_server_answer = lambda a: None
    agent._adopt_token = lambda t: None
    agent.push_to_sentinel([dict(base, auto_response={"user": "bob"})])
    assert [e["auto_response"]["user"] for e in sent[0]["events"]] == ["alice", "bob"]


# ── upgrade marker ──────────────────────────────────────────────────────────
def _marker(monkeypatch, tmp_path, uid=0, mode=0o644, age=0):
    path = tmp_path / "zz-balicek.conf"
    path.write_text("[Unit]\nRefuseManualStop=no\n")
    path.chmod(mode)
    os.utime(str(path), (time.time() - age, time.time() - age))
    real = os.lstat

    def lstat(p, *a, **k):
        st = real(p, *a, **k)
        if str(p) != str(path):
            return st
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid) + tuple(st)[5:])
    monkeypatch.setattr(selfprotect, "UPGRADE_MARKER", str(path))
    monkeypatch.setattr(selfprotect.os, "lstat", lstat)


@pytest.mark.parametrize("kw,kind", [({}, "package"), ({"uid": 1000}, "manual"), ({"mode": 0o666}, "manual"),
                                     ({"age": 3600}, "manual")])
def test_only_a_fresh_root_marker_means_an_upgrade(monkeypatch, tmp_path, kw, kind):
    _marker(monkeypatch, tmp_path, **kw)
    a = SelfProtectChecks()
    a._sp_package_manager_running = lambda: False
    assert a._sp_stop_kind(False) == kind


def test_the_new_version_reclassifies_a_stop_the_old_one_called_manual(monkeypatch, tmp_path):
    _marker(monkeypatch, tmp_path)
    a = SelfProtectChecks()
    a.config = {}
    saved = {"clean": True, "stop_kind": "manual", "stopped": time.time(), "started": time.time() - 100}
    a._sp_load = lambda name: dict(saved)
    a._sp_save = lambda name, data: None
    a._sp_note_start()
    assert a._sp_prev_stop["stop_kind"] == "package" and a._sp_restart_note(a._sp_started) is None


# ── removed targets ─────────────────────────────────────────────────────────
def _issue(plugin, target):
    return ("%s:%s" % (plugin, target), {"plugin": plugin, "target": target, "status": "WARNING", "message": "m"})


def _run_push(agent):
    pushed = []
    agent._save_state = lambda: None
    agent.push_to_sentinel = pushed.extend
    agent._default_gateway = lambda: None
    agent._apply_and_push([])
    return pushed


def test_a_removed_http_target_is_resolved_once(agent):
    old, new = "http://example.org/api/config", "http://example.org/api/health"
    agent.config = {"checks": {"network": {"http_checks": [{"url": new}]}}}
    agent.active_issues = dict([_issue("agent_network_http_monitor", old)])
    agent.last_reported_states = {"network:http:" + old: "m"}
    assert [(e["target"], e["status"]) for e in _run_push(agent)] == [(old, "OK")]
    assert not agent.active_issues and not agent.last_reported_states
    assert _run_push(agent) == []


def test_another_failing_target_keeps_the_finding_open(agent):
    agent.config = {"checks": {"services": [{"name": "kept"}]}}
    agent.active_issues = dict([_issue("agent_services_monitor", "kept"), _issue("agent_services_monitor", "gone")])
    assert [(e["target"], e["status"]) for e in _run_push(agent)] == [("kept", "WARNING")]


def test_an_unknown_gateway_clears_nothing(agent):
    agent.config = {"checks": {"network": {"monitor_reachability": True}}}
    agent.active_issues = dict([_issue("agent_network_reachability", "192.0.2.1")])
    assert [e["status"] for e in _run_push(agent)] == ["WARNING"]


# ── escalation findings ─────────────────────────────────────────────────────
def _scan(agent, found):
    agent.config = {"checks": {"security": {"auto_response": {"playbooks": {"compromised_account": {
        "triggers": ["escalation:exploit"]}}}}}}
    agent.hostname = "h"
    with mock.patch.object(escalation, "offenders", lambda c, heavy=True: found), \
            mock.patch.object(escalation.os, "geteuid", lambda: 0), \
            mock.patch.object(response, "_uid_of", lambda u: 1500):
        events = [e for e in escalation.EscalationChecks.check_account_escalation(agent)
                  if e["plugin"] == escalation.PLUGIN]
    for e in events:
        if e["status"] == "OK":
            agent.active_issues.pop("%s:%s" % (e["plugin"], e["target"]), None)
        else:
            agent.active_issues["%s:%s" % (e["plugin"], e["target"])] = dict(e)
    return events


def test_escalation_is_one_finding_that_names_everybody_and_then_closes(agent, monkeypatch):
    agent.active_issues = dict([_issue(escalation.PLUGIN, "exploit:old")])
    ev = _scan(agent, {"escalation:exploit": {"alice": ["one"]}})
    assert [(e["target"], e["status"]) for e in ev] == [("accounts", "CRITICAL")]
    assert list(agent.active_issues) == [escalation.PLUGIN + ":accounts"]
    ev = _scan(agent, {"escalation:exploit": {"alice": ["one"], "bob": ["two"]},
                       "report": {"escalation:exploit": {"carol": ["three"]}}})
    assert ev[-1]["status"] == "CRITICAL" and all(n in ev[-1]["message"] for n in ("alice", "bob", "carol"))
    assert _scan(agent, {}) == []                    # nothing new: the finding stays as it is
    later = time.time() + escalation.WINDOW + 1
    monkeypatch.setattr(escalation.time, "time", lambda: later)
    assert [(e["target"], e["status"]) for e in _scan(agent, {})] == [("accounts", "OK")]
    assert not agent.active_issues and _scan(agent, {}) == []
