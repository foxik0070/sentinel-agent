"""Reactions that wait for an administrator's approval."""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import approvals as ap
from checks import response
from checks.selfprotect import SelfProtectChecks


class _A(ap.ApprovalChecks, SelfProtectChecks):
    hostname = "h1"

    def __init__(self, tmp, approval=None, mode="execute"):
        resp = {"mode": mode, "never_lock": {"users": ["svc"]}, "playbooks": {"ai_processes": {"mode": mode}}}
        if approval is not None:
            resp["approval"] = approval
        self.config = {"agent_core": {"state_file": str(tmp / "state.json")}, "response": resp,
                       "checks": {"security": {"auto_response": {"mode": mode, "never_lock": {"users": ["svc"]}}}}}


PLAN = {"playbook": "ai_processes", "mode": "execute", "steps": [{"step": "terminate", "user": "bob", "tool": "x", "pid": 42}]}


def test_config_defaults_keep_the_old_behaviour(tmp_path):
    assert ap.approval_cfg({})["mode"] == "auto"
    assert ap.approval_cfg({"approval": {"mode": "bogus"}})["mode"] == "auto"       # a typo never turns approval on or off by accident
    assert not ap.needs_approval({}, "ai_processes")
    assert ap.needs_approval({"approval": {"mode": "require"}}, "ai_processes")
    assert not ap.needs_approval({"approval": {"mode": "require", "immediate_triggers": ["ai_processes"]}}, "ai_processes")


def test_no_gate_in_auto_mode(tmp_path):
    assert _A(tmp_path).approval_gate("ai", "ai_processes", PLAN) is None


def test_gate_holds_the_plan_and_names_what_it_waits_for(tmp_path):
    a = _A(tmp_path, {"mode": "require"})
    r = a.approval_gate("ai", "ai_processes", PLAN)
    assert r["executed"] is False and "does not support approvals" in r["refused"]      # the server has not said it can
    a._server_approvals = True
    assert "waiting for approval" in a.approval_gate("ai", "ai_processes", PLAN)["refused"]
    props, _ = a.proposals_payload()
    assert len(props) == 1 and props[0]["trigger"] == "ai_processes" and "plan" not in props[0]
    assert props[0]["steps"][0]["user"] == "bob"
    # the same plan again is the same proposal
    a.approval_gate("ai", "ai_processes", PLAN)
    assert len(a.proposals_payload()[0]) == 1
    # an empty plan has nothing to approve
    assert a.approval_gate("ai", "ai_processes", {"steps": []}) is None


def test_proposals_survive_a_restart(tmp_path):
    a = _A(tmp_path, {"mode": "require"}); a.approval_gate("ai", "ai_processes", PLAN)
    b = _A(tmp_path, {"mode": "require"})
    assert len(b.proposals_payload()[0]) == 1


def test_immediate_trigger_never_waits(tmp_path):
    a = _A(tmp_path, {"mode": "require", "immediate_triggers": ["persistence:authorized_keys"]})
    assert a.approval_gate("persistence", "persistence:authorized_keys", PLAN) is None
    assert a.approval_gate("persistence", "persistence:cron", PLAN) is not None


def test_approved_plan_runs_once_through_the_normal_checks(tmp_path, monkeypatch):
    a = _A(tmp_path, {"mode": "require"}); a._server_approvals = True
    a.approval_gate("ai", "ai_processes", PLAN)
    pid = a.proposals_payload()[0][0]["id"]
    calls = []
    monkeypatch.setattr(response, "apply_ai_plan", lambda plan, cfg: calls.append(plan) or {"executed": True})
    assert a.check_approved_reactions() == []                      # not approved yet: nothing happens
    a.note_server_answer({"approvals": True, "approved_proposals": [pid]})
    ev = a.check_approved_reactions()
    assert len(calls) == 1 and ev[0]["plugin"] == "agent_response_approved" and ev[0]["status"] == "WARNING"
    assert a.check_approved_reactions() == [] and len(calls) == 1  # not run twice
    props, results = a.proposals_payload()
    assert props == [] and results[0]["id"] == pid and results[0]["executed"] is True
    a.note_server_answer({"approvals": True, "results_received": [pid]})
    assert a.proposals_payload()[1] == []                           # the server has it, not sent again


def test_an_id_the_agent_never_made_is_ignored(tmp_path, monkeypatch):
    a = _A(tmp_path, {"mode": "require"})
    monkeypatch.setattr(response, "apply_ai_plan", lambda *x: pytest.fail("must not run"))
    a.note_server_answer({"approvals": True, "approved_proposals": ["deadbeefdeadbeef"]})
    assert a.check_approved_reactions() == []


def test_late_approval_is_not_run(tmp_path, monkeypatch):
    a = _A(tmp_path, {"mode": "require", "max_age_hours": 1}); a._server_approvals = True
    a.approval_gate("ai", "ai_processes", PLAN)
    pid = a.proposals_payload()[0][0]["id"]
    a._ap["pending"][pid]["created"] = time.time() - 2 * 3600
    monkeypatch.setattr(response, "apply_ai_plan", lambda *x: pytest.fail("must not run"))
    a.note_server_answer({"approvals": True, "approved_proposals": [pid]})
    ev = a.check_approved_reactions()
    assert "too late" in ev[0]["message"] and a.proposals_payload()[1][0]["executed"] is False


def test_pause_keeps_an_approved_reaction_waiting(tmp_path, monkeypatch):
    a = _A(tmp_path, {"mode": "require"}); a._server_approvals = True
    a.approval_gate("ai", "ai_processes", PLAN)
    pid = a.proposals_payload()[0][0]["id"]
    a.note_server_answer({"approvals": True, "approved_proposals": [pid]})
    monkeypatch.setattr(response, "apply_ai_plan", lambda *x: pytest.fail("must not run while paused"))
    response.set_paused(True)
    try:
        assert a.check_approved_reactions() == [] and pid in a._ap["pending"]
    finally:
        response.set_paused(False)
    monkeypatch.setattr(response, "apply_ai_plan", lambda *x: {"executed": True})
    assert a.check_approved_reactions()[0]["status"] == "WARNING"


def test_rejection_drops_the_proposal_and_says_so(tmp_path):
    a = _A(tmp_path, {"mode": "require"}); a._server_approvals = True
    a.approval_gate("ai", "ai_processes", PLAN)
    pid = a.proposals_payload()[0][0]["id"]
    a.note_server_answer({"approvals": True, "rejected_proposals": [pid]})
    props, results = a.proposals_payload()
    assert props == [] and results[0]["refused"] == "rejected by an administrator"
    # the same plan is not proposed again at once (it would come back every cycle) ...
    r = a.approval_gate("ai", "ai_processes", PLAN)
    assert "rejected this reaction" in r["refused"] and a.proposals_payload()[0] == []
    # ... but a rejection is not permanent: after the approval window it may be proposed again
    a._ap["rejected"][pid] = time.time() - 25 * 3600
    a.approval_gate("ai", "ai_processes", PLAN)
    assert len(a.proposals_payload()[0]) == 1
