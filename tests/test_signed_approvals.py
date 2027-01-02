"""Signed approvals: the root helper locks only what a person approved, where approval is required and the key of the
Sentinel server is installed. And the optional hourly cap of bans."""
import base64
import json
import os
import subprocess
import sys
import time
import types
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import root_helper as h
from checks import approvals as ap
from checks import audit_log, escalation
from checks import response as R
from checks.security import SecurityChecks
from checks.selfprotect import SelfProtectChecks

TRIGGER = "persistence:authorized_keys"
# Code under test runs inside the root helper, where nothing is delegated further.
AS_ROOT = types.SimpleNamespace(**dict(vars(os), geteuid=lambda: 0))


class Keys:
    def __init__(self, directory):
        directory.mkdir()
        self.private, self.public = str(directory / "k.pem"), str(directory / "approval.pub")
        subprocess.check_call(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.private])
        subprocess.check_call(["openssl", "ec", "-in", self.private, "-pubout", "-out", self.public],
                              stderr=subprocess.DEVNULL)
        os.chmod(self.public, 0o644)

    def sign(self, **over):
        now = int(time.time())
        claims = {"v": 1, "purpose": "sentinel-approval", "host": "h", "id": "0" * 16, "kind": "persistence",
                  "trigger": TRIGGER, "account": "bob", "steps": ["kill_user_processes", "lock_shell"],
                  "proposed": now, "issued": now, "expires": now + 3600}
        claims.update(over)
        data = json.dumps(claims, sort_keys=True)
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.private], input=data.encode(),
                             stdout=subprocess.PIPE, check=True).stdout
        return {"data": data, "sig": base64.b64encode(sig).decode()}


@pytest.fixture
def keys(tmp_path):
    return Keys(tmp_path / "keys")


def config(mode="require", **approval):
    return {"sentinel_api": {"hostname": "h"}, "response": {"approval": dict({"mode": mode}, **approval)},
            "checks": {"security": {"auto_response": {
                "never_lock": {"users": ["svc"]},
                "playbooks": {"compromised_account": {"mode": "execute", "triggers": [TRIGGER],
                                                      "live_triggers": [TRIGGER],
                                                      "steps": ["lock_shell", "kill_user_processes"]}}}}}}


def lock(tmp_path, key_path, cfg=None, approval=None, user="bob", wrote=None):
    """One `respond` request to the helper; nothing real is run. -> (answer data or whole answer, commands run)."""
    ran = []
    conf = tmp_path / "agent_config.yaml"
    conf.write_text(json.dumps(cfg or config()))
    args = {"playbook": "compromised_account", "trigger": TRIGGER, "user": user}
    if approval is not None:
        args["approval"] = approval
    with mock.patch.object(R, "os", AS_ROOT), mock.patch.object(h, "CONFIG_FILE", str(conf)), mock.patch.object(h, "OWN_DIR", str(tmp_path / "own")), \
         mock.patch.object(ap, "APPROVAL_KEY", key_path), mock.patch.object(ap, "KEY_OWNER", os.geteuid()), \
         mock.patch.object(audit_log, "_DIR", str(tmp_path)), mock.patch.object(R, "UNDO_DIR_DEFAULT", str(tmp_path)), \
         mock.patch.object(R, "_run", lambda a: ran.append(a) or (0, "")), \
         mock.patch.object(R, "_uid_of", lambda u: 5001), \
         mock.patch.object(R, "_lock_file", lambda p, *a, **k: ran.append(["lock", p]) or (None, None)), \
         mock.patch.object(escalation, "rights_of", lambda user, deadline: "none"), \
         mock.patch.object(escalation, "wrote_keys", wrote or (lambda u, now=None, window=3600: True)):
        out = h.handle(json.dumps({"op": "respond", "args": args}).encode(), actions=True)
    assert out["ok"], out
    return out["data"], ran


def refused(out):
    data, ran = out
    assert not data["executed"] and not ran, data
    return data["refused"]


def test_without_a_public_key_the_helper_acts_as_before_and_says_so(tmp_path):
    data, ran = lock(tmp_path, str(tmp_path / "none.pub"))
    assert data["executed"] and ["pkill", "-9", "-u", "bob"] in ran and "not verified" in data["approval"]


def test_with_a_key_an_unsigned_lock_is_refused(tmp_path, keys):
    assert "not signed" in refused(lock(tmp_path, keys.public))


def test_a_signed_approval_locks_once(tmp_path, keys):
    signed = keys.sign()
    data, ran = lock(tmp_path, keys.public, approval=signed)
    assert data["executed"] and ["pkill", "-9", "-u", "bob"] in ran and ran[0][0] == "lock"
    assert "already used" in refused(lock(tmp_path, keys.public, approval=signed))


@pytest.mark.parametrize("over, why", [
    ({"host": "other"}, "another host"), ({"account": "alice"}, "another account"),
    ({"trigger": "escalation:suid"}, "another trigger"), ({"expires": -400}, "expired"),
    ({"issued": 900}, "future"), ({"proposed": -25 * 3600}, "too late"),
    ({"purpose": "something else"}, "not an approval"), ({"expires": "never"}, "not an approval"),
])
def test_the_approval_is_bound(tmp_path, keys, over, why):
    # times are offsets from the moment of the test: taken at collection, a long run turned the future into the present
    over = {k: int(time.time()) + v if k in ("issued", "expires", "proposed") and isinstance(v, int) else v
            for k, v in over.items()}
    assert why in refused(lock(tmp_path, keys.public, approval=keys.sign(**over)))


def test_small_clock_differences_are_accepted(tmp_path, keys):
    now = int(time.time())
    assert lock(tmp_path, keys.public, approval=keys.sign(issued=now + 200, proposed=now + 200))[0]["executed"]


def test_a_forged_or_altered_approval_is_refused(tmp_path, keys):
    other = Keys(tmp_path / "other")
    assert "signature" in refused(lock(tmp_path, keys.public, approval=other.sign()))
    signed = keys.sign(account="alice")
    signed["data"] = signed["data"].replace("alice", "bob")
    assert "signature" in refused(lock(tmp_path, keys.public, approval=signed))


def test_only_the_approved_steps_run(tmp_path, keys):
    data, ran = lock(tmp_path, keys.public, approval=keys.sign(steps=["lock_shell"]))
    assert data["executed"] and ran and all(c[0] == "lock" for c in ran)


def test_a_key_others_can_write_is_refused(tmp_path, keys):
    os.chmod(keys.public, 0o666)
    assert "unsafe" in refused(lock(tmp_path, keys.public, approval=keys.sign()))
    os.chmod(keys.public, 0o644)
    os.chmod(os.path.dirname(keys.public), 0o777)
    assert "unsafe" in refused(lock(tmp_path, keys.public, approval=keys.sign()))


def test_a_link_is_not_a_key(tmp_path, keys):
    link = os.path.join(os.path.dirname(keys.public), "link.pub")
    os.symlink(keys.public, link)
    assert "unsafe" in refused(lock(tmp_path, link, approval=keys.sign()))


def test_auto_mode_and_immediate_triggers_need_no_signature(tmp_path, keys):
    assert lock(tmp_path, keys.public, cfg=config("auto"))[0]["executed"]
    assert lock(tmp_path, keys.public, cfg=config(immediate_triggers=[TRIGGER]))[0]["executed"]


def test_a_late_approval_looks_back_to_the_offence_only_when_it_is_signed(tmp_path, keys):
    seen = []

    def wrote(user, now=None, window=3600):
        seen.append(window)
        return window >= 5 * 3600                # the offence is five hours old

    old = int(time.time()) - 5 * 3600
    assert lock(tmp_path, keys.public, approval=keys.sign(proposed=old), wrote=wrote)[0]["executed"]
    assert seen[-1] >= 6 * 3600 - 5
    assert "does not find this offence" in refused(lock(tmp_path, str(tmp_path / "none.pub"), wrote=wrote))
    assert seen[-1] == 3600


def test_sudo_refusals_are_still_counted_per_hour_in_a_long_window():
    def records(*ages):
        return [json.dumps({"_EXE": "/usr/bin/su", "MESSAGE": "FAILED SU (to root) bob", "_UID": "1000",
                            "__REALTIME_TIMESTAMP": str(int((time.time() - a) * 1000000))}) for a in ages]

    for ages, expected in (((100, 5 * 3600, 9 * 3600), {}), ((18000, 18100, 18200), {"bob"})):
        found = {}
        with mock.patch.object(escalation, "_journal", lambda *a: records(*ages)), \
             mock.patch.object(escalation, "rights_of", lambda user, deadline: "none"), \
             mock.patch.object(escalation, "regular_account", lambda uid, cfg: "bob" if uid else None):
            escalation._scan_denied({}, found, time.monotonic() + 30)
        assert set(found.get("escalation:sudo_denied", {})) == set(expected)


# ── the agent ─────────────────────────────────────────────────────────────────

class _A(ap.ApprovalChecks, SelfProtectChecks):
    hostname = "h"

    def __init__(self, tmp, cfg):
        self.config = dict(cfg, agent_core={"state_file": str(tmp / "state.json")})
        self.last_reported_states = {}

    def should_report(self, key, message):
        if self.last_reported_states.get(key) == message:
            return False
        self.last_reported_states[key] = message
        return True


def test_the_signature_travels_with_the_approved_plan_to_the_helper(tmp_path):
    a = _A(tmp_path, config())
    plan = {"playbook": "compromised_account", "trigger": TRIGGER, "user": "bob",
            "steps": [{"step": "lock_shell", "files": ["/home/bob/.bashrc"], "message": "m"}], "mode": "execute"}
    a.approval_gate("persistence", TRIGGER, plan)
    proposals, _ = a.proposals_payload()
    assert proposals[0]["steps"][0]["user"] == "bob"                     # the person sees, and the server signs, whom
    pid = proposals[0]["id"]
    signed = {"data": "d", "sig": "s"}
    a.note_server_answer({"approvals": True, "approved_proposals": [pid], "approval_signatures": {pid: signed}})
    asked = []
    with mock.patch.object(R.os, "geteuid", return_value=999), mock.patch.object(audit_log, "_DIR", str(tmp_path)), \
         mock.patch.object(h, "ask", lambda op, **k: asked.append(k["args"]) or {"executed": True, "steps": []}):
        a.check_approved_reactions()
    assert asked == [{"playbook": "compromised_account", "trigger": TRIGGER, "user": "bob", "approval": signed}]


def test_the_agent_reports_a_missing_key_and_takes_it_back(tmp_path, keys):
    a = _A(tmp_path, config())
    with mock.patch.object(ap.os, "geteuid", return_value=999), mock.patch.object(ap, "KEY_OWNER", os.getuid()):
        with mock.patch.object(ap, "APPROVAL_KEY", str(tmp_path / "none.pub")):
            events = a.check_approved_reactions()
            assert [(e["plugin"], e["status"]) for e in events] == [("agent_approval_key", "WARNING")]
            assert a.check_approved_reactions() == []
        with mock.patch.object(ap, "APPROVAL_KEY", keys.public):
            assert [e["status"] for e in a.check_approved_reactions()] == ["OK"]
    assert _A(tmp_path, config("auto")).check_approved_reactions() == []


# ── the hourly cap of bans ────────────────────────────────────────────────────

class Banner(SecurityChecks, SelfProtectChecks):
    hostname = "h"

    def __init__(self, tmp, playbook):
        self.config = {"agent_core": {"state_file": str(tmp / "state.json")},
                       "checks": {"security": {"auto_response": {"playbooks": {"auth_failures_ban": playbook}}}}}
        self.last_reported_states = {}

    def should_report(self, *a):
        return True


def addresses(first, count=5):
    return {"203.0.113.%d" % i: 500 for i in range(first, first + count)}


def ban(tmp_path, playbook, ips):
    ran = []
    with mock.patch.object(R.os, "geteuid", return_value=0), mock.patch.object(R, "_run", lambda a: ran.append(a) or (0, "")), \
         mock.patch.object(R, "protected_reason", return_value=""), mock.patch.object(R, "ban_jails", return_value=["j"]), \
         mock.patch.object(R, "_jail_exists", return_value=True), mock.patch.object(audit_log, "_DIR", str(tmp_path)):
        Banner(tmp_path, playbook)._auth_ban(ips)
    return [a for a in ran if "banip" in a or "ban" in a]


def test_bans_have_their_own_optional_hourly_cap(tmp_path):
    playbook = {"mode": "execute", "threshold": 1, "max_per_hour": 3}
    assert len(ban(tmp_path, playbook, addresses(1))) == 3
    assert ban(tmp_path, playbook, addresses(20)) == []                  # counted across cycles and restarts


def test_without_the_cap_nothing_changes(tmp_path):
    assert len(ban(tmp_path, {"mode": "execute", "threshold": 1}, addresses(1))) == 5
    assert len(ban(tmp_path, {"mode": "execute", "threshold": 1}, addresses(20))) == 5


def test_the_helper_enforces_the_cap_with_its_own_counter(tmp_path):
    cfg = {"checks": {"security": {"auto_response": {"playbooks": {
        "auth_failures_ban": {"mode": "execute", "threshold": 1, "max_per_hour": 3}}}}}}
    conf = tmp_path / "agent_config.yaml"
    conf.write_text(json.dumps(cfg))
    ran = []
    with mock.patch.object(R, "os", AS_ROOT), mock.patch.object(h, "CONFIG_FILE", str(conf)), mock.patch.object(h, "OWN_DIR", str(tmp_path / "own")), \
         mock.patch.object(h, "_failed_logins", lambda c, ips: {i: 500 for i in ips}), \
         mock.patch.object(audit_log, "_DIR", str(tmp_path)), mock.patch.object(R, "UNDO_DIR_DEFAULT", str(tmp_path)), \
         mock.patch.object(R, "_run", lambda a: ran.append(a) or (0, "")), \
         mock.patch.object(R, "_uid_of", lambda u: 5001), \
         mock.patch.object(R, "protected_reason", return_value=""), mock.patch.object(R, "ban_jails", return_value=["j"]), \
         mock.patch.object(R, "_jail_exists", return_value=True):
        first = h.respond({"playbook": "auth_failures_ban", "ips": sorted(addresses(1))})
        second = h.respond({"playbook": "auth_failures_ban", "ips": sorted(addresses(20))})
    assert first["executed"] and len(first["steps"]) == 3
    assert not second["executed"] and "hourly" in second["refused"]
