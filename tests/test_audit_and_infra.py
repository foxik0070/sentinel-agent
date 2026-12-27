"""A19 tamper-evident record of reactions, A17 addresses a ban must never cut off."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import audit_log as al
from checks import response


# ── A19 ─────────────────────────────────────────────────────────────────────────
def test_chain_is_valid_and_each_line_names_the_previous(tmp_path):
    f = str(tmp_path / "r.log")
    for i in range(3):
        assert al.append({"kind": "ai", "n": i}, f)
    ok, n, why = al.verify(f)
    assert ok and n == 3 and why == ""
    lines = open(f).read().splitlines()
    assert json.loads(lines[0])["prev"] == al.GENESIS
    assert json.loads(lines[1])["prev"] == al._line_hash(lines[0])
    assert (os.stat(f).st_mode & 0o777) == 0o600


@pytest.mark.parametrize("how", ["edit", "delete_middle", "insert", "garbage", "drop_first"])
def test_any_change_breaks_the_chain(tmp_path, how):
    f = str(tmp_path / "r.log")
    for i in range(4):
        al.append({"n": i}, f)
    lines = open(f).read().splitlines()
    if how == "edit":
        lines[1] = lines[1].replace('"n": 1', '"n": 9')
        lines[1] = lines[1].replace('"n":1', '"n":9')
    elif how == "delete_middle":
        del lines[1]
    elif how == "insert":
        lines.insert(2, json.dumps({"n": "x", "prev": al.GENESIS}))
    elif how == "garbage":
        lines[2] = "not json"
    elif how == "drop_first":
        del lines[0]
    open(f, "w").write("\n".join(lines) + "\n")
    ok, n, why = al.verify(f)
    assert not ok and why


def test_the_honest_limit_of_a_chain_and_the_fingerprint_that_covers_it(tmp_path):
    # The NEWEST line has nothing after it to vouch for it, and a change made before the next line is appended is
    # built on. What closes that: the head hash travels to the server with the report, outside this machine.
    f = str(tmp_path / "r.log")
    for i in range(2):
        al.append({"n": i}, f)
    fingerprint = al.head(f)
    lines = open(f).read().splitlines()
    lines[-1] = lines[-1].replace('"n": 1', '"n": 7')
    open(f, "w").write("\n".join(lines) + "\n")
    assert al.verify(f)[0] is True                                   # the chain alone does not see it ...
    assert al.head(f) != fingerprint                                 # ... but the fingerprint the server holds does not match
    assert al.head(str(tmp_path / "none")) == al.GENESIS


def test_missing_file_is_fine_and_unwritable_dir_does_not_raise(tmp_path):
    assert al.verify(str(tmp_path / "none.log")) == (True, 0, "")
    assert al.append({"x": 1}, "/proc/nonexistent/dir/r.log") is False


def test_reactions_in_execute_mode_are_recorded_dry_runs_are_not(tmp_path, monkeypatch):
    f = str(tmp_path / "r.log")
    monkeypatch.setattr(al, "path", lambda: f)
    cfg = {"mode": "dry_run", "never_lock": {"users": ["svc"]}}
    plan = {"playbook": "compromised_account", "trigger": "persistence:cron", "user": "bob", "host": "h",
            "steps": [{"step": "kill_user_processes", "user": "bob"}]}
    response.apply_plan(plan, cfg)
    assert al.verify(f) == (True, 0, "")                              # dry_run: nothing to record
    monkeypatch.setattr(response, "execute_allowed", lambda c: "refused for the test")
    on = dict(cfg, playbooks={"compromised_account": {"mode": "execute", "live_triggers": ["persistence:cron"]}})
    r = response.apply_plan(plan, on, reference="h|x")
    ok, n, why = al.verify(f)
    assert ok and n == 1
    rec = json.loads(open(f).read().splitlines()[0])
    assert rec["kind"] == "compromised_account" and rec["user"] == "bob" and rec["executed"] is False
    assert rec["refused"] == "refused for the test" and rec["reference"] == "h|x"
    assert rec["steps"] == [{"step": "kill_user_processes", "user": "bob"}]


def test_the_check_reports_a_broken_chain_once_an_hour(tmp_path, monkeypatch):
    f = str(tmp_path / "r.log")
    monkeypatch.setattr(al, "path", lambda: f)
    for i in range(3):
        al.append({"n": i}, f)

    class A(al.AuditLogChecks):
        should_report = lambda self, k, m: True
    a = A()
    first = a.check_agent_audit_log()[0]
    assert first["status"] == "OK" and "3 entries, head " in first["message"]
    assert a.check_agent_audit_log() == []                           # not again within the hour
    lines = open(f).read().splitlines(); del lines[1]; open(f, "w").write("\n".join(lines) + "\n")
    a._audit_checked = 0.0
    ev = a.check_agent_audit_log()
    assert ev[0]["status"] == "CRITICAL" and ev[0]["plugin"] == "agent_audit_log" and "tampered" in ev[0]["message"]


def test_without_root_the_remote_chain_is_checked_too(tmp_path, monkeypatch):
    """The agent's own log is empty (nothing was ever executed locally): the root helper's chain is what counts."""
    f = str(tmp_path / "r.log")
    monkeypatch.setattr(al, "path", lambda: f)         # nothing written here

    class A(al.AuditLogChecks):
        should_report = lambda self, k, m: True
    a = A()
    with monkeypatch.context() as m:
        m.setattr(al.os, "geteuid", lambda: 1000)
        m.setattr(al, "privileged", lambda op: {"ok": True, "lines": 5, "head": "abc123abc123", "why": ""})
        ev = a.check_agent_audit_log()
    assert ev[0]["status"] == "OK" and "5 entries" in ev[0]["message"]
    a._audit_checked = 0.0
    with monkeypatch.context() as m:
        m.setattr(al.os, "geteuid", lambda: 1000)
        m.setattr(al, "privileged", lambda op: {"ok": False, "lines": 0, "head": "", "why": "line 2 does not follow"})
        ev = a.check_agent_audit_log()
    assert ev[0]["status"] == "CRITICAL" and "root helper" in ev[0]["message"]
    a._audit_checked = 0.0
    with monkeypatch.context() as m:                    # the helper is not reachable: fall back to the (empty) local chain
        m.setattr(al.os, "geteuid", lambda: 1000)
        m.setattr(al, "privileged", lambda op: None)
        ev = a.check_agent_audit_log()
    assert ev[0]["status"] == "OK" and "0 entries" in ev[0]["message"]


# ── A17 ─────────────────────────────────────────────────────────────────────────
@pytest.fixture
def infra(monkeypatch, tmp_path):
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("# generated\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.org\n")
    class P:
        def __init__(self, out): self.stdout = out
    def fake_run(cmd, **k):
        if cmd[:2] == ["ip", "-4"]: return P("default via 192.0.2.1 dev eth0 proto dhcp\n")
        if cmd[:2] == ["ip", "-6"]: return P("default via fe80::1 dev eth0\n")
        return P("")
    monkeypatch.setattr(response.subprocess, "run", fake_run)
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(str(resolv) if str(p) == "/etc/resolv.conf" else p, *a, **k))
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: [(2, 1, 6, "", ("198.51.100.77", 0))] if h == "sentinel.example.org" else (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(response, "own_addresses", lambda: set())
    response.set_server_url("https://sentinel.example.org:5050")
    yield
    response.set_server_url("")


def test_gateway_dns_and_server_are_never_banned(infra):
    got = response.infra_addresses(ttl=0)
    assert {"192.0.2.1", "fe80::1", "192.0.2.53", "2001:db8::53", "198.51.100.77"} <= got
    for a in ("192.0.2.1", "192.0.2.53", "198.51.100.77"):
        assert "gateway" in response.protected_reason(a)
    assert response.protected_reason("203.0.113.9") == ""            # an ordinary address can be banned


def test_unresolvable_server_does_not_break_the_check(infra, monkeypatch):
    response.set_server_url("https://gone.invalid")
    assert "192.0.2.1" in response.infra_addresses(ttl=0)
    assert response.protected_reason("203.0.113.9") == ""


def test_result_is_cached(infra, monkeypatch):
    first = response.infra_addresses()
    calls = []
    monkeypatch.setattr(response.subprocess, "run", lambda *a, **k: calls.append(1) or (_ for _ in ()).throw(OSError()))
    assert response.infra_addresses() == first and calls == []
