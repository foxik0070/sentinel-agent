"""Logins of root over SSH, also without a terminal, are read from the journal: only the new ones, equal ones together."""
import subprocess

import pytest
import requests

from checks import rootlogins
from checks.security import SecurityChecks

KEY, OTHER = "SHA256:" + "b" * 43, "SHA256:" + "c" * 43


def line(at, ip="192.0.2.10", key=KEY, user="root", how="publickey"):
    return "%d.123456 host sshd[77]: Accepted %s for %s from %s port 40000 ssh2%s" % (
        at, how, user, ip, ": ED25519 %s" % key if key else "")


@pytest.fixture
def sec(agent, monkeypatch, tmp_path):
    agent.config = {"agent_core": {"state_file": str(tmp_path / "state.json")},
                    "checks": {"security": {"monitor_root_logins": True}}}
    agent.journal, agent.asked, agent.code = [], [], 0
    monkeypatch.setattr(SecurityChecks, "_authorized_key_fingerprints", staticmethod(lambda: {KEY: ("root", "automation")}))

    def run(cmd, *a, **k):
        agent.asked.append(cmd)
        after = [c for c in cmd if c.startswith("--after-cursor=")]
        lines = agent.journal[int(after[0][15:]):] if after else agent.journal
        if after and agent.code:
            return subprocess.CompletedProcess(cmd, agent.code, stdout="")
        out = "\n".join(lines) + ("\n-- cursor: %d\n" % len(agent.journal) if lines else "")
        return subprocess.CompletedProcess(cmd, 0, stdout=out)
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(rootlogins.time, "time", lambda: 1000.0)
    return agent


def look(a, sent=True):
    a._root_logins_at = None
    a.pending_root_logins = None
    assert a.check_root_logins() == []                 # never a finding: the server judges
    out = a.pending_root_logins
    if sent:
        a.root_logins_sent()
    return out


def test_logins_without_a_terminal_are_counted_together(sec):
    sec.journal = [line(500)]                          # before the first start: no history
    assert look(sec) == {"logins": [], "more": 0}
    sec.journal += [line(1010), line(1020), line(1030, ip="198.51.100.4", key=OTHER), line(1040, user="jane"),
                    line(1050, ip="2001:db8::5", key=None, how="password"),
                    "1060.000001 host sshd[78]: Failed password for root from 192.0.2.66 port 1 ssh2"]
    got = {x["ip"]: x for x in look(sec)["logins"]}
    assert got["192.0.2.10"] == {"ip": "192.0.2.10", "auth": "publickey", "key_type": "ED25519", "key_fp": KEY, "count": 2,
                                 "first": 1010, "last": 1020, "key_account": "root", "key_owner": "automation"}
    assert got["198.51.100.4"]["key_fp"] == OTHER and "key_owner" not in got["198.51.100.4"]
    assert got["2001:db8::5"]["auth"] == "password" and "key_fp" not in got["2001:db8::5"]
    assert set(got) == {"192.0.2.10", "198.51.100.4", "2001:db8::5"}
    assert look(sec) == {"logins": [], "more": 0}      # only the new records are read
    assert "--after-cursor=7" in sec.asked[-1]
    sec.journal.append(line(1100))
    assert [x["count"] for x in look(sec)["logins"]] == [1]


def test_what_was_not_delivered_is_sent_again_also_after_a_restart(sec):
    look(sec)
    sec.journal = [line(1010)]
    assert look(sec, sent=False)["logins"][0]["count"] == 1
    sec.journal.append(line(1020))
    assert look(sec, sent=False)["logins"][0]["count"] == 2
    del sec._root_logins                               # restarted before the server answered
    assert look(sec)["logins"][0]["count"] == 2
    del sec._root_logins
    assert look(sec)["logins"] == []


def test_a_lost_cursor_goes_on_by_time(sec):
    look(sec)
    sec.journal = [line(1010)]
    look(sec)
    sec.journal.append(line(1020))
    sec.code = 1
    assert [(x["count"], x["first"]) for x in look(sec)["logins"]] == [(1, 1020)]


def test_different_ones_are_bounded(sec):
    look(sec)
    sec.journal = [line(1010 + i, ip="192.0.%d.%d" % (i // 200, i % 200 + 1)) for i in range(rootlogins.MOST + 30)]
    got = look(sec)
    assert len(got["logins"]) == rootlogins.MOST and got["more"] == 30


def test_not_every_cycle_and_not_when_off(sec):
    look(sec)
    n = len(sec.asked)
    sec.check_root_logins()
    assert len(sec.asked) == n
    sec.config["checks"]["security"]["monitor_root_logins"] = False
    sec._root_logins_at = None
    sec.check_root_logins()
    assert len(sec.asked) == n


def test_report_carries_them_until_the_server_answers(sec, monkeypatch):
    sec.pending_events, sec.pending_metrics, sec.pending_ai_sessions, sec.max_pending_events = [], {}, None, 5
    sec.hostname, sec.agent_version, sec.os_name, sec.os_id = "h", "1", "", ""
    look(sec)
    sec.journal = [line(1010)]
    look(sec, sent=False)
    sec.pending_root_logins = want = sec._root_logins_report()
    seen = []

    class Answer:
        def raise_for_status(self): pass
        def json(self): return {}

    def post(payload, **k):
        seen.append(payload)
        if len(seen) == 1:
            raise requests.exceptions.ConnectionError("down")
        return Answer()
    monkeypatch.setattr(sec, "_post_ingest", post, raising=False)
    sec.push_to_sentinel([])
    sec.push_to_sentinel([])
    sec.push_to_sentinel([])
    assert [p.get("root_logins") for p in seen] == [want, want, None]
