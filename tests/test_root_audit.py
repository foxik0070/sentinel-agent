"""Root relace: zpusob prihlaseni a klic z journalu sshd (agent 041)."""
import subprocess

import pytest

from checks.security import SecurityChecks

WHO = "root     pts/0        2026-12-09 06:10 (10.0.131.27)\nroot     pts/1        2026-12-09 07:00 (203.0.113.9)\n"
JOURNAL = (
    "Failed publickey for root from 10.0.131.27 port 40000 ssh2: ED25519 SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
    "Accepted publickey for root from 10.0.131.27 port 40000 ssh2: RSA SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    "Accepted password for root from 203.0.113.9 port 50000 ssh2\n"
)


@pytest.fixture
def sec(agent, monkeypatch):
    agent.config = {"checks": {"security": {"monitor_root_logins": True, "root_login_resolve": False}}}
    agent.last_reported_states = {}
    calls = []

    def run(cmd, *a, **k):
        calls.append(cmd)
        if cmd[0] == "who":
            return subprocess.CompletedProcess(cmd, 0, stdout=WHO)
        if cmd[0] == "journalctl":
            return subprocess.CompletedProcess(cmd, 0, stdout=JOURNAL)
        return subprocess.CompletedProcess(cmd, 0, stdout="")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(SecurityChecks, "_authorized_key_fingerprints",
                        staticmethod(lambda: {"SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": ("root", "Jan Novak (laptop)")}))
    agent._call_log = calls
    return agent


def _root_evt(sec):
    ev = [e for e in SecurityChecks.check_security_metrics(sec) if e["plugin"] == "agent_security_root_monitor"]
    return ev[0]


def test_key_and_owner(sec):
    s = {x["tty"]: x for x in _root_evt(sec)["sessions"]}
    assert s["pts/0"]["auth"] == "publickey"
    assert s["pts/0"]["key_fp"].startswith("SHA256:bbbb")
    assert s["pts/0"]["key_owner"] == "Jan Novak (laptop)" and s["pts/0"]["key_account"] == "root"
    assert s["pts/0"]["ip"] == "10.0.131.27" and s["pts/0"]["since"] == "2026-12-09 06:10"


def test_password(sec):
    s = {x["tty"]: x for x in _root_evt(sec)["sessions"]}
    assert s["pts/1"]["auth"] == "password" and "key_fp" not in s["pts/1"]


def test_text_unchanged(sec):
    assert _root_evt(sec)["message"] == ("🟢 [ACTIVE] pts/0 from 10.0.131.27 (since 2026-12-09 06:10) | "
                                         "🟢 [ACTIVE] pts/1 from 203.0.113.9 (since 2026-12-09 07:00)")


def test_journal_only_once_per_session(sec):
    SecurityChecks.check_security_metrics(sec)
    sec.last_reported_states = {}
    SecurityChecks.check_security_metrics(sec)
    assert sum(1 for c in sec._call_log if c[0] == "journalctl") == 2   # two sessions, each once


def test_window_around_login(sec):
    SecurityChecks.check_security_metrics(sec)
    j = [c for c in sec._call_log if c[0] == "journalctl"][0]
    assert j[j.index("--since") + 1] == "2026-12-09 06:07:00" and j[j.index("--until") + 1] == "2026-12-09 06:13:00"


def test_new_who_format_with_terminal_after_sshd(sec, monkeypatch):
    """Debian 13: 'root  sshd pts/0  Dec  9 17:18 (IP)' is an interactive session."""
    new_who = ("root     sshd pts/0   Dec  9 06:10 (10.0.131.27)\n"
            "root     sshd         Dec  9 07:00 (203.0.113.9)\n")
    original = subprocess.run

    def run(cmd, *a, **k):
        if cmd[0] == "who":
            return subprocess.CompletedProcess(cmd, 0, stdout=new_who)
        return original(cmd, *a, **k)
    monkeypatch.setattr(subprocess, "run", run)
    e = _root_evt(sec)
    assert [x["tty"] for x in e["sessions"]] == ["pts/0"]          # non-interactive without pts is still skipped
    assert e["sessions"][0]["auth"] == "publickey"
    j = [c for c in sec._call_log if c[0] == "journalctl"][-1]
    assert j[j.index("--since") + 1].endswith("12-09 06:07:00")
