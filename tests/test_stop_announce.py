"""On SIGTERM the agent announces the stop and exits, even when the server is unreachable."""
import pytest

from sentinel_agent import SentinelAgent


class _Session:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def post(self, url, **kw):
        self.calls.append((url, kw))
        if self.fail:
            raise ConnectionError("server nedostupny")


def _agent(session):
    a = SentinelAgent.__new__(SentinelAgent)
    a.config = {"sentinel_api": {}}
    a.session = session
    a.api_url = "https://sentinel.example.com"
    a.headers = {"Authorization": "Bearer x"}
    a.token = "x" * 40
    a.hostname = "web-01"
    a.agent_version = "2026.12.036"
    a._sd_notify = lambda state: None
    a._stop_reason = lambda kind=None, who=None: "SIGTERM (systemctl stop/restart)"
    return a


def test_announces_stop_and_exits():
    s = _Session()
    with pytest.raises(SystemExit) as exc:
        _agent(s)._announce_stop()
    assert exc.value.code == 0
    url, kw = s.calls[0]
    assert url.endswith("/api/v1/agent/ingest")
    body = __import__("json").loads(kw["data"])
    assert body["stopping"] == {"reason": "SIGTERM (systemctl stop/restart)"}
    assert body["events"] == []
    assert kw["timeout"] <= 3


def test_unreachable_server_does_not_delay_stop():
    with pytest.raises(SystemExit):
        _agent(_Session(fail=True))._announce_stop()


def test_notify_socket_not_inherited_by_children(monkeypatch, tmp_path):
    import os
    import socket as _s
    path = str(tmp_path / "notify.sock")
    srv = _s.socket(_s.AF_UNIX, _s.SOCK_DGRAM)
    srv.bind(path)
    monkeypatch.setenv("NOTIFY_SOCKET", path)
    a = SentinelAgent.__new__(SentinelAgent)
    a._sd_notify("READY=1")
    assert "NOTIFY_SOCKET" not in os.environ      # subprocesses no longer inherit it
    a._sd_notify("WATCHDOG=1")                    # hlavni proces posila dal
    assert srv.recv(64) == b"READY=1"
    assert srv.recv(64) == b"WATCHDOG=1"
    srv.close()


def test_the_stop_reason_names_the_cause():
    a = SentinelAgent.__new__(SentinelAgent)
    assert a._stop_reason("shutdown") == "system shutdown"
    assert a._stop_reason("package") == "package update"
    assert "by hand" in a._stop_reason("manual", ["root pts/0 (192.0.2.5)"]) and "root pts/0" in a._stop_reason("manual", ["root pts/0 (192.0.2.5)"])
    assert "nobody" in a._stop_reason("manual", [])


def test_the_announcement_carries_the_cause(monkeypatch):
    s = _Session()
    a = _agent(s)
    a._stop_reason = SentinelAgent._stop_reason.__get__(a)
    a._system_stopping = lambda: False
    a._sp_package_manager_running = lambda: False
    a._sp_logged_in = lambda: ["root pts/0 (192.0.2.5)"]
    a._sp_mark_clean = lambda kind=None, who=None: None
    a._sp_stop_kind = lambda stopping: "manual"
    with pytest.raises(SystemExit):
        a._announce_stop()
    body = __import__("json").loads(s.calls[0][1]["data"])
    assert "by hand" in body["stopping"]["reason"] and "root pts/0" in body["stopping"]["reason"]
