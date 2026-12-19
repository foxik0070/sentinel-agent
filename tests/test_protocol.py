"""Agent -> server protocol: signed requests, certificate pin, pause from the server, lost events."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import signing
import sentinel_agent as m
from checks import response as resp


class _Sess:
    def __init__(self):
        self.calls = []

    def post(self, url, **kw):
        self.calls.append((url, kw))

        class R:
            def raise_for_status(self): pass
            def json(self): return {}
        return R()


def _agent(mode="auto", **api):
    a = m.SentinelAgent.__new__(m.SentinelAgent)
    a.config = {"sentinel_api": dict(sign_requests=mode, **api)}
    a.session, a.api_url, a.token = _Sess(), "https://s.example.org", "k" * 40
    a.headers = {"Authorization": "Bearer " + a.token, "Content-Type": "application/json"}
    return a


def test_signature_covers_exact_body_path_and_method():
    body = b'{"a": 1}'
    h = signing.sign("k" * 40, "POST", m.INGEST_PATH, body)
    assert signing.verify("k" * 40, "POST", m.INGEST_PATH, body, h) is None
    for args in (("POST", m.INGEST_PATH, body + b" "), ("POST", "/x", body), ("GET", m.INGEST_PATH, body)):
        assert signing.verify("k" * 40, *args, h) == "bad"
    assert signing.verify("other", "POST", m.INGEST_PATH, body, h) == "bad"
    assert signing.verify("k" * 40, "POST", m.INGEST_PATH, body, h, now=10**10) == "skew"
    assert signing.verify("k" * 40, "POST", m.INGEST_PATH, body, "garbage") == "malformed"


@pytest.mark.parametrize("mode,bearer,signed", [("off", True, False), ("auto", True, True), ("only", False, True)])
def test_sign_modes(mode, bearer, signed):
    a = _agent(mode)
    a._post_ingest({"hostname": "h"}, timeout=3)
    url, kw = a.session.calls[0]
    assert url == "https://s.example.org" + m.INGEST_PATH
    assert ("Authorization" in kw["headers"]) is bearer
    assert (signing.HEADER in kw["headers"]) is signed
    if signed:      # the signature is over the bytes actually sent
        assert signing.verify(a.token, "POST", m.INGEST_PATH, kw["data"], kw["headers"][signing.HEADER]) is None


def test_gzip_body_is_what_gets_signed():
    import gzip
    a = _agent("auto", gzip=True)
    a._post_ingest({"hostname": "h"}, timeout=3, gzip_body=True)
    kw = a.session.calls[0][1]
    assert kw["headers"]["Content-Encoding"] == "gzip" and json.loads(gzip.decompress(kw["data"]))["hostname"] == "h"
    assert signing.verify(a.token, "POST", m.INGEST_PATH, kw["data"], kw["headers"][signing.HEADER]) is None


def test_payload_announces_capabilities():
    a = _agent()
    a.pending_events, a.max_pending_events, a.pending_metrics, a.pending_ai_sessions = [], 10, {}, None
    a.agent_version, a.os_name, a.os_id, a.hostname = "t", "x", "x", "h"
    a.push_to_sentinel([])
    body = json.loads(a.session.calls[0][1]["data"])
    assert set(body["capabilities"]) >= {"signature_v1", "token_rotation", "pause_reactions"}


# ── certificate pin ──────────────────────────────────────────────────────────────
def test_fingerprint_normalisation_and_validation():
    h = "ab" * 32
    assert m.normalize_fingerprint(h.upper()) == h
    assert m.normalize_fingerprint(":".join(h[i:i + 2] for i in range(0, 64, 2))) == h
    for bad in ("", None, "abc", "zz" * 32, "ab" * 31):
        assert m.normalize_fingerprint(bad) is None


def test_adapter_passes_the_pin_to_urllib3():
    seen = {}
    class Probe(m.SessionAdapter):
        pass
    ad = Probe(fingerprint="ab" * 32)
    ad.init_poolmanager(1, 1)
    assert ad.poolmanager.connection_pool_kw.get("assert_fingerprint") == "ab" * 32


def test_a_wrong_pin_does_not_silently_turn_pinning_off():
    a = m.SentinelAgent.__new__(m.SentinelAgent)
    a.config = {"sentinel_api": {"url": "https://s", "token": "x", "server_cert_sha256": "nonsense"}}
    with pytest.raises(SystemExit) as e:
        a._validate_config()
    assert e.value.code == 78
    a.config = {"sentinel_api": {"url": "https://s", "token": "x", "sign_requests": "sometimes"}}
    with pytest.raises(SystemExit) as e:
        a._validate_config()
    assert e.value.code == 78


# ── A20 pause ───────────────────────────────────────────────────────────────────
def test_pause_blocks_execution_but_not_planning():
    cfg = {"never_lock": {"users": ["svc"]}}
    resp.set_paused(False)
    assert resp.execute_allowed(cfg) is None
    resp.set_paused(True)
    try:
        assert "paused" in resp.execute_allowed(cfg)
        r = resp.apply_ai_plan({"steps": [{"step": "kill", "pid": 1}]}, {"playbooks": {"ai_processes": {"mode": "execute"}}, "mode": "execute"})
        assert not r["executed"] and "paused" in str(r["refused"]) or r["refused"]
    finally:
        resp.set_paused(False)


def test_server_answer_sets_and_clears_the_pause():
    a = _agent()
    a.pending_events, a.max_pending_events, a.pending_metrics, a.pending_ai_sessions = [], 10, {}, None
    a.agent_version, a.os_name, a.os_id, a.hostname = "t", "x", "x", "h"
    class S(_Sess):
        answer = {"pause_reactions": True}
        def post(self, url, **kw):
            r = super().post(url, **kw)
            r.json = lambda: self.answer
            return r
    a.session = S()
    resp.set_paused(False)
    a.push_to_sentinel([])
    assert resp._PAUSED is True
    a.session.answer = {}
    a.push_to_sentinel([])
    assert resp._PAUSED is False


# ── A24 lost events ─────────────────────────────────────────────────────────────
def test_overflow_is_remembered_and_reported(tmp_path):
    a = _agent()
    a.config["agent_core"] = {"state_file": str(tmp_path / "state.json")}
    a.max_pending_events = 3
    a._sp_note_loss(7)
    a._seen = {}
    a.should_report = lambda k, msg: True
    ev = a.check_agent_event_loss()
    assert ev[0]["status"] == "WARNING" and "7 event" in ev[0]["message"] and "3" in ev[0]["message"]
