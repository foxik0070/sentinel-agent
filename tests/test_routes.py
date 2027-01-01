"""sentinel_api.routes: an ordered list of ways to the server (a relay first, optionally another one)."""
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import time

import pytest
import requests
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import doctor
import sentinel_agent as m
import signing
from checks import response as resp

PIN_A, PIN_B = "ab" * 32, "cd" * 32
TOKEN = "k" * 40
EVENT = {"plugin": "p", "target": "t", "status": "WARNING", "message": "m"}


class _Answer:
    def __init__(self, status=200, body=None):
        self.status_code, self.body = status, body or {}

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError("HTTP %d" % self.status_code)


class _Way:
    """The session of one route: `answer` is a status, an answer or an exception."""
    def __init__(self, answer=200):
        self.answer, self.calls = answer, []

    def post(self, url, **kw):
        self.calls.append(dict(kw, url=url))
        if isinstance(self.answer, Exception):
            raise self.answer
        return _Answer(self.answer) if isinstance(self.answer, int) else self.answer


class _Clock:
    def __init__(self, monkeypatch):
        self.now = 1000.0
        monkeypatch.setattr(m.time, "monotonic", lambda: self.now)


@pytest.fixture
def clock(monkeypatch):
    return _Clock(monkeypatch)


def _config(tmp_path, monkeypatch, api):
    path = tmp_path / "agent_config.yaml"
    path.write_text(yaml.safe_dump({"sentinel_api": dict({"token": TOKEN, "hostname": "h"}, **api),
                                    "agent_core": {"state_file": str(tmp_path / "s" / "state.json")}}))
    (tmp_path / "s").mkdir(exist_ok=True)
    monkeypatch.setattr(m, "CONFIG_FILE", str(path))
    return path


@pytest.fixture
def build(tmp_path, monkeypatch):
    def make(*answers, **api):
        api.setdefault("sign_requests", "only")
        api.setdefault("routes", [{"url": "https://r%d.example.org/" % (n + 1)} for n in range(len(answers))])
        _config(tmp_path, monkeypatch, api)
        a = m.SentinelAgent()
        ways = [_Way(x) for x in answers]
        a._server_routes = [(settings, way) for (settings, _), way in zip(a._server_routes, ways)]
        return a, ways
    yield make
    resp.set_server_url("")
    resp.set_paused(False)


DOWN = requests.exceptions.ConnectionError("refused")


# ── failover ─────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("why", [DOWN, requests.exceptions.ReadTimeout("t"), requests.exceptions.ConnectTimeout("t"),
                                 requests.exceptions.SSLError("pin"), OSError("no CA bundle"), 502, 503, 504])
def test_a_route_that_is_down_is_replaced_by_the_next(build, why):
    a, ways = build(why, 200)
    a.push_to_sentinel([EVENT])
    assert [len(w.calls) for w in ways] == [1, 1] and a.pending_events == []
    a.push_to_sentinel([EVENT])
    assert [len(w.calls) for w in ways] == [1, 2]              # the dead one costs nothing any more


@pytest.mark.parametrize("status", [400, 401, 403, 404, 413, 429, 500])
def test_a_refusal_is_an_answer_not_an_outage(build, status):
    a, ways = build(status, 200)
    a.push_to_sentinel([EVENT])
    assert [len(w.calls) for w in ways] == [1, 0]
    assert [e["target"] for e in a.pending_events] == ["t"]    # kept for the next report


def test_a_redirect_leads_nowhere_and_loses_nothing(build):
    a, ways = build(302, 200)
    a.push_to_sentinel([EVENT])
    assert ways[0].calls[0]["allow_redirects"] is False
    assert not ways[1].calls and len(a.pending_events) == 1


def test_all_is_well_no_extra_traffic(build, clock):
    a, ways = build(200, 200)
    for _ in range(50):
        clock.now += 60
        a.push_to_sentinel([])
    assert [len(w.calls) for w in ways] == [50, 0]


def test_an_address_that_is_not_listed_is_never_used(build, capsys):
    a, ways = build(DOWN, url="https://direct.example.org")
    a.session = _Way(200)
    a.push_to_sentinel([EVENT])
    assert not a.session.calls and len(a.pending_events) == 1
    assert "direct.example.org) is not among sentinel_api.routes" in capsys.readouterr().out


def test_nothing_is_lost_while_no_route_works(build):
    a, ways = build(DOWN, 503)
    a.push_to_sentinel([EVENT])
    a.push_to_sentinel([dict(EVENT, target="u")])
    assert [e["target"] for e in a.pending_events] == ["t", "u"]
    assert [e["target"] for e in json.load(open(a.state_file))["pending_events"]] == ["t", "u"]
    ways[1].answer = 200
    a.push_to_sentinel([])
    assert [e["target"] for e in json.loads(ways[1].calls[-1]["data"])["events"]] == ["t", "u"]
    assert a.pending_events == []


# ── each attempt ─────────────────────────────────────────────────────────────────
def test_every_attempt_is_signed_anew_and_says_its_route(build):
    a, ways = build(requests.exceptions.ReadTimeout("processed, but late"), 200)
    a.pending_metrics = {"x": 1}
    a.push_to_sentinel([EVENT])
    one, two = ways[0].calls[0], ways[1].calls[0]
    nonces = {signing.parse(c["headers"][signing.HEADER])[1] for c in (one, two)}
    assert len(nonces) == 2
    for call, route in ((one, 1), (two, 2)):
        assert "Authorization" not in call["headers"]
        assert signing.verify(TOKEN, "POST", m.INGEST_PATH, call["data"], call["headers"][signing.HEADER]) is None
        assert json.loads(call["data"])["metrics"] == {"x": 1, "agent_route": route}


def test_a_relay_that_reads_the_token_is_warned_about(build, capsys):
    build(200, sign_requests="only")
    assert "bearer token" not in capsys.readouterr().out
    build(200, sign_requests="auto")
    assert "routes is used without sign_requests: only" in capsys.readouterr().out


def test_a_report_stored_by_the_relay_stays_in_the_agent_too(build, capsys):
    """The relay answers 503 to what it stored: only the server may confirm events, pause reactions or approve them."""
    a, ways = build(_Answer(200, {"pause_reactions": True, "approvals": True}))
    a.push_to_sentinel([])
    ways[0].answer = _Answer(503, {"status": "stored"})
    a.push_to_sentinel([EVENT])
    assert resp._PAUSED is True and a._server_approvals is True and len(a.pending_events) == 1
    assert "route 1: the relay cannot reach Sentinel and has stored the report. Buffered 1" in capsys.readouterr().out


# ── return to the first route ────────────────────────────────────────────────────
def test_the_first_route_is_tried_again_after_a_while(build, clock):
    a, ways = build(DOWN, 200)
    a.push_to_sentinel([])
    for _ in range(9):
        clock.now += 60
        a.push_to_sentinel([])
    assert len(ways[0].calls) == 1
    clock.now += 60
    a.push_to_sentinel([])                                     # still down: the report goes the other way at once
    assert [len(w.calls) for w in ways] == [2, 11]
    ways[0].answer = 200
    clock.now += 60
    a.push_to_sentinel([])
    assert [len(w.calls) for w in ways] == [2, 12]
    clock.now += m.ROUTE_RETURN_SEC
    a.push_to_sentinel([])
    a.push_to_sentinel([])
    assert [len(w.calls) for w in ways] == [4, 12]


def test_time_of_one_report_is_bounded(build, clock):
    a, ways = build(DOWN, DOWN, DOWN, 200)

    def slow(way):
        def post(url, timeout, **kw):
            way.calls.append(timeout)
            clock.now += sum(timeout)                          # accepts the connection late and never answers
            raise requests.exceptions.ReadTimeout("t")
        return post
    for w in ways[:3]:
        w.post = slow(w)
    began = clock.now
    a.push_to_sentinel([EVENT])
    assert clock.now - began <= 10
    assert ways[0].calls == [(2, 5)] and not ways[3].calls and len(a.pending_events) == 1
    a.push_to_sentinel([])                                     # goes on where the time ran out
    assert ways[3].calls and a.pending_events == []


def test_a_dead_route_does_not_delay_the_stop(build, clock):
    a, ways = build(DOWN, 200)
    with pytest.raises(SystemExit):
        a._announce_stop()
    assert all(sum(w.calls[0]["timeout"]) <= 5 for w in ways)
    assert "metrics" not in json.loads(ways[1].calls[0]["data"])


# ── finding ──────────────────────────────────────────────────────────────────────
def test_a_long_time_on_another_route_is_a_low_finding(build, clock):
    a, ways = build(DOWN, 200)
    a.push_to_sentinel([])
    clock.now += 3000
    a.push_to_sentinel([])
    assert a.check_server_route() == []
    clock.now += 700
    found = a.check_server_route()
    assert [(e["plugin"], e["status"], e["severity"]) for e in found] == [("agent_server_route", "WARNING", "low")]
    assert "r1.example.org" in found[0]["message"] and "route 2 of 2 (r2.example.org)" in found[0]["message"]
    assert a.check_server_route() == []
    a._route_away = a._route_ok = None                         # after a restart nothing is known yet: not closed
    assert a.check_server_route() == []
    ways[0].answer = 200
    a._route = 0
    a.push_to_sentinel([])
    assert [e["status"] for e in a.check_server_route()] == ["OK"]
    assert a.check_server_route() == []


# ── configuration ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("api, word", [
    ({"routes": []}, "at least one"),
    ({"routes": "https://r.example.org"}, "must be a list"),
    ({"routes": ["https://r.example.org"]}, "entry 1 is not a mapping"),
    ({"routes": [{"url": "https://r.example.org"}, {"url": "http://192.0.2.10:5050"}]}, "entry 2 (http://192.0.2.10:5050)"),
    ({"routes": [{"ca_bundle": "/x"}]}, "url must be"),
    ({"routes": [{"url": "https://:8443"}]}, "no valid host name or port"),
    ({"routes": [{"url": "https://r.example.org:99999"}]}, "no valid host name or port"),
    ({"routes": [{"url": "https://r.example.org:0"}]}, "no valid host name or port"),
    ({"routes": [{"url": "https://r.example.org:x"}]}, "no valid host name or port"),
    ({"routes": [{"url": "https://[relay]"}]}, "no valid host name or port"),
    ({"routes": [{"url": "https://a..example.org"}]}, "no valid host name or port"),
    ({"routes": [{"url": "https://?x"}]}, "no valid host name or port"),
    ({"routes": [{"url": "r.example.org"}]}, "url must be"),
    ({"routes": [{"url": "https://r.example.org", "server_cert_sha256": "nonsense"}]}, "fingerprint"),
    ({"routes": [{"url": "https://r.example.org", "server_cert": PIN_A}]}, "unknown key(s): server_cert"),
    ({"routes": [{"url": "https://r.example.org"}], "server_cert_sha256": PIN_A}, "together with routes"),
    ({"routes": [{"url": "https://r.example.org"}], "ca_bundle": "/x"}, "together with routes"),
])
def test_a_wrong_list_is_refused_with_78(tmp_path, monkeypatch, capsys, api, word):
    path = _config(tmp_path, monkeypatch, api)
    with pytest.raises(SystemExit) as e:
        m.SentinelAgent()
    assert e.value.code == 78 and word in capsys.readouterr().out
    assert ("FAIL", "routes") in [(lv, name) for lv, name, _ in doctor.diagnose(str(path), is_root=True)]


def test_plain_http_only_when_allowed(build):
    a, _ = build(200, routes=[{"url": "http://192.0.2.10:5050"}], allow_insecure_http=True)
    assert a.api_url == "http://192.0.2.10:5050"


def test_ca_and_pin_belong_to_their_route(tmp_path, monkeypatch):
    _config(tmp_path, monkeypatch, {"sign_requests": "only", "source_ip": "127.0.0.1", "routes": [
        {"url": "https://r1.example.org", "server_cert_sha256": PIN_A}, {"url": "https://r2.example.org", "ca_bundle": "/ca2.pem"},
        {"url": "https://r3.example.org", "server_cert_sha256": PIN_B, "ca_bundle": "/ca3.pem"}]})
    a = m.SentinelAgent()
    sessions = [s for _, s in a._server_routes]
    assert len({id(s) for s in sessions}) == 3
    assert [s.get_adapter("https://x").fingerprint for s in sessions] == [PIN_A, None, PIN_B]
    assert {s.get_adapter("https://x").source_address for s in sessions} == {"127.0.0.1"}
    assert [m.tls_verify(w) for w, _ in a._server_routes] == [True, "/ca2.pem", "/ca3.pem"]


def test_url_alone_works_as_before(tmp_path, monkeypatch):
    _config(tmp_path, monkeypatch, {"url": "https://s.example.org/", "ca_bundle": "/ca.pem", "server_cert_sha256": PIN_A})
    a = m.SentinelAgent()
    assert a._server_routes == () and a.session.get_adapter("https://x").fingerprint == PIN_A
    a.session = _Way(503)
    a.pending_metrics = {"x": 1}
    a.push_to_sentinel([EVENT])
    call, = a.session.calls
    assert set(call) == {"url", "headers", "data", "timeout", "verify", "stream"}
    assert (call["url"], call["timeout"], call["verify"]) == ("https://s.example.org" + m.INGEST_PATH, 5, "/ca.pem")
    assert json.loads(call["data"])["metrics"] == {"x": 1} and call["headers"]["Authorization"] == "Bearer " + TOKEN
    assert a.check_server_route() == [] and len(a.pending_events) == 1


def test_reload_leaves_the_connection_as_it_started(tmp_path, monkeypatch, capsys):
    _config(tmp_path, monkeypatch, {"url": "https://s.example.org", "ca_bundle": "/ca.pem"})
    a = m.SentinelAgent()
    path = _config(tmp_path, monkeypatch, {"sign_requests": "only", "routes": [{"url": "https://r.example.org"}]})
    path.write_text(path.read_text() + "checks: {x: 2}\n")
    a._reload_config(None, None)
    assert a.config["checks"] == {"x": 2} and a.config["sentinel_api"]["ca_bundle"] == "/ca.pem"
    assert "after a restart" in capsys.readouterr().out
    a.session = _Way(200)
    a.push_to_sentinel([])
    assert a.session.calls[0]["verify"] == "/ca.pem"
    a._reload_config(None, None)
    assert a.config["sentinel_api"]["ca_bundle"] == "/ca.pem"


def test_no_route_is_ever_banned(monkeypatch):
    import socket
    where = {"s.example.org": "192.0.2.1", "r2.example.org": "198.51.100.2"}
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: [(2, 1, 6, "", (where[h], 0))])
    resp.set_server_url(resp.server_urls({"url": "https://s.example.org", "routes": [
        {"url": "https://unknown.example.org"}, {"url": "https://r2.example.org:8443"}]}))
    try:
        assert {"192.0.2.1", "198.51.100.2"} <= resp.infra_addresses(ttl=0)
    finally:
        resp.set_server_url("")
    assert resp.server_urls(None) == "" and resp.server_urls({"url": "https://s"}) == "https://s"


@pytest.mark.parametrize("url", ["https://r.example.org", "https://192.0.2.1:8443/x", "https://[2001:db8::1]:8443",
                                 "https://relay_1.example.org.", "https://localhost:1"])
def test_possible_addresses_are_accepted(url):
    assert m.routes_problem({"routes": [{"url": url}]}) is None


@pytest.mark.parametrize("url", ["https://:8443", "https://r.example.org:99999", "https://a..example.org"])
def test_an_impossible_address_at_run_time_is_a_failed_route(build, url):
    a, ways = build(200, 200)
    a._server_routes[0] = (dict(a._server_routes[0][0], url=url), requests.Session())
    a.push_to_sentinel([EVENT])
    assert len(ways[1].calls) == 1 and a.pending_events == []


# ── an answer without end ────────────────────────────────────────────────────────
class _Endless:
    """Answers every connection with `head` and then with `piece` again and again."""
    def __init__(self, head, piece, pause):
        import socket
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.url = "http://127.0.0.1:%d" % self.sock.getsockname()[1]
        self.head, self.piece, self.pause = head, piece, pause
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        try:
            while True:
                conn, _ = self.sock.accept()
                threading.Thread(target=self.serve, args=(conn,), daemon=True).start()
        except OSError:
            pass

    def serve(self, conn):
        try:
            conn.recv(65536)
            conn.sendall(self.head)
            until = time.time() + 20
            while time.time() < until:
                conn.sendall(self.piece)
                time.sleep(self.pause)
        except OSError:
            pass
        finally:
            conn.close()


HEAD = b"HTTP/1.1 200 OK\r\n"
DRIP = [(HEAD + b"Content-Length: 100000\r\n\r\n", b" ", 0.1), (HEAD + b"X-A: ", b"a", 0.1)]     # the body, a header


@pytest.mark.parametrize("answer", DRIP)
def test_a_dripping_answer_ends_in_time_and_the_next_route_is_used(tmp_path, monkeypatch, answer):
    slow = _Endless(*answer)
    good = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    good.bodies = []
    threading.Thread(target=good.serve_forever, daemon=True).start()
    _config(tmp_path, monkeypatch, {"sign_requests": "only", "routes": [
        {"url": slow.url}, {"url": "http://127.0.0.1:%d" % good.server_address[1]}]})
    a = m.SentinelAgent()
    began = time.monotonic()
    a.push_to_sentinel([EVENT])
    assert time.monotonic() - began < 9 and len(good.bodies) == 1 and a.pending_events == []
    slow.sock.close()
    good.shutdown()
    good.server_close()


@pytest.mark.parametrize("answer", DRIP)
def test_a_dripping_answer_of_a_single_url_ends_in_time(tmp_path, monkeypatch, answer):
    slow = _Endless(*answer)
    _config(tmp_path, monkeypatch, {"url": slow.url})
    a = m.SentinelAgent()
    began = time.monotonic()
    with pytest.raises(requests.exceptions.Timeout):
        a._post_ingest({"hostname": "h"}, timeout=1)
    assert time.monotonic() - began < 7
    import signal
    assert signal.getitimer(signal.ITIMER_REAL)[0] == 0 and a._post_until is None
    a._on_alarm(None, None)                                   # one that comes late does nothing
    slow.sock.close()


def test_a_slow_name_lookup_does_not_stop_the_report(tmp_path, monkeypatch):
    import socket
    _config(tmp_path, monkeypatch, {"url": "http://127.0.0.1:9"})
    a = m.SentinelAgent()
    lookup = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda *b, **k: time.sleep(3) or lookup(*b, **k))
    with pytest.raises(requests.exceptions.ConnectionError):    # it got as far as connecting; nobody listens there
        a._post_ingest({"hostname": "h"}, timeout=1)


def test_an_answer_that_is_too_long_is_refused(tmp_path, monkeypatch, capsys):
    big = _Endless(HEAD + b"\r\n", b"x" * 65536, 0)
    _config(tmp_path, monkeypatch, {"url": big.url})
    a = m.SentinelAgent()
    a.push_to_sentinel([EVENT])
    assert len(a.pending_events) == 1 and "longer than" in capsys.readouterr().out
    big.sock.close()


def test_a_reload_during_a_report_is_not_cut(build):
    import signal
    a, _ = build(200)
    a._post_until, a._reloading = 1.0, True
    try:
        a._on_alarm(None, None)
        assert signal.getitimer(signal.ITIMER_REAL)[0] > 0 and a._post_until
    finally:
        a._post_until = None
        signal.setitimer(signal.ITIMER_REAL, 0)


# ── over real TLS connections ────────────────────────────────────────────────────
class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def tls(tmp_path):
    """Two servers with their own self-signed certificate: [(url, certificate, fingerprint, server)]."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    out = []
    for n in range(2):
        cert, key = str(tmp_path / ("c%d.pem" % n)), str(tmp_path / ("k%d.pem" % n))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv.daemon_threads, srv.bodies = True, []
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        import hashlib
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(cert).read())).hexdigest()
        out.append(("https://localhost:%d" % srv.server_address[1], cert, pin, srv))
    yield out
    for *_, srv in out:
        srv.shutdown()
        srv.server_close()


def test_real_connections_with_a_ca_and_a_pin_of_each_route(tls, tmp_path, monkeypatch):
    (url1, ca1, pin1, srv1), (url2, ca2, pin2, srv2) = tls
    routes = [{"url": url1, "ca_bundle": ca1, "server_cert_sha256": pin2},       # not the certificate it presents
              {"url": url2, "ca_bundle": ca2, "server_cert_sha256": pin2}]
    path = _config(tmp_path, monkeypatch, {"sign_requests": "only", "routes": routes})
    a = m.SentinelAgent()
    a.push_to_sentinel([EVENT])
    assert not srv1.bodies and len(srv2.bodies) == 1 and a.pending_events == [] and a._route_ok == 1
    lines = []
    assert doctor.main(str(path), out=lines.append) == 1
    text = "\n".join(lines)
    assert "FAIL] route 1 connection" in text and "OK  ] route 2 connection" in text
    routes[0]["server_cert_sha256"] = pin1
    path = _config(tmp_path, monkeypatch, {"sign_requests": "only", "routes": routes})
    a = m.SentinelAgent()
    a.push_to_sentinel([EVENT])
    assert len(srv1.bodies) == 1 and a._route_ok == 0


def test_a_silent_first_route_costs_a_bounded_time(tls, tmp_path, monkeypatch):
    import socket
    url2, ca2, _, srv2 = tls[1]
    mute = socket.socket()
    mute.bind(("127.0.0.1", 0))
    mute.listen(5)                                            # takes connections and never says a word
    _config(tmp_path, monkeypatch, {"sign_requests": "only", "routes": [
        {"url": "https://localhost:%d" % mute.getsockname()[1]}, {"url": url2, "ca_bundle": ca2}]})
    a = m.SentinelAgent()
    began = time.monotonic()
    a.push_to_sentinel([EVENT])
    assert time.monotonic() - began < 10 and len(srv2.bodies) == 1
    began = time.monotonic()
    a.push_to_sentinel([])
    assert time.monotonic() - began < 1 and len(srv2.bodies) == 2
    mute.close()
