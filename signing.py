"""Request signing for the agent -> Sentinel ingest (protocol v1).

A signed request carries the header
    X-Sentinel-Signature: v1 ts=<unix seconds> nonce=<16 hex> sig=<64 hex>
where sig = HMAC-SHA256(key = the agent token, message =
    "v1\\n<ts>\\n<nonce>\\n<METHOD>\\n<path>\\n<sha256 of the body bytes as sent>").
The server recomputes it from the stored token, accepts a timestamp within a few minutes and a nonce it has not seen
for this host, and so can tell a replayed or altered request from a genuine one. With `sign_requests: only` the
bearer token is not sent at all. The same functions are used by the server (sentinel/agent_signing.py is a copy).
"""
import hashlib
import hmac
import os
import re
import time

VERSION = "v1"
HEADER = "X-Sentinel-Signature"
_PARSE = re.compile(r"^v1 ts=(\d{9,12}) nonce=([0-9a-f]{16,64}) sig=([0-9a-f]{64})$")


def message(ts, nonce, method, path, body):
    return "\n".join((VERSION, str(ts), nonce, method.upper(), path, hashlib.sha256(body).hexdigest())).encode()


def sign(token, method, path, body, ts=None, nonce=None):
    """The header VALUE for a request."""
    ts = int(time.time()) if ts is None else int(ts)
    nonce = nonce or os.urandom(8).hex()
    sig = hmac.new(str(token).encode(), message(ts, nonce, method, path, body), hashlib.sha256).hexdigest()
    return f"{VERSION} ts={ts} nonce={nonce} sig={sig}"


def parse(value):
    """(ts, nonce, sig) from a header value, or None when it is malformed."""
    m = _PARSE.match(str(value or "").strip())
    return (int(m.group(1)), m.group(2), m.group(3)) if m else None


def verify(token, method, path, body, value, now=None, max_skew=300):
    """None when the signature is valid, otherwise the reason: 'malformed', 'skew' or 'bad'."""
    p = parse(value)
    if not p:
        return "malformed"
    ts, nonce, sig = p
    now = int(time.time()) if now is None else now
    if abs(now - ts) > max_skew:
        return "skew"
    expect = hmac.new(str(token).encode(), message(ts, nonce, method, path, body), hashlib.sha256).hexdigest()
    return None if hmac.compare_digest(expect, sig) else "bad"
