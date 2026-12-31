"""Redaction by the shape of a value: what must disappear, and what must NOT be damaged (checksums, paths, ids)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from checks.redact import MASK, redact

SECRETS = {
    "huggingface": ("login --token hf_abcdefghijklmnopqrstuvwxyz012345", "hf_abcdefghijklmnopqrstuvwxyz"),
    "sendgrid": ("x: SG.abcdefghijklmnop.qrstuvwxyz0123456789ABCD", "abcdefghijklmnop"),
    "azure key": ("AccountName=a;AccountKey=abcdEFGH0123456789abcdEFGH0123456789==;", "abcdEFGH0123456789"),
    "stripe": ("STRIPE=sk_live_abcdefghijklmnop012345", "abcdefghijklmnop012345"),
    "pgp block": ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...secretbody\n-----END PGP PRIVATE KEY BLOCK-----", "secretbody"),
    "cut key block": ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAA", "b3BlbnNzaC1rZXktdjE"),
    "bare mixed token": ("run --init  Zk3JpQ9vXw2LmN8rT5yB7cD1fG4hJ6kA end", "Zk3JpQ9vXw2LmN8rT5yB7cD1fG4hJ6kA"),
    "bare base64": ("x tG9mQ2xZp8Vn4RkL7sW1yB3uH6jA0cE5dF9iT2oM= y", "tG9mQ2xZp8Vn4RkL7sW1yB3uH6jA0cE5dF9iT2oM"),
}
HARMLESS = {
    "ssh fingerprint": "SHA256:3tmHTAsLi5yUG4gEphyzvTQ6dwQI9TTDWOQIdCRQ8pQ ssh-ed25519 key (root@host)",
    "git hash": "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 fix",
    "sha256sum": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /usr/bin/x",
    "uuid": "id 123e4567-e89b-12d3-a456-426614174000 up",
    "paths": "/opt/sentinel-agent/checks/response.py and /var/lib/sentinel/agent_self.json",
    "deep path": "/usr/lib/python3/dist-packages/some_package_name_here/module.py",
    "package": "sentinel-agent-2026.12.050-1.noarch.rpm installed",
    "unit": "systemd-networkd-wait-online.service failed with exit-code",
    "plugin": "agent_security_suspicious_activity",
    "time": "2026-12-16T17:21:25.332+00:00 stopped",
    "addresses": "from 198.51.100.7 port 2222 ssh2 fe80::1234:abcd:5678:9abc",
}


@pytest.mark.parametrize("name", SECRETS)
def test_secret_is_hidden(name):
    text, secret = SECRETS[name]
    out = redact(text)
    assert MASK in out and secret not in out


@pytest.mark.parametrize("name", HARMLESS)
def test_harmless_text_is_untouched(name):
    assert redact(HARMLESS[name]) == HARMLESS[name]


def test_redaction_is_idempotent_and_handles_empty():
    for t in (None, "", "plain"):
        assert redact(t) == t
    once = redact(SECRETS["stripe"][0])
    assert redact(once) == once
