"""Without root the SMART device node (root:disk, 0660 typically) is delegated to the root helper - it is already
allowed there (root_helper.COMMANDS["smartctl"]), checks/storage.py only had to ask for it (S0b, BEZPECNOST-2026-12)."""
from unittest import mock

from checks import storage


def test_as_root_runs_smartctl_directly(monkeypatch):
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0)
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return mock.Mock(stdout="PASSED")

    monkeypatch.setattr(storage.subprocess, "run", fake_run)
    assert storage._smartctl("-H", "/dev/sda") == "PASSED"
    assert calls == [["smartctl", "-H", "/dev/sda"]]


def test_without_root_delegates_to_the_helper(monkeypatch):
    monkeypatch.setattr(storage.os, "geteuid", lambda: 1000)
    calls = []

    def fake_privileged(op, args=None):
        calls.append((op, args))
        return {"rc": 0, "out": "PASSED"}

    monkeypatch.setattr(storage, "privileged", fake_privileged)
    assert storage._smartctl("-H", "/dev/sda") == "PASSED"
    assert calls == [("command", {"argv": ["smartctl", "-H", "/dev/sda"]})]


def test_without_root_and_no_helper_answer_is_empty(monkeypatch):
    monkeypatch.setattr(storage.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(storage, "privileged", lambda op, args=None: None)
    assert storage._smartctl("-A", "/dev/sda") == ""
