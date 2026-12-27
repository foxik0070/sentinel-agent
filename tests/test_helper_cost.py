"""The cost of the root helper (one process per request): several questions of a cycle go in one request, without
widening what may be asked, and reading the configuration does not load the whole agent."""
import json
import os
import subprocess
import sys

import pytest

import root_helper

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DMESG = {"op": "command", "args": {"argv": ["dmesg"]}}


def _ask(request, **kwargs):
    return root_helper.handle(json.dumps(request).encode(), **kwargs)


@pytest.fixture
def fake_ops(monkeypatch):
    for name in ("listening", "log_stat", "token_reads"):
        monkeypatch.setitem(root_helper.OPERATIONS, name, lambda n=name: n + "-data")
    monkeypatch.setitem(root_helper.OPERATIONS, "command", lambda args: {"rc": 0, "out": " ".join(args["argv"])})


def test_batch_answers_each_request_in_order(fake_ops):
    answer = _ask({"op": "batch", "args": {"requests": [{"op": "listening"}, DMESG, {"op": "log_stat"}]}})
    assert answer["ok"]
    assert [a["data"] for a in answer["data"]] == ["listening-data", {"rc": 0, "out": "dmesg"}, "log_stat-data"]


@pytest.mark.parametrize("item", [
    {"op": "batch", "args": {"requests": [{"op": "listening"}]}}, {"op": "respond", "args": {}}, {"op": "decoy"},
    {"op": "kill_ai", "args": {}}, {"op": "suid_files"}, {"op": "file_content", "args": {"path": "/etc/shadow"}},
    {"op": "command", "args": {"argv": ["cat", "/etc/shadow"]}}, {"op": "command", "args": {"argv": ["sshd", "-T"]}},
    {"op": "command", "args": {"argv": ["dmesg", "-C"]}}, {"op": "listening", "args": {}}, {"op": "command"},
    "listening", {"op": ["listening"]}, {"op": "listening", "extra": 1},
])
def test_batch_takes_only_the_fixed_cycle_questions(fake_ops, item):
    assert not _ask({"op": "batch", "args": {"requests": [{"op": "log_stat"}, item]}})["ok"]


@pytest.mark.parametrize("args", [{}, {"requests": []}, {"requests": [{"op": "listening"}] * 9}, {"requests": "x"},
                                  {"requests": [{"op": "listening"}], "more": 1}])
def test_batch_shape(fake_ops, args):
    assert not _ask({"op": "batch", "args": args})["ok"]


@pytest.mark.parametrize("kind", [{"actions": True}, {"decoy": True}])
def test_batch_only_on_the_read_socket(fake_ops, kind):
    assert not _ask({"op": "batch", "args": {"requests": [{"op": "listening"}]}}, **kind)["ok"]


def test_one_failing_or_oversized_item_does_not_lose_the_others(fake_ops, monkeypatch):
    def boom():
        raise OSError()
    monkeypatch.setitem(root_helper.OPERATIONS, "log_stat", boom)
    monkeypatch.setitem(root_helper.OPERATIONS, "token_reads", lambda: "x" * root_helper.MAX_ANSWER)
    answer = _ask({"op": "batch", "args": {"requests": [{"op": "log_stat"}, {"op": "token_reads"}, {"op": "listening"}]}})
    assert [a["ok"] for a in answer["data"]] == [False, False, True]


# ── the asking side ───────────────────────────────────────────────────────────
@pytest.fixture
def wire(fake_ops, monkeypatch):
    """Requests that reach the helper, answered by the real handle()."""
    sent = []

    def send(operation, path, timeout, args):
        sent.append(operation)
        if path != root_helper.SOCKET:
            return {}
        answer = _ask({"op": operation} if args is None else {"op": operation, "args": args})
        return answer.get("data") if answer["ok"] else None

    monkeypatch.setattr(root_helper, "_send", send)
    root_helper.forget_cycle()
    yield sent
    root_helper.forget_cycle()


def _cycle():
    return [root_helper.ask("listening"), root_helper.ask("log_stat"),
            root_helper.ask("command", args={"argv": ["dmesg"]}), root_helper.ask("command", args={"argv": ["dmesg"]})]


def test_the_second_cycle_asks_once(wire):
    root_helper.next_cycle()
    first = _cycle()
    del wire[:]
    root_helper.next_cycle()
    assert _cycle() == first
    assert wire == ["batch"]


def test_answers_do_not_live_into_the_next_cycle(wire, monkeypatch):
    root_helper.next_cycle()
    _cycle()
    root_helper.next_cycle()
    _cycle()
    monkeypatch.setitem(root_helper.OPERATIONS, "listening", lambda: "changed")
    root_helper.next_cycle()
    assert _cycle()[0] == "changed"


def test_nothing_is_kept_without_cycles(wire):
    """A reporter built on this code never starts a cycle: every question goes to the helper."""
    _cycle()
    _cycle()
    assert "batch" not in wire and len(wire) == 8


def test_a_reaction_drops_what_was_read_before_it(wire):
    root_helper.next_cycle()
    _cycle()
    root_helper.next_cycle()
    del wire[:]
    root_helper.ask("respond", path=root_helper.ACT_SOCKET, args={})
    root_helper.ask("listening")
    assert wire == ["respond", "listening"]


def test_the_decoy_action_keeps_it(wire):
    root_helper.next_cycle()
    _cycle()
    root_helper.next_cycle()
    del wire[:]
    root_helper.ask("decoy", path=root_helper.ACT_SOCKET)
    root_helper.ask("listening")
    assert wire == ["decoy"]


def test_a_helper_without_batch_is_asked_one_by_one(wire, monkeypatch):
    monkeypatch.delitem(root_helper.OPERATIONS, "batch")
    root_helper.next_cycle()
    first = _cycle()
    del wire[:]
    root_helper.next_cycle()
    assert _cycle() == first
    root_helper.next_cycle()
    _cycle()
    assert wire.count("batch") == 1                   # not tried again for a while
    assert wire.count("listening") == 2


# ── imports ───────────────────────────────────────────────────────────────────
def test_reading_the_configuration_does_not_load_the_agent(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("checks:\n  decoy:\n")
    code = ("import sys, root_helper; root_helper.CONFIG_FILE = sys.argv[1]; c = root_helper._config(); "
            "assert c == {'checks': {'decoy': {}}}, c; "
            "assert 'sentinel_agent' not in sys.modules and 'requests' not in sys.modules")
    subprocess.run([sys.executable, "-c", code, str(cfg)], cwd=REPO, check=True)


# ── time synchronisation ──────────────────────────────────────────────────────
def test_time_sync_is_asked_every_ten_minutes(agent, monkeypatch):
    from checks import system
    now, calls = [1000.0], []
    monkeypatch.setattr(system.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(system.subprocess, "run", lambda *a, **k: calls.append(1) or
                        subprocess.CompletedProcess(a, 0, "System clock synchronized: no\n"))
    agent.config = {"checks": {"system": {"monitor_time_sync": True}}}
    assert agent.check_time_synchronization()[0]["status"] == "WARNING"
    now[0] += 599
    assert agent.check_time_synchronization() == [] and len(calls) == 1
    now[0] += 2
    agent.check_time_synchronization()
    assert len(calls) == 2
