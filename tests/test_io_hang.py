"""A kernel thread waits uninterruptibly for a moment all the time; only one still waiting in the next round is stuck."""
from types import SimpleNamespace

from checks import kernel


def _run(monkeypatch, rounds):
    reported = []
    obj = SimpleNamespace(config={"checks": {"kernel": {"monitor_io_hangs": True}}}, should_report=lambda key, msg: True)
    for lines in rounds:
        rows = [(line.split()[0], line.split()[1], "1", line.split()[2]) for line in lines]
        monkeypatch.setattr(kernel, "_process_states", lambda r=rows: r)
        events = kernel.KernelChecks.check_uninterruptible_processes(obj)
        reported.append(events[0]["status"] if events else None)
    return reported


def test_a_short_wait_is_not_a_hang(monkeypatch):
    first = ["S 1 init", "D 446 sugov:0", "D 900 kworker/3:3+events"]
    assert _run(monkeypatch, [first, ["S 446 sugov:0", "D 901 kworker/1:0"], first]) == [None, "OK", "OK"]


def test_the_same_processes_waiting_twice_are_a_hang(monkeypatch):
    stuck = ["D 10 cp", "D 11 smbd"]
    assert _run(monkeypatch, [stuck, stuck, ["S 10 cp"]]) == [None, "CRITICAL", "OK"]


def test_a_reused_pid_is_another_process(monkeypatch):
    assert _run(monkeypatch, [["D 10 cp", "D 11 smbd"], ["D 10 tar", "D 11 rsync"]]) == [None, "OK"]


def test_a_restart_does_not_close_a_lasting_hang(monkeypatch):
    """The first round after a start has nothing to compare with, so it must not say OK over what was reported before."""
    stuck = ["D 10 cp", "D 11 smbd"]
    assert _run(monkeypatch, [stuck, stuck]) == _run(monkeypatch, [stuck, stuck]) == [None, "CRITICAL"]
