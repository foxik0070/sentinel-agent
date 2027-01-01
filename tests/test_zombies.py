"""Zombie processes are reported only when they stay over several cycles, with their parents named."""
import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

import root_helper
from checks import kernel, procfs


def _ps(monkeypatch, zombies, parent="containerd-shim"):
    rows = [("S", "1", "0", "systemd"), ("S", "700", "1", parent)]
    rows += [("Z", str(1000 + i), "700", "sh") for i in range(zombies)]
    monkeypatch.setattr(kernel, "_process_states", lambda: rows)


@pytest.fixture
def watching(agent):
    agent.config["checks"]["kernel"] = {"monitor_zombies": True, "max_zombies": 5}
    return agent


def test_a_short_peak_is_not_reported(watching, monkeypatch):
    _ps(monkeypatch, 0)
    assert watching.check_zombie_processes()[0]["status"] == "OK"
    _ps(monkeypatch, 40)
    assert watching.check_zombie_processes() == []
    assert watching.check_zombie_processes() == []
    _ps(monkeypatch, 0)
    assert watching.check_zombie_processes() == []          # still the OK already reported
    _ps(monkeypatch, 40)
    assert watching.check_zombie_processes() == []          # the count starts again


def test_lasting_zombies_are_reported_once_with_the_parent(watching, monkeypatch):
    _ps(monkeypatch, 7)
    assert watching.check_zombie_processes() == []
    assert watching.check_zombie_processes() == []
    (event,) = watching.check_zombie_processes()
    assert event["status"] == "WARNING"
    assert "Active Defunct Count: 7" in event["message"]
    assert "containerd-shim (PID 700): 7" in event["message"]
    assert watching.check_zombie_processes() == []
    _ps(monkeypatch, 0)
    assert watching.check_zombie_processes()[0]["status"] == "OK"


def test_the_number_of_cycles_can_be_set(watching, monkeypatch):
    watching.config["checks"]["kernel"]["zombie_cycles"] = 1
    _ps(monkeypatch, 5)
    assert watching.check_zombie_processes()[0]["status"] == "WARNING"


def test_a_reported_finding_stays_after_a_restart(watching, monkeypatch):
    watching.config["checks"]["kernel"]["zombie_cycles"] = 1
    _ps(monkeypatch, 9)
    watching.check_zombie_processes()
    watching.config["checks"]["kernel"]["zombie_cycles"] = 3
    del watching._zombie_cycles                             # what a restart forgets
    assert watching.check_zombie_processes() == []          # neither a new report nor "resolved"


def test_the_states_come_from_proc_without_running_ps(monkeypatch):
    """`ps` of procps 4 opens /proc/<pid>/environ of everybody, which an audit rule records."""
    monkeypatch.setattr(procfs, "restricted", lambda: False)
    child = subprocess.Popen([sys.executable, "-c", "import os, time\nif os.fork() == 0: os._exit(0)\ntime.sleep(60)"])
    try:
        monkeypatch.setattr(kernel.subprocess, "run", lambda *a, **k: pytest.fail("ps was run"))
        for _ in range(100):
            rows = kernel._process_states()
            if any(r[0] == "Z" and r[2] == str(child.pid) for r in rows):
                break
            time.sleep(0.05)
        else:
            pytest.fail("the zombie was not found")
    finally:
        child.send_signal(signal.SIGKILL)
        child.wait()
    assert ("S", str(child.pid)) in {r[:2] for r in rows} and str(os.getpid()) in {r[1] for r in rows}


def test_a_name_with_brackets_and_spaces_does_not_move_the_columns(monkeypatch):
    monkeypatch.setattr(procfs, "restricted", lambda: False)
    monkeypatch.setattr(procfs, "pids", lambda: ["7", "8"])
    monkeypatch.setattr(procfs, "read", lambda pid, name: {"7": "7 (a) Z 1 (b) D 5 7 7 0 -1\n", "8": ""}[pid])
    assert kernel._process_states() == [("D", "7", "5", "a) Z 1 (b")]


def test_a_restricted_proc_is_read_by_the_root_helper(monkeypatch):
    asked = []
    monkeypatch.setattr(procfs, "restricted", lambda: True)
    monkeypatch.setattr(kernel.os, "geteuid", lambda: 990)
    monkeypatch.setattr(kernel.subprocess, "run",
                        lambda argv, **k: asked.append(argv) or SimpleNamespace(stdout="S PID PPID COMMAND\nS 1 0 init\nZ 12 7 sh <defunct>\n", returncode=0))
    assert kernel._process_states()[1:] == [("Z", "12", "7", "sh <defunct>")]
    assert root_helper.command_allowed(asked[0])


@pytest.mark.parametrize("rc,out", [(124, ""), (0, "S 50 1 python3\n")], ids=["stopped", "own processes only"])
def test_an_unavailable_list_is_not_ok(agent, monkeypatch, rc, out):
    monkeypatch.setattr(procfs, "restricted", lambda: True)
    monkeypatch.setattr(kernel.os, "geteuid", lambda: 990)
    monkeypatch.setattr(kernel.subprocess, "run", lambda argv, **k: SimpleNamespace(stdout=out, returncode=rc))
    agent.config["checks"]["kernel"] = {"monitor_zombies": True, "monitor_io_hangs": True}
    agent._io_waiting = {"10": "cp"}
    assert agent.check_zombie_processes() == [] and agent.check_uninterruptible_processes() == []
    assert agent._io_waiting == {"10": "cp"}


def test_a_process_name_cannot_break_the_text(monkeypatch):
    monkeypatch.setattr(procfs, "restricted", lambda: False)
    monkeypatch.setattr(procfs, "pids", lambda: ["7"])
    monkeypatch.setattr(procfs, "read", lambda pid, name: "7 (a\n\x1b[31mX) Z 5 7 7\n")
    assert kernel._process_states() == [("Z", "7", "5", "a??[31mX")]
