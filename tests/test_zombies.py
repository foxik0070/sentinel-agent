"""Zombie processes are reported only when they stay over several cycles, with their parents named."""
import subprocess

import pytest


def _ps(monkeypatch, zombies, parent="containerd-shim"):
    rows = ["S     1     0 systemd", "S   700     1 %s" % parent]
    rows += ["Z %5d   700 sh <defunct>" % (1000 + i) for i in range(zombies)]
    real = subprocess.run

    def fake(args, **kwargs):
        if args[0] != "ps":
            return real(args, **kwargs)
        return subprocess.CompletedProcess(args, 0, "\n".join(rows) + "\n")
    monkeypatch.setattr(subprocess, "run", fake)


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
