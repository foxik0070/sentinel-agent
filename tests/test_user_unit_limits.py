"""Systemd user units are chosen by their owners: what is read is bounded and what is left out is told."""
import os

import pytest

from checks import security_files


@pytest.fixture
def homes(tmp_path, monkeypatch):
    found = {str(tmp_path / name): name for name in ("a", "b", "c")}
    monkeypatch.setattr(security_files, "_homes", lambda: found)
    return tmp_path


def units(homes, name, count):
    folder = homes / name / ".config/systemd/user"
    folder.mkdir(parents=True)
    for i in range(count):
        (folder / ("u%03d.service" % i)).write_text("")
    return folder


def test_too_many_in_one_account_are_named(homes, monkeypatch):
    monkeypatch.setattr(security_files, "_UNITS_PER_HOME", 3)
    units(homes, "a", 4)
    units(homes, "b", 3)
    assert len(security_files._user_unit_files()) == 6
    assert security_files.units_left_out == [str(homes / "a")]


def test_the_total_is_shared(homes, monkeypatch):
    monkeypatch.setattr(security_files, "_UNITS_PER_HOME", 5)
    monkeypatch.setattr(security_files, "_UNITS_MAX", 9)
    units(homes, "a", 5)
    units(homes, "b", 5)
    units(homes, "c", 1)
    found = security_files._user_unit_files()
    assert sorted(os.path.relpath(p, str(homes))[0] for p in found) == list("aaaabbbbc")
    assert security_files.units_left_out == [str(homes / "a"), str(homes / "b")]


def test_a_large_unit_is_not_read(homes):
    unit = units(homes, "a", 0) / "x.service"
    with open(str(unit), "wb") as f:
        f.truncate(security_files._UNIT_BYTES + 1)
    first = security_files._hash_file_path(str(unit))
    assert first.startswith("oversize:%d:" % (security_files._UNIT_BYTES + 1)) and first.count(":") == 2
    with open(str(unit), "r+b") as f:
        f.truncate(security_files._UNIT_BYTES + 2)
    assert security_files._hash_file_path(str(unit)) != first


def test_the_finding_opens_and_closes(agent):
    agent.last_reported_states = {}
    agent._units_left_out = ["/home/a"]
    (event,) = agent._units_coverage()
    assert event["status"] == "INFO" and "/home/a" in event["message"]
    assert agent._units_coverage() == []
    agent._units_left_out = []
    assert [e["status"] for e in agent._units_coverage()] == ["OK"]
