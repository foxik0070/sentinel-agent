"""A new file in a package repository directory is reported only when it outlives the check that first saw it."""
import os
from unittest import mock

import pytest

from checks import filediff
from checks.security_files import FileChecks


@pytest.fixture
def box(agent, tmp_path, monkeypatch):
    repos, other = tmp_path / "yum.repos.d", tmp_path / "sudoers.d"
    repos.mkdir()
    other.mkdir()
    (repos / "base.repo").write_text("[base]\n")
    monkeypatch.setattr(FileChecks, "PASSING_DIRS", (str(repos),))
    monkeypatch.setattr(filediff, "managed_by", lambda path: None)
    monkeypatch.setattr(filediff, "who_and_when", lambda path: ("2027-01-01 10:00", []))
    monkeypatch.setattr(filediff, "around", lambda at: ([], ["copy"]))
    agent.config["checks"]["security"] = {}
    agent.critical_files_initialized, agent.critical_file_hashes = False, {}
    agent.persistence_files_initialized, agent.persistence_file_hashes = False, {}
    agent._fim_scan = lambda: None
    agent._critical_patterns = lambda: [str(repos) + "/*.repo", str(other) + "/*"]
    agent.check_user_ssh_keys = lambda: []
    agent._persistence_hashes = lambda: {}
    assert report(agent) == []                                   # the baseline
    return agent, repos, other


def report(agent):
    """Files of the critical files finding of one check."""
    return [f for e in agent._check_file_integrity()
            if e["target"] == "critical_files" and e.get("code") == "file_changed" for f in e["params"]["files"]]


def test_deleted_before_the_next_check_is_nothing(box):
    agent, repos, _ = box
    for _round in range(2):                                      # every hour again
        (repos / "slurm.repo").write_text("[slurm]\n")
        assert report(agent) == []
        (repos / "slurm.repo").unlink()
        assert report(agent) == [] and report(agent) == []
    assert agent.critical_pending == {}
    assert str(repos / "slurm.repo") not in agent.file_snapshots


def test_still_there_is_reported_once_as_first_seen(box):
    agent, repos, _ = box
    (repos / "x.repo").write_text("[x]\n")
    assert report(agent) == []
    with mock.patch.object(filediff, "who_and_when", lambda path: ("later", ["eve"])), \
            mock.patch.object(filediff, "around", lambda at: ([], [])):
        (item,) = report(agent)
    assert item["path"] == str(repos / "x.repo")
    assert item["mtime"] == "2027-01-01 10:00" and item["ansible"] == ["copy"]
    assert report(agent) == []


def test_content_changed_between_the_checks_is_reported(box):
    agent, repos, _ = box
    (repos / "x.repo").write_text("[x]\n")
    assert report(agent) == []
    (repos / "x.repo").write_text("[x]\nbaseurl=http://example.org\n")
    first, since = report(agent)
    assert first["path"] == since["path"] == str(repos / "x.repo")
    assert any("example.org" in line for line in since["added"])
    assert report(agent) == []


def test_other_changes_are_immediate(box):
    agent, repos, other = box
    (repos / "base.repo").write_text("[base]\nenabled=0\n")
    (other / "me").write_text("me ALL=(ALL) ALL\n")
    assert {f["path"] for f in report(agent)} == {str(repos / "base.repo"), str(other / "me")}
    (repos / "base.repo").unlink()
    assert [f["path"] for f in report(agent)] == [str(repos / "base.repo")]


def test_taken_over_by_a_package_is_nothing(box):
    agent, repos, _ = box
    (repos / "x.repo").write_text("[x]\n")
    assert report(agent) == []
    with mock.patch.object(filediff, "managed_by", lambda path: "package"):
        assert report(agent) == []
    assert report(agent) == []


def test_an_agent_restart_between_the_checks_loses_nothing(box, tmp_path):
    agent, repos, _ = box
    (repos / "x.repo").write_text("[x]\n")
    assert report(agent) == []
    for name, value in (("priv_groups_baseline", {}), ("active_issues", {}), ("suid_baseline", set()),
                        ("module_baseline", set()), ("response_history", []), ("hostname", "host.example.org"),
                        ("agent_version", "1"), ("state_file", str(tmp_path / "state" / "state.json"))):
        setattr(agent, name, value)
    assert agent._save_state()
    agent.critical_file_hashes, agent.critical_pending, agent.file_snapshots = {}, {}, {}
    agent.critical_files_initialized = False
    agent._load_state()
    assert [f["path"] for f in report(agent)] == [str(repos / "x.repo")]


def test_a_renamed_file_is_reported(box):
    agent, repos, _ = box
    (repos / "a0.repo").write_text("[a]\n")
    assert report(agent) == []
    os.rename(str(repos / "a0.repo"), str(repos / "a1.repo"))
    assert [f["path"] for f in report(agent)] == [str(repos / "a1.repo")]
    assert agent.critical_pending == {}
