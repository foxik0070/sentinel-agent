"""Age of the last run of restic, borg and rsnapshot repositories on this machine, read from the files each tool
touches on every run (no password, no repository access)."""
import os
import time

from checks.backup import BackupChecks, repo_last_run

H = 3600


def _touch(path, hours_ago):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").close()
    t = time.time() - hours_ago * H
    os.utime(path, (t, t))


def test_restic_uses_the_newest_snapshot_file(tmp_path):
    _touch(str(tmp_path / "snapshots" / "a"), 50)
    _touch(str(tmp_path / "snapshots" / "b"), 5)
    age = (time.time() - repo_last_run("restic", str(tmp_path))) / H
    assert 4.9 < age < 5.1


def test_borg_uses_index_hints_or_integrity(tmp_path):
    _touch(str(tmp_path / "data" / "0" / "1"), 1)               # segment files alone are not a run marker
    _touch(str(tmp_path / "index.20"), 7)
    _touch(str(tmp_path / "hints.20"), 7)
    assert 6.9 < (time.time() - repo_last_run("borg", str(tmp_path))) / H < 7.1


def test_rsnapshot_uses_the_newest_level_directory(tmp_path):
    for name, h in (("daily.0", 20), ("weekly.0", 90), ("hourly.0", 2)):
        os.makedirs(tmp_path / name)
        t = time.time() - h * H
        os.utime(tmp_path / name, (t, t))
    assert 1.9 < (time.time() - repo_last_run("rsnapshot", str(tmp_path))) / H < 2.1


def test_nothing_found_is_none(tmp_path):
    assert repo_last_run("restic", str(tmp_path)) is None
    assert repo_last_run("unknown", str(tmp_path)) is None
    assert repo_last_run("borg", str(tmp_path / "missing")) is None


def _agent(agent, repos, **kw):
    agent.config = {"checks": {"backup": {"repos": dict({"enabled": True, "repos": repos}, **kw)}}}
    agent.last_reported_states = {}
    return agent


def test_off_by_default(agent):
    agent.config = {"checks": {"backup": {}}}
    assert BackupChecks.check_backup_repos(agent) == []


def test_old_missing_and_current_repos(agent, tmp_path):
    _touch(str(tmp_path / "r1" / "snapshots" / "x"), 100)
    _touch(str(tmp_path / "r2" / "snapshots" / "x"), 1)
    repos = [{"name": "old", "kind": "restic", "path": str(tmp_path / "r1")},
             {"name": "fresh", "kind": "restic", "path": str(tmp_path / "r2")},
             {"name": "gone", "kind": "restic", "path": str(tmp_path / "r3")}]
    ev = BackupChecks.check_backup_repos(_agent(agent, repos))
    assert ev[0]["plugin"] == "agent_backup_repos" and ev[0]["status"] == "WARNING"
    m = ev[0]["message"]
    assert "old" in m and "gone" in m and "fresh" not in m


def test_a_limit_per_repository(agent, tmp_path):
    _touch(str(tmp_path / "r1" / "snapshots" / "x"), 100)
    repos = [{"name": "weekly", "kind": "restic", "path": str(tmp_path / "r1"), "max_age_hours": 200}]
    assert BackupChecks.check_backup_repos(_agent(agent, repos))[0]["status"] == "OK"


def test_a_stale_repository_is_reported_once_until_something_changes(agent, tmp_path):
    _touch(str(tmp_path / "r1" / "snapshots" / "x"), 100)
    repos = [{"name": "old", "kind": "restic", "path": str(tmp_path / "r1")}]
    a = _agent(agent, repos)
    assert BackupChecks.check_backup_repos(a)[0]["status"] == "WARNING"
    assert BackupChecks.check_backup_repos(a) == []                 # the age grows, the message does not
    _touch(str(tmp_path / "r1" / "snapshots" / "y"), 1)             # a new run
    assert BackupChecks.check_backup_repos(a)[0]["status"] == "OK"
