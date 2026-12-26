"""suspicious_ignore: a path entry names the program that runs, not any text somewhere in its command line."""
import pytest

from checks import procfs
from checks.security_suspicious import SuspiciousChecks, is_ignored, legacy_ignore_entries

RUNNER = "/opt/ci/runner"
PY = "/usr/bin/python3.11"


@pytest.mark.parametrize("entry,exe,argv", [
    (RUNNER, RUNNER, [RUNNER, "--once"]),
    (RUNNER, RUNNER + " (deleted)", [RUNNER]),
    ("/opt/ci", RUNNER, ["runner"]),                                   # a directory
    ("/opt/ci/", RUNNER, ["runner"]),
    ("/opt/ci/job.py", PY, ["python3", "/opt/ci/job.py", "-c", "x"]),
    ("/opt/ci/job.py", PY, ["/usr/bin/python3", "-u", "/opt/ci/job.py"]),
    ("/opt/ci/run.sh", "/usr/bin/bash", ["/bin/bash", "-eu", "/opt/ci/run.sh"]),
    ("/opt/ci/", "/usr/bin/dash", ["sh", "--", "/opt/ci/run.sh"]),
])
def test_the_named_program_is_ignored(entry, exe, argv):
    assert is_ignored([entry], exe, argv)


@pytest.mark.parametrize("exe,argv", [
    ("/tmp/x", ["/tmp/x", "/opt/ci/runner"]),                          # the path as an argument
    ("/tmp/x", ["/opt/ci/runner"]),                                    # argv[0] is the caller's choice
    ("/tmp/opt/ci/runner", ["/tmp/opt/ci/runner"]),
    ("/opt/ci/runner-evil", ["/opt/ci/runner-evil"]),
    ("/usr/bin/bash", ["bash", "-c", "evil", "/opt/ci/runner"]),
    ("/usr/bin/bash", ["bash", "/tmp/evil.sh", "/opt/ci/runner"]),
    ("/usr/bin/bash", ["bash", "-i", "/opt/ci/runner"]),
    (PY, ["python3", "-c", "evil", "/opt/ci/runner"]),
    (PY, ["python3", "-W", "/opt/ci/runner", "/tmp/evil.py"]),
    ("/usr/bin/nc.openbsd", ["nc", "/opt/ci/runner"]),
    ("/tmp/python3", ["python3", "/opt/ci/runner"]),                   # an interpreter the user brought
])
def test_the_string_somewhere_else_hides_nothing(exe, argv):
    assert not is_ignored([RUNNER], exe, argv)


def test_a_dot_dot_path_does_not_leave_the_directory():
    assert not is_ignored(["/opt/ci/"], "/usr/bin/bash", ["bash", "/opt/ci/../../tmp/evil.sh"])


def test_other_entries_keep_matching_by_substring():
    assert is_ignored(["ci-runner"], "/tmp/x", ["/tmp/x", "--name=ci-runner"])
    assert is_ignored(["python3 /opt/job.py"], PY, ["python3", "/opt/job.py"])
    assert not is_ignored(["ci-runner"], "/tmp/ci-runner", ["x"])      # the general scan never looked at the program
    assert is_ignored(["ci-runner"], "/tmp/ci-runner", ["x"], legacy_exe=True)     # escalation did
    assert not is_ignored(["", None], "/tmp/x", ["x"])


def test_legacy_entries():
    assert legacy_ignore_entries([RUNNER, "/opt/ci/", "runner", "/usr/bin/python3 /x", "/", "/memfd:a", ""]) == \
        ["runner", "/usr/bin/python3 /x", "/", "/memfd:a"]


def test_the_scan_reports_a_miner_that_quotes_an_ignored_path(monkeypatch):
    monkeypatch.setattr(procfs, "pids", lambda: ["4999999", "4999998"])
    monkeypatch.setattr(procfs, "read", lambda pid, name: "xmrig\n" if name == "comm" else
                        ("/tmp/x\0" + RUNNER + "\0" if pid == "4999999" else RUNNER + "\0"))
    monkeypatch.setattr("os.readlink", lambda p: "/usr/bin/x" if "4999999" in p else RUNNER)
    scan = SuspiciousChecks()
    scan.config = {"checks": {"security": {"suspicious_ignore": [RUNNER]}}}
    findings = scan._scan_suspicious_processes()
    assert len(findings) == 1 and "4999999" in findings[0]


def report(agent, **security):
    agent.config = {"checks": {"security": security}}
    return [e for e in agent._check_ignore_entries() if e["target"] == "suspicious_ignore"]


def test_a_substring_entry_is_reported_once_and_closed(agent):
    cfg = {"monitor_suspicious": True, "suspicious_ignore": ["ci-runner", RUNNER]}
    (event,) = report(agent, **cfg)
    assert event["status"] == "INFO" and "'ci-runner'" in event["message"] and RUNNER not in event["message"]
    assert report(agent, **cfg) == []
    (event,) = report(agent, monitor_suspicious=True, suspicious_ignore=[RUNNER])
    assert event["status"] == "OK"
    assert report(agent, monitor_suspicious=True) == []


def test_reported_also_when_only_escalation_uses_the_list(agent):
    assert report(agent, suspicious_ignore=["x"]) == []
    pb = {"playbooks": {"compromised_account": {"triggers": ["escalation:exploit"]}}}
    assert report(agent, suspicious_ignore=["x"], auto_response=pb)
