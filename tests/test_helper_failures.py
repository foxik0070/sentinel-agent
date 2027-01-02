"""Without root: a helper that does not answer is not an empty system, a host without an agent config still gets
its files scanned, the audit log is read through the helper, and a watched path that is not a plain file cannot
stall the scan."""
import hashlib
import os
import subprocess
import threading
from unittest import mock

import pytest

import root_helper as h
from checks import filediff, helper_health, security_files, tokenwatch

USER = 1000


def unprivileged():
    return mock.patch.object(os, "geteuid", return_value=USER)


def prepare(agent, tmp_path):
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}, "agent_core": {"state_file": str(tmp_path / "s.json")}}
    agent.hostname = "host.example.org"
    agent._fim_scan_cache = None
    agent.critical_file_hashes = {"/etc/passwd": "a"}
    agent.critical_files_initialized = True
    agent.critical_patterns_seen = {"/etc/passwd"}
    agent.persistence_file_hashes = {"/etc/crontab": "b"}
    agent.persistence_files_initialized = True
    agent.suid_baseline = {"/usr/bin/sudo"}
    agent.suid_baseline_initialized = True
    agent.suid_cycle_counter = 0
    agent._root_keys = set()


def helper_down(*_a, **_k):
    return None


# ── B2: a failed helper is not an empty system ──────────────────────────────
def test_failed_scan_keeps_the_baselines_and_reports_no_removal(agent, tmp_path):
    prepare(agent, tmp_path)
    seen = []
    with unprivileged(), mock.patch("checks.privileged", helper_down), \
            mock.patch("checks.host_busy", lambda _cfg: False):   # a loaded build machine must not defer the scan
        for _ in range(4):
            agent._fim_scan_cache = None
            seen += agent.check_suspicious_activity()
    assert agent.critical_file_hashes == {"/etc/passwd": "a"}
    assert agent.persistence_file_hashes == {"/etc/crontab": "b"}
    assert agent.suid_baseline == {"/usr/bin/sudo"}
    targets = [(e["plugin"], e["target"], e["status"]) for e in seen]
    assert ("agent_root_helper", "file_integrity", "WARNING") in targets
    assert ("agent_root_helper", "suid_scan", "WARNING") in targets
    assert not [t for t in targets if t[1] in ("critical_files", "persistence_files", "suid_baseline")]
    assert len([t for t in targets if t[1] == "file_integrity"]) == 1


def test_one_failure_is_not_reported_and_recovery_is(agent, tmp_path):
    prepare(agent, tmp_path)
    with unprivileged():
        assert helper_health(agent, "x", "X", False) == []
        assert helper_health(agent, "x", "X", False) == []
        assert helper_health(agent, "x", "X", False)[0]["status"] == "WARNING"
        assert helper_health(agent, "x", "X", True)[0]["status"] == "OK"
        assert helper_health(agent, "x", "X", True) == []


def test_suid_scan_waits_longer_than_find_may_take(agent):
    with unprivileged(), mock.patch("checks.privileged",
                                      return_value={"files": [], "temp": None, "complete": True, "left_out": 0}) as ask:
        agent._scan_suid_files()
    assert ask.call_args[1]["timeout"] > security_files.SUID_ROOT_SEC + security_files.SUID_TEMP_SEC
    unit = open(os.path.join(os.path.dirname(h.__file__), "service", "sentinel-agent-root@.service")).read()
    assert int(unit.split("RuntimeMaxSec=")[1].split()[0]) > ask.call_args[1]["timeout"]


def test_failed_log_stat_keeps_the_previous_state(agent, tmp_path):
    prepare(agent, tmp_path)
    agent._sp_save("agent_logs.json", {"files": {"/var/log/wtmp": [1, 100]}, "services": []})
    agent.config["checks"]["agent_protect"] = {"log_services": ["no-such.service"]}
    with unprivileged(), mock.patch("checks.privileged", helper_down):
        events = [e for _ in range(3) for e in agent.check_log_integrity()]
    assert agent._sp_load("agent_logs.json")["files"] == {"/var/log/wtmp": [1, 100]}
    assert not [e for e in events if e["plugin"] == "agent_log_integrity" and e["target"] == "files"]
    assert [e for e in events if e["plugin"] == "agent_root_helper" and e["target"] == "log_files"]


def test_failed_key_inventory_does_not_call_a_key_unknown(agent):
    with unprivileged(), mock.patch("checks.privileged", helper_down):
        assert agent._key_owner("SHA256:x") == ""


# ── B3: a host without an agent config ──────────────────────────────────────
def test_read_operations_work_without_an_agent_config(tmp_path):
    with mock.patch.object(h, "CONFIG_FILE", str(tmp_path / "absent.yaml")):
        assert h.handle(b'{"op":"fim_scan"}')["ok"]
        assert h.handle(b'{"op":"log_stat"}')["ok"]
        assert h.handle(b'{"op":"file_content","args":{"path":"/nonexistent"}}')["ok"]


def test_actions_still_require_the_config(tmp_path):
    with mock.patch.object(h, "CONFIG_FILE", str(tmp_path / "absent.yaml")), \
         mock.patch.object(h, "_own_dir", lambda: str(tmp_path)):
        assert not h.handle(b'{"op":"decoy"}', actions=True)["ok"]


def test_a_broken_config_is_not_taken_for_defaults(tmp_path):
    (tmp_path / "c.yaml").write_text("a: [\n")
    with mock.patch.object(h, "CONFIG_FILE", str(tmp_path / "c.yaml")):
        assert not h.handle(b'{"op":"fim_scan"}')["ok"]


# ── B4: who read the token ──────────────────────────────────────────────────
def token_agent(agent):
    agent.config = {"checks": {}}
    return agent


def test_token_reads_are_asked_of_the_helper(agent):
    record = ('type=SYSCALL msg=audit(9999999999.1:5): ppid=1 pid=2 auid=1000 uid=1000 comm="cat" exe="/usr/bin/cat" '
              'key="sentinel_agent_cfg"\n')
    with unprivileged(), mock.patch("checks.privileged", return_value={"watch": True, "raw": record}) as ask:
        events = token_agent(agent).check_token_reads()
    assert ask.call_args[0][0] == "token_reads"
    assert events[0]["status"] == "WARNING" and "/usr/bin/cat" in events[0]["message"]
    assert "token_reads" in h.OPERATIONS


@pytest.mark.parametrize("answer", [None, {"watch": True, "raw": None}])
def test_token_reads_never_say_ok_on_an_error(agent, answer):
    a = token_agent(agent)
    with unprivileged(), mock.patch("checks.privileged", return_value=answer):
        events = [e for _ in range(3) for e in a.check_token_reads()]
    assert [(e["plugin"], e["status"]) for e in events] == [("agent_root_helper", "WARNING")]


@pytest.mark.parametrize("rc,err,ok", [(0, "", True), (1, "<no matches>\n", True),
                                       (1, "Error opening config file (Permission denied)\n", False), (2, "", False)])
def test_ausearch_result(rc, err, ok):
    def run(argv, **kwargs):
        if argv[0] == "auditctl":
            return mock.Mock(returncode=0, stdout="-w /x -p r -k sentinel_agent_cfg\n")
        assert "--input-logs" in argv and kwargs["stdin"] == subprocess.DEVNULL
        return mock.Mock(returncode=rc, stdout="", stderr=err)

    with mock.patch.object(tokenwatch.subprocess, "run", run):
        assert (tokenwatch.read_events()["raw"] is not None) is ok


# ── B5: a changed file in a closed directory is not a removed one ───────────
def test_unsearchable_directory_is_not_a_removal(agent):
    path = "/root/.ssh/authorized_keys"
    with unprivileged(), mock.patch.object(os.path, "lexists", return_value=False), \
         mock.patch.object(filediff, "snapshot", return_value={"k": "keys", "v": ["new"]}), \
         mock.patch.object(filediff, "managed_by", return_value=None), \
         mock.patch.object(filediff, "who_and_when", return_value=(None, [])):
        agent.file_snapshots = {path: {"k": "keys", "v": []}}
        item = agent._describe_changes([path], {path: "h"})[0]
    assert item["added"] == ["new"] and item["removed"] == []


def test_unreadable_content_is_unknown_and_the_old_snapshot_stays(agent):
    path, old = "/etc/sudoers.d/ops", {"k": "lines", "v": ["a"]}
    with mock.patch.object(filediff, "snapshot", return_value=None), \
         mock.patch.object(filediff, "who_and_when", return_value=(None, [])):
        agent.file_snapshots = {path: old}
        item = agent._describe_changes([path], {path: "h"})[0]
        assert item["details"] is None and "removed" not in item
        assert agent.file_snapshots[path] == old
        assert agent._describe_changes([path], {})[0]["removed"] == ["(file removed)"]


def test_a_snapshot_that_could_not_be_taken_is_tried_again(agent):
    with mock.patch.object(filediff, "snapshot", side_effect=[None, {"k": "lines", "v": []}]):
        agent._fill_snapshots(["/x"], {"/x": "h"})
        agent._fill_snapshots(["/x"], {"/x": "h"})
    assert agent.file_snapshots["/x"] == {"k": "lines", "v": []}


# ── B6: pipes, devices and huge files ───────────────────────────────────────
def finishes(func, *args):
    out = []
    t = threading.Thread(target=lambda: out.append(func(*args)), daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive(), "blocked on a pipe"
    return out[0]


def test_a_pipe_in_place_of_a_watched_file_does_not_block(tmp_path):
    fifo = str(tmp_path / "authorized_keys")
    os.mkfifo(fifo)
    assert finishes(security_files._hash_file_path, fifo) == "special:fifo"
    assert finishes(filediff._read, fifo) is None
    with mock.patch.object(h, "_read_config", lambda: {}), \
         mock.patch.object(h, "_fim_watched_paths", lambda cfg: {fifo}):
        assert finishes(h.file_content, {"path": fifo})["text"] is None


def test_hashes_of_ordinary_files_and_links_are_unchanged(tmp_path):
    (tmp_path / "f").write_bytes(b"abc" * 100000)
    os.symlink("/dev/zero", str(tmp_path / "l"))
    assert security_files._hash_file_path(str(tmp_path / "f")) == hashlib.sha256(b"abc" * 100000).hexdigest()
    assert security_files._hash_file_path(str(tmp_path / "l")) == "symlink:" + hashlib.sha256(b"/dev/zero").hexdigest()


def test_an_oversize_file_is_hashed_up_to_a_limit_and_still_noticed(tmp_path):
    p = tmp_path / "big"
    p.write_bytes(b"x" * 100)
    with mock.patch.object(security_files, "_HASH_MAX", 10):
        first = security_files._hash_file_path(str(p))
        p.write_bytes(b"x" * 101)
        assert first.startswith("oversize:") and security_files._hash_file_path(str(p)) != first


def test_key_inventory_follows_links_to_files_only(tmp_path):
    line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBd1z8oVzQeKXMMRlXtTP/f1bHxX8gPpFe3Zz8DrlQ6B bob@example.org\n"
    (tmp_path / "real").write_text(line)
    os.symlink(str(tmp_path / "real"), str(tmp_path / "linked"))
    os.mkfifo(str(tmp_path / "pipe"))
    os.symlink("/dev/zero", str(tmp_path / "zero"))
    assert filediff.read_keys_file(str(tmp_path / "linked")) == [line]
    for bad in ("pipe", "zero"):
        with pytest.raises(OSError):
            filediff.read_keys_file(str(tmp_path / bad))


def test_the_helpers_own_reads_of_the_config_are_not_foreign(agent, tmp_path):
    """The helper reads the agent config to answer; the check must not report its own helper as a token thief."""
    import socket

    path = str(tmp_path / "sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def one():
        conn = server.accept()[0]
        h.serve(conn, uids={os.getuid()})
        conn.close()

    threading.Thread(target=one, daemon=True).start()
    with mock.patch.dict(h.HELPER_PIDS, clear=True):
        assert h.ask("ping", path=path) == "pong"
        helper = os.getpid()                            # the helper of this test is a thread of this process
        assert helper in h.HELPER_PIDS
        record = ('type=SYSCALL msg=audit(9999999999.1:5): ppid=1 pid=%d auid=4294967295 uid=0 comm="python3" '
                  'exe="/usr/bin/python3" key="sentinel_agent_cfg"\n' % helper)
        with unprivileged(), mock.patch.object(os, "getpid", return_value=helper + 1), \
             mock.patch("checks.privileged", return_value={"watch": True, "raw": record}):
            assert token_agent(agent).check_token_reads()[0]["status"] == "OK"
    server.close()
