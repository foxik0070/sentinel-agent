"""Findings of the audit of 2026-12-27: what a local user could do to the agent, and checks that said "OK" without
having looked."""
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from unittest import mock

import pytest
import requests
import yaml

from conftest import SGID, SUID
import privileged_shim
import root_helper as h
import sentinel_agent
from checks import (apply_severity_policy, evidence, filediff, procfs, security_files, security_hardening,
                    security_webroots, storage)
from checks.security_common import shown_paths, socket_owner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SA = "agent_security_suspicious_activity"


# ── input whose size a local user chooses ───────────────────────────────────
class Counting:
    """An open file that says how much of it was asked for."""

    def __init__(self, data):
        self.data, self.asked = data, []

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read(self, n=-1):
        self.asked.append(n)
        return self.data if n < 0 else self.data[:n]


def test_evidence_reads_a_bounded_part_of_a_sparse_file(tmp_path):
    f = tmp_path / "authorized_keys2"
    f.write_text("ssh-ed25519 AAAA bob\n")
    os.truncate(str(f), 300 * 1024 * 1024)
    import resource
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    assert "bob" in evidence._file(str(f))
    assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before < 60 * 1024


def test_evidence_asks_ps_for_bounded_lines_and_keeps_a_part():
    with mock.patch.object(evidence.subprocess, "run", return_value=mock.Mock(stdout="x\n" * 100000)) as run, \
            mock.patch.object(evidence, "redact", side_effect=lambda t: t) as redact:
        assert len(evidence._command(["ps"]).splitlines()) == evidence.MAX_LINES
    assert run.call_args[1]["env"]["COLUMNS"] == "4096"
    assert len(redact.call_args[0][0]) < 1000


def test_a_process_file_is_read_up_to_a_limit(tmp_path):
    (tmp_path / "7").mkdir()
    (tmp_path / "7" / "cmdline").write_text("a" * 1000000)
    assert len(procfs.read("7", "cmdline", str(tmp_path))) == procfs.MAX_READ


@pytest.mark.parametrize("ask", [h._ssh_source, lambda pid: privileged_shim.who_and_from(pid)[1]])
def test_environ_is_read_up_to_a_limit(ask):
    f = Counting(b"A=1\0SSH_CONNECTION=192.0.2.7 1 2 3\0")
    with mock.patch("builtins.open", lambda *a, **k: f):
        assert ask("7") == "192.0.2.7"
    assert -1 not in f.asked[-1:]


def test_the_helper_bounds_the_lines_of_ps():
    with mock.patch.object(h.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="")) as run:
        h.command({"argv": ["ps", "-eo", "pid,user,etime,cmd"]})
    assert run.call_args[1]["env"]["COLUMNS"] == "4096"


def test_a_huge_journal_record_does_not_stay_in_memory(agent, tmp_path, monkeypatch):
    agent.state_file = str(tmp_path / "state.json")
    (tmp_path / "x.cursor").write_text("s=1")
    real = subprocess.Popen
    monkeypatch.setattr(sentinel_agent.subprocess, "Popen", lambda argv, **kw: real(
        [sys.executable, "-c", "import os\nos.write(1, b'first\\n')\nfor _ in range(400): os.write(1, b'x' * 65536)"], **kw))
    lines = agent._journal_delta("x.cursor", [])
    assert lines[0] == "first" and sum(map(len, lines)) <= 2 * 1024 * 1024


# ── a report that can be delivered ──────────────────────────────────────────
def offline(agent, tmp_path):
    agent.hostname, agent.agent_version, agent.os_name, agent.os_id = "host.example.org", "1", "", ""
    agent.state_file = str(tmp_path / "state.json")
    agent._save_state = lambda: None
    agent.config["agent_core"] = {"state_file": agent.state_file}
    agent.proposals_payload = lambda: ([], [])
    agent.sent = []

    def post(payload, timeout, gzip_body=False):
        agent.sent.append(payload)
        if agent.down:
            raise requests.exceptions.ConnectionError("down")
        return mock.Mock(json=lambda: {})
    agent.down = True
    agent._post_ingest = post
    return agent


def test_long_findings_are_cut_and_the_buffer_is_bounded_in_bytes(agent, tmp_path):
    offline(agent, tmp_path)
    # as an older version left it in the state file
    agent.pending_events = [{"plugin": "p", "target": "old", "status": "CRITICAL", "message": "\u017e" * 17000000}]
    for i in range(30):
        agent.push_to_sentinel([{"plugin": "p", "target": "t%d-%d" % (i, j), "status": "WARNING",
                                 "message": "%d %s" % (i, "\u017e" * 100000)} for j in range(10)])
    assert len(json.dumps(agent.sent[-1])) < 8 * 1024 * 1024
    assert agent.pending_events[-1]["target"] == "t29-9"
    agent.down = False
    agent.push_to_sentinel([])
    assert agent.pending_events == []


def test_a_cut_message_is_not_reported_again_and_again(agent):
    assert agent.should_report("k", "x" * 100000)
    assert not agent.should_report("k", "x" * 100000)
    assert len(agent.last_reported_states["k"]) <= sentinel_agent.MAX_MESSAGE


def test_paths_in_a_message_are_few_short_and_on_one_line():
    text = shown_paths(["/tmp/" + "x" * 4000, "/tmp/a\nSamples: root"] + ["/tmp/%d" % i for i in range(900)], 20)
    assert len(text) < 1000 and "\n" not in text and "(+882 more)" in text


# ── a crash loop ────────────────────────────────────────────────────────────
class Stop(BaseException):
    pass


def boot(agent, tmp_path, unclean):
    offline(agent, tmp_path).down = False
    agent.config["intervals"] = {}
    agent.fast_mode = False
    agent.active_issues = {"p:t": {"plugin": "p", "target": "t", "status": "WARNING", "message": "open", "updated": "x"}}
    if unclean:
        agent._sp_save("agent_run.json", {"started": time.time() - 30, "clean": False})

    def sleep(seconds):
        if seconds >= 1:            # subprocess sleeps too, for milliseconds, while it waits for a child
            raise Stop

    with mock.patch.object(sentinel_agent.time, "sleep", sleep), mock.patch.object(sentinel_agent.signal, "signal"):
        with pytest.raises(Stop):
            agent.run_loop()
    return {(e["plugin"], e["status"]): e["message"] for e in agent.sent[0]["events"]}


def test_the_first_report_keeps_open_findings_and_tells_a_crash(agent, tmp_path):
    events = boot(agent, tmp_path, unclean=True)
    assert events[("p", "WARNING")] == "open"
    assert "did not stop cleanly" in events[("agent_self_restart", "WARNING")]
    assert "running clean" not in events[("agent_core_updater", "OK")]


def test_the_first_report_after_a_clean_stop(agent, tmp_path):
    events = boot(agent, tmp_path, unclean=False)
    assert ("agent_self_restart", "WARNING") not in events
    assert "running clean" in events[("agent_core_updater", "OK")]


# ── the state file ──────────────────────────────────────────────────────────
def state_agent(agent, tmp_path):
    for name in ("critical_file_hashes", "persistence_file_hashes", "priv_groups_baseline", "active_issues"):
        setattr(agent, name, {})
    agent.suid_baseline, agent.module_baseline, agent.response_history = set(), set(), []
    agent.hostname, agent.agent_version = "host.example.org", "1"
    agent.state_file = str(tmp_path / "state" / "state.json")
    return agent


def test_a_full_disk_does_not_empty_the_state(agent, tmp_path):
    state_agent(agent, tmp_path)._save_state()
    assert stat.S_IMODE(os.stat(agent.state_file).st_mode) == 0o600
    agent.last_reported_states = {"k": "v"}
    with mock.patch.object(sentinel_agent.json, "dump", side_effect=OSError(28, "No space left on device")):
        agent._save_state()
    with open(agent.state_file) as f:
        assert json.load(f)["hostname"] == "host.example.org"
    assert os.listdir(os.path.dirname(agent.state_file)) == ["state.json"]


def test_events_and_scanned_file_systems_survive_a_restart(agent, tmp_path):
    state_agent(agent, tmp_path)
    agent.note_event("security:suid_baseline", ["/usr/bin/x"])
    agent.suid_mounts = {"/home": 0}
    agent._save_state()
    agent.events_shown, agent.suid_mounts = {}, {}
    agent._load_state()
    assert agent.event_shown("security:suid_baseline") and agent.suid_mounts == {"/home": 0}


# ── findings about something that happened ──────────────────────────────────
def quiet(agent):
    """An agent whose checks around the tested one find nothing."""
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}, "intervals": {"load_shed_ratio": 0}}
    agent._check_file_integrity = lambda: []
    agent._scan_suspicious_processes = lambda: []
    agent._journal_delta = lambda *_a: None
    agent._suid_in_temp = lambda: ([], True)
    agent._scan_suid_files = lambda: {"/usr/bin/sudo"}
    agent.suid_baseline, agent.suid_baseline_initialized, agent.suid_cycle_counter = {"/usr/bin/sudo"}, True, 0
    agent.module_baseline, agent.module_baseline_initialized = set(), False
    return agent


def told(agent, target):
    return [e for e in agent.check_suspicious_activity() if e["target"] == target]


@pytest.fixture
def no_mounts(monkeypatch):
    monkeypatch.setattr(security_files, "local_mounts", lambda: [])


def test_a_new_suid_file_stays_open_for_a_day(agent, no_mounts):
    quiet(agent)
    agent._scan_suid_files = lambda: {"/usr/bin/sudo", "/usr/lib/x"}
    first = told(agent, "suid_baseline")
    assert first[0]["status"] == "CRITICAL" and len(first[0]["event_ids"]) == 1
    agent.suid_cycle_counter = 0
    assert told(agent, "suid_baseline") == []
    agent._scan_suid_files = lambda: {"/usr/bin/sudo", "/usr/lib/x", "/usr/lib/y"}
    agent.suid_cycle_counter = 0
    second = told(agent, "suid_baseline")[0]
    assert "/usr/lib/x" in second["message"] and "/usr/lib/y" in second["message"] and len(second["event_ids"]) == 2
    agent.suid_cycle_counter = 0
    agent.events_shown["security:suid_baseline"]["at"] -= sentinel_agent.EVENT_SHOWN_SEC + 1
    assert told(agent, "suid_baseline")[0]["status"] == "OK"


def test_a_new_kernel_module_and_failed_sudo_stay_open(agent, no_mounts):
    quiet(agent)
    agent.module_baseline, agent.module_baseline_initialized = {"ext4"}, True
    agent._journal_delta = lambda *_a: ["pam: authentication failure"] * 5
    real = open

    def modules(path, *a, **k):
        import io
        return io.StringIO("ext4 1\nrootkit 1\n") if path == "/proc/modules" else real(path, *a, **k)
    with mock.patch("builtins.open", modules):
        events = {e["target"]: e for e in agent.check_suspicious_activity()}
        assert events["kernel_modules"]["status"] == events["auth_failures"]["status"] == "WARNING"
        assert events["kernel_modules"]["event_ids"] and events["auth_failures"]["event_ids"]
        agent._journal_delta = lambda *_a: []
        assert not {"kernel_modules", "auth_failures"} & {e["target"] for e in agent.check_suspicious_activity()}


def test_only_a_lasting_promiscuous_mode_is_reported(agent, no_mounts):
    quiet(agent)
    rounds = iter([["eth0"], [], ["eth0"], ["eth0", "eth1"], ["eth0"], []])
    agent._promisc_interfaces = lambda allowed=(): next(rounds)
    seen = [[e["status"] for e in told(agent, "promisc_interfaces")] for _ in range(6)]
    assert "WARNING" not in sum(seen[:3], [])                  # a network scan of a few seconds
    assert seen[3] == ["WARNING"] and "eth1" not in agent.last_reported_states["security:promisc"]
    assert seen[4] == [] and seen[5] == ["OK"]                 # lasts, then ends


def test_a_restart_does_not_close_a_lasting_promiscuous_mode(agent, no_mounts):
    quiet(agent)
    agent._promisc_interfaces = lambda allowed=(): ["eth0"]
    seen = [[e["status"] for e in told(agent, "promisc_interfaces")] for _ in range(2)]
    del agent._promisc_before                                  # what was reported survives a restart, this does not
    seen += [[e["status"] for e in told(agent, "promisc_interfaces")] for _ in range(2)]
    assert seen == [[], ["WARNING"], [], []]


def test_a_new_member_of_a_privileged_group_stays_open(agent):
    import io
    agent.config = {"checks": {"security": {"monitor_priv_groups": True}}}
    agent.priv_groups_baseline, agent.priv_groups_initialized = {"sudo": set()}, True
    with mock.patch("builtins.open", lambda *a, **k: io.StringIO("sudo:x:27:bob\n")):
        assert agent.check_privileged_groups()[0]["event_ids"]
        assert agent.check_privileged_groups() == []


def test_only_sudo_and_su_themselves_count(agent, no_mounts):
    from checks.security_suspicious import SUDO_RECORDS
    quiet(agent)
    seen = []
    agent._journal_delta = lambda _c, args: seen.append(args)
    agent.check_suspicious_activity()
    assert seen == [SUDO_RECORDS] and "-t" not in SUDO_RECORDS
    # every alternative needs a field that journald fills in itself
    for part in " ".join(SUDO_RECORDS).split(" + "):
        assert "_UID=0" in part or "_EXE=" in part


# ── SUID files ──────────────────────────────────────────────────────────────
def suid(path, mode=SUID | 0o755):
    path.write_text("x")
    path.chmod(mode)
    return str(path)


def test_find_suid_sees_closed_directories_and_keeps_names_apart(setuid_stand_in, tmp_path):
    closed = tmp_path / "closed"
    closed.mkdir(0o700)
    a, b = suid(closed / "sh"), suid(tmp_path / "two\nlines", SGID | 0o755)
    (tmp_path / "plain").write_text("x")
    out = security_files.find_suid([str(tmp_path)], 20)
    assert sorted(p for _u, _t, p in out["files"]) == sorted([a, b]) and out["complete"] and not out["left_out"]
    assert [p for _u, _t, p in security_files.find_suid([str(tmp_path)], 20, modes=("4000",))["files"]] == [a]


def test_find_suid_is_bounded_and_keeps_the_files_of_root(monkeypatch):
    code = ("import sys\nw = sys.stdout.buffer.write\nfor i in range(20000): w(b'1000 1.0 4755 /home/u/' + b'x' * 1000 + b'%d\\0' % i)\n"
            "w(b'0 1.0 4755 /home/u/' + b'y' * 2000 + b'\\0')")
    popen = subprocess.Popen
    monkeypatch.setattr(security_files.subprocess, "Popen", lambda argv, **kw: popen([sys.executable, "-c", code], **kw))
    out = security_files.find_suid(["/"], 30)
    assert out["left_out"] > 10000 and len(json.dumps(out)) < h.MAX_ANSWER // 2
    assert out["files"][0][0] == 0


def test_find_suid_says_when_the_time_ran_out(monkeypatch):
    popen = subprocess.Popen
    monkeypatch.setattr(security_files.subprocess, "Popen", lambda argv, **kw: popen(["sleep", "20"], **kw))
    assert security_files.find_suid(["/"], 0.2)["complete"] is False


def test_a_suid_file_in_a_closed_temp_directory_is_found(setuid_stand_in, agent, monkeypatch, tmp_path):
    """The helper looks at the temporary directories of the host, not at its own private ones."""
    host = tmp_path / "host"
    for d in ("tmp", "var/tmp", "dev/shm"):
        (host / d).mkdir(parents=True)
    (host / "tmp" / ".x").mkdir(0o700)
    suid(host / "tmp" / ".x" / "sh")
    real = security_files.find_suid
    monkeypatch.setattr(security_files, "HOST_ROOT", str(host))
    monkeypatch.setattr(security_files, "find_suid", lambda roots, limit, **k: real(roots, limit, **k) if roots != ["/"] else
                        {"files": [], "complete": True, "left_out": 0})
    out = h.suid_files({"mount": "/"})
    assert [p for _u, _t, p in out["temp"]["files"]] == ["/tmp/.x/sh"]

    monkeypatch.setattr(security_files, "find_suid", lambda *a, **k: {"files": [], "complete": True, "left_out": 0})
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert agent._suid_in_temp() == ([], False)                 # nothing may be concluded before root has looked
    agent._suid_temp = out["temp"]
    with mock.patch("checks.security_suspicious.os.lstat", side_effect=PermissionError):
        assert agent._suid_in_temp() == (["/tmp/.x/sh"], True)
    with mock.patch("checks.security_suspicious.os.lstat", side_effect=FileNotFoundError):
        assert agent._suid_in_temp() == ([], True)


MOUNTS = """21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
22 21 8:2 / /home rw,relatime - ext4 /dev/sda2 rw
23 21 8:3 / /var rw,relatime shared:1 - xfs /dev/sda3 rw
24 21 8:3 /lib /srv/lib rw - xfs /dev/sda3 rw
25 21 8:4 / /media/stick rw,nosuid,nodev - ext4 /dev/sdb1 rw
26 21 0:50 / /net rw - nfs4 server:/ rw
27 21 8:1 /etc /srv/etc rw - ext4 /dev/sda1 rw
28 21 8:5 / /tmp rw - ext4 /dev/sda5 rw
29 21 8:6 / /with\\040space rw - ext4 /dev/sda6 rw
"""


@pytest.fixture
def mounts(tmp_path, monkeypatch):
    f = tmp_path / "mountinfo"
    f.write_text(MOUNTS)
    monkeypatch.setattr(security_files, "MOUNTINFO", (str(f),))


def test_local_mounts(mounts):
    assert security_files.local_mounts() == ["/home", "/var", "/with space"]


def test_local_mounts_btrfs(tmp_path, monkeypatch):
    f = tmp_path / "mountinfo"
    f.write_text("21 1 0:30 /@ / rw - btrfs /dev/sda1 rw\n22 21 0:30 /@home /home rw - btrfs /dev/sda1 rw\n"
                 "23 21 0:30 /@home /srv/home rw - btrfs /dev/sda1 rw\n")
    monkeypatch.setattr(security_files, "MOUNTINFO", (str(f),))
    assert security_files.local_mounts() == ["/home"]


@pytest.mark.parametrize("args", [{}, {"mount": 1}, {"mount": "/net"}, {"mount": "/home/../net"}, {"mount": "/home", "x": 1},
                                  {"mount": "-delete"}])
def test_the_helper_scans_only_what_the_mount_table_lists(mounts, args):
    with mock.patch.object(security_files, "find_suid") as find, pytest.raises(ValueError):
        h.suid_files(args)
    find.assert_not_called()


def mount_agent(agent, answers):
    quiet(agent)
    agent.suid_cycle_counter = 5
    agent._scan_suid_mount = lambda m: answers[m]
    return agent


def turn(agent):
    agent.suid_cycle_counter, agent._suid_mounts_next = 5, 0
    return [(e["status"], e["message"]) for e in told(agent, "suid_baseline")]


def test_a_new_suid_file_on_another_file_system_is_reported(agent, mounts):
    answers = {"/home": ([("/home/u/old", 5)], True), "/var": ([], True), "/with space": ([], True)}
    mount_agent(agent, answers)
    assert turn(agent) == []                                   # the first scan is the baseline
    assert "/home/u/old" in agent.suid_baseline
    agent.suid_cycle_counter = 0
    told(agent, "suid_baseline")                               # the scan of / does not drop it
    assert "/home/u/old" in agent.suid_baseline
    answers["/home"] = ([("/home/u/old", 5), ("/home/u/sh", 6)], True)
    status, message = turn(agent)[0]
    assert status == "CRITICAL" and "/home/u/sh" in message and "old" not in message
    answers["/home"] = ([], True)
    turn(agent)
    assert agent.suid_baseline == {"/usr/bin/sudo"}


def test_a_file_system_too_large_for_one_scan(agent, mounts):
    answers = {"/home": ([("/home/a", 5)], False), "/var": ([], True), "/with space": ([], True)}
    mount_agent(agent, answers)
    turn(agent)
    # further than last time: an old file is no news, a new one is
    answers["/home"] = ([("/home/a", 5), ("/home/b", 6), ("/home/c", time.time() + 5)], False)
    message = turn(agent)[0][1]
    assert "/home/c" in message and "/home/b" not in message
    agent.suid_cycle_counter = 0
    agent._suid_temp = {"files": [], "complete": True}
    gap = [e for e in agent.check_suspicious_activity() if e["target"] == "suid_coverage"]
    assert gap[0]["status"] == "INFO" and "/home" in gap[0]["message"] and "/var" not in gap[0]["message"]


def test_the_other_file_systems_take_a_bounded_share_of_the_time(agent, mounts):
    mount_agent(agent, {})
    asked, now = [], [1000.0]

    def scan(mount):
        asked.append(mount)
        now[0] += 40
        return [], True
    agent._scan_suid_mount = scan
    with mock.patch.object(security_files.time, "monotonic", lambda: now[0]):
        agent._new_suid_on_mounts()
        agent._new_suid_on_mounts()
        assert asked == ["/home"] and agent._suid_mounts_next == now[0] + 40 * security_files.SUID_MOUNT_PAUSE
        now[0] = agent._suid_mounts_next
        agent._new_suid_on_mounts()
    assert asked == ["/home", "/var"]


def test_an_excluded_file_system_is_left_out(agent, mounts):
    asked = []
    mount_agent(agent, {})
    agent.config["checks"]["security"]["suid_scan_exclude"] = ["/home/", "/with space"]
    agent._scan_suid_mount = lambda m: asked.append(m) or ([], True)
    agent._new_suid_on_mounts()
    assert asked == ["/var"]


# ── changed files on RHEL ───────────────────────────────────────────────────
@pytest.mark.parametrize("verify,kind,managed", [
    (4294967295, 17, "package"),
    (4294967260, 17, None),              # %verify(not md5 size mtime): passwd, shadow, group, ld.so.conf
    (4294967256, 64, None),              # %ghost
    (4294967295, 64, None)])
def test_silence_of_rpm_counts_only_where_it_compares_the_content(tmp_path, verify, kind, managed):
    f = tmp_path / "shadow"
    f.write_text("x")

    def run(argv, **_k):
        if argv[1] == "-Vf":
            return mock.Mock(returncode=0, stdout="")
        return mock.Mock(returncode=0, stdout="/etc/other\t4294967295\t0\n%s\t%d\t%d\n" % (f, verify, kind))
    with mock.patch.object(filediff.subprocess, "run", run):
        assert filediff.managed_by(str(f)) == managed


# ── the configuration ───────────────────────────────────────────────────────
def readme_template():
    with open(os.path.join(ROOT, "REFERENCE.md"), encoding="utf-8") as f:
        blocks = re.findall(r"```yaml\n(.*?)```", f.read(), re.S)
    return next(yaml.safe_load(b) for b in blocks if "sentinel_api:" in b and "monitor_suspicious" in b)


def test_the_template_in_the_readme_switches_the_security_checks_on(agent):
    checks = readme_template()["checks"]
    assert checks["security"]["monitor_suspicious"] and checks["security"]["scan_cves"]
    assert "auth_failures" in checks["security"] and set(checks["backup"]) == {"pbs"} and "enabled" in checks["hw_metrics"]
    agent.config = {"checks": checks}
    assert agent._check_misplaced_keys() == []


def test_misplaced_security_settings_are_reported(agent):
    agent.config = {"checks": {"security": {}, "backup": {"monitor_suspicious": True, "pbs": {}}, "scan_cves": True}}
    e = agent.check_suspicious_activity()[0]
    assert e["status"] == "WARNING" and "checks.backup.monitor_suspicious" in e["message"] and "checks.scan_cves" in e["message"]
    agent.config = {"checks": {"security": {}}}
    assert agent._check_misplaced_keys()[0]["status"] == "OK"


# ── a dead network mount ────────────────────────────────────────────────────
def test_a_hung_path_does_not_stop_the_capacity_check(agent):
    release = threading.Event()
    real = os.statvfs
    agent.config = {"checks": {"mount_timeout_seconds": 0.3, "storage": {"enabled": True, "paths": ["/hung", "/"]},
                               "hw_metrics": {"smart": False, "edac": False}}}

    def statvfs(path):
        if path == "/hung":
            release.wait(20)
        return real("/")
    try:
        with mock.patch("checks.storage.os.path.exists", return_value=True), mock.patch("checks.storage.os.statvfs", statvfs), \
                mock.patch.object(agent, "_get_cpu_temperature", return_value=None):
            started = time.monotonic()
            events = agent.check_storage_capacity()
            agent.check_storage_capacity()
            agent.collect_hw_metrics()
            assert time.monotonic() - started < 3
    finally:
        release.set()
        storage._PROBES.clear()
    assert [e["status"] for e in events if e["target"] == "/hung"] == ["WARNING"]
    assert "disk_used_pct:/" in agent.pending_metrics and "disk_used_pct:/hung" not in agent.pending_metrics


# ── "OK" only after looking ─────────────────────────────────────────────────
def test_a_failing_apt_is_not_up_to_date(agent, monkeypatch):
    agent.os_family = "debian"
    agent.config = {"checks": {"security": {"scan_cves": True}}}
    answer = mock.Mock(returncode=100, stdout="", stderr="W: x\nE: Unmet dependencies.\n")
    now = [time.time()]
    monkeypatch.setattr("checks.security_metrics.time.time", lambda: now[0])
    seen = []
    with mock.patch("checks.security_metrics.subprocess.run", return_value=answer) as run:
        for _ in range(3):
            seen += agent.check_security_metrics() + agent.check_security_metrics()     # the second one does not ask again
            now[0] += 601
        assert run.call_count == 3
        assert [(e["plugin"], e["status"]) for e in seen] == [("agent_package_repository", "WARNING")]
        assert "Unmet dependencies" in seen[0]["message"]
        answer.returncode = 0
        assert {(e["plugin"], e["status"]) for e in agent.check_security_metrics()} == {
            ("agent_package_repository", "OK"), ("agent_security_vulnerability_scan", "OK")}


def test_many_files_in_tmp_do_not_hide_an_immutable_crontab(agent):
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}}
    agent._collect_persistence_files = lambda: ["/etc/crontab"]
    names = ["f%d" % i for i in range(security_hardening.IMMUTABLE_PER_DIR + 1)]
    with mock.patch("checks.security_hardening.os.listdir", lambda d: names if d == "/tmp" else []), \
            mock.patch("checks.security_hardening.subprocess.run") as run:
        with mock.patch.object(security_hardening, "is_immutable", lambda p: p == "/etc/crontab"):
            assert "/etc/crontab" in agent.check_immutable_flags()[0]["message"]
        agent.last_reported_states = {}
        with mock.patch.object(security_hardening, "is_immutable", lambda p: False):
            assert agent.check_immutable_flags() == []         # not all of them were looked at
    run.assert_not_called()


def test_is_immutable_asks_the_kernel(tmp_path):
    f, fifo = tmp_path / "f", tmp_path / "fifo"
    f.write_text("x")
    os.mkfifo(str(fifo))
    (tmp_path / "link").symlink_to(f)
    with mock.patch.object(security_hardening.fcntl, "ioctl", return_value=b"\x10\0\0\0\0\0\0\0" if sys.byteorder == "little"
                           else b"\0\0\0\x10\0\0\0\0") as ioctl:
        assert security_hardening.is_immutable(str(f))
        assert not security_hardening.is_immutable(str(fifo)) and not security_hardening.is_immutable(str(tmp_path / "link"))
    assert ioctl.call_args[0][1] in (0x80086601, 0x80046601)
    assert not security_hardening.is_immutable(str(f))


# iproute2, `ss -tnp state established`: without the State column
ESTABLISHED = """Recv-Q Send-Q Local Address:Port    Peer Address:Port Process
0      0      192.0.2.5:50514      198.51.100.9:4444  users:(("a",pid=1,x",pid=77,fd=3))
0      0      192.0.2.5:22         198.51.100.8:50000 users:(("sshd",pid=5,fd=4))
"""


def test_outbound_connections_are_found(agent):
    agent.config = {"checks": {"security": {"monitor_outbound": True}}}
    with mock.patch("checks.security_hardening.subprocess.run", return_value=mock.Mock(stdout=ESTABLISHED)):
        e = agent.check_outbound_connections()[0]
    assert e["status"] == "WARNING" and "198.51.100.9:4444" in e["message"] and "PID 77" in e["message"]


@pytest.mark.parametrize("listening,status", [
    ({(None, 8443)}, "OK"), ({("192.0.2.5", 8443)}, "OK"), ({(None, 22)}, "WARNING"),
    ({("127.0.0.2", 8443)}, "WARNING")])          # a listener of anybody on another address hides nothing
def test_a_client_of_a_local_service_with_an_unlucky_port_is_not_reported(agent, listening, status):
    agent.config = {"checks": {"security": {"monitor_outbound": True}}}
    line = "h\n0 0 192.0.2.5:8443 198.51.100.8:45560\n"
    with mock.patch("checks.security_hardening.subprocess.run", return_value=mock.Mock(stdout=line)), \
            mock.patch("checks.security_hardening.listening_sockets", return_value=listening):
        assert agent.check_outbound_connections()[0]["status"] == status


def test_listening_ports_come_from_the_kernel_tables(tmp_path):
    t = tmp_path / "tcp"
    t.write_text("  sl  local_address rem_address   st\n   0: 0100007F:20FB 00000000:0000 0A 0:0\n   1: 0100007F:0016 0100007F:C350 01 0:0\n"
                 "   2: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0:0\n")
    found = security_hardening.listening_sockets((str(t), str(tmp_path / "missing")))
    assert found == {("127.0.0.1", 8443), (None, 443)}
    assert security_hardening._is_service("[::ffff:127.0.0.1]:8443", found) and security_hardening._is_service("[2001:db8::1%eth0]:443", found)
    assert not security_hardening._is_service("192.0.2.5:8443", found)


@pytest.mark.parametrize("users,owner", [
    ('users:(("nginx",pid=12,fd=6),("nginx",pid=11,fd=6))', ("nginx", "12")),
    ('users:(("a",pid=1,x",pid=77,fd=3))', ('a",pid=1,x', "77")),
    ('users:(("a",pid=1,fd=3)",pid=77,fd=3))', ('a",pid=1,fd=3)', "77")),
    ('users:(("",pid=1,fd=3))",pid=77,fd=3))', ('",pid=1,fd=3))', "77")),
    ("", None)])
def test_the_owner_of_a_socket_cannot_be_forged_by_a_process_name(users, owner):
    assert socket_owner("tcp LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* " + users) == owner


def test_raw_sockets_without_the_helper_are_not_ok(agent):
    import io
    agent.config = {"checks": {"security": {"monitor_raw_sockets": True}}}
    raw = "h\n 1: 0:1 0:0 07 0:0 0:0 0 0 0 4242 2 x 0\n"
    with mock.patch("builtins.open", lambda *a, **k: io.StringIO(raw)), mock.patch.object(procfs, "pids", lambda: []), \
            mock.patch.object(procfs, "table", lambda: {}), mock.patch.dict(procfs._cache, ok=False):
        assert agent.check_raw_sockets() == []


def test_a_web_directory_that_cannot_be_read_is_not_ok(agent, monkeypatch):
    agent.config = {"checks": {"security": {"monitor_web_roots": True, "web_roots": ["/srv/www"]}}}
    monkeypatch.setattr(security_webroots.WebRootChecks, "_web_root_exists", staticmethod(lambda p: True))

    def walk(root, followlinks=False, onerror=None):
        onerror(PermissionError(13, "denied", root))
        return iter(())
    monkeypatch.setattr(security_webroots.os, "walk", walk)
    e = agent.check_web_roots()[0]
    assert e["status"] == "WARNING" and "/srv/www" in e["message"] and "code" not in e


def test_a_web_shell_stays_critical():
    e = {"plugin": "agent_security_web_roots", "target": "web_roots", "status": "CRITICAL", "message": "x"}
    assert apply_severity_policy(e)["status"] == "CRITICAL"
