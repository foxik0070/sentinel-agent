"""A26 (somebody attached to / injected into the agent) and A27 (logs wiped, logging stopped)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import apply_severity_policy
from checks import tamper as t
from checks.selfprotect import SelfProtectChecks

MAPS_OK = """\
55d0a8e00000-55d0a8f00000 r-xp 00000000 08:01 1234  /usr/bin/python3.10
7f1c00000000-7f1c00200000 r-xp 00000000 08:01 99    /usr/lib/x86_64-linux-gnu/libc.so.6
7f1c00300000-7f1c00400000 r-xp 00000000 08:01 98    /usr/local/lib64/python3.9/site-packages/yaml/_yaml.cpython-39.so
7f1c00500000-7f1c00600000 r-xp 00000000 08:01 97    /opt/sentinel-agent/checks/ext.so
7ffd1a2f0000-7ffd1a2f2000 r-xp 00000000 00:00 0     [vdso]
7f1c00700000-7f1c00800000 rw-p 00000000 00:00 0
7f1c00900000-7f1c00a00000 r--p 00000000 08:01 55    /tmp/readonly-data.bin
"""


def test_normal_mappings_raise_nothing():
    assert t.suspicious_maps(MAPS_OK) == []


@pytest.mark.parametrize("path", ["/tmp/.x/libevil.so", "/dev/shm/payload", "/home/bob/inject.so", "/var/tmp/a.so",
                                  "/memfd:payload (deleted)", "/root/.hidden/lib.so", "/tmp/gone.so (deleted)"])
def test_executable_code_from_a_bad_place_is_found(path):
    line = "7f1c00a00000-7f1c00b00000 r-xp 00000000 08:01 7 " + path
    assert t.suspicious_maps(MAPS_OK + line + "\n") == [path]


def test_a_library_replaced_by_a_package_upgrade_is_normal():
    # a long-running process keeps the OLD file mapped after `dnf upgrade`: "(deleted)" under /usr is what needrestart looks for
    line = "7f1c00a00000-7f1c00b00000 r-xp 00000000 08:01 7 /usr/lib64/libssl.so.3.0.7 (deleted)\n"
    assert t.suspicious_maps(line) == []


def test_allowlist_from_the_config_and_non_executable_mappings():
    line = "7f1c00a00000-7f1c00b00000 r-xp 00000000 08:01 7 /home/svc/agent-plugin.so\n"
    assert t.suspicious_maps(line, allow=("/home/svc/",)) == []
    assert t.suspicious_maps("7f1c00a00000-7f1c00b00000 r--p 00000000 08:01 7 /tmp/data.bin\n") == []     # not executable
    assert t.suspicious_maps("") == [] and t.suspicious_maps(None) == []


def test_tracer_pid_parser():
    assert t.tracer_pid("Name:\tpython3\nTracerPid:\t0\nUid:\t0\n") == 0
    assert t.tracer_pid("Name:\tpython3\nTracerPid:\t4242\n") == 4242
    assert t.tracer_pid("") == 0 and t.tracer_pid("garbage") == 0


def test_truncation_rules():
    assert t.truncated(None, [1, 100]) == ""
    assert t.truncated([1, 100000], [1, 100000]) == ""
    assert t.truncated([1, 100000], [1, 0]) == "truncated"            # `> /var/log/wtmp`
    assert t.truncated([1, 100000], [2, 10]) == ""                    # a new inode is a rotation
    assert t.truncated([1, 100000], None) == "deleted"
    assert t.truncated([1, 100], [1, 0]) == ""                        # a tiny file proves nothing
    assert t.truncated([1, 100000], [1, 60000]) == ""                 # slightly smaller (rotated tail) is not a wipe


class A(t.TamperChecks, SelfProtectChecks):
    def __init__(self, tmp, **cfg):
        self.config = {"agent_core": {"state_file": str(tmp / "state.json")}, "checks": {"agent_protect": cfg}}
        self.seen = {}

    def should_report(self, k, m):
        if self.seen.get(k) == m:
            return False
        self.seen[k] = m
        return True


def test_agent_tamper_events_and_that_they_stay_critical(tmp_path, monkeypatch):
    a = A(tmp_path)
    monkeypatch.delenv("LD_PRELOAD", raising=False)
    files = {"/proc/self/status": "TracerPid:\t0\n", "/proc/self/maps": MAPS_OK}
    monkeypatch.setattr(t, "_read", lambda p, limit=0: files.get(p, ""))
    assert {e["status"] for e in a.check_agent_tamper()} == {"OK"}
    files["/proc/self/status"] = "TracerPid:\t77\n"; files["/proc/77/comm"] = "gdb\n"
    files["/proc/self/maps"] = MAPS_OK + "7f1c00a00000-7f1c00b00000 r-xp 0 08:01 7 /tmp/libevil.so\n"
    monkeypatch.setenv("LD_PRELOAD", "/tmp/hook.so")
    ev = {e["target"]: e for e in a.check_agent_tamper()}
    assert ev["tracer"]["status"] == "CRITICAL" and "PID 77 (gdb)" in ev["tracer"]["message"]
    assert ev["injected"]["status"] == "CRITICAL" and "/tmp/libevil.so" in ev["injected"]["message"]
    assert ev["preload"]["status"] == "CRITICAL" and "/tmp/hook.so" in ev["preload"]["message"]
    for e in ev.values():
        assert apply_severity_policy(e)["status"] == "CRITICAL"       # not lowered: this is an attack sign


def test_agent_tamper_can_be_switched_off(tmp_path):
    assert A(tmp_path, tamper=False).check_agent_tamper() == []


@pytest.mark.usefixtures("as_root")
def test_log_wipe_is_reported_rotation_is_not(tmp_path, monkeypatch):
    log = tmp_path / "wtmp"; log.write_bytes(b"x" * 20000)
    a = A(tmp_path, log_files=[str(log)], log_services=[])
    assert a.check_log_integrity()[0]["status"] == "OK"                  # first run: the baseline
    log.write_bytes(b"")                                                 # truncated in place (same inode)
    monkeypatch.setattr(A, "_rotated_recently", lambda self, minutes=30: False)
    ev = a.check_log_integrity()
    assert ev[0]["status"] == "CRITICAL" and "wtmp truncated" in ev[0]["message"]
    assert apply_severity_policy(ev[0])["status"] == "CRITICAL"


def test_copytruncate_by_logrotate_is_recognised(tmp_path, monkeypatch):
    log = tmp_path / "secure"; log.write_bytes(b"x" * 20000)
    a = A(tmp_path, log_files=[str(log)], log_services=[])
    a.check_log_integrity()
    log.write_bytes(b"")
    monkeypatch.setattr(t, "_logrotate_times", lambda *x: None)        # only the time of logrotate's last run is known
    a.check_log_integrity()
    log.write_bytes(b"x" * 20000)
    a.check_log_integrity()
    log.write_bytes(b"")
    monkeypatch.setattr(A, "_rotated_recently", lambda self, minutes=30: True)
    assert a.check_log_integrity() == []                                 # still "intact": nothing new to report


@pytest.mark.usefixtures("as_root")
def test_deleted_log_and_never_existing_log(tmp_path, monkeypatch):
    log = tmp_path / "btmp"; log.write_bytes(b"x" * 9000)
    a = A(tmp_path, log_files=[str(log), str(tmp_path / "absent.log")], log_services=[])
    a.check_log_integrity()
    os.unlink(log)
    monkeypatch.setattr(A, "_rotated_recently", lambda self, minutes=30: False)
    m = a.check_log_integrity()[0]["message"]
    assert "btmp deleted" in m and "absent.log" not in m


def test_without_root_the_check_delegates_the_stat_to_the_helper(tmp_path, monkeypatch):
    # A directory like /var/log/audit is typically 0700 root:root: an unprivileged os.stat() there raises
    # PermissionError, indistinguishable from the file being gone. Found live, 2026-12-23 (BEZPECNOST-2026-12
    # S0b): a host that just moved off the capability reported a false "audit.log deleted" every cycle.
    import checks
    log = str(tmp_path / "audit.log")
    a = A(tmp_path, log_files=[log], log_services=[])
    monkeypatch.setattr(t.os, "geteuid", lambda: 1000)
    calls = []

    def fake_privileged(op, args=None, timeout=30):
        calls.append(op)
        return {log: [111, 500]}

    monkeypatch.setattr(checks, "privileged", fake_privileged)
    assert a.check_log_integrity()[0]["status"] == "OK"
    assert calls == ["log_stat"]


@pytest.mark.usefixtures("as_root")
def test_logging_service_that_was_running_and_stopped(tmp_path, monkeypatch):
    state = {"auditd": ("enabled", "active"), "rsyslog": ("disabled", "inactive")}
    class R:
        def __init__(self, o): self.stdout, self.returncode, self.stderr = o, 0, ""
    def fake_run(cmd, **k):
        return R("\n".join("UnitFileState=%s\nActiveState=%s\n" % state[u] for u in cmd[6:]))
    monkeypatch.setattr(t.subprocess, "run", fake_run)
    a = A(tmp_path, log_files=[], log_services=["auditd", "rsyslog"])
    assert {e["status"] for e in a.check_log_integrity()} == {"OK"}      # rsyslog was never enabled: not a finding
    state["auditd"] = ("disabled", "inactive")                            # an intruder stops auditd
    ev = {e["target"]: e for e in a.check_log_integrity()}
    assert ev["services"]["status"] == "WARNING" and "auditd" in ev["services"]["message"]
    assert a.check_log_integrity() == []                                  # same text, nothing new
    state["auditd"] = ("enabled", "active")
    assert a.check_log_integrity()[0]["status"] == "OK"


# ── A25 ─────────────────────────────────────────────────────────────────────────
from checks import tokenwatch as tw

AUSEARCH = """\
type=SYSCALL msg=audit(1797430000.111:501): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid=900 auid=4294967295 uid=0 gid=0 comm="python3" exe="/usr/bin/python3.10" key="sentinel_agent_cfg"
type=SYSCALL msg=audit(1797430100.222:502): arch=c000003e syscall=257 success=yes exit=3 ppid=1200 pid=1234 auid=1000 uid=1000 gid=1000 comm="cat" exe="/usr/bin/cat" key="sentinel_agent_cfg"
type=SYSCALL msg=audit(1797430110.333:503): arch=c000003e syscall=257 success=yes exit=3 ppid=900 pid=1300 auid=4294967295 uid=0 gid=0 comm="rpm" exe="/usr/bin/rpm" key="sentinel_agent_cfg"
type=SYSCALL msg=audit(1797430120.444:504): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid=1400 auid=4294967295 uid=0 gid=0 comm="vim" exe="/usr/bin/vim" key="other_rule"
type=PATH msg=audit(1797430100.222:502): item=0 name="/etc/sentinel/agent_config.yaml"
"""


def test_ausearch_parser_keeps_only_our_syscall_records():
    ev = tw.parse_events(AUSEARCH)
    assert [e["serial"] for e in ev] == ["501", "502", "503"]
    assert ev[1]["exe"] == "/usr/bin/cat" and ev[1]["auid"] == "1000" and ev[1]["ppid"] == 1200
    assert tw.parse_events("") == [] and tw.parse_events(None) == []


def test_the_agent_its_children_and_allowed_programs_are_not_foreign():
    ev = tw.parse_events(AUSEARCH)
    got = tw.foreign_readers(ev, own_pid=900, since=0)
    assert got == {("/usr/bin/cat", "login uid 1000"): 1}                 # pid 900 is the agent, ppid 900 is its rpm
    assert tw.foreign_readers(ev, 900, 0, allowed_exes=["/usr/bin/cat"]) == {}
    assert tw.foreign_readers(ev, 900, since=1797430500) == {}            # only reads after this agent started count


@pytest.mark.usefixtures("as_root")
def test_check_is_silent_without_the_audit_rule_and_reports_a_foreign_read(tmp_path, monkeypatch):
    class R:
        def __init__(self, o): self.stdout, self.returncode, self.stderr = o, 0, ""
    calls = {"rules": "-a always,exit -F arch=b64 -S execve\n"}
    def fake_run(cmd, **k):
        return R(calls["rules"] if cmd[0] == "auditctl" else AUSEARCH)
    monkeypatch.setattr(tw.subprocess, "run", fake_run)
    monkeypatch.setattr(tw.os, "getpid", lambda: 900)

    class B(tw.TokenWatchChecks):
        config = {"checks": {"agent_protect": {}}}
        should_report = lambda self, k, m: True
    b = B(); b._tw_start = 0
    assert b.check_token_reads() == []                                     # no rule: silent, never an unclosable finding
    calls["rules"] = "-w /etc/sentinel/agent_config.yaml -p r -k sentinel_agent_cfg\n"
    ev = b.check_token_reads()
    assert ev[0]["status"] == "WARNING" and "/usr/bin/cat" in ev[0]["message"] and "rotate" in ev[0]["message"]
    b.config = {"checks": {"agent_protect": {"token_readers": ["/usr/bin/cat"]}}}
    assert b.check_token_reads()[0]["status"] == "OK"
    b.config = {"checks": {"agent_protect": {"token_reads": False}}}
    assert b.check_token_reads() == []


def test_missing_audit_tools_are_not_an_error(monkeypatch):
    monkeypatch.setattr(tw.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))

    class B(tw.TokenWatchChecks):
        config = {}
        should_report = lambda self, k, m: True
    assert B().check_token_reads() == []
