"""The agent protects itself: integrity of its package, its configuration, its unit and clean stops."""
import json
import os
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import apply_severity_policy
from checks import selfprotect as sp
from conftest import MONOREPO_BUILD_SH


# ── A9 ──────────────────────────────────────────────────────────────────────────
def test_parse_verify_keeps_content_changes_only():
    out = """S.5....T.  c /etc/sentinel/agent_config.yaml
..5......    /opt/sentinel-agent/checks/response.py
missing      /opt/sentinel-agent/checks/ai.py
.M.......    /opt/sentinel-agent
S.5....T.    /opt/sentinel-agent/__pycache__/x.cpython-39.pyc
missing   d  /usr/share/doc/sentinel-agent/README
.......T.    /opt/sentinel-agent/VERSION
..?......    /opt/sentinel-agent/x
"""
    assert sp.parse_verify(out) == ["/opt/sentinel-agent/checks/response.py", "/opt/sentinel-agent/checks/ai.py"]
    deb = "??5?????? c /etc/sentinel/agent_config.yaml\n??5??????   /opt/sentinel-agent/sentinel_agent.py\n??????G??   /opt/sentinel-agent\n"
    assert sp.parse_verify(deb) == ["/opt/sentinel-agent/sentinel_agent.py"]
    assert sp.parse_verify("") == [] and sp.parse_verify(None) == []


class _R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout = rc, out


def test_verify_package_not_installed_means_unknown():
    assert sp.verify_package("rhel", run=lambda *a, **k: _R(1)) is None
    assert sp.verify_package("debian", run=lambda *a, **k: _R(1)) is None
    assert sp.verify_package("other") is None
    def boom(*a, **k): raise FileNotFoundError()
    assert sp.verify_package("rhel", run=boom) is None


def test_verify_package_reports_modified_files():
    calls = []
    def run(cmd, **k):
        calls.append(cmd)
        return _R(0, "..5......    /opt/sentinel-agent/checks/ai.py\n") if cmd[1] == "-V" else _R(0)
    assert sp.verify_package("rhel", run=run) == ["/opt/sentinel-agent/checks/ai.py"]
    assert calls[1][:3] == ["rpm", "-V", "--nomtime"]


def test_a_changed_agent_file_stays_critical():
    e = {"plugin": "agent_self_integrity", "target": "files", "status": "CRITICAL", "message": "m"}
    assert apply_severity_policy(e)["status"] == "CRITICAL"          # a sign of an attack, not an operations issue


# ── A10 ─────────────────────────────────────────────────────────────────────────
def test_config_fingerprint_hides_values_and_names_changed_keys(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("sentinel_api:\n  url: https://s.example.org\n  token: SUPER-SECRET-TOKEN\nchecks:\n  security: {a: 1}\n")
    a = sp.config_fingerprint(str(f))
    assert "SUPER-SECRET-TOKEN" not in json.dumps(a) and set(a) == {"sentinel_api.url", "sentinel_api.token", "checks.security.a"}
    f.write_text("sentinel_api:\n  url: https://s.example.org\n  token: OTHER\nchecks:\n  security: {a: 1, b: 2}\n")
    assert sp.diff_keys(a, sp.config_fingerprint(str(f))) == ["checks.security.b", "sentinel_api.token"]
    assert sp.config_fingerprint(str(tmp_path / "missing")) is None


# ── A11 ─────────────────────────────────────────────────────────────────────────
def test_unit_problems():
    ok = {"LoadState": "loaded", "FragmentPath": "/usr/lib/systemd/system/sentinel-agent.service",
          "RefuseManualStop": "yes", "WatchdogUSec": "20min", "DropInPaths": ""}
    assert sp.unit_problems(ok) == []
    bad = dict(ok, RefuseManualStop="no", WatchdogUSec="0", FragmentPath="/etc/systemd/system/sentinel-agent.service",
               DropInPaths="/etc/systemd/system/sentinel-agent.service.d/x.conf")
    probs = " ".join(sp.unit_problems(bad))
    assert "RefuseManualStop" in probs and "watchdog" in probs and "not the packaged" in probs and "drop-in" in probs
    assert sp.unit_problems(dict(ok, DropInPaths="/a.conf"), allowed_dropins=["/a.conf"]) == []
    own = dict(ok, FragmentPath="/etc/systemd/system/sentinel-agent.service")      # a machine that cannot use the package
    assert sp.unit_problems(own) and sp.unit_problems(own, allowed_unit_paths=["/etc/systemd/system/sentinel-agent.service"]) == []
    assert sp.unit_problems({"LoadState": "not-found"}) == []
    assert sp.parse_show("A=1\nB=x=y\nnoise\n") == {"A": "1", "B": "x=y"}


# ── A12 + the checks as run in the agent ──────────────────────────────────────
class _Agent(sp.SelfProtectChecks):
    os_family = "rhel"

    def __init__(self, tmp):
        self.config = {"agent_core": {"state_file": str(tmp / "state.json")}, "checks": {}}
        self._seen = {}

    def should_report(self, key, msg):
        if self._seen.get(key) == msg:
            return False
        self._seen[key] = msg
        return True


def test_unclean_previous_run_is_reported_for_a_day_then_closes(tmp_path):
    a = _Agent(tmp_path)
    a._sp_note_start()                                 # first start: nothing before it
    assert a.check_agent_restart()[0]["status"] == "OK"
    a._sp_mark_clean()
    b = _Agent(tmp_path); b._sp_note_start()
    assert b.check_agent_restart()[0]["status"] == "OK"          # the previous run stopped cleanly
    c = _Agent(tmp_path); c._sp_note_start()                     # b never marked a clean stop: it was killed
    ev = c.check_agent_restart()
    assert ev[0]["status"] == "WARNING" and ev[0]["plugin"] == "agent_self_restart" and "did not stop cleanly" in ev[0]["message"]
    c._sp_started = time.time() - 25 * 3600                      # a day later the finding closes
    assert c.check_agent_restart()[0]["status"] == "OK"


def test_state_files_are_private(tmp_path):
    a = _Agent(tmp_path); a._sp_note_start()
    assert (os.stat(tmp_path / "agent_run.json").st_mode & 0o777) == 0o600


def test_integrity_check_is_hourly_and_silent_when_not_installed_from_a_package(tmp_path, monkeypatch):
    a = _Agent(tmp_path)
    monkeypatch.setattr(sp, "verify_package", lambda fam: None)
    assert a.check_agent_integrity() == []
    monkeypatch.setattr(sp, "verify_package", lambda fam: ["/opt/sentinel-agent/x.py"])
    assert a.check_agent_integrity() == []                       # not due yet (an hour has not passed)
    a._sp_last.clear()
    ev = a.check_agent_integrity()
    assert ev[0]["status"] == "CRITICAL" and ev[0]["plugin"] == "agent_self_integrity" and "x.py" in ev[0]["message"]
    a._sp_last.clear(); monkeypatch.setattr(sp, "verify_package", lambda fam: [])
    assert a.check_agent_integrity()[0]["status"] == "OK"


def test_config_check_baseline_then_change_then_permissions(tmp_path, monkeypatch):
    real_time = sp.time.time
    import sentinel_agent
    cfg = tmp_path / "agent_config.yaml"
    cfg.write_text("sentinel_api: {url: 'https://s', token: T}\nchecks: {x: 1}\n"); cfg.chmod(0o600)
    monkeypatch.setattr(sentinel_agent, "CONFIG_FILE", str(cfg))
    a = _Agent(tmp_path)
    ev = a.check_agent_config()                                   # first run: baseline, nothing to report
    assert [e["status"] for e in ev] == ["OK", "OK"] and "event_ids" not in ev[0]
    cfg.write_text("sentinel_api: {url: 'https://s', token: T}\nchecks: {x: 2}\n")
    a._sp_last.clear()
    ev = a.check_agent_config()
    assert ev[0]["status"] == "WARNING" and "checks.x" in ev[0]["message"] and "T" not in ev[0]["message"].replace("The", "")
    assert len(ev[0]["event_ids"]) == 1 and ev[0]["event_ids"][0].startswith("config@")
    # the change is reported for an hour, then the finding closes (a day-long WARNING kept re-opening what a person had closed)
    monkeypatch.setattr(sp.time, "time", lambda: real_time() + 1800); a._sp_last.clear()
    assert a.check_agent_config()[0:1] == []                   # inside the hour: the same message, nothing new to send
    monkeypatch.setattr(sp.time, "time", lambda: real_time() + 2 * 3600); a._sp_last.clear()
    assert a.check_agent_config()[0]["status"] == "OK"         # after the hour the finding closes by itself
    monkeypatch.undo(); monkeypatch.setattr(sentinel_agent, "CONFIG_FILE", str(cfg))
    cfg.chmod(0o644); a._sp_last.clear()
    ev = [e for e in a.check_agent_config() if e["target"] == "permissions"]
    assert ev and ev[0]["status"] == "WARNING" and "0644" in ev[0]["message"]


# ── A1 and A16 ──────────────────────────────────────────────────────────────────
def test_plain_http_to_another_machine_is_refused_unless_allowed():
    import sentinel_agent as m
    assert m.insecure_http_refused({"url": "http://sentinel.example.org:5050"})
    assert not m.insecure_http_refused({"url": "http://127.0.0.1:5050"})
    assert not m.insecure_http_refused({"url": "http://localhost:5050"})
    assert not m.insecure_http_refused({"url": "https://sentinel.example.org"})
    assert not m.insecure_http_refused({"url": "http://10.0.0.5", "allow_insecure_http": True})
    assert m.insecure_http_refused({"url": "http://10.0.0.5", "allow_insecure_http": "yes"})   # a real boolean only


def test_validate_config_exits_78_on_plain_http(tmp_path):
    import sentinel_agent as m
    a = m.SentinelAgent.__new__(m.SentinelAgent)
    a.config = {"sentinel_api": {"url": "http://10.1.2.3:5050", "token": "x"}}
    with pytest.raises(SystemExit) as e:
        a._validate_config()
    assert e.value.code == 78


def test_agent_starts_under_the_flags_of_the_unit():
    # the unit runs `python3 -E`: no PYTHON* variables. NOT -I / -s (they drop /usr/local on RHEL, see build.sh)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = subprocess.run([sys.executable, "-E", "-c",
                        "import runpy,sys; sys.argv=['x','--help']; "
                        "runpy.run_path(%r, run_name='not_main')" % os.path.join(root, "sentinel_agent.py")],
                       # LD_LIBRARY_PATH: an interpreter unpacked by a CI tool cache does not start without it
                       cwd="/", env={k: os.environ.get(k, "") for k in ("PATH", "LD_LIBRARY_PATH")}, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True, timeout=60)
    assert p.returncode == 0, p.stderr[-400:]


# ── ostree / image filesystems ──────────────────────────────────────────────────
def test_mount_fstype_picks_the_longest_matching_mount(tmp_path):
    from checks.storage import mount_fstype
    mf = tmp_path / "mounts"
    mf.write_text("composefs / composefs ro 0 0\n/dev/sda3 /var ext4 rw 0 0\n/dev/sda3 /var/lib/x btrfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n")
    assert mount_fstype("/", (str(mf),)) == "composefs"
    assert mount_fstype("/var/log", (str(mf),)) == "ext4"
    assert mount_fstype("/var/lib/x/y", (str(mf),)) == "btrfs"
    assert mount_fstype("/var", (str(mf),)) == "ext4"
    assert mount_fstype("/", ("/nonexistent",)) == ""


def test_composefs_root_is_not_reported_full_or_read_only(tmp_path, monkeypatch):
    from checks import storage, system

    class A(storage.StorageChecks, system.SystemChecks):
        threshold_status = lambda self, k, v, w, c, cfg: "CRITICAL"
        should_report = lambda self, k, m: True
        config = {"checks": {"storage": {"enabled": True, "paths": ["/"]}, "hardware": {"readonly_mounts": ["/"]}}}
    monkeypatch.setattr(storage, "mount_fstype", lambda p, *a: "composefs")
    assert A().check_storage_capacity() == []
    real_open = open
    def fake_open(path, *a, **k):
        if str(path) in ("/proc/1/mounts", "/proc/mounts"):
            import io
            return io.StringIO("composefs / composefs ro,relatime 0 0\n")
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", fake_open)
    ev = A().check_readonly_remount()
    assert ev and ev[0]["status"] == "OK"                    # nothing is reported read-only
    monkeypatch.setattr(storage, "mount_fstype", lambda p, *a: "ext4")
    assert A().check_storage_capacity()                       # a normal filesystem is still checked


def test_unit_does_not_use_isolated_mode():
    # `-I` made the agent unable to import pyyaml from /usr/local on RHEL hosts (a restart loop on a production machine)
    import pathlib
    if not os.path.isfile(MONOREPO_BUILD_SH):
        pytest.skip("packaging/build.sh exists only in the monorepo")
    src = pathlib.Path(MONOREPO_BUILD_SH).read_text(encoding="utf-8")
    assert "$py -E -u" in src and "$py -I" not in src and "-E -s" not in src.split("exec_cmd=")[-1][:80]


def test_a_stopped_unit_is_not_judged():
    # Overwatch hosts keep sentinel-agent.service installed but stopped and disabled (WatchdogUSec=infinity there)
    stopped = {"LoadState": "loaded", "ActiveState": "inactive", "FragmentPath": "/usr/lib/systemd/system/sentinel-agent.service",
               "RefuseManualStop": "yes", "WatchdogUSec": "infinity", "DropInPaths": ""}
    assert sp.unit_problems(stopped) == []
    assert sp.unit_problems(dict(stopped, ActiveState="active"))            # the same values on a RUNNING unit are a finding


def test_a_reporter_built_on_the_agent_does_not_check_the_agent_unit(tmp_path):
    a = _Agent(tmp_path)
    a.kind = "overwatch"
    a._seen["selfprotect:unit"] = "The agent's systemd unit has lost protection or was changed: the watchdog is off."   # raised earlier
    ev = a.check_agent_unit()
    assert [e["status"] for e in ev] == ["OK"]                      # the stale warning is closed...
    assert a.check_agent_unit() == []                               # ...once, not every cycle


def test_plain_agent_has_no_reporter_unit_to_check(tmp_path):
    a = _Agent(tmp_path)                                            # kind unset: this is the agent itself
    assert a.check_reporter_unit() == []


def test_reporter_checks_its_own_unit_not_the_agents(tmp_path, monkeypatch):
    a = _Agent(tmp_path)
    a.kind = "overwatch"
    seen_units = []

    def fake_run(cmd, **kwargs):
        seen_units.append(cmd[2])
        out = ("LoadState=loaded\nActiveState=active\nFragmentPath=/usr/lib/systemd/system/sentinel-overwatch.service\n"
               "DropInPaths=/etc/systemd/system/sentinel-overwatch.service.d/10-package-run-as-root.conf\n"
               "RefuseManualStop=yes\nWatchdogUSec=1200000000\n")
        return subprocess.CompletedProcess(cmd, 0, stdout=out)

    monkeypatch.setattr(sp.subprocess, "run", fake_run)
    ev = a.check_reporter_unit()
    assert seen_units == ["sentinel-overwatch.service"]                         # its OWN unit, not sentinel-agent.service
    assert ev[0]["status"] == "WARNING" and ev[0]["plugin"] == "reporter_self_unit"
    assert "10-package-run-as-root.conf" in ev[0]["message"]
    assert a.check_reporter_unit() == []                                        # not due again this hour


# ── swap: usage alone is not a problem ──────────────────────────────────────────
def test_swap_pressure_rules():
    from checks.system import swap_under_pressure as p
    assert not p(45.0, None, {})                         # 45 % of memory free, nothing swapping: idle pages only
    assert not p(45.0, 3.0, {})                          # a trickle of swap activity is normal
    assert p(12.0, None, {})                             # little memory left
    assert p(45.0, 500.0, {})                            # swapping heavily right now
    assert not p(45.0, 500.0, {"swap_active_pages_per_sec": 1000})
    assert p(30.0, None, {"swap_low_memory_percent": 40})
    assert not p(45.0, None, {"swap_low_memory_percent": "junk"}) and p(5.0, None, {"swap_low_memory_percent": "junk"})


def test_full_swap_with_plenty_of_memory_is_not_reported(tmp_path, monkeypatch):
    import io
    from checks import system
    meminfo = "MemTotal: 196000000 kB\nMemAvailable: 183000000 kB\nSwapTotal: 4094000 kB\nSwapFree: 8000 kB\n"
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: io.StringIO(meminfo) if str(p) == "/proc/meminfo" else real_open(p, *a, **k))

    class A(system.SystemChecks):
        config = {"checks": {"memory": {"enabled": True}}}
        should_report = lambda self, k, m: True
        threshold_status = lambda self, key, v, w, c, cfg: "CRITICAL" if v >= c else ("WARNING" if v >= w else "OK")
        _swap_rate = lambda self: None
    ev = {e["target"]: e for e in A().check_memory_usage()}
    assert ev["swap"]["status"] == "OK" and ev["ram"]["status"] == "OK"
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: io.StringIO(meminfo.replace("183000000", "9000000")) if str(p) == "/proc/meminfo" else real_open(p, *a, **k))
    ev = {e["target"]: e for e in A().check_memory_usage()}
    assert ev["swap"]["status"] == "CRITICAL"            # the same swap on a machine that is short of memory IS a problem


# ── how the agent was stopped: a restart by hand is not silent ──────────────
def _stopped_as(tmp_path, kind, who=None, version="2026.12.063"):
    a = _Agent(tmp_path); a.agent_version = version; a._sp_note_start()
    a._sp_mark_clean(kind, who)
    return a


def _restarted(tmp_path, version="2026.12.063"):
    b = _Agent(tmp_path); b.agent_version = version; b._sp_note_start()
    return b


def test_a_restart_by_hand_is_reported_with_who_was_logged_in(tmp_path):
    _stopped_as(tmp_path, "manual", ["root pts/0 (192.0.2.5)", "alice pts/1 (192.0.2.9)"])
    ev = _restarted(tmp_path).check_agent_restart()
    assert ev[0]["status"] == "WARNING" and ev[0]["plugin"] == "agent_self_restart"
    assert "by hand" in ev[0]["message"] and "root pts/0 (192.0.2.5)" in ev[0]["message"] and "alice" in ev[0]["message"]


def test_a_restart_by_hand_with_nobody_logged_in_says_so(tmp_path):
    _stopped_as(tmp_path, "manual", [])
    assert "nobody" in _restarted(tmp_path).check_agent_restart()[0]["message"]


def _with_package_note(agent):
    agent.config = {"checks": {"agent_protect": {"package_restart_note": True}}}
    return agent


def test_an_upgrade_by_a_package_manager_is_info_with_both_versions_when_asked_for(tmp_path):
    _stopped_as(tmp_path, "package", version="2026.12.062")
    b = _with_package_note(_restarted(tmp_path, version="2026.12.063"))
    ev = b.check_agent_restart()
    assert ev[0]["status"] == "INFO" and "2026.12.062 to 2026.12.063" in ev[0]["message"]
    _stopped_as(tmp_path, "package", version="2026.12.063")
    assert "(version 2026.12.063)" in _with_package_note(_restarted(tmp_path, version="2026.12.063")).check_agent_restart()[0]["message"]


def test_an_upgrade_by_a_package_manager_is_silent_by_default(tmp_path):
    _stopped_as(tmp_path, "package", version="2026.12.062")
    ev = _restarted(tmp_path, version="2026.12.063").check_agent_restart()
    assert ev[0]["status"] == "OK"                   # no finding for a restart that the upgrade itself causes


def test_a_system_shutdown_is_nothing_special(tmp_path):
    _stopped_as(tmp_path, "shutdown")
    assert _restarted(tmp_path).check_agent_restart()[0]["status"] == "OK"


def test_an_old_run_record_without_the_reason_stays_silent(tmp_path):
    a = _Agent(tmp_path); a._sp_note_start(); a._sp_mark_clean()           # what an agent before 064 writes
    assert _restarted(tmp_path).check_agent_restart()[0]["status"] == "OK"


def test_the_note_closes_after_a_day(tmp_path):
    _stopped_as(tmp_path, "manual", [])
    b = _restarted(tmp_path)
    assert b.check_agent_restart()[0]["status"] == "WARNING"
    b._sp_started = time.time() - 25 * 3600
    assert b.check_agent_restart()[0]["status"] == "OK"


def test_the_stop_kind_comes_from_the_system_state_and_the_running_package_manager(tmp_path):
    a = _Agent(tmp_path)
    assert a._sp_stop_kind(True) == "shutdown"
    a._sp_package_manager_running = lambda: True
    assert a._sp_stop_kind(False) == "package"
    a._sp_package_manager_running = lambda: False
    assert a._sp_stop_kind(False) == "manual"


def test_a_package_manager_is_found_by_its_process_name(tmp_path):
    proc = tmp_path / "proc"
    for pid, comm in (("101", "bash"), ("202", "rpm"), ("abc", "dpkg")):
        d = proc / pid
        d.mkdir(parents=True)
        (d / "comm").write_text(comm + "\n")
    assert sp.SelfProtectChecks._sp_package_manager_running(str(proc)) is True
    (proc / "202" / "comm").write_text("bash\n")
    assert sp.SelfProtectChecks._sp_package_manager_running(str(proc)) is False


def test_who_is_logged_in_is_short_and_bounded():
    class R:
        stdout = "root pts/0 2026-12-17 10:00 (192.0.2.5)\n" + "".join("u%d pts/%d 2026-12-17 10:00 (192.0.2.%d)\n" % (i, i + 1, i) for i in range(8)) + "garbage\n"
    out = sp.SelfProtectChecks._sp_logged_in(run=lambda *a, **k: R())
    assert out[0] == "root pts/0 (192.0.2.5)" and len(out) == 5
    assert sp.SelfProtectChecks._sp_logged_in(run=lambda *a, **k: (_ for _ in ()).throw(OSError())) == []


def test_daemons_that_stay_resident_are_not_a_package_manager_at_work(tmp_path):
    proc = tmp_path / "proc"
    for pid, comm in (("11", "unattended-upgr"), ("12", "packagekitd"), ("13", "sshd")):
        d = proc / pid
        d.mkdir(parents=True)
        (d / "comm").write_text(comm + "\n")
    assert sp.SelfProtectChecks._sp_package_manager_running(str(proc)) is False
    (proc / "13" / "comm").write_text("dpkg\n")
    assert sp.SelfProtectChecks._sp_package_manager_running(str(proc)) is True
