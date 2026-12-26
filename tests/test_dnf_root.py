"""The RHEL update check of an unprivileged agent runs as root in its own helper unit (checks/dnf_root.py)."""
import configparser
import fcntl
import json
import os
import subprocess
import threading
from unittest import mock

import pytest

import root_helper
from checks import dnf_cache, dnf_root

PENDING = "openssl.x86_64  1:3.0.7-28.el9  baseos\n"
UI = "RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n"
AGENT_ROOT = os.path.dirname(os.path.abspath(root_helper.__file__))
SOCKET = root_helper.UPDATES_SOCKET              # the real one, before conftest.py hides it


def _run(rc, out="", err=""):
    return mock.Mock(returncode=rc, stdout=out, stderr=err)


# ── the helper's side ──────────────────────────────────────────────────────
@pytest.fixture
def helper(tmp_path, monkeypatch):
    """updates() with a temporary cache directory and a faked dnf."""
    world = {"rpm": 1.0, "repos": "a.repo 1", "rc": 100, "now": 1000000.0, "calls": []}
    monkeypatch.setattr(dnf_root, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(dnf_cache, "rpm_database_stamp", lambda: world["rpm"])
    monkeypatch.setattr(dnf_cache, "repo_stamp", lambda: world["repos"])
    monkeypatch.setattr(dnf_cache, "_SYSTEM_CACHE", str(tmp_path / "system"))
    monkeypatch.setattr(dnf_root, "_FAILSAFE", str(tmp_path / "failsafe"))
    monkeypatch.setattr(dnf_cache.shutil, "which", lambda name: None)
    monkeypatch.setattr(dnf_root.time, "time", lambda: world["now"])

    def fake(cmd, **kw):
        world["calls"].append((cmd, kw))
        if world["rc"] == "killed":
            raise KeyboardInterrupt          # the unit is stopped in the middle of the run
        if "updateinfo" in cmd:
            return _run(0, UI)
        return _run(world["rc"], PENDING if world["rc"] == 100 else "")

    monkeypatch.setattr(subprocess, "run", fake)
    return world


def test_dnf_is_read_only_and_keeps_its_own_cache(helper, tmp_path):
    answer = dnf_root.updates()
    assert answer["state"] == "ok" and answer["status"] == "WARNING" and "openssl (Important" in answer["message"]
    assert len(helper["calls"]) == 3
    for cmd, kw in helper["calls"]:
        assert cmd[0] == "dnf", "the unit sets the priority, no prefix"
        assert "--assumeno" in cmd and "--setopt=assumeyes=False" in cmd and kw["stdin"] == -3
        assert "--setopt=cachedir=" + str(tmp_path / "cache" / dnf_cache.NAME) in cmd
        assert "--disableplugin=subscription-manager,product-id" in cmd, "they rewrite the administrator's files"
        assert not {"install", "upgrade", "update", "makecache", "clean", "-y"} & set(cmd)


def test_dnf_keeps_its_state_in_the_private_directory_with_the_admins_module_data(helper, tmp_path):
    """dnf 4.7 opens its history database for writing, and the system's is read-only for the unit."""
    (tmp_path / "failsafe").mkdir()
    (tmp_path / "failsafe" / "perl:5.26.yaml").write_text("modules")
    assert dnf_root.updates()["state"] == "ok"
    persist = tmp_path / "cache" / "persist"
    for cmd, _ in helper["calls"]:
        assert "--setopt=persistdir=" + str(persist) in cmd
        assert not [o for o in cmd if "modulesdir" in o or "config" in o or "exclude" in o], "the admin's own"
    assert (persist / "modulefailsafe" / "perl:5.26.yaml").read_text() == "modules"
    (tmp_path / "failsafe" / "perl:5.26.yaml").unlink()          # the module was reset
    helper["rpm"] = 2.0
    dnf_root.updates()
    assert not (persist / "modulefailsafe" / "perl:5.26.yaml").exists()


def test_a_system_without_module_data_is_checked(helper, tmp_path):
    assert dnf_root.updates()["state"] == "ok"
    assert not (tmp_path / "cache" / "persist" / "modulefailsafe").exists()


def test_dnf5_is_not_given_options_it_does_not_know(helper, monkeypatch):
    from checks import security_metrics
    monkeypatch.setattr(security_metrics, "_dnf_options", lambda: ["-q"])
    dnf_root.updates()
    assert not [o for cmd, _ in helper["calls"] for o in cmd if "persistdir" in o or "disableplugin" in o]


def test_without_a_private_cache_dnf_is_not_started(helper, monkeypatch):
    monkeypatch.setattr(dnf_cache, "options", lambda *a, **kw: [])
    assert dnf_root.updates() == {"state": "failed"} and helper["calls"] == []


def test_the_result_is_kept_and_dnf_is_not_run_on_request(helper):
    first = dnf_root.updates()
    helper["now"] += 3600
    again = dnf_root.updates()
    assert len(helper["calls"]) == 3, "a caller cannot make root run dnf again"
    assert again["message"] == first["message"] and again["valid"] == dnf_root.DNF_CACHE_SEC - 3600
    helper["rpm"] = 2.0
    dnf_root.updates()
    assert len(helper["calls"]) == 6
    helper["now"] += dnf_root.DNF_CACHE_SEC
    dnf_root.updates()
    assert len(helper["calls"]) == 9


def test_a_failure_is_not_repeated_and_the_last_result_stays(helper):
    assert dnf_root.updates()["state"] == "ok"
    helper["rc"] = 1
    helper["now"] += dnf_root.DNF_CACHE_SEC + 1
    answer = dnf_root.updates()
    assert answer["state"] == "ok" and answer["status"] == "WARNING", "the previous result"
    assert 0 < answer["valid"] <= dnf_root.DNF_RETRY_SEC
    calls = len(helper["calls"])
    helper["now"] += 60
    assert dnf_root.updates()["state"] == "ok" and len(helper["calls"]) == calls
    helper["now"] += 2 * 86400
    assert dnf_root.updates() == {"state": "failed"}, "a result of two days ago is not shown"


def test_an_old_result_is_not_returned_after_packages_changed(helper):
    assert dnf_root.updates()["state"] == "ok"
    helper["rc"], helper["rpm"] = 1, 2.0
    assert dnf_root.updates() == {"state": "failed"}


def test_a_failure_without_a_result_says_so(helper):
    helper["rc"] = 1
    assert dnf_root.updates() == {"state": "failed"}


def test_a_killed_run_counts_as_a_failure(helper):
    helper["rc"] = "killed"
    with pytest.raises(KeyboardInterrupt):
        dnf_root.updates()
    helper["rc"], calls = 100, len(helper["calls"])
    helper["now"] += 60
    assert dnf_root.updates() == {"state": "failed"} and len(helper["calls"]) == calls


def test_one_run_at_a_time(helper, tmp_path):
    os.makedirs(str(tmp_path / "cache"), mode=0o700)
    with open(str(tmp_path / "cache" / "lock"), "w") as other:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert dnf_root.updates() == {"state": "busy"} and helper["calls"] == []


@pytest.mark.parametrize("junk", ["{", "[1]", '{"result": 5, "attempt": "x"}', '{"result": {"time": "x"}}'])
def test_a_damaged_state_is_no_state(helper, tmp_path, junk):
    dnf_root.updates()
    (tmp_path / "cache" / "state.json").write_text(junk)
    assert dnf_root.updates()["state"] == "ok" and len(helper["calls"]) == 6


def test_the_answer_is_bounded(helper, monkeypatch):
    from checks import security_metrics
    monkeypatch.setattr(security_metrics, "run_dnf_check",
                        lambda base, budget: (("INFO", "x" * 100000), [("r" * 1000 + str(i), False) for i in range(500)]))
    assert len(json.dumps(dnf_root.updates())) < 16384


# ── only its own socket knows the operation, and it takes nothing ──────────
def test_only_the_updates_socket_runs_dnf(monkeypatch):
    monkeypatch.setitem(root_helper.UPDATES_ONLY, "updates", lambda: {"state": "busy"})
    assert root_helper.handle('{"op": "updates"}', updates=True) == {"ok": True, "data": {"state": "busy"}}
    for other in ({}, {"actions": True}, {"decoy": True}):
        assert root_helper.handle('{"op": "updates"}', **other)["ok"] is False
    assert root_helper.handle('{"op": "updates", "args": {"x": 1}}', updates=True)["ok"] is False
    assert root_helper.handle('{"op": "ping"}', updates=True)["ok"] is False


def test_the_trusted_group_may_not_start_dnf(monkeypatch):
    import grp
    import pwd
    monkeypatch.setattr(pwd, "getpwnam", lambda name: mock.Mock(pw_uid={"sentinel-agent": 990, "other": 991}[name]))
    monkeypatch.setattr(grp, "getgrnam", lambda name: mock.Mock(gr_mem=["other"]) if name else {}[name])
    assert root_helper.allowed_uids() == {0, 990, 991}
    assert root_helper.allowed_uids(group="") == {0, 990}


def _unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    with open(os.path.join(AGENT_ROOT, "service", name)) as f:
        parser.read_string(f.read())
    return parser


def test_the_units():
    service, socket = _unit("sentinel-agent-updates@.service")["Service"], _unit("sentinel-agent-updates.socket")["Socket"]
    assert service["ExecStart"].endswith("root_helper.py --updates")
    assert service["ProtectSystem"] == "strict" and "ReadWritePaths" not in service and "StateDirectory" not in service
    assert service["CacheDirectory"] == "sentinel-agent-dnf" and dnf_root.CACHE_DIR == "/var/cache/sentinel-agent-dnf"
    assert service["MemoryMax"] == "1536M" and service["CPUQuota"] == "100%" and service["Nice"] == "19"
    assert int(service["RuntimeMaxSec"]) > dnf_root.BUDGET_SEC
    assert int(service["RuntimeMaxSec"]) < dnf_root.CLIENT_TIMEOUT
    assert "AF_INET" in service["RestrictAddressFamilies"] and "IPAddressDeny" not in service
    assert socket["ListenStream"] == SOCKET
    assert socket["SocketMode"] == "0600" and socket["SocketUser"] == "sentinel-agent"


def test_the_package_installs_the_units():
    from conftest import MONOREPO_BUILD_SH
    if not os.path.exists(MONOREPO_BUILD_SH):
        pytest.skip("not in the monorepo")
    with open(MONOREPO_BUILD_SH) as f:
        build = f.read()
    assert "updates.socket updates@.service" in build
    assert build.count("sentinel-agent-updates.socket") >= 5      # enable, restart, two removals, rpm file list
    assert "/usr/lib/systemd/system/sentinel-agent-updates@.service" in build


# ── the agent's side ───────────────────────────────────────────────────────
@pytest.fixture
def unprivileged(agent, tmp_path, monkeypatch):
    """An agent that is not root on a host with the updates socket; answers of the helper are in world["answers"]."""
    socket = tmp_path / "updates.sock"
    socket.write_text("")
    world = {"answers": [], "asked": 0, "dnf": [], "events": None}
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(dnf_cache, "_own_dir", os.path.isdir)
    monkeypatch.setattr(dnf_cache, "_TMP", str(tmp_path))
    monkeypatch.setattr(root_helper, "UPDATES_SOCKET", str(socket))
    monkeypatch.setattr(dnf_cache, "rpm_database_stamp", lambda: 1.0)
    monkeypatch.setattr(dnf_cache, "options", lambda *a, **kw: [])
    monkeypatch.setattr(dnf_cache, "command", lambda *a, **kw: ["dnf"])

    def ask(operation, path=None, timeout=None, args=None):
        assert (operation, path, args) == ("updates", str(socket), None) and timeout == dnf_root.CLIENT_TIMEOUT
        world["asked"] += 1
        answer = world["answers"].pop(0)
        return answer() if callable(answer) else answer

    monkeypatch.setattr(root_helper, "ask", ask)
    agent.os_family = "rhel"
    agent.config = {"checks": {"security": {"check_system_updates": True}}}
    agent.state_file = str(tmp_path / "state.json")

    def cycle():
        def fake(cmd, **kw):
            if cmd[0] != "dnf":
                return _run(1)
            world["dnf"].append(cmd)
            return _run(0)
        with mock.patch("checks.security.subprocess.run", side_effect=fake), \
                mock.patch.object(agent, "should_report", return_value=True):
            events = agent.check_security_metrics()
        return {e["target"]: (e["status"], e["message"]) for e in events if e["target"] in ("packages", "repositories")}

    world["cycle"] = cycle
    return world


def _ok(message="Security updates pending", valid=3600, skipped=()):
    return {"state": "ok", "status": "WARNING", "message": message, "skipped": list(skipped), "valid": valid}


def test_the_helper_answers_instead_of_dnf(unprivileged, tmp_path):
    private = tmp_path / dnf_cache.NAME
    private.mkdir()
    (tmp_path / dnf_cache.RESULT).write_text("{}")
    unprivileged["answers"] = [_ok(skipped=[["extra", True]])]
    found = unprivileged["cycle"]()
    assert found["packages"] == ("WARNING", "Security updates pending")
    assert "extra (signature not verified)" in found["repositories"][1]
    assert unprivileged["cycle"]() == found and unprivileged["asked"] == 1 and unprivileged["dnf"] == []
    assert not private.exists() and not (tmp_path / dnf_cache.RESULT).exists(), "the agent's own copy is not kept"


@pytest.mark.parametrize("answer", [None, {"state": "failed"}, "x", {"state": "ok"},
                                    {"state": "ok", "status": "FINE", "message": "m", "skipped": [], "valid": 5}])
def test_without_an_answer_the_agent_checks_as_before(unprivileged, answer):
    unprivileged["answers"] = [answer]
    assert unprivileged["cycle"]()["packages"][0] == "OK" and unprivileged["dnf"]


def test_without_the_socket_the_helper_is_not_asked(unprivileged, monkeypatch):
    monkeypatch.setattr(root_helper, "UPDATES_SOCKET", "/nonexistent/updates.sock")
    assert unprivileged["cycle"]()["packages"][0] == "OK" and unprivileged["asked"] == 0 and unprivileged["dnf"]


def test_an_agent_running_as_root_does_not_ask(unprivileged, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert unprivileged["cycle"]()["packages"][0] == "OK" and unprivileged["asked"] == 0


def test_a_long_run_does_not_block_the_cycle(unprivileged, monkeypatch):
    monkeypatch.setattr(dnf_root, "CLIENT_WAIT", 0.05)
    release = threading.Event()

    def slow():
        release.wait(10)
        return _ok()

    unprivileged["answers"] = [slow]
    assert unprivileged["cycle"]() == {} and unprivileged["cycle"]() == {}
    assert unprivileged["asked"] == 1 and unprivileged["dnf"] == []
    release.set()
    monkeypatch.setattr(dnf_root, "CLIENT_WAIT", 5)
    assert unprivileged["cycle"]()["packages"] == ("WARNING", "Security updates pending")


def test_a_busy_helper_is_asked_again_and_dnf_is_not_run_twice(unprivileged):
    unprivileged["answers"] = [{"state": "busy"}, _ok()]
    assert unprivileged["cycle"]() == {} and unprivileged["dnf"] == []
    assert unprivileged["cycle"]()["packages"][0] == "WARNING"



@pytest.mark.parametrize("signature,first", [(False, 3600), (True, 6 * 3600)])
def test_a_repository_that_was_away_is_tried_once_sooner(helper, monkeypatch, signature, first):
    runs = []
    monkeypatch.setattr(dnf_root, "_run", lambda: runs.append(1) or (("OK", "none"), [("extra", signature)]))
    assert dnf_root.updates()["valid"] == first
    helper["now"] += first + 1
    assert dnf_root.updates()["valid"] == 6 * 3600, "still away: the usual interval"
    assert len(runs) == 2
    helper["now"] += 3601
    dnf_root.updates()
    assert len(runs) == 2, "no hourly runs for a repository that stays away"
    helper["now"] += 6 * 3600
    assert dnf_root.updates()["valid"] == 6 * 3600 and len(runs) == 3, "and never an hour again while it is away"
