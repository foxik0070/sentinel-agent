"""Version 2027.01.001: nothing lost in an outage or a stop, no hardware or kernel findings of the host in a container,
no "all is well" from what could not be read, and the further places where an attacker keeps a hold."""
import os
import struct
import subprocess

import pytest
import requests

import root_helper
import sentinel_agent as sa
from checks import backup, filediff, hwmetrics, kernel, netconfig, security_files, security_kernel, system
from checks.ai import AIChecks
from checks.security import SecurityChecks


def done(argv, code=0, out=""):
    return subprocess.CompletedProcess(argv, code, out)


# ── containers ───────────────────────────────────────────────────────────────
def test_container_fans_and_ups_close_once_and_start_nothing(agent, monkeypatch):
    monkeypatch.setattr(system, "in_container", lambda: True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("a program was started"))
    agent.config = {"checks": {"hardware": {"monitor_fans": True, "nut_ups": "ups@host"}}}
    for check in (agent.check_fan_speed, agent.check_ups_nut):
        assert [e["status"] for e in check()] == ["OK"]
        assert check() == []


def test_container_does_not_count_the_hosts_memory_errors(agent, monkeypatch):
    monkeypatch.setattr(hwmetrics, "in_container", lambda: True)
    monkeypatch.setattr(hwmetrics.glob, "glob", lambda p: pytest.fail("EDAC was read"))
    agent.config = {"checks": {"hw_metrics": {"smart": False}, "storage": {"paths": []}}}
    agent._get_cpu_temperature = lambda: None
    agent.collect_hw_metrics()


@pytest.mark.parametrize("module,check,section,switch", [
    (kernel, "check_kernel_taint", "kernel", "monitor_taint"),
    (security_kernel, "check_kernel_cves", "security", "scan_cves"),
])
def test_container_does_not_judge_the_hosts_kernel(agent, monkeypatch, module, check, section, switch):
    monkeypatch.setattr(module, "in_container", lambda: True)
    agent.config = {"checks": {section: {switch: True}}}
    events = getattr(agent, check)()
    assert [e["status"] for e in events] == ["OK"] and "belongs to the host" in events[0]["message"]
    assert getattr(agent, check)() == []


# ── queues and delivery ──────────────────────────────────────────────────────
class Answer:
    status_code = 200

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(response=self)

    def json(self):
        return {}


@pytest.fixture
def sender(agent, monkeypatch, tmp_path):
    agent.config = {"checks": {}, "sentinel_api": {}}
    agent.hostname = agent.agent_version = agent.os_name = agent.os_id = "x"
    agent.state_file = str(tmp_path / "state.json")
    agent.kind = "test"                              # no coverage report
    agent.proposals_payload = lambda: ([], [])
    agent.note_server_answer = lambda a: None
    agent._adopt_token = lambda t: None
    agent._save_state = lambda: True
    agent.sent, agent.answers = [], []

    def post(payload, **kwargs):
        agent.sent.append(payload)
        status = agent.answers.pop(0) if agent.answers else 200
        if status is None:
            raise requests.exceptions.ConnectionError("down")
        answer = Answer()
        answer.status_code = status
        return answer
    agent._post_ingest = post
    return agent


def queue(a):
    a.pending_metrics = {"m": 1}
    a.pending_ai_sessions = [{"pid": 1}]
    a.pending_posture = {"hash": "p", "data": {}}
    a.pending_cluster_host = {"load": {}}
    a.pending_packages = {"hash": "k", "items": [["a"]]}


SECTIONS = ("metrics", "ai_sessions", "posture", "cluster_host", "packages")


def test_everything_queued_survives_an_outage(sender):
    queue(sender)
    sender.answers = [None, 503, 429]
    for _ in range(3):
        assert not sender.push_to_sentinel([])
    assert sender.push_to_sentinel([])
    assert all(k in sender.sent[-1] for k in SECTIONS)
    assert sender._inv_state["hash"] == "k" and sender._post_state["hash"] == "p"
    sender.push_to_sentinel([])
    assert not any(k in sender.sent[-1] for k in SECTIONS)


def test_a_refused_report_does_not_wedge_the_agent(sender):
    queue(sender)
    sender.answers = [400, 400, 400]
    for _ in range(3):
        sender.push_to_sentinel([])
    sender.push_to_sentinel([])
    assert not any(k in sender.sent[-1] for k in SECTIONS)
    assert not hasattr(sender, "_inv_state")          # the full list is sent again at the next run of its check


def test_full_inventory_is_sent_again_until_confirmed(agent, monkeypatch):
    from checks import inventory
    monkeypatch.setattr(inventory, "collect", lambda: ("deb", [["a", "1", "all", "a", "1"]]))
    agent.config = {"checks": {"inventory": {"enabled": True}}}
    agent.check_package_inventory()
    agent._inv_next = 0
    agent.check_package_inventory()
    assert "items" in agent.pending_packages
    agent._drop_sent({"packages": agent.pending_packages}, delivered=True)
    agent._inv_next = 0
    agent.check_package_inventory()
    assert "items" not in agent.pending_packages


def test_an_ai_session_getting_older_is_no_news(agent, monkeypatch):
    session = {"pid": 5, "user": "u", "tool": "claude", "category": "cli", "cwd": "/srv", "cmdline": "claude", "age": 60}
    agent.config = {"checks": {"ai": {"monitor_sessions": True, "check_api_connections": False}}}
    agent._scan_proc = lambda: [dict(session)]
    assert len(agent.check_ai_sessions()) == 1
    session["age"] = 600
    assert agent.check_ai_sessions() == []
    assert isinstance(agent, AIChecks)


# ── journal position ─────────────────────────────────────────────────────────
def fake_journalctl(monkeypatch):
    real = subprocess.Popen
    monkeypatch.setattr(sa.subprocess, "Popen", lambda argv, **kw: real(["echo", _advance(argv)], **kw))


def _advance(argv):
    path = [a for a in argv if a.startswith("--cursor-file=")][0].split("=", 1)[1]
    with open(path) as f:
        at = int(f.read())
    with open(path, "w") as f:
        f.write(str(at + 1))
    return "line %d" % at


def test_journal_position_moves_only_when_the_events_are_saved(agent, monkeypatch, tmp_path):
    fake_journalctl(monkeypatch)
    agent.state_file = str(tmp_path / "state.json")
    cursor = tmp_path / "auth_journal.cursor"
    cursor.write_text("1")
    assert agent._journal_delta("auth_journal.cursor", []) == ["line 1"]
    assert cursor.read_text() == "1"                  # stopped now, the agent reads line 1 again
    restarted = sa.SentinelAgent.__new__(sa.SentinelAgent)
    restarted.state_file = agent.state_file
    assert restarted._journal_delta("auth_journal.cursor", []) == ["line 1"]
    assert restarted._journal_delta("auth_journal.cursor", []) == ["line 2"]      # within one run it goes on
    restarted._commit_cursors()
    assert cursor.read_text() == "3"


def test_a_failed_save_keeps_the_position(agent, tmp_path):
    agent.config = {"checks": {}}
    agent.active_issues, agent.events_shown = {}, {}
    agent._commit_cursors = lambda: pytest.fail("committed")
    agent._save_state = lambda: False
    agent.push_to_sentinel = lambda e: True
    agent._apply_and_push([])


# ── what cannot be read ──────────────────────────────────────────────────────
def repo_config(tmp_path):
    (tmp_path / "snapshots").mkdir()
    return {"repos": [{"name": "home", "kind": "restic", "path": str(tmp_path)}]}


def test_unreadable_repository_is_not_a_missing_backup(agent, monkeypatch, tmp_path):
    cfg = repo_config(tmp_path)
    real = os.listdir

    def listdir(path):
        if str(path).startswith(str(tmp_path)):
            raise PermissionError(13, "denied")
        return real(path)
    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(backup, "privileged", lambda *a, **k: None)
    agent.config = {"checks": {"backup": {"repos": dict(cfg, enabled=True)}}}
    (event,) = agent.check_backup_repos()
    assert "cannot be checked" in event["message"] and "no backup run found" not in event["message"]
    # the root helper reads it for the agent
    monkeypatch.setattr(backup, "privileged", lambda op, **k: [[1.0, False]] if op == "backup_repos" else None)
    (event,) = agent.check_backup_repos()
    assert "last run" in event["message"]


def test_helper_reads_only_its_own_repositories(monkeypatch, tmp_path):
    cfg = repo_config(tmp_path)
    (tmp_path / "snapshots" / "a").write_text("")
    monkeypatch.setattr(root_helper, "_read_config", lambda: {"checks": {"backup": {"repos": cfg}}})
    answer = root_helper.handle(b'{"op": "backup_repos"}')
    assert answer["ok"] and answer["data"][0][0] > 0 and answer["data"][0][1] is False
    assert not root_helper.handle(b'{"op": "backup_repos", "args": {"path": "/root"}}')["ok"]


def test_helper_marks_a_cut_output_and_keeps_the_end_of_dmesg(monkeypatch):
    text = "a" * root_helper._COMMAND_OUT + "END"
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: done(argv, 0, text))
    nft = root_helper.command({"argv": ["nft", "list", "ruleset"]})
    assert nft["cut"] and not nft["out"].endswith("END")
    dmesg = root_helper.command({"argv": ["dmesg"]})
    assert "cut" not in dmesg and dmesg["out"].endswith("END")


def test_a_cut_ruleset_is_not_compared_and_is_said(agent, monkeypatch):
    def run(argv, **kwargs):
        p = done(argv, 0 if argv[0] == "nft" else 1, "chain input {\n")
        p.cut = True
        return p
    monkeypatch.setattr(netconfig.subprocess, "run", run)
    agent.config = {"checks": {"netconfig": {"firewall": True}}}
    agent.firewall_baseline, agent.firewall_baseline_initialized = ["tcp dport 22 accept"], True
    (event,) = agent.check_firewall_drift()
    assert event["target"] == "size" and agent.firewall_baseline == ["tcp dport 22 accept"]


def test_failed_unit_list_closes_nothing(agent, monkeypatch):
    monkeypatch.setattr(system.subprocess, "run", lambda argv, **k: done(argv, 1, ""))
    agent.config = {"checks": {"system": {"monitor_global_systemd": True}}}
    agent.last_reported_states["systemd:global_failures"] = "Failed systemd units: x"
    assert agent.check_global_systemd_failures() == []


# ── switched off checks ──────────────────────────────────────────────────────
@pytest.mark.parametrize("plugin,target,section,switch,key", [
    ("agent_security_suspicious_activity", "processes", "security", "monitor_suspicious", "security:susp_processes"),
    ("agent_security_suspicious_activity", "raw_sockets", "security", "monitor_raw_sockets", "security:raw_sockets"),
    ("agent_self_tamper", "tracer", "agent_protect", "tamper", "tamper:tracer"),
    ("agent_self_integrity", "files", "agent_protect", "integrity", "selfprotect:integrity"),
    ("agent_security_auth_ban", "blocked", "security", None, "security:auth_ban"),
])
def test_switched_off_check_closes_its_finding_and_forgets_it(agent, plugin, target, section, switch, key):
    for on in (True, False):
        values = {switch: on} if switch else {"auth_failures": {"enabled": on}}
        agent.config = {"checks": {section: values}}
        agent.active_issues = {"%s:%s" % (plugin, target): {"plugin": plugin, "target": target, "status": "WARNING"}}
        agent.last_reported_states = {key: "x"}
        clears = agent._disabled_check_clears()
        assert bool(clears) is not on
        assert (key in agent.last_reported_states) is on


# ── file capabilities ────────────────────────────────────────────────────────
def caps_value(*bits, version=2, rootid=0, effective=True):
    mask = sum(1 << b for b in bits)
    raw = struct.pack("<5I", version << 24 | effective, mask & 0xffffffff, 0, mask >> 32, 0)
    return raw + (struct.pack("<I", rootid) if version == 3 else b"")


def test_capabilities_are_named():
    assert security_files.capabilities_text(caps_value(7, 13)) == "cap_setuid,cap_net_raw=ep"
    assert security_files.capabilities_text(caps_value(39, effective=False)) == "cap_bpf=p"
    assert security_files.capabilities_text(caps_value(7, version=3, rootid=100000)) is None
    assert security_files.capabilities_text(b"") is None


def test_the_suid_walk_finds_capabilities(tmp_path, monkeypatch, setuid_stand_in):
    for name, mode in (("plain", 0o755), ("capable", 0o755), ("data", 0o644), ("suid", 0o1755)):
        (tmp_path / name).write_text("")
        os.chmod(str(tmp_path / name), mode)
    asked = []

    def getxattr(path, name, follow_symlinks=True):
        asked.append(os.path.basename(os.fsdecode(path)))
        if os.fsdecode(path).endswith("capable"):
            return caps_value(7)
        raise OSError("none")
    monkeypatch.setattr(os, "getxattr", getxattr)
    out = security_files.find_suid([str(tmp_path)], 30, modes=("4000",))
    assert [x[2] for x in out["files"]] == [str(tmp_path / "suid")]
    assert out["caps"] == {str(tmp_path / "capable"): "cap_setuid=ep"}
    assert "data" not in asked                        # only what can be executed


def test_new_and_changed_capabilities_are_reported_once(agent):
    agent.events_shown = {}
    agent._new_caps("/", {"/usr/bin/ping": "cap_net_raw=ep"}, True)
    assert agent._caps_change() == []                 # the first look is the baseline
    agent._new_caps("/", {"/usr/bin/ping": "cap_net_raw=ep", "/usr/bin/x": "cap_setuid=ep"}, True)
    (event,) = agent._caps_change()
    assert event["target"] == "file_capabilities" and "/usr/bin/x (cap_setuid=ep)" in event["message"]
    assert "ping" not in event["message"]
    agent._new_caps("/", {"/usr/bin/x": "cap_setuid=ep"}, True)
    assert agent._caps_change() == []
    agent._new_caps("/", {"/usr/bin/x": "cap_sys_admin=ep"}, True)
    assert "cap_sys_admin" in agent._caps_change()[0]["message"]


# ── persistence places ───────────────────────────────────────────────────────
@pytest.fixture
def homes(tmp_path, monkeypatch):
    home = tmp_path / "home" / "joe"
    home.mkdir(parents=True)
    passwd = tmp_path / "passwd"
    passwd.write_text("joe:x:1000:1000::%s:/bin/bash\n" % home)
    monkeypatch.setattr(security_files, "PASSWD", str(passwd))
    monkeypatch.setattr(security_files, "_homes", lambda: {str(home): "joe"})
    return home


def test_user_units_drop_ins_and_enabling_links_are_watched(homes):
    units = homes / ".config/systemd/user"
    (units / "a.service.d").mkdir(parents=True)
    (units / "default.target.wants").mkdir()
    (units / "a.service").write_text("[Service]\n")
    (units / "a.service.d/x.conf").write_text("")
    os.symlink(str(units / "a.service"), str(units / "default.target.wants/a.service"))
    found = {os.path.relpath(p, str(units)) for p in security_files._user_unit_files()}
    assert found == {"a.service", "a.service.d/x.conf", "default.target.wants/a.service"}


def test_a_linked_unit_directory_is_neither_listed_nor_read(homes, tmp_path):
    secret = tmp_path / "secret"
    secret.mkdir()
    (secret / "key").write_text("private")
    (homes / ".config/systemd").mkdir(parents=True)
    os.symlink(str(secret), str(homes / ".config/systemd/user"))
    assert security_files._user_unit_files() == []
    with pytest.raises(OSError):
        filediff.open_regular(str(homes / ".config/systemd/user/key"))


def test_key_files_and_command_sshd_names(homes, monkeypatch):
    settings = {"files": [".ssh/authorized_keys", "/etc/keys/%u", ".keys"], "command": "/usr/local/bin/keys"}
    paths = security_files._sshd_key_paths(settings)
    assert set(paths) == {"/usr/local/bin/keys", "/etc/keys/joe", str(homes / ".keys")}


def test_sshd_is_asked_once_an_hour(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(security_files.os.path, "exists", lambda p: True)
    monkeypatch.setattr(security_files.subprocess, "run", lambda argv, **k: calls.append(argv) or done(
        argv, 0, "authorizedkeysfile /etc/k/%u\nauthorizedkeyscommand none\n"))
    monkeypatch.setattr(security_files, "_sshd_seen", {"at": None, "signature": None, "value": None})
    cache = str(tmp_path / "c.json")
    assert security_files.sshd_key_settings(cache) == {"files": ["/etc/k/%u"], "command": ""}
    security_files._sshd_seen.update(at=None, signature=None, value=None)          # a new helper process
    assert security_files.sshd_key_settings(cache)["files"] == ["/etc/k/%u"]
    assert len(calls) == 1


def test_new_places_are_critical_files():
    import fnmatch
    for path in ("/etc/apt/apt.conf.d/99x", "/etc/apt/sources.list.d/x.list", "/etc/yum.repos.d/x.repo",
                 "/etc/modprobe.d/x.conf", "/etc/modules-load.d/x.conf", "/etc/polkit-1/rules.d/x.rules",
                 "/etc/NetworkManager/dispatcher.d/pre-up.d/x", "/etc/update-motd.d/99", "/etc/bashrc",
                 "/etc/zsh/zshrc", "/etc/systemd/user/x.service", "/usr/local/lib/systemd/system/x.service",
                 "/var/lib/systemd/linger/joe"):
        assert any(path.count("/") == p.count("/") and fnmatch.fnmatchcase(path, p)
                   for p in SecurityChecks.CRITICAL_PATTERNS), path


def test_new_pattern_is_baseline_also_where_the_agent_cannot_list(agent):
    agent.critical_files_initialized, agent.critical_file_hashes, agent.critical_patterns_seen = True, {}, set()
    agent._expand = lambda pattern: []                # polkit's directory is closed to the agent
    assert agent._critical_changed({"/etc/polkit-1/rules.d/a.rules": "h"}, {"/etc/polkit-1/rules.d/*.rules"}) == []


def test_a_new_month_starting_at_001_is_newer():
    """The running number restarts every month: the packages and the repository must still see an upgrade."""
    import re
    import shutil
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")) as handle:
        new, old = handle.read().strip(), "2026.12.133"
    assert re.match(r"^\d{4}\.\d{2}\.\d{3}$", new)
    assert new > old and tuple(map(int, new.split("."))) > tuple(map(int, old.split(".")))
    if shutil.which("sort"):                                                   # the package repository
        out = subprocess.run(["sort", "-V"], input=("%s\n%s\n" % (new, old)).encode(), stdout=subprocess.PIPE).stdout
        assert out.decode().split() == [old, new]
    if shutil.which("dpkg"):
        assert subprocess.run(["dpkg", "--compare-versions", new, "gt", old]).returncode == 0
    if shutil.which("rpmdev-vercmp"):
        assert subprocess.run(["rpmdev-vercmp", new, old], stdout=subprocess.PIPE).returncode == 11


def test_a_removed_user_unit_is_told_but_starts_no_reaction(agent, monkeypatch):
    """A unit that is gone is no longer among the places found now; it must not turn into a "cron" reaction."""
    from checks import response
    unit = "/home/joe/.config/systemd/user/a.service"
    planned = []
    monkeypatch.setattr(response, "build_plan", lambda trigger, paths, *a: planned.append((trigger, paths)) or [])
    monkeypatch.setattr(response, "rate_ok", lambda *a: (True, ""))
    monkeypatch.setattr(response, "plan_mode", lambda *a: "dry_run")
    monkeypatch.setattr(response, "apply_plan", lambda *a, **k: {})
    agent.config["checks"]["security"] = {"auto_response": {"mode": "dry_run"}, "evidence": {"enabled": False}}
    agent.hostname, agent.persistence_other_homes = "h", True
    agent.persistence_extra_seen, agent.persistence_files_initialized = True, True
    agent.persistence_file_hashes, agent._root_keys, agent._files_before = {}, set(), None
    agent.critical_files_initialized, agent.critical_file_hashes = False, {}
    now = {unit: "h1"}
    monkeypatch.setattr(agent, "check_user_ssh_keys", lambda: [])
    monkeypatch.setattr(agent, "_critical_hashes", lambda: ({}, set()))
    monkeypatch.setattr(agent, "_critical_changed", lambda *a: [])
    monkeypatch.setattr(agent, "_newly_allowed_paths", lambda: set())
    monkeypatch.setattr(agent, "_added_root_keys", lambda: [])
    monkeypatch.setattr(agent, "_fill_snapshots", lambda *a: None)
    monkeypatch.setattr(agent, "_describe_changes", lambda changed, current: [{"path": p} for p in sorted(changed)])
    monkeypatch.setattr("checks.security_suspicious._change_messages", lambda items: "x")

    def scan():
        agent._extra_paths = sorted(now)
        return dict(now)
    monkeypatch.setattr(agent, "_persistence_hashes", scan)
    events = agent._check_file_integrity()
    assert any(e["target"] == "persistence_files" and e["status"] == "WARNING" for e in events)   # added
    now.clear()
    events = agent._check_file_integrity()
    assert any(e["target"] == "persistence_files" and e["status"] == "WARNING" for e in events)   # removed
    assert planned == []
