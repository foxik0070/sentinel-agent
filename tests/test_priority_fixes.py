"""A dry run changes nothing, a bad reload keeps the old configuration, events stay open, measured values do not
repeat a report, and an agent without root does not have silent blind spots."""
import json
import subprocess
import urllib.request
from unittest import mock

import pytest

import root_helper
import sentinel_agent
from checks import evidence, response
from checks.kernel import KernelChecks
from checks.system import SystemChecks

PLAN = {"playbook": "auth_failures_ban", "steps": [{"step": "ban_source_ips", "ips": ["203.0.113.5"]}], "skipped": []}
EXECUTE = {"mode": "execute"}


def _done(stdout="", code=0):
    return subprocess.CompletedProcess([], code, stdout, "")


# ── dry run ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("uid", [0, 997])
def test_a_dry_run_blocks_nothing_and_writes_nothing(agent, tmp_path, monkeypatch, uid):
    monkeypatch.setattr("os.geteuid", lambda: uid)
    cursor = tmp_path / "auth_journal.cursor"
    cursor.write_text("s=old")
    agent.config = {"checks": {}, "agent_core": {"state_file": str(tmp_path / "state.json")}}
    agent.state_file = str(tmp_path / "state.json")
    seen, commands = [], []

    class Journal:
        def __init__(self, argv, **kw):
            commands.append(argv)
            self.stdout = mock.Mock(read=mock.Mock(side_effect=[b"line\n", b""]))

        def wait(self):
            return 0

        def kill(self):
            pass

    def cycle():
        seen.append(response.apply_plan(PLAN, EXECUTE))
        seen.append(response.apply_ai_plan({"steps": [{"step": "kill_ai_process", "pid": 4242, "start_ticks": 1}]},
                                           {"playbooks": {"ai_processes": {"enabled": True, "mode": "execute"}}}))
        agent._sp_save("auth_bans.json", {"bans": {"203.0.113.5": 1}})
        seen.append(agent._journal_delta("auth_journal.cursor", ["-t", "sudo"]))
        seen.append(agent._journal_delta("avahi_journal.cursor", ["-t", "avahi-daemon"]))
        return []

    agent.run_cycle = cycle
    with mock.patch.object(response, "_run", side_effect=AssertionError("a command ran")), \
         mock.patch.object(root_helper, "ask", side_effect=AssertionError("the helper was asked")), \
         mock.patch("os.kill", side_effect=AssertionError("a process was signalled")), \
         mock.patch("subprocess.Popen", Journal):
        agent.run_dry()
    assert [r["executed"] for r in seen[:2]] == [False, False]
    assert seen[2:] == [["line"], []]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["auth_journal.cursor"] and cursor.read_text() == "s=old"
    assert "--after-cursor=s=old" in commands[0] and not any("--cursor-file" in a for c in commands for a in c)
    assert response.DRY_RUN is False


# ── reload ───────────────────────────────────────────────────────────────────
GOOD = "sentinel_api: {url: 'https://sentinel.example.org', token: '%s'}\nchecks: {}\n" % ("t~" * 20)


@pytest.mark.parametrize("bad", [
    "sentinel_api: {url: 'https://sentinel.example.org'}\n",
    "sentinel_api: {url: 'https://sentinel.example.org', token: 'a~b', sign_requests: maybe}\n",
    "", "a: [\n"])
def test_a_bad_reload_keeps_the_old_configuration(agent, tmp_path, monkeypatch, bad):
    path = tmp_path / "agent_config.yaml"
    path.write_text(bad)
    monkeypatch.setattr(sentinel_agent, "CONFIG_FILE", str(path))
    old = {"sentinel_api": {"url": "https://sentinel.example.org", "token": "t~" * 20}, "checks": {}}
    agent.config = old
    agent._reload_config(None, None)
    assert agent.config is old and agent._reloading is False
    path.write_text(GOOD)
    agent._reload_config(None, None)
    assert agent.config is not old and agent.config["sentinel_api"]["url"]


def test_a_stop_during_a_reload_is_not_swallowed(agent, tmp_path, monkeypatch):
    path = tmp_path / "agent_config.yaml"
    path.write_text(GOOD)
    monkeypatch.setattr(sentinel_agent, "CONFIG_FILE", str(path))
    agent.config = {"sentinel_api": {}}
    agent._validate_config = mock.Mock(side_effect=SystemExit(0))
    with pytest.raises(SystemExit):
        agent._reload_config(None, None)


# ── events stay open ─────────────────────────────────────────────────────────
def test_an_oom_finding_is_not_closed_by_the_next_cycle(agent):
    first = KernelChecks._oom_event(agent, 2)
    assert first[0]["status"] == "CRITICAL" and "2 processes" in first[0]["message"] and first[0]["event_ids"]
    assert KernelChecks._oom_event(agent, 0) == []
    assert "5 processes" in KernelChecks._oom_event(agent, 3)[0]["message"]
    agent.events_shown["kernel:oom_events"]["at"] -= 2 * sentinel_agent.EVENT_SHOWN_SEC
    assert KernelChecks._oom_event(agent, 0)[0]["status"] == "OK"


def test_an_ip_change_is_not_closed_by_the_next_cycle(agent):
    agent.config = {"checks": {"network": {"monitor_ip_change": True}}}
    agent._ip_baseline = "192.0.2.10"
    with mock.patch("checks.system.socket.socket") as sock:
        sock.return_value.getsockname.return_value = ("192.0.2.20", 1)
        first = SystemChecks.check_ip_change(agent)
        assert first[0]["status"] == "WARNING" and "from 192.0.2.10 to 192.0.2.20" in first[0]["message"]
        assert first[0]["event_ids"]
        assert SystemChecks.check_ip_change(agent) == []
        agent.events_shown["network:primary_ip"]["at"] -= 2 * sentinel_agent.EVENT_SHOWN_SEC
        assert SystemChecks.check_ip_change(agent)[0]["status"] == "OK"


def test_an_mdns_conflict_is_not_closed_by_the_next_cycle(agent):
    agent.config = {"checks": {"network": {"monitor_mdns_conflict": True}}}
    agent._journal_delta = mock.Mock(side_effect=[["Host name conflict, retrying"], [], []])
    first = SystemChecks.check_mdns_conflict(agent)
    assert first[0]["status"] == "WARNING" and first[0]["event_ids"]
    assert SystemChecks.check_mdns_conflict(agent) == []
    agent.events_shown["network:mdns_conflict"]["at"] -= 2 * sentinel_agent.EVENT_SHOWN_SEC
    assert SystemChecks.check_mdns_conflict(agent)[0]["status"] == "OK"


# ── measured values ──────────────────────────────────────────────────────────
@pytest.mark.parametrize("avg,word", [((12, 19), "reachable"), ((300, 450), "latency")])
def test_ping_times_do_not_repeat_the_report(agent, avg, word):
    agent.config = {"checks": {"network": {"monitor_reachability": True, "ping_gateway": False,
                                           "ping_targets": ["192.0.2.1"]}}}
    out = [_done("rtt min/avg/max/mdev = 1.0/%d.0/900.0/1.0 ms" % ms) for ms in avg]
    with mock.patch("checks.system.subprocess.run", side_effect=out):
        first = SystemChecks.check_network_reachability(agent)
        assert word in first[0]["message"] and "%d ms" % avg[0] in first[0]["message"]
        assert SystemChecks.check_network_reachability(agent) == []


@pytest.mark.parametrize("seconds,word", [((0.1, 0.2), "healthy"), ((6.0, 7.5), "slow")])
def test_http_times_do_not_repeat_the_report(agent, monkeypatch, seconds, word):
    agent.config = {"checks": {"network": {"http_checks": [{"url": "https://app.example.org"}]}}}
    clock = [0.0, seconds[0], 100.0, 100.0 + seconds[1]]
    monkeypatch.setattr("checks.system.time.monotonic", lambda: clock.pop(0))
    answer = mock.MagicMock()
    answer.__enter__.return_value.status = 200
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: answer)
    first = SystemChecks.check_http_health(agent)
    assert word in first[0]["message"] and "%d ms" % (seconds[0] * 1000) in first[0]["message"]
    assert SystemChecks.check_http_health(agent) == []


@pytest.mark.parametrize("step,word", [((5, 10), "within"), ((500, 900), "exceeds")])
def test_throughput_does_not_repeat_the_report(agent, monkeypatch, step, word):
    agent.config = {"checks": {"network": {"bandwidth_warn_mbps": 100, "bandwidth_ifaces": ["eth0"]}}}
    total = [0, step[0], step[0] + step[1]]                       # MB received by each of three readings
    clock = [0.0, 1.0, 2.0]
    monkeypatch.setattr("checks.system.time.monotonic", lambda: clock.pop(0))
    reads = [str(v) for mb in total for v in (mb * 1000000, 0)]
    monkeypatch.setattr("builtins.open", lambda *a, **k: mock.mock_open(read_data=reads.pop(0))())
    assert SystemChecks.check_bandwidth(agent) == []
    first = SystemChecks.check_bandwidth(agent)
    assert word in first[0]["message"] and "Mbps" in first[0]["message"]
    assert SystemChecks.check_bandwidth(agent) == []


# ── containers without root ──────────────────────────────────────────────────
def _containers(agent):
    agent.config = {"checks": {"containers": {"enabled": True, "allow": ["ci"]}}}
    agent.last_reported_states = {}
    return agent


def test_containers_are_asked_from_the_root_helper(agent, monkeypatch):
    monkeypatch.setattr("os.geteuid", lambda: 997)
    answer = {"present": True, "containers": [["ci", ["privileged"]], ["web", ["host network"]]]}
    monkeypatch.setattr(root_helper, "ask", lambda op, **kw: answer if op == "containers" else None)
    with mock.patch("checks.system.subprocess.run", side_effect=AssertionError("asked directly")):
        message = SystemChecks.check_containers(_containers(agent))[0]["message"]
    assert "web (host network)" in message and "ci" not in message.split(":", 1)[1]


def test_containers_that_cannot_be_read_are_reported(agent, monkeypatch):
    monkeypatch.setattr("os.geteuid", lambda: 997)
    monkeypatch.setattr(root_helper, "ask", lambda *a, **k: None)
    a = _containers(agent)
    with mock.patch("checks.system.subprocess.run", return_value=_done("", 1)):
        events = [e for _ in range(3) for e in SystemChecks.check_containers(a)]
    assert [(e["plugin"], e["target"], e["status"]) for e in events] == [("agent_root_helper", "containers", "WARNING")]
    with mock.patch("checks.system.subprocess.run", return_value=_done("")):
        assert [e["status"] for e in SystemChecks.check_containers(a)] == ["OK"]


def test_the_helper_hands_out_reasons_only(monkeypatch):
    monkeypatch.setattr(root_helper, "_read_config", lambda: {"checks": {"containers": {
        "enabled": True, "runtime": ["/tmp/evil", "docker"]}}})
    inspect = [{"Name": "/db", "Config": {"Env": ["PASSWORD=a~b"]}, "HostConfig": {"Privileged": True}}]
    ran = []

    def run(argv, **kw):
        ran.append(argv[0])
        return _done(json.dumps(inspect) if "inspect" in argv else "1\n")

    monkeypatch.setattr("checks.system.subprocess.run", run)
    answer = root_helper.handle('{"op": "containers"}')
    assert answer["data"] == {"present": True, "containers": [["db", ["privileged"]]]}
    assert set(ran) == {"docker"} and "a~b" not in json.dumps(answer)
    monkeypatch.setattr(root_helper, "_read_config", lambda: {})
    assert root_helper.handle('{"op": "containers"}')["data"] == {"present": False, "containers": None}


# ── evidence without root ────────────────────────────────────────────────────
def test_the_helper_reads_evidence_of_watched_files_only(tmp_path, monkeypatch):
    keys = tmp_path / "authorized_keys"
    keys.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== alice\n")
    cron = tmp_path / "job"
    cron.write_text("* * * * * alice PASSWORD=se~cret /bin/true\n")
    other = tmp_path / "shadow"
    other.write_text("root:hash")
    monkeypatch.setattr(root_helper, "_read_config", lambda: {})
    monkeypatch.setattr("checks.security_files._collect_persistence_files_cfg", lambda cfg, cache=None: [str(keys), str(cron)])
    answer = root_helper.handle(json.dumps({"op": "evidence", "args": {"paths": [str(keys), str(cron), str(other)]}}))
    files = answer["data"]["files"]
    assert set(files) == {str(keys), str(cron)} and "alice" in files[str(keys)] and "se~cret" not in files[str(cron)]
    for bad in ({"paths": "x"}, {"paths": []}, {"paths": [1]}, {"paths": [str(keys)], "username": "root"}):
        assert root_helper.handle(json.dumps({"op": "evidence", "args": bad}))["ok"] is False


def test_the_helper_takes_the_crontab_from_the_watched_spool_file(monkeypatch):
    spool = "/var/spool/cron/crontabs/alice"
    monkeypatch.setattr(root_helper, "_read_config", lambda: {})
    monkeypatch.setattr("checks.security_files._collect_persistence_files_cfg", lambda cfg, cache=None: [spool])
    monkeypatch.setattr(evidence, "_file", lambda path: "content of " + path)
    data = root_helper.handle(json.dumps({"op": "evidence", "args": {"paths": [spool]}}))["data"]
    assert data["crontab"] == "content of " + spool


def test_evidence_of_an_agent_without_root_comes_from_the_helper(monkeypatch):
    monkeypatch.setattr("os.geteuid", lambda: 997)
    path = "/home/alice/.ssh/authorized_keys"
    asked = []

    def ask(op, **kw):
        asked.append((op, kw.get("args")))
        return {"files": {path: "ssh-ed25519 SHA256:x alice"}, "crontab": "@reboot /tmp/x"}

    monkeypatch.setattr(root_helper, "ask", ask)
    monkeypatch.setattr(evidence, "_command", lambda argv: "")
    d = evidence.collect(changed_paths=[path], items=["files", "crontab"])
    assert d["files"][path].endswith("alice") and d["crontab"] == "@reboot /tmp/x"
    assert asked == [("evidence", {"paths": [path]})]
    monkeypatch.setattr(root_helper, "ask", lambda *a, **k: None)
    assert evidence.collect(changed_paths=[path], items=["crontab"])["crontab"] == "<no read permission>"
