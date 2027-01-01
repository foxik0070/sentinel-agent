"""Stable firewall baseline, ban counters that survive damage, HTTP and time checks, baselines and state across a
restart, checks an agent without root cannot make, a background package check and concurrent probes."""
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.request
from unittest import mock

import pytest

import root_helper
import sentinel_agent
from checks import netconfig, security_pkgs


def _done(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def _state_agent(agent, tmp_path, checks=None):
    agent.config = {"checks": checks or {}, "agent_core": {"state_file": str(tmp_path / "state.json")}}
    agent.state_file = str(tmp_path / "state.json")
    agent.hostname, agent.agent_version = "host", "1"
    agent.active_issues, agent.response_history = {}, []
    agent.critical_file_hashes, agent.persistence_file_hashes, agent.priv_groups_baseline = {}, {}, {}
    agent.suid_baseline, agent.module_baseline, agent.baseline_ports = set(), set(), set()
    agent.ports_initialized = False
    agent.critical_files_initialized = False
    return agent


# ── firewall ─────────────────────────────────────────────────────────────────
NFT = """table ip filter {
chain INPUT {
type filter hook input priority filter; policy accept;
counter packets %d bytes %d jump f2b-sshd
tcp dport 22 counter packets %d bytes 60 accept
}
chain f2b-sshd {
%scounter packets 1 bytes 2 return
}
}
table inet f2b-table {
set addr-set-sshd {
type ipv4_addr
elements = { %s }
}
chain f2b-chain {
type filter hook input priority filter - 1; policy accept;
tcp dport 22 ip saddr @addr-set-sshd reject
}
}
table inet guard {
set seen {
type ipv4_addr
flags dynamic,timeout
elements = { %s timeout 1h expires %dm,
192.0.2.9 }
}
set admins {
type ipv4_addr
elements = { 192.0.2.1 }
}
}"""


def _nft(n, ban, seen):
    return (NFT % (n, n * 3, n, "ip saddr %s reject\n" % ban, ban, seen, n)).splitlines()


def test_counters_and_fail2ban_are_no_firewall_change(agent, monkeypatch):
    agent.config = {"checks": {"netconfig": {"firewall": True}}}
    rules = [_nft(1, "203.0.113.1", "203.0.113.7")]
    monkeypatch.setattr(netconfig.NetConfigChecks, "_firewall_rules", staticmethod(lambda: ("nftables", rules[0])))
    assert agent.check_firewall_drift() == []
    rules[0] = _nft(50, "203.0.113.2", "203.0.113.8")
    assert agent.check_firewall_drift() == []
    rules[0] = [r.replace("192.0.2.1 }", "192.0.2.1, 192.0.2.66 }") for r in rules[0]]
    assert "192.0.2.66" in agent.check_firewall_drift()[0]["message"]


def test_a_baseline_of_an_older_version_and_an_accept_in_a_f2b_chain(agent, monkeypatch):
    agent.config = {"checks": {"netconfig": {"firewall": True}}}
    agent.firewall_baseline = ["filter -N f2b-sshd", "filter -A f2b-sshd -s 203.0.113.1/32 -j REJECT",
                               "filter -A INPUT -p tcp -j f2b-sshd", "filter -P INPUT DROP"]
    agent.firewall_baseline_initialized = True
    rules = [["filter -P INPUT DROP"]]
    monkeypatch.setattr(netconfig.NetConfigChecks, "_firewall_rules", staticmethod(lambda: ("iptables", rules[0])))
    assert agent.check_firewall_drift() == []
    rules[0] = rules[0] + ["filter -A f2b-sshd -s 203.0.113.66/32 -j ACCEPT"]
    assert "203.0.113.66" in agent.check_firewall_drift()[0]["message"]


@pytest.mark.parametrize("key,check,old,new", [
    ("severity_default_route", "check_route_drift", ["default via 192.0.2.1"], ["default via 192.0.2.2"]),
    ("severity_nameserver", "check_dns_drift", ["nameserver 192.0.2.1"], ["nameserver 192.0.2.2"])])
def test_severity_aliases_are_normalised(agent, monkeypatch, key, check, old, new):
    agent.config = {"checks": {"netconfig": {"routes": True, "dns": True, key: "CRIT"}}}
    values = [old]
    monkeypatch.setattr(netconfig.NetConfigChecks, "_routes", staticmethod(lambda: values[0]))
    monkeypatch.setattr(netconfig.NetConfigChecks, "_resolvers", staticmethod(lambda path="": values[0]))
    getattr(agent, check)()
    values[0] = new
    assert getattr(agent, check)()[0]["status"] == "CRITICAL"


def test_vpn_severity_alias_is_normalised(agent, monkeypatch):
    agent.config = {"checks": {"netconfig": {"vpn": True, "vpn_severity": "crit"}}}
    monkeypatch.setattr(netconfig, "_vpn_interfaces", lambda: {("wireguard", "wg0")})
    monkeypatch.setattr(netconfig, "_vpn_processes", set)
    assert agent.check_vpn_tunnels()[0]["status"] == "CRITICAL"


# ── counters of the root helper ──────────────────────────────────────────────
@pytest.mark.parametrize("content", ["", "{", '{"a": 1}', '["x"]'])
def test_a_damaged_action_counter_does_not_reset_the_limit(tmp_path, content):
    path = tmp_path / "agent_act_times.json"
    path.write_text(content)
    now = 1000000.0
    assert root_helper._within_limit(str(tmp_path), now) is False
    assert root_helper._within_limit(str(tmp_path), now + 3601) is True


def test_concurrent_callers_do_not_pass_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(root_helper, "ACTIONS_PER_HOUR", 5)
    real = json.load

    def slow(f):
        data = real(f)
        time.sleep(0.01)
        return data

    monkeypatch.setattr(json, "load", slow)
    got = []
    threads = [threading.Thread(target=lambda: got.append(root_helper._within_limit(str(tmp_path)))) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert got.count(True) == 5


@pytest.mark.parametrize("content", ["", "{", '{"a": 1}', '["x"]'])
def test_a_damaged_ban_counter_is_replaced_and_bans_go_on(tmp_path, monkeypatch, content, capsys):
    path = tmp_path / "agent_ban_times.json"
    path.write_text(content)
    monkeypatch.setattr(root_helper, "_failed_logins", lambda cfg, ips: {ip: 100 for ip in ips})
    from checks import response
    monkeypatch.setattr(response, "build_ban_plan", lambda *a, **k: {"steps": [1], "skipped": []})
    monkeypatch.setattr(response, "apply_plan", lambda *a, **k: {"executed": True})
    monkeypatch.setattr(response, "banned_ips", lambda result: (["203.0.113.5"], []))
    out = root_helper._ban_within_cap({"ips": ["203.0.113.5"]}, {}, {}, "host", str(tmp_path))
    assert out == {"executed": True}
    assert len(json.loads(path.read_text())) == 1
    assert "agent_ban_times.json" in capsys.readouterr().err


# ── HTTP and time ────────────────────────────────────────────────────────────
def _http(agent, expect):
    agent.config = {"checks": {"network": {"http_checks": [{"url": "http://192.0.2.1/", "expect_status": expect}]}}}
    return agent.check_http_health()[0]


@pytest.fixture
def web():
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            code = int(self.path.strip("/"))
            self.send_response(code)
            if 300 <= code < 400:
                self.send_header("Location", "/200")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d/" % server.server_address[1]
    server.shutdown()


@pytest.mark.parametrize("path,expect,status", [(401, 401, "OK"), (503, 503, "OK"), (301, 301, "OK"), (200, 200, "OK"),
                                                (301, 200, "OK"), (503, 200, "WARNING"), (200, 301, "WARNING"),
                                                (302, 301, "WARNING")])
def test_expected_status_outside_2xx(agent, web, monkeypatch, path, expect, status):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    agent.config = {"checks": {"network": {"http_checks": [{"url": web + str(path), "expect_status": expect}]}}}
    assert agent.check_http_health()[0]["status"] == status


@pytest.mark.parametrize("out,status", [
    ("System clock synchronized: no\n NTP service: active\n", "WARNING"),
    ("System clock synchronized: yes\n NTP service: active\n", "OK"),
    ("NTP enabled: yes\nNTP synchronized: yes\n", "OK"),
    ("NTP enabled: yes\nNTP synchronized: no\n", "WARNING"),
    ("NTP service: active\n", "OK")])
def test_an_active_service_is_not_a_synchronized_clock(agent, out, status):
    agent.config = {"checks": {"system": {"monitor_time_sync": True}}}
    with mock.patch("subprocess.run", return_value=_done(out)):
        assert agent.check_time_synchronization()[0]["status"] == status


# ── baselines across a restart ───────────────────────────────────────────────
def _restarted(agent, tmp_path, checks):
    again = sentinel_agent.SentinelAgent.__new__(sentinel_agent.SentinelAgent)
    again.config, again.last_reported_states = agent.config, {}
    _state_agent(again, tmp_path, checks)
    again._load_state()
    return again


def test_port_baseline_survives_a_restart(agent, tmp_path, monkeypatch):
    checks = {"security": {"monitor_ports": True, "baseline_settle_seconds": 0}}
    _state_agent(agent, tmp_path, checks)
    ports = [{"tcp:8000"}]
    monkeypatch.setattr(sentinel_agent.SentinelAgent, "_get_listening_ports", lambda self: set(ports[0]))
    agent.check_network_ports()
    agent._save_state()
    ports[0] = {"tcp:8000", "tcp:4444"}
    again = _restarted(agent, tmp_path, checks)
    events = again.check_network_ports()
    assert events[0]["status"] == "WARNING" and "tcp:4444" in events[0]["message"]
    again._save_state()
    third = _restarted(again, tmp_path, checks)
    assert third._port_first_uptime == again._port_first_uptime
    third.last_reported_states = dict(again.last_reported_states)
    assert third.check_network_ports() == []            # the open finding stays as it was told


def test_web_script_baseline_survives_a_restart(agent, tmp_path):
    www = tmp_path / "www"
    www.mkdir()
    (www / "a.php").write_text("<?php echo 1;")
    checks = {"security": {"monitor_web_roots": True, "web_roots": [str(www)]}}
    _state_agent(agent, tmp_path, checks)
    agent.check_web_roots()
    agent._save_state()
    again = _restarted(agent, tmp_path, checks)
    assert again.check_web_roots() == []                # "no new scripts" was told before the restart
    again._save_state()
    (www / "b.php").write_text("<?php echo 2;")
    assert "b.php" in _restarted(again, tmp_path, checks).check_web_roots()[0]["message"]


# ── the state file ───────────────────────────────────────────────────────────
def test_the_state_is_written_only_when_it_changes_and_is_synced(agent, tmp_path, monkeypatch):
    _state_agent(agent, tmp_path)
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(fd) or real(fd))
    agent._save_state()
    first = os.stat(agent.state_file)
    assert synced and "\n" not in open(agent.state_file).read()
    assert json.load(open(agent.state_file))["updated"]
    agent._save_state()
    assert os.stat(agent.state_file).st_ino == first.st_ino
    agent.active_issues = {"p:t": {"plugin": "p"}}
    agent._save_state()
    assert json.load(open(agent.state_file))["issues"] == {"p:t": {"plugin": "p"}}
    for damage in (lambda: os.unlink(agent.state_file), lambda: open(agent.state_file, "w").close()):
        damage()
        agent._save_state()
        assert json.load(open(agent.state_file))["hostname"] == "host"


@pytest.mark.parametrize("content", ["", "{", "[1]"])
def test_an_unreadable_state_file_is_a_finding(agent, tmp_path, content):
    (tmp_path / "state.json").write_text(content)
    _state_agent(agent, tmp_path)
    agent._load_state()
    event = agent.check_agent_settings()[0]
    assert event["plugin"] == "agent_state_file" and event["status"] == "WARNING" and event["event_ids"]
    assert agent.check_agent_settings() == []
    agent.events_shown["selfprotect:state_file"]["at"] -= 2 * 86400
    assert agent.check_agent_settings()[0]["status"] == "OK"


@pytest.mark.parametrize("api,weak", [
    ({"url": "https://sentinel.example.org", "verify_tls": False}, True),
    ({"url": "http://sentinel.example.org", "allow_insecure_http": True}, True),
    ({"url": "https://sentinel.example.org"}, False),
    ({"url": "https://sentinel.example.org", "verify_tls": False, "server_cert_sha256": "a" * 64}, False),
    ({"url": "https://sentinel.example.org", "verify_tls": False, "ca_bundle": "/etc/ca.pem"}, False),
    ({"url": "http://127.0.0.1:5050", "allow_insecure_http": True}, False),
    ({"routes": [{"url": "https://sentinel.example.org"}], "verify_tls": False}, True)])
def test_a_connection_without_verification_is_a_finding(agent, api, weak):
    agent.config = {"checks": {}, "sentinel_api": api}
    events = agent.check_agent_settings()
    assert [e["status"] for e in events] == (["INFO"] if weak else [])
    agent.config["sentinel_api"] = {"url": "https://sentinel.example.org"}
    assert [e["status"] for e in agent.check_agent_settings()] == (["OK"] if weak else [])


# ── without root ─────────────────────────────────────────────────────────────
def test_needrestart_without_root_is_not_called_clean(agent, monkeypatch):
    agent.config = {"checks": {"security": {"check_needrestart": True}}}
    monkeypatch.setattr(os, "geteuid", lambda: 997)
    monkeypatch.setattr(security_pkgs.shutil, "which", lambda name: "/usr/sbin/" + name)
    with mock.patch("subprocess.run", side_effect=AssertionError("run")):
        event = agent.check_needrestart()[0]
    assert event["status"] == "WARNING" and "not checked" in event["message"]


@pytest.mark.parametrize("family,out,err", [
    ("debian", "", "debsums: can't open usr/sbin/x (Permission denied)\n"),
    ("rhel", "..?......    /usr/bin/x\nmissing     /usr/sbin/y (Permission denied)\n", "")])
def test_unreadable_package_files_are_not_called_matching(agent, family, out, err):
    agent.config = {"checks": {"security": {"pkg_integrity": True}}}
    agent.os_family = family
    with mock.patch("subprocess.run", return_value=_done(out, 1, err)), \
         mock.patch("checks.security_pkgs.defer_heavy", return_value=False):
        event = agent.check_package_integrity()[0]
    assert event["status"] == "WARNING" and "not" in event["message"] and "match" not in event["message"]


# ── package check in the background ──────────────────────────────────────────
def test_a_long_package_check_does_not_hold_the_cycle_and_is_not_repeated_after_a_restart(agent, tmp_path, monkeypatch):
    checks = {"security": {"pkg_integrity": True}}
    _state_agent(agent, tmp_path, checks)
    agent.os_family = "debian"
    release = threading.Event()
    monkeypatch.setattr(security_pkgs, "PKG_WAIT_SEC", 0.05)
    monkeypatch.setattr(security_pkgs, "defer_heavy", lambda *a: False)

    def debsums(*a, **k):
        release.wait(5)
        return _done("/usr/bin/x\n", 2)

    with mock.patch("subprocess.run", side_effect=debsums) as run:
        assert agent.check_package_integrity() == [] and agent.check_package_integrity() == []
        release.set()
        agent._pkg_job[0].join()
        assert agent.check_package_integrity()[0]["status"] == "WARNING"
        agent._save_state()
        assert _restarted(agent, tmp_path, checks).pkg_integrity_last
        again = _restarted(agent, tmp_path, checks)
        again.os_family = "debian"
        assert again.check_package_integrity() == []
    assert run.call_count == 1


# ── probes side by side ──────────────────────────────────────────────────────
@pytest.mark.parametrize("kind", ["ping", "http"])
def test_targets_are_probed_side_by_side_in_order(agent, monkeypatch, kind):
    met = threading.Barrier(3, timeout=5)
    targets = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    if kind == "ping":
        agent.config = {"checks": {"network": {"monitor_reachability": True, "ping_gateway": False,
                                               "ping_targets": targets}}}
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: met.wait() and None or _done("", 1))
        events = agent.check_network_reachability()
    else:
        agent.config = {"checks": {"network": {"http_checks": [{"url": "http://%s/" % t} for t in targets]}}}

        def fetch(req, timeout):
            met.wait()
            raise OSError("down")

        monkeypatch.setattr(urllib.request, "urlopen", fetch)
        events = agent.check_http_health()
    assert [e["target"].strip("htp:/") for e in events] == targets
    assert not any("BrokenBarrier" in e["message"] or "check error" in e["message"] for e in events)


# ── measured values do not repeat a report ───────────────────────────────────
def _temperature(agent, monkeypatch, n):
    agent.config = {"checks": {"temperature": {"enabled": True}}}
    monkeypatch.setattr(sentinel_agent.SentinelAgent, "_get_cpu_temperature", lambda self: 40.0 + n)
    return agent.check_temperature()


def _memory(agent, monkeypatch, n):
    agent.config = {"checks": {"memory": {"enabled": True}}}
    text = "MemTotal: 8000000 kB\nMemAvailable: %d kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n" % (6000000 - n * 90000)
    monkeypatch.setattr("builtins.open", mock.mock_open(read_data=text))
    return agent.check_memory_usage()


def _capacity(agent, monkeypatch, n):
    agent.config = {"checks": {"storage": {"enabled": True, "paths": ["/srv"]}}}
    st = mock.Mock(f_blocks=1000, f_bavail=600 - n * 7, f_bfree=600 - n * 7, f_frsize=4096, f_files=100, f_ffree=90 - n,
                   f_favail=90 - n)
    monkeypatch.setattr("checks.storage.probe_paths", lambda p, t: {"/srv": {"exists": True, "fstype": "ext4", "st": st}})
    return agent.check_storage_capacity()


def _bandwidth(agent, monkeypatch, n):
    agent.config = {"checks": {"network": {"bandwidth_warn_mbps": 100000, "bandwidth_ifaces": ["eth0"]}}}
    agent._bw_last = {"eth0": (0, 0, time.monotonic() - 10)}
    monkeypatch.setattr("builtins.open", mock.mock_open(read_data=str(10 ** 6 * (n + 1))))
    return agent.check_bandwidth()


def _ping(agent, monkeypatch, n):
    agent.config = {"checks": {"network": {"monitor_reachability": True, "ping_gateway": False,
                                           "ping_targets": ["192.0.2.1"]}}}
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _done("rtt min/avg/max = 1.0/%d.5/9.0 ms" % (n + 1)))
    return agent.check_network_reachability()


def _web(agent, monkeypatch, n):
    agent.config = {"checks": {"network": {"http_checks": [{"url": "http://192.0.2.1/"}]}}}
    answer = mock.MagicMock(status=200)
    answer.__enter__.return_value = answer
    clock = iter([0.0, 0.1 * (n + 1)])
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: answer)
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    return agent.check_http_health()


@pytest.mark.parametrize("measure", [_temperature, _memory, _capacity, _bandwidth, _ping, _web])
def test_a_slightly_different_value_is_not_a_new_report(agent, monkeypatch, measure):
    with monkeypatch.context() as m:
        assert [e["status"] for e in measure(agent, m, 0)][:1] == ["OK"]
    with monkeypatch.context() as m:
        assert measure(agent, m, 1) == []


# ── commands that need root ──────────────────────────────────────────────────
# How an agent without root gets along with each program a check starts. A new program has to be listed here, so
# somebody decides it: "user" = any user may, an operation = the root helper does it, "unchecked" = the check says it
# cannot tell.
COMMANDS = {
    "apt-get": "user", "dhclient": "user", "dig": "user", "dnf": "user", "dpkg": "user", "dpkg-query": "user",
    "find": "user", "ionice": "user", "ip": "user", "journalctl": "user", "last": "user", "nice": "user",
    "openssl": "user", "ping": "user", "ps": "user", "rpm": "user", "systemctl": "user", "systemd-detect-virt": "user",
    "tail": "user", "timedatectl": "user", "upsc": "user", "vcgencmd": "user", "who": "user",
    "needs-restarting": "user", "proxmox-backup-manager": "user",
    "auditctl": "ct_decoy_reads", "ausearch": "token_reads", "crontab": "evidence", "docker": "containers",
    "fail2ban-client": "fail2ban_status", "firewall-cmd": "firewall", "iptables": "firewall", "nft": "firewall",
    "smartctl": "command", "ss": "listening", "sshd": "ssh_settings", "sudo": "escalation", "dmesg": "command",
    "ipmitool": "command", "ufw": "firewall", "pkill": "respond", "debsums": "unchecked", "needrestart": "unchecked",
}
_RUNNERS = {"run", "Popen", "_run", "_run_cmd", "_output", "low_priority"}


def _programs():
    import ast
    import glob
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    found = {}
    for path in glob.glob(os.path.join(root, "checks", "*.py")) + [os.path.join(root, "sentinel_agent.py")]:
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            argv = node.args[0]
            while isinstance(argv, ast.BinOp):
                argv = argv.left
            if name in _RUNNERS and isinstance(argv, ast.List) and argv.elts and isinstance(argv.elts[0], ast.Str):
                found.setdefault(argv.elts[0].s, os.path.basename(path))
    return found


def test_every_program_a_check_starts_is_accounted_for_without_root():
    found = _programs()
    assert len(found) > 15, "the scan finds nothing"
    assert sorted(set(found) - set(COMMANDS)) == [], "say in COMMANDS how these work without root: %s" % found
    operations = set(root_helper.OPERATIONS) | {"respond"}
    assert sorted(set(COMMANDS.values()) - {"user", "unchecked"} - operations) == []
    assert [p for p, how in COMMANDS.items() if how == "command" and p not in root_helper.COMMANDS] == []
