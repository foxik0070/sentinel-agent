"""Findings of the independent audit of 2026.12.128."""
import subprocess

from checks import netconfig, security_files, security_kernel, security_pkgs, posture
from checks.ai import AIChecks
from checks.inventory import parse_deb
from checks.netconfig import NetConfigChecks
from checks.storage import StorageChecks, sata_life_left
from sentinel_agent import PLUGIN_GATES


def _net(agent, monkeypatch, answers):
    agent.config = {"checks": {"netconfig": {"firewall": True, "routes": True, "dns": True}}}
    monkeypatch.setattr(netconfig, "_run_cmd", lambda argv: answers.get(argv[0]))


def test_flushed_nftables_without_iptables_is_told(agent, monkeypatch):
    answers = {"nft": "table inet f {\n tcp dport 22 accept\n}\n"}
    _net(agent, monkeypatch, answers)
    NetConfigChecks.check_firewall_drift(agent)
    answers["nft"] = ""
    ev = NetConfigChecks.check_firewall_drift(agent)
    assert ev[0]["message"].startswith("THE FIREWALL HAS NO RULES")


def test_emptied_routes_are_told_and_a_failed_command_is_not(agent, monkeypatch):
    answers = {"ip": "default via 192.0.2.1 dev eth0\n"}
    _net(agent, monkeypatch, answers)
    NetConfigChecks.check_route_drift(agent)
    answers["ip"] = None
    assert NetConfigChecks.check_route_drift(agent) == []
    answers["ip"] = ""
    assert NetConfigChecks.check_route_drift(agent)[0]["status"] == "CRITICAL"


def test_a_change_is_an_event_that_keeps_earlier_ones_and_ends_after_a_day(agent, monkeypatch):
    answers = {"ip": "default via 192.0.2.1 dev eth0\n"}
    _net(agent, monkeypatch, answers)
    NetConfigChecks.check_route_drift(agent)
    answers["ip"] = "default via 192.0.2.66 dev eth0\n"
    first = NetConfigChecks.check_route_drift(agent)[0]
    answers["ip"] += "198.51.100.0/24 dev eth1\n"
    second = NetConfigChecks.check_route_drift(agent)[0]
    assert second["status"] == "CRITICAL" and "192.0.2.66" in second["message"] and "198.51.100.0" in second["message"]
    assert first["event_ids"][0] in second["event_ids"]
    assert NetConfigChecks.check_route_drift(agent) == []              # still shown
    for shown in agent.events_shown.values():
        shown["at"] -= 86401
    assert [e["status"] for e in NetConfigChecks.check_route_drift(agent)] == ["OK"]


def test_every_switchable_check_has_a_gate(agent):
    for plugin in ("agent_netconfig_firewall", "agent_netconfig_routes", "agent_netconfig_dns", "agent_netconfig_vpn",
                   "agent_containers", "agent_user_load", "agent_service_restarts", "agent_backup_pbs",
                   "agent_backup_repos", "agent_network_bandwidth_monitor", "agent_ups_monitor",
                   "agent_filesystem_readonly_monitor", "agent_security_web_roots", "agent_security_auth_failures",
                   "agent_security_user_ssh_keys", "agent_security_vulnerability_scan"):
        assert plugin in PLUGIN_GATES, plugin
    agent._save_state = lambda: None
    agent.push_to_sentinel = lambda ev: None
    agent.config = {"checks": {"security": {"scan_cves": True, "auth_failures": {"enabled": True}}}}
    kept = ("agent_security_vulnerability_scan", "agent_security_auth_failures", "agent_filesystem_readonly_monitor")
    agent.active_issues = {p + ":x": {"plugin": p, "target": "x", "status": "WARNING", "message": "m"}
                           for p in kept + ("agent_backup_repos", "agent_netconfig_dns")}
    agent._apply_and_push([])
    assert sorted(agent.active_issues) == sorted(p + ":x" for p in kept)


def test_raid_that_was_not_assembled_and_failed_member(agent, monkeypatch):
    agent.config = {"checks": {"storage": {"monitor_raid": True}}}
    agent.is_virtual = False
    monkeypatch.setattr("os.path.exists", lambda p: True)
    for content, status in (("md0 : inactive sda1[0](S) sdb1[1](S)\n      100 blocks super 1.2\n", "CRITICAL"),
                            ("md0 : active raid1 sdc1[2](F) sdb1[1] sda1[0]\n      100 blocks [2/2] [UU]\n", "WARNING"),
                            ("md127 : inactive sdb[1](S)\n      5288 blocks super external:imsm\n", "OK")):
        agent.last_reported_states = {}
        monkeypatch.setattr("builtins.open", lambda *a, **k: __import__("io").StringIO(content))
        assert StorageChecks.check_raid_arrays(agent)[0]["status"] == status, content


def test_ai_api_connection_is_found_in_the_ss_columns(agent, monkeypatch):
    out = ("Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
           '0 0 192.0.2.5:40000 203.0.113.7:443 users:(("tool",pid=999999,fd=3))\n')
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ""))
    agent._ai_api_ips = lambda: {"203.0.113.7": "api.example.org"}
    assert [c["process"] for c in AIChecks._api_clients(agent, set())] == ["tool"]


def test_held_packages_are_in_the_inventory():
    items = parse_deb("a\t1\tamd64\t\t\thi \nb\t1\tamd64\t\t\tii \nc\t1\tamd64\t\t\trc \n")
    assert [i[0] for i in items] == ["a", "b"]


def test_wear_attributes_of_more_vendors():
    for name in ("Wear_Leveling_Count", "Percent_Lifetime_Remain", "SSD_Life_Left"):
        line = "177 %s 0x0013 003 003 000 Pre-fail Always - 1100" % name
        assert sata_life_left(line) == 3, name


def test_a_missing_program_of_a_package_is_told(monkeypatch):
    out = ("missing     /usr/sbin/auditd\nmissing   d /usr/share/doc/x\nmissing     /usr/share/locale/x.mo\n"
           "missing   c /etc/x.conf\n")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 1, out, ""))
    assert security_pkgs._verify_packages("rhel")[0] == ["missing     /usr/sbin/auditd"]


def test_debian_abi_kernels_are_not_judged_by_upstream_ranges(monkeypatch):
    class K(security_kernel.KernelChecks):
        os_family = "debian"
    for release, distro in (("6.1.0-18-amd64", True), ("5.15.0-91-generic", True), ("6.1.21-v8+", False)):
        monkeypatch.setattr(security_kernel.os, "uname", lambda r=release: type("U", (), {"release": r}))
        assert K()._is_distro_kernel() is distro, release


def test_restart_is_unknown_without_a_way_to_tell(monkeypatch):
    monkeypatch.setattr(posture.os.path, "exists", lambda p: False)
    monkeypatch.setattr(posture.shutil, "which", lambda n: None)
    assert posture.reboot_required() is None
    monkeypatch.setattr(posture.shutil, "which", lambda n: "/usr/bin/dpkg" if n == "dpkg" else None)
    assert posture.reboot_required() is False


def test_drop_ins_and_units_that_start_others_are_watched():
    pats = security_files._critical_patterns_cfg({})
    for p in ("/etc/systemd/system/*.d/*.conf", "/etc/systemd/system/*.path", "/etc/systemd/system/*.socket",
              "/etc/rc.local", "/etc/udev/rules.d/*.rules", "/root/.bashrc", "/etc/bash.bashrc"):
        assert p in pats


def test_keys_of_accounts_outside_home_are_watched(monkeypatch, tmp_path):
    passwd = tmp_path / "passwd"
    passwd.write_text("root:x:0:0::/root:/bin/bash\n"
                      "db:x:110:110::/var/lib/db:/bin/bash\n"
                      "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
                      "u:x:1000:1000::/home/u:/bin/bash\n")
    monkeypatch.setattr(security_files, "PASSWD", str(passwd))
    assert security_files._other_home_keys() == ["/var/lib/db/.ssh/authorized_keys",
                                                 "/var/lib/db/.ssh/authorized_keys2"]
