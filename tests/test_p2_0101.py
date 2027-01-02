"""Fixes and checks of 2027.01.004."""
import os
import subprocess
import time
from unittest import mock

import pytest

from checks import cluster_host, hwmetrics, security_metrics, services, storage
from checks import interval_setting


def _done(out="", code=0):
    return subprocess.CompletedProcess([], code, stdout=out, stderr="")


def test_security_update_by_source_not_by_name():
    plain = "Inst libapache2-mod-security2 [2.9] (2.9.1 Debian:13.1/stable [amd64])"
    named = "Inst cve-search (1.0 Debian:13/stable [all])"
    fix = "Inst openssl [3.0] (3.0.1 Debian-Security:13/stable-security [amd64]) []"
    ubuntu = "Inst curl [8.5] (8.5.1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])"
    assert [security_metrics._from_security_source(x) for x in (plain, named, fix, ubuntu)] == [False, False, True, True]


def test_newer_kernel_asks_rpm_only_after_a_package_change(agent, monkeypatch):
    calls = []
    monkeypatch.setattr(security_metrics, "_newer_kernel", lambda: calls.append(1) or "6.1")
    stamp = [10.0]
    monkeypatch.setattr(security_metrics.dnf_cache, "rpm_database_stamp", lambda: stamp[0])
    assert agent._newer_kernel_cached() == "6.1" and agent._newer_kernel_cached() == "6.1"
    assert len(calls) == 1
    stamp[0] = 11.0
    agent._newer_kernel_cached()
    assert len(calls) == 2


def test_forward_addresses_include_ipv6(agent, monkeypatch):
    seen = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: seen.append(argv) or _done("192.0.2.7\n2001:DB8:0::7\n"))
    assert agent._forward_addresses("host.example.org.") == ["192.0.2.7", "2001:db8::7"]
    assert seen[0][-4:] == ["host.example.org", "A", "host.example.org", "AAAA"]
    monkeypatch.setattr(agent, "_reverse_name", lambda a: "host.example.org")
    assert "mismatch" not in agent._describe_address("2001:db8:0:0::7")


def test_failed_ptr_is_cached_for_a_while_and_cache_is_bounded(agent, monkeypatch):
    from checks import security_auth
    calls = []
    monkeypatch.setattr(agent, "_reverse_name", lambda a: calls.append(a) or "")
    for _ in range(3):
        assert agent._describe_address("203.0.113.5") == "203.0.113.5 (no PTR)"
    assert len(calls) == 1
    agent._name_cache["203.0.113.5"] = ("old", time.monotonic() - 1)
    agent._describe_address("203.0.113.5")
    assert len(calls) == 2
    monkeypatch.setattr(security_auth, "NAME_CACHE_MAX", 3)
    for i in range(10):
        agent._describe_address("203.0.113.%d" % (i + 10))
    assert len(agent._name_cache) <= 3


def _smart(agent, monkeypatch, outputs, check="check_disk_health"):
    agent.config = {"checks": {"storage": {"monitor_disk_health": True, "monitor_wearout": True}}}
    agent.is_virtual = False
    agent.__dict__.pop("_selftest_at", None)
    monkeypatch.setattr(os, "listdir", lambda p: ["sda"])
    monkeypatch.setattr(storage, "_smartctl", lambda *a: outputs.get(a[-2], ""))
    return getattr(agent, check)()


@pytest.mark.parametrize("text,status", [
    ("SMART overall-health self-assessment test result: PASSED\n", "OK"),
    ("SMART Health Status: OK\n", "OK"),
    ("SMART overall-health self-assessment test result: FAILED!\n", "CRITICAL"),
    ("SMART Health Status: FAILURE PREDICTION THRESHOLD EXCEEDED\n", "CRITICAL"),
    ("Smartctl open device: OK\nSMART support is: Unavailable\n", None),
])
def test_smart_verdict_only_from_the_result_line(agent, monkeypatch, text, status):
    events = _smart(agent, monkeypatch, {"-H": text})
    assert [e["status"] for e in events] == ([status] if status else [])


def test_failed_self_test_is_a_finding(agent, monkeypatch):
    bad = "# 1  Extended offline    Completed: read failure       90%      1200         5\n"
    events = _smart(agent, monkeypatch, {"selftest": bad})
    assert events[0]["status"] == "CRITICAL" and "read failure" in events[0]["message"]
    good = "# 1  Short offline       Completed without error       00%      1300         -\n" + bad.replace("# 1", "# 2")
    assert _smart(agent, monkeypatch, {"selftest": good})[0]["status"] == "OK"
    assert _smart(agent, monkeypatch, {"selftest": good}) == []


def test_growing_sector_count_says_what_it_was(agent):
    line = "197 Current_Pending_Sector 0x0012 100 100 000 Old_age Always - %d\n"
    agent._check_drive_sectors("/dev/sda", line % 8)
    grown = agent._check_drive_sectors("/dev/sda", line % 16)[0]["message"]
    assert "16 pending sectors (was 8)" in grown
    assert agent._check_drive_sectors("/dev/sda", line % 16) == []


def test_resync_only_from_a_progress_line(agent, monkeypatch):
    import builtins
    import io

    agent.is_virtual = False

    def run(content):
        agent.config = {"checks": {"storage": {"monitor_raid": True}}}
        real = builtins.open
        monkeypatch.setattr(os.path, "exists", lambda p: True)
        with mock.patch("builtins.open", lambda p, *a, **k: io.StringIO(content) if p == "/proc/mdstat" else real(p, *a, **k)):
            agent.last_reported_states.clear()
            return agent.check_raid_arrays()[0]["status"]

    named = "md_recovery : active raid1 sdb1[1] sda1[0]\n      100 blocks [2/2] [UU]\n"
    assert run(named) == "OK"
    assert run(named + "      [=>...]  recovery = 5.0% (5/100)\n") == "WARNING"


def test_slow_disk_does_not_end_the_metrics_of_the_others(agent, monkeypatch):
    agent.NET_SYSFS = agent.PRESSURE = "/nonexistent"        # no counters of the machine that runs the test
    def run(argv, **k):
        if argv[-1] == "/dev/sda":
            raise subprocess.TimeoutExpired(argv, 30)
        return _done("Percentage Used: 3%\n")

    agent.config = {"checks": {"storage": {"paths": []}, "hw_metrics": {"edac": False}}}
    agent.is_virtual, agent.pending_metrics, agent._hw_metrics_last = False, {}, 0
    monkeypatch.setattr(os, "listdir", lambda p: ["sda", "sdb"])
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(agent, "_get_cpu_temperature", lambda: None)
    monkeypatch.setattr(hwmetrics, "probe_paths", lambda paths, t: {})
    agent.collect_hw_metrics()
    assert agent.pending_metrics == {"smart_wear_used_pct:/dev/sdb": 3}


def test_ups_text_does_not_follow_the_charge(agent, monkeypatch):
    agent.config = {"checks": {"hardware": {"nut_ups": "ups@localhost"}}}
    monkeypatch.setattr("checks.system.in_container", lambda: False)
    out = ["ups.status: OL CHRG\nbattery.charge: 80\n"]
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _done(out[0]))
    assert len(agent.check_ups_nut()) == 1
    out[0] = "ups.status: OL DISCHRG\nbattery.charge: 81\n"
    assert agent.check_ups_nut() == []


def test_primary_ip_is_kept_over_a_restart(agent, tmp_path):
    agent.config = {"checks": {"network": {"monitor_ip_change": True}}}
    agent.state_file = str(tmp_path / "state.json")
    agent._ip_baseline = "192.0.2.10"
    for name, value in (("active_issues", {}), ("pending_events", []), ("response_history", [])):
        setattr(agent, name, value)
    agent.hostname, agent.agent_version = "host", "1"
    agent.critical_file_hashes, agent.persistence_file_hashes, agent.priv_groups_baseline = {}, {}, {}
    agent.suid_baseline, agent.module_baseline = set(), set()
    assert agent._save_state()
    agent._ip_baseline = None
    agent._load_state()
    assert agent._ip_baseline == "192.0.2.10"


def test_unknown_service_is_told_and_a_stopped_one_is_not(agent, monkeypatch):
    agent.flap_counts = {}
    def run(argv, **k):
        if argv[1] == "is-active":
            return _done("inactive\n" * (len(argv) - 2))
        if argv[1] == "show":
            return _done("\n".join("LoadState=%s\n" % ("not-found" if n == "nosuch" else "loaded") for n in argv[4:]))
        return _done()

    agent.config = {"checks": {"services": [{"name": "nosuch"}, {"name": "stopped"}], "service_confirm_count": 1}}
    monkeypatch.setattr(services.subprocess, "run", run)
    events = {e["target"]: e for e in agent.check_services()}
    assert events["nosuch"]["status"] == "WARNING" and "does not exist" in events["nosuch"]["message"]
    assert events["stopped"]["status"] == "OK"


def test_bad_list_entries_skip_only_themselves(agent, monkeypatch):
    agent.flap_counts = {}
    monkeypatch.setattr(services.subprocess, "run", lambda argv, **k: _done("active\n"))
    agent.config = {"checks": {"services": ["sshd", {"severity": "x"}, {"name": "ssh"}],
                               "mounts": ["/data"], "network": {"http_checks": [{"expect_status": 200}, "http://x"]}}}
    events = agent.check_services()
    assert events[0]["plugin"] == "agent_config_entries" and "1, 2" in events[0]["message"]
    assert events[1]["target"] == "ssh"
    assert agent.check_mounts()[0]["plugin"] == "agent_config_entries"
    assert agent.check_http_health()[0]["plugin"] == "agent_config_entries"
    assert agent.check_mounts() == []


def test_intervals_are_bounded():
    def value(v, key="metrics_push_sec"):
        return interval_setting({"intervals": {key: v}}, key)

    assert [value("x"), value(0), value(30), value(True), value(10 ** 9)] == [60, 5, 30, 60, 3600]
    assert value(-1, "boot_delay_sec") == 0 and interval_setting({}, "boot_delay_sec") == 90


def test_dns_that_does_not_answer_counts_as_failed(agent, monkeypatch):
    import threading
    gate = threading.Event()
    started = []
    monkeypatch.setattr("socket.gethostbyname", lambda n: started.append(n) or gate.wait(5))
    agent.DNS_TIMEOUT = 0.05
    agent.config = {"checks": {"network": {"monitor_dns": True, "dns_test_domain": "example.org"}}}
    assert agent.check_dns_resolution_health()[0]["status"] == "WARNING"
    agent.check_dns_resolution_health()
    assert len(started) == 1                        # the hanging lookup is not started again
    gate.set()


def test_cluster_cpu_is_of_the_time_since_the_last_run(monkeypatch):
    ticks = {"v": 100000}
    clock = {"v": 1000.0}

    def read(pid, what):
        if what == "stat":
            return "1 (x) " + " ".join(["S"] + ["0"] * 10 + [str(ticks["v"]), "0"] + ["0"] * 6 + ["5"])
        return "Uid:\t0\t0\t0\t0\nVmRSS:\t10 kB\n"

    monkeypatch.setattr(cluster_host.procfs, "pids", lambda: [1])
    monkeypatch.setattr(cluster_host.procfs, "restricted", lambda: False)
    monkeypatch.setattr(cluster_host.procfs, "read", read)
    monkeypatch.setattr(cluster_host.time, "monotonic", lambda: clock["v"])
    previous = {}
    assert cluster_host.top_users(25, previous=previous)["users"] == []
    clock["v"] += 300
    ticks["v"] += 150 * os.sysconf("SC_CLK_TCK")
    assert cluster_host.top_users(25, previous=previous)["users"][0]["cpu_pct"] == 50.0


def test_hosts_and_fstab_are_watched():
    from checks.security_files import FileChecks
    for path in ("/etc/hosts", "/etc/fstab", "/etc/shells", "/etc/hosts.allow", "/etc/hosts.deny"):
        assert path in FileChecks.CRITICAL_PATTERNS


def test_new_ipv6_default_gateway_is_a_default_route_change(agent, monkeypatch):
    from checks import netconfig
    six = [""]
    monkeypatch.setattr(netconfig, "_run_cmd",
                        lambda argv: six[0] if argv[1] == "-6" else "default via 192.0.2.1 dev eth0\n")
    agent.config = {"checks": {"netconfig": {"routes": True}}}
    agent.events_shown = {}
    assert agent.check_route_drift() == [] and agent.check_route_drift() == []
    six[0] = "default via fe80::1 dev eth0 proto ra metric 1024 expires 1700sec\n"
    events = agent.check_route_drift()
    assert events[0]["status"] == "CRITICAL" and "fe80::1 dev eth0" in events[0]["message"]
    agent.events_shown = {}
    six[0] = ""
    agent.check_route_drift()
    six[0] = "default via fe80::1 dev eth0 expires 100sec\n"
    assert all(e["status"] == "OK" for e in agent.check_route_drift())


def test_new_upstream_of_resolved_is_seen(agent, tmp_path):
    stub, upstream = tmp_path / "resolv.conf", tmp_path / "upstream.conf"
    stub.write_text("nameserver 127.0.0.53\n")
    upstream.write_text("nameserver 192.0.2.53\n")
    agent.config = {"checks": {"netconfig": {"dns": True, "resolv_path": str(stub)}}}
    agent.RESOLVED_UPSTREAM, agent.events_shown = str(upstream), {}
    assert agent.check_dns_drift() == [] and agent.check_dns_drift() == []
    upstream.write_text("nameserver 198.51.100.66\n")
    events = agent.check_dns_drift()
    assert events[0]["status"] == "CRITICAL" and "198.51.100.66" in events[0]["message"]


def _tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def test_ext4_zfs_and_btrfs_errors(agent, tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "in_container", lambda: False)
    agent.config = {"checks": {"storage": {"monitor_raid": True}}}
    agent.EXT4_SYS, agent.ZFS_KSTAT, agent.BTRFS_SYS = [str(tmp_path / n) for n in ("ext4", "zfs", "btrfs")]
    assert agent.check_pools() == [] and agent.check_filesystem_errors() == []
    _tree(tmp_path, {"ext4/sda1/errors_count": "0\n", "zfs/tank/state": "ONLINE\n",
                     "btrfs/uuid/devinfo/1/error_stats": "write_errs 0\nread_errs 0\n"})
    assert agent.check_pools() == [] and agent.check_filesystem_errors() == []
    _tree(tmp_path, {"ext4/sda1/errors_count": "3\n", "zfs/tank/state": "DEGRADED\n",
                     "btrfs/uuid/devinfo/1/error_stats": "write_errs 2\nread_errs 0\n"})
    assert "sda1: 3" in agent.check_filesystem_errors()[0]["message"]
    assert [e["target"] for e in agent.check_pools()] == ["zfs", "btrfs"]
    _tree(tmp_path, {"zfs/tank/state": "ONLINE\n"})
    assert agent.check_pools()[0]["status"] == "OK"


def test_growing_interface_errors(agent, tmp_path, monkeypatch):
    def counters(errors):
        _tree(tmp_path, {"eth0/device/x": "", "eth0/statistics/rx_errors": str(errors), "veth1/statistics/rx_errors": "999"})

    agent.config = {"checks": {}}
    agent.NET_SYSFS = str(tmp_path)
    counters(5)
    assert agent.check_interface_errors() == []
    assert agent._interface_counters() == {"eth0": {"rx_errors": 5}}
    agent._iface_errors = (agent._iface_errors[0] - 600, agent._iface_errors[1])
    counters(500)
    assert "eth0" in agent.check_interface_errors()[0]["message"]
    agent._iface_errors = (agent._iface_errors[0] - 600, agent._iface_errors[1])
    assert agent.check_interface_errors()[0]["status"] == "OK"


def test_pressure_threshold_is_optional(agent, tmp_path, monkeypatch):
    monkeypatch.setattr("checks.system.in_container", lambda: False)
    _tree(tmp_path, {"memory": "some avg10=1.00 avg60=2.00 avg300=45.50 total=1\nfull avg300=1.00\n"})
    agent.PRESSURE = str(tmp_path)
    assert agent._pressure() == {"memory": 45.5}
    agent.config = {"checks": {}}
    assert agent.check_pressure() == []
    agent.config = {"checks": {"system": {"pressure_warn_percent": {"memory": 40}}}}
    events = agent.check_pressure() + agent.check_pressure()
    assert [e["status"] for e in events] == ["WARNING"]


def test_timer_that_stopped_running(agent, monkeypatch):
    from checks.system import _span_seconds
    assert _span_seconds("1d 2h 3min 4.5s") == 93784.5 and _span_seconds("0") == 0
    blocks = ("LoadState=loaded\nActiveState=active\nLastTriggerUSecMonotonic=1h\n\n"
              "LoadState=not-found\nActiveState=inactive\nLastTriggerUSecMonotonic=0\n\n"
              "LoadState=loaded\nActiveState=active\nLastTriggerUSecMonotonic=4d 1h\n")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _done(blocks))
    monkeypatch.setattr(agent, "_uptime", lambda: 5 * 86400.0)
    agent.config = {"checks": {"system": {"timers": [{"name": "backup", "max_age_hours": 48}, {"name": "nosuch.timer"},
                                                     {"name": "fine"}]}}}
    events = agent.check_timers()
    assert [(e["target"], e["status"]) for e in events] == [("backup.timer", "WARNING"), ("nosuch.timer", "WARNING")]
    assert "backup.timer" in agent._listed_targets()["agent_timer_monitor"][0]


def test_conntrack_has_hysteresis(agent, monkeypatch):
    import builtins
    import io
    count = [76]
    real = builtins.open
    monkeypatch.setattr(os.path, "exists", lambda p: True)
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: io.StringIO(str(count[0] if p.endswith("count") else 100))
                        if "nf_conntrack" in str(p) else real(p, *a, **k))
    agent.config = {"checks": {"network": {"monitor_conntrack": True}}}
    first = agent.check_conntrack_pressure()
    assert first[0]["status"] == "WARNING" and "conntrack_warn_percent" in first[0]["message"]
    count[0] = 73
    assert agent.check_conntrack_pressure() == []
    count[0] = 60
    assert agent.check_conntrack_pressure()[0]["status"] == "OK"


def test_ignored_fan(agent, monkeypatch):
    import builtins
    import io
    real = builtins.open
    monkeypatch.setattr("checks.system.in_container", lambda: False)
    monkeypatch.setattr(os, "listdir", lambda p: ["hwmon0"] if p.endswith("hwmon") else ["fan1_input", "fan2_input"])
    values = {"name": "nct6775", "fan1_input": "0", "fan2_input": "900"}
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: io.StringIO(values[os.path.basename(p)])
                        if str(p).startswith("/sys/class/hwmon") else real(p, *a, **k))
    agent.config = {"checks": {"hardware": {"monitor_fans": True, "ignore_fans": ["nct6775/fan1"]}}}
    assert agent.check_fan_speed()[0]["status"] == "OK"


def test_certificate_of_a_live_port(agent, tmp_path):
    import socket
    import ssl
    import threading
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                    "/CN=host.example.org", "-keyout", str(key), "-out", str(cert)], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def serve():
        connection = server.accept()[0]
        context.wrap_socket(connection, server_side=True).close()

    threading.Thread(target=serve, daemon=True).start()
    port = server.getsockname()[1]
    agent.config = {"checks": {"security": {"ssl_ports": [port]}}}
    events = agent.check_ssl_cert_expiration()
    server.close()
    assert events[0]["target"] == "port:%d" % port and events[0]["status"] == "CRITICAL"
    assert "port:%d" % port in agent._listed_targets()["agent_ssl_cert_monitor"][0]


def test_log_truncation_is_excused_only_by_its_own_rotation(tmp_path, monkeypatch):
    from checks import tamper
    status = tmp_path / "status"
    now = time.strftime("%Y-%m-%d-%H:%M:%S")
    status.write_text('logrotate state -- version 2\n"/var/log/messages" %s\n"/var/log/wtmp" 2020-1-1-0:0:0\n' % now)
    times = tamper._logrotate_times((str(status),))
    assert time.time() - times["/var/log/messages"] < 60 and time.time() - times["/var/log/wtmp"] > 86400
    assert tamper._logrotate_times((str(tmp_path / "none"),)) is None
    log = tmp_path / "log"
    log.write_text("x")
    monkeypatch.setattr(tamper, "_logrotate_times", lambda *a: {str(log): 5.0})
    assert tamper.log_states([str(log), str(tmp_path / "gone")]) == {
        str(log): [log.stat().st_ino, 1, 5.0], str(tmp_path / "gone"): None}


def test_only_a_process_of_root_counts_as_a_package_manager(tmp_path, monkeypatch):
    from checks import procfs
    from checks.selfprotect import SelfProtectChecks
    monkeypatch.setattr(procfs, "restricted", lambda: False)

    def uid(n):
        _tree(tmp_path, {"7/comm": "dnf\n", "7/status": "Name:\tdnf\nUid:\t%d\t%d\t0\t0\n" % (n, n)})
        return SelfProtectChecks._sp_package_manager_running(str(tmp_path))

    assert uid(1000) is False and uid(0) is True


def test_new_program_on_a_standard_port(agent):
    agent.events_shown = {}
    agent._standard_owners = {"443": {"nginx"}}
    assert agent._standard_port_events() == []          # the baseline
    agent._standard_owners = {}
    assert agent._standard_port_events() == []
    agent._standard_owners = {"443": {"nginx", "nc"}}
    events = agent._standard_port_events()
    assert "tcp:443 nc (before: nginx)" in events[0]["message"]
    assert agent._standard_port_events() == []


def test_security_check_is_paused_for_a_short_time_and_told_in_coverage(agent):
    from checks import breaker, coverage
    clock = [0.0]
    brk = breaker.Breaker(clock=lambda: clock[0])
    for _ in range(3):
        brk.record("check_a", 200, False, security=True)
        brk.record("check_b", 200, False)
    assert brk.paused_names() == ["check_a", "check_b"]
    agent.config, agent._breaker = {"checks": {}}, brk
    assert coverage.payload(agent)["failing"] == ["check_a", "check_b"]
    clock[0] = 11 * 60
    assert brk.paused_names() == ["check_b"]


def test_reaction_record_rotates_and_stays_checkable(tmp_path, monkeypatch):
    from checks import audit_log
    log = str(tmp_path / "reactions.log")
    monkeypatch.setattr(audit_log, "MAX_SIZE", 400)
    for i in range(20):
        assert audit_log.append({"kind": "x", "n": i}, log)
        ok, lines, why = audit_log.verify(log)
        assert ok, why
    assert os.path.exists(log + ".1") and os.path.getsize(log) <= 800
    with open(log + ".1") as f:
        kept = f.readlines()
    os.unlink(log + ".1")
    assert audit_log.verify(log)[0] is False            # the rotated part was removed
    with open(log + ".1", "w") as f:
        f.writelines(kept[:-1])
    assert audit_log.verify(log)[0] is False            # its end was cut


def test_web_directive_files_are_watched_without_a_burst_at_the_upgrade(agent, tmp_path, monkeypatch):
    from checks import security_webroots as web
    (tmp_path / "a.php").write_text("<?php echo 1; ?>")
    (tmp_path / ".htaccess").write_text("x")
    st = os.lstat(str(tmp_path / "a.php"))
    agent.config = {"checks": {"security": {"monitor_web_roots": True, "web_roots": [str(tmp_path)]}}}
    agent._wr_known = {str(tmp_path / "a.php"): (st.st_mtime_ns, st.st_size)}      # a baseline of an older agent
    assert [e["status"] for e in agent.check_web_roots()] == ["OK"]
    (tmp_path / ".user.ini").write_text("auto_prepend_file=x")
    assert ".user.ini" in agent.check_web_roots()[-1]["message"]

    reads = []
    real = web._read_script
    monkeypatch.setattr(web, "_read_script", lambda p: reads.append(p) or real(p))
    kept = {p: (tuple(list(v[0])), v[1]) for p, v in agent._wr_verdicts.items()}
    agent._wr_verdicts = kept                                                       # as restored from the state
    agent.check_web_roots()
    assert reads == []
    st = os.lstat(str(tmp_path / "a.php"))
    (tmp_path / "a.php").write_text("<?php echo 2; ?>")
    os.utime(str(tmp_path / "a.php"), ns=(st.st_atime_ns, st.st_mtime_ns))          # time and size as before
    agent.check_web_roots()
    assert reads == [str(tmp_path / "a.php")]


def test_temp_program_with_a_connection_is_one_finding(agent, monkeypatch):
    from checks import procfs, security_suspicious as sus
    monkeypatch.setattr(procfs, "pids", lambda: ["7"])
    monkeypatch.setattr(procfs, "read", lambda pid, name: "x\n" if name == "comm" else "/tmp/x\0")
    monkeypatch.setattr(os, "readlink", lambda p: "/tmp/x")
    monkeypatch.setattr(sus, "listening_sockets", lambda: {(None, 22)})
    rows = ('Recv-Q Send-Q Local Peer Process\n0 0 192.0.2.1:50000 203.0.113.9:4444 users:(("x",pid=7,fd=3))\n'
            '0 0 192.0.2.1:22 203.0.113.8:1234 users:(("x",pid=7,fd=4))\n')
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _done(rows))
    agent.config = {"checks": {"security": {}}}
    found = agent._scan_suspicious_processes()
    assert len(found) == 1 and found[0].endswith("opened to 203.0.113.9:4444")


def test_kernel_settings_that_give_root(agent, tmp_path, monkeypatch):
    monkeypatch.setattr("checks.security_hardening.in_container", lambda: False)
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}}
    agent.KERNEL_SYS = str(tmp_path)
    good = {"core_pattern": "|/usr/lib/systemd/systemd-coredump %P\n", "modprobe": "/sbin/modprobe\n",
            "unprivileged_bpf_disabled": "2\n"}
    _tree(tmp_path, good)
    assert agent.check_kernel_settings() == []
    _tree(tmp_path, {"core_pattern": "|/tmp/x %P\n", "modprobe": "/dev/shm/m\n", "unprivileged_bpf_disabled": "0\n"})
    message = agent.check_kernel_settings()[0]["message"]
    assert "/tmp/x" in message and "/dev/shm/m" in message and "BPF" in message
    _tree(tmp_path, good)
    assert agent.check_kernel_settings()[0]["status"] == "OK"


def test_redirected_agent_is_told_with_fingerprints(agent, tmp_path, monkeypatch):
    from checks import approvals
    monkeypatch.setattr(approvals, "APPROVAL_KEY", str(tmp_path / "approval.pub"))
    config = tmp_path / "agent.yaml"
    agent.config = {"agent_core": {"state_file": str(tmp_path / "state.json")}}
    config.write_text("sentinel_api: {url: https://one.example.org, token: t}\n")
    assert agent._sp_endpoints(str(config)) == []
    config.write_text("sentinel_api: {url: https://two.example.org, token: t}\n")
    event = agent._sp_endpoints(str(config))[0]
    assert event["status"] == "CRITICAL" and "server address" in event["message"]
    assert "example.org" not in event["message"]


def test_check_config_looks_at_ranges():
    import config_check
    found = config_check.problems({"intervals": {"metrics_push_sec": 0},
                                   "checks": {"memory": {"warn_percent": 96, "crit_percent": 95},
                                              "storage": {"warn_percent": 120}}})
    assert any("metrics_push_sec is 0" in p for p in found)
    assert any("warn_percent (96) should be below" in p for p in found)
    assert any("storage.warn_percent is 120" in p for p in found)
    assert config_check.problems({"checks": {"memory": {"warn_percent": 80, "crit_percent": 95}}}) == []


def test_doctor_says_what_a_container_does_not_check(monkeypatch):
    import doctor
    monkeypatch.setattr("checks.decoy.in_container", lambda: True)
    assert "kernel taint" in doctor._virtualization()[0][2]
    monkeypatch.setattr("checks.decoy.in_container", lambda: False)
    assert "virtual machine (kvm)" in doctor._virtualization(run=lambda *a, **k: _done("kvm\n"))[0][2]


def test_issues_come_with_advice_and_the_setting():
    from sentinel_agent import advice_lines
    lines = advice_lines({"plugin": "agent_memory_monitor", "target": "ram"})
    assert lines[0].startswith("What to do:") and lines[1] == "Setting: checks.memory.enabled"
    assert advice_lines({"plugin": "x", "target": "y"}) == []


def test_unchanged_facts_are_not_told_again_when_numbers_move(agent, monkeypatch, tmp_path):
    """Two rounds with another time, charge, age and value within the same level: nothing new."""
    monkeypatch.setattr("checks.system.in_container", lambda: False)
    ups, temp = ["ups.status: OL CHRG\nbattery.charge: 50\n"], [80.0]
    timer = "LoadState=loaded\nActiveState=active\nLastTriggerUSecMonotonic=1h\n"
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **k: _done(ups[0] if argv[0] == "upsc" else timer))
    monkeypatch.setattr(agent, "_get_cpu_temperature", lambda: temp[0])
    uptime = [10 * 86400.0]
    monkeypatch.setattr(agent, "_uptime", lambda: uptime[0])
    _tree(tmp_path, {"memory": "some avg300=50.00 total=1\n"})
    agent.PRESSURE = str(tmp_path)
    agent.config = {"checks": {"hardware": {"nut_ups": "ups@localhost"}, "temperature": {"enabled": True},
                               "system": {"pressure_warn_percent": {"memory": 40}, "timers": [{"name": "backup"}]}}}

    def round_():
        agent._timers_at = None
        return [e["plugin"] for f in (agent.check_ups_nut, agent.check_temperature, agent.check_pressure,
                                      agent.check_timers) for e in f()]

    round_()
    assert "agent_temperature_monitor" in round_()          # raised after two readings
    ups[0], temp[0], uptime[0] = "ups.status: OL DISCHRG\nbattery.charge: 90\n", 82.5, 20 * 86400.0
    _tree(tmp_path, {"memory": "some avg300=77.00 total=9\n"})
    assert round_() == []


def test_parsers_of_2027_01_004_take_anything():
    from checks.system import _span_seconds
    from checks.tamper import _logrotate_times
    import random
    rnd = random.Random(4)
    parts = ['"', "/var/log/x", " ", "2026-1-1-0:0:0", "99999-99-99-99:99:99", "h", "min", "ms", "1", ".", "..", "\n",
             "=", "port:", "-", "\x00", "ě"]
    for _ in range(3000):
        text = "".join(rnd.choice(parts) for _ in range(rnd.randint(0, 40)))
        try:
            assert _span_seconds(text) >= 0
        except ValueError:
            raise AssertionError("span %r" % text)
        security_metrics._from_security_source(text)
    assert _logrotate_times(("/dev/null",)) is None


def test_processes_started_by_frequent_checks_stay_within_budget(agent, monkeypatch, tmp_path):
    """The permanent demand for a small load: what runs every cycle asks its questions in one call each."""
    started = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: started.append(argv[0]) or _done("active\n" * 20))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    agent.flap_counts = {}
    agent.config = {"agent_core": {"state_file": str(tmp_path / "state.json")},
                    "checks": {"services": [{"name": "s%d" % i} for i in range(20)],
                               "security": {"monitor_suspicious": True},
                               "storage": {"monitor_raid": True}, "netconfig": {"dns": True},
                               "agent_protect": {"log_files": [str(tmp_path / "x")]}}}
    for check in (agent.check_services, agent.check_log_integrity, agent.check_pools, agent.check_filesystem_errors,
                  agent.check_kernel_settings, agent.check_interface_errors, agent.check_pressure, agent.check_timers,
                  agent.check_dns_drift):
        check()
    assert len(started) <= 3, started        # is-active for all services, show for all logging services
