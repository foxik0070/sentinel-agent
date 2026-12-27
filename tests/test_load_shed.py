"""Heavy checks must not load a busy host: they run at low priority and wait while the machine is busy."""
from unittest import mock

from checks import defer_heavy, host_busy, low_priority


def _which(found):
    return lambda name: "/usr/bin/" + name if name in found else None


def test_low_priority_prefixes_nice_and_ionice():
    with mock.patch("checks.shutil.which", side_effect=_which({"nice", "ionice", "find"})):
        assert low_priority(["find", "/"]) == ["nice", "-n", "19", "ionice", "-c3", "find", "/"]


def test_low_priority_without_ionice():
    with mock.patch("checks.shutil.which", side_effect=_which({"nice", "find"})):
        assert low_priority(["find", "/"]) == ["nice", "-n", "19", "find", "/"]


def test_low_priority_keeps_a_missing_command_missing():
    # the caller relies on FileNotFoundError for "debsums is not installed"; a prefix must not hide it
    with mock.patch("checks.shutil.which", side_effect=_which({"nice", "ionice"})):
        assert low_priority(["debsums", "-c"]) == ["debsums", "-c"]


def test_host_busy_compares_load_per_core():
    with mock.patch("checks.os.cpu_count", return_value=4):
        with mock.patch("checks.os.getloadavg", return_value=(3.6, 1.0, 1.0)):
            assert host_busy({}) is True            # 0.9 per core > default 0.8
        with mock.patch("checks.os.getloadavg", return_value=(2.0, 1.0, 1.0)):
            assert host_busy({}) is False
        with mock.patch("checks.os.getloadavg", return_value=(8.0, 1.0, 1.0)):
            assert host_busy({"intervals": {"load_shed_ratio": 0}}) is False   # 0 = switched off
            assert host_busy({"intervals": {"load_shed_ratio": 3}}) is False


def test_defer_waits_while_busy_then_runs_after_the_limit(agent):
    agent.config = {"intervals": {"load_shed_max_defer": 3}}
    with mock.patch("checks.host_busy", return_value=True):
        assert [defer_heavy(agent, "x") for _ in range(5)] == [True, True, True, False, True]


def test_defer_does_not_wait_on_an_idle_host(agent):
    with mock.patch("checks.host_busy", return_value=False):
        assert defer_heavy(agent, "x") is False


def test_package_check_waits_and_keeps_its_turn(agent):
    agent.config = {"checks": {"security": {"pkg_integrity": True, "pkg_integrity_cadence_cycles": 5}}}
    agent.os_family = "debian"
    agent.pkg_integrity_counter = 0
    with mock.patch("checks.security_pkgs.defer_heavy", return_value=True), \
         mock.patch("checks.security_pkgs.subprocess.run") as run:
        assert agent.check_package_integrity() == []
    run.assert_not_called()
    assert agent.pkg_integrity_counter == 0         # it is its turn again on the next cycle


def _suspicious_agent(agent):
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}}
    agent.suid_cycle_counter = 0
    agent.suid_baseline = set()
    agent.suid_baseline_initialized = False
    agent.critical_files_initialized = True
    agent.critical_file_hashes = {}
    agent._critical_hashes = mock.Mock(return_value=({}, []))
    agent._critical_changed = mock.Mock(return_value=[])
    agent._fill_snapshots = mock.Mock()
    agent._scan_suspicious_processes = mock.Mock(return_value=[])
    agent._journal_delta = mock.Mock(return_value=None)
    agent.persistence_files_initialized = True
    agent.persistence_file_hashes = {}
    agent._collect_persistence_files = mock.Mock(return_value=[])
    agent._added_root_keys = mock.Mock(return_value=[])
    agent.check_user_ssh_keys = mock.Mock(return_value=[])
    agent.hostname = "host"
    agent._scan_suid_files = mock.Mock(return_value=set())
    return agent


def test_suid_scan_waits_and_keeps_its_turn(agent):
    _suspicious_agent(agent)
    with mock.patch("checks.security_suspicious.defer_heavy", return_value=True):
        agent.check_suspicious_activity()
    agent._scan_suid_files.assert_not_called()
    assert agent.suid_cycle_counter == 0            # the scan is due again on the next cycle


def test_suid_scan_runs_when_not_busy(agent):
    _suspicious_agent(agent)
    with mock.patch("checks.security_suspicious.defer_heavy", return_value=False):
        agent.check_suspicious_activity()
    agent._scan_suid_files.assert_called_once()
    assert agent.suid_cycle_counter == 1
