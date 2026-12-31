"""What the server needs to tell a deployment and a shared kernel apart from something unexpected."""
import io
import os
import time
from unittest import mock

import pytest

import sentinel_agent
from checks import filediff, security_files


def test_repeated_logins_of_one_key_do_not_push_another_one_out():
    rows = ["1766570000.1 h sshd[1]: Accepted publickey for root from 192.0.2.66 port 5 ssh2: ED25519 SHA256:other"]
    rows += ["17665700%02d.1 h sshd[1]: Accepted publickey for root from 192.0.2.5 port 5 ssh2: ED25519 SHA256:deploy" % i
             for i in range(1, 30)]
    with mock.patch("checks.filediff._journal", side_effect=[rows, []]):
        logins, _modules = filediff.around(1766570000)
    assert [z["from"] for z in logins] == ["192.0.2.66", "192.0.2.5"]


@pytest.mark.parametrize("inside", [True, False])
def test_a_new_module_says_whose_kernel_it_is(inside, monkeypatch):
    monkeypatch.setattr(security_files, "local_mounts", lambda: [])
    monkeypatch.setattr("checks.security_suspicious.in_container", lambda: inside)
    real = open

    def report(names):
        agent = object.__new__(sentinel_agent.SentinelAgent)
        agent.config = {"checks": {"security": {"monitor_suspicious": True}}, "intervals": {"load_shed_ratio": 0}}
        agent.last_reported_states, agent.events_shown = {}, {}
        agent._check_file_integrity = agent._scan_suspicious_processes = lambda: []
        agent._journal_delta = lambda *_a: None
        agent._suid_in_temp = lambda: ([], True)
        agent._scan_suid_files = set
        agent.suid_baseline, agent.suid_baseline_initialized, agent.suid_cycle_counter = set(), True, 0
        agent.module_baseline, agent.module_baseline_initialized = {"ext4"}, True

        def modules(path, *a, **k):
            return io.StringIO("".join(n + " 1\n" for n in names)) if path == "/proc/modules" else real(path, *a, **k)
        with mock.patch("builtins.open", modules):
            return [e for e in agent.check_suspicious_activity() if e["target"] == "kernel_modules"][0]["params"]
    one = report(["ext4", "nft_x"])
    assert one["container"] is inside
    assert one["kernel"] == report(["nft_x", "ext4"])["kernel"] != report(["ext4", "nft_x", "loop"])["kernel"]


def test_a_time_set_back_does_not_hide_the_change(tmp_path):
    f = tmp_path / "unit"
    f.write_text("x")
    os.utime(str(f), (1000000000, 1000000000))
    with mock.patch("checks.filediff._who", return_value=[]):
        assert filediff.epoch_of(filediff.who_and_when(str(f))[0]) > 1700000000


def test_who_that_fails_is_not_nobody():
    with mock.patch("checks.filediff.subprocess.run", return_value=mock.Mock(returncode=1, stdout="")):
        assert filediff._who() is None
    with mock.patch("checks.filediff.subprocess.run", side_effect=OSError):
        assert filediff._who() is None


def test_a_change_says_when_the_file_was_checked_before(tmp_path):
    agent = object.__new__(sentinel_agent.SentinelAgent)
    path = str(tmp_path / "gone")
    agent.file_snapshots = {path: None}
    with mock.patch("checks.filediff.around", return_value=([], [])), mock.patch("checks.filediff._who", return_value=[]):
        assert "checked_before" not in agent._describe_changes([path], {})[0]          # just started
        agent._files_before = time.monotonic() - 60
        assert 60 <= agent._describe_changes([path], {})[0]["checked_before"] <= 62


@pytest.mark.parametrize("same", [True, False])
def test_the_escalation_scan_knows_lxc_attach_too(same, monkeypatch):
    from checks import escalation
    found = {}
    monkeypatch.setattr(escalation.os, "listdir", lambda p: ["77"])
    monkeypatch.setattr(escalation.os, "readlink", lambda p: "/memfd:lxc-attach (deleted)")
    monkeypatch.setattr(escalation, "_proc_ids", lambda base: (0, 0, 1000))
    monkeypatch.setattr(escalation, "regular_account", lambda uid, cfg: "alice" if uid == 1000 else None)
    monkeypatch.setattr(escalation, "_read", lambda p: "lxc-attach")
    monkeypatch.setattr("root_helper._program_of", lambda p: "/usr/bin/lxc-attach" if same else "/memfd:lxc-attach (deleted)")
    escalation._scan_processes({}, {"escalation:exploit"}, found)
    assert bool(found) is not same


def test_a_file_prepared_long_ago_does_not_say_when_it_came(tmp_path):
    f = tmp_path / "unit"
    f.write_text("x")
    agent = object.__new__(sentinel_agent.SentinelAgent)
    agent.file_snapshots, agent._files_before = {}, time.monotonic() - 60
    with mock.patch("checks.filediff.around", return_value=([], [])), mock.patch("checks.filediff.managed_by", return_value=None):
        assert "checked_before" in agent._describe_changes([str(f)])[0]
        with mock.patch("checks.filediff.last_change", return_value=time.time() - 3600):
            assert "checked_before" not in agent._describe_changes([str(f)])[0]


def test_a_round_that_could_not_read_the_files_is_no_check():
    agent = object.__new__(sentinel_agent.SentinelAgent)
    agent._files_now = 5.0
    with mock.patch.object(type(agent), "_critical_hashes", side_effect=RuntimeError), pytest.raises(RuntimeError):
        agent._check_file_integrity()
    assert agent._files_now == 5.0
