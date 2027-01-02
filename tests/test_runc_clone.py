"""runc copies itself into memory before it enters a container (CVE-2019-5736). The name proves nothing, only the
content does."""
import os

import pytest

import root_helper
from checks import procfs, security_suspicious

LINK = "/memfd:runc_cloned:/proc/self/exe (deleted)"
BINARY = b"ELF runc " + b"x" * (6 << 20)                  # a real one is larger than lxc-attach


@pytest.fixture
def runc(tmp_path, monkeypatch):
    installed, running = tmp_path / "runc", tmp_path / "exe"
    installed.write_bytes(BINARY)
    installed.chmod(0o755)
    monkeypatch.setitem(root_helper._IN_MEMORY, "/memfd:runc_cloned:/proc/self/exe",
                        (str(tmp_path / "not-here"), str(installed)))
    monkeypatch.setattr(root_helper, "_verdicts", {})
    monkeypatch.setattr(root_helper, "_compared", [])
    monkeypatch.setattr(root_helper.os, "readlink", lambda p: LINK)
    real = os.fstat

    def owned_by_root(fd):
        st = real(fd)
        fields = list(st)
        fields[4] = 0
        return os.stat_result(fields, {"st_mtime_ns": st.st_mtime_ns, "st_ctime_ns": st.st_ctime_ns})
    monkeypatch.setattr(root_helper.os, "fstat", owned_by_root)
    return installed, running


def test_the_clone_of_the_installed_runtime_is_the_installed_one(runc):
    installed, running = runc
    running.write_bytes(BINARY)
    assert root_helper._program_of(str(running)) == str(installed)


@pytest.mark.parametrize("content", [BINARY[:-1] + b"y", BINARY + b"y", b"ELF miner"])
def test_another_program_under_that_name_is_reported(runc, content):
    runc[1].write_bytes(content)
    assert root_helper._program_of(str(runc[1])) == LINK


def test_one_clone_is_compared_once(runc, monkeypatch):
    runc[1].write_bytes(BINARY)
    compared = []
    real = root_helper._same_content
    monkeypatch.setattr(root_helper, "_same_content", lambda a, b: compared.append(1) or real(a, b))
    for _ in range(5):
        assert root_helper._program_of(str(runc[1])) == str(runc[0])
    assert len(compared) == 1


def test_a_flood_of_fakes_does_not_make_the_helper_read_without_end(runc, tmp_path, monkeypatch):
    compared = []
    monkeypatch.setattr(root_helper, "_same_content", lambda a, b: compared.append(1) and False)
    for number in range(root_helper._COMPARISONS_A_MINUTE + 10):
        fake = tmp_path / ("fake%d" % number)
        fake.write_bytes(BINARY[:-1] + b"y")
        assert root_helper._program_of(str(fake)) == LINK            # not verified: still reported
    assert len(compared) == root_helper._COMPARISONS_A_MINUTE


@pytest.mark.parametrize("program, found", [("/usr/sbin/runc", 0), (LINK, 1)])
def test_the_scan_of_processes(agent, monkeypatch, program, found):
    monkeypatch.setattr(procfs, "pids", lambda: ["7"])
    monkeypatch.setattr(procfs, "read", lambda pid, name: "sh\n" if name == "comm" else "/proc/self/exe\0init\0")
    monkeypatch.setattr(os, "readlink", lambda p: LINK)
    monkeypatch.setattr(root_helper, "_program_of", lambda p: program)
    monkeypatch.setattr(security_suspicious.SuspiciousChecks, "_outbound_peers", staticmethod(lambda pids: {}))
    agent.config = {"checks": {"security": {}}}
    findings = agent._scan_suspicious_processes()
    assert len(findings) == found
    assert not found or "memfd" in findings[0]
