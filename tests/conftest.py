"""Shared pytest fixtures for Sentinel Agent unit tests.

Tests target the pure parsing/decoding logic. The agent is built via __new__ to
skip __init__ (which requires /etc/sentinel/agent_config.yaml), and only the
minimal state each tested method touches is populated.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel_agent import SentinelAgent  # noqa: E402
from checks.decoy import DecoyChecks  # noqa: E402

# Tests run as root on developer machines: the decoy check must never write its file into the real /root.
DecoyChecks.DECOY_PATH = os.path.join(tempfile.mkdtemp(prefix="decoy-test-"), "recovery-api.conf")

# ... nor into the real state directories: what a test leaves without a state_file of its own goes to a temporary one.
import root_helper  # noqa: E402
from checks import audit_log, dnf_cache, low_priority, response  # noqa: E402
from checks.selfprotect import SelfProtectChecks  # noqa: E402
from checks.security_auth import AuthChecks  # noqa: E402

REAL_JOURNAL_STREAM = AuthChecks._journal_stream
REAL_LOW_PRIORITY = dnf_cache.low_priority


def _journal_through_run(args, status):
    """Tests describe journalctl by faking subprocess.run; the streamed read is answered from there too
    (test_audit_2026_12_24.py tests the real one)."""
    status.update(any=False, ok=False)
    try:
        p = subprocess.run(["journalctl", "-q", "--no-pager"] + args, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30)
    except Exception:
        return
    status.update(any=bool(p.stdout.strip()), ok=p.returncode == 0)
    for line in p.stdout.splitlines():
        yield line

_STATE = tempfile.mkdtemp(prefix="agent-test-state-")
_sp_dir = SelfProtectChecks._sp_dir
SelfProtectChecks._sp_dir = lambda self: (
    _sp_dir(self) if self.config.get("agent_core", {}).get("state_file") else _STATE)


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch):
    monkeypatch.setattr(audit_log, "_DIR", _STATE)
    monkeypatch.setattr(response, "UNDO_DIR_DEFAULT", _STATE)
    monkeypatch.setattr(root_helper, "OWN_DIR", _STATE)
    # a test host with the agent installed must not answer for the faked dnf
    monkeypatch.setattr(root_helper, "UPDATES_SOCKET", os.path.join(_STATE, "no-updates.sock"))
    # tests tell dnf by the first word of the command (test_dnf_check.py tests the real prefix)
    monkeypatch.setattr(dnf_cache, "low_priority", lambda: [])
    monkeypatch.setattr(AuthChecks, "_journal_stream", staticmethod(_journal_through_run))


@pytest.fixture
def as_root(monkeypatch):
    """The code takes its root path (no delegation to the root helper). For tests whose files and commands are all
    temporary or faked, so no real privilege is needed."""
    monkeypatch.setattr(os, "geteuid", lambda: 0)


MONOREPO_BUILD_SH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                                 "packaging", "build.sh")
needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen is not installed")


@pytest.fixture
def agent():
    a = SentinelAgent.__new__(SentinelAgent)
    a.config = {"checks": {"security": {}, "storage": {}, "kernel": {}}}
    a.last_reported_states = {}
    a.pending_events = []
    a.pending_metrics = {}
    a.pending_ai_sessions = None
    a.max_pending_events = 500
    return a


# A real setuid file in a temporary directory is a critical finding on the machine that runs the tests, so none may ever
# exist. Tests of the scanners use harmless bits in their place: sticky for setuid, writable by others for setgid.
SUID, SGID = 0o1000, 0o0002
_chmod = os.chmod


def _guarded_chmod(path, mode, **kwargs):
    if mode & 0o6000 and not os.path.isdir(path):
        raise AssertionError("a test makes a real setuid file: %s (use the fixture setuid_stand_in)" % path)
    return _chmod(path, mode, **kwargs)


os.chmod = _guarded_chmod


@pytest.fixture
def setuid_stand_in(monkeypatch):
    from checks import netsuid, security_files
    monkeypatch.setattr(stat, "S_ISUID", SUID)
    monkeypatch.setattr(stat, "S_ISGID", SGID)
    swap = {"-4000": "-%o" % SUID, "-2000": "-%o" % SGID}
    monkeypatch.setattr(security_files, "low_priority", lambda argv: low_priority([swap.get(a, a) for a in argv]))
    ours = "import stat; stat.S_ISUID, stat.S_ISGID = %d, %d; " % (SUID, SGID)
    monkeypatch.setattr(netsuid, "low_priority", lambda argv: low_priority(
        [ours + a if a.startswith("import sys; ") else a for a in argv]))



@pytest.fixture(autouse=True)
def _on_a_machine(monkeypatch):
    """The tests describe a machine with its own sensors, whatever they run in (CI, WSL: a container)."""
    for module in ("system", "kernel", "security_kernel", "hwmetrics"):
        monkeypatch.setattr("checks.%s.in_container" % module, lambda: False)
