"""Names, command lines and comments that a local user chooses must neither hide anything nor stop a check; and an
account that cannot see other processes (hidepid=) still gets them. Hermetic: no root, no helper, no real /proc."""
import ast
import base64
import glob
import io
import json
import os
import subprocess
import sys
import time

import pytest

import checks
import privileged_shim as shim
import root_helper as h
import sentinel_agent
from checks import filediff, procfs, security_files

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BAD = b"\xff\xfe"


@pytest.fixture(autouse=True)
def _fresh():
    procfs.reset()
    yield
    procfs.reset()


# H1
@pytest.mark.parametrize("unit", ["ssh-", "sk-", "ecdsa-", "ssh-a "])
def test_a_long_key_like_comment_is_handled_quickly(unit):
    line = unit * (260000 // len(unit))
    start = time.monotonic()
    shown = filediff.diff({"k": "lines", "v": []}, {"k": "lines", "v": [line]})["added"][0]
    assert time.monotonic() - start < 2
    assert len(shown) < 2100


def test_keys_are_still_replaced_by_fingerprints():
    blob = base64.b64encode(b"\0\0\0\x0bssh-ed25519" + b"k" * 40).decode()
    for line in ("ssh-ed25519 %s bob", 'command="x" ssh-rsa %s bob', "from=a,sk-ssh-ed25519@openssh.com %s"):
        out = filediff.no_key_blobs(line % blob)
        assert blob not in out and "SHA256:" in out, line


# H2 / H3
def test_every_command_output_is_decoded_leniently():
    strict = []
    for path in glob.glob(os.path.join(ROOT, "checks", "*.py")) + [os.path.join(ROOT, "root_helper.py"),
                                                                  os.path.join(ROOT, "sentinel_agent.py")]:
        with io.open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                names = {k.arg for k in node.keywords}
                if "universal_newlines" in names and "errors" not in names:
                    strict.append("%s:%d" % (os.path.basename(path), node.lineno))
    assert strict == []


def test_the_helper_reads_output_with_bytes_that_are_not_utf8(monkeypatch):
    real = subprocess.run

    def run(argv, **kwargs):
        return real([sys.executable, "-c", "import os; os.write(1, b'/tmp/\\xff\\n')"], **kwargs)
    monkeypatch.setattr(h.subprocess, "run", run)
    assert h.listening() == "/tmp/\\xff\n"
    assert h.command({"argv": ["ss", "-tulpn"]})["out"] == "/tmp/\\xff\n"
    popen = subprocess.Popen
    monkeypatch.setattr(security_files.subprocess, "Popen", lambda argv, **kw: popen(
        [sys.executable, "-c", "import os; os.write(1, b'0 1.0 4755 /srv/\\xff\\0')"], **kw))
    assert security_files.find_suid(["/"], 10)["files"] == [[0, 1, "/srv/\\xff"]]


@pytest.mark.parametrize("name", [b"comm", b"cmdline"])
def test_a_process_file_with_bytes_that_are_not_utf8_is_read(tmp_path, name):
    (tmp_path / "7").mkdir()
    (tmp_path / "7" / name.decode()).write_bytes(b"miner" + BAD)
    assert procfs.read("7", name.decode(), str(tmp_path)) == "miner\\xff\\xfe"


def test_names_that_are_not_utf8_do_not_reach_the_server():
    value = {"events": [{"message": "/tmp/\udcff", "n": (1, None)}]}
    out = sentinel_agent._utf8(value)
    json.dumps(out, ensure_ascii=False).encode("utf-8")
    assert out["events"][0]["message"] == "/tmp/\\udcff"


# hidepid
ENTRY = {"exe": "/tmp/x", "cwd": "/tmp", "fd": {"3": "socket:[1]"}, "model": None, "loginuid": 1000, "ssh_src": "",
         "uid": 4321, "comm": "miner\n", "cmdline": "./miner\0-o\0pool\0", "stat": "77 (x) S 1", "status": "Uid:\t4321\n"}


def _restricted(monkeypatch, answer):
    asked = []
    monkeypatch.setattr(procfs.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(procfs, "restricted", lambda: True)
    monkeypatch.setattr(checks, "privileged", lambda op, args=None, timeout=30: asked.append(op) or answer)
    return asked


def test_hidden_processes_come_from_the_helper_once_a_cycle(monkeypatch):
    asked = _restricted(monkeypatch, {"1": dict(ENTRY), "4999999": dict(ENTRY)})
    assert "4999999" in procfs.pids()
    assert procfs.read("4999999", "comm") == "miner\n"
    assert procfs.uid("4999999") == 4321
    monkeypatch.setattr(shim, "_readlink", lambda p: (_ for _ in ()).throw(FileNotFoundError(p)))
    assert shim.readlink("/proc/4999999/exe") == "/tmp/x"
    assert asked == ["process_table"]


def test_a_hidden_reverse_shell_or_miner_is_found(monkeypatch):
    from checks.security_suspicious import SuspiciousChecks
    _restricted(monkeypatch, {"1": dict(ENTRY), "4999999": dict(ENTRY, exe="/usr/bin/miner", comm="xmrig\n")})
    monkeypatch.setattr(os, "readlink", shim.readlink)
    monkeypatch.setattr(shim, "_readlink", lambda p: (_ for _ in ()).throw(FileNotFoundError(p)))
    scan = SuspiciousChecks()
    scan.config = {}
    assert any("cryptominer" in f and "4999999" in f for f in scan._scan_suspicious_processes())


@pytest.mark.parametrize("answer", [None, {}, {"55": dict(ENTRY)}])
def test_no_view_of_other_processes_is_a_finding(monkeypatch, agent, answer):
    _restricted(monkeypatch, answer)
    agent.should_report = lambda key, msg: True
    events = []
    for _ in range(3):
        procfs.reset()
        events = agent.check_process_visibility()
    assert [(e["plugin"], e["target"], e["status"]) for e in events] == [("agent_root_helper", "processes", "WARNING")]


def test_ps_goes_to_the_helper_only_when_proc_is_restricted(monkeypatch):
    monkeypatch.setattr(h, "ask", lambda *a, **k: {"rc": 0, "out": "S\n"})
    monkeypatch.setattr(shim, "_run", lambda *a, **k: "local")
    monkeypatch.setattr(procfs, "restricted", lambda: False)
    assert shim.run(["ps", "-eo", "state"], universal_newlines=True) == "local"
    monkeypatch.setattr(procfs, "restricted", lambda: True)
    assert shim.run(["ps", "-eo", "state"], universal_newlines=True).returncode == 0
    assert not h.command_allowed(["ps", "-eo", "environ"])


# H4
def _fake_proc(monkeypatch, count, path, cmdline):
    real_listdir = os.listdir
    pids = [str(n) for n in range(100, 100 + count)]
    fds = [str(n) for n in range(20)]
    monkeypatch.setattr(h.os, "listdir", lambda p: pids if p == "/proc" else fds if p.endswith("/fd") else real_listdir(p))
    monkeypatch.setattr(h.os, "readlink", lambda p: path)
    monkeypatch.setattr(h, "_loginuid", lambda pid: 1000)
    monkeypatch.setattr(h, "_ssh_source", lambda pid: "192.0.2.1")
    monkeypatch.setattr(h, "_proc_identity", lambda pid: {"uid": 1000, "comm": "x" * 15, "stat": "1 (x) S", "status": ""})
    monkeypatch.setattr(h, "_proc_text", lambda pid, name, limit=0: cmdline[:limit])
    from checks.ai import AIChecks
    monkeypatch.setattr(AIChecks, "_proc_model", lambda self, pid: "OPENAI_BASE_URL=" + path)


@pytest.mark.parametrize("full", [False, True])
def test_the_process_answer_stays_below_the_limit(monkeypatch, full):
    _fake_proc(monkeypatch, 5000, "/tmp/" + "\u017e" * 400 + " (deleted)", "\0" * 4096)
    out = h.processes(full)
    assert len(json.dumps({"ok": True, "data": out, "pid": 1})) < h.MAX_ANSWER
    assert out.pop("_meta")["trimmed"] > 0                  # what did not fit is counted
    assert len(out) == 5000 and all(e["exe"].endswith(" (deleted)") for e in out.values())


def test_processes_beyond_the_limit_are_counted(monkeypatch):
    _fake_proc(monkeypatch, 5200, "/usr/bin/x", "x\0")
    out = h.processes(True)
    assert out["_meta"] == {"omitted": 200}
    assert out["100"]["cmdline"] == "x\0" and out["100"]["fd"]


# the byte budget: what is cut is counted, and one user with thousands of processes does not starve the others
def _two_users(monkeypatch, path, cmdline):
    _fake_proc(monkeypatch, 3003, path, cmdline)
    monkeypatch.setattr(h, "_owner", lambda pid: 2000 if int(pid) >= 3100 else 1000)


def test_one_user_does_not_starve_the_details_of_others(monkeypatch):
    _two_users(monkeypatch, "/tmp/" + "x" * 190, "y" * 4096)
    out = h.processes(True)
    for pid in ("3100", "3101", "3102"):
        assert len(out[pid]["cmdline"]) == 4096 and len(out[pid]["fd"]) == 20 and out[pid]["cwd"]
    assert out["_meta"]["trimmed"] > 2000 and "omitted" not in out["_meta"]


def test_one_user_does_not_push_others_over_the_process_limit(monkeypatch):
    _fake_proc(monkeypatch, 5200, "/usr/bin/x", "x\0")
    monkeypatch.setattr(h, "_owner", lambda pid: 2000 if int(pid) >= 5297 else 1000)
    out = h.processes(True)
    assert "5299" in out and out["_meta"]["omitted"] == 200


def test_nothing_cut_is_not_reported(monkeypatch):
    _fake_proc(monkeypatch, 10, "/usr/bin/x", "x\0")
    assert "_meta" not in h.processes(True)


def test_cut_details_are_a_finding_without_flapping(monkeypatch, agent):
    agent.last_reported_states = {}
    cut = {"1": dict(ENTRY), "_meta": {"trimmed": 5}}
    whole = {"1": dict(ENTRY)}

    def cycle(answer):
        _restricted(monkeypatch, answer)
        procfs.reset()
        return [(e["target"], e["status"]) for e in agent.check_process_visibility()]

    assert [cycle(a) for a in (cut, cut, whole, cut, cut)] == [[]] * 5
    assert cycle(cut) == [("process_details", "WARNING")]
    assert [cycle(a) for a in (cut, whole, whole, cut, whole, whole)] == [[]] * 6
    assert cycle(whole) == [("process_details", "OK")]
    assert cycle(whole) == []
