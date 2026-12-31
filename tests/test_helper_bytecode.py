"""The package compiles the agent's modules (the helper starts anew for every connection): the helper has to answer
the same with that byte code as without it."""
import compileall
import json
import os
import py_compile
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASK = """
import json, sys
sys.path.insert(0, sys.argv[1])
import root_helper
for request in ({"op": "ping"}, {"op": "fim_scan"}, {"op": "log_stat"}, {"op": "accounts"}, {"op": "ssh_settings"},
                {"op": "audit_chain"}, {"op": "command", "args": {"argv": ["cat", "/etc/shadow"]}}):
    print(json.dumps(root_helper.handle(json.dumps(request)), sort_keys=True))
"""


def test_the_same_answers_with_byte_code(tmp_path):
    shutil.copy(os.path.join(REPO, "root_helper.py"), str(tmp_path))
    shutil.copytree(os.path.join(REPO, "checks"), str(tmp_path / "checks"), ignore=shutil.ignore_patterns("__pycache__"))

    def ask():
        out = subprocess.run([sys.executable, "-E", "-B", "-c", ASK, str(tmp_path)], stdout=subprocess.PIPE,
                             universal_newlines=True, check=True, timeout=60).stdout
        return [json.loads(line) for line in out.splitlines()]

    before = ask()
    assert not list(tmp_path.rglob("*.pyc"))
    mode = getattr(py_compile, "PycInvalidationMode", None)
    assert compileall.compile_dir(str(tmp_path), quiet=2, **({"invalidation_mode": mode.CHECKED_HASH} if mode else {}))
    assert list(tmp_path.rglob("root_helper.*.pyc"))
    assert ask() == before and len(before) == 7
