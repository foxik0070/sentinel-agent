"""Web shells: a new or changed script in a web directory, and a script that looks like a shell (monitor_web_roots)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks.security import SecurityChecks
from checks.security_webroots import looks_like_web_shell

SHELL = b"<?php @eval($_POST['x']); ?>"
CLEAN = b"<?php echo 'hello'; ?>"


class A(SecurityChecks):
    def __init__(self, root, **sec):
        self.config = {"checks": {"security": dict({"monitor_web_roots": True, "web_roots": [str(root)]}, **sec)}}
        self.last_reported_states = {}

    def should_report(self, key, msg):                    # the delta filter of the agent, as in SentinelAgent
        if self.last_reported_states.get(key) != msg:
            self.last_reported_states[key] = msg
            return True
        return False


def test_off_by_default_and_without_roots(tmp_path):
    a = A(tmp_path)
    a.config["checks"]["security"]["monitor_web_roots"] = False
    (tmp_path / "s.php").write_bytes(SHELL)
    assert a.check_web_roots() == []
    b = A(tmp_path / "missing")
    assert b.check_web_roots() == []                  # a root that does not exist is not an error


def test_traits_known_shells_and_clean_code():
    for bad in (SHELL, b"<?php system($_GET['c']);", b"<?php eval(base64_decode('abc'));",
                b"<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>",
                b"<?php preg_replace('/x/e', $a, $b);"):
        assert looks_like_web_shell(bad), bad
    for good in (CLEAN, b"<?php $x = json_decode($_POST['data']); echo $x; ?>", b"<?php include 'header.php'; ?>", b""):
        assert not looks_like_web_shell(good), good


def test_first_run_is_a_baseline_then_new_and_changed_scripts_are_reported(tmp_path):
    (tmp_path / "index.php").write_bytes(CLEAN)
    a = A(tmp_path)
    first = a.check_web_roots()
    assert [e["status"] for e in first] == ["OK"]                        # baseline, nothing to report
    assert a.check_web_roots() == []                                      # unchanged: silent
    (tmp_path / "new.php").write_bytes(CLEAN)
    ev = [e for e in a.check_web_roots() if e["plugin"] != "agent_security_web_roots"]
    # a change of watched files: the server keeps it until a person closes it
    assert [(e["plugin"], e["status"], e.get("code")) for e in ev] == [
        ("agent_security_suspicious_activity", "WARNING", "file_changed")]
    assert ev[0]["params"]["files"] == [{"path": str(tmp_path / "new.php"), "added": ["(new file)"]}]
    assert [e["status"] for e in a.check_web_roots()] == ["OK"]           # accepted as the new baseline
    (tmp_path / "index.php").write_bytes(CLEAN + b"<!-- edited -->")
    assert [e["status"] for e in a.check_web_roots()] == ["WARNING"]
    (tmp_path / "readme.txt").write_text("not a script")
    a.check_web_roots()
    assert a.check_web_roots() == []                                      # a non-script is ignored


def test_a_shell_is_critical_even_on_the_first_run_and_stays_until_removed(tmp_path):
    (tmp_path / "up").mkdir()
    (tmp_path / "up" / "c.php").write_bytes(SHELL)                       # found in a subdirectory (recursion)
    a = A(tmp_path)
    ev = a.check_web_roots()
    assert ev[0]["status"] == "CRITICAL" and ev[0]["code"] == "web_shell_suspected" and ev[0]["severity"] == "critical"
    assert a.check_web_roots() == []                                      # the same state is not repeated every cycle
    b = A(tmp_path)                                                       # an agent restart: the shell is still reported
    assert b.check_web_roots()[0]["status"] == "CRITICAL"
    (tmp_path / "up" / "c.php").unlink()
    assert a.check_web_roots()[0]["status"] == "OK"                       # gone: the finding can close


def test_symlinks_are_not_followed_and_the_limit_is_applied(tmp_path):
    secret = tmp_path.parent / "outside_secret.php"
    secret.write_bytes(SHELL)
    root = tmp_path / "www"
    root.mkdir()
    os.symlink(str(secret), str(root / "link.php"))                      # points at a shell outside: not read, not listed
    os.symlink(str(tmp_path), str(root / "loop"))                        # a directory link is not walked
    a = A(root)
    assert a.check_web_roots()[0]["status"] == "OK"
    for i in range(5):
        (root / f"f{i}.php").write_bytes(CLEAN)
    b = A(root, web_root_max_files=3)
    assert "only the first 3 scripts" in b.check_web_roots()[0]["message"]
