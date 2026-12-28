"""What the root helper hands out and what it is willing to do: password files, process ending, bans, sizes."""
import json
import os
import pwd
import stat
from unittest import mock

import root_helper as h
from checks import filediff, response, response_lock, security_files


def _act(request, cfg, tmp_path):
    with mock.patch.object(h, "_config", lambda: cfg), mock.patch.object(h, "_own_dir", lambda: str(tmp_path)):
        return h.handle(json.dumps(request).encode(), actions=True)


def test_password_files_leave_the_helper_only_as_hashes():
    snap = {"k": "shadow", "v": {"bob": "abc"}}
    with mock.patch.object(h, "_fim_watched_paths", lambda cfg: {"/etc/shadow"}), \
            mock.patch.object(h, "_read_config", lambda: {}), mock.patch.object(filediff, "snapshot", lambda p: snap), \
            mock.patch.object(filediff, "open_regular", side_effect=AssertionError("content must not be read here")):
        out = h.file_content({"path": "/etc/shadow"})
    assert out["text"] is None and out["snapshot"] == snap


def test_copies_of_password_files_are_the_same_kind():
    for p in ("/etc/shadow-", "/etc/gshadow", "/root/shadow.bak"):
        assert filediff._kind(p) == "shadow", p
    assert filediff._kind("/etc/shadowsocks.conf") == "lines"


def test_the_unprivileged_snapshot_of_a_password_file_comes_from_the_helper(monkeypatch):
    import checks
    snap = {"k": "shadow", "v": {"bob": "abc"}}
    monkeypatch.setattr(filediff, "_read", lambda p: None)
    monkeypatch.setattr(filediff.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(checks, "privileged", lambda op, args=None, timeout=30: {"text": None, "snapshot": snap})
    assert filediff.snapshot("/etc/shadow") == snap


def _ai_cfg():
    return {"response": {"mode": "execute", "playbooks": {"ai_processes": {"enabled": True, "mode": "execute"}}}}


def _kill(monkeypatch, tmp_path, steps, cfg=None, found=None):
    from checks import response_ai
    from checks.ai import AIChecks
    seen = []
    monkeypatch.setattr(AIChecks, "_scan_proc", lambda self: found or [], raising=False)
    monkeypatch.setattr(response, "_proc_start_ticks", lambda pid: 7)
    monkeypatch.setattr(response_ai, "apply_ai_plan",
                        lambda plan, c, grace=None: seen.append(plan) or {"executed": True, "steps": []})
    out = _act({"op": "kill_ai", "args": {"steps": steps}}, cfg or _ai_cfg(), tmp_path)
    return out, seen


AI = {"pid": 4242, "user": "bob", "tool": "Claude Code", "category": "cli"}


def test_the_helper_ends_only_what_it_finds_itself(monkeypatch, tmp_path):
    out, seen = _kill(monkeypatch, tmp_path, [{"pid": 4242, "start_ticks": 7}, {"pid": 999, "start_ticks": 7}], found=[AI])
    assert out["ok"], out
    assert [s["pid"] for s in seen[0]["steps"]] == [4242]


def test_a_reused_pid_or_a_disabled_playbook_ends_nothing(monkeypatch, tmp_path):
    out, seen = _kill(monkeypatch, tmp_path, [{"pid": 4242, "start_ticks": 6}], found=[AI])
    assert not seen or not seen[0]["steps"]
    out, seen = _kill(monkeypatch, tmp_path, [{"pid": 4242, "start_ticks": 7}], cfg={"response": {"mode": "execute"}}, found=[AI])
    assert not seen or not seen[0]["steps"]
    out, _ = _kill(monkeypatch, tmp_path, [{"pid": 4242}], found=[AI])
    assert not out["ok"]


def test_the_helpers_own_scan_runs(tmp_path):
    with mock.patch.object(h, "_config", lambda: _ai_cfg()):
        assert isinstance(h._ai_sessions(_ai_cfg()), list)


def test_no_ban_without_the_configured_playbook(monkeypatch, tmp_path):
    ran = []
    monkeypatch.setattr(response, "_run", lambda argv: ran.append(argv) or (0, ""))
    cfg = {"checks": {"security": {"auto_response": {"mode": "execute"}}}}
    out = _act({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ["8.8.8.8"]}}, cfg, tmp_path)
    assert out["ok"] and not out["data"]["executed"] and not ran


def test_the_helper_knows_the_server_it_must_not_ban(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(response, "set_server_url", lambda url, known=None: seen.append(url))
    _act({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ["8.8.8.8"]}},
         {"sentinel_api": {"url": "https://sentinel.example.org"}}, tmp_path)
    assert seen == ["https://sentinel.example.org"]


def test_lock_backups_can_live_outside_the_home_and_restore_does_not_follow_links(tmp_path):
    home, own, other = tmp_path / "home", tmp_path / "own", tmp_path / "other"
    home.mkdir()
    other.write_text("keep\n")
    rc = home / ".bashrc"
    rc.write_text("original\n")
    rc.chmod(0o640)
    bak, error = response_lock._lock_file(str(rc), "exit 1\n", "X", os.getuid(), backup_dir=str(own))
    assert not error and os.path.dirname(bak) == str(own)
    assert stat.S_IMODE(os.stat(bak).st_mode) == 0o640
    rc.unlink()
    rc.symlink_to(other)
    script = tmp_path / "undo.sh"
    script.write_text(response_lock.undo_script(pwd.getpwuid(os.getuid()).pw_name, {str(rc): bak}))
    assert os.system("bash %s >/dev/null" % script) == 0
    assert other.read_text() == "keep\n" and not rc.is_symlink() and rc.read_text() == "original\n"


def test_long_suid_lists_stay_within_the_answer():
    own = [(1000, 1, "/home/u/%s%04d" % ("x" * 3000, i)) for i in range(3000)]
    planted = (0, 1, "/home/u/" + "y" * 3500)
    out, left_out = security_files.bounded_suid(own + [(0, 1, "/usr/bin/sudo"), planted])
    assert (0, 1, "/usr/bin/sudo") in out and planted in out and len(json.dumps(out)) < h.MAX_ANSWER // 2
    assert left_out == 3002 - len(out) > 0
    assert security_files.bounded_suid([(0, 1, "/usr/bin/su")]) == ([(0, 1, "/usr/bin/su")], 0)


def test_a_large_answer_arrives_whole(tmp_path):
    import socket
    import threading
    path = str(tmp_path / "s")
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    srv.listen(1)
    big = "x" * (3 * 1024 * 1024)

    def answer():
        c, _ = srv.accept()
        c.recv(100)
        c.sendall((json.dumps({"ok": True, "data": big}) + "\n").encode())
        c.close()

    t = threading.Thread(target=answer)
    t.start()
    assert h.ask("processes", path=path) == big
    t.join()


def test_a_keys_file_that_returns_nothing_is_no_crash(tmp_path):
    class Empty:
        def read(self, n):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    with mock.patch.object(filediff, "open_regular", lambda *a, **k: Empty()):
        assert filediff.read_keys_file("x") == []


def test_a_rotated_token_stays_readable_where_an_acl_grants_it(tmp_path, monkeypatch):
    import sentinel_agent
    p = tmp_path / "agent_token"
    p.write_text("t")
    p.chmod(0o600)
    monkeypatch.setattr(sentinel_agent.os, "listxattr", lambda f: [], raising=False)
    sentinel_agent._keep_acl_readable(str(p))
    assert stat.S_IMODE(os.stat(str(p)).st_mode) == 0o600
    monkeypatch.setattr(sentinel_agent.os, "listxattr", lambda f: ["system.posix_acl_access"], raising=False)
    sentinel_agent._keep_acl_readable(str(p))
    assert stat.S_IMODE(os.stat(str(p)).st_mode) == 0o640


def test_missing_key_list_does_not_hide_immutable_files_in_tmp():
    from checks import HelperUnavailable, security

    class Fake(security.SecurityChecks):
        config = {"checks": {"security": {"monitor_suspicious": True}}}

        def __init__(self):
            pass

        def _collect_persistence_files(self):
            raise HelperUnavailable("fim_scan")

        def should_report(self, key, message):
            return True

    with mock.patch("os.listdir", lambda d: ["x"] if d == "/tmp" else []), \
            mock.patch("checks.security_hardening.is_immutable", lambda p: p == "/tmp/x"):
        out = Fake().check_immutable_flags()
    assert out and out[0]["status"] == "WARNING"


def test_undo_restores_with_the_rights_of_the_account_not_of_root():
    """A user can swap a directory on the way for a link; writing as that user cannot reach root's files."""
    s = response_lock.undo_script("bob", {"/home/bob/.ssh/authorized_keys": "/var/lib/x/backup"})
    assert "runuser -u 'bob' --" in s and "cp -a" not in s
