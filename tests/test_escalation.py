"""The escalation:* triggers: who is blamed, what forged input cannot do, and that nothing is live by itself."""
import json
import os
import stat
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import root_helper
from checks import escalation, response

ALICE, BOB, ADMIN = 1001, 1002, 1003
NAMES = {ALICE: "alice", BOB: "bob", ADMIN: "carol"}
ALL = ["escalation:new_uid0", "escalation:suid", "escalation:reverse_shell", "escalation:exploit",
       "escalation:sudo_denied", "escalation:authorized_keys"]


def config(triggers=ALL, live=(), mode="execute", **security):
    pb = {"mode": mode, "triggers": list(triggers), "live_triggers": list(live), "steps": ["kill_user_processes"]}
    sec = dict(security, auto_response={"never_lock": {"users": ["root", "svc-*"], "uid_below": 1000},
                                        "playbooks": {"compromised_account": pb}})
    return {"checks": {"security": sec}}


class Base(unittest.TestCase):
    def setUp(self):
        def getpwuid(uid):
            if uid not in NAMES:
                raise KeyError(uid)
            return type("P", (), {"pw_name": NAMES[uid]})()
        for p in (patch.object(escalation.pwd, "getpwuid", getpwuid),
                  patch.object(escalation, "_rights", lambda user: {"carol": "full"}.get(user, "none"))):
            p.start()
            self.addCleanup(p.stop)


def message(text, exe="/usr/bin/sudo", uid=ALICE, login=ALICE):
    return json.dumps({"_EXE": exe, "_UID": str(uid), "_AUDIT_LOGINUID": str(login), "MESSAGE": text})


class Denied(Base):
    def found(self, lines):
        with patch.object(escalation, "_journal", lambda *a: lines):
            return escalation.offenders(config(["escalation:sudo_denied"])).get("escalation:sudo_denied", {})

    def test_three_refusals_accuse_the_sender(self):
        line = message("  alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh")
        self.assertEqual(list(self.found([line] * 3)), ["alice"])
        self.assertEqual(self.found([line] * 2), {})

    def test_logger_cannot_accuse_anybody(self):
        forged = "  bob : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/bin/sh"
        for exe in ("/usr/bin/logger", "/home/bob/sudo", "/tmp/sudo", None):
            self.assertEqual(self.found([message(forged, exe=exe, uid=BOB)] * 9), {}, exe)

    def test_the_name_in_the_text_is_ignored(self):
        line = message("  bob : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/sh")
        self.assertEqual(list(self.found([line] * 3)), ["alice"])

    def test_words_in_the_command_are_not_a_refusal(self):
        line = message("  alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo x : user NOT in sudoers")
        self.assertEqual(self.found([line] * 9), {})

    def test_an_administrator_mistyping_is_not_an_attempt(self):
        line = message("  carol : 3 incorrect password attempts ; TTY=pts/0 ; COMMAND=/bin/sh", uid=ADMIN)
        self.assertEqual(self.found([line] * 9), {})

    def test_failed_su(self):
        line = message("FAILED SU (to root) alice on pts/0", exe="/usr/bin/su")
        self.assertEqual(list(self.found([line] * 3)), ["alice"])


class Processes(Base):
    def setUp(self):
        super().setUp()
        self.proc = tempfile.mkdtemp()
        p = patch.object(escalation, "PROC", self.proc)
        p.start()
        self.addCleanup(p.stop)

    def process(self, pid, uid, exe, comm="x", cmdline="x", login=ALICE, socket_peer=None, euid=None):
        base = os.path.join(self.proc, str(pid))
        os.makedirs(base + "/fd")
        os.makedirs(base + "/net")
        for name, text in (("status", "Uid:\t%d\t%d\t0\t0\n" % (uid, uid if euid is None else euid)), ("loginuid", str(login)), ("comm", comm),
                           ("cmdline", cmdline)):
            with open(base + "/" + name, "w") as f:
                f.write(text)
        os.symlink(exe, base + "/exe")
        if socket_peer:
            for fd in ("0", "1"):
                os.symlink("socket:[77]", base + "/fd/" + fd)
            with open(base + "/net/tcp", "w") as f:
                f.write("header\n 0: 0100007F:1 %s:0050 01 0:0 0:0 0 1001 0 77 1\n" % socket_peer)

    def found(self):
        return escalation.offenders(config(["escalation:reverse_shell", "escalation:exploit"]))

    def test_shell_on_a_remote_socket(self):
        self.process(10, ALICE, "/bin/bash", comm="bash", socket_peer="050200C0")
        self.assertEqual(list(self.found()["escalation:reverse_shell"]), ["alice"])

    def test_loopback_and_bare_command_line_are_not_enough(self):
        self.process(10, ALICE, "/bin/bash", comm="bash", socket_peer="0100007F")
        self.process(11, BOB, "/usr/bin/python3", comm="python3", cmdline="grep pty.spawn x")
        self.assertEqual(self.found(), {})

    def test_a_deleted_or_memfd_program_alone_never_locks(self):
        self.process(10, ALICE, "/memfd:x (deleted)")
        self.process(11, BOB, "/tmp/shared (deleted)", login=BOB)     # somebody else removed the shared binary
        self.process(12, ALICE, "/home/alice/a.out (deleted)")        # rebuilt while running
        found = self.found()
        self.assertNotIn("escalation:exploit", found)
        self.assertEqual(sorted(found["report"]["escalation:exploit"]), ["alice", "bob"])

    def test_it_locks_when_it_runs_as_root_for_an_ordinary_login(self):
        self.process(10, 0, "/tmp/x (deleted)", login=BOB, euid=0)
        self.process(11, ALICE, "/memfd:y (deleted)", euid=0)
        self.process(12, 0, "/tmp/y (deleted)", login=4294967295, euid=0)
        self.process(13, 0, "/tmp/z (deleted)", login=ADMIN, euid=0)          # may become root anyway
        found = self.found()
        self.assertEqual(sorted(found["escalation:exploit"]), ["alice", "bob"])
        self.assertIn("carol", found["report"]["escalation:exploit"])


def chmod(inode, auid, mode="9ed", success="yes", serial=7, at=5000, name="a.bin"):
    head = "msg=audit(%d.1:%d):" % (at, serial)
    return ["type=SYSCALL %s arch=c000003e syscall=268 success=%s a0=ffffff9c a1=1 a2=%s auid=%d\n"
            % (head, success, mode, auid),
            'type=CWD %s cwd="/tmp"\n' % head,
            'type=PATH %s item=0 name="%s" inode=%d dev=08:01 mode=0100755\n' % (head, name, inode)]


class Files(Base):
    def stat_of(self, uid, mode=stat.S_IFREG | 0o4755, ctime=5000.1, ino=1):
        return type("S", (), {"st_uid": uid, "st_mode": mode, "st_nlink": 1, "st_ctime": ctime,
                              "st_dev": os.makedev(8, 1), "st_ino": ino})()

    def suid(self, table, audit=(), subuid=""):
        calls = []
        path = os.path.join(tempfile.mkdtemp(), "subuid")
        with open(path, "w") as f:
            f.write(subuid)

        def records(timeout):
            calls.append(timeout)
            return iter(audit)
        with patch.object(escalation, "_find_suid", lambda t: {p for p in table if p.endswith(".bin")}), \
                patch.object(escalation.os, "lstat", lambda p: table[p]), \
                patch.object(escalation, "_audit_syscalls", records), \
                patch.object(escalation, "SUBUID", path), \
                patch.object(escalation, "HOST_ROOT", "/nonexistent"):
            found = escalation.offenders(config(["escalation:suid"]), now=5100)
        self.assertLessEqual(len(calls), 1)
        return found

    def test_an_unpacked_image_or_a_file_without_audit_only_reports(self):
        for table in ({"/tmp/a.bin": self.stat_of(ALICE)}, {"/home/x/a.bin": self.stat_of(0), "/home/x": self.stat_of(BOB)}):
            found = self.suid(table)
            self.assertNotIn("escalation:suid", found)
            self.assertTrue(found["report"]["escalation:suid"])
        self.assertNotIn("escalation:suid", self.suid({"/tmp/a.bin": self.stat_of(ALICE)}, chmod(1, ALICE)))

    def test_the_login_that_made_a_root_suid_file_is_locked(self):
        table = {"/tmp/a.bin": self.stat_of(0)}
        self.assertEqual(list(self.suid(table, chmod(1, BOB))["escalation:suid"]), ["bob"])
        for audit in (chmod(1, BOB, mode="1ed"), chmod(1, BOB, success="no"), chmod(2, BOB), chmod(1, ADMIN)):
            self.assertNotIn("escalation:suid", self.suid(table, audit), audit)

    def test_the_same_name_elsewhere_accuses_nobody_and_the_latest_chmod_wins(self):
        table = {"/tmp/a.bin": self.stat_of(0, ino=9)}
        old = chmod(5, ALICE, at=4000, serial=1)                     # alice's own a.bin, earlier, another inode
        new = chmod(9, BOB, at=5000, serial=2)
        for audit in (old + new, new + old):
            self.assertEqual(list(self.suid(table, audit)["escalation:suid"]), ["bob"])
        reused = chmod(9, ALICE, at=4000, serial=1) + new            # the inode was alice's before
        self.assertEqual(list(self.suid(table, reused)["escalation:suid"]), ["bob"])

    def test_a_reused_inode_accuses_only_who_made_the_file_what_it_is_now(self):
        table = {"/tmp/a.bin": self.stat_of(0, ctime=5000.1)}
        earlier = chmod(1, ALICE, at=4500)                           # her file, gone; the inode was handed out again
        self.assertNotIn("escalation:suid", self.suid(table, earlier))
        fchmod = [line.replace("syscall=268", "syscall=91").replace("a2=9ed", "a2=0").replace("a1=1 ", "a1=9ed ")
                  for line in chmod(1, BOB)]
        self.assertEqual(list(self.suid(table, earlier + fchmod)["escalation:suid"]), ["bob"])

    def test_a_file_of_a_rootless_container_is_not_another_identity(self):
        table = {"/tmp/a.bin": self.stat_of(100005)}
        found = self.suid(table, chmod(1, BOB), subuid="bob:100000:65536\n")
        self.assertNotIn("escalation:suid", found)

    def test_a_flood_does_not_hide_a_file_and_truncation_is_told(self):
        table = {"/tmp/0%04d.bin" % i: self.stat_of(ALICE, ino=100 + i) for i in range(20)}
        table["/tmp/zz.bin"] = self.stat_of(0, ino=1)
        with patch.object(escalation, "MAX_SUID", 5):
            found = self.suid(table, chmod(1, BOB))
        self.assertEqual(list(found["escalation:suid"]), ["bob"])
        self.assertEqual(found["errors"], ["escalation:suid"])

    def test_a_scan_that_did_not_finish_is_not_nothing(self):
        def slow(timeout):
            raise subprocess.TimeoutExpired("find", 1)
        with patch.object(escalation, "_find_suid", slow):
            self.assertEqual(escalation.offenders(config(["escalation:suid"]))["errors"], ["escalation:suid"])

    def test_forbidden_key_file(self):
        table = {"/home/alice/.ssh/authorized_keys": self.stat_of(ALICE, ctime=5000),
                 "/home/bob/.ssh/authorized_keys": self.stat_of(BOB, ctime=10),          # old
                 "/home/victim/.ssh/authorized_keys": self.stat_of(BOB, ctime=5000)}     # not in bob's home

        def lstat(path):
            if path not in table:
                raise OSError(path)
            return table[path]
        with patch.object(escalation.os, "listdir", lambda p: ["alice", "bob", "victim"]), \
                patch.object(escalation.os, "lstat", lstat):
            found = escalation.offenders(config(["escalation:authorized_keys"], forbid_user_ssh_keys=True), now=5100)
        self.assertEqual(list(found["escalation:authorized_keys"]), ["alice"])

    def test_new_uid0_needs_the_audit_record(self):
        passwd = os.path.join(tempfile.mkdtemp(), "passwd")
        with open(passwd, "w") as f:
            f.write("root:x:0:0::/root:/bin/sh\nevil:x:0:0::/:/bin/sh\n")
        record = ("type=ADD_USER msg=audit(5000.1:2): pid=1 uid=0 auid=1002 ses=1 msg='op=add-user acct=\"evil\" "
                  "exe=\"/usr/sbin/useradd\" res=success'")
        for records, who in (([record], ["bob"]), ([], []), (["x " + record], []),
                             ([record.replace("useradd", "logger")], [])):
            with patch.object(escalation, "PASSWD", passwd), patch.object(escalation, "_audit_records", lambda: records):
                found = escalation.offenders(config(["escalation:new_uid0"]), now=5100)
            self.assertEqual(list(found.get("escalation:new_uid0", {})), who, records)


class Rights(unittest.TestCase):
    def rights(self, output):
        with patch.object(escalation.pwd, "getpwnam", lambda u: type("P", (), {"pw_gid": 5000})()), \
                patch.object(escalation.grp, "getgrnam", side_effect=KeyError), \
                patch.object(escalation, "_sudo_list", lambda u: output):
            return escalation._rights("alice")

    def test_what_sudo_says(self):
        head = "User alice may run the following commands on h:\n"
        self.assertEqual(self.rights("User alice is not allowed to run sudo on h.\n"), "none")
        self.assertEqual(self.rights(head + "    (ALL : ALL) NOPASSWD: ALL\n"), "full")
        self.assertEqual(self.rights(head + "    (ALL) /usr/bin/systemctl status x\n"), "some")
        for runas in ("(svcacct) ALL", "(ALL, !root) ALL", "(: docker) ALL"):
            self.assertEqual(self.rights(head + "    %s\n" % runas), "some", runas)
        self.assertEqual(self.rights(head + "    (root) NOPASSWD: ALL\n"), "full")
        self.assertEqual(self.rights(""), "unknown")
        self.assertEqual(self.rights(None), "none")


class Budget(Base):
    def test_rights_are_asked_once_per_account(self):
        asked = []
        line = message("  alice : 3 incorrect password attempts ; COMMAND=/bin/sh")
        with patch.object(escalation, "_journal", lambda: [line] * 500), \
                patch.object(escalation, "_rights", lambda u: asked.append(u) or "none"):
            escalation.offenders(config(["escalation:sudo_denied"]))
        self.assertEqual(asked, ["alice"])

    def test_past_the_budget_nobody_is_locked(self):
        escalation._RIGHTS.clear()
        with patch.object(escalation, "_rights", side_effect=AssertionError("asked")):
            self.assertEqual(escalation.rights_of("alice", time.monotonic() - 1), "unknown")


class Cost(unittest.TestCase):
    def test_a_long_command_line_is_cheap(self):
        from checks.security_suspicious import is_revshell
        start = time.time()
        for text in ("perl -e socket " * 2000, "python -c socket " * 2000, "sh -i " + "1." * 9000, "/dev/tcp/" * 3000):
            is_revshell(text)
        self.assertLess(time.time() - start, 1.0)


class Response(unittest.TestCase):
    def plan(self, trigger, cfg, user="alice"):
        rcfg = cfg["checks"]["security"]["auto_response"]
        with patch.object(response, "_uid_of", lambda u: {"alice": ALICE, "daemon": 2}.get(u)):
            plan = response.build_plan(trigger, [], user, "host", rcfg)
            return plan, response.apply_plan(dict(plan, steps=plan["steps"]), rcfg, undo_dir=tempfile.mkdtemp())

    def test_persistence_triggers_need_listing_too_and_the_helper_verifies_them(self):
        rcfg = config(["persistence:authorized_keys"])["checks"]["security"]["auto_response"]
        with patch.object(response, "_uid_of", lambda u: ALICE):
            plan = response.build_plan("persistence:authorized_keys", [], "alice", "host", rcfg)
        self.assertEqual(response.plan_mode(rcfg, plan), "dry_run")
        cfg = config(ALL + ["persistence:authorized_keys"], live=ALL + ["persistence:authorized_keys"])
        with patch.object(root_helper, "_config", lambda: cfg), \
                patch.object(root_helper, "_own_dir", tempfile.mkdtemp), \
                patch.object(root_helper, "_within_limit", lambda d: True), \
                patch.object(response, "apply_plan", side_effect=AssertionError("must not run")):
            for trigger in ("persistence:authorized_keys", "persistence:other", "made_up"):
                got = root_helper.respond({"playbook": "compromised_account", "trigger": trigger, "user": "alice"})
                self.assertIn("does not find", got["refused"], trigger)

    def test_each_trigger_is_switched_on_by_itself(self):
        calls = []
        with patch.object(response, "_run", lambda argv: calls.append(argv) or (0, "")), \
                patch.object(response.os, "geteuid", lambda: 0), \
                patch("checks.audit_log.append", lambda *a, **k: True):
            _, result = self.plan("escalation:exploit", config())
            self.assertEqual((result["mode"], result["executed"], calls), ("dry_run", False, []))
            _, result = self.plan("escalation:exploit", config(live=["escalation:suid"]))
            self.assertFalse(result["executed"])
            _, result = self.plan("escalation:exploit", config(live=["escalation:exploit"], mode="dry_run"))
            self.assertFalse(result["executed"])
            _, result = self.plan("escalation:exploit", config(live=["escalation:exploit"]))
            self.assertTrue(result["executed"])
            self.assertEqual(calls, [["pkill", "-9", "-u", "alice"]])

    def test_protected_accounts_stay_protected(self):
        for user in ("root", "svc-backup", "daemon"):
            plan, _ = self.plan("escalation:exploit", config(live=ALL), user=user)
            self.assertEqual(plan["steps"], [], user)

    def test_helper_does_not_take_the_agents_word(self):
        cfg = config(live=ALL)
        args = {"playbook": "compromised_account", "trigger": "escalation:exploit", "user": "alice"}
        with patch.object(root_helper, "_config", lambda: cfg), \
                patch.object(root_helper, "_own_dir", tempfile.mkdtemp), \
                patch.object(root_helper, "_within_limit", lambda d: True), \
                patch.object(escalation, "offenders", lambda c, heavy=True: {}), \
                patch.object(response, "apply_plan", side_effect=AssertionError("must not run")):
            self.assertIn("does not find", root_helper.respond(args)["refused"])

    def test_nothing_is_scanned_without_the_triggers(self):
        cfg = config(["persistence:authorized_keys"])
        with patch.object(escalation, "offenders", side_effect=AssertionError("scanned")):
            self.assertEqual(escalation.EscalationChecks.check_account_escalation(
                type("A", (), {"config": cfg})()), [])


if __name__ == "__main__":
    unittest.main()


def test_a_sudo_that_does_not_answer_is_reported():
    """The root helper once lost the right to change its uid: nobody was locked any more and nothing said so."""
    cfg = {"checks": {"security": {"auto_response": {"playbooks": {"compromised_account": {"triggers": ["escalation:sudo_denied"]}}}}}}
    for answers, broken in (({"alice": "", "root": ""}, True), ({"alice": "", "root": "may run the following"}, False)):
        with patch.object(escalation, "_sudo_list", lambda user, a=answers: a[user]), \
                patch.object(escalation.pwd, "getpwnam", lambda user: type("P", (), {"pw_gid": 54321})()), \
                patch.object(escalation.grp, "getgrnam", side_effect=KeyError), \
                patch.object(escalation, "configured", lambda c: ["escalation:sudo_denied"]), \
                patch.object(escalation, "_scan_denied", lambda c, found, *a: escalation._add(found, "escalation:sudo_denied", "alice", "x")):
            found = escalation.offenders(cfg)
        assert "escalation:sudo_denied" not in found and "alice" in found["report"]["escalation:sudo_denied"]
        assert ("sudo" in found.get("errors", [])) is broken
