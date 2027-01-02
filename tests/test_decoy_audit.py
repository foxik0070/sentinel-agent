"""Audit attribution of decoy reads: containers of a Proxmox host, and programs listed in checks.decoy.ignore_exe."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import root_helper  # noqa: E402
from checks import apply_severity_policy, decoy  # noqa: E402
from checks.decoy import DecoyChecks  # noqa: E402
from checks.selfprotect import SelfProtectChecks  # noqa: E402


def _ran(rc, out, err=""):
    return subprocess.CompletedProcess([], rc, out, err)


def _hex(*argv):
    return "\0".join(argv).encode().hex().upper()


def _record(serial, ts, key="decoy_ct101", uid=100000, pid=4242, exe="/usr/bin/cat", success="yes", title=None):
    head = "msg=audit(%.3f:%d):" % (ts, serial)
    out = ('type=SYSCALL %s arch=c000003e syscall=257 success=%s exit=3 ppid=1 pid=%d auid=4294967295 uid=%d '
           'comm="cat" exe="%s" key="%s"\x1dUID="someone" AUID="unset"\n' % (head, success, pid, uid, exe, key))
    return out + "type=PROCTITLE %s proctitle=%s\n" % (head, title or _hex("cat", "/root/.recovery-api.conf"))


class TestReadCtEvents(unittest.TestCase):
    def setUp(self):
        self.pve = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.pve)
        with open(os.path.join(self.pve, "101.conf"), "w") as f:
            f.write("arch: amd64\nhostname: web01\n\n[snap]\nhostname: old\n")
        patch = mock.patch.object(decoy, "PVE_LXC_DIR", self.pve)
        patch.start()
        self.addCleanup(patch.stop)

    def read(self, output, rules="-a always,exit -F key=decoy_ct101", rc=0, err=""):
        with mock.patch.object(decoy, "_run", return_value=_ran(0, rules)), \
                mock.patch.object(decoy, "_ausearch", return_value=_ran(rc, output, err)) as search:
            return decoy.read_ct_events(), search

    def test_time_program_and_command_line(self):
        data, search = self.read(_record(7, 1000.5))
        self.assertTrue(data["ok"])
        self.assertEqual(data["events"], [{"ct": "101", "name": "web01", "ts": 1000.5, "serial": 7, "uid": "100000",
                                           "auid": "4294967295", "pid": "4242", "exe": "/usr/bin/cat",
                                           "cmdline": "cat /root/.recovery-api.conf"}])
        search.assert_called_once_with("decoy_ct")

    def test_command_line_is_redacted_bounded_and_printable(self):
        title = _hex("curl", "--password", "hunter2 secret", "x\n\x1b[31m" + "a b " * 200)
        data, _ = self.read(_record(1, 1000, title=title))
        line = data["events"][0]["cmdline"]
        self.assertNotIn("hunter2", line)
        self.assertNotIn("secret", line)
        self.assertTrue(line.isprintable())
        self.assertLessEqual(len(line), 200)

    def test_only_strict_keys_and_successful_reads(self):
        data, _ = self.read(_record(1, 1000, key="decoy_ct1x") + _record(2, 1000, key="decoy_ct101/../2")
                            + _record(3, 1000, key="decoy_ct5") + _record(4, 1000, success="no"))
        self.assertEqual(data["events"], [])

    def test_rule_left_over_from_a_removed_container(self):
        other = os.path.join(self.pve, "nodes", "pve2", "lxc")
        os.makedirs(other)
        open(os.path.join(other, "103.conf"), "w").close()                # migrated to another node
        with mock.patch.object(decoy, "PVE_LXC_DIR", os.path.join(self.pve, "lxc")):
            os.mkdir(decoy.PVE_LXC_DIR)
            data, _ = self.read(_record(1, 1000, key="decoy_ct102") + _record(2, 1000, key="decoy_ct103"))
        self.assertEqual([e["ct"] for e in data["events"]], ["103"])

    def test_number_of_events_is_bounded(self):
        data, _ = self.read("".join(_record(i, 1000 + i) for i in range(1, 100)))
        self.assertEqual([e["serial"] for e in data["events"]], list(range(80, 100)))

    def test_no_proxmox_or_no_rule_costs_nothing(self):
        _, search = self.read("", rules="-w /etc/passwd -p wa")
        search.assert_not_called()
        with mock.patch.object(decoy, "PVE_LXC_DIR", self.pve + "/none"), mock.patch.object(decoy, "_run") as run:
            self.assertEqual(decoy.read_ct_events(), {"ok": True, "events": []})
        run.assert_not_called()

    def test_no_match_is_ok_and_a_failure_is_not(self):
        self.assertTrue(self.read("", rc=1, err="<no matches>\n")[0]["ok"])
        self.assertFalse(self.read("", rc=1, err="Error opening log\n")[0]["ok"])

    def test_root_helper_operation_takes_no_arguments(self):
        with mock.patch.object(decoy, "read_ct_events", return_value={"ok": True, "events": []}):
            self.assertTrue(root_helper.handle(b'{"op":"ct_decoy_reads"}')["ok"])
        self.assertFalse(root_helper.handle(b'{"op":"ct_decoy_reads","args":{"vmid":101}}')["ok"])


class Host(DecoyChecks):
    hostname = "node1.example.org"
    _sp_dir = SelfProtectChecks._sp_dir
    _sp_load = SelfProtectChecks._sp_load
    _sp_save = SelfProtectChecks._sp_save

    def __init__(self, tmp, **cfg):
        self.config = {"agent_core": {"state_file": os.path.join(tmp, "state.json")}, "checks": {"decoy": cfg}}
        self.reported = {}

    def should_report(self, key, message):
        changed = self.reported.get(key) != message
        self.reported[key] = message
        return changed


def _event(serial, ct="101", ts=1000.0):
    return {"ct": ct, "name": "web01", "ts": ts, "serial": serial, "uid": "100000", "auid": "4294967295",
            "pid": "4242", "exe": "/usr/bin/cat", "cmdline": "cat /root/.recovery-api.conf"}


class TestCtFinding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def cycle(self, agent, events, ok=True):
        agent._ct_decoy_at = None                                     # the next scan is due
        with mock.patch.object(decoy, "PVE_LXC_DIR", self.tmp), mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(decoy, "read_ct_events", return_value={"ok": ok, "events": events}):
            return agent.check_ct_decoy_readers()

    def test_reported_once_then_ok_also_after_a_restart(self):
        a = Host(self.tmp)
        ev = self.cycle(a, [_event(7)])
        self.assertEqual([(e["plugin"], e["target"], e["status"]) for e in ev],
                         [("agent_decoy_read", "containers", "CRITICAL")])
        for text in ("container 101 (web01)", "/usr/bin/cat", "cat /root/.recovery-api.conf", "uid=100000", "pid 4242"):
            self.assertIn(text, ev[0]["message"])
        self.assertNotIn("auditd", ev[0]["message"])
        self.assertEqual(apply_severity_policy(ev[0])["status"], "CRITICAL")
        self.assertEqual([(e["target"], e["status"]) for e in self.cycle(a, [_event(7)])], [("containers", "OK")])
        self.assertEqual(self.cycle(a, [_event(7)]), [])
        self.assertEqual(self.cycle(Host(self.tmp), [_event(7)]), [])
        self.assertEqual([e["status"] for e in self.cycle(a, [_event(7), _event(8, ts=1001.0)])], ["CRITICAL"])

    def test_several_containers_share_one_finding(self):
        ev = self.cycle(Host(self.tmp), [_event(1), _event(2, ct="102")])
        self.assertEqual(len(ev), 1)
        self.assertIn("container 101", ev[0]["message"])
        self.assertIn("container 102", ev[0]["message"])

    def test_scan_is_not_repeated_every_cycle(self):
        a = Host(self.tmp)
        with mock.patch.object(decoy, "PVE_LXC_DIR", self.tmp), mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(decoy, "read_ct_events", return_value={"ok": True, "events": []}) as read:
            a.check_ct_decoy_readers()
            a.check_ct_decoy_readers()
        read.assert_called_once_with()

    def test_unprivileged_agent_asks_the_helper(self):
        a = Host(self.tmp)
        with mock.patch.object(decoy, "PVE_LXC_DIR", self.tmp), mock.patch("os.geteuid", return_value=1000), \
                mock.patch.object(root_helper, "ask", return_value={"ok": True, "events": [_event(1)]}) as ask:
            self.assertEqual(len(a.check_ct_decoy_readers()), 1)
        ask.assert_called_once_with("ct_decoy_reads", args=None)

    def test_repeated_failure_is_reported(self):
        a = Host(self.tmp)
        out = [self.cycle(a, [], ok=False) for _ in range(3)]
        self.assertEqual(out[:2], [[], []])
        self.assertEqual(out[2][0]["plugin"], "agent_root_helper")

    def test_switch_and_other_hosts(self):
        self.assertEqual(self.cycle(Host(self.tmp, containers=False), [_event(1)]), [])
        a = Host(self.tmp)
        with mock.patch.object(decoy, "PVE_LXC_DIR", self.tmp + "/none"), mock.patch.object(root_helper, "ask") as ask:
            self.assertEqual(a.check_ct_decoy_readers(), [])
        ask.assert_not_called()


class TestNoRecordText(unittest.TestCase):
    def test_it_points_at_a_silent_auditd(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        a = Host(tmp, path=os.path.join(tmp, ".recovery-api.conf"))
        rule = "%s sentinel_decoy" % a.config["checks"]["decoy"]["path"]
        with mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(decoy, "_run", return_value=_ran(0, rule)):
            a.check_decoy_file()
            os.utime(a.config["checks"]["decoy"]["path"], None)
            msg = a.check_decoy_file()[0]["message"]
        self.assertIn("Check that auditd is really writing", msg)


class TestContainerText(unittest.TestCase):
    def test_a_container_is_not_told_to_install_auditd(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        a = Host(tmp, path=os.path.join(tmp, ".recovery-api.conf"))
        with mock.patch("os.geteuid", return_value=0), mock.patch.object(decoy, "_run", return_value=None), \
                mock.patch.object(decoy, "in_container", return_value=True):
            a.check_decoy_file()
            os.utime(a.config["checks"]["decoy"]["path"], None)
            msg = a.check_decoy_file()[0]["message"]
        self.assertNotIn("auditd", msg)
        self.assertNotIn("Who read it is unknown", msg)
        self.assertIn("Proxmox", msg)



class TestIgnoreExe(unittest.TestCase):
    """The decoy and the programs are temporary files, /proc is a made-up tree: nothing of the real system is read."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = os.path.join(self.tmp, "decoy.conf")
        self.exe = os.path.join(self.tmp, "backupd")
        self.other = os.path.join(self.tmp, "other-root")
        os.mkdir(self.other)
        for f in (self.exe, self.other + "/backupd"):
            open(f, "w").close()
        self.proc = os.path.join(self.tmp, "proc")
        os.makedirs(self.proc)
        with open(self.proc + "/stat", "w") as f:
            f.write("btime 100\n")
        self.process(1, "/sbin/init")
        self.process(500, self.exe)
        self.owner, self.mode = 0, 0o755
        real = os.lstat

        def lstat(path):                       # the temporary files belong to whoever runs the tests
            st = list(real(path))
            st[4] = self.owner
            st[0] = (st[0] & ~0o777) | (self.mode if path == self.exe else 0o755)
            return os.stat_result(st)

        for patch in (mock.patch.object(decoy, "PROC", self.proc), mock.patch.object(decoy, "_lstat", lstat),
                      mock.patch.object(decoy, "_FLUSH_WAIT", 0), mock.patch("os.geteuid", return_value=0),
                      mock.patch.object(decoy, "_run", return_value=_ran(0, "%s sentinel_decoy" % self.path))):
            patch.start()
            self.addCleanup(patch.stop)
        self.agent = Host(self.tmp, path=self.path, ignore_exe=[self.exe])
        self.agent.check_decoy_file()

    def process(self, pid, exe, root=None, userns="host", start_ticks=0):
        d = "%s/%d" % (self.proc, pid)
        os.makedirs(d + "/ns")
        os.symlink(exe, d + "/exe")
        os.symlink(root or self.tmp, d + "/root")
        ns = os.path.join(self.tmp, "userns-" + userns)
        open(ns, "a").close()
        os.symlink(ns, d + "/ns/user")
        with open(d + "/stat", "w") as f:
            f.write("%d (x) y) %s %d\n" % (pid, " ".join(["S"] * 19), start_ticks))

    def read(self, *records, **kw):
        """The file was read now; `records` are keyword sets for audit records."""
        now = time.time()
        os.utime(self.path, (now, os.stat(self.path).st_mtime))
        text = "".join(_record(i + 1, now + r.pop("offset", 0), **dict(
            {"key": "sentinel_decoy", "uid": 0, "pid": 500, "exe": self.exe}, **r)) for i, r in enumerate(records))
        result = kw.get("result") or _ran(0, text)
        with mock.patch.object(decoy, "_ausearch", return_value=result):
            return [e["status"] for e in self.agent.check_decoy_file()]

    def test_listed_program_is_not_reported_and_the_decoy_is_armed_again(self):
        self.assertEqual(self.read({}, {}), [])
        st = os.stat(self.path)
        self.assertLess(st.st_atime, st.st_mtime)
        self.assertEqual(self.agent.check_decoy_file(), [])

    def test_empty_list_is_the_default(self):
        del self.agent.config["checks"]["decoy"]["ignore_exe"]
        self.assertEqual(self.read({}), ["CRITICAL"])

    def test_any_other_reader_in_the_window(self):
        self.assertEqual(self.read({}, {"exe": "/usr/bin/cat", "offset": 1}), ["CRITICAL"])

    def test_comm_does_not_count(self):
        self.assertEqual(self.read({"exe": "/tmp/backupd"}), ["CRITICAL"])

    def test_listed_program_run_by_another_user(self):
        self.assertEqual(self.read({"uid": 1000}), ["CRITICAL"])

    def aide(self, uid=110, exe="/usr/bin/aide", record_uid=None, account="_aide"):
        """Debian's dailyaidecheck: aide runs as its own system account with the capability to read any file."""
        self.agent.config["checks"]["decoy"]["ignore_exe"] = [exe]

        def getpwnam(name):
            if name != account:
                raise KeyError(name)
            return mock.Mock(pw_uid=uid)

        # no such program here: its ownership and its running process are covered by the tests above
        with mock.patch("pwd.getpwnam", getpwnam), mock.patch.object(decoy, "_only_root_writes", return_value=True), \
                mock.patch.object(decoy, "_is_host_program", return_value=True):
            return self.read({"uid": uid if record_uid is None else record_uid, "exe": exe})

    def test_aide_as_its_system_account(self):
        self.assertEqual(self.aide(), [])

    def test_aide_as_root(self):
        self.assertEqual(self.aide(record_uid=0), [])

    def test_aide_as_any_other_account(self):
        self.assertEqual(self.aide(record_uid=1000), ["CRITICAL"])

    def test_the_aide_account_runs_another_listed_program(self):
        self.assertEqual(self.aide(exe="/usr/sbin/backupd"), ["CRITICAL"])

    def test_no_aide_account(self):
        self.assertEqual(self.aide(account="somebody"), ["CRITICAL"])

    def test_aide_account_that_is_not_a_system_account(self):
        self.assertEqual(self.aide(uid=1000), ["CRITICAL"])

    def test_aide_not_listed(self):
        with mock.patch("pwd.getpwnam", return_value=mock.Mock(pw_uid=110)):
            self.assertEqual(self.read({"uid": 110, "exe": "/usr/bin/aide"}), ["CRITICAL"])

    def test_no_record(self):
        self.assertEqual(self.read(), ["CRITICAL"])

    def test_no_record_at_the_time_of_the_first_read(self):
        self.assertEqual(self.read({"offset": 60}), ["CRITICAL"])

    def test_unparsable_record_beside_a_good_one(self):
        now = time.time()
        bad = 'type=SYSCALL msg=garbage key="sentinel_decoy"\n'
        self.assertEqual(self.read(result=_ran(0, _record(1, now, key="sentinel_decoy", uid=0, pid=500,
                                                          exe=self.exe) + bad)), ["CRITICAL"])

    def test_audit_search_fails(self):
        self.assertEqual(self.read(result=_ran(1, "", "Error")), ["CRITICAL"])

    def test_program_writable_by_others(self):
        self.mode = 0o775
        self.assertEqual(self.read({}), ["CRITICAL"])

    def test_program_not_owned_by_root(self):
        self.owner = 1000
        self.assertEqual(self.read({}), ["CRITICAL"])

    def test_own_binary_at_the_same_path_in_a_container_or_mount_namespace(self):
        self.process(600, self.other + "/backupd", root=self.other)
        self.assertEqual(self.read({"pid": 600}), ["CRITICAL"])

    def test_real_binary_under_another_root(self):
        self.process(600, self.exe, root=self.other)
        self.assertEqual(self.read({"pid": 600}), ["CRITICAL"])

    def test_user_namespace(self):
        self.process(600, self.exe, userns="other")
        self.assertEqual(self.read({"pid": 600}), ["CRITICAL"])

    def test_process_already_gone(self):
        self.assertEqual(self.read({"pid": 999}), ["CRITICAL"])

    def test_process_number_used_again(self):
        self.process(600, self.exe, start_ticks=int(time.time() * 2) * os.sysconf("SC_CLK_TCK"))
        self.assertEqual(self.read({"pid": 600}), ["CRITICAL"])

    def test_read_older_than_the_searched_window(self):
        old = time.time() - 700
        os.utime(self.path, (old, old - 1000))
        state = json.load(open(os.path.join(self.tmp, "decoy.json")))
        state.update(mtime=old - 1000, atime=old - 4600)
        self.agent._sp_save("decoy.json", state)
        with mock.patch.object(decoy, "_ausearch", return_value=_ran(0, _record(
                1, old, key="sentinel_decoy", uid=0, pid=500, exe=self.exe))):
            self.assertEqual([e["status"] for e in self.agent.check_decoy_file()], ["CRITICAL"])


if __name__ == "__main__":
    unittest.main()


def _open(serial, flags, names, syscall=257, arch="c000003e", extra=""):
    """An invented event of `tar` on a file a rule by inode matches."""
    head = "msg=audit(1000.000:%d):" % serial
    args = {2: "a1", 257: "a2", 56: "a2"}.get(syscall)
    out = ("type=SYSCALL %s arch=%s syscall=%d success=yes exit=4 a0=ffffff9c %s ppid=1 pid=7 auid=4294967295 "
           'uid=100000 comm="tar" exe="/usr/bin/tar" key="decoy_ct101"\n'
           % (head, arch, syscall, "%s=%x" % (args, flags) if args else "a2=7ffd0"))
    for item, kind in enumerate(names):
        out += 'type=PATH %s item=%d name="./usr/lib/x" inode=11 dev=fd:07 nametype=%s\n' % (head, item, kind)
    return out + (extra % head if extra else "")


NEW = os.O_WRONLY | os.O_CREAT | os.O_EXCL


@pytest.mark.parametrize("record, made", [
    (_open(1, NEW, ["PARENT", "CREATE"]), True),
    (_open(1, NEW, ["PARENT", "CREATE"], 2), True),
    (_open(1, NEW, ["PARENT", "CREATE"], 56, "c00000b7"), True),
    (_open(1, NEW, ["PARENT", "CREATE"], 437, extra="type=OPENAT2 %%s oflag=0%o mode=0600 resolve=0x0\n" % NEW), True),
    (_open(1, os.O_RDONLY, ["NORMAL"]), False),
    (_open(1, os.O_WRONLY | os.O_CREAT, ["PARENT", "NORMAL"]), False),   # an existing file
    (_open(1, os.O_WRONLY | os.O_CREAT, ["PARENT", "CREATE"]), False),   # not proven: no O_EXCL
    (_open(1, NEW, ["NORMAL"]), False),                                  # O_PATH: both flags are ignored
    (_open(1, NEW, []), False),
    (_open(1, NEW, ["PARENT", "PARENT", "DELETE", "CREATE"], 82), False),    # rename
    (_open(1, NEW, ["NORMAL", "PARENT", "CREATE"], 265), False),         # hard link
    (_open(1, NEW, ["PARENT", "CREATE"], 437), False),                   # openat2 without its record
    (_open(1, NEW, ["PARENT", "CREATE"], 257, "40000003"), False),       # another architecture
])
def test_only_an_open_that_made_the_file_is_dropped(record, made):
    events, damaged = decoy.parse_audit(record)
    assert [e["created"] for e in events] == [made] and not damaged


def test_files_unpacked_into_a_new_container_are_no_reads(tmp_path):
    (tmp_path / "101.conf").write_text("hostname: web01\n")
    log = _open(1, NEW, ["PARENT", "CREATE"]) + _open(2, os.O_RDONLY, ["NORMAL"])
    done = subprocess.CompletedProcess([], 0, log, "")
    with mock.patch.object(decoy, "PVE_LXC_DIR", str(tmp_path)), \
            mock.patch.object(decoy, "_run", return_value=subprocess.CompletedProcess([], 0, "key=decoy_ct101", "")), \
            mock.patch.object(decoy, "_ausearch", return_value=done):
        assert [e["serial"] for e in decoy.read_ct_events()["events"]] == [2]
