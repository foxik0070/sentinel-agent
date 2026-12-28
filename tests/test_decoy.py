"""The decoy file: created once, a read is reported, the agent's own stat never counts, foreign files are left alone."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import pytest

from checks import apply_severity_policy, decoy
from checks.decoy import DecoyChecks, decoy_token
from checks.selfprotect import SelfProtectChecks


def _ran(rc=0, out=""):
    return mock.Mock(returncode=rc, stdout=out, stderr="")


class Agent(DecoyChecks):
    _sp_dir = SelfProtectChecks._sp_dir
    _sp_load = SelfProtectChecks._sp_load
    _sp_save = SelfProtectChecks._sp_save
    hostname = "web1.example.org"

    def __init__(self, tmp, **decoy):
        self.path = os.path.join(tmp, "recovery.conf")
        self.config = {"agent_core": {"state_file": os.path.join(tmp, "state.json")},
                       "checks": {"decoy": dict({"path": self.path}, **decoy)}}
        self.seen = {}

    def should_report(self, key, msg):
        if self.seen.get(key) == msg:
            return False
        self.seen[key] = msg
        return True


def _read(path):
    """A read as `relatime` records it, independent of how the test filesystem is mounted."""
    st = os.stat(path)
    os.utime(path, (st.st_mtime + 5, st.st_mtime))


@pytest.mark.usefixtures("as_root")
class TestDecoy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_created_for_root_only_and_quiet_until_read(self):
        a = Agent(self.tmp)
        self.assertEqual(a.check_decoy_file(), [])
        self.assertEqual(os.stat(a.path).st_mode & 0o777, 0o600)
        self.assertIn("RECOVERY_TOKEN=" + decoy_token(a.hostname), open(a.path).read())
        a._sp_save("decoy.json", a._decoy_arm(a.path))       # the read above was ours: arm again
        self.assertEqual(a.check_decoy_file(), [])
        self.assertEqual(a.check_decoy_file(), [])

    def test_a_read_is_reported_once_and_stays_critical(self):
        a = Agent(self.tmp)
        a.check_decoy_file()
        _read(a.path)
        ev = a.check_decoy_file()
        self.assertEqual([(e["plugin"], e["status"]) for e in ev], [("agent_decoy_read", "CRITICAL")])
        self.assertEqual(apply_severity_policy(dict(ev[0]))["status"], "CRITICAL")
        self.assertEqual([e["status"] for e in a.check_decoy_file()], ["OK"])     # not repeated for ever
        self.assertEqual(a.check_decoy_file(), [])
        _read(a.path)
        self.assertEqual(a.check_decoy_file(), [])          # same day, same message: no repeat

    def test_a_foreign_file_is_never_touched(self):
        a = Agent(self.tmp)
        with open(a.path, "w") as f:
            f.write("mine")
        self.assertEqual(a.check_decoy_file(), [])
        _read(a.path)
        self.assertEqual(a.check_decoy_file(), [])
        self.assertEqual(open(a.path).read(), "mine")

    def test_a_lost_state_takes_our_own_file_again(self):
        a = Agent(self.tmp)
        a.check_decoy_file()
        os.unlink(os.path.join(self.tmp, "decoy.json"))
        self.assertEqual(a.check_decoy_file(), [])
        _read(a.path)
        self.assertEqual([e["status"] for e in a.check_decoy_file()], ["CRITICAL"])

    def test_switching_off_removes_only_our_file(self):
        a = Agent(self.tmp)
        a.check_decoy_file()
        a.config["checks"]["decoy"]["enabled"] = False
        self.assertEqual(a.check_decoy_file(), [])
        self.assertFalse(os.path.exists(a.path))

    def test_a_read_is_attributed_when_auditd_names_someone(self):
        a = Agent(self.tmp)
        a.check_decoy_file()
        _read(a.path)
        # Real auditd field order (confirmed live): ppid, pid, auid, uid, ..., comm, exe - not auid/uid/pid/comm.
        syscall = ('type=SYSCALL msg=audit(1.1:1): ppid=1 pid=4242 auid=jsmith uid=root gid=root comm="find" '
                   'exe="/usr/bin/find"')
        with mock.patch.object(decoy, "_run", return_value=_ran(0, syscall)):
            ev = a.check_decoy_file()
        self.assertIn("Audit log: uid=root (login jsmith) pid=4242 comm=find.", ev[0]["message"])

    def test_audit_reader_parses_a_real_captured_record(self):
        """A real `ausearch -if ... -i` SYSCALL line, captured live on a test host to catch exactly the
        field-order bug the first version of this code shipped with (a mocked, hand-written line hid it)."""
        real = ('type=SYSCALL msg=audit(12/22/26 22:31:46.290:1816926) : arch=x86_64 syscall=openat success=yes '
                'exit=3 a0=AT_FDCWD a1=0x7ffea122b90b a2=O_RDONLY a3=0x0 items=1 ppid=2299562 pid=2299608 '
                'auid=root uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root '
                'tty=(none) ses=62351 comm=cat exe=/usr/bin/cat key=sentinel_test5')
        with mock.patch.object(decoy, "_run", return_value=_ran(0, real)):
            self.assertEqual(decoy.audit_reader(), "uid=root pid=2299608 comm=cat")

    def test_no_audit_log_line_when_auditd_says_nothing(self):
        a = Agent(self.tmp)
        a.check_decoy_file()
        _read(a.path)
        with mock.patch.object(decoy, "_run", return_value=None):          # no auditctl/ausearch binary at all
            ev = a.check_decoy_file()
        self.assertNotIn("Audit log:", ev[0]["message"])

    def test_audit_false_in_config_skips_it_even_when_auditd_would_answer(self):
        a = Agent(self.tmp, audit=False)
        a.check_decoy_file()
        _read(a.path)
        with mock.patch.object(decoy, "_run") as run:
            ev = a.check_decoy_file()
        run.assert_not_called()
        self.assertNotIn("Audit log:", ev[0]["message"])

    def test_ensure_audit_watch_is_idempotent(self):
        with mock.patch.object(decoy, "_run", return_value=_ran(0, "-w /x -p r -k sentinel_decoy")) as run:
            self.assertTrue(decoy.ensure_audit_watch("/x"))
        run.assert_called_once()                                           # only listed, never re-added

    def test_ensure_audit_watch_adds_a_missing_rule(self):
        with mock.patch.object(decoy, "_run", side_effect=[_ran(0, ""), _ran(0, "")]) as run:
            self.assertTrue(decoy.ensure_audit_watch("/x"))
        self.assertEqual(run.call_args_list[1].args[0], ["auditctl", "-w", "/x", "-p", "r", "-k", "sentinel_decoy"])

    def test_ensure_audit_watch_is_silent_without_auditd(self):
        with mock.patch.object(decoy, "_run", return_value=None):
            self.assertFalse(decoy.ensure_audit_watch("/x"))

    def test_steady_state_cycle_also_arms_the_watch(self):
        """A rule can be missing on an already-armed file: an upgrade that adds this feature, a reboot, or an
        auditd restart (its own non-persisted `auditctl -w` rules do not survive one) all lose it; the file is
        not touched again afterwards, so creation alone is not enough - every cycle must re-arm it, idempotently."""
        a = Agent(self.tmp)
        a.check_decoy_file()
        with mock.patch.object(decoy, "ensure_audit_watch") as ensure:
            a.check_decoy_file()
        ensure.assert_called_once_with(a.path)

    def test_steady_state_cycle_skips_it_when_audit_is_off(self):
        a = Agent(self.tmp, audit=False)
        a.check_decoy_file()
        with mock.patch.object(decoy, "ensure_audit_watch") as ensure:
            a.check_decoy_file()
        ensure.assert_not_called()


if __name__ == "__main__":
    unittest.main()


def _auditd(enabled="2", rule="", listing=0):
    """auditctl of a host: -l the loaded rules, -s the state, -w refused when the rules are locked."""
    def run(argv):
        if listing:                  # no working auditd: every auditctl call fails
            return _ran(listing)
        if argv[1] == "-l":
            return _ran(0, rule)
        if argv[1] == "-s":
            return _ran(0, "enabled %s\nfailure 1\n" % enabled)
        return _ran(255 if enabled == "2" else 0)
    return mock.patch.object(decoy, "_run", run)


@pytest.mark.usefixtures("as_root")
class TestLockedAuditRules(unittest.TestCase):
    def setUp(self):
        self.agent = Agent(tempfile.mkdtemp())
        with _auditd():
            self.agent.check_decoy_file()

    def check(self, **auditd):
        with _auditd(**auditd):
            return [(e["plugin"], e["target"], e["status"]) for e in self.agent.check_decoy_file()]

    WARNING = [("agent_decoy_watch", "audit", "WARNING")]
    OK = [("agent_decoy_watch", "audit", "OK")]

    def test_reported_once(self):
        self.assertEqual(self.check(), self.WARNING)
        self.assertEqual(self.check(), [])

    def test_stays_a_warning(self):
        with _auditd():
            event = self.agent.check_decoy_file()[0]
        self.assertEqual(apply_severity_policy(event)["status"], "WARNING")
        self.assertIn(self.agent.path, event["message"])

    def test_resolved_when_the_rule_is_loaded(self):
        self.check()
        rule = "-w %s -p r -k sentinel_decoy" % self.agent.path
        self.assertEqual(self.check(rule=rule), self.OK)
        self.assertEqual(self.check(rule=rule), [])

    def test_resolved_when_the_watch_is_no_longer_wanted(self):
        for off in ({"audit": False}, {"enabled": False}):
            self.setUp()
            self.check()
            self.agent.config["checks"]["decoy"].update(off)
            self.assertEqual(self.check(), self.OK, off)

    def test_quiet_without_a_lock_or_without_auditd(self):
        self.assertEqual(self.check(enabled="1"), [])
        self.assertEqual(self.check(listing=1), [])

    def test_quiet_when_the_decoy_is_not_used(self):
        for off in ({"audit": False}, {"enabled": False}):
            self.setUp()
            self.agent.config["checks"]["decoy"].update(off)
            self.assertEqual(self.check(), [], off)

    def test_quiet_for_somebody_elses_file(self):
        with open(self.agent.path, "w") as f:
            f.write("not ours\n")
        self.assertEqual(self.check(), [])

    def test_a_read_is_still_reported(self):
        _read(self.agent.path)
        self.assertEqual(self.check(), self.WARNING + [("agent_decoy_read", "file", "CRITICAL")])


@pytest.mark.usefixtures("as_root")
class TestNoatime(unittest.TestCase):
    """A file system without access times (28. 12. 2026: the decoy of such a host was read and nobody was told)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.records, self.auditd = "", True
        for name, value in (("_noatime", lambda p: True), ("_run", self.run_), ("_ausearch", self.search),
                            ("in_container", lambda: False), ("_FLUSH_WAIT", 0)):
            patch = mock.patch.object(decoy, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.agent = Agent(self.tmp)
        self.assertEqual(self.agent.check_decoy_file(), [])          # writes the file

    def run_(self, argv):
        if not self.auditd:
            return None
        if argv[0] == "ausearch":
            return _ran(0, self.records)
        return _ran(0, {"-l": "-w %s -p r -k sentinel_decoy" % self.agent.path, "-s": "enabled 1\npid 612\n"}.get(argv[1], ""))

    def search(self, key):
        return _ran(0, self.records) if self.records else _ran(1, "")

    def read(self, at, serial=1):
        self.records += ('type=SYSCALL msg=audit(%.3f:%d): arch=c000003e syscall=257 success=yes ppid=1 pid=42 auid=0 uid=0 '
                         'comm="cat" exe="/usr/bin/cat" key="sentinel_decoy"\n' % (at, serial))

    def test_a_read_is_taken_from_the_audit_log_once(self):
        self.assertEqual(self.agent.check_decoy_file(), [])
        self.read(time.time() + 5)
        ev = self.agent.check_decoy_file()
        self.assertEqual([(e["plugin"], e["status"]) for e in ev], [("agent_decoy_read", "CRITICAL")])
        self.assertIn("comm=cat", ev[0]["message"])
        self.assertEqual([e["status"] for e in self.agent.check_decoy_file()], ["OK"])
        self.assertEqual(self.agent.check_decoy_file(), [])
        self.read(time.time() + 90, 2)
        self.agent.seen = {}
        self.assertEqual([e["status"] for e in self.agent.check_decoy_file()], ["CRITICAL"])

    def test_without_auditd_it_says_once_that_it_is_blind(self):
        self.auditd = False
        ev = self.agent.check_decoy_file()
        self.assertEqual([(e["plugin"], e["status"], e["severity"]) for e in ev], [("agent_decoy_watch", "INFO", "low")])
        self.assertIn("cannot work", ev[0]["message"])
        self.assertEqual(self.agent.check_decoy_file(), [])
        self.auditd = True
        self.assertEqual([e["status"] for e in self.agent.check_decoy_file()], ["OK"])
        self.assertEqual(self.agent.check_decoy_file(), [])

    def test_blind_also_when_the_audit_watch_is_switched_off(self):
        self.agent.config["checks"]["decoy"]["audit"] = False
        self.assertEqual([e["status"] for e in self.agent.check_decoy_file()], ["INFO"])
        self.agent.config["checks"]["decoy"]["enabled"] = False
        self.assertEqual([e["status"] for e in self.agent.check_decoy_file()], ["OK"])
