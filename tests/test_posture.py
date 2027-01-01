import datetime
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from checks import posture as P  # noqa: E402

TODAY = datetime.date(2026, 12, 17)


class TestEol(unittest.TestCase):
    def test_statuses(self):
        f = P.eol_status
        self.assertEqual(f("debian", "13", TODAY), ("supported", "2030-06-30"))
        self.assertEqual(f("debian", "11", TODAY)[0], "eol")                 # ended 2026-08-31
        self.assertEqual(f("ubuntu", "22.04", TODAY)[0], "ending")             # 2027-04-30 is 134 days away
        self.assertEqual(f("ubuntu", "20.04", TODAY)[0], "eol")
        self.assertEqual(f("rhel", "8.10", TODAY)[0], "supported")           # 8.10 -> 8
        self.assertEqual(f("rocky", "9.9", TODAY)[0], "supported")
        self.assertEqual(f("fedora", "42", TODAY)[0], "eol")
        self.assertEqual(f("bazzite", "40", TODAY), ("unknown", ""))         # never "supported" for what it does not know
        self.assertEqual(f("", "", TODAY), ("unknown", ""))

    def test_ending_within_half_a_year(self):
        self.assertEqual(P.eol_status("ubuntu", "24.04", datetime.date(2028, 12, 1))[0], "ending")


class TestParts(unittest.TestCase):
    def test_accounts_report_names_only(self):
        files = {"/etc/shadow": "root:$6$abc:1::::::\nbob::1::::::\nsvc:!:1::::::\n", "/etc/passwd": "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\nbob:x:1000:1000::/h:/bin/sh\n"}
        real_open = open
        def fake(path, *a, **k):
            import io
            return io.StringIO(files[path]) if path in files else real_open(path, *a, **k)
        with mock.patch("builtins.open", fake):
            r = P.accounts_state()
        self.assertEqual(r, {"no_password": ["bob"], "uid0": ["toor"]})
        self.assertNotIn("$6$", str(r))

    def test_ssh_effective_values(self):
        out = "port 22\npermitrootlogin without-password\npasswordauthentication no\nx 1\npermitemptypasswords no\n"
        with mock.patch.object(P.shutil, "which", return_value="/usr/sbin/sshd"), mock.patch.object(P, "_run", return_value=(0, out)):
            self.assertEqual(P.ssh_state(), {"permit_root_login": "without-password", "password_auth": "no", "empty_passwords": "no", "port": "22"})
        with mock.patch.object(P.shutil, "which", return_value=None), mock.patch.object(P.os.path, "exists", return_value=False):
            self.assertEqual(P.ssh_state(), {})

    def test_fail2ban_counts(self):
        calls = {("fail2ban-client", "status"): (0, "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, other\n")}
        def run(cmd, timeout=15):
            if tuple(cmd) in calls:
                return calls[tuple(cmd)]
            return 0, "|  |- Currently banned:\t3\n"
        with mock.patch.object(P.shutil, "which", return_value="/usr/bin/fail2ban-client"), mock.patch.object(P, "_run", side_effect=run):
            self.assertEqual(P.fail2ban_state(), {"running": True, "jails": 2, "banned": 6})

    def test_hash_ignores_uptime(self):
        a = {"os": {"id": "x"}, "uptime_s": 10}
        self.assertEqual(P.posture_hash(a), P.posture_hash(dict(a, uptime_s=99999)))
        self.assertNotEqual(P.posture_hash(a), P.posture_hash({"os": {"id": "y"}, "uptime_s": 10}))


class Agent(P.PostureChecks):
    def __init__(self, enabled=True):
        self.config = {"checks": {"posture": {"enabled": enabled}}}
        self.pending_posture = None


class TestCheck(unittest.TestCase):
    def test_full_then_hash_then_full_on_change_and_never_a_finding(self):
        a = Agent()
        d1 = {"os": {"id": "a"}, "uptime_s": 1}
        with mock.patch.object(P, "collect", return_value=d1):
            self.assertEqual(a.check_security_posture(), [])
            self.assertIn("data", a.pending_posture)
            a._post_state = {"hash": a.pending_posture["hash"], "sent": time.time()}      # the server has it
            a._post_next = 0; a.check_security_posture()
            self.assertNotIn("data", a.pending_posture)
        a._post_next = 0
        with mock.patch.object(P, "collect", return_value={"os": {"id": "b"}, "uptime_s": 2}):
            a.check_security_posture()
            self.assertEqual(a.pending_posture["data"]["os"]["id"], "b")

    def test_can_be_turned_off(self):
        a = Agent(enabled=False)
        a.check_security_posture()
        self.assertIsNone(a.pending_posture)


if __name__ == "__main__":
    unittest.main()
