"""never_lock.users accepts wildcards like never_lock.hosts: "svc-*" protects a family of service accounts."""
import os
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from checks import response

CFG = {"never_lock": {"users": ["root", "builder", "svc-*"], "hosts": [], "uid_below": None}}


class NeverLockPatterns(unittest.TestCase):
    def test_exact_names_and_wildcards_are_protected(self):
        for user in ("root", "builder", "svc-backup", "svc-"):
            self.assertTrue(response.is_protected(user, "host1", CFG), user)

    def test_other_accounts_are_not_protected(self):
        with mock.patch.object(response, "_uid_of", return_value=2000):
            for user in ("alice", "builder2", "xsvc-backup", "Root"):
                self.assertIsNone(response.is_protected(user, "host1", CFG), user)

    def test_uid_rule_still_applies_and_a_pattern_does_not_widen_it(self):
        cfg = {"never_lock": {"users": ["svc-*"], "uid_below": 1000}}
        with mock.patch.object(response, "_uid_of", side_effect=lambda u: 500 if u == "daemonx" else 2000):
            self.assertTrue(response.is_protected("daemonx", "h", cfg))
            self.assertIsNone(response.is_protected("alice", "h", cfg))


if __name__ == "__main__":
    unittest.main()
