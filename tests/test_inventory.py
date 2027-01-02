import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from checks import inventory as inv  # noqa: E402

RPM = "libexample\t0:1.2-3.el9\tx86_64\ngpg-pubkey\t(none):abc-def\t(none)\nkernel-core\t5.14.0-1.el9\tx86_64\nbroken line\n"
DEB = ("libexample1\t1.2-3\tamd64\tlibexample\t1.2-3\tii \n"
       "removed\t1\tamd64\tremoved\t1\trc \n"
       "tool\t2.0\tall\t\t\tii \n"
       "half\t1\tamd64\thalf\t1\tiU\n")


class Agent(inv.InventoryChecks):
    def __init__(self, enabled=True):
        self.config = {"checks": {"inventory": {"enabled": enabled}}}
        self.os_id = "debian"
        self.pending_packages = None


class TestParse(unittest.TestCase):
    def test_rpm(self):
        r = inv.parse_rpm(RPM)
        self.assertEqual([x[0] for x in r], ["libexample", "kernel-core"])
        self.assertEqual(r[0][:3], ["libexample", "0:1.2-3.el9", "x86_64"])

    def test_deb_installed_only_and_source_defaults_to_the_package(self):
        r = inv.parse_deb(DEB)
        self.assertEqual([x[0] for x in r], ["libexample1", "tool"])
        self.assertEqual(r[0][3:], ["libexample", "1.2-3"])
        self.assertEqual(r[1][3:], ["tool", "2.0"])

    def test_hash_ignores_order_and_changes_with_content(self):
        a, b = [["a", "1", "x", "", ""], ["b", "2", "x", "", ""]], [["b", "2", "x", "", ""], ["a", "1", "x", "", ""]]
        self.assertEqual(inv.inventory_hash(a, "k"), inv.inventory_hash(b, "k"))
        self.assertNotEqual(inv.inventory_hash(a, "k"), inv.inventory_hash(a, "k2"))
        self.assertNotEqual(inv.inventory_hash(a, "k"), inv.inventory_hash(a[:1], "k"))


class TestCheck(unittest.TestCase):
    def run_check(self, a, items):
        with mock.patch.object(inv, "collect", return_value=("deb", items)), mock.patch.object(inv.platform, "release", return_value="6.1-amd64"):
            a._os_version = lambda: "13"
            return a.check_package_inventory()

    def test_off_by_default_and_never_a_finding(self):
        a = Agent(enabled=False)
        self.assertEqual(self.run_check(a, [["a", "1", "x", "a", "1"]]), [])
        self.assertIsNone(a.pending_packages)
        a = Agent()
        self.assertEqual(self.run_check(a, [["a", "1", "x", "a", "1"]]), [])

    def test_full_list_first_then_hash_only_until_it_changes(self):
        a, items = Agent(), [["a", "1", "x", "a", "1"]]
        self.run_check(a, items)
        self.assertIn("items", a.pending_packages)
        self.assertEqual(a.pending_packages["kernel"], "6.1-amd64")
        a._inv_state = {"hash": a.pending_packages["hash"], "sent": time.time()}      # the server has it
        a._inv_next = 0
        self.run_check(a, items)
        self.assertNotIn("items", a.pending_packages)                 # unchanged: only the hash
        a._inv_next = 0
        self.run_check(a, items + [["b", "2", "x", "b", "2"]])
        self.assertEqual(len(a.pending_packages["items"]), 2)         # changed: the full list again

    def test_runs_at_most_every_interval(self):
        a, items = Agent(), [["a", "1", "x", "a", "1"]]
        self.run_check(a, items)
        a.pending_packages = None
        self.run_check(a, items)
        self.assertIsNone(a.pending_packages)

    def test_a_machine_without_a_package_manager_sends_nothing(self):
        a = Agent()
        with mock.patch.object(inv, "collect", return_value=(None, [])):
            self.assertEqual(a.check_package_inventory(), [])
        self.assertIsNone(a.pending_packages)


if __name__ == "__main__":
    unittest.main()
