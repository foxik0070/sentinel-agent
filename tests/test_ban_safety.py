"""An automatic ban must never hit an own or internal address.

The `ban_source_ips` step takes addresses from `who` for the compromised
account and used to ban ANYTHING. Had the playbook been triggered by an
administrator's account logged in from the LAN, the agent would have banned
that address — and where the ban propagates to network devices (RTBH), it
cuts off more than SSH on one machine.
"""
import unittest
from unittest import mock

from checks import response


class TestProtectedAddresses(unittest.TestCase):

    def setUp(self):
        p = mock.patch.object(response, "own_addresses", return_value={"10.0.0.5"})
        p.start()
        self.addCleanup(p.stop)

    def test_loopback_and_link_local(self):
        for a in ("127.0.0.1", "::1", "169.254.1.1", "fe80::1"):
            self.assertTrue(response.protected_reason(a), a)

    def test_own_machine_address(self):
        self.assertIn("this machine", response.protected_reason("10.0.0.5"))

    def test_protected_network_from_config(self):
        cfg = {"protected_networks": ["192.168.77.0/24", "10.10.10.0/24"]}
        self.assertIn("192.168.77.0/24", response.protected_reason("192.168.77.40", cfg))
        self.assertIn("10.10.10.0/24", response.protected_reason("10.10.10.7", cfg))

    def test_foreign_address_passes(self):
        cfg = {"protected_networks": ["192.168.77.0/24"]}
        self.assertEqual(response.protected_reason("203.0.113.9", cfg), "")

    def test_range_or_name_do_not_pass(self):
        """A bulk ban irreversibly cuts off other people's networks."""
        for a in ("203.0.113.0/24", "attacker.example", "...", "", None, "1.2.3"):
            self.assertTrue(response.protected_reason(a), repr(a))

    def test_bad_config_entry_does_not_crash(self):
        cfg = {"protected_networks": ["nonsense", "192.168.77.0/24"]}
        self.assertTrue(response.protected_reason("192.168.77.1", cfg))


class TestBanCommand(unittest.TestCase):

    def test_without_wrapper_directly(self):
        with mock.patch("os.path.exists", return_value=False):
            self.assertEqual(response.ban_command("sshd", "203.0.113.9"),
                             ["fail2ban-client", "set", "sshd", "banip", "203.0.113.9"])

    def test_with_wrapper_through_it(self):
        with mock.patch("os.path.exists", return_value=True):
            self.assertEqual(response.ban_command("sshd", "203.0.113.9"),
                             [response.F2B_WRAPPER, "ban", "sshd", "203.0.113.9"])

    def test_skip_contract(self):
        self.assertEqual(response.WRAPPER_SKIPPED, 3)
