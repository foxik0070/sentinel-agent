"""Pairing the address with a name in root session reports.

The bare address does not say where someone logged in from. The main concern
is what would break the delta filter: when the resolver does not answer, the
report text must not flip back and forth, otherwise it is reported again and again.
"""
import unittest
from unittest import mock

from checks.security import SecurityChecks

class TestNameForAddress(unittest.TestCase):
    """Root session reports also include the name of the host someone logged in from.

    The main concern is what would break the delta filter: when the resolver
    does not answer, the report text must not flip back and forth.
    """

    def setUp(self):
        self.agent = type("A", (SecurityChecks,), {})()

    def test_name_is_added(self):
        with mock.patch.object(SecurityChecks, "_reverse_name",
                               staticmethod(lambda a: "uzel.example.com")), \
             mock.patch.object(SecurityChecks, "_forward_addresses",
                               staticmethod(lambda j: ["203.0.113.5"])):
            self.assertEqual(self.agent._describe_address("203.0.113.5"),
                             "203.0.113.5 (uzel.example.com)")

    def test_mismatching_ptr_is_marked(self):
        """Whoever controls the reverse zone of their address can write anything into it."""
        with mock.patch.object(SecurityChecks, "_reverse_name",
                               staticmethod(lambda a: "duveryhodny.vnitrni")), \
             mock.patch.object(SecurityChecks, "_forward_addresses",
                               staticmethod(lambda j: ["10.0.0.1"])):
            v = self.agent._describe_address("203.0.113.9")
        self.assertIn("PTR mismatch", v)

    def test_no_ptr(self):
        with mock.patch.object(SecurityChecks, "_reverse_name",
                               staticmethod(lambda a: "")):
            self.assertEqual(self.agent._describe_address("203.0.113.1"),
                             "203.0.113.1 (no PTR)")

    def test_failure_is_cached_only_for_a_while(self):
        """Otherwise the name would never be filled in."""
        calls = []

        def _rev(a):
            calls.append(a)
            return "" if len(calls) == 1 else "pozdeji.example.com"

        with mock.patch.object(SecurityChecks, "_reverse_name", staticmethod(_rev)), \
             mock.patch.object(SecurityChecks, "_forward_addresses",
                               staticmethod(lambda j: ["203.0.113.7"])):
            self.agent._describe_address("203.0.113.7")
            self.agent._name_cache["203.0.113.7"] = ("", 0)         # NAME_FAIL_SEC later
            v = self.agent._describe_address("203.0.113.7")
        self.assertIn("pozdeji.example.com", v)
        self.assertEqual(len(calls), 2)

    def test_success_is_cached(self):
        """The resolver must not be asked again on every run."""
        calls = []

        def _rev(a):
            calls.append(a)
            return "stabilni.example.com"

        with mock.patch.object(SecurityChecks, "_reverse_name", staticmethod(_rev)), \
             mock.patch.object(SecurityChecks, "_forward_addresses",
                               staticmethod(lambda j: ["203.0.113.8"])):
            a = self.agent._describe_address("203.0.113.8")
            b = self.agent._describe_address("203.0.113.8")
        self.assertEqual(a, b)
        self.assertEqual(len(calls), 1)

    def test_empty_address(self):
        self.assertEqual(self.agent._describe_address(""), "")
