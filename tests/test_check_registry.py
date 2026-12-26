"""Every public check_* method of the agent is registered, and nothing else is: a decorator that slipped onto a helper
silently turned a check off (and made the helper run as a check) once."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sentinel_agent  # noqa: E402
from checks import registered_check_names  # noqa: E402


class TestRegistry(unittest.TestCase):
    def test_every_check_method_is_registered(self):
        registered = set(registered_check_names())
        methods = {n for n in dir(sentinel_agent.SentinelAgent) if n.startswith("check_") and callable(getattr(sentinel_agent.SentinelAgent, n))}
        called_by_another_check = {"check_user_ssh_keys"}       # runs inside check_suspicious_activity
        self.assertEqual(sorted(methods - registered - called_by_another_check), [], "check methods that never run")

    def test_only_check_methods_are_registered(self):
        for name in registered_check_names():
            self.assertFalse(name.startswith("_"), "%s is a helper registered as a check" % name)
            self.assertTrue(callable(getattr(sentinel_agent.SentinelAgent, name, None)), name)


if __name__ == "__main__":
    unittest.main()
