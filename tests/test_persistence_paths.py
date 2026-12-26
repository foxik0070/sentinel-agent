"""Where attacker persistence is watched.

Root and user crontabs were already watched. This makes sure the places
NEXT to them are not forgotten: periodic directories where dropping an
executable is enough (no cron syntax), lists of who may schedule, one-off
`at` jobs and systemd timers — today's cron, which the FAILED unit monitor
does not catch because a new timer does not fail, it runs.
"""
import os
import unittest
from unittest import mock

import pytest

from checks.security import SecurityChecks


@pytest.mark.usefixtures("as_root")
class TestPersistencePaths(unittest.TestCase):

    def setUp(self):
        self.agent = type("A", (SecurityChecks,), {})()

    def _paths(self, existing):
        """Compute the list as if the given paths existed on the machine."""
        def _exists(p):
            return p in existing

        def _listdir(d):
            children = [os.path.basename(x) for x in existing
                    if os.path.dirname(x) == d]
            if not children:
                raise OSError("missing")
            return children

        with mock.patch("os.path.exists", side_effect=_exists), \
             mock.patch("os.path.isfile", side_effect=_exists), \
             mock.patch("os.listdir", side_effect=_listdir):
            return SecurityChecks._collect_persistence_files(self.agent)

    def test_user_crontab_rhel(self):
        v = self._paths({"/var/spool/cron/jdoe"})
        self.assertIn("/var/spool/cron/jdoe", v)

    def test_user_crontab_debian(self):
        v = self._paths({"/var/spool/cron/crontabs/jdoe"})
        self.assertIn("/var/spool/cron/crontabs/jdoe", v)

    def test_root_crontab(self):
        v = self._paths({"/etc/crontab"})
        self.assertIn("/etc/crontab", v)

    def test_periodic_directories(self):
        """Dropping an executable is enough, no cron syntax."""
        for d in ("hourly", "daily", "weekly", "monthly"):
            path = "/etc/cron.%s/zlomysl" % d
            self.assertIn(path, self._paths({path}), d)

    def test_who_may_schedule(self):
        for f in ("/etc/cron.allow", "/etc/cron.deny",
                  "/etc/at.allow", "/etc/at.deny"):
            self.assertIn(f, self._paths({f}), f)

    def test_one_off_at_jobs(self):
        v = self._paths({"/var/spool/at/a0000101234567"})
        self.assertIn("/var/spool/at/a0000101234567", v)

    def test_systemd_timer(self):
        v = self._paths({"/etc/systemd/system/zlomysl.timer"})
        self.assertIn("/etc/systemd/system/zlomysl.timer", v)

    def test_only_timers_taken_from_systemd(self):
        """/etc/systemd/system holds hundreds of files — otherwise everything would be hashed."""
        v = self._paths({"/etc/systemd/system/zlomysl.timer",
                         "/etc/systemd/system/neco.service",
                         "/etc/systemd/system/jine.socket"})
        self.assertIn("/etc/systemd/system/zlomysl.timer", v)
        self.assertNotIn("/etc/systemd/system/neco.service", v)
        self.assertNotIn("/etc/systemd/system/jine.socket", v)

    def test_authorized_keys_of_root_and_users(self):
        v = self._paths({"/root/.ssh/authorized_keys",
                         "/home/jdoe/.ssh/authorized_keys",
                         "/home/jdoe"})
        self.assertIn("/root/.ssh/authorized_keys", v)
        self.assertIn("/home/jdoe/.ssh/authorized_keys", v)

    def test_unreachable_directory_does_not_crash(self):
        """On hosts without `at` or without /home nothing must happen."""
        self.assertEqual(self._paths(set()), [])


if __name__ == "__main__":
    unittest.main()
