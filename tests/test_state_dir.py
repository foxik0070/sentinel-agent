"""The agent's own state directory: its files move once, nothing of the server's and no planted link moves with them."""
import os
import tempfile
import unittest
from unittest import mock

import state_dir


class StateDir(unittest.TestCase):
    def setUp(self):
        root = tempfile.mkdtemp()
        self.old, self.new = os.path.join(root, "sentinel"), os.path.join(root, "sentinel-agent")
        os.mkdir(self.old)
        for name in ("state.json", "agent_token", "oom_journal.cursor", "reactions.log", "unlock-bob-1.sh",
                     "sentinel_state.db", "client_api_key"):
            with open(os.path.join(self.old, name), "w") as f:
                f.write(name)
        self.aegis = os.path.join(root, "aegis")
        patch = mock.patch.multiple(state_dir, LEGACY=self.old, NEW=self.new, AEGIS=self.aegis)
        patch.start()
        self.addCleanup(patch.stop)

    def test_only_the_agents_files_move_once(self):
        self.assertEqual(state_dir.resolve(self.old), self.old)          # nothing changes by looking
        moved = state_dir.migrate(self.old)
        self.assertEqual(sorted(moved), ["agent_token", "oom_journal.cursor", "reactions.log", "state.json", "unlock-bob-1.sh"])
        self.assertEqual(sorted(os.listdir(self.old)), ["client_api_key", "sentinel_state.db"])
        self.assertEqual(os.stat(self.new).st_mode & 0o777, 0o700)
        self.assertEqual(state_dir.resolve(self.old), self.new)
        self.assertEqual(state_dir.migrate(self.old), [])

    def test_ownership_mismatch_never_raises_and_leaves_the_directory_alone(self):
        """A numeric ownership nobody can explain must never crash the service start (it did once, for real)."""
        os.mkdir(self.new, 0o700)
        pw = mock.Mock(pw_uid=980, pw_gid=978)
        real_lstat = os.lstat

        def lstat(path, *a, **k):                                  # a foreign owner, without needing root to chown
            st = real_lstat(path, *a, **k)
            if path != self.new:
                return st
            fields = list(st)
            fields[4] = 31337                                      # st_uid
            return os.stat_result(fields)
        with mock.patch("pwd.getpwnam", return_value=pw), mock.patch.object(state_dir.os, "lstat", lstat), \
                mock.patch.object(state_dir.os, "chown") as chown:
            self.assertEqual(state_dir.prepare(self.old), [])
        chown.assert_not_called()                                  # left exactly as found, not forced to the account

    def test_an_unexpected_error_never_raises_either(self):
        with mock.patch("pwd.getpwnam", side_effect=KeyError("no such user")):
            self.assertEqual(state_dir.prepare(self.old), [])

    def test_a_planted_link_and_an_existing_file_are_left(self):
        secret = os.path.join(os.path.dirname(self.old), "secret")
        with open(secret, "w") as f:
            f.write("x")
        os.symlink(secret, os.path.join(self.old, "agent_proposals.json"))
        os.mkdir(self.new, 0o700)
        with open(os.path.join(self.new, "state.json"), "w") as f:
            f.write("newer")
        moved = state_dir.migrate(self.old)
        self.assertNotIn("agent_proposals.json", moved)
        self.assertNotIn("state.json", moved)
        self.assertEqual(open(os.path.join(self.new, "state.json")).read(), "newer")
        self.assertTrue(os.path.exists(secret))

    def test_a_race_that_swaps_the_file_for_a_link_during_the_move_is_caught(self):
        """The owner of LEGACY (the server's own user) could swap `source` for a symlink between the lstat check
        and the actual move; shutil.move is mocked to produce exactly that outcome, standing in for the race."""
        os.mkdir(self.new, 0o700)
        secret = os.path.join(os.path.dirname(self.old), "secret")
        with open(secret, "w") as f:
            f.write("x")

        def _raced_move(source, target):
            os.unlink(source)
            os.symlink(secret, target)

        with mock.patch.object(state_dir.shutil, "move", side_effect=_raced_move):
            moved = state_dir.migrate(self.old)
        self.assertNotIn("state.json", moved)
        self.assertFalse(os.path.lexists(os.path.join(self.new, "state.json")), "the link must not be left behind")
        self.assertTrue(os.path.exists(secret))

    def test_files_of_another_user_stay(self):
        real = os.geteuid()
        os.mkdir(self.new, 0o700)
        with mock.patch.object(state_dir.os, "geteuid", return_value=real + 1):
            self.assertEqual(state_dir.migrate(self.old), [])

    def test_nothing_moves_on_an_old_aegis_sensor(self):
        """No VERSION file at all is an Aegis old enough not to have one - still blocked."""
        os.mkdir(self.aegis)
        self.assertEqual(state_dir.migrate(self.old), [])
        self.assertEqual(state_dir.resolve(self.old), self.old)

    def test_nothing_moves_on_aegis_below_006(self):
        os.mkdir(self.aegis)
        with open(os.path.join(self.aegis, "VERSION"), "w") as f:
            f.write("2026.12.005")
        self.assertEqual(state_dir.migrate(self.old), [])

    def test_migrates_on_aegis_006_and_up(self):
        """Aegis 2026.12.006+ has its own CAP_DAC_READ_SEARCH and does not need the token kept on the old path."""
        os.mkdir(self.aegis)
        with open(os.path.join(self.aegis, "VERSION"), "w") as f:
            f.write("2026.12.006")
        moved = state_dir.migrate(self.old)
        self.assertIn("agent_token", moved)

    def test_another_directory_is_not_touched(self):
        other = tempfile.mkdtemp()
        self.assertEqual(state_dir.migrate(other), [])
        self.assertEqual(state_dir.resolve(other), other)
        self.assertFalse(os.path.exists(self.new))


if __name__ == "__main__":
    unittest.main()


class ConfigReadableTest(unittest.TestCase):
    """A provisioning tool set the configuration to root:root and the agent could not start after a reboot."""

    def _run(self, uid=0, gid=0, mode=0o640, kind=0o100000, nlink=1):
        from unittest import mock
        import state_dir
        st = mock.Mock(st_mode=kind | mode, st_uid=uid, st_gid=gid, st_nlink=nlink)
        with mock.patch("grp.getgrnam", return_value=mock.Mock(gr_gid=182)), \
                mock.patch("os.lstat", return_value=st), mock.patch("os.chown") as chown, \
                mock.patch("os.chmod") as chmod:
            return state_dir.ensure_config_readable("/etc/sentinel/agent_config.yaml"), chown, chmod

    def test_root_group_is_handed_to_the_agent(self):
        changed, chown, chmod = self._run()
        self.assertTrue(changed)
        chown.assert_called_once_with("/etc/sentinel/agent_config.yaml", -1, 182, follow_symlinks=False)
        chmod.assert_called_once_with("/etc/sentinel/agent_config.yaml", 0o640)

    def test_owner_only_and_world_bits_are_corrected(self):
        self.assertEqual(self._run(mode=0o600)[2].call_args[0][1], 0o640)
        self.assertEqual(self._run(mode=0o666)[2].call_args[0][1], 0o640)

    def test_correct_file_link_or_foreign_owner_is_left_alone(self):
        for kw in ({"gid": 182}, {"kind": 0o120000}, {"uid": 1000}, {"nlink": 2}):
            changed, chown, chmod = self._run(**kw)
            self.assertFalse(changed, kw)
            chown.assert_not_called()
            chmod.assert_not_called()
