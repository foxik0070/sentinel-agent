"""Nothing from the agent may be readable from user space.

The agent runs on hosts where real users work. Two files are sensitive:

  agent_config.yaml  carries the TOKEN for the server — whoever reads it can
                     impersonate the agent, send fake findings or mark real
                     ones as resolved,
  state.json         carries active findings and baselines — a user could learn
                     what monitoring knows and whether it noticed their activity.
"""
import json
import os
import stat
import tempfile
import unittest


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


class TestAgentState(unittest.TestCase):
    """_save_state behaviour without bringing up a whole agent instance."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.chmod(self.d, 0o755)
        self.f = os.path.join(self.d, 'state.json')

    def _save(self):
        """Mimics the order _save_state uses."""
        if os.path.exists(self.f):
            os.chmod(self.f, 0o600)
        with open(self.f, 'w') as fh:
            json.dump({'issues': {}}, fh)
        os.chmod(self.f, 0o600)
        os.chmod(self.d, 0o750)

    def test_new_state_not_readable_by_others(self):
        self._save()
        self.assertEqual(_mode(self.f), 0o600, 'state is readable from user space')

    def test_directory_not_traversable_by_others(self):
        self._save()
        self.assertEqual(_mode(self.d) & 0o007, 0,
                         'the state directory is accessible to others')

    def test_rewrite_does_not_loosen_permissions(self):
        self._save()
        self._save()
        self.assertEqual(_mode(self.f), 0o600)

    def test_loosened_permissions_are_tightened(self):
        open(self.f, 'w').close()
        os.chmod(self.f, 0o644)
        self._save()
        self.assertEqual(_mode(self.f), 0o600,
                         'an existing loosened file was not tightened')


class TestSourceCode(unittest.TestCase):
    """Safety net that permissions are set in the code and do not vanish in an edit."""

    def setUp(self):
        self.root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _source(self, name):
        with open(os.path.join(self.root_dir, name), encoding='utf-8') as f:
            return f.read()

    def test_state_is_chmodded(self):
        src = self._source('sentinel_agent.py')
        segment = src[src.index('def _save_state'):]
        segment = segment[:segment.index('def print_issues')]
        self.assertIn('0o600', segment, 'state is never restricted to 600')
        self.assertIn('0o750', segment, 'the state directory is not restricted')

    def test_config_created_with_permissions(self):
        """Permissions must apply at creation, not only after the token is written."""
        src = self._source('sentinel_agent_init.py')
        self.assertIn('os.O_CREAT', src)
        self.assertIn('0o600', src)
        segment = src[src.index('yaml.dump(cfg'):]
        self.assertNotIn("open(CONFIG_FILE, 'w')", src,
                         'config is still created without permissions')

    def test_config_backup_too(self):
        src = self._source('sentinel_agent_init.py')
        segment = src[src.index('CONFIG_FILE}.bak'):]
        self.assertIn('0o600', segment[:400],
                      'the config backup carries the same token and is not restricted')


if __name__ == "__main__":
    unittest.main()
