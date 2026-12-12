"""Evidence collection: read-only, always redacted, must never break the finding."""
import os
import tempfile
import unittest
from unittest import mock

from checks import evidence


class TestUserFromPath(unittest.TestCase):
    def test_from_home_path(self):
        self.assertEqual(
            evidence.username_from_path('/home/testuser/.ssh/authorized_keys'),
            'testuser')

    def test_from_cron_path(self):
        self.assertEqual(evidence.username_from_path('/var/spool/cron/testuser'), 'testuser')
        self.assertEqual(
            evidence.username_from_path('/var/spool/cron/crontabs/testuser'), 'testuser')

    def test_root(self):
        self.assertEqual(evidence.username_from_path('/root/.ssh/authorized_keys'), 'root')

    def test_unknown_path(self):
        self.assertIsNone(evidence.username_from_path('/etc/passwd'))
        self.assertIsNone(evidence.username_from_path(''))
        self.assertIsNone(evidence.username_from_path(None))


class TestFileReading(unittest.TestCase):
    def test_content_is_redacted(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write('ssh-ed25519 AAAAC3Nza testuser@workstation\nTOKEN=abcdef123456789\n')
            path = f.name
        try:
            d = evidence.collect(changed_paths=[path], items=['files'])
            content = d['files'][path]
            self.assertNotIn('abcdef123456789', content, 'a secret got into the evidence')
            self.assertIn('ssh-ed25519', content, 'the public key must stay')
        finally:
            os.unlink(path)

    def test_missing_file_does_not_crash(self):
        d = evidence.collect(changed_paths=['/no/such/file'], items=['files'])
        self.assertIn('does not exist', d['files']['/no/such/file'])

    def test_length_limit(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write('\n'.join(f'line {i}' for i in range(500)))
            path = f.name
        try:
            d = evidence.collect(changed_paths=[path], items=['files'])
            self.assertLessEqual(len(d['files'][path].splitlines()),
                                 evidence.MAX_LINES)
        finally:
            os.unlink(path)


class TestResilience(unittest.TestCase):
    """Evidence collection must not break the report of the finding — worse than missing evidence."""

    def test_missing_command_does_not_crash(self):
        with mock.patch('subprocess.run', side_effect=FileNotFoundError):
            d = evidence.collect(username='testuser',
                                 items=['processes', 'connections', 'logins'])
        for k in ('processes', 'connections', 'logins'):
            self.assertIn('not available', d[k])

    def test_timeout_does_not_crash(self):
        import subprocess
        with mock.patch('subprocess.run',
                        side_effect=subprocess.TimeoutExpired('ps', 10)):
            d = evidence.collect(username='testuser', items=['processes'])
        self.assertIn('did not finish', d['processes'])

    def test_unexpected_exception_does_not_crash(self):
        with mock.patch('subprocess.run', side_effect=RuntimeError('something')):
            d = evidence.collect(username='testuser', items=['processes'])
        self.assertIn('failed', d['processes'])

    def test_empty_input(self):
        d = evidence.collect()
        self.assertEqual(d['collected_for'], '<unknown>')
        self.assertNotIn('files', d)


class TestItemSelection(unittest.TestCase):
    def test_collects_only_chosen(self):
        with mock.patch('subprocess.run', side_effect=FileNotFoundError):
            d = evidence.collect(username='testuser', items=['connections'])
        self.assertIn('connections', d)
        for k in ('processes', 'logins', 'crontab'):
            self.assertNotIn(k, d)

    def test_crontab_only_with_known_user(self):
        with mock.patch('subprocess.run', side_effect=FileNotFoundError):
            d = evidence.collect(items=['crontab'])
        self.assertNotIn('crontab', d, 'crontab makes no sense without a user')


class TestReadOnly(unittest.TestCase):
    """Safeguard that the module really only reads.

    The first version of this test searched the whole file for forbidden words
    and tripped over the word "kill" in its own docstring. So the code tree is
    checked, not the text: every subprocess.run must run a program from the
    read-only list, and no file is opened for writing.
    """

    READ_ONLY = {'ps', 'ss', 'last', 'crontab', 'who', 'id', 'stat'}

    def setUp(self):
        import ast
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), 'checks', 'evidence.py')
        self.tree = ast.parse(open(path, encoding='utf-8').read())
        self.ast = ast

    def _calls(self):
        for n in self.ast.walk(self.tree):
            if isinstance(n, self.ast.Call):
                yield n

    def test_runs_only_read_only_programs(self):
        """Argv is passed to the _command wrapper as a literal list, so the
        program can be checked statically right there."""
        found = 0
        for n in self._calls():
            if getattr(n.func, 'id', '') != '_command':
                continue
            found += 1
            argv = n.args[0]
            self.assertIsInstance(argv, (self.ast.List, self.ast.BinOp),
                                  'argv must be a literal list')
            lst = argv.left if isinstance(argv, self.ast.BinOp) else argv
            first = lst.elts[0]
            self.assertIsInstance(first, self.ast.Constant)
            self.assertIn(first.value, self.READ_ONLY,
                          f"an unexpected program is run: {first.value}")
        self.assertGreaterEqual(found, 3, 'the test found no _command calls')

    def test_single_place_runs_processes(self):
        """More than one subprocess.run would be a path the previous test
        does not check."""
        runs = [n for n in self._calls()
                if getattr(n.func, 'attr', '') == 'run']
        self.assertEqual(len(runs), 1,
                         'only the _command wrapper may run processes')

    def test_never_writes(self):
        for n in self._calls():
            name = getattr(n.func, 'id', getattr(n.func, 'attr', ''))
            if name != 'open':
                continue
            modes = [a.value for a in n.args[1:]
                     if isinstance(a, self.ast.Constant) and isinstance(a.value, str)]
            modes += [k.value.value for k in n.keywords
                      if k.arg == 'mode' and isinstance(k.value, self.ast.Constant)]
            for r in modes:
                self.assertNotIn('w', r, 'a file is opened for writing')
                self.assertNotIn('a', r, 'a file is opened for appending')

    def test_no_shell_calls(self):
        """shell=True would allow anything, including redirection into a file."""
        for n in self._calls():
            for k in n.keywords:
                if k.arg == 'shell':
                    self.assertFalse(getattr(k.value, 'value', False),
                                     'shell=True has no place in a read-only module')


if __name__ == "__main__":
    unittest.main()
