"""Automatic response: safeguards and the execution gate.

The most important claim of this file is that without mode == 'execute'
NOTHING is carried out. Everything else are safeguards that must prevent a
false finding from locking an innocent user or a service account.
"""
import os
import tempfile
import time
import unittest
from unittest import mock

import pytest

from checks import response as r

CFG = {
    'mode': 'dry_run',
    'limits': {'max_per_host_per_hour': 3, 'max_total_per_hour': 10},
    'never_lock': {
        'uid_below': 1000,
        'users': ['root', 'sentinel'],
        'hosts': ['mgmt*'],
    },
    'playbooks': {
        'compromised_account': {
            'triggers': ['persistence:authorized_keys', 'persistence:cron'],
            'steps': ['ban_source_ips', 'lock_shell', 'kill_user_processes'],
            'message': 'Account locked.\nContact the administrator.',
        }
    },
}


class TestMode(unittest.TestCase):
    def test_default_is_dry_run(self):
        self.assertEqual(r.mode_of({}), 'dry_run')
        self.assertEqual(r.mode_of(None), 'dry_run')

    def test_unknown_mode_falls_back_to_dry_run(self):
        self.assertEqual(r.mode_of({'mode': 'nonsense'}), 'dry_run')
        self.assertEqual(r.mode_of({'mode': 'EXECUTE'}), 'execute')


class TestProtectedTargets(unittest.TestCase):
    def test_protected_account(self):
        self.assertIn('protected list', r.is_protected('root', 'node1', CFG))
        self.assertIn('protected list', r.is_protected('sentinel', 'node1', CFG))

    def test_protected_host_wins(self):
        d = r.is_protected('anyone', 'mgmt1.example', CFG)
        self.assertIn('protected pattern', d)

    def test_low_uid(self):
        with mock.patch.object(r, '_uid_of', return_value=0):
            self.assertIn('uid 0', r.is_protected('someone', 'node1', CFG))

    def test_regular_account_not_protected(self):
        with mock.patch.object(r, '_uid_of', return_value=5001):
            self.assertIsNone(r.is_protected('testuser', 'node1', CFG))

    def test_account_missing_from_pwd_is_protected(self):
        """When the uid cannot be checked, nothing is locked: we do not know what account it is."""
        with mock.patch.object(r, '_uid_of', return_value=None):
            self.assertIn('pwd', r.is_protected('unknown', 'node1', CFG))

    def test_no_user(self):
        self.assertIn('cannot be determined', r.is_protected('', 'node1', CFG))


class TestInterventionCap(unittest.TestCase):
    def test_below_cap_passes(self):
        ok, d = r.rate_ok([(time.time(), 'node1')], 'node1', CFG)
        self.assertTrue(ok)
        self.assertIsNone(d)

    def test_per_host_cap(self):
        now = time.time()
        h = [(now, 'node1')] * 3
        ok, d = r.rate_ok(h, 'node1', CFG, now=now)
        self.assertFalse(ok)
        self.assertIn('per-host cap', d)

    def test_cap_of_another_host_does_not_apply(self):
        now = time.time()
        ok, _ = r.rate_ok([(now, 'node1')] * 3, 'node2', CFG, now=now)
        self.assertTrue(ok)

    def test_old_interventions_not_counted(self):
        now = time.time()
        old = [(now - 7200, 'node1')] * 5
        ok, _ = r.rate_ok(old, 'node1', CFG, now=now)
        self.assertTrue(ok, 'interventions older than an hour must not block')

    def test_total_cap(self):
        now = time.time()
        h = [(now, f'node{i}') for i in range(10)]
        ok, d = r.rate_ok(h, 'node99', CFG, now=now)
        self.assertFalse(ok)
        self.assertIn('total cap', d)


class TestExecuteNeedsList(unittest.TestCase):
    def test_empty_list_blocks_execute(self):
        cfg = dict(CFG, never_lock={'users': []})
        self.assertIn('empty', r.execute_allowed(cfg))

    def test_filled_list_allows(self):
        self.assertIsNone(r.execute_allowed(CFG))


class TestPlan(unittest.TestCase):
    def test_unknown_trigger_does_nothing(self):
        p = r.build_plan('something:else', [], 'testuser', 'node1', CFG)
        self.assertEqual(p['steps'], [])
        self.assertTrue(p['skipped'])

    def test_protected_account_does_nothing(self):
        p = r.build_plan('persistence:authorized_keys', [], 'root', 'node1', CFG)
        self.assertEqual(p['steps'], [])

    def test_plan_without_active_ip_continues(self):
        """When the attacker is not logged in, the ban is skipped, the rest is not."""
        with mock.patch.object(r, '_uid_of', return_value=5001), \
             mock.patch.object(r, 'source_ips', return_value=[]):
            p = r.build_plan('persistence:authorized_keys',
                             ['/home/testuser/.ssh/authorized_keys'],
                             'testuser', 'node1', CFG)
        steps = [s['step'] for s in p['steps']]
        self.assertNotIn('ban_source_ips', steps)
        self.assertIn('lock_shell', steps)
        self.assertIn('kill_user_processes', steps)
        self.assertTrue(any('active session' in s for s in p['skipped']))

    def test_plan_with_ip(self):
        with mock.patch.object(r, '_uid_of', return_value=5001), \
             mock.patch.object(r, 'source_ips', return_value=['203.0.113.9']):
            p = r.build_plan('persistence:authorized_keys', [], 'testuser', 'node1', CFG)
        ban = [s for s in p['steps'] if s['step'] == 'ban_source_ips'][0]
        self.assertEqual(ban['ips'], ['203.0.113.9'])


class TestExecutionGate(unittest.TestCase):
    """The core of this file."""

    def _plan(self):
        with mock.patch.object(r, '_uid_of', return_value=5001), \
             mock.patch.object(r, 'source_ips', return_value=['203.0.113.9']):
            return r.build_plan('persistence:authorized_keys', [],
                                'testuser', 'node1', CFG)

    def test_dry_run_runs_nothing(self):
        with mock.patch.object(r, '_run') as run:
            v = r.apply_plan(self._plan(), CFG)
        run.assert_not_called()
        self.assertFalse(v['executed'])
        self.assertIn('dry_run', v['refused'])
        self.assertTrue(v['would'], 'dry_run must say what would happen')

    def test_log_only_runs_nothing(self):
        cfg = dict(CFG, mode='log_only')
        with mock.patch.object(r, '_run') as run:
            v = r.apply_plan(self._plan(), cfg)
        run.assert_not_called()
        self.assertFalse(v['executed'])

    def test_execute_without_list_runs_nothing(self):
        pb = dict(CFG['playbooks']['compromised_account'], mode='execute',      # switched on for itself
                  live_triggers=['persistence:authorized_keys'])
        cfg = dict(CFG, never_lock={'users': []}, playbooks={'compromised_account': pb})
        with mock.patch.object(r, '_run') as run:
            v = r.apply_plan(self._plan(), cfg)
        run.assert_not_called()
        self.assertFalse(v['executed'])
        self.assertIn('empty', v['refused'])

    def test_empty_plan_runs_nothing(self):
        cfg = dict(CFG, mode='execute')
        with mock.patch.object(r, '_run') as run:
            v = r.apply_plan({'steps': [], 'skipped': ['protected account']}, cfg)
        run.assert_not_called()
        self.assertIn('empty', v['refused'])


class TestLockAndUndo(unittest.TestCase):
    def test_block_ends_the_shell(self):
        b = r.lock_block('Account locked.', 'AGENT|node1|test')
        self.assertIn('exit 1', b)
        self.assertIn(r.LOCK_MARKER, b)
        self.assertIn('AGENT|node1|test', b, 'the finding reference is missing')

    def test_block_resists_injection(self):
        """The message from the configuration goes into a shell, so it must be quoted.

        Not tested by the look of the text: the first version of this test
        "normalised" a correct escape sequence by itself and declared a safe
        block unsafe. So the block is RUN and the planted command is checked
        to have done nothing.
        """
        import subprocess as sp
        d = tempfile.mkdtemp()
        proof = os.path.join(d, 'passed')
        message = f"text'; touch {proof}; echo 'more"
        script = os.path.join(d, 'block.sh')
        with open(script, 'w') as f:
            f.write(r.lock_block(message, ''))
        sp.run(['bash', script], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
        self.assertFalse(os.path.exists(proof),
                         'the command planted in the message was executed')

    def test_block_is_valid_shell(self):
        import subprocess as sp
        d = tempfile.mkdtemp()
        script = os.path.join(d, 'block.sh')
        with open(script, 'w') as f:
            f.write(r.lock_block("something'; rm -rf /; echo '", 'X'))
        p = sp.run(['bash', '-n', script], stdout=sp.PIPE, stderr=sp.STDOUT,
                   text=True, timeout=20)
        self.assertEqual(p.returncode, 0, f'the block is not valid shell: {p.stdout}')

    def test_undo_restores_backups(self):
        s = r.undo_script('testuser', {'/home/testuser/.bashrc':
                                       '/home/testuser/.bashrc.before-lock-X'})
        self.assertIn("runuser -u 'testuser' --", s)
        self.assertIn('.before-lock-X', s)
        self.assertIn('set -euo pipefail', s)

    def test_undo_reminds_to_unban_ips(self):
        s = r.undo_script('testuser', {})
        self.assertIn('unban', s, 'undo must say that IPs are unbanned separately')

    @pytest.mark.usefixtures("as_root")
    def test_execute_locks_and_writes_undo(self):
        d = tempfile.mkdtemp()
        rc = os.path.join(d, '.bashrc')
        with open(rc, 'w') as f:
            f.write('export PATH=$PATH\n')
        import pwd
        plan = {'user': pwd.getpwuid(os.getuid()).pw_name, 'steps': [
            {'step': 'lock_shell', 'files': [rc], 'message': 'Locked.'}]}
        cfg = dict(CFG, mode='execute')
        v = r.apply_plan(plan, cfg, reference='X1', undo_dir=d)
        self.assertTrue(v['executed'])
        content = open(rc).read()
        self.assertIn('exit 1', content)
        self.assertIn('export PATH', content, 'the original content must not be lost')
        self.assertTrue(os.path.isfile(v['undo']))
        self.assertEqual(oct(os.stat(v['undo']).st_mode)[-3:], '700')
        # undo really restores the original state
        import subprocess as sp
        sp.run(['bash', v['undo']], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
        self.assertNotIn('exit 1', open(rc).read())


if __name__ == "__main__":
    unittest.main()
