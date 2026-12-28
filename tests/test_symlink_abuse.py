"""A user in user space must not be able to abuse the agent as root.

Watched paths lie in directories the user writes to
(/home/<user>/.ssh/authorized_keys, /var/spool/cron/<user>), but the agent
runs as root. A plain open() therefore means the user can plant a symlink and
make the agent read or OVERWRITE any file on the machine.

Verified that it worked: before the fix a symlink to a file with mode 0600
was read in full and its content would have gone to the server.
"""
import errno
import os
import stat
import tempfile
import unittest

from checks import evidence, response, security
from conftest import MONOREPO_BUILD_SH


SECRET_CONTENT = 'CONTENT THAT MUST NOT LEAK\nroot:$6$hash:19000:0:99999:7:::\n'


def _prepare():
    d = tempfile.mkdtemp()
    secret = os.path.join(d, 'root-only')
    with open(secret, 'w') as f:
        f.write(SECRET_CONTENT)
    os.chmod(secret, 0o600)
    planted = os.path.join(d, 'authorized_keys')
    os.symlink(secret, planted)
    return d, secret, planted


class TestEvidenceReading(unittest.TestCase):
    def test_symlink_is_not_read(self):
        d, secret, planted = _prepare()
        v = evidence.collect(changed_paths=[planted], items=['files'])
        content = v['files'][planted]
        self.assertNotIn('MUST NOT LEAK', content,
                         'the symlink target leaked into the evidence')
        self.assertIn('symlink', content.lower())

    def test_symlink_fact_is_recorded(self):
        """That the path is a symlink is a finding by itself — it must not be hidden."""
        d, secret, planted = _prepare()
        content = evidence.collect(changed_paths=[planted], items=['files'])['files'][planted]
        self.assertIn('SUSPICIOUS', content)
        self.assertIn(secret, content, 'where the symlink points is not shown')

    def test_regular_file_is_still_read(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, 'authorized_keys')
        with open(p, 'w') as f:
            f.write('ssh-ed25519 AAAAC3Nza user@workstation\n')
        content = evidence.collect(changed_paths=[p], items=['files'])['files'][p]
        self.assertIn('ssh-ed25519', content)

    def test_directory_is_not_read(self):
        d = tempfile.mkdtemp()
        content = evidence.collect(changed_paths=[d], items=['files'])['files'][d]
        self.assertIn('SUSPICIOUS', content)


class TestLockWrite(unittest.TestCase):
    """Writing is worse than reading: the agent as root would write into someone else's file."""

    def test_symlink_is_not_locked(self):
        d, secret, planted = _prepare()
        bak, error = response._lock_file(planted, 'exit 1\n', 'X', None)
        self.assertIsNone(bak)
        self.assertIn('symlink', error.lower())
        self.assertEqual(open(secret).read(), SECRET_CONTENT,
                         'the symlink target was overwritten')

    def test_foreign_owner_is_not_locked(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, '.bashrc')
        with open(p, 'w') as f:
            f.write('export PATH=$PATH\n')
        own_uid = os.stat(p).st_uid
        bak, error = response._lock_file(p, 'exit 1\n', 'X', own_uid + 12345)
        self.assertIsNone(bak)
        self.assertIn('belongs to uid', error)
        self.assertNotIn('exit 1', open(p).read(), 'the file was changed anyway')

    def test_hardlink_is_not_locked(self):
        d = tempfile.mkdtemp()
        target = os.path.join(d, 'foreign-file')
        with open(target, 'w') as f:
            f.write('original\n')
        p = os.path.join(d, '.bashrc')
        os.link(target, p)
        bak, error = response._lock_file(p, 'exit 1\n', 'X', os.stat(p).st_uid)
        self.assertIsNone(bak)
        self.assertIn('hardlink', error.lower())
        self.assertEqual(open(target).read(), 'original\n')

    def test_regular_file_is_locked_and_backed_up(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, '.bashrc')
        with open(p, 'w') as f:
            f.write('export PATH=$PATH\n')
        bak, error = response._lock_file(p, 'exit 1\n', 'X', os.stat(p).st_uid)
        self.assertIsNone(error)
        self.assertTrue(os.path.isfile(bak))
        self.assertIn('exit 1', open(p).read())
        self.assertIn('export PATH', open(p).read(), 'the original content was lost')
        self.assertEqual(open(bak).read(), 'export PATH=$PATH\n')
        self.assertEqual(oct(os.stat(bak).st_mode)[-3:], '600')

    def test_backup_is_not_overwritten(self):
        """O_EXCL: if the user planted the backup in advance, it must not be written."""
        d = tempfile.mkdtemp()
        p = os.path.join(d, '.bashrc')
        with open(p, 'w') as f:
            f.write('content\n')
        planted = f'{p}.before-lock-X'
        with open(planted, 'w') as f:
            f.write('PLANTED\n')
        bak, error = response._lock_file(p, 'exit 1\n', 'X', os.stat(p).st_uid)
        self.assertIsNone(bak)
        self.assertIsNotNone(error)
        self.assertEqual(open(planted).read(), 'PLANTED\n')


class TestBaselineHashing(unittest.TestCase):
    def test_symlink_is_hashed_as_itself(self):
        d, secret, planted = _prepare()

        class Fake(security.SecurityChecks):
            def __init__(self):
                pass

        h = Fake()._hash_file(planted)
        self.assertTrue(str(h).startswith('symlink:'),
                        'the symlink target was hashed, not the symlink itself')

    def test_change_to_symlink_is_detectable(self):
        """Planting a symlink must change the hash, otherwise the change would hide."""
        d = tempfile.mkdtemp()
        p = os.path.join(d, 'authorized_keys')
        with open(p, 'w') as f:
            f.write('ssh-ed25519 AAAA user@x\n')

        class Fake(security.SecurityChecks):
            def __init__(self):
                pass

        f_ = Fake()
        before = f_._hash_file(p)
        os.unlink(p)
        os.symlink('/etc/hostname', p)
        after = f_._hash_file(p)
        self.assertNotEqual(before, after)


class TestPathsSeparatedFromOptions(unittest.TestCase):
    """A path must not be readable as an option.

    Commands run as an argument list, so there is no shell injection. A path
    starting with a dash could still be taken for an OPTION (e.g. `-R`), a
    class of bug that shows up only once someone later passes a file name
    from user input.
    """

    def test_tail_separate_paths(self):
        import glob
        src = ""
        # The security checks are split into checks/security*.py modules.
        for path in [security.__file__] + sorted(glob.glob(os.path.join(os.path.dirname(security.__file__), "security_*.py"))):
            with open(path, encoding="utf-8") as f:
                src += f.read()
        self.assertNotIn('"lsattr"', src)            # the attribute is asked of the kernel, no command sees the path
        self.assertIn('["tail", "-n", "50", "--", log]', src)

    def test_no_shell_anywhere(self):
        """shell=True would bypass that defence completely."""
        import glob
        root = os.path.dirname(os.path.dirname(os.path.abspath(security.__file__)))
        bad = []
        for path in glob.glob(os.path.join(root, "*.py")) + \
                glob.glob(os.path.join(root, "checks", "*.py")):
            with open(path, encoding="utf-8") as f:
                if "shell=True" in f.read():
                    bad.append(os.path.basename(path))
        self.assertEqual(bad, [], "shell=True: %s" % bad)


class TestAgentVisibility(unittest.TestCase):
    """A user must not learn more about the agent than necessary.

    On a login node everyone has a shell. The code in `/opt/sentinel-agent` was
    readable by everyone, so a user saw what is watched and how. The unit file
    holds no secret and `systemctl cat` shows it anyway: it is 0644, a stricter
    one only made systemd warn on every reload. The services run as root, so tightening permissions breaks nothing.

    It cannot be hidden completely: the process stays in `ps` and systemd lets
    anyone query the unit state. That needs `hidepid=2` on /proc, a change to
    the whole system, not a matter of the package — and this test does not claim it.
    """

    def _build_sh(self):
        if not os.path.isfile(MONOREPO_BUILD_SH):
            self.skipTest("packaging/build.sh exists only in the monorepo")
        with open(MONOREPO_BUILD_SH, encoding="utf-8") as f:
            return f.read()

    def test_package_tightens_permissions(self):
        src = self._build_sh()
        self.assertIn('chmod 644 "$root/usr/lib/systemd/system/$name.service"', src)
        self.assertNotRegex(src, r"(chmod 640|attr\(640)[^\n]*/usr/lib/systemd/system")
        self.assertIn('chmod 750 "$root$dir"', src)



if __name__ == "__main__":
    unittest.main(verbosity=2)
