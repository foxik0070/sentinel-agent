"""S0b (BEZPECNOST-2026-12): root_helper's bulk file-integrity operations, and the checks that consume them
without root - fim_scan/file_content/suid_files/home_ssh_keys, and checks/security_files.py's _fim_scan cache."""
import glob
import os
import tempfile
import unittest
from unittest import mock

import root_helper as h
from checks import security_files


def tree(tmp):
    os.makedirs(os.path.join(tmp, "sudoers.d"))
    with open(os.path.join(tmp, "sudoers.d", "ops"), "w") as f:
        f.write("ops ALL=(ALL) ALL\n")
    with open(os.path.join(tmp, "authorized_keys"), "w") as f:
        f.write("# root's key\n")
    return tmp


class FimScan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        tree(self.tmp)
        self.cfg = {"checks": {"security": {"critical_files_extended": False,
                                             "extra_critical_files": [self.tmp + "/sudoers.d/*"]}}}
        p = mock.patch.object(h, "_config", lambda: self.cfg)
        p.start()
        self.addCleanup(p.stop)

    def test_bulk_scan_hashes_the_extra_critical_pattern(self):
        out = h.fim_scan()
        self.assertIn(self.tmp + "/sudoers.d/ops", out["critical_hashes"])
        self.assertIn(self.tmp + "/sudoers.d/*", out["critical_patterns"])
        self.assertIn("persistence_hashes", out)
        self.assertIn("user_ssh_keys", out)

    def test_file_content_serves_only_a_currently_watched_path(self):
        watched = self.tmp + "/sudoers.d/ops"
        out = h.file_content({"path": watched})
        self.assertEqual(out["text"], "ops ALL=(ALL) ALL\n")
        self.assertIsNotNone(out["mtime"])

    def test_file_content_refuses_an_unwatched_path(self):
        out = h.file_content({"path": "/etc/hostname"})
        self.assertIsNone(out["text"])

    def test_file_content_rejects_bad_args(self):
        for args in ({}, {"path": 5}, {"path": "/x", "extra": 1}):
            with self.assertRaises(ValueError):
                h.file_content(args)


class SuidAndKeys(unittest.TestCase):
    def test_suid_files_runs_find_as_root(self):
        real, seen = security_files.subprocess.Popen, []

        def popen(argv, **kwargs):
            seen.append(argv)
            return real(["printf", r"0 1.5 4755 /usr/bin/sudo\0000 1.5 4755 /usr/bin/passwd\000"], **kwargs)
        with mock.patch.object(security_files.subprocess, "Popen", popen), \
             mock.patch.object(security_files, "HOST_ROOT", "/nonexistent"):
            out = h.suid_files({"mount": "/"})
        self.assertEqual([p for _uid, _at, p in out["files"]], ["/usr/bin/sudo", "/usr/bin/passwd"])
        self.assertIsNone(out["temp"])
        self.assertIn("find", seen[0])

    def test_home_ssh_keys_parses_root_and_home_authorized_keys(self):
        key_line = ("ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAIBd1z8oVzQeKXMMRlXtTP/f1bHxX8gPpFe3Zz8DrlQ6B bob@laptop\n")
        with mock.patch.object(glob, "glob", return_value=["/home/bob/.ssh/authorized_keys"]), \
             mock.patch("checks.filediff.read_keys_file", return_value=[key_line]):
            out = h.home_ssh_keys()
        self.assertEqual(len(out), 1)
        fp, (account, _comment) = next(iter(out.items()))
        self.assertTrue(fp.startswith("SHA256:"))
        self.assertEqual(account, "root")                 # both calls read through the same mocked open()


class AgentSideFimScanCache(unittest.TestCase):
    def test_root_never_delegates(self):
        checks = type("A", (security_files.FileChecks,), {})()
        with mock.patch.object(security_files.os, "geteuid", return_value=0):
            self.assertIsNone(checks._fim_scan())

    def test_without_root_the_scan_is_cached_for_the_cycle(self):
        checks = type("A", (security_files.FileChecks,), {})()
        with mock.patch.object(security_files.os, "geteuid", return_value=1000), \
             mock.patch("checks.privileged", return_value={"critical_hashes": {}}) as priv:
            self.assertEqual(checks._fim_scan(), {"critical_hashes": {}})
            self.assertEqual(checks._fim_scan(), {"critical_hashes": {}})
        priv.assert_called_once()


if __name__ == "__main__":
    unittest.main()
