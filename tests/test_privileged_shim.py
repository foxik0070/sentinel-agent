"""Without root only listed commands and /proc links go to the helper; everything else is untouched."""
import subprocess
import unittest
from unittest import mock

import privileged_shim as shim
import root_helper as h


class Commands(unittest.TestCase):
    def test_the_list_is_exact(self):
        for ok in (["smartctl", "-A", "/dev/sda"], ["/usr/sbin/sshd", "-T"], ["ss", "-tulpn"], ["fail2ban-client", "status", "sshd"],
                   ["iptables", "-S", "-t", "nat"], ["dmesg"]):
            self.assertTrue(h.command_allowed(ok), ok)
        for bad in (["smartctl", "-A", "/etc/shadow"], ["smartctl", "-A", "/dev/sda", "-x"], ["nft", "flush", "ruleset"],
                    ["iptables", "-F"], ["fail2ban-client", "set", "sshd", "unbanip", "192.0.2.1"], ["cat", "/etc/shadow"],
                    ["ss", "-K"], ["/tmp/ss", "-tulpn"], ["dmesg", "-C"], []):
            self.assertFalse(h.command_allowed(bad), bad)
        with self.assertRaises(ValueError):
            h.command({"argv": ["cat", "/etc/shadow"]})

    def test_the_answer_looks_like_subprocess(self):
        with mock.patch.object(h, "ask", return_value={"rc": 0, "out": "x\n"}) as ask:
            p = shim.run(["ss", "-tulpn"], stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual((p.returncode, p.stdout), (0, "x\n"))
        ask.assert_called_once()

    def test_other_commands_run_here(self):
        with mock.patch.object(h, "ask") as ask:
            self.assertEqual(shim.run(["true"]).returncode, 0)
        ask.assert_not_called()

    def test_proc_links_of_others_come_from_the_helper(self):
        data = {"123": {"exe": "/usr/bin/x", "cwd": "/", "fd": {"3": "socket:[1]"}, "model": None}}
        with mock.patch.object(shim, "_readlink", side_effect=PermissionError), \
             mock.patch.object(shim, "_listdir", side_effect=PermissionError), \
             mock.patch.object(shim, "_processes", return_value=data):
            self.assertEqual(shim.readlink("/proc/123/exe"), "/usr/bin/x")
            self.assertEqual(shim.listdir("/proc/123/fd"), ["3"])
            self.assertEqual(shim.readlink("/proc/123/fd/3"), "socket:[1]")
            with self.assertRaises(PermissionError):
                shim.readlink("/root/x")


if __name__ == "__main__":
    unittest.main()
