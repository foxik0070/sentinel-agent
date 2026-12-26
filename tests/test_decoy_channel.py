"""The reporter's decoy channel: one operation, nothing else."""
import json
import os
import stat
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import root_helper  # noqa: E402


class DecoyChannelTest(unittest.TestCase):

    def _ask(self, request, **kw):
        return root_helper.handle(json.dumps(request), **kw)

    def test_only_the_decoy_is_known(self):
        for op in ("respond", "kill_ai", "listening", "command", "file_content", "fim_scan", "processes"):
            answer = self._ask({"op": op}, decoy=True)
            self.assertFalse(answer["ok"], op)
        self.assertFalse(self._ask({"op": "decoy", "args": {"path": "/tmp/x"}}, decoy=True)["ok"])
        self.assertFalse(self._ask({"op": "respond", "args": {}}, decoy=True)["ok"])

    def test_where_the_agent_runs_the_reporter_gets_nothing(self):
        with mock.patch.object(root_helper, "_agent_runs_here", return_value=True), \
                mock.patch.object(root_helper, "decoy_file") as decoy:
            self.assertEqual(self._ask({"op": "decoy"}, decoy=True), {"ok": True, "data": []})
            decoy.assert_not_called()

    def test_reporter_config_is_trusted_only_when_root_owns_it(self):
        for uid, mode, trusted in ((0, 0o600, True), (0, 0o620, False), (1000, 0o600, False)):
            st = mock.Mock(st_mode=stat.S_IFREG | mode, st_uid=uid)
            with mock.patch("os.lstat", return_value=st), \
                    mock.patch("builtins.open", mock.mock_open(read_data="checks: {decoy: {enabled: false}}")), \
                    mock.patch.object(root_helper, "_read_config", return_value={"fallback": True}):
                if trusted:
                    self.assertNotIn("fallback", root_helper._reporter_config())
                else:                      # never silently replaced by defaults
                    with self.assertRaises(ValueError):
                        root_helper._reporter_config()

    def test_reporter_uses_the_decoy_socket_and_the_agent_the_action_one(self):
        from checks.decoy import DecoyChecks
        for kind, path in (("overwatch", root_helper.DECOY_SOCKET), (None, root_helper.ACT_SOCKET)):
            check = DecoyChecks()
            check.kind = kind
            with mock.patch("os.geteuid", return_value=1000), mock.patch.object(root_helper, "ask") as ask:
                check.check_decoy_file()
            ask.assert_called_once_with("decoy", path=path)

    def test_socket_unit_and_package(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "service", "sentinel-agent-decoy.socket")) as f:
            unit = f.read()
        self.assertIn("SocketGroup=sentinel-helper-clients", unit)
        self.assertIn("SocketMode=0660", unit)
        with open(os.path.join(root, "service", "sentinel-agent-decoy@.service")) as f:
            self.assertIn("root_helper.py --decoy", f.read())


class ReporterGuardsTest(unittest.TestCase):
    def test_a_test_run_of_a_reporter_does_not_ask(self):
        from unittest import mock
        import root_helper
        from checks.decoy import DecoyChecks
        check = DecoyChecks()
        check.kind, check.dry = "overwatch", True
        with mock.patch.object(root_helper, "ask") as ask:
            self.assertEqual(check.check_decoy_file(), [])
        ask.assert_not_called()

    def test_a_reporter_asks_the_helper_even_as_root(self):
        from unittest import mock
        import root_helper
        from checks.decoy import DecoyChecks
        check = DecoyChecks()
        check.kind = "overwatch"
        with mock.patch("os.geteuid", return_value=0), mock.patch.object(root_helper, "ask", return_value=[]) as ask:
            check.check_decoy_file()
        ask.assert_called_once_with("decoy", path=root_helper.DECOY_SOCKET)

    def test_unknown_agent_state_and_untrusted_config_do_nothing(self):
        from unittest import mock
        import root_helper
        with mock.patch("subprocess.run", side_effect=OSError("no systemctl")):
            self.assertTrue(root_helper._agent_runs_here())
        st = mock.Mock(st_mode=0o100666, st_uid=0)
        with mock.patch("os.lstat", return_value=st), self.assertRaises(ValueError):
            root_helper._reporter_config()
