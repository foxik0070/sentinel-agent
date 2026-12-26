"""Cluster host data for the Supervisor: off by default, every section states or says unknown, never a finding."""
import os
import unittest
from unittest import mock

from checks.cluster_host import ClusterHostChecks, easybuild_test, ipmi_sensors, load_and_uptime, top_users


class Agent(ClusterHostChecks):
    def __init__(self, cfg):
        self.config = {"checks": {"cluster_host": cfg}}


class ClusterHost(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(Agent({}).check_cluster_host(), [])

    def test_never_a_finding_when_on(self):
        a = Agent({"enabled": True})
        self.assertEqual(a.check_cluster_host(), [])
        self.assertIsNotNone(a.pending_cluster_host)
        for section in ("load", "top_users", "ipmi", "easybuild_test"):
            self.assertIn(section, a.pending_cluster_host)
            self.assertIn(a.pending_cluster_host[section]["state"], ("ok", "fail", "unknown"))
            self.assertIn("checked", a.pending_cluster_host[section])

    def test_ipmi_can_be_switched_off(self):
        a = Agent({"enabled": True, "ipmi": False})
        a.check_cluster_host()
        self.assertNotIn("ipmi", a.pending_cluster_host)

    def test_paced_by_interval(self):
        a = Agent({"enabled": True, "interval_sec": 1})
        a.check_cluster_host()
        a.pending_cluster_host = None
        self.assertEqual(a.check_cluster_host(), [])
        self.assertIsNone(a.pending_cluster_host)

    def test_load_and_uptime(self):
        out = load_and_uptime()
        self.assertEqual(out["state"], "ok")
        self.assertGreaterEqual(out["cpus"], 1)
        self.assertIsInstance(out["load1"], float)

    def test_top_users_finds_this_process_or_says_unknown(self):
        out = top_users(threshold_pct=0.0)
        if out["state"] == "ok":
            self.assertTrue(any(u["user"] for u in out["users"]))
            self.assertLessEqual(len(out["users"]), 5)

    def test_ipmi_missing_tool_is_unknown_not_ok(self):
        with mock.patch("subprocess.run", side_effect=FileNotFoundError):
            self.assertEqual(ipmi_sensors()["state"], "unknown")

    def test_ipmi_parses_non_ok_lines(self):
        out = "Temp             | 45 degrees C      | ok\nFan1             | 0 RPM             | lnr\n"
        p = mock.Mock(returncode=0, stdout=out)
        with mock.patch("subprocess.run", return_value=p):
            r = ipmi_sensors()
        self.assertEqual(r["state"], "fail")
        self.assertEqual(r["sensors"], [{"sensor": "Fan1", "value": "0 RPM", "status": "lnr"}])

    def test_easybuild_unset_or_missing_is_unknown(self):
        self.assertEqual(easybuild_test("")["state"], "unknown")
        self.assertEqual(easybuild_test("/no/such/script")["state"], "unknown")

    def test_easybuild_runs_the_configured_script(self):
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
            f.write("#!/bin/sh\necho hello\nexit 0\n")
            path = f.name
        os.chmod(path, 0o755)
        try:
            out = easybuild_test(path)
            self.assertEqual(out["state"], "ok")
            self.assertIn("hello", out["output"])
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
