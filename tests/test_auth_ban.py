"""Brute-force bans: plan, gate, execution result and the CRITICAL finding that only a person closes."""
import os
import sys
import tempfile
import unittest
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from checks import response as R  # noqa: E402
from checks import apply_severity_policy  # noqa: E402
from checks.security import SecurityChecks  # noqa: E402
from checks.selfprotect import SelfProtectChecks  # noqa: E402

CFG = {"mode": "dry_run", "protected_networks": ["10.0.0.0/8"],
       "playbooks": {"auth_failures_ban": {"mode": "execute", "threshold": 100}}, "never_lock": {"users": []}}


class TestPlan(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(R, "protected_reason", side_effect=lambda ip, cfg=None: R.protected_reason.__wrapped__(ip, cfg) if False else ("protected network" if ip.startswith("10.") else ""))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_threshold_protected_and_already_banned(self):
        plan = R.build_ban_plan({"203.0.113.5": 250, "203.0.113.6": 99, "10.1.1.1": 900, "203.0.113.7": 100, "203.0.113.8": 400}, "h", CFG, already={"203.0.113.8"})
        self.assertEqual(plan["steps"][0]["ips"], ["203.0.113.5", "203.0.113.7"])           # most failures first
        self.assertTrue(any("10.1.1.1" in s for s in plan["skipped"]))
        self.assertEqual((plan["playbook"], plan["mode"]), ("auth_failures_ban", "execute"))

    def test_nothing_to_do_gives_an_empty_plan(self):
        self.assertEqual(R.build_ban_plan({"203.0.113.5": 5}, "h", CFG)["steps"], [])

    def test_per_cycle_cap_and_bad_numbers(self):
        cfg = {"playbooks": {"auth_failures_ban": {"threshold": 1, "max_per_cycle": 2}}}
        plan = R.build_ban_plan({"203.0.113.%d" % i: 10 + i for i in range(1, 6)}, "h", cfg)
        self.assertEqual(len(plan["steps"][0]["ips"]), 2)
        bad = R.build_ban_plan({"203.0.113.1": 999}, "h", {"playbooks": {"auth_failures_ban": {"threshold": "many"}}})
        self.assertEqual(bad["steps"], [])

    def test_banned_ips_reads_the_result(self):
        res = {"steps": [{"step": "ban_source_ips", "ip": "a", "rc": 0}, {"step": "ban_source_ips", "ip": "b", "rc": 4},
                         {"step": "ban_source_ips", "ip": "c", "rc": 0, "skipped": "x"}, {"step": "lock_shell", "rc": 0}]}
        self.assertEqual(R.banned_ips(res), (["a"], ["b"]))


class TestGate(unittest.TestCase):
    @pytest.mark.usefixtures("as_root")
    def test_dry_run_runs_nothing_and_an_empty_never_lock_does_not_stop_a_ban(self):
        plan = {"playbook": "auth_failures_ban", "steps": [{"step": "ban_source_ips", "ips": ["203.0.113.5"]}]}
        dry = {"playbooks": {"auth_failures_ban": {"mode": "dry_run"}}}
        with mock.patch.object(R, "_run") as run:
            r = R.apply_plan(plan, dry)
            self.assertFalse(r["executed"]); run.assert_not_called()
        live = {"playbooks": {"auth_failures_ban": {"mode": "execute"}}, "never_lock": {"users": []}, "fail2ban_jails": ["j1"]}
        with mock.patch.object(R, "_run", return_value=(0, "1")) as run, mock.patch.object(R, "protected_reason", return_value=""), \
                mock.patch.object(R, "_jail_exists", return_value=True):
            r = R.apply_plan(plan, live)
            self.assertTrue(r["executed"]); self.assertEqual(R.banned_ips(r), (["203.0.113.5"], []))
            cmd = run.call_args[0][0]; self.assertIn("j1", cmd); self.assertEqual(cmd[-1], "203.0.113.5")

    def test_the_pause_switch_stops_a_ban(self):
        plan = {"playbook": "auth_failures_ban", "steps": [{"step": "ban_source_ips", "ips": ["203.0.113.5"]}]}
        live = {"playbooks": {"auth_failures_ban": {"mode": "execute"}}}
        R.set_paused(True)
        try:
            with mock.patch.object(R, "_run") as run:
                self.assertFalse(R.apply_plan(plan, live)["executed"]); run.assert_not_called()
        finally:
            R.set_paused(False)

    def test_an_account_playbook_still_needs_never_lock_users(self):
        plan = {"playbook": "compromised_account", "steps": [{"step": "lock_shell", "files": []}]}
        r = R.apply_plan(plan, {"mode": "execute", "never_lock": {"users": []}})
        self.assertFalse(r["executed"])


class Agent(SecurityChecks, SelfProtectChecks):
    def __init__(self, tmp, pb):
        self.hostname = "h"
        self.config = {"agent_core": {"state_file": os.path.join(tmp, "state.json")},
                       "checks": {"security": {"auto_response": {"playbooks": {"auth_failures_ban": pb}} if pb is not None else {}}}}
        self.last_reported_states = {}

    def should_report(self, key, msg):
        if self.last_reported_states.get(key) == msg:
            return False
        self.last_reported_states[key] = msg
        return True


class TestFinding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_not_configured_does_nothing(self):
        self.assertEqual(Agent(self.tmp, None)._auth_ban({"203.0.113.5": 999}), [])

    def test_a_ban_raises_critical_which_stays_and_turns_ok_after_a_day(self):
        a = Agent(self.tmp, {"mode": "execute", "threshold": 100})
        res = {"executed": True, "steps": [{"step": "ban_source_ips", "ip": "203.0.113.5", "rc": 0}]}
        with mock.patch.object(R, "apply_plan", return_value=res), mock.patch.object(R, "protected_reason", return_value=""):
            ev = a._auth_ban({"203.0.113.5": 500})
        self.assertEqual([(e["plugin"], e["target"], e["status"]) for e in ev], [("agent_security_auth_ban", "blocked", "CRITICAL")])
        self.assertEqual(ev[0]["severity"], "critical")
        self.assertIn("203.0.113.5", ev[0]["message"]); self.assertIn("A person must review", ev[0]["message"])
        self.assertEqual(apply_severity_policy(dict(ev[0]))["status"], "CRITICAL")        # not lowered by the severity policy
        with mock.patch.object(R, "apply_plan") as ap, mock.patch.object(R, "protected_reason", return_value=""):
            self.assertEqual(a._auth_ban({"203.0.113.5": 500}), [])                           # already banned: no new run, no repeat
            ap.assert_not_called()
        import json
        p = os.path.join(self.tmp, "auth_bans.json")
        d = json.load(open(p)); d["bans"]["203.0.113.5"] -= 25 * 3600; json.dump(d, open(p, "w"))
        ev = a._auth_ban({})
        self.assertEqual(ev, [])                                   # expired bans: silence, the finding waits for a person
        with mock.patch.object(R, "apply_plan", return_value=res), mock.patch.object(R, "protected_reason", return_value=""):
            self.assertEqual([e["status"] for e in a._auth_ban({"203.0.113.5": 500})], ["CRITICAL"])   # banned again: reported again

    def test_a_source_whose_ban_ran_out_is_banned_again(self):
        a = Agent(self.tmp, {"mode": "execute", "threshold": 100})
        res = {"executed": True, "steps": [{"step": "ban_source_ips", "ip": "203.0.113.5", "rc": 0, "jail": "sshd"}]}
        def jail(listed):
            return lambda args: "Banned IP list: %s" % listed if args[0] == "status" else ""
        a._fail2ban = jail("203.0.113.5")
        with mock.patch.object(R, "apply_plan", return_value=res), mock.patch.object(R, "protected_reason", return_value=""):
            a._auth_ban({"203.0.113.5": 500})
        with mock.patch.object(R, "apply_plan") as ap, mock.patch.object(R, "protected_reason", return_value=""):
            a._auth_ban({"203.0.113.5": 500})
            ap.assert_not_called()                                 # still in the jail
        a._fail2ban = jail("")                                     # fail2ban let it go after its bantime
        with mock.patch.object(R, "apply_plan", return_value=res) as ap, mock.patch.object(R, "protected_reason", return_value=""):
            a._auth_ban({"203.0.113.5": 500})
            self.assertEqual(ap.call_count, 1)

    def test_dry_run_emits_nothing_and_a_failed_ban_is_a_warning(self):
        a = Agent(self.tmp, {"mode": "dry_run", "threshold": 100})
        with mock.patch.object(R, "protected_reason", return_value=""):
            ev = a._auth_ban({"203.0.113.5": 500})
        self.assertEqual(ev, [])                                   # no ban happened: nothing to report
        b = Agent(tempfile.mkdtemp(), {"mode": "execute", "threshold": 100})
        res = {"executed": True, "steps": [{"step": "ban_source_ips", "ip": "203.0.113.5", "rc": 4, "out": "x"}]}
        with mock.patch.object(R, "apply_plan", return_value=res), mock.patch.object(R, "protected_reason", return_value=""):
            ev = b._auth_ban({"203.0.113.5": 500})
        self.assertEqual([(e["plugin"], e["status"]) for e in ev if e["status"] != "OK"], [("agent_security_auth_ban_failed", "WARNING")])


if __name__ == "__main__":
    unittest.main()
