"""The root helper answers a fixed set of questions, only to root and the agent's user; a few take an args dict,
always validated against an explicit pattern or an independently recomputed set, never trusted from the caller."""
import json
import os
import socket
import threading
import unittest
from unittest import mock

import root_helper as h


class Handle(unittest.TestCase):
    def test_audit_chain_is_a_registered_read_operation(self):
        """checks/audit_log.py calls privileged("audit_chain") - it must actually be answerable, or an
        unprivileged agent silently never verifies the root helper's own reaction log (release-parity check,
        BEZPECNOST-2026-12 S0b: found by comparing full content between root and delegated runs)."""
        import tempfile
        with mock.patch.object(h, "OWN_DIR", tempfile.mkdtemp()):
            out = h.handle(b'{"op":"audit_chain"}')
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["data"]["lines"], 0)

    def test_only_known_operations_without_arguments(self):
        self.assertEqual(h.handle(b'{"op":"ping"}'), {"ok": True, "data": "pong"})
        for bad in (b"", b"x", b"[]", b'{"op":1}', b'{"op":"ping","path":"/etc/shadow"}', b'{"op":"cat /etc/shadow"}',
                    b'{"cmd":"ping"}', b'{"op":"ping"}' + b" " * 5000, b"\xff\xfe"):
            self.assertFalse(h.handle(bad)["ok"], bad)

    def test_an_error_gives_its_name_only(self):
        def boom():
            raise RuntimeError("secret detail")

        with mock.patch.dict(h.OPERATIONS, {"boom": boom}):
            self.assertEqual(h.handle(b'{"op":"boom"}'), {"ok": False, "error": "RuntimeError"})

    def test_accounts_never_carry_a_hash(self):
        shadow = "root:$6$abc$HASHVALUE:1::::::\nbob::1::::::\n"
        real = open
        with mock.patch("builtins.open", lambda p, *a, **k: __import__("io").StringIO(shadow) if p == "/etc/shadow" else real(p, *a, **k)):
            out = json.dumps(h.handle(b'{"op":"accounts"}'))
        self.assertIn("bob", out)
        self.assertNotIn("HASHVALUE", out)


class AllowedUids(unittest.TestCase):
    def test_agent_and_root_when_no_trust_group_exists(self):
        import grp
        import pwd
        with mock.patch.object(pwd, "getpwnam", return_value=mock.Mock(pw_uid=980)), \
             mock.patch.object(grp, "getgrnam", side_effect=KeyError):
            self.assertEqual(h.allowed_uids(), {0, 980})

    def test_group_members_are_trusted_too(self):
        import grp
        import pwd
        users = {"sentinel-agent": 980, "sentinel-overwatch": 988}

        def _getpwnam(name):
            if name not in users:
                raise KeyError(name)
            return mock.Mock(pw_uid=users[name])

        with mock.patch.object(pwd, "getpwnam", side_effect=_getpwnam), \
             mock.patch.object(grp, "getgrnam", return_value=mock.Mock(gr_mem=["sentinel-overwatch", "stale-leftover"])):
            self.assertEqual(h.allowed_uids(), {0, 980, 988})

    def test_no_agent_account_still_trusts_the_group(self):
        import grp
        import pwd
        with mock.patch.object(pwd, "getpwnam", side_effect=KeyError), \
             mock.patch.object(grp, "getgrnam", return_value=mock.Mock(gr_mem=[])):
            self.assertEqual(h.allowed_uids(), {0})


class Socket(unittest.TestCase):
    def _one(self, request, uids):
        a, b = socket.socketpair()
        t = threading.Thread(target=h.serve, args=(a, uids))
        t.start()
        b.sendall(request)
        b.shutdown(socket.SHUT_WR)                         # no further request on this connection
        answer = json.loads(b.recv(65536).decode())
        self.assertIsInstance(answer.pop("pid"), int)      # which process answered (checks/tokenwatch.py)
        t.join(5)
        a.close()
        b.close()
        return answer

    def test_the_peer_is_checked_by_the_kernel(self):
        self.assertEqual(self._one(b'{"op":"ping"}\n', {os.geteuid()}), {"ok": True, "data": "pong"})
        self.assertEqual(self._one(b'{"op":"ping"}\n', {os.geteuid() + 1}), {"ok": False, "error": "not allowed"})

    def test_a_missing_helper_is_no_data(self):
        self.assertIsNone(h.ask("ping", path="/nonexistent/helper.sock"))


class Actions(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.cfg = {"agent_core": {"state_file": os.path.join(self.tmp, "state.json")}, "sentinel_api": {"hostname": "t"},
                    "checks": {"security": {"auto_response": {"mode": "dry_run", "playbooks": {"auth_failures_ban": {}}}}}}
        self.own = os.path.join(self.tmp, "root-own")
        for p in (mock.patch.object(h, "_config", lambda: self.cfg), mock.patch.object(h, "OWN_DIR", self.own)):
            p.start()
            self.addCleanup(p.stop)

    def _act(self, request):
        return h.handle(json.dumps(request).encode(), actions=True)

    def test_read_socket_has_no_actions(self):
        self.assertFalse(h.handle(b'{"op":"respond","args":{}}')["ok"])
        self.assertFalse(h.handle(b'{"op":"decoy"}')["ok"])
        self.assertFalse(h.handle(b'{"op":"kill_ai","args":{"steps":[{"pid":2}]}}')["ok"])

    def test_kill_ai_rejects_bad_steps(self):
        for args in ({}, {"steps": []}, {"steps": "x"}, {"steps": [{"pid": 2}] * 51},
                     {"steps": [{"pid": "2"}]}, {"steps": [{"pid": 1}]}, {"steps": [{"pid": -2}]},
                     {"steps": [{"pid": 2, "user": "../etc"}]}, {"steps": [{"pid": 2, "tool": "rm -rf"}]},
                     {"steps": [{"pid": 2, "start_ticks": "x"}]}, {"steps": [{"pid": 2}], "grace": "x"}):
            self.assertFalse(self._act({"op": "kill_ai", "args": args})["ok"], args)

    def test_kill_ai_forwards_a_clean_plan(self):
        from checks import response, response_ai
        seen = []
        found = [{"pid": 4242, "user": "bob", "tool": "cli", "category": "cli"}]
        cfg = {"response": {"playbooks": {"ai_processes": {"enabled": True}}}}
        with mock.patch.object(h, "_ai_sessions", lambda c: found), mock.patch.object(h, "_config", lambda: cfg), \
                mock.patch.object(response, "_proc_start_ticks", lambda pid: 7), \
                mock.patch.object(response_ai, "apply_ai_plan", lambda plan, cfg, grace=None: seen.append((plan, grace)) or
                                {"executed": True, "steps": []}):
            out = self._act({"op": "kill_ai", "args": {
                "steps": [{"pid": 4242, "start_ticks": 7, "user": "bob", "tool": "cli"}], "grace": 1}})
        self.assertTrue(out["ok"], out)
        plan, grace = seen[0]
        self.assertEqual(plan["steps"], [{"step": "kill_ai_process", "pid": 4242, "start_ticks": 7, "user": "bob",
                                          "tool": "cli", "category": "cli"}])
        self.assertEqual(plan["playbook"], "ai_processes")
        self.assertEqual(grace, 1)

    def test_only_addresses_or_an_account_are_accepted(self):
        for args in ({}, {"playbook": "x"}, {"playbook": "auth_failures_ban", "ips": ["1.2.3.4; rm -rf /"]},
                     {"playbook": "auth_failures_ban", "ips": ["192.0.2.1"] * 21},
                     {"playbook": "auth_failures_ban", "ips": ["192.0.2.1"], "steps": []},
                     {"playbook": "compromised_account", "trigger": "a", "user": "../etc"},
                     {"playbook": "compromised_account", "trigger": "a b", "user": "bob"},
                     {"playbook": "compromised_account", "trigger": "x:y", "user": "bob", "steps": [{"step": "lock_shell"}]}):
            self.assertFalse(self._act({"op": "respond", "args": args})["ok"], args)

    def test_the_root_configuration_decides(self):
        from checks import response
        ran = []
        with mock.patch.object(response, "_run", lambda argv: ran.append(argv) or (0, "")):
            out = self._act({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ["8.8.8.8"]}})
        self.assertTrue(out["ok"], out)
        self.assertFalse(out["data"]["executed"])            # dry_run in the helper's own config
        self.assertEqual(ran, [])

    def test_root_never_writes_where_the_agent_user_can(self):
        p = mock.patch.object(h, "_failed_logins", lambda cfg, ips: {"8.8.8.8": 1000})    # a proven request is counted
        p.start()
        self.addCleanup(p.stop)
        self._act({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ["8.8.8.8"]}})
        self.assertTrue(os.path.exists(os.path.join(self.own, "agent_act_times.json")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "agent_act_times.json")))
        os.chmod(self.own, 0o777)                              # somebody else could write here: refuse
        out = self._act({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ["8.8.8.8"]}})
        self.assertEqual(out, {"ok": False, "error": "RuntimeError"})

    def test_actions_are_counted(self):
        with mock.patch.object(h, "ACTIONS_PER_HOUR", 2):
            self.assertEqual([h._within_limit(self.tmp) for _ in range(3)], [True, True, False])

    def test_an_agent_without_root_hands_an_execution_over(self):
        from checks import response
        cfg = {"mode": "execute", "playbooks": {"auth_failures_ban": {}}}
        plan = {"playbook": "auth_failures_ban", "steps": [{"step": "ban_source_ips", "ips": ["8.8.8.8"]}], "host": "t"}
        with mock.patch.object(response.os, "geteuid", return_value=1000), \
             mock.patch.object(response, "paused_reason", return_value=None), \
             mock.patch.object(h, "ask", return_value={"executed": True, "steps": []}) as ask, \
             mock.patch.object(response, "_run") as run:
            self.assertTrue(response.apply_plan(plan, cfg)["executed"])
        run.assert_not_called()
        self.assertEqual(ask.call_args[1]["args"], {"playbook": "auth_failures_ban", "ips": ["8.8.8.8"]})


if __name__ == "__main__":
    unittest.main()


class Wiring(unittest.TestCase):
    def test_root_never_asks_the_helper(self):
        import checks
        with mock.patch.object(checks.os, "geteuid", return_value=0), mock.patch.object(h, "ask") as ask:
            self.assertIsNone(checks.privileged("accounts"))
            ask.assert_not_called()

    def test_without_root_the_checks_take_the_helpers_answer(self):
        import checks
        from checks import posture
        with mock.patch.object(checks.os, "geteuid", return_value=1000), \
             mock.patch.object(h, "ask", side_effect=lambda op, args=None: {"accounts": {"no_password": ["x"], "uid0": []}}.get(op)):
            self.assertEqual(posture.accounts_state(), {"no_password": ["x"], "uid0": []})

    def test_processes_give_directory_and_model_only(self):
        with mock.patch.dict(os.environ, {"SECRET_TEST_VALUE": "do-not-send"}):
            out = h.processes()
        self.assertIn(str(os.getpid()), out)
        self.assertEqual(set(out[str(os.getpid())]), {"exe", "cwd", "fd", "model", "loginuid", "ssh_src"})
        self.assertNotIn("do-not-send", json.dumps(out))

    def test_processes_loginuid_and_ssh_src_are_narrow(self):
        """Overwatch's "who ran this as root" needs these two, and nothing else of the environment.

        /proc/<pid>/environ is a kernel snapshot at exec time: os.environ in THIS process does not affect it, a
        real subprocess with a chosen environment does."""
        import subprocess
        import time
        env = dict(os.environ, SSH_CONNECTION="203.0.113.5 22 198.51.100.9 22", OTHER_SECRET="do-not-send")
        p = subprocess.Popen(["sleep", "5"], env=env)
        try:
            time.sleep(0.2)
            out = h.processes()[str(p.pid)]
        finally:
            p.terminate()
            p.wait()
        self.assertEqual(out["ssh_src"], "203.0.113.5")
        self.assertIn("loginuid", out)                       # None in a container without a real login session
        self.assertNotIn("do-not-send", json.dumps(out))
