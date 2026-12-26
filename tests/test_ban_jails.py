"""The ban goes into every ssh jail of the machine (e.g. ssh-remote + ssh-local, no sshd)."""
from unittest import mock

import pytest

from checks import response

STATUS = "Status\n|- Number of jail:\t2\n`- Jail list:\tssh-remote, ssh-local\n"


def _status(*a, **k):
    return mock.Mock(stdout=STATUS, returncode=0)


def test_default_all_ssh_jails():
    with mock.patch("checks.response.subprocess.run", side_effect=_status):
        assert response.ban_jails({}) == ["ssh-remote", "ssh-local"]


def test_explicit_list_and_old_key():
    assert response.ban_jails({"fail2ban_jails": ["a", "b"]}) == ["a", "b"]
    assert response.ban_jails({"fail2ban_jail": "sshd"}) == ["sshd"]


@pytest.mark.usefixtures("as_root")
def test_apply_plan_bans_into_both(monkeypatch):
    commands = []
    monkeypatch.setattr(response.os.path, "exists", lambda p: False)
    monkeypatch.setattr(response, "own_addresses", lambda: set())
    monkeypatch.setattr(response, "_run", lambda cmd, *a, **k: (commands.append(cmd), (0, "1"))[1])
    cfg = {"never_lock": {"users": ["root"]}, "playbooks": {"test": {"enabled": True, "mode": "execute"}}}
    plan = {"playbook": "test", "steps": [{"step": "ban_source_ips", "ips": ["192.0.2.66"]}]}
    with mock.patch("checks.response.subprocess.run", side_effect=_status), \
         mock.patch.object(response, "mode_of", return_value="execute"):
        v = response.apply_plan(plan, cfg)
    assert [s.get("jail") for s in v["steps"]] == ["ssh-remote", "ssh-local"]
    assert ["fail2ban-client", "set", "ssh-remote", "banip", "192.0.2.66"] in commands
    assert ["fail2ban-client", "set", "ssh-local", "banip", "192.0.2.66"] in commands


def test_timeout_with_ban_in_jail_is_a_warning(monkeypatch):
    monkeypatch.setattr(response.os.path, "exists", lambda p: False)
    monkeypatch.setattr(response, "own_addresses", lambda: set())
    monkeypatch.setattr(response, "_run", lambda cmd, *a, **k: (1, "TimeoutExpired: Command timed out after 15 seconds"))
    def run(cmd, *a, **k):
        if cmd[:2] == ["fail2ban-client", "status"] and len(cmd) == 3:
            return mock.Mock(stdout="|- Banned IP list:\t192.0.2.66\n", returncode=0)
        return mock.Mock(stdout=STATUS, returncode=0)
    cfg = {"never_lock": {"users": ["root"]}}
    plan = {"playbook": "t", "steps": [{"step": "ban_source_ips", "ips": ["192.0.2.66"]}]}
    with mock.patch("checks.response.subprocess.run", side_effect=run), \
         mock.patch.object(response, "mode_of", return_value="execute"):
        v = response.apply_plan(plan, cfg)
    assert all(s["rc"] == 0 and "did not finish" in s["warning"] for s in v["steps"])
