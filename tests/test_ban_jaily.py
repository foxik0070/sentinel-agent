"""Ban jde do vsech ssh jailu stroje (napr. ssh-remote + ssh-local, sshd neni)."""
from unittest import mock

from checks import response

STATUS = "Status\n|- Number of jail:\t2\n`- Jail list:\tssh-remote, ssh-local\n"


def _status(*a, **k):
    return mock.Mock(stdout=STATUS, returncode=0)


def test_vychozi_vsechny_ssh_jaily():
    with mock.patch("checks.response.subprocess.run", side_effect=_status):
        assert response.jaily_pro_ban({}) == ["ssh-remote", "ssh-local"]


def test_vyslovny_seznam_a_stary_klic():
    assert response.jaily_pro_ban({"fail2ban_jails": ["a", "b"]}) == ["a", "b"]
    assert response.jaily_pro_ban({"fail2ban_jail": "sshd"}) == ["sshd"]


def test_apply_plan_banuje_do_obou(monkeypatch):
    prikazy = []
    monkeypatch.setattr(response.os.path, "exists", lambda p: False)
    monkeypatch.setattr(response, "vlastni_adresy", lambda: set())
    monkeypatch.setattr(response, "_run", lambda cmd, *a, **k: (prikazy.append(cmd), (0, "1"))[1])
    cfg = {"never_lock": {"users": ["root"]}, "playbooks": {"test": {"enabled": True, "mode": "execute"}}}
    plan = {"playbook": "test", "steps": [{"step": "ban_source_ips", "ips": ["192.0.2.66"]}]}
    with mock.patch("checks.response.subprocess.run", side_effect=_status), \
         mock.patch.object(response, "mode_of", return_value="execute"):
        v = response.apply_plan(plan, cfg)
    assert [s.get("jail") for s in v["steps"]] == ["ssh-remote", "ssh-local"]
    assert ["fail2ban-client", "set", "ssh-remote", "banip", "192.0.2.66"] in prikazy
    assert ["fail2ban-client", "set", "ssh-local", "banip", "192.0.2.66"] in prikazy


def test_timeout_s_banem_v_jailu_je_varovani(monkeypatch):
    monkeypatch.setattr(response.os.path, "exists", lambda p: False)
    monkeypatch.setattr(response, "vlastni_adresy", lambda: set())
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
    assert all(s["rc"] == 0 and "akce jailu nedobehla" in s["warning"] for s in v["steps"])
