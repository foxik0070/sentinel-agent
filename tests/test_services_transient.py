"""Prechodne stavy systemd: kratke "activating" (oneshot z casovace) neni
vypadek, ale trvale "activating" (cyklus padu a restartu) ano."""
from unittest import mock


def _run(state):
    return mock.Mock(stdout=state + "\n", stderr="", returncode=0)


def _cyklus(agent, stavy, cfg=None):
    agent.config = {"checks": {"services": [{"name": "x.service", **(cfg or {})}],
                               "service_confirm_count": 2}}
    agent.flap_counts = {}
    vysledky = []
    with mock.patch("checks.services.subprocess.run") as run, \
         mock.patch.object(agent, "should_report", return_value=True):
        for st in stavy:
            run.return_value = _run(st)
            vysledky.append([e["status"] for e in agent.check_services()])
    return vysledky


def test_kratke_activating_nic_nehlasi(agent):
    v = _cyklus(agent, ["active", "activating", "active", "activating", "active"])
    assert all(s in ([], ["OK"]) for s in v)
    assert not any("CRITICAL" in s for s in v)


def test_trvale_activating_se_nahlasi(agent):
    v = _cyklus(agent, ["activating"] * 8)
    assert any("CRITICAL" in s for s in v), "cyklus restartu nesmi zapadnout"


def test_limit_lze_nastavit(agent):
    v = _cyklus(agent, ["activating"] * 3, {"transient_limit": 2})
    assert any("CRITICAL" in s for s in v)
