"""Selhane jednotky systemd se hlasi podle zavaznosti (low/medium/high/critical)."""
from unittest import mock

from checks.system import zavaznost_jednotky


def test_vychozi_urovne():
    assert zavaznost_jednotky("dnf-makecache.service") == "low"
    assert zavaznost_jednotky("apt-daily-upgrade.service") == "low"
    assert zavaznost_jednotky("sshd.service") == "critical"
    assert zavaznost_jednotky("mnt-proj1.mount") == "high"
    assert zavaznost_jednotky("moje-aplikace.service") == "medium"


def test_hlidane_sluzby_z_configu_jsou_high():
    assert zavaznost_jednotky("munge.service", sluzby={"munge.service"}) == "high"


def test_vlastni_vzory_maji_prednost():
    vlastni = {"critical": ["munge.service"], "low": ["bluemap-*.service"]}
    assert zavaznost_jednotky("munge.service", vlastni, {"munge.service"}) == "critical"
    assert zavaznost_jednotky("bluemap-render.service", vlastni) == "low"
    assert zavaznost_jednotky("sshd.service", vlastni) == "critical", "vychozi zustavaji"


def _cyklus(agent, units, cfg=None):
    agent.config = {"checks": {"system": dict({"monitor_global_systemd": True}, **(cfg or {})),
                               "services": [{"name": "munge"}]}}
    agent.last_reported_states = {}
    out = "".join("%s loaded failed failed x\n" % u for u in units)
    with mock.patch("checks.system.subprocess.run", return_value=mock.Mock(stdout=out)):
        return agent.check_global_systemd_failures()


def test_udalost_nese_nejvyssi_zavaznost(agent):
    ev = _cyklus(agent, ["dnf-makecache.service", "munge.service"])
    assert ev[0]["severity"] == "high" and ev[0]["status"] == "WARNING"
    assert ev[0]["params"]["units"] == {"high": ["munge.service"], "low": ["dnf-makecache.service"]}
    assert ev[0]["message"] == "Failed systemd units: high: munge.service; low: dnf-makecache.service"


def test_jen_rutinni_uloha_je_low(agent):
    ev = _cyklus(agent, ["dnf-makecache.service"])
    assert ev[0]["severity"] == "low"
