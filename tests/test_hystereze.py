"""Prahy s hysterezi: hodnota kolem prahu nesmi hlaseni otevirat a zavirat."""
from unittest import mock


def _rada(agent, hodnoty, cfg=None):
    return [agent.threshold_status("k", v, 85, 95, cfg) for v in hodnoty]


def test_jedno_mereni_nad_prahem_nic(agent):
    assert _rada(agent, [86, 84, 86, 84]) == ["OK"] * 4


def test_dve_mereni_po_sobe_otevrou(agent):
    assert _rada(agent, [86, 86]) == ["OK", "WARNING"]


def test_zavre_se_az_pod_prah_minus_okraj(agent):
    assert _rada(agent, [90, 90, 84, 81, 79.9]) == ["OK", "WARNING", "WARNING", "WARNING", "OK"]


def test_critical_klesa_pres_warning(agent):
    assert _rada(agent, [96, 96, 92, 89]) == ["OK", "CRITICAL", "CRITICAL", "WARNING"]


def test_nastaveni_z_configu(agent):
    cfg = {"hysteresis": 0, "confirm_count": 1}
    assert _rada(agent, [86, 84], cfg) == ["WARNING", "OK"]


def test_restart_navaze_na_posledni_zpravu(agent):
    agent.last_reported_states = {"k": "Storage target '/' has exceeded warning capacity threshold."}
    assert agent.threshold_status("k", 83, 85, 95) == "WARNING", "po restartu nesmi falesne vyresit"


def test_disk_kontrola_pouziva_hysterezi(agent):
    agent.config = {"checks": {"storage": {"enabled": True, "paths": ["/"]}}}
    st = mock.Mock(f_blocks=100, f_frsize=1, f_bavail=14, f_files=100, f_favail=90)
    stavy = []
    with mock.patch("checks.storage.os.path.exists", return_value=True), \
         mock.patch("checks.storage.os.statvfs", return_value=st), \
         mock.patch.object(agent, "should_report", return_value=True):
        for _ in range(2):
            stavy += [e["status"] for e in agent.check_storage_capacity()]
    assert stavy == ["OK", "WARNING"]
