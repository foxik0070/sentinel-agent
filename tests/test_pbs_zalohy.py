"""Kontrola zaloh PBS: zastarale a chybejici skupiny, limit po datastore."""
import os
from datetime import datetime, timedelta, timezone
from unittest import mock


def _ds(tmp_path, jmeno, skupiny):
    """skupiny: {'ct/201': [hodin_zpet, ...]} — prazdny seznam = bez snapshotu."""
    ted = datetime.now(timezone.utc)
    for g, stari in skupiny.items():
        d = tmp_path / jmeno / g
        d.mkdir(parents=True)
        for h in stari:
            (d / (ted - timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ")).mkdir()
    return str(tmp_path / jmeno)


def _beh(agent, cfg):
    agent.config = {"checks": {"backup": {"pbs": dict({"enabled": True}, **cfg)}}}
    with mock.patch.object(agent, "should_report", return_value=True):
        return agent.check_pbs_backups()


def test_vse_aktualni(agent, tmp_path):
    p = _ds(tmp_path, "ds0", {"ct/201": [20, 44], "vm/202": [5]})
    ev = _beh(agent, {"paths": {"ds0": p}})
    assert ev[0]["status"] == "OK"


def test_zastarala_a_prazdna_skupina(agent, tmp_path):
    p = _ds(tmp_path, "ds0", {"ct/201": [50], "ct/203": [], "vm/202": [3]})
    ev = _beh(agent, {"paths": {"ds0": p}, "max_age_hours": 30})
    m = ev[0]["message"]
    assert ev[0]["status"] == "WARNING" and "2 group(s)" in m
    assert "ds0:ct/201 last" in m and "ds0:ct/203 no snapshot" in m and "vm/202" not in m


def test_limit_po_datastore_pro_synchronizovanou_kopii(agent, tmp_path):
    p0 = _ds(tmp_path, "ds0", {"ct/201": [20]})
    p1 = _ds(tmp_path, "ds1", {"ct/201": [44]})
    ev = _beh(agent, {"paths": {"ds0": p0, "ds1": p1}, "max_age_hours": 30, "datastores": {"ds1": 54}})
    assert ev[0]["status"] == "OK"


def test_namespace_a_ignorovane(agent, tmp_path):
    p = _ds(tmp_path, "ds0", {"ns/lab/ct/300": [99], "ct/999": [99], "ct/201": [1]})
    ev = _beh(agent, {"paths": {"ds0": p}, "ignore_groups": ["ct/999"]})
    assert "lab:ct/300" in ev[0]["message"] and "999" not in ev[0]["message"]


def test_zprava_bez_pohyblivych_cisel(agent, tmp_path):
    p = _ds(tmp_path, "ds0", {"ct/201": [50]})
    m1 = _beh(agent, {"paths": {"ds0": p}})[0]["message"]
    m2 = _beh(agent, {"paths": {"ds0": p}})[0]["message"]
    assert m1 == m2


def test_vypnuto_a_bez_datastore(agent):
    agent.config = {"checks": {}}
    assert agent.check_pbs_backups() == []
    with mock.patch("checks.backup.subprocess.run", side_effect=FileNotFoundError):
        agent._pbs_ds_cache = None
        ev = _beh(agent, {})
    assert ev[0]["status"] == "WARNING" and "no datastore" in ev[0]["message"]
