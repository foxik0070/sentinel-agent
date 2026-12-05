"""Testy svazku bezi soucasne: N zaseknutych svazku = jeden limit, ne N limitu."""
import threading
import time
from unittest import mock

from checks import services


def test_zaseknute_svazky_cekaji_jen_jednou(agent):
    services._TESTY_MOUNTU.clear()
    uvolnit = threading.Event()
    agent.config = {"checks": {"mount_timeout_seconds": 0.5,
                               "mounts": [{"path": "/m%d" % i} for i in range(5)]}}
    agent.last_reported_states = {}
    with mock.patch("checks.services.os.path.ismount", side_effect=lambda p: uvolnit.wait(5)):
        t = time.monotonic()
        ev = agent.check_mounts()
        trvalo = time.monotonic() - t
    uvolnit.set()
    assert trvalo < 1.5, trvalo            # driv 5 x 0.5 s
    assert len(ev) == 5 and all("did not respond" in e["message"] for e in ev)
    services._TESTY_MOUNTU.clear()


def test_vychozi_limit_30s(agent):
    agent.config = {"checks": {"mounts": [{"path": "/x"}]}}
    agent.last_reported_states = {}
    with mock.patch("checks.services._vysledek_mountu", return_value=True) as v:
        agent.check_mounts()
    assert v.call_args[0][1] == 30
