"""Testy svazku bezi soucasne: N zaseknutych svazku = jeden limit, ne N limitu."""
import threading
import time
from unittest import mock

from checks import services


def test_hung_mounts_wait_only_once(agent):
    services._MOUNT_TESTS.clear()
    free_up = threading.Event()
    agent.config = {"checks": {"mount_timeout_seconds": 0.5,
                               "mounts": [{"path": "/m%d" % i} for i in range(5)]}}
    agent.last_reported_states = {}
    with mock.patch("checks.services.os.path.ismount", side_effect=lambda p: free_up.wait(5)):
        t = time.monotonic()
        ev = agent.check_mounts()
        took = time.monotonic() - t
    free_up.set()
    assert took < 1.5, took            # previously 5 x 0.5 s
    assert len(ev) == 5 and all("did not respond" in e["message"] for e in ev)
    services._MOUNT_TESTS.clear()


def test_default_limit_30s(agent):
    agent.config = {"checks": {"mounts": [{"path": "/x"}]}}
    agent.last_reported_states = {}
    with mock.patch("checks.services._mount_result", return_value=True) as v:
        agent.check_mounts()
    assert v.call_args[0][1] == 30
