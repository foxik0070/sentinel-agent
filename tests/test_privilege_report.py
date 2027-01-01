"""The rights a report says the process runs with are measured, not assumed."""
from unittest import mock

import pytest

import checks
import root_helper


@pytest.fixture(autouse=True)
def fresh():
    checks._privilege.update(at=0.0, value=None)
    yield
    checks._privilege.update(at=0.0, value=None)


def measure(euid, caps, ping):
    with mock.patch.object(checks.os, "geteuid", return_value=euid), \
            mock.patch.object(checks, "has_capabilities", return_value=caps), \
            mock.patch.object(root_helper, "ask", return_value=ping):
        return checks.measure_privilege()


@pytest.mark.parametrize("euid,caps,ping,level", [
    (0, False, None, "root"),
    (182, True, None, "limited"),
    (182, False, "pong", "limited"),
    (182, False, None, "none"),
])
def test_level(euid, caps, ping, level):
    assert measure(euid, caps, ping) == level


def test_capabilities_are_read_from_proc_status(tmp_path):
    for text, expected in (("CapEff:\t0000000000000000\n", False), ("CapEff:\t0000000000000004\n", True), ("Name: x\n", False)):
        f = tmp_path / "status"
        f.write_text(text)
        assert checks.has_capabilities(str(f)) is expected
