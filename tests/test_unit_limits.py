"""What the packaged root helper units may do. Every limit here was tried against the answers of the helper."""
import os

import pytest

SERVICE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "service")


def options(unit):
    out = {}
    with open(os.path.join(SERVICE, "sentinel-agent-%s@.service" % unit)) as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                key, value = line.strip().split("=", 1)
                out[key] = value
    return out


def test_the_reading_helper_may_only_read():
    o = options("root")
    caps = o["CapabilityBoundingSet"].split()
    assert not o["CapabilityBoundingSet"].startswith("~")
    assert {"CAP_DAC_READ_SEARCH", "CAP_SETUID", "CAP_SETGID", "CAP_SYS_PTRACE", "CAP_NET_ADMIN", "CAP_SYSLOG", "CAP_SYS_RAWIO"} <= set(caps)
    assert not {"CAP_DAC_OVERRIDE", "CAP_CHOWN", "CAP_FOWNER", "CAP_KILL", "CAP_SYS_MODULE", "CAP_SYS_BOOT"} & set(caps)
    # without another uid `sudo -l` answers nothing, and then nobody who tries to get rights is locked;
    # without syslog a container's dmesg is refused; without the error number the process would be killed
    assert o["SystemCallFilter"].split() == ["@system-service", "syslog"] and o["SystemCallErrorNumber"] == "EPERM"
    assert o["ProtectSystem"] == "strict" and o["IPAddressDeny"] == "any"


@pytest.mark.parametrize("unit", ["act", "decoy"])
def test_an_intervention_cannot_touch_the_kernel_or_hardware(unit):
    value = options(unit)["CapabilityBoundingSet"]
    dropped = set(value.lstrip("~").split())
    assert value.startswith("~") and {"CAP_SYS_MODULE", "CAP_SYS_BOOT", "CAP_SYS_RAWIO", "CAP_MKNOD"} <= dropped
    # ending processes, changing shadow and its owner, the firewall and audit rules stay possible
    assert not {"CAP_KILL", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_NET_ADMIN", "CAP_AUDIT_CONTROL"} & dropped


def test_the_cache_of_a_file_walk_is_reclaimed_before_the_limit():
    o = options("root")
    assert o["MemoryMax"] == "128M" and int(o["MemoryHigh"].rstrip("M")) < 128


def test_an_intervention_has_a_list_of_system_calls():
    o = options("act")
    assert o["SystemCallFilter"] == "@system-service" and o["SystemCallErrorNumber"] == "EPERM"
