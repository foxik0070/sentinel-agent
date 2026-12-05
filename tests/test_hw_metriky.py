"""483: ciselne metriky hardwaru pro trend (agent je jen posila)."""
from unittest import mock

from checks.hwmetrics import _smart_hodnoty

SATA = """ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       12
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       3
233 Media_Wearout_Indicator 0x0032   093   093   000    Old_age   Always       -       93
"""
NVME = """Percentage Used:                    7%
Media and Data Integrity Errors:    0
"""


def test_smart_sata_a_nvme():
    assert _smart_hodnoty("/dev/sda", SATA) == {"smart_realloc:/dev/sda": 12, "smart_pending:/dev/sda": 3,
                                                 "smart_wear_used_pct:/dev/sda": 7}
    assert _smart_hodnoty("/dev/nvme0n1", NVME) == {"smart_media_errors:/dev/nvme0n1": 0,
                                                     "smart_wear_used_pct:/dev/nvme0n1": 7}


def test_metriky_jdou_do_pending_a_jen_jednou_za_interval(agent, tmp_path):
    agent.config = {"checks": {"storage": {"paths": [str(tmp_path)]}, "hw_metrics": {"smart": False, "edac": False}}}
    agent.pending_metrics = {}
    agent._hw_metrics_last = 0
    with mock.patch.object(agent, "_get_cpu_temperature", return_value=55.43):
        assert agent.collect_hw_metrics() == []
    assert "disk_used_pct:%s" % tmp_path in agent.pending_metrics
    assert agent.pending_metrics["temp_cpu"] == 55.4
    agent.pending_metrics.clear()
    agent.collect_hw_metrics()
    assert agent.pending_metrics == {}          # interval jeste neuplynul


def test_vypnuto(agent):
    agent.config = {"checks": {"hw_metrics": {"enabled": False}}}
    agent.pending_metrics = {}
    agent.collect_hw_metrics()
    assert agent.pending_metrics == {}


def test_edac(agent, tmp_path, monkeypatch):
    d = tmp_path / "mc0"; d.mkdir(); (d / "ce_count").write_text("17\n")
    monkeypatch.setattr("checks.hwmetrics.glob.glob", lambda p: [str(d / "ce_count")])
    agent.config = {"checks": {"storage": {"paths": []}, "hw_metrics": {"smart": False}}}
    agent.pending_metrics = {}; agent._hw_metrics_last = 0
    with mock.patch.object(agent, "_get_cpu_temperature", return_value=None):
        agent.collect_hw_metrics()
    assert agent.pending_metrics == {"edac_ce:mc0": 17}
