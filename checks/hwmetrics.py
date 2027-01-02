"""Numeric hardware metrics for long-term trends.

Other checks only report threshold breaches. Wear, however, progresses
slowly: growing bad sectors, ECC errors or a filling disk only show up in the
trend over days and weeks. This check therefore reports NOTHING — every
`interval_sec` it just adds values to the metrics that go to Sentinel with the
message (key "metrics"). Sentinel computes the trend and the forecast.

Metric names:
  disk_used_pct:<path>         usage of a watched path in %
  smart_realloc:<disk>         reallocated sectors (SATA)
  smart_pending:<disk>         sectors pending reallocation (SATA)
  smart_media_errors:<disk>    media integrity errors (NVMe)
  smart_wear_used_pct:<disk>   SSD wear in % (0 = new)
  edac_ce:<controller>         correctable memory errors (ECC)
  temp_cpu                     CPU temperature in degrees C
"""
import glob
import os
import re
import subprocess
import time

from checks import register_check
from checks.decoy import in_container
from checks.storage import probe_paths, sata_life_left


def _smart_values(disk, output):
    h = {}
    for attr, name in (("Reallocated_Sector_Ct", "smart_realloc"), ("Current_Pending_Sector", "smart_pending")):
        m = re.search(r"^\s*\d+\s+%s\b.*?(\d+)\s*$" % attr, output, re.MULTILINE)
        if m:
            h["%s:%s" % (name, disk)] = int(m.group(1))
    m = re.search(r"Media and Data Integrity Errors:\s*([\d,]+)", output)
    if m:
        h["smart_media_errors:%s" % disk] = int(m.group(1).replace(",", ""))
    m = re.search(r"Percentage Used:\s+(\d+)%", output)
    if m:
        h["smart_wear_used_pct:%s" % disk] = int(m.group(1))
    else:
        left = sata_life_left(output)
        if left is not None:
            h["smart_wear_used_pct:%s" % disk] = max(0, 100 - left)
    return h


class HwMetricsChecks:
    @register_check(240)
    def collect_hw_metrics(self):
        cfg = self.config.get('checks', {}).get('hw_metrics', {}) or {}
        if not cfg.get('enabled', True):
            return []
        now = time.time()
        if now - getattr(self, '_hw_metrics_last', 0) < float(cfg.get('interval_sec', 600)):
            return []
        self._hw_metrics_last = now
        m = {}

        # disk usage — the same paths the capacity check watches
        paths = (self.config.get('checks', {}).get('storage', {}) or {}).get('paths', ['/']) or []
        for path, probe in probe_paths(paths, float(self.config.get('checks', {}).get('mount_timeout_seconds', 30))).items():
            st = probe.get("st") if isinstance(probe, dict) else None
            if st and st.f_blocks:
                m["disk_used_pct:%s" % path] = round(100.0 * (st.f_blocks - st.f_bfree) / st.f_blocks, 2)

        # SMART — only on a physical machine and only when smartctl exists
        if cfg.get('smart', True) and not getattr(self, 'is_virtual', False):
            try:
                disks = ["/dev/" + d for d in os.listdir("/sys/block/") if re.match(r'^(sd[a-z]+|nvme\d+n\d+)$', d)]
            except OSError:
                disks = []
            for disk in disks:
                try:
                    p = subprocess.run(["smartctl", "-A", disk], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       universal_newlines=True, errors="backslashreplace", timeout=30)
                except subprocess.TimeoutExpired:
                    continue   # a failing disk does not answer: the others are still read
                except (OSError, subprocess.SubprocessError):
                    break   # smartctl missing — no point trying other disks
                if p.returncode == 0 or p.stdout:
                    m.update(_smart_values(disk, p.stdout))

        # ECC — correctable memory errors per controller
        if cfg.get('edac', True) and not in_container():      # the memory is the host's
            for file in glob.glob("/sys/devices/system/edac/mc/mc*/ce_count"):
                try:
                    m["edac_ce:%s" % file.split("/")[-2]] = int(open(file).read().strip() or 0)
                except (OSError, ValueError):
                    pass

        if hasattr(self, '_interface_counters'):
            for iface, counters in self._interface_counters().items():
                for counter, value in counters.items():
                    m["if_%s:%s" % (counter, iface)] = value
            for name, value in self._pressure().items():
                m["psi_%s_some_avg300" % name] = value

        temp_c = self._get_cpu_temperature() if hasattr(self, '_get_cpu_temperature') else None
        if temp_c is not None:
            m["temp_cpu"] = round(temp_c, 1)

        if m:
            self.pending_metrics.update(m)
        return []
