"""Ciselne metriky hardwaru pro dlouhodoby trend (483).

Ostatni kontroly hlasi jen prekroceni prahu. Opotrebeni ale probiha pomalu:
pribyvajici vadne sektory, ECC chyby nebo zaplnovani disku je videt az na
trendu za dny a tydny. Tahle kontrola proto NIC nehlasi — kazdych
`interval_sec` jen prida hodnoty do metrik, ktere jdou se zpravou do Sentinelu
(klic "metrics"). Trend a odhad pocita Sentinel.

Nazvy metrik:
  disk_used_pct:<cesta>        zaplneni sledovane cesty v %
  smart_realloc:<disk>         realokovane sektory (SATA)
  smart_pending:<disk>         sektory cekajici na realokaci (SATA)
  smart_media_errors:<disk>    chyby integrity media (NVMe)
  smart_wear_used_pct:<disk>   opotrebeni SSD v % (0 = nove)
  edac_ce:<radic>              opravitelne chyby pameti (ECC)
  temp_cpu                     teplota CPU ve stupnich C
"""
import glob
import os
import re
import subprocess
import time

from checks import register_check


def _smart_hodnoty(disk, vystup):
    h = {}
    for attr, jmeno in (("Reallocated_Sector_Ct", "smart_realloc"), ("Current_Pending_Sector", "smart_pending")):
        m = re.search(r"^\s*\d+\s+%s\b.*?(\d+)\s*$" % attr, vystup, re.MULTILINE)
        if m:
            h["%s:%s" % (jmeno, disk)] = int(m.group(1))
    m = re.search(r"Media and Data Integrity Errors:\s*([\d,]+)", vystup)
    if m:
        h["smart_media_errors:%s" % disk] = int(m.group(1).replace(",", ""))
    m = re.search(r"Percentage Used:\s+(\d+)%", vystup)
    if m:
        h["smart_wear_used_pct:%s" % disk] = int(m.group(1))
    else:
        m = re.search(r"(Media_Wearout_Indicator|Remaining_Lifetime_Perc|Wearout_Linear).*?\s+(\d+)(?=\s|$)", vystup)
        if m:
            h["smart_wear_used_pct:%s" % disk] = max(0, 100 - int(m.group(2)))
    return h


class HwMetricsChecks:
    @register_check(240)
    def collect_hw_metrics(self):
        cfg = self.config.get('checks', {}).get('hw_metrics', {}) or {}
        if not cfg.get('enabled', True):
            return []
        ted = time.time()
        if ted - getattr(self, '_hw_metrics_last', 0) < float(cfg.get('interval_sec', 600)):
            return []
        self._hw_metrics_last = ted
        m = {}

        # zaplneni disku — tytez cesty, ktere hlida kontrola kapacity
        for cesta in (self.config.get('checks', {}).get('storage', {}) or {}).get('paths', ['/']) or []:
            try:
                st = os.statvfs(cesta)
                if st.f_blocks:
                    m["disk_used_pct:%s" % cesta] = round(100.0 * (st.f_blocks - st.f_bfree) / st.f_blocks, 2)
            except OSError:
                pass

        # SMART — jen na fyzickem stroji a jen kdyz smartctl existuje
        if cfg.get('smart', True) and not getattr(self, 'is_virtual', False):
            try:
                disky = ["/dev/" + d for d in os.listdir("/sys/block/") if re.match(r'^(sd[a-z]+|nvme\d+n\d+)$', d)]
            except OSError:
                disky = []
            for disk in disky:
                try:
                    p = subprocess.run(["smartctl", "-A", disk], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       universal_newlines=True, timeout=30)
                except (OSError, subprocess.SubprocessError):
                    break   # smartctl chybi — nema smysl zkouset dalsi disky
                if p.returncode == 0 or p.stdout:
                    m.update(_smart_hodnoty(disk, p.stdout))

        # ECC — opravitelne chyby pameti po radicich
        if cfg.get('edac', True):
            for soubor in glob.glob("/sys/devices/system/edac/mc/mc*/ce_count"):
                try:
                    m["edac_ce:%s" % soubor.split("/")[-2]] = int(open(soubor).read().strip() or 0)
                except (OSError, ValueError):
                    pass

        teplota = self._get_cpu_temperature() if hasattr(self, '_get_cpu_temperature') else None
        if teplota is not None:
            m["temp_cpu"] = round(teplota, 1)

        if m:
            self.pending_metrics.update(m)
        return []
