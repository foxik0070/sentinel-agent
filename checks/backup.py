"""Kontrola zaloh Proxmox Backup Serveru (bezi na samotnem PBS stroji).

Hlida, ze zalohy opravdu pribyvaji, ne jen ze uloha skoncila OK: pro kazdou
skupinu (ct/<id>, vm/<id>, host/<jmeno>, i v namespacech) vezme cas
nejnovejsiho snapshotu z adresarove struktury datastore a porovna ho
s limitem. Deterministicke, bez AI.

Limit jde nastavit pro kazdy datastore zvlast: kopie plnena synchronizaci
(sync job) byva zamerne o den pozadu za zdrojem a se spolecnym limitem by
hlasila plany poplach.

Zprava nenese nic pohybliveho (stari v hodinach) — u skupiny je cas
posledniho snapshotu, ktery se meni jen s novou zalohou. Jinak by ji delta
filtr bral kazdy cyklus za novou.
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone

from checks import register_check

_SNAP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
_TYPY = ("ct", "vm", "host")
_CACHE_SEC = 600


def _skupiny(koren, prefix=""):
    """(nazev skupiny, nejnovejsi snapshot nebo None) vcetne namespacu."""
    vysledek = []
    for typ in _TYPY:
        d = os.path.join(koren, typ)
        if not os.path.isdir(d):
            continue
        for g in sorted(os.listdir(d)):
            cesta = os.path.join(d, g)
            if not os.path.isdir(cesta):
                continue
            snapy = [s for s in os.listdir(cesta) if _SNAP.match(s)]
            vysledek.append((prefix + typ + "/" + g, max(snapy) if snapy else None))
    ns = os.path.join(koren, "ns")
    if os.path.isdir(ns):
        for jmeno in sorted(os.listdir(ns)):
            vysledek.extend(_skupiny(os.path.join(ns, jmeno), prefix + jmeno + ":"))
    return vysledek


class BackupChecks:
    def _pbs_datastores(self, cfg):
        """{nazev: cesta} — z configu, jinak z proxmox-backup-manager (cache)."""
        if cfg.get('paths'):
            return dict(cfg['paths'])
        ted = time.time()
        cache = getattr(self, '_pbs_ds_cache', None)
        if cache and ted - cache[0] < _CACHE_SEC:
            return cache[1]
        try:
            p = subprocess.run(["proxmox-backup-manager", "datastore", "list", "--output-format", "json"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, timeout=20)
            ds = {d["name"]: d["path"] for d in json.loads(p.stdout or "[]") if d.get("name") and d.get("path")}
        except Exception:
            ds = {}
        self._pbs_ds_cache = (ted, ds)
        return ds

    @register_check(230)
    def check_pbs_backups(self):
        cfg = (self.config.get('checks', {}).get('backup', {}) or {}).get('pbs', {}) or {}
        if not cfg.get('enabled', False):
            return []
        vychozi = float(cfg.get('max_age_hours', 30))
        limity = cfg.get('datastores', {}) or {}
        ignorovat = set(cfg.get('ignore_groups', []) or [])
        ted = datetime.now(timezone.utc)

        nalezy = []
        datastores = self._pbs_datastores(cfg)
        for nazev, cesta in sorted(datastores.items()):
            limit = float(limity.get(nazev, vychozi))
            skupiny = [s for s in _skupiny(cesta) if s[0] not in ignorovat]
            if not skupiny:
                nalezy.append("%s: no backup groups" % nazev)
                continue
            for jmeno, posledni in skupiny:
                if posledni is None:
                    nalezy.append("%s:%s no snapshot" % (nazev, jmeno))
                    continue
                cas = datetime.strptime(posledni, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (ted - cas).total_seconds() > limit * 3600:
                    nalezy.append("%s:%s last %s" % (nazev, jmeno, posledni[:16].replace("T", " ")))

        if not datastores:
            status, msg = "WARNING", "PBS backup check: no datastore found (proxmox-backup-manager unavailable?)."
        elif nalezy:
            status = "WARNING"
            msg = ("PBS backups are stale or missing in %d group(s): %s%s" % (
                len(nalezy), "; ".join(nalezy[:15]), " ..." if len(nalezy) > 15 else ""))
        else:
            status, msg = "OK", "PBS backups are current in all datastores."
        if self.should_report("backup:pbs", msg):
            return [{"plugin": "agent_backup_pbs", "target": "pbs", "status": status, "message": msg}]
        return []
