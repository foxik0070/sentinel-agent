"""Proxmox Backup Server backup check (runs on the PBS host itself).

Verifies that backups really keep coming, not just that a job ended OK: for
every group (ct/<id>, vm/<id>, host/<name>, also in namespaces) it takes the
time of the newest snapshot from the datastore directory tree and compares it
with a limit. Deterministic, no AI.

The limit can be set per datastore: a copy filled by a sync job is often
deliberately a day behind its source and with a shared limit it would raise
false alarms.

The message carries nothing that changes (age in hours) — each group shows
the time of its latest snapshot, which only changes with a new backup.
Otherwise the delta filter would treat it as new every cycle.
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone

from checks import register_check

_SNAP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
_TYPES = ("ct", "vm", "host")
_CACHE_SEC = 600


def _groups(root_dir, prefix=""):
    """(group name, newest snapshot or None), including namespaces."""
    result = []
    for kind in _TYPES:
        d = os.path.join(root_dir, kind)
        if not os.path.isdir(d):
            continue
        for g in sorted(os.listdir(d)):
            path = os.path.join(d, g)
            if not os.path.isdir(path):
                continue
            snaps = [s for s in os.listdir(path) if _SNAP.match(s)]
            result.append((prefix + kind + "/" + g, max(snaps) if snaps else None))
    ns = os.path.join(root_dir, "ns")
    if os.path.isdir(ns):
        for name in sorted(os.listdir(ns)):
            result.extend(_groups(os.path.join(ns, name), prefix + name + ":"))
    return result


class BackupChecks:
    def _pbs_datastores(self, cfg):
        """{name: path} — from the config, otherwise from proxmox-backup-manager (cached)."""
        if cfg.get('paths'):
            return dict(cfg['paths'])
        now = time.time()
        cache = getattr(self, '_pbs_ds_cache', None)
        if cache and now - cache[0] < _CACHE_SEC:
            return cache[1]
        try:
            p = subprocess.run(["proxmox-backup-manager", "datastore", "list", "--output-format", "json"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, timeout=20)
            ds = {d["name"]: d["path"] for d in json.loads(p.stdout or "[]") if d.get("name") and d.get("path")}
        except Exception:
            ds = {}
        self._pbs_ds_cache = (now, ds)
        return ds

    @register_check(230)
    def check_pbs_backups(self):
        cfg = (self.config.get('checks', {}).get('backup', {}) or {}).get('pbs', {}) or {}
        if not cfg.get('enabled', False):
            return []
        default = float(cfg.get('max_age_hours', 30))
        limits = cfg.get('datastores', {}) or {}
        ignore_set = set(cfg.get('ignore_groups', []) or [])
        now = datetime.now(timezone.utc)

        findings = []
        datastores = self._pbs_datastores(cfg)
        for title, path in sorted(datastores.items()):
            limit = float(limits.get(title, default))
            groups = [s for s in _groups(path) if s[0] not in ignore_set]
            if not groups:
                findings.append("%s: no backup groups" % title)
                continue
            for name, last in groups:
                if last is None:
                    findings.append("%s:%s no snapshot" % (title, name))
                    continue
                mtime = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (now - mtime).total_seconds() > limit * 3600:
                    findings.append("%s:%s last %s" % (title, name, last[:16].replace("T", " ")))

        if not datastores:
            status, msg = "WARNING", "PBS backup check: no datastore found (proxmox-backup-manager unavailable?)."
        elif findings:
            status = "WARNING"
            msg = ("PBS backups are stale or missing in %d group(s): %s%s" % (
                len(findings), "; ".join(findings[:15]), " ..." if len(findings) > 15 else ""))
        else:
            status, msg = "OK", "PBS backups are current in all datastores."
        if self.should_report("backup:pbs", msg):
            return [{"plugin": "agent_backup_pbs", "target": "pbs", "status": status, "message": msg}]
        return []
