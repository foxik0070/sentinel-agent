"""Proxmox Backup Server backup check (runs on the PBS host itself).

The datastore list (/etc/proxmox-backup/datastore.cfg) is readable by root and the group `backup` only, and the
datastore directories may be closed too: an agent without root asks its root helper (operation `pbs_scan`, no
arguments). Not being allowed to read is never a backup failure.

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
import fnmatch
import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime, timezone

from checks import privileged, register_check

_SNAP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
_TYPES = ("ct", "vm", "host")


DATASTORE_CFG = "/etc/proxmox-backup/datastore.cfg"
_MAX_GROUPS = 5000


def _is_dir(path):
    """os.path.isdir that does not turn "not allowed to look" into "is not there"."""
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except PermissionError:
        raise
    except OSError:
        return False


def _groups(root_dir, prefix=""):
    """(group name, newest snapshot or None), including namespaces. PermissionError when it cannot look."""
    result = []
    for kind in _TYPES:
        d = os.path.join(root_dir, kind)
        if not _is_dir(d):
            continue
        for g in sorted(os.listdir(d)):
            path = os.path.join(d, g)
            if not _is_dir(path):
                continue
            snaps = [s for s in os.listdir(path) if _SNAP.match(s)]
            result.append((prefix + kind + "/" + g, max(snaps) if snaps else None))
    ns = os.path.join(root_dir, "ns")
    if _is_dir(ns):
        for name in sorted(os.listdir(ns)):
            result.extend(_groups(os.path.join(ns, name), prefix + name + ":"))
    return result


def _datastore_cfg():
    """{name: path} from datastore.cfg; None when the file does not exist. PermissionError when it cannot be read."""
    out, name = {}, None
    try:
        with open(DATASTORE_CFG, errors="replace") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return None
    for line in lines:
        head = re.match(r"datastore:\s*(\S+)", line)
        if head:
            name = head.group(1)
            continue
        entry = re.match(r"\s+path\s+(\S.*?)\s*$", line)
        if entry and name:
            out[name] = entry.group(1)
        elif line and not line[0].isspace():
            name = None
    return out


def _from_manager():
    try:
        p = subprocess.run(["proxmox-backup-manager", "datastore", "list", "--output-format", "json"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=20)
        return {d["name"]: d["path"] for d in json.loads(p.stdout or "[]") if d.get("name") and d.get("path")}
    except Exception:
        return {}


def pbs_scan(cfg):
    """{"datastores": {name: [[group, newest snapshot or None]]}, "denied": [what could not be read]}.
    `cfg` is checks.backup.pbs; its `paths` (the root owned configuration) replaces datastore.cfg."""
    out = {"datastores": {}, "denied": []}
    try:
        stores = dict(cfg.get('paths') or {}) or _datastore_cfg()
    except PermissionError:
        out["denied"].append("the datastore list")
        return out
    if stores is None:
        stores = _from_manager()
    total = 0
    for title, path in sorted(stores.items()):
        try:
            groups = _groups(path)
        except PermissionError:
            out["denied"].append("datastore %s" % title)
            continue
        out["datastores"][title] = [list(g) for g in groups[:_MAX_GROUPS - total]]
        total += len(out["datastores"][title])
    return out


def _newest(directory, *patterns):
    """Newest mtime of the entries of `directory` that match, or None. PermissionError when it cannot look: that is
    not "there is nothing"."""
    times = []
    try:
        names = os.listdir(directory)
    except (FileNotFoundError, NotADirectoryError):
        return None
    for name in names:
        if name.startswith(".") or not any(fnmatch.fnmatchcase(name, p) for p in patterns):
            continue
        try:
            times.append(os.stat(os.path.join(directory, name)).st_mtime)
        except PermissionError:
            raise
        except OSError:
            continue
    return max(times) if times else None


def repo_last_run(kind, path):
    """Time of the last run of a local backup repository, or None. Read from what each tool touches on every run:
    restic writes a file into snapshots/, borg rewrites index.*, hints.* and integrity.*, rsnapshot rotates the
    level directories (hourly.0, daily.0, ...). No password and no access to the repository itself is needed."""
    path = os.path.expanduser(str(path))
    if kind == "restic":
        return _newest(os.path.join(path, "snapshots"), "*")
    if kind == "borg":
        return _newest(path, "index.*", "hints.*", "integrity.*")
    if kind == "rsnapshot":
        return _newest(path, "*.0")
    return None


def repo_scan(cfg):
    """[[time of the last run or None, True when not allowed to look]] for checks.backup.repos.repos, in order."""
    out = []
    for r in cfg.get('repos') or []:
        if not isinstance(r, dict):
            continue
        try:
            out.append([repo_last_run(str(r.get('kind', '')), str(r.get('path', ''))), False])
        except PermissionError:
            out.append([None, True])
        except OSError:
            out.append([None, False])
    return out


class BackupChecks:
    def _repos_read(self, cfg):
        """repo_scan(), asking the root helper for what this account may not read."""
        scan = repo_scan(cfg)
        if any(denied for _last, denied in scan) and os.geteuid() != 0:
            answer = privileged("backup_repos", timeout=60)
            if answer is not None and len(answer) == len(scan):
                return answer
        return scan

    def _pbs_read(self, cfg):
        """pbs_scan(), asking the root helper for what this account may not read."""
        scan = pbs_scan(cfg)
        if scan["denied"] and os.geteuid() != 0:
            answer = privileged("pbs_scan", timeout=90)
            if answer is not None:
                return answer
        return scan

    @register_check(232)
    def check_backup_repos(self):
        """Backups of restic, borg and rsnapshot kept on this machine: how long ago the last run was. Off unless
        checks.backup.repos.enabled is true; each repo {name, kind, path, max_age_hours}. The message names the
        repository and the time of its last run, so it changes only with a new run."""
        cfg = (self.config.get('checks', {}).get('backup', {}) or {}).get('repos', {}) or {}
        if not cfg.get('enabled', False):
            return []
        try:
            default = float(cfg.get('max_age_hours', 30))
        except (TypeError, ValueError):
            default = 30.0
        now = time.time()
        bad, closed = [], []
        repos = [r for r in cfg.get('repos') or [] if isinstance(r, dict)]
        for r, (last, denied) in zip(repos, self._repos_read(cfg)):
            name = str(r.get('name') or r.get('path') or '?')
            try:
                limit = float(r.get('max_age_hours', default))
            except (TypeError, ValueError):
                limit = default
            if denied:
                closed.append(name)
            elif last is None:
                bad.append("%s: no backup run found" % name)
            elif now - last > limit * 3600:
                bad.append("%s: last run %s" % (name, time.strftime("%Y-%m-%d %H:%M", time.localtime(last))))
        if bad:
            status = "WARNING"
            msg = "Backup is stale or missing in %d repository(ies): %s%s" % (
                len(bad), "; ".join(bad[:10]), " ..." if len(bad) > 10 else "")
        else:
            status, msg = "OK", "Backup repositories are current."
        if closed:
            unknown = ("Backup cannot be checked in %d repository(ies), no permission to read: %s%s. This is not a "
                       "backup failure." % (len(closed), "; ".join(closed[:10]), " ..." if len(closed) > 10 else ""))
            status, msg = "WARNING", "%s %s" % (msg, unknown) if bad else unknown
        if self.should_report("backup:repos", msg):
            return [{"plugin": "agent_backup_repos", "target": "repos", "status": status, "message": msg}]
        return []

    @register_check(230)
    def check_pbs_backups(self):
        cfg = (self.config.get('checks', {}).get('backup', {}) or {}).get('pbs', {}) or {}
        if not cfg.get('enabled', False):
            return []
        default = float(cfg.get('max_age_hours', 30))
        limits = cfg.get('datastores', {}) or {}
        ignore_set = set(cfg.get('ignore_groups', []) or [])
        now = datetime.now(timezone.utc)

        findings, events = [], []
        scan = self._pbs_read(cfg)
        datastores, denied = scan["datastores"], scan["denied"]
        # Not allowed to look is its own finding: it says nothing about the backups, neither good nor bad.
        key = "backup:pbs_access"
        if denied:
            access = ("The PBS backup check has no permission to read %s; those backups were not checked. This is not "
                      "a backup failure." % ", ".join(denied[:10]))
        elif str(self.last_reported_states.get(key, "")).startswith("The PBS backup check has no"):
            access = "The PBS backup check can read all datastores."
        else:
            access = None
        if access and self.should_report(key, access):
            events.append({"plugin": "agent_backup_pbs_access", "target": "access",
                           "status": "WARNING" if denied else "OK", "message": access})
        for title, stored in sorted(datastores.items()):
            limit = float(limits.get(title, default))
            groups = [s for s in stored if s[0] not in ignore_set]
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

        if denied and not findings:
            return events                                   # nothing may be said about the rest either way
        if not datastores:
            status, msg = "WARNING", "PBS backup check: no datastore found (proxmox-backup-manager unavailable?)."
        elif findings:
            status = "WARNING"
            msg = ("PBS backups are stale or missing in %d group(s): %s%s" % (
                len(findings), "; ".join(findings[:15]), " ..." if len(findings) > 15 else ""))
        else:
            status, msg = "OK", "PBS backups are current in all datastores."
        if self.should_report("backup:pbs", msg):
            events.append({"plugin": "agent_backup_pbs", "target": "pbs", "status": status, "message": msg})
        return events
