"""What changed in a watched file — so a change can be judged without
logging in to the machine.

A snapshot of the file is stored in the baseline (state.json) and compared on change:
  authorized_keys  fingerprints of added / removed keys (with comment)
  passwd           accounts added / removed / with changed UID or shell
  shadow, gshadow  ONLY names of accounts whose line changed — never the content
  group            groups with added / removed members
  other            added / removed lines without comments (cron, sudoers)

A change made by the package manager (the file matches its package) or by
Ansible (the file carries "Ansible managed") is not a finding — the baseline
moves silently.

Files also live in home directories and the agent runs as root: they are
read with O_NOFOLLOW, symlinks are not followed.
"""
import hashlib
import os
import subprocess
from datetime import datetime, timezone

_MAX = 256 * 1024
_MAX_DIFF_LINES = 400


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        with os.fdopen(fd, 'rb') as f:
            return f.read(_MAX).decode('utf-8', errors='replace')
    except OSError:
        return None


def _kind(path):
    name = os.path.basename(path)
    if name.startswith('authorized_keys'):
        return 'keys'
    if path in ('/etc/shadow', '/etc/gshadow'):
        return 'shadow'
    if path == '/etc/passwd':
        return 'passwd'
    if path == '/etc/group':
        return 'group'
    return 'lines'


def snapshot(path):
    """Comparable form of the content (without secrets), or None."""
    content = _read(path)
    if content is None:
        return None
    kind = _kind(path)
    lines = [r.strip() for r in content.splitlines() if r.strip() and not r.strip().startswith('#')]
    if kind == 'keys':
        from checks.security import _key_fingerprints_text
        return {'k': 'keys', 'v': sorted(_key_fingerprints_text(content))}
    if kind == 'passwd':
        v = {}
        for r in lines:
            c = r.split(':')
            if len(c) >= 7:
                v[c[0]] = '%s:%s' % (c[2], c[6])
        return {'k': 'passwd', 'v': v}
    if kind == 'shadow':
        return {'k': 'shadow', 'v': {r.split(':', 1)[0]: hashlib.sha256(r.encode()).hexdigest()[:12]
                                     for r in lines if ':' in r}}
    if kind == 'group':
        v = {}
        for r in lines:
            c = r.split(':')
            if len(c) >= 4:
                v[c[0]] = sorted(x for x in c[3].split(',') if x)
        return {'k': 'group', 'v': v}
    return {'k': 'lines', 'v': lines[:_MAX_DIFF_LINES]}


def diff(old, new):
    """{'added': [...], 'removed': [...], 'changed': [...]} — display texts only."""
    out = {'added': [], 'removed': [], 'changed': []}
    if not new:
        out['removed'].append('(file removed)')
        return out
    if not old:
        out['added'].append('(new file)')
        return out
    k = new['k']
    a, b = old.get('v'), new.get('v')
    if k in ('keys', 'lines'):
        out['added'] = [x for x in b if x not in a][:20]
        out['removed'] = [x for x in a if x not in b][:20]
    elif k == 'passwd':
        out['added'] = sorted(set(b) - set(a))
        out['removed'] = sorted(set(a) - set(b))
        out['changed'] = sorted('%s (%s -> %s)' % (u, a[u], b[u]) for u in set(a) & set(b) if a[u] != b[u])
    elif k == 'shadow':
        out['added'] = sorted(set(b) - set(a))
        out['removed'] = sorted(set(a) - set(b))
        out['changed'] = sorted(u for u in set(a) & set(b) if a[u] != b[u])
    elif k == 'group':
        for g in sorted(set(a) | set(b)):
            before, after = set(a.get(g, [])), set(b.get(g, []))
            if g not in a:
                out['added'].append(g)
            elif g not in b:
                out['removed'].append(g)
            elif before != after:
                out['changed'].append('%s +%s -%s' % (g, ','.join(sorted(after - before)) or '0', ','.join(sorted(before - after)) or '0'))
    return out


def managed_by(path):
    """'package' / 'ansible' / None — a change that is not a finding."""
    content = _read(path) or ''
    if 'Ansible managed' in content[:2048]:
        return 'ansible'
    for command in (["rpm", "-Vf", path], ["dpkg", "-S", path]):
        try:
            p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if command[0] == 'rpm':
            # owned by a package and rpm -V reports nothing for this file = as from the package
            if p.returncode == 0 or (p.stdout and path not in p.stdout and 'not owned' not in p.stdout):
                return 'package'
            return None
        if p.returncode == 0 and p.stdout.strip():
            owner = p.stdout.split(':', 1)[0]
            try:
                v = subprocess.run(["dpkg", "--verify", owner], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30)
                if path not in v.stdout:
                    return 'package'
            except (OSError, subprocess.SubprocessError):
                pass
            return None
    return None


def who_and_when(path):
    """Time of the file's last change and who was logged in at that moment."""
    try:
        mtime = datetime.fromtimestamp(os.lstat(path).st_mtime, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    except OSError:
        mtime = None
    try:
        p = subprocess.run(["who"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=10)
        who = sorted({r.split()[0] for r in p.stdout.splitlines() if r.split()})
    except (OSError, subprocess.SubprocessError):
        who = []
    return mtime, who[:10]
