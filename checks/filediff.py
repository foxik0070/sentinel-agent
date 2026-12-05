"""Co se v hlidanem souboru zmenilo — aby se o zmene dalo rozhodnout bez
prihlasovani na stroj.

Snimek souboru se uklada v baseline (state.json) a pri zmene se porovna:
  authorized_keys  otisky pridanych / odebranych klicu (s komentarem)
  passwd           ucty pridane / odebrane / se zmenenym UID nebo shellem
  shadow, gshadow  JEN jmena uctu, jejichz radek se zmenil — obsah nikdy
  group            skupiny s pridanymi / odebranymi cleny
  ostatni          pridane / odebrane radky bez komentaru (cron, sudoers)

Zmena, kterou udelal spravce balicku (soubor odpovida balicku) nebo Ansible
(soubor nese "Ansible managed"), neni nalez — baseline se tise posune.

Soubory lezi i v domovskych adresarich a agent bezi jako root: cte se
s O_NOFOLLOW, symlink se nesleduje.
"""
import hashlib
import os
import subprocess
from datetime import datetime, timezone

_MAX = 256 * 1024
_MAX_RADKU = 400


def _cti(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        with os.fdopen(fd, 'rb') as f:
            return f.read(_MAX).decode('utf-8', errors='replace')
    except OSError:
        return None


def _druh(path):
    jmeno = os.path.basename(path)
    if jmeno.startswith('authorized_keys'):
        return 'keys'
    if path in ('/etc/shadow', '/etc/gshadow'):
        return 'shadow'
    if path == '/etc/passwd':
        return 'passwd'
    if path == '/etc/group':
        return 'group'
    return 'lines'


def snimek(path):
    """Porovnatelna podoba obsahu (bez tajnych udaju), nebo None."""
    obsah = _cti(path)
    if obsah is None:
        return None
    druh = _druh(path)
    radky = [r.strip() for r in obsah.splitlines() if r.strip() and not r.strip().startswith('#')]
    if druh == 'keys':
        from checks.security import _key_fingerprints_text
        return {'k': 'keys', 'v': sorted(_key_fingerprints_text(obsah))}
    if druh == 'passwd':
        v = {}
        for r in radky:
            c = r.split(':')
            if len(c) >= 7:
                v[c[0]] = '%s:%s' % (c[2], c[6])
        return {'k': 'passwd', 'v': v}
    if druh == 'shadow':
        return {'k': 'shadow', 'v': {r.split(':', 1)[0]: hashlib.sha256(r.encode()).hexdigest()[:12]
                                     for r in radky if ':' in r}}
    if druh == 'group':
        v = {}
        for r in radky:
            c = r.split(':')
            if len(c) >= 4:
                v[c[0]] = sorted(x for x in c[3].split(',') if x)
        return {'k': 'group', 'v': v}
    return {'k': 'lines', 'v': radky[:_MAX_RADKU]}


def rozdil(stary, novy):
    """{'added': [...], 'removed': [...], 'changed': [...]} — jen texty k zobrazeni."""
    out = {'added': [], 'removed': [], 'changed': []}
    if not novy:
        out['removed'].append('(file removed)')
        return out
    if not stary:
        out['added'].append('(new file)')
        return out
    k = novy['k']
    a, b = stary.get('v'), novy.get('v')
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
            pred, po = set(a.get(g, [])), set(b.get(g, []))
            if g not in a:
                out['added'].append(g)
            elif g not in b:
                out['removed'].append(g)
            elif pred != po:
                out['changed'].append('%s +%s -%s' % (g, ','.join(sorted(po - pred)) or '0', ','.join(sorted(pred - po)) or '0'))
    return out


def spravovano(path):
    """'package' / 'ansible' / None — zmena, ktera neni nalezem."""
    obsah = _cti(path) or ''
    if 'Ansible managed' in obsah[:2048]:
        return 'ansible'
    for prikaz in (["rpm", "-Vf", path], ["dpkg", "-S", path]):
        try:
            p = subprocess.run(prikaz, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if prikaz[0] == 'rpm':
            # vlastnen balickem a rpm -V u tohoto souboru nic nehlasi = jako z balicku
            if p.returncode == 0 or (p.stdout and path not in p.stdout and 'not owned' not in p.stdout):
                return 'package'
            return None
        if p.returncode == 0 and p.stdout.strip():
            vlastnik = p.stdout.split(':', 1)[0]
            try:
                v = subprocess.run(["dpkg", "--verify", vlastnik], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30)
                if path not in v.stdout:
                    return 'package'
            except (OSError, subprocess.SubprocessError):
                pass
            return None
    return None


def kdo_a_kdy(path):
    """Cas posledni zmeny souboru a kdo byl v tu chvili prihlaseny."""
    try:
        cas = datetime.fromtimestamp(os.lstat(path).st_mtime, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    except OSError:
        cas = None
    try:
        p = subprocess.run(["who"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=10)
        kdo = sorted({r.split()[0] for r in p.stdout.splitlines() if r.split()})
    except (OSError, subprocess.SubprocessError):
        kdo = []
    return cas, kdo[:10]
