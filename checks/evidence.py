"""Sber dukazu k bezpecnostnimu nalezu. VYHRADNE cteni.

Nalez sam o sobe rika jen "neco se zmenilo". Pri vysetrovani je ale potreba
vedet, kdo byl v tu chvili prihlasen, odkud, co bezelo a jak presne soubor
vypada — a to jsou udaje, ktere za chvili zmizi. Sber proto bezi hned
pri nalezu, na stroji, kde nalez vznikl.

Nic nemeni a nic nespousti, co by mohlo zmenit stav: zadny kill, zadny
zapis. Nejhorsi, co se muze stat, je prazdny nebo neuplny vysledek.

Vsechen text prochazi redakci (checks/redact.py), protoze prikazove radky,
cron a konfigurace bezne nesou tokeny a hesla. Redakce podle vzoru je
best-effort, takze limity jsou zamerne nizke — cim mene textu opusti
stroj, tim mensi plocha pro unik.
"""
import errno
import os
import re
import stat
import subprocess

from checks.redact import redact, redact_lines

# Vychozi limity. Dukazy jdou do databaze serveru, takze nesmi byt velke.
MAX_LINES = 40
MAX_CHARS = 4000
TIMEOUT = 10

# /home/uzivatel/.ssh/authorized_keys, /var/spool/cron/uzivatel, /var/spool/cron/crontabs/uzivatel
_UZIV_Z_CESTY = (
    re.compile(r'^/home/([^/]+)/'),
    re.compile(r'^/var/spool/cron/(?:crontabs/)?([^/]+)$'),
    re.compile(r'^/root/()'),
)


def username_from_path(path):
    """Uzivatel, jehoz se zmeneny soubor tyka. Vraci None, kdyz to nejde urcit."""
    p = (path or '').strip()
    for vzor in _UZIV_Z_CESTY:
        m = vzor.match(p)
        if m:
            return m.group(1) or 'root'
    return None


def _orez(text):
    if not text:
        return ''
    radky = str(text).splitlines()[:MAX_LINES]
    out = '\n'.join(radky)
    return out[:MAX_CHARS]


def _prikaz(argv):
    """Spusti ctecí prikaz. Chyba se vrati jako text, nikdy nevyhodi vyjimku."""
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=TIMEOUT)
        return redact(_orez(p.stdout))
    except FileNotFoundError:
        return f'<prikaz {argv[0]} neni k dispozici>'
    except subprocess.TimeoutExpired:
        return f'<prikaz {argv[0]} nedokoncen do {TIMEOUT}s>'
    except Exception as e:
        return f'<prikaz {argv[0]} selhal: {type(e).__name__}>'


def _soubor(path):
    """Precte soubor BEZ nasledovani symlinku.

    Hlidane cesty lezi v adresarich, do kterych zapisuje uzivatel
    (/home/<uzivatel>/.ssh/authorized_keys). Agent bezi jako root, takze
    obycejne open() by znamenalo, ze uzivatel podstrcenim symlinku prinuti
    agenta precist libovolny soubor na stroji a poslat jeho obsah na server.
    Overeno, ze to slo: symlink na soubor s pravy 0600 se precetl cely.

    O_NOFOLLOW to zamita uz na urovni jadra. Ze je soubor symlink se ale
    nezatluce — je to samo o sobe dulezity nalez, takze se to zapise.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return '<soubor neexistuje>'
    except PermissionError:
        return '<bez prava cteni>'
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            try:
                cil = os.readlink(path)
            except OSError:
                cil = '?'
            return f'<PODEZRELE: cesta je symlink na {cil} — necteno>'
        return f'<nelze precist: {type(e).__name__}>'
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return '<PODEZRELE: neni obycejny soubor — necteno>'
        with os.fdopen(fd, encoding='utf-8', errors='replace') as f:
            return redact(_orez(f.read()))
    except Exception as e:
        try:
            os.close(fd)
        except OSError:
            pass
        return f'<nelze precist: {type(e).__name__}>'


def collect(changed_paths=None, username=None, items=None):
    """Posbira dukazy. `items` omezuje, co se sbira (vychozi vse).

    Vraci slovnik, ktery jde priложit k eventu. Pri jakemkoli problemu
    je v nem text o tom, co se nepovedlo — nikdy vyjimka, protoze sber
    dukazu nesmi shodit hlaseni samotneho nalezu.
    """
    zvolene = set(items or ('files', 'processes', 'connections', 'logins', 'crontab'))
    cesty = [p for p in (changed_paths or []) if p]

    if not username:
        for p in cesty:
            username = username_from_path(p)
            if username:
                break

    d = {'collected_for': username or '<neurcen>'}

    if 'files' in zvolene and cesty:
        # Zmenene soubory jsou jadro dukazu: verejne klice v authorized_keys
        # nejsou tajemstvi a prave ony rikaji, CI klic byl pridan.
        d['files'] = {p: _soubor(p) for p in cesty[:5]}

    if 'processes' in zvolene:
        if username:
            d['processes'] = _prikaz(['ps', '-u', username, '-o',
                                      'pid,ppid,etime,cmd'])
        else:
            d['processes'] = _prikaz(['ps', '-eo', 'pid,user,etime,cmd'])

    if 'connections' in zvolene:
        d['connections'] = _prikaz(['ss', '-tnp'])

    if 'logins' in zvolene:
        d['logins'] = _prikaz(['last', '-F', '-n', '20'] + ([username] if username else []))

    if 'crontab' in zvolene and username:
        d['crontab'] = _prikaz(['crontab', '-l', '-u', username])

    return d
