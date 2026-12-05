"""Redakce tajemstvi z textu, ktery opousti stroj.

Pouziva se vsude, kde se posila neco, co clovek napsal nebo co slozil jiny
program: prikazove radky, cron, obsah konfiguraci. Takovy text bezne nese
tokeny, hesla a privatni klice.

Redakce podle vzoru je **best-effort**: zachyti znamé tvary, ne vsechno.
Kdyz je to jedina bariera mezi tajemstvim a databazi serveru, je potreba
s tim pocitat a vzory drzet siroke. Proto radeji redigujeme i to, co
tajemstvi nakonec nebylo, nez abychom neco propustili.
"""
import re

# Prirazeni a prepinace: --token=X, -p X, PASSWORD=X, "api_key": "X"
# Klicove slovo smi mit predponu (PGPASSWORD, MYSQL_PWD) a byt v uvozovkach
# jako klic v JSON ("client_secret": "..."). Bez toho projde oboji.
_ASSIGN = re.compile(
    r'(?i)'
    r'(["\']?[A-Za-z0-9_]*'
    r'(?:api[-_]?key|apikey|auth[-_]?token|access[-_]?token|refresh[-_]?token'
    r'|secret[-_]?(?:access[-_]?)?key|client[-_]?secret|password|passwd|pwd|token|secret'
    r'|credential|private[-_]?key|session[-_]?key)'
    r'\b["\']?\s*[:=]\s*)'
    r'("[^"]*"|\'[^\']*\'|\S+)'
)
_FLAG = re.compile(
    r'(?i)(--?(?:api[-_]?key|token|password|passwd|secret|auth|bearer)[=\s]+)(\S+)'
)
# mysql/redis styl: -pHESLO (bez mezery)
_SHORT_PW = re.compile(r'(?i)(\s-p)(?!\s)(\S+)')

# Hodnoty, ktere jsou tajemstvim uz svym tvarem
_PREFIXED = re.compile(
    r'\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|github_pat|xoxb|xoxp|xoxa|xoxs|xapp'
    r'|glpat|gltoken|npm|dop_v1|shpat|sq0csp|AIza)[-_][A-Za-z0-9_\-]{8,}'
)
_AWS_ID = re.compile(r'\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{12,}\b')
# JWT: tri casti base64url oddelene teckou
_JWT = re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b')
# Prihlasovaci udaje v URL: scheme://uzivatel:heslo@host
_URL_CREDS = re.compile(r'\b([a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:)([^\s@]+)(@)')
# Hlavicky
_HEADER = re.compile(r'(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)(\S+)')
# Bloky privatnich klicu — zahodi se cele telo
_KEY_BLOCK = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
    re.S,
)

MASKA = '<redacted>'


def redact(text):
    """Vrati text se zamaskovanymi tajemstvimi. None/prazdne vraci beze zmeny."""
    if not text:
        return text
    s = str(text)
    s = _KEY_BLOCK.sub('-----BEGIN PRIVATE KEY-----' + MASKA + '-----END PRIVATE KEY-----', s)
    s = _URL_CREDS.sub(r'\1' + MASKA + r'\3', s)
    s = _HEADER.sub(r'\1' + MASKA, s)
    s = _ASSIGN.sub(r'\1' + MASKA, s)
    s = _FLAG.sub(r'\1' + MASKA, s)
    s = _SHORT_PW.sub(r'\1' + MASKA, s)
    s = _PREFIXED.sub(MASKA, s)
    s = _AWS_ID.sub(MASKA, s)
    s = _JWT.sub(MASKA, s)
    return s


def redact_lines(lines):
    """Redakce pro seznam radku (cron, logy)."""
    return [redact(l) for l in (lines or [])]
