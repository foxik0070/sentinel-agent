"""Redaction of secrets from text that leaves the machine.

Used wherever we send something a person wrote or another program composed:
command lines, cron, configuration content. Such text often carries tokens,
passwords and private keys.

Pattern-based redaction is **best-effort**: it catches known forms, not
everything. When it is the only barrier between a secret and the server
database, keep that in mind and keep the patterns broad. We would rather
redact something that turned out not to be a secret than let one through.
"""
import re

# Assignments and options: --token=X, -p X, PASSWORD=X, "api_key": "X"
# The prefix is bounded: unbounded it was tried again from every position of a long identifier-like string,
# which made redaction quadratic (5000 characters took 4 seconds; found by fuzzing).
# The keyword may have a prefix (PGPASSWORD, MYSQL_PWD) and be quoted like a
# JSON key ("client_secret": "..."). Without that both would get through.
_ASSIGN = re.compile(
    r'(?i)'
    r'(["\']?[A-Za-z0-9_]{0,24}'
    r'(?:api[-_]?key|apikey|auth[-_]?token|access[-_]?token|refresh[-_]?token'
    r'|secret[-_]?(?:access[-_]?)?key|client[-_]?secret|password|passwd|pwd|token|secret'
    r'|credential|private[-_]?key|session[-_]?key)'
    r'\b["\']?\s*[:=]\s*)'
    r'("[^"]*"|\'[^\']*\'|\S+)'
)
_FLAG = re.compile(
    r'(?i)(--?(?:api[-_]?key|token|password|passwd|secret|auth|bearer)[=\s]+)(\S+)'
)
# mysql/redis style: -pSECRET (no space)
_SHORT_PW = re.compile(r'(?i)(\s-p)(?!\s)(\S+)')

# Values that are secrets by their form alone
_PREFIXED = re.compile(
    r'\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|github_pat|xoxb|xoxp|xoxa|xoxs|xapp'
    r'|glpat|gltoken|npm|dop_v1|shpat|sq0csp|AIza)[-_][A-Za-z0-9_\-]{8,}'
)
_AWS_ID = re.compile(r'\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{12,}\b')
# JWT: three base64url parts separated by dots
_JWT = re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b')
# Credentials in a URL: scheme://user:password@host
_URL_CREDS = re.compile(r'\b([a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:)([^\s@]+)(@)')
# Headers
_HEADER = re.compile(r'(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)(\S+)')
# Private key blocks — the whole body is dropped
_KEY_BLOCK = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
    re.S,
)

# More provider formats (by the shape of the value, whatever the variable is called)
_PREFIXED2 = re.compile(
    r'\b(?:hf_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9_\-]{20,}|dckr_pat_[A-Za-z0-9_\-]{10,}|pypi-AgE[A-Za-z0-9_\-]{20,}'
    r'|glsa_[A-Za-z0-9_]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|key-[0-9a-f]{32}|SK[0-9a-f]{32}'
    r'|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}'
    r'|AccountKey=[A-Za-z0-9+/=]{20,}|SharedAccessKey=[A-Za-z0-9+/=]{20,})'
)
# A PGP block ends in "PRIVATE KEY BLOCK-----", which the ordinary pattern above does not match
_PGP_BLOCK = re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----.*?(?:-----END PGP PRIVATE KEY BLOCK-----|\Z)', re.S)
# The evidence is cut to a few thousand characters, so a key block often has NO end: everything after BEGIN goes
_KEY_OPEN = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*\Z', re.S)

# Last resort, by entropy: a long mixed token that is not any of the harmless long things (paths, checksums,
# fingerprints, UUIDs, versions). It only looks at tokens that stand alone, never inside a word or a path.
_TOKEN = re.compile(r'(?<![A-Za-z0-9/_.:=+\-])([A-Za-z0-9_\-+/=]{28,})(?![A-Za-z0-9/_.:=+\-])')
_HARMLESS = re.compile(r'^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{56}|[0-9a-f]{64}|[0-9a-f]{128})$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
ENTROPY_MIN = 4.0


def _entropy(tok):
    import math
    from collections import Counter
    n = len(tok)
    return -sum(c / n * math.log2(c / n) for c in Counter(tok).values())


def _looks_secret(tok):
    if _HARMLESS.match(tok) or tok.count('/') > 1:           # checksums, UUIDs, paths
        return False
    classes = sum(bool(re.search(p, tok)) for p in (r'[a-z]', r'[A-Z]', r'[0-9]'))
    if classes < 3 and not re.search(r'[+/=_\-]', tok):
        return False
    if re.search(r'[a-z]{6,}', tok) and tok.lower() == tok:  # a long lower-case word-like name
        return False
    return _entropy(tok) >= ENTROPY_MIN


def _entropy_pass(s):
    return _TOKEN.sub(lambda m: MASK if _looks_secret(m.group(1)) else m.group(0), s)


MASK = '<redacted>'
MAX_INPUT = 100_000


# Cheap pre-check: the assignment pattern tries a prefix at every position, so skip it when no keyword can be present.
_ASSIGN_HINT = re.compile(r'(?i)api|auth|access|refresh|secret|client|pass|pwd|token|credential|private|session')


def redact(text):
    """Return the text with secrets masked. None/empty is returned unchanged."""
    if not text:
        return text
    s = str(text)
    # Callers pass a few thousand characters at most; a hard cap keeps the worst case bounded whatever arrives.
    if len(s) > MAX_INPUT:
        s = s[:MAX_INPUT] + ' <truncated>'
    s = _KEY_BLOCK.sub('-----BEGIN PRIVATE KEY-----' + MASK + '-----END PRIVATE KEY-----', s)
    s = _PGP_BLOCK.sub('-----BEGIN PGP PRIVATE KEY BLOCK-----' + MASK, s)
    s = _KEY_OPEN.sub('-----BEGIN PRIVATE KEY-----' + MASK, s)
    s = _URL_CREDS.sub(r'\1' + MASK + r'\3', s)
    s = _HEADER.sub(r'\1' + MASK, s)
    if _ASSIGN_HINT.search(s):
        s = _ASSIGN.sub(r'\1' + MASK, s)
    s = _FLAG.sub(r'\1' + MASK, s)
    s = _SHORT_PW.sub(r'\1' + MASK, s)
    s = _PREFIXED.sub(MASK, s)
    s = _AWS_ID.sub(MASK, s)
    s = _JWT.sub(MASK, s)
    s = _PREFIXED2.sub(MASK, s)
    s = _entropy_pass(s)
    return s


def redact_lines(lines):
    """Redaction for a list of lines (cron, logs)."""
    return [redact(l) for l in (lines or [])]
