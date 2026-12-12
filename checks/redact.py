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
# The keyword may have a prefix (PGPASSWORD, MYSQL_PWD) and be quoted like a
# JSON key ("client_secret": "..."). Without that both would get through.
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

MASK = '<redacted>'


def redact(text):
    """Return the text with secrets masked. None/empty is returned unchanged."""
    if not text:
        return text
    s = str(text)
    s = _KEY_BLOCK.sub('-----BEGIN PRIVATE KEY-----' + MASK + '-----END PRIVATE KEY-----', s)
    s = _URL_CREDS.sub(r'\1' + MASK + r'\3', s)
    s = _HEADER.sub(r'\1' + MASK, s)
    s = _ASSIGN.sub(r'\1' + MASK, s)
    s = _FLAG.sub(r'\1' + MASK, s)
    s = _SHORT_PW.sub(r'\1' + MASK, s)
    s = _PREFIXED.sub(MASK, s)
    s = _AWS_ID.sub(MASK, s)
    s = _JWT.sub(MASK, s)
    return s


def redact_lines(lines):
    """Redaction for a list of lines (cron, logs)."""
    return [redact(l) for l in (lines or [])]
