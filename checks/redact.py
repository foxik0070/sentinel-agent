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
_ASSIGN_KEY = (
    r'(?i)'
    r'(["\']?[A-Za-z0-9_]{0,24}'
    r'(?:api[-_]?key|apikey|auth[-_]?token|access[-_]?token|refresh[-_]?token'
    r'|secret[-_]?(?:access[-_]?)?key|client[-_]?secret|password|passwd|pwd|token|secret'
    r'|credential|private[-_]?key|session[-_]?key'
    r'|(?:sshpass|(?<![A-Za-z])pass)(?:phrase)?)'          # DB_PASS=, SSHPASS=, not "bypass="
    r'\b["\']?\s*[:=]\s*)'
)
# An unquoted value ends where a shell ends it: what follows "TOKEN=a;" is a command, not a part of the secret
_VALUE = r'[^\s;|&<>()]+'
_ASSIGN = re.compile(_ASSIGN_KEY + r'("[^"]*"|\'[^\']*\'|' + _VALUE + r')')
# An option whose value is a secret, also with words in front: --db-password, --client-secret
# It starts its own word: "-auth" in the package name google-auth is not an option.
_SECRET_OPTION = (r'(?<![A-Za-z0-9_\-])--?(?:[A-Za-z0-9]{1,40}[-_.]){0,8}'
                  r'(?:api[-_]?key|token|password|passwd|passphrase|pass|pwd|secret|auth|bearer|credential)')
# After a space, what looks like the next option is not the value: "--no-auth --port 8", "--two-pass --epochs 3"
_NEXT_OPTION = r'(?:--[A-Za-z][A-Za-z0-9\-]*|-[A-Za-z])(?=[=\s]|$)'
_FLAG_KEY = r'(?i)(' + _SECRET_OPTION + r'(?:\s*=[=\s]*|\s+(?!' + _NEXT_OPTION + r')))'
_FLAG = re.compile(_FLAG_KEY + r'("[^"]*"|\'[^\']*\'|\S+)')
# A quoted value whose closing quote was cut off: all of it goes
_CUT_VALUE = r'(?:"[^"]*|\'[^\']*)\Z'
_CUT_ASSIGN = re.compile(_ASSIGN_KEY + _CUT_VALUE)
_CUT_FLAG = re.compile(_FLAG_KEY + _CUT_VALUE)
_OPTION_ALONE = re.compile(r'(?i)^' + _SECRET_OPTION + r'$')
_OPTION_JOINED = re.compile(r'(?is)^(' + _SECRET_OPTION + r'=).+$')
# curl -u name:password, sshpass -p password, a token as the only user part of a web address
_USER_PW = re.compile(r'((?<!\S)(?:-u|--user|--proxy-user)(?:\s{1,8}|=)?[^\s:]{0,64}:)(\S+)')
# "-u a:b" that is no password: rsync takes no value after -u (a:/b is a source), sudo -u takes user:group
_NOT_A_LOGIN = re.compile(r'(?:^|[\s;|&(/])(?:rsync|sudo|runuser)(?:\s{1,8}-[A-Za-z\-]{1,30}){0,8}\s{1,8}$')
_SSHPASS = re.compile(r'(\bsshpass\s{1,8}-p\s{0,8})(\S+)')
_URL_TOKEN = re.compile(r'(?i)\b(https?://)[^\s/@:]{8,200}(@)')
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
_URL_CREDS = re.compile(r'\b([a-zA-Z][a-zA-Z0-9+.\-]{0,30}://[^\s:/@]{1,256}:)([^\s@]{1,1024})(@)')     # bounded: else quadratic
# Headers
_HEADER = re.compile(r'(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)(\S+)')
# Private key blocks — the whole body is dropped. The body stops at another BEGIN: without that, every BEGIN of a long
# run of them searched the whole text for an END (seconds of CPU on text its author chooses). _KEY_OPEN takes the rest.
_KEY_BLOCK = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?!-----BEGIN ).)*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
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
# A command line or an environment value is read this far; its owner chooses the length, and up to a MiB of it for
# every process was redacted each cycle. What is sent of it is a few hundred characters.
MAX_ARGV = 4096


# Cheap pre-check: the assignment pattern tries a prefix at every position, so skip it when no keyword can be present.
_ASSIGN_HINT = re.compile(r'(?i)api|auth|access|refresh|secret|client|pass|pwd|token|credential|private|session')


def _mask_user_pw(m):
    if m.group(1).startswith('-u') and _NOT_A_LOGIN.search(m.string[max(0, m.start() - 100):m.start()]):
        return m.group(0)
    return m.group(1) + MASK


def _mask_flag(m):
    if not m.group(1).rstrip().endswith('='):
        return m.group(1) + MASK
    value = m.group(2)                                  # --token=a is an assignment too
    if value[0] in '"\'':
        return m.group(1) + MASK
    head = re.match(_VALUE, value)
    return m.group(1) + MASK + value[head.end():] if head else m.group(0)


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
    s = _URL_TOKEN.sub(r'\1' + MASK + r'\2', s)
    s = _HEADER.sub(r'\1' + MASK, s)
    s = _USER_PW.sub(_mask_user_pw, s)
    s = _SSHPASS.sub(r'\1' + MASK, s)
    if _ASSIGN_HINT.search(s):
        s = _ASSIGN.sub(r'\1' + MASK, s)
    s = _FLAG.sub(_mask_flag, s)
    s = _SHORT_PW.sub(r'\1' + MASK, s)
    s = _PREFIXED.sub(MASK, s)
    s = _AWS_ID.sub(MASK, s)
    s = _JWT.sub(MASK, s)
    s = _PREFIXED2.sub(MASK, s)
    s = _entropy_pass(s)
    return s


def redact_bounded(text):
    """redact() of at most MAX_ARGV characters. A secret lying across the cut would no longer be recognised, so the
    unfinished last word goes and so does a quoted value that lost its closing quote."""
    if not text:
        return text
    s = str(text)
    if len(s) <= MAX_ARGV:
        return redact(s)
    s = re.sub(r'(?<!\S)\S+\Z', '', s[:MAX_ARGV])
    s = _CUT_FLAG.sub(r'\1' + MASK, _CUT_ASSIGN.sub(r'\1' + MASK, s))
    return redact(s) + ' <truncated>'


def redact_argv(argv):
    """A command line given as its arguments, joined and with secrets masked. A secret option takes its whole value,
    also one with spaces in it, which the joined text no longer shows."""
    out, secret, length = [], False, 0
    for arg in argv:
        if length > MAX_ARGV + 1:
            break
        arg = arg[:MAX_ARGV + 1]
        if secret and not arg.startswith('-'):
            out.append(MASK)
        else:
            out.append(_OPTION_JOINED.sub(r'\1' + MASK, arg))
        secret = bool(_OPTION_ALONE.match(arg))
        length += len(out[-1]) + 1
    return redact_bounded(' '.join(out))


def redact_lines(lines):
    """Redaction for a list of lines (cron, logs)."""
    return [redact(l) for l in (lines or [])]
