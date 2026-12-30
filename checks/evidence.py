"""Evidence collection for a security finding. READ-ONLY.

A finding by itself only says "something changed". An investigation needs to
know who was logged in at that moment, from where, what was running and what
exactly the file looks like — data that is gone shortly after. Collection
therefore runs right at the finding, on the machine where it happened.

It changes nothing and runs nothing that could change state: no kill, no
write. The worst that can happen is an empty or incomplete result.

All text goes through redaction (checks/redact.py), because command lines,
cron and configuration commonly carry tokens and passwords. Pattern-based
redaction is best effort, so the limits are deliberately low — the less text
leaves the machine, the smaller the surface for a leak.
"""
import errno
import os
import re
import stat
import subprocess

from checks.filediff import _MAX, no_key_blobs
from checks.redact import redact

# Default limits. Evidence goes into the server database, so it must stay small.
MAX_LINES = 40
MAX_CHARS = 4000
TIMEOUT = 10

# /home/user/.ssh/authorized_keys, /var/spool/cron/user, /var/spool/cron/crontabs/user
_USER_FROM_PATH = (
    re.compile(r'^/home/([^/]+)/'),
    re.compile(r'^/var/spool/cron/(?:crontabs/)?([^/]+)$'),
    re.compile(r'^/root/()'),
)


def username_from_path(path):
    """The user the changed file belongs to. Returns None when it cannot be told."""
    p = (path or '').strip()
    for pattern in _USER_FROM_PATH:
        m = pattern.match(p)
        if m:
            return m.group(1) or 'root'
    return None


def _trim(text):
    if not text:
        return ''
    lines = str(text).splitlines()[:MAX_LINES]
    out = '\n'.join(lines)
    return out[:MAX_CHARS]


def _command(argv):
    """Run a read-only command. An error comes back as text, never as an exception."""
    try:
        # COLUMNS bounds what ps prints per process: its owner chooses the length of a command line
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                           errors="backslashreplace", timeout=TIMEOUT, env=dict(os.environ, COLUMNS="4096"))
        # redacted before the cut: half a secret is not recognised; far more lines than are kept, but not all
        return _trim(redact("\n".join(p.stdout.split("\n", 5 * MAX_LINES)[:5 * MAX_LINES])))
    except FileNotFoundError:
        return f'<command {argv[0]} not available>'
    except subprocess.TimeoutExpired:
        return f'<command {argv[0]} did not finish within {TIMEOUT}s>'
    except Exception as e:
        return f'<command {argv[0]} failed: {type(e).__name__}>'


def _file(path):
    """Read a file WITHOUT following symlinks.

    Watched paths lie in directories the user writes to
    (/home/<user>/.ssh/authorized_keys). The agent runs as root, so a plain
    open() would let the user plant a symlink and make the agent read any
    file on the machine and send its content to the server. Verified that it
    worked: a symlink to a file with mode 0600 was read in full.

    O_NOFOLLOW refuses it in the kernel already. That the file is a symlink is
    not hidden though — it is an important finding by itself, so it is recorded.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return '<file does not exist>'
    except PermissionError:
        return '<no read permission>'
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            try:
                target = os.readlink(path)
            except OSError:
                target = '?'
            return f'<SUSPICIOUS: the path is a symlink to {target} — not read>'
        return f'<cannot read: {type(e).__name__}>'
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return '<SUSPICIOUS: not a regular file — not read>'
        with os.fdopen(fd, encoding='utf-8', errors='replace') as f:
            return redact(_trim(no_key_blobs(f.read(_MAX))))    # its owner chooses the size
    except Exception as e:
        try:
            os.close(fd)
        except OSError:
            pass
        return f'<cannot read: {type(e).__name__}>'


def collect(changed_paths=None, username=None, items=None):
    """Collect evidence. `items` limits what is collected (default everything).

    Returns a dict that can be attached to the event. On any problem it holds
    a text saying what failed — never an exception, because evidence
    collection must not break the report of the finding itself.
    """
    chosen = set(items or ('files', 'processes', 'connections', 'logins', 'crontab'))
    paths = [p for p in (changed_paths or []) if p]

    if not username:
        for p in paths:
            username = username_from_path(p)
            if username:
                break

    d = {'collected_for': username or '<unknown>'}

    if 'files' in chosen and paths:
        # Changed files are the core of the evidence: public keys in
        # authorized_keys are no secret and they are what tells WHOSE key was added.
        d['files'] = {p: _file(p) for p in paths[:5]}

    if 'processes' in chosen:
        if username:
            d['processes'] = _command(['ps', '-u', username, '-o',
                                       'pid,ppid,etime,cmd'])
        else:
            d['processes'] = _command(['ps', '-eo', 'pid,user,etime,cmd'])

    if 'connections' in chosen:
        d['connections'] = _command(['ss', '-tnp'])

    if 'logins' in chosen:
        d['logins'] = _command(['last', '-F', '-n', '20'] + ([username] if username else []))

    if 'crontab' in chosen and username:
        d['crontab'] = _command(['crontab', '-l', '-u', username])

    if os.geteuid() != 0:
        _from_helper(d, paths[:5])
    return d


def _from_helper(d, paths):
    """Without root other users' keys and crontabs cannot be read: the root helper hands out the watched ones."""
    from checks import privileged
    wanted = [p for p in paths if p]
    answer = privileged("evidence", {"paths": wanted}) if wanted and ('files' in d or 'crontab' in d) else None
    answer = answer or {}
    if 'files' in d:
        d['files'].update((p, text) for p, text in (answer.get("files") or {}).items() if p in d['files'])
    if 'crontab' in d:
        d['crontab'] = answer.get("crontab") or d['crontab'] or '<no read permission>'
