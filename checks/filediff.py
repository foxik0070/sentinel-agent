"""What changed in a watched file — so a change can be judged without
logging in to the machine.

A snapshot of the file is stored in the baseline (state.json) and compared on change:
  authorized_keys  fingerprints of added / removed keys (with comment)
  passwd           accounts added / removed / with changed UID or shell
  shadow, gshadow  ONLY names of accounts whose line changed — never the content
  group            groups with added / removed members
  other            added / removed lines without comments (cron, sudoers)

A change made by the package manager (the file matches its package) is not a
finding — the baseline moves silently. A change by Ansible is reported; the
finding says that the file carries the "Ansible managed" comment.

Files also live in home directories and the agent runs as root: they are
read with O_NOFOLLOW, symlinks are not followed.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime, timezone

_MAX = 256 * 1024
_MAX_DIFF_LINES = 400
_MAX_KEYS = 1024 * 1024
# /etc/shadow, /etc/gshadow and their copies (shadow-, shadow.bak): only hashes of lines ever leave this module
_SECRET = re.compile(r'g?shadow([-.~].*)?$')


class NotRegular(OSError):
    """A pipe, device, socket or directory where a file is expected."""

    def __init__(self, mode):
        OSError.__init__(self, "not a regular file")
        self.mode = mode


_USER_UNITS = re.compile(r'^(/.+?)/(\.config|\.local)/(systemd|share)/')


def open_nofollow(path):
    """A descriptor of `path` for reading. Under the unit directories of a home no part may be a link: the owner of
    the home chooses them and root reads there."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    found = _USER_UNITS.match(path)
    if not found or "/systemd/user/" not in path:
        return os.open(path, flags)
    parts = path[len(found.group(1)) + 1:].split("/")
    fd = os.open(found.group(1), os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            inner = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = inner
        return os.open(parts[-1], flags, dir_fd=fd)
    finally:
        os.close(fd)


def open_regular(path, follow=False):
    """A binary file object for a regular file only. Watched paths lie in directories users write to: a pipe there
    must not block the open (O_NONBLOCK) and a device must not be read."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK) if follow else open_nofollow(path)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise NotRegular(mode)
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def read_keys_file(path):
    """Lines of an authorized_keys file. A symlink is followed here (sshd follows it too), but only to a regular
    file and only up to a size limit."""
    with open_regular(path, follow=True) as f:
        return (f.read(_MAX_KEYS) or b'').decode('utf-8', errors='replace').splitlines(True)


def _read(path):
    try:
        f = open_regular(path)
    except PermissionError:
        # Denied on the file itself, or on a parent directory not searchable by this account (home directories,
        # /root, the crontabs directory): without root, ask the helper instead of silently treating it as absent.
        if os.geteuid() != 0:
            from checks import privileged
            answer = privileged("file_content", {"path": path})
            return answer.get("text") if answer else None
        return None
    except OSError:
        return None
    try:
        with f:
            return (f.read(_MAX) or b'').decode('utf-8', errors='replace')
    except OSError:
        return None


def _kind(path):
    name = os.path.basename(path)
    if name.startswith('authorized_keys'):
        return 'keys'
    if _SECRET.match(name):
        return 'shadow'
    if path == '/etc/passwd':
        return 'passwd'
    if path == '/etc/group':
        return 'group'
    return 'lines'


def _is_sudoers(path):
    """Sudoers holds rules, never secrets, and every word of a rule matters."""
    return os.path.basename(path) == 'sudoers' or os.path.basename(os.path.dirname(path)) == 'sudoers.d'


def snapshot(path, key=None):
    """Comparable form of the content (without secrets), or None. `key` (the root helper's) signs the raw form of the
    lines in which something is masked."""
    kind = _kind(path)
    # the helper makes the snapshot of what only root may read: neither password files nor passwords leave it
    if os.geteuid() != 0 and kind == 'lines':
        try:
            open_regular(path).close()
        except PermissionError:
            from checks import privileged
            answer = privileged("file_content", {"path": path})
            return answer.get("snapshot") if answer else None
        except OSError:
            return None
    content = _read(path)
    if content is None:
        if kind == 'shadow' and os.geteuid() != 0:
            from checks import privileged
            answer = privileged("file_content", {"path": path})
            return answer.get("snapshot") if answer else None
        return None
    # '\n' only, and only blanks are trimmed: \x0c, \r or U+2028 do not end a line for cron or sshd, and splitting there
    # made a commented out job look like a live one that merely moved
    lines = [r.strip(' \t') for r in content.split('\n')]
    lines = [r for r in lines if r and not r.startswith('#')]
    if kind == 'keys':
        from checks.security import _key_fingerprints_text
        # 'l': one [fingerprint or '', hash of the line] per line, so that a changed option (from=, command=) is told
        # from a reorder
        out = {'k': 'keys', 'v': sorted(_key_fingerprints_text(content)),
               'l': [[(_key_fingerprints_text(r) or [''])[0].split(' ')[0],
                      hashlib.sha256(r.encode()).hexdigest()[:16]] for r in lines[:_MAX_DIFF_LINES]]}
        if len(lines) > _MAX_DIFF_LINES or len(content) >= _MAX:
            out['cut'] = True
        return out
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
    raw = lines[:_MAX_DIFF_LINES]
    shown = masked(raw, path)
    # 'h': '' for a line shown as it is, else a digest of the raw one, so that a changed secret is a changed line
    out = {'k': 'lines', 'v': shown, 'h': ['' if a == b else _digest(a, key) for a, b in zip(raw, shown)]}
    if len(lines) > _MAX_DIFF_LINES or len(content) >= _MAX:
        out['cut'] = True
    return out


_CRON_VARIABLE = re.compile(r'[A-Za-z_"\'][A-Za-z0-9_"\']*\s*=')


def is_crontab(path):
    return path == '/etc/crontab' or path.startswith(('/etc/cron.d/', '/var/spool/cron/'))


def _digest(line, key):
    data = line.encode('utf-8', 'surrogatepass')
    return (hmac.new(key, data, hashlib.sha256) if key else hashlib.sha256(data)).hexdigest()[:16]


def masked(lines, path):
    """Lines of a system file without the secrets in them; a public key stays as its fingerprint. Sudoers is left as
    it is."""
    if _is_sudoers(path):
        return list(lines)
    from checks.redact import redact_lines
    return redact_lines([no_key_blobs(x) for x in lines])


def _reordered(old, new, cron):
    """True only when the same lines stand in another order and that order cannot matter. authorized_keys: not when
    one key has two different lines (sshd takes the first). A crontab: not when it sets variables (they apply to the
    jobs below them). Anywhere else (sudoers, PAM, sshd_config) order is meaning."""
    if old.get('cut') or new.get('cut'):
        return False
    if new['k'] == 'keys':
        a, b = old.get('l'), new.get('l')
        if a is None or a == b or sorted(a) != sorted(b):
            return False
        fps = [fp for fp, _ in set(tuple(x) for x in b) if fp]
        return len(fps) == len(set(fps))
    if new['k'] != 'lines' or not cron:
        return False
    a, b = _entries(old, old), _entries(new, old)
    return a != b and sorted(a) == sorted(b) and not any(_CRON_VARIABLE.match(x) for x, _ in b)


def _entries(snap, other):
    """(shown line, digest) of a 'lines' snapshot; without digests when either side was kept by an older version."""
    v = snap.get('v') or []
    both = 'h' in snap and 'h' in other
    return list(zip(v, snap['h'] if both else [''] * len(v)))


def diff(old, new, cron=False, path=''):
    """{'added': [...], 'removed': [...], 'changed': [...]} — display texts only; 'order': True when only the order
    changed (see _reordered)."""
    out = {'added': [], 'removed': [], 'changed': []}
    if not new:
        out['removed'].append('(file removed)')
        return out
    if not old:
        out['added'].append('(new file)')
        return out
    k = new['k']
    a, b = old.get('v'), new.get('v')
    if k == 'lines':
        # what an older version kept is not masked
        old, new = [x if 'h' in x else dict(x, v=masked(x.get('v') or [], path)) for x in (old, new)]
        before, after = _entries(old, new), _entries(new, old)
        a, b = [x for x, _ in before], [x for x, _ in after]
        had, has = set(before), set(after)
        out['added'] = [_shown(x) for x, h in after if (x, h) not in had][:20]
        out['removed'] = [_shown(x) for x, h in before if (x, h) not in has][:20]
        if not out['added'] and not out['removed']:
            if _reordered(old, new, cron):
                out['order'] = True
            elif a != b and sorted(a) == sorted(b):
                out['changed'] = ['order of the lines']
            else:                                   # comments, spacing, a repeated line, beyond the compared part
                out['changed'] = ['no difference in the compared lines']
    if k == 'keys':
        out['added'] = [_shown(x) for x in b if x not in a][:20]
        out['removed'] = [_shown(x) for x in a if x not in b][:20]
        if not out['added'] and not out['removed']:
            if _reordered(old, new, cron):
                out['order'] = True
            elif k == 'keys' and old.get('l') is not None and sorted(old['l']) != sorted(new.get('l') or []):
                before, after = set(map(tuple, old['l'])), set(map(tuple, new.get('l') or []))
                hit = {fp for fp, _ in before ^ after}
                out['changed'] = ['options of %s' % x for x in b if x.split(' ')[0] in hit][:20]
                if '' in hit:
                    out['changed'].append('other lines')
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


def _rpm_verifies(path):
    """Does `rpm -V` compare the content of this file at all? The packages leave it out for passwd, shadow, group,
    ld.so.conf and others (%verify(not md5 ...), %ghost): there its silence says nothing."""
    try:
        p = subprocess.run(["rpm", "-qf", "--qf", r"[%{FILENAMES}\t%{FILEVERIFYFLAGS}\t%{FILEFLAGS}\n]", path],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                           errors="backslashreplace", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    for line in p.stdout.splitlines():
        name, _, flags = line.partition("\t")
        if os.path.basename(name) == os.path.basename(path) and os.path.realpath(name) == os.path.realpath(path):
            verify, _, kind = flags.partition("\t")
            if verify.isdigit() and kind.isdigit() and int(verify) & 1 and not int(kind) & 64:    # digest; ghost
                return True
    return False


def managed_by(path):
    """'package' / None — a change that is not a finding. An "Ansible managed" comment is not proof of anything:
    whoever can change the file can write it too."""
    for command in (["rpm", "-Vf", path], ["dpkg", "-S", path]):
        try:
            p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, errors="backslashreplace", timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if command[0] == 'rpm':
            # owned by a package and rpm -V reports nothing for this file = as from the package
            if p.returncode == 0 or (p.stdout and path not in p.stdout and 'not owned' not in p.stdout):
                return 'package' if _rpm_verifies(path) else None
            return None
        if p.returncode == 0 and p.stdout.strip():
            owner = p.stdout.split(':', 1)[0]
            try:
                v = subprocess.run(["dpkg", "--verify", owner], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=30)
                if path not in v.stdout:
                    return 'package'
            except (OSError, subprocess.SubprocessError):
                pass
            return None
    return None


def has_ansible_marker(path):
    """Only said in the finding, so the reader can compare it with the last playbook run."""
    return 'Ansible managed' in (_read(path) or '')[:2048]


# The look-behind starts a match only at the start of a word: without it a long "ssh-ssh-ssh-..." comment, which any
# user can write into their own authorized_keys, was rescanned from every position (quadratic, minutes of CPU).
_SHOWN_LINE = 2000
_KEY_BLOB = re.compile(r'(?<![A-Za-z0-9@._-])((?:ssh-|ecdsa-|sk-)[A-Za-z0-9@._-]+) +(AAAA[A-Za-z0-9+/]{20,}={0,3})')


def no_key_blobs(text):
    """The text with every public key replaced by its fingerprint; options and comment stay."""
    def fingerprint(m):
        try:
            blob = base64.b64decode(m.group(2))
        except ValueError:
            return m.group(1) + ' <key>'
        return '%s SHA256:%s' % (m.group(1), base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('='))
    return _KEY_BLOB.sub(fingerprint, text)


def _shown(line):
    line = no_key_blobs(line)
    return line if len(line) <= _SHOWN_LINE else line[:_SHOWN_LINE] + ' <cut>'


# the journal around a change: SSH logins, and modules Ansible logged
_BEFORE, _AFTER = 900, 120
_ACCEPTED = re.compile(r'^(\d+)\.\d+ \S+ sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from ([0-9A-Fa-f:.]+(?:%\w+)?) '
                       r'port \d+ ssh2(?:: \S+ (SHA256:[A-Za-z0-9+/]+))?')


def _journal(args):
    try:
        p = subprocess.run(["journalctl", "-q", "--no-pager"] + args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return []
    return p.stdout.splitlines() if p.returncode == 0 else []


def around(epoch):
    """({'at','user','from','method','key'} of SSH logins, names of Ansible modules) in the journal around `epoch`
    (the file's change; now when the file is gone). Who was there, not proof of who wrote the file."""
    epoch = time.time() if epoch is None else epoch
    window = ["--since", "@%d" % (epoch - _BEFORE), "--until", "@%d" % (epoch + _AFTER)]
    logins = {}
    # Any process can name itself sshd (_COMM) or pick any identifier; the UID is the kernel's. Only root's records
    # count: sshd logs "Accepted" as root, and a user must not be able to write who was there.
    for line in _journal(window + ["-o", "short-unix", "_UID=0", "_COMM=sshd", "_COMM=sshd-session"]):
        m = _ACCEPTED.match(line)
        if m:
            at, method, user, source, key = m.groups()
            who = (user[:64], source, method, key or "")
            logins.pop(who, None)          # repeated logins of one key count once, the last one is shown
            logins[who] = {"at": datetime.fromtimestamp(int(at), timezone.utc).strftime('%H:%M UTC'), "user": who[0],
                           "from": source, "method": method, "key": who[3]}
    modules = []
    # (the match is applied before -n, so a user flooding the journal does not push root's records out)
    for line in _journal(window + ["-o", "json", "--output-fields=SYSLOG_IDENTIFIER,_UID", "-n", "20000", "_UID=0"]):
        if '"ansible-' not in line:
            continue
        try:
            record = json.loads(line)
            name = str(record["SYSLOG_IDENTIFIER"])
            uid = int(record["_UID"])
        except (ValueError, KeyError, TypeError):
            continue
        found = re.fullmatch(r'ansible-([A-Za-z0-9_.-]{1,80})', name)
        if uid != 0 or not found:
            continue
        entry = re.sub(r'^ansible\.(builtin|legacy|posix)\.', '', found.group(1))[:40]
        if entry not in modules:
            modules.append(entry)
    return list(logins.values())[-6:], modules[-10:]


def who_row(row):
    """A row of `who` with one word for the terminal, for every reader of `who`: where systemd-logind keeps the sessions
    (Debian 13) the service stands before it, "sshd pts/3"; a session without a terminal is just "sshd"."""
    return re.sub(r'^(\S+\s+)[A-Za-z][\w.-]* (?=pts/\d|tty)', r'\1', row)


def _who():
    """'user (source, tty)' of the sessions `who` knows (a session without a terminal is not among them)."""
    try:
        p = subprocess.run(["who"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    out = set()
    for row in p.stdout.splitlines():
        parts = who_row(row).split()
        if not parts:
            continue
        m = re.search(r'\(([^()]*)\)\s*$', row)
        source = m.group(1) if m else ""
        tty = parts[1] if len(parts) > 1 else ""
        out.add("%s (%s)" % (parts[0], ", ".join(x for x in (source, tty) if x)) if tty else parts[0])
    return sorted(out)[:10]


def epoch_of(mtime):
    """Back from who_and_when()'s text, None for none."""
    try:
        return datetime.strptime(mtime, '%Y-%m-%d %H:%M UTC').replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def last_change(st):
    """The later of mtime and ctime: anybody who writes a file may set its mtime back, ctime is the kernel's."""
    return max(st.st_mtime, st.st_ctime)


def who_and_when(path):
    """Time of the file's last change and who is logged in now (None = it cannot be found out)."""
    try:
        epoch = last_change(os.lstat(path))
    except PermissionError:
        epoch = None
        if os.geteuid() != 0:
            from checks import privileged
            answer = privileged("file_content", {"path": path})
            epoch = (answer or {}).get("mtime")
    except OSError:
        epoch = None
    mtime = (datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
             if epoch is not None else None)
    return mtime, _who()
