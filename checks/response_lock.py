"""Account-lock helpers of the automatic response: the block appended to shell
files, the undo script and the symlink-safe file edit. Used by checks.response
(apply_plan), which re-exports these names."""
import errno
import os
import stat

# Marker in shell files. Not used for unlocking (restoring the backup does
# that), but it shows at a glance where the change came from.
LOCK_MARKER = '# --- sentinel: account locked by automatic response ---'


def lock_block(message, reference=''):
    """Block appended to the shell files.

    The message comes from the configuration so the repository holds no
    specific contact. The finding reference is added when present — without
    it support only has the name and the host.
    """
    lines = [LOCK_MARKER]
    for r in str(message or 'This account has been locked because of suspicious activity.').splitlines():
        lines.append('echo ' + _sh_quote(r))
    if reference:
        lines.append('echo ' + _sh_quote(f'Finding reference: {reference}'))
    lines.append('exit 1')
    lines.append(LOCK_MARKER.replace('locked by', 'end of lock by'))
    return '\n'.join(lines) + '\n'


def _sh_quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def undo_script(username, backups, reference=''):
    """Script that reverts exactly what the playbook changed."""
    lines = [
        '#!/bin/bash',
        '# Unlock an account locked by automatic response.',
        f'# Account: {username}',
    ]
    if reference:
        lines.append(f'# Finding: {reference}')
    lines += [
        '#',
        '# Restores the original shell files from the backup. Banned IPs must be',
        '# unbanned separately (fail2ban-client unban <IP>) and you must VERIFY',
        '# that the account is no longer compromised — unlocking alone fixes nothing.',
        'set -euo pipefail',
        '',
    ]
    for target, backup in sorted(backups.items()):
        lines.append(f'if [ -f {_sh_quote(backup)} ]; then')
        lines.append(f'    cp -a {_sh_quote(backup)} {_sh_quote(target)}')
        lines.append(f'    echo "restored: {target}"')
        lines.append('else')
        lines.append(f'    echo "MISSING backup {backup}, {target} not restored" >&2')
        lines.append('fi')
    lines.append('')
    lines.append(f'echo "Account {username} unlocked. Check authorized_keys and cron."')
    return '\n'.join(lines) + '\n'


def _lock_file(path, block, stamp, expected_uid):
    """Back up the file and append the lock WITHOUT following symlinks.

    The file lies in the user's home directory, where the user writes — and
    the agent runs as root. A plain open() would let the user plant a symlink
    and make the agent write as root into any file on the machine.

    Hence: O_NOFOLLOW refuses a symlink in the kernel already, fstat on the
    OPEN descriptor checks it is a regular file owned by the user being locked
    (checked on the descriptor, not the path, so it cannot be bypassed by
    swapping between check and write).

    Returns (path_to_backup | None, error | None).
    """
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None, 'file does not exist, not locking'
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            return None, f'SUSPICIOUS: the path is a symlink, not locking ({path})'
        return None, f'{type(e).__name__}: {e}'

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, 'SUSPICIOUS: not a regular file, not locking'
        if expected_uid is not None and st.st_uid != expected_uid:
            return None, (f'SUSPICIOUS: the file belongs to uid {st.st_uid}, '
                          f'expected {expected_uid} — not locking')
        if st.st_nlink > 1:
            return None, (f'SUSPICIOUS: the file has {st.st_nlink} links '
                          f'(hardlink), not locking')

        os.lseek(fd, 0, os.SEEK_SET)
        original = os.read(fd, 1024 * 1024)

        # The backup is created with O_EXCL: if the user planted the backup
        # file in advance (including a symlink), it must not be written. When
        # the backup is not created, NO LOCK IS ADDED — there would be no way back.
        bak = f'{path}.before-lock-{stamp}'
        try:
            bfd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                          0o600)
        except FileExistsError:
            return None, (f'backup {bak} already exists — not locking, '
                          f'without a backup there would be no way back')
        except OSError as e:
            return None, f'cannot create the backup ({type(e).__name__}), not locking'
        try:
            os.write(bfd, original)
        finally:
            os.close(bfd)

        os.lseek(fd, 0, os.SEEK_END)
        os.write(fd, ('\n' + block).encode('utf-8'))
        return bak, None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
