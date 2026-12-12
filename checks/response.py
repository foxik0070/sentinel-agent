"""Automatic response to a security finding. Runs in the AGENT, locally.

Deliberately in the agent, not on the server over SSH: the agent is already on
the machine, needs no credentials to act and works even when the server cannot
reach the node, which is exactly when a response matters most.

The module has two parts that must not be mixed:

  DECISION   (build_plan, is_protected, rate_ok, ...) is pure: it runs nothing
             and changes nothing, so all of it can be tested.
  EXECUTION  (apply_plan) has a SINGLE gate and without mode == 'execute' it
             does nothing but write to the journal.

The default mode is dry_run. Switching to execute is a conscious decision of
the administrator; until the list of protected accounts is filled in, execute
is refused, because locking a service account would blind the monitoring at
the very moment of an incident.
"""
import errno
import fnmatch
import os
import stat
import pwd
import re
import subprocess
import time

MODES = ('log_only', 'dry_run', 'propose', 'execute')
MODE_DEFAULT = 'dry_run'

# Marker in shell files. Not used for unlocking (restoring the backup does
# that), but it shows at a glance where the change came from.
LOCK_MARKER = '# --- sentinel: account locked by automatic response ---'

TIMEOUT = 15


# ── Decision (pure, changes nothing) ────────────────────────────────────────

def mode_of(cfg, playbook=None):
    """Response mode. A playbook may have its own, otherwise the global one applies.

    A per-response mode is needed because responses differ a lot in impact:
    locking an account is not the same as ending a process. Without it,
    switching one response to live would switch on all of them.

    An unknown value falls back to dry_run, not to the last valid one: a typo
    in the configuration must not cause anything to run.
    """
    cfg = cfg or {}
    if playbook:
        pb = (cfg.get('playbooks', {}) or {}).get(playbook, {}) or {}
        if 'mode' in pb:
            m = str(pb.get('mode')).strip().lower()
            return m if m in MODES else MODE_DEFAULT
    m = str(cfg.get('mode', MODE_DEFAULT)).strip().lower()
    return m if m in MODES else MODE_DEFAULT


def _uid_of(username):
    try:
        return pwd.getpwnam(username).pw_uid
    except Exception:
        return None


def is_protected(username, hostname, cfg):
    """Return the REASON why the account must not be locked, or None.

    The reason is text so the journal shows which safeguard applied:
    "nothing happened" is useless when investigating.
    """
    nl = (cfg or {}).get('never_lock', {}) or {}

    for pattern in nl.get('hosts', []) or []:
        if fnmatch.fnmatch(hostname or '', pattern):
            return f"host {hostname} matches the protected pattern {pattern}"

    if not username:
        return "the user cannot be determined"

    protected = [u.strip() for u in (nl.get('users', []) or []) if u.strip()]
    if username in protected:
        return f"account {username} is on the protected list"

    limit = nl.get('uid_below')
    if limit is not None:
        uid = _uid_of(username)
        if uid is None:
            return f"account {username} has no pwd entry, the uid cannot be checked"
        try:
            if uid < int(limit):
                return f"account {username} has uid {uid} < {limit}"
        except (TypeError, ValueError):
            return "never_lock.uid_below is not a number"
    return None


def execute_allowed(cfg):
    """Return the reason why execute is NOT allowed, or None.

    An empty list of protected accounts blocks on purpose: without it the
    first false finding could lock a service account.
    """
    nl = (cfg or {}).get('never_lock', {}) or {}
    if not [u for u in (nl.get('users', []) or []) if str(u).strip()]:
        return ("never_lock.users is empty: add service and shared accounts, "
                "until then the mode stays at most dry_run")
    return None


def rate_ok(history, hostname, cfg, now=None):
    """Enforce the hourly cap of interventions. `history` is a list of (time, host).

    Returns (True, None) or (False, reason).
    """
    now = now if now is not None else time.time()
    lim = (cfg or {}).get('limits', {}) or {}
    window = [(t, h) for (t, h) in (history or []) if now - t < 3600]

    max_host = lim.get('max_per_host_per_hour')
    if max_host is not None:
        n = sum(1 for (_, h) in window if h == hostname)
        if n >= int(max_host):
            return False, f"per-host cap reached ({n}/{max_host} per hour)"

    max_total = lim.get('max_total_per_hour')
    if max_total is not None and len(window) >= int(max_total):
        return False, f"total cap reached ({len(window)}/{max_total} per hour)"
    return True, None


def source_ips(username):
    """Addresses the user is logged in from RIGHT NOW. An empty list is a valid
    result: the attacker may have left already and the rest of the playbook
    runs anyway."""
    ips = []
    try:
        p = subprocess.run(['who'], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=TIMEOUT)
        for line in p.stdout.splitlines():
            parts = line.split()
            if not parts or parts[0] != username:
                continue
            m = re.search(r'\(([^)]+)\)', line)
            if m:
                addr = m.group(1).strip()
                # who also lists ":0" for the local console, which is not an IP
                if re.match(r'^[0-9a-fA-F:.]+$', addr) and addr not in (':0',):
                    ips.append(addr)
    except Exception:
        pass
    return sorted(set(ips))


# A wrapper the infrastructure team may install on the machine. When present it
# is used: it has its own safeguards (refuses the internal network, checks the
# jail) and stays the single place where bans are made. Without it the agent
# calls fail2ban-client directly; it runs as root, so it needs no sudo.
F2B_WRAPPER = "/usr/local/sbin/sentinel-f2b"

# Wrapper exit code meaning "I deliberately did nothing". Contract: 3 is never
# used for anything else, new reasons get 6+.
WRAPPER_SKIPPED = 3

# Addresses that are NEVER banned.
_ALWAYS_PROTECTED = ("127.", "::1", "0.0.0.0", "169.254.", "fe80:")


def _is_plain_ip(address):
    """A bare address, not a name or a range. CIDR is refused on purpose:
    a bulk ban irreversibly cuts off other people's networks."""
    a = (address or "").strip()
    if not a or "/" in a:
        return False
    try:
        import ipaddress
        ipaddress.ip_address(a)
        return True
    except Exception:
        return False


def own_addresses():
    """Addresses of this machine. Banning yourself is a trivial way to cut
    yourself off."""
    out = set()
    try:
        p = subprocess.run(["ip", "-o", "addr", "show"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=TIMEOUT)
        for m in re.finditer(r"inet6?\s+([0-9a-fA-F:.]+)/", p.stdout or ""):
            out.add(m.group(1))
    except Exception:
        pass
    return out


def protected_reason(address, cfg=None):
    """Reason why the address must not be banned, or an empty string."""
    a = (address or "").strip()
    if not _is_plain_ip(a):
        return "not a bare address"
    if a.startswith(_ALWAYS_PROTECTED):
        return "local or link-local address"
    if a in own_addresses():
        return "address of this machine"
    for net in ((cfg or {}).get("protected_networks") or []):
        try:
            import ipaddress
            if ipaddress.ip_address(a) in ipaddress.ip_network(str(net), strict=False):
                return "protected network %s" % net
        except Exception:
            continue
    return ""


def _jail_exists(jail):
    """A typo in the jail name would otherwise pass silently as success."""
    try:
        p = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=TIMEOUT)
        return bool(re.search(r"\b%s\b" % re.escape(jail), p.stdout or ""))
    except Exception:
        # When the state cannot be read, the command itself decides.
        return True


def _list_jails():
    """fail2ban jails on the machine, or None when they cannot be read."""
    try:
        p = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=TIMEOUT)
    except Exception:
        return None
    m = re.search(r"Jail list:\s*(.*)", p.stdout or "")
    if not m:
        return None
    return [j.strip() for j in m.group(1).split(",") if j.strip()]


def ban_jails(cfg):
    """Which jails to ban into.

    It used to be a single jail (`fail2ban_jail`, default sshd), but machines
    that name their jails differently (e.g. one with an action into network
    blocking and one local) have no sshd, so the ban did nothing. Order:
    `fail2ban_jails` (list) -> `fail2ban_jail` -> every jail with 'ssh' in its name.
    """
    c = cfg or {}
    explicit = c.get('fail2ban_jails')
    if isinstance(explicit, str):
        explicit = [explicit]
    if explicit:
        return [str(j) for j in explicit if str(j).strip()]
    if c.get('fail2ban_jail'):
        return [str(c['fail2ban_jail'])]
    jails = _list_jails()
    if jails is None:
        return ['sshd']
    return [j for j in jails if 'ssh' in j.lower()]


def _ip_in_jail(jail, ip):
    """Is the address among the banned ones in the jail?"""
    try:
        p = subprocess.run(["fail2ban-client", "status", jail], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=TIMEOUT)
        m = re.search(r"Banned IP list:\s*(.*)", p.stdout or "")
        return bool(m and ip in m.group(1).split())
    except Exception:
        return False


def ban_command(jail, ip):
    """Arguments for the ban. Uses the wrapper when the machine has it."""
    if os.path.exists(F2B_WRAPPER):
        return [F2B_WRAPPER, "ban", jail, ip]
    return ["fail2ban-client", "set", jail, "banip", ip]


def build_plan(trigger, changed_paths, username, hostname, cfg):
    """Put together the intervention plan. Runs NOTHING.

    Returns a dict with 'steps' (what would be done) and 'skipped' (what not and why).
    """
    pb = ((cfg or {}).get('playbooks', {}) or {}).get('compromised_account', {}) or {}
    plan = {
        'playbook': 'compromised_account',
        'trigger': trigger,
        'user': username,
        'host': hostname,
        'mode': mode_of(cfg, 'compromised_account'),
        'steps': [],
        'skipped': [],
    }

    if trigger not in (pb.get('triggers', []) or []):
        plan['skipped'].append(f"trigger {trigger} is not in the playbook configuration")
        return plan

    reason = is_protected(username, hostname, cfg)
    if reason:
        plan['skipped'].append(reason)
        return plan

    chosen = pb.get('steps', []) or []

    if 'ban_source_ips' in chosen:
        ips = source_ips(username)
        if ips:
            plan['steps'].append({'step': 'ban_source_ips', 'ips': ips})
        else:
            plan['skipped'].append("no active session, nothing to ban")

    if 'lock_shell' in chosen:
        files = [os.path.join(os.path.expanduser(f'~{username}'), n)
                 for n in ('.bashrc', '.bash_profile')]
        plan['steps'].append({'step': 'lock_shell', 'files': files,
                              'message': pb.get('message', '')})

    if 'kill_user_processes' in chosen:
        plan['steps'].append({'step': 'kill_user_processes', 'user': username})

    plan['changed_paths'] = list(changed_paths or [])
    return plan


# ── Response to running AI: ending processes ────────────────────────────────
#
# Categories that are ended. `api` deliberately NOT: such a process is only
# recognised by its connection to a provider, so it can be anything that just
# calls some API — the risk of a mistake is the highest and the benefit lowest.
AI_KILL_CATEGORIES = ('cli', 'runtime', 'mcp')

# Processes that are never ended, regardless of configuration.
AI_KILL_NEVER_PIDS = (1,)


def _proc_start_ticks(pid):
    """Process start time in ticks, or None.

    Used to check that the PID still belongs to the same process. Between
    detection and action the system may recycle the PID and the action would
    hit a completely different process — the worst possible mix-up for a kill.
    """
    try:
        with open('/proc/%d/stat' % int(pid), 'rb') as f:
            data = f.read().decode('utf-8', 'replace')
    except (OSError, ValueError):
        return None
    # The process name is in parentheses and may contain spaces and
    # parentheses, so the LAST closing parenthesis is searched for.
    end = data.rfind(')')
    if end < 0:
        return None
    fields = data[end + 2:].split()
    try:
        return int(fields[19])  # starttime is field 22 overall
    except (IndexError, ValueError):
        return None


def build_ai_plan(sessions, hostname, cfg):
    """Put together the plan to end running AI processes. Runs NOTHING.

    ALL sessions found in the chosen categories are ended, including the
    administrator's — that is what was asked for. A live run therefore also
    ends the tool someone is working with on the machine right now.

    For runtimes under systemd ending has only a TEMPORARY effect: a service
    with Restart=always comes back. The unit is deliberately not stopped;
    stopping a service is an operations decision, not a security response.
    """
    pb = ((cfg or {}).get('playbooks', {}) or {}).get('ai_processes', {}) or {}
    plan = {
        'playbook': 'ai_processes',
        'host': hostname,
        'mode': mode_of(cfg, 'ai_processes'),
        'steps': [],
        'skipped': [],
    }

    if not pb.get('enabled', False):
        plan['skipped'].append('the ai_processes response is not enabled')
        return plan

    categories = tuple(pb.get('categories') or AI_KILL_CATEGORIES)
    unknown = [k for k in categories if k not in AI_KILL_CATEGORIES]
    if unknown:
        plan['skipped'].append('unknown category: %s' % ', '.join(sorted(unknown)))
        categories = tuple(k for k in categories if k in AI_KILL_CATEGORIES)

    own = os.getpid()
    for s in sessions or []:
        if s.get('category') not in categories:
            continue
        try:
            pid = int(s.get('pid'))
        except (TypeError, ValueError):
            continue
        if pid in AI_KILL_NEVER_PIDS:
            plan['skipped'].append('PID %d is never ended' % pid)
            continue
        if pid == own:
            # Ending itself would mean the response never finishes and
            # nothing gets recorded.
            plan['skipped'].append('PID %d is the agent itself' % pid)
            continue
        plan['steps'].append({
            'step': 'kill_ai_process',
            'pid': pid,
            'user': s.get('user') or '',
            'tool': s.get('tool') or '',
            'category': s.get('category') or '',
            # The start time is checked right before acting. Without it the
            # action could hit another process that got the same PID meanwhile.
            'start_ticks': _proc_start_ticks(pid),
        })

    if not plan['steps'] and not plan['skipped']:
        plan['skipped'].append('no running AI session in the chosen categories')
    return plan


# Message written to the user's session. In ENGLISH on purpose: users of
# such machines come from many countries.
#
# The contact comes from the configuration so the repository holds none,
# the same as for the account-lock message.
AI_NOTICE_TEMPLATE = """\
========================================================================
  SECURITY NOTICE - AI tooling is not permitted on this system
========================================================================

Prohibited activity was detected in your session on {host} and the
following processes have been terminated:

{processes}

Running AI agents or self-hosted AI model servers on this machine is not
allowed. This includes command-line AI assistants, local model runtimes
such as Ollama or vLLM, and their helper processes.

Any unsaved work in those processes may have been lost.

This event has been recorded and reported to the monitoring system
together with your account name, the host and the time.

If you believe this is a mistake, or you need AI tooling for your work,
please contact {support} instead of starting it again.
========================================================================
"""

# Terminal name from `who`. A strict form, because it becomes part of a path.
_TTY_FORM = re.compile(r"^(?:pts/\d{1,4}|tty\d{1,4}|ttyS\d{1,3})$")


def ai_notice(host, steps, support):
    """Text written to the user. Sends nothing."""
    lines = []
    for k in steps:
        label = k.get("tool") or k.get("category") or "AI process"
        lines.append("  %-28s PID %s" % (label, k.get("pid")))
    return AI_NOTICE_TEMPLATE.format(
        host=host or "this host",
        processes="\n".join(lines) or "  (none)",
        support=support or "your system administrator")


def user_ttys(username):
    """Terminals the user is logged in on.

    /dev/pts is deliberately not read as a whole: only someone who is really
    logged in gets the message, and only on their own terminal.
    """
    try:
        v = subprocess.run(["who"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=TIMEOUT)
    except Exception:
        return []
    out = []
    for line in (v.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != username:
            continue
        if not _TTY_FORM.match(parts[1]):
            continue
        out.append("/dev/" + parts[1])
    return sorted(set(out))


def write_to_tty(path, text, expected_uid=None):
    """Write text to a terminal. Returns None on success, otherwise the reason.

    The terminal is opened with O_NOFOLLOW and O_NONBLOCK and checked to be
    a real character device owned by the expected user:
      - O_NOFOLLOW, so no symlink to another file can be planted,
      - the owner check, so the message does not end up on someone else's terminal,
      - O_NONBLOCK, because a write to a disconnected terminal may hang.
    """
    fd = None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISCHR(st.st_mode):
            return "%s is not a character device" % path
        if expected_uid is not None and st.st_uid != expected_uid:
            return "%s does not belong to the expected user" % path
        os.write(fd, text.encode("utf-8", "replace"))
        return None
    except OSError as e:
        return "%s: %s" % (path, e.strerror or e)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def apply_ai_plan(plan, cfg, grace=None):
    """Carry out the kill plan. WITHOUT mode == 'execute' IT DOES NOTHING.

    Sends SIGTERM first and SIGKILL only after the grace period, so the
    process can end on its own and does not leave half-written files.
    """
    mode = mode_of(cfg, 'ai_processes')
    result = {'mode': mode, 'executed': False, 'steps': [], 'refused': None}

    if not plan.get('steps'):
        result['refused'] = 'the plan is empty: ' + '; '.join(plan.get('skipped') or [])
        return result

    if mode != 'execute':
        result['refused'] = 'mode %s, nothing is run' % mode
        result['would'] = plan['steps']
        return result

    pb = ((cfg or {}).get('playbooks', {}) or {}).get('ai_processes', {}) or {}
    if grace is None:
        grace = float(pb.get('grace_seconds', 5))

    import signal as _signal

    for step in plan['steps']:
        pid = step.get('pid')
        record = {'step': 'kill_ai_process', 'pid': pid, 'user': step.get('user'),
                  'tool': step.get('tool')}

        # Check the identity of the process. When the start time changed, the
        # PID belongs to someone else and the action is NOT carried out.
        now = _proc_start_ticks(pid)
        expected = step.get('start_ticks')
        if now is None:
            record.update({'rc': 0, 'out': 'process no longer running'})
            result['steps'].append(record)
            continue
        if expected is not None and now != expected:
            record.update({'rc': 1, 'out': 'PID belongs to another process, not ended'})
            result['steps'].append(record)
            continue

        try:
            os.kill(pid, _signal.SIGTERM)
        except ProcessLookupError:
            record.update({'rc': 0, 'out': 'process no longer running'})
            result['steps'].append(record)
            continue
        except PermissionError as e:
            record.update({'rc': 1, 'out': 'permission denied: %s' % e})
            result['steps'].append(record)
            continue

        # Grace period to end on its own.
        deadline = time.time() + max(0.0, grace)
        while time.time() < deadline:
            if _proc_start_ticks(pid) is None:
                break
            time.sleep(0.2)

        if _proc_start_ticks(pid) is None:
            record.update({'rc': 0, 'out': 'ended by SIGTERM'})
        else:
            try:
                os.kill(pid, _signal.SIGKILL)
                record.update({'rc': 0, 'out': 'ended by SIGKILL after the grace period'})
            except ProcessLookupError:
                record.update({'rc': 0, 'out': 'ended by SIGTERM'})
            except PermissionError as e:
                record.update({'rc': 1, 'out': 'permission denied: %s' % e})
        result['steps'].append(record)

    result['executed'] = True

    # The user is told in their session what happened and why. Deliberately
    # ONLY in a live run: in dry_run nothing was ended, so telling them the
    # processes were terminated would be untrue.
    if pb.get('notify_user', True):
        result['notified'] = _notify_users(plan, pb)
    return result


def _notify_users(plan, pb):
    """Write the message to the sessions of affected users. Returns what worked for whom."""
    support = pb.get('support_contact', '')
    by_user = {}
    for step in plan.get('steps', []):
        user = step.get('user') or ''
        if user:
            by_user.setdefault(user, []).append(step)

    report = []
    for user, steps in sorted(by_user.items()):
        text = ai_notice(plan.get('host'), steps, support)
        terminals = user_ttys(user)
        if not terminals:
            # The process may have run from a batch job or a logged-out
            # session. Not an error, there is just nowhere to write.
            report.append({'user': user, 'ttys': [], 'out': 'no terminal'})
            continue
        expected_uid = _uid_of(user)
        written, errors = [], []
        for t in terminals:
            reason = write_to_tty(t, text, expected_uid)
            if reason:
                errors.append(reason)
            else:
                written.append(t)
        report.append({'user': user, 'ttys': written,
                       'out': '; '.join(errors) if errors else 'ok'})
    return report


# ── Execution (the single gate) ─────────────────────────────────────────────

UNDO_DIR_DEFAULT = '/var/lib/sentinel'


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


def _run(argv):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=TIMEOUT)
        return p.returncode, (p.stdout or '').strip()[:400]
    except Exception as e:
        return 1, f'{type(e).__name__}: {e}'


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


def apply_plan(plan, cfg, reference='', undo_dir=None):
    """Carry out the plan. THIS IS THE ONLY PATH THAT CHANGES STATE.

    Without mode == 'execute' nothing runs and what would have happened is returned.
    """
    mode = mode_of(cfg, plan.get('playbook'))
    result = {'mode': mode, 'executed': False, 'steps': [], 'refused': None}

    if not plan.get('steps'):
        result['refused'] = 'the plan is empty: ' + '; '.join(plan.get('skipped') or [])
        return result

    if mode != 'execute':
        result['refused'] = f'mode {mode}, nothing is run'
        result['would'] = plan['steps']
        return result

    reason = execute_allowed(cfg)
    if reason:
        result['refused'] = reason
        result['would'] = plan['steps']
        return result

    undo_dir = undo_dir or (cfg or {}).get('undo_dir') or UNDO_DIR_DEFAULT
    backups = {}
    stamp = time.strftime('%Y-%m-%dT%H-%M-%S')

    for step in plan['steps']:
        name = step.get('step')
        if name == 'ban_source_ips':
            jails = ban_jails(cfg)
            for ip in step.get('ips', []):
                reason = protected_reason(ip, cfg)
                if reason:
                    # Banning an own or internal address is worse than leaving
                    # the attacker unbanned: where the ban propagates to network
                    # devices (network blocking), it can cut off management and itself.
                    result['steps'].append({'step': name, 'ip': ip, 'rc': 0,
                                            'skipped': reason,
                                            'out': 'skipped: %s' % reason})
                    continue
                if not jails:
                    result['steps'].append({'step': name, 'ip': ip, 'rc': 4,
                                            'out': 'no ssh jail on this machine (set fail2ban_jails)'})
                    continue
                for jail in jails:
                    if not _jail_exists(jail):
                        result['steps'].append({'step': name, 'ip': ip, 'jail': jail, 'rc': 4,
                                                'out': 'jail %s does not exist on this machine' % jail})
                        continue
                    rc, out = _run(ban_command(jail, ip))
                    entry = {'step': name, 'ip': ip, 'jail': jail, 'rc': rc, 'out': out}
                    if rc != 0 and 'TimeoutExpired' in str(out) and _ip_in_jail(jail, ip):
                        # fail2ban-client waits for the jail actions; when an
                        # action hangs (target service unreachable) the client
                        # times out, but the ban is in the jail. Say exactly what holds.
                        entry['rc'] = 0
                        entry['warning'] = 'written to the jail, the jail action did not finish (target service unreachable?)'

                    if rc == WRAPPER_SKIPPED and os.path.exists(F2B_WRAPPER):
                        # The wrapper refused on purpose (internal network): not an error.
                        entry['skipped'] = 'the wrapper refused the address'
                        entry['rc'] = 0
                    result['steps'].append(entry)

        elif name == 'lock_shell':
            block = lock_block(step.get('message'), reference)
            expected_uid = _uid_of(plan.get('user'))
            for path in step.get('files', []):
                try:
                    bak, error = _lock_file(path, block, stamp, expected_uid)
                    if error:
                        result['steps'].append({'step': name, 'file': path,
                                                'rc': 1, 'out': error})
                    else:
                        if bak:
                            backups[path] = bak
                        result['steps'].append({'step': name, 'file': path,
                                                'backup': bak, 'rc': 0})
                except Exception as e:
                    result['steps'].append({'step': name, 'file': path, 'rc': 1,
                                            'out': f'{type(e).__name__}: {e}'})

        elif name == 'kill_user_processes':
            rc, out = _run(['pkill', '-9', '-u', step.get('user', '')])
            # pkill returns 1 when nothing matched — not an error
            result['steps'].append({'step': name, 'rc': 0 if rc in (0, 1) else rc,
                                    'out': out})

    if backups:
        try:
            os.makedirs(undo_dir, exist_ok=True)
            path = os.path.join(undo_dir, f"unlock-{plan.get('user')}-{stamp}.sh")
            with open(path, 'w', encoding='utf-8') as f:
                f.write(undo_script(plan.get('user'), backups, reference))
            os.chmod(path, 0o700)
            result['undo'] = path
        except Exception as e:
            result['undo_error'] = f'{type(e).__name__}: {e}'

    result['executed'] = True
    return result
