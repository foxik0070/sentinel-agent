"""Response to running AI sessions: building the plan, notifying the user and
ending processes. Split from checks.response, which re-exports these names.

Everything this module needs from checks.response (and the three functions
tests patch there: _proc_start_ticks, user_ttys, write_to_tty) is looked up
through the checks.response module at call time, so patching checks.response
stays effective. The import is at the bottom of the file on purpose: either
module can be imported first.
"""
import os
import re
import stat
import subprocess
import time

from checks import procfs
from checks.filediff import who_row
from checks.audit_log import audited as _audited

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
    except FileNotFoundError:
        if not procfs.restricted():
            return None
        data = procfs.table().get(str(int(pid)), {}).get("stat", "")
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
        'mode': _response.mode_of(cfg, 'ai_processes'),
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
            'start_ticks': _response._proc_start_ticks(pid),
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
                           stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=_response.TIMEOUT)
    except Exception:
        return []
    out = []
    for line in (v.stdout or "").splitlines():
        parts = who_row(line).split()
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


@_audited("ai_processes")
def _apply_ai_plan_now(plan, cfg, grace=None):
    """Carry out the kill plan. WITHOUT mode == 'execute' IT DOES NOTHING.

    Sends SIGTERM first and SIGKILL only after the grace period, so the
    process can end on its own and does not leave half-written files.
    """
    mode = _response.mode_of(cfg, 'ai_processes')
    result = {'mode': mode, 'executed': False, 'steps': [], 'refused': None}

    if not plan.get('steps'):
        result['refused'] = 'the plan is empty: ' + '; '.join(plan.get('skipped') or [])
        return result

    if mode != 'execute':
        result['refused'] = 'mode %s, nothing is run' % mode
        result['would'] = plan['steps']
        return result

    if _response._PAUSED:
        result['refused'] = _response.paused_reason()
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
        now = _response._proc_start_ticks(pid)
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
            if _response._proc_start_ticks(pid) is None:
                break
            time.sleep(0.2)

        if _response._proc_start_ticks(pid) is None:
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


def apply_ai_plan(plan, cfg, grace=None):
    """Without root (the common case since the privilege drop), `os.kill` on another user's PID only ever raises
    PermissionError - _apply_ai_plan_now still reported `executed: True` for that, so the finding read as handled
    while nothing had actually ended. Delegates to the root helper instead, the same way apply_plan does; the
    helper calls this very function again, where `os.geteuid() == 0` takes the direct path."""
    if _response.DRY_RUN:
        return {'mode': _response.mode_of(cfg, 'ai_processes'), 'executed': False, 'steps': [],
                'refused': 'dry run, nothing is run', 'would': plan.get('steps') or []}
    if (os.geteuid() == 0 or not plan.get('steps') or _response.mode_of(cfg, 'ai_processes') != 'execute'
            or _response._PAUSED):
        return _apply_ai_plan_now(plan, cfg, grace=grace)
    import root_helper
    # only which processes: the helper detects them itself and takes user and tool from its own scan
    steps = [{'pid': s.get('pid'), 'start_ticks': s.get('start_ticks')} for s in plan['steps']
             if s.get('start_ticks') is not None][:50]
    if not steps:
        return {'mode': 'execute', 'executed': False, 'steps': [], 'refused': 'the processes are no longer running'}
    args = {'steps': steps, 'grace': grace}
    if plan.get('approval'):
        args['approval'] = plan['approval']
    answer = root_helper.ask('kill_ai', path=root_helper.ACT_SOCKET, timeout=60, args=args)
    if answer is None:
        return {'mode': 'execute', 'executed': False, 'steps': [], 'refused': 'the root helper did not answer'}
    return answer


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
        terminals = _response.user_ttys(user)
        if not terminals:
            # The process may have run from a batch job or a logged-out
            # session. Not an error, there is just nowhere to write.
            report.append({'user': user, 'ttys': [], 'out': 'no terminal'})
            continue
        expected_uid = _response._uid_of(user)
        written, errors = [], []
        for t in terminals:
            reason = _response.write_to_tty(t, text, expected_uid)
            if reason:
                errors.append(reason)
            else:
                written.append(t)
        report.append({'user': user, 'ttys': written,
                       'out': '; '.join(errors) if errors else 'ok'})
    return report


from checks import response as _response  # noqa: E402
