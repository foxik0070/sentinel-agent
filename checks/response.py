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
import fnmatch
import json
import os
import pwd
import re
import subprocess
import time

from checks.audit_log import audited as _audited

MODES = ('log_only', 'dry_run', 'propose', 'execute')
MODE_DEFAULT = 'dry_run'


TIMEOUT = 15


# ── Decision (pure, changes nothing) ────────────────────────────────────────

# Locking a person out takes a deliberate "mode" on the playbook itself: the general one (switched to execute for
# bans, for example) does not carry over to it.
OWN_MODE_ONLY = ("compromised_account",)
# A user may keep a crontab: its change is reported, never punished, whatever the configured triggers say.
ALLOWED_ACTIVITY = ("persistence:cron",)


def mode_of(cfg, playbook=None):
    """Response mode. A playbook may have its own, otherwise the global one applies.

    A per-response mode is needed because responses differ a lot in impact:
    locking an account is not the same as ending a process. Without it,
    switching one response to live would switch on all of them. `compromised_account`
    takes only its own `mode` (see OWN_MODE_ONLY).

    An unknown value falls back to dry_run, not to the last valid one: a typo
    in the configuration must not cause anything to run.
    """
    cfg = cfg or {}
    if playbook:
        pb = (cfg.get('playbooks', {}) or {}).get(playbook, {}) or {}
        if 'mode' in pb:
            m = str(pb.get('mode')).strip().lower()
            return m if m in MODES else MODE_DEFAULT
        if playbook in OWN_MODE_ONLY:
            return MODE_DEFAULT
    m = str(cfg.get('mode', MODE_DEFAULT)).strip().lower()
    return m if m in MODES else MODE_DEFAULT


def plan_mode(cfg, plan):
    """The mode this plan runs in. Locking an account needs the trigger in the playbook's `live_triggers` as well as
    mode execute: each trigger is switched on separately, nothing comes alive with the mode alone."""
    mode = mode_of(cfg, plan.get('playbook'))
    trigger = str(plan.get('trigger') or '')
    if mode == 'execute' and plan.get('playbook') == 'compromised_account':
        pb = ((cfg or {}).get('playbooks', {}) or {}).get('compromised_account', {}) or {}
        if trigger not in (pb.get('live_triggers') or []):
            return MODE_DEFAULT
    return mode


def _uid_of(username):
    try:
        return pwd.getpwnam(username).pw_uid
    except Exception:
        return None


def system_account(username):
    """Why uid 0 and system accounts are never locked, whatever the configuration says; None for a person."""
    uid = _uid_of(username)
    if uid is None:
        return f"account {username} has no pwd entry, it may be a system account"
    if uid < 1000 or uid in (65534, 4294967295):
        return f"account {username} is a system account (uid {uid})"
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
    for pattern in protected:
        if fnmatch.fnmatchcase(username, pattern):       # a plain name matches itself; "svc-*" covers a family of accounts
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
    return system_account(username)


_PAUSED = False


def set_paused(flag):
    """The server told the agent to stop acting (pause_reactions). Plans are still made and reported."""
    global _PAUSED
    _PAUSED = bool(flag)


def paused_reason():
    return "reactions are paused by the Sentinel server (pause_reactions)" if _PAUSED else None


def execute_allowed(cfg):
    """Return the reason why execute is NOT allowed, or None.

    An empty list of protected accounts blocks on purpose: without it the
    first false finding could lock a service account.
    """
    if _PAUSED:
        return paused_reason()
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
                           stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=TIMEOUT)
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


def logged_in_addresses():
    """Addresses anybody is logged in from right now (`who`), sorted; the local console is not an address."""
    out = set()
    try:
        p = subprocess.run(['who'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=TIMEOUT)
        for line in (p.stdout or "").splitlines():
            m = re.search(r'\(([^)]+)\)', line)
            if m and re.match(r'^[0-9a-fA-F:.]+$', m.group(1).strip()) and m.group(1).strip() != ':0':
                out.add(m.group(1).strip())
    except Exception:
        pass
    return sorted(out)


def unprotected_sessions(cfg):
    """Logged-in addresses that a ban could hit (nothing protects them)."""
    return [a for a in logged_in_addresses() if not protected_reason(a, cfg)]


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
                           stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
                           timeout=TIMEOUT)
        for m in re.finditer(r"inet6?\s+([0-9a-fA-F:.]+)/", p.stdout or ""):
            out.add(m.group(1))
    except Exception:
        pass
    return out


_SERVER_URL = ""
_KNOWN_SERVERS = None                          # {name: addresses} in the root helper, None in the agent
SERVER_ADDRESSES = "server_addresses.json"     # in root's own directory, written by state_dir.py before every start
_INFRA_CACHE = (0.0, frozenset())


def server_urls(api):
    """`sentinel_api.url` and every route to the server (a relay must not be banned either), separated by spaces."""
    api = api or {}
    routes = api.get("routes")
    listed = [r.get("url") for r in routes if isinstance(r, dict)] if isinstance(routes, list) else []
    return " ".join(str(u) for u in [api.get("url")] + listed if u)


def set_server_url(url, known=None):
    """The address of the Sentinel server (or more of them, see server_urls), so it is never banned (set by the agent
    at start). `known` is for the root helper, which has no network to look a name up: {name: addresses} from
    server_addresses.json. With it nothing is banned while the address of a server is not known."""
    global _SERVER_URL, _INFRA_CACHE, _KNOWN_SERVERS
    _SERVER_URL = str(url or "")
    _KNOWN_SERVERS = known
    _INFRA_CACHE = (0.0, frozenset())


def server_names(urls):
    """The hosts of the addresses from server_urls."""
    from urllib.parse import urlsplit
    names = []
    for url in str(urls or "").split():
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        if host and host not in names:
            names.append(host)
    return names


def resolve(host):
    """All addresses of a host, an empty set when they cannot be found."""
    import socket
    try:
        return {i[4][0].split("%")[0] for i in socket.getaddrinfo(host, None)}
    except Exception:                    # a name that is no host name at all must not break the check either
        return set()


def read_server_addresses(path):
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: [a for a in v if isinstance(a, str)] for k, v in data.items() if isinstance(v, list)}


def unknown_server():
    """In the root helper: the host of a server whose address it cannot find, or an empty string."""
    if _KNOWN_SERVERS is None:
        return ""
    for host in server_names(_SERVER_URL):
        if not _KNOWN_SERVERS.get(host) and not resolve(host):
            return host
    return ""


def infra_addresses(ttl=300):
    """Addresses an automatic ban must never cut off: the default gateways, the DNS servers and the Sentinel server.
    Banning the gateway or the resolver takes the machine off the network, banning the server silences the agent.
    Cached for a few minutes; whatever cannot be found is simply not in the set."""
    global _INFRA_CACHE
    now = time.time()
    if now - _INFRA_CACHE[0] < ttl:
        return _INFRA_CACHE[1]
    found = set()
    for fam in ("-4", "-6"):
        try:
            p = subprocess.run(["ip", fam, "-o", "route", "show", "default"], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=TIMEOUT)
            found.update(re.findall(r"\bvia\s+([0-9a-fA-F:.]+)", p.stdout or ""))
        except Exception:
            pass
    for rc in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            with open(rc) as f:
                found.update(re.findall(r"^\s*nameserver\s+([0-9a-fA-F:.]+)", f.read(), re.M))
        except OSError:
            pass
    for host in server_names(_SERVER_URL):
        found.update(resolve(host))
        found.update((_KNOWN_SERVERS or {}).get(host) or [])
    _INFRA_CACHE = (now, frozenset(a.split("%")[0] for a in found))
    return _INFRA_CACHE[1]


def protected_reason(address, cfg=None):
    """Reason why the address must not be banned, or an empty string."""
    a = (address or "").strip()
    if not _is_plain_ip(a):
        return "not a bare address"
    if a.startswith(_ALWAYS_PROTECTED):
        return "local or link-local address"
    if a in own_addresses():
        return "address of this machine"
    if a in infra_addresses():
        return "default gateway, DNS server or the Sentinel server"
    unknown = unknown_server()
    if unknown:
        return ("the address of the Sentinel server %s is not known here and it must not be banned: restart the agent "
                "while the name can be found, or put it into /etc/hosts" % unknown)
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
                           stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
                           timeout=TIMEOUT)
        return bool(re.search(r"\b%s\b" % re.escape(jail), p.stdout or ""))
    except Exception:
        # When the state cannot be read, the command itself decides.
        return True


def _list_jails():
    """fail2ban jails on the machine, or None when they cannot be read."""
    try:
        p = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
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
                           stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=TIMEOUT)
        m = re.search(r"Banned IP list:\s*(.*)", p.stdout or "")
        return bool(m and ip in m.group(1).split())
    except Exception:
        return False


def ban_command(jail, ip):
    """Arguments for the ban. Uses the wrapper when the machine has it."""
    if os.path.exists(F2B_WRAPPER):
        return [F2B_WRAPPER, "ban", jail, ip]
    return ["fail2ban-client", "set", jail, "banip", ip]


def build_ban_plan(counts, hostname, cfg, already=(), recent=0):
    """Plan for banning sources with many failed logins. Runs NOTHING.

    `counts` is {address: failed logins in the window}. A source is a candidate at `threshold` (default 100)
    failures; protected addresses (own, gateway, DNS, the Sentinel server, protected_networks) are never banned
    and the reason is recorded. At most `max_per_cycle` (default 20) addresses per run and, where `max_per_hour` is
    set, at most that many in an hour (`recent` = how many were banned in the last one).
    """
    pb = ((cfg or {}).get('playbooks', {}) or {}).get('auth_failures_ban', {}) or {}
    plan = {'playbook': 'auth_failures_ban', 'trigger': 'auth_failures:bruteforce', 'host': hostname,
            'mode': mode_of(cfg, 'auth_failures_ban'), 'steps': [], 'skipped': []}
    try:
        threshold = max(1, int(pb.get('threshold', 100)))
        limit = max(1, int(pb.get('max_per_cycle', 20)))
        hourly = pb.get('max_per_hour')
        hourly = None if hourly is None else max(0, int(hourly))
    except (TypeError, ValueError):
        plan['skipped'].append("threshold, max_per_cycle or max_per_hour is not a number")
        return plan
    ips = []
    for ip, n in sorted((counts or {}).items(), key=lambda kv: -kv[1]):
        if n < threshold or ip in already:
            continue
        reason = protected_reason(ip, cfg)
        if reason:
            plan['skipped'].append("%s: %s" % (ip, reason))
            continue
        ips.append(ip)
    if hourly is not None:
        left = max(0, hourly - recent)
        if len(ips) > left:
            plan['skipped'].append("%d address(es): hourly limit of bans reached (max_per_hour %d)" % (len(ips) - left, hourly))
        limit = min(limit, left)
    if ips and limit:
        plan['steps'].append({'step': 'ban_source_ips', 'ips': ips[:limit]})
    return plan


def banned_ips(result):
    """Addresses a run really banned (exit code 0, not skipped), and those it failed on."""
    ok, bad = [], []
    for s in (result or {}).get('steps', []):
        if s.get('step') != 'ban_source_ips' or s.get('skipped'):
            continue
        (ok if s.get('rc') == 0 else bad).append(s.get('ip'))
    return sorted(set(ok)), sorted(set(bad) - set(ok))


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
        'mode': plan_mode(cfg, {'playbook': 'compromised_account', 'trigger': trigger}),
        'steps': [],
        'skipped': [],
    }

    if trigger in ALLOWED_ACTIVITY:
        plan['skipped'].append(f"trigger {trigger}: a crontab is allowed, the change is only reported")
        return plan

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


# ── Execution (the single gate) ─────────────────────────────────────────────

UNDO_DIR_DEFAULT = '/var/lib/sentinel'
DRY_RUN = False              # set by `sentinel-agent --dry-run`: nothing is run, whatever the configured mode


def _run(argv):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, errors="backslashreplace", timeout=TIMEOUT)
        return p.returncode, (p.stdout or '').strip()[:400]
    except Exception as e:
        return 1, f'{type(e).__name__}: {e}'


def _delegated(fn):
    """An agent without root hands an execution to the root helper (which builds its own plan and checks everything
    again). Dry runs and refusals stay here."""
    def wrapper(plan, cfg, reference='', undo_dir=None):
        playbook = plan.get('playbook')
        if DRY_RUN:
            return {'mode': plan_mode(cfg, plan), 'executed': False, 'steps': [], 'refused': 'dry run, nothing is run',
                    'would': plan.get('steps') or []}
        refusing = paused_reason() if playbook == 'auth_failures_ban' else execute_allowed(cfg)
        if os.geteuid() == 0 or not plan.get('steps') or plan_mode(cfg, plan) != 'execute' or refusing:
            return fn(plan, cfg, reference=reference, undo_dir=undo_dir)
        import root_helper
        if playbook == 'auth_failures_ban':
            args = {'playbook': playbook, 'ips': [ip for s in plan['steps'] for ip in s.get('ips', [])][:20]}
        else:
            args = {'playbook': playbook, 'trigger': plan.get('trigger'), 'user': plan.get('user')}
            if plan.get('approval'):
                args['approval'] = plan['approval']
        answer = root_helper.ask('respond', path=root_helper.ACT_SOCKET, timeout=190, args=args)
        if answer is None:
            return {'mode': 'execute', 'executed': False, 'steps': [], 'refused': 'the root helper did not answer'}
        return answer
    return wrapper


@_delegated
@_audited("compromised_account")
def apply_plan(plan, cfg, reference='', undo_dir=None):
    """Carry out the plan. THIS IS THE ONLY PATH THAT CHANGES STATE.

    Without mode == 'execute' nothing runs and what would have happened is returned.
    """
    mode = plan_mode(cfg, plan)
    result = {'mode': mode, 'executed': False, 'steps': [], 'refused': None}

    if not plan.get('steps'):
        result['refused'] = 'the plan is empty: ' + '; '.join(plan.get('skipped') or [])
        return result

    if mode != 'execute':
        result['refused'] = f'mode {mode}, nothing is run'
        result['would'] = plan['steps']
        return result

    # An address ban touches no account, so the never_lock list does not gate it; the pause switch still does.
    reason = paused_reason() if plan.get('playbook') == 'auth_failures_ban' else execute_allowed(cfg)
    if not reason and plan.get('playbook') == 'compromised_account':
        reason = system_account(plan.get('user'))           # checked again where it is carried out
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
                    bak, error = _lock_file(path, block, stamp, expected_uid,
                                            backup_dir=os.path.join(undo_dir, 'lock-backups'))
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
            entry = {'step': name, 'rc': 0 if rc in (0, 1) else rc, 'out': out}
            result['steps'].append(dict(entry, nothing=True) if rc == 1 else entry)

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
    if plan.get('playbook') == 'compromised_account' and not any(
            s['rc'] == 0 and not s.get('skipped') and not s.get('nothing') for s in result['steps']):
        # The account may have removed its startup files beforehand: nothing was locked, and that is what is said.
        result['executed'] = False
        result['refused'] = 'no step had an effect, the account is NOT locked: ' + '; '.join(
            '%s: %s' % (s.get('file') or s['step'], s.get('out') or s.get('skipped') or 'nothing to do') for s in result['steps'])[:500]
    return result


# Parts moved to their own modules; the names stay importable from here.
from checks.response_lock import LOCK_MARKER, lock_block, _sh_quote, undo_script, _lock_file  # noqa: E402,F401
from checks.response_ai import (  # noqa: E402,F401
    AI_KILL_CATEGORIES, AI_KILL_NEVER_PIDS, _proc_start_ticks, build_ai_plan, AI_NOTICE_TEMPLATE,
    _TTY_FORM, ai_notice, user_ttys, write_to_tty, apply_ai_plan, _notify_users)
