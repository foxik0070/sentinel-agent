"""Security checks: failed logins, root login context and the ban playbook
(mixin of SecurityChecks)."""
import calendar, collections, ipaddress, os, pwd, re, subprocess, threading, time

from checks import register_check, norm_severity

# Names of addresses (PTR): how many are kept and for how long; a failed lookup is asked again much sooner.
NAME_CACHE_MAX, NAME_CACHE_SEC, NAME_FAIL_SEC = 500, 6 * 3600, 600


def _address(text):
    """The address in its one spelling, or "" when the text is no address."""
    try:
        return ipaddress.ip_address(text.strip()).compressed
    except ValueError:
        return ""

# The journal is read line by line: connections kept open for a later "Accepted" line, and the time limit of a read.
MAX_PENDING = 50000
STREAM_TIMEOUT = 90

# What check_auth_failures keeps between two cycles: failures are counted per SLICE seconds, and at most MAX_KEPT
# addresses, accounts and keys (each) over all slices; above that the names of the oldest slices go, never the count.
SLICE = 10
MAX_KEPT = 50000
CURSOR_LINE = "-- cursor: "

# Fields journald fills in itself. _COMM alone can be forged by naming a program; only root gets _UID=0, so a local
# user writing "sshd[1]: Failed password ..." with logger is not read and cannot have an address banned.
SSHD_MATCHES = ["_UID=0", "_COMM=sshd", "_COMM=sshd-session"]

# Where a machine without the journal keeps the ssh log (Debian, Red Hat).
AUTH_LOG_FILES = ["/var/log/auth.log", "/var/log/secure"]


class FailureWindow:
    """Failed logins of the last window, judged per connection like AuthChecks._scan(), from new journal lines only."""

    def __init__(self, settings):
        self.settings = settings                        # another window, unit or exception: start again
        self.cursor = None                              # the last journal entry read
        self.last = 0                                   # and its time
        self.slices = {}                                # start of the slice -> [count, addresses, accounts, keys]
        self.kept = [0, 0, 0]
        self.open = collections.OrderedDict()           # PID -> its failures; it may still log in
        self.succeeded = collections.OrderedDict()      # PID -> [when it logged in, failures after that]

    def expire(self, since):
        for start in [s for s in self.slices if s + SLICE <= since]:
            for i, names in enumerate(self.slices.pop(start)[1:]):
                self.kept[i] -= len(names)
        while self.open and next(iter(self.open.values()))[-1][0] + SLICE <= since:
            self.open.popitem(last=False)
        while self.succeeded and next(iter(self.succeeded.values()))[0] < since:
            pid, (_at, later) = self.succeeded.popitem(last=False)
            for failure in later:                       # the PID belongs to another connection by now
                if failure[0] + SLICE > since:
                    self._add(*failure)
                    self.open.setdefault(pid, []).append(failure)

    def _add(self, start, names):
        entry = self.slices.setdefault(start, [0, {}, {}, {}])
        entry[0] += 1
        for i, name in enumerate(names):
            if not name:
                continue
            if name not in entry[i + 1]:
                self.kept[i] += 1
            entry[i + 1][name] = entry[i + 1].get(name, 0) + 1
            if self.kept[i] > MAX_KEPT:
                for old in sorted(self.slices):         # a tenth at once, so that this is rare
                    self.kept[i] -= len(self.slices[old][i + 1])
                    self.slices[old][i + 1] = {}
                    if self.kept[i] <= MAX_KEPT * 0.9:
                        break

    def _take_back(self, start, names):
        entry = self.slices.get(start)
        if entry is None:
            return
        entry[0] -= 1
        for i, name in enumerate(names):
            left = entry[i + 1].get(name, 0) - 1
            if left > 0:
                entry[i + 1][name] = left
            elif left == 0:
                del entry[i + 1][name]
                self.kept[i] -= 1

    def read(self, lines, ignored, since, now):
        """Count the lines in. A read cut short leaves no cursor: the next one starts again."""
        cursor, stamp, at, seen = None, None, now, False
        for line in lines:
            if line.startswith(CURSOR_LINE):
                cursor = line[len(CURSOR_LINE):].strip()
                continue
            seen = True
            if line[:24] != stamp:
                stamp = line[:24]
                said = AuthChecks._line_time(line, now)
                at = at if said is None else min(max(said, since), now)
            self.last = max(self.last, at)
            pid = AuthChecks._accepted_pid(line)
            if pid:
                for failure in self.open.pop(pid, ()):
                    self._take_back(*failure)
                self.succeeded.pop(pid, None)
                self.succeeded[pid] = [at, []]
                if len(self.succeeded) > MAX_PENDING:
                    self.succeeded.popitem(last=False)
                continue
            failed, pid = AuthChecks._failed_line(line)
            if not failed:
                continue
            ip = AuthChecks._client_ip(line)
            if ip and ip in ignored:
                continue
            failure = (int(at) // SLICE * SLICE, (ip,) + AuthChecks._account_and_key(line))
            if pid in self.succeeded:
                self.succeeded[pid][1].append(failure)
                continue
            self._add(*failure)
            if pid is not None:
                self.open.setdefault(pid, []).append(failure)
                if len(self.open) > MAX_PENDING:
                    self.open.popitem(last=False)
        if cursor or seen:
            self.cursor = cursor

    def result(self):
        """The same as AuthChecks._scan() returns: each name in the order of its first failure."""
        count, tallies = 0, ({}, {}, {})
        for start in sorted(self.slices):
            entry = self.slices[start]
            count += entry[0]
            for tally, names in zip(tallies, entry[1:]):
                for name, n in names.items():
                    tally[name] = tally.get(name, 0) + n
        return (count,) + tallies


class AuthChecks:
    # Ranges for reporting counters. A message must not carry a number that
    # changes every cycle: the delta filter compares TEXT, so "47 attempts" and
    # "48 attempts" are two different findings and would be reported endlessly.
    # A range only changes when the order of magnitude of the problem changes.
    COUNT_BUCKETS = ((10, "under 10"), (50, "10-50"), (100, "50-100"),
                     (500, "100-500"), (None, "over 500"))

    @staticmethod
    def _bucket(n):
        for limit, label in AuthChecks.COUNT_BUCKETS:
            if limit is None or n < limit:
                return label
        return "over 500"

    # Failed login patterns. Deliberately only clear cases — "error" or
    # "warning" would also match operational messages.
    AUTH_FAIL_PATTERNS = (
        r"Failed password for",
        r"Invalid user",
        r"authentication failure",
        r"Failed publickey for",
        r"maximum authentication attempts exceeded",
    )

    # Key fingerprint that sshd logs for a failed public key login:
    #   "Failed publickey for u from 192.0.2.5 port 22 ssh2: RSA SHA256:xxxx"
    # It is the best attacker identifier the log gives us — it says WHICH key
    # was tried, so the same attacker can be recognised from another address.
    _KEY_FP_RE = re.compile(r"\b(SHA256:[A-Za-z0-9+/=]{20,})")

    # PID of the sshd process (sshd[123] or sshd-session[123]) — one connection.
    _PID_RE = re.compile(r"sshd(?:-session)?\[(\d+)\]")

    # A user name, a disconnect message, a client version string and a certificate key ID are all text chosen by
    # whoever connects, and the address found here can end up banned. So nothing is searched for: an address is taken
    # only from the messages below, matched from the start of the line, at the place sshd or PAM write it.
    # "<time> <host> sshd[pid]: " (journal, syslog) or just "sshd[pid]: "; only at the very start of the line
    _PREFIX_RE = re.compile(r"(?:(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ )?"
                            r"sshd(?:-session)?\[\d+\]: ")
    _IP = r"([0-9A-Fa-f:.]{3,45})"
    _ADDRESS_MESSAGES = tuple(re.compile(x) for x in (
        # sshd cuts a user name at the first ":", so it cannot imitate the "ssh2: " that precedes key details
        r"Failed [\w/-]+ for [^:]*? from " + _IP + r" port \d+ ssh2(?=$|: )",
        r"Invalid user .* from " + _IP + r" port \d+$",
        r"(?:error: )?maximum authentication attempts exceeded for [^:]* from " + _IP + r" port \d+ ssh2"
        r"(?: \[preauth\])?$",
        r"pam_\w+\(sshd:auth\): authentication failure; (?:\w+=\S* )*?rhost=" + _IP + r"(?=\s|$)",
        r"PAM \d+ more authentication failures?; (?:\w+=\S* )*?rhost=" + _IP + r"(?=\s|$)",
        r"error: PAM: [Aa]uthentication failure for .* from " + _IP + r"$",
    ))
    _DISCONNECT_RE = re.compile(r"(?:error: )?Received disconnect from ")
    _LOGIN_RE = re.compile(r"Accepted [\w/-]+ for [^:]+ from ")

    @classmethod
    def _message(cls, line):
        """What sshd wrote after its "sshd[pid]: ", or "" for anything else (including the continuation of a line
        broken by a newline inside a user name)."""
        m = cls._PREFIX_RE.match(line)
        return line[m.end():].rstrip("\r\n") if m else ""

    @classmethod
    def _client_ip(cls, line):
        """The address a failed login came from, or None when the line does not say it in a trustworthy place."""
        message = cls._message(line)
        for regex in cls._ADDRESS_MESSAGES:
            m = regex.match(message)
            if m:
                try:
                    ipaddress.ip_address(m.group(1))
                    return m.group(1)
                except ValueError:
                    return None
        return None

    @staticmethod
    def _authorized_key_fingerprints():
        """{SHA256 fingerprint: (account, comment)} from every authorized_keys on the host.
        Fingerprint = base64(sha256(key blob)) without padding, same as ssh-keygen -l.

        Without root, /root and other users' homes are not searchable by this account at all - delegated whole,
        same reasoning as checks/security_files.py's _fim_scan (S0b, BEZPECNOST-2026-12)."""
        if os.geteuid() != 0:
            from checks import HelperUnavailable, privileged
            answer = privileged("home_ssh_keys")
            if answer is None:                       # not "no key on this host"
                raise HelperUnavailable("home_ssh_keys")
            return {fp: (v[0], v[1]) for fp, v in answer.items()}
        import base64
        import glob
        import hashlib
        from checks.filediff import read_keys_file
        out = {}
        files = [f for name in ("authorized_keys", "authorized_keys2")
                 for f in ["/root/.ssh/" + name] + glob.glob("/home/*/.ssh/" + name)]
        for path in files:
            account = "root" if path.startswith("/root/") else path.split("/")[2]
            try:
                lines = read_keys_file(path)
            except OSError:
                continue
            for r in lines:
                parts = r.strip().split()
                if not parts or parts[0].startswith("#"):
                    continue
                # optional options before the key type (command=…, from=…)
                for i, c in enumerate(parts):
                    if c.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(parts):
                        try:
                            blob = base64.b64decode(parts[i + 1])
                        except Exception:
                            break
                        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                        out.setdefault(fingerprint, (account, " ".join(parts[i + 2:])[:80]))
                        break
        return out

    def _key_owner(self, fingerprint):
        """' (Jane Doe, authorized for account jdoe)' or ' (unknown key)'."""
        try:
            hit = self._authorized_key_fingerprints().get(fingerprint)
        except Exception:
            return ""
        if not hit:
            return " (unknown key — not in any authorized_keys on this host)"
        account, comment = hit
        return " (%s, authorized for account %s)" % (comment or "no comment", account)

    @staticmethod
    def _forward_addresses(name):
        """Addresses the name points to. Used to VERIFY a PTR record: whoever
        controls the reverse zone of their address can put anything in it,
        even the name of one of our own hosts."""
        if not name:
            return []
        try:
            name = name.rstrip(".")
            v = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", name, "A", name, "AAAA"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, errors="backslashreplace", timeout=6)
            return [a for a in map(_address, v.stdout.split()) if a]
        except Exception:
            return []

    _ACCEPTED_RE = re.compile(
        r"Accepted (?P<m>\S+) for root from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+) ssh2"
        r"(?:: (?P<typ>\S+) (?P<fp>SHA256:[A-Za-z0-9+/=]+))?")

    def _root_login_info(self, ip, since):
        """How root logged in from the given address: the sshd record 'Accepted …
        for root from IP' around the login time (±3 min around the `who` time).

        Returns {auth, key_type, key_fp, key_owner, key_account}, or {} when the
        journal has no record. The result is cached per session — looked up once."""
        cache = getattr(self, "_root_auth_cache", None)
        if cache is None:
            cache = self._root_auth_cache = {}
        if (ip, since) in cache:
            return cache[(ip, since)]
        import datetime as _dt
        from_ = until_ = None
        for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M"):
            try:
                t = _dt.datetime.strptime(" ".join(since.split()), fmt)
                if fmt == "%b %d %H:%M":
                    # `who` without a year (Debian 13): this year, or last year around New Year
                    t = t.replace(year=_dt.datetime.now().year)
                    if t > _dt.datetime.now() + _dt.timedelta(days=1):
                        t = t.replace(year=t.year - 1)
                from_, until_ = t - _dt.timedelta(minutes=3), t + _dt.timedelta(minutes=3)
                break
            except ValueError:
                continue
        cmd = ["journalctl", "--no-pager", "-o", "cat", "_UID=0", "_COMM=sshd", "_COMM=sshd-session"]      # _COMM alone can be forged
        cmd += ["--since", from_.strftime("%Y-%m-%d %H:%M:%S"), "--until", until_.strftime("%Y-%m-%d %H:%M:%S")] \
            if from_ else ["--since", "-24h"]
        result = {}
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, errors="backslashreplace", timeout=15)
            last = None
            for line in p.stdout.splitlines():
                m = self._ACCEPTED_RE.search(line)
                if m and m.group("ip") == ip:
                    last = m
            if last:
                result = {"auth": last.group("m")}
                if last.group("fp"):
                    result["key_type"] = last.group("typ")
                    result["key_fp"] = last.group("fp")
                    try:
                        props = self._authorized_key_fingerprints().get(last.group("fp"))
                    except Exception:
                        props = None
                    if props:
                        result["key_account"], result["key_owner"] = props[0], props[1]
        except Exception:
            return {}
        if result:
            cache[(ip, since)] = result
        return result

    def _describe_address(self, address):
        """The address together with what can be learned about it.

        The result is CACHED and on failure the last known name is returned.
        Without that a single unanswered resolver query would change the text
        of the report, the delta filter would treat it as new and it would be
        reported again and again — just like changing numbers in a report.
        """
        if not address:
            return address
        cache = getattr(self, "_name_cache", None)
        if cache is None:
            cache = self._name_cache = {}
        now = time.monotonic()
        if address in cache and cache[address][1] > now:
            return cache[address][0]
        while len(cache) >= NAME_CACHE_MAX:
            del cache[next(iter(cache))]                # the oldest entry
        cache.pop(address, None)

        name = self._reverse_name(address)
        if not name:
            # Asked again after a while: during a lasting attack this would start `dig` every cycle.
            cache[address] = ("%s (no PTR)" % address, now + NAME_FAIL_SEC)
            return cache[address][0]

        name = name.rstrip(".")
        back = self._forward_addresses(name)
        if back and (_address(address) or address) not in back:
            descr = "%s (%s, PTR mismatch)" % (address, name)
        else:
            descr = "%s (%s)" % (address, name)
        cache[address] = (descr, now + NAME_CACHE_SEC)
        return descr

    @staticmethod
    def _reverse_name(address):
        """Host name for the address, or an empty string.

        `dig` is used because it has a FIXED TIMEOUT. The library call
        `socket.gethostbyaddr` has none and with an unreachable resolver it
        would block the whole check — like `stat()` on a hung mount point.
        """
        if not address:
            return ""
        try:
            v = subprocess.run(
                ["dig", "-x", address, "+short", "+time=2", "+tries=1"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, errors="backslashreplace", timeout=6)
        except Exception:
            return ""
        if v.returncode != 0:
            return ""
        for line in (v.stdout or "").splitlines():
            name = line.strip().rstrip(".")
            if name and not name.startswith(";"):
                return re.sub(r"[^A-Za-z0-9._-]", "?", name)[:120]      # the address owner writes this
        return ""

    AUTH_BAN_HOLD_HOURS = 24
    BAN_ISSUE = "agent_security_auth_ban:blocked"

    def _ban_evidence(self, ips):
        """{address: {"accounts", "other", "keys"}} of the addresses just banned, from the same log and window that led
        to the ban. An account is named when it exists here or was tried repeatedly: a password typed once in place of a
        user name must not end up in a finding."""
        cfg = (self.config.get('checks', {}).get('security', {}) or {}).get('auth_failures', {}) or {}
        if not ips or not cfg.get('enabled', False):
            return {}
        per_ip = {}
        self._auth_scan(cfg, {str(ipaddress.ip_address(i)) for i in ips}, per_ip)
        try:
            known = self._authorized_key_fingerprints()
        except Exception:
            known = None
        out = {}
        for ip in ips:
            accounts, keys = per_ip.get(str(ipaddress.ip_address(ip))) or (collections.Counter(), collections.Counter())
            named = [[n, c] for n, c in accounts.most_common() if c >= 3 or self._account_exists(n)][:5]
            out[ip] = {"accounts": named, "other": len(accounts) - len(named),
                       # "" = not in any authorized_keys here, "?" = could not be checked
                       "keys": [[fp, "?" if known is None else (known.get(fp) or ("",))[0]]
                                for fp, _ in keys.most_common(3)]}
        return out

    @staticmethod
    def _account_exists(name):
        try:
            pwd.getpwnam(name)
            return True
        except (KeyError, OSError, ValueError):
            return False

    @staticmethod
    def _fail2ban(args):
        try:
            p = subprocess.run(["fail2ban-client"] + args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, errors="backslashreplace", timeout=20)
        except (OSError, subprocess.SubprocessError):
            return None
        return p.stdout if p.returncode == 0 else None

    def _ban_time(self, jails):
        """Seconds a ban lasts in the first jail that says (-1 = for good), or None."""
        for jail in jails:
            out = (self._fail2ban(["get", jail, "bantime"]) or "").strip()
            if re.match(r"-?\d+$", out):
                return int(out)
        return None

    def _ban_state(self, ip, jails, cache):
        """True while the address is in one of the jails, False when it is in none, None when that cannot be told."""
        unknown = not jails
        for jail in jails:
            if jail not in cache:
                m = re.search(r"Banned IP list:(.*)", self._fail2ban(["status", jail]) or "")
                cache[jail] = None if m is None else set(m.group(1).split())
            if cache[jail] is None:
                unknown = True
            elif ip in cache[jail]:
                return True
        return None if unknown else False

    @staticmethod
    def _ban_text(ip, ban, active):
        def at(t):
            return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
        duration = ban.get("bantime")
        if duration is None:
            length = "for an unknown time"
        elif duration < 0:
            length = "for good"
        else:
            length = "for %d min (until %s)" % (max(1, duration // 60), at(ban["at"] + duration))
        state = {True: "still banned", False: "ban ended", None: "current state unknown"}[active]
        parts = ["%s: banned %s %s, %s" % (ban.get("who") or ip, at(ban["at"]), length, state)]
        if ban.get("attempts"):
            parts.append("%d failed logins" % ban["attempts"])
        names = ["%s (%d)" % (n, c) for n, c in ban.get("accounts") or []]
        if ban.get("other"):
            names.append("%d other names" % ban["other"])
        if names:
            parts.append("accounts: " + ", ".join(names))
        keys = ["%s (%s)" % (fp, "not checked" if acc == "?" else "authorized for %s" % acc if acc else "not authorized here")
                for fp, acc in ban.get("keys") or []]
        if keys:
            parts.append("keys: " + ", ".join(keys))
        return "; ".join(parts)

    def _auth_ban(self, addresses):
        """Ban sources of brute force (playbook `auth_failures_ban`, off unless configured).

        In `dry_run` nothing runs and only the journal says what would be banned. In `execute` the sources go into
        the fail2ban jails; a CRITICAL finding stays while bans are fresh (24 h, or longer while still in force) and
        says for each address whether the ban still holds. Then the agent stops sending it, which the server does NOT
        take as resolved: a human closes it. `event_ids` name the bans, so that a finding a person has closed comes
        back only for a new ban.
        """
        sec = self.config.get('checks', {}).get('security', {}) or {}
        ar_cfg = sec.get('auto_response', {}) or {}
        pb = (ar_cfg.get('playbooks', {}) or {}).get('auth_failures_ban')
        if not isinstance(pb, dict):
            return []
        from checks import response as _resp
        events = []
        now = time.time()
        hold = self.AUTH_BAN_HOLD_HOURS * 3600
        data = self._sp_load("auth_bans.json")
        details = data.get("details") if isinstance(data.get("details"), dict) else {}
        states, cache = {}, {}
        bans = {}
        for ip, ts in (data.get("bans") or {}).items():
            if not isinstance(ts, (int, float)):
                continue
            states[ip] = self._ban_state(ip, (details.get(ip) or {}).get("jails") or [], cache)
            if now - ts < hold or states[ip]:
                bans[ip] = ts
        times = [t for t in data.get("times") or [] if isinstance(t, (int, float)) and now - t < 3600]    # max_per_hour
        # A ban that ran out is remembered for the finding, but must not keep the source from being banned again.
        in_force = {ip for ip in bans if states.get(ip) is not False}
        plan = _resp.build_ban_plan(addresses, self.hostname, ar_cfg, already=in_force, recent=len(times))
        for why in plan['skipped']:
            print("[auth_failures_ban] not banned, %s" % why, flush=True)
        if plan['steps']:
            res = _resp.apply_plan(plan, ar_cfg, reference="%s|auth_failures" % self.hostname)
            if res.get('executed'):
                ok, bad = _resp.banned_ips(res)
                times += [now] * len(ok)
                evidence = self._ban_evidence(ok)
                cache = {}
                for ip in ok:
                    bans[ip] = now
                    jails = sorted({s["jail"] for s in res.get("steps", [])
                                    if s.get("ip") == ip and s.get("jail") and s.get("rc") == 0})
                    details[ip] = dict(evidence.get(ip) or {}, at=now, jails=jails, bantime=self._ban_time(jails),
                                       attempts=(addresses or {}).get(ip), who=self._describe_address(ip))
                    states[ip] = self._ban_state(ip, jails, cache)
                if bad:
                    events.append({"plugin": "agent_security_auth_ban_failed", "target": "failed", "status": "WARNING",
                                   "message": "A ban did not go through for: %s." % ", ".join(bad[:10])})
            else:
                print("[auth_failures_ban] would ban %s (%s)" % (", ".join(plan['steps'][0]['ips'][:10]),
                                                                res.get('refused')), flush=True)
        details = {ip: d for ip, d in details.items() if ip in bans}
        self._sp_save("auth_bans.json", {"bans": bans, "details": details, "times": times})
        key = "security:auth_ban"
        if not bans:
            # Nothing to say: "no source was blocked" only produced a notification on every host. An earlier finding
            # stays for a person to close and is no longer re-affirmed; forget the last message so the same sources are
            # reported again if banned again.
            self.last_reported_states.pop(key, None)
            getattr(self, "active_issues", {}).pop(self.BAN_ISSUE, None)
            return events
        listed = sorted(bans, key=lambda ip: (-bans[ip], ip))
        shown = []
        for ip in listed[:10]:
            ban = dict(details.get(ip) or {}, at=bans[ip])         # a record of an older agent has the time only
            shown.append(dict(ban, ip=ip, active=states.get(ip)))
        active = sum(1 for ip in listed if states.get(ip))
        msg = "Banned after repeated failed logins: %d address(es), %d still banned. %s%s. A person must review and close this." % (
            len(listed), active, " | ".join(self._ban_text(b["ip"], b, b["active"]) for b in shown),
            " | and %d more" % (len(listed) - 10) if len(listed) > 10 else "")
        if self.should_report(key, msg):
            events.append({"plugin": "agent_security_auth_ban", "target": "blocked", "status": "CRITICAL",
                           "severity": "critical",           # Sentinel takes the severity of the finding from here
                           "message": msg, "code": "auth_ban",
                           "params": {"bans": shown, "total": len(listed), "active": active},
                           "event_ids": ["%s@%d" % (ip, bans[ip]) for ip in listed[:200]]})
        return events

    def _would_ban(self, addresses):
        """True when the ban playbook would pick at least one of the addresses."""
        ar_cfg = ((self.config.get('checks', {}).get('security', {}) or {}).get('auto_response', {}) or {})
        if not isinstance((ar_cfg.get('playbooks', {}) or {}).get('auth_failures_ban'), dict):
            return False
        from checks import response as _resp
        return bool(_resp.build_ban_plan(addresses, self.hostname, ar_cfg)['steps'])

    @staticmethod
    def _unit_args(cfg):
        units = []
        for unit in ([cfg['unit']] if cfg.get('unit') else ['sshd', 'ssh']):
            units += ["-u", unit]
        return units

    @staticmethod
    def _file_tail(cfg):
        """The end of the log file (the whole log can be hundreds of MB), or None when there is none to read."""
        path = cfg.get('log_path') or next((p for p in AUTH_LOG_FILES if os.path.isfile(p)), None)
        if not path:
            return None
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return list(collections.deque(f, maxlen=20000))
        except OSError:
            return None

    # The time a syslog file writes in front of a line: "Dec 24 10:00:00" (local, no year) or ISO 8601.
    _SYSLOG_TIME_RE = re.compile(r"([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d) ")
    _ISO_TIME_RE = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)? ")

    @classmethod
    def _line_time(cls, line, now):
        """Seconds since the epoch of a log file line, or None when it does not say."""
        try:
            m = cls._ISO_TIME_RE.match(line)
            if m:
                t = time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
                zone = m.group(2)
                if not zone:
                    return time.mktime(t)
                offset = 0
                if zone != "Z":
                    digits = zone[1:].replace(":", "")
                    offset = (int(digits[:2]) * 3600 + int(digits[2:]) * 60) * (-1 if zone[0] == "-" else 1)
                return calendar.timegm(t) - offset
            m = cls._SYSLOG_TIME_RE.match(line)
            if not m:
                return None
            year = time.localtime(now).tm_year
            for y in (year, year - 1):          # no year in the line: the latest one that is not in the future
                try:
                    at = time.mktime(time.strptime("%d %s %s %s" % ((y,) + m.groups()), "%Y %b %d %H:%M:%S"))
                except ValueError:              # 29 February
                    continue
                if at <= now + 86400:
                    return at
        except (ValueError, OverflowError):
            pass
        return None

    @classmethod
    def _in_window(cls, lines, window_minutes, now=None):
        now = time.time() if now is None else now
        out = []
        for line in lines:
            at = cls._line_time(line, now)
            if at is not None and -300 <= now - at <= window_minutes * 60:
                out.append(line)
        return out

    _FAIL_RE = re.compile("|".join(AUTH_FAIL_PATTERNS), re.I)

    @classmethod
    def _accepted_pid(cls, line):
        """PID of the connection this line says logged in, else None."""
        if "Accepted " in line and cls._LOGIN_RE.match(cls._message(line)):
            m = cls._PID_RE.search(line)
            return m.group(1) if m else None
        return None

    @classmethod
    def _failed_line(cls, line):
        """(is a failed login, PID or None). A disconnect message is free text written by the client."""
        if not cls._FAIL_RE.search(line) or cls._DISCONNECT_RE.match(cls._message(line)):
            return False, None
        m = cls._PID_RE.search(line)
        return True, m.group(1) if m else None

    @staticmethod
    def _ignored(cfg):
        # Optional exceptions (e.g. a security scanner). Trusted sources are
        # deliberately NOT ignored: a failed login from a management host is a
        # problem too (broken key, script) and should be reported.
        return {str(x).strip() for x in (cfg.get('ignore_ips') or [])}

    @classmethod
    def _account_and_key(cls, line):
        m_account = re.search(r"(?:for(?: invalid user)?|user) ([A-Za-z0-9._-]{1,32})", line)
        m_fp = cls._KEY_FP_RE.search(line.rpartition(" ssh2:")[2]) if " ssh2:" in line else None
        return m_account and m_account.group(1), m_fp and m_fp.group(1)

    def _scan(self, lines, cfg, wanted=None, per_ip=None):
        """(count, {address: n}, {account: n}, {key fingerprint: n}) of the failed logins in the lines, read once, in
        memory that does not grow with the number of connections. `wanted`: only these addresses (in the spelling of
        ipaddress) are counted and returned. `per_ip` (with `wanted`) is filled with {address: (accounts, keys)}.

        Failures are judged per CONNECTION (sshd PID). A client with several keys in its agent first offers the other
        keys — sshd logs each as "Failed publickey" — and then gets in with the right one. That connection is not a
        failed login, so its failures are set aside until it can no longer log in."""
        ignore_set = self._ignored(cfg)
        total = [0]
        tallies = tuple(collections.Counter() for _ in range(3))        # addresses, accounts, key fingerprints
        first = tuple({} for _ in range(3))                             # the line each was first counted on
        pending = collections.OrderedDict()         # PID -> its failures, oldest first
        succeeded = collections.OrderedDict()
        spelled = {}

        def settle(failures):
            for number, names, extra in failures:
                if extra:
                    tried = per_ip.setdefault(extra[0], (collections.Counter(), collections.Counter()))
                    for name, tally in zip(extra[1:], tried):
                        if name:
                            tally[name] += 1
                total[0] += 1
                for name, tally, seen in zip(names, tallies, first):
                    if name:
                        tally[name] += 1
                        seen[name] = min(number, seen.get(name, number))

        for number, line in enumerate(lines):
            pid = self._accepted_pid(line)
            if pid:
                pending.pop(pid, None)
                succeeded[pid] = True
                if len(succeeded) > MAX_PENDING:
                    succeeded.popitem(last=False)
                continue
            failed, pid = self._failed_line(line)
            if not failed or pid in succeeded:
                continue
            ip = self._client_ip(line)
            if ip and ip in ignore_set:
                continue
            account = key_fp = None
            if wanted is None or per_ip is not None:
                account, key_fp = self._account_and_key(line)
            if wanted is None:
                failure = (number, (ip, account, key_fp), None)
            else:
                if not ip:
                    continue
                address = spelled.get(ip)
                if address is None:
                    address = str(ipaddress.ip_address(ip))       # the same spelling as the addresses asked for
                    if address not in wanted:
                        continue
                    spelled[ip] = address
                failure = (number, (address, None, None), None if per_ip is None else (address, account, key_fp))
            if pid is None:
                settle([failure])
                continue
            pending.setdefault(pid, []).append(failure)
            if len(pending) > MAX_PENDING:
                settle(pending.popitem(last=False)[1])
        for failures in pending.values():
            settle(failures)
        # In the order of the log: among equal numbers the report names the earliest one, every time.
        return (total[0],) + tuple({name: tally[name] for name in sorted(tally, key=seen.get)}
                                   for tally, seen in zip(tallies, first))

    @staticmethod
    def _journal_stream(args, status):
        """The lines of journalctl one at a time. status: "any" line with something in it, and "ok" when the read
        succeeded. Stopped after STREAM_TIMEOUT: what was read by then still counts, only the rest is missing."""
        status.update(any=False, ok=False)
        try:
            p = subprocess.Popen(["journalctl", "-q", "--no-pager"] + args, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace")
        except OSError:
            return
        late = []
        timer = threading.Timer(STREAM_TIMEOUT, lambda: (late.append(True), p.kill()))
        timer.start()
        try:
            for line in p.stdout:
                if not status["any"] and line.strip():
                    status["any"] = True
                yield line.rstrip("\n")
            status["ok"] = p.wait() == 0 or bool(late and status["any"])
        finally:
            timer.cancel()
            p.stdout.close()
            if p.poll() is None:
                p.kill()
                p.wait()

    def _recent_scan(self, cfg, window, units, status):
        """_scan() of the journal for the window, reading only what came since the last cycle. The whole window is read
        after a start, when the settings changed, the clock went back, nothing came for a whole window (the entry the
        cursor points to may be gone) or the read failed."""
        ignored, now = self._ignored(cfg), time.time()
        since = now - window * 60
        settings = (window, units, ignored)
        kept = getattr(self, "_auth_recent", None)
        if kept is not None and kept.settings == settings and kept.cursor and since <= kept.last <= now:
            start = ["--after-cursor=" + kept.cursor]
            kept.expire(since)
        else:
            start, kept = None, None
        for args in (start, ["--since", "%d minutes ago" % window]):
            if args is None:
                continue
            if kept is None:
                kept = FailureWindow(settings)
            kept.read(self._journal_stream(args + ["--show-cursor", "-o", "short-iso"] + units, status), ignored, since, now)
            status["any"] = kept.last >= since
            if status["ok"]:
                self._auth_recent = kept
                return kept.result()
            kept = self._auth_recent = None
        return None

    def _auth_scan(self, cfg, wanted=None, per_ip=None):
        """_scan() of the ssh log for the window, or None when there is no readable source.

        The journal is read first; the file is a fallback for systems without it.
        """
        window = int(cfg.get('window_minutes', 60))
        # The ssh service is `sshd` on Red Hat and `ssh` on Debian: without a configured unit both are asked at once
        # (journalctl ORs them). -q: without it a unit with nothing to show answers "-- No entries --", which looks
        # like output and used to stop Debian's own unit from ever being read.
        units = SSHD_MATCHES + self._unit_args(cfg)
        self._auth_from_file = False
        recent = {}
        if wanted is None:
            found = self._recent_scan(cfg, window, units, recent)
        else:
            found = self._scan(self._journal_stream(["--since", "%d minutes ago" % window] + units, recent), cfg, wanted,
                               per_ip)
        journal = recent["ok"] and recent["any"]
        if recent["ok"] and not journal:
            # Nothing in the window: has the journal ever seen ssh at all? Where it has not (sshd writing to a
            # syslog file only), the file below is the source.
            ever = {}
            for _ in self._journal_stream(["-n", "1"] + units, ever):
                pass
            journal = ever["ok"] and ever["any"]

        if not journal or (not recent["any"] and cfg.get('log_path')):
            # A machine without the journal (or a configured log file): that file, or the usual one of the
            # distribution. A quiet journal is an answer: the file has no time window and would repeat old lines.
            tail = self._file_tail(cfg)
            if tail is None:
                return None
            self._auth_from_file = True             # any local user can write such a file: never banned from
            return self._scan(tail, cfg, wanted, per_ip)
        return found

    def recent_failures(self, wanted):
        """{address: failed logins in the window} of the wanted addresses. For the root helper, which reads the log
        itself before it bans; {} when the check is off or there is nothing to read."""
        cfg = (self.config.get('checks', {}).get('security', {}) or {}).get('auth_failures', {}) or {}
        if not cfg.get('enabled', False):
            return {}
        found = self._auth_scan(cfg, wanted)
        return found[1] if found and not self._auth_from_file else {}

    @register_check(44)
    def check_auth_failures(self):
        """Repeated failed logins within the last window.

        Meant for hosts users log in to: there it is the main security signal
        and no other check watches it.

        The journal is read first; the file is a fallback for systems without it.
        """
        events = []
        cfg = (self.config.get('checks', {}).get('security', {})
               .get('auth_failures', {}))
        if not cfg.get('enabled', False):
            return events

        window = int(cfg.get('window_minutes', 60))
        threshold = int(cfg.get('threshold', 20))
        # Mind the key name: `security:auth_failures` is already used by the
        # sudo/su failure burst check. Two checks on one delta filter key
        # override each other — each cycle one overwrites the other's value,
        # the other sees a change and reports, so BOTH report endlessly.
        state_key = "security:login_failures"

        found = self._auth_scan(cfg)
        if found is None:
            return events
        count, addresses, accounts, key_fps = found

        # A file keeps old lines: whether the playbook would ban is judged from the attempts inside the window only.
        unbanned = self._auth_from_file and self._would_ban(addresses) and self._would_ban(
            self._scan(self._in_window(self._file_tail(cfg) or [], window), cfg)[1])
        events.extend(self._auth_ban({} if self._auth_from_file else addresses))

        if count < threshold and not unbanned:
            msg = "Authentication failures below threshold."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_auth_failures",
                    "target": "logins", "status": "OK", "message": msg,
                })
            return events

        # The message carries a range, not the exact count, and only the MOST
        # FREQUENT source and key — otherwise the text changes with every
        # attempt and the delta filter would report endlessly.
        top_source = max(addresses.items(), key=lambda x: x[1])[0] if addresses else "unknown"
        name = self._reverse_name(top_source) if addresses else ""
        source = "%s (%s)" % (top_source, name) if name else top_source

        msg = ("Repeated failed logins in the last %dm (%s attempts), "
               "most from %s." % (window, self._bucket(count), source))
        if key_fps:
            # The key fingerprint says WHICH key was tried — so the same
            # attacker is recognised from another address too.
            key = max(key_fps.items(), key=lambda x: x[1])[0]
            msg += " Most tried key: %s%s." % (key, self._key_owner(key))
        if accounts:
            msg += " Most targeted account: %s." % max(accounts.items(), key=lambda x: x[1])[0]
        if unbanned:
            msg += (" Not banned automatically: the source is a log file, which any local user can write to; "
                    "check and block by hand.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_auth_failures",
                "target": "logins",
                "status": norm_severity(cfg.get('severity'), 'WARNING'),
                "message": msg,
            })
        return events
