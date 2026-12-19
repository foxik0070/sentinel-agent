"""Security checks: failed logins, root login context and the ban playbook
(mixin of SecurityChecks)."""
import re, subprocess, time

from checks import register_check, norm_severity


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

    @staticmethod
    def _authorized_key_fingerprints():
        """{SHA256 fingerprint: (account, comment)} from every authorized_keys on the host.
        Fingerprint = base64(sha256(key blob)) without padding, same as ssh-keygen -l."""
        import base64
        import glob
        import hashlib
        out = {}
        files = ["/root/.ssh/authorized_keys"] + glob.glob("/home/*/.ssh/authorized_keys")
        for path in files:
            account = "root" if path.startswith("/root/") else path.split("/")[2]
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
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
            v = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", name.rstrip(".")],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=6)
            return [r.strip() for r in v.stdout.split() if re.match(r'^\d+\.\d+\.\d+\.\d+$', r.strip())]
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
        cmd = ["journalctl", "--no-pager", "-o", "cat", "_COMM=sshd", "_COMM=sshd-session"]
        cmd += ["--since", from_.strftime("%Y-%m-%d %H:%M:%S"), "--until", until_.strftime("%Y-%m-%d %H:%M:%S")] \
            if from_ else ["--since", "-24h"]
        result = {}
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               universal_newlines=True, timeout=15)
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
        if address in cache:
            return cache[address]

        name = self._reverse_name(address)
        if not name:
            # Not cached: it may succeed next time.
            return "%s (no PTR)" % address

        name = name.rstrip(".")
        back = self._forward_addresses(name)
        if back and address not in back:
            descr = "%s (%s, PTR mismatch)" % (address, name)
        else:
            descr = "%s (%s)" % (address, name)
        cache[address] = descr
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
                universal_newlines=True, timeout=6)
        except Exception:
            return ""
        if v.returncode != 0:
            return ""
        for line in (v.stdout or "").splitlines():
            name = line.strip().rstrip(".")
            if name and not name.startswith(";"):
                return name[:120]
        return ""

    AUTH_BAN_HOLD_HOURS = 24

    def _auth_ban(self, addresses):
        """Ban sources of brute force (playbook `auth_failures_ban`, off unless configured).

        In `dry_run` nothing runs and only the journal says what would be banned. In `execute` the sources go into
        the fail2ban jails; a CRITICAL finding stays while bans are fresh (24 h) and then turns OK, which the server
        does NOT take as resolved: a human closes it.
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
        bans = {ip: ts for ip, ts in (data.get("bans") or {}).items() if isinstance(ts, (int, float)) and now - ts < hold}
        plan = _resp.build_ban_plan(addresses, self.hostname, ar_cfg, already=set(bans))
        for why in plan['skipped']:
            print("[auth_failures_ban] not banned, %s" % why, flush=True)
        if plan['steps']:
            res = _resp.apply_plan(plan, ar_cfg, reference="%s|auth_failures" % self.hostname)
            if res.get('executed'):
                ok, bad = _resp.banned_ips(res)
                for ip in ok:
                    bans[ip] = now
                if bad:
                    events.append({"plugin": "agent_security_auth_ban_failed", "target": "failed", "status": "WARNING",
                                   "message": "A ban did not go through for: %s." % ", ".join(bad[:10])})
            else:
                print("[auth_failures_ban] would ban %s (%s)" % (", ".join(plan['steps'][0]['ips'][:10]),
                                                                res.get('refused')), flush=True)
        self._sp_save("auth_bans.json", {"bans": bans})
        key = "security:auth_ban"
        if bans:
            names = sorted(bans)
            msg = ("Blocked after repeated failed logins (%d in the last %d h): %s%s. "
                   "A person must review and close this." % (len(names), self.AUTH_BAN_HOLD_HOURS, ", ".join(names[:10]),
                                                              " and %d more" % (len(names) - 10) if len(names) > 10 else ""))
            status = "CRITICAL"
        else:
            msg, status = "No source was blocked for repeated failed logins in the last %d h." % self.AUTH_BAN_HOLD_HOURS, "OK"
        if self.should_report(key, msg):
            ev = {"plugin": "agent_security_auth_ban", "target": "blocked", "status": status, "message": msg}
            if status == "CRITICAL":
                ev["severity"] = "critical"          # Sentinel takes the severity of the finding from here
            events.append(ev)
        return events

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

        lines = []
        try:
            proc = subprocess.run(
                ["journalctl", "-u", cfg.get('unit', 'sshd'),
                 "--since", "%d minutes ago" % window, "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip():
                lines = proc.stdout.splitlines()
        except Exception:
            lines = []

        if not lines:
            path = cfg.get('log_path')
            if path:
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        # Only the end of the file: the whole log can be hundreds of MB.
                        lines = f.readlines()[-20000:]
                except OSError:
                    return events
            else:
                return events

        pattern = re.compile("|".join(self.AUTH_FAIL_PATTERNS), re.I)
        # Optional exceptions (e.g. a security scanner). Trusted sources are
        # deliberately NOT ignored: a failed login from a management host is a
        # problem too (broken key, script) and should be reported.
        ignore_set = {str(x).strip() for x in (cfg.get('ignore_ips') or [])}
        # Failures are judged per CONNECTION (sshd PID). A client with several keys
        # in its agent first offers the other keys — sshd logs each as "Failed
        # publickey" — and then gets in with the right one. That connection is
        # not a failed login.
        succeeded = set()
        for line in lines:
            if "Accepted " in line:
                m_pid = self._PID_RE.search(line)
                if m_pid:
                    succeeded.add(m_pid.group(1))
        count = 0
        addresses = {}
        accounts = {}
        key_fps = {}
        for line in lines:
            if not pattern.search(line):
                continue
            m_pid = self._PID_RE.search(line)
            if m_pid and m_pid.group(1) in succeeded:
                continue
            m_ip = re.search(r"from ([0-9a-fA-F:.]{3,45})", line)
            if m_ip and m_ip.group(1) in ignore_set:
                continue
            count += 1
            if m_ip:
                addresses[m_ip.group(1)] = addresses.get(m_ip.group(1), 0) + 1
            m_account = re.search(r"(?:for(?: invalid user)?|user) ([A-Za-z0-9._-]{1,32})",
                               line)
            if m_account:
                accounts[m_account.group(1)] = accounts.get(m_account.group(1), 0) + 1
            m_fp = self._KEY_FP_RE.search(line)
            if m_fp:
                key_fps[m_fp.group(1)] = key_fps.get(m_fp.group(1), 0) + 1

        events.extend(self._auth_ban(addresses))

        if count < threshold:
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
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_auth_failures",
                "target": "logins",
                "status": norm_severity(cfg.get('severity'), 'WARNING'),
                "message": msg,
            })
        return events
