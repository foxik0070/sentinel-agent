"""Security helpers: critical files, SSH keys, persistence locations
(mixin of SecurityChecks; the checks using them are in security_suspicious)."""
import errno, fnmatch, hashlib, os, subprocess

from checks import filediff, low_priority
from checks.security_common import _key_fingerprints


class FileChecks:
    # Critical files whose unexpected change signals privilege-escalation abuse
    # (Dirty COW / Dirty Pipe exploits typically rewrite /etc/passwd or sudoers).
    CRITICAL_FILES = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]

    # Where an attacker with root widens his hold or blinds the machine: who may log in and how (SSH, PAM, sudo),
    # what gets loaded into every process, and the logging that would record him. A change made by the package
    # manager or Ansible is not reported (filediff.managed_by); a NEW file in one of these directories is.
    CRITICAL_PATTERNS = CRITICAL_FILES + [
        "/etc/group", "/etc/gshadow", "/etc/sudoers.d/*",
        "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
        "/etc/pam.d/*", "/etc/security/*.conf", "/etc/login.defs", "/etc/nsswitch.conf",
        "/etc/profile", "/etc/profile.d/*.sh", "/etc/environment",
        "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/*.conf",
        "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
        "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/*.conf",
        "/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf",
        "/etc/audit/auditd.conf", "/etc/audit/rules.d/*.rules",
    ]

    def _critical_patterns(self):
        sec = self.config.get('checks', {}).get('security', {}) or {}
        pats = list(self.CRITICAL_PATTERNS if sec.get('critical_files_extended', True) else self.CRITICAL_FILES)
        pats += [str(x) for x in (sec.get('extra_critical_files') or []) if str(x).startswith('/')]
        return pats

    def _critical_ignored(self, path):
        """Paths the administrator excluded (`critical_files_ignore`, glob patterns): a machine where something else
        keeps creating and removing a watched file (a package group installed and removed by a job) would report it
        every time."""
        sec = self.config.get('checks', {}).get('security', {}) or {}
        return any(fnmatch.fnmatchcase(path, str(g)) for g in (sec.get('critical_files_ignore') or []) if str(g).startswith('/'))

    @staticmethod
    def _expand(pattern):
        import glob
        return sorted(glob.glob(pattern)) if any(c in pattern for c in '*?[') else [pattern]

    def _critical_changed(self, current_hashes, pats):
        """Paths of critical files that changed since the baseline (changed, created, deleted).
        A pattern the agent did not watch before (an upgrade added it, or the config did) is taken as the baseline once
        and silently; a NEW FILE under a pattern that was already watched is a change. Also updates what is known."""
        seen_before = getattr(self, 'critical_patterns_seen', None)
        if self.critical_files_initialized and seen_before is not None:
            for pat in pats - seen_before:
                for p in self._expand(pat):
                    if p in current_hashes:
                        self.critical_file_hashes.setdefault(p, current_hashes[p])
        elif self.critical_files_initialized:
            # State written by an agent that watched only the three original files: everything else is new.
            for p in current_hashes:
                if p not in self.CRITICAL_FILES:
                    self.critical_file_hashes.setdefault(p, current_hashes[p])
        self.critical_patterns_seen = set(pats)
        if not self.critical_files_initialized:
            return []
        watched = set(current_hashes) | {p for p in self.critical_file_hashes
                                         if any(fnmatch.fnmatchcase(p, pat) for pat in pats)}
        watched = {p for p in watched if not self._critical_ignored(p)}
        return [p for p in sorted(watched) if current_hashes.get(p) != self.critical_file_hashes.get(p)]

    def _critical_hashes(self):
        """({path: hash} for everything the patterns match now, set of patterns). Paths that are not files (a
        directory, a socket) are skipped."""
        pats = self._critical_patterns()
        cur = {}
        for pat in pats:
            for p in self._expand(pat):
                if os.path.isdir(p) and not os.path.islink(p):
                    continue
                if self._critical_ignored(p):
                    continue
                cur[p] = self._hash_file(p)
        return cur, set(pats)

    def _hash_file(self, path):
        """Hash of a file WITHOUT following symlinks.

        Watched paths also live in users' home directories, which users can
        write to, and the agent runs as root. A plain open() would turn it into
        an oracle for changes in any file on the host. A symlink is therefore
        hashed as itself, not as its target — replacing a file with a symlink
        stays detectable as a change.
        """
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            if getattr(e, 'errno', None) in (errno.ELOOP, errno.EMLINK):
                try:
                    return 'symlink:' + hashlib.sha256(
                        os.readlink(path).encode()).hexdigest()
                except OSError:
                    return 'symlink:?'
            return None
        try:
            with os.fdopen(fd, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            return None

    def _scan_suid_files(self):
        """Full-filesystem SUID/SGID inventory (single device, /proc etc. excluded)."""
        proc = subprocess.run(
            low_priority(["find", "/", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")"]),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=120
        )
        return set(l for l in proc.stdout.splitlines() if l.strip())

    def _newly_allowed_paths(self):
        """authorized_keys paths of accounts added to the exceptions since last
        time (right after agent start: all allowed ones — the previous state is unknown)."""
        now = {f"/home/{u}/.ssh/authorized_keys" for u in self._ssh_keys_allow()}
        before = getattr(self, '_allow_paths_prev', None)
        self._allow_paths_prev = now
        return now if before is None else now - before

    def _describe_changes(self, changed):
        """Change details; changes made by the package manager / Ansible are left
        out (baseline moves only). Content snapshots live in self.file_snapshots
        (persisted)."""
        snapshots = getattr(self, 'file_snapshots', None)
        if snapshots is None:
            snapshots = self.file_snapshots = {}
        items = []
        for path in sorted(changed):
            new = filediff.snapshot(path) if os.path.lexists(path) else None
            old = snapshots.get(path)
            snapshots[path] = new
            managed = filediff.managed_by(path) if new is not None else None
            if managed:
                continue
            mtime, who = filediff.who_and_when(path)
            record = {"path": path, "mtime": mtime, "logged_in": who}
            if old is None and path not in getattr(self, '_snapshots_known', set()):
                record["details"] = None          # first change after an agent upgrade — old content unknown
            else:
                record.update(filediff.diff(old, new))
            items.append(record)
        return items

    def _fill_snapshots(self, paths):
        """Take a content snapshot for watched paths that have none yet (no report)."""
        snapshots = getattr(self, 'file_snapshots', None)
        if snapshots is None:
            snapshots = self.file_snapshots = {}
        known = getattr(self, '_snapshots_known', None)
        if known is None:
            known = self._snapshots_known = set(snapshots)
        for c in paths:
            if c not in snapshots:
                snapshots[c] = filediff.snapshot(c)
            known.add(c)

    def _added_root_keys(self):
        """Fingerprints of keys added to root's authorized_keys since last time."""
        # New: resolved through checks.security at call time, so patching
        # checks.security.ROOT_KEYS stays effective.
        from checks import security as _security
        now = _key_fingerprints(_security.ROOT_KEYS)
        old_keys = getattr(self, '_root_keys', None)
        self._root_keys = set(now)
        if old_keys is None:
            return []
        return [k for k in now if k not in old_keys]

    def _forbid_user_keys(self):
        cfg = getattr(self, 'config', None) or {}
        return bool(cfg.get('checks', {}).get('security', {}).get('forbid_user_ssh_keys', False))

    def _ssh_keys_allow(self):
        """Accounts allowed to have keys (e.g. a tool's service account)."""
        cfg = getattr(self, 'config', None) or {}
        return set(cfg.get('checks', {}).get('security', {}).get('forbid_user_ssh_keys_allow') or [])

    def _user_ssh_keys(self):
        """Users with authorized_keys in their home directory (except allowed accounts)."""
        allowed_accounts = self._ssh_keys_allow()
        who = []
        try:
            homes = sorted(os.listdir('/home'))
        except Exception:
            return who
        for u in homes:
            if u in allowed_accounts:
                continue
            for name in ("authorized_keys", "authorized_keys2"):
                if os.path.isfile(f"/home/{u}/.ssh/{name}"):
                    who.append(u)
                    break
        return who

    def check_user_ssh_keys(self):
        """On hosts where users must not have their own SSH keys
        (checks.security.forbid_user_ssh_keys) their mere existence is a finding.
        The message carries only the list of users — it changes only when the list does."""
        if not self._forbid_user_keys():
            return []
        who = self._user_ssh_keys()
        if who:
            shown = ", ".join(who[:30]) + (" (+%d)" % (len(who) - 30) if len(who) > 30 else "")
            status = "WARNING"
            msg = ("User SSH keys present where they are not allowed: %d user(s) with "
                   "~/.ssh/authorized_keys: %s" % (len(who), shown))
        else:
            status = "OK"
            msg = "No user SSH keys in home directories."
        if self.should_report("security:user_ssh_keys", msg):
            return [{"plugin": "agent_security_user_ssh_keys", "target": "user_ssh_keys",
                     "status": status, "message": msg}]
        return []

    def _collect_persistence_files(self):
        """Returns paths of files attackers modify for post-exploit persistence:
        SSH authorized_keys (root + users) and cron entries."""
        paths = ["/root/.ssh/authorized_keys", "/etc/crontab",
                 # Who may schedule at all. Adding yourself to cron.allow is a
                 # quieter way to get the scheduler than writing a job.
                 "/etc/cron.allow", "/etc/cron.deny",
                 "/etc/at.allow", "/etc/at.deny"]
        # Where user keys are forbidden, their EXISTENCE is reported
        # (check_user_ssh_keys); tracking changes as well would report it twice.
        if not self._forbid_user_keys():
            try:
                for home in os.listdir('/home'):
                    paths.append(f"/home/{home}/.ssh/authorized_keys")
            except Exception:
                pass
        else:
            # Allowed accounts are not reported as a finding, but their keys are
            # still WATCHED — an exception must not create a blind spot.
            for u in sorted(self._ssh_keys_allow()):
                paths.append(f"/home/{u}/.ssh/authorized_keys")
        cron_dirs = (
            "/etc/cron.d",
            # User crontabs: RHEL has /var/spool/cron/<user>,
            # Debian /var/spool/cron/crontabs/<user>.
            "/var/spool/cron/crontabs", "/var/spool/cron",
            # Periodic directories — a classic persistence spot: dropping an
            # executable is enough, no cron syntax needed.
            "/etc/cron.hourly", "/etc/cron.daily",
            "/etc/cron.weekly", "/etc/cron.monthly",
            # One-off `at` jobs. They run once and disappear, so they would
            # not show up anywhere else.
            "/var/spool/at", "/var/spool/atjobs",
            # Systemd timers are today's cron. The failed unit monitor does
            # not catch them: a new timer does not fail, it runs.
            "/etc/systemd/system",
        )
        for cron_dir in cron_dirs:
            try:
                for entry in os.listdir(cron_dir):
                    # /etc/systemd/system holds hundreds of files; only
                    # timers matter here.
                    if cron_dir == "/etc/systemd/system" and not entry.endswith(".timer"):
                        continue
                    full = os.path.join(cron_dir, entry)
                    if os.path.isfile(full):
                        paths.append(full)
            except Exception:
                continue
        return [p for p in paths if os.path.exists(p)]
