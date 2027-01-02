"""Security checks: suspicious activity - processes, critical file changes,
keys and persistence (mixin of SecurityChecks)."""
import hashlib, os, re, stat, subprocess, time

from checks import HelperUnavailable, defer_heavy, helper_health, procfs, register_check, security_files
from checks.security_files import _other_home_keys
from checks.decoy import in_container
from checks.redact import redact_argv
from checks.security_common import _change_messages, _key_fingerprints, shown_paths, socket_owner
from checks.security_hardening import _is_service, listening_sockets


# A command line of a reverse shell: every row is a sequence of pieces that must follow one another. They are searched
# one after the other from where the last one ended - a joined "a.*b.*c" backtracks for seconds on a long command line,
# which its owner chooses.
# /dev/tcp alone is not a shell (`echo > /dev/tcp/host/22` tests a port): the socket must also be input or interactive.
REVSHELL_SEQUENCES = [tuple(re.compile(p) for p in row) for row in (
    (r">&\s*/dev/(?:tcp|udp)/",),
    (r"/dev/(?:tcp|udp)/\S{1,200}\s{1,20}0>&1",),
    (r"\b(?:ba|z|da)?sh\s{1,20}-i\b", r"/dev/(?:tcp|udp)/"),
    (r"0<&\s{0,20}\d", r"/dev/(?:tcp|udp)/"),
    (r"/dev/(?:tcp|udp)/", r"0<&\s{0,20}\d"),
    (r"\bnc(?:at)?\b", r"\s-e\s"),
    (r"\bsocat\b", r"\bexec\b"),
    (r"pty\.spawn",),
    (r"\bsh -i\b", r"(?<!\d)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),
    (r"perl\b", r"-e", r"socket", r"exec|/bin/sh"),
    (r"php\b", r"-r", r"fsockopen"),
    (r"ruby\b", r"-rsocket|TCPSocket", r"exec"),
    (r"python[0-9.]{0,8}\b", r"-c", r"socket", r"subprocess|/bin/sh|/bin/bash"),
    (r"exec\s{1,20}\d{1,5}<>/dev/tcp/",),
    (r"\b(?:msfvenom|meterpreter)\b",),
)]
REVSHELL_MAX = 4096
# Records of sudo and su themselves: root's, or written by these programs (_UID and _EXE come from journald, the
# identifier alone from whoever writes the record).
SUDO_RECORDS = (["_UID=0", "SYSLOG_IDENTIFIER=sudo", "SYSLOG_IDENTIFIER=su", "+", "SYSLOG_IDENTIFIER=sudo",
                 "SYSLOG_IDENTIFIER=su"]
                + ["_EXE=" + p for p in ("/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo", "/usr/libexec/sudo/sudo",
                                         "/usr/lib/cargo/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/lib/cargo/bin/su")])
# Command lines shown per scan; further matches are still findings, without it
MAX_REDACTED = 50


def is_revshell(cmdline):
    for line in cmdline[:REVSHELL_MAX].split("\n"):
        for row in REVSHELL_SEQUENCES:
            at = 0
            for piece in row:
                m = piece.search(line, at)
                if not m:
                    break
                at = m.end()
            else:
                return True
    return False


# Where an interpreter must live for its script argument to say what runs, and the options that may stand before the
# script without changing what is run (no -c, -m, -i, -s for shells, or an option that takes a value).
INTERPRETER_DIRS = ("/usr/", "/bin/", "/sbin/", "/opt/", "/nix/", "/snap/")
SCRIPT_OPTIONS = tuple((re.compile(name), re.compile(options)) for name, options in (
    (r"(ba|da|z)?sh|ksh[0-9]*", r"-[euxfv]+"),
    (r"python[0-9.]*", r"-[uBEIOsS]+"),
    (r"perl[0-9.]*", r"-[wWtT]+"),
    (r"ruby[0-9.]*", r"-w"),
    (r"php[0-9.]*|node|nodejs", r"(?!)"),
))


def _script(exe, argv):
    """The script an interpreter runs, or "" when the command line does not say it plainly."""
    if not exe.startswith(INTERPRETER_DIRS):
        return ""
    for name, options in SCRIPT_OPTIONS:
        if name.fullmatch(os.path.basename(exe)):
            for i, arg in enumerate(argv[1:], 1):
                if arg == "--":
                    return argv[i + 1] if i + 1 < len(argv) else ""
                if not arg.startswith("-"):
                    return arg
                if not options.fullmatch(arg):
                    break
    return ""


_SHELL = re.compile(r"(?:ba|da|z|k)?sh")
_PYTHON = re.compile(r"python[0-9.]*")
_CODE_OPTION = re.compile(r"-[A-Za-z]*c")
_INTERACTIVE_SOCKET = re.compile(r"\b(?:ba|da|z|k)?sh -i\b[^\n]{0,40}/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/[^\s/]{1,64}/\d{1,5} 0>&1")
_LOADER = re.compile(r"ld-linux[\w.-]*\.so\.\d+|ld-musl-[\w-]+\.so\.1|ld64\.so\.\d+|ld-\d[\d.]*\.so")
_LOADER_VALUE = ("--library-path", "--preload", "--audit", "--argv0", "--inhibit-rpath", "--glibc-hwcaps-prepend",
                 "--glibc-hwcaps-mask")


def runs_remote_shell(exe, argv):
    """A shell or Python started with the code of a reverse shell as its argument, wherever in the code it is and also
    over several lines. is_revshell() reads the start of any command line, a line at a time; this only the code that
    really runs, so it may look at all of it, and asks for more: the same words are common in longer scripts."""
    name = os.path.basename(exe or (argv[0] if argv else ""))
    shell = _SHELL.fullmatch(name)
    if not shell and not _PYTHON.fullmatch(name):
        return False
    for i, arg in enumerate(argv[1:], 2):
        m = _CODE_OPTION.match(arg)
        if not m:
            continue                        # also -norc and -Xtracemalloc look like it: the search goes on after them
        code = argv[i] if i < len(argv) else ""
        if shell:
            if ("/dev/tcp/" in code or "/dev/udp/" in code) and _INTERACTIVE_SOCKET.search(code):
                return True
        else:
            code = arg[m.end():] or code
            if "dup2(" in code and "socket" in code and "connect" in code:
                return True
    return False


def _loaded_program(exe, argv):
    """The program given to the dynamic loader as an argument, or "" (the executable is then the loader itself)."""
    if not _LOADER.fullmatch(os.path.basename(exe)):
        return ""
    args = iter(argv[1:])
    for arg in args:
        if arg in ("--verify", "--list"):
            return ""                       # ldd: the program is only examined, it does not run
        if arg in _LOADER_VALUE:
            next(args, None)
        elif not arg.startswith("--"):
            return os.path.normpath(arg)
    return ""


def _is_path_entry(entry):
    return (isinstance(entry, str) and entry.startswith("/") and entry.strip("/") != ""
            and not entry.startswith("/memfd:") and len(entry.split()) == 1 and entry == entry.strip())


def legacy_ignore_entries(ignore):
    """suspicious_ignore entries that are not a path and so still match anywhere in the command line."""
    return [e for e in ignore if e and not _is_path_entry(e)]


def is_ignored(ignore, exe, argv, legacy_exe=False):
    """Does suspicious_ignore cover this process? An absolute path (a file, or a directory with everything under it)
    is compared with the program that runs - its executable, or the script of an interpreter - never with other
    arguments. Any other entry is a substring of the command line (legacy_exe: of the executable too)."""
    if exe.endswith(" (deleted)"):
        exe = exe[:-len(" (deleted)")]
    cmdline = " ".join(argv).strip()
    script = _script(exe, argv)
    if os.path.normpath(script) != script:          # "/allowed/../tmp/x" is not under /allowed
        script = ""
    for entry in ignore:
        if not entry:
            continue
        if _is_path_entry(entry):
            below = entry.rstrip("/") + "/"
            if any(p == entry or p.startswith(below) for p in (exe, script)):
                return True
        elif entry in cmdline or (legacy_exe and entry in exe):
            return True
    return False


SECURITY_SWITCHES = {
    "monitor_suspicious", "scan_cves", "check_system_updates", "check_needrestart", "check_unattended_upgrades",
    "monitor_root_logins", "monitor_ports", "monitor_outbound", "monitor_priv_groups", "monitor_raw_sockets",
    "monitor_web_roots", "fail2ban_stats", "auth_failures", "ssl_certs", "forbid_user_ssh_keys", "pkg_integrity"}


class SuspiciousChecks:
    TMP_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")

    # Deleted binaries under these prefixes are normal after package upgrades;
    # anywhere else (typically /home, /root, /var) it signals a self-deleting payload.
    SYSTEM_EXEC_PREFIXES = ("/usr/", "/opt/", "/lib", "/bin/", "/sbin/", "/snap/", "/nix/")

    MINER_NAMES = {"xmrig", "xmr-stak", "minerd", "cpuminer", "kinsing", "kdevtmpfsi"}

    def _unseen_suid(self):
        """Whether root saw a SUID file in a directory closed to this account."""
        for _uid, _at, p in (getattr(self, '_suid_temp', None) or {}).get("files", []):
            try:
                os.lstat(p)
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:
                return True
        return False

    def _suid_in_temp(self):
        """(SUID files in the temporary directories, those of root first; whether all of them were looked at). This
        account sees the open directories in every cycle; closed ones (0700) only root sees, in the SUID/SGID scan."""
        found = security_files.find_suid(security_files.TEMP_DIRS, 30, modes=("4000",))
        files = {p: uid for uid, _at, p in found["files"]}
        if self._unseen_suid():                      # only root can tell whether they are still there
            self._look_in_temp()
        temp = getattr(self, '_suid_temp', None)
        for uid, _at, p in (temp or {}).get("files", []):
            if p in files:
                continue
            try:
                if not os.lstat(p).st_mode & stat.S_ISUID:
                    continue
            except (FileNotFoundError, NotADirectoryError):
                continue                             # removed since
            except OSError:
                pass                                 # in a closed directory: as root saw it
            files[p] = uid
        complete = os.geteuid() == 0 or bool(temp and temp["complete"])
        return sorted(files, key=lambda p: (files[p] != 0, p)), complete and found["complete"]

    def _suid_coverage(self):
        """Says which parts of the machine the SUID/SGID scan does not get through in its time."""
        cut = ["%s" % m for m, n in sorted(getattr(self, '_suid_partial', {}).items()) if n >= 2]
        temp = getattr(self, '_suid_temp', None)
        self._suid_temp_cut = getattr(self, '_suid_temp_cut', 0) + 1 if temp and not temp["complete"] else 0
        if self._suid_temp_cut >= 2:
            cut.append("closed directories in " + ", ".join(security_files.TEMP_DIRS))
        key = "helper:suid_coverage"
        if cut:
            status = "INFO"
            msg = ("The SUID/SGID scan does not get through all of: %s. There are too many files for its time limit."
                   % shown_paths(cut))
        elif "does not get" in str(self.last_reported_states.get(key, "")) and temp \
                and not any(getattr(self, '_suid_partial', {None: 1}).values()):
            status, msg = "OK", "The SUID/SGID scan covers everything it should again."
        else:
            return []
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_root_helper", "target": "suid_coverage", "status": status, "severity": "low",
                 "message": msg}]

    def _units_coverage(self):
        """Says whose systemd user units are not all watched."""
        cut = getattr(self, '_units_left_out', None)
        key = "security:persistence_coverage"
        if cut:
            status = "INFO"
            msg = ("Not all systemd user units are watched: there are more than %d in an account or %d in all. Not "
                   "watched whole: %s" % (security_files._UNITS_PER_HOME, security_files._UNITS_MAX, shown_paths(cut)))
        elif "Not all" in str(self.last_reported_states.get(key, "")):
            status, msg = "OK", "All systemd user units are watched again."
        else:
            return []
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_security_suspicious_activity", "target": "persistence_coverage", "status": status,
                 "severity": "low", "message": msg}]

    def _critical_unread(self, hashes):
        """An account file that is there and gives no hash is not watched at all, and an unchanged "nothing" looked like
        an unchanged file."""
        lost = [p for p in self.CRITICAL_FILES if hashes.get(p) is None and os.path.lexists(p)
                and not self._critical_ignored(p)]
        key = "security:critical_unread"
        if lost:
            status, msg = "WARNING", ("Changes of %s are not watched: the agent cannot read them. Check the root helper "
                                      "(journalctl -u 'sentinel-agent-root@*') and the rights of the files." % ", ".join(lost))
        elif "not watched" in str(self.last_reported_states.get(key, "")):
            status, msg = "OK", "Changes of the account files are watched again."
        else:
            return []
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_root_helper", "target": "critical_files", "status": status, "message": msg}]

    def _caps_change(self):
        """The finding about files that got capabilities (setcap is a common way to keep root), or its end a day
        later."""
        state_key = "security:file_caps"
        new, self._new_cap_files = getattr(self, '_new_cap_files', {}), {}
        if new:
            names, ids = self.note_event(state_key, ["%s (%s)" % (p, v) for p, v in sorted(new.items())])
            msg = ("New or changed file capabilities since baseline: %s. Verify this was a legitimate package install "
                   "(a capability gives part of root to whoever runs the file)." % "; ".join(names[:20]))
            self.last_reported_states[state_key] = msg
            return [{"plugin": "agent_security_suspicious_activity", "target": "file_capabilities", "status": "WARNING",
                     "message": msg, "event_ids": ids}]
        msg = "File capabilities match the trusted baseline."
        if not self.event_shown(state_key) and state_key in self.last_reported_states and self.should_report(state_key, msg):
            return [{"plugin": "agent_security_suspicious_activity", "target": "file_capabilities", "status": "OK",
                     "message": msg}]
        return []

    def _suid_change(self, new_files):
        """The finding about new SUID/SGID files, or its end a day later."""
        state_key = "security:suid_baseline"
        if new_files:
            names, ids = self.note_event(state_key, new_files)
            msg = f"New SUID/SGID binaries appeared since baseline: {shown_paths(names)}. Verify this was a legitimate package install (exploits plant SUID shells for persistence)."
            self.last_reported_states[state_key] = msg
            return [{
                "plugin": "agent_security_suspicious_activity",
                "target": "suid_baseline",
                "status": "CRITICAL",
                "message": msg,
                "event_ids": ids,
            }]
        msg = "System-wide SUID/SGID inventory matches trusted baseline."
        if not self.event_shown(state_key) and self.should_report(state_key, msg):
            return [{
                "plugin": "agent_security_suspicious_activity",
                "target": "suid_baseline",
                "status": "OK",
                "message": msg
            }]
        return []

    def _scan_suspicious_processes(self):
        """Walks /proc for processes executing from tmp dirs, known miners and reverse-shell patterns."""
        findings, shown = [], 0
        rootless = {}                         # pid -> index of its finding: programs that are no installed files
        # User-defined allowlist, see is_ignored() (e.g. a legitimate CI runner script under /tmp).
        ignore = self.config.get('checks', {}).get('security', {}).get('suspicious_ignore', [])
        for pid in procfs.pids():
            if int(pid) == os.getpid():
                continue
            base = f"/proc/{pid}"
            try:
                comm = procfs.read(pid, "comm").strip()
                argv = [a for a in procfs.read(pid, "cmdline").split('\x00') if a]
                cmdline = ' '.join(argv).strip()
            except Exception:
                continue  # process vanished mid-scan
            try:
                exe = os.readlink(f"{base}/exe")
            except Exception:
                exe = ""
            if exe.startswith("/memfd:"):
                import root_helper
                try:
                    exe = root_helper._program_of(f"{base}/exe")      # runc and lxc-attach run from memory by design
                except OSError:
                    pass
            if is_ignored(ignore, exe, argv):
                continue

            deleted = exe.endswith(" (deleted)")
            exe_path = exe[:-len(" (deleted)")] if deleted else exe

            loaded = _loaded_program(exe_path, argv)
            if loaded.startswith(self.TMP_EXEC_DIRS) and not is_ignored(ignore, loaded, argv) \
                    or exe_path.startswith(self.TMP_EXEC_DIRS + ("/memfd:", "memfd:")):
                rootless[pid] = len(findings)
            if loaded.startswith(self.TMP_EXEC_DIRS) and not is_ignored(ignore, loaded, argv):
                findings.append(f"'{comm}' (PID {pid}) executing from temp dir: {shown_paths([loaded])}")
            elif exe_path.startswith(self.TMP_EXEC_DIRS):
                findings.append(f"'{comm}' (PID {pid}) executing from temp dir: {exe}")
            elif exe_path.startswith("/memfd:") or exe_path.startswith("memfd:"):
                findings.append(f"fileless (memfd) executable '{comm}' (PID {pid}): {exe}")
            elif deleted and exe_path and not exe_path.startswith(self.SYSTEM_EXEC_PREFIXES):
                findings.append(f"'{comm}' (PID {pid}) running from deleted binary: {exe} (self-deleting payload?)")
            elif comm in self.MINER_NAMES:
                findings.append(f"known cryptominer process '{comm}' (PID {pid})")
            elif cmdline and (is_revshell(cmdline) or runs_remote_shell(exe_path, argv)):
                shown += 1
                line = redact_argv(argv)[:100] if shown <= MAX_REDACTED else "(command line not shown)"
                findings.append(f"reverse-shell pattern in '{comm}' (PID {pid}): {line}")
        if rootless:
            for pid, peers in self._outbound_peers(rootless).items():
                # one story, not two signals: it runs from a throw-away place AND talks to somebody outside
                findings[rootless[pid]] += " WITH a connection it opened to " + ", ".join(peers[:3])
        return findings

    @staticmethod
    def _outbound_peers(pids):
        """{pid: [peer address:port]} of the established connections these processes opened (not those made to a
        service here, and not to this machine itself)."""
        try:
            proc = subprocess.run(["ss", "-tnp", "state", "established"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
                                  timeout=10)
        except (OSError, subprocess.SubprocessError):
            return {}
        services, out = listening_sockets(), {}
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            column = 3 if parts and parts[0].isdigit() else 4
            owner = socket_owner(line)
            if len(parts) <= column or not owner or owner[1] not in pids:
                continue
            peer = parts[column]
            if not peer.startswith(("127.", "[::1]")) and not _is_service(parts[column - 1], services):
                out.setdefault(owner[1], set()).add(peer)
        return {pid: sorted(peers) for pid, peers in out.items()}

    @register_check(50)
    def check_suspicious_activity(self):
        """Detects suspicious user behavior and processes: critical file tampering
        (Dirty COW/Dirty Pipe footprint), rogue UID 0 accounts, processes running
        from temp dirs / miners / reverse shells, and SUID binaries in temp dirs."""
        events = self._check_ignore_entries() + self._check_misplaced_keys()
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events

        # --- 1. File integrity: critical files, keys and scheduled jobs ---
        try:
            events.extend(self._check_file_integrity())
            events.extend(helper_health(self, "file_integrity", "The file integrity check", True))
        except HelperUnavailable:        # raised before any baseline is touched
            events.extend(helper_health(self, "file_integrity", "The file integrity check", False))

        events.extend(self._check_the_rest())
        return events

    def _check_misplaced_keys(self):
        """Security switches written into another section of `checks` do nothing (wrong indentation is enough)."""
        checks = self.config.get('checks', {}) or {}
        wrong = sorted("checks.%s.%s" % (section, k) for section, body in checks.items()
                       if section != "security" and isinstance(body, dict) for k in body if k in SECURITY_SWITCHES)
        wrong += sorted("checks." + k for k in checks if k in SECURITY_SWITCHES)
        key = "config:misplaced"
        if wrong:
            status, msg = "WARNING", ("Security settings in the wrong place of the configuration have no effect: %s. They "
                                      "belong to checks.security (look at the indentation)." % ", ".join(wrong))
        elif "wrong place" in str(self.last_reported_states.get(key, "")):
            status, msg = "OK", "Security settings are in their section of the configuration."
        else:
            return []
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_self_config", "target": "misplaced", "status": status, "message": msg}]

    def _check_ignore_entries(self):
        """Says which suspicious_ignore entries can hide any process that merely mentions them."""
        from checks import escalation
        security = self.config.get('checks', {}).get('security', {})
        used = security.get('monitor_suspicious', False) or escalation.configured(self.config)
        legacy = legacy_ignore_entries(security.get('suspicious_ignore') or []) if used else []
        key, status = "config:suspicious_ignore", "INFO"
        if legacy:
            msg = ("suspicious_ignore: %d entries are matched anywhere in a command line, so any user can hide a "
                   "process by adding the text: %s. Replace them with the absolute path of the program or script."
                   % (len(legacy), ", ".join(repr(str(e)[:80]) for e in legacy[:10])))
        elif "matched anywhere" in str(self.last_reported_states.get(key, "")):
            msg, status = "suspicious_ignore: every entry is a program path.", "OK"
        else:
            return []
        if not self.should_report(key, msg):
            return []
        print("[!] " + msg, flush=True)
        return [{"plugin": "agent_self_config", "target": "suspicious_ignore", "status": status, "severity": "low",
                 "message": msg}]

    @staticmethod
    def _kernel_facts():
        """What a container reads from its host's kernel (the boot ID is its own): build, boot options, disks."""
        facts = []
        for path in ("/proc/version", "/proc/cmdline", "/proc/partitions"):
            try:
                with open(path) as f:
                    facts.append(f.read(65536))
            except OSError:
                pass
        return facts

    def _check_file_integrity(self):
        events = []
        started, self._files_before = time.monotonic(), getattr(self, '_files_now', None)
        current_hashes, pats = self._critical_hashes()
        events.extend(self._critical_unread(current_hashes))
        changed = self._critical_changed(current_hashes, pats)
        if self.critical_files_initialized:
            self._fill_snapshots([c for c in current_hashes if current_hashes.get(c) == self.critical_file_hashes.get(c)],
                                 current_hashes)
        if not self.critical_files_initialized:
            self.critical_file_hashes = current_hashes
            self.critical_files_initialized = True
        else:
            state_key = "security:critical_files"
            items, held = self._critical_items(changed, current_hashes)
            if changed:                           # a held file stays out of the baseline: still a change next time
                self.critical_file_hashes = {p: h for p, h in current_hashes.items() if p not in held}
            if items:
                msg = "Critical system files changed: " + _change_messages(items)
                self.last_reported_states[state_key] = msg
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "critical_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": items},
                    "event_ids": ["critical_files@%d" % time.time()],
                })
            else:
                msg = "Critical auth file integrity matches trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "critical_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1b. Persistence file integrity: authorized_keys + cron (event-style) ---
        events.extend(self.check_user_ssh_keys())
        persist_hashes = self._persistence_hashes()
        events.extend(self._units_coverage())
        # those found now and last time: a unit or key file that was removed is still one of them
        now_extra = set(getattr(self, '_extra_paths', ()))
        extra = now_extra | set(getattr(self, 'persistence_extra_paths', ()))
        self.persistence_extra_paths = sorted(now_extra)
        self._files_now = started              # only a round that read everything counts as a check
        if not getattr(self, 'persistence_other_homes', False):
            # an older version did not watch keys outside /home: those found now are the baseline, not a change
            if self.persistence_files_initialized:
                for path in set(_other_home_keys()) & set(persist_hashes):
                    self.persistence_file_hashes.setdefault(path, persist_hashes[path])
            self.persistence_other_homes = True
        if not getattr(self, 'persistence_extra_seen', False):
            # the same for user units and the key files sshd names
            if self.persistence_files_initialized:
                for path in set(getattr(self, '_extra_paths', ())) & set(persist_hashes):
                    self.persistence_file_hashes.setdefault(path, persist_hashes[path])
            self.persistence_extra_seen = True
        if self.persistence_files_initialized:
            self._fill_snapshots([c for c in persist_hashes if persist_hashes.get(c) == self.persistence_file_hashes.get(c)],
                                 persist_hashes)
        if not hasattr(self, '_root_keys'):
            # New: resolved through checks.security at call time, so patching
            # checks.security.ROOT_KEYS stays effective.
            from checks import security as _security
            self._root_keys = set(_key_fingerprints(_security.ROOT_KEYS)
                                  + _key_fingerprints(_security.ROOT_KEYS + "2"))
        if not self.persistence_files_initialized:
            self.persistence_file_hashes = persist_hashes
            self.persistence_files_initialized = True
        else:
            changed = [p for p in set(persist_hashes) | set(self.persistence_file_hashes)
                       if persist_hashes.get(p) != self.persistence_file_hashes.get(p)]
            # The file of an account just added to the SSH key exceptions starts
            # being watched — that is not a file change, only a change of what we watch.
            newly_allowed = self._newly_allowed_paths()
            changed = [c for c in changed if not (c in newly_allowed and c not in self.persistence_file_hashes)]
            state_key = "security:persistence_files"
            items = self._describe_changes(changed, persist_hashes) if changed else []
            if changed and not items:
                self.persistence_file_hashes = persist_hashes   # managed changes only
            if items and all(x.get("order") for x in items):
                # A reorder is told, but it is no warning, no evidence and no reaction
                self.persistence_file_hashes = persist_hashes
                msg = "SSH keys / scheduled jobs: only the order changed: " + _change_messages(items)
                self.last_reported_states[state_key] = msg
                events.append({"plugin": "agent_security_suspicious_activity", "target": "persistence_files",
                               "status": "INFO", "severity": "low", "message": msg, "code": "file_changed",
                               "params": {"files": items}, "event_ids": ["persistence_files@%d" % time.time()]})
            elif items:
                changed = [x["path"] for x in items if not x.get("order")]
                msg = "SSH keys / scheduled jobs changed: " + _change_messages(items)
                self._added_root_keys()   # move the root key baseline
                self.persistence_file_hashes = persist_hashes
                self.last_reported_states[state_key] = msg
                event = {
                    "plugin": "agent_security_suspicious_activity",
                    "target": "persistence_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": items},
                    "event_ids": ["persistence_files@%d" % time.time()],
                }
                # Evidence is collected RIGHT AWAY: who was logged in, from where
                # and what was running disappears soon. Collection is read-only
                # and must not break reporting the finding itself, hence the try.
                ev_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('evidence', {}) or {})
                if ev_cfg.get('enabled', True):
                    try:
                        from checks import evidence as _ev
                        event["evidence"] = _ev.collect(
                            changed_paths=sorted(changed),
                            items=ev_cfg.get('collect'))
                    except Exception as e:
                        print(f"[-] Evidence collection failed: {e}", flush=True)

                # Automatic response. The default mode is dry_run, so nothing
                # runs until an administrator deliberately enables it. A failed
                # response must not break reporting the finding — hence the try.
                ar_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('auto_response', {}) or {})
                # The places watched since 2027.01.001 (user units, what sshd names) are told, never acted on: a
                # user's own unit is no cron job, and no reaction may lock an account over it.
                acted = [c for c in changed if c not in extra or 'authorized_keys' in c]
                if ar_cfg and acted:
                    try:
                        from checks import response as _resp
                        usr = None
                        # Several changed paths of different kinds are possible.
                        # Keys are a stronger signal than cron, so when both
                        # changed, the keys decide. This used to be
                        # any('cron' in ...), which matched cron paths even
                        # when the change was about keys.
                        _keys = [c for c in acted if 'authorized_keys' in c]
                        trigger = ('persistence:authorized_keys' if _keys
                                    else 'persistence:cron')
                        # The user is taken from the same path that chose the trigger.
                        for _p in sorted(_keys or acted):
                            from checks.evidence import username_from_path
                            usr = username_from_path(_p)
                            if usr:
                                break
                        hist = getattr(self, 'response_history', [])
                        ok, reason = _resp.rate_ok(hist, self.hostname, ar_cfg)
                        if not ok:
                            event["auto_response"] = {'refused': reason}
                        else:
                            plan = _resp.build_plan(trigger, sorted(acted),
                                                    usr, self.hostname, ar_cfg)
                            # A reaction in `execute` mode may have to wait for an administrator (checks/approvals.py)
                            res = None
                            if _resp.plan_mode(ar_cfg, plan) == 'execute':
                                res = self.approval_gate('persistence', trigger, plan, ar_cfg)
                            if res is None:
                                res = _resp.apply_plan(
                                    plan, ar_cfg,
                                    reference=f"{self.hostname}|persistence_files")
                            event["auto_response"] = {'plan': plan, 'result': res}
                            if res.get('executed'):
                                hist.append((time.time(), self.hostname))
                    except Exception as e:
                        print(f"[-] Automatic response failed: {e}", flush=True)

                events.append(event)
            if not items:
                self.persistence_file_hashes = persist_hashes
                msg = "SSH authorized_keys and cron entries match trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "persistence_files",
                        "status": "OK",
                        "message": msg
                    })

        return events

    def _check_the_rest(self):
        events = []
        # --- 1c. LD_PRELOAD rootkit hook (persistent condition) ---
        try:
            preload_content = ""
            if os.path.exists('/etc/ld.so.preload'):
                with open('/etc/ld.so.preload', 'r', errors="backslashreplace") as f:
                    preload_content = f.read().strip()
            state_key = "security:ld_preload"
            current_status = "CRITICAL" if preload_content else "OK"
            msg = f"Userland rootkit suspected! /etc/ld.so.preload is active with: {preload_content[:200]}" if preload_content else "No system-wide LD_PRELOAD hooks present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "ld_preload",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] ld.so.preload check failure: {e}", flush=True)

        # --- 2. Rogue UID 0 accounts (persistent condition) ---
        try:
            rogue_uid0 = []
            with open('/etc/passwd', 'r', errors="backslashreplace") as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) >= 3 and parts[2] == '0' and parts[0] != 'root':
                        rogue_uid0.append(parts[0])
            state_key = "security:uid0_accounts"
            current_status = "CRITICAL" if rogue_uid0 else "OK"
            msg = f"Privilege escalation backdoor suspected! Non-root accounts with UID 0: {', '.join(rogue_uid0)}" if rogue_uid0 else "No unauthorized UID 0 accounts present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "uid0_accounts",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] UID 0 account scan failure: {e}", flush=True)

        # --- 3. Suspicious processes (persistent condition) ---
        try:
            findings = self._scan_suspicious_processes()
            state_key = "security:susp_processes"
            current_status = "CRITICAL" if findings else "OK"
            msg = f"Suspicious process activity detected: {' | '.join(findings)}" if findings else "Process behavioral scan clean."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "processes",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Suspicious process scan failure: {e}", flush=True)

        # --- 4. SUID binaries in temp dirs (persistent condition) ---
        try:
            suid_files, complete = self._suid_in_temp()
            state_key = "security:suid_tmp"
            current_status = "CRITICAL" if suid_files else "OK"
            msg = f"SUID binaries planted in temp dirs (exploit staging): {shown_paths(suid_files, 20)}" if suid_files else "No SUID binaries in temp dirs."
            if (suid_files or complete) and self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "suid_binaries",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] SUID temp dir scan failure: {e}", flush=True)

        # --- 5. System-wide SUID/SGID baseline (event-style, scanned every 10 cycles) ---
        # Kernel LPE exploits and package backdoors typically plant a SUID shell.
        # Full-filesystem find is too heavy for every cycle, hence the reduced cadence.
        try:
            if self.suid_cycle_counter % 10 == 0 and defer_heavy(self, 'suid_scan'):
                if getattr(self, '_heavy_deferred', {}).get('suid_scan', 0) % 10 == 1 and os.geteuid() != 0:
                    self._look_in_temp()
                self.suid_cycle_counter -= 1  # busy host: -1 is not a scan turn, the increment below restores it
            if self.suid_cycle_counter % 10 == 0:
                try:
                    current_suid = self._scan_suid_files()
                except HelperUnavailable:
                    current_suid = None
                    events.extend(helper_health(self, "suid_scan", "The SUID/SGID scan", False))
                    if self.__dict__["_helper_fails"]["suid_scan"] < 3:
                        self.suid_cycle_counter -= 1     # try again next cycle, then at the usual pace
                if current_suid is None:
                    pass                                 # the baseline stays as it is
                elif not self.suid_baseline_initialized:
                    self.suid_baseline = current_suid
                    self.suid_baseline_initialized = True
                    print(f"[*] SUID/SGID baseline compiled: {len(current_suid)} files tracked.", flush=True)
                else:
                    current_suid |= self._suid_elsewhere()
                    new_files = sorted(current_suid - self.suid_baseline)
                    self.suid_baseline = current_suid  # absorbs removals silently
                    events.extend(self._suid_change(new_files))
                if current_suid is not None:
                    events.extend(helper_health(self, "suid_scan", "The SUID/SGID scan", True))
                    events.extend(self._suid_coverage())
                    if getattr(self, '_root_caps', None):
                        self._new_caps("/", *self._root_caps)
                        self._root_caps = None
            # The other local file systems take turns, half way between two scans of the root one.
            if self.suid_cycle_counter % 10 == 5:
                self._suid_mounts_due = True
            if getattr(self, '_suid_mounts_due', False) and self.suid_baseline_initialized \
                    and not defer_heavy(self, 'suid_mounts'):
                self._suid_mounts_due = False
                new_files = self._new_suid_on_mounts()
                if new_files:
                    events.extend(self._suid_change(new_files))
            events.extend(self._caps_change())
            self.suid_cycle_counter += 1
        except Exception as e:
            print(f"[-] SUID baseline scan failure: {e}", flush=True)

        # --- 6. sudo/su authentication failure burst (event-style, journal cursor) ---
        try:
            lines = self._journal_delta("auth_journal.cursor", SUDO_RECORDS)
            if lines is not None:
                fails = [l for l in lines if re.search(
                    r"authentication failure|FAILED SU|NOT in sudoers|incorrect password attempt", l, re.IGNORECASE)]
                threshold = self.config.get('checks', {}).get('security', {}).get('sudo_fail_threshold', 3)
                state_key = "security:auth_failures"
                if len(fails) >= threshold:
                    sample = " | ".join(f.strip()[:90] for f in fails[:3])
                    msg = f"Privilege escalation attempts! {len(fails)} sudo/su authentication failures since last cycle. Samples: {sample}"
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "auth_failures",
                        "status": "WARNING",
                        "message": msg,
                        "event_ids": self.note_event(state_key)[1],
                    })
                else:
                    msg = "Local sudo/su authentication activity within normal limits."
                    if not self.event_shown(state_key) and self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "auth_failures",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Auth failure journal scan error: {e}", flush=True)

        # --- 7. Promiscuous network interfaces (packet sniffing) ---
        try:
            promisc_now = self._promisc_interfaces(
                self.config.get('checks', {}).get('security', {}).get('promisc_allowed') or ())
            # A scan of the network (arp-scan) switches the mode on for seconds: only one that lasts to the next round counts.
            before, self._promisc_before = getattr(self, "_promisc_before", None), promisc_now
            promisc_ifaces = [i for i in promisc_now if i in (before or ())]
            state_key = "security:promisc"
            current_status = "WARNING" if promisc_ifaces else "OK"
            msg = f"Network interface(s) in promiscuous mode (possible packet sniffing): {', '.join(promisc_ifaces)}" if promisc_ifaces else "No network interfaces in promiscuous mode."
            # The first round after a start has nothing to compare with: an OK would close a finding that still lasts.
            if before is not None and self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "promisc_interfaces",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Promiscuous mode check failure: {e}", flush=True)

        # --- 8. Kernel module baseline (rootkit / unexpected module load) ---
        try:
            current_modules = set()
            with open('/proc/modules', 'r') as f:
                for line in f:
                    name = line.split()
                    if name:
                        current_modules.add(name[0])
            state_key = "security:kernel_modules"
            if not self.module_baseline_initialized:
                self.module_baseline = current_modules
                self.module_baseline_initialized = True
            else:
                new_modules = sorted(current_modules - self.module_baseline)
                if new_modules:
                    names, ids = self.note_event(state_key, new_modules)
                    msg = f"New kernel module(s) loaded since baseline: {', '.join(names)}. Verify this was legitimate (LKM rootkits load as kernel modules)."
                    self.module_baseline = current_modules
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "kernel_modules",
                        "status": "WARNING",
                        "message": msg,
                        "event_ids": ids,
                        # containers share the kernel of their host: the server announces one module once
                        "params": {"container": in_container(), "kernel": hashlib.sha256(
                            " ".join(sorted(current_modules) + self._kernel_facts()).encode()).hexdigest()[:32]},
                    })
                else:
                    self.module_baseline = current_modules  # absorb unloads silently
                    msg = "Loaded kernel module set matches trusted baseline."
                    if not self.event_shown(state_key) and self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "kernel_modules",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Kernel module baseline check failure: {e}", flush=True)

        return events
