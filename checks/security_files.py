"""Security helpers: critical files, SSH keys, persistence locations
(mixin of SecurityChecks; the checks using them are in security_suspicious)."""
import errno, fnmatch, hashlib, json, logging, os, re, stat, struct, subprocess, threading, time

from checks import filediff, low_priority, sessionkeys
from checks.security_common import _key_fingerprints


# sshd reads both by default (AuthorizedKeysFile).
KEY_FILES = ("authorized_keys", "authorized_keys2")


def _critical_patterns_cfg(cfg):
    """Config-driven, no `self`: also called by root_helper (its own config, not the caller's claim) to recompute
    the exact same set independently before trusting a hash for one of these paths."""
    sec = (cfg or {}).get('checks', {}).get('security', {}) or {}
    pats = list(FileChecks.CRITICAL_PATTERNS if sec.get('critical_files_extended', True) else FileChecks.CRITICAL_FILES)
    pats += [str(x) for x in (sec.get('extra_critical_files') or []) if str(x).startswith('/')]
    return pats


def _critical_ignored_cfg(path, cfg):
    sec = (cfg or {}).get('checks', {}).get('security', {}) or {}
    return any(fnmatch.fnmatchcase(path, str(g)) for g in (sec.get('critical_files_ignore') or []) if str(g).startswith('/'))


def _forbid_user_keys_cfg(cfg):
    return bool((cfg or {}).get('checks', {}).get('security', {}).get('forbid_user_ssh_keys', False))


def _ssh_keys_allow_cfg(cfg):
    return set((cfg or {}).get('checks', {}).get('security', {}).get('forbid_user_ssh_keys_allow') or [])


def _user_ssh_keys_cfg(cfg):
    """Users with authorized_keys in their home directory (except allowed accounts)."""
    allowed_accounts = _ssh_keys_allow_cfg(cfg)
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


PASSWD = "/etc/passwd"


def _other_home_keys():
    """Key files of accounts that can log in and live outside /home and /root (a database or git account). Only the
    local account file: asking a directory service would walk thousands of accounts every cycle."""
    paths = []
    try:
        with open(PASSWD, errors="backslashreplace") as f:
            lines = f.read().splitlines()
    except OSError:
        return paths
    for line in lines:
        p = line.split(":")
        if len(p) < 7 or p[6].endswith(("nologin", "/false", "/sync", "/shutdown", "/halt")):
            continue
        home = p[5].rstrip("/")
        if home.startswith("/") and home != "/root" and not home.startswith("/home/"):
            paths += [f"{home}/.ssh/{name}" for name in KEY_FILES]
    return paths[:200]


# Units a user runs without root; lingering lets them run with nobody logged in.
USER_UNIT_DIRS = (".config/systemd/user", ".local/share/systemd/user")
_UNITS_PER_HOME, _UNITS_MAX = 100, 1000
# A unit is a few kilobytes and its owner chooses its size: a larger one is told by size and change time, not read.
_UNIT_BYTES = 64 * 1024
# The homes whose units are not all watched, as of the last listing
units_left_out = []


def _homes():
    """{home: account} of root, of /home and of the accounts of the local file that can log in."""
    homes = {"/root": "root"}
    try:
        for name in os.listdir('/home'):
            homes["/home/" + name] = name
    except OSError:
        pass
    for account, _uid, home in _accounts():
        homes.setdefault(home, account)
    return homes


def _accounts():
    """(name, uid, home) of the accounts of /etc/passwd that can log in, root included."""
    try:
        with open(PASSWD, errors="backslashreplace") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        p = line.split(":")
        if len(p) < 7 or p[6].endswith(("nologin", "/false", "/sync", "/shutdown", "/halt")):
            continue
        home = p[5].rstrip("/")
        if home.startswith("/"):
            out.append((p[0], p[2], home))
    return out


def _user_unit_files():
    """Unit files, drop-ins and the links that enable them in the homes. A directory reached through a link is left
    out: its owner could point it at any directory and have root read what is there. Where there are too many, the
    accounts share the total evenly and `units_left_out` names the homes that are not watched whole."""
    per_home, cut = [], set()
    for home in sorted(_homes(), key=lambda h: (h != "/root", h)):
        mine = []
        for rel in USER_UNIT_DIRS:
            top = os.path.join(home, rel)
            if os.path.realpath(top) != os.path.join(os.path.realpath(home), rel):
                continue
            for folder, dirs, files in os.walk(top):             # links to directories are not followed
                mine += [os.path.join(folder, n) for n in files + [d for d in dirs
                                                                    if os.path.islink(os.path.join(folder, d))]]
                if folder != top:
                    del dirs[:]                                  # one level: unit.d, target.wants
                if len(mine) > _UNITS_PER_HOME:
                    break
        if len(mine) > _UNITS_PER_HOME:
            cut.add(home)
        if mine:
            per_home.append((home, sorted(mine)[:_UNITS_PER_HOME]))
    found, room = [], _UNITS_MAX
    per_home.sort(key=lambda x: len(x[1]))                       # what a small account leaves goes to the others
    for left, (home, mine) in zip(range(len(per_home), 0, -1), per_home):
        take = mine[:room // left]
        if len(take) < len(mine):
            cut.add(home)
        found += take
        room -= len(take)
    units_left_out[:] = sorted(cut)
    return found


# ── Where sshd looks for keys besides ~/.ssh/authorized_keys ─────────────────
_SSHD_EVERY = 3600
_sshd_seen = {"at": None, "signature": None, "value": None}


def _sshd_signature():
    """Changes with the files of the sshd configuration; costs a few stats."""
    import glob
    out = []
    for path in sorted(["/etc/ssh/sshd_config"] + glob.glob("/etc/ssh/sshd_config.d/*")):
        try:
            st = os.stat(path)
        except OSError:
            continue
        out.append([path, st.st_mtime_ns, st.st_size])
    return out


def sshd_key_settings(cache=None):
    """{"files": [AuthorizedKeysFile patterns], "command": program or ""} as `sshd -T` says. sshd is asked again only
    when its configuration changed or after an hour; `cache` is a file that keeps the answer between processes (the
    root helper is a new one every cycle)."""
    signature, now = _sshd_signature(), time.time()
    seen = _sshd_seen
    if cache and seen["value"] is None:
        try:
            with open(cache) as f:
                seen.update(json.load(f))
        except (OSError, ValueError):
            pass
    if seen["value"] is not None and seen["signature"] == signature and 0 <= now - seen["at"] < _SSHD_EVERY:
        return seen["value"]
    value = None
    sshd = "/usr/sbin/sshd"
    if os.path.exists(sshd):
        try:
            p = subprocess.run([sshd, "-T"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                               errors="backslashreplace", timeout=10)
            if p.returncode == 0:
                said = dict(line.partition(" ")[::2] for line in p.stdout.splitlines())
                command = said.get("authorizedkeyscommand", "none").split()
                value = {"files": said.get("authorizedkeysfile", "").split(),
                         "command": command[0] if command and command[0] != "none" else ""}
        except (OSError, subprocess.SubprocessError):
            pass
    if value is None:                       # sshd cannot say now: what it said before still holds, asked again later
        value = seen["value"] or {"files": [], "command": ""}
    seen.update(at=now, signature=signature, value=value)
    if cache:
        try:
            with open(cache + ".tmp", "w") as f:
                json.dump(seen, f)
            os.replace(cache + ".tmp", cache)
        except OSError:
            pass
    return value


def _sshd_key_paths(settings):
    """The key files and the key command sshd uses that the default places do not cover."""
    import glob
    paths = [settings["command"]] if settings["command"].startswith("/") else []
    accounts = _accounts()
    for pattern in settings["files"]:
        if pattern in ("none", ".ssh/authorized_keys", ".ssh/authorized_keys2", "%h/.ssh/authorized_keys",
                       "%h/.ssh/authorized_keys2"):
            continue
        absolute = pattern if pattern.startswith(("/", "%h")) else "%h/" + pattern
        if "%h" not in absolute:            # a central place: also files of accounts of a directory service
            paths += glob.glob(re.sub(r"%[uU]", "*", glob.escape(absolute).replace("%%", "%")))[:500]
        for account, uid, home in accounts:
            paths.append(re.sub(r"%([%huU])", lambda m: {"%": "%", "h": home, "u": account, "U": uid}[m.group(1)],
                                absolute))
    return list(dict.fromkeys(paths))[:1000]              # a central place names an account twice


def _extra_persistence_paths(cache=None):
    return [p for p in _user_unit_files() + _sshd_key_paths(sshd_key_settings(cache)) if os.path.lexists(p)
            and not os.path.isdir(p) or os.path.islink(p)]


def _collect_persistence_files_cfg(cfg, cache=None):
    """Returns paths of files attackers modify for post-exploit persistence:
    SSH authorized_keys (root + users) and cron entries."""
    paths = ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/etc/crontab",
             # Who may schedule at all. Adding yourself to cron.allow is a
             # quieter way to get the scheduler than writing a job.
             "/etc/cron.allow", "/etc/cron.deny",
             "/etc/at.allow", "/etc/at.deny"] + _other_home_keys()
    # Where user keys are forbidden, their EXISTENCE is reported
    # (check_user_ssh_keys); tracking changes as well would report it twice.
    if not _forbid_user_keys_cfg(cfg):
        try:
            for home in os.listdir('/home'):
                paths += [f"/home/{home}/.ssh/{name}" for name in KEY_FILES]
        except Exception:
            pass
    else:
        # Allowed accounts are not reported as a finding, but their keys are
        # still WATCHED — an exception must not create a blind spot.
        for u in sorted(_ssh_keys_allow_cfg(cfg)):
            paths += [f"/home/{u}/.ssh/{name}" for name in KEY_FILES]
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
    return [p for p in paths if os.path.exists(p)] + _extra_persistence_paths(cache)


_HASH_MAX = 16 * 1024 * 1024


def _hash_file_path(path):
    """Hash of a file WITHOUT following symlinks - standalone, see FileChecks._hash_file for why. A pipe or device
    is named, not read; of an oversize file only the beginning is hashed, together with its size and mtime."""
    try:
        f = filediff.open_regular(path)
    except filediff.NotRegular as e:
        if stat.S_ISDIR(e.mode):
            return None
        kinds = ((stat.S_ISFIFO, 'fifo'), (stat.S_ISCHR, 'chardev'), (stat.S_ISBLK, 'blockdev'), (stat.S_ISSOCK, 'socket'))
        return 'special:' + next((n for test, n in kinds if test(e.mode)), 'other')
    except OSError as e:
        if getattr(e, 'errno', None) in (errno.ELOOP, errno.EMLINK):
            try:
                return 'symlink:' + hashlib.sha256(os.readlink(path).encode("utf-8", "surrogateescape")).hexdigest()
            except OSError:
                return 'symlink:?'
        return None
    try:
        with f:
            if any("/%s/" % rel in path for rel in USER_UNIT_DIRS):
                st = os.fstat(f.fileno())
                if st.st_size > _UNIT_BYTES:                    # the owner can set mtime back, not ctime
                    return 'oversize:%d:%d' % (st.st_size, st.st_ctime_ns)
            digest, left = hashlib.sha256(), _HASH_MAX
            while left > 0:
                chunk = f.read(min(left, 65536))
                if not chunk:
                    return digest.hexdigest()
                digest.update(chunk)
                left -= len(chunk)
            st = os.fstat(f.fileno())
            if st.st_size <= _HASH_MAX:
                return digest.hexdigest()
            return 'oversize:%d:%d:%s' % (st.st_size, st.st_mtime, digest.hexdigest())
    except OSError:
        return None


def _critical_hashes_cfg(cfg):
    """({path: hash} for everything the patterns match now, set of patterns). Paths that are not files (a
    directory, a socket) are skipped."""
    pats = _critical_patterns_cfg(cfg)
    cur = {}
    for pat in pats:
        for p in FileChecks._expand(pat):
            if os.path.isdir(p) and not os.path.islink(p):
                continue
            if _critical_ignored_cfg(p, cfg):
                continue
            cur[p] = _hash_file_path(p)
    return cur, set(pats)


# ── SUID/SGID inventory ──────────────────────────────────────────────────────
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
HOST_ROOT = "/proc/1/root"           # the root helper has a private /tmp, the host's one is reached through process 1
MOUNTINFO = ("/proc/1/mountinfo", "/proc/self/mountinfo")
LOCAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs"}
SUID_MOUNT_PAUSE = 200               # a turn over the others is followed by a pause this many times longer
SUID_ROOT_SEC = 120                  # time limit of `find` over the root file system
SUID_TEMP_SEC = 20                   # over the temporary directories
SUID_MOUNT_SEC = 45                  # and over another one: the agent's cycle waits for it
_SUID_BUDGET = 3 * 1024 * 1024       # of paths in one answer: any user can make any number of SUID files of their own


def under(path, tops):
    return any(path == t or path.startswith(t.rstrip("/") + "/") for t in tops)


def bounded_suid(found):
    """[(owner's uid, time of the last change, path)] cut to the budget -> (what stays, number left out). Files of root stay first, then those
    outside user directories, then the shortest."""
    if sum(len(json.dumps(x[2])) + 24 for x in found) <= _SUID_BUDGET:
        return found, 0
    kept, used = [], 0
    for x in sorted(found, key=lambda x: (x[0] != 0, under(x[2], ("/home",) + TEMP_DIRS), len(x[2]), x[2])):
        used += len(json.dumps(x[2])) + 24
        if used > _SUID_BUDGET:
            break
        kept.append(x)
    return kept, len(found) - len(kept)


_CAP_NAMES = (
    "chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service "
    "net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin "
    "sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap "
    "mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore").split()
_CAPS_MAX = 2000


def capabilities_text(raw):
    """"cap_net_raw=ep" of the value of security.capability; None for one that gives nothing here (not readable, or
    of the root of a user namespace, which anybody can make for their own files)."""
    try:
        magic = struct.unpack_from("<I", raw)[0]
        version = magic >> 24
        words = struct.unpack_from("<2I" if version == 1 else "<4I", raw, 4)
        if version == 3 and struct.unpack_from("<I", raw, 20)[0] != 0:
            return None
    except struct.error:
        return None
    permitted = words[0] | (words[2] << 32 if version != 1 else 0)
    inheritable = words[1] | (words[3] << 32 if version != 1 else 0)

    def names(mask):
        return ",".join("cap_" + (_CAP_NAMES[i] if i < len(_CAP_NAMES) else str(i)) for i in range(64) if mask >> i & 1)
    parts = []
    if permitted:
        parts.append("%s=%s" % (names(permitted), "ep" if magic & 1 else "p"))
    if inheritable:
        parts.append("%s=i" % names(inheritable))
    return " ".join(parts) or None


def _file_caps(path):
    try:
        return capabilities_text(os.getxattr(path, "security.capability", follow_symlinks=False))
    except (OSError, AttributeError):          # almost every file has none
        return None


def find_suid(roots, limit, modes=("4000", "2000")):
    """{"files": [[uid, time of the last change, path]], "complete": bool, "left_out": number} of the SUID/SGID files on the file systems of
    `roots`. The output is read as it comes and kept within a budget, so no number of files fills the memory."""
    # Capabilities are searched on the same walk: they work only on files somebody may execute, so find lists those
    # too and their attribute is read here, without a process of its own.
    tests = ["("] + [x for m in modes for x in ("-o", "-perm", "-" + m)] + ["-o", "-perm", "/111"]
    del tests[1]                                     # the first "-o"
    tests.append(")")
    wanted = sum({"4000": stat.S_ISUID, "2000": stat.S_ISGID}[m] for m in modes)
    proc = subprocess.Popen(low_priority(["find"] + list(roots) + ["-xdev", "-type", "f"] + tests
                                         + ["-printf", "%U %C@ %m %p\\0"]),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    late = []
    timer = threading.Timer(limit, lambda: (late.append(True), proc.kill()))
    timer.start()
    found, size, left_out, rest, caps = [], 0, 0, b"", {}
    try:
        for chunk in iter(lambda: proc.stdout.read(65536), b""):
            records = (rest + chunk).split(b"\0")
            rest = records.pop()
            for record in records:
                uid, changed, mode, raw = record.split(b" ", 3)
                path = raw.decode("utf-8", "backslashreplace")
                value = len(caps) < _CAPS_MAX and _file_caps(raw)
                if value:
                    caps[path] = value
                if not int(mode, 8) & wanted:
                    continue
                found.append((int(uid), int(float(changed)), path))
                size += len(path) + 24
            if size > 2 * _SUID_BUDGET:
                found, cut = bounded_suid(found)
                left_out += cut
                size = sum(len(x[2]) + 24 for x in found)
        code = proc.wait()
    finally:
        timer.cancel()
        proc.stdout.close()
        proc.kill()
        proc.wait()
    if code == 127 or code == 126:                   # nice/ionice could not start it
        raise OSError("find did not start")
    found, cut = bounded_suid(found)
    return {"files": [list(x) for x in found], "complete": not late, "left_out": left_out + cut, "caps": caps}


def local_mounts():
    """Mount points, besides "/" and the temporary directories, of local file systems where a SUID bit works (no
    `nosuid`), each file system once. Asks the kernel's table only, never the file system."""
    for name in MOUNTINFO:
        try:
            with open(name, errors="surrogateescape") as f:
                lines = f.readlines()
            break
        except OSError:
            continue
    else:
        return []
    table = {}
    for line in lines:
        left, _, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if len(a) < 6 or not b:
            continue
        point = a[4]
        for code, char in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
            point = point.replace(code, char)
        # the later line covers an earlier mount at the same point
        table[point] = (a[2], a[3], b[0], "nosuid" in a[5].split(","))
    seen, out = [table["/"][:2]] if "/" in table else [], []
    # the widest view of a file system first: a bind mount shows only a part of it
    for point, (dev, top, kind, nosuid) in sorted(table.items(), key=lambda x: (len(x[1][1]), x[0])):
        if point == "/" or kind not in LOCAL_FS or nosuid or under(point, TEMP_DIRS):
            continue
        # btrfs: every subvolume has the device of the whole, and `find -xdev` does not go from one into another
        if any(d == dev and (t == top if kind == "btrfs" else under(top, (t,))) for d, t in seen):
            continue
        seen.append((dev, top))
        out.append(point)
    return sorted(out)


def suid_temp():
    """SUID files in the temporary directories, also in closed directories there; None when they could not be reached."""
    if not os.path.isdir(HOST_ROOT + "/tmp"):
        return None
    out = find_suid([HOST_ROOT + d for d in TEMP_DIRS], SUID_TEMP_SEC, modes=("4000",))
    out["files"] = [[uid, at, p[len(HOST_ROOT):]] for uid, at, p in out["files"]]
    if out.get("caps"):
        out["caps"] = {p[len(HOST_ROOT):]: v for p, v in out["caps"].items()}
    return out


def suid_scan(mount):
    """The inventory of one file system; for "/" also "temp", see suid_temp. "temp" as the mount gives that alone."""
    if mount == "temp":
        return {"files": [], "complete": True, "left_out": 0, "temp": suid_temp()}
    if mount != "/":
        return find_suid([mount], SUID_MOUNT_SEC)
    out = find_suid(["/"], SUID_ROOT_SEC)
    if not out["complete"]:
        raise subprocess.TimeoutExpired("find", SUID_ROOT_SEC)
    out["files"] = [x for x in out["files"] if not under(x[2], TEMP_DIRS)]       # those have a check of their own
    out["temp"] = suid_temp()
    return out


class FileChecks:
    # Critical files whose unexpected change signals privilege-escalation abuse
    # (Dirty COW / Dirty Pipe exploits typically rewrite /etc/passwd or sudoers).
    CRITICAL_FILES = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]

    # Where an attacker with root widens his hold or blinds the machine: who may log in and how (SSH, PAM, sudo),
    # what gets loaded into every process, and the logging that would record him. A change made by the package
    # manager is not reported (filediff.managed_by); a NEW file in one of these directories is.
    CRITICAL_PATTERNS = CRITICAL_FILES + [
        "/etc/group", "/etc/gshadow", "/etc/sudoers.d/*",
        "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
        "/etc/pam.d/*", "/etc/security/*.conf", "/etc/login.defs", "/etc/nsswitch.conf",
        "/etc/profile", "/etc/profile.d/*.sh", "/etc/environment",
        "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/*.conf",
        "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
        # ... and what reaches the same without touching a unit: drop-ins, units that start others, boot and login hooks
        "/etc/systemd/system/*.d/*.conf", "/etc/systemd/system/*.path", "/etc/systemd/system/*.socket",
        "/etc/rc.local", "/etc/udev/rules.d/*.rules", "/etc/bash.bashrc", "/root/.bashrc", "/root/.profile",
        "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/*.conf",
        "/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf",
        "/etc/audit/auditd.conf", "/etc/audit/rules.d/*.rules",
        # what the package manager runs as root, and where it takes packages from
        "/etc/apt/apt.conf.d/*", "/etc/apt/sources.list", "/etc/apt/sources.list.d/*", "/etc/yum.repos.d/*.repo",
        # kernel modules and their commands, rights given by polkit, scripts run on network changes, logins and shells
        "/etc/modprobe.d/*.conf", "/etc/modules-load.d/*.conf", "/etc/polkit-1/rules.d/*.rules",
        "/etc/NetworkManager/dispatcher.d/*", "/etc/NetworkManager/dispatcher.d/*/*", "/etc/update-motd.d/*",
        "/etc/bashrc", "/etc/zshrc", "/etc/zshenv", "/etc/zprofile", "/etc/zsh/*",
        # units for every user, units installed by hand, and who may keep units running while logged out
        "/etc/systemd/user/*", "/etc/systemd/user/*/*", "/usr/local/lib/systemd/system/*",
        "/usr/local/lib/systemd/system/*/*", "/usr/local/lib/systemd/user/*", "/var/lib/systemd/linger/*",
        # where a name leads, what gets mounted, which shells may log in, who may connect
        "/etc/hosts", "/etc/fstab", "/etc/shells", "/etc/hosts.allow", "/etc/hosts.deny",
    ]

    # A configuration run can copy a repository file here and delete it about a minute later, every hour.
    PASSING_DIRS = ("/etc/apt/sources.list.d", "/etc/yum.repos.d")

    def _critical_items(self, changed, current):
        """(changes to report now, new repository files held back). A NEW file in a package repository directory is
        described when first seen (who and when would be lost later) and reported only if it is there at the next check
        too; one deleted in between is forgotten, unless another new file stands in its directory instead (a rename:
        that one is reported at once). Every other change is reported at once."""
        pending, held = getattr(self, 'critical_pending', {}), {}
        replaced = set()
        for path in set(pending) - set(changed):                   # gone, or no longer watched
            getattr(self, 'file_snapshots', {}).pop(path, None)
            replaced.add(os.path.dirname(path))
            logging.info("New repository file %r was gone before the next check", path)
        items, due = [], []
        for path in changed:
            first = pending.get(path)
            if first is None:
                due.append(path)
            elif filediff.managed_by(path):                        # a package took it over meanwhile
                self.file_snapshots[path] = filediff.snapshot(path)
            else:
                items.append(first["item"])
                if current.get(path) != first["hash"]:             # and what happened to it since
                    items += self._describe_changes([path], current)
        new = {p for p in due if p not in self.critical_file_hashes and current.get(p) is not None
               and os.path.dirname(p) in self.PASSING_DIRS and os.path.dirname(p) not in replaced}
        for item in (self._describe_changes(due, current) if due else []):
            if item["path"] in new:
                held[item["path"]] = {"hash": current[item["path"]], "item": item}
            else:
                items.append(item)
        self.critical_pending = held
        return items, set(held)

    def _critical_patterns(self):
        return _critical_patterns_cfg(self.config)

    def _critical_ignored(self, path):
        """Paths the administrator excluded (`critical_files_ignore`, glob patterns): a machine where something else
        keeps creating and removing a watched file (a package group installed and removed by a job) would report it
        every time."""
        return _critical_ignored_cfg(path, self.config)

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
                for p in current_hashes:                  # not a listing: this account cannot list polkit's rules
                    if p.count("/") == pat.count("/") and fnmatch.fnmatchcase(p, pat) or p == pat:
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

    def _fim_scan(self):
        """Without root: one round trip to the root helper for the whole discovery+hash pass (critical files,
        persistence files, who has a home-directory key) instead of one per path - home directories, /root,
        the cron/at spools and the crontabs directory are not readable/searchable by this account at all, no
        matter how many separate requests it made. Cached for the rest of the cycle (sentinel_agent.run_cycle
        clears _fim_scan_cache at its start) since check_suspicious_activity reads it twice."""
        if os.geteuid() == 0:
            return None
        cached = getattr(self, '_fim_scan_cache', None)
        if cached is None:
            from checks import privileged
            answer = privileged("fim_scan", timeout=55)
            cached = self._fim_scan_cache = False if answer is None else answer     # a failure is cached too
        if cached is False:
            from checks import HelperUnavailable
            raise HelperUnavailable("fim_scan")
        return cached

    def _critical_hashes(self):
        """({path: hash} for everything the patterns match now, set of patterns). Paths that are not files (a
        directory, a socket) are skipped."""
        scan = self._fim_scan()
        if scan is not None:
            return dict(scan.get("critical_hashes") or {}), set(scan.get("critical_patterns") or self._critical_patterns())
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
        return _hash_file_path(path)

    def _scan_suid_files(self):
        """SUID/SGID inventory of the root file system; what is in the temporary directories goes to self._suid_temp.

        Without root: `find` would silently skip every directory it cannot search (other users' homes, /root,
        service directories) - exactly where a planted SUID binary would be hidden - so this is delegated
        whole, not attempted locally first."""
        if os.geteuid() != 0:
            from checks import HelperUnavailable, privileged
            answer = privileged("suid_files", {"mount": "/"}, timeout=150)      # the helper's find may take 140 s
            if answer is None:
                raise HelperUnavailable("suid_files")
        else:
            answer = suid_scan("/")
        self._suid_temp = answer["temp"]
        temp = answer["temp"] or {}
        self._root_caps = (dict(temp.get("caps") or {}, **(answer.get("caps") or {})),
                           answer["complete"] and (not temp or temp["complete"]))
        files = {p for _uid, _at, p in answer["files"]}
        if answer["left_out"]:                       # a new item, so it does not go unnoticed
            files.add("(list truncated: too many SUID/SGID files under user directories)")
        return files

    def _look_in_temp(self):
        """The temporary directories alone, as root: takes a moment, so it does not wait for a quiet host."""
        from checks import privileged
        answer = privileged("suid_files", {"mount": "temp"}, timeout=SUID_TEMP_SEC + 10)
        if answer is not None:                       # otherwise what root saw before still holds
            self._suid_temp = answer["temp"]

    def _scan_suid_mount(self, mount):
        """[(path, time of its last change)] and whether the whole file system was searched."""
        if os.geteuid() != 0:
            from checks import privileged
            answer = privileged("suid_files", {"mount": mount}, timeout=SUID_MOUNT_SEC + 20)
        else:
            answer = suid_scan(mount)
        self._mount_caps = {}
        if answer is None:
            return [], False
        self._mount_caps = answer.get("caps") or {}
        return [(p, at) for _uid, at, p in answer["files"]], answer["complete"] and not answer["left_out"]

    def _suid_elsewhere(self):
        """The part of the baseline that lies on other file systems than the root one."""
        return {p for p in self.suid_baseline if under(p, getattr(self, 'suid_mounts', {}))}

    def _new_suid_on_mounts(self):
        """SUID/SGID files that are new on the other local file systems; moves the baseline. A file system seen for the
        first time only adds to the baseline. The one that waited longest comes first, a turn ends after a few seconds
        and the next one comes no sooner than after SUID_MOUNT_PAUSE times its length: however large the file systems
        are, this takes at most half a percent of the time."""
        started = time.monotonic()
        if started < getattr(self, '_suid_mounts_next', 0):
            return []
        known = self.__dict__.setdefault('suid_mounts', {})       # {mount: 0, or since when its baseline is only partial}
        turns = self.__dict__.setdefault('_suid_mount_turns', {})
        partial = self.__dict__.setdefault('_suid_partial', {})
        exclude = {str(x).rstrip("/") for x in (self.config.get('checks', {}).get('security', {}).get('suid_scan_exclude') or [])}
        mounts = [m for m in local_mounts() if m not in exclude]
        new = []
        for mount in sorted(mounts, key=lambda m: turns.get(m, 0)):
            if time.monotonic() - started > 5:
                break
            turns[mount] = time.monotonic()
            self._mount_caps = {}
            files, complete = self._scan_suid_mount(mount)
            self._new_caps(mount, self._mount_caps, complete)
            partial[mount] = 0 if complete else partial.get(mount, 0) + 1
            if mount in known:
                new += [p for p, at in files if p not in self.suid_baseline and at >= known[mount]]
            if complete:
                nearest = {p: max((m for m in known if under(p, (m,))), key=len) for p in self._suid_elsewhere()}
                self.suid_baseline -= {p for p, m in nearest.items() if m == mount}
                known[mount] = 0
            else:
                known.setdefault(mount, time.time())
            self.suid_baseline |= {p for p, _at in files}
        for m in set(partial) - set(mounts):
            del partial[m]
        self._suid_mounts_next = time.monotonic() + SUID_MOUNT_PAUSE * (time.monotonic() - started)
        return sorted(new)

    def _new_caps(self, scope, current, complete):
        """Files of one file system whose capabilities are new or different; moves the baseline (self.file_caps). The
        first look at a file system only records it; after one that was cut short only files changed since count."""
        baseline = self.__dict__.setdefault('file_caps', {})
        before = baseline.get(scope)
        new = []
        if before is not None:
            new = [p for p, value in current.items() if before["files"].get(p) != value
                   and (not before["since"] or self._changed_since(p, before["since"]))]
        since = 0 if complete else (before["since"] if before else time.time())
        files = current if complete or before is None else dict(before["files"], **current)
        baseline[scope] = {"since": since, "files": files}
        found = self.__dict__.setdefault('_new_cap_files', {})
        found.update((p, current[p]) for p in new)
        return new

    @staticmethod
    def _changed_since(path, since):
        try:
            return os.lstat(path).st_ctime >= since
        except OSError:
            return True

    def _newly_allowed_paths(self):
        """authorized_keys paths of accounts added to the exceptions since last
        time (right after agent start: all allowed ones — the previous state is unknown)."""
        now = {f"/home/{u}/.ssh/{name}" for u in self._ssh_keys_allow() for name in KEY_FILES}
        before = getattr(self, '_allow_paths_prev', None)
        self._allow_paths_prev = now
        return now if before is None else now - before

    def _describe_changes(self, changed, current=None):
        """Change details; changes made by the package manager are left
        out (baseline moves only). Content snapshots live in self.file_snapshots
        (persisted). `current` are the hashes of this scan: they, not a lookup this account may be refused, say
        whether a changed path exists."""
        snapshots = getattr(self, 'file_snapshots', None)
        if snapshots is None:
            snapshots = self.file_snapshots = {}
        items, sessions = [], sessionkeys.Sessions()
        for path in sorted(changed):
            exists = current is None or current.get(path) is not None
            new = filediff.snapshot(path) if exists else None
            unreadable = new is None and current is not None and exists
            old = snapshots.get(path)
            if not unreadable:
                snapshots[path] = new
            managed = filediff.managed_by(path) if new is not None else None
            if managed:
                continue
            mtime, who = filediff.who_and_when(path)
            logins, modules = filediff.around(filediff.epoch_of(mtime))
            who = sessionkeys.annotate(who, logins, sessions, filediff.epoch_of(mtime))
            record = {"path": path, "mtime": mtime, "logged_in": who}
            if logins:
                record["logins"] = logins
            if modules:
                record["ansible"] = modules
            if new is not None and filediff.has_ansible_marker(path):
                record["ansible_marker"] = True
            before, at = getattr(self, '_files_before', None), filediff.epoch_of(mtime)
            if before is not None:
                ago = int(time.monotonic() - before)
                # An older time (a directory prepared earlier and moved here) does not say when it got here.
                if not exists or at is not None and at > time.time() - ago - 120:
                    record["checked_before"] = ago                             # it changed within these seconds
            if unreadable or (old is None and path not in getattr(self, '_snapshots_known', set())):
                record["details"] = None          # first change after an agent upgrade — old content unknown
            else:
                record.update(filediff.diff(old, new, cron=filediff.is_crontab(path), path=path))
            items.append(record)
        return items

    def _fill_snapshots(self, paths, current=None):
        """Take a content snapshot for watched paths that have none yet (no report)."""
        snapshots = getattr(self, 'file_snapshots', None)
        if snapshots is None:
            snapshots = self.file_snapshots = {}
        known = getattr(self, '_snapshots_known', None)
        if known is None:
            known = self._snapshots_known = set(snapshots)
        for c in paths:
            old = snapshots.get(c)
            if old is None or {'keys': 'l', 'lines': 'h'}.get(old.get('k'), 'k') not in old:      # from an older agent
                snap = filediff.snapshot(c)
                if snap is None and current is not None and current.get(c) is not None:
                    known.discard(c)             # it is there but could not be read: try again next cycle
                    continue
                snapshots[c] = snap
            known.add(c)

    def _added_root_keys(self):
        """Fingerprints of keys added to root's authorized_keys since last time."""
        # New: resolved through checks.security at call time, so patching
        # checks.security.ROOT_KEYS stays effective.
        from checks import security as _security
        now = _key_fingerprints(_security.ROOT_KEYS) + _key_fingerprints(_security.ROOT_KEYS + "2")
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
        scan = self._fim_scan()
        if scan is not None:
            return list(scan.get("user_ssh_keys") or [])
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
        scan = self._fim_scan()
        if scan is not None:
            return list((scan.get("persistence_hashes") or {}).keys())
        paths = ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2", "/etc/crontab",
                 # Who may schedule at all. Adding yourself to cron.allow is a
                 # quieter way to get the scheduler than writing a job.
                 "/etc/cron.allow", "/etc/cron.deny",
                 "/etc/at.allow", "/etc/at.deny"] + _other_home_keys()
        # Where user keys are forbidden, their EXISTENCE is reported
        # (check_user_ssh_keys); tracking changes as well would report it twice.
        if not self._forbid_user_keys():
            try:
                for home in os.listdir('/home'):
                    paths += [f"/home/{home}/.ssh/{name}" for name in KEY_FILES]
            except Exception:
                pass
        else:
            # Allowed accounts are not reported as a finding, but their keys are
            # still WATCHED — an exception must not create a blind spot.
            for u in sorted(self._ssh_keys_allow()):
                paths += [f"/home/{u}/.ssh/{name}" for name in KEY_FILES]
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
        self._extra_paths = _extra_persistence_paths()
        return [p for p in paths if os.path.exists(p)] + self._extra_paths

    def _persistence_hashes(self):
        """{path: hash} for _collect_persistence_files()'s paths - one round trip when not root (see _fim_scan),
        instead of hashing each of them (some in directories this account cannot even list) one by one."""
        scan = self._fim_scan()
        if scan is not None:
            self._extra_paths = list(scan.get("persistence_extra") or [])
            self._units_left_out = list(scan.get("units_left_out") or [])
            return dict(scan.get("persistence_hashes") or {})
        hashes = {p: self._hash_file(p) for p in self._collect_persistence_files()}
        self._units_left_out = list(units_left_out)
        return hashes
