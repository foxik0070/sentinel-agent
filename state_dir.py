"""Where the agent keeps its state.

It used to share /var/lib/sentinel with the Sentinel server, whose unprivileged user owns that directory and could
rename or replace the agent's files. The agent (root) now has /var/lib/sentinel-agent for itself and moves its files
there once. A configuration that still names a file in the old directory keeps working; any other directory is left
alone."""
import fnmatch
import os
import shutil
import stat

LEGACY = "/var/lib/sentinel"
NEW = "/var/lib/sentinel-agent"
# Aegis up to 2026.12.005 reads the agent's token from the old place and has no way around that file's permission
# bits; 2026.12.006+ has its own CAP_DAC_READ_SEARCH and reads the token wherever it ends up.
AEGIS = "/opt/sentinel-aegis"


def _aegis_blocks_migration():
    if not os.path.isdir(AEGIS):
        return False
    try:
        with open(os.path.join(AEGIS, "VERSION")) as f:
            version = f.read().strip()
    except OSError:
        return True                                    # no VERSION file: an Aegis old enough not to have one
    parts = version.split(".")
    return len(parts) != 3 or not parts[2].isdigit() or int(parts[2]) < 6


# the agent's own files; everything else in the old directory belongs to the server
# a downgrade would look in the old directory again and not find its token there
OURS = ("agent_*", "state.json", "state.json.tmp", "*.cursor", ".#*cursor*", "auth_bans.json", "decoy.json",
        "reactions.log*", "unlock-*.sh")


def _is_legacy(directory):
    return os.path.normpath(directory or LEGACY) == os.path.normpath(LEGACY)


def resolve(directory):
    """The directory to use for a configured one; changes nothing."""
    if _is_legacy(directory) and os.path.isdir(NEW):
        return NEW
    return directory or LEGACY


def prepare(directory, user="sentinel-agent"):
    """Run as root before the agent starts as `user` (ExecStartPre): the directory is made, filled and handed over.
    Links are never followed; only the entries themselves change owner.

    Never raises: this runs on every single service start, and ownership here being unclear (anything but root or
    this user already) must be investigated by a person, not turn into a crash-restart loop that takes the whole
    agent down. It is logged and the directory is left exactly as found instead."""
    import pwd
    try:
        u = pwd.getpwnam(user)
        moved = migrate(directory)
        if not _is_legacy(directory) or _aegis_blocks_migration():
            return moved
        st = os.lstat(NEW)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, u.pw_uid):
            print("[!] %s is owned by uid %s, neither root nor %s (uid %s): left untouched, please check by hand"
                  % (NEW, st.st_uid, user, u.pw_uid), flush=True)
            return moved
        for name in os.listdir(NEW):
            path = os.path.join(NEW, name)
            s = os.lstat(path)
            if stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1:
                os.chown(path, u.pw_uid, u.pw_gid, follow_symlinks=False)
        os.chown(NEW, u.pw_uid, u.pw_gid, follow_symlinks=False)
        return moved
    except Exception as e:                                        # noqa: BLE001 - never block the agent's own start
        print("[!] state_dir.prepare: %s: %s" % (type(e).__name__, e), flush=True)
        return []


CONFIG = "/etc/sentinel/agent_config.yaml"


def ensure_config_readable(config_file=CONFIG, group="sentinel-agent"):
    """Run as root before the start: whatever provisions the configuration may hand it back to root:root, and the
    agent would then fail on every start. Only a plain root-owned file is touched: its group is set and may read it,
    never write it. Returns True when something was changed; never raises."""
    import grp
    try:
        gid = grp.getgrnam(group).gr_gid
        st = os.lstat(config_file)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1:
            return False
        mode = stat.S_IMODE(st.st_mode)
        wanted = (mode | stat.S_IRGRP) & ~(stat.S_IWGRP | stat.S_IRWXO)
        if st.st_gid == gid and mode == wanted:
            return False
        os.chown(config_file, -1, gid, follow_symlinks=False)
        os.chmod(config_file, wanted)
        print("[!] %s was not readable by the group %s as packaged; corrected" % (config_file, group), flush=True)
        return True
    except Exception as e:                                        # noqa: BLE001 - never block the agent's own start
        print("[!] state_dir.ensure_config_readable: %s: %s" % (type(e).__name__, e), flush=True)
        return False


def configured_directory(config_file=CONFIG):
    try:
        import yaml
        with open(config_file) as f:
            core = (yaml.safe_load(f) or {}).get("agent_core") or {}
    except Exception:                                   # noqa: BLE001 - the agent itself reports a broken config
        core = {}
    return os.path.dirname(core.get("state_file") or os.path.join(LEGACY, "state.json"))


def migrate(directory):
    """Creates the new directory and moves the agent's files; returns the names moved. Only for the old default.

    Only regular files owned by the user the agent runs as are taken (never a link), so whoever else may write into the
    old directory cannot plant a file that the agent would then trust."""
    if not _is_legacy(directory) or _aegis_blocks_migration():
        return []
    try:
        os.makedirs(NEW, mode=0o700, exist_ok=True)
        st = os.lstat(NEW)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            return []
        names = os.listdir(LEGACY) if os.path.isdir(LEGACY) else []
    except OSError:
        return []
    moved = []
    for name in sorted(names):
        if not any(fnmatch.fnmatch(name, p) for p in OURS):
            continue
        source, target = os.path.join(LEGACY, name), os.path.join(NEW, name)
        try:
            s = os.lstat(source)
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or os.path.lexists(target):
                continue
            shutil.move(source, target)
            # Checked again, right after the move: the owner of LEGACY (the server's own user) could have swapped
            # `source` for a symlink between the lstat above and the move - whatever that put at `target` is
            # exactly what got moved, caught here before the agent (started only after this whole function returns)
            # ever opens it.
            t = os.lstat(target)
            if not stat.S_ISREG(t.st_mode) or t.st_uid != os.geteuid():
                os.unlink(target)
                print(f"[!] state file {target} was not a plain file after the move, removed", flush=True)
                continue
            moved.append(name)
        except OSError as e:
            print(f"[!] state file {source} not moved: {e}", flush=True)
    return moved


if __name__ == "__main__":
    ensure_config_readable()
    for name in prepare(configured_directory()):
        print("[*] state file moved to %s: %s" % (NEW, name), flush=True)
