"""Where the agent keeps its state.

It used to share /var/lib/sentinel with the Sentinel server, whose unprivileged user owns that directory and could
rename or replace the agent's files. The agent now has /var/lib/sentinel-agent for itself and moves its files
there once. A configuration that still names a file in the old directory keeps working; any other directory is left
alone."""
import fnmatch
import json
import os
import shutil
import stat
import sys
import threading
import time

LEGACY = "/var/lib/sentinel"
NEW = "/var/lib/sentinel-agent"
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


def open_new(path):
    """A new file for writing (0600), as a descriptor; what was there under this name is removed first. Never writes
    through a link somebody planted, also where the administrator runs the agent as root in a directory of its user."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)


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
        if not _is_legacy(directory):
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
LOOKUP_SECONDS = 8                                    # a start must not wait for a dead resolver


def record_server_addresses(config_file=CONFIG):
    """Run as root before the start: the addresses of the Sentinel server given by name are written to root's own
    directory. The helper that carries out bans has no network, and must know them to refuse a ban of the server. A
    name that cannot be found now keeps the addresses from last time. Never raises."""
    try:
        import yaml
        import root_helper
        from checks import response
        with open(config_file) as f:
            api = (yaml.safe_load(f) or {}).get("sentinel_api")
        names = response.server_names(response.server_urls(api))
        if not names:
            return
        path = os.path.join(root_helper._own_dir(), response.SERVER_ADDRESSES)
        old, found = response.read_server_addresses(path), {}

        def look_up(name):
            addresses = response.resolve(name)
            if addresses:
                found[name] = sorted(addresses)
        threads = [threading.Thread(target=look_up, args=(n,), daemon=True) for n in names]
        for t in threads:
            t.start()
        end = time.monotonic() + LOOKUP_SECONDS
        for t in threads:
            t.join(max(0, end - time.monotonic()))
        known = {n: dict(found).get(n) or old.get(n) for n in names}
        with os.fdopen(open_new(path + ".tmp"), "w") as f:
            json.dump({n: a for n, a in known.items() if a}, f)
        os.replace(path + ".tmp", path)
    except Exception as e:                                        # noqa: BLE001 - never block the agent's own start
        print("[!] state_dir.record_server_addresses: %s: %s" % (type(e).__name__, e), flush=True)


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
    if not _is_legacy(directory):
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
    record_server_addresses()
    sys.stdout.flush()
    os._exit(0)                                       # a name lookup that still hangs must not hold the start
