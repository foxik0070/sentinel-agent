"""For an agent that does not run as root: the few things that only root can do are asked from the root helper.

Installed once at start. Commands on a fixed list (the helper checks them again) and links in /proc of other users'
processes go to the helper; everything else runs as before. Checks do not need to know about any of it."""
import os
import re
import subprocess

import root_helper
from checks import procfs

_run, _readlink, _listdir = subprocess.run, os.readlink, os.listdir
_PROC = re.compile(r"/proc/(\d+)/(exe|cwd|fd)(?:/(\d+))?$")


def _processes():
    return procfs.table()


def _hidden(error):
    """A link of another user's process: refused, or (hidepid=) not there at all."""
    return isinstance(error, PermissionError) or (isinstance(error, FileNotFoundError) and procfs.restricted())


def run(*args, **kwargs):
    argv = args[0] if args else kwargs.get("args")
    if isinstance(argv, (list, tuple)) and root_helper.command_allowed(list(argv)) \
            and (argv[0] != "ps" or procfs.restricted()):      # ps sees everything unless /proc is restricted
        answer = root_helper.ask("command", timeout=90, args={"argv": [str(a) for a in argv]})
        if answer is not None:
            out = answer["out"]
            if not (kwargs.get("universal_newlines") or kwargs.get("text") or kwargs.get("encoding")):
                out = out.encode()
            if kwargs.get("check") and answer["rc"]:
                raise subprocess.CalledProcessError(answer["rc"], argv, out)
            done = subprocess.CompletedProcess(argv, answer["rc"], out if kwargs.get("stdout") or kwargs.get("capture_output") else None,
                                               "" if kwargs.get("stderr") == subprocess.PIPE else None)
            done.cut = bool(answer.get("cut"))     # the output is only its beginning
            return done
    return _run(*args, **kwargs)


def readlink(path, *args, **kwargs):
    try:
        return _readlink(path, *args, **kwargs)
    except (PermissionError, FileNotFoundError) as e:
        m = _PROC.match(str(path))
        p = _processes().get(m.group(1)) if m and _hidden(e) else None
        if p is None:
            raise
        value = p["fd"].get(m.group(3)) if m.group(2) == "fd" else p.get(m.group(2))
        if value is None:
            raise
        return value


def listdir(path="."):
    try:
        return _listdir(path)
    except (PermissionError, FileNotFoundError) as e:
        m = _PROC.match(str(path))
        p = _processes().get(m.group(1)) if m and m.group(2) == "fd" and not m.group(3) and _hidden(e) else None
        if p is None:
            raise
        return list(p["fd"])


def who_and_from(pid):
    """(loginuid name, ssh source address) of a process, read directly when possible, else asked of the root
    helper (same cache as `run`/`readlink` above). For Overwatch's own "AI agent under root" check as much as the
    agent's."""
    import pwd
    try:
        with open("/proc/%s/loginuid" % pid) as f:
            uid = int(f.read().strip())
        who = pwd.getpwuid(uid).pw_name if 0 <= uid < 4294967295 else ""
    except (OSError, ValueError, KeyError):
        who = None
    src = None
    try:
        with open("/proc/%s/environ" % pid, "rb") as f:
            for chunk in f.read(root_helper._ENVIRON_MAX).split(b"\0"):
                if chunk.startswith(b"SSH_CONNECTION="):
                    src = chunk.split(b"=", 1)[1].decode("utf-8", "replace").split(" ")[0]
                    break
        src = src or ""
    except OSError:
        pass
    if who is not None and src is not None:
        return who, src
    p = _processes().get(str(pid)) or {}
    if who is None:
        uid = p.get("loginuid")
        try:
            who = pwd.getpwuid(uid).pw_name if uid is not None else ""
        except KeyError:
            who = ""
    if src is None:
        src = p.get("ssh_src") or ""
    return who, src


def install():
    subprocess.run, os.readlink, os.listdir = run, readlink, listdir
