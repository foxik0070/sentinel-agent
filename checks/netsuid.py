"""SUID/SGID files on network file systems mounted without nosuid. Report only: nothing is changed or locked.

The file systems are huge and shared, so there is never a whole walk in one go. Every `interval_minutes` one slice with
a time and an entry budget is scanned, and a cursor (the directories still waiting) carries the pass on.

A stat() on a hung network mount blocks and may not even be killable, so every access to such a mount happens in a
separate worker process (walk()). The parent only reads /proc and its own state file, waits for the worker with a
time limit and never for its end. While an old worker is still stuck, no new one is started.

Users of a share shape what is found there (depth, names, numbers of files), so everything is bounded in bytes too: the
helper runs under MemoryMax, and nothing one directory holds may stop the scan. What a limit leaves out is counted.

The scan runs in the root helper (operation `netsuid`, no arguments; settings from the root owned configuration): root
sees the closed home directories where the server does not squash it (no_root_squash, GPFS). Where root is squashed it
sees what "nobody" sees, and what it may not read is counted.
"""
import errno
import hashlib
import json
import os
import select
import stat
import subprocess
import sys
import threading
import time

from checks import HelperUnavailable, defer_heavy, helper_health, low_priority, privileged, register_check

STATE_DIR = "/var/lib/sentinel-agent-netsuid"       # StateDirectory= of the root helper unit
MOUNTS_FILES = ("/proc/1/mounts", "/proc/self/mounts")
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "gpfs", "lustre", "dpc", "beegfs", "ceph", "fuse.ceph", "fuse.glusterfs",
              "glusterfs", "fuse.sshfs", "afs", "panfs", "wekafs", "orangefs", "pvfs2"}
SKIP_NAMES = (".snapshot", ".snapshots")            # snapshots repeat the whole tree many times over
STALL = 15.0                                        # seconds without a word from the worker: the mount hangs
ABSENT_KEEP = 7 * 86400                             # an unmounted (automount) root keeps its cursor this long
MAX_HITS = 500
MAX_SUBDIRS = 10000                                 # taken from one directory
MAX_DIR_ENTRIES = 200000
MAX_DIR_HITS = 100                                  # of root and of others each, from one directory
MAX_PARTIAL = 3                                     # partly covered directories named per file system
MAX_PATH = 2048                                     # bytes; deeper directories are not entered
MAX_SUBDIR_BYTES = 1 << 20                          # of subdirectory paths taken from one directory
MAX_ANSWER = 8 << 20                                # a longer line from the worker counts as its death
MAX_PENDING_BYTES = 4 << 20                         # of waiting paths, all file systems together
MAX_REPORT_BYTES = 1 << 20                          # of file paths in one summary
ATTEMPTS = 3                                        # failures in a row before an item is left out
CHECK_PAUSE = 86400                                 # a finding that cannot be checked is left alone this long
_COUNTERS = ("dirs", "entries", "denied", "unanswered", "dropped", "other_fs", "died", "unlisted")


def settings(cfg):
    c = ((cfg or {}).get("checks") or {}).get("network_suid") or {}

    def number(key, default, low, high):
        try:
            return max(low, min(high, int(c.get(key, default))))
        except (TypeError, ValueError, OverflowError):
            return default

    def names(key):
        value = c.get(key)
        return [str(x) for x in value] if isinstance(value, list) else []

    return {"enabled": c.get("enabled") is True,
            "paths": [p.rstrip("/") or "/" for p in names("paths") if p.startswith("/")],
            "exclude": [p.rstrip("/") for p in names("exclude") if p.startswith("/")],
            "fs_types": NETWORK_FS | set(names("fs_types")),
            "interval": number("interval_minutes", 60, 1, 10080) * 60,
            "seconds": number("time_budget_sec", 30, 1, 90),
            "entries": number("max_entries", 50000, 100, 5000000),
            "rate": number("entries_per_second", 2000, 0, 1000000),
            "pending": number("max_pending_dirs", 20000, 100, 200000)}


# ── the worker: the only code that touches the mounts ────────────────────────
def _hit(path, st):
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_mode & stat.S_ISUID or (st.st_mode & stat.S_ISGID and st.st_mode & stat.S_IXGRP):
        return [path, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)]
    return None


def _say(data):
    sys.stdout.write(json.dumps(data) + "\n")
    sys.stdout.flush()


def _open_dir(top, path):
    """Descriptor of the directory `path` under `top`, no link followed anywhere below `top`: a user swapping a parent
    directory for a link must not make another place look like theirs (or theirs like another)."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(top, flags)
    try:
        for name in path[len(top):].split("/"):
            if name in ("", "."):
                continue
            if name == "..":
                raise OSError(errno.ENOENT, "not below the top")
            deeper = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = deeper
    except OSError:
        os.close(fd)
        raise
    return fd


def _is_snapshot(st):
    """A snapshot directory is made by the file server: root owns it and others cannot write into it. A directory of
    that name which a user made is scanned like any other."""
    return st.st_uid == 0 and not st.st_mode & 0o022


def _list(top, path, dev, rate, seconds):
    """One directory: its subdirectories and its SUID/SGID files. Nothing is followed out of the file system. Time,
    entries and the size of the answer are limited, whatever the directory holds."""
    out = {"done": True, "entries": 0, "subdirs": [], "hits": [], "dropped": 0, "unlisted": 0}
    try:
        fd = _open_dir(top, path)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):    # those: gone or no longer a directory
            out["denied"] = 1                       # anything else (no right, server unreachable ...) is a gap
        return out
    root_hits, other_hits, size = [], [], 0
    try:
        if os.fstat(fd).st_dev != dev:
            out["other_fs"] = 1
            return out
        started = time.monotonic()

        def pace():
            while rate:                             # never past the directory's time, never silent for long
                wait = min(out["entries"] / float(rate), seconds) - (time.monotonic() - started)
                if wait <= 0:
                    break
                time.sleep(min(wait, STALL / 3))
                if wait > STALL / 3:
                    _say({"entries": out["entries"]})

        for entry in os.scandir("/proc/self/fd/%d" % fd):
            if out["entries"] >= MAX_DIR_ENTRIES or time.monotonic() - started >= seconds:
                out["dropped"] += 1                 # the rest of this directory is not looked at
                out["partial"] = True
                break
            out["entries"] += 1
            if out["entries"] % 200 == 0:
                _say({"entries": out["entries"]})
                pace()
            child = os.path.join(path, entry.name)
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in SKIP_NAMES and _is_snapshot(entry.stat(follow_symlinks=False)):
                        continue
                    cost = len(json.dumps(child))
                    if len(os.fsencode(child)) <= MAX_PATH and len(out["subdirs"]) < MAX_SUBDIRS \
                            and size + cost <= MAX_SUBDIR_BYTES:
                        out["subdirs"].append(child)
                        size += cost
                    else:
                        out["dropped"] += 1
                        out["partial"] = True
                elif entry.is_file(follow_symlinks=False):
                    found = _hit(child, entry.stat(follow_symlinks=False))
                    if found:
                        kept = root_hits if found[1] == 0 else other_hits
                        if len(kept) < MAX_DIR_HITS:
                            kept.append(found)
                        else:
                            out["unlisted"] += 1
            except OSError:
                out["denied"] = 1
        pace()
    except OSError:
        out["denied"] = 1
    finally:
        os.close(fd)
        out["hits"] = root_hits + other_hits
    return out


def _check(top, path, dev):
    """A known finding again, looked at through its opened parent."""
    try:
        fd = _open_dir(top, os.path.dirname(path))
        try:
            if os.fstat(fd).st_dev != dev:
                return {"done": True, "hit": None}
            st = os.stat(os.path.basename(path), dir_fd=fd, follow_symlinks=False)
        finally:
            os.close(fd)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return {"done": True, "hit": None}
        return {"done": True, "unknown": True}
    return {"done": True, "hit": _hit(path, st)}


def _answer(ask):
    if "dir" in ask:
        return _list(ask["top"], ask["dir"], ask["dev"], ask["rate"], ask["seconds"])
    if "root" in ask:
        try:
            real = os.path.realpath(ask["root"])
            return {"done": True, "real": real, "dev": os.stat(real).st_dev}
        except OSError:
            return {"done": True, "real": None}
    return _check(ask["top"], ask["check"], ask["dev"])


def walk():
    """Worker process: one request per line on stdin, answers on stdout."""
    for line in iter(sys.stdin.readline, ""):
        _say(_answer(json.loads(line)))


class Stalled(Exception):
    """No answer from the worker: `hung` when it was silent too long, `died` when it ended or talked nonsense, else
    the slice ran out of time."""
    def __init__(self, hung, died=False):
        Exception.__init__(self)
        self.hung, self.died = hung, died


class Worker:
    def __init__(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = "import sys; sys.path.insert(0, sys.argv[1]); from checks.netsuid import walk; walk()"
        self.proc = subprocess.Popen(low_priority([sys.executable, "-E", "-B", "-c", code, root]), cwd="/",
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.buffer = b""

    def ask(self, request, deadline):
        try:
            self.proc.stdin.write((json.dumps(request) + "\n").encode())
            self.proc.stdin.flush()
        except (OSError, ValueError):                # ValueError: already stopped
            raise Stalled(False, True)
        fd = self.proc.stdout.fileno()
        heard = time.monotonic()
        while True:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                try:
                    answer = json.loads(line.decode())
                except (ValueError, MemoryError):
                    raise Stalled(False, True)
                if answer.get("done"):
                    return answer
            now = time.monotonic()
            if now >= deadline or now - heard >= STALL:
                raise Stalled(now - heard >= STALL)
            if select.select([fd], [], [], max(0.0, min(deadline - now, STALL - (now - heard))))[0]:
                chunk = os.read(fd, 65536)
                if not chunk or len(self.buffer) + len(chunk) > MAX_ANSWER:
                    raise Stalled(False, True)
                self.buffer += chunk
                heard = time.monotonic()

    def stop(self):
        """Kills it and gives it a moment to go; never waits for one stuck in the kernel. True = it is gone."""
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        self.proc.kill()
        end = time.monotonic() + 1.0
        while self.proc.poll() is None and time.monotonic() < end:
            time.sleep(0.02)
        self.proc.stdout.close()
        return self.proc.poll() is not None


class Lost(Exception):
    """The worker hung or died on one request; a new one is ready, the rest goes on."""
    def __init__(self, died):
        Exception.__init__(self)
        self.died = died


class Crew:
    """The worker of a slice. A killed one is replaced, one stuck in the kernel ends the slice."""
    def __init__(self, state, directory):
        self.state, self.directory = state, directory
        self.start()

    def start(self):
        self.worker = Worker()
        self.state["worker"] = [self.worker.proc.pid, _process_start(self.worker.proc.pid)]
        _save(self.directory, self.state)            # a helper killed midway still knows about its worker

    def ask(self, request, deadline):
        try:
            return self.worker.ask(request, deadline)
        except Stalled as e:
            if not (e.hung or e.died) or not self.worker.stop():
                raise
            self.start()
            raise Lost(e.died)


def _process_start(pid):
    """Start time of a process (to tell it from a later one with the same number), None when it is gone or a zombie."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            fields = f.read().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return None
    return None if fields[0] == "Z" else fields[19]


# ── mounts ───────────────────────────────────────────────────────────────────
def mounts():
    """{mount point: (type, nosuid)}; the last mount over a point is the one that counts."""
    for name in MOUNTS_FILES:
        try:
            with open(name, errors="surrogateescape") as f:
                lines = f.readlines()
            break
        except OSError:
            continue
    else:
        raise OSError("the mount table cannot be read")
    out = {}
    for line in lines:
        p = line.split()
        if len(p) < 4:
            continue
        point = p[1].replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
        out[point] = (p[2], "nosuid" in p[3].split(","))
    return out


def _under(path, top):
    return path == top or path.startswith(top.rstrip("/") + "/")


def _holding(path, table):
    points = [p for p in table if _under(path, p)]
    return max(points, key=len) if points else None


# ── one slice ────────────────────────────────────────────────────────────────
# Everything that can hang, die or run out of time is a work item: probing a mount, checking a known finding again,
# listing a directory. One rule for all of them: an item is marked as attempted BEFORE it is executed (and noted on
# disk, should the whole helper be killed), so whatever happens it is not the next choice, and after ATTEMPTS failures
# in a row it is left out and said. Mounts take turns, the one that waited longest first; so no mount and no item can
# keep the others from being scanned.
def _new_root():
    return dict({k: 0 for k in _COUNTERS}, pending=[], passes=0, last=None, failed={}, tried=0, fails=0,
                why="died", top=None, type="", last_kind="", absent_since=None)


def _write(path, data):
    with open(path + ".new", "w") as f:
        json.dump(data, f)
    os.replace(path + ".new", path)


def _read(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _load(directory):
    state = _read(os.path.join(directory, "cursor.json"))
    if not isinstance(state, dict) or not isinstance(state.get("roots"), dict):
        state = {"roots": {}, "hits": {}, "last_slice": 0, "worker": None, "notes": [], "seq": 0}
    attempt = _read(os.path.join(directory, "attempt.json"))
    if attempt:                                     # the last slice was cut off in the middle of this item
        _mark(state, attempt)
    return state


def _save(directory, state):
    _write(os.path.join(directory, "cursor.json"), state)


def _forget_attempt(directory):
    try:
        os.unlink(os.path.join(directory, "attempt.json"))
    except FileNotFoundError:
        pass


def _mark(state, item):
    """Counts an attempt and puts the item behind all others."""
    root = state["roots"].get(item["root"])
    if root is None:
        return
    root["tried"] = state["seq"] = max(state.get("seq", 0), item["seq"])
    if item["kind"] == "probe":
        root["fails"], root["why"] = root["fails"] + 1, "died"
    elif item["kind"] == "check":
        hit = state["hits"].get(item["path"])
        if hit:
            hit["tried"], hit["fails"] = item["seq"], hit.get("fails", 0) + 1
    else:
        pending = root["pending"]                        # taken from its end
        if pending and pending[-1] == item["path"]:      # the usual case, without searching a long list
            pending.insert(0, pending.pop())
        elif item["path"] in pending:
            pending.remove(item["path"])
            pending.insert(0, item["path"])
        root["failed"][item["path"]] = [root["failed"].get(item["path"], [0])[0] + 1, "died"]


def _partly(root, directory):
    names = root.setdefault("partial", [])
    if len(names) < MAX_PARTIAL and directory not in names:
        names.append(directory)


def _finish_pass(root, now):
    root["passes"] += 1
    root["last"] = dict({k: root[k] for k in _COUNTERS}, ended=int(now), partial=root.get("partial", []))
    root["partial"], root["failed"] = [], {}
    for k in _COUNTERS:
        root[k] = 0


def _keep_hit(hits, path, hit):
    """Stores a finding. When the list is full, a file of root pushes out one of somebody else. False = no room."""
    if path in hits:
        hits[path].update(hit)                       # what is known about checking it stays
        return True
    if len(hits) >= MAX_HITS:
        other = next((p for p, h in hits.items() if h["uid"] != 0), None) if hit["uid"] == 0 else None
        if other is None:
            return False
        del hits[other]
        hits[path] = hit
        return None                                  # listed, but another one no longer is
    hits[path] = hit
    return True


def _size(path):
    return len(json.dumps(path))


def _trim_pending(state):
    """The waiting paths stay within their bytes, each file system with an equal share."""
    share = MAX_PENDING_BYTES // max(1, len(state["roots"]))
    for root in state["roots"].values():
        used = sum(_size(p) for p in root["pending"])
        while used > share and len(root["pending"]) > 1:
            used -= _size(root["pending"].pop(0))
            root["dropped"] += 1
    return share


def _wanted(conf, table, notes):
    """{mount point or configured path: type}: only network file systems without nosuid. Reads the table only."""
    paths = conf["paths"] or [p for p, (kind, nosuid) in table.items() if kind in conf["fs_types"] and not nosuid]
    out = {}
    for path in paths:
        kind, nosuid = table.get(_holding(path, table), ("", False))
        if kind not in conf["fs_types"] or nosuid:
            notes.append("%s is not scanned: not a network file system without nosuid" % path)
        elif not any(_under(path, x) for x in conf["exclude"]):
            out[path] = kind
    return out


class _Slice:
    def __init__(self, conf, state, directory, table, wanted, now):
        self.conf, self.state, self.directory, self.table, self.wanted = conf, state, directory, table, wanted
        self.now = now
        self.roots, self.hits = state["roots"], state["hits"]
        self.budget = conf["entries"]
        self.share = _trim_pending(state)
        self.need = max(0.3, conf["seconds"] / 3.0)  # the most one directory may take
        self.dev, self.checked, self.walked, self.done = {}, set(), set(), set()
        self.used = {}                              # bytes of the waiting paths, per mount, kept as a running total
        self.saved_at, self.save_cost = time.monotonic(), 0.0

    def checkpoint(self):
        """Keeps what is done, so a kill later in the slice does not lose it. At most 5 % of the time goes on this."""
        started = time.monotonic()
        if started - self.saved_at >= 20 * self.save_cost:
            _save(self.directory, self.state)
            _forget_attempt(self.directory)
            self.saved_at = time.monotonic()
            self.save_cost = self.saved_at - started

    def run(self, crew, deadline):
        first = True
        while self.budget > 0:
            waiting = [k for k in self.wanted if k not in self.done]
            left = deadline - time.monotonic()
            # a turn is started only with the time for a whole item, so a failure is the item's own
            if not waiting or left <= 0 or (left < self.need and not first):
                break
            first = False
            key = min(waiting, key=lambda k: (self.roots[k]["tried"], k))
            self.state["seq"] = self.roots[key]["tried"] = self.state.get("seq", 0) + 1
            try:
                self.turn(crew, key, deadline)
            except Lost:
                self.done.add(key)                   # the rest of this mount waits for the next slice
            self.checkpoint()

    def ask(self, crew, request, deadline, kind, key, path, failed):
        """Executes one item. It is on disk as attempted before; `failed(why)` notes what happened to it."""
        _write(os.path.join(self.directory, "attempt.json"),
               {"kind": kind, "root": key, "path": path, "seq": self.state["seq"]})
        self.state["at"] = path
        try:
            return crew.ask(request, deadline)
        except (Lost, Stalled) as e:
            why = "died" if e.died else "hung" if isinstance(e, Lost) or e.hung else "time"
            failed(why)
            if why != "time":
                self.state["notes"].append("%s did not answer" % path if why == "hung"
                                           else "the scan process died in %s" % path)
            raise

    def turn(self, crew, key, deadline):
        root = self.roots[key]
        if key not in self.dev:
            self.probe(crew, key, root, deadline)
            if key not in self.dev:
                return
        due = [p for p, h in self.hits.items()
               if h["root"] == key and p not in self.checked and h.get("later", 0) <= self.now]
        walk = key not in self.walked and root["pending"]
        if due and (root["last_kind"] != "check" or not walk):      # findings and directories in turns
            root["last_kind"] = "check"
            self.check(crew, key, min(due, key=lambda p: (self.hits[p].get("tried", 0), p)), deadline)
        elif walk:
            root["last_kind"] = "dir"
            self.list(crew, key, root, deadline)
        else:
            self.done.add(key)

    def probe(self, crew, key, root, deadline):
        _mark(self.state, {"kind": "probe", "root": key, "seq": self.state["seq"]})
        answer = self.ask(crew, {"root": key}, deadline, "probe", key, key,
                          lambda why: root.update(why=why))
        root["fails"] = 0
        real = answer.get("real")
        kind, nosuid = self.table.get(_holding(real, self.table), ("", False)) if real else ("", False)
        if real and root["top"] and real != root["top"]:
            self.retarget(key, root)
        if real is None or kind not in self.conf["fs_types"] or nosuid:
            self.state["notes"].append("%s cannot be opened" % key if real is None else
                                       "%s is not scanned: not a network file system without nosuid" % key)
            self.done.add(key)
            return
        root.update(top=real, type=kind)
        if not root["pending"]:
            root["pending"] = [real]
        self.dev[key] = answer["dev"]

    def retarget(self, key, root):
        """A configured link now points elsewhere: what was found and covered belongs to the old place."""
        for path in [p for p, h in self.hits.items() if h["root"] == key]:
            del self.hits[path]
        root.update({k: 0 for k in _COUNTERS}, top=None, pending=[], failed={}, passes=0, last=None, partial=[])

    def check(self, crew, key, path, deadline):
        hit = self.hits[path]
        self.checked.add(path)
        if hit.get("fails", 0) >= ATTEMPTS:
            hit.update(fails=0, later=self.now + CHECK_PAUSE)
            self.state["notes"].append("%s could not be checked again" % path)
            return
        _mark(self.state, {"kind": "check", "root": key, "path": path, "seq": self.state["seq"]})
        answer = self.ask(crew, {"check": path, "top": self.roots[key]["top"], "dev": self.dev[key]}, deadline,
                          "check", key, path, lambda why: None)
        hit["fails"] = 0
        if answer.get("unknown"):
            return
        if answer.get("hit") is None:
            del self.hits[path]
        else:
            _, uid, gid, mode = answer["hit"]
            hit.update(uid=uid, gid=gid, mode=mode)

    def list(self, crew, key, root, deadline):
        directory, top = root["pending"][-1], root["top"]
        attempts, why = root["failed"].get(directory, (0, ""))
        if attempts >= ATTEMPTS:
            self.skip(key, root, directory, why)
            return
        _mark(self.state, {"kind": "dir", "root": key, "path": directory, "seq": self.state["seq"]})
        answer = self.ask(crew, {"dir": directory, "top": top, "dev": self.dev[key], "rate": self.conf["rate"],
                                 "seconds": self.need}, deadline, "dir", key, directory,
                          lambda what: root["failed"][directory].__setitem__(1, what))
        self.remove(key, root, directory)
        root["failed"].pop(directory, None)
        root["dirs"] += 1
        for k in ("entries", "denied", "dropped", "other_fs", "unlisted"):
            root[k] += answer.get(k, 0)
        if answer.get("partial"):
            _partly(root, directory)
        self.budget -= max(1, answer["entries"])
        self.add(key, root, answer)
        if not root["pending"]:
            _finish_pass(root, self.now)
            self.walked.add(key)

    def add(self, key, root, answer):
        excluded = self.conf["exclude"]
        used = self.used.get(key)
        if used is None:
            used = sum(_size(p) for p in root["pending"])
        for sub in answer["subdirs"]:
            if sub in self.table or any(_under(sub, x) for x in excluded):
                continue                             # another mount is judged by its own options
            size = _size(sub)
            if len(root["pending"]) >= self.conf["pending"] or used + size > self.share:
                root["dropped"] += 1
            else:
                root["pending"].append(sub)
                used += size
        self.used[key] = used
        for path, uid, gid, mode in answer["hits"]:
            if any(_under(path, x) for x in excluded):
                continue
            if not _keep_hit(self.hits, path, {"uid": uid, "gid": gid, "mode": mode, "root": key}):
                root["unlisted"] += 1

    def remove(self, key, root, directory):
        root["pending"].remove(directory)
        if key in self.used:
            self.used[key] -= _size(directory)

    def skip(self, key, root, directory, why):
        self.remove(key, root, directory)
        del root["failed"][directory]
        root[{"hung": "unanswered", "died": "died"}.get(why, "dropped")] += 1
        _partly(root, directory)
        self.state["notes"].append("%s is skipped after %d attempts" % (directory, ATTEMPTS))
        if not root["pending"]:
            self.walked.add(key)
            if directory == root["top"]:             # not even the top: nothing was covered
                root["pending"] = [directory]
            else:
                _finish_pass(root, self.now)


def _report(state, running, next_in):
    roots, notes = [], list(state.get("notes", []))
    for key, r in sorted(state["roots"].items()):
        if r["absent_since"]:
            continue
        if r["fails"]:
            notes.append("%s: the scan process died" % key if r["why"] == "died" else "%s did not answer" % key)
        elif not r["tried"]:
            notes.append("%s was not looked at yet" % key)
        if r["top"]:
            roots.append(dict({k: r[k] for k in _COUNTERS}, path=r["top"], type=r["type"], passes=r["passes"],
                              last=r["last"], waiting=len(r["pending"]), partial=r.get("partial", [])))
    found = sorted(state["hits"], key=lambda p: (state["hits"][p]["uid"] != 0, p))
    hits, size = [], 0
    for p in found:
        size += _size(p)
        if size > MAX_REPORT_BYTES:
            break
        hits.append(dict({k: state["hits"][p][k] for k in ("uid", "gid", "mode")}, path=p))
    unlisted = any(r["unlisted"] or (r["last"] or {}).get("unlisted") for r in roots)
    unique = sorted(set(notes), key=notes.index)
    return {"enabled": True, "scanned": running, "next_in": int(next_in), "roots": roots, "hits": hits,
            "found": len(found), "notes": [n[:400] for n in unique[:10]], "more": unlisted or len(hits) < len(found)}


def _at_low_priority(work):
    """`work()` in a thread of its own at the lowest CPU and idle IO priority. On Linux both belong to the thread, so
    nothing has to be restored and the caller keeps its own."""
    outcome = []

    def run():
        try:
            os.nice(19)
            thread = os.readlink("/proc/thread-self").rsplit("/", 1)[1]
            subprocess.run(["ionice", "-c3", "-p", thread], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass                                     # no ionice here: the scan is still bounded and paced
        try:
            outcome.append((True, work()))
        except BaseException as e:                   # noqa: B902 - handed to the caller, whatever it is
            outcome.append((False, e))

    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    ok, value = outcome[0]
    if not ok:
        raise value
    return value


def scan_slice(cfg, directory=None, now=None):
    """One bounded step of the scan and the summary of everything known. Runs as root (helper or agent)."""
    conf = settings(cfg)
    if not conf["enabled"]:
        return {"enabled": False}
    return _at_low_priority(lambda: _scan_slice(conf, directory, now))


def _scan_slice(conf, directory, now):
    import fcntl
    directory = directory or STATE_DIR
    os.makedirs(directory, mode=0o700, exist_ok=True)
    now = time.time() if now is None else now
    with open(os.path.join(directory, "lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"enabled": True, "busy": True}
        state = _load(directory)
        stuck = state.get("worker")
        if stuck and stuck[1] is not None and _process_start(stuck[0]) == stuck[1]:      # None: it was gone already
            state["notes"] = ["the previous scan process is still stuck on %s; nothing is scanned until it ends"
                              % state.get("at")]
            return _report(state, False, conf["interval"])
        left = state.get("last_slice", 0) + conf["interval"] - now
        if left > 0:
            return _report(state, False, min(left, conf["interval"]))     # a clock set back delays no longer
        state.update(last_slice=now, worker=None, notes=[], at=None)
        table = mounts()
        roots = state["roots"]
        wanted = _wanted(conf, table, state["notes"])
        for key in wanted:
            roots.setdefault(key, _new_root())["absent_since"] = None
        for key in [k for k in roots if k not in wanted]:
            roots[key]["absent_since"] = roots[key]["absent_since"] or now
            # still mounted means nosuid, excluded or no longer configured: forgotten at once
            if key in table or conf["paths"] or now - roots[key]["absent_since"] > ABSENT_KEEP:
                del roots[key]
        for path in [p for p, h in state["hits"].items()
                     if h["root"] not in roots or any(_under(p, x) for x in conf["exclude"])]:
            del state["hits"][path]
        work = _Slice(conf, state, directory, table, wanted, now)
        deadline = time.monotonic() + conf["seconds"]
        crew = Crew(state, directory)                # saves the state, with what a cut off slice left
        _forget_attempt(directory)
        try:
            work.run(crew, deadline)
        except Stalled:
            pass                                     # the time is up, or the worker cannot be replaced
        finally:
            if crew.worker.stop():
                state["worker"] = None
            _save(directory, state)
            _forget_attempt(directory)
        return _report(state, True, conf["interval"])


# ── the check ────────────────────────────────────────────────────────────────
def _printable(path):
    """File names are written by users: no control characters or undecodable bytes in a report."""
    text = path.encode("utf-8", "backslashreplace").decode("utf-8")
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in text)[:300]


def _owner(uid):
    import pwd
    try:
        return "%s, uid %d" % (pwd.getpwuid(uid).pw_name, uid)
    except (KeyError, OverflowError):
        return "uid %d" % uid


def _coverage(r):
    def gaps(c):
        return ("not readable %d, did not answer %d, over a limit %d, other file system %d, scan process died %d, "
                "files not listed %d" % tuple(c.get(k, 0) for k in ("denied", "unanswered", "dropped", "other_fs",
                                                                     "died", "unlisted")))
    if r["last"]:
        last = r["last"]
        done = "%d full pass(es), the last ended %s: %d directories, %d entries, " % (
            r["passes"], time.strftime("%Y-%m-%d %H:%M", time.localtime(last["ended"])), last["dirs"],
            last["entries"]) + gaps(last)
    else:
        done = "NO full pass yet"
    now = "current pass: %d directories, %d entries, %d waiting, " % (r["dirs"], r["entries"], r["waiting"])
    text = "%s (%s): %s; %s" % (_printable(r["path"]), r["type"], done, now + gaps(r))
    partial = sorted(set((r["last"] or {}).get("partial", []) + r.get("partial", [])))[:MAX_PARTIAL]
    if partial:
        text += "; only partly covered: " + ", ".join(_printable(p) for p in partial)
    return text


def message(report):
    hits = report["hits"]
    if hits:
        shown = "; ".join("%s (%s, mode %04o)" % (_printable(h["path"]), _owner(h["uid"]), h["mode"])
                          for h in hits[:15])
        text = "SUID/SGID files on network file systems mounted without nosuid (%d%s): %s%s. Only reported, nothing " \
               "was changed." % (report["found"], "+" if report["more"] else "", shown,
                                 " ..." if report["found"] > 15 else "")
    elif report["roots"]:
        text = "No SUID/SGID file found so far on network file systems mounted without nosuid (only in the part " \
               "scanned)."
    else:
        text = "No network file system without nosuid to scan."
    if report["roots"]:
        text += " Coverage: " + " | ".join(_coverage(r) for r in report["roots"][:10])
        if len(report["roots"]) > 10:
            text += " | and %d more" % (len(report["roots"]) - 10)
    if report["notes"]:
        text += " Note: " + "; ".join(_printable(n) for n in report["notes"]) + "."
    return text


def signature(report, now):
    """What makes it worth sending again: other files, another state of the coverage, or a week gone by."""
    what = [[h["path"], h["uid"], h["gid"], h["mode"]] for h in report["hits"]]
    what.append([[r["path"], r["passes"] > 0, (r["last"] or {}).get("partial", [])] for r in report["roots"]])
    what.append(report["notes"])
    return "netsuid %s week %d" % (hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:20],
                                   int(now // (7 * 86400)))


class NetSuidChecks:
    @register_check(62)
    def check_network_suid(self):
        conf = settings(self.config)
        if not conf["enabled"] or getattr(self, "dry", False) or time.monotonic() < getattr(self, "_netsuid_next", 0):   # a dry run moves no cursor
            return []
        if defer_heavy(self, "network_suid"):
            return []
        try:
            if os.geteuid() == 0:
                report = scan_slice(self.config)
            else:
                report = privileged("netsuid", timeout=conf["seconds"] + 30)
                if report is None:
                    raise HelperUnavailable("netsuid")
        except (HelperUnavailable, OSError) as e:
            print("[-] Network SUID scan failed: %s" % type(e).__name__, flush=True)
            return helper_health(self, "network_suid", "The SUID scan of network file systems", False)
        events = helper_health(self, "network_suid", "The SUID scan of network file systems", True)
        if not report.get("enabled") or report.get("busy"):
            return events
        # when the scan itself says it is due (after a restart of the agent: the rest of the interval, not a whole one)
        self._netsuid_next = time.monotonic() + max(60, min(conf["interval"], report.get("next_in", conf["interval"])))
        if not report["roots"] and not report["hits"] and not report["notes"] \
                and "security:network_suid" not in self.last_reported_states:
            return events                            # a host without such mounts says nothing
        if self.should_report("security:network_suid", signature(report, time.time())):
            events.append({"plugin": "agent_security_network_suid", "target": "network_mounts",
                           "status": "WARNING" if report["hits"] else "OK", "message": message(report)})
        return events
