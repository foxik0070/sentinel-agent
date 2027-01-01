"""The package metadata of an unprivileged agent (dnf 4). Without root, dnf keeps its own copy of the repository
metadata (repodata: primary, filelists, updateinfo - and the .solv/.solvx files built from it, about 40 % of the
total) under a random /var/tmp/dnf-<user>-XXXX. The copy gets one fixed place in the agent's state directory, without
the built files between two checks."""
import glob
import json
import os
import pwd
import re
import shutil
import stat
import tempfile
import time

NAME = "dnf-cache"
EXPIRE_SEC = 6 * 3600
# /var/tmp is dnf's constant (dnf.const.TMPDIR)
_TMP = "/var/tmp"
_REPO_CONFIG = ("/etc/dnf/dnf.conf", "/etc/yum.repos.d/*.repo")
# the last result of the update check, so that a restarted agent does not run dnf again
RESULT = "dnf-result.json"
_RESULT_FORMAT = 2
_RESULT_MAX = 65536
# The keys root accepted for a repository with repo_gpgcheck=1 live in that repository's directory of the system cache.
_SYSTEM_CACHE = "/var/cache/dnf"
_TRUSTED_UID = 0
_KEYRINGS = ("pubring.kbx", "pubring.gpg")
_KEY_FILE = re.compile(r"[0-9A-Fa-f]{8,64}\.pub\Z")     # dnf built without gpgme (el10): one file per key
_KEYRING_MAX = 1 << 20


def _own_dir(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()


def _remove_temporary():
    """The directories dnf makes by itself for this account (older agents left the whole cache there)."""
    try:
        user = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return
    for path in glob.glob(os.path.join(_TMP, "dnf-%s-*" % glob.escape(user))):
        if _own_dir(path):
            shutil.rmtree(path, ignore_errors=True)


def repo_stamp():
    newest = []
    for pattern in _REPO_CONFIG:
        for path in sorted(glob.glob(pattern)):
            try:
                newest.append("%s %d" % (path, os.stat(path).st_mtime))
            except OSError:
                pass
    return "\n".join(newest)


def low_priority():
    """Command prefix: dnf gets CPU and disk only when nothing else wants them; the agent keeps its own priority."""
    prefix = ["nice", "-n", "19"] if shutil.which("nice") else []
    if shutil.which("ionice"):
        prefix += ["ionice", "-c3", "-t"]                # -t: run the command even where the class cannot be set
    return prefix


def _root_only(st):
    return st.st_uid == _TRUSTED_UID and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _accepted_keyring(repo_dir, name):
    """The content of a keyring of the system cache, only when nobody but root could have written it; else None."""
    ring_dir = os.path.join(_SYSTEM_CACHE, repo_dir, "pubring")
    try:
        for path in (_SYSTEM_CACHE, os.path.dirname(ring_dir), ring_dir):
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or not _root_only(st):
                return None
        fd = os.open(os.path.join(ring_dir, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or not _root_only(st) or st.st_size > _KEYRING_MAX:
                return None
            return f.read(_KEYRING_MAX)
    except OSError:
        return None


def _key_names(*ring_dirs):
    """The keyring names and every key file that either side has."""
    names = set(_KEYRINGS)
    for ring_dir in ring_dirs:
        try:
            names.update(n for n in os.listdir(ring_dir) if _KEY_FILE.match(n))
        except OSError:
            pass
    return sorted(names)


def _share_accepted_keys(cache):
    """Make the keys of the private cache a copy of the system ones. The agent never accepts a key itself: it
    trusts for a repository (same id and address, hence the same directory name) what root trusts, nothing more, and
    a key root no longer has is dropped."""
    repos = set()
    for base in (_SYSTEM_CACHE, cache):
        try:
            repos.update(os.listdir(base))
        except OSError:
            pass
    for repo_dir in repos:
        ring_dir = os.path.join(cache, repo_dir, "pubring")
        for name in _key_names(os.path.join(_SYSTEM_CACHE, repo_dir, "pubring"), ring_dir):
            data = _accepted_keyring(repo_dir, name)
            target = os.path.join(ring_dir, name)
            tmp = None
            try:
                if data is None:
                    if os.path.lexists(target):
                        os.unlink(target)
                    continue
                os.makedirs(ring_dir, mode=0o700, exist_ok=True)
                if not _own_dir(os.path.dirname(ring_dir)) or not _own_dir(ring_dir):
                    continue
                fd, tmp = tempfile.mkstemp(prefix=name + ".", dir=ring_dir)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                os.replace(tmp, target)
            except OSError:
                if tmp and os.path.exists(tmp):
                    os.unlink(tmp)


def save_result(state_dir, version, when, rpm_stamp, repo_stamp_before, result, skipped=()):
    if not state_dir:
        return
    data = {"format": _RESULT_FORMAT, "version": version, "time": when, "rpm": rpm_stamp,
            "repos": repo_stamp_before, "result": list(result),
            "skipped": list(skipped)}
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=RESULT + ".", dir=state_dir)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, os.path.join(state_dir, RESULT))
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def load_result(state_dir, version, max_age):
    """(time, rpm stamp, (status, message), skipped repositories) of the saved result while it is still valid, else None. Only a plain file
    of this account is read, and anything unexpected in it counts as no result."""
    if not state_dir:
        return None
    try:
        fd = os.open(os.path.join(state_dir, RESULT), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                return None
            data = json.loads(f.read(_RESULT_MAX).decode("utf-8"))
        status, message = data["result"]
        skipped = [(str(name), bool(signature)) for name, signature in data["skipped"]]
        if data["format"] != _RESULT_FORMAT or data["version"] != version \
                or not 0 <= time.time() - data["time"] < max_age \
                or data["rpm"] != rpm_database_stamp() or data["repos"] != repo_stamp() \
                or status not in ("OK", "INFO", "WARNING", "CRITICAL") or not isinstance(message, str):
            return None
        return data["time"], data["rpm"], (status, message), skipped
    except Exception:                                     # noqa: BLE001 - missing, cut off or made up
        return None


def options(state_dir, private=False):
    """Options for every dnf call of one check; [] for root, which shares the system's cache, and when the directory
    cannot be made (dnf then does what it did before). private: a copy of its own even for root (checks/dnf_root.py)."""
    if (os.geteuid() == 0 and not private) or not state_dir:
        return []
    if not private:
        _remove_temporary()
    cache = os.path.join(state_dir, NAME)
    stamp_file = os.path.join(cache, "repos.stamp")
    stamp = repo_stamp()
    try:
        if _own_dir(cache):
            try:
                with open(stamp_file) as f:
                    old = f.read()
            except OSError:
                old = None
            if old != stamp:                     # another set of repositories: nothing of the old one is kept
                shutil.rmtree(cache)
        os.makedirs(cache, mode=0o700, exist_ok=True)
        if not _own_dir(cache):
            return []
        with open(stamp_file, "w") as f:
            f.write(stamp)
    except OSError:
        return []
    _share_accepted_keys(cache)
    # metadata_expire: a system with "metadata_expire=never" (it refreshes by hand) would pin this private copy,
    # which nobody refreshes, to its first download. A repository that sets its own value keeps it.
    return ["--setopt=cachedir=" + cache, "--setopt=logdir=" + cache, "--setopt=metadata_expire=%d" % EXPIRE_SEC]


def drop(state_dir):
    """The root helper checks for updates: the agent's own copy and its saved result are of no use any more."""
    if os.geteuid() == 0 or not state_dir:
        return
    _remove_temporary()
    if _own_dir(os.path.join(state_dir, NAME)):
        shutil.rmtree(os.path.join(state_dir, NAME), ignore_errors=True)
    try:
        os.unlink(os.path.join(state_dir, RESULT))
    except OSError:
        pass


def trim(state_dir, private=False):
    """After the check: drop what dnf builds again from the downloaded metadata."""
    if (os.geteuid() == 0 and not private) or not state_dir:
        return
    cache = os.path.join(state_dir, NAME)
    if not _own_dir(cache):
        return
    for pattern in ("*.solv", "*.solvx", "*.solvx.??????"):   # the last: left by a killed dnf
        for path in glob.glob(os.path.join(glob.escape(cache), pattern)):
            try:
                os.unlink(path)
            except OSError:
                pass
    # left by a dnf killed while the advisories were being filtered (_LIGHT)
    for path in glob.glob(os.path.join(glob.escape(cache), "*", "repodata", "*")):
        if path.endswith((".orig", ".new")):
            try:
                os.unlink(path)
            except OSError:
                pass


# dnf 4 loads filelists (every file of every package of every repository) and every advisory into memory on each run and
# has no option against it; some repositories carry millions of files and tens of thousands of advisories, which costs
# memory and CPU. The update check needs package versions and security advisories only. A dnf whose internals differ
# runs unchanged.
# Never with the system's cache: root shares /var/cache/dnf, and libsolv writes into the .solv files there which file dependencies it has
# already looked for. Without filelists it finds none, and a later "dnf install" reports "nothing provides /path".
_LIGHT = """import sys
del sys.path[0]
import bz2, gzip, lzma, os, stat
from xml.etree import ElementTree
import dnf.cli.main


def own(path, kind):
    st = os.lstat(path)
    return kind(st.st_mode) and st.st_uid == os.geteuid()


# libsolv parses all of updateinfo into memory at once; the check asks about security advisories only. They are copied
# out one by one into a file that stands in for the downloaded one while libsolv reads it. Returns (the file, where the
# original waits), or None when the original is to be read: then nothing was changed.
def security_only(repo):
    path, cache = repo.getMetadataPath("updateinfo"), repo.getCachedir()
    base, folder = os.path.dirname(cache), os.path.join(cache, "repodata")
    # only a downloaded copy in a private cache: never the system's, never the files of a local mirror; and only when
    # libsolv is about to read it (it has no .solvx of its own yet)
    if os.path.realpath(base) == "/var/cache/dnf" or os.path.dirname(path) != folder \\
            or os.path.exists(os.path.join(base, repo.getId() + "-updateinfo.solvx")) \\
            or not all(own(p, stat.S_ISDIR) for p in (base, cache, folder)) or not own(path, stat.S_ISREG):
        return None
    opener, level = {".gz": (gzip.open, {"compresslevel": 1}), ".bz2": (bz2.open, {"compresslevel": 1}),
                     ".xz": (lzma.open, {"preset": 0}), ".xml": (open, {})}[os.path.splitext(path)[1]]
    new, aside = path + ".new", path + ".orig"
    for left in (new, aside):
        if os.path.lexists(left):
            os.unlink(left)
    try:
        with opener(path, "rb") as source, opener(new, "xb", **level) as out:
            out.write(b'<?xml version="1.0" encoding="UTF-8"?>\\n<updates>\\n')
            root, depth = None, 0
            for event, element in ElementTree.iterparse(source, events=("start", "end")):
                if event == "start":
                    if root is None:
                        root = element
                        if root.tag != "updates":
                            raise ValueError("not updateinfo")
                    depth += 1
                    continue
                depth -= 1
                if depth == 1:
                    if element.get("type") == "security":
                        out.write(ElementTree.tostring(element))
                    root.clear()
            out.write(b"</updates>\\n")
        os.link(path, aside)
        os.replace(new, path)
    except BaseException:
        for left in (new, aside):
            if os.path.lexists(left):
                os.unlink(left)
        raise
    return path, aside


try:
    from dnf.sack import Sack
    load = Sack.load_repo

    def load_light(self, repo, *args, **kw):
        kw["load_filelists"] = False
        swapped = None
        try:
            if kw.get("load_updateinfo"):
                swapped = security_only(repo)
        except Exception:
            pass
        try:
            return load(self, repo, *args, **kw)
        finally:
            if swapped:
                os.replace(swapped[1], swapped[0])

    Sack.load_repo = load_light
except (ImportError, AttributeError):
    pass


# A repository with signed metadata (repo_gpgcheck=1) whose key root has not put into its own dnf cache: dnf asks
# whether to import it, and --assumeno answers no. The one key file the administrator installed and the repository
# names with gpgkey= is accepted; a key from anywhere else is still asked about, and so refused.
def configured_key(url):
    if not url.startswith("file:///etc/pki/rpm-gpg/"):
        return False
    path = os.path.realpath(url[len("file://"):])
    if not path.startswith("/etc/pki/") or not stat.S_ISREG(os.lstat(path).st_mode):
        return False
    while True:                                          # nobody but root could have put it there
        st = os.lstat(path)
        if st.st_uid != 0 or st.st_mode & 0o022:
            return False
        if path == "/":
            return True
        path = os.path.dirname(path)


try:
    from dnf.repo import RepoCallbacks
    ask = RepoCallbacks.repokeyImport

    def import_key(self, id, userid, fingerprint, url, timestamp):
        try:
            if configured_key(url):
                return True
        except (OSError, ValueError):
            pass
        return ask(self, id, userid, fingerprint, url, timestamp)

    RepoCallbacks.repokeyImport = import_key
except (ImportError, AttributeError):
    pass
dnf.cli.main.user_main(sys.argv[1:], exit_code=True)
"""


def command(private=False):
    """The argv that starts dnf without filelists: dnf's own interpreter (the first line of /usr/bin/dnf) with the few
    lines above; plain "dnf" for root that shares the system's cache and where the interpreter cannot be told."""
    if os.geteuid() == 0 and not private:
        return ["dnf"]
    path = shutil.which("dnf")
    try:
        with open(path, "rb") as f:
            line = f.readline(256).decode("ascii").split()
    except (TypeError, OSError, UnicodeDecodeError):
        return ["dnf"]
    if not line or not line[0].startswith("#!/") or "python" not in line[0]:
        return ["dnf"]
    return [line[0][2:], "-E", "-B", "-c", _LIGHT]


def rpm_database_stamp():
    """Changes when packages are installed or removed."""
    for path in ("/var/lib/rpm/Packages", "/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite"):
        try:
            return os.stat(path).st_mtime
        except OSError:
            pass
    return 0
