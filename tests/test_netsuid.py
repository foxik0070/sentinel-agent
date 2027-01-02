"""SUID/SGID scan of network file systems (checks/netsuid.py): a temporary directory stands for the mounts."""
import errno
import os
import shutil
import subprocess
import time
from unittest import mock

import pytest

from checks import netsuid
from conftest import SGID, SUID

pytestmark = pytest.mark.usefixtures("setuid_stand_in")


def _make(path, mode=0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("x")
    os.chmod(path, mode)
    return path


@pytest.fixture
def tree(tmp_path):
    top = str(tmp_path.resolve() / "share")
    os.makedirs(top)
    return top, str(tmp_path / "state")


def _cfg(**extra):
    return {"checks": {"network_suid": dict({"enabled": True, "entries_per_second": 0}, **extra)},
            "intervals": {"load_shed_ratio": 0}}


def _slice(top, state, table=None, now=None, **extra):
    table = {"/": ("ext4", False), top: ("nfs4", False)} if table is None else table
    with mock.patch.object(netsuid, "mounts", lambda: table):
        return netsuid.scan_slice(_cfg(**extra), state, now)


def _paths(report):
    return [h["path"] for h in report["hits"]]


def test_finds_suid_and_executable_sgid_only(tree):
    top, state = tree
    a = _make(top + "/u/a", SUID | 0o755)
    b = _make(top + "/u/deep/er/b", SGID | 0o755)
    _make(top + "/u/lock", SGID | 0o644)
    _make(top + "/u/plain")
    os.symlink(a, top + "/u/link")
    r = _slice(top, state)
    assert sorted(_paths(r)) == sorted([a, b])
    assert r["roots"][0]["passes"] == 1 and r["roots"][0]["last"]["dirs"] == 4
    assert os.stat(a).st_mode & SUID                          # reported, never changed


def test_off_by_default(tree):
    assert netsuid.scan_slice({}, tree[1]) == {"enabled": False}
    assert not os.path.exists(tree[1])


@pytest.mark.parametrize("entry", [("nfs4", True), ("ext4", False)])
def test_nosuid_and_local_mounts_are_left_alone(tree, entry):
    top, state = tree
    _make(top + "/a", SUID | 0o755)
    r = _slice(top, state, {"/": ("ext4", False), top: entry})
    assert r["roots"] == [] and r["hits"] == []


def test_configured_path_outside_a_network_mount_is_said(tree):
    top, state = tree
    r = _slice(top, state, {"/": ("ext4", False)}, paths=[top])
    assert r["roots"] == [] and "is not scanned" in r["notes"][0]


def test_nested_mount_and_excluded_directory_are_not_entered(tree):
    top, state = tree
    _make(top + "/sub/a", SUID | 0o755)
    _make(top + "/skip/b", SUID | 0o755)
    r = _slice(top, state, {top: ("gpfs", False), top + "/sub": ("nfs", True)}, exclude=[top + "/skip"])
    assert r["hits"] == []


def test_budget_carries_the_cursor_over_and_the_pace_holds(tree):
    top, state = tree
    for i in range(5):
        for j in range(60):
            _make("%s/d%d/f%d" % (top, i, j))
    deep = _make(top + "/d0/s", SUID | 0o755)
    r = _slice(top, state, now=100000, max_entries=100)
    assert r["roots"][0]["passes"] == 0 and r["roots"][0]["waiting"] > 0
    assert "NO full pass yet" in netsuid.message(r)
    assert _slice(top, state, now=100001)["scanned"] is False      # the interval has not passed
    for i in range(1, 6):
        r = _slice(top, state, now=100000 + i * 3600, max_entries=100)
        if r["roots"][0]["passes"]:
            break
    assert _paths(r) == [deep] and r["roots"][0]["last"]["entries"] == 306


def test_removed_file_leaves_the_report(tree):
    top, state = tree
    a = _make(top + "/a", SUID | 0o755)
    assert _paths(_slice(top, state, now=100000)) == [a]
    os.chmod(a, 0o755)
    assert _slice(top, state, now=109000)["hits"] == []


def test_adding_nosuid_drops_cursor_and_findings(tree):
    top, state = tree
    _make(top + "/a", SUID | 0o755)
    _slice(top, state, now=100000)
    r = _slice(top, state, {top: ("nfs4", True)}, now=109000)
    assert r["hits"] == [] and r["roots"] == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_directory_is_counted(tree):
    top, state = tree
    os.makedirs(top + "/closed", mode=0)
    assert _slice(top, state)["roots"][0]["last"]["denied"] == 1


def _hanging_walk(monkeypatch, where):
    """A worker that goes silent in `where`, as a hung mount would make it."""
    real = netsuid.Worker.ask

    def ask(self, request, deadline):
        if request.get("dir") == where:
            raise netsuid.Stalled(True)
        return real(self, request, deadline)
    monkeypatch.setattr(netsuid.Worker, "ask", ask)


def test_hung_directory_is_skipped_and_said(tree, monkeypatch):
    top, state = tree
    _make(top + "/hung/a", SUID | 0o755)
    b = _make(top + "/ok/b", SUID | 0o755)
    _hanging_walk(monkeypatch, top + "/hung")
    for i in range(1, 5):
        r = _slice(top, state, now=i * 100000)
        if r["roots"][0]["passes"]:
            break
    assert _paths(r) == [b] and r["roots"][0]["last"]["unanswered"] == 1


@pytest.mark.parametrize("request_kind", ["root", "dir", "check"])
def test_a_dead_mount_does_not_stop_the_others(tree, monkeypatch, request_kind):
    top, state = tree
    dead, alive = top + "/a_dead", top + "/b_alive"
    old = _make(dead + "/old", SUID | 0o755)
    os.makedirs(alive)
    table = {dead: ("nfs4", False), alive: ("nfs4", False)}
    assert _paths(_slice(top, state, table, now=100000)) == [old]
    new = _make(alive + "/new", SUID | 0o755)
    real = netsuid.Worker.ask

    def ask(self, request, deadline):
        if str(request.get(request_kind, "")).startswith(dead):
            raise netsuid.Stalled(True)
        return real(self, request, deadline)
    monkeypatch.setattr(netsuid.Worker, "ask", ask)
    r = _slice(top, state, table, now=200000)
    assert _paths(r) == sorted([old, new]) and any("did not answer" in n for n in r["notes"])


def test_silent_worker_is_given_up(monkeypatch):
    monkeypatch.setattr(netsuid, "STALL", 0.3)
    w = netsuid.Worker()
    os.kill(w.proc.pid, 19)                                     # SIGSTOP: says nothing
    started = time.monotonic()
    with pytest.raises(netsuid.Stalled) as e:
        w.ask({"root": "/"}, time.monotonic() + 30)
    assert e.value.hung and w.stop() and time.monotonic() - started < 25


def test_no_new_worker_while_the_old_one_is_stuck(tree, monkeypatch):
    top, state = tree
    _slice(top, state, now=100000)
    data = netsuid._load(state)
    data["worker"] = [os.getpid(), netsuid._process_start(os.getpid())]
    netsuid._save(state, data)
    monkeypatch.setattr(netsuid, "Worker", mock.Mock(side_effect=AssertionError("started")))
    r = _slice(top, state, now=109000)
    assert r["scanned"] is False and "still stuck" in r["notes"][0]


def test_mount_table(tmp_path, monkeypatch):
    f = tmp_path / "mounts"
    f.write_text("srv:/x /mnt/a\\040b nfs4 rw,relatime 0 0\nfs /scratch gpfs rw,nosuid 0 0\n")
    monkeypatch.setattr(netsuid, "MOUNTS_FILES", (str(f),))
    assert netsuid.mounts() == {"/mnt/a b": ("nfs4", False), "/scratch": ("gpfs", True)}


def test_check_reports_once_and_cleans_names(agent, tree, monkeypatch):
    top, state = tree
    _make(top + "/a\nb", SUID | 0o755)
    monkeypatch.setattr(netsuid, "STATE_DIR", state)
    monkeypatch.setattr(netsuid, "mounts", lambda: {top: ("nfs4", False)})
    monkeypatch.setattr(netsuid.os, "geteuid", lambda: 0)
    monkeypatch.setattr(netsuid, "defer_heavy", lambda *a: False)     # a loaded build machine is not under test
    agent.config = _cfg()
    events = agent.check_network_suid()
    assert events[0]["status"] == "WARNING" and "a\\x0ab" in events[0]["message"]
    assert "Coverage:" in events[0]["message"] and "\n" not in events[0]["message"]
    agent._netsuid_next = 0
    assert agent.check_network_suid() == []


def _deep(top, depth, width=200):
    """A directory chain longer than MAX_PATH allows, as any user can make it."""
    for _ in range(depth):
        top += "/" + "d" * width
    os.makedirs(top)
    return top


def test_long_paths_are_not_entered_and_said(tree):
    top, state = tree
    _deep(top, 12)
    r = _slice(top, state)
    assert r["roots"][0]["last"]["dropped"] == 1 and r["roots"][0]["last"]["dirs"] < 12
    assert "over a limit 1" in netsuid.message(r)


def test_one_directory_answers_with_bounded_lists(tree, monkeypatch):
    top, state = tree
    for i in range(8):
        _make("%s/s%d" % (top, i), SUID | 0o755)
        os.makedirs("%s/sub%d" % (top, i))
    monkeypatch.setattr(netsuid, "MAX_DIR_HITS", 3)
    monkeypatch.setattr(netsuid, "MAX_SUBDIR_BYTES", 3 * len(top) + 30)
    out = netsuid._list(top, top, os.stat(top).st_dev, 0, 30)
    assert len(out["hits"]) == 3 and out["unlisted"] == 5
    assert len(out["subdirs"]) == 3 and out["dropped"] == 5
    slow = netsuid._list(top, top, os.stat(top).st_dev, 0, 0)
    assert slow["dropped"] == 1 and slow["entries"] == 0        # out of time: partial, never an endless retry


def test_waiting_paths_stay_within_their_bytes(tree, monkeypatch):
    top, state = tree
    for i in range(50):
        os.makedirs("%s/sub%02d" % (top, i))
    monkeypatch.setattr(netsuid, "MAX_PENDING_BYTES", 10 * len(top) + 100)
    r = _slice(top, state)
    last = r["roots"][0]["last"]
    assert last["dropped"] > 30 and last["dirs"] + last["dropped"] == 51


@pytest.mark.parametrize("how", ["exit", "flood"])
def test_a_worker_death_is_charged_and_the_others_go_on(tree, monkeypatch, how):
    top, state = tree
    bad, good = top + "/a_bad", top + "/b_good"
    _make(bad + "/kill/x")
    found = _make(good + "/s", SUID | 0o755)
    real = netsuid.Worker.ask

    def ask(self, request, deadline):
        if request.get("dir") == bad + "/kill":
            if how == "exit":
                self.proc.kill()
                self.proc.wait()
            else:
                netsuid_max[0] = netsuid.MAX_ANSWER
                monkeypatch.setattr(netsuid, "MAX_ANSWER", 10)
        try:
            return real(self, request, deadline)
        finally:
            monkeypatch.setattr(netsuid, "MAX_ANSWER", netsuid_max[0])
    netsuid_max = [netsuid.MAX_ANSWER]
    monkeypatch.setattr(netsuid.Worker, "ask", ask)
    table = {bad: ("nfs4", False), good: ("nfs4", False)}
    r = _slice(top, state, table, now=100000)
    assert _paths(r) == [found] and any("died" in n for n in r["notes"])
    for i in range(2, 5):
        r = _slice(top, state, table, now=i * 100000)
    by = {x["path"]: x for x in r["roots"]}
    assert by[bad]["last"]["died"] == 1 and by[good]["passes"] >= 1
    assert "scan process died 1" in netsuid.message(r)


def _swap_for_link(directory, target):
    os.rename(directory, directory + ".old")
    os.symlink(target, directory)


def test_a_swapped_parent_cannot_forge_a_finding(tree, tmp_path):
    top, state = tree
    mine = _make(top + "/u/x/su", SUID | 0o755)
    assert _paths(_slice(top, state, now=100000)) == [mine]
    other = str(tmp_path.resolve() / "elsewhere")
    _make(other + "/su", SUID | 0o755)
    _swap_for_link(top + "/u/x", other)
    dev = os.stat(top).st_dev
    assert netsuid._check(top, mine, dev) == {"done": True, "hit": None}
    assert netsuid._list(top, top + "/u/x", dev, 0, 30)["hits"] == []
    _swap_for_link(top + "/u", str(tmp_path.resolve()))          # a link higher up as well
    assert netsuid._list(top, top + "/u/elsewhere", dev, 0, 30)["hits"] == []
    assert mine not in _paths(_slice(top, state, now=200000))


def test_files_of_others_do_not_hide_one_of_root(monkeypatch):
    monkeypatch.setattr(netsuid, "MAX_HITS", 3)
    hits = {}
    for i in range(3):
        assert netsuid._keep_hit(hits, "/s/%d" % i, {"uid": 1000})
    assert netsuid._keep_hit(hits, "/s/more", {"uid": 1000}) is False
    assert netsuid._keep_hit(hits, "/s/root", {"uid": 0}) is None
    assert "/s/root" in hits and len(hits) == 3


def test_a_full_list_is_said(tree, monkeypatch):
    top, state = tree
    for i in range(5):
        _make("%s/s%d" % (top, i), SUID | 0o755)
    monkeypatch.setattr(netsuid, "MAX_HITS", 2)
    r = _slice(top, state)
    assert r["more"] and "(2+)" in netsuid.message(r) and "files not listed 3" in netsuid.message(r)


def test_the_first_directory_of_a_slice_is_charged_when_time_runs_out(tree, monkeypatch):
    top, state = tree
    _make(top + "/big/x")
    real = netsuid.Worker.ask

    def ask(self, request, deadline):
        if request.get("dir") == top + "/big":
            raise netsuid.Stalled(False)                        # at once: less than a third of the budget used
        return real(self, request, deadline)
    monkeypatch.setattr(netsuid.Worker, "ask", ask)
    for i in range(1, 5):
        r = _slice(top, state, now=i * 100000)
        if r["roots"][0]["passes"]:
            break
    assert r["roots"][0]["last"]["dropped"] == 1
    assert "only partly covered: %s/big" % top in netsuid.message(r)


def test_an_oversized_directory_is_named(tree, monkeypatch):
    top, state = tree
    for i in range(5):
        _make("%s/many/f%d" % (top, i))
    monkeypatch.setattr(netsuid, "MAX_SUBDIRS", 0)              # the worker is its own process: cut in the parent's view
    real = netsuid.Worker.ask

    def ask(self, request, deadline):
        answer = real(self, request, deadline)
        if request.get("dir") == top + "/many":
            answer["partial"] = True
        return answer
    monkeypatch.setattr(netsuid.Worker, "ask", ask)
    r = _slice(top, state)
    assert "only partly covered: %s/many" % top in netsuid.message(r)
    monkeypatch.undo()
    assert netsuid._list(top, top, os.stat(top).st_dev, 0, 0)["partial"] is True


@pytest.mark.parametrize("died", [False, True])
def test_an_unkillable_worker_while_resolving_ends_the_slice_and_is_said(tree, monkeypatch, died):
    top, state = tree
    dead, alive = top + "/a_dead", top + "/b_alive"
    os.makedirs(dead)
    found = _make(alive + "/s", SUID | 0o755)
    table = {dead: ("nfs4", False), alive: ("nfs4", False)}
    real_ask, real_stop = netsuid.Worker.ask, netsuid.Worker.stop

    def ask(self, request, deadline):
        if request.get("root") == dead:
            raise netsuid.Stalled(not died, died)
        return real_ask(self, request, deadline)

    def stop(self):
        real_stop(self)
        return False
    monkeypatch.setattr(netsuid.Worker, "ask", ask)
    monkeypatch.setattr(netsuid.Worker, "stop", stop)
    r = _slice(top, state, table, now=100000)
    assert r["notes"] and dead in r["notes"][0]
    assert netsuid._load(state)["roots"][dead]["fails"] == 1
    monkeypatch.setattr(netsuid.Worker, "stop", real_stop)
    assert _paths(_slice(top, state, table, now=200000)) == [found]


class _Killed(BaseException):
    """The whole helper is killed: nothing after it runs."""


class _Fake:
    """Clock and worker in one process: a hang or a slow item only moves the clock."""
    def __init__(self, rng, bad, directory):
        self.rng, self.bad, self.directory, self.now = rng, bad, directory, 1000.0
        self.proc = mock.Mock(pid=2 ** 22 + 1)                  # no such process
        self.unkillable = False

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def __getattr__(self, name):                                # the rest of the time module
        return getattr(time, name)

    def ask(self, request, deadline):
        path = str(request.get("root") or request.get("check") or request.get("dir"))
        self.unkillable = False
        fate = "ok"
        if any(netsuid._under(path, b) for b in self.bad):
            fate = self.rng.choice(["ok", "hang", "hang", "slow", "die", "kill", "stuck"])
        left = deadline - self.now
        if left <= 0:
            raise netsuid.Stalled(False)
        if fate in ("hang", "stuck"):
            self.unkillable = fate == "stuck"
            self.now += min(netsuid.STALL, left)
            raise netsuid.Stalled(left >= netsuid.STALL)
        if fate == "slow":
            self.now += left
            raise netsuid.Stalled(False)
        if fate == "die":
            raise netsuid.Stalled(False, True)
        if fate == "kill":
            saved = {}
            for name in ("cursor.json", "attempt.json"):
                with open(os.path.join(self.directory, name)) as f:
                    saved[name] = f.read()
            raise _Killed(saved)
        self.now += 0.01
        return netsuid._answer(request)

    def stop(self):
        return not self.unkillable


@pytest.mark.parametrize("seed", range(12))
def test_whatever_bad_mounts_do_every_healthy_one_is_covered(tmp_path, monkeypatch, seed):
    import random
    rng = random.Random(seed)
    base, state = str(tmp_path.resolve()), str(tmp_path / "state")
    bad = ["%s/%s_bad" % (base, c) for c in "ace"[:rng.randint(1, 3)]]
    good = ["%s/%s_good" % (base, c) for c in "bdf"[:rng.randint(1, 3)]]
    want = []
    for top in bad + good:
        for i in range(3):
            os.makedirs("%s/d%d/e" % (top, i))
            found = _make("%s/d%d/s" % (top, i), SUID | 0o755)
            if top in good:
                want.append(found)
    # a directory and a finding inside a healthy mount that never answer
    cursed = good[0] + "/d0/e"
    fake = _Fake(rng, bad + [cursed, good[0] + "/d1/s"], state)
    monkeypatch.setattr(netsuid, "time", fake)
    monkeypatch.setattr(netsuid, "Worker", lambda: fake)
    table = {t: ("nfs4", False) for t in bad + good}
    seconds = rng.choice([3, 10, 20, 30, 60])
    report = None
    for i in range(1, 100):
        try:
            report = _slice(base, state, table, now=i * 100000, time_budget_sec=seconds)
        except _Killed as e:
            for name, text in e.args[0].items():                # as the kill left the disk
                with open(os.path.join(state, name), "w") as f:
                    f.write(text)
    by = {r["path"]: r for r in report["roots"]}
    assert all(by[t]["passes"] >= 2 for t in good), (seconds, {t: by.get(t, {}).get("passes") for t in good})
    assert set(want) <= set(_paths(report))


def test_the_waiting_queue_is_not_summed_up_again_for_every_directory(tree, monkeypatch):
    top, state = tree
    for i in range(150):
        os.makedirs("%s/d%03d" % (top, i))
    calls, real = [], netsuid._size
    monkeypatch.setattr(netsuid, "_size", lambda p: calls.append(p) or real(p))
    assert _slice(top, state)["roots"][0]["last"]["dirs"] == 151
    assert len(calls) < 600                                     # summed per directory it was over 10 000


def test_the_scan_runs_at_low_priority_and_the_caller_keeps_its_own(tree, monkeypatch):
    top, state = tree
    before = os.getpriority(os.PRIO_PROCESS, 0)
    seen = []
    # a container may forbid setting the IO priority: then only the CPU priority can be asserted
    idle_possible = bool(shutil.which("ionice")) and subprocess.call(
        ["ionice", "-c3", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0

    def table():
        thread = os.readlink("/proc/thread-self").rsplit("/", 1)[1]
        io = subprocess.run(["ionice", "-p", thread], stdout=subprocess.PIPE, universal_newlines=True).stdout \
            if idle_possible else "idle"
        seen.append((os.getpriority(os.PRIO_PROCESS, 0), io.strip() if idle_possible else "idle"))
        return {top: ("nfs4", False)}
    monkeypatch.setattr(netsuid, "mounts", table)
    netsuid.scan_slice(_cfg(), state)
    assert seen == [(19, "idle")]
    assert os.getpriority(os.PRIO_PROCESS, 0) == before


@pytest.mark.parametrize("code,gap", [(errno.ETIMEDOUT, 1), (errno.ENOTCONN, 1), (errno.EHOSTDOWN, 1),
                                      (errno.EACCES, 1), (errno.ENOENT, 0), (errno.ENOTDIR, 0), (errno.ELOOP, 0)])
def test_every_failure_to_open_but_gone_is_counted(monkeypatch, code, gap):
    monkeypatch.setattr(netsuid, "_open_dir", mock.Mock(side_effect=OSError(code, "x")))
    assert netsuid._list("/t", "/t/d", 1, 0, 30).get("denied", 0) == gap


@pytest.mark.parametrize("new_kind", ["nfs4", "ext4"])
def test_a_retargeted_link_drops_what_belonged_to_the_old_place(tree, new_kind):
    top, state = tree
    old, new, link = top + "/old", top + "/new", top + "/link"
    found = _make(old + "/s", SUID | 0o755)
    os.makedirs(new)
    os.symlink(old, link)
    table = {"/": ("ext4", False), top: ("nfs4", False)}
    assert _paths(_slice(top, state, table, now=100000, paths=[link])) == [found]
    os.unlink(link)
    os.symlink(new, link)
    table[new] = (new_kind, False)
    r = _slice(top, state, table, now=200000, paths=[link])
    assert r["hits"] == []
    if new_kind == "ext4":
        assert r["roots"] == [] and r["notes"] == ["%s is not scanned: not a network file system without nosuid" % link]
    else:
        assert r["roots"][0]["path"] == new and r["roots"][0]["passes"] == 1


def test_a_slow_directory_still_fits_after_the_findings_were_verified(tree, monkeypatch):
    top, state = tree
    for i in range(6):
        _make("%s/s%d" % (top, i), SUID | 0o755)
    assert len(_slice(top, state, now=100000)["hits"]) == 6

    class Slow(_Fake):
        def ask(self, request, deadline):
            # a verification takes 0.4 s, a directory all the time it is given (of the fake clock)
            self.now += 0.4 if "check" in request else request.get("seconds", 0)
            if self.now >= deadline:
                raise netsuid.Stalled(False)
            return netsuid._answer(request)
    fake = Slow(None, [], state)
    monkeypatch.setattr(netsuid, "time", fake)
    monkeypatch.setattr(netsuid, "Worker", lambda: fake)
    assert _slice(top, state, now=200000, time_budget_sec=3)["roots"][0]["passes"] == 2


def test_the_report_says_when_the_next_slice_is_due(tree):
    top, state = tree
    assert _slice(top, state, now=100000)["next_in"] == 3600
    assert _slice(top, state, now=103000)["next_in"] == 600
    assert _slice(top, state, now=50000)["next_in"] == 3600             # the clock was set back


@pytest.mark.parametrize("next_in,expected", [(600, 600), (5, 60), (999999, 3600), (None, 3600)])
def test_the_agent_schedules_by_what_the_scan_says(agent, monkeypatch, next_in, expected):
    report = {"enabled": True, "roots": [], "hits": [], "notes": []}
    if next_in is not None:
        report["next_in"] = next_in
    scan = mock.Mock(return_value=report)
    monkeypatch.setattr(netsuid, "scan_slice", scan)
    monkeypatch.setattr(netsuid.os, "geteuid", lambda: 0)
    monkeypatch.setattr(netsuid, "time", mock.Mock(monotonic=lambda: 1000.0))
    agent.config = _cfg()
    agent.check_network_suid()
    assert agent._netsuid_next == 1000.0 + expected
    agent.check_network_suid()
    assert scan.call_count == 1                                         # not asked again before that


def test_helper_operation(monkeypatch):
    import root_helper
    monkeypatch.setattr(root_helper, "_read_config", lambda: {})
    assert root_helper.handle(b'{"op": "netsuid"}') == {"ok": True, "data": {"enabled": False}}
    assert not root_helper.handle(b'{"op": "netsuid", "args": {}}')["ok"]


@pytest.mark.parametrize("uid,mode,skipped", [(0, 0o40755, True), (1000, 0o40755, False), (0, 0o40777, False)])
def test_only_a_real_snapshot_directory_is_one(uid, mode, skipped):
    assert netsuid._is_snapshot(mock.Mock(st_uid=uid, st_mode=mode)) is skipped


@pytest.mark.parametrize("real", [True, False])
def test_a_directory_a_user_named_snapshot_is_scanned(tree, monkeypatch, real):
    top, _state = tree
    _make(top + "/.snapshot/c", SUID | 0o755)
    monkeypatch.setattr(netsuid, "_is_snapshot", lambda st: real)
    listed = netsuid._list(top, top, os.stat(top).st_dev, 0, 30)
    assert listed["subdirs"] == ([] if real else [top + "/.snapshot"])
