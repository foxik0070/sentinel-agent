"""stdin, stdout and stderr of every process come before anybody's other open files (the reverse shell check reads them)."""
import collections
import types

import root_helper as h
from checks.ai import AIChecks


def _processes(monkeypatch, procs, limit):
    """procs: {pid: (uid, [fd numbers])}. Returns (answer of the helper, how often each link was read)."""
    reads = collections.Counter()

    def listdir(path):
        if path == "/proc":
            return list(procs)
        return [str(fd) for fd in procs[path.split("/")[2]][1]]

    def readlink(path):
        parts = path.split("/")
        if len(parts) == 4:
            return "/bin/x"
        if int(parts[4]) not in procs[parts[2]][1]:
            raise FileNotFoundError(path)
        reads[path] += 1
        return "socket:[%s]" % parts[4]

    fake = types.SimpleNamespace(listdir=listdir, readlink=readlink,
                                 stat=lambda path: types.SimpleNamespace(st_uid=procs[path.split("/")[2]][0]))
    monkeypatch.setattr(h, "os", fake)
    monkeypatch.setattr(h, "_FD_LINKS", limit)
    monkeypatch.setattr(h, "_loginuid", lambda pid: None)
    monkeypatch.setattr(h, "_ssh_source", lambda pid: "")
    monkeypatch.setattr(AIChecks, "_proc_model", lambda self, pid: None)
    return h.processes(), reads


def test_every_process_gets_its_standard_streams_first(monkeypatch):
    procs = {str(pid): (1000, list(range(50))) for pid in (11, 12, 13)}
    out, reads = _processes(monkeypatch, procs, 12)
    for pid in procs:
        assert {"0", "1", "2"} <= set(out[pid]["fd"])
    assert sum(len(out[pid]["fd"]) for pid in procs) == 9 + 12      # the limit is for the other files
    assert set(reads.values()) == {1}                                # nothing read or counted twice


def test_many_processes_do_not_use_up_the_limit_with_their_streams(monkeypatch):
    procs = {str(pid): (1000, [0, 1, 2, 3]) for pid in range(100, 140)}
    out, _ = _processes(monkeypatch, procs, 40)
    assert all(len(out[pid]["fd"]) == 4 for pid in procs)


def test_users_still_take_turns(monkeypatch):
    procs = {str(pid): (1000, [0, 1, 2]) for pid in range(100, 140)}
    procs["999"] = (1001, [0, 1, 2])
    monkeypatch.setattr(h, "_PROC_BUDGET", 5500)                     # room for the processes, not for all streams
    out, _ = _processes(monkeypatch, procs, 100)
    assert set(out["999"]["fd"]) == {"0", "1", "2"} and out["_meta"]["trimmed"]


def test_a_closed_stream_does_not_cost_the_others(monkeypatch):
    out, _ = _processes(monkeypatch, {"7": (0, [1, 5])}, 100)
    assert set(out["7"]["fd"]) == {"1", "5"}


def test_long_stream_targets_are_cut(monkeypatch):
    monkeypatch.setattr(h, "_STD_MAX", 8)
    out, _ = _processes(monkeypatch, {"7": (0, [0, 3])}, 100)
    assert out["7"]["fd"] == {"0": "socket:[", "3": "socket:[3]"}


def test_a_full_answer_is_reported_as_trimmed(monkeypatch):
    procs = {str(pid): (0, [0, 1, 2]) for pid in range(20, 30)}
    monkeypatch.setattr(h, "_PROC_BUDGET", 1400)
    out, _ = _processes(monkeypatch, procs, 100)
    assert out["_meta"]["trimmed"] > 0
