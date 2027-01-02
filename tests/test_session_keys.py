"""A change made hours after a login still says which key and whose the open session was logged in with."""
import base64
import hashlib
import json
import os
import pwd
from unittest import mock

import pytest

import root_helper
from checks import filediff, security_files, sessionkeys
from checks.security_common import _change_messages

BOOT = 1798700000
LOGIN = BOOT + 1000
CHANGE = LOGIN + 6 * 3600


def _key(seed):
    blob = base64.b64encode(b"key " + seed.encode()).decode()
    blob = "AAAA" + blob
    digest = hashlib.sha256(base64.b64decode(blob)).digest()
    return "ssh-ed25519 " + blob, "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


KEY_A, FP_A = _key("a")
KEY_B, FP_B = _key("b")


def _line(at, pid, fp, ip="192.0.2.5", user="root", port=40000):
    return "%d.5 h sshd[%d]: Accepted publickey for %s from %s port %d ssh2: ED25519 %s" % (at, pid, user, ip, port, fp)


def _proc_tree(tmp_path, processes):
    for pid, (comm, parent, start) in processes.items():
        d = tmp_path / str(pid)
        d.mkdir()
        (d / "comm").write_text(comm + "\n")
        fields = ["S", str(parent)] + ["0"] * 17 + [str(int((start - BOOT) * os.sysconf("SC_CLK_TCK")))]
        (d / "stat").write_text("%d (%s) %s" % (pid, comm, " ".join(fields)))
    return str(tmp_path)


TREE = {30: ("bash", 20, LOGIN), 20: ("sshd-session", 10, LOGIN - 2), 10: ("sshd-session", 5, LOGIN - 2),
        5: ("sshd", 1, BOOT), 60: ("bash", 50, CHANGE + 3000), 50: ("sshd", 5, CHANGE + 3000)}


def test_the_chain_stops_at_the_processes_of_sshd(tmp_path):
    proc = _proc_tree(tmp_path, TREE)
    assert set(sessionkeys._sshd_chain(30, BOOT, proc)) == {20, 10, 5}
    assert sessionkeys._sshd_chain(999, BOOT, proc) == {}


def _sessions(rows, chains, journal):
    with mock.patch.object(sessionkeys, "_who_rows", return_value=rows), \
            mock.patch.object(sessionkeys, "_sshd_chain", side_effect=lambda pid, boot: chains.get(pid, {})), \
            mock.patch.object(filediff, "_journal", return_value=journal) as read:
        found = sessionkeys.Sessions()
        at = found.at(CHANGE)
        assert found.at(CHANGE) == at
    return at, read


ROW = ("root", "pts/0", 30, "192.0.2.5")
TEXT = "root (192.0.2.5, pts/0)"


def test_an_old_login_is_found_by_the_pid_of_its_sshd():
    journal = [_line(LOGIN, 10, FP_A), _line(LOGIN, 999, FP_B)]
    at, read = _sessions([ROW], {30: {10: LOGIN - 2}}, journal)
    assert at == {TEXT: [{"at": LOGIN, "user": "root", "method": "publickey", "key": FP_A}]}
    assert read.call_count == 1 and "_PID=10" in read.call_args[0][0] and "_UID=0" in read.call_args[0][0]


@pytest.mark.parametrize("journal", [
    [],
    [_line(LOGIN, 11, FP_B)],                                    # another process, same address
    [_line(LOGIN - 86400, 10, FP_B)],                            # an earlier process with this PID
    [_line(LOGIN, 10, FP_B, ip="192.0.2.9")],
    [_line(LOGIN, 10, FP_B, user="alice")],
    [_line(LOGIN, 10, FP_A), _line(LOGIN + 1, 10, FP_B)],        # two that disagree
])
def test_another_sessions_key_is_never_taken(journal):
    at, _read = _sessions([ROW], {30: {10: LOGIN - 2}}, journal)
    assert at == {TEXT: [None]}


def test_a_later_session_and_a_console_are_left_out():
    rows = [ROW, ("bob", "tty1", 70, ""), ("alice", "pts/1", 60, "192.0.2.7")]
    at, _read = _sessions(rows, {30: {10: LOGIN - 2}, 60: {50: CHANGE + 3000}},
                          [_line(LOGIN, 10, FP_A), _line(CHANGE + 3000, 50, FP_B, "192.0.2.7", "alice")])
    assert list(at) == [TEXT]


def test_a_host_without_sshd_in_the_journal_reads_the_end_of_the_log_file(tmp_path, monkeypatch):
    log = tmp_path / "auth.log"
    log.write_text("2026-12-31T08:00:00+00:00 h sshd[10]: Accepted publickey for root from 192.0.2.5 port 1 ssh2: "
                   "ED25519 %s\n2026-12-31T08:00:00+00:00 h x[10]: Accepted publickey for root from 192.0.2.5 port 1 "
                   "ssh2: ED25519 %s\n" % (FP_A, FP_B))
    monkeypatch.setattr("checks.security_auth.AUTH_LOG_FILES", [str(log)])
    monkeypatch.setattr(filediff, "_journal", lambda args: [])
    records = sessionkeys._records({10: LOGIN})
    assert [(r[1], r[5]) for r in records] == [(10, FP_A)]
    monkeypatch.setattr(filediff, "_journal", lambda args: ["x"] if "-n" in args else [])
    assert sessionkeys._records({10: LOGIN}) == []


def test_who_with_process_ids():
    out = ("root     pts/0        Jan  1 08:00   .        30 (192.0.2.5)\n"
           "bob      tty1         2027-01-01 08:00 old     70\n"
           "carol    pts/2        2027-01-01 08:00 00:05   80 (tmux(12).%0)\n")
    with mock.patch("checks.sessionkeys.subprocess.run", return_value=mock.Mock(returncode=0, stdout=out)):
        assert sessionkeys._who_rows() == [("root", "pts/0", 30, "192.0.2.5"), ("bob", "tty1", 70, "")]


def _account(home):
    return pwd.struct_passwd(("alice", "x", 1234, 1234, "", str(home), "/bin/sh"))


def test_comments_come_only_from_the_accounts_own_keys(tmp_path):
    (tmp_path / ".ssh").mkdir()
    long = "Jane\x1b[31m | \"Doe\"\u202e " + "x" * 500
    (tmp_path / ".ssh" / "authorized_keys").write_text(
        "# %s Nobody\nfrom=\"192.0.2.5\" %s %s\n%s Second Line\n%s\n" % (KEY_A, KEY_A, long, KEY_A, KEY_B))
    with mock.patch("checks.sessionkeys.pwd.getpwnam", return_value=_account(tmp_path)), \
            mock.patch.object(security_files, "sshd_key_settings", return_value={"files": []}):
        out = sessionkeys.comments_of({"alice": [FP_A, FP_B]})
    name = out["alice"][FP_A]
    assert name.startswith("Jane [31m Doe x") and len(name) <= 60 and name.isprintable() and "|" not in name
    assert out["alice"][FP_B] == ""
    assert "AAAA" not in json.dumps(out).replace(FP_A, "").replace(FP_B, "")


def test_the_helper_takes_only_accounts_and_fingerprints(tmp_path):
    with mock.patch.object(sessionkeys, "comments_of", return_value={}) as ask:
        answer = root_helper.handle(json.dumps({"op": "key_comments", "args": {"accounts": {"root": [FP_A]}}}))
    assert answer == {"ok": True, "data": {}} and ask.call_args[0][0] == {"root": [FP_A]}
    for args in ({}, {"accounts": []}, {"accounts": {"root": "x"}}, {"accounts": {}, "path": "/etc/shadow"}):
        assert not root_helper.handle(json.dumps({"op": "key_comments", "args": args}))["ok"]


def test_an_agent_without_root_asks_the_helper():
    with mock.patch("checks.sessionkeys.os.geteuid", return_value=999), \
            mock.patch("checks.sessionkeys.privileged", return_value={"root": {FP_A: "Jane Doe"}}) as ask:
        assert sessionkeys.names([{"user": "root", "key": FP_A}, {"user": "root", "key": ""}]) == {
            ("root", FP_A): "Jane Doe"}
    assert ask.call_args[0] == ("key_comments", {"accounts": {"root": [FP_A]}})


def test_the_finding_names_the_person(tmp_path):
    watched = tmp_path / "crontab"
    watched.write_text("1 * * * * root a\n")
    rows = [ROW, ("alice", "pts/1", 60, "192.0.2.7")]
    agent = object.__new__(security_files.FileChecks)
    with mock.patch.object(filediff, "who_and_when", return_value=("2027-01-01 10:00 UTC",
                                                                 [TEXT, "alice (192.0.2.7, pts/1)"])), \
            mock.patch.object(filediff, "epoch_of", return_value=CHANGE), \
            mock.patch.object(filediff, "managed_by", return_value=None), \
            mock.patch.object(filediff, "around", return_value=([], [])), \
            mock.patch.object(sessionkeys, "_who_rows", return_value=rows), \
            mock.patch.object(sessionkeys, "_sshd_chain",
                              side_effect=lambda pid, boot: {30: {10: LOGIN - 2}, 60: {50: LOGIN}}[pid]), \
            mock.patch.object(filediff, "_journal", return_value=[_line(LOGIN, 10, FP_A)]), \
            mock.patch.object(sessionkeys, "names", return_value={("root", FP_A): "Jane Doe"}):
        items = agent._describe_changes([str(watched)])
    mine, other = items[0]["logged_in"]
    assert mine.startswith('%s: "Jane Doe" publickey %s 20' % (TEXT, FP_A))
    assert other == "alice (192.0.2.7, pts/1): SSH login not found in the log"
    assert "Jane Doe" in _change_messages(items)


def test_a_login_around_the_change_gets_the_name_too():
    logins = [{"at": "10:00 UTC", "user": "root", "from": "192.0.2.5", "method": "publickey", "key": FP_A}]
    with mock.patch.object(sessionkeys, "names", return_value={("root", FP_A): "Jane Doe"}):
        assert sessionkeys.annotate([], logins, None, CHANGE) == []
    assert '%s "Jane Doe")' % FP_A in _change_messages([{"path": "/p", "logins": logins}])


def test_debian_13_writes_the_service_before_the_terminal():
    out = ("root     sshd pts/3   Jan  1 13:16   .           710 (192.0.2.5)\n"
           "root     sshd         Jan  1 13:17   ?           758 (192.0.2.5)\n")
    with mock.patch("checks.sessionkeys.subprocess.run", return_value=mock.Mock(returncode=0, stdout=out)):
        assert sessionkeys._who_rows() == [("root", "pts/3", 710, "192.0.2.5"), ("root", "sshd", 758, "192.0.2.5")]
    short = "root     sshd pts/3   Jan  1 13:16 (192.0.2.5)\n"
    with mock.patch("checks.filediff.subprocess.run", return_value=mock.Mock(returncode=0, stdout=short)):
        assert filediff._who() == ["root (192.0.2.5, pts/3)"]


def test_sessions_said_the_same_way_keep_every_key():
    rows = [("root", "sshd", 30, "192.0.2.5"), ("root", "sshd", 31, "192.0.2.5"), ("root", "sshd", 32, "192.0.2.5")]
    chains = {30: {10: LOGIN - 2}, 31: {11: LOGIN - 2}, 32: {12: LOGIN - 2}}
    with mock.patch.object(sessionkeys, "_who_rows", return_value=rows), \
            mock.patch.object(sessionkeys, "_sshd_chain", side_effect=lambda pid, boot: chains[pid]), \
            mock.patch.object(filediff, "_journal", return_value=[_line(LOGIN, 10, FP_A), _line(LOGIN, 11, FP_B),
                                                                 _line(LOGIN + 1, 12, FP_A)]), \
            mock.patch.object(sessionkeys, "names", return_value={}):
        out = sessionkeys.annotate(["root (192.0.2.5, sshd)"], [], sessionkeys.Sessions(), CHANGE)
    assert len(out) == 2 and FP_A in out[0] and FP_B in out[1]
