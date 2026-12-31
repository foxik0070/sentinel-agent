"""One connection, and so one helper process, for the questions of a cycle (root_helper.serve / _send)."""
import json
import os
import socket
import threading

import pytest

import root_helper


@pytest.fixture
def helper(monkeypatch, tmp_path):
    """A read socket served by the real serve(), one thread per connection; counts the connections."""
    path = str(tmp_path / "r.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(8)
    accepted = []

    def one(conn):
        with conn:
            root_helper.serve(conn, uids={os.getuid()})

    def accept():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            accepted.append(1)
            threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    monkeypatch.setattr(root_helper, "SOCKET", path)
    monkeypatch.setitem(root_helper.OPERATIONS, "listening", lambda: "l")
    monkeypatch.setitem(root_helper.OPERATIONS, "log_stat", lambda: "s")
    root_helper.forget_cycle()
    yield accepted
    root_helper.forget_cycle()
    server.close()


def _send(operation="listening"):
    return root_helper._send(operation, root_helper.SOCKET, 5, None)


def test_one_connection_for_a_cycle(helper):
    root_helper.next_cycle()
    assert [_send(), _send("log_stat"), _send("unknown"), _send()] == ["l", "s", None, "l"]
    assert len(helper) == 1
    root_helper.end_cycle()
    assert _send() == "l" and _send() == "l"
    assert len(helper) == 3                                    # outside a cycle: one each


def test_a_helper_that_ended_is_replaced(helper, monkeypatch):
    """An old instance (SESSION_AGE), or an older helper that answers one request per connection."""
    monkeypatch.setattr(root_helper, "SESSION_AGE", -1)
    root_helper.next_cycle()
    assert [_send(), _send(), _send()] == ["l", "l", "l"]
    assert len(helper) == 3


def test_an_idle_connection_is_given_up(helper, monkeypatch):
    monkeypatch.setattr(root_helper, "SESSION_IDLE", 0.05)
    root_helper.next_cycle()
    assert _send() == "l"
    threading.Event().wait(0.3)
    assert _send() == "l" and len(helper) == 2


def test_a_question_during_another_one_has_its_own_connection(helper):
    """The stop handler runs in the middle of whatever the main thread does."""
    root_helper.next_cycle()
    _send()
    with root_helper._session_lock:
        assert _send() == "l"
    assert _send() == "l" and len(helper) == 2


@pytest.mark.parametrize("kind", ["actions", "decoy", "updates"])
def test_the_other_sockets_answer_one_request(kind):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall((json.dumps({"op": "nothing"}) + "\n").encode())
        thread = threading.Thread(target=root_helper.serve, args=(theirs,),
                                  kwargs={"uids": {os.getuid()}, kind: True}, daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive() and json.loads(ours.recv(4096).decode())["error"] == "unknown operation"
