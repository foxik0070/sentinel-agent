"""A client that is gone must not leave the helper instance failed; Overwatch is judged by its own unit."""
import socket

import root_helper
from checks import selfprotect as sp


def _pair():
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)


def test_answer_to_a_client_that_left_is_one_line_not_an_exception(monkeypatch, capsys):
    server, client = _pair()
    monkeypatch.setitem(root_helper.OPERATIONS, "ping", lambda: "x" * 1000000)
    client.sendall(b'{"op": "ping"}\n')
    client.close()
    with server:
        root_helper.serve(server, uids={__import__("os").getuid()})
    assert "client went away" in capsys.readouterr().err


def test_silent_client_times_out_quietly(monkeypatch, capsys):
    class Silent:
        def settimeout(self, value):
            pass

        def getsockopt(self, *args):
            return __import__("struct").pack("3i", 1, 0, 0)

        def recv(self, size):
            raise socket.timeout()

    root_helper.serve(Silent(), uids={0})
    assert "no request" in capsys.readouterr().err


def test_reporter_is_held_to_refuse_stop_only_when_its_unit_declares_it(tmp_path):
    plain, strict = tmp_path / "a.service", tmp_path / "b.service"
    plain.write_text("[Unit]\n# RefuseManualStop=yes\nDescription=x\n")
    strict.write_text("[Unit]\nRefuseManualStop=yes\n")
    assert not sp.declares_refuse_manual_stop(str(plain)) and not sp.declares_refuse_manual_stop(str(tmp_path / "none"))
    assert sp.declares_refuse_manual_stop(str(strict))
    props = {"RefuseManualStop": "no"}
    assert sp.unit_problems(props) == ["RefuseManualStop is off"]
    assert sp.unit_problems(props, require_refuse_stop=False) == []
