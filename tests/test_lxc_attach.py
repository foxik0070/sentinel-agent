"""LXC runs lxc-attach from memory by design. The name proves nothing, only the content does."""
import os

import pytest

import root_helper


@pytest.fixture
def lxc(tmp_path, monkeypatch):
    installed, running = tmp_path / "lxc-attach", tmp_path / "exe"
    installed.write_bytes(b"ELF original")
    installed.chmod(0o755)
    monkeypatch.setattr(root_helper, "_IN_MEMORY", {"/memfd:lxc-attach": str(installed)})
    monkeypatch.setattr(root_helper.os, "readlink", lambda p: "/memfd:lxc-attach (deleted)")
    real = os.fstat

    def owned_by_root(fd):
        st = list(real(fd))
        st[4] = 0
        return os.stat_result(st)
    monkeypatch.setattr(root_helper.os, "fstat", owned_by_root)
    return installed, running


def test_the_same_program_is_the_installed_one(lxc):
    installed, running = lxc
    running.write_bytes(b"ELF original")
    assert root_helper._program_of(str(running)) == str(installed)


@pytest.mark.parametrize("content", [b"ELF original+", b"ELF Original", b""])
def test_another_program_under_that_name_is_reported(lxc, content):
    lxc[1].write_bytes(content)
    assert root_helper._program_of(str(lxc[1])) == "/memfd:lxc-attach (deleted)"


def test_an_installed_program_others_may_write_proves_nothing(lxc):
    installed, running = lxc
    running.write_bytes(b"ELF original")
    installed.chmod(0o777)
    assert root_helper._program_of(str(running)).startswith("/memfd:")


def test_without_the_program_or_the_right_to_read_it(lxc):
    installed, running = lxc
    assert root_helper._program_of(str(running)).startswith("/memfd:")      # the process has ended meanwhile
    running.write_bytes(b"ELF original")
    installed.unlink()
    assert root_helper._program_of(str(running)).startswith("/memfd:")
