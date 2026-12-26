"""dnf is started without filelists (checks/dnf_cache.command)."""
import gzip
import os
import subprocess
import sys
import types

import pytest

from checks import dnf_cache


@pytest.fixture(autouse=True)
def _unprivileged(monkeypatch):
    monkeypatch.setattr(dnf_cache.os, "geteuid", lambda: 1000)


def test_dnf_runs_with_its_own_interpreter_and_without_filelists(tmp_path, monkeypatch):
    script = tmp_path / "dnf"
    script.write_text("#!/usr/libexec/platform-python\n")
    monkeypatch.setattr(dnf_cache.shutil, "which", lambda _: str(script))
    argv = dnf_cache.command()
    assert argv[0] == "/usr/libexec/platform-python" and argv[-1] == dnf_cache._LIGHT


def test_root_shares_the_system_cache_and_keeps_filelists(tmp_path, monkeypatch):
    script = tmp_path / "dnf"
    script.write_text("#!/usr/bin/python3\n")
    monkeypatch.setattr(dnf_cache.shutil, "which", lambda _: str(script))
    monkeypatch.setattr(dnf_cache.os, "geteuid", lambda: 0)
    assert dnf_cache.command() == ["dnf"]


def test_plain_dnf_where_the_interpreter_cannot_be_told(tmp_path, monkeypatch):
    for content in (b"\x7fELF\x02\x01", b"#!/bin/sh\n"):
        script = tmp_path / "dnf"
        script.write_bytes(content)
        monkeypatch.setattr(dnf_cache.shutil, "which", lambda _: str(script))
        assert dnf_cache.command() == ["dnf"]
    monkeypatch.setattr(dnf_cache.shutil, "which", lambda _: None)
    assert dnf_cache.command() == ["dnf"]


def test_wrapper_turns_filelists_off(tmp_path):
    pkg = tmp_path / "dnf"
    (pkg / "cli").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli" / "__init__.py").write_text("")
    (pkg / "sack.py").write_text("class Sack:\n    def load_repo(self, repo, **kw):\n        print(repo, sorted(kw.items()))\n")
    (pkg / "cli" / "main.py").write_text("from dnf.sack import Sack\n\ndef user_main(args, exit_code=False):\n"
                                         "    Sack().load_repo(args[0], load_filelists=True, load_updateinfo=True)\n")
    code = "import sys; sys.path.insert(1, %r)\n" % str(tmp_path) + dnf_cache._LIGHT.replace("import sys\n", "", 1)
    out = subprocess.run([sys.executable, "-I", "-c", code, "r"], stdout=subprocess.PIPE, check=True, universal_newlines=True)
    assert out.stdout.strip() == "r [('load_filelists', False), ('load_updateinfo', True)]"


def test_trim_removes_the_leftover_of_a_killed_dnf(tmp_path, monkeypatch):
    monkeypatch.setattr(dnf_cache.os, "geteuid", lambda: tmp_path.stat().st_uid or 1000)
    monkeypatch.setattr(dnf_cache, "_own_dir", lambda p: True)
    cache = tmp_path / dnf_cache.NAME
    cache.mkdir()
    for n in ("a.solv", "a-filenames.solvx", "a-filenames.solvx.fi9U0b", "repos.stamp"):
        (cache / n).write_text("")
    repodata = cache / "r-0123" / "repodata"
    repodata.mkdir(parents=True)
    for n in ("x-updateinfo.xml.gz", "x-updateinfo.xml.gz.orig", "x-updateinfo.xml.gz.new"):
        (repodata / n).write_text("")
    dnf_cache.trim(str(tmp_path))
    assert sorted(p.name for p in cache.iterdir()) == ["r-0123", "repos.stamp"]
    assert [p.name for p in repodata.iterdir()] == ["x-updateinfo.xml.gz"]


_ADVISORIES = (b'<?xml version="1.0" encoding="UTF-8"?>\n<updates>'
               b'<update type="security"><id>S-1</id><severity>Important</severity></update>'
               b'<update type="bugfix"><id>B-1</id></update></updates>\n')


def _load_updateinfo(tmp_path, monkeypatch, name="x-updateinfo.xml.gz", content=_ADVISORIES, solvx=False):
    """What libsolv would read, with _LIGHT in front of a faked dnf."""
    monkeypatch.setattr(os, "geteuid", lambda: tmp_path.stat().st_uid)     # the files belong to whoever runs dnf
    folder = tmp_path / "cache" / "r-0123" / "repodata"
    folder.mkdir(parents=True)
    path = folder / name
    opener = gzip.open if name.endswith(".gz") else open
    with opener(str(path), "wb") as f:
        f.write(content)
    if solvx:
        (tmp_path / "cache" / "r-updateinfo.solvx").write_bytes(b"")
    read = []

    class Sack:
        def load_repo(self, repo, **kw):
            with opener(str(path), "rb") as f:
                read.append(f.read())

    repo = types.SimpleNamespace(getId=lambda: "r", getCachedir=lambda: str(folder.parent),
                                 getMetadataPath=lambda kind: str(path))
    for module in ("dnf", "dnf.cli", "dnf.cli.main", "dnf.sack"):
        monkeypatch.setitem(sys.modules, module, types.ModuleType(module))
    sys.modules["dnf"].cli = sys.modules["dnf.cli"]
    sys.modules["dnf.cli"].main = sys.modules["dnf.cli.main"]
    sys.modules["dnf.cli.main"].user_main = lambda *a, **kw: Sack().load_repo(repo, load_updateinfo=True)
    sys.modules["dnf.sack"].Sack = Sack
    monkeypatch.setattr(sys, "path", list(sys.path))
    before = path.read_bytes()
    exec(dnf_cache._LIGHT, {})
    assert path.read_bytes() == before and [p.name for p in folder.iterdir()] == [name]
    return read[0]


@pytest.mark.parametrize("name", ["x-updateinfo.xml.gz", "x-updateinfo.xml"])
def test_libsolv_reads_the_security_advisories_only(tmp_path, monkeypatch, name):
    read = _load_updateinfo(tmp_path, monkeypatch, name)
    assert b"S-1" in read and b"Important" in read and b"B-1" not in read


@pytest.mark.parametrize("name, content, solvx", [
    ("x-updateinfo.xml.zst", _ADVISORIES, False),          # a compression it cannot write
    ("x-updateinfo.xml.gz", _ADVISORIES[:-20], False),      # cut off
    ("x-updateinfo.xml.gz", b"<other/>", False),            # not updateinfo
    ("x-updateinfo.xml.gz", _ADVISORIES, True),             # libsolv does not read it: a .solvx is there
])
def test_otherwise_libsolv_reads_the_original(tmp_path, monkeypatch, name, content, solvx):
    assert _load_updateinfo(tmp_path, monkeypatch, name, content, solvx) == content
