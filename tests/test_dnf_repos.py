"""Repositories of the update check: no key prompt, no key import, a repository that could not be loaded is reported,
and the keys the administrator accepted are used by the agent's private cache."""
import os
from unittest import mock

import pytest

from checks import dnf_cache

PENDING = "kernel.x86_64  5.14.0-700.el9  baseos\n"
ERR = ("Importing GPG key 0x00000000:\n"
       "Error: Failed to download metadata for repo 'example-repo': repomd.xml GPG signature verification error: "
       "Bad GPG signature\nIgnoring repositories: example-repo\n")


@pytest.fixture(autouse=True)
def _plain_dnf_argv(monkeypatch):
    monkeypatch.setattr(dnf_cache, "command", lambda: ["dnf"])


def _run(rc, out="", err=""):
    return mock.Mock(returncode=rc, stdout=out, stderr=err)


def _check(agent, err="", ui="", pending=""):
    agent.os_family = "rhel"
    agent.config = {"checks": {"security": {"check_system_updates": True}}}
    calls = []

    def fake(cmd, **kw):
        if cmd[0] != "dnf":
            return _run(1)
        calls.append((cmd, kw))
        if "updateinfo" in cmd:
            return _run(0, ui, err)
        return _run(100 if pending else 0, pending, err)

    agent._dnf_cache = None
    with mock.patch("checks.security.subprocess.run", side_effect=fake), \
            mock.patch.object(agent, "should_report", return_value=True):
        events = agent.check_security_metrics()
    found = {e["target"]: e for e in events if e["target"] in ("packages", "repositories")}
    # the server keeps one finding per host and check name
    assert len({e["plugin"] for e in found.values()}) == len(found)
    return found, calls


def test_dnf_cannot_ask_or_import(agent):
    _, calls = _check(agent, pending=PENDING)
    assert len(calls) == 3
    for cmd, kw in calls:
        assert "--assumeno" in cmd and "--setopt=assumeyes=False" in cmd
        assert "--errorlevel=3" in cmd and "-q" not in cmd, "-q would hide the warning about a skipped repository"
        assert kw["stdin"] == -3                                             # subprocess.DEVNULL
        assert kw["env"]["LC_ALL"] == "C.UTF-8"


@pytest.mark.parametrize("prompt", ["Is this ok [y/N]: ", "Is this ok [y/N]: Is this ok [y/N]: "])
def test_a_prompt_does_not_garble_the_advisory(agent, prompt):
    ui = prompt + "RLSA-2026:1 Important/Sec. kernel-5.14.0-700.el9.x86_64\n"
    found, _ = _check(agent, ui=ui, pending=prompt + PENDING)
    assert found["packages"]["message"].endswith("kernel (Important RLSA-2026:1)")


def test_a_repository_that_was_not_loaded_is_named_and_clears(agent):
    found, _ = _check(agent, err=ERR)
    repo = found["repositories"]
    assert repo["status"] == "INFO" and "example-repo (signature not verified)" in repo["message"]
    found, _ = _check(agent)
    assert found["repositories"]["status"] == "OK"


def test_other_repository_errors_and_odd_names(agent):
    err = ("Error: Failed to download metadata for repo 'b': Cannot prepare internal mirrorlist\n"
           "Ignoring repositories: b, a, <x>\n")
    message = _check(agent, err=err)[0]["repositories"]["message"]
    assert "not loaded: a, b." in message and "<x>" not in message


def test_the_skipped_repository_survives_a_restart(agent, tmp_path, monkeypatch):
    monkeypatch.setattr(dnf_cache, "options", lambda d: [])
    monkeypatch.setattr(dnf_cache, "trim", lambda d: None)
    agent.state_file, agent.agent_version = str(tmp_path / "state.json"), "1.0"
    first = _check(agent, err=ERR)[0]["repositories"]["message"]
    found, calls = _check(agent)
    assert calls == [] and found["repositories"]["message"] == first


# ── the administrator's accepted keys ──────────────────────────────────────
@pytest.fixture
def caches(tmp_path, monkeypatch):
    system, state = tmp_path / "system", tmp_path / "state"
    ring = system / "example-repo-0123" / "pubring"
    ring.mkdir(parents=True)
    (ring / "pubring.kbx").write_bytes(b"accepted")
    for p in (system, ring.parent, ring):
        p.chmod(0o755)
    (ring / "pubring.kbx").chmod(0o644)
    state.mkdir()
    monkeypatch.setattr(dnf_cache, "_SYSTEM_CACHE", str(system))
    monkeypatch.setattr(dnf_cache, "_TRUSTED_UID", os.getuid())
    monkeypatch.setattr(dnf_cache, "_TMP", str(tmp_path))
    monkeypatch.setattr(dnf_cache, "_own_dir", lambda p: os.path.isdir(p) and not os.path.islink(p))
    monkeypatch.setattr(dnf_cache.os, "geteuid", lambda: 1000)
    copy = state / dnf_cache.NAME / "example-repo-0123" / "pubring" / "pubring.kbx"
    return ring / "pubring.kbx", copy, lambda: dnf_cache.options(str(state))


def test_the_accepted_key_is_copied_and_follows_the_system(caches):
    source, copy, run = caches
    run()
    assert copy.read_bytes() == b"accepted"
    assert source.read_bytes() == b"accepted"
    source.write_bytes(b"rotated")
    run()
    assert copy.read_bytes() == b"rotated"
    source.unlink()                                    # trust withdrawn: the copy goes too
    run()
    assert not copy.exists()


@pytest.mark.parametrize("unsafe", ["writable file", "writable dir", "link", "owner", "large"])
def test_a_key_that_somebody_else_could_have_written_is_not_used(caches, monkeypatch, unsafe):
    source, copy, run = caches
    if unsafe == "writable file":
        source.chmod(0o666)
    elif unsafe == "writable dir":
        source.parent.chmod(0o777)
    elif unsafe == "link":
        os.rename(str(source), str(source) + ".real")
        os.symlink(str(source) + ".real", str(source))
    elif unsafe == "owner":
        monkeypatch.setattr(dnf_cache, "_TRUSTED_UID", os.getuid() + 1)
    else:
        source.write_bytes(b"x" * (dnf_cache._KEYRING_MAX + 1))
    run()
    assert not copy.exists()


def test_keys_kept_as_one_file_each_are_copied_and_follow_the_system(caches):
    """dnf built without gpgme (el10) keeps <KEYID>.pub files instead of a keyring."""
    source, copy, run = caches
    ring = source.parent
    source.unlink()
    for name in ("0123456789ABCDEF.pub", "FEDCBA9876543210.pub", "notes.txt", "x.pub"):
        (ring / name).write_bytes(name.encode())
        (ring / name).chmod(0o640)
    run()
    copies = copy.parent
    assert sorted(os.listdir(str(copies))) == ["0123456789ABCDEF.pub", "FEDCBA9876543210.pub"]
    assert (copies / "0123456789ABCDEF.pub").read_bytes() == b"0123456789ABCDEF.pub"
    (ring / "0123456789ABCDEF.pub").unlink()           # root dropped this key
    (ring / "FEDCBA9876543210.pub").chmod(0o666)       # and anybody could have written that one
    run()
    assert os.listdir(str(copies)) == []


def test_a_repository_root_no_longer_has_loses_its_key_files(caches):
    import shutil
    source, copy, run = caches
    (source.parent / "0123456789ABCDEF.pub").write_bytes(b"k")
    (source.parent / "0123456789ABCDEF.pub").chmod(0o640)
    run()
    assert (copy.parent / "0123456789ABCDEF.pub").exists()
    shutil.rmtree(str(source.parent.parent))
    run()
    assert os.listdir(str(copy.parent)) == []


def test_root_touches_no_keyring(caches, monkeypatch):
    _, copy, run = caches
    monkeypatch.setattr(dnf_cache.os, "geteuid", lambda: 0)
    assert run() == [] and not copy.exists()


@pytest.mark.parametrize("target,quiet", [("/usr/bin/dnf5", True), ("/usr/bin/dnf-3", False)])
def test_dnf5_gets_only_options_it_knows(monkeypatch, target, quiet):
    from checks import security_metrics as sm
    monkeypatch.setattr(sm.shutil, "which", lambda name: "/usr/bin/dnf")
    monkeypatch.setattr(sm.os.path, "realpath", lambda path: target)
    options = sm._dnf_options()
    assert ("-q" in options) is quiet
    assert any(o.startswith("--errorlevel") for o in options) is not quiet
    assert "--assumeno" in options
