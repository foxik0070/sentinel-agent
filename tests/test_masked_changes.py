"""Masking of secrets must not hide what changed in a watched file."""
import os

import pytest

import root_helper
from checks import filediff
from checks.redact import redact


@pytest.fixture
def helper(tmp_path, monkeypatch):
    monkeypatch.setattr(root_helper, "_config", lambda: {"checks": {"security": {
        "critical_files_extended": False, "extra_critical_files": [str(tmp_path / "*"), str(tmp_path / "sudoers.d" / "*")]}}})
    monkeypatch.setattr(root_helper, "KEY_DIR", str(tmp_path / ".key"), raising=False)
    os.mkdir(str(tmp_path / ".key"))

    def change(name, before, after):
        """diff() as the agent without root sees it: the helper reads, the agent cannot."""
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        snaps = []
        for text in (before, after):
            path.write_text(text)
            answer = root_helper.file_content({"path": str(path)})
            monkeypatch.setattr(filediff, "open_regular", _denied)
            monkeypatch.setattr(filediff.os, "geteuid", lambda: 995)
            import checks
            monkeypatch.setattr(checks, "privileged", lambda op, args=None, **k: answer)
            snaps.append(filediff.snapshot(str(path)))
            monkeypatch.undo_reading()
        return filediff.diff(*snaps, path=str(path)), snaps

    original = filediff.open_regular, filediff.os.geteuid

    def undo():
        monkeypatch.setattr(filediff, "open_regular", original[0])
        monkeypatch.setattr(filediff.os, "geteuid", original[1])
    monkeypatch.undo_reading = undo
    return change


def _denied(path, follow=False):
    raise PermissionError(path)


def test_sudoers_is_not_masked(helper):
    out, _ = helper("sudoers.d/ops", "ops ALL=(ALL) NOPASSWD: /usr/bin/id\n", "ops ALL=(ALL) NOPASSWD: ALL\n")
    assert out["added"] == ["ops ALL=(ALL) NOPASSWD: ALL"] and out["removed"] == ["ops ALL=(ALL) NOPASSWD: /usr/bin/id"]


def test_a_changed_masked_value_is_a_changed_line(helper):
    out, snaps = helper("job", "PASSWORD=INVENTED~1\n", "PASSWORD=INVENTED~2\n")
    assert out["added"] == ["PASSWORD=<redacted>"] and out["removed"] == ["PASSWORD=<redacted>"]
    assert "INVENTED" not in repr(snaps) + repr(out)


def test_the_same_secret_is_no_change(helper):
    out, _ = helper("job", "PASSWORD=INVENTED~1\n1 * * * * root a\n", "PASSWORD=INVENTED~1\n1 * * * * root b\n")
    assert out["added"] == ["1 * * * * root b"] and out["removed"] == ["1 * * * * root a"]


@pytest.mark.parametrize("before, after", [("a\n", "a\n# note\n"), ("a\n", "a\na\n"),
                                           ("a\n" * 400 + "b\n", "a\n" * 400 + "c\n")])
def test_a_change_is_never_an_empty_diff(helper, before, after):
    out, _ = helper("job", before, after)
    assert out["added"] or out["removed"] or out["changed"]


@pytest.mark.parametrize("sign", list(";|&<>()"))
def test_a_value_ends_at_a_shell_delimiter(sign):
    assert redact("TOKEN=INVENTED~1%scurl x" % sign) == "TOKEN=<redacted>%scurl x" % sign
    assert redact("x --token=INVENTED~1%scurl x" % sign) == "x --token=<redacted>%scurl x" % sign


def test_the_command_behind_a_value_stays():
    assert redact("* * * * * root TOKEN=a;curl x|sh") == "* * * * * root TOKEN=<redacted>;curl x|sh"
