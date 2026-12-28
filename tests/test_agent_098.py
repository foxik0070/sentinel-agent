"""Who changed watched files, reorder against real change, and the private dnf metadata."""
import json
import os
import pwd
from unittest import mock

import pytest

from checks import dnf_cache, filediff
from checks.security_common import _change_messages

K1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb4cLVxBq2pUiyAZlNcjR3nXvTp1TqOeZ0q5rXq2b1A a@x"
K2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPb4cLVxBq2pUiyAZlNcjR3nXvTp1TqOeZ0q5rXq2b1B b@x"


def _snap(tmp_path, text, name="authorized_keys"):
    f = tmp_path / name
    f.write_text(text)
    return filediff.snapshot(str(f))


def test_reorder_only(tmp_path):
    out = filediff.diff(_snap(tmp_path, K1 + "\n" + K2 + "\n"), _snap(tmp_path, K2 + "\n" + K1 + "\n"))
    assert out["order"] and not (out["added"] or out["removed"] or out["changed"])


def test_added_and_removed_by_fingerprint_without_key_material(tmp_path):
    out = filediff.diff(_snap(tmp_path, K1 + "\n"), _snap(tmp_path, K2 + "\n"))
    assert out["added"][0].startswith("SHA256:") and out["added"][0].endswith("(b@x)")
    assert out["removed"][0].endswith("(a@x)") and "order" not in out
    assert "AAAAC3" not in json.dumps(out)


def test_changed_options_are_not_a_reorder(tmp_path):
    out = filediff.diff(_snap(tmp_path, 'from="192.0.2.1" ' + K1 + "\n"), _snap(tmp_path, K1 + "\n"))
    assert "order" not in out and out["changed"][0].startswith("options of SHA256:")


def test_order_of_one_key_with_two_options_matters(tmp_path):
    a, b = 'command="x" ' + K1 + "\n", 'command="y" ' + K1 + "\n"
    assert "order" not in filediff.diff(_snap(tmp_path, a + b), _snap(tmp_path, b + a))


def test_old_snapshot_claims_nothing(tmp_path):
    new = _snap(tmp_path, K2 + "\n" + K1 + "\n")
    assert "order" not in filediff.diff({"k": "keys", "v": new["v"]}, new)


def test_cron_reorder_but_not_around_variables_or_elsewhere(tmp_path):
    a, b = "1 * * * * root a\n", "2 * * * * root b\n"
    old, new = _snap(tmp_path, a + b, "c"), _snap(tmp_path, b + a, "c")
    assert filediff.diff(old, new, cron=True)["order"]
    assert "order" not in filediff.diff(old, new)                       # sudoers, PAM: order is meaning
    v = "PATH=/tmp\n"
    assert "order" not in filediff.diff(_snap(tmp_path, a + v, "c"), _snap(tmp_path, v + a, "c"), cron=True)


def test_cron_line_with_a_key_shows_a_fingerprint(tmp_path):
    out = filediff.diff(_snap(tmp_path, "\n", "c"), _snap(tmp_path, "@reboot root echo '%s' >> /x\n" % K1, "c"))
    assert "AAAAC3" not in out["added"][0] and "SHA256:" in out["added"][0]


def _proc(out):
    return mock.Mock(returncode=0, stdout=out)


def test_logins_and_ansible_from_the_journal():
    ssh = ("1766570000.1 h sshd[1]: Accepted publickey for root from 192.0.2.5 port 5 ssh2: ED25519 SHA256:abc\n"
           "1766570001.1 h sshd[1]: Failed password for root from 192.0.2.9 port 5 ssh2\n")
    ans = json.dumps({"SYSLOG_IDENTIFIER": "ansible-ansible.builtin.copy", "_UID": "0", "MESSAGE": "secret"}) + "\n"
    with mock.patch("checks.filediff.subprocess.run", side_effect=[_proc(ssh), _proc(ans)]) as run:
        logins, modules = filediff.around(1766570000)
    assert [(x["user"], x["from"], x["key"]) for x in logins] == [("root", "192.0.2.5", "SHA256:abc")]
    assert modules == ["copy"]
    assert all("_UID=0" in c[0][0] for c in run.call_args_list)
    text = _change_messages([{"path": "/p", "logins": logins, "ansible": modules, "order": True}])
    assert "192.0.2.5" in text and "copy" in text and "only the order" in text


def test_a_users_journal_record_is_no_ansible_and_odd_names_are_dropped():
    rows = [{"SYSLOG_IDENTIFIER": "ansible-copy", "_UID": "1000"},
            {"SYSLOG_IDENTIFIER": "ansible-copy (uid 0), x", "_UID": "0"},
            {"SYSLOG_IDENTIFIER": "ansible-a\nb", "_UID": "0"}]
    with mock.patch("checks.filediff.subprocess.run",
                    side_effect=[_proc(""), _proc("".join(json.dumps(r) + "\n" for r in rows))]):
        assert filediff.around(1766570000) == ([], [])


@pytest.mark.parametrize("sep", ["\x0c", "\r", "\u2028", "\x0b", "\x85"])
def test_only_newline_ends_a_line(tmp_path, sep):
    job_a, job_b = "1 * * * * root a", "2 * * * * root b"
    old = _snap(tmp_path, job_a + "\n" + job_b + "\n", "c")
    new = _snap(tmp_path, "#" + sep + job_a + "\n" + job_b + "\n", "c")
    out = filediff.diff(old, new, cron=True)
    assert "order" not in out and out["removed"] == [job_a]
    keys = _snap(tmp_path, "#" + sep + K1 + "\n")
    assert keys["v"] == [] and keys["l"] == []


def test_who_has_the_source_address():
    row = "root     pts/0        2026-12-24 10:00 (192.0.2.5)\n"
    with mock.patch("checks.filediff.subprocess.run", return_value=_proc(row)):
        assert filediff._who() == ["root (192.0.2.5, pts/0)"]


def test_dnf_cache_one_place_and_old_ones_removed(tmp_path):
    tmp, state = tmp_path / "tmp", tmp_path / "state"
    old = tmp / ("dnf-%s-xyz" % pwd.getpwuid(os.getuid()).pw_name)
    (old / "repo").mkdir(parents=True)
    state.mkdir()
    with mock.patch.object(dnf_cache, "_TMP", str(tmp)), mock.patch("checks.dnf_cache.os.geteuid", return_value=os.getuid() or 1), \
            mock.patch("checks.dnf_cache._own_dir", os.path.isdir), \
            mock.patch("checks.dnf_cache.pwd.getpwuid", return_value=pwd.getpwuid(os.getuid())), \
            mock.patch.object(dnf_cache, "_REPO_CONFIG", (str(tmp_path / "*.repo"),)):
        opts = dnf_cache.options(str(state))
        cache = state / "dnf-cache"
        assert "--setopt=cachedir=%s" % cache in opts and not old.exists()
        (cache / "a.solv").write_text("x")
        (cache / "a-filenames.solvx").write_text("x")
        (cache / "keep").mkdir()
        dnf_cache.trim(str(state))
        assert sorted(os.listdir(str(cache))) == ["keep", "repos.stamp"]
        (tmp_path / "new.repo").write_text("[x]")
        dnf_cache.options(str(state))
        assert not (cache / "keep").exists(), "another set of repositories starts from nothing"


def test_root_keeps_the_system_cache():
    with mock.patch("checks.dnf_cache.os.geteuid", return_value=0):
        assert dnf_cache.options("/var/lib/sentinel-agent") == []
