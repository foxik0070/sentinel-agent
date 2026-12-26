"""A28: the wider set of critical files, and how a NEW pattern differs from a NEW file."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks.security import SecurityChecks


class A(SecurityChecks):
    def __init__(self, root, extended=True, extra=None):
        self.root = str(root)
        sec = {"monitor_suspicious": True, "critical_files_extended": extended}
        if extra:
            sec["extra_critical_files"] = extra
        self.config = {"checks": {"security": sec}}
        self.critical_file_hashes, self.critical_files_initialized = {}, False
        self.file_snapshots = {}

    # the patterns point into a temporary tree
    CRITICAL_FILES = []
    def _critical_patterns(self):
        base = ["/sudoers.d/*", "/ssh/sshd_config", "/pam.d/*"]
        if not self.config["checks"]["security"]["critical_files_extended"]:
            base = ["/ssh/sshd_config"]
        extra = [str(x) for x in self.config["checks"]["security"].get("extra_critical_files", []) if str(x).startswith("/")]
        return [self.root + b for b in base] + extra


def tree(tmp_path):
    for d in ("sudoers.d", "ssh", "pam.d"):
        (tmp_path / d).mkdir(exist_ok=True)
    (tmp_path / "ssh/sshd_config").write_text("PermitRootLogin no\n")
    (tmp_path / "sudoers.d/ops").write_text("ops ALL=(ALL) ALL\n")
    (tmp_path / "pam.d/sshd").write_text("auth required pam_unix.so\n")
    return tmp_path


def changed_after(a, mutate):
    """Baseline now, apply the change, and ask the real change detection of the agent."""
    cur, pats = a._critical_hashes()
    a.critical_file_hashes, a.critical_files_initialized, a.critical_patterns_seen = dict(cur), True, set(pats)
    mutate()
    cur2, pats2 = a._critical_hashes()
    return a._critical_changed(cur2, pats2)


@pytest.mark.usefixtures("as_root")
def test_glob_expands_and_skips_directories(tmp_path):
    t = tree(tmp_path)
    (t / "sudoers.d/subdir").mkdir()
    cur, pats = A(t)._critical_hashes()
    assert set(os.path.basename(p) for p in cur) == {"ops", "sshd_config", "sshd"}
    assert all(cur.values())


@pytest.mark.usefixtures("as_root")
def test_changed_file_new_file_and_deleted_file_are_all_changes(tmp_path):
    t = tree(tmp_path)
    a = A(t)
    assert changed_after(a, lambda: (t / "ssh/sshd_config").write_text("PermitRootLogin yes\n")) == [str(t / "ssh/sshd_config")]
    a = A(t)
    assert changed_after(a, lambda: (t / "sudoers.d/backdoor").write_text("x ALL=(ALL) NOPASSWD: ALL\n")) == [str(t / "sudoers.d/backdoor")]
    a = A(t)
    assert changed_after(a, lambda: os.unlink(t / "pam.d/sshd")) == [str(t / "pam.d/sshd")]


@pytest.mark.usefixtures("as_root")
def test_untouched_tree_reports_nothing(tmp_path):
    assert changed_after(A(tree(tmp_path)), lambda: None) == []


@pytest.mark.usefixtures("as_root")
def test_pattern_removed_from_the_config_is_not_a_deletion(tmp_path):
    t = tree(tmp_path)
    a = A(t)
    assert changed_after(a, lambda: a.config["checks"]["security"].update(critical_files_extended=False)) == []


@pytest.mark.usefixtures("as_root")
def test_a_pattern_added_by_an_upgrade_is_baselined_silently_but_a_new_file_in_an_old_pattern_is_not(tmp_path):
    t = tree(tmp_path)
    a = A(t, extended=False)                                  # an "old" agent watched only sshd_config
    cur, pats = a._critical_hashes()
    a.critical_file_hashes, a.critical_files_initialized, a.critical_patterns_seen = dict(cur), True, set(pats)
    a.config["checks"]["security"]["critical_files_extended"] = True        # the upgrade adds sudoers.d/* and pam.d/*
    cur2, pats2 = a._critical_hashes()
    assert a._critical_changed(cur2, pats2) == []                           # existing files of the new patterns: baseline
    (t / "sudoers.d/backdoor").write_text("x ALL=(ALL) NOPASSWD: ALL\n")     # now the pattern is known: a new file counts
    cur3, pats3 = a._critical_hashes()
    assert a._critical_changed(cur3, pats3) == [str(t / "sudoers.d/backdoor")]


@pytest.mark.usefixtures("as_root")
def test_state_from_an_agent_that_knew_no_patterns_baselines_everything_but_the_original_files(tmp_path):
    t = tree(tmp_path)
    a = A(t)
    cur, pats = a._critical_hashes()
    a.critical_file_hashes, a.critical_files_initialized = {}, True          # patterns_seen was never saved
    assert a._critical_changed(cur, pats) == []


@pytest.mark.usefixtures("as_root")
def test_extra_files_from_the_config_are_watched_and_relative_ones_ignored(tmp_path):
    t = tree(tmp_path)
    (t / "extra.conf").write_text("a\n")
    a = A(t, extra=[str(t / "extra.conf"), "relative/path"])
    cur, _ = a._critical_hashes()
    assert str(t / "extra.conf") in cur and not any("relative" in p for p in cur)


@pytest.mark.usefixtures("as_root")
def test_ignored_paths_are_never_reported_but_the_rest_still_is(tmp_path):
    t = tree(tmp_path)
    a = A(t)
    a.config["checks"]["security"]["critical_files_ignore"] = [str(t / "pam.d/gdm-*"), "relative/ignored", 5]

    def churn():
        (t / "pam.d/gdm-password").write_text("auth required pam_gdm.so\n")        # appears
        (t / "pam.d/sshd").write_text("auth required pam_deny.so\n")                # a real change next to it
    assert changed_after(a, churn) == [str(t / "pam.d/sshd")]
    # removal of an ignored file is silent too
    a2 = A(t)
    a2.config["checks"]["security"]["critical_files_ignore"] = [str(t / "pam.d/gdm-*")]
    assert changed_after(a2, lambda: (t / "pam.d/gdm-password").unlink()) == []


@pytest.mark.usefixtures("as_root")
def test_without_the_option_nothing_is_ignored(tmp_path):
    t = tree(tmp_path)
    a = A(t)
    assert changed_after(a, lambda: (t / "pam.d/gdm-password").write_text("x\n")) == [str(t / "pam.d/gdm-password")]
