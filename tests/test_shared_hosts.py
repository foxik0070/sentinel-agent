"""Checks for hosts with shared user access.

Three things they were missing: a hung mount point, repeated failed logins
and load caused by a particular user.

Common theme of the tests: a message must not carry a number that changes
every cycle. The delta filter compares TEXT, so "47 attempts" and "48
attempts" are two different findings and would be reported endlessly.
"""
import subprocess
import time

import pytest

from checks import services as services_mod
from checks.security import SecurityChecks
from checks.services import ServicesChecks
from checks.system import SystemChecks


# --- zatuhly pripojny bod ---------------------------------------------------

@pytest.fixture
def mounts(agent):
    agent.config = {"checks": {"mounts": [{"path": "/sdilene", "severity": "CRITICAL"}],
                               "mount_timeout_seconds": 0.3}}
    agent.flap_counts = {}
    services_mod._MOUNT_TESTS.clear()
    return agent


def _ismount(monkeypatch, behaviour):
    monkeypatch.setattr(services_mod.os.path, "ismount", behaviour)


def test_mounted_point_is_ok(mounts, monkeypatch):
    _ismount(monkeypatch, lambda p: True)
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "OK"


def test_missing_mount_point_is_reported(mounts, monkeypatch):
    _ismount(monkeypatch, lambda p: False)
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "missing or detached" in ev[0]["message"]


def test_hung_mount_reported_differently_from_missing(mounts, monkeypatch):
    """Cause and remedy differ, so the two must not merge."""
    _ismount(monkeypatch, lambda p: time.sleep(30))
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "hung" in ev[0]["message"]
    assert "missing" not in ev[0]["message"]


def test_hung_mount_does_NOT_block_check(mounts, monkeypatch):
    """The core of the fix: stat() on a hung mount blocks uninterruptibly."""
    _ismount(monkeypatch, lambda p: time.sleep(30))
    start = time.time()
    ServicesChecks.check_mounts(mounts)
    assert time.time() - start < 5, "the check got stuck on a hung mount"


def test_hung_mount_does_not_start_thread_every_cycle(mounts, monkeypatch):
    """A hung thread cannot be stopped, so no more must be added."""
    _ismount(monkeypatch, lambda p: time.sleep(30))
    for _ in range(3):
        mounts.last_reported_states = {}
        ServicesChecks.check_mounts(mounts)
    running = [v for v in services_mod._MOUNT_TESTS.values() if v["thread"].is_alive()]
    assert len(running) == 1


def test_error_during_test_is_not_a_crash(mounts, monkeypatch):
    def _raise_oserror(p):
        raise OSError("nelze")
    _ismount(monkeypatch, _raise_oserror)
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "CRITICAL"


def test_no_config_nothing(agent):
    agent.config = {"checks": {}}
    assert ServicesChecks.check_mounts(agent) == []


# --- neuspesna prihlaseni ---------------------------------------------------

@pytest.fixture
def sec(agent):
    agent.config = {"checks": {"security": {
        "auth_failures": {"enabled": True, "window_minutes": 60, "threshold": 3}}}}
    return agent


def _journal(monkeypatch, lines, code=0):
    def fake_run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, code, "\n".join(lines), "")
    monkeypatch.setattr(subprocess, "run", fake_run)


# Dokumentacni adresy, zadna skutecna.
FAILURES = [
    "sshd[1]: Failed password for root from 192.0.2.5 port 22 ssh2",
    "sshd[2]: Failed password for root from 192.0.2.5 port 22 ssh2",
    "sshd[3]: Invalid user admin from 192.0.2.9 port 22",
    "sshd[4]: Accepted password for nekdo from 192.0.2.1 port 22 ssh2",
]


def test_disabled_by_default(agent):
    agent.config = {"checks": {"security": {}}}
    assert SecurityChecks.check_auth_failures(agent) == []


def test_below_threshold_reports_ok(sec, monkeypatch):
    _journal(monkeypatch, FAILURES[:1])
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "OK"


def test_above_threshold_is_reported(sec, monkeypatch):
    _journal(monkeypatch, FAILURES)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "WARNING"
    assert "Repeated failed logins" in ev[0]["message"]


def test_successful_login_not_counted(sec, monkeypatch):
    _journal(monkeypatch, [FAILURES[3]] * 10)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "OK"


def test_message_has_no_exact_count(sec, monkeypatch):
    """Otherwise the finding would be reported again with every attempt."""
    _journal(monkeypatch, FAILURES)
    a = SecurityChecks.check_auth_failures(sec)[0]["message"]
    sec.last_reported_states = {}
    _journal(monkeypatch, FAILURES + [FAILURES[0]])
    b = SecurityChecks.check_auth_failures(sec)[0]["message"]
    assert a == b, "the message changed with the attempt count"


def test_message_changes_only_with_magnitude(sec, monkeypatch):
    _journal(monkeypatch, FAILURES)
    small = SecurityChecks.check_auth_failures(sec)[0]["message"]
    sec.last_reported_states = {}
    _journal(monkeypatch, FAILURES * 40)
    big = SecurityChecks.check_auth_failures(sec)[0]["message"]
    assert small != big


def test_most_frequent_source_in_message(sec, monkeypatch):
    _journal(monkeypatch, FAILURES)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "192.0.2.5" in ev[0]["message"]


def test_ranges_are_ascending(sec):
    bound = [h for h, _ in SecurityChecks.COUNT_BUCKETS if h is not None]
    assert bound == sorted(bound)
    assert SecurityChecks.COUNT_BUCKETS[-1][0] is None, "the last range must be open"


def test_bucket_covers_everything(sec):
    for n in (0, 1, 9, 10, 49, 50, 99, 100, 499, 500, 10**6):
        assert SecurityChecks._bucket(n)


# --- zatez podle uzivatele --------------------------------------------------

@pytest.fixture
def sysload(agent):
    agent.config = {"checks": {"user_load": {
        "enabled": True, "cpu_percent": 150, "rss_mb": 1024,
        "ignore_users": ["root"]}}}
    agent._user_cpu = (0.0, {})
    _clock[0] = 0
    return agent


PS = [
    "user1                        180.0  2097152",
    "user2                          1.0    65536",
    "root                             900.0  8388608",
]


_clock = [0]


def _ps(monkeypatch, lines):
    """"user percent KiB" lines: every round measures 100 s in which new processes used `percent` CPU seconds."""
    def usage():
        _clock[0] += 100
        return float(_clock[0]), {"%d-%d" % (_clock[0], n): (user, float(cpu), float(kib))
                                  for n, (user, cpu, kib) in enumerate(line.split() for line in lines)}
    monkeypatch.setattr(SystemChecks, "_user_usage", staticmethod(usage))


def test_user_load_disabled_by_default(agent):
    agent.config = {"checks": {}}
    assert SystemChecks.check_user_load(agent) == []


def test_user_above_threshold_is_reported(sysload, monkeypatch):
    _ps(monkeypatch, PS)
    ev = SystemChecks.check_user_load(sysload)
    reports = {e["target"]: e for e in ev}
    assert reports["user1"]["status"] == "WARNING"
    # A user BELOW the threshold is not reported at all — otherwise state would
    # be created for every account on the machine.
    assert "user2" not in reports


def test_ignored_user_is_skipped(sysload, monkeypatch):
    """Sluzebni ucet zere vykon opravnene."""
    _ps(monkeypatch, PS)
    ev = SystemChecks.check_user_load(sysload)
    assert "root" not in {e["target"] for e in ev}


def test_key_is_per_user(sysload, monkeypatch):
    """The finding should concern that user and close by itself when they stop."""
    _ps(monkeypatch, PS)
    SystemChecks.check_user_load(sysload)
    assert any(k.startswith("user_load:user1") for k in sysload.last_reported_states)


def test_message_has_no_exact_number(sysload, monkeypatch):
    _ps(monkeypatch, PS)
    a = {e["target"]: e["message"] for e in SystemChecks.check_user_load(sysload)}
    sysload.last_reported_states = {}
    _ps(monkeypatch, ["user1                        185.0  2097152"])
    b = {e["target"]: e["message"] for e in SystemChecks.check_user_load(sysload)}
    assert a["user1"] == b["user1"], "the message changed with the value"


def test_broken_output_is_skipped(sysload, monkeypatch):
    monkeypatch.setattr(subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "\nneco\n1 user1 abc def", ""))
    assert SystemChecks.check_user_load(sysload) == []


def test_memory_alone_triggers_report(sysload, monkeypatch):
    _ps(monkeypatch, ["uzivatel3                          0.5  2097152"])
    ev = SystemChecks.check_user_load(sysload)
    assert ev and ev[0]["status"] == "WARNING"
    assert "memory" in ev[0]["message"]


# --- fail2ban per jail ------------------------------------------------------

@pytest.fixture
def f2b(agent):
    agent.config = {"checks": {"security": {
        "fail2ban_stats": True, "fail2ban_threshold": 5}}}
    return agent


def _f2b_output(monkeypatch, jail_names, bans):
    """Podstrci fail2ban-client: seznam jailu a pocty v nich."""
    def fake_run(cmd, **kw):
        if cmd[:2] == ["fail2ban-client", "status"] and len(cmd) == 2:
            return subprocess.CompletedProcess(
                cmd, 0, "Status\n|- Jail list:\t%s\n" % ", ".join(jail_names), "")
        if len(cmd) == 3:
            jail = cmd[2]
            return subprocess.CompletedProcess(
                cmd, 0, "Currently banned:\t%d\n" % bans.get(jail, 0), "")
        return subprocess.CompletedProcess(cmd, 1, "", "")
    monkeypatch.setattr(subprocess, "run", fake_run)


def _f2b_event(ev):
    return next((e for e in ev
                 if e["plugin"] == "agent_security_firewall_fail2ban"), None)


def test_fail2ban_below_threshold_is_ok(f2b, monkeypatch):
    _f2b_output(monkeypatch, ["sshd"], {"sshd": 1})
    e = _f2b_event(SecurityChecks.check_security_metrics(f2b))
    assert e and e["status"] == "OK"


def test_fail2ban_lists_jails(f2b, monkeypatch):
    """Previously only the total was visible, not what exactly is under pressure."""
    _f2b_output(monkeypatch, ["sshd", "nginx"], {"sshd": 10, "nginx": 0})
    e = _f2b_event(SecurityChecks.check_security_metrics(f2b))
    assert e and e["status"] == "WARNING"
    assert "sshd" in e["message"]
    assert "nginx" not in e["message"], "a jail without bans must not be listed"


def test_fail2ban_message_has_no_exact_count(f2b, monkeypatch):
    _f2b_output(monkeypatch, ["sshd"], {"sshd": 10})
    a = _f2b_event(SecurityChecks.check_security_metrics(f2b))["message"]
    f2b.last_reported_states = {}
    _f2b_output(monkeypatch, ["sshd"], {"sshd": 11})
    b = _f2b_event(SecurityChecks.check_security_metrics(f2b))["message"]
    assert a == b, "the message changed with every ban"


def test_fail2ban_threshold_from_config(agent, monkeypatch):
    agent.config = {"checks": {"security": {
        "fail2ban_stats": True, "fail2ban_threshold": 100}}}
    _f2b_output(monkeypatch, ["sshd"], {"sshd": 50})
    e = _f2b_event(SecurityChecks.check_security_metrics(agent))
    assert e and e["status"] == "OK"


def test_fail2ban_only_one_check(f2b, monkeypatch):
    """Adding detail must not mean a second report of the same thing."""
    _f2b_output(monkeypatch, ["sshd"], {"sshd": 10})
    ev = SecurityChecks.check_security_metrics(f2b)
    f2b_ev = [e for e in ev if "fail2ban" in e["plugin"]]
    assert len(f2b_ev) == 1


# --- state must not be created for every account on the machine ------------

PS_MANY = [
    "user1                        180.0  2097152",   # nad prahem
    "postfix                            0.1     8192",   # systemovy, nikdy ne
    "rpc                                0.0     4096",
    "slurm                              0.5    16384",
    "polkitd                            0.2    12288",
]


def test_below_threshold_no_state_created(sysload, monkeypatch):
    """Otherwise a host with shared access would have hundreds of keys.

    State used to be created for EVERY account including system ones, so the
    first run brought a burst of "back to normal" reports for accounts that
    never exceed the threshold.
    """
    _ps(monkeypatch, PS_MANY)
    ev = SystemChecks.check_user_load(sysload)
    keys = [k for k in sysload.last_reported_states if k.startswith("user_load:")]
    assert keys == ["user_load:user1"], keys
    assert [e["target"] for e in ev] == ["user1"]


def test_recovery_reported_only_where_reported(sysload, monkeypatch):
    _ps(monkeypatch, PS_MANY)
    SystemChecks.check_user_load(sysload)
    # The user stopped loading the machine.
    _ps(monkeypatch, ["user1                          1.0     8192"])
    ev = SystemChecks.check_user_load(sysload)
    assert len(ev) == 1
    assert ev[0]["status"] == "OK"
    assert "back within" in ev[0]["message"]


def test_key_dropped_after_recovery(sysload, monkeypatch):
    """State must not grow with users who no longer have a problem."""
    _ps(monkeypatch, PS_MANY)
    SystemChecks.check_user_load(sysload)
    _ps(monkeypatch, ["user1                          1.0     8192"])
    SystemChecks.check_user_load(sysload)
    assert not [k for k in sysload.last_reported_states if k.startswith("user_load:")]


def test_recovery_not_reported_twice(sysload, monkeypatch):
    _ps(monkeypatch, PS_MANY)
    SystemChecks.check_user_load(sysload)
    _ps(monkeypatch, ["user1                          1.0     8192"])
    SystemChecks.check_user_load(sysload)
    ev = SystemChecks.check_user_load(sysload)
    assert ev == []


# --- identifikace zdroje a klice ------------------------------------------

FAILURE_KEY = [
    "sshd[1]: Failed publickey for root from 192.0.2.5 port 22 ssh2: RSA SHA256:AAAAbbbbCCCCddddEEEEffffGGGG",
    "sshd[2]: Failed publickey for root from 192.0.2.5 port 22 ssh2: RSA SHA256:AAAAbbbbCCCCddddEEEEffffGGGG",
    "sshd[3]: Failed password for admin from 192.0.2.5 port 22 ssh2",
    "sshd[4]: Invalid user test from 192.0.2.9 port 22",
]


def _no_dig(monkeypatch):
    monkeypatch.setattr(SecurityChecks, "_reverse_name", staticmethod(lambda a: ""))


def test_key_fingerprint_is_in_message(sec, monkeypatch):
    """Tells WHICH key was tried — the same attacker is recognised from another address."""
    _no_dig(monkeypatch)
    _journal(monkeypatch, FAILURE_KEY)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "SHA256:AAAAbbbbCCCCddddEEEEffffGGGG" in ev[0]["message"]


def test_target_account_is_in_message(sec, monkeypatch):
    _no_dig(monkeypatch)
    _journal(monkeypatch, FAILURE_KEY)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "Most targeted account" in ev[0]["message"]


def test_reverse_name_is_appended(sec, monkeypatch):
    monkeypatch.setattr(SecurityChecks, "_reverse_name",
                        staticmethod(lambda a: "host.example"))
    _journal(monkeypatch, FAILURE_KEY)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "192.0.2.5 (host.example)" in ev[0]["message"]


def test_without_reverse_name_address_stays(sec, monkeypatch):
    _no_dig(monkeypatch)
    _journal(monkeypatch, FAILURE_KEY)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "192.0.2.5" in ev[0]["message"]
    assert "(" not in ev[0]["message"].split("most from")[1].split(".")[0]


def test_message_stays_stable_with_fingerprint(sec, monkeypatch):
    """Adding the fingerprint must not break suppression of repeats."""
    _no_dig(monkeypatch)
    _journal(monkeypatch, FAILURE_KEY)
    a = SecurityChecks.check_auth_failures(sec)[0]["message"]
    sec.last_reported_states = {}
    _journal(monkeypatch, FAILURE_KEY + [FAILURE_KEY[0]])
    b = SecurityChecks.check_auth_failures(sec)[0]["message"]
    assert a == b


def test_dig_has_fixed_timeout():
    """Without a timeout an unreachable resolver would block the whole check."""
    import inspect
    src = inspect.getsource(SecurityChecks._reverse_name)
    assert "timeout=" in src
    assert "+time=" in src
    # The docstring mentions gethostbyaddr (it explains why it is not used),
    # so only the CODE is searched. Otherwise the test would flag its own docs.
    code = src.split('"""')[-1] if src.count('"""') >= 2 else src
    assert "gethostbyaddr" not in code


def test_missing_dig_is_not_an_error(monkeypatch):
    def _raise_oserror(*a, **k):
        raise FileNotFoundError("dig")
    monkeypatch.setattr(subprocess, "run", _raise_oserror)
    assert SecurityChecks._reverse_name("192.0.2.5") == ""


def test_dig_empty_address():
    assert SecurityChecks._reverse_name("") == ""


def test_dig_skips_comments(monkeypatch):
    def _fake_run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, ";; komentar\nhost.example.\n", "")
    monkeypatch.setattr(subprocess, "run", _fake_run)
    assert SecurityChecks._reverse_name("192.0.2.5") == "host.example"


def test_trusted_source_is_reported(sec, monkeypatch):
    """A failed login from a management host is a problem too — not ignored."""
    sec.config["checks"]["security"]["root_login_ignore_ips"] = ["192.0.2.5"]
    _journal(monkeypatch, FAILURES)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "WARNING"


def test_custom_ignore_ips(sec, monkeypatch):
    sec.config["checks"]["security"]["auth_failures"]["ignore_ips"] = ["192.0.2.5", "192.0.2.9"]
    _journal(monkeypatch, FAILURES * 3)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "OK"


# A client with several keys in its agent: other keys are refused, then the right one gets in.
PASSTHROUGH = [
    "sshd-session[100]: Failed publickey for root from 192.0.2.4 port 1 ssh2: ED25519 SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "sshd-session[100]: Failed publickey for root from 192.0.2.4 port 1 ssh2: ED25519 SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "sshd-session[100]: Failed publickey for root from 192.0.2.4 port 1 ssh2: RSA SHA256:ccccccccccccccccccccccccccccccccccccccccccc",
    "sshd-session[100]: Accepted publickey for root from 192.0.2.4 port 1 ssh2: RSA SHA256:ddddddddddddddddddddddddddddddddddddddddddd",
]


def test_rejected_keys_before_success_are_not_failures(sec, monkeypatch):
    _journal(monkeypatch, PASSTHROUGH * 5)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "OK"


def test_real_failure_with_key_owner(sec, monkeypatch, tmp_path):
    import base64, hashlib
    blob = b"\x00\x00\x00\x0bssh-ed25519" + b"x" * 36
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    lines = ["sshd-session[%d]: Failed publickey for root from 192.0.2.7 port 1 ssh2: ED25519 %s" % (200 + i, fingerprint)
             for i in range(5)]
    _journal(monkeypatch, lines)
    monkeypatch.setattr(SecurityChecks, "_authorized_key_fingerprints",
                        staticmethod(lambda: {fingerprint: ("jnovak", "Jan Novak (laptop)")}))
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "WARNING"
    assert "Jan Novak (laptop), authorized for account jnovak" in ev[0]["message"]


@pytest.mark.usefixtures("as_root")
def test_fingerprint_like_ssh_keygen(tmp_path, monkeypatch):
    import base64, hashlib, glob as _g
    blob = b"\x00\x00\x00\x0bssh-ed25519" + b"y" * 36
    auth_keys = tmp_path / "authorized_keys"
    auth_keys.write_text('from="10.0.0.1" ssh-ed25519 %s Jan Novak\n' % base64.b64encode(blob).decode())
    from checks import filediff
    real_read = filediff.read_keys_file
    monkeypatch.setattr(filediff, "read_keys_file", lambda p: real_read(str(auth_keys) if p == "/root/.ssh/authorized_keys" else p))
    monkeypatch.setattr(_g, "glob", lambda pat: [])
    m = SecurityChecks._authorized_key_fingerprints()
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert m[fingerprint] == ("root", "Jan Novak")
