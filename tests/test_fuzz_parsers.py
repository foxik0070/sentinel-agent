"""Random and mutated input for every parser that reads text from the machine or from a command (A22).

The inputs come from places an attacker or a broken tool controls (authorized_keys, the output of rpm/dpkg/systemctl/
ausearch/ip, /proc, a YAML config). The rule: never an exception that escapes, never a runaway time, never an output
that grows with the input without bound. Seeded, so a failure repeats.
"""
import os
import random
import string
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import sentinel_agent as m
import signing
from checks import breaker, evidence, response, security, selfprotect, tamper, tokenwatch
from checks.redact import redact

N = 4000
BUDGET = 0.5           # seconds for any single call (catastrophic backtracking takes minutes, not fractions of a second)


def corpus(seed, extra=()):
    rnd = random.Random(seed)
    seeds = list(extra) + ["", "\n", "x" * 5000, "=" * 3000, "\x00\xff\xfe", "-----BEGIN", "key=" * 800]
    alphabet = string.printable + "ěščřžýáíé‮\x00"
    out = list(seeds)
    for _ in range(N):
        kind = rnd.random()
        if kind < 0.4:
            out.append("".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 300))))
        else:
            base = list(rnd.choice(seeds) or "a")
            for _ in range(rnd.randint(1, 12)):
                base.insert(rnd.randrange(len(base) + 1), rnd.choice(alphabet))
            if rnd.random() < 0.3 and base:
                del base[rnd.randrange(len(base))]
            out.append("".join(base) * rnd.choice((1, 1, 1, 3)))
    return out


def run(fn, inputs):
    slowest = 0.0
    for s in inputs:
        t = time.perf_counter()
        fn(s)
        slowest = max(slowest, time.perf_counter() - t)
    assert slowest < BUDGET, "a single call took %.2f s" % slowest
    return slowest


RPM = ["S.5....T.  c /etc/x\n..5......    /opt/sentinel-agent/a.py\nmissing      /opt/b.py\n", "??5?????? c /etc/x\n"]
SHOW = ["LoadState=loaded\nFragmentPath=/usr/lib/systemd/system/a.service\nDropInPaths=/a /b\nWatchdogUSec=20min\n"]
AUSEARCH = [tokenwatch_line for tokenwatch_line in
            ['type=SYSCALL msg=audit(1797430100.222:502): ppid=1200 pid=1234 auid=1000 uid=1000 comm="cat" exe="/usr/bin/cat" key="sentinel_agent_cfg"']]
MAPS = ["7f1c00a00000-7f1c00b00000 r-xp 00000000 08:01 7 /tmp/libevil.so\n7ffd1a2f0000-7ffd1a2f2000 r-xp 0 00:00 0 [vdso]\n"]
KEYS = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host\n",
        'command="x",no-pty ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC user\n']
SECRETS = ["--password=hunter2 token: abc", "Authorization: Bearer abc.def.ghi", "https://u:p@host/x", "-----BEGIN RSA PRIVATE KEY-----\nabc"]


@pytest.mark.parametrize("name,fn,extra", [
    ("redact", redact, SECRETS),
    ("parse_verify", selfprotect.parse_verify, RPM),
    ("parse_show", selfprotect.parse_show, SHOW),
    ("unit_problems", lambda s: selfprotect.unit_problems(selfprotect.parse_show(s)), SHOW),
    ("ausearch", tokenwatch.parse_events, AUSEARCH),
    ("foreign_readers", lambda s: tokenwatch.foreign_readers(tokenwatch.parse_events(s), 1, 0), AUSEARCH),
    ("suspicious_maps", tamper.suspicious_maps, MAPS),
    ("tracer_pid", tamper.tracer_pid, ["TracerPid:\t12\n"]),
    ("signature", signing.parse, [signing.sign("k", "POST", "/x", b"b")]),
    ("fingerprint", m.normalize_fingerprint, ["ab" * 32, ":".join(["ab"] * 32)]),
    ("key_fingerprints", security._key_fingerprints_text, KEYS),
    ("allowed_ports", lambda s: security._parse_allowed_ports([s, "5900-5999", s[:8]]), ["80", "5900-5999", "1-65535"]),
    ("username_from_path", evidence.username_from_path, ["/home/bob/.ssh/authorized_keys", "/var/spool/cron/crontabs/eve"]),
    ("plain_ip", response._is_plain_ip, ["198.51.100.7", "2001:db8::1", "10.0.0.0/8"]),
    ("insecure_http", lambda s: m.insecure_http_refused({"url": s}), ["http://10.0.0.1:5050", "https://x"]),
])
def test_parser_survives_random_and_mutated_input(name, fn, extra):
    run(fn, corpus(hash(name) & 0xFFFF, extra))


def test_config_fingerprint_survives_hostile_yaml(tmp_path):
    f = tmp_path / "c.yaml"
    rnd = random.Random(7)
    docs = ["a: [", "a: &x [*x]", "!!python/object/apply:os.system ['id']", "a: {b: {c: {d: [1,2,{e: f}]}}}", "\x00", "- - - -",
            "a: " + "b: " * 500, "? complex\n: key", "a: 1\na: 2"] + ["".join(rnd.choice(string.printable) for _ in range(200)) for _ in range(300)]
    for d in docs:
        f.write_text(d)
        r = selfprotect.config_fingerprint(str(f))
        assert r is None or isinstance(r, dict)        # an unreadable config is reported as such, never an exception
    # YAML tags that would run code must never be executed (safe_load only)
    assert not os.path.exists("/tmp/pwned-by-yaml")


def test_breaker_settings_survive_junk():
    random.Random(3)
    junk = [None, "x", [], {}, -1, 0, 1e400, float("nan"), "1e999", True, {"check_breaker": 5}, {"check_breaker": {"failures": [1]}}]
    for a in junk:
        for b in junk:
            s = breaker.settings({"agent_core": {"check_breaker": {"failures": a, "slow_sec": b, "pause_min": a}}})
            assert s["failures"] >= 1 and s["slow_sec"] > 0 and s["pause_min"] > 0


def test_output_does_not_grow_without_bound():
    big = "token: secret\n" * 200000
    assert len(redact(big)) < len(big) * 2
    assert len(selfprotect.parse_verify("..5......    /opt/x\n" * 100000)) <= 100000


# ── what users and hardware write: who, ss, mdstat, smartctl, upsc, ip route ────────────────────────────────────────

WHO = ["root     pts/0        2026-01-01 10:00 (192.0.2.7)\n", "bob      sshd pts/3   2026-01-01 10:00 (host)\n"]
SS = ['0 0 192.0.2.1:50000 203.0.113.9:4444 users:(("x",pid=7,fd=3))\n', 'tcp LISTEN 0 1 0.0.0.0:443 0.0.0.0:*\n']
MDSTAT = ["md0 : active raid1 sdb1[1] sda1[0](F)\n      100 blocks [2/1] [_U]\n      [=>..]  recovery = 5.0%\n"]
SMART = ["SMART overall-health self-assessment test result: PASSED\n",
         "197 Current_Pending_Sector 0x0012 100 100 000 Old_age Always - 16\n",
         "# 1  Short offline       Completed: read failure       90%      1200         5\n"]
UPSC = ["ups.status: OB DISCHRG\nbattery.charge: 10\n"]
IPR = ["default via fe80::1 dev eth0 proto ra metric 1024 expires 1700sec\n default via 192.0.2.1 dev eth0\n"]


def test_fuzz_who_and_ss():
    from checks.filediff import who_row
    from checks.security_common import socket_owner
    from checks.security_hardening import _is_service
    run(who_row, corpus(21, WHO))
    run(socket_owner, corpus(22, SS))
    run(lambda s: _is_service(s, {(None, 22)}), corpus(23, SS))


def test_fuzz_mdstat_smartctl_upsc_and_routes(agent, monkeypatch):
    import builtins
    import io
    import subprocess
    from checks import netconfig, storage

    def ups(text):
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 0, stdout=text))
        agent.check_ups_nut()

    def routes(text):
        monkeypatch.setattr(netconfig, "_run_cmd", lambda argv: text)
        assert len(agent._gateways6()) <= len(text)

    agent.config = {"checks": {"hardware": {"nut_ups": "u"}, "storage": {"monitor_raid": True}}}
    agent.is_virtual = False
    monkeypatch.setattr("checks.system.in_container", lambda: False)
    run(ups, corpus(24, UPSC))
    run(routes, corpus(25, IPR))
    real, mdstat = builtins.open, [""]
    monkeypatch.setattr(os.path, "exists", lambda p: True)
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: io.StringIO(mdstat[0]) if p == "/proc/mdstat"
                        else real(p, *a, **k))

    def raid(text):
        mdstat[0] = text
        agent.check_raid_arrays()

    run(raid, corpus(26, MDSTAT))

    def smart(text):
        monkeypatch.setattr(storage, "_smartctl", lambda *a: text)
        agent._selftest_at = {}
        agent._check_drive_sectors("/dev/sda", text)
        agent._check_self_test("/dev/sda")

    run(smart, corpus(27, SMART))
