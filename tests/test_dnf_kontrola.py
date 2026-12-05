"""Kontrola aktualizaci na RHEL: chyba dnf nesmi znamenat "vse aktualni"."""
from unittest import mock


def _run(rc, out="", err=""):
    return mock.Mock(returncode=rc, stdout=out, stderr=err)


def _aktualizace(agent, odpovedi):
    agent.os_family = "rhel"
    agent.config = {"checks": {"security": {"check_system_updates": True}}}
    def beh(cmd, **kw):
        if "updateinfo" in cmd:
            return odpovedi.get("ui", _run(0))
        if cmd[:2] == ["rpm", "-q"]:
            return _run(1)
        return odpovedi["sec"] if "--security" in cmd else odpovedi["all"]
    with mock.patch("checks.security.subprocess.run", side_effect=beh) as run, \
         mock.patch.object(agent, "should_report", return_value=True):
        ev = [e for e in agent.check_security_metrics() if e["plugin"] == "agent_security_vulnerability_scan"]
    return ev, run


def test_chyba_dnf_nic_nehlasi(agent):
    ev, _ = _aktualizace(agent, {"sec": _run(1, err="Failed to download metadata for repo 'x'"), "all": _run(1)})
    assert ev == [], "chyba dnf se nesmi vydavat za OK"


def test_nedostupny_repozitar_se_preskoci_a_chyby_nejdou_do_journalu(agent):
    ev, run = _aktualizace(agent, {"sec": _run(0), "all": _run(0)})
    assert ev and ev[0]["status"] == "OK"
    for c in run.call_args_list:
        if c.args[0][0] != "dnf":
            continue
        assert "--setopt=skip_if_unavailable=True" in c.args[0]
        assert c.kwargs.get("stderr") is not None, "stderr se zachytava"


RADKY = "openssl.x86_64  1:3.0.7-28.el9  baseos\nkernel-core.x86_64  5.14.0-570.el9  baseos\nkernel-core.x86_64  5.14.0-570.el9  appstream\n"
UI = ("RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n"
      "RLSA-2026:2 Moderate/Sec.  kernel-core-5.14.0-570.el9.x86_64\n"
      "RLSA-2026:3 Critical/Sec.  kernel-core-5.14.0-570.el9.x86_64\n"
      "RLSA-2025:9 Critical/Sec.  glibc-2.34-1.el9.x86_64\n")   # glibc necekaji -> ignorovat


def test_zavaznost_podle_advisory(agent):
    ev, _ = _aktualizace(agent, {"sec": _run(100, RADKY), "all": _run(100, RADKY), "ui": _run(0, UI)})
    m = ev[0]["message"]
    assert ev[0]["status"] == "CRITICAL"
    assert "for 2 package(s): 1 Critical, 1 Important" in m
    assert m.index("kernel-core (Critical RLSA-2026:3)") < m.index("openssl (Important RLSA-2026:1)")
    assert "glibc" not in m and m.count("kernel-core") == 1


def test_jen_important_je_warning_jen_moderate_info(agent):
    ui = "RLSA-2026:1 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n"
    r = "openssl.x86_64  1:3.0.7-28.el9  baseos\n"
    ev, _ = _aktualizace(agent, {"sec": _run(100, r), "all": _run(100, r), "ui": _run(0, ui)})
    assert ev[0]["status"] == "WARNING"
    agent._dnf_cache = None
    ev, _ = _aktualizace(agent, {"sec": _run(100, r), "all": _run(100, r), "ui": _run(0, ui.replace("Important", "Moderate"))})
    assert ev[0]["status"] == "INFO"


def test_vysledek_se_drzi_v_cache(agent):
    ev, run = _aktualizace(agent, {"sec": _run(100, RADKY), "all": _run(100, RADKY), "ui": _run(0, UI)})
    ev2, run2 = _aktualizace(agent, {"sec": _run(1), "all": _run(1)})
    assert not any(c.args[0][0] == "dnf" for c in run2.call_args_list)
    assert ev2 and ev2[0]["message"] == ev[0]["message"]


def test_bezi_starsi_jadro_hlasi_restart(agent):
    from checks import security as sec
    with mock.patch("checks.security.subprocess.run", return_value=_run(0, "kernel-core-9.9.9-1.el9.x86_64  Fri 04 Dec 2026\n")), \
         mock.patch("checks.security.os.uname", return_value=mock.Mock(release="5.14.0-1.el9.x86_64")):
        assert sec._novejsi_jadro() == "9.9.9-1.el9.x86_64"
    with mock.patch("checks.security.subprocess.run", return_value=_run(0, "kernel-core-5.14.0-1.el9.x86_64  Fri\n")), \
         mock.patch("checks.security.os.uname", return_value=mock.Mock(release="5.14.0-1.el9.x86_64")):
        assert sec._novejsi_jadro() is None
