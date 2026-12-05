"""Kontroly pro stroje se sdilenym pristupem uzivatelu.

Tri veci, ktere na nich chybely: zatuhly pripojny bod, opakovana neuspesna
prihlaseni a zatez zpusobena konkretnim uzivatelem.

Spolecny motiv testu: zprava nesmi nest cislo, ktere se meni kazdy cyklus.
Delta filtr porovnava TEXT, takze "47 pokusu" a "48 pokusu" jsou pro nej dva
rozdilne nalezy a hlasily by se porad dokola.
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
    services_mod._TESTY_MOUNTU.clear()
    return agent


def _ismount(monkeypatch, chovani):
    monkeypatch.setattr(services_mod.os.path, "ismount", chovani)


def test_pripojeny_bod_je_ok(mounts, monkeypatch):
    _ismount(monkeypatch, lambda p: True)
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "OK"


def test_chybejici_bod_se_hlasi(mounts, monkeypatch):
    _ismount(monkeypatch, lambda p: False)
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "missing or detached" in ev[0]["message"]


def test_zatuhly_bod_se_hlasi_jinak_nez_chybejici(mounts, monkeypatch):
    """Pricina i naprava jsou jine, takze to nesmi splynout."""
    _ismount(monkeypatch, lambda p: time.sleep(30))
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "hung" in ev[0]["message"]
    assert "missing" not in ev[0]["message"]


def test_zatuhly_bod_NEzablokuje_kontrolu(mounts, monkeypatch):
    """Jadro cele opravy: stat() na zatuhlem svazku visi neprerusitelne."""
    _ismount(monkeypatch, lambda p: time.sleep(30))
    zacatek = time.time()
    ServicesChecks.check_mounts(mounts)
    assert time.time() - zacatek < 5, "kontrola se zasekla na zatuhlem svazku"


def test_zatuhly_bod_nespousti_vlakno_kazdy_cyklus(mounts, monkeypatch):
    """Zatuhle vlakno se ukoncit neda, takze se nesmi pridavat dalsi."""
    _ismount(monkeypatch, lambda p: time.sleep(30))
    for _ in range(3):
        mounts.last_reported_states = {}
        ServicesChecks.check_mounts(mounts)
    bezici = [v for v in services_mod._TESTY_MOUNTU.values() if v["vlakno"].is_alive()]
    assert len(bezici) == 1


def test_chyba_pri_testu_neni_pad(mounts, monkeypatch):
    def _vyhod(p):
        raise OSError("nelze")
    _ismount(monkeypatch, _vyhod)
    ev = ServicesChecks.check_mounts(mounts)
    assert ev and ev[0]["status"] == "CRITICAL"


def test_bez_konfigurace_nic(agent):
    agent.config = {"checks": {}}
    assert ServicesChecks.check_mounts(agent) == []


# --- neuspesna prihlaseni ---------------------------------------------------

@pytest.fixture
def sec(agent):
    agent.config = {"checks": {"security": {
        "auth_failures": {"enabled": True, "window_minutes": 60, "threshold": 3}}}}
    return agent


def _journal(monkeypatch, radky, kod=0):
    def falesny(cmd, **kw):
        return subprocess.CompletedProcess(cmd, kod, "\n".join(radky), "")
    monkeypatch.setattr(subprocess, "run", falesny)


# Dokumentacni adresy, zadna skutecna.
SELHANI = [
    "sshd[1]: Failed password for root from 192.0.2.5 port 22 ssh2",
    "sshd[2]: Failed password for root from 192.0.2.5 port 22 ssh2",
    "sshd[3]: Invalid user admin from 192.0.2.9 port 22",
    "sshd[4]: Accepted password for nekdo from 192.0.2.1 port 22 ssh2",
]


def test_vypnuto_ve_vychozim_stavu(agent):
    agent.config = {"checks": {"security": {}}}
    assert SecurityChecks.check_auth_failures(agent) == []


def test_pod_prahem_hlasi_ok(sec, monkeypatch):
    _journal(monkeypatch, SELHANI[:1])
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "OK"


def test_nad_prahem_se_hlasi(sec, monkeypatch):
    _journal(monkeypatch, SELHANI)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "WARNING"
    assert "Repeated failed logins" in ev[0]["message"]


def test_uspesne_prihlaseni_se_nepocita(sec, monkeypatch):
    _journal(monkeypatch, [SELHANI[3]] * 10)
    ev = SecurityChecks.check_auth_failures(sec)
    assert ev and ev[0]["status"] == "OK"


def test_zprava_nenese_presny_pocet(sec, monkeypatch):
    """Jinak by se nalez hlasil pri kazdem dalsim pokusu znovu."""
    _journal(monkeypatch, SELHANI)
    a = SecurityChecks.check_auth_failures(sec)[0]["message"]
    sec.last_reported_states = {}
    _journal(monkeypatch, SELHANI + [SELHANI[0]])
    b = SecurityChecks.check_auth_failures(sec)[0]["message"]
    assert a == b, "zprava se zmenila s poctem pokusu"


def test_zprava_se_zmeni_az_pri_zmene_radu(sec, monkeypatch):
    _journal(monkeypatch, SELHANI)
    maly = SecurityChecks.check_auth_failures(sec)[0]["message"]
    sec.last_reported_states = {}
    _journal(monkeypatch, SELHANI * 40)
    velky = SecurityChecks.check_auth_failures(sec)[0]["message"]
    assert maly != velky


def test_nejcastejsi_zdroj_ve_zprave(sec, monkeypatch):
    _journal(monkeypatch, SELHANI)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "192.0.2.5" in ev[0]["message"]


def test_rozsahy_jsou_vzestupne(sec):
    hranice = [h for h, _ in SecurityChecks.COUNT_BUCKETS if h is not None]
    assert hranice == sorted(hranice)
    assert SecurityChecks.COUNT_BUCKETS[-1][0] is None, "posledni rozsah musi byt otevreny"


def test_bucket_pokryva_vsechno(sec):
    for n in (0, 1, 9, 10, 49, 50, 99, 100, 499, 500, 10**6):
        assert SecurityChecks._bucket(n)


# --- zatez podle uzivatele --------------------------------------------------

@pytest.fixture
def syslo(agent):
    agent.config = {"checks": {"user_load": {
        "enabled": True, "cpu_percent": 150, "rss_mb": 1024,
        "ignore_users": ["root"]}}}
    return agent


PS = [
    "uzivatel1                        180.0  2097152",
    "uzivatel2                          1.0    65536",
    "root                             900.0  8388608",
]


def _ps(monkeypatch, radky):
    def falesny(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, "\n".join(radky), "")
    monkeypatch.setattr(subprocess, "run", falesny)


def test_user_load_vypnuto_ve_vychozim_stavu(agent):
    agent.config = {"checks": {}}
    assert SystemChecks.check_user_load(agent) == []


def test_uzivatel_nad_prahem_se_hlasi(syslo, monkeypatch):
    _ps(monkeypatch, PS)
    ev = SystemChecks.check_user_load(syslo)
    hlaseni = {e["target"]: e for e in ev}
    assert hlaseni["uzivatel1"]["status"] == "WARNING"
    # Uzivatel POD prahem se nehlasi vubec — jinak by se stav zakladal pro
    # kazdy ucet na stroji.
    assert "uzivatel2" not in hlaseni


def test_ignorovany_uzivatel_se_preskoci(syslo, monkeypatch):
    """Sluzebni ucet zere vykon opravnene."""
    _ps(monkeypatch, PS)
    ev = SystemChecks.check_user_load(syslo)
    assert "root" not in {e["target"] for e in ev}


def test_klic_je_na_uzivatele(syslo, monkeypatch):
    """Nalez se ma tykat jeho a sam se uzavrit, az prestane."""
    _ps(monkeypatch, PS)
    SystemChecks.check_user_load(syslo)
    assert any(k.startswith("user_load:uzivatel1") for k in syslo.last_reported_states)


def test_zprava_nenese_presne_cislo(syslo, monkeypatch):
    _ps(monkeypatch, PS)
    a = {e["target"]: e["message"] for e in SystemChecks.check_user_load(syslo)}
    syslo.last_reported_states = {}
    _ps(monkeypatch, ["uzivatel1                        185.0  2097152"])
    b = {e["target"]: e["message"] for e in SystemChecks.check_user_load(syslo)}
    assert a["uzivatel1"] == b["uzivatel1"], "zprava se zmenila s hodnotou"


def test_pokazeny_vystup_se_preskoci(syslo, monkeypatch):
    _ps(monkeypatch, ["", "neco", "uzivatel1 abc def"])
    assert SystemChecks.check_user_load(syslo) == []


def test_pamet_sama_staci_na_hlaseni(syslo, monkeypatch):
    _ps(monkeypatch, ["uzivatel3                          0.5  2097152"])
    ev = SystemChecks.check_user_load(syslo)
    assert ev and ev[0]["status"] == "WARNING"
    assert "memory" in ev[0]["message"]


# --- fail2ban po jailech ----------------------------------------------------

@pytest.fixture
def f2b(agent):
    agent.config = {"checks": {"security": {
        "fail2ban_stats": True, "fail2ban_threshold": 5}}}
    return agent


def _f2b_vystup(monkeypatch, jaily, bany):
    """Podstrci fail2ban-client: seznam jailu a pocty v nich."""
    def falesny(cmd, **kw):
        if cmd[:2] == ["fail2ban-client", "status"] and len(cmd) == 2:
            return subprocess.CompletedProcess(
                cmd, 0, "Status\n|- Jail list:\t%s\n" % ", ".join(jaily), "")
        if len(cmd) == 3:
            jail = cmd[2]
            return subprocess.CompletedProcess(
                cmd, 0, "Currently banned:\t%d\n" % bany.get(jail, 0), "")
        return subprocess.CompletedProcess(cmd, 1, "", "")
    monkeypatch.setattr(subprocess, "run", falesny)


def _f2b_event(ev):
    return next((e for e in ev
                 if e["plugin"] == "agent_security_firewall_fail2ban"), None)


def test_fail2ban_pod_prahem_je_ok(f2b, monkeypatch):
    _f2b_vystup(monkeypatch, ["sshd"], {"sshd": 1})
    e = _f2b_event(SecurityChecks.check_security_metrics(f2b))
    assert e and e["status"] == "OK"


def test_fail2ban_vypisuje_jaily(f2b, monkeypatch):
    """Drive byl videt jen celkovy pocet, ne co presne tlaci."""
    _f2b_vystup(monkeypatch, ["sshd", "nginx"], {"sshd": 10, "nginx": 0})
    e = _f2b_event(SecurityChecks.check_security_metrics(f2b))
    assert e and e["status"] == "WARNING"
    assert "sshd" in e["message"]
    assert "nginx" not in e["message"], "jail bez banu se vypisovat nema"


def test_fail2ban_zprava_nenese_presny_pocet(f2b, monkeypatch):
    _f2b_vystup(monkeypatch, ["sshd"], {"sshd": 10})
    a = _f2b_event(SecurityChecks.check_security_metrics(f2b))["message"]
    f2b.last_reported_states = {}
    _f2b_vystup(monkeypatch, ["sshd"], {"sshd": 11})
    b = _f2b_event(SecurityChecks.check_security_metrics(f2b))["message"]
    assert a == b, "zprava se zmenila s kazdym banem"


def test_fail2ban_prah_z_konfigurace(agent, monkeypatch):
    agent.config = {"checks": {"security": {
        "fail2ban_stats": True, "fail2ban_threshold": 100}}}
    _f2b_vystup(monkeypatch, ["sshd"], {"sshd": 50})
    e = _f2b_event(SecurityChecks.check_security_metrics(agent))
    assert e and e["status"] == "OK"


def test_fail2ban_jen_jedna_kontrola(f2b, monkeypatch):
    """Pridani detailu nesmi znamenat druhe hlaseni o temze."""
    _f2b_vystup(monkeypatch, ["sshd"], {"sshd": 10})
    ev = SecurityChecks.check_security_metrics(f2b)
    f2b_ev = [e for e in ev if "fail2ban" in e["plugin"]]
    assert len(f2b_ev) == 1


# --- stav se nesmi zakladat pro kazdy ucet na stroji -----------------------

PS_MNOHO = [
    "uzivatel1                        180.0  2097152",   # nad prahem
    "postfix                            0.1     8192",   # systemovy, nikdy ne
    "rpc                                0.0     4096",
    "slurm                              0.5    16384",
    "polkitd                            0.2    12288",
]


def test_pod_prahem_se_stav_nezaklada(syslo, monkeypatch):
    """Jinak by na stroji se sdilenym pristupem byly stovky klicu.

    Zakladal se stav pro KAZDY ucet vcetne systemovych, takze pri prvnim
    behu prisla narazova vlna hlaseni "v poradku" za ucty, ktere prah
    nikdy neprekroci.
    """
    _ps(monkeypatch, PS_MNOHO)
    ev = SystemChecks.check_user_load(syslo)
    klice = [k for k in syslo.last_reported_states if k.startswith("user_load:")]
    assert klice == ["user_load:uzivatel1"], klice
    assert [e["target"] for e in ev] == ["uzivatel1"]


def test_uzdraveni_se_hlasi_jen_komu_bylo_hlaseno(syslo, monkeypatch):
    _ps(monkeypatch, PS_MNOHO)
    SystemChecks.check_user_load(syslo)
    # Uzivatel prestal zatezovat.
    _ps(monkeypatch, ["uzivatel1                          1.0     8192"])
    ev = SystemChecks.check_user_load(syslo)
    assert len(ev) == 1
    assert ev[0]["status"] == "OK"
    assert "back within" in ev[0]["message"]


def test_po_uzdraveni_se_klic_zahodi(syslo, monkeypatch):
    """Stav nema rust o uzivatele, kteri uz problem nemaji."""
    _ps(monkeypatch, PS_MNOHO)
    SystemChecks.check_user_load(syslo)
    _ps(monkeypatch, ["uzivatel1                          1.0     8192"])
    SystemChecks.check_user_load(syslo)
    assert not [k for k in syslo.last_reported_states if k.startswith("user_load:")]


def test_uzdraveni_se_nehlasi_dvakrat(syslo, monkeypatch):
    _ps(monkeypatch, PS_MNOHO)
    SystemChecks.check_user_load(syslo)
    _ps(monkeypatch, ["uzivatel1                          1.0     8192"])
    SystemChecks.check_user_load(syslo)
    ev = SystemChecks.check_user_load(syslo)
    assert ev == []


# --- identifikace zdroje a klice ------------------------------------------

SELHANI_KLIC = [
    "sshd[1]: Failed publickey for root from 192.0.2.5 port 22 ssh2: RSA SHA256:AAAAbbbbCCCCddddEEEEffffGGGG",
    "sshd[2]: Failed publickey for root from 192.0.2.5 port 22 ssh2: RSA SHA256:AAAAbbbbCCCCddddEEEEffffGGGG",
    "sshd[3]: Failed password for admin from 192.0.2.5 port 22 ssh2",
    "sshd[4]: Invalid user test from 192.0.2.9 port 22",
]


def _bez_dig(monkeypatch):
    monkeypatch.setattr(SecurityChecks, "_reverzni_jmeno", staticmethod(lambda a: ""))


def test_odezva_klice_je_ve_zprave(sec, monkeypatch):
    """Rika, KTERY klic se zkousel — tentyz utocnik se pozna i z jine adresy."""
    _bez_dig(monkeypatch)
    _journal(monkeypatch, SELHANI_KLIC)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "SHA256:AAAAbbbbCCCCddddEEEEffffGGGG" in ev[0]["message"]


def test_cilovy_ucet_je_ve_zprave(sec, monkeypatch):
    _bez_dig(monkeypatch)
    _journal(monkeypatch, SELHANI_KLIC)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "Most targeted account" in ev[0]["message"]


def test_reverzni_jmeno_se_pripoji(sec, monkeypatch):
    monkeypatch.setattr(SecurityChecks, "_reverzni_jmeno",
                        staticmethod(lambda a: "stroj.priklad"))
    _journal(monkeypatch, SELHANI_KLIC)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "192.0.2.5 (stroj.priklad)" in ev[0]["message"]


def test_bez_reverzniho_jmena_zustane_adresa(sec, monkeypatch):
    _bez_dig(monkeypatch)
    _journal(monkeypatch, SELHANI_KLIC)
    ev = SecurityChecks.check_auth_failures(sec)
    assert "192.0.2.5" in ev[0]["message"]
    assert "(" not in ev[0]["message"].split("most from")[1].split(".")[0]


def test_zprava_zustava_stabilni_i_s_odezvou(sec, monkeypatch):
    """Pridani odezvy nesmi rozbit utlumeni opakovani."""
    _bez_dig(monkeypatch)
    _journal(monkeypatch, SELHANI_KLIC)
    a = SecurityChecks.check_auth_failures(sec)[0]["message"]
    sec.last_reported_states = {}
    _journal(monkeypatch, SELHANI_KLIC + [SELHANI_KLIC[0]])
    b = SecurityChecks.check_auth_failures(sec)[0]["message"]
    assert a == b


def test_dig_ma_pevny_timeout():
    """Bez timeoutu by nedostupny resolver zablokoval celou kontrolu."""
    import inspect
    src = inspect.getsource(SecurityChecks._reverzni_jmeno)
    assert "timeout=" in src
    assert "+time=" in src
    # Docstring o gethostbyaddr mluvi (vysvetluje, proc se nepouziva),
    # takze se hleda jen v KODU. Jinak by test hlasil vlastni dokumentaci.
    kod = src.split('"""')[-1] if src.count('"""') >= 2 else src
    assert "gethostbyaddr" not in kod


def test_dig_kdyz_chybi_neni_chyba(monkeypatch):
    def _vyhod(*a, **k):
        raise FileNotFoundError("dig")
    monkeypatch.setattr(subprocess, "run", _vyhod)
    assert SecurityChecks._reverzni_jmeno("192.0.2.5") == ""


def test_dig_prazdna_adresa():
    assert SecurityChecks._reverzni_jmeno("") == ""


def test_dig_preskoci_komentare(monkeypatch):
    def _falesny(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, ";; komentar\nstroj.priklad.\n", "")
    monkeypatch.setattr(subprocess, "run", _falesny)
    assert SecurityChecks._reverzni_jmeno("192.0.2.5") == "stroj.priklad"
