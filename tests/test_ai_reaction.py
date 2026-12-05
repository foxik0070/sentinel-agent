"""Reakce na bezici AI procesy: ukonceni.

Vychozi stav je VYPNUTO a vychozi rezim dry_run, takze se nesmi stat nic,
dokud to spravce vedome nezapne. Testy drzi hlavne tyhle branky a ochranu
proti zamene PID.
"""
import os
import signal

import pytest

from checks import response


def _sezeni(pid=4242, user="nekdo", tool="Claude Code", category="cli"):
    return {"pid": pid, "user": user, "tool": tool, "category": category}


def _cfg(**pb):
    z = {"enabled": True}
    z.update(pb)
    return {"playbooks": {"ai_processes": z}}


# --- rezim na reakci --------------------------------------------------------

def test_vychozi_rezim_je_dry_run():
    assert response.mode_of({}) == "dry_run"
    assert response.mode_of({}, "ai_processes") == "dry_run"


def test_rezim_reakce_prebije_globalni():
    cfg = {"mode": "execute", "playbooks": {"ai_processes": {"mode": "dry_run"}}}
    assert response.mode_of(cfg) == "execute"
    assert response.mode_of(cfg, "ai_processes") == "dry_run"


def test_rezim_reakce_muze_byt_ostrejsi():
    cfg = {"mode": "dry_run", "playbooks": {"ai_processes": {"mode": "execute"}}}
    assert response.mode_of(cfg, "ai_processes") == "execute"


def test_globalni_plati_kdyz_reakce_svuj_nema():
    cfg = {"mode": "propose", "playbooks": {"ai_processes": {"enabled": True}}}
    assert response.mode_of(cfg, "ai_processes") == "propose"


def test_preklep_v_rezimu_padne_na_dry_run():
    """Preklep nesmi vest k tomu, ze se neco spusti."""
    cfg = {"playbooks": {"ai_processes": {"mode": "exec"}}}
    assert response.mode_of(cfg, "ai_processes") == "dry_run"


def test_jina_reakce_neni_ovlivnena():
    cfg = {"mode": "dry_run", "playbooks": {"ai_processes": {"mode": "execute"}}}
    assert response.mode_of(cfg, "compromised_account") == "dry_run"


# --- plan -------------------------------------------------------------------

def test_vypnuto_ve_vychozim_stavu():
    plan = response.build_ai_plan([_sezeni()], "host", {})
    assert plan["steps"] == []
    assert any("neni zapnuta" in s for s in plan["skipped"])


def test_zapnuta_reakce_slozi_plan():
    plan = response.build_ai_plan([_sezeni()], "host", _cfg())
    assert len(plan["steps"]) == 1
    assert plan["steps"][0]["pid"] == 4242


def test_kategorie_api_se_neukoncuje():
    """U api se proces pozna jen podle spojeni — riziko omylu je nejvetsi."""
    plan = response.build_ai_plan([_sezeni(category="api")], "host", _cfg())
    assert plan["steps"] == []


@pytest.mark.parametrize("kat", ["cli", "runtime", "mcp"])
def test_vybrane_kategorie_se_ukoncuji(kat):
    plan = response.build_ai_plan([_sezeni(category=kat)], "host", _cfg())
    assert len(plan["steps"]) == 1


def test_kategorie_lze_zuzit():
    sezeni = [_sezeni(pid=1001, category="cli"), _sezeni(pid=1002, category="runtime")]
    plan = response.build_ai_plan(sezeni, "host", _cfg(categories=["cli"]))
    assert [s["pid"] for s in plan["steps"]] == [1001]


def test_neznama_kategorie_se_hlasi():
    plan = response.build_ai_plan([_sezeni()], "host", _cfg(categories=["vymyslena"]))
    assert any("neznama kategorie" in s for s in plan["skipped"])


def test_pid_jedna_se_neukoncuje_nikdy():
    plan = response.build_ai_plan([_sezeni(pid=1)], "host", _cfg())
    assert plan["steps"] == []
    assert any("nikdy" in s for s in plan["skipped"])


def test_agent_neukonci_sam_sebe():
    """Jinak by reakce nedobehla a nic by se nezapsalo."""
    plan = response.build_ai_plan([_sezeni(pid=os.getpid())], "host", _cfg())
    assert plan["steps"] == []
    assert any("agent sam" in s for s in plan["skipped"])


def test_sezeni_spravce_se_taky_ukonci():
    """Zadano bylo 'vsechny bez vyjimky' — vcetne vlastniho sezeni."""
    plan = response.build_ai_plan([_sezeni(user="root"), _sezeni(pid=99, user="admin")],
                                  "host", _cfg())
    assert len(plan["steps"]) == 2


def test_nesmyslny_pid_se_preskoci():
    plan = response.build_ai_plan([{"pid": None, "category": "cli"},
                                   {"pid": "abc", "category": "cli"}], "host", _cfg())
    assert plan["steps"] == []


def test_prazdna_sezeni():
    plan = response.build_ai_plan([], "host", _cfg())
    assert plan["steps"] == []
    assert any("zadne bezici" in s for s in plan["skipped"])


# --- provedeni --------------------------------------------------------------

def test_dry_run_nic_nespusti(monkeypatch):
    zabito = []
    monkeypatch.setattr(os, "kill", lambda p, s: zabito.append((p, s)))
    plan = response.build_ai_plan([_sezeni()], "host", _cfg())
    v = response.apply_ai_plan(plan, _cfg())
    assert zabito == []
    assert v["executed"] is False
    assert "dry_run" in v["refused"]
    assert v["would"]


def test_log_only_taky_nic(monkeypatch):
    zabito = []
    monkeypatch.setattr(os, "kill", lambda p, s: zabito.append((p, s)))
    cfg = _cfg(mode="log_only")
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    response.apply_ai_plan(plan, cfg)
    assert zabito == []


def test_prazdny_plan_se_odmitne():
    v = response.apply_ai_plan({"steps": [], "skipped": ["nic"]}, _cfg())
    assert v["executed"] is False
    assert "prazdny" in v["refused"]


def _zive(monkeypatch, ticks_podle_pid, zabito):
    """Podstrci cas startu a os.kill."""
    monkeypatch.setattr(response, "_proc_start_ticks",
                        lambda pid: ticks_podle_pid.get(pid))

    def _kill(pid, sig):
        zabito.append((pid, sig))
        if sig == signal.SIGKILL:
            ticks_podle_pid[pid] = None
    monkeypatch.setattr(os, "kill", _kill)


def test_execute_ukonci_sigterm_pak_sigkill(monkeypatch):
    zabito = []
    _zive(monkeypatch, {4242: 12345}, zabito)
    cfg = _cfg(mode="execute", grace_seconds=0)
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert [s for _, s in zabito] == [signal.SIGTERM, signal.SIGKILL]
    assert v["executed"] is True


def test_sigterm_staci_kdyz_proces_skonci(monkeypatch):
    zabito = []
    ticks = {4242: 12345}

    monkeypatch.setattr(response, "_proc_start_ticks", lambda pid: ticks.get(pid))

    def _kill(pid, sig):
        zabito.append((pid, sig))
        ticks[pid] = None          # skonci sam po SIGTERM
    monkeypatch.setattr(os, "kill", _kill)

    cfg = _cfg(mode="execute")
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert [s for _, s in zabito] == [signal.SIGTERM]
    assert "SIGTERM" in v["steps"][0]["out"]


def test_recyklovany_pid_se_NEUKONCI(monkeypatch):
    """Nejdulezitejsi test: mezi detekci a zasahem se PID muze recyklovat.

    Bez overeni by zasah dopadl na uplne jiny proces.
    """
    zabito = []
    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "user": "u", "tool": "t",
         "start_ticks": 12345}]}
    # Proces na tom PID uz ma jiny cas startu — je to nekdo jiny.
    _zive(monkeypatch, {4242: 99999}, zabito)
    cfg = _cfg(mode="execute")
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert zabito == [], "zasah dopadl na recyklovany PID"
    assert "jinemu procesu" in v["steps"][0]["out"]


def test_jiz_skonceny_proces_neni_chyba(monkeypatch):
    zabito = []
    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "start_ticks": 12345}]}
    _zive(monkeypatch, {}, zabito)
    v = response.apply_ai_plan(plan, _cfg(mode="execute"), grace=0)
    assert zabito == []
    assert v["steps"][0]["rc"] == 0
    assert "nebezi" in v["steps"][0]["out"]


def test_bez_opravneni_se_zapise(monkeypatch):
    monkeypatch.setattr(response, "_proc_start_ticks", lambda pid: 12345)

    def _kill(pid, sig):
        raise PermissionError("nelze")
    monkeypatch.setattr(os, "kill", _kill)

    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "start_ticks": 12345}]}
    v = response.apply_ai_plan(plan, _cfg(mode="execute"), grace=0)
    assert v["steps"][0]["rc"] == 1
    assert "opravneni" in v["steps"][0]["out"]


def test_plan_bez_casu_startu_se_provede(monkeypatch):
    """Kdyz se cas startu nepodarilo zjistit, overeni se preskoci."""
    zabito = []
    _zive(monkeypatch, {4242: 12345}, zabito)
    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "start_ticks": None}]}
    response.apply_ai_plan(plan, _cfg(mode="execute"), grace=0)
    assert zabito, "bez znameho casu startu se ma ukoncit"


# --- cas startu -------------------------------------------------------------

def test_cas_startu_vlastniho_procesu():
    assert response._proc_start_ticks(os.getpid()) is not None


def test_cas_startu_neexistujiciho_pidu():
    assert response._proc_start_ticks(999999) is None


def test_cas_startu_nesmyslneho_vstupu():
    assert response._proc_start_ticks("abc") is None


def test_jmeno_procesu_se_zavorkou_nerozbije_parsovani(monkeypatch, tmp_path):
    """Jmeno procesu je v zavorkach a muze zavorky i mezery obsahovat."""
    import builtins
    skutecny = builtins.open

    # starttime je 22. pole; za jmenem procesu zacina pole 3, tedy index 19.
    data = b"7 ((ne) hodne divne jmeno) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 54321 0"

    class _F:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return data

    def _open(cesta, *a, **kw):
        if str(cesta).startswith("/proc/7/stat"):
            return _F()
        return skutecny(cesta, *a, **kw)

    monkeypatch.setattr(builtins, "open", _open)
    assert response._proc_start_ticks(7) == 54321


# --- zprava uzivateli -------------------------------------------------------

KROKY = [{"tool": "Claude Code", "pid": 4242, "category": "cli", "user": "nekdo"},
         {"tool": "Ollama", "pid": 5151, "category": "runtime", "user": "nekdo"}]


def test_zprava_je_anglicky():
    t = response.ai_notice("host", KROKY, "support@example.org")
    assert "SECURITY NOTICE" in t
    assert "not permitted" in t


def test_zprava_obsahuje_nastroje_a_pidy():
    t = response.ai_notice("host", KROKY, "support@example.org")
    assert "Claude Code" in t and "4242" in t
    assert "Ollama" in t and "5151" in t


def test_zprava_obsahuje_host_a_kontakt():
    t = response.ai_notice("stroj-abc", KROKY, "support@example.org")
    assert "stroj-abc" in t
    assert "support@example.org" in t


def test_kontakt_ma_zalohu_kdyz_neni_nastaven():
    """V repozitari nesmi byt zadny konkretni kontakt."""
    t = response.ai_notice("host", KROKY, "")
    assert "system administrator" in t


def test_zadny_konkretni_kontakt_ve_zdrojaku():
    import os.path
    zdroj = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "checks", "response.py"), encoding="utf-8").read()
    # Konkretni kontakt nesmi byt v kodu, bere se z konfigurace.
    assert "support@" not in zdroj.replace("support@example", "")


def test_zprava_rika_ze_prace_mohla_byt_ztracena():
    """Uzivatel ma vedet, ze mu neco mohlo zmizet."""
    t = response.ai_notice("host", KROKY, "x")
    assert "unsaved work" in t


def test_zprava_bez_kroku():
    t = response.ai_notice("host", [], "x")
    assert "(none)" in t


# --- terminaly --------------------------------------------------------------

WHO = """nekdo    pts/3        2026-12-01 08:00 (192.0.2.5)
jiny     pts/4        2026-12-01 08:01 (192.0.2.6)
nekdo    tty1         2026-12-01 08:02
nekdo    neco;rm      2026-12-01 08:03
"""


def test_terminaly_jen_dotceneho_uzivatele(monkeypatch):
    import subprocess as sp
    monkeypatch.setattr(response.subprocess, "run",
                        lambda *a, **k: sp.CompletedProcess(a, 0, WHO, ""))
    assert response.user_ttys("nekdo") == ["/dev/pts/3", "/dev/tty1"]


def test_nesmyslne_jmeno_terminalu_se_zahodi(monkeypatch):
    """Jmeno se sklada do cesty, takze se overuje tvar."""
    import subprocess as sp
    monkeypatch.setattr(response.subprocess, "run",
                        lambda *a, **k: sp.CompletedProcess(a, 0, WHO, ""))
    assert not any("rm" in t for t in response.user_ttys("nekdo"))


def test_terminaly_kdyz_who_selze(monkeypatch):
    def _vyhod(*a, **k):
        raise OSError("neni")
    monkeypatch.setattr(response.subprocess, "run", _vyhod)
    assert response.user_ttys("nekdo") == []


def test_zapis_odmitne_obycejny_soubor(tmp_path):
    f = tmp_path / "neni-terminal"
    f.write_text("")
    duvod = response.write_to_tty(str(f), "ahoj")
    assert duvod and "znakove zarizeni" in duvod


def test_zapis_odmitne_ciziho_vlastnika(tmp_path):
    """Zprava nesmi skoncit na cizim terminalu."""
    duvod = response.write_to_tty("/dev/null", "ahoj", ocekavane_uid=999999)
    assert duvod and "nepatri" in duvod


def test_zapis_na_znakove_zarizeni_projde():
    assert response.write_to_tty("/dev/null", "ahoj") is None


def test_zapis_neexistujici_cesta():
    duvod = response.write_to_tty("/dev/urcite-neexistuje", "ahoj")
    assert duvod is not None


def test_zapis_pouziva_nofollow():
    """Symlink by jinak svedl zapis na jiny soubor."""
    import inspect
    src = inspect.getsource(response.write_to_tty)
    assert "O_NOFOLLOW" in src
    assert "O_NONBLOCK" in src


# --- kdy se zprava posila ---------------------------------------------------

def test_dry_run_zpravu_neposila(monkeypatch):
    poslano = []
    monkeypatch.setattr(response, "write_to_tty",
                        lambda c, t, ocekavane_uid=None: poslano.append(c))
    monkeypatch.setattr(response, "user_ttys", lambda u: ["/dev/pts/9"])
    cfg = _cfg()
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    response.apply_ai_plan(plan, cfg)
    assert poslano == [], "v dry_run se nic neukoncilo, takze se nema co hlasit"


def test_execute_zpravu_posle(monkeypatch):
    poslano = []
    _zive(monkeypatch, {4242: 1}, [])
    monkeypatch.setattr(response, "write_to_tty",
                        lambda c, t, ocekavane_uid=None: poslano.append((c, t)) or None)
    monkeypatch.setattr(response, "user_ttys", lambda u: ["/dev/pts/9"])
    cfg = _cfg(mode="execute", support_contact="support@example.org")
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert len(poslano) == 1
    assert "SECURITY NOTICE" in poslano[0][1]
    assert v["notified"][0]["user"] == "nekdo"


def test_notify_user_false_vypne_zpravu(monkeypatch):
    poslano = []
    _zive(monkeypatch, {4242: 1}, [])
    monkeypatch.setattr(response, "write_to_tty",
                        lambda c, t, ocekavane_uid=None: poslano.append(c))
    monkeypatch.setattr(response, "user_ttys", lambda u: ["/dev/pts/9"])
    cfg = _cfg(mode="execute", notify_user=False)
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    response.apply_ai_plan(plan, cfg, grace=0)
    assert poslano == []


def test_bez_terminalu_neni_chyba(monkeypatch):
    """Proces mohl bezet z davky nebo z odhlaseneho sezeni."""
    _zive(monkeypatch, {4242: 1}, [])
    monkeypatch.setattr(response, "user_ttys", lambda u: [])
    cfg = _cfg(mode="execute")
    plan = response.build_ai_plan([_sezeni()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert v["notified"][0]["out"] == "zadny terminal"


# --- uzavreni nalezu, kdyz neni co ukoncit ----------------------------------

def _agent_s_reakci(agent, povolene):
    agent.config = {"response": {"playbooks": {"ai_processes": {"enabled": True, "mode": "dry_run"}}}}
    agent.hostname = "h"
    agent._allowed_tools = povolene


def test_po_povoleni_nastroje_se_nalez_uzavre(agent):
    """Driv: prazdny plan = navrat bez hlaseni, posledni WARNING zustal
    ve stavu agenta a re-afirmace ho posilala kazdou minutu navzdy."""
    _agent_s_reakci(agent, set())
    e = agent._ai_reaction([_sezeni(user="foxik")])
    assert e and e[0]["status"] == "WARNING"
    _agent_s_reakci(agent, {"Claude Code"})
    e = agent._ai_reaction([_sezeni(user="foxik")])
    assert e and e[0]["status"] == "OK", "nalez se musi uzavrit"
    assert agent._ai_reaction([_sezeni(user="foxik")]) == [], "a dal uz nic neposilat"


def test_bez_predchoziho_nalezu_prazdny_plan_nic_neposle(agent):
    _agent_s_reakci(agent, {"Claude Code"})
    assert agent._ai_reaction([_sezeni(user="foxik")]) == []
