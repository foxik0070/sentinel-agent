"""Agent hlasi, kdyz cyklus kontrol trva dele nez limit, a kterou kontrolou.

Na jednom stroji trval cyklus ~7 min: server videl agenta kazdych
7 min "nove pripojeneho" a mezi tim offline, a pricina se nedala zjistit."""
from unittest import mock


def _cyklus(agent, casy, limit=150):
    agent.config = {"intervals": {"cycle_warn_sec": limit}}
    agent.pending_metrics = {}
    hodiny = {"t": 0.0}
    jmena = list(casy)

    def kontrola(jm):
        def f():
            hodiny["t"] += casy[jm]
            return []
        return f
    for jm in jmena:
        setattr(agent, jm, kontrola(jm))
    with mock.patch("sentinel_agent.registered_check_names", return_value=jmena), \
         mock.patch("sentinel_agent.time.monotonic", side_effect=lambda: hodiny["t"]):
        return agent.run_cycle()


def _udalost(ev):
    return [e for e in ev if e["plugin"] == "agent_cycle_monitor"]


def test_pomaly_cyklus_hlasi_nejpomalejsi(agent):
    agent.last_reported_states = {}
    ev = _cyklus(agent, {"check_a": 2, "check_b": 380, "check_c": 45})
    u = _udalost(ev)
    assert len(u) == 1 and u[0]["status"] == "WARNING"
    assert "check_b" in u[0]["message"] and u[0]["message"].index("check_b") < u[0]["message"].index("check_c")
    assert agent.pending_metrics["agent_cycle_sec"] == 427
    assert agent.pending_metrics["agent_check_sec:check_b"] == 380


def test_stejna_prisina_se_neposila_znovu(agent):
    agent.last_reported_states = {}
    _cyklus(agent, {"check_a": 2, "check_b": 380})
    ev = _cyklus(agent, {"check_a": 3, "check_b": 395})   # jina cisla, stejna pricina
    assert _udalost(ev) == []


def test_rychly_cyklus_po_pomalem_hlasi_ok(agent):
    agent.last_reported_states = {}
    _cyklus(agent, {"check_a": 2, "check_b": 380})
    ev = _cyklus(agent, {"check_a": 2, "check_b": 5})
    assert [e["status"] for e in _udalost(ev)] == ["OK"]
    assert "agent_check_sec:check_b" not in agent.pending_metrics


def test_rychly_cyklus_od_startu_nic_neposle(agent):
    agent.last_reported_states = {}
    assert _udalost(_cyklus(agent, {"check_a": 2})) == []
