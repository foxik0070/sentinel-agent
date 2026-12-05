"""Opakovane potvrzeni aktivniho nalezu nese tytez detaily jako prvni hlaseni.

Server pri kazdem hlaseni prepise ulozene detaily. Kdyz potvrzeni neslo
`code` a `params`, srozumitelny text zmen souboru (co pribylo, kdo, kdy)
vydrzel jen do dalsiho cyklu."""


def _cyklus(agent, events):
    pushed = []
    agent.config = {"checks": {}}
    agent._save_state = lambda: None
    agent.push_to_sentinel = lambda ev: pushed.extend(ev)
    agent._apply_and_push(events)
    return pushed


def test_potvrzeni_nese_code_a_params(agent):
    agent.active_issues = {}
    prvni = {"plugin": "agent_security_suspicious_activity", "target": "persistence_files",
             "status": "WARNING", "message": "File changed: /etc/passwd",
             "code": "file_changed", "params": {"files": [{"path": "/etc/passwd", "added": ["eve"]}]}}
    _cyklus(agent, [prvni])
    druhy = _cyklus(agent, [])          # nic noveho -> jen potvrzeni
    assert len(druhy) == 1
    assert druhy[0]["code"] == "file_changed"
    assert druhy[0]["params"] == prvni["params"]
    assert "updated" not in druhy[0]


def test_stary_stav_bez_detailu_nespadne(agent):
    # active_issues ulozene starsi verzi agenta nemaji code/params
    agent.active_issues = {"p:t": {"plugin": "p", "target": "t", "status": "WARNING",
                                   "message": "m", "updated": "2026-12-01T00:00:00+00:00"}}
    druhy = _cyklus(agent, [])
    assert druhy == [{"plugin": "p", "target": "t", "status": "WARNING", "message": "m"}]
