"""A repeated re-affirmation of an active finding carries the same details as the first report.

The server overwrites stored details on every report. When the re-affirmation
did not carry `code` and `params`, the readable file change text (what was
added, who, when) lasted only until the next cycle."""


def _cycle(agent, events):
    pushed = []
    agent.config = {"checks": {"security": {"monitor_suspicious": True}}}
    agent._save_state = lambda: None
    agent.push_to_sentinel = lambda ev: pushed.extend(ev)
    agent._apply_and_push(events)
    return pushed


def test_reaffirmation_carries_code_and_params(agent):
    agent.active_issues = {}
    first = {"plugin": "agent_security_suspicious_activity", "target": "persistence_files",
             "status": "WARNING", "message": "File changed: /etc/passwd",
             "code": "file_changed", "params": {"files": [{"path": "/etc/passwd", "added": ["eve"]}]}}
    _cycle(agent, [first])
    kinds = _cycle(agent, [])          # nothing new -> re-affirmation only
    assert len(kinds) == 1
    assert kinds[0]["code"] == "file_changed"
    assert kinds[0]["params"] == first["params"]
    assert "updated" not in kinds[0]


def test_old_state_without_details_does_not_crash(agent):
    # active_issues ulozene starsi verzi agenta nemaji code/params
    agent.active_issues = {"p:t": {"plugin": "p", "target": "t", "status": "WARNING",
                                   "message": "m", "updated": "2026-12-01T00:00:00+00:00"}}
    kinds = _cycle(agent, [])
    assert kinds == [{"plugin": "p", "target": "t", "status": "WARNING", "message": "m"}]
