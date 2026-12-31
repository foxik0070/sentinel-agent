"""After a package update the agent reports the new version and whether its first cycle of checks ran cleanly."""
import json
from unittest import mock


def _cycle(agent, names, failing=()):
    def ok():
        return []

    def bad():
        raise RuntimeError("boom")
    for n in names:
        setattr(agent, n, bad if n in failing else ok)
    with mock.patch("sentinel_agent.registered_check_names", return_value=list(names)):
        return agent.run_cycle()


def _ev(events):
    return [e for e in events if e["plugin"] == "agent_upgrade"]


def test_no_event_without_a_previous_version(agent):
    agent.agent_version = "2026.12.070"
    agent._prev_version = None                      # fresh install or a state file from before this feature
    assert _ev(_cycle(agent, ["a", "b"])) == []


def test_no_event_when_the_version_did_not_change(agent):
    agent.agent_version = "2026.12.070"
    agent._prev_version = "2026.12.070"
    assert _ev(_cycle(agent, ["a", "b"])) == []


def test_upgrade_with_clean_first_cycle_reports_ok(agent):
    agent.agent_version = "2026.12.070"
    agent._prev_version = "2026.12.069"
    e = _ev(_cycle(agent, ["a", "b", "c"]))
    assert len(e) == 1 and e[0]["status"] == "OK"
    assert "2026.12.069" in e[0]["message"] and "2026.12.070" in e[0]["message"] and "3 checks" in e[0]["message"]


def test_upgrade_with_a_failing_check_warns_and_names_it(agent):
    agent.agent_version = "2026.12.070"
    agent._prev_version = "2026.12.069"
    e = _ev(_cycle(agent, ["a", "b", "c"], failing=("b",)))
    assert len(e) == 1 and e[0]["status"] == "WARNING"
    assert "1 failed" in e[0]["message"] and e[0]["message"].endswith(": b")


def test_reported_only_once_per_process(agent):
    agent.agent_version = "2026.12.070"
    agent._prev_version = "2026.12.069"
    assert len(_ev(_cycle(agent, ["a"]))) == 1
    assert _ev(_cycle(agent, ["a"])) == []


def test_version_is_saved_in_the_state_file(tmp_path):
    import sentinel_agent
    a = mock.MagicMock()
    a.state_file = str(tmp_path / "state.json")
    a.agent_version = "2026.12.070"
    with mock.patch("sentinel_agent.json.dumps", return_value="{}") as dump:
        sentinel_agent.SentinelAgent._save_state(a)
    assert dump.call_args_list[0][0][0]["agent_version"] == "2026.12.070"


def test_version_is_read_back_from_the_state_file(tmp_path):
    import sentinel_agent
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"hostname": "h1", "agent_version": "2026.12.069"}))
    a = mock.MagicMock()
    a.state_file, a.hostname, a._prev_version = str(path), "h1", None
    sentinel_agent.SentinelAgent._load_state(a)
    assert a._prev_version == "2026.12.069"
