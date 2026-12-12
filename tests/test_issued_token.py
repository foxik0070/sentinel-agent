"""The agent's own token issued by Sentinel: stored 0600 and takes precedence over the config."""
import os
import stat


def test_adoption_and_permissions(agent, tmp_path):
    agent.token_file = str(tmp_path / "agent_token")
    agent.token = "s" * 40  # sdileny registracni
    agent.headers = {"Authorization": "Bearer " + "s" * 40}
    agent._adopt_token("a" * 64)
    assert agent.token == "a" * 64
    assert agent.headers["Authorization"] == "Bearer " + "a" * 64
    assert stat.S_IMODE(os.stat(agent.token_file).st_mode) == 0o600
    assert open(agent.token_file).read().strip() == "a" * 64


def test_short_or_same_is_ignored(agent, tmp_path):
    agent.token_file = str(tmp_path / "agent_token")
    agent.token = "x" * 64
    agent.headers = {"Authorization": "Bearer " + "x" * 64}
    agent._adopt_token("kratky")
    agent._adopt_token("x" * 64)
    assert not os.path.exists(agent.token_file)
