"""Vlastni token vydany Sentinelem: ulozi se 0600 a ma prednost pred configem."""
import os
import stat


def test_prevzeti_a_prava(agent, tmp_path):
    agent.token_file = str(tmp_path / "agent_token")
    agent.token = "s" * 40  # sdileny registracni
    agent.headers = {"Authorization": "Bearer " + "s" * 40}
    agent._prevezmi_token("a" * 64)
    assert agent.token == "a" * 64
    assert agent.headers["Authorization"] == "Bearer " + "a" * 64
    assert stat.S_IMODE(os.stat(agent.token_file).st_mode) == 0o600
    assert open(agent.token_file).read().strip() == "a" * 64


def test_kratky_nebo_stejny_se_ignoruje(agent, tmp_path):
    agent.token_file = str(tmp_path / "agent_token")
    agent.token = "x" * 64
    agent.headers = {"Authorization": "Bearer " + "x" * 64}
    agent._prevezmi_token("kratky")
    agent._prevezmi_token("x" * 64)
    assert not os.path.exists(agent.token_file)
