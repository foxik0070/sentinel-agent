"""Agent se aktualizuje jen balickem — samoaktualizace z gitu je pryc."""
import os
import re
from unittest import mock

KOREN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _src(*cesta):
    return open(os.path.join(KOREN, *cesta), encoding="utf-8").read()


def test_agent_nespousti_git():
    for f in ["sentinel_agent.py"] + [os.path.join("checks", x) for x in os.listdir(os.path.join(KOREN, "checks")) if x.endswith(".py")]:
        s = _src(f)
        assert not re.search(r"""\[\s*["']git["']""", s), f"{f} spousti git"
        assert "check_for_git_updates" not in s, f


def test_instalator_klic_neklade_a_stary_odebere():
    s = _src("sentinel_agent_init.py")
    assert '"git_auto_update": False' not in s
    assert 'pop("git_auto_update"' in s


def test_stary_klic_se_jen_zaloguje(agent, capsys):
    agent.config = {"agent_core": {"git_auto_update": True}}
    agent._warn_legacy_auto_update()
    assert "no longer supported" in capsys.readouterr().out
    agent.config = {"agent_core": {}}
    agent._warn_legacy_auto_update()
    assert capsys.readouterr().out == ""
