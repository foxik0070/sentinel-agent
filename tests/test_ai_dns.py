"""Preklad adres AI API nesmi zdrzet cyklus agenta.

Na stroji jen s internim DNS (login uzel) cekal kazdy dotaz na timeout
a prazdny vysledek se nepamatoval — preklad se opakoval kazdy cyklus,
kontrola trvala 360 s a server videl agenta offline."""
import time
from unittest import mock

from checks.ai import AIChecks


def test_prazdny_vysledek_se_pamatuje(agent):
    agent._ai_ip_ts = 0
    with mock.patch("checks.ai.socket.getaddrinfo", side_effect=OSError("no dns")) as g:
        assert agent._ai_api_ips() == {}
        volani = g.call_count
        assert agent._ai_api_ips() == {}
        assert g.call_count == volani, "druhy cyklus nesmi prekladat znovu"


def test_pomaly_dns_ma_spolecny_limit(agent):
    agent._ai_ip_ts = 0
    def pomalu(*a, **k):
        time.sleep(3)
        raise OSError("timeout")
    with mock.patch("checks.ai.socket.getaddrinfo", side_effect=pomalu), \
         mock.patch.object(AIChecks, "DNS_LIMIT_SEC", 0.5):
        t = time.monotonic()
        agent._ai_api_ips()
        assert time.monotonic() - t < 1.5
