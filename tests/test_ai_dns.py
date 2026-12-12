"""Resolving AI API addresses must not delay the agent cycle.

On a host with internal DNS only every query waited for a timeout and the
empty result was not remembered — resolution repeated every cycle, the check
took 360 s and the server saw the agent offline."""
import time
from unittest import mock

from checks.ai import AIChecks


def test_empty_result_is_cached(agent):
    agent._ai_ip_ts = 0
    with mock.patch("checks.ai.socket.getaddrinfo", side_effect=OSError("no dns")) as g:
        assert agent._ai_api_ips() == {}
        calls = g.call_count
        assert agent._ai_api_ips() == {}
        assert g.call_count == calls, "the second cycle must not resolve again"


def test_slow_dns_has_shared_limit(agent):
    agent._ai_ip_ts = 0
    def slow_call(*a, **k):
        time.sleep(3)
        raise OSError("timeout")
    with mock.patch("checks.ai.socket.getaddrinfo", side_effect=slow_call), \
         mock.patch.object(AIChecks, "DNS_LIMIT_SEC", 0.5):
        t = time.monotonic()
        agent._ai_api_ips()
        assert time.monotonic() - t < 1.5
