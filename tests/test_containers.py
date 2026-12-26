"""Containers that run with more power than they need: privileged, the Docker socket mounted, host network."""
import json
import subprocess
from unittest import mock

from checks.system import SystemChecks


def _c(name, privileged=False, mounts=(), net="bridge", image="nginx:1.25", pid="", caps=()):
    return {"Name": "/" + name, "Config": {"Image": image},
            "HostConfig": {"Privileged": privileged, "NetworkMode": net, "PidMode": pid, "CapAdd": list(caps)},
            "Mounts": [{"Source": m} for m in mounts]}


def _run(containers, ids="a\nb\n", code=0):
    def run(cmd, **kw):
        if "inspect" in cmd:
            return subprocess.CompletedProcess(cmd, code, json.dumps(containers), "")
        return subprocess.CompletedProcess(cmd, code, ids, "")
    return mock.patch("checks.system.subprocess.run", side_effect=run)


def _agent(agent, **kw):
    agent.config = {"checks": {"containers": dict({"enabled": True}, **kw)}}
    agent.last_reported_states = {}
    return agent


def test_off_by_default(agent):
    agent.config = {"checks": {}}
    assert SystemChecks.check_containers(agent) == []


def test_privileged_socket_host_network_and_host_pid(agent):
    cs = [_c("web"), _c("ci", privileged=True), _c("mgr", mounts=["/var/run/docker.sock"]),
          _c("sniff", net="host"), _c("dbg", pid="host"), _c("tools", caps=["SYS_ADMIN"])]
    with _run(cs, ids="1\n2\n3\n4\n5\n6\n"):
        ev = SystemChecks.check_containers(_agent(agent))
    m = ev[0]["message"]
    assert ev[0]["plugin"] == "agent_containers" and ev[0]["status"] == "WARNING"
    for name in ("ci", "mgr", "sniff", "dbg", "tools"):
        assert name in m
    assert "web" not in m


def test_an_allowed_container_is_not_reported(agent):
    cs = [_c("ci", privileged=True), _c("web")]
    with _run(cs):
        assert SystemChecks.check_containers(_agent(agent, allow=["ci"])) == []


def test_no_docker_or_no_containers_is_quiet(agent):
    with mock.patch("checks.system.subprocess.run", side_effect=FileNotFoundError):
        assert SystemChecks.check_containers(_agent(agent)) == []
    with _run([], ids=""):
        assert SystemChecks.check_containers(_agent(agent)) == []


def test_message_has_names_and_reasons_only(agent):
    cs = [_c("ci", privileged=True)]
    a = _agent(agent)
    with _run(cs):
        first = SystemChecks.check_containers(a)[0]["message"]
    assert "ci (privileged)" in first
    assert SystemChecks.check_containers(a) == []           # same fact, not sent again


def test_the_finding_closes_when_the_container_is_gone(agent):
    a = _agent(agent)
    with _run([_c("ci", privileged=True)]):
        assert SystemChecks.check_containers(a)[0]["status"] == "WARNING"
    with _run([], ids=""):
        assert SystemChecks.check_containers(a)[0]["status"] == "OK"
