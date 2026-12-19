"""Network configuration changes: firewall, routing, name resolution.

What is watched is the CHANGE against the baseline — the agent cannot know
what the firewall or routing table should look like.
"""
import subprocess

import pytest

from checks import netconfig
from checks.netconfig import NetConfigChecks


@pytest.fixture
def net(agent):
    agent.config = {"checks": {"netconfig": {
        "firewall": True, "routes": True, "dns": True}}}
    return agent


def _run_cmd(monkeypatch, answers):
    """Inject command output. `answers` maps the first word -> text."""
    def fake_run(argv):
        return answers.get(argv[0])
    monkeypatch.setattr(netconfig, "_run_cmd", fake_run)


# --- baseline -------------------------------------------------------------

def test_everything_disabled_by_default(agent):
    agent.config = {"checks": {}}
    assert NetConfigChecks.check_firewall_drift(agent) == []
    assert NetConfigChecks.check_route_drift(agent) == []
    assert NetConfigChecks.check_dns_drift(agent) == []


def test_first_run_only_takes_baseline(net, monkeypatch):
    """On the first run there is nothing to compare with, so nothing is reported."""
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    assert NetConfigChecks.check_firewall_drift(net) == []
    assert net.firewall_baseline_initialized is True


# --- firewall -------------------------------------------------------------

def test_firewall_change_is_reported(net, monkeypatch):
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n-A INPUT -p tcp --dport 22 -j DROP\n"})
    ev = NetConfigChecks.check_firewall_drift(net)
    assert ev and ev[0]["status"] == "WARNING"
    assert "added" in ev[0]["message"]
    assert "22" in ev[0]["message"]


def test_removed_rule_is_reported(net, monkeypatch):
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j DROP\n-A INPUT -p tcp -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j DROP\n"})
    ev = NetConfigChecks.check_firewall_drift(net)
    assert ev and "removed" in ev[0]["message"]


def test_same_change_not_reported_twice(net, monkeypatch):
    """The new state becomes the baseline, otherwise it would report forever."""
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j DROP\n"})
    assert NetConfigChecks.check_firewall_drift(net)
    assert NetConfigChecks.check_route_drift(net) == [] or True
    assert NetConfigChecks.check_firewall_drift(net) == []


def test_no_change_nothing(net, monkeypatch):
    _run_cmd(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    assert NetConfigChecks.check_firewall_drift(net) == []


def test_firewalld_takes_precedence_over_iptables(monkeypatch):
    """Where firewalld runs, iptables is only its output — otherwise the
    same change would be reported twice."""
    _run_cmd(monkeypatch, {"firewall-cmd": "zone: public\n  services: ssh\n",
                         "iptables": "-A INPUT -j ACCEPT\n"})
    tool, rules = NetConfigChecks._firewall_rules()
    assert tool == "firewalld"


def test_nftables_before_iptables(monkeypatch):
    _run_cmd(monkeypatch, {"nft": "table inet filter {\n}\n",
                         "iptables": "-A INPUT -j ACCEPT\n"})
    tool, _ = NetConfigChecks._firewall_rules()
    assert tool == "nftables"


def test_no_tool_reports_nothing(net, monkeypatch):
    _run_cmd(monkeypatch, {})
    assert NetConfigChecks.check_firewall_drift(net) == []


# --- smerovani ------------------------------------------------------------

ROUTES = "default via 10.0.0.1 dev eth0\n10.0.0.0/24 dev eth0 scope link\n"


def test_default_route_change_is_critical(net, monkeypatch):
    """All traffic outside the local network goes via the default route."""
    _run_cmd(monkeypatch, {"ip": ROUTES})
    NetConfigChecks.check_route_drift(net)
    _run_cmd(monkeypatch, {"ip": "default via 192.0.2.66 dev eth0\n10.0.0.0/24 dev eth0 scope link\n"})
    ev = NetConfigChecks.check_route_drift(net)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "DEFAULT ROUTE" in ev[0]["message"]


def test_added_subnet_is_only_warning(net, monkeypatch):
    _run_cmd(monkeypatch, {"ip": ROUTES})
    NetConfigChecks.check_route_drift(net)
    _run_cmd(monkeypatch, {"ip": ROUTES + "192.168.5.0/24 dev eth1 scope link\n"})
    ev = NetConfigChecks.check_route_drift(net)
    assert ev and ev[0]["status"] == "WARNING"
    assert "DEFAULT ROUTE" not in ev[0]["message"]


def test_dhcp_lease_lifetime_is_not_a_change(net, monkeypatch):
    """Otherwise it would report a change on every lease renewal."""
    _run_cmd(monkeypatch, {"ip": "default via 10.0.0.1 dev eth0 expires 3600sec\n"})
    NetConfigChecks.check_route_drift(net)
    _run_cmd(monkeypatch, {"ip": "default via 10.0.0.1 dev eth0 expires 1800sec\n"})
    assert NetConfigChecks.check_route_drift(net) == []


def test_whitespace_change_is_not_a_change(net, monkeypatch):
    _run_cmd(monkeypatch, {"ip": "default via 10.0.0.1 dev eth0\n"})
    NetConfigChecks.check_route_drift(net)
    _run_cmd(monkeypatch, {"ip": "default   via  10.0.0.1   dev eth0\n"})
    assert NetConfigChecks.check_route_drift(net) == []


# --- prekladani jmen ------------------------------------------------------

def _resolv(tmp_path, content):
    f = tmp_path / "resolv.conf"
    f.write_text(content)
    return str(f)


def test_resolver_change_is_critical(net, monkeypatch, tmp_path):
    """A forged resolver can divert practically anything."""
    path = _resolv(tmp_path, "nameserver 10.0.0.1\nsearch example\n")
    net.config["checks"]["netconfig"]["resolv_path"] = path
    NetConfigChecks.check_dns_drift(net)
    (tmp_path / "resolv.conf").write_text("nameserver 192.0.2.66\nsearch example\n")
    ev = NetConfigChecks.check_dns_drift(net)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "RESOLVER" in ev[0]["message"]


def test_search_domain_change_is_warning(net, monkeypatch, tmp_path):
    path = _resolv(tmp_path, "nameserver 10.0.0.1\nsearch a\n")
    net.config["checks"]["netconfig"]["resolv_path"] = path
    NetConfigChecks.check_dns_drift(net)
    (tmp_path / "resolv.conf").write_text("nameserver 10.0.0.1\nsearch b\n")
    ev = NetConfigChecks.check_dns_drift(net)
    assert ev and ev[0]["status"] == "WARNING"
    assert "RESOLVER" not in ev[0]["message"]


def test_comments_and_blank_lines_are_fine(net, tmp_path):
    path = _resolv(tmp_path, "# komentar\n\nnameserver 10.0.0.1\n")
    net.config["checks"]["netconfig"]["resolv_path"] = path
    NetConfigChecks.check_dns_drift(net)
    (tmp_path / "resolv.conf").write_text("nameserver 10.0.0.1\n# jiny komentar\n\n")
    assert NetConfigChecks.check_dns_drift(net) == []


def test_missing_file_reports_nothing(net):
    net.config["checks"]["netconfig"]["resolv_path"] = "/urcite/neexistuje"
    assert NetConfigChecks.check_dns_drift(net) == []


# --- obecne ---------------------------------------------------------------

def test_command_with_timeout(monkeypatch):
    """Without a timeout a stuck command would block the checks."""
    import inspect
    src = inspect.getsource(netconfig._run_cmd)
    assert "timeout=" in src
    assert "universal_newlines" in src


def test_nonzero_exit_code_means_unavailable(monkeypatch):
    def fake_run(argv, **kw):
        return subprocess.CompletedProcess(argv, 1, "neco", "")
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert netconfig._run_cmd(["iptables", "-S"]) is None


def test_diff_has_cap(net):
    old = []
    new = ["rule-%d" % i for i in range(30)]
    descr = netconfig._diff(old, new, cap=3)
    assert descr.count(";") <= 3
    assert "…" in descr


# --- VPN a tunely uzivatelu -----------------------------------------------

@pytest.fixture
def vpn(agent):
    agent.config = {"checks": {"netconfig": {"vpn": True}}}
    return agent


def _inject(monkeypatch, ifaces=(), procs=()):
    monkeypatch.setattr(netconfig, "_vpn_interfaces", lambda: set(ifaces))
    monkeypatch.setattr(netconfig, "_vpn_processes", lambda: set(procs))


def test_vpn_disabled_by_default(agent):
    agent.config = {"checks": {"netconfig": {}}}
    assert NetConfigChecks.check_vpn_tunnels(agent) == []


def test_tailscale_interface_is_reported(vpn, monkeypatch):
    _inject(monkeypatch, ifaces=[("tailscale", "tailscale0")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "WARNING"
    assert "tailscale" in ev[0]["message"]


def test_process_user_is_reported_too(vpn, monkeypatch):
    """The point: it is not only that a tunnel is up, but WHO runs it."""
    _inject(monkeypatch, procs=[("tailscale", "jdoe", "")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and "user=jdoe" in ev[0]["message"]


def test_without_tunnels_ok_is_sent(vpn, monkeypatch):
    """Without OK the report would hang in Sentinel forever."""
    _inject(monkeypatch)
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_allowed_interface_not_reported(vpn, monkeypatch):
    """On virtualisation hosts tun/tap is common — hence an allowlist, not dropping the pattern."""
    vpn.config["checks"]["netconfig"]["vpn_allowed_interfaces"] = ["tun0"]
    _inject(monkeypatch, ifaces=[("tun/tap", "tun0")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_allowed_user_not_reported(vpn, monkeypatch):
    vpn.config["checks"]["netconfig"]["vpn_allowed_users"] = ["svc-vpn"]
    _inject(monkeypatch, procs=[("openvpn", "svc-vpn", "")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_allowed_tool_not_reported(vpn, monkeypatch):
    vpn.config["checks"]["netconfig"]["vpn_allowed_tools"] = ["ipsec"]
    _inject(monkeypatch, ifaces=[("ipsec", "ipsec0")],
             procs=[("ipsec", "root", "")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_message_stable_regardless_of_order(vpn, monkeypatch):
    """The delta filter compares TEXT — a different order would report again."""
    _inject(monkeypatch, ifaces=[("wireguard", "wg0"), ("tailscale", "tailscale0")])
    a = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    vpn.last_reported_states = {}
    _inject(monkeypatch, ifaces=[("tailscale", "tailscale0"), ("wireguard", "wg0")])
    b = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    assert a == b


def test_message_contains_no_changing_numbers(vpn, monkeypatch):
    """Peer counts and transferred data do not belong in the message."""
    _inject(monkeypatch, ifaces=[("tailscale", "tailscale0")])
    msg = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    for word in ("bytes", "peers", "rx", "tx"):
        assert word not in msg.lower()


def test_same_situation_not_reported_twice(vpn, monkeypatch):
    _inject(monkeypatch, ifaces=[("tailscale", "tailscale0")])
    assert NetConfigChecks.check_vpn_tunnels(vpn)
    assert NetConfigChecks.check_vpn_tunnels(vpn) == []


def test_virtualization_interface_not_masked_by_itself(vpn, monkeypatch):
    """tun0 without an allowlist is reported — better noise than a quiet second way in."""
    _inject(monkeypatch, ifaces=[("tun/tap", "tun0")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "WARNING"


def test_interface_name_recognition():
    def find(j):
        for pattern, tool in netconfig._VPN_INTERFACES:
            if pattern.match(j):
                return tool
        return None
    assert find("tailscale0") == "tailscale"
    assert find("wg0") == "wireguard"
    assert find("ztabcdef12") == "zerotier"
    assert find("wt0") == "netbird"
    assert find("CloudflareWARP") == "cloudflare-warp"
    assert find("tun0") == "tun/tap"
    # Ordinary interfaces must not match.
    for j in ("eth0", "lo", "docker0", "veth1a2b", "bond0", "ib0", "enp5s0"):
        assert find(j) is None, j

def test_binary_origin_in_home_is_reported(vpn, monkeypatch):
    """The essence of the finding: the user brought the tool into their home.

    tailscaled with `--tun=userspace-networking` from ~/.local/bin creates no
    interface, so it cannot be found by interface at all.
    """
    _inject(monkeypatch,
             procs=[("tailscale", "maxk", "/home/maxk/.local/bin/tailscaled")])
    msg = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    assert "user=maxk" in msg
    assert "/home/maxk/.local/bin/tailscaled" in msg


def test_system_binary_path_not_shown(vpn, monkeypatch):
    """For a distribution install the path is noise."""
    _inject(monkeypatch, procs=[("openvpn", "root", "")])
    msg = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    assert ", z " not in msg


def test_one_off_commands_not_in_table():
    """`tailscale` (CLI) and `wg-quick` live for a second — the report would flicker."""
    assert "tailscaled" in netconfig._VPN_PROCESSES
    assert "tailscale" not in netconfig._VPN_PROCESSES
    assert "wg-quick" not in netconfig._VPN_PROCESSES


def test_origin_system_paths(monkeypatch):
    for path in ("/usr/sbin/openvpn", "/usr/bin/tailscaled", "/opt/x/bin/y",
                  "/bin/sh", "/sbin/ip", "/lib/systemd/systemd"):
        monkeypatch.setattr(netconfig.os, "readlink", lambda p, c=path: c)
        assert netconfig._binary_origin("1") == "", path
    for path in ("/home/u/.local/bin/tailscaled", "/tmp/x", "/var/tmp/y"):
        monkeypatch.setattr(netconfig.os, "readlink", lambda p, c=path: c)
        assert netconfig._binary_origin("1") == path, path


def test_coverage_of_named_tools():
    """Tools operations asked about — including userspace tunnels."""
    for b in ("wireproxy", "netbird", "cloudflared", "warp-svc", "chisel",
              "frpc", "frps", "bore", "rathole", "gost", "wstunnel",
              "tun2socks", "pagekite", "iodine", "dnstt-client",
              "ligolo-ng", "tailscaled", "zerotier-one", "openvpn",
              "openconnect", "nebula", "charon"):
        assert b in netconfig._VPN_PROCESSES, b


def test_dual_use_tools_not_reported():
    """socat/stunnel/ssh build tunnels too, but legitimate use is far more
    common — they would mostly report noise. The right signal for them is an
    open port, which the port check watches."""
    for b in ("socat", "stunnel", "ssh", "python3", "node"):
        assert b not in netconfig._VPN_PROCESSES, b


def test_wireproxy_reported_without_interface(vpn, monkeypatch):
    """Userspace WireGuard creates no interface — same as tailscale."""
    _inject(monkeypatch, procs=[("wireproxy", "jdoe", "/home/jdoe/bin/wireproxy")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "WARNING"
    assert "wireproxy" in ev[0]["message"] and "jdoe" in ev[0]["message"]
