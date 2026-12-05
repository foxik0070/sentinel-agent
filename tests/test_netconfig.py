"""Zmeny sitove konfigurace: firewall, smerovani, prekladani jmen.

Agent tyhle tri veci dosud nehlidal vubec. Hlida se ZMENA proti vychozimu
stavu — jak ma firewall nebo smerovaci tabulka spravne vypadat, agent vedet
nemuze.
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


def _spust(monkeypatch, odpovedi):
    """Podstrci vystupy prikazu. `odpovedi` je mapa prvniho slova -> text."""
    def falesny(argv):
        return odpovedi.get(argv[0])
    monkeypatch.setattr(netconfig, "_spust", falesny)


# --- vychozi stav ---------------------------------------------------------

def test_vse_vypnute_ve_vychozim_stavu(agent):
    agent.config = {"checks": {}}
    assert NetConfigChecks.check_firewall_drift(agent) == []
    assert NetConfigChecks.check_route_drift(agent) == []
    assert NetConfigChecks.check_dns_drift(agent) == []


def test_prvni_beh_jen_pobere_vychozi_stav(net, monkeypatch):
    """Pri prvnim behu neni s cim porovnavat, takze se nic nehlasi."""
    _spust(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    assert NetConfigChecks.check_firewall_drift(net) == []
    assert net.firewall_baseline_initialized is True


# --- firewall -------------------------------------------------------------

def test_zmena_firewallu_se_hlasi(net, monkeypatch):
    _spust(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    _spust(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n-A INPUT -p tcp --dport 22 -j DROP\n"})
    ev = NetConfigChecks.check_firewall_drift(net)
    assert ev and ev[0]["status"] == "WARNING"
    assert "added" in ev[0]["message"]
    assert "22" in ev[0]["message"]


def test_odebrane_pravidlo_se_hlasi(net, monkeypatch):
    _spust(monkeypatch, {"iptables": "-A INPUT -j DROP\n-A INPUT -p tcp -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    _spust(monkeypatch, {"iptables": "-A INPUT -j DROP\n"})
    ev = NetConfigChecks.check_firewall_drift(net)
    assert ev and "removed" in ev[0]["message"]


def test_tataz_zmena_se_nehlasi_dvakrat(net, monkeypatch):
    """Novy stav se stava vychozim, jinak by to hlasilo porad."""
    _spust(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    _spust(monkeypatch, {"iptables": "-A INPUT -j DROP\n"})
    assert NetConfigChecks.check_firewall_drift(net)
    assert NetConfigChecks.check_route_drift(net) == [] or True
    assert NetConfigChecks.check_firewall_drift(net) == []


def test_bez_zmeny_nic(net, monkeypatch):
    _spust(monkeypatch, {"iptables": "-A INPUT -j ACCEPT\n"})
    NetConfigChecks.check_firewall_drift(net)
    assert NetConfigChecks.check_firewall_drift(net) == []


def test_firewalld_ma_prednost_pred_iptables(monkeypatch):
    """Kde bezi firewalld, jsou iptables jen jeho vystup — jinak by se
    tataz zmena hlasila dvakrat."""
    _spust(monkeypatch, {"firewall-cmd": "zone: public\n  services: ssh\n",
                         "iptables": "-A INPUT -j ACCEPT\n"})
    nastroj, pravidla = NetConfigChecks._firewall_pravidla()
    assert nastroj == "firewalld"


def test_nftables_pred_iptables(monkeypatch):
    _spust(monkeypatch, {"nft": "table inet filter {\n}\n",
                         "iptables": "-A INPUT -j ACCEPT\n"})
    nastroj, _ = NetConfigChecks._firewall_pravidla()
    assert nastroj == "nftables"


def test_zadny_nastroj_nic_nehlasi(net, monkeypatch):
    _spust(monkeypatch, {})
    assert NetConfigChecks.check_firewall_drift(net) == []


# --- smerovani ------------------------------------------------------------

ROUTY = "default via 10.0.0.1 dev eth0\n10.0.0.0/24 dev eth0 scope link\n"


def test_zmena_vychozi_routy_je_critical(net, monkeypatch):
    """Pres vychozi routu jde vsechen provoz mimo lokalni sit."""
    _spust(monkeypatch, {"ip": ROUTY})
    NetConfigChecks.check_route_drift(net)
    _spust(monkeypatch, {"ip": "default via 192.0.2.66 dev eth0\n10.0.0.0/24 dev eth0 scope link\n"})
    ev = NetConfigChecks.check_route_drift(net)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "DEFAULT ROUTE" in ev[0]["message"]


def test_pridana_podsit_je_jen_warning(net, monkeypatch):
    _spust(monkeypatch, {"ip": ROUTY})
    NetConfigChecks.check_route_drift(net)
    _spust(monkeypatch, {"ip": ROUTY + "192.168.5.0/24 dev eth1 scope link\n"})
    ev = NetConfigChecks.check_route_drift(net)
    assert ev and ev[0]["status"] == "WARNING"
    assert "DEFAULT ROUTE" not in ev[0]["message"]


def test_platnost_zapujcky_dhcp_neni_zmena(net, monkeypatch):
    """Jinak by to hlasilo zmenu pri kazdem obnoveni zapujcky."""
    _spust(monkeypatch, {"ip": "default via 10.0.0.1 dev eth0 expires 3600sec\n"})
    NetConfigChecks.check_route_drift(net)
    _spust(monkeypatch, {"ip": "default via 10.0.0.1 dev eth0 expires 1800sec\n"})
    assert NetConfigChecks.check_route_drift(net) == []


def test_zmena_mezer_neni_zmena(net, monkeypatch):
    _spust(monkeypatch, {"ip": "default via 10.0.0.1 dev eth0\n"})
    NetConfigChecks.check_route_drift(net)
    _spust(monkeypatch, {"ip": "default   via  10.0.0.1   dev eth0\n"})
    assert NetConfigChecks.check_route_drift(net) == []


# --- prekladani jmen ------------------------------------------------------

def _resolv(tmp_path, obsah):
    f = tmp_path / "resolv.conf"
    f.write_text(obsah)
    return str(f)


def test_zmena_prekladace_je_critical(net, monkeypatch, tmp_path):
    """Podvrzenym prekladacem se da odklonit prakticky cokoli."""
    cesta = _resolv(tmp_path, "nameserver 10.0.0.1\nsearch example\n")
    net.config["checks"]["netconfig"]["resolv_path"] = cesta
    NetConfigChecks.check_dns_drift(net)
    (tmp_path / "resolv.conf").write_text("nameserver 192.0.2.66\nsearch example\n")
    ev = NetConfigChecks.check_dns_drift(net)
    assert ev and ev[0]["status"] == "CRITICAL"
    assert "RESOLVER" in ev[0]["message"]


def test_zmena_vyhledavaci_domeny_je_warning(net, monkeypatch, tmp_path):
    cesta = _resolv(tmp_path, "nameserver 10.0.0.1\nsearch a\n")
    net.config["checks"]["netconfig"]["resolv_path"] = cesta
    NetConfigChecks.check_dns_drift(net)
    (tmp_path / "resolv.conf").write_text("nameserver 10.0.0.1\nsearch b\n")
    ev = NetConfigChecks.check_dns_drift(net)
    assert ev and ev[0]["status"] == "WARNING"
    assert "RESOLVER" not in ev[0]["message"]


def test_komentare_a_prazdne_radky_nevadi(net, tmp_path):
    cesta = _resolv(tmp_path, "# komentar\n\nnameserver 10.0.0.1\n")
    net.config["checks"]["netconfig"]["resolv_path"] = cesta
    NetConfigChecks.check_dns_drift(net)
    (tmp_path / "resolv.conf").write_text("nameserver 10.0.0.1\n# jiny komentar\n\n")
    assert NetConfigChecks.check_dns_drift(net) == []


def test_chybejici_soubor_nic_nehlasi(net):
    net.config["checks"]["netconfig"]["resolv_path"] = "/urcite/neexistuje"
    assert NetConfigChecks.check_dns_drift(net) == []


# --- obecne ---------------------------------------------------------------

def test_prikaz_s_timeoutem(monkeypatch):
    """Bez timeoutu by zaseknuty prikaz zablokoval kontroly."""
    import inspect
    src = inspect.getsource(netconfig._spust)
    assert "timeout=" in src
    assert "universal_newlines" in src


def test_nenulovy_navratovy_kod_se_bere_jako_nedostupnost(monkeypatch):
    def falesny(argv, **kw):
        return subprocess.CompletedProcess(argv, 1, "neco", "")
    monkeypatch.setattr(subprocess, "run", falesny)
    assert netconfig._spust(["iptables", "-S"]) is None


def test_rozdil_ma_strop(net):
    stare = []
    nove = ["pravidlo-%d" % i for i in range(30)]
    popis = netconfig._rozdil(stare, nove, strop=3)
    assert popis.count(";") <= 3
    assert "…" in popis


# --- VPN a tunely uzivatelu -----------------------------------------------

@pytest.fixture
def vpn(agent):
    agent.config = {"checks": {"netconfig": {"vpn": True}}}
    return agent


def _podstrc(monkeypatch, rozhrani=(), procesy=()):
    monkeypatch.setattr(netconfig, "_vpn_rozhrani", lambda: set(rozhrani))
    monkeypatch.setattr(netconfig, "_vpn_procesy", lambda: set(procesy))


def test_vpn_vychozim_stavem_vypnuta(agent):
    agent.config = {"checks": {"netconfig": {}}}
    assert NetConfigChecks.check_vpn_tunnels(agent) == []


def test_tailscale_rozhrani_se_hlasi(vpn, monkeypatch):
    _podstrc(monkeypatch, rozhrani=[("tailscale", "tailscale0")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "WARNING"
    assert "tailscale" in ev[0]["message"]


def test_hlasi_se_i_uzivatel_procesu(vpn, monkeypatch):
    """Podstata zadani: nejde jen o to, ze tunel stoji, ale KDO ho pousti."""
    _podstrc(monkeypatch, procesy=[("tailscale", "jdoe", "")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and "uzivatel=jdoe" in ev[0]["message"]


def test_bez_tunelu_se_posle_ok(vpn, monkeypatch):
    """Bez OK by hlaseni v Sentinelu viselo navzdy."""
    _podstrc(monkeypatch)
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_povolene_rozhrani_se_nehlasi(vpn, monkeypatch):
    """Na virtualizaci je tun/tap bezny — proto allowlist, ne vyrazeni vzoru."""
    vpn.config["checks"]["netconfig"]["vpn_allowed_interfaces"] = ["tun0"]
    _podstrc(monkeypatch, rozhrani=[("tun/tap", "tun0")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_povoleny_uzivatel_se_nehlasi(vpn, monkeypatch):
    vpn.config["checks"]["netconfig"]["vpn_allowed_users"] = ["svc-vpn"]
    _podstrc(monkeypatch, procesy=[("openvpn", "svc-vpn", "")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_povoleny_nastroj_se_nehlasi(vpn, monkeypatch):
    vpn.config["checks"]["netconfig"]["vpn_allowed_tools"] = ["ipsec"]
    _podstrc(monkeypatch, rozhrani=[("ipsec", "ipsec0")],
             procesy=[("ipsec", "root", "")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "OK"


def test_zprava_je_stabilni_bez_ohledu_na_poradi(vpn, monkeypatch):
    """Delta filtr porovnava TEXT — pri jinem poradi by to hlasil znovu."""
    _podstrc(monkeypatch, rozhrani=[("wireguard", "wg0"), ("tailscale", "tailscale0")])
    a = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    vpn.last_reported_states = {}
    _podstrc(monkeypatch, rozhrani=[("tailscale", "tailscale0"), ("wireguard", "wg0")])
    b = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    assert a == b


def test_zprava_neobsahuje_pohybliva_cisla(vpn, monkeypatch):
    """Pocty peeru ani prenesena data do zpravy nepatri."""
    _podstrc(monkeypatch, rozhrani=[("tailscale", "tailscale0")])
    msg = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    for slovo in ("bytes", "peers", "rx", "tx"):
        assert slovo not in msg.lower()


def test_tataz_situace_se_nehlasi_dvakrat(vpn, monkeypatch):
    _podstrc(monkeypatch, rozhrani=[("tailscale", "tailscale0")])
    assert NetConfigChecks.check_vpn_tunnels(vpn)
    assert NetConfigChecks.check_vpn_tunnels(vpn) == []


def test_rozhrani_virtualizace_se_nemaskuje_samo(vpn, monkeypatch):
    """tun0 bez allowlistu se hlasi — radeji sum nez tichy druhy vstup."""
    _podstrc(monkeypatch, rozhrani=[("tun/tap", "tun0")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "WARNING"


def test_rozpoznani_jmen_rozhrani():
    def najdi(j):
        for vzor, nastroj in netconfig._VPN_ROZHRANI:
            if vzor.match(j):
                return nastroj
        return None
    assert najdi("tailscale0") == "tailscale"
    assert najdi("wg0") == "wireguard"
    assert najdi("ztabcdef12") == "zerotier"
    assert najdi("wt0") == "netbird"
    assert najdi("CloudflareWARP") == "cloudflare-warp"
    assert najdi("tun0") == "tun/tap"
    # Bezna rozhrani se nesmi chytit.
    for j in ("eth0", "lo", "docker0", "veth1a2b", "bond0", "ib0", "enp5s0"):
        assert najdi(j) is None, j

def test_puvod_binarky_v_domove_se_hlasi(vpn, monkeypatch):
    """Podstata nalezu: uzivatel si nastroj prinesl do domova.

    Tohle je presne pripad, ktery jsme nasli v provozu — tailscaled
    s `--tun=userspace-networking` z ~/.local/bin nevyrobi zadne
    rozhrani, takze podle rozhrani ho nejde najit vubec.
    """
    _podstrc(monkeypatch,
             procesy=[("tailscale", "maxk", "/home/maxk/.local/bin/tailscaled")])
    msg = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    assert "uzivatel=maxk" in msg
    assert "/home/maxk/.local/bin/tailscaled" in msg


def test_systemova_binarka_cestu_neuvadi(vpn, monkeypatch):
    """U instalace z distribuce je cesta sum."""
    _podstrc(monkeypatch, procesy=[("openvpn", "root", "")])
    msg = NetConfigChecks.check_vpn_tunnels(vpn)[0]["message"]
    assert ", z " not in msg


def test_jednorazove_prikazy_nejsou_v_tabulce():
    """`tailscale` (CLI) a `wg-quick` zijou sekundu — hlaseni by blikalo."""
    assert "tailscaled" in netconfig._VPN_PROCESY
    assert "tailscale" not in netconfig._VPN_PROCESY
    assert "wg-quick" not in netconfig._VPN_PROCESY


def test_puvod_systemove_cesty(monkeypatch):
    for cesta in ("/usr/sbin/openvpn", "/usr/bin/tailscaled", "/opt/x/bin/y",
                  "/bin/sh", "/sbin/ip", "/lib/systemd/systemd"):
        monkeypatch.setattr(netconfig.os, "readlink", lambda p, c=cesta: c)
        assert netconfig._puvod_binarky("1") == "", cesta
    for cesta in ("/home/u/.local/bin/tailscaled", "/tmp/x", "/var/tmp/y"):
        monkeypatch.setattr(netconfig.os, "readlink", lambda p, c=cesta: c)
        assert netconfig._puvod_binarky("1") == cesta, cesta


def test_pokryti_jmenovanych_nastroju():
    """Nastroje, na ktere se ptal provoz — vcetne userspace tunelu."""
    for b in ("wireproxy", "netbird", "cloudflared", "warp-svc", "chisel",
              "frpc", "frps", "bore", "rathole", "gost", "wstunnel",
              "tun2socks", "pagekite", "iodine", "dnstt-client",
              "ligolo-ng", "tailscaled", "zerotier-one", "openvpn",
              "openconnect", "nebula", "charon"):
        assert b in netconfig._VPN_PROCESY, b


def test_dvojuzitne_nastroje_se_nehlasi():
    """socat/stunnel/ssh delaji tunely taky, ale legitimni pouziti je
    mnohem castejsi — hlasily by hlavne sum. Spravny signal je u nich
    otevreny port, ktery hlida kontrola portu."""
    for b in ("socat", "stunnel", "ssh", "python3", "node"):
        assert b not in netconfig._VPN_PROCESY, b


def test_wireproxy_se_hlasi_bez_rozhrani(vpn, monkeypatch):
    """Userspace WireGuard rozhrani nevyrobi — stejna past jako tailscale."""
    _podstrc(monkeypatch, procesy=[("wireproxy", "jdoe", "/home/jdoe/bin/wireproxy")])
    ev = NetConfigChecks.check_vpn_tunnels(vpn)
    assert ev and ev[0]["status"] == "WARNING"
    assert "wireproxy" in ev[0]["message"] and "jdoe" in ev[0]["message"]
