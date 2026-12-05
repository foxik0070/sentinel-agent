"""Sitova konfigurace: firewall, smerovani, prekladani jmen, VPN a tunely.

Tyhle veci agent dosud nehlidal vubec, pritom zmena routy nebo
prekladace jmen je bezny zpusob, jak odklonit provoz nebo oslepit
monitoring — a od zasahu do firewallu se obvykle zacina.

Hlida se ZMENA PROTI VYCHOZIMU STAVU, ne absolutni podoba: jak ma firewall
nebo smerovaci tabulka spravne vypadat, agent vedet nemuze. Vychozi stav se
pobere pri prvnim behu a ulozi, aby prezil restart.

Vsechny kontroly jsou vychozim stavem VYPNUTE: na stroji, kde se sit meni
bezne (notebook, DHCP, kontejnery), by to byl sum.

VPN a tunely jsou vyjimka z principu "hlidame zmenu": tunel, ktery stoji,
je nalez po celou dobu, co stoji, ne jen v okamziku, kdy nabehl.
"""
import hashlib
import os
import io
import re
import subprocess

from checks import register_check, norm_severity

TIMEOUT = 15

# Co se z vystupu vyradi, protoze se meni samo a o zasah nejde.
_SUM_ROUTY = (
    re.compile(r"\bexpires\s+\d+sec\b"),
    re.compile(r"\berror\s+\d+\b"),
)


# Nastroje, kterymi si uzivatel postavi vlastni cestu do site. Klic je
# JMENO BINARKY, protoze podle nej se pozna i to, co bezi bez rozhrani
# (napr. demon nabehl, tunel jeste nestoji).
# POZOR: jen DEMONI, ne jednorazove prikazy. `tailscale` (CLI) nebo
# `wg-quick` zijou sekundu, takze by hlaseni blikalo mezi nalezem a OK
# podle toho, jestli prave bezi — a delta filtr by to hlasil pri kazde
# zmene. Stojici tunel se pozna podle demona nebo podle rozhrani.
_VPN_PROCESY = {
    "tailscaled": "tailscale",
    "zerotier-one": "zerotier",
    "openvpn": "openvpn",
    "openconnect": "openconnect",
    "netbird": "netbird",
    "nebula": "nebula",
    "warp-svc": "cloudflare-warp",
    "wireguard-go": "wireguard",
    "charon": "ipsec",
    "vpnclient": "softether",
    # Tunely nejsou VPN, ale delaji totez: cestu dovnitr mimo dohled.
    "cloudflared": "tunel cloudflared",
    "ngrok": "tunel ngrok",
    "zrok": "tunel zrok",
    "frpc": "tunel frp",
    "sshuttle": "tunel sshuttle",
    # Userspace WireGuard — jako tailscale v userspace rezimu NEVYROBI
    # zadne rozhrani, takze podle rozhrani ho nejde najit.
    "wireproxy": "wireproxy",
    "chisel": "tunel chisel",
    "bore": "tunel bore",
    "rathole": "tunel rathole",
    "frps": "tunel frp (server)",
    "gost": "tunel gost",
    "wstunnel": "tunel wstunnel",
    "tun2socks": "tun2socks",
    "pagekite": "tunel pagekite",
    "npc": "tunel nps",
    "nps": "tunel nps (server)",
    "ligolo": "pivot ligolo",
    "ligolo-ng": "pivot ligolo",
    # DNS tunely projdou i tam, kde je zavreno vsechno ostatni.
    "iodine": "dns tunel iodine",
    "iodined": "dns tunel iodine",
    "dnstt-client": "dns tunel dnstt",
    "dnstt-server": "dns tunel dnstt",
}

# ZAMERNE NENI v tabulce: `socat`, `stunnel`, `ssh` samotne. Delaji se jimi
# tunely taky, ale mnohem castejsi je legitimni pouziti, takze by hlasily
# hlavne sum. Pro jejich zneuziti je spravny signal otevreny port, ktery
# hlida kontrola portu, ne jmeno procesu.
#
# OMEZENI, ktere plati pro celou tabulku: pozna se podle JMENA binarky,
# takze prejmenovanim se to obejde. Druhy signal (rozhrani) tomu odolava,
# userspace tunely ale rozhrani nemaji — tam zbyva port.

# Rozhrani. `tun`/`tap` pouzivaji i virtualizace, proto je na strojich, kde
# to patri k veci, potreba allowlist — ne vyrazeni vzoru.
_VPN_ROZHRANI = (
    (re.compile(r"^tailscale\d*$"), "tailscale"),
    (re.compile(r"^zt[0-9a-z]+$"), "zerotier"),
    (re.compile(r"^wg\d*$"), "wireguard"),
    (re.compile(r"^wt\d+$"), "netbird"),
    (re.compile(r"^nebula\d*$"), "nebula"),
    (re.compile(r"^CloudflareWARP$"), "cloudflare-warp"),
    (re.compile(r"^(tun|tap)\d+$"), "tun/tap"),
    (re.compile(r"^ppp\d+$"), "ppp"),
)


def _uzivatel_procesu(pid):
    """Jmeno uzivatele, pod kterym proces bezi. Prazdno, kdyz to nejde."""
    try:
        with io.open("/proc/%s/status" % pid, encoding="utf-8",
                     errors="replace") as f:
            for r in f:
                if r.startswith("Uid:"):
                    uid = int(r.split()[1])
                    break
            else:
                return ""
    except Exception:
        return ""
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return str(uid)


def _puvod_binarky(pid):
    """Cesta k binarce, kdyz je MIMO systemove adresare.

    Rozlisuje "sankcionovana instalace distribuce" od "uzivatel si to
    prinesl do domova" — prave to druhe je podstata nalezu. Tailscale se
    takhle bez rootu spousti s `--tun=userspace-networking`, cimz
    nevyrobi zadne rozhrani a podle rozhrani ho nejde najit.
    """
    try:
        exe = os.readlink("/proc/%s/exe" % pid)
    except Exception:
        return ""
    if exe.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/opt/")):
        return ""
    return exe


def _vpn_procesy():
    """Bezici demoni. Vraci mnozinu (nastroj, uzivatel, puvod)."""
    out = set()
    try:
        pidy = [x for x in os.listdir("/proc") if x.isdigit()]
    except Exception:
        return out
    for pid in pidy:
        try:
            with io.open("/proc/%s/comm" % pid, encoding="utf-8",
                         errors="replace") as f:
                jmeno = f.read().strip()
        except Exception:
            # Proces mezitim skoncil — bezna situace, ne chyba.
            continue
        nastroj = _VPN_PROCESY.get(jmeno)
        if not nastroj:
            continue
        out.add((nastroj, _uzivatel_procesu(pid), _puvod_binarky(pid)))
    return out


def _vpn_rozhrani():
    """Rozhrani, ktera patri tunelu. Vraci mnozinu (nastroj, jmeno)."""
    out = set()
    vystup = _spust(["ip", "-o", "link", "show"])
    if not vystup:
        return out
    for radek in vystup.splitlines():
        # "3: wg0: <POINTOPOINT,...> mtu ..."
        casti = radek.split(":", 2)
        if len(casti) < 2:
            continue
        jmeno = casti[1].strip().split("@")[0]
        for vzor, nastroj in _VPN_ROZHRANI:
            if vzor.match(jmeno):
                out.add((nastroj, jmeno))
                break
    return out


def _spust(argv):
    """Vystup prikazu, nebo None kdyz nejde spustit.

    `universal_newlines` zamerne, ne `text`: ten je az od 3.7 a agent musi
    bezet i na starsim systemu.
    """
    try:
        v = subprocess.run(argv, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=TIMEOUT)
    except Exception:
        return None
    if v.returncode != 0:
        return None
    return v.stdout or ""


def _odezva(text):
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16]


def _rozdil(stare, nove, strop=6):
    """Co pribylo a co zmizelo. Vraci kratky popis pro cloveka."""
    s = set(stare or [])
    n = set(nove or [])
    pribylo = sorted(n - s)
    zmizelo = sorted(s - n)
    casti = []
    if pribylo:
        casti.append("added: " + "; ".join(pribylo[:strop])
                     + (" …" if len(pribylo) > strop else ""))
    if zmizelo:
        casti.append("removed: " + "; ".join(zmizelo[:strop])
                     + (" …" if len(zmizelo) > strop else ""))
    return " | ".join(casti)


class NetConfigChecks:

    # ── Firewall ────────────────────────────────────────────────────────────

    @staticmethod
    def _firewall_pravidla():
        """Pravidla firewallu jako seznam radku a jmeno nastroje.

        Zkousi se v poradi, v jakem jsou na systemu autoritativni: kde bezi
        firewalld, jsou iptables jen jeho vystup, takze by se tataz zmena
        hlasila dvakrat.
        """
        vystup = _spust(["firewall-cmd", "--list-all-zones"])
        if vystup is not None:
            return "firewalld", [r.strip() for r in vystup.splitlines() if r.strip()]

        vystup = _spust(["nft", "list", "ruleset"])
        if vystup is not None and vystup.strip():
            return "nftables", [r.strip() for r in vystup.splitlines() if r.strip()]

        radky = []
        for tabulka in ("filter", "nat"):
            v = _spust(["iptables", "-S", "-t", tabulka])
            if v is None:
                continue
            radky += ["%s %s" % (tabulka, r.strip())
                      for r in v.splitlines() if r.strip()]
        if radky:
            return "iptables", radky
        return "", []

    @register_check(47)
    def check_firewall_drift(self):
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('firewall', False):
            return events

        nastroj, pravidla = self._firewall_pravidla()
        if not nastroj:
            return events

        state_key = "netconfig:firewall"
        if not getattr(self, 'firewall_baseline_initialized', False):
            self.firewall_baseline = list(pravidla)
            self.firewall_baseline_initialized = True
            return events

        if list(pravidla) == list(self.firewall_baseline):
            return events

        # Zprava nese ROZDIL, ne cely vystup: cely ruleset je dlouhy a jeho
        # zmena by zpravu promenila celou, takze by nebylo videt, co se
        # zmenilo.
        popis = _rozdil(self.firewall_baseline, pravidla)
        msg = ("Firewall ruleset changed (%s). %s" % (nastroj, popis)
               or "Firewall ruleset changed (%s)." % nastroj)
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_netconfig_firewall",
                "target": nastroj,
                "status": norm_severity(cfg.get('severity'), 'WARNING'),
                "message": msg,
            })
        # Novy stav se stava vychozim, aby se tataz zmena nehlasila porad.
        self.firewall_baseline = list(pravidla)
        return events

    # ── Smerovani ───────────────────────────────────────────────────────────

    @staticmethod
    def _routy():
        vystup = _spust(["ip", "-4", "route", "show"])
        if vystup is None:
            return []
        radky = []
        for r in vystup.splitlines():
            r = r.strip()
            if not r:
                continue
            # Polozky, ktere se meni samy (platnost zapujcky DHCP), by
            # hlasily zmenu pri kazdem obnoveni.
            for vzor in _SUM_ROUTY:
                r = vzor.sub("", r)
            radky.append(" ".join(r.split()))
        return radky

    @register_check(48)
    def check_route_drift(self):
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('routes', False):
            return events

        routy = self._routy()
        if not routy:
            return events

        state_key = "netconfig:routes"
        if not getattr(self, 'routes_baseline_initialized', False):
            self.routes_baseline = list(routy)
            self.routes_baseline_initialized = True
            return events

        if list(routy) == list(self.routes_baseline):
            return events

        # Zmena VYCHOZI routy je jina trida problemu nez pridana routa do
        # podsite: pres vychozi jde vsechen provoz mimo lokalni sit.
        def _vychozi(seznam):
            return sorted(r for r in seznam if r.startswith("default"))

        vychozi_zmena = _vychozi(self.routes_baseline) != _vychozi(routy)
        popis = _rozdil(self.routes_baseline, routy)
        if vychozi_zmena:
            msg = "DEFAULT ROUTE CHANGED. %s" % popis
            zavaznost = cfg.get('severity_default_route', 'CRITICAL').upper()
        else:
            msg = "Routing table changed. %s" % popis
            zavaznost = norm_severity(cfg.get('severity'), 'WARNING')

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_netconfig_routes",
                "target": "routes",
                "status": zavaznost,
                "message": msg,
            })
        self.routes_baseline = list(routy)
        return events

    # ── Prekladani jmen ─────────────────────────────────────────────────────

    # ── VPN a tunely uzivatelu ──────────────────────────────────────────────

    @register_check(50)
    def check_vpn_tunnels(self):
        """Vlastni VPN nebo tunel na stroji.

        Proc to je nalez: takova cesta obchazi firewall i blackhole na
        sitovych prvcich a skryva, odkud spojeni skutecne prichazi. Na
        login uzlu, kde ma shell kazdy, je to tichy druhy vstup do site.

        Hlasi se SOUCASNY STAV, ne zmena — tunel, ktery stoji, je nalez
        po celou dobu, co stoji. Zprava proto nenese nic pohybliveho
        (pocty peeru, prenesena data), jinak by ji delta filtr bral za
        novou pri kazdem cyklu a prebila by vsechno ostatni.
        """
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('vpn', False):
            return events

        povolena_rozhrani = set(cfg.get('vpn_allowed_interfaces') or [])
        povoleni_uzivatele = set(cfg.get('vpn_allowed_users') or [])
        povolene_nastroje = set(cfg.get('vpn_allowed_tools') or [])

        nalezy = []
        for nastroj, jmeno in _vpn_rozhrani():
            if jmeno in povolena_rozhrani or nastroj in povolene_nastroje:
                continue
            nalezy.append("%s (%s)" % (nastroj, jmeno))
        for nastroj, kdo, odkud in _vpn_procesy():
            if nastroj in povolene_nastroje or (kdo and kdo in povoleni_uzivatele):
                continue
            popis = "%s (proces, uzivatel=%s" % (nastroj, kdo or "?")
            if odkud:
                popis += ", z %s" % odkud
            nalezy.append(popis + ")")

        state_key = "netconfig:vpn"
        if nalezy:
            # Serazene, aby text nezavisel na poradi pruchodu /proc.
            msg = ("User VPN/tunnel present: %s. Such a path bypasses the "
                   "firewall and hides the real source of connections."
                   % "; ".join(sorted(set(nalezy))))
            status = cfg.get('vpn_severity', 'WARNING').upper()
        else:
            msg = "No user VPN or tunnel present."
            status = "OK"

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_netconfig_vpn",
                "target": "vpn",
                "status": status,
                "message": msg,
            })
        return events

    @staticmethod
    def _prekladace(cesta="/etc/resolv.conf"):
        """Adresy prekladacu a vyhledavaci domeny ze souboru."""
        try:
            with open(cesta, "r", encoding="utf-8", errors="replace") as f:
                obsah = f.read()
        except OSError:
            return []
        out = []
        for radek in obsah.splitlines():
            radek = radek.split("#", 1)[0].strip()
            if not radek:
                continue
            if radek.split()[0] in ("nameserver", "search", "domain", "options"):
                out.append(" ".join(radek.split()))
        return out

    @register_check(49)
    def check_dns_drift(self):
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('dns', False):
            return events

        cesta = cfg.get('resolv_path', '/etc/resolv.conf')
        prekladace = self._prekladace(cesta)
        if not prekladace:
            return events

        state_key = "netconfig:dns"
        if not getattr(self, 'dns_baseline_initialized', False):
            self.dns_baseline = list(prekladace)
            self.dns_baseline_initialized = True
            return events

        if list(prekladace) == list(self.dns_baseline):
            return events

        # Zmena PREKLADACE je zavaznejsi nez zmena vyhledavaci domeny:
        # podvrzenym prekladacem se da odklonit prakticky cokoli.
        def _ns(seznam):
            return sorted(r for r in seznam if r.startswith("nameserver"))

        ns_zmena = _ns(self.dns_baseline) != _ns(prekladace)
        popis = _rozdil(self.dns_baseline, prekladace)
        if ns_zmena:
            msg = "DNS RESOLVER CHANGED. %s" % popis
            zavaznost = cfg.get('severity_nameserver', 'CRITICAL').upper()
        else:
            msg = "DNS configuration changed. %s" % popis
            zavaznost = norm_severity(cfg.get('severity'), 'WARNING')

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_netconfig_dns",
                "target": os.path.basename(cesta),
                "status": zavaznost,
                "message": msg,
            })
        self.dns_baseline = list(prekladace)
        return events
