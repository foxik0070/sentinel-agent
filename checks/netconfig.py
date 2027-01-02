"""Network configuration: firewall, routing, name resolution, VPNs and tunnels.

A change of a route or of the name resolver is a common way to divert
traffic or blind monitoring — and tampering usually starts with the firewall.

What is watched is the CHANGE AGAINST THE BASELINE, not an absolute form: the
agent cannot know what the firewall or routing table should look like. The
baseline is taken on the first run and stored so it survives a restart.

All checks are DISABLED by default: on a machine whose network changes
routinely (laptop, DHCP, containers) it would be noise.

VPNs and tunnels are an exception to "watch the change": a tunnel that is up
is a finding for as long as it is up, not only at the moment it came up.
"""
import hashlib
import os
import re
import subprocess

from checks import procfs, register_check, norm_severity

TIMEOUT = 15

# What is dropped from the output because it changes by itself and is not tampering.
_SUM_ROUTES = (
    re.compile(r"\bexpires\s+\d+sec\b"),
    re.compile(r"\berror\s+\d+\b"),
)


# Counters and handles of a ruleset change by themselves.
_RULE_NOISE = (re.compile(r"\s*\bpackets \d+ bytes \d+"), re.compile(r"\s*\bused \d+ [kmg]?bytes\b"),
               re.compile(r"\s*# handle \d+"))
_F2B = re.compile(r"\bf2b-")
_LETS_IN = re.compile(r"\b(accept|dnat|snat|redirect|masquerade|tproxy)\b|-j (ACCEPT|DNAT|SNAT|REDIRECT|MASQUERADE|TPROXY)\b")


def _stable_rules(lines):
    """The ruleset without what changes by itself: counters, the elements of sets filled at run time and the chains
    of fail2ban. A rule of a fail2ban chain that lets traffic through or redirects it stays: fail2ban only blocks."""
    out, blocks, skip = [], [], 0           # blocks: [is fail2ban's, is a set filled at run time] per open brace
    for line in lines:
        for pattern in _RULE_NOISE:
            line = pattern.sub("", line)
        opened = line.count("{") - line.count("}")
        if not skip and blocks and blocks[-1][1] and line.startswith("elements"):
            skip = opened
            continue
        if skip:
            skip = max(0, skip + opened)
            continue
        if blocks and line.startswith("flags") and ("dynamic" in line or "timeout" in line):
            blocks[-1][1] = True
        f2b = bool(_F2B.search(line)) or any(b[0] for b in blocks)
        if not f2b or _LETS_IN.search(line.replace("policy accept", "")):
            out.append(line)
        if opened > 0:
            blocks.extend([f2b, False] for _ in range(opened))
        elif opened < 0:
            del blocks[opened:]
    return out


# Tools a user can build their own path into the network with. The key is the
# BINARY NAME, because it also reveals what runs without an interface
# (e.g. the daemon started, the tunnel is not up yet).
# Note: DAEMONS only, not one-off commands. `tailscale` (CLI) or `wg-quick`
# live for a second, so the report would flicker between finding and OK
# depending on whether it happens to run — and the delta filter would report
# every flip. A running tunnel is recognised by its daemon or its interface.
_VPN_PROCESSES = {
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
    # Tunnels are not VPNs, but do the same: a way in outside of oversight.
    "cloudflared": "cloudflared tunnel",
    "ngrok": "ngrok tunnel",
    "zrok": "zrok tunnel",
    "frpc": "frp tunnel",
    "sshuttle": "sshuttle tunnel",
    # Userspace WireGuard — like tailscale in userspace mode it creates NO
    # interface, so it cannot be found by interface.
    "wireproxy": "wireproxy",
    "chisel": "chisel tunnel",
    "bore": "bore tunnel",
    "rathole": "rathole tunnel",
    "frps": "frp tunnel (server)",
    "gost": "gost tunnel",
    "wstunnel": "wstunnel",
    "tun2socks": "tun2socks",
    "pagekite": "pagekite tunnel",
    "npc": "nps tunnel",
    "nps": "nps tunnel (server)",
    "ligolo": "pivot ligolo",
    "ligolo-ng": "pivot ligolo",
    # DNS tunnels get through even where everything else is closed.
    "iodine": "iodine DNS tunnel",
    "iodined": "iodine DNS tunnel",
    "dnstt-client": "dnstt DNS tunnel",
    "dnstt-server": "dnstt DNS tunnel",
}

# Deliberately NOT in the table: `socat`, `stunnel`, plain `ssh`. Tunnels are
# built with them too, but legitimate use is far more common, so they would
# mostly report noise. The right signal for their abuse is an open port,
# which the port check watches, not the process name.
#
# LIMITATION for the whole table: detection is by BINARY NAME, so renaming
# defeats it. The second signal (interface) resists that, but userspace
# tunnels have no interface — the port remains.

# Interfaces. `tun`/`tap` are also used by virtualisation, so hosts where that
# is expected need an allowlist — not removing the pattern.
_VPN_INTERFACES = (
    (re.compile(r"^tailscale\d*$"), "tailscale"),
    (re.compile(r"^zt[0-9a-z]+$"), "zerotier"),
    (re.compile(r"^wg\d*$"), "wireguard"),
    (re.compile(r"^wt\d+$"), "netbird"),
    (re.compile(r"^nebula\d*$"), "nebula"),
    (re.compile(r"^CloudflareWARP$"), "cloudflare-warp"),
    (re.compile(r"^(tun|tap)\d+$"), "tun/tap"),
    (re.compile(r"^ppp\d+$"), "ppp"),
)


def _process_user(pid):
    """Name of the user the process runs as. Empty when unavailable."""
    try:
        for r in procfs.read(pid, "status").splitlines():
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


def _binary_origin(pid):
    """Path of the binary when it is OUTSIDE system directories.

    Distinguishes "sanctioned distribution install" from "the user brought it
    into their home" — the latter is the essence of the finding. This is how
    Tailscale runs without root using `--tun=userspace-networking`, which
    creates no interface and cannot be found by interface.
    """
    try:
        exe = os.readlink("/proc/%s/exe" % pid)
    except Exception:
        return ""
    if exe.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/opt/")):
        return ""
    return exe


def _vpn_processes():
    """Running daemons. Returns a set of (tool, user, origin)."""
    out = set()
    try:
        pid_list = procfs.pids()
    except Exception:
        return out
    for pid in pid_list:
        try:
            name = procfs.read(pid, "comm").strip()
        except Exception:
            # The process ended meanwhile — normal, not an error.
            continue
        tool = _VPN_PROCESSES.get(name)
        if not tool:
            continue
        out.add((tool, _process_user(pid), _binary_origin(pid)))
    return out


def _vpn_interfaces():
    """Interfaces that belong to a tunnel. Returns a set of (tool, name)."""
    out = set()
    output = _run_cmd(["ip", "-o", "link", "show"])
    if not output:
        return out
    for line in output.splitlines():
        # "3: wg0: <POINTOPOINT,...> mtu ..."
        parts = line.split(":", 2)
        if len(parts) < 2:
            continue
        name = parts[1].strip().split("@")[0]
        for pattern, tool in _VPN_INTERFACES:
            if pattern.match(name):
                out.add((tool, name))
                break
    return out


class _Cut(Exception):
    """The root helper handed out only the beginning of the output."""


def _run_cmd(argv):
    """Command output, or None when it cannot be run.

    `universal_newlines` on purpose, not `text`: that one exists only since
    3.7 and the agent must run on older systems too.
    """
    try:
        v = subprocess.run(argv, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL,
                           universal_newlines=True, errors="backslashreplace", timeout=TIMEOUT)
    except Exception:
        return None
    if v.returncode != 0:
        return None
    if getattr(v, "cut", False) is True:
        raise _Cut(argv[0])
    return v.stdout or ""


def _digest(text):
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16]


def _diff(old, new, cap=6):
    """What was added and what vanished. Returns a short human description."""
    s = set(old or [])
    n = set(new or [])
    added = sorted(n - s)
    vanished = sorted(s - n)
    parts = []
    if added:
        parts.append("added: " + "; ".join(added[:cap])
                     + (" …" if len(added) > cap else ""))
    if vanished:
        parts.append("removed: " + "; ".join(vanished[:cap])
                     + (" …" if len(vanished) > cap else ""))
    return " | ".join(parts)


class NetConfigChecks:

    # ── Firewall ────────────────────────────────────────────────────────────

    @staticmethod
    def _firewall_rules():
        """Firewall rules as a list of lines, plus the tool name.

        Tried in the order in which they are authoritative on the system:
        where firewalld runs, iptables is only its output, so the same change
        would be reported twice.
        """
        output = _run_cmd(["firewall-cmd", "--list-all-zones"])
        if output is not None:
            return "firewalld", [r.strip() for r in output.splitlines() if r.strip()]

        output = _run_cmd(["nft", "list", "ruleset"])
        if output is not None and output.strip():
            return "nftables", [r.strip() for r in output.splitlines() if r.strip()]

        nft_answered, lines = output is not None, []
        for table in ("filter", "nat"):
            v = _run_cmd(["iptables", "-S", "-t", table])
            if v is None:
                continue
            lines += ["%s %s" % (table, r.strip())
                      for r in v.splitlines() if r.strip()]
        if lines:
            return "iptables", lines
        # nft answered with nothing and there is no iptables: the ruleset is empty, which is not "no firewall tool"
        return ("nftables" if nft_answered else ""), []

    def _drift_event(self, key, plugin, target, severity, descr):
        """A change is an event: the new state becomes the baseline, the finding lasts a day (with the changes that
        followed) and then an "ok" closes it."""
        worst = (self.events_shown.get(key) or {}).get("severity") if self.event_shown(key) else None
        if self._LEVELS.get(worst, 0) > self._LEVELS.get(severity, 0):
            severity = worst
        changes, ids = self.note_event(key, [descr])
        self.events_shown[key]["severity"] = severity
        msg = " Then: ".join(changes)
        self.last_reported_states[key] = msg
        return {"plugin": plugin, "target": target, "status": severity, "message": msg, "event_ids": ids}

    def _drift_over(self, key, plugin, target):
        msg = "No change of the network configuration in the last day."
        if key in self.last_reported_states and not self.event_shown(key) and self.should_report(key, msg):
            return [{"plugin": plugin, "target": target, "status": "OK", "message": msg}]
        return []

    @register_check(47)
    def check_firewall_drift(self):
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('firewall', False):
            return events

        # A ruleset that did not come whole is not compared: what is missing would look removed, and a change after
        # the cut would not be seen - which is said.
        try:
            tool, rules = self._firewall_rules()
        except _Cut as e:
            msg = ("Changes of the firewall are not watched: the ruleset is too large to be read whole (%s)." % e)
            if self.should_report("netconfig:firewall_cut", msg):
                events.append({"plugin": "agent_netconfig_firewall", "target": "size", "status": "WARNING",
                               "message": msg})
            return events
        if self.last_reported_states.pop("netconfig:firewall_cut", None):
            events.append({"plugin": "agent_netconfig_firewall", "target": "size", "status": "OK",
                           "message": "The firewall ruleset is read whole again."})
        if not tool:
            return events
        rules = _stable_rules(rules)

        state_key = "netconfig:firewall"
        if not getattr(self, 'firewall_baseline_initialized', False):
            self.firewall_baseline = list(rules)
            self.firewall_baseline_initialized = True
            return events

        before = _stable_rules(self.firewall_baseline)      # an older version stored the counters too
        if rules == before:
            self.firewall_baseline = rules
            return self._drift_over(state_key, "agent_netconfig_firewall", tool)

        # The message carries the DIFF, not the whole output: the full ruleset
        # is long and its change would replace the whole message, so you could
        # not see what changed.
        msg = "Firewall ruleset changed (%s). %s" % (tool, _diff(before, rules))
        if not rules:
            msg = "THE FIREWALL HAS NO RULES. " + msg
        events.append(self._drift_event(state_key, "agent_netconfig_firewall", tool,
                                        norm_severity(cfg.get('severity'), 'WARNING'), msg))
        # The new state becomes the baseline so the same change is not reported forever.
        self.firewall_baseline = list(rules)
        return events

    # ── Routing ─────────────────────────────────────────────────────────────

    @staticmethod
    def _routes():
        output = _run_cmd(["ip", "-4", "route", "show"])
        if output is None:
            return None
        lines = []
        for r in output.splitlines():
            r = r.strip()
            if not r:
                continue
            # Entries that change by themselves (DHCP lease lifetime) would
            # report a change on every renewal.
            for pattern in _SUM_ROUTES:
                r = pattern.sub("", r)
            lines.append(" ".join(r.split()))
        return lines

    @register_check(48)
    def check_route_drift(self):
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('routes', False):
            return events

        routes = self._routes()
        # None = the command failed; an empty table is a state of its own, but not one to start a baseline from.
        if routes is None or not (routes or getattr(self, 'routes_baseline_initialized', False)):
            return events

        state_key = "netconfig:routes"
        new6 = self._new_gateways6()
        if not getattr(self, 'routes_baseline_initialized', False):
            self.routes_baseline = list(routes)
            self.routes_baseline_initialized = True
            return events

        if list(routes) == list(self.routes_baseline) and not new6:
            return self._drift_over(state_key, "agent_netconfig_routes", "routes")

        # A change of the DEFAULT route is a different class of problem than an
        # added subnet route: all traffic outside the local network goes via it.
        def _default_routes(lst):
            return sorted(r for r in lst if r.startswith("default"))

        default_change = _default_routes(self.routes_baseline) != _default_routes(routes)
        descr = _diff(self.routes_baseline, routes)
        if new6:
            default_change = True
            added = "New IPv6 default gateway: %s." % ", ".join(new6)
            descr = added if list(routes) == list(self.routes_baseline) else "%s %s" % (added, descr)
        if default_change:
            msg = "DEFAULT ROUTE CHANGED. %s" % descr
            severity = norm_severity(cfg.get('severity_default_route'), 'CRITICAL')
        else:
            msg = "Routing table changed. %s" % descr
            severity = norm_severity(cfg.get('severity'), 'WARNING')

        events.append(self._drift_event(state_key, "agent_netconfig_routes", "routes", severity, msg))
        self.routes_baseline = list(routes)
        return events

    @staticmethod
    def _gateways6():
        """The IPv6 default gateways, "address dev interface"; None when they cannot be asked. Only these: the rest of
        such a route (lifetime, metric) changes with every router advertisement."""
        output = _run_cmd(["ip", "-6", "route", "show", "default"])
        if output is None:
            return None
        return sorted({"%s dev %s" % (a, d) for a, d in re.findall(r"via ([0-9a-fA-F]*:[0-9a-fA-F:.]*) dev (\S+)", output)})

    def _new_gateways6(self):
        """Gateways not seen before. A router that stops advertising and comes back is not new."""
        now = self._gateways6()
        if now is None:
            return []
        seen = getattr(self, "routes6_seen", None)
        if seen is None:                          # the first look is the baseline, also when there is none
            self.routes6_seen = now
            return []
        new = [g for g in now if g not in seen]
        self.routes6_seen = (seen + new)[-32:]
        return new

    # ── Name resolution ─────────────────────────────────────────────────────

    # ── User VPNs and tunnels ───────────────────────────────────────────────

    @register_check(50)
    def check_vpn_tunnels(self):
        """A user's own VPN or tunnel on the machine.

        Why it is a finding: such a path bypasses the firewall and blackholing
        on network devices and hides where connections really come from. On a
        login host, where everyone has a shell, it is a quiet second way into
        the network.

        The CURRENT STATE is reported, not a change — a tunnel that is up is a
        finding for as long as it is up. The message therefore carries nothing
        that changes (peer counts, transferred data), otherwise the delta
        filter would treat it as new every cycle and drown everything else.
        """
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('vpn', False):
            return events

        allowed_ifaces = set(cfg.get('vpn_allowed_interfaces') or [])
        allowed_users = set(cfg.get('vpn_allowed_users') or [])
        allowed_tools = set(cfg.get('vpn_allowed_tools') or [])

        findings = []
        for tool, name in _vpn_interfaces():
            if name in allowed_ifaces or tool in allowed_tools:
                continue
            findings.append("%s (%s)" % (tool, name))
        for tool, who, origin in _vpn_processes():
            if tool in allowed_tools or (who and who in allowed_users):
                continue
            descr = "%s (process, user=%s" % (tool, who or "?")
            if origin:
                descr += ", from %s" % origin
            findings.append(descr + ")")

        state_key = "netconfig:vpn"
        if findings:
            # Sorted so the text does not depend on the /proc walk order.
            msg = ("User VPN/tunnel present: %s. Such a path bypasses the "
                   "firewall and hides the real source of connections."
                   % "; ".join(sorted(set(findings))))
            status = norm_severity(cfg.get('vpn_severity'), 'WARNING')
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
    def _resolvers(path="/etc/resolv.conf"):
        """Resolver addresses and search domains from the file."""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except FileNotFoundError:
            return []
        except OSError:
            return None
        out = []
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.split()[0] in ("nameserver", "search", "domain", "options"):
                out.append(" ".join(line.split()))
        return out

    RESOLVED_UPSTREAM = "/run/systemd/resolve/resolv.conf"
    _STUB = ("nameserver 127.0.0.53", "nameserver 127.0.0.54")

    def _new_upstream(self, resolvers):
        """With systemd-resolved /etc/resolv.conf names only its local stub: the servers behind it are read from the
        file resolved writes. Returns those not seen before (a network left and joined again is not new)."""
        servers = [r for r in resolvers or [] if r.startswith("nameserver")]
        if not servers or any(s not in self._STUB for s in servers):
            return []
        upstream = self._resolvers(self.RESOLVED_UPSTREAM)
        if not upstream:
            return []
        now = sorted({r.split()[1] for r in upstream if r.startswith("nameserver ")})
        seen = getattr(self, "dns_upstream_seen", None)
        if seen is None:
            self.dns_upstream_seen = now
            return []
        new = [s for s in now if s not in seen]
        self.dns_upstream_seen = (seen + new)[-64:]
        return new

    @register_check(49)
    def check_dns_drift(self):
        events = []
        cfg = self.config.get('checks', {}).get('netconfig', {})
        if not cfg.get('dns', False):
            return events

        path = cfg.get('resolv_path', '/etc/resolv.conf')
        resolvers = self._resolvers(path)
        new_upstream = self._new_upstream(resolvers)
        if resolvers is None or not (resolvers or getattr(self, 'dns_baseline_initialized', False)):
            return events

        state_key = "netconfig:dns"
        if not getattr(self, 'dns_baseline_initialized', False):
            self.dns_baseline = list(resolvers)
            self.dns_baseline_initialized = True
            return events

        if list(resolvers) == list(self.dns_baseline) and not new_upstream:
            return self._drift_over(state_key, "agent_netconfig_dns", os.path.basename(path))

        # A RESOLVER change is more serious than a search domain change:
        # a forged resolver can divert practically anything.
        def _ns(lst):
            return sorted(r for r in lst if r.startswith("nameserver"))

        ns_change = _ns(self.dns_baseline) != _ns(resolvers)
        descr = _diff(self.dns_baseline, resolvers)
        if new_upstream:
            ns_change = True
            added = "New upstream resolver: %s." % ", ".join(new_upstream)
            descr = added if list(resolvers) == list(self.dns_baseline) else "%s %s" % (added, descr)
        if ns_change:
            msg = "DNS RESOLVER CHANGED. %s" % descr
            severity = norm_severity(cfg.get('severity_nameserver'), 'CRITICAL')
        else:
            msg = "DNS configuration changed. %s" % descr
            severity = norm_severity(cfg.get('severity'), 'WARNING')

        events.append(self._drift_event(state_key, "agent_netconfig_dns", os.path.basename(path), severity, msg))
        self.dns_baseline = list(resolvers)
        return events
