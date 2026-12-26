"""Security checks: listening ports and network exposure (mixin of SecurityChecks)."""
import re, subprocess

from checks import privileged, procfs, register_check
from checks.security_common import _parse_allowed_ports


class PortChecks:
    @staticmethod
    def _ephemeral_range():
        """Dynamic port range (net.ipv4.ip_local_port_range). Ports in it are short-lived
        client/helper sockets, never a deliberately exposed service."""
        try:
            lo, hi = open("/proc/sys/net/ipv4/ip_local_port_range").read().split()
            return int(lo), int(hi)
        except Exception:
            return 32768, 60999

    def _get_listening_ports(self):
        """Ports reachable from the network. Loopback-only listeners (local helper ports
        of user apps - AI CLIs, model runners, editors) and the ephemeral range are
        skipped, as are ports in checks.security.allowed_ports."""
        active_ports = set()
        self._port_owner = {}
        ignored_ports = {"123", "53", "68", "111", "22", "80", "443"}
        sec_config = self.config.get('checks', {}).get('security', {})
        allow_single, allow_ranges = _parse_allowed_ports(sec_config.get('allowed_ports', []))
        ignored_ports |= allow_single
        allowed_owners = [str(o) for o in (sec_config.get('allowed_port_owners') or [])]
        eph_lo, eph_hi = self._ephemeral_range()
        try:
            listening = privileged("listening")      # without root, ss does not show whose port it is
            if listening is None:
                listening = subprocess.run(["ss", "-tulpn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                           universal_newlines=True, errors="backslashreplace", timeout=10).stdout
            lines = listening.splitlines()
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    protocol = "tcp" if "tcp" in parts[0].lower() else "udp"
                    local_addr = parts[4]
                    if ":" in local_addr:
                        host, port = local_addr.rsplit(":", 1)
                        host = host.strip("[]").split("%")[0]
                        if host.startswith("127.") or host == "::1":
                            continue
                        if port.isdigit() and eph_lo <= int(port) <= eph_hi:
                            continue
                        if port.isdigit() and any(lo <= int(port) <= hi for lo, hi in allow_ranges):
                            continue
                        if port not in ignored_ports:
                            active_ports.add(f"{protocol}:{port}")
                            m_proc = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
                            if m_proc:
                                if self._owner_allowed(m_proc.group(1), m_proc.group(2), allowed_owners):
                                    active_ports.discard(f"{protocol}:{port}")
                                    continue
                                self._port_owner[f"{protocol}:{port}"] = (m_proc.group(1), m_proc.group(2))
        except Exception as e:
            print(f"[-] Listening sockets scanning failure: {e}", flush=True)
        return active_ports

    @staticmethod
    def _owner_allowed(process, pid, allowed_owners):
        """True when the listening process matches checks.security.allowed_port_owners.

        An entry is a process name as shown by ss (e.g. "exampled") or
        "user:<account>" (e.g. "user:appsvc") for services with changing ports."""
        if not allowed_owners:
            return False
        if process in allowed_owners:
            return True
        users = {o[5:] for o in allowed_owners if o.startswith("user:")}
        if not users:
            return False
        try:
            import pwd
            for r in procfs.read(pid, "status").splitlines():
                if r.startswith("Uid:"):
                    return pwd.getpwuid(int(r.split()[1])).pw_name in users
        except Exception:
            pass
        return False

    @staticmethod
    def _process_owner(pid):
        """(user, systemd unit, unit_from_package) of a process.

        From a package = the unit is enabled and its file is in
        /usr/lib/systemd/system or /lib/systemd/system, where the package
        manager puts it. Anyone with root can create a unit in
        /etc/systemd/system, so such a unit is not treated as a known service."""
        user = unit = ""
        packaged = False
        try:
            import pwd
            for r in procfs.read(pid, "status").splitlines():
                if r.startswith("Uid:"):
                    user = pwd.getpwuid(int(r.split()[1])).pw_name
                    break
        except Exception:
            pass
        try:
            for r in procfs.read(pid, "cgroup").splitlines():
                for part in r.strip().split("/"):
                    if part.endswith(".service"):
                        unit = part
        except Exception:
            pass
        if unit:
            try:
                p = subprocess.run(["systemctl", "show", "-p", "FragmentPath", "-p", "UnitFileState", unit],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   universal_newlines=True, errors="backslashreplace", timeout=10)
                props = dict(r.split("=", 1) for r in p.stdout.splitlines() if "=" in r)
                packaged = (props.get("UnitFileState") == "enabled"
                             and props.get("FragmentPath", "").startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/")))
            except Exception:
                pass
        return user, unit, packaged

    @register_check(30)
    def check_network_ports(self):
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_ports', False):
            return events
            
        current_ports = self._get_listening_ports()
        state_key = "network:ports_drift"
        
        sec_cfg = self.config.get('checks', {}).get('security', {})
        try:
            uptime = float(open("/proc/uptime").read().split()[0])
        except Exception:
            uptime = 1e9
        if not self.ports_initialized:
            # Right after boot services are still starting. A baseline taken now would
            # flag every late service as "new". Ports opened during the settle window
            # end up in the baseline without a report.
            settle = int(sec_cfg.get('baseline_settle_seconds', 900))
            if uptime < settle:
                return events
            self.baseline_ports = current_ports
            self.ports_initialized = True
            print(f"[*] Sockets Baseline compiled. Tracked ports list: {list(self.baseline_ports)}", flush=True)
            return events

        unassigned_ports = current_ports - self.baseline_ports
        # UDP ports are expected (DNS, NTP, mDNS, etc.) — only flag new TCP ports
        suspicious = sorted(p for p in unassigned_ports if p.startswith('tcp:'))
        # Uptime when each new port was first seen: a port that showed up within
        # boot_low_seconds after boot is most likely a slow service -> low severity.
        first_seen = getattr(self, '_port_first_uptime', {})
        for p in suspicious:
            first_seen.setdefault(p, uptime)
        self._port_first_uptime = {p: u for p, u in first_seen.items() if p in suspicious}
        boot_low = int(sec_cfg.get('boot_low_seconds', 3600))
        current_status = "WARNING" if suspicious else "OK"

        severity = None
        if current_status == "WARNING":
            msg = f"Security Alert! Unregistered listening ports identified after initialization: {suspicious}"
            # Who holds the port — without the PID, so the text does not change every cycle.
            descrs, all_packaged = [], True
            for port in suspicious:
                proc, pid = getattr(self, "_port_owner", {}).get(port, ("", ""))
                user, unit, packaged = self._process_owner(pid) if pid else ("", "", False)
                late_boot = self._port_first_uptime.get(port, 1e9) < boot_low
                all_packaged = all_packaged and (packaged or late_boot)
                detail = ", ".join(x for x in ("user " + user if user else "",
                                               unit, "packaged service" if packaged else "",
                                               "shortly after boot" if late_boot else "") if x)
                descrs.append("%s %s%s" % (port, proc or "unknown process", " (%s)" % detail if detail else ""))
            msg += ". Owners: " + "; ".join(descrs)
            # A port of an enabled packaged service, or one that appeared shortly
            # after boot, is most likely a late service: low. Anything else stays high.
            severity = "low" if all_packaged else "high"
        else:
            msg = "Network architecture returned back to trusted baseline configurations matrix."
            
        if self.should_report(state_key, msg):
            evt = {
                "plugin": "agent_network_port_security",
                "target": "sockets",
                "status": current_status,
                "message": msg
            }
            if severity:
                evt["severity"] = severity
            events.append(evt)
        return events
