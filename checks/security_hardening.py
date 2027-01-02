"""Security checks: outbound connections, privileged groups, immutable flags,
raw sockets, SSL certificates (mixin of SecurityChecks)."""
import fcntl, ipaddress, os, re, socket, ssl, stat, struct, subprocess, sys
from datetime import datetime, timezone

from checks import HelperUnavailable, procfs, register_check
from checks.decoy import in_container
from checks.security_common import shown_paths, socket_owner

IMMUTABLE_PER_DIR = 5000


def _tls_ports(config):
    """{"port:443" or "port:443:name": (port, name sent as SNI)} of checks.security.ssl_ports; an entry is a port, or
    "name:port" where the service needs the name to pick its certificate."""
    listed = (((config.get("checks") or {}).get("security") or {}).get("ssl_ports"))
    out = {}
    for entry in listed if isinstance(listed, list) else []:
        name, _, port = str(entry).rpartition(":")
        if port.isdigit() and 0 < int(port) < 65536:
            out["port:%s" % entry] = (int(port), name or None)
    return out


def _served_certificate(port, name):
    """(certificate of the service on this machine as PEM, why not). Not verified: only its end date is wanted."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT if hasattr(ssl, "PROTOCOL_TLS_CLIENT") else ssl.PROTOCOL_TLS)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
            with context.wrap_socket(connection, server_hostname=name) as tls:
                return ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)), None
    except (OSError, ValueError) as e:               # ssl.SSLError is an OSError
        return None, "no TLS connection to 127.0.0.1:%d (%s)" % (port, type(e).__name__)
_GETFLAGS = 0x80006601 | struct.calcsize("l") << 16        # FS_IOC_GETFLAGS, what lsattr asks
_IMMUTABLE = 0x10


def is_immutable(path):
    """The immutable attribute of a regular file; False also when it cannot be asked. No process per file: any user can
    make thousands of files in /tmp."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        flags = fcntl.ioctl(fd, _GETFLAGS, b"\0" * 8)
        return bool(struct.unpack("i", flags[:4])[0] & _IMMUTABLE)
    except OSError:
        return False
    finally:
        os.close(fd)


def _address(ip):
    """An address in one form, however it was written; None for "any address"."""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return None if ip.is_unspecified else str(ip)


def listening_sockets(tables=("/proc/net/tcp", "/proc/net/tcp6")):
    """{(address or None for any, port)} of the TCP services here."""
    found = set()
    for table in tables:
        try:
            with open(table) as f:
                for line in f:
                    cells = line.split()
                    if len(cells) > 3 and cells[3] == "0A":
                        address, port = cells[1].split(":")
                        raw = bytes.fromhex(address)          # words of the machine's byte order
                        if sys.byteorder == "little":
                            raw = b"".join(raw[k:k + 4][::-1] for k in range(0, len(raw), 4))
                        found.add((_address(ipaddress.ip_address(raw)), int(port, 16)))
        except (OSError, ValueError):
            pass
    return found


def _is_service(local, services):
    """Does `local` ("address:port" of ss) belong to one of the services?"""
    address, _, port = local.rpartition(":")
    try:
        ip = _address(ipaddress.ip_address(address.strip("[]").split("%")[0].rstrip("]")))
        return bool({(None, int(port)), (ip, int(port))} & services)
    except ValueError:
        return False


class HardeningChecks:
    KERNEL_SYS = "/proc/sys/kernel"
    _PROGRAM_DIRS = ("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/")
    _MODPROBE = ("", "/sbin/modprobe", "/usr/sbin/modprobe", "/bin/modprobe", "/usr/bin/modprobe",
                 "/bin/kmod", "/usr/bin/kmod", "/sbin/kmod", "/usr/sbin/kmod",
                 # loading on demand switched off
                 "/bin/false", "/usr/bin/false", "/bin/true", "/usr/bin/true", "/dev/null")

    def _kernel_value(self, name):
        try:
            with open(os.path.join(self.KERNEL_SYS, name), errors="replace") as f:
                return f.read(4096).strip()
        except OSError:
            return None

    @register_check(57)
    def check_kernel_settings(self):
        """Kernel settings used to get root: a program run as root on every crash (core_pattern) or on a missing module
        (modprobe), and unprivileged BPF switched back on."""
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False) or in_container():
            return []                                    # these are the host's
        bad = []
        core = self._kernel_value("core_pattern") or ""
        if core.startswith("|"):
            words = core[1:].split()
            program = os.path.normpath(words[0]) if words else ""
            if not program.startswith(self._PROGRAM_DIRS) or program.startswith("/usr/local/tmp/"):
                bad.append("core_pattern runs %r on every crash" % core[:120])
        modprobe = self._kernel_value("modprobe")
        if modprobe is not None and modprobe not in self._MODPROBE:
            bad.append("the module loader (kernel.modprobe) is %r" % modprobe[:120])
        bpf = self._kernel_value("unprivileged_bpf_disabled")
        if bpf == "0" and "security:bpf_was_off" in self.last_reported_states:
            bad.append("unprivileged BPF, disabled before, is allowed again (unprivileged_bpf_disabled=0)")
        elif bpf in ("1", "2"):
            self.last_reported_states["security:bpf_was_off"] = "yes"
        key = "security:kernel_settings"
        if not bad and key not in self.last_reported_states:
            return []
        status = "CRITICAL" if bad else "OK"
        msg = ("Kernel setting that gives root to whoever set it: %s." % "; ".join(bad)) if bad \
            else "Kernel settings are as expected."
        if not self.should_report(key, msg):
            return []
        return [{"plugin": "agent_security_kernel_settings", "target": "sysctl", "status": status, "message": msg}]

    @staticmethod
    def _promisc_interfaces(allowed=()):
        """Interfaces in promiscuous mode, without bridge ports: a container veth,
        VM tap or uplink in a bridge is promiscuous by design (the bridge must
        see every frame). `allowed` lists interfaces that are promiscuous on
        purpose (an IDS sensor capturing on a bridge)."""
        found = []
        for iface in os.listdir('/sys/class/net'):
            if iface in allowed:
                continue
            flags_path = f"/sys/class/net/{iface}/flags"
            if not os.path.exists(flags_path):
                continue
            if os.path.exists(f"/sys/class/net/{iface}/brport"):
                continue
            with open(flags_path, 'r') as f:
                flags = int(f.read().strip(), 16)
            if flags & 0x100:  # IFF_PROMISC
                found.append(iface)
        return found

    # Remote ports strongly associated with reverse shells and mining pools.
    SUSPICIOUS_REMOTE_PORTS = {
        "1337", "3333", "4028", "4040", "4444", "4445", "5555", "6666",
        "6667", "7777", "9999", "14444", "14433", "45560",
    }

    @register_check(46)
    def check_outbound_connections(self):
        """Flags established outbound TCP connections to ports associated with
        reverse shells / mining pools."""
        events = []
        sec = self.config.get('checks', {}).get('security', {})
        if not sec.get('monitor_outbound', False):
            return events
        ports = set(self.SUSPICIOUS_REMOTE_PORTS) | {str(p) for p in sec.get('suspicious_remote_ports', [])}
        try:
            proc = subprocess.run(["ss", "-tnp", "state", "established"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
        except Exception as e:
            print(f"[-] Outbound connection scan failure: {e}", flush=True)
            return events

        hits, services = [], listening_sockets()
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            # With one state asked for, ss leaves the State column out
            column = 3 if parts and parts[0].isdigit() else 4
            if len(parts) <= column:
                continue
            peer = parts[column]
            rport = peer.rsplit(":", 1)[-1]
            # Somebody connected to a service here: their port is a random one and says nothing
            if rport in ports and not _is_service(parts[column - 1], services):
                owner = socket_owner(line)
                who = f" [{owner[0]} PID {owner[1]}]" if owner else ""
                hits.append(f"{peer}{who}")

        if not hits and getattr(proc, "cut", False) is True:
            return events                       # "none" cannot be said from a part of the connections
        state_key = "security:outbound"
        current_status = "WARNING" if hits else "OK"
        msg = (f"Outbound connection(s) to suspicious ports (reverse shell / mining pool): {', '.join(sorted(set(hits)))}"
               if hits else "No outbound connections to suspicious ports.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_outbound_monitor",
                "target": "connections",
                "status": current_status,
                "message": msg,
            })
        return events

    PRIVILEGED_GROUPS = ("sudo", "wheel", "docker", "adm", "lxd", "root")

    @register_check(55)
    def check_privileged_groups(self):
        """Baselines membership of privilege-granting groups; a new member is a
        WARNING (docker/lxd membership is effectively root)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_priv_groups', False):
            return events
        current = {}
        try:
            with open('/etc/group', 'r', errors="backslashreplace") as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) >= 4 and parts[0] in self.PRIVILEGED_GROUPS:
                        members = set(m for m in parts[3].strip().split(',') if m)
                        current[parts[0]] = members
        except Exception as e:
            print(f"[-] Privileged group scan failure: {e}", flush=True)
            return events

        state_key = "security:priv_groups"
        if not self.priv_groups_initialized:
            self.priv_groups_baseline = current
            self.priv_groups_initialized = True
            return events

        added = []
        for grp, members in current.items():
            new_members = members - self.priv_groups_baseline.get(grp, set())
            for m in sorted(new_members):
                added.append(f"{m} -> {grp}")
        if added:
            self.priv_groups_baseline = current
            added, ids = self.note_event(state_key, added)
            msg = f"New member(s) added to privilege-granting groups: {', '.join(added)}. docker/lxd/sudo membership grants root-equivalent access - verify this was intentional."
            self.last_reported_states[state_key] = msg
            events.append({
                "plugin": "agent_security_priv_groups",
                "target": "group_members",
                "status": "WARNING",
                "message": msg,
                "event_ids": ids,
            })
        else:
            self.priv_groups_baseline = current
            msg = "Privileged group membership matches trusted baseline."
            if not self.event_shown(state_key) and self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_priv_groups",
                    "target": "group_members",
                    "status": "OK",
                    "message": msg,
                })
        return events

    @register_check(52)
    def check_immutable_flags(self):
        """Detects the immutable attribute (chattr +i) on files in temp dirs or on
        tracked persistence files - attackers set it to protect a backdoor."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events
        # Persistence files first; of the temp directories, which any user can fill, a bounded number of files each.
        complete, targets = True, []
        try:
            targets += self._collect_persistence_files()
        except HelperUnavailable:
            complete = False
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            try:
                names = os.listdir(d)
            except OSError:
                continue
            complete = complete and len(names) <= IMMUTABLE_PER_DIR
            targets += [os.path.join(d, name) for name in names[:IMMUTABLE_PER_DIR]]
        immutable = [path for path in targets if is_immutable(path)]

        if not immutable and not complete:
            return events                       # "nothing immutable" cannot be said from a part of the paths
        state_key = "security:immutable"
        current_status = "WARNING" if immutable else "OK"
        msg = (f"Immutable (chattr +i) files in temp/persistence paths (backdoor protection?): {shown_paths(immutable, 20)}"
               if immutable else "No unexpected immutable files in temp/persistence paths.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_suspicious_activity",
                "target": "immutable_files",
                "status": current_status,
                "message": msg,
            })
        return events

    @register_check(53)
    def check_raw_sockets(self):
        """Flags processes holding raw IP sockets outside an expected daemon
        allowlist - possible scanner or backdoor."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_raw_sockets', False):
            return events
        allow = set(self.config.get('checks', {}).get('security', {}).get(
            'raw_socket_allow', ['dhclient', 'dhcpcd', 'NetworkManager', 'ping', 'ping6', 'systemd-network']))
        try:
            with open('/proc/net/raw', 'r') as f:
                raw_lines = f.readlines()[1:]
            with open('/proc/net/raw6', 'r') as f:
                raw_lines += f.readlines()[1:]
        except Exception:
            return events
        raw_inodes = set()
        for line in raw_lines:
            parts = line.split()
            if len(parts) >= 10:
                raw_inodes.add(parts[9])
        if not raw_inodes:
            state_key = "security:raw_sockets"
            if self.should_report(state_key, "No raw sockets open."):
                events.append({"plugin": "agent_security_suspicious_activity", "target": "raw_sockets",
                               "status": "OK", "message": "No raw sockets open."})
            return events

        offenders = []
        table = procfs.table()                  # whose sockets they are, only root sees
        for pid in procfs.pids():
            try:
                comm = procfs.read(pid, "comm").strip()
                if comm in allow:
                    continue
                # Asked first what the helper has: trying each process ourselves is a refused access every time.
                fds = (table.get(pid) or {}).get("fd")
                for link in fds.values() if fds else (os.readlink(f"/proc/{pid}/fd/{fd}") for fd in os.listdir(f"/proc/{pid}/fd")):
                    m = re.search(r'socket:\[(\d+)\]', link)
                    if m and m.group(1) in raw_inodes:
                        offenders.append(f"{comm} (PID {pid})")
                        break
            except Exception:
                continue

        if not offenders and not procfs.answered():
            return events                       # who holds them is not known
        state_key = "security:raw_sockets"
        current_status = "WARNING" if offenders else "OK"
        msg = (f"Process(es) holding raw sockets outside allowlist (scanner/backdoor?): {', '.join(sorted(set(offenders)))}"
               if offenders else "Raw socket holders all within expected daemon allowlist.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_suspicious_activity",
                "target": "raw_sockets",
                "status": current_status,
                "message": msg,
            })
        return events

    @staticmethod
    def _cert_problem(path):
        """Why a configured certificate file cannot be read, or None."""
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):     # opening a FIFO would block the whole cycle
                return "not a regular file"
            with open(path, "rb"):
                return None
        except FileNotFoundError:
            return "the file does not exist"
        except OSError as e:
            return e.strerror or type(e).__name__

    @register_check(210)
    def check_ssl_cert_expiration(self):
        events = []
        cert_config = self.config.get('checks', {}).get('security', {}).get('ssl_certs', [])
        cert_config = cert_config if isinstance(cert_config, list) else []
        ports = _tls_ports(self.config)
        if not cert_config and not ports:
            return events

        security = self.config.get('checks', {}).get('security', {})

        def days(key, default):
            value = security.get(key)
            # Only a positive whole number counts (bool is an int in Python).
            return value if type(value) is int and value > 0 else default

        crit_days = days('ssl_crit_days', 3)
        # A warning threshold below the critical one would leave no warning band.
        warn_days = max(days('ssl_warn_days', 14), crit_days)

        for cert_path in [c for c in cert_config if isinstance(c, str) and c] + list(ports):
            state_key = f"security:ssl_expire:{cert_path}"
            try:
                command, kwargs = ["openssl", "x509", "-enddate", "-noout"], {}
                if cert_path in ports:                  # what the running service presents, not what lies on disk
                    pem, problem = _served_certificate(*ports[cert_path])
                    kwargs["input"] = pem
                else:
                    problem = self._cert_problem(cert_path)
                    command += ["-in", cert_path]
                if problem is None:
                    proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                          universal_newlines=True, errors="backslashreplace", timeout=10, **kwargs)
                    if proc.returncode != 0:
                        problem = "no certificate can be read from " + ("the service" if cert_path in ports else "the file")
                if problem:
                    msg = f"SSL Certificate target '{cert_path}' cannot be checked: {problem}."
                    if self.should_report(state_key, msg):
                        events.append({"plugin": "agent_ssl_cert_monitor", "target": cert_path,
                                       "status": "WARNING", "message": msg})
                    continue

                date_str = proc.stdout.replace("notAfter=", "").strip()
                exp_date = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_date - datetime.now(timezone.utc)).days

                if days_left <= crit_days:
                    current_status = "CRITICAL"
                    msg = f"SSL Certificate target '{cert_path}' is about to expire immediately!"
                elif days_left <= warn_days:
                    current_status = "WARNING"
                    msg = f"SSL Certificate target '{cert_path}' approaching expiration parameters."
                else:
                    current_status = "OK"
                    msg = f"SSL Certificate target '{cert_path}' cryptographic validity window is safe."

                if self.should_report(state_key, msg):
                    full_msg = f"{msg} Days remaining: {days_left} days (Expires: {date_str})."
                    events.append({
                        "plugin": "agent_ssl_cert_monitor",
                        "target": cert_path,
                        "status": current_status,
                        "message": full_msg
                    })
            except Exception as e:
                print(f"[-] SSL certificate parsing exception for {cert_path}: {e}")
        return events
