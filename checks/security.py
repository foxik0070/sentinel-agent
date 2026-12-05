"""Security & intrusion-detection checks: ports, root logins,
vulnerabilities/CVE, suspicious activity, SSL certificates."""
import errno, hashlib, os, re, socket, subprocess, time
from datetime import datetime, timezone

from checks import register_check, norm_severity
from checks import filediff


def _parse_allowed_ports(values):
    """Rozdeli allowed_ports na jednotlive porty a rozsahy.

    Puvodne sel zapsat jen vyctem cisel, coz u sluzeb s dynamickym cislem
    displeje (VNC 5901, 5902, 5921...) znamenalo vypisovat desitky hodnot.
    Prijima proto i "5900-5999". Nesmyslny zapis se preskoci, aby preklep
    v configu neshodil celou kontrolu.
    """
    singles, ranges = set(), []
    for v in values or []:
        text = str(v).strip()
        if '-' in text:
            lo, _, hi = text.partition('-')
            try:
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                continue
            if lo_i <= hi_i:
                ranges.append((lo_i, hi_i))
        elif text:
            singles.add(text)
    return singles, ranges



ROOT_KEYS = "/root/.ssh/authorized_keys"
_TYPY_KLICU = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")


def _key_fingerprints(path):
    """Otisky (SHA256, jak je vypisuje ssh-keygen -l) klicu v authorized_keys,
    i s komentarem. Radky s volbami (from=..., command=...) se zvladaji."""
    try:
        text = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        return []
    return _key_fingerprints_text(text)


def _key_fingerprints_text(text):
    import base64
    import hashlib
    vysledek = []
    for radek in text.splitlines():
        casti = radek.strip().split()
        if not casti or casti[0].startswith('#'):
            continue
        for i, c in enumerate(casti[:-1]):
            if c.startswith(_TYPY_KLICU):
                try:
                    blob = base64.b64decode(casti[i + 1])
                except Exception:
                    break
                otisk = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                koment = " ".join(casti[i + 2:])
                vysledek.append(otisk + (" (%s)" % koment if koment else ""))
                break
    return vysledek


DNF_CACHE_SEC = 1800
_ZAVAZNOSTI_ADV = ("Critical", "Important", "Moderate", "Low")



def _zpravy_zmen(polozky):
    """Anglicka zalozni zprava (Sentinel umi z kodu a parametru udelat CS/EN)."""
    casti = []
    for z in polozky:
        d = []
        if z.get("details", 1) is None:
            d.append("content before the change unknown")
        for klic, popis in (("added", "added"), ("removed", "removed"), ("changed", "changed")):
            if z.get(klic):
                d.append("%s: %s" % (popis, ", ".join(str(x) for x in z[klic][:5])))
        kdy = (" at %s" % z["mtime"]) if z.get("mtime") else ""
        kdo = ("; logged in: %s" % ", ".join(z["logged_in"])) if z.get("logged_in") else ""
        casti.append("%s%s (%s%s)" % (z["path"], kdy, "; ".join(d) or "content changed", kdo))
    return " | ".join(casti)

class _Hotovo(Exception):
    """Vetev uz udalost vyridila, zbytek bloku se preskoci."""


def _rpm_name(nevra, arch=False):
    """Jmeno balicku z NEVRA (kernel-core-5.14.0-1.el9.x86_64 -> kernel-core).
    arch=True: vstup je name.arch bez verze (vystup dnf check-update)."""
    if arch:
        return nevra.rsplit('.', 1)[0]
    bez_arch = nevra.rsplit('.', 1)[0]
    return bez_arch.rsplit('-', 2)[0]


def _parse_updateinfo(text, cekajici):
    """Z `dnf updateinfo list --security` vybere jen balicky, ktere opravdu cekaji
    na aktualizaci (check-update). Samotny updateinfo na RHEL 8 vraci i advisory
    k ponechanym starsim jadrum, ac bezi novejsi — to by byla falesna hlaseni.
    Vraci {balicek: (zavaznost, advisory)} s nejvyssi zavaznosti na balicek."""
    poradi = {z: i for i, z in enumerate(_ZAVAZNOSTI_ADV)}
    vysledek = {}
    for radek in text.splitlines():
        casti = radek.split()
        if len(casti) < 3:
            continue
        zav = next((z for z in _ZAVAZNOSTI_ADV if any(c.startswith(z) for c in casti[1:-1])), "Unknown")
        jmeno = _rpm_name(casti[-1])
        if jmeno not in cekajici:
            continue
        stary = vysledek.get(jmeno)
        if stary is None or poradi.get(zav, 9) < poradi.get(stary[0], 9):
            vysledek[jmeno] = (zav, casti[0])
    return vysledek


def _shrn_advisory(cekajici, advisory, update_count):
    """(status, zprava). Critical -> CRITICAL, Important -> WARNING, jinak INFO.
    Kazdy balicek jednou, nahore nejzavaznejsi."""
    if not cekajici:
        if update_count > 20:
            return "WARNING", "System software array is drifting out of date. Found %d pending updates." % update_count
        return "OK", "All core software distribution binaries up to date."
    poradi = {z: i for i, z in enumerate(_ZAVAZNOSTI_ADV)}
    polozky = sorted(((advisory.get(n, ("Unknown", ""))[0], n, advisory.get(n, ("", ""))[1]) for n in cekajici),
                     key=lambda x: (poradi.get(x[0], 9), x[1]))
    pocty = {}
    for zav, _, _ in polozky:
        pocty[zav] = pocty.get(zav, 0) + 1
    souhrn = ", ".join("%d %s" % (pocty[z], z) for z in _ZAVAZNOSTI_ADV + ("Unknown",) if pocty.get(z))
    top = ", ".join("%s (%s%s)" % (n, z, (" " + a) if a else "") for z, n, a in polozky[:10])
    if pocty.get("Critical"):
        status = "CRITICAL"
    elif pocty.get("Important"):
        status = "WARNING"
    else:
        status = "INFO"
    msg = "Security updates pending for %d package(s): %s. Top: %s%s" % (
        len(polozky), souhrn, top, " ..." if len(polozky) > 10 else "")
    return status, msg


def _novejsi_jadro():
    """Na RHEL neni /var/run/reboot-required. Vraci verzi nejnoveji
    nainstalovaneho jadra, pokud bezi jine; jinak None."""
    for balik in ("kernel-core", "kernel"):
        try:
            p = subprocess.run(["rpm", "-q", "--last", balik], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, timeout=20)
        except Exception:
            return None
        radek = (p.stdout.splitlines() or [""])[0].split()
        if p.returncode == 0 and radek:
            verze = radek[0][len(balik) + 1:]
            return verze if verze and verze != os.uname().release else None
    return None

class SecurityChecks:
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
        ignored_ports = {"123", "53", "68", "111", "22", "80", "443"}
        sec_config = self.config.get('checks', {}).get('security', {})
        allow_single, allow_ranges = _parse_allowed_ports(sec_config.get('allowed_ports', []))
        ignored_ports |= allow_single
        eph_lo, eph_hi = self._ephemeral_range()
        try:
            proc = subprocess.run(["ss", "-tulpn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
            lines = proc.stdout.splitlines()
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
        except Exception as e:
            print(f"[-] Listening sockets scanning failure: {e}", flush=True)
        return active_ports

    @register_check(30)
    def check_network_ports(self):
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_ports', False):
            return events
            
        current_ports = self._get_listening_ports()
        state_key = "network:ports_drift"
        
        if not self.ports_initialized:
            # Right after boot services are still starting. A baseline taken now would
            # flag every late service as "new" (seen after a reboot on 2026-11-12).
            try:
                uptime = float(open("/proc/uptime").read().split()[0])
            except Exception:
                uptime = 1e9
            settle = int(self.config.get('checks', {}).get('security', {}).get('baseline_settle_seconds', 300))
            if uptime < settle:
                return events
            self.baseline_ports = current_ports
            self.ports_initialized = True
            print(f"[*] Sockets Baseline compiled. Tracked ports list: {list(self.baseline_ports)}", flush=True)
            return events

        unassigned_ports = current_ports - self.baseline_ports
        # UDP ports are expected (DNS, NTP, mDNS, etc.) — only flag new TCP ports
        suspicious = sorted(p for p in unassigned_ports if p.startswith('tcp:'))
        current_status = "WARNING" if suspicious else "OK"

        if current_status == "WARNING":
            msg = f"Security Alert! Unregistered listening ports identified after initialization: {suspicious}"
        else:
            msg = "Network architecture returned back to trusted baseline configurations matrix."
            
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_network_port_security",
                "target": "sockets",
                "status": current_status,
                "message": msg
            })
        return events

    @register_check(40)
    def check_security_metrics(self):
        events = []
        sec_config = self.config.get('checks', {}).get('security', {})

        # --- 1. Real-time Root Logins Tracking ---
        if sec_config.get('monitor_root_logins', False):
            state_key = "security:root_logins"
            ignore_ips = sec_config.get('root_login_ignore_ips', [])
            try:
                who_proc = subprocess.run(["who"], stdout=subprocess.PIPE, universal_newlines=True, timeout=10)
                root_sessions = []
                for line in who_proc.stdout.splitlines():
                    if line.startswith("root"):
                        parts = line.split()
                        if len(parts) < 4:
                            continue
                        tty = parts[1]
                        # Novejsi utmp (systemd v Debian 13 / Ubuntu 24.04) vypisuje
                        # i NEinteraktivni SSH (prikazy, sftp, multiplexing) s tty
                        # "sshd". Monitor je na interaktivni loginy (pts/N) — starsi
                        # `who` tyhle vubec nevypisoval, jinak by kazdy beh Ansiblu
                        # a trvale spojeni collectoru hlasilo "root session".
                        if tty == "sshd":
                            continue
                        # IP is always in parentheses — extract by regex regardless of column count
                        ip_match = re.search(r'\(([^)]+)\)', line)
                        if not ip_match:
                            continue
                        ip = ip_match.group(1)
                        # Skip non-SSH sessions (no valid IP/hostname in parentheses)
                        if not re.match(r'^\d+\.\d+\.\d+\.\d+$', ip) and ':' not in ip:
                            continue
                        # time_str: everything between tty and the parenthesised IP
                        time_str = line[line.index(tty) + len(tty):line.index('(')].strip()
                        # Skip whitelisted IPs
                        if ip in ignore_ips:
                            continue
                        # Samotna adresa nerika, odkud se nekdo prihlasil.
                        kdo = self._popis_adresy(ip) if sec_config.get(
                            'root_login_resolve', True) else ip
                        root_sessions.append(f"🟢 [ACTIVE] {tty} from {kdo} (since {time_str})")

                current_status = "WARNING" if root_sessions else "OK"
                msg = " | ".join(root_sessions) if current_status == "WARNING" else "Root access session cleared. Normal state restored."

                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_root_monitor",
                        "target": "root_users",
                        "status": current_status,
                        "message": msg
                    })
            except Exception as e:
                print(f"[-] Root monitor error: {e}")

        # --- 2. System Architecture Upgrades & CVE Profiling ---
        if sec_config.get('check_system_updates', False) or sec_config.get('scan_cves', False):
            state_key = "security:vulnerabilities"
            update_count, sec_update_count = 0, 0
            sec_packages = []
            try:
                if self.os_family == "debian":
                    # apt-get -s upgrade stoji ~1 s CPU; bezel kazdych 60 s na vsech
                    # hostech. Vysledek se meni jen se stavem dpkg nebo apt lists,
                    # proto se znovu pousti az pri zmene jejich mtime.
                    apt_key = tuple(os.stat(f).st_mtime_ns if os.path.exists(f) else 0
                                    for f in ("/var/lib/dpkg/status", "/var/lib/apt/lists"))
                    if getattr(self, '_apt_sim_key', None) != apt_key:
                        apt_proc = subprocess.run(["apt-get", "-s", "upgrade"], stdout=subprocess.PIPE, universal_newlines=True, timeout=120)
                        self._apt_sim_out, self._apt_sim_key = apt_proc.stdout, apt_key
                    upgrade_lines = [l for l in self._apt_sim_out.splitlines() if l.startswith("Inst ")]
                    update_count = len(upgrade_lines)
                    sec_lines = [l for l in upgrade_lines if "security" in l.lower() or "cve" in l.lower()]
                    sec_update_count = len(sec_lines)
                    sec_packages = [l.split()[1] for l in sec_lines if len(l.split()) > 1]
                elif self.os_family == "rhel" and getattr(self, '_dnf_cache', None) and \
                        time.time() - self._dnf_cache[0] < DNF_CACHE_SEC:
                    # dnf (vcetne updateinfo) je drahy a vysledek se meni jen
                    # s metadaty repozitaru; neni duvod ho poustet kazdy cyklus.
                    rhel_vysledek = self._dnf_cache[1]
                elif self.os_family == "rhel":
                    # Nedostupny repozitar se preskoci (jinak dnf skonci kodem 1
                    # a kontrola by hlasila "vse aktualni", aniz by co overila).
                    # stderr se zachyti: jinak kazdy cyklus plnil journal chybami
                    # repozitaru a varovanimi pythonu/gpg.
                    dnf = ["dnf", "-q", "--setopt=skip_if_unavailable=True", "check-update"]
                    dnf_proc = subprocess.run(dnf + ["--security"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                    if dnf_proc.returncode not in (0, 100):
                        # Chyba dnf neni "vse aktualni": v tomto cyklu nic nehlasit.
                        if not getattr(self, '_dnf_err_logged', False):
                            print(f"[-] dnf check-update failed (rc {dnf_proc.returncode}): "
                                  f"{(dnf_proc.stderr or '').strip().splitlines()[-1:] or ''}", flush=True)
                            self._dnf_err_logged = True
                        raise RuntimeError("dnf check-update failed")
                    self._dnf_err_logged = False
                    cekajici = set()
                    if dnf_proc.returncode == 100:
                        cekajici = {_rpm_name(l.split()[0], arch=True) for l in dnf_proc.stdout.splitlines()
                                    if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3}
                    dnf_all = subprocess.run(dnf, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                    if dnf_all.returncode == 100:
                        update_count = len({l.split()[0] for l in dnf_all.stdout.splitlines() if l.strip() and '.' in l.split()[0] and len(l.split()) >= 3})
                    advisory = {}
                    if cekajici:
                        ui = subprocess.run(["dnf", "-q", "--setopt=skip_if_unavailable=True", "updateinfo", "list", "--security"],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
                        advisory = _parse_updateinfo(ui.stdout, cekajici)
                    rhel_vysledek = _shrn_advisory(cekajici, advisory, update_count)
                    self._dnf_cache = (time.time(), rhel_vysledek)

                if self.os_family == "rhel":
                    current_status, msg = rhel_vysledek
                    if self.should_report(state_key, msg):
                        events.append({"plugin": "agent_security_vulnerability_scan", "target": "packages",
                                       "status": current_status, "message": msg})
                    raise _Hotovo()
                if self.os_family == "debian":
                    current_status, msg = self._apt_s_lhutou(sec_packages, update_count, sec_config)
                    if self.should_report(state_key, msg):
                        events.append({"plugin": "agent_security_vulnerability_scan", "target": "packages",
                                       "status": current_status, "message": msg})
                    raise _Hotovo()
                current_status = "CRITICAL" if sec_update_count > 0 else ("WARNING" if update_count > 20 else "OK")
                if current_status == "CRITICAL":
                    pkg_list = ", ".join(sec_packages[:10]) + ("..." if len(sec_packages) > 10 else "")
                    msg = f"System is vulnerable! Found {sec_update_count} unpatched security updates/CVE vectors. Affected: {pkg_list}"
                elif current_status == "WARNING":
                    msg = f"System software array is drifting out of date. Found {update_count} pending updates."
                else:
                    msg = "All core software distribution binaries up to date."
                    
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_vulnerability_scan",
                        "target": "packages",
                        "status": current_status,
                        "message": msg
                    })
            except _Hotovo:
                pass
            except Exception: pass

        # --- 2b. Pending Reboot (installed kernel/libc patch not effective yet) ---
        if sec_config.get('check_system_updates', False):
            state_key = "security:reboot_required"
            reboot_flag = "/var/run/reboot-required"
            pending = os.path.exists(reboot_flag)
            jadro = _novejsi_jadro() if self.os_family == "rhel" else None
            if jadro:
                current_status = "WARNING"
                msg = ("Reboot required! Newer kernel installed (%s) but %s is running; "
                       "kernel security fixes are not effective until restart." % (jadro, os.uname().release))
            elif pending:
                pkgs = ""
                try:
                    with open("/var/run/reboot-required.pkgs", 'r') as f:
                        pkg_names = sorted(set(l.strip() for l in f if l.strip()))
                        pkgs = f" Triggered by: {', '.join(pkg_names[:10])}."
                except Exception:
                    pass
                current_status = "WARNING"
                msg = f"Reboot required! Installed security patches (kernel/libraries) are not effective until restart.{pkgs}"
            else:
                current_status = "OK"
                msg = "No pending reboot. All installed patches are active."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_reboot_required",
                    "target": "reboot",
                    "status": current_status,
                    "message": msg
                })

        # --- 3. Fail2ban Brute-Force Pressure Statistics ---
        if sec_config.get('fail2ban_stats', False):
            state_key = "security:fail2ban"
            try:
                f2b_proc = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=15)
                if f2b_proc.returncode == 0:
                    jails = re.findall(r"Jail list:\s+(.*)", f2b_proc.stdout)
                    if jails:
                        jail_list = [j.strip() for j in jails[0].split(",")]
                        total_banned = 0
                        # Pocet na jail: bez nej nebylo videt, co presne tlaci.
                        per_jail = {}
                        for jail in jail_list:
                            j_stat = subprocess.run(["fail2ban-client", "status", jail], stdout=subprocess.PIPE, universal_newlines=True, timeout=15)
                            banned_match = re.search(r"Currently banned:\s+(\d+)", j_stat.stdout)
                            pocet = int(banned_match.group(1)) if banned_match else 0
                            per_jail[jail] = pocet
                            total_banned += pocet
                                
                        prah_banu = int(sec_config.get('fail2ban_threshold', 50))
                        current_status = "WARNING" if total_banned > prah_banu else "OK"

                        if current_status == "WARNING":
                            # Rozsah misto presneho poctu a vycet jailu, ktere
                            # nekoho blokuji. Presny pocet se meni s kazdym
                            # banem, takze by se zprava hlasila porad znovu;
                            # seznam jailu se meni jen pri skutecne zmene.
                            aktivni = sorted(k for k, v in per_jail.items() if v)
                            msg = ("High brute-force pressure detected. Fail2ban "
                                   "blocking %s attackers across: %s."
                                   % (self._bucket(total_banned),
                                      ", ".join(aktivni) or "no jail"))
                        else:
                            msg = "Firewall traffic profile inside baseline levels."

                        if self.should_report(state_key, msg):
                            events.append({
                                "plugin": "agent_security_firewall_fail2ban",
                                "target": "bans",
                                "status": current_status,
                                "message": msg
                            })
            except Exception: pass

        return events

    # Rozsahy pro hlaseni pocitadel. Zprava nesmi nest cislo, ktere se meni
    # kazdy cyklus: delta filtr porovnava TEXT, takze "47 pokusu" a "48 pokusu"
    # jsou pro nej dva rozdilne nalezy a hlasily by se porad dokola. Rozsah
    # se zmeni jen kdyz se zmeni rad problemu.
    COUNT_BUCKETS = ((10, "under 10"), (50, "10-50"), (100, "50-100"),
                     (500, "100-500"), (None, "over 500"))

    @staticmethod
    def _bucket(n):
        for limit, label in SecurityChecks.COUNT_BUCKETS:
            if limit is None or n < limit:
                return label
        return "over 500"

    # Vzory neuspesneho prihlaseni. Zamerne jen jasne pripady — "error" nebo
    # "warning" by chytalo i provozni hlasky.
    AUTH_FAIL_PATTERNS = (
        r"Failed password for",
        r"Invalid user",
        r"authentication failure",
        r"Failed publickey for",
        r"maximum authentication attempts exceeded",
    )

    # Odezva klice, kterou sshd pise u neuspesneho prihlaseni klicem:
    #   "Failed publickey for u from 192.0.2.5 port 22 ssh2: RSA SHA256:xxxx"
    # Je to nejlepsi identifikator utocnika, jakeho z logu dostaneme — rika,
    # KTERY klic zkousel, takze se da poznat tentyz utocnik z jine adresy.
    _VZOR_ODEZVY = re.compile(r"\b(SHA256:[A-Za-z0-9+/=]{20,})")

    @staticmethod
    def _dopredne_adresy(jmeno):
        """Adresy, na ktere jmeno ukazuje. Slouzi k OVERENI PTR zaznamu:
        kdo ovlada reverzni zonu sve adresy, muze si do ni napsat cokoli,
        treba jmeno naseho vlastniho stroje."""
        if not jmeno:
            return []
        try:
            v = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", jmeno.rstrip(".")],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=6)
            return [r.strip() for r in v.stdout.split() if re.match(r'^\d+\.\d+\.\d+\.\d+$', r.strip())]
        except Exception:
            return []

    def _popis_adresy(self, adresa):
        """Adresa i s tim, co se o ni da zjistit.

        Vysledek se KESUJE a pri selhani se vraci posledni zname jmeno.
        Bez toho by jedna neodpoved resolveru zmenila text hlaseni, delta
        filtr by ho vzal za novy a hlasil by se porad znovu — tataz past
        jako u pohyblivych cisel v hlaseni.
        """
        if not adresa:
            return adresa
        kes = getattr(self, "_kes_jmen", None)
        if kes is None:
            kes = self._kes_jmen = {}
        if adresa in kes:
            return kes[adresa]

        jmeno = self._reverzni_jmeno(adresa)
        if not jmeno:
            # Nezapisuje se do kese: priste to muze dopadnout.
            return "%s (bez PTR)" % adresa

        jmeno = jmeno.rstrip(".")
        zpet = self._dopredne_adresy(jmeno)
        if zpet and adresa not in zpet:
            popis = "%s (%s, PTR nesouhlasi)" % (adresa, jmeno)
        else:
            popis = "%s (%s)" % (adresa, jmeno)
        kes[adresa] = popis
        return popis

    @staticmethod
    def _reverzni_jmeno(adresa):
        """Jmeno serveru k adrese, nebo prazdno.

        Pouziva se `dig`, protoze ma PEVNY TIMEOUT. Knihovni
        `socket.gethostbyaddr` zadny nema a pri nedostupnem resolveru by
        zablokoval celou kontrolu — tataz past jako `stat()` na zatuhlem
        pripojnem bode.
        """
        if not adresa:
            return ""
        try:
            v = subprocess.run(
                ["dig", "-x", adresa, "+short", "+time=2", "+tries=1"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=6)
        except Exception:
            return ""
        if v.returncode != 0:
            return ""
        for radek in (v.stdout or "").splitlines():
            jmeno = radek.strip().rstrip(".")
            if jmeno and not jmeno.startswith(";"):
                return jmeno[:120]
        return ""

    @register_check(44)
    def check_auth_failures(self):
        """Opakovana neuspesna prihlaseni za posledni okno.

        Urcene pro stroje, kam se prihlasuji uzivatele: tam je to hlavni
        bezpecnostni signal a zadna jina kontrola ho nesleduje.

        Cte se prednostne journal; soubor je zaloha pro systemy bez nej.
        """
        events = []
        cfg = (self.config.get('checks', {}).get('security', {})
               .get('auth_failures', {}))
        if not cfg.get('enabled', False):
            return events

        okno = int(cfg.get('window_minutes', 60))
        prah = int(cfg.get('threshold', 20))
        # POZOR na jmeno klice: `security:auth_failures` uz pouziva kontrola
        # shluku neuspesnych sudo/su. Dve kontroly na jednom klici delta
        # filtru se prebijeji — kazdy cyklus jedna prepise hodnotu druhe,
        # ta vidi zmenu a hlasi, takze se hlasi OBE porad dokola.
        state_key = "security:login_failures"

        radky = []
        try:
            proc = subprocess.run(
                ["journalctl", "-u", cfg.get('unit', 'sshd'),
                 "--since", "%d minutes ago" % okno, "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip():
                radky = proc.stdout.splitlines()
        except Exception:
            radky = []

        if not radky:
            cesta = cfg.get('log_path')
            if cesta:
                try:
                    with open(cesta, "r", encoding="utf-8", errors="replace") as f:
                        # Jen konec souboru: cely log muze mit stovky MB.
                        radky = f.readlines()[-20000:]
                except OSError:
                    return events
            else:
                return events

        vzor = re.compile("|".join(self.AUTH_FAIL_PATTERNS), re.I)
        pocet = 0
        adresy = {}
        ucty = {}
        odezvy = {}
        for radek in radky:
            if not vzor.search(radek):
                continue
            pocet += 1
            m_ip = re.search(r"from ([0-9a-fA-F:.]{3,45})", radek)
            if m_ip:
                adresy[m_ip.group(1)] = adresy.get(m_ip.group(1), 0) + 1
            m_ucet = re.search(r"(?:for(?: invalid user)?|user) ([A-Za-z0-9._-]{1,32})",
                               radek)
            if m_ucet:
                ucty[m_ucet.group(1)] = ucty.get(m_ucet.group(1), 0) + 1
            m_odezva = self._VZOR_ODEZVY.search(radek)
            if m_odezva:
                odezvy[m_odezva.group(1)] = odezvy.get(m_odezva.group(1), 0) + 1

        if pocet < prah:
            msg = "Authentication failures below threshold."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_auth_failures",
                    "target": "logins", "status": "OK", "message": msg,
                })
            return events

        # Do zpravy jde rozsah, ne presny pocet, a jen NEJCASTEJSI zdroj
        # a odezva — jinak se text meni s kazdym dalsim pokusem a delta
        # filtr by hlasil porad dokola.
        nejcastejsi = max(adresy.items(), key=lambda x: x[1])[0] if adresy else "unknown"
        jmeno = self._reverzni_jmeno(nejcastejsi) if adresy else ""
        zdroj = "%s (%s)" % (nejcastejsi, jmeno) if jmeno else nejcastejsi

        msg = ("Repeated failed logins in the last %dm (%s attempts), "
               "most from %s." % (okno, self._bucket(pocet), zdroj))
        if odezvy:
            # Odezva klice rika, KTERY klic se zkousel — tentyz utocnik se
            # tim pozna i z jine adresy.
            msg += " Most tried key: %s." % max(odezvy.items(), key=lambda x: x[1])[0]
        if ucty:
            msg += " Most targeted account: %s." % max(ucty.items(), key=lambda x: x[1])[0]
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_auth_failures",
                "target": "logins",
                "status": norm_severity(cfg.get('severity'), 'WARNING'),
                "message": msg,
            })
        return events

    # Critical files whose unexpected change signals privilege-escalation abuse
    # (Dirty COW / Dirty Pipe exploits typically rewrite /etc/passwd or sudoers).
    CRITICAL_FILES = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]

    TMP_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")

    # Deleted binaries under these prefixes are normal after package upgrades;
    # anywhere else (typically /home, /root, /var) it signals a self-deleting payload.
    SYSTEM_EXEC_PREFIXES = ("/usr/", "/opt/", "/lib", "/bin/", "/sbin/", "/snap/", "/nix/")

    MINER_NAMES = {"xmrig", "xmr-stak", "minerd", "cpuminer", "kinsing", "kdevtmpfsi"}

    REVSHELL_PATTERNS = [
        # /dev/tcp sam o sobe neni shell: `echo > /dev/tcp/host/22` je test,
        # jestli je port otevreny. Shell potrebuje socket i jako VSTUP nebo
        # interaktivni shell — jinak se hlasily beznne kontroly dostupnosti.
        r">&\s*/dev/(tcp|udp)/",
        r"/dev/(tcp|udp)/\S+\s+0>&1",
        r"\b(ba|z|da)?sh\s+-i\b.*/dev/(tcp|udp)/",
        r"0<&\s*\d+.*/dev/(tcp|udp)/|/dev/(tcp|udp)/.*0<&\s*\d+",
        r"\bnc(at)?\b.*\s-e\s",
        r"\bsocat\b.*\bexec\b",
        r"pty\.spawn",
        r"\bsh -i\b.*\d+\.\d+\.\d+\.\d+",
        # perl reverse shell: perl -e '...socket...exec...'
        r"perl\b.*-e.*socket.*(exec|/bin/sh)",
        # php reverse shell: php -r 'fsockopen ... exec'
        r"php\b.*-r.*fsockopen",
        # ruby reverse shell: ruby -rsocket ... TCPSocket ... exec
        r"ruby\b.*(-rsocket|TCPSocket).*exec",
        # python socket-based shell without pty.spawn
        r"python[0-9.]*\b.*-c.*socket.*(subprocess|/bin/sh|/bin/bash)",
        # bash /dev/tcp redirect via exec
        r"exec\s+\d+<>/dev/tcp/",
        # msfvenom / meterpreter staging artifacts
        r"\b(msfvenom|meterpreter)\b",
    ]

    # Well-known local privilege escalation kernel CVEs actively abused in the wild.
    # Format: (cve_id, nickname, [(first_affected_incl, fixed_in_excl), ...]).
    # Distro kernels backport fixes without bumping upstream version, hence WARNING
    # severity with a "verify backport" note instead of CRITICAL.
    KERNEL_LPE_CVES = [
        ("CVE-2016-5195", "Dirty COW", [((2, 6, 22), (4, 4, 26)), ((4, 5, 0), (4, 7, 9)), ((4, 8, 0), (4, 8, 3))]),
        ("CVE-2021-3493", "OverlayFS cap abuse (Ubuntu)", [((3, 13, 0), (5, 11, 0))]),
        ("CVE-2022-0847", "Dirty Pipe", [((5, 8, 0), (5, 10, 102)), ((5, 11, 0), (5, 15, 25)), ((5, 16, 0), (5, 16, 11))]),
        ("CVE-2024-1086", "nf_tables UAF", [((3, 15, 0), (6, 1, 76)), ((6, 2, 0), (6, 6, 15)), ((6, 7, 0), (6, 7, 3))]),
    ]

    def _kernel_version(self):
        """Returns the running kernel version as a (major, minor, patch) tuple, or None."""
        match = re.match(r'^(\d+)\.(\d+)\.(\d+)', os.uname().release)
        if not match:
            return None
        return tuple(int(g) for g in match.groups())

    def _is_distro_kernel(self):
        """RHEL/CentOS/Rocky/Alma kernels backport CVE fixes into a stable
        base version without bumping the upstream major.minor.patch, so
        upstream version-range checks produce false positives."""
        release = os.uname().release
        return bool(re.search(r'\.el\d', release))

    @register_check(60)
    def check_kernel_cves(self):
        """Compares the running kernel version against known local privilege
        escalation CVE ranges (Dirty COW, Dirty Pipe, ...)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('scan_cves', False):
            return events

        kver = self._kernel_version()
        if kver is None:
            return events

        state_key = "security:kernel_lpe_cves"
        release = os.uname().release

        if self._is_distro_kernel():
            msg = f"Kernel {release} is a distribution-patched kernel (backported fixes); upstream CVE range check skipped."
            current_status = "OK"
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_kernel_cve",
                    "target": "kernel",
                    "status": current_status,
                    "message": msg
                })
            return events

        hits = []
        for cve_id, nickname, ranges in self.KERNEL_LPE_CVES:
            if any(lo <= kver < hi for lo, hi in ranges):
                hits.append(f"{cve_id} ({nickname})")

        if hits:
            current_status = "WARNING"
            msg = (f"Kernel {release} version falls into known privilege-escalation CVE ranges: "
                   f"{', '.join(hits)}. Verify your distribution backported the fixes, or update/reboot the kernel.")
        else:
            current_status = "OK"
            msg = f"Kernel {release} is outside known local privilege-escalation CVE ranges."

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_kernel_cve",
                "target": "kernel",
                "status": current_status,
                "message": msg
            })
        return events

    def _hash_file(self, path):
        """Hash souboru BEZ nasledovani symlinku.

        Hlidane cesty lezi i v domovskych adresarich uzivatelu, kam uzivatel
        zapisuje, a agent bezi jako root. Obycejne open() by z nej udelalo
        orakulum na zmeny v libovolnem souboru na stroji. Symlink se proto
        nehashuje jako jeho cil, ale sam za sebe — zmena na symlink tim
        zustava detekovatelna jako zmena.
        """
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            if getattr(e, 'errno', None) in (errno.ELOOP, errno.EMLINK):
                try:
                    return 'symlink:' + hashlib.sha256(
                        os.readlink(path).encode()).hexdigest()
                except OSError:
                    return 'symlink:?'
            return None
        try:
            with os.fdopen(fd, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            return None

    def _scan_suid_files(self):
        """Full-filesystem SUID/SGID inventory (single device, /proc etc. excluded)."""
        proc = subprocess.run(
            ["find", "/", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=120
        )
        return set(l for l in proc.stdout.splitlines() if l.strip())

    def _nove_povolene_cesty(self):
        """Cesty authorized_keys uctu, ktere od minula pribyly do vyjimek
        (po startu agenta: vsechny povolene — predchozi stav neni znamy)."""
        ted = {f"/home/{u}/.ssh/authorized_keys" for u in self._ssh_keys_allow()}
        pred = getattr(self, '_allow_paths_prev', None)
        self._allow_paths_prev = ted
        return ted if pred is None else ted - pred

    def _popis_zmen(self, changed):
        """Detaily zmen; zmeny ze spravce balicku / Ansiblu se vyradi (jen posun
        baseline). Snimky obsahu drzi self.file_snapshots (persistuje se)."""
        snimky = getattr(self, 'file_snapshots', None)
        if snimky is None:
            snimky = self.file_snapshots = {}
        polozky = []
        for cesta in sorted(changed):
            novy = filediff.snimek(cesta) if os.path.lexists(cesta) else None
            stary = snimky.get(cesta)
            snimky[cesta] = novy
            sprava = filediff.spravovano(cesta) if novy is not None else None
            if sprava:
                continue
            cas, kdo = filediff.kdo_a_kdy(cesta)
            zaznam = {"path": cesta, "mtime": cas, "logged_in": kdo}
            if stary is None and cesta not in getattr(self, '_snapshots_known', set()):
                zaznam["details"] = None          # prvni zmena po upgradu agenta — stary obsah neznam
            else:
                zaznam.update(filediff.rozdil(stary, novy))
            polozky.append(zaznam)
        return polozky

    def _snimky_doplnit(self, cesty):
        """Snimek obsahu pro hlidane cesty, ktere ho jeste nemaji (bez hlaseni)."""
        snimky = getattr(self, 'file_snapshots', None)
        if snimky is None:
            snimky = self.file_snapshots = {}
        znamo = getattr(self, '_snapshots_known', None)
        if znamo is None:
            znamo = self._snapshots_known = set(snimky)
        for c in cesty:
            if c not in snimky:
                snimky[c] = filediff.snimek(c)
            znamo.add(c)

    def _added_root_keys(self):
        """Otisky klicu, ktere v rootove authorized_keys pribyly od minule."""
        ted = _key_fingerprints(ROOT_KEYS)
        stare = getattr(self, '_root_keys', None)
        self._root_keys = set(ted)
        if stare is None:
            return []
        return [k for k in ted if k not in stare]

    def _apt_s_lhutou(self, sec_packages, update_count, sec_config):
        """Debian: apt nezna zavaznost a unattended-upgrades bezne bezi jednou
        denne. Cekajici bezpecnostni aktualizace je proto nalez az po lhute
        (security.update_grace_hours, vychozi 48) a jen jako WARNING. Kdy se
        balicek poprve objevil, se pamatuje i pres restart (state file)."""
        ted = time.time()
        lhuta = float(sec_config.get('update_grace_hours', 48)) * 3600
        od = getattr(self, 'apt_pending_since', None)
        if od is None:
            od = self.apt_pending_since = {}
        cekajici = sorted(set(sec_packages))
        for p in list(od):
            if p not in cekajici:
                del od[p]
        for p in cekajici:
            od.setdefault(p, ted)
        stare = [p for p in cekajici if ted - od[p] >= lhuta]
        if stare:
            dni = int(max(ted - od[p] for p in stare) // 86400)
            return "WARNING", ("Security updates pending longer than %d h for %d package(s) (oldest %d d): %s%s" % (
                lhuta // 3600, len(stare), dni, ", ".join(stare[:10]), " ..." if len(stare) > 10 else ""))
        if update_count > 20:
            return "WARNING", "System software array is drifting out of date. Found %d pending updates." % update_count
        return "OK", "All core software distribution binaries up to date."

    def _forbid_user_keys(self):
        cfg = getattr(self, 'config', None) or {}
        return bool(cfg.get('checks', {}).get('security', {}).get('forbid_user_ssh_keys', False))

    def _ssh_keys_allow(self):
        """Ucty, kterym jsou klice povolene (napr. sluzebni ucet nastroje)."""
        cfg = getattr(self, 'config', None) or {}
        return set(cfg.get('checks', {}).get('security', {}).get('forbid_user_ssh_keys_allow') or [])

    def _user_ssh_keys(self):
        """Uzivatele, kteri maji v domovskem adresari authorized_keys
        (krome povolenych uctu)."""
        povoleni = self._ssh_keys_allow()
        kdo = []
        try:
            domovy = sorted(os.listdir('/home'))
        except Exception:
            return kdo
        for u in domovy:
            if u in povoleni:
                continue
            for jmeno in ("authorized_keys", "authorized_keys2"):
                if os.path.isfile(f"/home/{u}/.ssh/{jmeno}"):
                    kdo.append(u)
                    break
        return kdo

    def check_user_ssh_keys(self):
        """Na strojich, kde uzivatele nesmeji mit vlastni SSH klice
        (checks.security.forbid_user_ssh_keys), je nalezem uz jejich existence.
        Zprava nese jen seznam uzivatelu — zmeni se, jen kdyz se zmeni seznam."""
        if not self._forbid_user_keys():
            return []
        kdo = self._user_ssh_keys()
        if kdo:
            ukaz = ", ".join(kdo[:30]) + (" (+%d)" % (len(kdo) - 30) if len(kdo) > 30 else "")
            status = "WARNING"
            msg = ("User SSH keys present where they are not allowed: %d user(s) with "
                   "~/.ssh/authorized_keys: %s" % (len(kdo), ukaz))
        else:
            status = "OK"
            msg = "No user SSH keys in home directories."
        if self.should_report("security:user_ssh_keys", msg):
            return [{"plugin": "agent_security_user_ssh_keys", "target": "user_ssh_keys",
                     "status": status, "message": msg}]
        return []

    def _collect_persistence_files(self):
        """Returns paths of files attackers modify for post-exploit persistence:
        SSH authorized_keys (root + users) and cron entries."""
        paths = ["/root/.ssh/authorized_keys", "/etc/crontab",
                 # Kdo smi vubec planovat. Pridani sebe do cron.allow je
                 # tissi zpusob, jak ziskat planovac, nez zapis ulohy.
                 "/etc/cron.allow", "/etc/cron.deny",
                 "/etc/at.allow", "/etc/at.deny"]
        # Kde maji uzivatele klice zakazane, hlasi se uz jejich EXISTENCE
        # (check_user_ssh_keys); sledovat k tomu zmeny by hlasilo totez dvakrat.
        if not self._forbid_user_keys():
            try:
                for home in os.listdir('/home'):
                    paths.append(f"/home/{home}/.ssh/authorized_keys")
            except Exception:
                pass
        else:
            # Povolene ucty se nehlasi jako nalez, ale jejich klice se dal
            # SLEDUJI — vyjimka nesmi vytvorit slepe misto.
            for u in sorted(self._ssh_keys_allow()):
                paths.append(f"/home/{u}/.ssh/authorized_keys")
        cron_dirs = (
            "/etc/cron.d",
            # Uzivatelske crontaby: RHEL ma /var/spool/cron/<uzivatel>,
            # Debian /var/spool/cron/crontabs/<uzivatel>.
            "/var/spool/cron/crontabs", "/var/spool/cron",
            # Periodicke adresare — klasicke misto pro pretrvani, do ktereho
            # staci polozit spustitelny soubor, zadna cron syntaxe.
            "/etc/cron.hourly", "/etc/cron.daily",
            "/etc/cron.weekly", "/etc/cron.monthly",
            # Jednorazove ulohy `at`. Spusti se jednou a zmizi, takze se
            # jinak nemaji kde projevit.
            "/var/spool/at", "/var/spool/atjobs",
            # Systemd timery jsou dnesni ekvivalent cronu. Monitor
            # padajicich unitu je nezachyti: novy timer nepada, bezi.
            "/etc/systemd/system",
        )
        for cron_dir in cron_dirs:
            try:
                for entry in os.listdir(cron_dir):
                    # V /etc/systemd/system jsou stovky souboru; zajimaji
                    # timery, ne vsechno.
                    if cron_dir == "/etc/systemd/system" and not entry.endswith(".timer"):
                        continue
                    full = os.path.join(cron_dir, entry)
                    if os.path.isfile(full):
                        paths.append(full)
            except Exception:
                continue
        return [p for p in paths if os.path.exists(p)]

    def _scan_suspicious_processes(self):
        """Walks /proc for processes executing from tmp dirs, known miners and reverse-shell patterns."""
        findings = []
        # User-defined allowlist of substrings; a process whose cmdline or exe
        # matches is skipped (e.g. a legitimate CI runner script under /tmp).
        ignore = self.config.get('checks', {}).get('security', {}).get('suspicious_ignore', [])
        for pid in os.listdir('/proc'):
            if not pid.isdigit() or int(pid) == os.getpid():
                continue
            base = f"/proc/{pid}"
            try:
                with open(f"{base}/comm", 'r') as f:
                    comm = f.read().strip()
                with open(f"{base}/cmdline", 'rb') as f:
                    cmdline = f.read().replace(b'\x00', b' ').decode(errors='replace').strip()
            except Exception:
                continue  # process vanished mid-scan
            if any(pat and pat in cmdline for pat in ignore):
                continue
            try:
                exe = os.readlink(f"{base}/exe")
            except Exception:
                exe = ""

            deleted = exe.endswith(" (deleted)")
            exe_path = exe[:-len(" (deleted)")] if deleted else exe

            if exe_path.startswith(self.TMP_EXEC_DIRS):
                findings.append(f"'{comm}' (PID {pid}) executing from temp dir: {exe}")
            elif exe_path.startswith("/memfd:") or exe_path.startswith("memfd:"):
                findings.append(f"fileless (memfd) executable '{comm}' (PID {pid}): {exe}")
            elif deleted and exe_path and not exe_path.startswith(self.SYSTEM_EXEC_PREFIXES):
                findings.append(f"'{comm}' (PID {pid}) running from deleted binary: {exe} (self-deleting payload?)")
            elif comm in self.MINER_NAMES:
                findings.append(f"known cryptominer process '{comm}' (PID {pid})")
            elif cmdline and any(re.search(p, cmdline) for p in self.REVSHELL_PATTERNS):
                findings.append(f"reverse-shell pattern in '{comm}' (PID {pid}): {cmdline[:100]}")
        return findings

    @register_check(50)
    def check_suspicious_activity(self):
        """Detects suspicious user behavior and processes: critical file tampering
        (Dirty COW/Dirty Pipe footprint), rogue UID 0 accounts, processes running
        from temp dirs / miners / reverse shells, and SUID binaries in temp dirs."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events

        # --- 1. Critical file integrity (event-style, like OOM) ---
        current_hashes = {p: self._hash_file(p) for p in self.CRITICAL_FILES}
        if self.critical_files_initialized:
            self._snimky_doplnit([c for c in self.CRITICAL_FILES if current_hashes.get(c) == self.critical_file_hashes.get(c)])
        if not self.critical_files_initialized:
            self.critical_file_hashes = current_hashes
            self.critical_files_initialized = True
        else:
            changed = [p for p in self.CRITICAL_FILES
                       if current_hashes.get(p) != self.critical_file_hashes.get(p)]
            state_key = "security:critical_files"
            polozky = self._popis_zmen(changed) if changed else []
            self.critical_file_hashes = current_hashes if changed else self.critical_file_hashes
            if polozky:
                msg = "Authentication files changed: " + _zpravy_zmen(polozky)
                self.last_reported_states[state_key] = msg
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "critical_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": polozky},
                })
            else:
                msg = "Critical auth file integrity matches trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "critical_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1b. Persistence file integrity: authorized_keys + cron (event-style) ---
        events.extend(self.check_user_ssh_keys())
        persist_hashes = {p: self._hash_file(p) for p in self._collect_persistence_files()}
        if self.persistence_files_initialized:
            self._snimky_doplnit([c for c in persist_hashes if persist_hashes.get(c) == self.persistence_file_hashes.get(c)])
        if not hasattr(self, '_root_keys'):
            self._root_keys = set(_key_fingerprints(ROOT_KEYS))
        if not self.persistence_files_initialized:
            self.persistence_file_hashes = persist_hashes
            self.persistence_files_initialized = True
        else:
            changed = [p for p in set(persist_hashes) | set(self.persistence_file_hashes)
                       if persist_hashes.get(p) != self.persistence_file_hashes.get(p)]
            # Soubor uctu, ktery prave pribyl do vyjimek pro SSH klice, se zacina
            # sledovat — to neni zmena souboru, jen zmena toho, co hlidame.
            nove_povolene = self._nove_povolene_cesty()
            changed = [c for c in changed if not (c in nove_povolene and c not in self.persistence_file_hashes)]
            state_key = "security:persistence_files"
            polozky = self._popis_zmen(changed) if changed else []
            if changed and not polozky:
                self.persistence_file_hashes = persist_hashes   # jen spravovane zmeny
            if polozky:
                changed = [x["path"] for x in polozky]
                msg = "SSH keys / scheduled jobs changed: " + _zpravy_zmen(polozky)
                self._added_root_keys()   # posunout baseline rootovych klicu
                self.persistence_file_hashes = persist_hashes
                self.last_reported_states[state_key] = msg
                udalost = {
                    "plugin": "agent_security_suspicious_activity",
                    "target": "persistence_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": polozky},
                }
                # Dukazy se sbiraji HNED: kdo byl prihlasen, odkud a co bezelo
                # jsou udaje, ktere za chvili zmizi. Sber je jen cteni a nesmi
                # shodit hlaseni samotneho nalezu, proto to cele v try.
                ev_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('evidence', {}) or {})
                if ev_cfg.get('enabled', True):
                    try:
                        from checks import evidence as _ev
                        udalost["evidence"] = _ev.collect(
                            changed_paths=sorted(changed),
                            items=ev_cfg.get('collect'))
                    except Exception as e:
                        print(f"[-] Sber dukazu selhal: {e}", flush=True)

                # Automaticka reakce. Vychozi rezim je dry_run, takze se nic
                # nespousti, dokud to spravce vedome nezapne. Selhani reakce
                # nesmi shodit hlaseni nalezu — proto cele v try.
                ar_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('auto_response', {}) or {})
                if ar_cfg:
                    try:
                        from checks import response as _resp
                        uziv = None
                        # Zmenenych cest muze byt vic a ruzneho druhu.
                        # Klice jsou silnejsi signal nez cron, takze kdyz se
                        # zmenily oboje, rozhoduji klice. Driv tu bylo
                        # any('cron' in ...), coz se chytalo na cron cesty
                        # i ve chvili, kdy slo prave o klice.
                        _klice = [c for c in changed if 'authorized_keys' in c]
                        spoustec = ('persistence:authorized_keys' if _klice
                                    else 'persistence:cron')
                        # Uzivatele urcujeme z teze cesty, ktera urcila spoustec.
                        for _p in sorted(_klice or changed):
                            from checks.evidence import username_from_path
                            uziv = username_from_path(_p)
                            if uziv:
                                break
                        hist = getattr(self, 'response_history', [])
                        ok, duvod = _resp.rate_ok(hist, self.hostname, ar_cfg)
                        if not ok:
                            udalost["auto_response"] = {'refused': duvod}
                        else:
                            plan = _resp.build_plan(spoustec, sorted(changed),
                                                    uziv, self.hostname, ar_cfg)
                            vysl = _resp.apply_plan(
                                plan, ar_cfg,
                                odkaz=f"{self.hostname}|persistence_files")
                            udalost["auto_response"] = {'plan': plan, 'result': vysl}
                            if vysl.get('executed'):
                                hist.append((time.time(), self.hostname))
                    except Exception as e:
                        print(f"[-] Automaticka reakce selhala: {e}", flush=True)

                events.append(udalost)
            if not polozky:
                self.persistence_file_hashes = persist_hashes
                msg = "SSH authorized_keys and cron entries match trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "persistence_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1c. LD_PRELOAD rootkit hook (persistent condition) ---
        try:
            preload_content = ""
            if os.path.exists('/etc/ld.so.preload'):
                with open('/etc/ld.so.preload', 'r') as f:
                    preload_content = f.read().strip()
            state_key = "security:ld_preload"
            current_status = "CRITICAL" if preload_content else "OK"
            msg = f"Userland rootkit suspected! /etc/ld.so.preload is active with: {preload_content[:200]}" if preload_content else "No system-wide LD_PRELOAD hooks present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "ld_preload",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] ld.so.preload check failure: {e}", flush=True)

        # --- 2. Rogue UID 0 accounts (persistent condition) ---
        try:
            rogue_uid0 = []
            with open('/etc/passwd', 'r') as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) >= 3 and parts[2] == '0' and parts[0] != 'root':
                        rogue_uid0.append(parts[0])
            state_key = "security:uid0_accounts"
            current_status = "CRITICAL" if rogue_uid0 else "OK"
            msg = f"Privilege escalation backdoor suspected! Non-root accounts with UID 0: {', '.join(rogue_uid0)}" if rogue_uid0 else "No unauthorized UID 0 accounts present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "uid0_accounts",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] UID 0 account scan failure: {e}", flush=True)

        # --- 3. Suspicious processes (persistent condition) ---
        try:
            findings = self._scan_suspicious_processes()
            state_key = "security:susp_processes"
            current_status = "CRITICAL" if findings else "OK"
            msg = f"Suspicious process activity detected: {' | '.join(findings)}" if findings else "Process behavioral scan clean."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "processes",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Suspicious process scan failure: {e}", flush=True)

        # --- 4. SUID binaries in temp dirs (persistent condition) ---
        try:
            proc = subprocess.run(
                ["find", "/tmp", "/var/tmp", "/dev/shm", "-xdev", "-type", "f", "-perm", "-4000"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30
            )
            suid_files = [l for l in proc.stdout.splitlines() if l.strip()]
            state_key = "security:suid_tmp"
            current_status = "CRITICAL" if suid_files else "OK"
            msg = f"SUID binaries planted in temp dirs (exploit staging): {', '.join(suid_files)}" if suid_files else "No SUID binaries in temp dirs."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "suid_binaries",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] SUID temp dir scan failure: {e}", flush=True)

        # --- 5. System-wide SUID/SGID baseline (event-style, scanned every 10 cycles) ---
        # Kernel LPE exploits and package backdoors typically plant a SUID shell.
        # Full-filesystem find is too heavy for every cycle, hence the reduced cadence.
        try:
            if self.suid_cycle_counter % 10 == 0:
                current_suid = self._scan_suid_files()
                if not self.suid_baseline_initialized:
                    self.suid_baseline = current_suid
                    self.suid_baseline_initialized = True
                    print(f"[*] SUID/SGID baseline compiled: {len(current_suid)} files tracked.", flush=True)
                else:
                    new_files = sorted(current_suid - self.suid_baseline)
                    state_key = "security:suid_baseline"
                    if new_files:
                        msg = f"New SUID/SGID binaries appeared since baseline: {', '.join(new_files[:10])}{'...' if len(new_files) > 10 else ''}. Verify this was a legitimate package install (exploits plant SUID shells for persistence)."
                        self.suid_baseline = current_suid
                        self.last_reported_states[state_key] = msg
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "suid_baseline",
                            "status": "CRITICAL",
                            "message": msg
                        })
                    else:
                        self.suid_baseline = current_suid  # absorb removals silently
                        msg = "System-wide SUID/SGID inventory matches trusted baseline."
                        if self.should_report(state_key, msg):
                            events.append({
                                "plugin": "agent_security_suspicious_activity",
                                "target": "suid_baseline",
                                "status": "OK",
                                "message": msg
                            })
            self.suid_cycle_counter += 1
        except Exception as e:
            print(f"[-] SUID baseline scan failure: {e}", flush=True)

        # --- 6. sudo/su authentication failure burst (event-style, journal cursor) ---
        try:
            lines = self._journal_delta("auth_journal.cursor", ["-t", "sudo", "-t", "su"])
            if lines is not None:
                fails = [l for l in lines if re.search(
                    r"authentication failure|FAILED SU|NOT in sudoers|incorrect password attempt", l, re.IGNORECASE)]
                threshold = self.config.get('checks', {}).get('security', {}).get('sudo_fail_threshold', 3)
                state_key = "security:auth_failures"
                if len(fails) >= threshold:
                    sample = " | ".join(f.strip()[:90] for f in fails[:3])
                    msg = f"Privilege escalation attempts! {len(fails)} sudo/su authentication failures since last cycle. Samples: {sample}"
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "auth_failures",
                        "status": "WARNING",
                        "message": msg
                    })
                else:
                    msg = "Local sudo/su authentication activity within normal limits."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "auth_failures",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Auth failure journal scan error: {e}", flush=True)

        # --- 7. Promiscuous network interfaces (packet sniffing) ---
        try:
            promisc_ifaces = []
            for iface in os.listdir('/sys/class/net'):
                flags_path = f"/sys/class/net/{iface}/flags"
                if not os.path.exists(flags_path):
                    continue
                with open(flags_path, 'r') as f:
                    flags = int(f.read().strip(), 16)
                if flags & 0x100:  # IFF_PROMISC
                    promisc_ifaces.append(iface)
            state_key = "security:promisc"
            current_status = "WARNING" if promisc_ifaces else "OK"
            msg = f"Network interface(s) in promiscuous mode (possible packet sniffing): {', '.join(promisc_ifaces)}" if promisc_ifaces else "No network interfaces in promiscuous mode."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "promisc_interfaces",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Promiscuous mode check failure: {e}", flush=True)

        # --- 8. Kernel module baseline (rootkit / unexpected module load) ---
        try:
            current_modules = set()
            with open('/proc/modules', 'r') as f:
                for line in f:
                    name = line.split()
                    if name:
                        current_modules.add(name[0])
            state_key = "security:kernel_modules"
            if not self.module_baseline_initialized:
                self.module_baseline = current_modules
                self.module_baseline_initialized = True
            else:
                new_modules = sorted(current_modules - self.module_baseline)
                if new_modules:
                    msg = f"New kernel module(s) loaded since baseline: {', '.join(new_modules)}. Verify this was legitimate (LKM rootkits load as kernel modules)."
                    self.module_baseline = current_modules
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "kernel_modules",
                        "status": "WARNING",
                        "message": msg
                    })
                else:
                    self.module_baseline = current_modules  # absorb unloads silently
                    msg = "Loaded kernel module set matches trusted baseline."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "kernel_modules",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Kernel module baseline check failure: {e}", flush=True)

        return events

    @register_check(41)
    def check_package_integrity(self):
        """Verifies installed system packages against their manifest checksums
        (debsums / rpm -V). Heavy, so it runs on a configurable cadence (todo #15)."""
        events = []
        sec = self.config.get('checks', {}).get('security', {})
        if not sec.get('pkg_integrity', False):
            return events
        cadence = sec.get('pkg_integrity_cadence_cycles', 10080)  # ~weekly at 60s
        if not hasattr(self, 'pkg_integrity_counter'):
            self.pkg_integrity_counter = 0
        run_now = self.pkg_integrity_counter % cadence == 0
        self.pkg_integrity_counter += 1
        if not run_now:
            return events

        modified = []
        try:
            if self.os_family == "debian":
                proc = subprocess.run(["debsums", "-c"], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, universal_newlines=True, timeout=600)
                modified = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
            elif self.os_family == "rhel":
                proc = subprocess.run(["rpm", "-Va", "--nomtime", "--nordev"], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, universal_newlines=True, timeout=600)
                # only flag checksum (5) mismatches on binaries, not config files (c)
                modified = [l for l in proc.stdout.splitlines()
                            if l and l[0:9].find('5') != -1 and ' c ' not in l]
        except FileNotFoundError:
            return events  # debsums/rpm not installed
        except Exception as e:
            print(f"[-] Package integrity check failure: {e}", flush=True)
            return events

        state_key = "security:pkg_integrity"
        current_status = "WARNING" if modified else "OK"
        msg = (f"System package files modified vs. distribution manifest ({len(modified)}): {', '.join(modified[:10])}{'...' if len(modified) > 10 else ''}"
               if modified else "Installed system package files match distribution manifest.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_package_integrity",
                "target": "packages",
                "status": current_status,
                "message": msg,
            })
        return events

    @register_check(42)
    def check_needrestart(self):
        """Detects services running with old (already-patched) libraries still
        mapped in memory - the patch is installed but not effective (todo #19)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('check_needrestart', False):
            return events
        try:
            proc = subprocess.run(["needrestart", "-b"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, timeout=60)
        except FileNotFoundError:
            return events
        except Exception as e:
            print(f"[-] needrestart check failure: {e}", flush=True)
            return events

        svcs = re.findall(r"NEEDRESTART-SVC:\s*(\S+)", proc.stdout)
        svc_count = len(svcs)
        state_key = "security:needrestart"
        current_status = "WARNING" if svc_count > 0 else "OK"
        msg = (f"{svc_count} service(s) still running old libraries after an update - restart them so the patch takes effect: {', '.join(svcs[:10])}"
               if svc_count else "No services running outdated libraries.")
        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_security_needrestart",
                "target": "services",
                "status": current_status,
                "message": msg,
            })
        return events

    @register_check(43)
    def check_unattended_upgrades(self):
        """Alerts when automatic security updates (unattended-upgrades) are failing
        or stale, so a node does not silently stop patching itself (todo #20)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('check_unattended_upgrades', False):
            return events
        if self.os_family != "debian":
            return events
        log = "/var/log/unattended-upgrades/unattended-upgrades.log"
        if not os.path.exists(log):
            return events
        state_key = "security:unattended_upgrades"
        try:
            import time as _time
            age_days = (_time.time() - os.path.getmtime(log)) / 86400
            tail = subprocess.run(["tail", "-n", "50", "--", log], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10).stdout
            failed = re.search(r"(ERROR|Traceback|failed to|Exception)", tail, re.IGNORECASE)
            if failed:
                current_status = "WARNING"
                msg = "Automatic security updates (unattended-upgrades) are reporting errors - node may not be patching itself."
            elif age_days > 14:
                current_status = "WARNING"
                msg = f"unattended-upgrades has not run for {age_days:.0f} days - automatic patching may be stalled."
            else:
                current_status = "OK"
                msg = "Automatic security updates running normally."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_unattended_upgrades",
                    "target": "auto_updates",
                    "status": current_status,
                    "message": msg,
                })
        except Exception as e:
            print(f"[-] unattended-upgrades check failure: {e}", flush=True)
        return events

    # Remote ports strongly associated with reverse shells and mining pools.
    SUSPICIOUS_REMOTE_PORTS = {
        "1337", "3333", "4028", "4040", "4444", "4445", "5555", "6666",
        "6667", "7777", "9999", "14444", "14433", "45560",
    }

    @register_check(46)
    def check_outbound_connections(self):
        """Flags established outbound TCP connections to ports associated with
        reverse shells / mining pools (todo #7)."""
        events = []
        sec = self.config.get('checks', {}).get('security', {})
        if not sec.get('monitor_outbound', False):
            return events
        ports = set(self.SUSPICIOUS_REMOTE_PORTS) | {str(p) for p in sec.get('suspicious_remote_ports', [])}
        try:
            proc = subprocess.run(["ss", "-tnp", "state", "established"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
        except Exception as e:
            print(f"[-] Outbound connection scan failure: {e}", flush=True)
            return events

        hits = []
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            peer = parts[4]
            rport = peer.rsplit(":", 1)[-1]
            if rport in ports:
                pinfo = re.search(r'\("([^"]+)",pid=(\d+)', line)
                who = f" [{pinfo.group(1)} PID {pinfo.group(2)}]" if pinfo else ""
                hits.append(f"{peer}{who}")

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
        WARNING (docker/lxd membership is effectively root) (todo #9)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_priv_groups', False):
            return events
        current = {}
        try:
            with open('/etc/group', 'r') as f:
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
            msg = f"New member(s) added to privilege-granting groups: {', '.join(added)}. docker/lxd/sudo membership grants root-equivalent access - verify this was intentional."
            self.last_reported_states[state_key] = msg
            events.append({
                "plugin": "agent_security_priv_groups",
                "target": "group_members",
                "status": "WARNING",
                "message": msg,
            })
        else:
            self.priv_groups_baseline = current
            msg = "Privileged group membership matches trusted baseline."
            if self.should_report(state_key, msg):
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
        tracked persistence files - attackers set it to protect a backdoor (todo #12)."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events
        targets = []
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            try:
                for entry in os.listdir(d):
                    full = os.path.join(d, entry)
                    if os.path.isfile(full):
                        targets.append(full)
            except Exception:
                continue
        targets += self._collect_persistence_files()

        immutable = []
        # `--` oddeluje cesty od prepinacu. Prikazy se spousti jako seznam
        # argumentu, takze shell injection nehrozi; cesta zacinajici pomlckou
        # by se ale dala precist jako PREPINAC. Dnes zadna z cest
        # z uzivatelskeho vstupu nepochazi — az nekdy bude, nema to zaviset
        # na tom, ze si toho nekdo vsimne.
        for path in targets[:500]:  # cap to bound runtime
            try:
                proc = subprocess.run(["lsattr", "-d", "--", path], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
                if proc.returncode == 0 and proc.stdout and 'i' in proc.stdout.split()[0]:
                    immutable.append(path)
            except Exception:
                continue

        state_key = "security:immutable"
        current_status = "WARNING" if immutable else "OK"
        msg = (f"Immutable (chattr +i) files in temp/persistence paths (backdoor protection?): {', '.join(immutable)}"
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
        allowlist - possible scanner or backdoor (todo #13, opt-in)."""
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
        for pid in os.listdir('/proc'):
            if not pid.isdigit():
                continue
            try:
                comm = open(f"/proc/{pid}/comm").read().strip()
                if comm in allow:
                    continue
                for fd in os.listdir(f"/proc/{pid}/fd"):
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                    m = re.search(r'socket:\[(\d+)\]', link)
                    if m and m.group(1) in raw_inodes:
                        offenders.append(f"{comm} (PID {pid})")
                        break
            except Exception:
                continue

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

    @register_check(210)
    def check_ssl_cert_expiration(self):
        events = []
        cert_config = self.config.get('checks', {}).get('security', {}).get('ssl_certs', [])
        if not cert_config:
            return events

        for cert_path in cert_config:
            if not os.path.exists(cert_path):
                continue
            try:
                proc = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", cert_path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
                if proc.returncode != 0:
                    continue
                
                date_str = proc.stdout.replace("notAfter=", "").strip()
                exp_date = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_date - datetime.now(timezone.utc)).days

                state_key = f"security:ssl_expire:{cert_path}"
                if days_left <= 3:
                    current_status = "CRITICAL"
                    msg = f"SSL Certificate target '{cert_path}' is about to expire immediately!"
                elif days_left <= 14:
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
