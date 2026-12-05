"""Automaticka reakce na bezpecnostni nalez. Bezi v AGENTOVI, lokalne.

Zamerne v agentovi, ne na serveru pres SSH: agent uz na stroji je, nepotrebuje
k zasahu zadne prihlasovaci udaje a funguje i ve chvili, kdy na uzel server
nedosahne — tedy prave tehdy, kdy na reakci zalezi nejvic.

Modul je rozdelen na dve casti, ktere se nesmi michat:

  ROZHODOVANI  (build_plan, is_protected, rate_ok, ...) je ciste: nic nespousti
               a nic nemeni, takze se da cele otestovat.
  PROVEDENI    (apply_plan) ma JEDINOU branku a bez mode == 'execute' neudela
               nic nez zapis do zurnalu.

Vychozi rezim je dry_run. Prepnuti na execute je vedome rozhodnuti spravce;
dokud neni vyplnen seznam chranenych uctu, execute se odmita, protoze
zamknuti sluzebniho uctu by oslepilo monitoring presne ve chvili incidentu.
"""
import errno
import fnmatch
import os
import stat
import pwd
import re
import subprocess
import time

MODES = ('log_only', 'dry_run', 'propose', 'execute')
MODE_DEFAULT = 'dry_run'

# Znacka v shellovych souborech. Nepouziva se k odemceni (to dela obnoveni
# zalohy), ale aby bylo na prvni pohled videt, odkud zmena je.
ZNACKA = '# --- sentinel: ucet uzamcen automatickou reakci ---'

TIMEOUT = 15


# ── Rozhodovani (ciste, nic nemeni) ─────────────────────────────────────────

def mode_of(cfg, playbook=None):
    """Rezim reakce. Playbook smi mit vlastni, jinak plati globalni.

    Rezim na reakci je potreba proto, ze reakce maji velmi rozdilnou
    zavaznost: zablokovat ucet je neco jineho nez ukoncit proces. Bez toho
    by prepnuti jedne reakce na ostry beh zapnulo vsechny.

    Neznama hodnota padne na vychozi dry_run, ne na posledni platnou —
    preklep v konfiguraci nesmi vest k tomu, ze se neco spusti.
    """
    cfg = cfg or {}
    if playbook:
        pb = (cfg.get('playbooks', {}) or {}).get(playbook, {}) or {}
        if 'mode' in pb:
            m = str(pb.get('mode')).strip().lower()
            return m if m in MODES else MODE_DEFAULT
    m = str(cfg.get('mode', MODE_DEFAULT)).strip().lower()
    return m if m in MODES else MODE_DEFAULT


def _uid_of(username):
    try:
        return pwd.getpwnam(username).pw_uid
    except Exception:
        return None


def is_protected(username, hostname, cfg):
    """Vraci DUVOD, proc se ucet nesmi zamknout, nebo None.

    Duvod se vraci jako text, aby bylo v zurnalu videt, ktera pojistka
    zabrala — "nic se nestalo" je pri vysetrovani nepouzitelna informace.
    """
    nl = (cfg or {}).get('never_lock', {}) or {}

    for vzor in nl.get('hosts', []) or []:
        if fnmatch.fnmatch(hostname or '', vzor):
            return f"stroj {hostname} odpovida chranenemu vzoru {vzor}"

    if not username:
        return "uzivatele nelze urcit"

    chranene = [u.strip() for u in (nl.get('users', []) or []) if u.strip()]
    if username in chranene:
        return f"ucet {username} je na seznamu chranenych"

    hranice = nl.get('uid_below')
    if hranice is not None:
        uid = _uid_of(username)
        if uid is None:
            return f"ucet {username} nema zapis v pwd, uid nelze overit"
        try:
            if uid < int(hranice):
                return f"ucet {username} ma uid {uid} < {hranice}"
        except (TypeError, ValueError):
            return "never_lock.uid_below neni cislo"
    return None


def execute_allowed(cfg):
    """Vraci duvod, proc se NESMI prejit do execute, nebo None.

    Prazdny seznam chranenych uctu je zamerne blokujici: bez nej by prvni
    falesny nalez mohl zamknout sluzebni ucet.
    """
    nl = (cfg or {}).get('never_lock', {}) or {}
    if not [u for u in (nl.get('users', []) or []) if str(u).strip()]:
        return ("never_lock.users je prazdny — doplnte sluzebni a sdilene ucty, "
                "jinak zustava rezim nejvyse dry_run")
    return None


def rate_ok(historie, hostname, cfg, now=None):
    """Hlida strop zasahu za hodinu. `historie` je seznam (cas, stroj).

    Vraci (True, None) nebo (False, duvod).
    """
    now = now if now is not None else time.time()
    lim = (cfg or {}).get('limits', {}) or {}
    okno = [(t, h) for (t, h) in (historie or []) if now - t < 3600]

    max_host = lim.get('max_per_host_per_hour')
    if max_host is not None:
        n = sum(1 for (_, h) in okno if h == hostname)
        if n >= int(max_host):
            return False, f"strop na stroj vycerpan ({n}/{max_host} za hodinu)"

    max_celkem = lim.get('max_total_per_hour')
    if max_celkem is not None and len(okno) >= int(max_celkem):
        return False, f"celkovy strop vycerpan ({len(okno)}/{max_celkem} za hodinu)"
    return True, None


def source_ips(username):
    """IP, ze kterych je uzivatel PRAVE prihlasen. Prazdny seznam je platny
    vysledek — utocnik uz mohl odejit a zbytek playbooku se stejne provede."""
    ips = []
    try:
        p = subprocess.run(['who'], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=TIMEOUT)
        for radek in p.stdout.splitlines():
            casti = radek.split()
            if not casti or casti[0] != username:
                continue
            m = re.search(r'\(([^)]+)\)', radek)
            if m:
                adr = m.group(1).strip()
                # who uvadi i ":0" u lokalni konzole — to neni IP
                if re.match(r'^[0-9a-fA-F:.]+$', adr) and adr not in (':0',):
                    ips.append(adr)
    except Exception:
        pass
    return sorted(set(ips))


# Obalka, kterou muze na stroji nasadit sprava infrastruktury. Kdyz tam je,
# pouzije se — ma vlastni ochrany (odmitne vnitrni sit, overi jail) a zustava
# jedinym mistem, kde se ban dela. Kdyz neni, jde se na fail2ban-client primo;
# agent bezi jako root, takze sudo nepotrebuje.
OBALKA_F2B = "/usr/local/sbin/sentinel-f2b"

# Navratovy kod obalky, ktery znamena "zamerne jsem nic neudelal". Kontrakt:
# 3 se nikdy nepouzije pro nic jineho, nove duvody dostanou 6+.
OBALKA_PRESKOCENO = 3

# Adresy, ktere se NEBANUJI nikdy.
_VZDY_CHRANENE = ("127.", "::1", "0.0.0.0", "169.254.", "fe80:")


def _je_platna_ip(adresa):
    """Hola adresa, ne jmeno ani rozsah. CIDR se zamerne nepripousti —
    hromadny ban je neodvolatelne odstrizeni cizich siti."""
    a = (adresa or "").strip()
    if not a or "/" in a:
        return False
    try:
        import ipaddress
        ipaddress.ip_address(a)
        return True
    except Exception:
        return False


def vlastni_adresy():
    """Adresy tohoto stroje. Zabanovat sebe je trivialni zpusob, jak se
    odstrihnout."""
    out = set()
    try:
        p = subprocess.run(["ip", "-o", "addr", "show"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=TIMEOUT)
        for m in re.finditer(r"inet6?\s+([0-9a-fA-F:.]+)/", p.stdout or ""):
            out.add(m.group(1))
    except Exception:
        pass
    return out


def je_chranena(adresa, cfg=None):
    """Duvod, proc se adresa nesmi banovat, nebo prazdno."""
    a = (adresa or "").strip()
    if not _je_platna_ip(a):
        return "neni to hola adresa"
    if a.startswith(_VZDY_CHRANENE):
        return "lokalni nebo link-local adresa"
    if a in vlastni_adresy():
        return "adresa tohoto stroje"
    for sit in ((cfg or {}).get("protected_networks") or []):
        try:
            import ipaddress
            if ipaddress.ip_address(a) in ipaddress.ip_network(str(sit), strict=False):
                return "chranena sit %s" % sit
        except Exception:
            continue
    return ""


def _jail_existuje(jail):
    """Preklep v nazvu jailu by prosel tise jako uspech."""
    try:
        p = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=TIMEOUT)
        return bool(re.search(r"\b%s\b" % re.escape(jail), p.stdout or ""))
    except Exception:
        # Kdyz se stav zjistit neda, rozhodne az samotny prikaz.
        return True


def _seznam_jailu():
    """Jaily fail2ban na stroji, nebo None, kdyz se zjistit nedaji."""
    try:
        p = subprocess.run(["fail2ban-client", "status"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=TIMEOUT)
    except Exception:
        return None
    m = re.search(r"Jail list:\s*(.*)", p.stdout or "")
    if not m:
        return None
    return [j.strip() for j in m.group(1).split(",") if j.strip()]


def jaily_pro_ban(cfg):
    """Do kterych jailu banovat.

    Driv jeden jail (`fail2ban_jail`, vychozi sshd) — jenze stroje, ktere sve
    jaily pojmenovavaji jinak (napr. jeden s akci do sitove blokace a druhy
    lokalni), sshd nemaji, takze ban nefungoval. Poradi: `fail2ban_jails` (seznam) -> `fail2ban_jail`
    -> vsechny jaily stroje s 'ssh' v nazvu.
    """
    c = cfg or {}
    vyslovne = c.get('fail2ban_jails')
    if isinstance(vyslovne, str):
        vyslovne = [vyslovne]
    if vyslovne:
        return [str(j) for j in vyslovne if str(j).strip()]
    if c.get('fail2ban_jail'):
        return [str(c['fail2ban_jail'])]
    jaily = _seznam_jailu()
    if jaily is None:
        return ['sshd']
    return [j for j in jaily if 'ssh' in j.lower()]


def _ip_v_jailu(jail, ip):
    """Je adresa mezi zabanovanymi v jailu?"""
    try:
        p = subprocess.run(["fail2ban-client", "status", jail], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=TIMEOUT)
        m = re.search(r"Banned IP list:\s*(.*)", p.stdout or "")
        return bool(m and ip in m.group(1).split())
    except Exception:
        return False


def prikaz_banu(jail, ip):
    """Argumenty pro zablokovani. Pouzije obalku, kdyz je na stroji."""
    if os.path.exists(OBALKA_F2B):
        return [OBALKA_F2B, "ban", jail, ip]
    return ["fail2ban-client", "set", jail, "banip", ip]


def build_plan(trigger, changed_paths, username, hostname, cfg):
    """Slozi plan zasahu. NIC nespousti.

    Vraci slovnik s klicem 'steps' (co by se delalo) a 'skipped' (co a proc ne).
    """
    pb = ((cfg or {}).get('playbooks', {}) or {}).get('compromised_account', {}) or {}
    plan = {
        'playbook': 'compromised_account',
        'trigger': trigger,
        'user': username,
        'host': hostname,
        'mode': mode_of(cfg, 'compromised_account'),
        'steps': [],
        'skipped': [],
    }

    if trigger not in (pb.get('triggers', []) or []):
        plan['skipped'].append(f"spoustec {trigger} neni v konfiguraci playbooku")
        return plan

    duvod = is_protected(username, hostname, cfg)
    if duvod:
        plan['skipped'].append(duvod)
        return plan

    zvolene = pb.get('steps', []) or []

    if 'ban_source_ips' in zvolene:
        ips = source_ips(username)
        if ips:
            plan['steps'].append({'step': 'ban_source_ips', 'ips': ips})
        else:
            plan['skipped'].append("zadne aktivni sezeni, neni co zablokovat")

    if 'lock_shell' in zvolene:
        soubory = [os.path.join(os.path.expanduser(f'~{username}'), n)
                   for n in ('.bashrc', '.bash_profile')]
        plan['steps'].append({'step': 'lock_shell', 'files': soubory,
                              'message': pb.get('message', '')})

    if 'kill_user_processes' in zvolene:
        plan['steps'].append({'step': 'kill_user_processes', 'user': username})

    plan['changed_paths'] = list(changed_paths or [])
    return plan


# ── Reakce na bezici AI: ukonceni procesu ───────────────────────────────────
#
# Kategorie, ktere se ukoncuji. `api` ZAMERNE NE: tam se proces pozna jen
# podle spojeni na poskytovatele, takze to muze byt cokoli, co jen vola
# nejake API — riziko omylu je nejvetsi a uzitek nejmensi.
AI_KILL_CATEGORIES = ('cli', 'runtime', 'mcp')

# Procesy, ktere se neukoncuji nikdy, bez ohledu na konfiguraci.
AI_KILL_NEVER_PIDS = (1,)


def _proc_start_ticks(pid):
    """Cas startu procesu v tikech, nebo None.

    Slouzi k overeni, ze PID porad patri temuz procesu. Mezi detekci
    a zasahem muze systém PID recyklovat a zasah by pak dopadl na uplne
    jiny proces — u ukonceni je to ta nejhorsi mozna zamena.
    """
    try:
        with open('/proc/%d/stat' % int(pid), 'rb') as f:
            data = f.read().decode('utf-8', 'replace')
    except (OSError, ValueError):
        return None
    # Jmeno procesu je v zavorkach a muze obsahovat mezery i zavorky,
    # takze se hleda POSLEDNI zaviraci zavorka.
    konec = data.rfind(')')
    if konec < 0:
        return None
    pole = data[konec + 2:].split()
    try:
        return int(pole[19])  # starttime je 22. pole celkem
    except (IndexError, ValueError):
        return None


def build_ai_plan(sessions, hostname, cfg):
    """Slozi plan ukonceni bezicich AI procesu. NIC nespousti.

    Ukoncuji se VSECHNA nalezena sezeni ve vybranych kategoriich, vcetne
    sezeni spravce — tak to bylo zadano. Pri ostrem behu to tedy ukonci
    i nastroj, kterym se na stroji zrovna pracuje.

    U runtimu pod systemd ma ukonceni jen DOCASNY ucinek: sluzba
    s Restart=always se vrati. Unita se zamerne nezastavuje, zastaveni
    sluzby je provozni rozhodnuti, ne bezpecnostni reakce.
    """
    pb = ((cfg or {}).get('playbooks', {}) or {}).get('ai_processes', {}) or {}
    plan = {
        'playbook': 'ai_processes',
        'host': hostname,
        'mode': mode_of(cfg, 'ai_processes'),
        'steps': [],
        'skipped': [],
    }

    if not pb.get('enabled', False):
        plan['skipped'].append('reakce ai_processes neni zapnuta')
        return plan

    kategorie = tuple(pb.get('categories') or AI_KILL_CATEGORIES)
    nezname = [k for k in kategorie if k not in AI_KILL_CATEGORIES]
    if nezname:
        plan['skipped'].append('neznama kategorie: %s' % ', '.join(sorted(nezname)))
        kategorie = tuple(k for k in kategorie if k in AI_KILL_CATEGORIES)

    vlastni = os.getpid()
    for s in sessions or []:
        if s.get('category') not in kategorie:
            continue
        try:
            pid = int(s.get('pid'))
        except (TypeError, ValueError):
            continue
        if pid in AI_KILL_NEVER_PIDS:
            plan['skipped'].append('PID %d se neukoncuje nikdy' % pid)
            continue
        if pid == vlastni:
            # Ukoncit sam sebe by znamenalo, ze reakce nedobehne a nic
            # se nezapise.
            plan['skipped'].append('PID %d je agent sam' % pid)
            continue
        plan['steps'].append({
            'step': 'kill_ai_process',
            'pid': pid,
            'user': s.get('user') or '',
            'tool': s.get('tool') or '',
            'category': s.get('category') or '',
            # Cas startu se overi tesne pred zasahem. Bez nej by zasah mohl
            # dopadnout na jiny proces, ktery mezitim dostal tentyz PID.
            'start_ticks': _proc_start_ticks(pid),
        })

    if not plan['steps'] and not plan['skipped']:
        plan['skipped'].append('zadne bezici AI sezeni ve vybranych kategoriich')
    return plan


# Zprava, ktera se vypise uzivateli do jeho sezeni. ANGLICKY zamerne:
# uzivatele tehle stroju jsou z vice zemi.
#
# Kontakt se bere z konfigurace, aby v repozitari nebyl zadny konkretni —
# stejne jako u zpravy pri zamceni uctu.
AI_NOTICE_TEMPLATE = """\
========================================================================
  SECURITY NOTICE - AI tooling is not permitted on this system
========================================================================

Prohibited activity was detected in your session on {host} and the
following processes have been terminated:

{processes}

Running AI agents or self-hosted AI model servers on this machine is not
allowed. This includes command-line AI assistants, local model runtimes
such as Ollama or vLLM, and their helper processes.

Any unsaved work in those processes may have been lost.

This event has been recorded and reported to the monitoring system
together with your account name, the host and the time.

If you believe this is a mistake, or you need AI tooling for your work,
please contact {support} instead of starting it again.
========================================================================
"""

# Jmeno terminalu z `who`. Prisny tvar, protoze se sklada do cesty.
_TVAR_TTY = re.compile(r"^(?:pts/\d{1,4}|tty\d{1,4}|ttyS\d{1,3})$")


def ai_notice(host, kroky, support):
    """Text, ktery se vypise uzivateli. Nic neposila."""
    radky = []
    for k in kroky:
        popis = k.get("tool") or k.get("category") or "AI process"
        radky.append("  %-28s PID %s" % (popis, k.get("pid")))
    return AI_NOTICE_TEMPLATE.format(
        host=host or "this host",
        processes="\n".join(radky) or "  (none)",
        support=support or "your system administrator")


def user_ttys(username):
    """Terminaly, na kterych je uzivatel prihlasen.

    Zamerne se necte /dev/pts cele: zapisovat se ma jen tomu, kdo je
    skutecne prihlaseny, a jen na jeho vlastni terminal.
    """
    try:
        v = subprocess.run(["who"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=TIMEOUT)
    except Exception:
        return []
    out = []
    for radek in (v.stdout or "").splitlines():
        casti = radek.split()
        if len(casti) < 2 or casti[0] != username:
            continue
        if not _TVAR_TTY.match(casti[1]):
            continue
        out.append("/dev/" + casti[1])
    return sorted(set(out))


def write_to_tty(cesta, text, ocekavane_uid=None):
    """Vypise text na terminal. Vraci None pri uspechu, jinak duvod.

    Terminal se otevira s O_NOFOLLOW a O_NONBLOCK a overuje se, ze je to
    skutecne znakove zarizeni patrici cekanemu uzivateli:
      - O_NOFOLLOW, aby se nesel podstrcit symlink na jiny soubor,
      - kontrola vlastnika, aby zprava neskoncila na cizim terminalu,
      - O_NONBLOCK, protoze zapis na odpojeny terminal muze viset.
    """
    fd = None
    try:
        fd = os.open(cesta, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISCHR(st.st_mode):
            return "%s neni znakove zarizeni" % cesta
        if ocekavane_uid is not None and st.st_uid != ocekavane_uid:
            return "%s nepatri cekanemu uzivateli" % cesta
        os.write(fd, text.encode("utf-8", "replace"))
        return None
    except OSError as e:
        return "%s: %s" % (cesta, e.strerror or e)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def apply_ai_plan(plan, cfg, grace=None):
    """Provede plan ukonceni. BEZ mode == 'execute' NEUDELA NIC.

    Posila nejdriv SIGTERM a az po lhute SIGKILL, aby proces mel sanci
    skoncit sam a nenechal po sobe rozepsane soubory.
    """
    rezim = mode_of(cfg, 'ai_processes')
    vysledek = {'mode': rezim, 'executed': False, 'steps': [], 'refused': None}

    if not plan.get('steps'):
        vysledek['refused'] = 'plan je prazdny: ' + '; '.join(plan.get('skipped') or [])
        return vysledek

    if rezim != 'execute':
        vysledek['refused'] = 'rezim %s, nic se nespousti' % rezim
        vysledek['would'] = plan['steps']
        return vysledek

    pb = ((cfg or {}).get('playbooks', {}) or {}).get('ai_processes', {}) or {}
    if grace is None:
        grace = float(pb.get('grace_seconds', 5))

    import signal as _signal

    for krok in plan['steps']:
        pid = krok.get('pid')
        zapis = {'step': 'kill_ai_process', 'pid': pid, 'user': krok.get('user'),
                 'tool': krok.get('tool')}

        # Overeni totoznosti procesu. Kdyz se cas startu zmenil, PID uz patri
        # nekomu jinemu a zasah se NEPROVEDE.
        nyni = _proc_start_ticks(pid)
        ocekavano = krok.get('start_ticks')
        if nyni is None:
            zapis.update({'rc': 0, 'out': 'proces uz nebezi'})
            vysledek['steps'].append(zapis)
            continue
        if ocekavano is not None and nyni != ocekavano:
            zapis.update({'rc': 1, 'out': 'PID patri jinemu procesu, neukonceno'})
            vysledek['steps'].append(zapis)
            continue

        try:
            os.kill(pid, _signal.SIGTERM)
        except ProcessLookupError:
            zapis.update({'rc': 0, 'out': 'proces uz nebezi'})
            vysledek['steps'].append(zapis)
            continue
        except PermissionError as e:
            zapis.update({'rc': 1, 'out': 'bez opravneni: %s' % e})
            vysledek['steps'].append(zapis)
            continue

        # Lhuta na vlastni ukonceni.
        konec = time.time() + max(0.0, grace)
        while time.time() < konec:
            if _proc_start_ticks(pid) is None:
                break
            time.sleep(0.2)

        if _proc_start_ticks(pid) is None:
            zapis.update({'rc': 0, 'out': 'ukonceno SIGTERM'})
        else:
            try:
                os.kill(pid, _signal.SIGKILL)
                zapis.update({'rc': 0, 'out': 'ukonceno SIGKILL po lhute'})
            except ProcessLookupError:
                zapis.update({'rc': 0, 'out': 'ukonceno SIGTERM'})
            except PermissionError as e:
                zapis.update({'rc': 1, 'out': 'bez opravneni: %s' % e})
        vysledek['steps'].append(zapis)

    vysledek['executed'] = True

    # Uzivateli se napise do jeho sezeni, co se stalo a proc. Zamerne JEN
    # v ostrem behu: v dry_run se nic neukoncilo, takze tvrdit mu, ze procesy
    # byly ukonceny, by byla nepravda.
    if pb.get('notify_user', True):
        vysledek['notified'] = _oznam_uzivatelum(plan, pb)
    return vysledek


def _oznam_uzivatelum(plan, pb):
    """Vypise zpravu do sezeni dotcenych uzivatelu. Vraci, co se komu podarilo."""
    support = pb.get('support_contact', '')
    podle_uzivatele = {}
    for krok in plan.get('steps', []):
        uzivatel = krok.get('user') or ''
        if uzivatel:
            podle_uzivatele.setdefault(uzivatel, []).append(krok)

    hlaseni = []
    for uzivatel, kroky in sorted(podle_uzivatele.items()):
        text = ai_notice(plan.get('host'), kroky, support)
        terminaly = user_ttys(uzivatel)
        if not terminaly:
            # Proces mohl bezet z davky nebo z odhlaseneho sezeni. Neni to
            # chyba, jen neni kam napsat.
            hlaseni.append({'user': uzivatel, 'ttys': [], 'out': 'zadny terminal'})
            continue
        ocekavane_uid = _uid_of(uzivatel)
        zapsano, chyby = [], []
        for t in terminaly:
            duvod = write_to_tty(t, text, ocekavane_uid)
            if duvod:
                chyby.append(duvod)
            else:
                zapsano.append(t)
        hlaseni.append({'user': uzivatel, 'ttys': zapsano,
                        'out': '; '.join(chyby) if chyby else 'ok'})
    return hlaseni


# ── Provedeni (jedina branka) ───────────────────────────────────────────────

UNDO_DIR_DEFAULT = '/var/lib/sentinel'


def lock_block(message, odkaz=''):
    """Blok, ktery se pripoji do shellovych souboru.

    Zprava je z konfigurace, aby v repozitari nebyl zadny konkretni kontakt.
    Odkaz na nalez se pripoji, pokud je — bez nej ma support jen jmeno a stroj.
    """
    radky = [ZNACKA]
    for r in str(message or 'Ucet byl uzamcen kvuli podezrelemu chovani.').splitlines():
        radky.append('echo ' + _sh_quote(r))
    if odkaz:
        radky.append('echo ' + _sh_quote(f'Identifikator nalezu: {odkaz}'))
    radky.append('exit 1')
    radky.append(ZNACKA.replace('uzamcen', 'konec zamku'))
    return '\n'.join(radky) + '\n'


def _sh_quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def undo_script(username, zalohy, odkaz=''):
    """Skript, ktery vrati presne to, co playbook zmenil."""
    radky = [
        '#!/bin/bash',
        '# Odemceni uctu uzamceneho automatickou reakci.',
        f'# Ucet: {username}',
    ]
    if odkaz:
        radky.append(f'# Nalez: {odkaz}')
    radky += [
        '#',
        '# Vraci puvodni shellove soubory ze zalohy. Zablokovane IP je potreba',
        '# odblokovat zvlast (fail2ban-client unban <IP>) a je potreba OVERIT,',
        '# ze ucet uz neni kompromitovany — odemceni samo nic neresi.',
        'set -euo pipefail',
        '',
    ]
    for cil, zaloha in sorted(zalohy.items()):
        radky.append(f'if [ -f {_sh_quote(zaloha)} ]; then')
        radky.append(f'    cp -a {_sh_quote(zaloha)} {_sh_quote(cil)}')
        radky.append(f'    echo "vraceno: {cil}"')
        radky.append('else')
        radky.append(f'    echo "CHYBI zaloha {zaloha}, {cil} nevracen" >&2')
        radky.append('fi')
    radky.append('')
    radky.append(f'echo "Ucet {username} odemcen. Zkontrolujte authorized_keys a cron."')
    return '\n'.join(radky) + '\n'


def _run(argv):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=TIMEOUT)
        return p.returncode, (p.stdout or '').strip()[:400]
    except Exception as e:
        return 1, f'{type(e).__name__}: {e}'


def _zamkni_soubor(cesta, blok, stamp, ocekavane_uid):
    """Zazaluje a prida zamek do souboru BEZ nasledovani symlinku.

    Soubor lezi v domovskem adresari uzivatele, tedy tam, kam uzivatel
    zapisuje — a agent bezi jako root. Obycejne open() by znamenalo, ze
    uzivatel podstrcenim symlinku prinuti agenta zapsat jako root do
    libovolneho souboru na stroji.

    Proto: O_NOFOLLOW zamita symlink uz v jadre, fstat na OTEVRENEM
    deskriptoru overi, ze je to obycejny soubor a ze patri tomu uzivateli,
    jehoz zamykame (kontrola na deskriptoru, ne na ceste, aby ji nesla
    obejit zamenou mezi kontrolou a zapisem).

    Vraci (cesta_k_zaloze | None, chyba | None).
    """
    try:
        fd = os.open(cesta, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None, 'soubor neexistuje, nezamykam'
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            return None, f'PODEZRELE: cesta je symlink, nezamykam ({cesta})'
        return None, f'{type(e).__name__}: {e}'

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, 'PODEZRELE: neni obycejny soubor, nezamykam'
        if ocekavane_uid is not None and st.st_uid != ocekavane_uid:
            return None, (f'PODEZRELE: soubor patri uid {st.st_uid}, '
                          f'ocekavano {ocekavane_uid} — nezamykam')
        if st.st_nlink > 1:
            return None, (f'PODEZRELE: soubor ma {st.st_nlink} odkazu '
                          f'(hardlink), nezamykam')

        os.lseek(fd, 0, os.SEEK_SET)
        puvodni = os.read(fd, 1024 * 1024)

        # Zaloha se zaklada s O_EXCL: kdyby uzivatel soubor zalohy predem
        # podvrhl (vcetne symlinku), nesmi se do nej zapsat. Kdyz zaloha
        # nevznikne, ZAMEK SE NEPRIDA — bez zalohy by nebylo jak se vratit.
        zal = f'{cesta}.pred-zamknutim-{stamp}'
        try:
            zfd = os.open(zal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                          0o600)
        except FileExistsError:
            return None, (f'zaloha {zal} uz existuje — nezamykam, '
                          f'bez zalohy by nebylo jak se vratit')
        except OSError as e:
            return None, f'zalohu nelze vytvorit ({type(e).__name__}), nezamykam'
        try:
            os.write(zfd, puvodni)
        finally:
            os.close(zfd)

        os.lseek(fd, 0, os.SEEK_END)
        os.write(fd, ('\n' + blok).encode('utf-8'))
        return zal, None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def apply_plan(plan, cfg, odkaz='', undo_dir=None):
    """Provede plan. TOHLE JE JEDINA CESTA, KTERA MENI STAV.

    Bez mode == 'execute' se nic nespusti a vrati se, co by se bylo stalo.
    """
    rezim = mode_of(cfg, plan.get('playbook'))
    vysledek = {'mode': rezim, 'executed': False, 'steps': [], 'refused': None}

    if not plan.get('steps'):
        vysledek['refused'] = 'plan je prazdny: ' + '; '.join(plan.get('skipped') or [])
        return vysledek

    if rezim != 'execute':
        vysledek['refused'] = f'rezim {rezim}, nic se nespousti'
        vysledek['would'] = plan['steps']
        return vysledek

    duvod = execute_allowed(cfg)
    if duvod:
        vysledek['refused'] = duvod
        vysledek['would'] = plan['steps']
        return vysledek

    undo_dir = undo_dir or (cfg or {}).get('undo_dir') or UNDO_DIR_DEFAULT
    zalohy = {}
    stamp = time.strftime('%Y-%m-%dT%H-%M-%S')

    for krok in plan['steps']:
        jmeno = krok.get('step')
        if jmeno == 'ban_source_ips':
            jaily = jaily_pro_ban(cfg)
            for ip in krok.get('ips', []):
                duvod = je_chranena(ip, cfg)
                if duvod:
                    # Zabanovat vlastni nebo vnitrni adresu je horsi nez nechat
                    # utocnika bez banu: kde se ban propaguje na sitove prvky
                    # (sitova blokace), tim jde odstrihnout spravu i sebe.
                    vysledek['steps'].append({'step': jmeno, 'ip': ip, 'rc': 0,
                                              'skipped': duvod,
                                              'out': 'preskoceno: %s' % duvod})
                    continue
                if not jaily:
                    vysledek['steps'].append({'step': jmeno, 'ip': ip, 'rc': 4,
                                              'out': 'na stroji neni zadny ssh jail (nastavte fail2ban_jails)'})
                    continue
                for jail in jaily:
                    if not _jail_existuje(jail):
                        vysledek['steps'].append({'step': jmeno, 'ip': ip, 'jail': jail, 'rc': 4,
                                                  'out': 'jail %s na tomto stroji neni' % jail})
                        continue
                    rc, out = _run(prikaz_banu(jail, ip))
                    zaznam = {'step': jmeno, 'ip': ip, 'jail': jail, 'rc': rc, 'out': out}
                    if rc != 0 and 'TimeoutExpired' in str(out) and _ip_v_jailu(jail, ip):
                        # fail2ban-client ceka na dobehnuti akci jailu; kdyz akce
                        # visi (cilova sluzba je nedostupna), klient vyprsi, ale
                        # ban v jailu je. Rict presne, co plati.
                        zaznam['rc'] = 0
                        zaznam['warning'] = 'zapsano do jailu, akce jailu nedobehla (cilova sluzba nedostupna?)'

                    if rc == OBALKA_PRESKOCENO and os.path.exists(OBALKA_F2B):
                        # Obalka odmitla zamerne (vnitrni sit) — neni to chyba.
                        zaznam['skipped'] = 'obalka odmitla adresu'
                        zaznam['rc'] = 0
                    vysledek['steps'].append(zaznam)

        elif jmeno == 'lock_shell':
            blok = lock_block(krok.get('message'), odkaz)
            ocekavane_uid = _uid_of(plan.get('user'))
            for cesta in krok.get('files', []):
                try:
                    zal, chyba = _zamkni_soubor(cesta, blok, stamp, ocekavane_uid)
                    if chyba:
                        vysledek['steps'].append({'step': jmeno, 'file': cesta,
                                                  'rc': 1, 'out': chyba})
                    else:
                        if zal:
                            zalohy[cesta] = zal
                        vysledek['steps'].append({'step': jmeno, 'file': cesta,
                                                  'backup': zal, 'rc': 0})
                except Exception as e:
                    vysledek['steps'].append({'step': jmeno, 'file': cesta, 'rc': 1,
                                              'out': f'{type(e).__name__}: {e}'})

        elif jmeno == 'kill_user_processes':
            rc, out = _run(['pkill', '-9', '-u', krok.get('user', '')])
            # pkill vraci 1, kdyz nic neodpovidalo — to neni chyba
            vysledek['steps'].append({'step': jmeno, 'rc': 0 if rc in (0, 1) else rc,
                                      'out': out})

    if zalohy:
        try:
            os.makedirs(undo_dir, exist_ok=True)
            cesta = os.path.join(undo_dir, f"odemkni-{plan.get('user')}-{stamp}.sh")
            with open(cesta, 'w', encoding='utf-8') as f:
                f.write(undo_script(plan.get('user'), zalohy, odkaz))
            os.chmod(cesta, 0o700)
            vysledek['undo'] = cesta
        except Exception as e:
            vysledek['undo_error'] = f'{type(e).__name__}: {e}'

    vysledek['executed'] = True
    return vysledek
