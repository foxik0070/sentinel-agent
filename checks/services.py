"""Systemd service and mountpoint checks."""
import os, subprocess, threading, time

from checks import register_check, norm_severity

# Vysledek testu pripojneho bodu, ktery jeste bezi. Klic je cesta.
#
# Test se dela ve vlakne, protoze `os.path.ismount` vola `stat()` a ten na
# zatuhlem sitovem svazku visi v neprerusitelnem systemovem volani. Bez
# tohoto by zatuhly svazek nejen nic nenahlasil, ale zablokoval by vlakno,
# ktere kontroly spousti, a tim i vsechny dalsi kontroly.
#
# Zatuhle vlakno se ukoncit NEDA — na to je to volani neprerusitelne. Proto
# se pamatuje a dokud bezi, dalsi se pro tutez cestu nespousti; jinak by
# kazdy cyklus pribylo jedno navic.
_TESTY_MOUNTU = {}


def _spust_test_mountu(path):
    """Spusti test svazku ve vlakne (nebo vrati ten, ktery uz bezi)."""
    rec = _TESTY_MOUNTU.get(path)
    if rec is not None:
        return rec
    stav = {"hotovo": False, "pripojeno": False}

    def _test():
        try:
            stav["pripojeno"] = os.path.ismount(path)
        except OSError:
            stav["pripojeno"] = False
        stav["hotovo"] = True

    vlakno = threading.Thread(target=_test, name="mount-%s" % path, daemon=True)
    rec = {"vlakno": vlakno, "stav": stav, "od": time.monotonic()}
    _TESTY_MOUNTU[path] = rec
    vlakno.start()
    return rec


def _vysledek_mountu(path, timeout):
    """True pripojeno, False nepripojeno, None neodpovedelo v limitu.

    None znamena zatuhly svazek. Pro uzivatele je to horsi stav nez chybejici
    pripojeni, protoze jim zasekne praci misto toho, aby skoncila chybou.
    Limit se pocita od spusteni testu: kdyz check_mounts spusti testy vsech
    svazku najednou, cela kontrola trva nejvys `timeout`, ne `timeout` za kazdy
    zaseknuty svazek. Test visici z drivejska se neceka vubec.
    """
    rec = _spust_test_mountu(path)
    zbyva = timeout - (time.monotonic() - rec["od"])
    if zbyva > 0:
        rec["vlakno"].join(zbyva)
    if not rec["stav"]["hotovo"]:
        return None
    _TESTY_MOUNTU.pop(path, None)
    return rec["stav"]["pripojeno"]


class ServicesChecks:
    @register_check(10)
    def check_services(self):
        events = []
        services = self.config.get('checks', {}).get('services', [])
        if not services:
            return events
        
        confirm_threshold = self.config.get('checks', {}).get('service_confirm_count', 2)
        for svc in services:
            name = svc['name']
            severity = norm_severity(svc.get('severity'), 'CRITICAL')
            state_key = f"service:{name}"

            result = subprocess.run(
                ["systemctl", "is-active", name],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=10
            )
            state = result.stdout.strip()
            # Prechodny stav (oneshot sluzba spoustena casovacem je chvili
            # "activating") neni vypadek. ALE sluzba v cyklu padu a restartu
            # visi v "activating (auto-restart)" porad — kdyby se prechodny
            # stav ignoroval vzdy, skutecny vypadek by zmizel. Proto se
            # toleruje jen transient_limit kontrol po sobe, pak se hlasi.
            trans_key = f"transient:{name}"
            if state in ("activating", "deactivating", "reloading", "refreshing"):
                self.flap_counts[trans_key] = self.flap_counts.get(trans_key, 0) + 1
                limit = int(svc.get('transient_limit',
                            self.config.get('checks', {}).get('service_transient_limit', 5)))
                if self.flap_counts[trans_key] < limit:
                    continue
            else:
                self.flap_counts[trans_key] = 0
            current_status = severity if state not in ["active", "inactive"] else "OK"

            svc_threshold = svc.get('confirm_count', confirm_threshold)
            if current_status != "OK":
                self.flap_counts[state_key] = self.flap_counts.get(state_key, 0) + 1
                if self.flap_counts[state_key] < svc_threshold:
                    continue
            else:
                self.flap_counts[state_key] = 0

            msg = f"Systemd service '{name}' shifted to unexpected state: {state}." if current_status != "OK" else f"Service '{name}' is back to normal configuration matrix."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_services_monitor",
                    "target": name,
                    "status": current_status,
                    "message": msg
                })
        return events

    @register_check(20)
    def check_mounts(self):
        events = []
        mounts = self.config.get('checks', {}).get('mounts', [])
        if not mounts:
            return events

        # 5 s nestacilo: sitove svazky pod zatezi odpovidaji pomaleji a hlasily
        # se jako zatuhle. Testy vsech svazku bezi soucasne, takze cela kontrola
        # trva nejvys tento limit.
        timeout = float(self.config.get('checks', {}).get('mount_timeout_seconds', 30))
        for mnt in mounts:
            _spust_test_mountu(mnt['path'])

        for mnt in mounts:
            path = mnt['path']
            severity = norm_severity(mnt.get('severity'), 'CRITICAL')
            state_key = f"mount:{path}"

            vysledek = _vysledek_mountu(path, timeout)

            if vysledek is None:
                # Svazek je pripojeny, ale neodpovida. Hlasi se zvlast od
                # chybejiciho pripojeni: pricina i naprava jsou jine.
                current_status = severity
                msg = (f"Storage path '{path}' did not respond within {timeout:g}s "
                       f"— mount is present but hung.")
            elif not vysledek:
                current_status = severity
                msg = f"Storage path '{path}' is missing or detached from file system matrix."
            else:
                current_status = "OK"
                msg = f"Storage path '{path}' re-attached successfully."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_mounts_monitor",
                    "target": path,
                    "status": current_status,
                    "message": msg
                })
        return events
