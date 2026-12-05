"""Zadne dve kontroly nesmi pouzivat tentyz klic delta filtru.

Delta filtr si pod klicem pamatuje POSLEDNI nahlasenou zpravu. Kdyz dve
kontroly pouziji stejny klic, kazdy cyklus jedna prepise hodnotu druhe,
ta vidi zmenu a hlasi — takze se hlasi OBE porad dokola, bez ohledu na to,
jestli se neco zmenilo.

Stalo se to: nova kontrola neuspesnych prihlaseni dostala
`security:auth_failures`, ktery uz patril kontrole shluku sudo/su.
Odhalilo to az cteni stavu na zivem stroji.
"""
import glob
import io
import os
import re
import unittest
from collections import Counter

_KOREN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SOUBORY = sorted(glob.glob(os.path.join(_KOREN, "checks", "*.py"))) + \
           [os.path.join(_KOREN, "sentinel_agent.py")]

# Jen DOSLOVNE klice. Skladane (f"mount:{path}") jsou parametrizovane
# a kolidovat nemohou.
_VZOR = re.compile(r'state_key\s*=\s*["\']([^"\'{}]+)["\']')


_VZOR_FUNKCE = re.compile(r"^\s*def\s+([A-Za-z_][A-Za-z_0-9]*)")


def _klice():
    """Vraci (klic, soubor, radek, jmeno funkce).

    Funkce je podstatna: tentyz klic ve dvou VETVICH jedne kontroly je
    spravne (vzajemne vylucne stavy teze veci). Kolize je, kdyz ho pouziji
    DVE RUZNE kontroly.
    """
    nalezy = []
    for f in _SOUBORY:
        src = io.open(f, encoding="utf-8").read()
        funkce = "?"
        for i, radek in enumerate(src.split("\n"), 1):
            m_f = _VZOR_FUNKCE.match(radek)
            if m_f:
                funkce = m_f.group(1)
            bez = radek.split("#", 1)[0]
            for m in _VZOR.finditer(bez):
                nalezy.append((m.group(1), os.path.basename(f), i, funkce))
    return nalezy


class TestKliceDeltaFiltru(unittest.TestCase):
    def test_nejake_klice_existuji(self):
        """Pojistka, aby test neprosel naprazdno."""
        self.assertGreater(len(_klice()), 10)

    def test_zadny_klic_nepouzivaji_dve_kontroly(self):
        nalezy = _klice()
        podle_klice = {}
        for klic, soubor, radek, funkce in nalezy:
            podle_klice.setdefault(klic, set()).add((soubor, funkce))

        kolize = {k: v for k, v in podle_klice.items() if len(v) > 1}
        if kolize:
            podrobne = []
            for k in sorted(kolize):
                kde = ", ".join("%s/%s" % (s, f) for s, f in sorted(kolize[k]))
                podrobne.append("  %s pouzivaji: %s" % (k, kde))
            self.fail("stejny klic delta filtru u RUZNYCH kontrol:\n"
                      + "\n".join(podrobne))

    def test_tentyz_klic_ve_vetvich_jedne_kontroly_je_v_poradku(self):
        """Pojistka, ze test nehlasi legitimni pripad.

        Jedna kontrola muze hlasit vzajemne vylucne stavy teze veci
        (napr. "nic nenalezeno" vs "nalezeno X") pod jednim klicem.
        """
        nalezy = _klice()
        vicekrat = [k for k, _, _, _ in nalezy
                    if sum(1 for x in nalezy if x[0] == k) > 1]
        self.assertTrue(vicekrat, "ocekavam aspon jeden klic pouzity ve vice vetvich")

    def test_klice_maji_jmenny_prostor(self):
        """Klic bez dvojtecky se snadno potka s jinym."""
        bez = sorted({k for k, _, _, _ in _klice() if ":" not in k})
        self.assertEqual(bez, [], "klice bez jmenneho prostoru: %s" % bez)
