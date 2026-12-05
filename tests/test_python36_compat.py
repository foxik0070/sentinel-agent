"""Agent musi bezet i na starsim Pythonu, nez je ten vyvojovy.

Na nekterych systemech je vychozi `python3` ve verzi 3.6 a jen ten ma
nainstalovane `yaml` a `requests`, zatimco novejsi interprety jsou bez
modulu. Agent proto musi bezet i pod 3.6.

Padalo to na `text=True` u subprocess, coz je 3.7+. Ma presny ekvivalent
`universal_newlines=True`, ktery existuje i v 3.6, takze to nic nestoji.
Cely agent krome toho zadnou jinou konstrukci z 3.7+ nepouzival.

Tyhle testy hlidaji, aby se to nevratilo.
"""
import glob
import io
import os
import re
import unittest

_KOREN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Minimalni verze, na ktere agent musi bezet.
MIN = (3, 6)

_SOUBORY = sorted(glob.glob(os.path.join(_KOREN, "checks", "*.py"))) + \
           [os.path.join(_KOREN, "sentinel_agent.py")]

# Konstrukce novejsi nez MIN a cim je nahradit.
ZAKAZANE = (
    (r"\btext\s*=\s*True\b", "text=True je 3.7+, pouzij universal_newlines=True"),
    (r"\bcapture_output\s*=", "capture_output je 3.7+, pouzij stdout=PIPE, stderr=PIPE"),
    (r"^\s*@dataclass|from dataclasses import", "dataclasses jsou 3.7+"),
    (r"\bimportlib\.metadata\b", "importlib.metadata je 3.8+"),
    (r"\bfunctools\.cached_property\b", "cached_property je 3.8+"),
    (r"\bmath\.prod\b", "math.prod je 3.8+"),
    (r"^\s*match\s+.*:\s*$", "match je 3.10+"),
    (r"\bstr\s*\|\s*None\b|\bint\s*\|\s*None\b", "sjednoceni typu pres | je 3.10+"),
    (r":\s*(?:list|dict|tuple|set)\[", "vestavene genericke typy jsou 3.9+"),
)


def _bez_komentaru_a_docstringu(src):
    """Odstrani radky, ktere jsou komentar, a bloky trojitych uvozovek.

    Bez toho by test hlasil i vlastni dokumentaci, ktera o tech
    konstrukcich mluvi — presne to se stalo pri zavedeni.
    """
    out = []
    v_bloku = None
    for radek in src.split("\n"):
        zbytek = radek
        if v_bloku:
            if v_bloku in zbytek:
                zbytek = zbytek.split(v_bloku, 1)[1]
                v_bloku = None
            else:
                continue
        for znacka in ('"""', "'''"):
            while znacka in zbytek:
                pred, _, po = zbytek.partition(znacka)
                if znacka in po:
                    zbytek = pred + " " + po.split(znacka, 1)[1]
                else:
                    v_bloku = znacka
                    zbytek = pred
                    break
            if v_bloku:
                break
        out.append(zbytek.split("#", 1)[0])
    return "\n".join(out)


class TestKompatibilita(unittest.TestCase):
    def test_soubory_existuji(self):
        """Pojistka, aby test neprosel naprazdno."""
        self.assertGreater(len(_SOUBORY), 5)
        for f in _SOUBORY:
            self.assertTrue(os.path.isfile(f), f)

    def test_zadna_konstrukce_novejsi_nez_minimum(self):
        nalezy = []
        for f in _SOUBORY:
            src = _bez_komentaru_a_docstringu(io.open(f, encoding="utf-8").read())
            for i, radek in enumerate(src.split("\n"), 1):
                for vzor, popis in ZAKAZANE:
                    if re.search(vzor, radek, re.M):
                        nalezy.append("%s:%d %s" % (os.path.basename(f), i, popis))
        self.assertEqual(nalezy, [], "konstrukce novejsi nez %d.%d:\n%s"
                         % (MIN[0], MIN[1], "\n".join(nalezy)))

    def test_universal_newlines_se_skutecne_pouziva(self):
        """Pojistka, ze se parametr jen nesmazal."""
        pocet = 0
        for f in _SOUBORY:
            pocet += io.open(f, encoding="utf-8").read().count("universal_newlines=True")
        self.assertGreater(pocet, 20, "ocekavam, ze se vystup subprocess dekoduje")

    def test_dokumentace_o_text_true_testu_nevadi(self):
        """Vlastni popis toho parametru se hlasit nesmi.

        Pri zavedeni tohoto testu to byla prvni falesna chyba.
        """
        vzorek = '''
def f():
    """`text=True` zamerne neni, protoze je to 3.7+."""
    # text=True by tady taky nemelo vadit
    return subprocess.run(["x"], universal_newlines=True)
'''
        cisty = _bez_komentaru_a_docstringu(vzorek)
        self.assertNotIn("text=True", cisty)
        self.assertIn("universal_newlines=True", cisty)


if __name__ == "__main__":
    unittest.main()
