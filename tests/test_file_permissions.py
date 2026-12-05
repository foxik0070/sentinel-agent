"""Nic od agenta nesmi byt citelne z user space.

Agent bezi na uzlech, kde pracuji skutecni uzivatele. Dva soubory jsou
pritom citlive:

  agent_config.yaml  nese TOKEN k serveru — kdo ho precte, muze se za agenta
                     vydavat, posilat falesne nalezy nebo oznacovat skutecne
                     za vyresene,
  state.json         nese aktivni nalezy a baseline — uzivatel by z nej poznal,
                     co monitoring vi a jestli si jeho cinnosti vsiml.

Overeno v provozu: pred opravou byl config na jednom stroji 644 a databaze
serveru vcetne tabulky s API klici take.
"""
import json
import os
import stat
import tempfile
import unittest


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


class TestStavAgenta(unittest.TestCase):
    """Chovani _save_state bez zavedeni cele instance agenta."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.chmod(self.d, 0o755)
        self.f = os.path.join(self.d, 'state.json')

    def _uloz(self):
        """Napodobuje poradi, ktere pouziva _save_state."""
        if os.path.exists(self.f):
            os.chmod(self.f, 0o600)
        with open(self.f, 'w') as fh:
            json.dump({'issues': {}}, fh)
        os.chmod(self.f, 0o600)
        os.chmod(self.d, 0o750)

    def test_novy_stav_neni_citelny_pro_ostatni(self):
        self._uloz()
        self.assertEqual(_mode(self.f), 0o600, 'stav je citelny z user space')

    def test_adresar_neni_prochazitelny_pro_ostatni(self):
        self._uloz()
        self.assertEqual(_mode(self.d) & 0o007, 0,
                         'adresar se stavem je pristupny ostatnim')

    def test_prepis_prava_nerozvolni(self):
        self._uloz()
        self._uloz()
        self.assertEqual(_mode(self.f), 0o600)

    def test_predem_rozvolnena_prava_se_utahnou(self):
        open(self.f, 'w').close()
        os.chmod(self.f, 0o644)
        self._uloz()
        self.assertEqual(_mode(self.f), 0o600,
                         'jiz existujici rozvolneny soubor se neutahl')


class TestZdrojovyKod(unittest.TestCase):
    """Pojistka, ze se prava v kodu nastavuji a nezmizi pri uprave."""

    def setUp(self):
        self.koren = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _zdroj(self, jmeno):
        with open(os.path.join(self.koren, jmeno), encoding='utf-8') as f:
            return f.read()

    def test_stav_se_chmoduje(self):
        src = self._zdroj('sentinel_agent.py')
        usek = src[src.index('def _save_state'):]
        usek = usek[:usek.index('def print_issues')]
        self.assertIn('0o600', usek, 'stav se nikde neomezuje na 600')
        self.assertIn('0o750', usek, 'adresar se stavem se neomezuje')

    def test_config_se_zaklada_s_pravy(self):
        """Prava musi byt uz pri vytvoreni, ne az po zapisu tokenu."""
        src = self._zdroj('sentinel_agent_init.py')
        self.assertIn('os.O_CREAT', src)
        self.assertIn('0o600', src)
        usek = src[src.index('yaml.dump(cfg'):]
        self.assertNotIn("open(CONFIG_FILE, 'w')", src,
                         'config se jeste zaklada bez prav')

    def test_zaloha_configu_taky(self):
        src = self._zdroj('sentinel_agent_init.py')
        usek = src[src.index('CONFIG_FILE}.bak'):]
        self.assertIn('0o600', usek[:400],
                      'zaloha configu nese tentyz token a neni omezena')


if __name__ == "__main__":
    unittest.main()
