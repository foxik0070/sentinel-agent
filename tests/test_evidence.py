"""Sber dukazu: jen cteni, vzdy redigovane, nikdy nesmi shodit nalez."""
import os
import tempfile
import unittest
from unittest import mock

from checks import evidence


class TestUrceniUzivatele(unittest.TestCase):
    def test_z_domovske_cesty(self):
        self.assertEqual(
            evidence.username_from_path('/home/pokusny/.ssh/authorized_keys'),
            'pokusny')

    def test_z_cesty_cronu(self):
        self.assertEqual(evidence.username_from_path('/var/spool/cron/pokusny'), 'pokusny')
        self.assertEqual(
            evidence.username_from_path('/var/spool/cron/crontabs/pokusny'), 'pokusny')

    def test_root(self):
        self.assertEqual(evidence.username_from_path('/root/.ssh/authorized_keys'), 'root')

    def test_neznama_cesta(self):
        self.assertIsNone(evidence.username_from_path('/etc/passwd'))
        self.assertIsNone(evidence.username_from_path(''))
        self.assertIsNone(evidence.username_from_path(None))


class TestCteniSouboru(unittest.TestCase):
    def test_obsah_prochazi_redakci(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write('ssh-ed25519 AAAAC3Nza pokusny@stanice\nTOKEN=abcdef123456789\n')
            cesta = f.name
        try:
            d = evidence.collect(changed_paths=[cesta], items=['files'])
            obsah = d['files'][cesta]
            self.assertNotIn('abcdef123456789', obsah, 'tajemstvi proslo do dukazu')
            self.assertIn('ssh-ed25519', obsah, 'verejny klic ma zustat')
        finally:
            os.unlink(cesta)

    def test_chybejici_soubor_nespadne(self):
        d = evidence.collect(changed_paths=['/nikde/takovy/soubor'], items=['files'])
        self.assertIn('neexistuje', d['files']['/nikde/takovy/soubor'])

    def test_limit_delky(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write('\n'.join(f'radek {i}' for i in range(500)))
            cesta = f.name
        try:
            d = evidence.collect(changed_paths=[cesta], items=['files'])
            self.assertLessEqual(len(d['files'][cesta].splitlines()),
                                 evidence.MAX_LINES)
        finally:
            os.unlink(cesta)


class TestOdolnost(unittest.TestCase):
    """Sber dukazu nesmi shodit hlaseni nalezu — to je horsi nez chybejici dukaz."""

    def test_chybejici_prikaz_nespadne(self):
        with mock.patch('subprocess.run', side_effect=FileNotFoundError):
            d = evidence.collect(username='pokusny',
                                 items=['processes', 'connections', 'logins'])
        for k in ('processes', 'connections', 'logins'):
            self.assertIn('neni k dispozici', d[k])

    def test_timeout_nespadne(self):
        import subprocess
        with mock.patch('subprocess.run',
                        side_effect=subprocess.TimeoutExpired('ps', 10)):
            d = evidence.collect(username='pokusny', items=['processes'])
        self.assertIn('nedokoncen', d['processes'])

    def test_neocekavana_vyjimka_nespadne(self):
        with mock.patch('subprocess.run', side_effect=RuntimeError('neco')):
            d = evidence.collect(username='pokusny', items=['processes'])
        self.assertIn('selhal', d['processes'])

    def test_prazdny_vstup(self):
        d = evidence.collect()
        self.assertEqual(d['collected_for'], '<neurcen>')
        self.assertNotIn('files', d)


class TestVyberPolozek(unittest.TestCase):
    def test_sbira_jen_zvolene(self):
        with mock.patch('subprocess.run', side_effect=FileNotFoundError):
            d = evidence.collect(username='pokusny', items=['connections'])
        self.assertIn('connections', d)
        for k in ('processes', 'logins', 'crontab'):
            self.assertNotIn(k, d)

    def test_crontab_jen_se_znamym_uzivatelem(self):
        with mock.patch('subprocess.run', side_effect=FileNotFoundError):
            d = evidence.collect(items=['crontab'])
        self.assertNotIn('crontab', d, 'bez uzivatele nema crontab smysl')


class TestJenCteni(unittest.TestCase):
    """Pojistka, ze modul skutecne jen cte.

    Prvni verze tohoto testu hledala zakazana slova v celem souboru a
    chytala se na slovo "kill" ve vlastnim docstringu. Kontroluje se proto
    strom kodu, ne text: u kazdeho subprocess.run se overi, ze spousteny
    program je na seznamu ctecích, a ze se nikde neotevira soubor pro zapis.
    """

    CTECI = {'ps', 'ss', 'last', 'crontab', 'who', 'id', 'stat'}

    def setUp(self):
        import ast
        cesta = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), 'checks', 'evidence.py')
        self.strom = ast.parse(open(cesta, encoding='utf-8').read())
        self.ast = ast

    def _volani(self):
        for n in self.ast.walk(self.strom):
            if isinstance(n, self.ast.Call):
                yield n

    def test_spousti_jen_ctecí_programy(self):
        """Argv se predava wrapperu _prikaz jako literalni seznam, takze
        program lze overit staticky prave tam."""
        nalezeno = 0
        for n in self._volani():
            if getattr(n.func, 'id', '') != '_prikaz':
                continue
            nalezeno += 1
            argv = n.args[0]
            self.assertIsInstance(argv, (self.ast.List, self.ast.BinOp),
                                  'argv musi byt literalni seznam')
            lst = argv.left if isinstance(argv, self.ast.BinOp) else argv
            prvni = lst.elts[0]
            self.assertIsInstance(prvni, self.ast.Constant)
            self.assertIn(prvni.value, self.CTECI,
                          f"spousti se neocekavany program: {prvni.value}")
        self.assertGreaterEqual(nalezeno, 3, 'test nenasel volani _prikaz')

    def test_jedine_misto_spousti_procesy(self):
        """Vic nez jeden subprocess.run by znamenalo cestu, kterou predchozi
        test nezkontroluje."""
        beh = [n for n in self._volani()
               if getattr(n.func, 'attr', '') == 'run']
        self.assertEqual(len(beh), 1,
                         'procesy smi spoustet jen wrapper _prikaz')

    def test_nikde_se_nezapisuje(self):
        for n in self._volani():
            jmeno = getattr(n.func, 'id', getattr(n.func, 'attr', ''))
            if jmeno != 'open':
                continue
            rezimy = [a.value for a in n.args[1:]
                      if isinstance(a, self.ast.Constant) and isinstance(a.value, str)]
            rezimy += [k.value.value for k in n.keywords
                       if k.arg == 'mode' and isinstance(k.value, self.ast.Constant)]
            for r in rezimy:
                self.assertNotIn('w', r, 'soubor se otevira pro zapis')
                self.assertNotIn('a', r, 'soubor se otevira pro pripojeni')

    def test_zadne_shell_volani(self):
        """shell=True by umoznilo cokoli, vcetne presmerovani do souboru."""
        for n in self._volani():
            for k in n.keywords:
                if k.arg == 'shell':
                    self.assertFalse(getattr(k.value, 'value', False),
                                     'shell=True nema v cteci modulu co delat')


if __name__ == "__main__":
    unittest.main()
