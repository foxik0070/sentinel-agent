"""Uzivatel ze user space nesmi agenta zneuzit jako roota.

Hlidane cesty lezi v adresarich, do kterych zapisuje uzivatel
(/home/<uzivatel>/.ssh/authorized_keys, /var/spool/cron/<uzivatel>), ale
agent bezi jako root. Obycejne open() tedy znamena, ze uzivatel podstrcenim
symlinku prinuti agenta precist nebo PREPSAT libovolny soubor na stroji.

Overeno, ze to slo: pred opravou se symlink na soubor s pravy 0600 precetl
cely a jeho obsah by odesel na server.
"""
import errno
import os
import stat
import tempfile
import unittest

from checks import evidence, response, security


TAJNY_OBSAH = 'OBSAH, KTERY NEMA UNIKNOUT\nroot:$6$hash:19000:0:99999:7:::\n'


def _pripravit():
    d = tempfile.mkdtemp()
    tajne = os.path.join(d, 'jen-pro-roota')
    with open(tajne, 'w') as f:
        f.write(TAJNY_OBSAH)
    os.chmod(tajne, 0o600)
    podvrh = os.path.join(d, 'authorized_keys')
    os.symlink(tajne, podvrh)
    return d, tajne, podvrh


class TestCteniDukazu(unittest.TestCase):
    def test_symlink_se_necte(self):
        d, tajne, podvrh = _pripravit()
        v = evidence.collect(changed_paths=[podvrh], items=['files'])
        obsah = v['files'][podvrh]
        self.assertNotIn('NEMA UNIKNOUT', obsah,
                         'obsah cile symlinku unikl do dukazu')
        self.assertIn('symlink', obsah.lower())

    def test_fakt_o_symlinku_se_zapise(self):
        """Ze je cesta symlink, je sam o sobe nalez — nesmi se zatlouct."""
        d, tajne, podvrh = _pripravit()
        obsah = evidence.collect(changed_paths=[podvrh], items=['files'])['files'][podvrh]
        self.assertIn('PODEZRELE', obsah)
        self.assertIn(tajne, obsah, 'neni videt, kam symlink vede')

    def test_bezny_soubor_se_dal_cte(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, 'authorized_keys')
        with open(p, 'w') as f:
            f.write('ssh-ed25519 AAAAC3Nza uzivatel@stanice\n')
        obsah = evidence.collect(changed_paths=[p], items=['files'])['files'][p]
        self.assertIn('ssh-ed25519', obsah)

    def test_adresar_se_necte(self):
        d = tempfile.mkdtemp()
        obsah = evidence.collect(changed_paths=[d], items=['files'])['files'][d]
        self.assertIn('PODEZRELE', obsah)


class TestZapisZamku(unittest.TestCase):
    """Zapis je horsi nez cteni: agent jako root by psal do ciziho souboru."""

    def test_symlink_se_nezamyka(self):
        d, tajne, podvrh = _pripravit()
        zal, chyba = response._zamkni_soubor(podvrh, 'exit 1\n', 'X', None)
        self.assertIsNone(zal)
        self.assertIn('symlink', chyba.lower())
        self.assertEqual(open(tajne).read(), TAJNY_OBSAH,
                         'cil symlinku byl prepsan')

    def test_cizi_vlastnik_se_nezamyka(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, '.bashrc')
        with open(p, 'w') as f:
            f.write('export PATH=$PATH\n')
        vlastni_uid = os.stat(p).st_uid
        zal, chyba = response._zamkni_soubor(p, 'exit 1\n', 'X', vlastni_uid + 12345)
        self.assertIsNone(zal)
        self.assertIn('patri uid', chyba)
        self.assertNotIn('exit 1', open(p).read(), 'soubor byl i tak zmenen')

    def test_hardlink_se_nezamyka(self):
        d = tempfile.mkdtemp()
        cil = os.path.join(d, 'cizi-soubor')
        with open(cil, 'w') as f:
            f.write('puvodni\n')
        p = os.path.join(d, '.bashrc')
        os.link(cil, p)
        zal, chyba = response._zamkni_soubor(p, 'exit 1\n', 'X', os.stat(p).st_uid)
        self.assertIsNone(zal)
        self.assertIn('hardlink', chyba.lower())
        self.assertEqual(open(cil).read(), 'puvodni\n')

    def test_bezny_soubor_se_zamkne_a_zazaluje(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, '.bashrc')
        with open(p, 'w') as f:
            f.write('export PATH=$PATH\n')
        zal, chyba = response._zamkni_soubor(p, 'exit 1\n', 'X', os.stat(p).st_uid)
        self.assertIsNone(chyba)
        self.assertTrue(os.path.isfile(zal))
        self.assertIn('exit 1', open(p).read())
        self.assertIn('export PATH', open(p).read(), 'puvodni obsah se zahodil')
        self.assertEqual(open(zal).read(), 'export PATH=$PATH\n')
        self.assertEqual(oct(os.stat(zal).st_mode)[-3:], '600')

    def test_zaloha_se_neprepise(self):
        """O_EXCL: kdyby uzivatel zalohu predem podvrhl, nesmi se do ni psat."""
        d = tempfile.mkdtemp()
        p = os.path.join(d, '.bashrc')
        with open(p, 'w') as f:
            f.write('obsah\n')
        podvrzena = f'{p}.pred-zamknutim-X'
        with open(podvrzena, 'w') as f:
            f.write('PODVRH\n')
        zal, chyba = response._zamkni_soubor(p, 'exit 1\n', 'X', os.stat(p).st_uid)
        self.assertIsNone(zal)
        self.assertIsNotNone(chyba)
        self.assertEqual(open(podvrzena).read(), 'PODVRH\n')


class TestHashovaniBaseline(unittest.TestCase):
    def test_symlink_se_hashuje_sam_za_sebe(self):
        d, tajne, podvrh = _pripravit()

        class Fake(security.SecurityChecks):
            def __init__(self):
                pass

        h = Fake()._hash_file(podvrh)
        self.assertTrue(str(h).startswith('symlink:'),
                        'hashoval se cil symlinku, ne symlink sam')

    def test_zmena_na_symlink_je_detekovatelna(self):
        """Podstrceni symlinku musi zmenit hash, jinak by se zmena schovala."""
        d = tempfile.mkdtemp()
        p = os.path.join(d, 'authorized_keys')
        with open(p, 'w') as f:
            f.write('ssh-ed25519 AAAA uziv@x\n')

        class Fake(security.SecurityChecks):
            def __init__(self):
                pass

        f_ = Fake()
        pred = f_._hash_file(p)
        os.unlink(p)
        os.symlink('/etc/hostname', p)
        po = f_._hash_file(p)
        self.assertNotEqual(pred, po)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestOddeleniCestOdPrepinacu(unittest.TestCase):
    """Cesta se nesmi dat precist jako prepinac.

    Prikazy se spousti jako seznam argumentu, takze shell injection
    nehrozi. Cesta zacinajici pomlckou by se ale dala vzit za PREPINAC
    (napr. `-R`), a to je trida chyby, ktera se objevi az ve chvili, kdy
    nekdo pozdeji preda jmeno souboru z uzivatelskeho vstupu.
    """

    def test_lsattr_a_tail_oddeluji_cesty(self):
        with open(security.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertIn('["lsattr", "-d", "--", path]', src)
        self.assertIn('["tail", "-n", "50", "--", log]', src)

    def test_nikde_neni_shell(self):
        """shell=True by tu obranu obesel uplne."""
        import glob
        import os
        koren = os.path.dirname(os.path.dirname(os.path.abspath(security.__file__)))
        spatne = []
        for cesta in glob.glob(os.path.join(koren, "*.py")) + \
                glob.glob(os.path.join(koren, "checks", "*.py")):
            with open(cesta, encoding="utf-8") as f:
                if "shell=True" in f.read():
                    spatne.append(os.path.basename(cesta))
        self.assertEqual(spatne, [], "shell=True: %s" % spatne)


class TestViditelnostAgenta(unittest.TestCase):
    """Uzivatel nema o agentovi zjistit nic, co nemusi.

    Na login uzlu ma shell kazdy. Kod v `/opt/sentinel-agent` byl citelny
    pro vsechny a unit taky, takze uzivatel videl, co se hlida a jak.
    Sluzby bezi jako root, takze utazeni prav nic nerozbije.

    Uplne skryt to nejde: proces zustava v `ps` a stav unitu si systemd
    necha zjistit komukoli. Na to je potreba `hidepid=2` na /proc, coz je
    zasah do celeho systemu, ne vec balicku — a tenhle test to netvrdi.
    """

    def _build_sh(self):
        import os
        koren = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(security.__file__))))
        with open(os.path.join(koren, "packaging", "build.sh"), encoding="utf-8") as f:
            return f.read()

    def test_balicek_utahuje_prava(self):
        src = self._build_sh()
        self.assertIn('chmod 640 "$root/usr/lib/systemd/system/$name.service"', src)
        self.assertIn('chmod 750 "$root$dir"', src)

    def test_agent_issues_neni_pro_vsechny(self):
        import os
        koren = os.path.dirname(os.path.dirname(os.path.abspath(security.__file__)))
        with open(os.path.join(koren, "sentinel_agent_init.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("os.chmod(binary_path, 0o750)", src)
        self.assertNotIn("os.chmod(binary_path, 0o755)", src)
