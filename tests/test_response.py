"""Automaticka reakce: pojistky a branka na provedeni.

Nejdulezitejsi tvrzeni celeho souboru je, ze bez mode == 'execute' se
NEPROVEDE nic. Vse ostatni jsou pojistky, ktere maji zabranit tomu, aby
falesny nalez zamkl nevinneho uzivatele nebo sluzebni ucet.
"""
import os
import tempfile
import time
import unittest
from unittest import mock

from checks import response as r

CFG = {
    'mode': 'dry_run',
    'limits': {'max_per_host_per_hour': 3, 'max_total_per_hour': 10},
    'never_lock': {
        'uid_below': 1000,
        'users': ['root', 'sentinel'],
        'hosts': ['mgmt*'],
    },
    'playbooks': {
        'compromised_account': {
            'triggers': ['persistence:authorized_keys', 'persistence:cron'],
            'steps': ['ban_source_ips', 'lock_shell', 'kill_user_processes'],
            'message': 'Ucet uzamcen.\nKontaktujte spravce.',
        }
    },
}


class TestRezim(unittest.TestCase):
    def test_vychozi_je_dry_run(self):
        self.assertEqual(r.mode_of({}), 'dry_run')
        self.assertEqual(r.mode_of(None), 'dry_run')

    def test_neznamy_rezim_spadne_na_dry_run(self):
        self.assertEqual(r.mode_of({'mode': 'nesmysl'}), 'dry_run')
        self.assertEqual(r.mode_of({'mode': 'EXECUTE'}), 'execute')


class TestChraneneCile(unittest.TestCase):
    def test_chraneny_ucet(self):
        self.assertIn('chranenych', r.is_protected('root', 'uzel1', CFG))
        self.assertIn('chranenych', r.is_protected('sentinel', 'uzel1', CFG))

    def test_chraneny_stroj_prebije_vse(self):
        d = r.is_protected('kdokoli', 'mgmt1.priklad', CFG)
        self.assertIn('chranenemu vzoru', d)

    def test_nizke_uid(self):
        with mock.patch.object(r, '_uid_of', return_value=0):
            self.assertIn('uid 0', r.is_protected('nekdo', 'uzel1', CFG))

    def test_bezny_ucet_neni_chraneny(self):
        with mock.patch.object(r, '_uid_of', return_value=5001):
            self.assertIsNone(r.is_protected('pokusny', 'uzel1', CFG))

    def test_neznamy_ucet_v_pwd_je_chraneny(self):
        """Kdyz uid nejde overit, nezamyka se — nevime, co to je za ucet."""
        with mock.patch.object(r, '_uid_of', return_value=None):
            self.assertIn('pwd', r.is_protected('neznamy', 'uzel1', CFG))

    def test_bez_uzivatele(self):
        self.assertIn('nelze urcit', r.is_protected('', 'uzel1', CFG))


class TestStropZasahu(unittest.TestCase):
    def test_pod_stropem_projde(self):
        ok, d = r.rate_ok([(time.time(), 'uzel1')], 'uzel1', CFG)
        self.assertTrue(ok)
        self.assertIsNone(d)

    def test_strop_na_stroj(self):
        now = time.time()
        h = [(now, 'uzel1')] * 3
        ok, d = r.rate_ok(h, 'uzel1', CFG, now=now)
        self.assertFalse(ok)
        self.assertIn('strop na stroj', d)

    def test_strop_na_jiny_stroj_neplati(self):
        now = time.time()
        ok, _ = r.rate_ok([(now, 'uzel1')] * 3, 'uzel2', CFG, now=now)
        self.assertTrue(ok)

    def test_stare_zasahy_se_nepocitaji(self):
        now = time.time()
        stare = [(now - 7200, 'uzel1')] * 5
        ok, _ = r.rate_ok(stare, 'uzel1', CFG, now=now)
        self.assertTrue(ok, 'zasahy starsi hodiny nesmi blokovat')

    def test_celkovy_strop(self):
        now = time.time()
        h = [(now, f'uzel{i}') for i in range(10)]
        ok, d = r.rate_ok(h, 'uzel99', CFG, now=now)
        self.assertFalse(ok)
        self.assertIn('celkovy strop', d)


class TestExecuteVyzadujeSeznam(unittest.TestCase):
    def test_prazdny_seznam_blokuje_execute(self):
        cfg = dict(CFG, never_lock={'users': []})
        self.assertIn('prazdny', r.execute_allowed(cfg))

    def test_vyplneny_seznam_povoli(self):
        self.assertIsNone(r.execute_allowed(CFG))


class TestPlan(unittest.TestCase):
    def test_neznamy_spoustec_nic_nedela(self):
        p = r.build_plan('neco:jine', [], 'pokusny', 'uzel1', CFG)
        self.assertEqual(p['steps'], [])
        self.assertTrue(p['skipped'])

    def test_chraneny_ucet_nic_nedela(self):
        p = r.build_plan('persistence:authorized_keys', [], 'root', 'uzel1', CFG)
        self.assertEqual(p['steps'], [])

    def test_plan_bez_aktivni_ip_pokracuje(self):
        """Kdyz utocnik neni prihlasen, ban se preskoci, zbytek ne."""
        with mock.patch.object(r, '_uid_of', return_value=5001), \
             mock.patch.object(r, 'source_ips', return_value=[]):
            p = r.build_plan('persistence:authorized_keys',
                             ['/home/pokusny/.ssh/authorized_keys'],
                             'pokusny', 'uzel1', CFG)
        kroky = [s['step'] for s in p['steps']]
        self.assertNotIn('ban_source_ips', kroky)
        self.assertIn('lock_shell', kroky)
        self.assertIn('kill_user_processes', kroky)
        self.assertTrue(any('aktivni sezeni' in s for s in p['skipped']))

    def test_plan_s_ip(self):
        with mock.patch.object(r, '_uid_of', return_value=5001), \
             mock.patch.object(r, 'source_ips', return_value=['203.0.113.9']):
            p = r.build_plan('persistence:cron', [], 'pokusny', 'uzel1', CFG)
        ban = [s for s in p['steps'] if s['step'] == 'ban_source_ips'][0]
        self.assertEqual(ban['ips'], ['203.0.113.9'])


class TestBrankaNaProvedeni(unittest.TestCase):
    """Jadro celeho souboru."""

    def _plan(self):
        with mock.patch.object(r, '_uid_of', return_value=5001), \
             mock.patch.object(r, 'source_ips', return_value=['203.0.113.9']):
            return r.build_plan('persistence:authorized_keys', [],
                                'pokusny', 'uzel1', CFG)

    def test_dry_run_nic_nespousti(self):
        with mock.patch.object(r, '_run') as beh:
            v = r.apply_plan(self._plan(), CFG)
        beh.assert_not_called()
        self.assertFalse(v['executed'])
        self.assertIn('dry_run', v['refused'])
        self.assertTrue(v['would'], 'dry_run ma rict, co by se stalo')

    def test_log_only_nic_nespousti(self):
        cfg = dict(CFG, mode='log_only')
        with mock.patch.object(r, '_run') as beh:
            v = r.apply_plan(self._plan(), cfg)
        beh.assert_not_called()
        self.assertFalse(v['executed'])

    def test_execute_bez_seznamu_nic_nespousti(self):
        cfg = dict(CFG, mode='execute', never_lock={'users': []})
        with mock.patch.object(r, '_run') as beh:
            v = r.apply_plan(self._plan(), cfg)
        beh.assert_not_called()
        self.assertFalse(v['executed'])
        self.assertIn('prazdny', v['refused'])

    def test_prazdny_plan_nic_nespousti(self):
        cfg = dict(CFG, mode='execute')
        with mock.patch.object(r, '_run') as beh:
            v = r.apply_plan({'steps': [], 'skipped': ['chraneny ucet']}, cfg)
        beh.assert_not_called()
        self.assertIn('prazdny', v['refused'])


class TestZamekAUndo(unittest.TestCase):
    def test_blok_ukoncuje_shell(self):
        b = r.lock_block('Ucet uzamcen.', 'AGENT|uzel1|test')
        self.assertIn('exit 1', b)
        self.assertIn(r.ZNACKA, b)
        self.assertIn('AGENT|uzel1|test', b, 'odkaz na nalez chybi')

    def test_blok_odola_injektazi(self):
        """Zprava z konfigurace jde do shellu, takze musi byt zakodovana.

        Netestuje se podobou textu — prvni verze tohoto testu si vlastnim
        "normalizovanim" rozebrala spravnou escape sekvenci a vyhlasila
        bezpecny blok za nebezpecny. Blok se proto SPUSTI a overi se, ze
        podstrceny prikaz nic nevykonal.
        """
        import subprocess as sp
        d = tempfile.mkdtemp()
        dukaz = os.path.join(d, 'proslo')
        zprava = f"text'; touch {dukaz}; echo 'dalsi"
        skript = os.path.join(d, 'blok.sh')
        with open(skript, 'w') as f:
            f.write(r.lock_block(zprava, ''))
        sp.run(['bash', skript], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
        self.assertFalse(os.path.exists(dukaz),
                         'podstrceny prikaz ze zpravy se vykonal')

    def test_blok_je_platny_shell(self):
        import subprocess as sp
        d = tempfile.mkdtemp()
        skript = os.path.join(d, 'blok.sh')
        with open(skript, 'w') as f:
            f.write(r.lock_block("necoho'; rm -rf /; echo '", 'X'))
        p = sp.run(['bash', '-n', skript], stdout=sp.PIPE, stderr=sp.STDOUT,
                   text=True, timeout=20)
        self.assertEqual(p.returncode, 0, f'blok neni platny shell: {p.stdout}')

    def test_undo_vraci_zalohy(self):
        s = r.undo_script('pokusny', {'/home/pokusny/.bashrc':
                                      '/home/pokusny/.bashrc.pred-zamknutim-X'})
        self.assertIn('cp -a', s)
        self.assertIn('.pred-zamknutim-X', s)
        self.assertIn('set -euo pipefail', s)

    def test_undo_pripomina_odblokovani_ip(self):
        s = r.undo_script('pokusny', {})
        self.assertIn('unban', s, 'undo musi rict, ze IP se odblokuje zvlast')

    def test_execute_zamkne_a_vyrobi_undo(self):
        d = tempfile.mkdtemp()
        rc = os.path.join(d, '.bashrc')
        with open(rc, 'w') as f:
            f.write('export PATH=$PATH\n')
        plan = {'user': 'pokusny', 'steps': [
            {'step': 'lock_shell', 'files': [rc], 'message': 'Uzamceno.'}]}
        cfg = dict(CFG, mode='execute')
        v = r.apply_plan(plan, cfg, odkaz='X1', undo_dir=d)
        self.assertTrue(v['executed'])
        obsah = open(rc).read()
        self.assertIn('exit 1', obsah)
        self.assertIn('export PATH', obsah, 'puvodni obsah se nesmi zahodit')
        self.assertTrue(os.path.isfile(v['undo']))
        self.assertEqual(oct(os.stat(v['undo']).st_mode)[-3:], '700')
        # undo skutecne vrati puvodni stav
        import subprocess as sp
        sp.run(['bash', v['undo']], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
        self.assertNotIn('exit 1', open(rc).read())


if __name__ == "__main__":
    unittest.main()
