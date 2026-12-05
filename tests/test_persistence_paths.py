"""Kde se hlida pretrvani utocnika.

Crontaby roota i uzivatelu se hlidaly uz driv. Tohle hlida, ze se
nezapomnelo na mista VEDLE nich: periodicke adresare, do kterych staci
polozit spustitelny soubor (zadna cron syntaxe), seznamy toho, kdo smi
planovat, jednorazove ulohy `at` a systemd timery — dnesni ekvivalent
cronu, ktery monitor PADAJICICH unitu nezachyti, protoze novy timer
nepada, ale bezi.
"""
import os
import unittest
from unittest import mock

from checks.security import SecurityChecks


class TestCestyPretrvani(unittest.TestCase):

    def setUp(self):
        self.agent = type("A", (SecurityChecks,), {})()

    def _cesty(self, existujici):
        """Spocita seznam, jako by na stroji existovaly dane cesty."""
        def _exists(p):
            return p in existujici

        def _listdir(d):
            deti = [os.path.basename(x) for x in existujici
                    if os.path.dirname(x) == d]
            if not deti:
                raise OSError("neni")
            return deti

        with mock.patch("os.path.exists", side_effect=_exists), \
             mock.patch("os.path.isfile", side_effect=_exists), \
             mock.patch("os.listdir", side_effect=_listdir):
            return SecurityChecks._collect_persistence_files(self.agent)

    def test_uzivatelsky_crontab_rhel(self):
        v = self._cesty({"/var/spool/cron/jdoe"})
        self.assertIn("/var/spool/cron/jdoe", v)

    def test_uzivatelsky_crontab_debian(self):
        v = self._cesty({"/var/spool/cron/crontabs/jdoe"})
        self.assertIn("/var/spool/cron/crontabs/jdoe", v)

    def test_root_crontab(self):
        v = self._cesty({"/etc/crontab"})
        self.assertIn("/etc/crontab", v)

    def test_periodicke_adresare(self):
        """Staci polozit spustitelny soubor, zadna cron syntaxe."""
        for d in ("hourly", "daily", "weekly", "monthly"):
            cesta = "/etc/cron.%s/zlomysl" % d
            self.assertIn(cesta, self._cesty({cesta}), d)

    def test_kdo_smi_planovat(self):
        for f in ("/etc/cron.allow", "/etc/cron.deny",
                  "/etc/at.allow", "/etc/at.deny"):
            self.assertIn(f, self._cesty({f}), f)

    def test_jednorazove_ulohy_at(self):
        v = self._cesty({"/var/spool/at/a0000101234567"})
        self.assertIn("/var/spool/at/a0000101234567", v)

    def test_systemd_timer(self):
        v = self._cesty({"/etc/systemd/system/zlomysl.timer"})
        self.assertIn("/etc/systemd/system/zlomysl.timer", v)

    def test_z_systemd_se_bere_jen_timer(self):
        """V /etc/systemd/system jsou stovky souboru — jinak by se hasovalo vse."""
        v = self._cesty({"/etc/systemd/system/zlomysl.timer",
                         "/etc/systemd/system/neco.service",
                         "/etc/systemd/system/jine.socket"})
        self.assertIn("/etc/systemd/system/zlomysl.timer", v)
        self.assertNotIn("/etc/systemd/system/neco.service", v)
        self.assertNotIn("/etc/systemd/system/jine.socket", v)

    def test_authorized_keys_roota_i_uzivatele(self):
        v = self._cesty({"/root/.ssh/authorized_keys",
                         "/home/jdoe/.ssh/authorized_keys",
                         "/home/jdoe"})
        self.assertIn("/root/.ssh/authorized_keys", v)
        self.assertIn("/home/jdoe/.ssh/authorized_keys", v)

    def test_nedostupny_adresar_nespadne(self):
        """Na strojich bez `at` nebo bez /home se nesmi nic stat."""
        self.assertEqual(self._cesty(set()), [])


if __name__ == "__main__":
    unittest.main()
