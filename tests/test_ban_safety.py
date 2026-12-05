"""Automaticky ban nesmi trefit vlastni ani vnitrni adresu.

Krok `ban_source_ips` bere adresy z `who` pro kompromitovany ucet a drive
banoval COKOLI. Kdyby playbook spustil ucet spravce prihlaseneho z LAN,
agent by zabanoval jeho adresu — a kde se ban propaguje na sitove prvky
(exafs/RTBH), neodstrihne to jen SSH na jednom stroji.
"""
import unittest
from unittest import mock

from checks import response


class TestChraneneAdresy(unittest.TestCase):

    def setUp(self):
        p = mock.patch.object(response, "vlastni_adresy", return_value={"10.0.0.5"})
        p.start()
        self.addCleanup(p.stop)

    def test_loopback_a_link_local(self):
        for a in ("127.0.0.1", "::1", "169.254.1.1", "fe80::1"):
            self.assertTrue(response.je_chranena(a), a)

    def test_vlastni_adresa_stroje(self):
        self.assertIn("tohoto stroje", response.je_chranena("10.0.0.5"))

    def test_chranena_sit_z_konfigurace(self):
        cfg = {"protected_networks": ["192.168.2.0/24", "10.10.10.0/24"]}
        self.assertIn("192.168.2.0/24", response.je_chranena("192.168.2.40", cfg))
        self.assertIn("10.10.10.0/24", response.je_chranena("10.10.10.7", cfg))

    def test_cizi_adresa_projde(self):
        cfg = {"protected_networks": ["192.168.2.0/24"]}
        self.assertEqual(response.je_chranena("203.0.113.9", cfg), "")

    def test_rozsah_ani_jmeno_neprojdou(self):
        """Hromadny ban je neodvolatelne odstrizeni cizich siti."""
        for a in ("203.0.113.0/24", "utocnik.example", "...", "", None, "1.2.3"):
            self.assertTrue(response.je_chranena(a), repr(a))

    def test_spatna_polozka_v_konfiguraci_nespadne(self):
        cfg = {"protected_networks": ["nesmysl", "192.168.2.0/24"]}
        self.assertTrue(response.je_chranena("192.168.2.1", cfg))


class TestPrikazBanu(unittest.TestCase):

    def test_bez_obalky_primo(self):
        with mock.patch("os.path.exists", return_value=False):
            self.assertEqual(response.prikaz_banu("sshd", "203.0.113.9"),
                             ["fail2ban-client", "set", "sshd", "banip", "203.0.113.9"])

    def test_s_obalkou_pres_ni(self):
        with mock.patch("os.path.exists", return_value=True):
            self.assertEqual(response.prikaz_banu("sshd", "203.0.113.9"),
                             [response.OBALKA_F2B, "ban", "sshd", "203.0.113.9"])

    def test_kontrakt_preskoceni(self):
        self.assertEqual(response.OBALKA_PRESKOCENO, 3)
