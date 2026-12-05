"""Parovani adresy se jmenem u hlaseni root sezeni.

Samotna adresa nerika, odkud se nekdo prihlasil. Hlida se hlavne to, co by
rozbilo delta filtr: pri neodpovedi resolveru se text hlaseni nesmi menit
tam a zpet, jinak se hlasi porad znovu.
"""
import unittest
from unittest import mock

from checks.security import SecurityChecks

class TestJmenoKAdrese(unittest.TestCase):
    """Root sezeni hlasi i jmeno stroje, odkud se nekdo prihlasil.

    Hlida se hlavne to, co by rozbilo delta filtr: pri neodpovedi
    resolveru se text hlaseni nesmi menit tam a zpet.
    """

    def setUp(self):
        self.agent = type("A", (SecurityChecks,), {})()

    def test_jmeno_se_doplni(self):
        with mock.patch.object(SecurityChecks, "_reverzni_jmeno",
                               staticmethod(lambda a: "uzel.example.com")), \
             mock.patch.object(SecurityChecks, "_dopredne_adresy",
                               staticmethod(lambda j: ["203.0.113.5"])):
            self.assertEqual(self.agent._popis_adresy("203.0.113.5"),
                             "203.0.113.5 (uzel.example.com)")

    def test_nesouhlasici_ptr_se_oznaci(self):
        """Kdo ovlada reverzni zonu sve adresy, napise si do ni cokoli."""
        with mock.patch.object(SecurityChecks, "_reverzni_jmeno",
                               staticmethod(lambda a: "duveryhodny.vnitrni")), \
             mock.patch.object(SecurityChecks, "_dopredne_adresy",
                               staticmethod(lambda j: ["10.0.0.1"])):
            v = self.agent._popis_adresy("203.0.113.9")
        self.assertIn("PTR nesouhlasi", v)

    def test_bez_ptr(self):
        with mock.patch.object(SecurityChecks, "_reverzni_jmeno",
                               staticmethod(lambda a: "")):
            self.assertEqual(self.agent._popis_adresy("203.0.113.1"),
                             "203.0.113.1 (bez PTR)")

    def test_neuspech_se_nekesuje(self):
        """Jinak by se jmeno uz nikdy nedoplnilo."""
        volani = []

        def _rev(a):
            volani.append(a)
            return "" if len(volani) == 1 else "pozdeji.example.com"

        with mock.patch.object(SecurityChecks, "_reverzni_jmeno", staticmethod(_rev)), \
             mock.patch.object(SecurityChecks, "_dopredne_adresy",
                               staticmethod(lambda j: ["203.0.113.7"])):
            self.agent._popis_adresy("203.0.113.7")
            v = self.agent._popis_adresy("203.0.113.7")
        self.assertIn("pozdeji.example.com", v)
        self.assertEqual(len(volani), 2)

    def test_uspech_se_kesuje(self):
        """Resolver se nesmi ptat u kazdeho behu znovu."""
        volani = []

        def _rev(a):
            volani.append(a)
            return "stabilni.example.com"

        with mock.patch.object(SecurityChecks, "_reverzni_jmeno", staticmethod(_rev)), \
             mock.patch.object(SecurityChecks, "_dopredne_adresy",
                               staticmethod(lambda j: ["203.0.113.8"])):
            a = self.agent._popis_adresy("203.0.113.8")
            b = self.agent._popis_adresy("203.0.113.8")
        self.assertEqual(a, b)
        self.assertEqual(len(volani), 1)

    def test_prazdna_adresa(self):
        self.assertEqual(self.agent._popis_adresy(""), "")
