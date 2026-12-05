"""Baterie realistickych tvaru tajemstvi.

Redakce je od te doby, co se plne dukazy posilaji na server, JEDINA bariera
mezi tajemstvim a databazi Sentinelu. Test proto nezkousi, ze funkce nespadne,
ale ze z konkretnich tvaru nezbyde ctitelna hodnota.
"""
import unittest

from checks.redact import redact, redact_lines

# (popis, vstup, co NESMI zustat ve vystupu)
TAJEMSTVI = [
    ("prepinac s rovnitkem", "cli --api-key=abcd1234efgh5678", "abcd1234efgh5678"),
    ("prepinac s mezerou", "cli --token XYZ987654321", "XYZ987654321"),
    ("heslo prepinacem", "tool --password Sup3rTajne!", "Sup3rTajne!"),
    ("mysql kratky prepinac", "mysql -u root -pMojeHeslo123 db", "MojeHeslo123"),
    ("promenna prostredi", "PGPASSWORD=tajneheslo psql", "tajneheslo"),
    ("velke pismo", "API_KEY=zyxwvu987654", "zyxwvu987654"),
    ("json", '{"client_secret": "cs_live_abcdef123456"}', "cs_live_abcdef123456"),
    ("yaml", "password: HesloZConfigu42", "HesloZConfigu42"),
    ("openai klic", "export OPENAI_KEY=sk-abcdefghijklmnop", "sk-abcdefghijklmnop"),
    ("github token", "git clone https://ghp_ABCDEFGHIJKLMNOPQRST@x/y", "ghp_ABCDEFGHIJKLMNOPQRST"),
    ("gitlab token", "glpat-xxxxxxxxxxxxxxxxxxxx", "glpat-xxxxxxxxxxxxxxxxxxxx"),
    ("slack token", "xoxb-123456789012-abcdefghij", "xoxb-123456789012-abcdefghij"),
    ("google klic", "AIza-SyABCDEFGHIJKLMNOPQRSTUV", "AIza-SyABCDEFGHIJKLMNOPQRSTUV"),
    ("aws id", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("aws secret", "aws_secret_access_key=wJalrXUtnFEMIK7MDENGbPxRfiCY", "wJalrXUtnFEMIK7MDENGbPxRfiCY"),
    ("jwt", "Cookie: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K", "dBjftJeZ4CVPmB92K"),
    ("udaje v url", "curl https://admin:TajneHeslo@example.invalid/api", "TajneHeslo"),
    ("postgres url", "psql postgres://user:pwd12345@localhost/db", "pwd12345"),
    ("hlavicka bearer", "Authorization: Bearer abcdefghijklmnopqrst", "abcdefghijklmnopqrst"),
    ("hlavicka basic", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("privatni klic", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXktdjEA"),
    ("rsa klic", "-----BEGIN RSA PRIVATE KEY-----\nMIIEogIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEogIBAAKCAQEA"),
]


class TestRedakceTajemstvi(unittest.TestCase):
    def test_zadne_tajemstvi_neprojde(self):
        selhani = []
        for popis, vstup, tajne in TAJEMSTVI:
            vystup = redact(vstup)
            if tajne in vystup:
                selhani.append(f"{popis}: {tajne!r} zustalo v {vystup!r}")
        self.assertEqual(selhani, [], "tajemstvi proslo redakci:\n" + "\n".join(selhani))

    def test_maska_je_videt(self):
        """Clovek musi poznat, ze se tam neco zamaskovalo."""
        for popis, vstup, _ in TAJEMSTVI:
            with self.subTest(popis):
                self.assertIn("<redacted>", redact(vstup))


class TestCoSeRedigovatNesmi(unittest.TestCase):
    """Prilisna redakce by dukazy znehodnotila."""

    def test_bezny_prikaz_zustava(self):
        for cmd in (
            "python3 /opt/app/main.py --verbose",
            "systemctl restart nginx",
            "ssh login1 uptime",
            "pkill -u pokusnyuser",
            "tar czf /root/zaloha.tgz /etc",
        ):
            with self.subTest(cmd):
                self.assertEqual(redact(cmd), cmd)

    def test_jmeno_uzivatele_a_hosta_zustava(self):
        """Pri vysetrovani je potreba vedet, koho a ceho se to tyka."""
        v = redact("sshd: uzivatel pokusny z 203.0.113.9 na login1")
        self.assertIn("pokusny", v)
        self.assertIn("203.0.113.9", v)
        self.assertIn("login1", v)

    def test_verejny_klic_zustava(self):
        """authorized_keys nese VEREJNE klice — ty nejsou tajemstvi a jsou
        pri vysetrovani to hlavni, co je potreba videt."""
        vk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI pokusny@stanice"
        self.assertEqual(redact(vk), vk)


class TestOkrajovePripady(unittest.TestCase):
    def test_prazdne_a_none(self):
        self.assertEqual(redact(""), "")
        self.assertIsNone(redact(None))
        self.assertEqual(redact_lines([]), [])
        self.assertEqual(redact_lines(None), [])

    def test_seznam_radku(self):
        out = redact_lines(["TOKEN=abc123456789", "echo ok"])
        self.assertNotIn("abc123456789", out[0])
        self.assertEqual(out[1], "echo ok")

    def test_nestringovy_vstup(self):
        self.assertEqual(redact(12345), "12345")


if __name__ == "__main__":
    unittest.main(verbosity=2)
