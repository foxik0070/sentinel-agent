"""A battery of realistic secret forms.

Since full evidence is sent to the server, redaction is the ONLY barrier
between a secret and the Sentinel database. The test therefore does not check
that the function does not crash, but that no readable value is left of
concrete forms.
"""
import unittest

from checks.redact import redact, redact_lines

# (description, input, what must NOT remain in the output)
SECRETS = [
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


class TestSecretRedaction(unittest.TestCase):
    def test_no_secret_gets_through(self):
        failures = []
        for descr, inp, secret_val in SECRETS:
            output = redact(inp)
            if secret_val in output:
                failures.append(f"{descr}: {secret_val!r} zustalo v {output!r}")
        self.assertEqual(failures, [], "tajemstvi proslo redakci:\n" + "\n".join(failures))

    def test_mask_is_visible(self):
        """A person must be able to tell something was masked."""
        for descr, inp, _ in SECRETS:
            with self.subTest(descr):
                self.assertIn("<redacted>", redact(inp))


class TestWhatMustNotBeRedacted(unittest.TestCase):
    """Prilisna redakce by dukazy znehodnotila."""

    def test_ordinary_command_stays(self):
        for cmd in (
            "python3 /opt/app/main.py --verbose",
            "systemctl restart nginx",
            "ssh login1 uptime",
            "pkill -u pokusnyuser",
            "tar czf /root/zaloha.tgz /etc",
        ):
            with self.subTest(cmd):
                self.assertEqual(redact(cmd), cmd)

    def test_user_and_host_name_stay(self):
        """An investigation needs to know whom and what it concerns."""
        v = redact("sshd: user tester from 203.0.113.9 on login1")
        self.assertIn("tester", v)
        self.assertIn("203.0.113.9", v)
        self.assertIn("login1", v)

    def test_public_key_stays(self):
        """authorized_keys carries PUBLIC keys — they are not secrets and are
        the main thing an investigation needs to see."""
        pub_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI tester@workstation"
        self.assertEqual(redact(pub_key), pub_key)


class TestEdgeCases(unittest.TestCase):
    def test_empty_and_none(self):
        self.assertEqual(redact(""), "")
        self.assertIsNone(redact(None))
        self.assertEqual(redact_lines([]), [])
        self.assertEqual(redact_lines(None), [])

    def test_line_list(self):
        out = redact_lines(["TOKEN=abc123456789", "echo ok"])
        self.assertNotIn("abc123456789", out[0])
        self.assertEqual(out[1], "echo ok")

    def test_non_string_input(self):
        self.assertEqual(redact(12345), "12345")


if __name__ == "__main__":
    unittest.main(verbosity=2)
