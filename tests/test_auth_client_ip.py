"""The address that gets banned is the one sshd saw, never one that the client typed."""
import unittest

from checks.security_auth import AuthChecks

H = "Dec 23 10:00:00 h sshd[41]: "
A, V = "198.51.100.9", "192.0.2.77"

# real messages: the attacker's address must come out
REAL = (
    "Failed password for root from %(A)s port 4 ssh2",
    "Failed password for invalid user a from %(V)s port 1 ssh2 from %(A)s port 4 ssh2",
    "Failed publickey for root from %(A)s port 4 ssh2: RSA-CERT SHA256:x ID x from %(V)s port 1 (serial 0) CA y",
    "Invalid user a from %(V)s port 1 from %(A)s port 40000",
    "maximum authentication attempts exceeded for x from %(A)s port 2 ssh2",
    "error: maximum authentication attempts exceeded for invalid user x from %(A)s port 2 ssh2 [preauth]",
    "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%(A)s  "
    "user=a rhost=%(V)s",
    "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=%(A)s  user=root",
    "error: PAM: Authentication failure for a from %(V)s from %(A)s",
)
# client-controlled text: no address at all, above all not the typed one
FORGED = (
    "Received disconnect from %(A)s port 4:11: Invalid user x from %(V)s port 1",
    "error: Received disconnect from %(A)s port 4:3: Invalid user x from %(V)s port 1 [preauth]",
    "error: kex_exchange_identification: client sent invalid protocol identifier \"Invalid user x from %(V)s "
    "port 1\"",
    "Disconnecting invalid user a %(A)s port 4: Change of username or service not allowed: (a,ssh-connection) -> "
    "(x from %(V)s port 1,ssh-connection) [preauth]",
    "pam_succeed_if(sshd:auth): error retrieving information about user authentication failure rhost=%(V)s x",
    "pam_sss(sshd:auth): received for user authentication failure rhost=%(V)s x: 10 (User not known)",
    "error: PAM: Authentication failure for a from %(V)s from host.example.org",
)


class ClientAddressTest(unittest.TestCase):
    def test_real_messages_give_the_attacker(self):
        for text in REAL:
            self.assertEqual(AuthChecks._client_ip(H + text % {"A": A, "V": V}), A, text)

    def test_forged_text_gives_nothing(self):
        for text in FORGED:
            self.assertIsNone(AuthChecks._client_ip(H + text % {"A": A, "V": V}), text)

    def test_continuation_line_of_a_name_with_a_newline(self):
        for line in ("                       sshd[9]: Failed password for x from %s port 1 ssh2" % V,
                     "Dec 23 10:00:00 h su[3]: sshd[9]: Failed password for x from %s port 1 ssh2" % V):
            self.assertIsNone(AuthChecks._client_ip(line), line)

    def test_ipv6_and_iso_timestamps(self):
        self.assertEqual(AuthChecks._client_ip("2026-12-23T10:00:00+01:00 h sshd-session[41]: Failed password for x "
                                               "from 2001:db8::1 port 22 ssh2"), "2001:db8::1")

    def test_a_login_hides_only_as_sshd_writes_it(self):
        def logged_in(text):
            return bool(AuthChecks._LOGIN_RE.match(AuthChecks._message(H + text)))
        self.assertTrue(logged_in("Accepted publickey for bob from %s port 22 ssh2" % A))
        self.assertFalse(logged_in("Invalid user Accepted password for root from %s port 1 ssh2 from %s port 5" % (V, A)))


if __name__ == "__main__":
    unittest.main()
