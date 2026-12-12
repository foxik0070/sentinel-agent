"""No two checks may use the same delta filter key.

The delta filter remembers the LAST reported message under a key. When two
checks use the same key, each cycle one overwrites the other's value, the
other sees a change and reports — so BOTH report endlessly, whether or not
anything changed.

It happened: a new failed login check got `security:auth_failures`, which
already belonged to the sudo/su burst check.
"""
import glob
import io
import os
import re
import unittest
from collections import Counter

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_FILES = sorted(glob.glob(os.path.join(_ROOT_DIR, "checks", "*.py"))) + \
           [os.path.join(_ROOT_DIR, "sentinel_agent.py")]

# LITERAL keys only. Composed ones (f"mount:{path}") are parametrised and
# cannot collide.
_PATTERN = re.compile(r'state_key\s*=\s*["\']([^"\'{}]+)["\']')


_FUNC_RE = re.compile(r"^\s*def\s+([A-Za-z_][A-Za-z_0-9]*)")


def _keys():
    """Return (key, file, line, function name).

    The function matters: the same key in two BRANCHES of one check is fine
    (mutually exclusive states of the same thing). A collision is when TWO
    DIFFERENT checks use it.
    """
    findings = []
    for f in _FILES:
        src = io.open(f, encoding="utf-8").read()
        func = "?"
        for i, line in enumerate(src.split("\n"), 1):
            m_f = _FUNC_RE.match(line)
            if m_f:
                func = m_f.group(1)
            bare = line.split("#", 1)[0]
            for m in _PATTERN.finditer(bare):
                findings.append((m.group(1), os.path.basename(f), i, func))
    return findings


class TestDeltaFilterKeys(unittest.TestCase):
    def test_some_keys_exist(self):
        """Safety net so the test does not pass on nothing."""
        self.assertGreater(len(_keys()), 10)

    def test_no_key_used_by_two_checks(self):
        findings = _keys()
        by_key = {}
        for key, file, line, func in findings:
            by_key.setdefault(key, set()).add((file, func))

        collisions = {k: v for k, v in by_key.items() if len(v) > 1}
        if collisions:
            detailed = []
            for k in sorted(collisions):
                where = ", ".join("%s/%s" % (s, f) for s, f in sorted(collisions[k]))
                detailed.append("  %s pouzivaji: %s" % (k, where))
            self.fail("stejny klic delta filtru u RUZNYCH kontrol:\n"
                      + "\n".join(detailed))

    def test_same_key_in_branches_of_one_check_is_ok(self):
        """Safety net that the test does not flag a legitimate case.

        One check may report mutually exclusive states of the same thing
        (e.g. "nothing found" vs "found X") under one key.
        """
        findings = _keys()
        repeated = [k for k, _, _, _ in findings
                    if sum(1 for x in findings if x[0] == k) > 1]
        self.assertTrue(repeated, "ocekavam aspon jeden klic pouzity ve vice vetvich")

    def test_keys_have_namespace(self):
        """A key without a colon easily clashes with another."""
        bare = sorted({k for k, _, _, _ in _keys() if ":" not in k})
        self.assertEqual(bare, [], "keys without a namespace: %s" % bare)
