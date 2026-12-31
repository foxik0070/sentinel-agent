"""The agent must also run on an older Python than the development one.

On some systems the default `python3` is version 3.6 and only that one has
`yaml` and `requests` installed, while newer interpreters lack the modules.
The agent therefore has to run under 3.6.

It used to fail on `text=True` for subprocess, which is 3.7+. It has an exact
equivalent `universal_newlines=True`, which exists in 3.6 too, so it costs
nothing. Apart from that the agent used no other 3.7+ construct.

These tests make sure it does not come back.
"""
import ast
import glob
import io
import os
import re
import sys
import unittest

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Minimum version the agent must run on.
MIN = (3, 6)

# everything the package installs: the checks and the modules next to sentinel_agent.py (the root helper among them)
_FILES = sorted(glob.glob(os.path.join(_ROOT_DIR, "checks", "*.py")) + glob.glob(os.path.join(_ROOT_DIR, "*.py")))

# Constructs newer than MIN and what to replace them with.
FORBIDDEN = (
    (r"\btext\s*=\s*True\b", "text=True is 3.7+, use universal_newlines=True"),
    (r"\bcapture_output\s*=", "capture_output is 3.7+, use stdout=PIPE, stderr=PIPE"),
    (r"^\s*@dataclass|from dataclasses import", "dataclasses jsou 3.7+"),
    (r"\bimportlib\.metadata\b", "importlib.metadata is 3.8+"),
    (r"\bfunctools\.cached_property\b", "cached_property is 3.8+"),
    (r"\bmath\.prod\b", "math.prod is 3.8+"),
    (r"^\s*match\s+.*:\s*$", "match is 3.10+"),
    (r"\bstr\s*\|\s*None\b|\bint\s*\|\s*None\b", "type union with | is 3.10+"),
    (r":\s*(?:list|dict|tuple|set)\[", "vestavene genericke typy jsou 3.9+"),
)


def _strip_comments_and_docstrings(src):
    """Remove lines that are comments, and triple-quoted blocks.

    Without that the test would also flag its own documentation, which talks
    about those constructs.
    """
    out = []
    in_block = None
    for line in src.split("\n"):
        rest = line
        if in_block:
            if in_block in rest:
                rest = rest.split(in_block, 1)[1]
                in_block = None
            else:
                continue
        for marker in ('"""', "'''"):
            while marker in rest:
                before, _, after = rest.partition(marker)
                if marker in after:
                    rest = before + " " + after.split(marker, 1)[1]
                else:
                    in_block = marker
                    rest = before
                    break
            if in_block:
                break
        out.append(rest.split("#", 1)[0])
    return "\n".join(out)


class TestCompatibility(unittest.TestCase):
    def test_files_exist(self):
        """Safety net so the test does not pass on nothing."""
        self.assertGreater(len(_FILES), 5)
        for f in _FILES:
            self.assertTrue(os.path.isfile(f), f)

    def test_no_construct_newer_than_minimum(self):
        findings = []
        for f in _FILES:
            src = _strip_comments_and_docstrings(io.open(f, encoding="utf-8").read())
            for i, line in enumerate(src.split("\n"), 1):
                for pattern, descr in FORBIDDEN:
                    if re.search(pattern, line, re.M):
                        findings.append("%s:%d %s" % (os.path.basename(f), i, descr))
        self.assertEqual(findings, [], "konstrukce novejsi nez %d.%d:\n%s"
                         % (MIN[0], MIN[1], "\n".join(findings)))

    def test_the_grammar_of_the_minimum_version_reads_every_file(self):
        """Best effort of the running interpreter (3.8+): catches syntax the patterns above do not name."""
        if sys.version_info < (3, 8):
            return
        for f in _FILES:
            ast.parse(io.open(f, encoding="utf-8").read(), f, feature_version=MIN)

    def test_universal_newlines_actually_used(self):
        """Safety net that the parameter was not just deleted."""
        count = 0
        for f in _FILES:
            count += io.open(f, encoding="utf-8").read().count("universal_newlines=True")
        self.assertGreater(count, 20, "expected subprocess output to be decoded")

    def test_documentation_about_text_true_is_fine(self):
        """The parameter's own description must not be flagged.

        That was the first false positive when this test was introduced.
        """
        sample = '''
def f():
    """`text=True` is deliberately absent because it is 3.7+."""
    # text=True should not matter here either
    return subprocess.run(["x"], universal_newlines=True)
'''
        clean = _strip_comments_and_docstrings(sample)
        self.assertNotIn("text=True", clean)
        self.assertIn("universal_newlines=True", clean)


if __name__ == "__main__":
    unittest.main()
