"""REFERENCE.md lists every registered check, so the documentation cannot silently fall behind the code."""
import os
import re

import pytest

pytest.importorskip("yaml")

from checks import CHECK_REGISTRY  # noqa: E402
import sentinel_agent  # noqa: E402,F401  (importing it registers the checks)


def _readme():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "REFERENCE.md"), encoding="utf-8") as f:
        return f.read()


def test_every_registered_check_is_in_the_readme():
    text = _readme()
    missing = sorted(name for _, name in CHECK_REGISTRY if "`%s`" % name not in text)
    assert missing == [], "checks missing in the REFERENCE.md catalogue: %s" % missing


def test_the_readme_count_matches_the_registry():
    m = re.search(r"\*\*(\d+) registered checks\*\*", _readme())
    assert m, "REFERENCE.md no longer states how many checks are registered"
    assert int(m.group(1)) == len(CHECK_REGISTRY)


def _switch_table():
    text = _readme()
    part = text.split("### How to switch a check off", 1)[1].split("\n### 1. ", 1)[0]
    rows = {}
    for line in part.splitlines():
        m = re.match(r"\| `(\w+)` \| (?:`([^`]+)`|none) \|", line)
        if m:
            rows[m.group(1)] = m.group(2)
    return rows


def test_every_check_has_a_switch_row():
    rows = _switch_table()
    missing = sorted(name for _, name in CHECK_REGISTRY if name not in rows)
    assert missing == [], "checks without a row in the switch table: %s" % missing
    assert sorted(set(rows) - {n for _, n in CHECK_REGISTRY}) == []


def test_every_switch_key_exists_in_the_code():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = ""
    for d in (root, os.path.join(root, "checks")):
        for f in os.listdir(d):
            if f.endswith(".py"):
                with open(os.path.join(d, f), encoding="utf-8") as fh:
                    code += fh.read()
    bad = []
    for name, keys in _switch_table().items():
        for part in (keys or "").split(","):
            key = re.sub(r"\s*:\s*\[\.\.\]$", "", part.strip()).split(".")[-1]
            if key and ("'%s'" % key not in code and '"%s"' % key not in code):
                bad.append("%s: %s" % (name, key))
    assert bad == [], "keys in REFERENCE.md that the code never reads: %s" % bad
