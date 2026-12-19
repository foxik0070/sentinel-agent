"""The README lists every registered check, so the documentation cannot silently fall behind the code."""
import os
import re

import pytest

pytest.importorskip("yaml")

from checks import CHECK_REGISTRY  # noqa: E402
import sentinel_agent  # noqa: E402,F401  (importing it registers the checks)


def _readme():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "README.md"), encoding="utf-8") as f:
        return f.read()


def test_every_registered_check_is_in_the_readme():
    text = _readme()
    missing = sorted(name for _, name in CHECK_REGISTRY if "`%s`" % name not in text)
    assert missing == [], "checks missing in the README catalogue: %s" % missing


def test_the_readme_count_matches_the_registry():
    m = re.search(r"\*\*(\d+) registered checks\*\*", _readme())
    assert m, "the README no longer states how many checks are registered"
    assert int(m.group(1)) == len(CHECK_REGISTRY)
