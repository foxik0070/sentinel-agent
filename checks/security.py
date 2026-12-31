"""Security & intrusion-detection checks: ports, root logins,
vulnerabilities/CVE, suspicious activity, SSL certificates.

The code is split by topic into the security_* modules; this module keeps the
original import path: SecurityChecks combines the mixins and the helpers that
used to live here are re-exported below.
"""
import errno, fnmatch, hashlib, os, re, socket, subprocess, time  # noqa: F401  (patch targets: checks.security.os, .subprocess, .time)
from datetime import datetime, timezone  # noqa: F401

from checks import register_check, norm_severity  # noqa: F401
from checks import filediff  # noqa: F401

# Defined here (not in the module that uses it) so that patching
# checks.security.ROOT_KEYS stays effective: the users look it up at call time.
ROOT_KEYS = "/root/.ssh/authorized_keys"

from checks.security_common import (  # noqa: E402,F401
    _parse_allowed_ports, _KEY_TYPES, _key_fingerprints, _key_fingerprints_text, _change_messages)

# The import order below is the order in which the checks are registered
# (checks.CHECK_REGISTRY): it must stay the same as before the split.
from checks.security_ports import PortChecks  # noqa: E402
from checks.security_metrics import (  # noqa: E402,F401
    MetricsChecks, DNF_CACHE_SEC, _ADV_SEVERITIES, _Done, _rpm_name, _parse_updateinfo,
    _summarize_advisories, _newer_kernel)
from checks.security_auth import AuthChecks  # noqa: E402
from checks.security_kernel import KernelChecks  # noqa: E402
from checks.security_files import FileChecks  # noqa: E402
from checks.security_suspicious import SuspiciousChecks  # noqa: E402
from checks.security_pkgs import PackageChecks  # noqa: E402
from checks.security_hardening import HardeningChecks  # noqa: E402
from checks.security_webroots import WebRootChecks  # noqa: E402
from checks.escalation import EscalationChecks  # noqa: E402
from checks.netsuid import NetSuidChecks  # noqa: E402
from checks.rootlogins import RootLoginChecks  # noqa: E402


class SecurityChecks(PortChecks, MetricsChecks, AuthChecks, KernelChecks, FileChecks,
                     SuspiciousChecks, PackageChecks, HardeningChecks, WebRootChecks,
                     EscalationChecks, NetSuidChecks, RootLoginChecks):
    pass
