"""Helpers shared by the security check modules (allowed-port parsing, SSH key
fingerprints, change messages). Re-exported by checks.security."""


def _parse_allowed_ports(values):
    """Split allowed_ports into single ports and ranges.

    Originally only a list of numbers was accepted, which for services with a
    dynamic display number (VNC 5901, 5902, 5921...) meant listing dozens of
    values. Ranges such as "5900-5999" are therefore accepted too. An invalid
    entry is skipped so that a typo in the config does not break the check.
    """
    singles, ranges = set(), []
    for v in values or []:
        text = str(v).strip()
        if '-' in text:
            lo, _, hi = text.partition('-')
            try:
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                continue
            if lo_i <= hi_i:
                ranges.append((lo_i, hi_i))
        elif text:
            singles.add(text)
    return singles, ranges


_KEY_TYPES = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")


def _key_fingerprints(path):
    """Fingerprints (SHA256, as printed by ssh-keygen -l) of the keys in
    authorized_keys, with their comment. Lines with options (from=...,
    command=...) are handled."""
    try:
        text = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        return []
    return _key_fingerprints_text(text)


def _key_fingerprints_text(text):
    import base64
    import hashlib
    result = []
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts or parts[0].startswith('#'):
            continue
        for i, c in enumerate(parts[:-1]):
            if c.startswith(_KEY_TYPES):
                try:
                    blob = base64.b64decode(parts[i + 1])
                except Exception:
                    break
                fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                comment = " ".join(parts[i + 2:])
                result.append(fingerprint + (" (%s)" % comment if comment else ""))
                break
    return result


def _change_messages(items):
    """English fallback message (Sentinel renders CS/EN from code and params)."""
    parts = []
    for z in items:
        d = []
        if z.get("details", 1) is None:
            d.append("content before the change unknown")
        for key, descr in (("added", "added"), ("removed", "removed"), ("changed", "changed")):
            if z.get(key):
                d.append("%s: %s" % (descr, ", ".join(str(x) for x in z[key][:5])))
        when = (" at %s" % z["mtime"]) if z.get("mtime") else ""
        who = ("; logged in: %s" % ", ".join(z["logged_in"])) if z.get("logged_in") else ""
        parts.append("%s%s (%s%s)" % (z["path"], when, "; ".join(d) or "content changed", who))
    return " | ".join(parts)

