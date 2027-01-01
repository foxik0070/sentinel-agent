"""Helpers shared by the security check modules (allowed-port parsing, SSH key
fingerprints, change messages). Re-exported by checks.security."""
import re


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
    from checks import filediff
    text = filediff._read(path)   # /root is not searchable without root either; same delegation as snapshot()
    if text is None:
        return []
    return _key_fingerprints_text(text)


def _key_fingerprints_text(text):
    import base64
    import hashlib
    result = []
    for line in text.split('\n'):          # as sshd does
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
        if z.get("order"):
            d.append("only the order of the lines changed")
        for x in (z.get("logins") or []):
            key = "".join(" " + x[k] if k == "key" else ' "%s"' % x[k] for k in ("key", "name") if x.get(k))
            d.append("SSH login %s %s from %s (%s%s)" % (x.get("at"), x.get("user"), x.get("from"), x.get("method"), key))
        if z.get("ansible"):
            d.append("Ansible modules in the journal: %s" % ", ".join(z["ansible"]))
        if z.get("ansible_marker"):
            d.append('carries an "Ansible managed" comment')
        parts.append("%s%s (%s%s)" % (z["path"], when, "; ".join(d) or "content changed", who))
    return " | ".join(parts)


def shown_paths(paths, limit=10):
    """Paths for a message: a few of them, each of a bounded length and on one line, and how many more there are. Their
    names are chosen by whoever made the files."""
    out = ["".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in p[:200]) + ("..." if len(p) > 200 else "")
           for p in paths[:limit]]
    return ", ".join(out) + (" (+%d more)" % (len(paths) - limit) if len(paths) > limit else "")


# A process chooses its name (at most 15 characters), which ss prints as it is: `a",pid=1,x` looks like the start of
# another entry. A real entry is followed by the next one or by the end of the line, which does not fit into a name
# (60: a byte that is not UTF-8 is shown as four characters).
_SOCKET_USER = re.compile(r'\("(.{0,60}?)",pid=(\d+),fd=\d+\)(?=,\("|\)\s*$)')


def socket_owner(line):
    """(name, pid) of the first process holding the socket of an `ss -p` line, or None."""
    start = line.find("users:(")
    m = _SOCKET_USER.match(line, start + len("users:(")) if start >= 0 else None
    return m.groups() if m else None
