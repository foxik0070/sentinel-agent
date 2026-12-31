"""Every login of root over SSH, also of a command without a terminal, which `who` does not show.

They come from sshd's own records in the journal, only the new ones since the last report. Equal ones (address, method,
key) are counted together: automation makes hundreds of them a day. The agent only says what happened; which of them are
known is judged by the server. They travel in `root_logins` of the report, an older server ignores it."""
import re
import time

from checks import register_check
from checks.security_auth import SSHD_MATCHES

EVERY = 120                  # seconds
MOST = 200                   # different ones in one report; the rest is only counted
STATE = "agent_root_logins.json"
_LINE = re.compile(r'(\d+\.\d+) \S+ sshd(?:-session)?\[\d+\]: Accepted (\S+) for root from ([0-9A-Fa-f:.]+)(?:%\w+)? '
                   r'port \d+ ssh2(?:: (\S+) (SHA256:[A-Za-z0-9+/]+))?')


class RootLoginChecks:
    @register_check(45)
    def check_root_logins(self):
        cfg = self.config.get('checks', {}).get('security', {}) or {}
        now = time.time()
        if not cfg.get('monitor_root_logins', False) or not cfg.get('root_logins_all', True) or getattr(self, "dry", False):
            return []
        last = getattr(self, "_root_logins_at", None)
        if last is not None and time.monotonic() - last < EVERY:
            return []
        self._root_logins_at = time.monotonic()
        found = getattr(self, "_root_logins", None)
        if found is None:
            # what was not delivered before a restart is read again: only root_logins_sent() moves the stored place
            place = self._sp_load(STATE)
            if not isinstance(place.get("at"), (int, float)):
                place = {"at": now, "cursor": ""}                  # the first start: no history
                self._sp_save(STATE, place)
            found = self._root_logins = {"place": place, "logins": {}, "more": 0}
        place = found["place"]
        for by_cursor in ([True, False] if place.get("cursor") else [False]):
            start = ["--after-cursor=" + place["cursor"]] if by_cursor else ["--since", "@%d" % place["at"]]
            status, cursor, at = {}, None, place["at"]
            logins, more = {k: dict(v) for k, v in found["logins"].items()}, found["more"]
            for line in self._journal_stream(start + ["--show-cursor", "-o", "short-unix"] + SSHD_MATCHES, status):
                if line.startswith("-- cursor: "):
                    cursor = line[11:]
                    continue
                stamp = line.partition(" ")[0]
                try:
                    when = float(stamp)
                except ValueError:
                    continue
                if not by_cursor and when <= place["at"]:
                    continue
                at, cursor = when, ""
                m = _LINE.match(line) if " Accepted " in line else None
                if not m or m.group(3) in (cfg.get('root_login_ignore_ips') or []):
                    continue
                _, method, ip, kind, key = m.groups()
                who = (ip, method[:40], (kind or "")[:40], key or "")
                if who not in logins and len(logins) >= MOST:
                    more += 1
                    continue
                entry = logins.setdefault(who, {"count": 0, "first": int(when)})
                entry["count"] += 1
                entry["last"] = int(when)
            if status["ok"]:
                # None: nothing new. "": cut short after the time limit, the next read goes on from the last line seen.
                self._root_logins = {"place": place if cursor is None else {"at": at, "cursor": cursor},
                                     "logins": logins, "more": more}
                break
        else:
            return []                                              # the journal cannot be read: tried again
        self.pending_root_logins = self._root_logins_report()
        return []

    def _root_logins_report(self):
        found, owners = self._root_logins, {}
        if any(key for _, _, _, key in found["logins"]):
            owners = self._root_key_owners({key for _, _, _, key in found["logins"] if key})
        out = []
        for (ip, method, kind, key), entry in found["logins"].items():
            item = dict(entry, ip=ip, auth=method)
            if key:
                item.update(key_type=kind, key_fp=key)
                if owners.get(key):
                    item.update(key_account=owners[key][0], key_owner=str(owners[key][1])[:200])
            out.append(item)
        return {"logins": out, "more": found["more"]}

    def _root_key_owners(self, keys):
        """{fingerprint: (account, comment)}; the files are read again only for a key not seen in the last hour."""
        known, at = getattr(self, "_root_owner_cache", ({}, 0))
        if not keys <= set(known) or time.monotonic() - at > 3600:
            try:
                listed = self._authorized_key_fingerprints()
            except Exception:                                      # no helper: reported without the owner
                return known
            known = {key: listed.get(key) for key in keys | set(known)} if len(known) < 1000 else {k: listed.get(k) for k in keys}
            self._root_owner_cache = (known, time.monotonic())
        return known

    def root_logins_sent(self):
        """The server has them: from here on they are not repeated."""
        found = getattr(self, "_root_logins", None)
        if found:
            self._sp_save(STATE, found["place"])
            self._root_logins = {"place": found["place"], "logins": {}, "more": 0}
