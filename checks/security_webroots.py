"""Web shells: script files in web directories that are new, changed or carry the traits of a shell.

Off unless `security.monitor_web_roots` is set. Read only. The first run is the baseline (silent); afterwards a new or
changed script is reported, and a script whose content looks like a web shell (`eval($_POST[..])`, `system($_GET[..])`,
`eval(base64_decode(..))`, a JSP running a request parameter) is reported as CRITICAL for as long as it is there, also
right after an agent restart. The content check is a list of well-known traits, not a malware scanner.
"""
import os
import re
import stat
import time

from checks import register_check
from checks.security_common import shown_paths

SCRIPT_EXTENSIONS = (".php", ".phtml", ".phar", ".php3", ".php4", ".php5", ".php7", ".php8",
                     ".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".ashx", ".cgi")
# watched since a later version: a directive file that switches scripts on, and other languages
LATER_EXTENSIONS = (".py", ".pl", ".sh")
LATER_NAMES = (".htaccess", ".user.ini")
WATCHED_TYPES = 2              # grows with the list: what an older baseline did not look at is not "new" once
MAX_READ = 256 * 1024          # bytes read of one script for the content check
DEFAULT_MAX_FILES = 5000

_REQ = rb"\$_(?:GET|POST|REQUEST|COOKIE)"
_SHELL_TRAITS = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in (
    rb"\b(?:eval|assert|create_function)\s*\(\s*" + _REQ,
    rb"\b(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*" + _REQ,
    rb"\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(",
    rb"\bpreg_replace\s*\(\s*(['\"]).{1,40}/[a-z]*e[a-z]*\1",
    rb"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\s*\.\s*getParameter",
    rb"new\s+ProcessBuilder\s*\([^)]*request\s*\.\s*getParameter",
    rb"\bWScript\.Shell\b.{0,200}Request\s*[\.\(]",
)]


def looks_like_web_shell(data):
    """True when `data` (bytes of a script) contains one of the well-known web shell traits."""
    return any(p.search(data) for p in _SHELL_TRAITS)


def _read_script(path):
    """Up to MAX_READ bytes of a regular file WITHOUT following a symlink (the web user owns these directories, the agent
    is root: a plain open() would be an oracle for any file). None when it cannot be read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as f:
            fd = None
            return f.read(MAX_READ)
    except Exception:  # noqa: BLE001 - a check must never raise
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _signature(path, sig):
    """What says that a file is still the one already read: the change time cannot be set back like the other one."""
    try:
        st = os.lstat(path)
    except OSError:
        return sig
    return sig + (st.st_ctime_ns, st.st_ino)


class WebRootChecks:
    @staticmethod
    def _web_root_exists(path):
        try:
            return stat.S_ISDIR(os.stat(path).st_mode)
        except PermissionError:
            return True                      # it is said that it cannot be read
        except OSError:
            return False

    def _web_scan(self, roots, max_files):
        """({path: (mtime_ns, size)} of the script files, truncated?, directories that cannot be read). Symlinks are not
        followed."""
        found, truncated, denied = {}, False, []
        later = {}                      # their own limit: they must not push the scripts watched before out of it
        for root in roots:
            for base, dirs, files in os.walk(root, followlinks=False, onerror=lambda e: denied.append(str(e.filename))):
                dirs.sort()
                for name in sorted(files):
                    if not name.lower().endswith(SCRIPT_EXTENSIONS + LATER_EXTENSIONS) and name.lower() not in LATER_NAMES:
                        continue
                    path = os.path.join(base, name)
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    extra = not name.lower().endswith(SCRIPT_EXTENSIONS)
                    into = later if extra else found
                    if len(into) >= max_files:
                        truncated = True
                        if extra:
                            continue
                        return dict(later, **found), True, denied
                    into[path] = (st.st_mtime_ns if hasattr(st, "st_mtime_ns") else int(st.st_mtime * 1e9), st.st_size)
        return dict(later, **found), truncated, denied

    @register_check(52)
    def check_web_roots(self):
        """New or changed script files in web directories and scripts that look like a web shell (`monitor_web_roots`)."""
        events = []
        sec = self.config.get("checks", {}).get("security", {}) or {}
        if not sec.get("monitor_web_roots", False):
            return events
        roots = [str(r) for r in (sec.get("web_roots") or ["/var/www"]) if str(r).startswith("/") and self._web_root_exists(str(r))]
        try:
            max_files = max(1, int(sec.get("web_root_max_files", DEFAULT_MAX_FILES)))
        except (TypeError, ValueError):
            max_files = DEFAULT_MAX_FILES
        if not roots:
            return events

        current, truncated, denied = self._web_scan(roots, max_files)
        known = getattr(self, "_wr_known", None)            # None = no baseline yet (first run)
        verdicts = getattr(self, "_wr_verdicts", {})        # path -> (signature, suspicious): a script is read only when it changed
        older = getattr(self, "_wr_types", 1 if known is not None else WATCHED_TYPES) < WATCHED_TYPES
        suspicious, fresh = [], []
        for path, sig in current.items():
            cached, full = verdicts.get(path), _signature(path, sig)
            if cached is None or cached[0] != full or cached[1] is None:
                data = _read_script(path)
                verdicts[path] = (full, None if data is None else looks_like_web_shell(data))
            if verdicts[path][1] is None:
                denied.append(path)
            if verdicts[path][1]:
                suspicious.append(path)
            name = os.path.basename(path).lower()
            if older and path not in known and (name in LATER_NAMES or name.endswith(LATER_EXTENSIONS)):
                continue
            if known is not None and known.get(path) != sig:
                fresh.append(path)
        self._wr_verdicts = {p: v for p, v in verdicts.items() if p in current}
        self._wr_known, self._wr_types = dict(current), WATCHED_TYPES

        suffix = f" (only the first {max_files} scripts were examined)" if truncated else ""
        state_key = "security:web_roots"
        if suspicious:
            msg = "Script with the traits of a web shell in a web directory: " + ", ".join(sorted(suspicious)[:10]) + \
                  (f" and {len(suspicious) - 10} more" if len(suspicious) > 10 else "") + suffix
            status, code, files = "CRITICAL", "web_shell_suspected", sorted(suspicious)[:50]
        elif denied:
            msg = ("Web directories cannot be examined, the user of the agent may not read: "
                   + shown_paths(sorted(denied)) + ". New scripts and web shells there are not seen.")
            status, code, files = "WARNING", None, None
        else:
            msg, status, code, files = "No web shell traits in the web directories" + suffix + ".", "OK", None, None
        if self.should_report(state_key, msg):
            ev = {"plugin": "agent_security_web_roots", "target": "web_roots", "status": status, "message": msg}
            if code:
                ev["code"] = code
                ev["params"] = {"files": files}
                if status == "CRITICAL":
                    ev["severity"] = "critical"
            events.append(ev)
        return events + self._web_changes([p for p in sorted(fresh) if p not in suspicious], known or {}, suffix)

    def _web_changes(self, fresh, known, suffix):
        """A new or changed script is an event: reported as a change of watched files, which the server keeps open
        until a person closes it (the next cycle's "ok" does not)."""
        key = "security:web_root_changes"
        if fresh:
            msg = "New or changed scripts in a web directory: " + ", ".join(fresh[:10]) + \
                  (f" and {len(fresh) - 10} more" if len(fresh) > 10 else "") + suffix
            self.last_reported_states[key] = msg
            files = [{"path": p} if p in known else {"path": p, "added": ["(new file)"]} for p in fresh[:50]]
            return [{"plugin": "agent_security_suspicious_activity", "target": "web_roots", "status": "WARNING",
                     "message": msg, "code": "file_changed", "params": {"files": files},
                     "event_ids": ["web_roots@%d" % time.time()]}]
        msg = "No new scripts in the web directories."
        if key in self.last_reported_states and self.should_report(key, msg):
            return [{"plugin": "agent_security_suspicious_activity", "target": "web_roots", "status": "OK", "message": msg}]
        return []
