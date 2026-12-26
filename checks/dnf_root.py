"""The RHEL update check of an agent without root, carried out by its root helper.

An unprivileged account may not reach what root reaches (an internal mirror, a key or a certificate only root can
read), and then does not see the updates from there. The helper's own unit (sentinel-agent-updates@) asks dnf the same
read-only questions as root. It takes nothing from the caller and keeps everything in its own directory - the unit
cannot write anywhere else, so the administrator's /var/cache/dnf, repositories and keys stay as they are. The result
is kept there too: asking again does not run dnf again."""
import fcntl
import json
import os
import shutil
import sys
import tempfile
import threading
import time

from checks import dnf_cache

CACHE_DIR = "/var/cache/sentinel-agent-dnf"             # CacheDirectory= of the unit
DNF_CACHE_SEC = 6 * 3600
DNF_RETRY_SEC = 4 * 3600
EARLY_SEC = 3600                                            # one sooner run when a mirror was down
STALE_SEC = 24 * 3600                                    # how long a result stands in for a failed run
BUDGET_SEC = 600                                         # nobody waits for it; below RuntimeMaxSec of the unit
CLIENT_TIMEOUT = 930                                     # above RuntimeMaxSec
CLIENT_WAIT = 2                                          # a kept result comes at once; dnf is not waited for
# As root these plugins rewrite the administrator's repository file and state; without root they do nothing either.
_PLUGINS_OFF = "--disableplugin=subscription-manager,product-id"
_STATE = "state.json"
# modular data dnf falls back to when a repository with modules cannot be loaded
_FAILSAFE = "/var/lib/dnf/modulefailsafe"
_MESSAGE_MAX = 4000
_SKIPPED_MAX = 20
_STATUSES = ("OK", "INFO", "WARNING", "CRITICAL")


# ── in the root helper ─────────────────────────────────────────────────────
def _version():
    try:
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")) as f:
            return f.read(64).strip()
    except OSError:
        return ""


def _load():
    """{"result": ..., "attempt": ...}; anything unexpected counts as nothing."""
    try:
        with open(os.path.join(CACHE_DIR, _STATE)) as f:
            data = json.loads(f.read(65536))
    except (OSError, ValueError, RecursionError):
        return {}
    out = {}
    for name in ("result", "attempt"):
        entry = data.get(name) if isinstance(data, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get("time"), (int, float)) and isinstance(entry.get("key"), list) \
                and len(entry["key"]) == 3 and (name == "attempt" or {"status", "message", "skipped"} <= set(entry)):
            out[name] = entry
    return out


def _save(state):
    fd, tmp = tempfile.mkstemp(prefix=_STATE + ".", dir=CACHE_DIR)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f)
    os.replace(tmp, os.path.join(CACHE_DIR, _STATE))


def _answer(result, valid):
    return {"state": "ok", "status": result["status"], "message": result["message"], "skipped": result["skipped"],
            "valid": int(valid)}


def _persist_dir():
    """dnf's state directory of the helper's own: dnf 4.7 (el8) opens the history database there for writing, and the
    system's is read-only for the unit. Which module streams are enabled, the excludes and the rest of the
    configuration stay the administrator's (/etc/dnf); only the modular data dnf keeps with its state is copied."""
    persist = os.path.join(CACHE_DIR, "persist")
    failsafe = os.path.join(persist, "modulefailsafe")
    shutil.rmtree(failsafe, ignore_errors=True)
    os.makedirs(persist, mode=0o700, exist_ok=True)
    if os.path.isdir(_FAILSAFE):
        shutil.copytree(_FAILSAFE, failsafe)
    return persist


def _run():
    """((status, message), skipped repositories) from dnf with its own cache."""
    from checks import security_metrics
    cache = dnf_cache.options(CACHE_DIR, private=True)
    if not cache:                                        # without them dnf would use the system's cache
        raise security_metrics.DnfFailed("%s cannot be used" % CACHE_DIR)
    options = security_metrics._dnf_options()
    # -q: dnf5, which has no such options
    dnf4 = [] if "-q" in options else [_PLUGINS_OFF, "--setopt=persistdir=" + _persist_dir()]
    try:
        return security_metrics.run_dnf_check(dnf_cache.command(private=True) + options + dnf4 + cache, BUDGET_SEC)
    finally:
        dnf_cache.trim(CACHE_DIR, private=True)


def updates():
    """{"state": "ok", status, message, skipped, valid seconds} / {"state": "busy"} / {"state": "failed"}."""
    os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
    if not dnf_cache._own_dir(CACHE_DIR):
        raise RuntimeError("%s is not root's own directory" % CACHE_DIR)
    with open(os.path.join(CACHE_DIR, "lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"state": "busy"}
        state, now = _load(), time.time()
        key = [_version(), dnf_cache.rpm_database_stamp(), dnf_cache.repo_stamp()]
        good, tried = state.get("result"), state.get("attempt")
        same = good if good and good["key"] == key else None
        ttl = same.get("ttl", DNF_CACHE_SEC) if same else 0
        if same and 0 <= now - same["time"] < ttl:
            return _answer(same, ttl - (now - same["time"]))
        if not (tried and tried["key"] == key and 0 <= now - tried["time"] < DNF_RETRY_SEC):
            tried = {"key": key, "time": now}
            _save(dict(state, attempt=tried))            # before the run: a killed one counts as failed
            try:
                (status, message), skipped = _run()
            except Exception as e:                       # noqa: BLE001 - the reason into the journal
                sys.stderr.write("root helper: update check failed: %s\n" % str(e)[:500])
            else:
                result = {"key": key, "time": time.time(), "status": status, "message": message[:_MESSAGE_MAX],
                          "skipped": [[name[:100], bool(sig)] for name, sig in skipped[:_SKIPPED_MAX]]}
                # A repository that could not be downloaded (not a key problem, that stays) is tried once more in
                # an hour; if it is still away, the usual interval applies.
                early = any(not signature for _, signature in result["skipped"]) \
                        and not (same and any(not signature for _, signature in same["skipped"]))
                result["ttl"] = EARLY_SEC if early else DNF_CACHE_SEC
                _save({"result": result})
                return _answer(result, result["ttl"])
        now = time.time()
        if good and good["key"][1:] == key[1:] and 0 <= now - good["time"] < STALE_SEC:
            return _answer(good, max(0, DNF_RETRY_SEC - (now - tried["time"])))
        return {"state": "failed"}


# ── in the agent ───────────────────────────────────────────────────────────
def _parse(answer):
    """(status, message, skipped, valid) of a usable answer, else None."""
    try:
        status, message, valid = answer["status"], answer["message"], answer["valid"]
        skipped = [(str(name), bool(signature)) for name, signature in answer["skipped"]]
        if answer["state"] != "ok" or status not in _STATUSES or not isinstance(message, str):
            return None
        return status, message, skipped, min(max(valid, 60), DNF_CACHE_SEC)
    except (KeyError, TypeError, ValueError):
        return None


def from_helper(agent, state_dir):
    """True: the helper has given a result (now in agent._dnf_cache) or is still working on one. False: no helper, or
    it could not check - the agent asks dnf itself, as without it. The cycle never waits for dnf."""
    import root_helper
    if os.geteuid() == 0 or time.time() < getattr(agent, "_dnf_helper_off_until", 0) \
            or not os.path.exists(root_helper.UPDATES_SOCKET):
        return False
    asking = getattr(agent, "_dnf_ask", None)
    if asking is None:
        box = []
        stamp = dnf_cache.rpm_database_stamp()           # packages changed while it runs: asked again
        thread = threading.Thread(target=lambda: box.append(root_helper.ask(
            "updates", path=root_helper.UPDATES_SOCKET, timeout=CLIENT_TIMEOUT)), daemon=True)
        thread.start()
        asking = agent._dnf_ask = (thread, box, stamp)
    thread, box, stamp = asking
    thread.join(CLIENT_WAIT)
    if thread.is_alive():
        return True
    agent._dnf_ask = None
    answer = box[0] if box else None
    if isinstance(answer, dict) and answer.get("state") == "busy":
        return True
    parsed = _parse(answer)
    if parsed is None:
        agent._dnf_helper_off_until = time.time() + DNF_RETRY_SEC
        print("[-] the root helper gave no update check result; dnf runs as the agent's own account", flush=True)
        return False
    status, message, skipped, valid = parsed
    agent._dnf_cache = (time.time() - (DNF_CACHE_SEC - valid), (status, message))
    agent._dnf_rpm_stamp, agent._dnf_skipped, agent._dnf_retry_at = stamp, skipped, 0
    dnf_cache.drop(state_dir)
    return True
