"""Systemd service and mountpoint checks."""
import os, subprocess, threading, time

from checks import config_entries, register_check, norm_severity
from checks.redact import redact_bounded

# Result of a mount point test that is still running. Keyed by path.
#
# The test runs in a thread because `os.path.ismount` calls `stat()`, which on
# a hung network mount blocks in an uninterruptible system call. Without this
# a hung mount would not only report nothing, it would block the thread that
# runs the checks, and with it every other check.
#
# A hung thread CANNOT be stopped — the call is uninterruptible. So it is
# remembered and while it runs no new test for the same path is started;
# otherwise one more would pile up every cycle.
_MOUNT_TESTS = {}


def _run_mount_test(path):
    """Start a mount test in a thread (or return the one already running)."""
    rec = _MOUNT_TESTS.get(path)
    if rec is not None:
        return rec
    state = {"done": False, "mounted": False}

    def _test():
        try:
            state["mounted"] = os.path.ismount(path)
        except OSError:
            state["mounted"] = False
        state["done"] = True

    thread = threading.Thread(target=_test, name="mount-%s" % path, daemon=True)
    rec = {"thread": thread, "state": state, "since": time.monotonic()}
    _MOUNT_TESTS[path] = rec
    thread.start()
    return rec


def _mount_result(path, timeout):
    """True mounted, False not mounted, None no answer within the limit.

    None means a hung mount. For users that is worse than a missing mount,
    because it freezes their work instead of failing with an error.
    The limit counts from the start of the test: when check_mounts starts the
    tests of all mounts at once, the whole check takes at most `timeout`, not
    `timeout` per hung mount. A test hanging from earlier is not waited for.
    """
    rec = _run_mount_test(path)
    remaining = timeout - (time.monotonic() - rec["since"])
    if remaining > 0:
        rec["thread"].join(remaining)
    if not rec["state"]["done"]:
        return None
    _MOUNT_TESTS.pop(path, None)
    return rec["state"]["mounted"]


def journal_tail(config, unit, most=None):
    """" Last journal lines: …" of a unit, secrets masked, or "" (switched off by checks.service_journal_lines: 0,
    nothing to read, no right to the journal). Asked only when a new report is made."""
    try:
        count = int((config.get('checks') or {}).get('service_journal_lines', 5))
    except (TypeError, ValueError):
        count = 5
    count = min(count, most or 20)
    if count <= 0:
        return ""
    try:
        proc = subprocess.run(["journalctl", "--unit=%s" % unit, "-n", str(count), "--no-pager", "-q", "-o", "cat"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                              errors="backslashreplace", timeout=10)
        lines = [redact_bounded(line.strip())[:200] for line in proc.stdout.splitlines()[-count:] if line.strip()]
    except Exception:                       # noqa: BLE001 - the report goes without them
        return ""
    return " Last journal lines: " + " | ".join(lines) if lines else ""


def _is_active(names):
    """{name: state} of systemd units, asked in one call. When that fails or the answer does not fit, one by one; a unit
    whose question runs out of time is left out, and after the second such one the rest is not asked."""
    def ask(units):
        result = subprocess.run(["systemctl", "is-active"] + units, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, errors="backslashreplace", timeout=10)
        return result.stdout.split()

    try:
        states = ask(names)
        if len(states) == len(names):
            return dict(zip(names, states))
    except subprocess.TimeoutExpired:
        pass
    out, late = {}, 0
    for name in names:
        try:
            out[name] = " ".join(ask([name]))
        except subprocess.TimeoutExpired:
            late += 1
            print(f"[-] systemctl did not answer about service '{name}'.", flush=True)
            if late > 1:
                break
    return out


def _not_found(names):
    """The names of which systemd knows no unit. `is-active` says "inactive" for them, the same as for a stopped one."""
    if not names:
        return set()
    try:
        result = subprocess.run(["systemctl", "show", "-p", "LoadState"] + names, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
                                timeout=10)
    except (OSError, subprocess.SubprocessError):
        return set()
    states = [line.split("=", 1)[1] for line in result.stdout.splitlines() if line.startswith("LoadState=")]
    if len(states) != len(names):                # the answers cannot be told apart
        return set()
    return {name for name, state in zip(names, states) if state == "not-found"}


class ServicesChecks:
    @register_check(10)
    def check_services(self):
        events = []
        services = self.config.get('checks', {}).get('services', [])
        if not services:
            return events
        
        confirm_threshold = self.config.get('checks', {}).get('service_confirm_count', 2)
        services, events = config_entries(self, "checks.services", services, "name")
        if not services:
            return events
        states = _is_active([str(svc['name']) for svc in services])
        missing = _not_found([name for name, state in states.items() if state == "inactive"])
        for svc in services:
            name = svc['name']
            severity = norm_severity(svc.get('severity'), 'CRITICAL')
            state_key = f"service:{name}"

            state = states.get(str(name))
            if state is None:
                continue                     # not known this time: neither a finding nor its end
            # A transient state (a oneshot service started by a timer is
            # "activating" for a moment) is not an outage. BUT a service in a
            # crash/restart loop stays in "activating (auto-restart)" forever —
            # if the transient state were always ignored, a real outage would
            # vanish. So only transient_limit checks in a row are tolerated.
            trans_key = f"transient:{name}"
            if state in ("activating", "deactivating", "reloading", "refreshing"):
                self.flap_counts[trans_key] = self.flap_counts.get(trans_key, 0) + 1
                limit = int(svc.get('transient_limit',
                            self.config.get('checks', {}).get('service_transient_limit', 5)))
                if self.flap_counts[trans_key] < limit:
                    continue
            else:
                self.flap_counts[trans_key] = 0
            # A stopped unit is fine unless the entry says it has to run.
            healthy = ["active"] if svc.get('expect') == 'active' else ["active", "inactive"]
            if str(name) in missing:
                state = "not-found"
            current_status = severity if state not in healthy else "OK"

            svc_threshold = svc.get('confirm_count', confirm_threshold)
            if current_status != "OK":
                self.flap_counts[state_key] = self.flap_counts.get(state_key, 0) + 1
                if self.flap_counts[state_key] < svc_threshold:
                    continue
            else:
                self.flap_counts[state_key] = 0

            if state == "not-found":
                current_status = "WARNING"
                msg = (f"Service '{name}' listed in checks.services does not exist on this machine. Correct the name or "
                       f"remove it from the list.")
            elif current_status != "OK":
                msg = f"Systemd service '{name}' shifted to unexpected state: {state}."
            else:
                msg = f"Service '{name}' is back to normal configuration matrix."

            if self.should_report(state_key, msg):
                if current_status != "OK" and state != "not-found":
                    msg += journal_tail(self.config, name)      # after the comparison: the lines change all the time
                events.append({
                    "plugin": "agent_services_monitor",
                    "target": name,
                    "status": current_status,
                    "message": msg
                })
        return events

    @register_check(20)
    def check_mounts(self):
        events = []
        mounts = self.config.get('checks', {}).get('mounts', [])
        if not mounts:
            return events

        # 5 s was not enough: network mounts under load answer slower and were
        # reported as hung. Tests of all mounts run concurrently, so the whole
        # check takes at most this limit.
        timeout = float(self.config.get('checks', {}).get('mount_timeout_seconds', 30))
        mounts, events = config_entries(self, "checks.mounts", mounts, "path")
        for mnt in mounts:
            _run_mount_test(mnt['path'])

        for mnt in mounts:
            path = mnt['path']
            severity = norm_severity(mnt.get('severity'), 'CRITICAL')
            state_key = f"mount:{path}"

            result = _mount_result(path, timeout)

            if result is None:
                # The mount is present but does not answer. Reported separately
                # from a missing mount: cause and remedy differ.
                current_status = severity
                msg = (f"Storage path '{path}' did not respond within {timeout:g}s "
                       f"— mount is present but hung.")
            elif not result:
                current_status = severity
                msg = f"Storage path '{path}' is missing or detached from file system matrix."
            else:
                current_status = "OK"
                msg = f"Storage path '{path}' re-attached successfully."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_mounts_monitor",
                    "target": path,
                    "status": current_status,
                    "message": msg
                })
        return events
