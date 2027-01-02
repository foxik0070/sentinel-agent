"""Kernel-level checks: OOM killer, zombies, I/O hangs, taint."""
import os, re, subprocess, time
from collections import Counter

from checks import privileged, procfs, register_check
from checks.decoy import in_container

# In a container this file belongs to its own cgroup (the root cgroup of a real host has none).
CGROUP_MEMORY_EVENTS = "/sys/fs/cgroup/memory.events"
_DMESG_TRIES, _DMESG_RETRY_SEC = 3, 3600

# Where the kernel keeps the parent of a vfork() until the child ends or runs another program (names of old and new
# kernels; ps leaves out leading underscores).
VFORK_WAIT = re.compile(r"_*(?:kernel_clone|do_fork|wait_for_vfork_done)\b")

# Taint bits ignored by default: out-of-tree module (12), unsigned module (13)
# and the auxiliary flag (16). On hosts with vendor drivers (GPU, network
# adapters) they are permanent and do not indicate anything wrong.
_DEFAULT_TAINT_IGNORE_BITS = [12, 13, 16]

_TAINT_BITS = {
    0: "proprietary module", 1: "forced module load", 2: "unsafe SMP",
    3: "forced rmmod", 4: "MCE hardware error", 5: "bad page",
    6: "user-forced taint", 7: "process died recently", 8: "ACPI table overridden",
    9: "kernel warning issued", 10: "staging driver", 11: "firmware bug workaround",
    12: "out-of-tree module", 13: "unsigned module", 14: "soft lockup",
    15: "live patched", 16: "auxiliary", 17: "struct randomization",
    18: "in-kernel test",
}


def _taint_bit_names(value: int) -> list:
    """Names of the set bits — the numeric value alone is unreadable."""
    return [f"bit{b} ({_TAINT_BITS.get(b, 'unknown')})"
            for b in range(32) if value >> b & 1]



def _without_vfork(stuck):
    """`stuck` without the processes that only wait for their own child after vfork(): any user can keep one there
    and give it any name. Where a process waits only root sees; what cannot be told stays. So does a parent whose
    child is itself stuck (a program started from a dead network mount)."""
    argv = ["ps", "-eo", "pid,ppid,wchan:32"]
    try:
        answer = privileged("command", args={"argv": argv})
        out = answer["out"] if answer else subprocess.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace",
            timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return stuck
    parent, idle = {}, set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] in stuck:
            parent[parts[0]] = parts[1]
            if VFORK_WAIT.match(parts[2]):
                idle.add(parts[0])
    for pid in [p for p in stuck if p not in idle]:
        while parent.get(pid) in idle:
            pid = parent[pid]
            idle.discard(pid)
    return {pid: name for pid, name in stuck.items() if pid not in idle}


def _process_states():
    """[(state, pid, parent, name)] of all processes. Read from /proc, not from `ps`: the one of procps 4 opens the
    environment of every process, and an audit rule on refused access then writes a record for each of them, every cycle.
    Only where /proc is restricted for this account the root helper runs `ps`."""
    rows = []
    if os.geteuid() != 0 and procfs.restricted():
        ps = subprocess.run(["ps", "-eo", "state,pid,ppid,comm"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            universal_newlines=True, errors="backslashreplace", timeout=10)
        for line in ps.stdout.splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4 and parts[1].isdigit():
                rows.append(tuple(parts))
        if ps.returncode or getattr(ps, "cut", False) is True or not any(r[1] == "1" for r in rows):    # stopped, or only our own processes: not "all is well"
            raise RuntimeError("the list of all processes is not available")
        return rows
    for pid in procfs.pids():
        try:
            head, _, rest = procfs.read(pid, "stat").rpartition(")")
            state, parent = rest.split(None, 2)[:2]
        except (OSError, ValueError):
            continue                                  # ended meanwhile
        name = head.partition("(")[2]
        rows.append((state, pid, parent, "".join(c if c.isprintable() else "?" for c in name)))    # its owner chose it
    return rows


class KernelChecks:
    OOM_REGEX = r"(Out of memory: Kill process|Killed process \d+ \(.+?\) total-vm)"

    def _oom_event(self, kill_count):
        state_key = "kernel:oom_events"
        if kill_count > 0:
            # everything of the last day: the next kill must not replace the earlier ones
            before = self.events_shown[state_key].get("count", 0) if self.event_shown(state_key) else 0
            _, ids = self.note_event(state_key)
            total = self.events_shown[state_key]["count"] = before + kill_count
            msg = f"Kernel Architecture Error! Out-Of-Memory (OOM) killer context triggered. {total} processes terminated."
            self.last_reported_states[state_key] = msg
            return [{
                "plugin": "agent_kernel_oom_monitor",
                "target": "oom_killer",
                "status": "CRITICAL",
                "message": msg,
                "event_ids": ids
            }]
        msg = "Kernel memory allocation subsystems operating within safe structural limits."
        if not self.event_shown(state_key) and self.should_report(state_key, msg):
            return [{
                "plugin": "agent_kernel_oom_monitor",
                "target": "oom_killer",
                "status": "OK",
                "message": msg
            }]
        return []

    @staticmethod
    def _cgroup_oom_kills():
        """Processes of this container killed by any OOM killer since it started, or None."""
        try:
            with open(CGROUP_MEMORY_EVENTS) as f:
                return int(dict(line.split() for line in f)["oom_kill"])
        except (OSError, ValueError, KeyError):
            return None

    def _dmesg_failed(self):
        """Gives up after a few failures in a row: asks once an hour from then on and says so once."""
        self._dmesg_failures = getattr(self, "_dmesg_failures", 0) + 1
        if self._dmesg_failures < _DMESG_TRIES:
            return []
        self._dmesg_retry_at = time.monotonic() + _DMESG_RETRY_SEC
        msg = ("OOM kills are not monitored on this host: neither the kernel journal nor dmesg can be read "
               "(usual in containers). Watch for OOM kills on the virtualization host.")
        if not self.should_report("kernel:oom_events", msg):
            return []
        return [{"plugin": "agent_kernel_oom_monitor", "target": "oom_killer", "status": "INFO", "message": msg}]

    @register_check(130)
    def check_oom_killer_events(self):
        """OOM kill detection. Primary: journal cursor (exact, survives ring buffer
        rotation and agent restarts). Fallback: dmesg count delta (non-systemd hosts).
        A container has no kernel log of its own: there the counter of its cgroup is read instead."""
        events = []
        if not self.config.get('checks', {}).get('kernel', {}).get('monitor_oom', False):
            return events

        if in_container():
            count = self._cgroup_oom_kills()
            if count is not None:
                last = getattr(self, "oom_cgroup_kills", None)
                self.oom_cgroup_kills = count
                if last is None:
                    return events
                # a smaller number: the container was restarted and counts from zero
                return self._oom_event(count - last if count >= last else count)

        # --- Primary: kernel journal with persistent cursor ---
        cursor_file = os.path.join(os.path.dirname(self.state_file) or "/var/lib/sentinel", "oom_journal.cursor")
        try:
            if not os.path.exists(cursor_file):
                if self.dry:
                    return events
                os.makedirs(os.path.dirname(cursor_file), exist_ok=True)
                init_proc = subprocess.run(
                    ["journalctl", "-k", "-n", "1", "-o", "cat", f"--cursor-file={cursor_file}"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30
                )
                if init_proc.returncode == 0 and os.path.exists(cursor_file):
                    return events  # cursor initialized; deltas count from next cycle
                raise RuntimeError("journal cursor initialization failed")

            proc = subprocess.run(
                ["journalctl", "-k", "-o", "cat", self._cursor_option(cursor_file), "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=30
            )
            if proc.returncode != 0:
                raise RuntimeError(f"journalctl exited {proc.returncode}")

            new_kills = len(re.findall(self.OOM_REGEX, proc.stdout, re.IGNORECASE))
            return self._oom_event(new_kills)
        except Exception:
            pass  # journal unavailable - fall through to dmesg counting

        # --- Fallback: dmesg occurrence count delta ---
        if time.monotonic() < getattr(self, "_dmesg_retry_at", 0):
            return events
        try:
            proc = subprocess.run(["dmesg"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, errors="backslashreplace", timeout=10)
            if proc.returncode != 0:
                return self._dmesg_failed()
            self._dmesg_failures = 0
            current_count = len(re.findall(self.OOM_REGEX, proc.stdout, re.IGNORECASE))

            if not self.oom_initialized:
                self.last_oom_count = current_count
                self.oom_initialized = True
                return events

            new_kills = max(0, current_count - self.last_oom_count)
            self.last_oom_count = current_count
            return self._oom_event(new_kills)
        except Exception as e:
            print(f"[-] OOM ring buffer tracking failure: {e}")
            return self._dmesg_failed()
        return events

    @register_check(140)
    def check_zombie_processes(self):
        events = []
        kernel_config = self.config.get('checks', {}).get('kernel', {})
        if not kernel_config.get('monitor_zombies', False):
            return events

        max_zombies = kernel_config.get('max_zombies', 5)
        # A short peak (containers starting and stopping) is gone within a minute or two: reported only when the
        # limit is reached in this many cycles in a row.
        try:
            cycles = max(1, int(kernel_config.get('zombie_cycles', 3)))
        except (TypeError, ValueError):
            cycles = 3
        try:
            rows = _process_states()
            names = {pid: name for _state, pid, _parent, name in rows}
            parents = [parent for state, _pid, parent, _name in rows if state == "Z"]
            zombie_count = len(parents)

            state_key = "kernel:zombies"
            if zombie_count >= max_zombies:
                self._zombie_cycles = getattr(self, "_zombie_cycles", 0) + 1
                if self._zombie_cycles < cycles:
                    return events
                current_status = "WARNING"
                msg = "Defunct process accumulation detected. System contains multiple uncleaned zombie tasks."
            else:
                self._zombie_cycles = 0
                current_status = "OK"
                msg = "Process lifecycle management execution context is clear."

            if self.should_report(state_key, msg):
                full_msg = f"{msg} Active Defunct Count: {zombie_count} (Limit: {max_zombies})."
                if current_status == "WARNING":
                    top = Counter(parents).most_common(3)
                    full_msg += " Parent processes: " + ", ".join(
                        f"{names.get(ppid, 'unknown')} (PID {ppid}): {n}" for ppid, n in top) + "."
                events.append({
                    "plugin": "agent_process_zombie_monitor",
                    "target": "process_table",
                    "status": current_status,
                    "message": full_msg
                })
        except Exception as e:
            print(f"[-] Zombie tracking utility execution exception: {e}")
        return events

    @register_check(180)
    def check_uninterruptible_processes(self):
        events = []
        if not self.config.get('checks', {}).get('kernel', {}).get('monitor_io_hangs', False):
            return events

        try:
            waiting = {pid: name for state, pid, _parent, name in _process_states() if state == "D"}
            # Kernel threads wait like this for a moment all the time: only one still waiting in the next round is stuck.
            before, self._io_waiting = getattr(self, "_io_waiting", None), waiting
            if before is None:
                return events           # the first round after a start: an OK would close a finding that still lasts
            stuck = {pid: name for pid, name in waiting.items() if before.get(pid) == name}
            if len(stuck) >= 2:
                stuck = _without_vfork(stuck)
            d_processes = [f"{name} (PID: {pid})" for pid, name in stuck.items()]

            state_key = "kernel:io_hang"
            if len(d_processes) >= 2:
                current_status = "CRITICAL"
                msg = f"I/O Hang Detected! Processes stuck in uninterruptible sleep: {', '.join(d_processes)}"
            else:
                current_status = "OK"
                msg = "Storage Subsystem and kernel I/O pipelines executing cleanly."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_kernel_io_monitor",
                    "target": "process_scheduler",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] D-state tracking exception: {e}")
        return events

    @register_check(200)
    def check_kernel_taint(self):
        events = []
        if not self.config.get('checks', {}).get('kernel', {}).get('monitor_taint', False):
            return events

        if in_container():
            msg = "Not judged in a container: the kernel belongs to the host."
            if self.should_report("kernel:taint_status", msg):
                events.append({"plugin": "agent_kernel_taint_monitor", "target": "core_kernel", "status": "OK",
                               "message": msg})
            return events

        taint_path = "/proc/sys/kernel/tainted"
        if os.path.exists(taint_path):
            try:
                with open(taint_path, 'r') as stream:
                    taint_value = int(stream.read().strip())

                # Bits that mean nothing on this machine. Vendor drivers
                # (out-of-tree, unsigned) taint the kernel permanently and
                # expectedly; it never resolves, so the report would repeat
                # forever and drown what really matters: MCE, a bad memory
                # page, a soft lockup.
                ignored = self.config.get('checks', {}).get('kernel', {}).get(
                    'taint_ignore_bits', _DEFAULT_TAINT_IGNORE_BITS)
                mask = 0
                for b in ignored or []:
                    try:
                        mask |= 1 << int(b)
                    except (TypeError, ValueError):
                        continue
                significant = taint_value & ~mask

                state_key = "kernel:taint_status"
                if significant != 0:
                    current_status = "WARNING"
                    names = ", ".join(_taint_bit_names(significant)) or "?"
                    msg = (f"Kernel status flag is TAINTED (Value: {taint_value}, "
                           f"significant: {significant} — {names}). Subsystems might be unstable "
                           f"or non-free modules/MCE hardware errors occurred.")
                else:
                    current_status = "OK"
                    msg = ("Kernel execution context is pristine and untainted."
                           if taint_value == 0 else
                           f"Kernel is tainted (Value: {taint_value}), but only by expected flags.")

                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_kernel_taint_monitor",
                        "target": "core_kernel",
                        "status": current_status,
                        "message": msg
                    })
            except Exception as e:
                print(f"[-] Kernel taint abstraction check failure: {e}")
        return events
