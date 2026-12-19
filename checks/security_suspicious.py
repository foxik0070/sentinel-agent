"""Security checks: suspicious activity - processes, critical file changes,
keys and persistence (mixin of SecurityChecks)."""
import os, re, subprocess, time

from checks import defer_heavy, register_check
from checks.security_common import _change_messages, _key_fingerprints


class SuspiciousChecks:
    TMP_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")

    # Deleted binaries under these prefixes are normal after package upgrades;
    # anywhere else (typically /home, /root, /var) it signals a self-deleting payload.
    SYSTEM_EXEC_PREFIXES = ("/usr/", "/opt/", "/lib", "/bin/", "/sbin/", "/snap/", "/nix/")

    MINER_NAMES = {"xmrig", "xmr-stak", "minerd", "cpuminer", "kinsing", "kdevtmpfsi"}

    REVSHELL_PATTERNS = [
        # /dev/tcp alone is not a shell: `echo > /dev/tcp/host/22` tests whether
        # a port is open. A shell also needs the socket as INPUT or an
        # interactive shell — otherwise ordinary reachability tests were reported.
        r">&\s*/dev/(tcp|udp)/",
        r"/dev/(tcp|udp)/\S+\s+0>&1",
        r"\b(ba|z|da)?sh\s+-i\b.*/dev/(tcp|udp)/",
        r"0<&\s*\d+.*/dev/(tcp|udp)/|/dev/(tcp|udp)/.*0<&\s*\d+",
        r"\bnc(at)?\b.*\s-e\s",
        r"\bsocat\b.*\bexec\b",
        r"pty\.spawn",
        r"\bsh -i\b.*\d+\.\d+\.\d+\.\d+",
        # perl reverse shell: perl -e '...socket...exec...'
        r"perl\b.*-e.*socket.*(exec|/bin/sh)",
        # php reverse shell: php -r 'fsockopen ... exec'
        r"php\b.*-r.*fsockopen",
        # ruby reverse shell: ruby -rsocket ... TCPSocket ... exec
        r"ruby\b.*(-rsocket|TCPSocket).*exec",
        # python socket-based shell without pty.spawn
        r"python[0-9.]*\b.*-c.*socket.*(subprocess|/bin/sh|/bin/bash)",
        # bash /dev/tcp redirect via exec
        r"exec\s+\d+<>/dev/tcp/",
        # msfvenom / meterpreter staging artifacts
        r"\b(msfvenom|meterpreter)\b",
    ]

    def _scan_suspicious_processes(self):
        """Walks /proc for processes executing from tmp dirs, known miners and reverse-shell patterns."""
        findings = []
        # User-defined allowlist of substrings; a process whose cmdline or exe
        # matches is skipped (e.g. a legitimate CI runner script under /tmp).
        ignore = self.config.get('checks', {}).get('security', {}).get('suspicious_ignore', [])
        for pid in os.listdir('/proc'):
            if not pid.isdigit() or int(pid) == os.getpid():
                continue
            base = f"/proc/{pid}"
            try:
                with open(f"{base}/comm", 'r') as f:
                    comm = f.read().strip()
                with open(f"{base}/cmdline", 'rb') as f:
                    cmdline = f.read().replace(b'\x00', b' ').decode(errors='replace').strip()
            except Exception:
                continue  # process vanished mid-scan
            if any(pat and pat in cmdline for pat in ignore):
                continue
            try:
                exe = os.readlink(f"{base}/exe")
            except Exception:
                exe = ""

            deleted = exe.endswith(" (deleted)")
            exe_path = exe[:-len(" (deleted)")] if deleted else exe

            if exe_path.startswith(self.TMP_EXEC_DIRS):
                findings.append(f"'{comm}' (PID {pid}) executing from temp dir: {exe}")
            elif exe_path.startswith("/memfd:") or exe_path.startswith("memfd:"):
                findings.append(f"fileless (memfd) executable '{comm}' (PID {pid}): {exe}")
            elif deleted and exe_path and not exe_path.startswith(self.SYSTEM_EXEC_PREFIXES):
                findings.append(f"'{comm}' (PID {pid}) running from deleted binary: {exe} (self-deleting payload?)")
            elif comm in self.MINER_NAMES:
                findings.append(f"known cryptominer process '{comm}' (PID {pid})")
            elif cmdline and any(re.search(p, cmdline) for p in self.REVSHELL_PATTERNS):
                findings.append(f"reverse-shell pattern in '{comm}' (PID {pid}): {cmdline[:100]}")
        return findings

    @register_check(50)
    def check_suspicious_activity(self):
        """Detects suspicious user behavior and processes: critical file tampering
        (Dirty COW/Dirty Pipe footprint), rogue UID 0 accounts, processes running
        from temp dirs / miners / reverse shells, and SUID binaries in temp dirs."""
        events = []
        if not self.config.get('checks', {}).get('security', {}).get('monitor_suspicious', False):
            return events

        # --- 1. Critical file integrity (event-style, like OOM) ---
        current_hashes, pats = self._critical_hashes()
        changed = self._critical_changed(current_hashes, pats)
        if self.critical_files_initialized:
            self._fill_snapshots([c for c in current_hashes if current_hashes.get(c) == self.critical_file_hashes.get(c)])
        if not self.critical_files_initialized:
            self.critical_file_hashes = current_hashes
            self.critical_files_initialized = True
        else:
            state_key = "security:critical_files"
            items = self._describe_changes(changed) if changed else []
            self.critical_file_hashes = current_hashes if changed else self.critical_file_hashes
            if items:
                msg = "Critical system files changed: " + _change_messages(items)
                self.last_reported_states[state_key] = msg
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "critical_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": items},
                })
            else:
                msg = "Critical auth file integrity matches trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "critical_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1b. Persistence file integrity: authorized_keys + cron (event-style) ---
        events.extend(self.check_user_ssh_keys())
        persist_hashes = {p: self._hash_file(p) for p in self._collect_persistence_files()}
        if self.persistence_files_initialized:
            self._fill_snapshots([c for c in persist_hashes if persist_hashes.get(c) == self.persistence_file_hashes.get(c)])
        if not hasattr(self, '_root_keys'):
            # New: resolved through checks.security at call time, so patching
            # checks.security.ROOT_KEYS stays effective.
            from checks import security as _security
            self._root_keys = set(_key_fingerprints(_security.ROOT_KEYS))
        if not self.persistence_files_initialized:
            self.persistence_file_hashes = persist_hashes
            self.persistence_files_initialized = True
        else:
            changed = [p for p in set(persist_hashes) | set(self.persistence_file_hashes)
                       if persist_hashes.get(p) != self.persistence_file_hashes.get(p)]
            # The file of an account just added to the SSH key exceptions starts
            # being watched — that is not a file change, only a change of what we watch.
            newly_allowed = self._newly_allowed_paths()
            changed = [c for c in changed if not (c in newly_allowed and c not in self.persistence_file_hashes)]
            state_key = "security:persistence_files"
            items = self._describe_changes(changed) if changed else []
            if changed and not items:
                self.persistence_file_hashes = persist_hashes   # managed changes only
            if items:
                changed = [x["path"] for x in items]
                msg = "SSH keys / scheduled jobs changed: " + _change_messages(items)
                self._added_root_keys()   # move the root key baseline
                self.persistence_file_hashes = persist_hashes
                self.last_reported_states[state_key] = msg
                event = {
                    "plugin": "agent_security_suspicious_activity",
                    "target": "persistence_files",
                    "status": "WARNING",
                    "message": msg,
                    "code": "file_changed",
                    "params": {"files": items},
                }
                # Evidence is collected RIGHT AWAY: who was logged in, from where
                # and what was running disappears soon. Collection is read-only
                # and must not break reporting the finding itself, hence the try.
                ev_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('evidence', {}) or {})
                if ev_cfg.get('enabled', True):
                    try:
                        from checks import evidence as _ev
                        event["evidence"] = _ev.collect(
                            changed_paths=sorted(changed),
                            items=ev_cfg.get('collect'))
                    except Exception as e:
                        print(f"[-] Evidence collection failed: {e}", flush=True)

                # Automatic response. The default mode is dry_run, so nothing
                # runs until an administrator deliberately enables it. A failed
                # response must not break reporting the finding — hence the try.
                ar_cfg = (self.config.get('checks', {}).get('security', {})
                          .get('auto_response', {}) or {})
                if ar_cfg:
                    try:
                        from checks import response as _resp
                        usr = None
                        # Several changed paths of different kinds are possible.
                        # Keys are a stronger signal than cron, so when both
                        # changed, the keys decide. This used to be
                        # any('cron' in ...), which matched cron paths even
                        # when the change was about keys.
                        _keys = [c for c in changed if 'authorized_keys' in c]
                        trigger = ('persistence:authorized_keys' if _keys
                                    else 'persistence:cron')
                        # The user is taken from the same path that chose the trigger.
                        for _p in sorted(_keys or changed):
                            from checks.evidence import username_from_path
                            usr = username_from_path(_p)
                            if usr:
                                break
                        hist = getattr(self, 'response_history', [])
                        ok, reason = _resp.rate_ok(hist, self.hostname, ar_cfg)
                        if not ok:
                            event["auto_response"] = {'refused': reason}
                        else:
                            plan = _resp.build_plan(trigger, sorted(changed),
                                                    usr, self.hostname, ar_cfg)
                            # A reaction in `execute` mode may have to wait for an administrator (checks/approvals.py)
                            res = None
                            if _resp.mode_of(ar_cfg, plan.get('playbook')) == 'execute':
                                res = self.approval_gate('persistence', trigger, plan, ar_cfg)
                            if res is None:
                                res = _resp.apply_plan(
                                    plan, ar_cfg,
                                    reference=f"{self.hostname}|persistence_files")
                            event["auto_response"] = {'plan': plan, 'result': res}
                            if res.get('executed'):
                                hist.append((time.time(), self.hostname))
                    except Exception as e:
                        print(f"[-] Automatic response failed: {e}", flush=True)

                events.append(event)
            if not items:
                self.persistence_file_hashes = persist_hashes
                msg = "SSH authorized_keys and cron entries match trusted baseline."
                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "persistence_files",
                        "status": "OK",
                        "message": msg
                    })

        # --- 1c. LD_PRELOAD rootkit hook (persistent condition) ---
        try:
            preload_content = ""
            if os.path.exists('/etc/ld.so.preload'):
                with open('/etc/ld.so.preload', 'r') as f:
                    preload_content = f.read().strip()
            state_key = "security:ld_preload"
            current_status = "CRITICAL" if preload_content else "OK"
            msg = f"Userland rootkit suspected! /etc/ld.so.preload is active with: {preload_content[:200]}" if preload_content else "No system-wide LD_PRELOAD hooks present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "ld_preload",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] ld.so.preload check failure: {e}", flush=True)

        # --- 2. Rogue UID 0 accounts (persistent condition) ---
        try:
            rogue_uid0 = []
            with open('/etc/passwd', 'r') as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) >= 3 and parts[2] == '0' and parts[0] != 'root':
                        rogue_uid0.append(parts[0])
            state_key = "security:uid0_accounts"
            current_status = "CRITICAL" if rogue_uid0 else "OK"
            msg = f"Privilege escalation backdoor suspected! Non-root accounts with UID 0: {', '.join(rogue_uid0)}" if rogue_uid0 else "No unauthorized UID 0 accounts present."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "uid0_accounts",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] UID 0 account scan failure: {e}", flush=True)

        # --- 3. Suspicious processes (persistent condition) ---
        try:
            findings = self._scan_suspicious_processes()
            state_key = "security:susp_processes"
            current_status = "CRITICAL" if findings else "OK"
            msg = f"Suspicious process activity detected: {' | '.join(findings)}" if findings else "Process behavioral scan clean."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "processes",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Suspicious process scan failure: {e}", flush=True)

        # --- 4. SUID binaries in temp dirs (persistent condition) ---
        try:
            proc = subprocess.run(
                ["find", "/tmp", "/var/tmp", "/dev/shm", "-xdev", "-type", "f", "-perm", "-4000"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30
            )
            suid_files = [l for l in proc.stdout.splitlines() if l.strip()]
            state_key = "security:suid_tmp"
            current_status = "CRITICAL" if suid_files else "OK"
            msg = f"SUID binaries planted in temp dirs (exploit staging): {', '.join(suid_files)}" if suid_files else "No SUID binaries in temp dirs."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "suid_binaries",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] SUID temp dir scan failure: {e}", flush=True)

        # --- 5. System-wide SUID/SGID baseline (event-style, scanned every 10 cycles) ---
        # Kernel LPE exploits and package backdoors typically plant a SUID shell.
        # Full-filesystem find is too heavy for every cycle, hence the reduced cadence.
        try:
            if self.suid_cycle_counter % 10 == 0 and defer_heavy(self, 'suid_scan'):
                self.suid_cycle_counter -= 1  # busy host: -1 is not a scan turn, the increment below restores it
            if self.suid_cycle_counter % 10 == 0:
                current_suid = self._scan_suid_files()
                if not self.suid_baseline_initialized:
                    self.suid_baseline = current_suid
                    self.suid_baseline_initialized = True
                    print(f"[*] SUID/SGID baseline compiled: {len(current_suid)} files tracked.", flush=True)
                else:
                    new_files = sorted(current_suid - self.suid_baseline)
                    state_key = "security:suid_baseline"
                    if new_files:
                        msg = f"New SUID/SGID binaries appeared since baseline: {', '.join(new_files[:10])}{'...' if len(new_files) > 10 else ''}. Verify this was a legitimate package install (exploits plant SUID shells for persistence)."
                        self.suid_baseline = current_suid
                        self.last_reported_states[state_key] = msg
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "suid_baseline",
                            "status": "CRITICAL",
                            "message": msg
                        })
                    else:
                        self.suid_baseline = current_suid  # absorb removals silently
                        msg = "System-wide SUID/SGID inventory matches trusted baseline."
                        if self.should_report(state_key, msg):
                            events.append({
                                "plugin": "agent_security_suspicious_activity",
                                "target": "suid_baseline",
                                "status": "OK",
                                "message": msg
                            })
            self.suid_cycle_counter += 1
        except Exception as e:
            print(f"[-] SUID baseline scan failure: {e}", flush=True)

        # --- 6. sudo/su authentication failure burst (event-style, journal cursor) ---
        try:
            lines = self._journal_delta("auth_journal.cursor", ["-t", "sudo", "-t", "su"])
            if lines is not None:
                fails = [l for l in lines if re.search(
                    r"authentication failure|FAILED SU|NOT in sudoers|incorrect password attempt", l, re.IGNORECASE)]
                threshold = self.config.get('checks', {}).get('security', {}).get('sudo_fail_threshold', 3)
                state_key = "security:auth_failures"
                if len(fails) >= threshold:
                    sample = " | ".join(f.strip()[:90] for f in fails[:3])
                    msg = f"Privilege escalation attempts! {len(fails)} sudo/su authentication failures since last cycle. Samples: {sample}"
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "auth_failures",
                        "status": "WARNING",
                        "message": msg
                    })
                else:
                    msg = "Local sudo/su authentication activity within normal limits."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "auth_failures",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Auth failure journal scan error: {e}", flush=True)

        # --- 7. Promiscuous network interfaces (packet sniffing) ---
        try:
            promisc_ifaces = self._promisc_interfaces(
                self.config.get('checks', {}).get('security', {}).get('promisc_allowed') or ())
            state_key = "security:promisc"
            current_status = "WARNING" if promisc_ifaces else "OK"
            msg = f"Network interface(s) in promiscuous mode (possible packet sniffing): {', '.join(promisc_ifaces)}" if promisc_ifaces else "No network interfaces in promiscuous mode."
            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_security_suspicious_activity",
                    "target": "promisc_interfaces",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] Promiscuous mode check failure: {e}", flush=True)

        # --- 8. Kernel module baseline (rootkit / unexpected module load) ---
        try:
            current_modules = set()
            with open('/proc/modules', 'r') as f:
                for line in f:
                    name = line.split()
                    if name:
                        current_modules.add(name[0])
            state_key = "security:kernel_modules"
            if not self.module_baseline_initialized:
                self.module_baseline = current_modules
                self.module_baseline_initialized = True
            else:
                new_modules = sorted(current_modules - self.module_baseline)
                if new_modules:
                    msg = f"New kernel module(s) loaded since baseline: {', '.join(new_modules)}. Verify this was legitimate (LKM rootkits load as kernel modules)."
                    self.module_baseline = current_modules
                    self.last_reported_states[state_key] = msg
                    events.append({
                        "plugin": "agent_security_suspicious_activity",
                        "target": "kernel_modules",
                        "status": "WARNING",
                        "message": msg
                    })
                else:
                    self.module_baseline = current_modules  # absorb unloads silently
                    msg = "Loaded kernel module set matches trusted baseline."
                    if self.should_report(state_key, msg):
                        events.append({
                            "plugin": "agent_security_suspicious_activity",
                            "target": "kernel_modules",
                            "status": "OK",
                            "message": msg
                        })
        except Exception as e:
            print(f"[-] Kernel module baseline check failure: {e}", flush=True)

        return events
