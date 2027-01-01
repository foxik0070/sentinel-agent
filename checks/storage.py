"""Storage checks: capacity/inodes, RAID, SSD wearout, SMART health."""
import os, re, subprocess, threading, time

from checks import privileged, register_check


def _smartctl(flag, drive):
    """Output of `smartctl <flag> <drive>`, or "" on any failure. The device node is usually root:disk 0660 -
    without root, delegated to the helper (already allowed there, see root_helper.COMMANDS)."""
    if os.geteuid() != 0:
        answer = privileged("command", {"argv": ["smartctl", flag, drive]})
        return (answer or {}).get("out", "")
    try:
        proc = subprocess.run(["smartctl", flag, drive], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              universal_newlines=True, errors="backslashreplace", timeout=30)
    except FileNotFoundError:
        return ""
    return proc.stdout or ""


IMAGE_FILESYSTEMS = {"composefs", "squashfs", "erofs"}


def mount_fstype(path, mounts_files=("/proc/1/mounts", "/proc/mounts")):
    """Filesystem type of the mount that holds `path` (the longest matching mount point), or ''."""
    for mf in mounts_files:
        try:
            with open(mf, errors="backslashreplace") as f:
                lines = f.readlines()
            break
        except OSError:
            continue
    else:
        return ""
    best, kind = -1, ""
    real = os.path.realpath(path)
    for line in lines:
        p = line.split()
        if len(p) < 3:
            continue
        mp = p[1].replace("\\040", " ")
        if (real == mp or real.startswith(mp.rstrip("/") + "/") or mp == "/") and len(mp) > best:
            best, kind = len(mp), p[2]
    return kind


# Capacity probes still running, by path. Like the mount tests in services.py: a call on a dead network mount blocks and
# cannot be stopped, so it runs in a thread and no second one is started while it hangs.
_PROBES = {}


def _probe(path):
    out = {"exists": os.path.exists(path)}
    if out["exists"]:
        out["fstype"] = mount_fstype(path)
        out["st"] = os.statvfs(path)
    return out


def probe_paths(paths, timeout):
    """{path: {"exists", "fstype", "st"}}, None for a path that does not answer, an exception for one that failed. All
    of them together take at most `timeout` seconds, and one that hangs since an earlier call is not waited for."""
    for path in paths:
        if path in _PROBES:
            continue
        rec = {"since": time.monotonic(), "result": None}

        def run(path=path, rec=rec):
            try:
                rec["result"] = _probe(path)
            except Exception as e:  # noqa: BLE001 - told by the caller
                rec["result"] = e

        rec["thread"] = threading.Thread(target=run, name="capacity-%s" % path, daemon=True)
        _PROBES[path] = rec
        rec["thread"].start()
    out = {}
    for path in paths:
        rec = _PROBES.get(path)
        if rec is None:                              # the same path twice
            continue
        rec["thread"].join(max(0, timeout - (time.monotonic() - rec["since"])))
        out[path] = rec["result"]
        if rec["result"] is not None:
            del _PROBES[path]
    return out


# SMART attributes whose normalised VALUE is the remaining life in percent; the first one a drive has counts.
_LIFE_ATTRS = ("Media_Wearout_Indicator", "Remaining_Lifetime_Perc", "Wearout_Linear", "Wear_Leveling_Count",
               "Percent_Lifetime_Remain", "SSD_Life_Left")


def sata_life_left(smart_output):
    for attr in _LIFE_ATTRS:
        match = re.search(attr + r".*?\s+(\d+)(?=\s|$)", smart_output)
        if match:
            return int(match.group(1))
    return None


class StorageChecks:
    @register_check(90)
    def check_storage_capacity(self):
        events = []
        storage_config = self.config.get('checks', {}).get('storage', {})
        if not storage_config.get('enabled', False):
            return events

        paths = storage_config.get('paths', [])
        warn_pct = storage_config.get('warn_percent', 85)
        crit_pct = storage_config.get('crit_percent', 95)

        skip_images = not storage_config.get('include_image_filesystems', False)
        timeout = float(self.config.get('checks', {}).get('mount_timeout_seconds', 30))
        for path, probe in probe_paths(paths, timeout).items():
            if probe is None:
                msg = f"Storage target '{path}' does not answer (a hung network mount?), its capacity is not known."
                if self.should_report(f"storage:space:{path}", msg):
                    events.append({"plugin": "agent_storage_capacity_monitor", "target": path, "status": "WARNING",
                                   "message": msg})
                continue
            if isinstance(probe, Exception):
                print(f"[-] Storage capacity collection failure for {path}: {probe}")
                continue
            if not probe["exists"]:
                continue
            # A read-only system image (composefs on ostree systems such as Bazzite/Silverblue, squashfs, erofs) is
            # full by construction: reporting it as "100 % used" is noise, not a finding.
            if skip_images and probe["fstype"] in IMAGE_FILESYSTEMS:
                continue
            try:
                st = probe["st"]
                total_bytes = st.f_blocks * st.f_frsize
                free_bytes = st.f_bavail * st.f_frsize
                used_pct = ((total_bytes - free_bytes) / total_bytes) * 100 if total_bytes > 0 else 0

                total_inodes = st.f_files
                free_inodes = st.f_favail
                used_inode_pct = ((total_inodes - free_inodes) / total_inodes) * 100 if total_inodes > 0 else 0

                max_pct = max(used_pct, used_inode_pct)
                state_key = f"storage:space:{path}"
                current_status = self.threshold_status(state_key, max_pct, warn_pct, crit_pct, storage_config)
                if current_status == "CRITICAL":
                    msg = f"Storage target '{path}' has exceeded critical capacity threshold."
                elif current_status == "WARNING":
                    msg = f"Storage target '{path}' has exceeded warning capacity threshold."
                else:
                    msg = f"Storage target '{path}' capacity matrix safely inside baseline boundaries."

                if self.should_report(state_key, msg):
                    full_msg = f"{msg} Space Used: {used_pct:.1f}%, Inodes Used: {used_inode_pct:.1f}%."
                    events.append({
                        "plugin": "agent_storage_capacity_monitor",
                        "target": path,
                        "status": current_status,
                        "message": full_msg
                    })
            except Exception as e:
                print(f"[-] Storage capacity collection failure for {path}: {e}")
        return events

    @register_check(100)
    def check_raid_arrays(self):
        events = []
        storage_config = self.config.get('checks', {}).get('storage', {})
        if not storage_config.get('monitor_raid', False):
            return events

        if self.is_virtual:
            return events

        if not os.path.exists("/proc/mdstat"):
            return events

        try:
            with open("/proc/mdstat", "r") as stream:
                content = stream.read()

            state_key = "storage:mdadm_raid"
            # an array that was not assembled has no [UU] at all; an "external" container (IMSM) is inactive by design
            inactive = re.findall(r"^(md\S*) : inactive\b.*\n(?!.*external:)", content, re.MULTILINE)
            faulty = re.findall(r"^(md\S*) : .*\(F\)", content, re.MULTILINE)
            if inactive:
                current_status = "CRITICAL"
                msg = "RAID Matrix Alert! Arrays not running (inactive): %s." % ", ".join(inactive)
            elif re.search(r"\[U*_[U_]*\]", content) or "degraded" in content.lower():     # [U_]; array names have "_" too
                current_status = "CRITICAL"
                msg = "RAID Matrix Alert! Degraded disk arrays detected in infrastructure layers."
            elif faulty:
                current_status = "WARNING"
                msg = "RAID Matrix Warning. Failed members in arrays: %s." % ", ".join(faulty)
            elif "resync" in content.lower() or "recovery" in content.lower():
                current_status = "WARNING"
                msg = "RAID Matrix Warning. Active reconstruction/resync operations identified."
            else:
                current_status = "OK"
                msg = "All detected software RAID arrays running in healthy synchronized configuration matrix."

            if self.should_report(state_key, msg):
                events.append({
                    "plugin": "agent_raid_monitor",
                    "target": "mdadm_arrays",
                    "status": current_status,
                    "message": msg
                })
        except Exception as e:
            print(f"[-] RAID health parser exception: {e}")
        return events

    @register_check(110)
    def check_ssd_wearout(self):
        events = []
        storage_config = self.config.get('checks', {}).get('storage', {})
        if not storage_config.get('monitor_wearout', False):
            return events

        if self.is_virtual:
            return events

        drives = []
        try:
            for d in os.listdir("/sys/block/"):
                if re.match(r'^(sd[a-z]+|nvme\d+n\d+)$', d):
                    drives.append(f"/dev/{d}")
        except Exception:
            return events

        for drive in drives:
            stdout = _smartctl("-A", drive)
            try:
                # smartctl returns bit flags — often non-zero for USB drives
                # even when it read the data. Such a drive used to be skipped
                # and nobody reported its bad sectors.
                if not stdout.strip():
                    continue

                wearout_pct = None
                if "nvme" in drive:
                    match = re.search(r"Percentage Used:\s+(\d+)%", stdout)
                    if match:
                        wearout_pct = 100 - int(match.group(1))
                else:
                    wearout_pct = sata_life_left(stdout)

                # Pending/reallocated sectors predict failure earlier than overall SMART health.
                events.extend(self._check_drive_sectors(drive, stdout))

                if wearout_pct is None:
                    continue

                state_key = f"storage:wearout:{drive}"
                if wearout_pct <= 10:
                    current_status = "CRITICAL"
                    msg = "Hardware wearout emergency! Drive lifespan approaching critical depletion state."
                elif wearout_pct <= 20:
                    current_status = "WARNING"
                    msg = "Hardware wearout alert. Drive lifespan falling below safety parameters."
                else:
                    current_status = "OK"
                    msg = "Drive silicon cells endurance profile structurally sound."

                if self.should_report(state_key, msg):
                    full_msg = f"{msg} Remaining Life Estimate: {wearout_pct}%."
                    events.append({
                        "plugin": "agent_ssd_wearout_monitor",
                        "target": drive,
                        "status": current_status,
                        "message": full_msg
                    })
            except Exception as e:
                print(f"[-] SMART query abstraction error for {drive}: {e}")
        return events

    def _check_drive_sectors(self, drive, smart_output):
        """Parses reallocated / pending / uncorrectable sector counts from smartctl -A.
        A non-zero raw value is an early hardware-failure signal (SATA and NVMe)."""
        events = []
        # SATA SMART attribute lines: raw value is the last whitespace-separated field.
        sata_attrs = {
            "Reallocated_Sector_Ct": "reallocated sectors",
            "Current_Pending_Sector": "pending sectors",
            "Offline_Uncorrectable": "uncorrectable sectors",
        }
        findings = []
        for attr, label in sata_attrs.items():
            m = re.search(rf"^\s*\d+\s+{attr}\b.*?(\d+)\s*$", smart_output, re.MULTILINE)
            if m and int(m.group(1)) > 0:
                findings.append(f"{int(m.group(1))} {label}")
        # NVMe SMART/Health section uses named fields.
        for field, label in (("Media and Data Integrity Errors", "media/data integrity errors"),):
            m = re.search(rf"{re.escape(field)}:\s*([\d,]+)", smart_output)
            if m:
                val = int(m.group(1).replace(",", ""))
                if val > 0:
                    findings.append(f"{val} {label}")

        state_key = f"storage:sectors:{drive}"
        if findings:
            current_status = "CRITICAL"
            msg = f"Drive '{drive}' reports failing sectors: {', '.join(findings)}. Back up and replace the drive - failure is imminent."
        else:
            current_status = "OK"
            msg = f"Drive '{drive}' sector health clean (no reallocated/pending/uncorrectable sectors)."

        if self.should_report(state_key, msg):
            events.append({
                "plugin": "agent_ssd_wearout_monitor",
                "target": f"{drive}:sectors",
                "status": current_status,
                "message": msg
            })
        return events

    @register_check(120)
    def check_disk_health(self):
        """SMART overall health check for physical drives. Skipped on virtual machines."""
        events = []
        if not self.config.get('checks', {}).get('storage', {}).get('monitor_disk_health', False):
            return events
        if self.is_virtual:
            return events

        drives = []
        try:
            for d in os.listdir("/sys/block/"):
                if re.match(r'^sd[a-z]+$', d) or re.match(r'^nvme\d+n\d+$', d) or re.match(r'^hd[a-z]$', d):
                    drives.append(f"/dev/{d}")
        except Exception:
            return events

        for drive in drives:
            output = _smartctl("-H", drive)
            try:
                state_key = f"storage:health:{drive}"

                if "FAILED" in output:
                    current_status = "CRITICAL"
                    msg = f"SMART health FAILED for drive '{drive}'! Possible imminent hardware failure."
                elif "PASSED" in output or "OK" in output:
                    current_status = "OK"
                    msg = f"Drive '{drive}' SMART health check passed."
                else:
                    continue  # SMART not supported or inconclusive

                if self.should_report(state_key, msg):
                    events.append({
                        "plugin": "agent_disk_health_monitor",
                        "target": drive,
                        "status": current_status,
                        "message": msg
                    })
            except Exception as e:
                print(f"[-] SMART health check error for {drive}: {e}", flush=True)
        return events
