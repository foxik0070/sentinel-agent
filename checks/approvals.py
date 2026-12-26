"""Reactions that wait for a person (A18).

Some detections are certain (a rootkit hook, a second UID 0 account), others only suspicious (a changed
authorized_keys may be an administrator at work, a user may be allowed to run an AI tool). An agent that acts at once
on the second kind will sooner or later lock out the wrong person. With `response.approval.mode: require` the agent
makes its PLAN as always, but does not run it: it sends the plan to the server as a proposal, an administrator
approves or rejects it in Sentinel, and the agent runs it on the next report after the approval.

    response:
      approval:
        mode: auto          # auto (default: as before, a reaction in `execute` mode runs at once) | require
        immediate_triggers: []   # triggers that never wait (certain detections): e.g. ["persistence:authorized_keys"]
        max_age_hours: 24   # an approval older than this is not run (the situation has long changed)

Nothing is run without the server: when it does not announce that it supports approvals (an older Sentinel), a
reaction that needs one is NOT executed - waiting forever is safer than acting without the check that was asked for.
The approved plan still passes every check of response.py (protected addresses, never_lock users, pause).

Signed approvals. For an agent without root the gate above lives in the unprivileged process, so for locking an
account the root helper checks the approval itself: the server signs it (ECDSA P-256, SHA-256) and the helper verifies
it with a root-owned public key that an administrator installs at APPROVAL_KEY. The agent never writes or fetches that
file. Without it the helper behaves as before and the agent reports it. Design: SECURITY.md, section 8.
"""
import base64
import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time

from checks import register_check

MAX_PROPOSALS = 20
MAX_STEPS = 20

APPROVAL_KEY = "/etc/sentinel/approval.pub"
KEY_OWNER = 0                     # who must own the key and its directory
CLOCK_SKEW = 300                  # accepted difference between the server's and this machine's clock


def approval_cfg(resp_cfg):
    a = ((resp_cfg or {}).get("approval") or {}) if isinstance(resp_cfg, dict) else {}
    mode = str(a.get("mode", "auto")).lower()
    try:
        hours = float(a.get("max_age_hours", 24))
    except (TypeError, ValueError):
        hours = 24.0
    imm = [str(t) for t in (a.get("immediate_triggers") or [])]
    return {"mode": mode if mode in ("auto", "require") else "auto", "immediate": imm, "max_age": max(1.0, hours) * 3600}


def needs_approval(resp_cfg, trigger):
    c = approval_cfg(resp_cfg)
    return c["mode"] == "require" and trigger not in c["immediate"]


def key_state():
    """"" when the public key can be trusted, "absent" when none is installed, otherwise why it must not be used."""
    try:
        key = os.lstat(APPROVAL_KEY)
    except FileNotFoundError:
        return "absent"
    except OSError as e:
        return "cannot be read (%s)" % type(e).__name__
    if not stat.S_ISREG(key.st_mode):
        return "is not a plain file"
    folder = os.lstat(os.path.dirname(APPROVAL_KEY))
    for what, st in (("the file", key), ("its directory", folder)):
        if st.st_uid != KEY_OWNER or st.st_mode & 0o022:
            return "can be changed by others than root (%s)" % what
    if not shutil.which("openssl"):
        return "cannot be used, openssl is not installed"
    return ""


def verify_approval(approval, work_dir, host, trigger, account, max_age, now=None, kind="persistence"):
    """(claims, "") for a genuine approval of exactly this, otherwise (None, why not). account None: whichever one
    was signed, returned in the claims."""
    now = time.time() if now is None else now
    if not isinstance(approval, dict) or set(approval) != {"data", "sig"}:
        return None, "the approval is not signed (the Sentinel server is too old, or it has no signing key)"
    try:
        data = approval["data"].encode("utf-8")
        sig = base64.b64decode(approval["sig"].encode("ascii"), validate=True)
    except (AttributeError, UnicodeError, ValueError):
        return None, "the signature cannot be read"
    with tempfile.NamedTemporaryFile(dir=work_dir) as f:
        f.write(sig)
        f.flush()
        try:
            p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", APPROVAL_KEY, "-signature", f.name],
                               input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        except (OSError, subprocess.SubprocessError):
            return None, "openssl could not check the signature"
    if p.returncode != 0:
        return None, "the signature does not match the installed public key"
    try:                                                  # parsed only after the signature was checked
        c = json.loads(data.decode("utf-8"))
        if c["v"] != 1 or c["purpose"] != "sentinel-approval":
            raise ValueError("purpose")
        proposed, issued, expires = int(c["proposed"]), int(c["issued"]), int(c["expires"])
        steps = [str(s) for s in c["steps"]]
        signed_for = (c["host"], c["trigger"], c["account"], c["kind"])
    except (ValueError, KeyError, TypeError):
        return None, "the signed text is not an approval"
    for got, wanted, what in zip(signed_for, (host, trigger, account, kind), ("host", "trigger", "account", "kind")):
        if wanted is not None and got != wanted:
            return None, "it was signed for another %s" % what
    if issued > now + CLOCK_SKEW or proposed > now + CLOCK_SKEW:
        return None, "it is dated in the future (check the clocks of this machine and of the server)"
    if expires < now - CLOCK_SKEW:
        return None, "it has expired"
    if now - proposed > max_age + CLOCK_SKEW:
        return None, "the approval came too late (older than %d h)" % (max_age // 3600)
    return {"proposed": proposed, "expires": expires, "steps": steps, "account": c["account"],
            "once": hashlib.sha256(data).hexdigest()}, ""


def use_once(directory, claims, now=None):
    """True the first time an approval is used; remembered in root's own directory until it expires."""
    now = time.time() if now is None else now
    path = os.path.join(directory, "used_approvals.json")
    with open(path + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path) as f:
                used = json.load(f)
        except FileNotFoundError:
            used = {}                                     # anything else wrong with it: refuse (the caller fails)
        if claims["once"] in used:
            return False
        used = {k: t for k, t in used.items() if t > now - CLOCK_SKEW}
        used[claims["once"]] = claims["expires"]
        with open(path + ".tmp", "w") as f:
            json.dump(used, f)
        os.replace(path + ".tmp", path)
    return True


def proposal_id(kind, trigger, steps):
    """Same plan, same id: a plan that is made again every cycle stays ONE proposal."""
    raw = json.dumps([kind, trigger, steps], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _clean_steps(plan):
    """The steps as they will be shown to the person who decides (and nothing the agent would not run)."""
    out = []
    for st in (plan.get("steps") or [])[:MAX_STEPS]:
        if isinstance(st, dict):
            out.append({k: (v if isinstance(v, (int, float, bool)) or v is None else
                            ([str(x)[:200] for x in v[:20]] if isinstance(v, (list, tuple)) else str(v)[:200]))
                        for k, v in st.items() if k != "message"})
    return out


class ApprovalChecks:
    # ── state ────────────────────────────────────────────────────────────────────
    def _ap_state(self):
        if not hasattr(self, "_ap"):
            d = self._sp_load("agent_proposals.json")
            self._ap = {"pending": d.get("pending", {}), "approved": [], "results": d.get("results", []),
                        "rejected": d.get("rejected", {})}
            self._server_approvals = False
        return self._ap

    def _ap_save(self):
        ap = self._ap_state()
        self._sp_save("agent_proposals.json", {"pending": ap["pending"], "results": ap["results"][-50:],
                                               "rejected": ap["rejected"]})

    # ── the gate in front of a reaction ─────────────────────────────────────────
    def approval_gate(self, kind, trigger, plan, _unused=None):
        """None when the reaction may run now; otherwise the result dict to report instead of running it.
        The setting is `response.approval` for every kind of reaction (not the section of the one that asks)."""
        if not needs_approval(self.config.get("response", {}) or {}, trigger) or not plan.get("steps"):
            return None
        ap = self._ap_state()
        steps = _clean_steps(plan)
        pid = proposal_id(kind, trigger, steps)
        if plan.get("user"):                    # whom: a lock of the shell alone does not name the account otherwise
            for st in steps:
                st.setdefault("user", str(plan["user"]))
        cfg = approval_cfg(self.config.get("response", {}) or {})
        # A plan an administrator rejected is not proposed again at once: the situation is the same, so it would
        # come back every cycle. It may be proposed again after the approval window.
        ap["rejected"] = {k: t for k, t in ap["rejected"].items() if time.time() - t < cfg["max_age"]}
        if pid in ap["rejected"]:
            return {"mode": "execute", "executed": False, "steps": [], "proposal": pid,
                    "refused": "an administrator rejected this reaction; not proposed again for %d h" % (cfg["max_age"] // 3600)}
        if pid not in ap["pending"]:
            ap["pending"][pid] = {"id": pid, "kind": kind, "trigger": trigger, "steps": steps,
                                  "created": time.time(), "plan": plan}
            if len(ap["pending"]) > MAX_PROPOSALS:                       # the oldest go first
                for old in sorted(ap["pending"], key=lambda k: ap["pending"][k]["created"])[:-MAX_PROPOSALS]:
                    ap["pending"].pop(old, None)
            self._ap_save()
        why = ("waiting for approval in Sentinel" if self._server_approvals else
               "approval is required but the Sentinel server does not support approvals (needs 2026.12.120 or later)")
        return {"mode": "execute", "executed": False, "steps": [], "refused": why, "proposal": pid}

    # ── talking to the server ───────────────────────────────────────────────────
    def proposals_payload(self):
        ap = self._ap_state()
        out = [{k: v for k, v in p.items() if k != "plan"} for p in ap["pending"].values()]
        return out, list(ap["results"])

    def note_server_answer(self, answer):
        """From the response to a report: does the server do approvals, and which proposals were decided."""
        ap = self._ap_state()
        self._server_approvals = bool(answer.get("approvals"))
        approved = [str(x) for x in (answer.get("approved_proposals") or []) if str(x) in ap["pending"]]
        signed = answer.get("approval_signatures")
        ap["signed"] = signed if isinstance(signed, dict) else {}
        for pid in approved:
            if pid not in ap["approved"]:
                ap["approved"].append(pid)
        for pid in [str(x) for x in (answer.get("rejected_proposals") or [])]:
            if pid in ap["pending"]:
                ap["pending"].pop(pid, None)
                ap["rejected"][pid] = time.time()
                ap["results"].append({"id": pid, "executed": False, "refused": "rejected by an administrator", "at": time.time()})
                self._ap_save()
        # results the server has confirmed are not sent again
        done = {str(x) for x in (answer.get("results_received") or [])}
        if done:
            ap["results"] = [r for r in ap["results"] if r["id"] not in done]
            self._ap_save()

    # ── running what was approved ───────────────────────────────────────────────
    def _approval_key_events(self):
        """A finding where approval of locking is required but the root helper cannot verify it."""
        cfg = self.config.get("response", {}) or {}
        ar_cfg = ((self.config.get("checks", {}) or {}).get("security", {}) or {}).get("auto_response", {}) or {}
        key = "security:approval_key"
        message, status = "", "WARNING"
        from checks import response
        # An agent that runs as root has no helper that could check anything.
        if (os.geteuid() != 0 and approval_cfg(cfg)["mode"] == "require"
                and response.mode_of(ar_cfg, "compromised_account") == "execute"):
            why = key_state()
            if why == "absent":
                message = ("Approval of account locking is not verified by the root helper: there is no public key at "
                           "%s. Copy it from the Sentinel server." % APPROVAL_KEY)
            elif why:
                message = "Approved account locks are refused: the public key %s %s." % (APPROVAL_KEY, why)
        reported = getattr(self, "last_reported_states", {})
        if not message:
            if key not in reported:
                return []
            message, status = "Approval of account locking is verified or not required.", "OK"
        if not self.should_report(key, message):
            return []
        return [{"plugin": "agent_approval_key", "target": "key", "status": status, "message": message}]

    @register_check(450)
    def check_approved_reactions(self):
        ap = self._ap_state()
        events = self._approval_key_events()
        if not ap["approved"]:
            return events
        from checks import response
        cfg = self.config.get("response", {}) or {}
        max_age = approval_cfg(cfg)["max_age"]
        for pid in list(ap["approved"]):
            prop = ap["pending"].get(pid)
            if prop is None:
                ap["approved"].remove(pid)
                continue
            if response.paused_reason():
                continue                              # approved, but the server has paused reactions: keep it for later
            ap["approved"].remove(pid)
            ap["pending"].pop(pid, None)
            if time.time() - prop["created"] > max_age:
                res = {"executed": False, "refused": "the approval came too late (older than %d h), nothing was run" % (max_age // 3600)}
            else:
                try:
                    if prop["kind"] == "ai":
                        signature = ap.get("signed", {}).get(pid)
                        plan = dict(prop["plan"], approval=signature) if signature else prop["plan"]
                        res = response.apply_ai_plan(plan, cfg)
                    else:
                        ar_cfg = (self.config.get("checks", {}).get("security", {}).get("auto_response", {}) or {})
                        plan = dict(prop["plan"], approval=ap.get("signed", {}).get(pid))
                        res = response.apply_plan(plan, ar_cfg, reference=f"{self.hostname}|approved|{pid}")
                except Exception as e:
                    res = {"executed": False, "refused": "failed: %s" % type(e).__name__}
            ap["results"].append({"id": pid, "executed": bool(res.get("executed")), "refused": res.get("refused"),
                                  "at": time.time()})
            events.append({"plugin": "agent_response_approved", "target": prop["trigger"],
                           "status": "WARNING" if res.get("executed") else "INFO",
                           "message": ("Approved reaction was carried out (%s)." % prop["trigger"]) if res.get("executed")
                           else ("Approved reaction was not carried out (%s): %s." % (prop["trigger"], res.get("refused")))})
        self._ap_save()
        return events
