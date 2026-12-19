"""AI agent session monitoring: interactive CLI agents, local LLM runtimes,
MCP servers and outbound connections to AI provider APIs."""
import os, pwd, re, socket, subprocess, threading, time
from datetime import datetime, timezone

from checks import register_check
from checks.redact import redact


class AIChecks:
    # Interactive agents. The key is the name the process can be recognised by --
    # for most of them comm is "node" or "python3", so the basename of
    # argv[0..3] without extension is matched too (claude.js -> claude).
    AI_CLI_AGENTS = {
        "claude": "Claude Code",
        "codex": "Codex CLI",
        "cursor-agent": "Cursor Agent",
        "aider": "Aider",
        "gemini": "Gemini CLI",
        "goose": "Goose",
        "opencode": "OpenCode",
        "crush": "Crush",
        "amp": "Amp",
        "copilot": "GitHub Copilot CLI",
    }
    AI_RUNTIMES = {
        "ollama": "Ollama",
        "llama-server": "llama.cpp",
        "llamafile": "llamafile",
        "vllm": "vLLM",
        "localai": "LocalAI",
        "lms": "LM Studio",
        "text-generation-server": "TGI",
        "sglang": "SGLang",
    }
    # An MCP server has no fixed binary name -- it runs via npx/uvx and can
    # only be recognised from the whole command line.
    MCP_MARKERS = ("modelcontextprotocol", "mcp-server", "mcp_server", "fastmcp")

    AI_API_HOSTS = (
        "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com",
        "api.mistral.ai", "api.groq.com", "api.deepseek.com", "openrouter.ai",
        "api.cohere.ai", "api.x.ai",
    )

    # /proc/<pid>/environ is read only through this whitelist -- the full environ
    # contains API keys and must not leave the machine.
    MODEL_ENV_KEYS = (
        "ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_MODEL",
        "OPENAI_MODEL", "OPENAI_BASE_URL", "OLLAMA_HOST", "OLLAMA_MODEL",
        "GEMINI_MODEL", "AIDER_MODEL", "LITELLM_MODEL",
    )

    CMDLINE_MAX = 300
    MESSAGE_MAX = 4000

    def _boot_time(self):
        if getattr(self, '_btime', None) is None:
            self._btime = 0
            try:
                with open("/proc/stat") as fh:
                    for line in fh:
                        if line.startswith("btime "):
                            self._btime = int(line.split()[1])
                            break
            except Exception:
                pass
        return self._btime

    def _redact(self, text):
        # The command line is sent in full (it shows what the agent is doing);
        # secrets are redacted. The patterns live in checks/redact.py so there
        # is one implementation for every place that sends text off the machine.
        return redact(text)

    def _proc_names(self, comm, tokens):
        """Names the process may be known by: comm + basename of the first
        arguments without extension (node /usr/lib/claude/cli.js -> cli, claude)."""
        names = {comm}
        for tok in tokens[:4]:
            if not tok or tok.startswith("-"):
                continue
            base = os.path.basename(tok)
            names.add(base)
            names.add(re.sub(r'\.(js|mjs|cjs|py|sh)$', '', base))
        return names

    def _classify(self, comm, tokens):
        """(category, display name) or None."""
        joined = " ".join(tokens).lower()
        if any(m in joined for m in self.MCP_MARKERS):
            return "mcp", "MCP server"
        names = self._proc_names(comm, tokens)
        for name in names:
            if name in self.AI_CLI_AGENTS:
                return "cli", self.AI_CLI_AGENTS[name]
        for name in names:
            if name in self.AI_RUNTIMES:
                return "runtime", self.AI_RUNTIMES[name]
        return None

    def _proc_model(self, pid):
        """Model/endpoint from /proc/<pid>/environ, only via MODEL_ENV_KEYS."""
        try:
            with open(f"/proc/{pid}/environ", "rb") as fh:
                raw = fh.read(65536).decode("utf-8", "replace")
        except Exception:
            return None
        for item in raw.split("\0"):
            key, _, val = item.partition("=")
            if key in self.MODEL_ENV_KEYS and val:
                return f"{key}={val}"
        return None

    def _proc_start_epoch(self, pid):
        """Unix start time of the process, or None."""
        try:
            with open(f"/proc/{pid}/stat") as fh:
                stat = fh.read()
            # comm may contain spaces and parentheses -- fields are read after the last ')'
            fields = stat[stat.rindex(")") + 2:].split()
            start_ticks = int(fields[19])
            hz = os.sysconf("SC_CLK_TCK") or 100
            boot = self._boot_time()
            return boot + start_ticks / hz if boot else None
        except Exception:
            return None

    def _proc_runtime(self, pid):
        """Process runtime in seconds, or None."""
        started = self._proc_start_epoch(pid)
        return max(0, int(time.time() - started)) if started else None

    @staticmethod
    def _human_age(seconds):
        if seconds is None:
            return "?"
        if seconds < 3600:
            return f"{seconds // 60}m"
        if seconds < 86400:
            return f"{seconds // 3600}h"
        return f"{seconds // 86400}d"

    def _scan_proc(self):
        """All running AI processes on the machine."""
        sessions, names = [], {}
        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except Exception as e:
            print(f"[-] AI session scan failure: {e}", flush=True)
            return sessions

        for pid in pids:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as fh:
                    tokens = [t for t in fh.read().decode("utf-8", "replace").split("\0") if t]
                if not tokens:
                    continue
                with open(f"/proc/{pid}/comm") as fh:
                    comm = fh.read().strip()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            except Exception:
                continue

            hit = self._classify(comm, tokens)
            if not hit:
                continue
            category, tool = hit

            try:
                uid = os.stat(f"/proc/{pid}").st_uid
                if uid not in names:   # on login hosts this queries LDAP — once per pass
                    names[uid] = pwd.getpwuid(uid).pw_name
                user = names[uid]
            except Exception:
                user = "?"
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except Exception:
                cwd = "?"

            started = self._proc_start_epoch(pid)
            sessions.append({
                "pid": int(pid),
                "user": user,
                "category": category,
                "tool": tool,
                "model": self._proc_model(pid),
                "cwd": cwd,
                "age": max(0, int(time.time() - started)) if started else None,
                "started_at": (datetime.fromtimestamp(started, timezone.utc).isoformat()
                               if started else None),
                "cmdline": self._redact(" ".join(tokens))[:self.CMDLINE_MAX],
            })
        return sessions

    DNS_LIMIT_SEC = 5

    def _ai_api_ips(self):
        """IP addresses of known AI APIs, resolved once an hour.

        On a machine with internal DNS only every query waited for a timeout
        and the empty result was not remembered, so resolution repeated every
        cycle (on a login host 360 s, the server saw the agent offline). The
        empty result is remembered too and all names resolve concurrently
        under a shared limit.
        """
        now = time.time()
        if now - getattr(self, '_ai_ip_ts', 0) < 3600 and getattr(self, '_ai_ips', None) is not None:
            return self._ai_ips
        ips = {}

        def _resolve_host(host):
            try:
                for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
                    ips[info[4][0]] = host
            except Exception:
                pass

        threads = [threading.Thread(target=_resolve_host, args=(h,), daemon=True) for h in self.AI_API_HOSTS]
        for v in threads:
            v.start()
        end = time.monotonic() + self.DNS_LIMIT_SEC
        for v in threads:
            v.join(max(0.0, end - time.monotonic()))
        self._ai_ips, self._ai_ip_ts = dict(ips), now
        return self._ai_ips

    def _api_clients(self, known_pids):
        """Processes connected to an AI API that the /proc scan did not recognise by name."""
        ips = self._ai_api_ips()
        if not ips:
            return []
        try:
            proc = subprocess.run(["ss", "-tnp", "state", "established"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  universal_newlines=True, timeout=10)
        except Exception as e:
            print(f"[-] AI API connection scan failure: {e}", flush=True)
            return []

        found = {}
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            peer_ip = parts[4].rsplit(":", 1)[0].strip("[]")
            host = ips.get(peer_ip)
            if not host:
                continue
            pinfo = re.search(r'\("([^"]+)",pid=(\d+)', line)
            if not pinfo:
                continue
            pid = int(pinfo.group(2))
            if pid in known_pids:
                continue
            found[(pid, host)] = pinfo.group(1)

        out = []
        for (pid, host), name in sorted(found.items()):
            try:
                user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
            except Exception:
                user = "?"
            out.append({"pid": pid, "user": user, "process": name, "host": host})
        return out

    ICONS = {"cli": "🤖", "runtime": "🧠", "mcp": "🔌"}

    def _describe(self, s):
        bits = [f"{s['user']}/{s['tool']}", f"PID {s['pid']}"]
        if s.get("model"):
            bits.append(s["model"])
        bits.append(self._human_age(s["age"]))
        if s["cwd"] not in ("?", "/"):
            bits.append(s["cwd"])
        return f"{self.ICONS.get(s['category'], '🤖')} " + ", ".join(bits) + f" :: {s['cmdline']}"

    @register_check(56)
    def check_ai_sessions(self):
        """Inventory of running AI agents, local LLM runtimes and MCP servers.

        The inventory goes out as OK -- Sentinel creates an active issue for
        everything that is not ok/resolved, so an informational state would
        hang there forever. WARNING is reserved for an agent under root or
        under a user outside allowed_users.
        """
        events = []
        cfg = self.config.get('checks', {}).get('ai', {})
        if not cfg.get('monitor_sessions', False):
            return events

        sessions = self._scan_proc()
        if cfg.get('check_api_connections', True):
            extra = self._api_clients({s["pid"] for s in sessions})
        else:
            extra = []

        allowed = set(cfg.get('allowed_users', []))
        ignore_tools = set(cfg.get('ignore_tools', []))
        # Tools allowed on THIS machine (e.g. claude, ollama): they stay in the
        # overview but are not a finding and the response does not end them.
        # ignore_tools, on the other hand, removes them from the overview.
        self._allowed_tools = self._tool_labels(cfg.get('allowed_tools', []))
        if ignore_tools:
            sessions = [s for s in sessions if s["tool"] not in ignore_tools]

        # A runtime like ollama runs permanently under a system account -- that
        # is not "someone runs AI as root", so the rule does not apply to it.
        offenders = [s for s in sessions
                     if s["category"] != "runtime"
                     and s["tool"] not in self._allowed_tools
                     and (s["user"] == "root" or (allowed and s["user"] not in allowed))]

        parts = [self._describe(s) for s in sorted(sessions, key=lambda s: (s["user"], s["tool"]))]
        parts += [f"🌐 {c['user']}/{c['process']}, PID {c['pid']} -> {c['host']} (unknown tool)"
                  for c in extra]

        # Structured form for Sentinel; the text message above is only for
        # people, the modal needs the individual fields.
        structured = list(sessions)
        for c in extra:
            started = self._proc_start_epoch(c["pid"])
            structured.append({
                "pid": c["pid"],
                "user": c["user"],
                "category": "api",
                "tool": c["process"],
                "model": None,
                "cwd": None,
                "age": self._proc_runtime(c["pid"]),
                "started_at": (datetime.fromtimestamp(started, timezone.utc).isoformat()
                               if started else None),
                "cmdline": f"-> {c['host']}",
                "remote": c["host"],
            })
        self.pending_ai_sessions = structured

        if offenders:
            status = "WARNING"
            who = ", ".join(sorted({f"{s['user']}/{s['tool']}" for s in offenders}))
            msg = f"⚠ AI agent under unapproved account: {who} | " + " | ".join(parts)
        elif parts:
            status = "OK"
            msg = f"{len(parts)} AI session(s): " + " | ".join(parts)
        else:
            status = "OK"
            msg = "No AI agent sessions."

        if len(msg) > self.MESSAGE_MAX:
            msg = msg[:self.MESSAGE_MAX] + " … (truncated)"

        self.pending_metrics["ai_sessions"] = len(sessions) + len(extra)

        if self.should_report("ai:sessions", msg):
            events.append({
                "plugin": "agent_ai_session_monitor",
                "target": "sessions",
                "status": status,
                "message": msg,
            })

        events.extend(self._ai_reaction(structured))
        return events

    @classmethod
    def _tool_labels(cls, names):
        """allowed_tools accepts the key (claude, ollama) or the label (Claude Code)."""
        known = {**cls.AI_CLI_AGENTS, **cls.AI_RUNTIMES}
        out = set()
        for n in names or []:
            n = str(n).strip()
            out.add(known.get(n.lower(), n))
        return out

    def _ai_reaction(self, sessions):
        """Response to running AI processes: termination.

        The default mode is dry_run, so nothing runs and only what would have
        happened is reported. The mode is set FOR THIS RESPONSE separately
        (`response.playbooks.ai_processes.mode`), because ending processes is
        a different matter than e.g. locking an account, and enabling one
        response must not enable the others.
        """
        events = []
        resp_cfg = self.config.get('response', {}) or {}
        pb = (resp_cfg.get('playbooks', {}) or {}).get('ai_processes', {}) or {}
        if not pb.get('enabled', False):
            return events

        try:
            from checks import response
        except ImportError:
            return events

        allowed = getattr(self, '_allowed_tools', set())
        sessions = [s for s in sessions or [] if s.get('tool') not in allowed]
        plan = response.build_ai_plan(sessions, self.hostname, resp_cfg)
        result = None
        if response.mode_of(resp_cfg, 'ai_processes') == 'execute':
            result = self.approval_gate('ai', 'ai_processes', plan, resp_cfg)    # may wait for an administrator
        if result is None:
            result = response.apply_ai_plan(plan, resp_cfg)

        if not plan.get('steps'):
            # Nothing to end (e.g. the tool was allowed meanwhile). The previous
            # finding must be closed — otherwise it stays in the agent state and
            # re-affirmation sends it again every minute forever.
            last = str(self.last_reported_states.get("ai:reaction") or "")
            if last and not last.startswith("AI reaction: nothing"):
                msg = "AI reaction: nothing to terminate."
                if self.should_report("ai:reaction", msg):
                    events.append({"plugin": "agent_ai_response", "target": "processes",
                                   "status": "OK", "message": msg})
            return events

            # The message deliberately carries NEITHER the process count NOR PIDs:
            # the delta filter compares text, so every new session would be a new
            # finding. It carries only the mode and whose sessions are affected.
        whom = ", ".join(sorted({"%s/%s" % (k.get('user'), k.get('tool'))
                                 for k in plan['steps']}))
        if result.get('executed'):
            msg = "AI processes terminated by automatic response: %s." % whom
            status = "WARNING"
        else:
            msg = ("AI processes would be terminated (%s): %s."
                   % (result.get('refused') or plan['mode'], whom))
            status = "WARNING" if plan['mode'] != 'log_only' else "OK"

        if self.should_report("ai:reaction", msg):
            events.append({
                "plugin": "agent_ai_response",
                "target": "processes",
                "status": status,
                "message": msg,
            })
        return events
