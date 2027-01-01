"""AI agent session monitoring: interactive CLI agents, local LLM runtimes,
MCP servers and outbound connections to AI provider APIs."""
import os, pwd, re, socket, subprocess, threading, time
from datetime import datetime, timezone

from checks import procfs, register_check
from checks.redact import redact, redact_argv, redact_bounded

# Sessions described per cycle: one account can start any number of processes, and each costs reading and redacting.
# The limit is per account and tool, so that many of one (perhaps allowed) do not hide another.
MAX_PER_USER = 30
MAX_SESSIONS = 200

_INTERPRETER = re.compile(r'(?:node|nodejs|bun|deno|python(?:\d(?:\.\d+)?)?|pypy3?|sh|bash|dash|zsh)\Z')
_SHELLS = ("sh", "bash", "dash", "zsh")
_SCRIPT_EXT = re.compile(r'\.(js|mjs|cjs|py|sh)$')
_OPTIONS_WITH_VALUE = ("-W", "-X", "-r", "--require", "--import", "--loader", "--experimental-loader")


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

    @staticmethod
    def _script_of(program, args):
        """(script or module an interpreter runs, its arguments), or (None, []) for inline code and no script."""
        shell = program in _SHELLS
        i = 0
        while i < len(args):
            a = args[i]
            if shell and a.startswith("-") and not a.startswith("--") and "c" in a:
                break
            if not shell and a in ("-c", "-e", "-p", "--eval", "--print"):
                break
            if not shell and a.startswith("-m"):
                module = a[2:] or (args[i + 1] if i + 1 < len(args) else "")
                return module, args[i + (1 if a[2:] else 2):]
            if a in _OPTIONS_WITH_VALUE:
                i += 2
                continue
            if not a.startswith("-") and not (a == "run" and program in ("deno", "bun")):
                return a, args[i + 1:]
            i += 1
        return None, []

    @staticmethod
    def _package_of(program, args):
        """What npx, uvx, `npm exec` or `uv run` was asked to run: the first operand and any --package/--from."""
        if program in ("npm", "pnpm") and not (args and args[0] in ("exec", "x", "dlx")):
            return []
        if program == "uv" and not any(a in ("run", "tool") for a in args[:4]):
            return []
        found, i = [], 0
        while i < len(args):
            a = args[i]
            if a in ("-p", "--package", "--from", "--with"):
                found += args[i + 1:i + 2]
                i += 2
            elif a == "--directory":
                i += 2
            elif a.startswith("-") or a in ("exec", "x", "dlx", "run", "tool"):
                i += 1
            else:
                return found + [a]
        return found

    def _classify(self, comm, tokens, exe=""):
        """(category, display name) or None. Only the program itself counts (comm, executable, argv[0]) and, for an
        interpreter or a package runner, what it runs - never other arguments: `tail /var/log/ollama` or `su - gemini`
        are not AI, and the response must not end them."""
        if len(tokens) == 1 and tokens[0].startswith(("npm exec ", "npm x ")):      # npm's own process title
            tokens = tokens[0].split()
        argv0 = os.path.basename(tokens[0]).lstrip("-") if tokens else ""
        programs = [comm, argv0, os.path.basename(exe.split(" (deleted)")[0])]
        names = set(programs) | {_SCRIPT_EXT.sub("", p) for p in programs}
        marked = list(programs)
        args = tokens[1:]
        program = argv0
        if any(_INTERPRETER.match(p) for p in programs):
            interpreter = argv0 if _INTERPRETER.match(argv0) else next(p for p in programs if _INTERPRETER.match(p))
            script, args = self._script_of(interpreter, args)
            if script:
                program = os.path.basename(script)
                stem = _SCRIPT_EXT.sub("", program)
                names |= {program, stem}
                if "/" not in script and not _SCRIPT_EXT.search(script):     # a module: vllm.entrypoints.openai
                    names.add(script.split(".")[0])
                marked.append(script)
        elif "java" in programs and "-jar" in args[:-1]:             # java -jar mcp-server.jar
            marked.append(args[args.index("-jar") + 1])
        if program.startswith(("npx-cli", "npm-cli")):                # `node .../npm-cli.js exec ...`
            program = program[:3]
        if program in ("npx", "uvx", "uv", "npm", "pnpm"):
            marked += self._package_of(program, args)
        if any(m in text.lower() for text in marked for m in self.MCP_MARKERS):
            return "mcp", "MCP server"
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
            stat = procfs.read(pid, "stat")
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
        sessions, names, described = [], {}, {}
        self._ai_omitted, self._ai_omitted_pids = 0, set()
        try:
            pids = procfs.pids()
        except Exception as e:
            print(f"[-] AI session scan failure: {e}", flush=True)
            return sessions

        context = procfs.table()      # without root: cwd and model of other users' processes
        for pid in pids:
            try:
                tokens = [t for t in procfs.read(pid, "cmdline").split("\0") if t]
                if not tokens:
                    continue
                comm = procfs.read(pid, "comm").strip()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            except Exception:
                continue

            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                exe = ""
            hit = self._classify(comm, tokens, exe)
            if not hit:
                continue
            category, tool = hit

            try:
                uid = procfs.uid(pid)
            except Exception:
                uid = None
            if len(sessions) >= MAX_SESSIONS or described.get((uid, tool), 0) >= MAX_PER_USER:
                self._ai_omitted += 1
                self._ai_omitted_pids.add(int(pid))
                continue
            described[(uid, tool)] = described.get((uid, tool), 0) + 1
            try:
                if uid not in names:   # on login hosts this queries LDAP — once per pass
                    names[uid] = pwd.getpwuid(uid).pw_name
                user = names[uid]
            except Exception:
                user = "?"
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except Exception:
                cwd = (context.get(pid) or {}).get("cwd") or "?"

            started = self._proc_start_epoch(pid)
            sessions.append({
                "pid": int(pid),
                "user": user,
                "category": category,
                "tool": tool,
                "model": redact_bounded(self._proc_model(pid) or (context.get(pid) or {}).get("model")),     # an address may hold a password
                "cwd": cwd,
                "age": max(0, int(time.time() - started)) if started else None,
                "started_at": (datetime.fromtimestamp(started, timezone.utc).isoformat()
                               if started else None),
                "cmdline": redact_argv(tokens)[:self.CMDLINE_MAX],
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
                                  universal_newlines=True, errors="backslashreplace", timeout=10)
        except Exception as e:
            print(f"[-] AI API connection scan failure: {e}", flush=True)
            return []

        found = {}
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            # With one state asked for, ss leaves the State column out
            column = 3 if parts and parts[0].isdigit() else 4
            if len(parts) <= column:
                continue
            peer_ip = parts[column].rsplit(":", 1)[0].strip("[]")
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
                user = pwd.getpwuid(procfs.uid(pid)).pw_name
            except Exception:
                user = "?"
            out.append({"pid": pid, "user": user, "process": name, "host": host})
        return out

    ICONS = {"cli": "🤖", "runtime": "🧠", "mcp": "🔌"}

    def _describe(self, s, age=True):
        bits = [f"{s['user']}/{s['tool']}", f"PID {s['pid']}"]
        if s.get("model"):
            bits.append(s["model"])
        if age:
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

        self._ai_omitted, self._ai_omitted_pids = 0, set()
        sessions = self._scan_proc()
        if cfg.get('check_api_connections', True):
            extra = self._api_clients({s["pid"] for s in sessions} | self._ai_omitted_pids)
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

        ordered = sorted(sessions, key=lambda s: (s["user"], s["tool"]))
        parts = [self._describe(s) for s in ordered]
        same = [self._describe(s, age=False) for s in ordered]     # what is compared: an age changes every minute
        unknown = [f"🌐 {c['user']}/{c['process']}, PID {c['pid']} -> {c['host']} (unknown tool)" for c in extra]
        parts += unknown
        same += unknown
        if self._ai_omitted:                  # first: the message is cut at the end
            parts.insert(0, "%d more not inspected (limit per account)" % self._ai_omitted)
            same.insert(0, parts[0])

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
            head = f"⚠ AI agent under unapproved account: {who} | "
        elif parts:
            status = "OK"
            head = f"{len(sessions) + len(extra)} AI session(s): "
        else:
            status = "OK"
            head, parts = "No AI agent sessions.", []

        msg, compared = head + " | ".join(parts), head + " | ".join(same)
        if len(msg) > self.MESSAGE_MAX:
            msg = msg[:self.MESSAGE_MAX] + " … (truncated)"

        self.pending_metrics["ai_sessions"] = len(sessions) + len(extra) + self._ai_omitted

        if self.should_report("ai:sessions", compared[:self.MESSAGE_MAX]):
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
