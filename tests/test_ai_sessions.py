"""Running AI session detector: who, which tool, which model, what it does."""
import pytest

from checks.ai import AIChecks


@pytest.fixture
def ai(agent):
    agent.config = {"checks": {"ai": {"monitor_sessions": True, "check_api_connections": False}}}
    agent.pending_metrics = {}
    return agent


def _session(**kw):
    base = {"pid": 101, "user": "foxik", "category": "cli", "tool": "Claude Code",
            "model": None, "cwd": "/root/git/Sentinel", "age": 900, "cmdline": "claude"}
    base.update(kw)
    return base


def _wire(agent, monkeypatch, sessions, api=()):
    monkeypatch.setattr(agent, "_scan_proc", lambda: list(sessions))
    monkeypatch.setattr(agent, "_api_clients", lambda known: list(api))


# --- klasifikace ------------------------------------------------------------

@pytest.mark.parametrize("comm,tokens,expected", [
    # Claude Code runs under node -- comm alone says nothing.
    ("node", ["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"], None),
    ("claude", ["claude", "-p", "oprav test"], ("cli", "Claude Code")),
    ("node", ["node", "/home/u/.local/bin/claude", "--resume"], ("cli", "Claude Code")),
    ("python3", ["python3", "/usr/bin/aider", "--model", "gpt-4o"], ("cli", "Aider")),
    ("ollama", ["ollama", "serve"], ("runtime", "Ollama")),
    ("node", ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/srv"], ("mcp", "MCP server")),
    ("bash", ["bash", "-lc", "ls"], None),
])
def test_classify(ai, comm, tokens, expected):
    assert ai._classify(comm, tokens) == expected


def test_mcp_wins_over_cli(ai):
    # npx started by an agent is an MCP server, not a second agent instance.
    assert ai._classify("node", ["npx", "mcp-server-claude", "--stdio"])[0] == "mcp"


# --- secret redaction in cmdline ---------------------------------------------

def test_cmdline_keeps_prompt_but_drops_secrets(ai):
    red = ai._redact('claude -p "summarize logs" --api-key sk-ant-abc123def456 --model opus')
    assert "summarize logs" in red          # the prompt is wanted content
    assert "sk-ant-abc123def456" not in red
    assert "<redacted>" in red


def test_bare_token_is_redacted(ai):
    assert "ghp_" not in ai._redact("gh auth login --with-token ghp_AbCdEf123456")


# --- reporting ----------------------------------------------------------------

def test_inventory_is_ok_not_an_issue(ai, monkeypatch):
    _wire(ai, monkeypatch, [_session(model="ANTHROPIC_MODEL=claude-opus-5")])
    events = ai.check_ai_sessions()
    assert len(events) == 1
    e = events[0]
    # OK because Sentinel creates an active issue for everything other than ok/resolved.
    assert e["status"] == "OK"
    assert e["plugin"] == "agent_ai_session_monitor"
    for expect in ("foxik/Claude Code", "PID 101", "claude-opus-5", "15m", "/root/git/Sentinel"):
        assert expect in e["message"]


def test_root_session_is_warning(ai, monkeypatch):
    _wire(ai, monkeypatch, [_session(user="root")])
    e = ai.check_ai_sessions()[0]
    assert e["status"] == "WARNING"
    assert "root/Claude Code" in e["message"]


def test_user_outside_allowlist_is_warning(ai, monkeypatch):
    ai.config["checks"]["ai"]["allowed_users"] = ["foxik"]
    _wire(ai, monkeypatch, [_session(user="mallory")])
    assert ai.check_ai_sessions()[0]["status"] == "WARNING"


def test_allowlisted_user_is_ok(ai, monkeypatch):
    ai.config["checks"]["ai"]["allowed_users"] = ["foxik"]
    _wire(ai, monkeypatch, [_session(user="foxik")])
    assert ai.check_ai_sessions()[0]["status"] == "OK"


def test_system_runtime_under_root_is_not_an_offender(ai, monkeypatch):
    # ollama serve runs permanently under a system account -- that is not "someone ran AI as root".
    _wire(ai, monkeypatch, [_session(user="root", category="runtime", tool="Ollama")])
    assert ai.check_ai_sessions()[0]["status"] == "OK"


def test_no_sessions_reports_ok(ai, monkeypatch):
    _wire(ai, monkeypatch, [])
    e = ai.check_ai_sessions()[0]
    assert e["status"] == "OK" and e["message"] == "No AI agent sessions."


def test_unknown_tool_on_ai_api_is_listed(ai, monkeypatch):
    ai.config["checks"]["ai"]["check_api_connections"] = True
    _wire(ai, monkeypatch, [], api=[{"pid": 777, "user": "www-data",
                                     "process": "python3", "host": "api.openai.com"}])
    msg = ai.check_ai_sessions()[0]["message"]
    assert "www-data/python3" in msg and "api.openai.com" in msg
    assert msg.startswith("1 AI session(s)")
    assert ai.pending_metrics["ai_sessions"] == 1


def test_disabled_gate_reports_nothing(ai, monkeypatch):
    ai.config["checks"]["ai"]["monitor_sessions"] = False
    _wire(ai, monkeypatch, [_session()])
    assert ai.check_ai_sessions() == []


def test_delta_filter_suppresses_unchanged_repeat(ai, monkeypatch):
    _wire(ai, monkeypatch, [_session()])
    assert len(ai.check_ai_sessions()) == 1
    assert ai.check_ai_sessions() == []


def test_session_count_goes_out_as_metric(ai, monkeypatch):
    _wire(ai, monkeypatch, [_session(), _session(pid=102, user="jana")])
    ai.check_ai_sessions()
    assert ai.pending_metrics["ai_sessions"] == 2


def test_ignored_tool_is_left_out(ai, monkeypatch):
    ai.config["checks"]["ai"]["ignore_tools"] = ["Ollama"]
    _wire(ai, monkeypatch, [_session(), _session(pid=9, tool="Ollama", category="runtime")])
    assert "Ollama" not in ai.check_ai_sessions()[0]["message"]


def test_long_message_is_truncated(ai, monkeypatch):
    _wire(ai, monkeypatch, [_session(pid=i, cmdline="x" * 300) for i in range(200, 260)])
    msg = ai.check_ai_sessions()[0]["message"]
    assert len(msg) <= AIChecks.MESSAGE_MAX + 20
    assert msg.endswith("(truncated)")


# --- reading environ: the whitelist must hold back API keys ------------------

def test_environ_yields_model_but_never_the_api_key(ai):
    import os, signal, subprocess, time
    env = dict(os.environ,
               ANTHROPIC_MODEL="claude-opus-5",
               ANTHROPIC_API_KEY="sk-ant-supersecret-should-never-leave",
               OPENAI_API_KEY="sk-proj-also-secret")
    proc = subprocess.Popen(["sleep", "30"], env=env)
    try:
        # /proc/<pid>/environ exists right after fork(), but until exec() it holds
        # the parent's env -- wait for the real swap, not for the file to exist.
        model = None
        for _ in range(200):
            model = ai._proc_model(proc.pid)
            if model:
                break
            time.sleep(0.01)
        assert model == "ANTHROPIC_MODEL=claude-opus-5"
        # Only a whitelisted name may get out of environ, never a key.
        assert model.split("=")[0] in AIChecks.MODEL_ENV_KEYS
        assert "supersecret" not in model and "sk-" not in model
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()


def test_runtime_of_live_process_is_measured(ai):
    import os
    age = ai._proc_runtime(os.getpid())
    assert age is None or age >= 0


def test_scan_of_real_proc_does_not_raise(ai):
    # /proc is full of processes we may lack permissions for and that vanish under our hands.
    for s in ai._scan_proc():
        assert {"pid", "user", "tool", "category", "cmdline"} <= set(s)


# --- strukturovana data do payloadu -----------------------------------------

def test_structured_sessions_carry_identity_fields(ai, monkeypatch):
    _wire(ai, monkeypatch, [_session(model="ANTHROPIC_MODEL=claude-opus-5")])
    ai.check_ai_sessions()
    s = ai.pending_ai_sessions[0]
    assert s["user"] == "foxik" and s["tool"] == "Claude Code" and s["pid"] == 101
    assert s["model"] == "ANTHROPIC_MODEL=claude-opus-5"


def test_api_client_is_normalised_into_a_session(ai, monkeypatch):
    ai.config["checks"]["ai"]["check_api_connections"] = True
    _wire(ai, monkeypatch, [], api=[{"pid": 777, "user": "www-data",
                                     "process": "python3", "host": "api.openai.com"}])
    ai.check_ai_sessions()
    s = ai.pending_ai_sessions[0]
    assert s["category"] == "api" and s["tool"] == "python3" and s["remote"] == "api.openai.com"


def test_started_at_is_stable_across_polls(ai):
    # Session identity on the server is (host, pid, started_at) -- if started_at
    # moved between polls, every cycle would create a new record.
    import os
    first = ai._proc_start_epoch(os.getpid())
    second = ai._proc_start_epoch(os.getpid())
    assert first == second and first is not None


def test_disabled_detector_sends_no_session_key(ai, monkeypatch):
    ai.config["checks"]["ai"]["monitor_sessions"] = False
    ai.pending_ai_sessions = None
    _wire(ai, monkeypatch, [_session()])
    ai.check_ai_sessions()
    # An empty list would mean "nothing runs" and would end recorded sessions.
    assert ai.pending_ai_sessions is None


def test_allowed_tool_under_root_is_ok_but_listed(ai, monkeypatch):
    """An allowed tool on this host: stays in the overview, is not a finding."""
    ai.config["checks"]["ai"]["allowed_tools"] = ["claude", "ollama"]
    _wire(ai, monkeypatch, [_session(user="root"), _session(pid=9, user="root", tool="Ollama", category="runtime")])
    e = ai.check_ai_sessions()[0]
    assert e["status"] == "OK"
    assert "Claude Code" in e["message"] and "Ollama" in e["message"]


def test_allowed_tools_does_not_cover_others(ai, monkeypatch):
    ai.config["checks"]["ai"]["allowed_tools"] = ["claude"]
    _wire(ai, monkeypatch, [_session(user="root", tool="Aider")])
    assert ai.check_ai_sessions()[0]["status"] == "WARNING"


def test_allowed_tool_label_also_accepted():
    assert AIChecks._tool_labels(["Claude Code", "OLLAMA"]) == {"Claude Code", "Ollama"}


def test_allowed_tool_is_never_killed(ai, monkeypatch):
    """The ai_processes response does not end allowed tools even in enforce mode."""
    ai.config["checks"]["ai"]["allowed_tools"] = ["claude"]
    ai.config["response"] = {"playbooks": {"ai_processes": {"enabled": True, "mode": "dry_run"}}}
    ai.hostname = "test"
    _wire(ai, monkeypatch, [_session(pid=4242, user="root"), _session(pid=4343, user="root", tool="Aider")])
    from checks import response
    plans = []
    original = response.build_ai_plan
    monkeypatch.setattr(response, "build_ai_plan", lambda s, h, c: (plans.append([x["tool"] for x in s]), original(s, h, c))[1])
    ai.check_ai_sessions()
    assert plans and plans[0] == ["Aider"]
