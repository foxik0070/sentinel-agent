"""Response to running AI processes: ending them.

The default is OFF and the default mode is dry_run, so nothing may happen
until the administrator consciously switches it on. The tests mainly hold
these gates and the protection against PID mix-ups.
"""
import os
import signal

import pytest

from checks import response


def _session(pid=4242, user="someone", tool="Claude Code", category="cli"):
    return {"pid": pid, "user": user, "tool": tool, "category": category}


def _cfg(**pb):
    d = {"enabled": True}
    d.update(pb)
    return {"playbooks": {"ai_processes": d}}


# --- per-response mode --------------------------------------------------------

def test_default_mode_is_dry_run():
    assert response.mode_of({}) == "dry_run"
    assert response.mode_of({}, "ai_processes") == "dry_run"


def test_response_mode_overrides_global():
    cfg = {"mode": "execute", "playbooks": {"ai_processes": {"mode": "dry_run"}}}
    assert response.mode_of(cfg) == "execute"
    assert response.mode_of(cfg, "ai_processes") == "dry_run"


def test_response_mode_may_be_stricter():
    cfg = {"mode": "dry_run", "playbooks": {"ai_processes": {"mode": "execute"}}}
    assert response.mode_of(cfg, "ai_processes") == "execute"


def test_global_applies_when_response_has_none():
    cfg = {"mode": "propose", "playbooks": {"ai_processes": {"enabled": True}}}
    assert response.mode_of(cfg, "ai_processes") == "propose"


def test_typo_in_mode_falls_back_to_dry_run():
    """A typo must not cause anything to run."""
    cfg = {"playbooks": {"ai_processes": {"mode": "exec"}}}
    assert response.mode_of(cfg, "ai_processes") == "dry_run"


def test_other_response_not_affected():
    cfg = {"mode": "dry_run", "playbooks": {"ai_processes": {"mode": "execute"}}}
    assert response.mode_of(cfg, "compromised_account") == "dry_run"


# --- plan -------------------------------------------------------------------

def test_off_by_default():
    plan = response.build_ai_plan([_session()], "host", {})
    assert plan["steps"] == []
    assert any("not enabled" in s for s in plan["skipped"])


def test_enabled_response_builds_plan():
    plan = response.build_ai_plan([_session()], "host", _cfg())
    assert len(plan["steps"]) == 1
    assert plan["steps"][0]["pid"] == 4242


def test_api_category_not_ended():
    """An api process is only recognised by its connection — the highest risk of a mistake."""
    plan = response.build_ai_plan([_session(category="api")], "host", _cfg())
    assert plan["steps"] == []


@pytest.mark.parametrize("cat", ["cli", "runtime", "mcp"])
def test_chosen_categories_are_ended(cat):
    plan = response.build_ai_plan([_session(category=cat)], "host", _cfg())
    assert len(plan["steps"]) == 1


def test_categories_can_be_narrowed():
    sessions = [_session(pid=1001, category="cli"), _session(pid=1002, category="runtime")]
    plan = response.build_ai_plan(sessions, "host", _cfg(categories=["cli"]))
    assert [s["pid"] for s in plan["steps"]] == [1001]


def test_unknown_category_reported():
    plan = response.build_ai_plan([_session()], "host", _cfg(categories=["made_up"]))
    assert any("unknown category" in s for s in plan["skipped"])


def test_pid_one_never_ended():
    plan = response.build_ai_plan([_session(pid=1)], "host", _cfg())
    assert plan["steps"] == []
    assert any("never" in s for s in plan["skipped"])


def test_agent_does_not_end_itself():
    """Otherwise the response would never finish and nothing would be recorded."""
    plan = response.build_ai_plan([_session(pid=os.getpid())], "host", _cfg())
    assert plan["steps"] == []
    assert any("agent itself" in s for s in plan["skipped"])


def test_admin_session_is_ended_too():
    """The requirement was 'all without exception' — including the own session."""
    plan = response.build_ai_plan([_session(user="root"), _session(pid=99, user="admin")],
                                  "host", _cfg())
    assert len(plan["steps"]) == 2


def test_nonsense_pid_skipped():
    plan = response.build_ai_plan([{"pid": None, "category": "cli"},
                                   {"pid": "abc", "category": "cli"}], "host", _cfg())
    assert plan["steps"] == []


def test_no_sessions():
    plan = response.build_ai_plan([], "host", _cfg())
    assert plan["steps"] == []
    assert any("no running" in s for s in plan["skipped"])


# --- execution --------------------------------------------------------------

def test_dry_run_runs_nothing(monkeypatch):
    killed = []
    monkeypatch.setattr(os, "kill", lambda p, s: killed.append((p, s)))
    plan = response.build_ai_plan([_session()], "host", _cfg())
    v = response.apply_ai_plan(plan, _cfg())
    assert killed == []
    assert v["executed"] is False
    assert "dry_run" in v["refused"]
    assert v["would"]


def test_log_only_also_nothing(monkeypatch):
    killed = []
    monkeypatch.setattr(os, "kill", lambda p, s: killed.append((p, s)))
    cfg = _cfg(mode="log_only")
    plan = response.build_ai_plan([_session()], "host", cfg)
    response.apply_ai_plan(plan, cfg)
    assert killed == []


def test_empty_plan_refused():
    v = response.apply_ai_plan({"steps": [], "skipped": ["nothing"]}, _cfg())
    assert v["executed"] is False
    assert "empty" in v["refused"]


def _live(monkeypatch, ticks_by_pid, killed):
    """Fake the start time and os.kill."""
    monkeypatch.setattr(response, "_proc_start_ticks",
                        lambda pid: ticks_by_pid.get(pid))

    def _kill(pid, sig):
        killed.append((pid, sig))
        if sig == signal.SIGKILL:
            ticks_by_pid[pid] = None
    monkeypatch.setattr(os, "kill", _kill)


@pytest.mark.usefixtures("as_root")
def test_execute_sigterm_then_sigkill(monkeypatch):
    killed = []
    _live(monkeypatch, {4242: 12345}, killed)
    cfg = _cfg(mode="execute", grace_seconds=0)
    plan = response.build_ai_plan([_session()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert [s for _, s in killed] == [signal.SIGTERM, signal.SIGKILL]
    assert v["executed"] is True


@pytest.mark.usefixtures("as_root")
def test_sigterm_enough_when_process_ends(monkeypatch):
    killed = []
    ticks = {4242: 12345}

    monkeypatch.setattr(response, "_proc_start_ticks", lambda pid: ticks.get(pid))

    def _kill(pid, sig):
        killed.append((pid, sig))
        ticks[pid] = None          # ends by itself after SIGTERM
    monkeypatch.setattr(os, "kill", _kill)

    cfg = _cfg(mode="execute")
    plan = response.build_ai_plan([_session()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert [s for _, s in killed] == [signal.SIGTERM]
    assert "SIGTERM" in v["steps"][0]["out"]


@pytest.mark.usefixtures("as_root")
def test_recycled_pid_is_NOT_ended(monkeypatch):
    """The most important test: the PID may be recycled between detection and action.

    Without the check the action would hit a completely different process.
    """
    killed = []
    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "user": "u", "tool": "t",
         "start_ticks": 12345}]}
    # The process on that PID has another start time — it is someone else.
    _live(monkeypatch, {4242: 99999}, killed)
    cfg = _cfg(mode="execute")
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert killed == [], "the action hit a recycled PID"
    assert "another process" in v["steps"][0]["out"]


@pytest.mark.usefixtures("as_root")
def test_already_ended_process_is_not_an_error(monkeypatch):
    killed = []
    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "start_ticks": 12345}]}
    _live(monkeypatch, {}, killed)
    v = response.apply_ai_plan(plan, _cfg(mode="execute"), grace=0)
    assert killed == []
    assert v["steps"][0]["rc"] == 0
    assert "no longer running" in v["steps"][0]["out"]


@pytest.mark.usefixtures("as_root")
def test_permission_denied_is_recorded(monkeypatch):
    monkeypatch.setattr(response, "_proc_start_ticks", lambda pid: 12345)

    def _kill(pid, sig):
        raise PermissionError("denied")
    monkeypatch.setattr(os, "kill", _kill)

    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "start_ticks": 12345}]}
    v = response.apply_ai_plan(plan, _cfg(mode="execute"), grace=0)
    assert v["steps"][0]["rc"] == 1
    assert "permission denied" in v["steps"][0]["out"]


@pytest.mark.usefixtures("as_root")
def test_plan_without_start_time_is_carried_out(monkeypatch):
    """When the start time could not be read, the check is skipped."""
    killed = []
    _live(monkeypatch, {4242: 12345}, killed)
    plan = {"playbook": "ai_processes", "steps": [
        {"step": "kill_ai_process", "pid": 4242, "start_ticks": None}]}
    response.apply_ai_plan(plan, _cfg(mode="execute"), grace=0)
    assert killed, "without a known start time it must be ended"


# --- start time -------------------------------------------------------------

def test_start_time_of_own_process():
    assert response._proc_start_ticks(os.getpid()) is not None


def test_start_time_of_missing_pid():
    assert response._proc_start_ticks(999999) is None


def test_start_time_of_nonsense_input():
    assert response._proc_start_ticks("abc") is None


def test_process_name_with_parenthesis_does_not_break_parsing(monkeypatch, tmp_path):
    """The process name is in parentheses and may contain parentheses and spaces."""
    import builtins
    real = builtins.open

    # starttime is field 22; after the process name field 3 starts, i.e. index 19.
    data = b"7 ((no) very odd name) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 54321 0"

    class _F:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return data

    def _open(path, *a, **kw):
        if str(path).startswith("/proc/7/stat"):
            return _F()
        return real(path, *a, **kw)

    monkeypatch.setattr(builtins, "open", _open)
    assert response._proc_start_ticks(7) == 54321


# --- message to the user -------------------------------------------------------

STEPS = [{"tool": "Claude Code", "pid": 4242, "category": "cli", "user": "someone"},
         {"tool": "Ollama", "pid": 5151, "category": "runtime", "user": "someone"}]


def test_message_is_english():
    t = response.ai_notice("host", STEPS, "support@example.org")
    assert "SECURITY NOTICE" in t
    assert "not permitted" in t


def test_message_lists_tools_and_pids():
    t = response.ai_notice("host", STEPS, "support@example.org")
    assert "Claude Code" in t and "4242" in t
    assert "Ollama" in t and "5151" in t


def test_message_has_host_and_contact():
    t = response.ai_notice("host-abc", STEPS, "support@example.org")
    assert "host-abc" in t
    assert "support@example.org" in t


def test_contact_has_fallback_when_not_set():
    """The repository must hold no specific contact."""
    t = response.ai_notice("host", STEPS, "")
    assert "system administrator" in t


def test_no_specific_contact_in_source():
    import os.path
    import glob
    # The response code is split into checks/response*.py modules; scan all of them.
    source = "".join(open(p, encoding="utf-8").read() for p in sorted(glob.glob(os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "checks", "response*.py"))))
    # A specific contact must not be in the code, it comes from the configuration.
    assert "support@" not in source.replace("support@example", "")


def test_message_says_work_may_be_lost():
    """The user should know that something may have been lost."""
    t = response.ai_notice("host", STEPS, "x")
    assert "unsaved work" in t


def test_message_without_steps():
    t = response.ai_notice("host", [], "x")
    assert "(none)" in t


# --- terminals --------------------------------------------------------------

WHO = """someone  pts/3        2026-12-01 08:00 (192.0.2.5)
other    pts/4        2026-12-01 08:01 (192.0.2.6)
someone  tty1         2026-12-01 08:02
someone  junk;rm      2026-12-01 08:03
"""


def test_terminals_only_of_affected_user(monkeypatch):
    import subprocess as sp
    monkeypatch.setattr(response.subprocess, "run",
                        lambda *a, **k: sp.CompletedProcess(a, 0, WHO, ""))
    assert response.user_ttys("someone") == ["/dev/pts/3", "/dev/tty1"]


def test_nonsense_terminal_name_dropped(monkeypatch):
    """The name becomes part of a path, so its form is checked."""
    import subprocess as sp
    monkeypatch.setattr(response.subprocess, "run",
                        lambda *a, **k: sp.CompletedProcess(a, 0, WHO, ""))
    assert not any("rm" in t for t in response.user_ttys("someone"))


def test_terminals_when_who_fails(monkeypatch):
    def _raise(*a, **k):
        raise OSError("missing")
    monkeypatch.setattr(response.subprocess, "run", _raise)
    assert response.user_ttys("someone") == []


def test_write_refuses_regular_file(tmp_path):
    f = tmp_path / "not-a-terminal"
    f.write_text("")
    reason = response.write_to_tty(str(f), "hello")
    assert reason and "character device" in reason


def test_write_refuses_foreign_owner(tmp_path):
    """The message must not end up on someone else's terminal."""
    reason = response.write_to_tty("/dev/null", "hello", expected_uid=999999)
    assert reason and "does not belong" in reason


def test_write_to_character_device_passes():
    assert response.write_to_tty("/dev/null", "hello") is None


def test_write_missing_path():
    reason = response.write_to_tty("/dev/surely-missing", "hello")
    assert reason is not None


def test_write_uses_nofollow():
    """A symlink would otherwise redirect the write to another file."""
    import inspect
    src = inspect.getsource(response.write_to_tty)
    assert "O_NOFOLLOW" in src
    assert "O_NONBLOCK" in src


# --- when the message is sent ---------------------------------------------------

def test_dry_run_sends_no_message(monkeypatch):
    sent = []
    monkeypatch.setattr(response, "write_to_tty",
                        lambda c, t, expected_uid=None: sent.append(c))
    monkeypatch.setattr(response, "user_ttys", lambda u: ["/dev/pts/9"])
    cfg = _cfg()
    plan = response.build_ai_plan([_session()], "host", cfg)
    response.apply_ai_plan(plan, cfg)
    assert sent == [], "nothing was ended in dry_run, so there is nothing to tell"


@pytest.mark.usefixtures("as_root")
def test_execute_sends_message(monkeypatch):
    sent = []
    _live(monkeypatch, {4242: 1}, [])
    monkeypatch.setattr(response, "write_to_tty",
                        lambda c, t, expected_uid=None: sent.append((c, t)) or None)
    monkeypatch.setattr(response, "user_ttys", lambda u: ["/dev/pts/9"])
    cfg = _cfg(mode="execute", support_contact="support@example.org")
    plan = response.build_ai_plan([_session()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert len(sent) == 1
    assert "SECURITY NOTICE" in sent[0][1]
    assert v["notified"][0]["user"] == "someone"


def test_notify_user_false_disables_message(monkeypatch):
    sent = []
    _live(monkeypatch, {4242: 1}, [])
    monkeypatch.setattr(response, "write_to_tty",
                        lambda c, t, expected_uid=None: sent.append(c))
    monkeypatch.setattr(response, "user_ttys", lambda u: ["/dev/pts/9"])
    cfg = _cfg(mode="execute", notify_user=False)
    plan = response.build_ai_plan([_session()], "host", cfg)
    response.apply_ai_plan(plan, cfg, grace=0)
    assert sent == []


@pytest.mark.usefixtures("as_root")
def test_no_terminal_is_not_an_error(monkeypatch):
    """The process may have run from a batch job or a logged-out session."""
    _live(monkeypatch, {4242: 1}, [])
    monkeypatch.setattr(response, "user_ttys", lambda u: [])
    cfg = _cfg(mode="execute")
    plan = response.build_ai_plan([_session()], "host", cfg)
    v = response.apply_ai_plan(plan, cfg, grace=0)
    assert v["notified"][0]["out"] == "no terminal"


# --- closing the finding when there is nothing to end ----------------------------------

def _agent_with_response(agent, allowed):
    agent.config = {"response": {"playbooks": {"ai_processes": {"enabled": True, "mode": "dry_run"}}}}
    agent.hostname = "h"
    agent._allowed_tools = allowed


def test_finding_closes_after_tool_is_allowed(agent):
    """Before: an empty plan returned without a report, the last WARNING stayed
    in the agent state and re-affirmation sent it every minute forever."""
    _agent_with_response(agent, set())
    e = agent._ai_reaction([_session(user="alice")])
    assert e and e[0]["status"] == "WARNING"
    _agent_with_response(agent, {"Claude Code"})
    e = agent._ai_reaction([_session(user="alice")])
    assert e and e[0]["status"] == "OK", "the finding must close"
    assert agent._ai_reaction([_session(user="alice")]) == [], "and send nothing more"


def test_without_previous_finding_empty_plan_sends_nothing(agent):
    _agent_with_response(agent, {"Claude Code"})
    assert agent._ai_reaction([_session(user="alice")]) == []


# --- delegation to the root helper ------------------------------------------------------
# Before: without root, os.kill on another user's PID only ever raised PermissionError, yet
# _apply_ai_plan_now still set executed=True - the finding read as handled while nothing had
# ended. apply_ai_plan now delegates the same way response.apply_plan does.

def test_without_root_the_kill_is_delegated(monkeypatch):
    import root_helper
    from checks import response_ai
    calls = []
    monkeypatch.setattr(response_ai.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(response_ai._response, "_PAUSED", False)
    monkeypatch.setattr(root_helper, "ask",
                         lambda op, path=None, timeout=None, args=None: calls.append((op, args)) or
                         {"executed": True, "steps": []})
    monkeypatch.setattr(response, "_proc_start_ticks", lambda pid: 7)
    plan = response.build_ai_plan([_session(pid=4242)], "host", _cfg(mode="execute"))
    v = response.apply_ai_plan(plan, _cfg(mode="execute"))
    assert v["executed"] is True
    assert calls[0][0] == "kill_ai"
    assert calls[0][1]["steps"][0]["pid"] == 4242


def test_without_root_and_no_helper_answer_nothing_is_claimed(monkeypatch):
    import root_helper
    from checks import response_ai
    monkeypatch.setattr(response_ai.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(response_ai._response, "_PAUSED", False)
    monkeypatch.setattr(root_helper, "ask", lambda op, path=None, timeout=None, args=None: None)
    plan = response.build_ai_plan([_session(pid=4242)], "host", _cfg(mode="execute"))
    v = response.apply_ai_plan(plan, _cfg(mode="execute"))
    assert v["executed"] is False
    assert v["refused"]
