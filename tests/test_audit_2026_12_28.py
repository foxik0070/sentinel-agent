"""The audit of 28 December: links planted in the agent's directory, the server given by name, notes of the packages."""
import json
import os
import stat
import subprocess
import sys

import pytest

import root_helper
import state_dir
from checks import filediff, response, selfprotect

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
root_only = pytest.mark.skipif(os.getuid() != 0, reason="needs root's own files")


# ── links in the directory of the agent ──────────────────────────────────────
@pytest.fixture
def planted(tmp_path):
    """(directory of the agent, a file of root, plant(name) puts a link to that file there)."""
    victim, own = tmp_path / "ld.so.preload", tmp_path / "state"
    victim.write_text("root's\n")
    own.mkdir()
    return own, victim, lambda name: os.symlink(str(victim), str(own / name))


def test_the_state_is_not_written_through_a_link(agent, planted):
    own, victim, plant = planted
    plant("state.json.tmp")
    for name in ("critical_file_hashes", "persistence_file_hashes", "priv_groups_baseline", "active_issues"):
        setattr(agent, name, {})
    agent.suid_baseline, agent.module_baseline, agent.response_history = set(), set(), []
    agent.hostname, agent.agent_version = "host.example.org", "1"
    agent.state_file = str(own / "state.json")
    agent._save_state()
    assert victim.read_text() == "root's\n"
    assert json.loads((own / "state.json").read_text())["hostname"] == "host.example.org"
    assert stat.S_IMODE(os.lstat(agent.state_file).st_mode) == 0o600


def test_the_token_is_not_written_through_a_link(agent, planted):
    own, victim, plant = planted
    plant("agent_token.tmp")
    agent.token_file, agent.token, agent.headers = str(own / "agent_token"), "s" * 40, {}
    agent._adopt_token("a" * 64)
    assert victim.read_text() == "root's\n" and (own / "agent_token").read_text() == "a" * 64 + "\n"


def test_the_small_states_are_not_written_through_a_link(planted):
    own, victim, plant = planted
    plant("agent_run.json.tmp")
    checks = selfprotect.SelfProtectChecks()
    checks.config = {"agent_core": {"state_file": str(own / "state.json")}}
    checks._sp_save("agent_run.json", {"clean": True})
    assert victim.read_text() == "root's\n" and json.loads((own / "agent_run.json").read_text()) == {"clean": True}


def test_a_link_planted_again_meanwhile_is_refused(planted, monkeypatch):
    own, victim, plant = planted
    real = os.unlink
    monkeypatch.setattr(state_dir.os, "unlink", lambda p: (os.path.lexists(p) and real(p), plant("x.tmp"))[0])
    with pytest.raises(OSError):
        state_dir.open_new(str(own / "x.tmp"))
    assert victim.read_text() == "root's\n"


# ── the server given by name ─────────────────────────────────────────────────
NAME = "sentinel.example.org"


def _ban(monkeypatch, tmp_path, ips, resolvable):
    """What the helper does with a request to ban, on a host where every address has enough failed logins."""
    ran = []
    monkeypatch.setattr(response, "_run", lambda argv: ran.append(argv) or (0, ""))
    monkeypatch.setattr(response, "resolve", lambda host: resolvable.get(host, set()))
    monkeypatch.setattr(response, "own_addresses", lambda: set())
    monkeypatch.setattr(response, "ban_jails", lambda cfg: ["sshd"])
    monkeypatch.setattr(response, "_jail_exists", lambda jail: True)
    monkeypatch.setattr(root_helper, "_failed_logins", lambda cfg, asked: {ip: 1000 for ip in asked})
    monkeypatch.setattr(os, "geteuid", lambda: 0)      # as root: otherwise the root helper of the host is asked
    monkeypatch.setattr(root_helper, "_own_dir", lambda: str(tmp_path))
    monkeypatch.setattr(root_helper, "_config", lambda: {
        "sentinel_api": {"url": "https://%s:5050" % NAME, "hostname": "t"},
        "checks": {"security": {"auto_response": {"mode": "execute", "playbooks": {"auth_failures_ban": {}}}}}})
    try:
        out = root_helper.handle(json.dumps({"op": "respond", "args": {"playbook": "auth_failures_ban", "ips": ips}}).encode(),
                                 actions=True)
    finally:
        response.set_server_url("")
    return out["data"], [a for argv in ran for a in argv]


def test_the_helper_without_network_does_not_ban_a_server_given_by_name(monkeypatch, tmp_path):
    (tmp_path / response.SERVER_ADDRESSES).write_text(json.dumps({NAME: ["198.51.100.7"]}))
    out, ran = _ban(monkeypatch, tmp_path, ["198.51.100.7", "203.0.113.9"], {})
    assert "203.0.113.9" in ran and "198.51.100.7" not in ran, out


@pytest.mark.parametrize("record", [None, "{broken", "{}", json.dumps({NAME: []}), json.dumps({"other.example.org": ["192.0.2.1"]})])
def test_nobody_is_banned_while_the_address_of_the_server_is_not_known(monkeypatch, tmp_path, record):
    if record is not None:
        (tmp_path / response.SERVER_ADDRESSES).write_text(record)
    out, ran = _ban(monkeypatch, tmp_path, ["203.0.113.9"], {})
    assert ran == [] and not out["executed"] and NAME in out["refused"]


def test_a_name_in_the_hosts_file_is_enough(monkeypatch, tmp_path):
    out, ran = _ban(monkeypatch, tmp_path, ["198.51.100.7", "203.0.113.9"], {NAME: {"198.51.100.7"}})
    assert "203.0.113.9" in ran and "198.51.100.7" not in ran, out


def test_a_server_given_by_address_needs_no_record():
    try:
        response.set_server_url("https://198.51.100.7:5050", {})
        assert response.unknown_server() == ""
    finally:
        response.set_server_url("")


def _record(tmp_path, monkeypatch, answers, urls=("https://%s" % NAME,)):
    config = tmp_path / "agent_config.yaml"
    config.write_text(json.dumps({"sentinel_api": {"url": urls[0], "routes": [{"url": u} for u in urls]}}))
    monkeypatch.setattr(root_helper, "OWN_DIR", str(tmp_path / "own"))
    monkeypatch.setattr(response, "resolve", lambda host: set(answers.get(host, ())))
    state_dir.record_server_addresses(str(config))
    return response.read_server_addresses(str(tmp_path / "own" / response.SERVER_ADDRESSES))


def test_the_addresses_are_recorded_before_the_start_and_survive_a_dead_resolver(tmp_path, monkeypatch):
    first = {NAME: ["198.51.100.7"], "relay.example.org": ["192.0.2.4"]}
    urls = ("https://%s" % NAME, "https://relay.example.org:5059")
    assert _record(tmp_path, monkeypatch, first, urls) == first
    assert _record(tmp_path, monkeypatch, {"relay.example.org": ["192.0.2.5"]}, urls) == dict(first, **{"relay.example.org": ["192.0.2.5"]})
    assert _record(tmp_path, monkeypatch, {}) == {NAME: ["198.51.100.7"]}, "a route no longer configured is forgotten"


def test_a_hanging_lookup_does_not_hold_the_start(tmp_path):
    code = ("import sys, time; sys.path.insert(0, %r); import runpy\n"
            "import state_dir, root_helper; from checks import response\n"
            "root_helper.OWN_DIR = %r; response.resolve = lambda host: time.sleep(60)\n"
            "state_dir.LOOKUP_SECONDS = 0.2; state_dir.record_server_addresses(%r); import os; os._exit(0)\n")
    config = tmp_path / "c.yaml"
    config.write_text("sentinel_api: {url: 'https://%s'}\n" % NAME)
    subprocess.run([sys.executable, "-B", "-c", code % (HERE, str(tmp_path / "own"), str(config))], check=True, timeout=20)


# ── what an installation could not prepare ───────────────────────────────────
@root_only
def test_a_note_of_a_package_is_a_finding_until_it_is_gone(agent, tmp_path, monkeypatch):
    notes = tmp_path / "notes"
    monkeypatch.setattr(selfprotect, "PACKAGE_PROBLEMS", str(notes))
    agent.config = {}

    def cycle():
        agent._sp_last = {}
        return agent.check_package_rights()
    assert [e["status"] for e in cycle()] == ["OK"]
    notes.mkdir(mode=0o755)
    (notes / "sentinel-alert.problem").write_text("the user sentinel-alert cannot write /srv/backups\n")
    (notes / "other").write_text("not a note\n")
    found = cycle()
    assert found[0]["status"] == "WARNING" and found[0]["plugin"] == "agent_package_rights"
    assert "sentinel-alert: the user sentinel-alert cannot write /srv/backups" in found[0]["message"]
    assert "not a note" not in found[0]["message"] and cycle() == []
    (notes / "sentinel-alert.problem").unlink()
    assert [e["status"] for e in cycle()] == ["OK"]


@root_only
def test_notes_somebody_else_could_write_are_not_read(tmp_path):
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "sentinel-alert.problem").write_text("x\n")
    os.chmod(str(notes), 0o777)
    assert selfprotect.package_problems(str(notes)) is None
    os.chmod(str(notes), 0o755)
    assert selfprotect.package_problems(str(notes)) == [("sentinel-alert", "x")]


# ── what the helper hands out ────────────────────────────────────────────────
def test_secrets_of_a_crontab_do_not_leave_the_helper(tmp_path, monkeypatch):
    job = tmp_path / "backup"
    job.write_text("# Ansible managed\n15 2 * * * root mysqldump -u backup -pINVENTED~1 db > /srv/x.sql\n"
                   "RESTIC_PASSWORD=INVENTED~2\nEnvironment=API_KEY=INVENTED~3\n30 4 * * * root /usr/local/bin/tidy --all\n")
    monkeypatch.setattr(root_helper, "_config", lambda: {"checks": {"security": {
        "critical_files_extended": False, "extra_critical_files": [str(tmp_path / "*")]}}})
    text = root_helper.file_content({"path": str(job)})["text"]
    assert "INVENTED" not in text
    assert text.startswith("# Ansible managed\n15 2 * * * root mysqldump") and "30 4 * * * root /usr/local/bin/tidy --all\n" in text


def test_a_change_of_a_file_shows_no_secret_and_only_what_changed():
    old = {"k": "lines", "v": ["TOKEN=INVENTED~1", "1 2 * * * root /a"]}                  # kept by an older version
    new = {"k": "lines", "v": ["TOKEN=<redacted>", "1 2 * * * root /a", "1 3 * * * root /b --password INVENTED~2"]}
    out = filediff.diff(old, new)
    assert out["removed"] == [] and len(out["added"]) == 1 and "/b --password" in out["added"][0]
    assert "INVENTED" not in json.dumps(out)


def test_passwords_an_older_version_kept_are_masked_at_the_start(agent, tmp_path):
    agent.state_file, agent.hostname = str(tmp_path / "state.json"), "t"
    with open(agent.state_file, "w") as f:
        json.dump({"hostname": "t", "baselines": {"file_snapshots": {"/etc/cron.d/x": {"k": "lines", "v": ["PASSWORD=INVENTED~1"]}}}}, f)
    agent._load_state()
    assert agent.file_snapshots["/etc/cron.d/x"]["v"] == ["PASSWORD=<redacted>"]


# ── a lock that locked nothing ───────────────────────────────────────────────
@pytest.mark.parametrize("found, executed", [(1, False), (0, True)])
def test_a_reaction_without_effect_is_not_reported_as_done(tmp_path, monkeypatch, found, executed):
    monkeypatch.setattr(os, "geteuid", lambda: 0)      # as root: otherwise the root helper of the host is asked
    monkeypatch.setattr(response, "_run", lambda argv: (found, ""))              # pkill: 1 = no process
    monkeypatch.setattr(response, "system_account", lambda user: None)
    cfg = {"never_lock": {"users": ["svc"]}, "playbooks": {"compromised_account": {
        "mode": "execute", "triggers": ["escalation:exploit"], "live_triggers": ["escalation:exploit"]}}}
    plan = {"playbook": "compromised_account", "trigger": "escalation:exploit", "user": "nobody", "steps": [
        {"step": "lock_shell", "files": [str(tmp_path / ".bashrc")], "message": "m"},
        {"step": "kill_user_processes", "user": "nobody"}]}
    out = response.apply_plan(plan, cfg, undo_dir=str(tmp_path / "undo"))
    assert out["mode"] == "execute" and out["executed"] is executed
    assert executed or ("NOT locked" in out["refused"] and "does not exist" in out["refused"])


@pytest.mark.parametrize("rights, proven", [("full", False), ("unknown", False), ("none", True)])
def test_an_administrator_is_not_locked_for_their_own_key(monkeypatch, tmp_path, rights, proven):
    from checks import escalation
    monkeypatch.setattr(escalation, "wrote_keys", lambda user, **k: True)
    monkeypatch.setattr(escalation, "rights_of", lambda user, deadline: rights)
    monkeypatch.setattr(root_helper, "_config", lambda: {})
    monkeypatch.setattr(root_helper, "_own_dir", lambda: str(tmp_path))
    monkeypatch.setattr(response, "build_plan", lambda *a: {"playbook": "compromised_account", "steps": [], "skipped": ["reached"]})
    out = root_helper.respond({"playbook": "compromised_account", "trigger": "persistence:authorized_keys", "user": "jane"})
    assert ("reached" in out["refused"]) is proven


# ── files that are not watched ───────────────────────────────────────────────
def test_an_account_file_that_cannot_be_read_is_said_once(agent):
    seen = {p: "hash" for p in agent.CRITICAL_FILES}
    assert agent._critical_unread(seen) == []
    found = agent._critical_unread(dict(seen, **{"/etc/shadow": None}))
    assert [e["status"] for e in found] == ["WARNING"] and "/etc/shadow" in found[0]["message"]
    assert "/etc/passwd" not in found[0]["message"]
    assert agent._critical_unread(dict(seen, **{"/etc/shadow": None})) == []
    assert [e["status"] for e in agent._critical_unread(seen)] == ["OK"]
