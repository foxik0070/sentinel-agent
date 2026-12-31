"""`sentinel-agent --doctor`: what is wrong with this installation, without sending anything with the token."""
import os
import time

import requests

import doctor

CFG = "sentinel_api:\n  url: https://sentinel.example.org\n  token: " + "t" * 40 + "\nagent_core:\n  state_file: %s\n"


class _Resp:
    def __init__(self, status=401, date=None):
        self.status_code = status
        self.headers = {"Date": date} if date else {}


def _http_date(ts):
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(ts))


class _Session:
    def __init__(self, resp=None, exc=None):
        self.resp, self.exc, self.asked = resp, exc, []

    def get(self, url, **kw):
        self.asked.append((url, kw))
        if self.exc:
            raise self.exc
        return self.resp


def _cfg(tmp_path, text=None, mode=0o600):
    p = tmp_path / "agent_config.yaml"
    p.write_text(text if text is not None else CFG % (tmp_path / "state" / "state.json"))
    os.chmod(str(p), mode)
    (tmp_path / "state").mkdir(exist_ok=True)
    return str(p)


def _levels(results):
    return {name: level for level, name, _ in results}


def test_a_healthy_installation_has_no_failure(tmp_path):
    r = doctor.diagnose(_cfg(tmp_path), session=_Session(_Resp(401, _http_date(time.time()))), is_root=True)
    assert "FAIL" not in {lv for lv, _, _ in r}, r
    assert doctor.exit_code(r) == 0


def test_the_token_is_never_printed(tmp_path):
    r = doctor.diagnose(_cfg(tmp_path), session=_Session(_Resp(401)), is_root=True)
    assert "t" * 40 not in " ".join(d for _, _, d in r)


def test_missing_and_broken_config(tmp_path):
    assert _levels(doctor.diagnose(str(tmp_path / "none.yaml"), session=_Session(_Resp()), is_root=True))["config"] == "FAIL"
    bad = _cfg(tmp_path, "sentinel_api: [unclosed")
    assert _levels(doctor.diagnose(bad, session=_Session(_Resp()), is_root=True))["config"] == "FAIL"
    nokey = _cfg(tmp_path, "sentinel_api:\n  url: https://x.example.org\n")
    r = doctor.diagnose(nokey, session=_Session(_Resp()), is_root=True)
    assert _levels(r)["config"] == "FAIL" and "token" in " ".join(d for _, n, d in r if n == "config")


def test_a_config_that_everyone_can_read_is_a_warning(tmp_path):
    r = doctor.diagnose(_cfg(tmp_path, mode=0o644), session=_Session(_Resp()), is_root=True)
    assert _levels(r)["config permissions"] == "WARN"


def test_plain_http_to_another_machine_fails(tmp_path):
    text = "sentinel_api:\n  url: http://192.0.2.10:5050\n  token: " + "t" * 40 + "\n"
    r = doctor.diagnose(_cfg(tmp_path, text), session=_Session(_Resp()), is_root=True)
    assert _levels(r)["server address"] == "FAIL"


def test_connection_problems_are_told_apart(tmp_path):
    cfg = _cfg(tmp_path)
    for exc, word in ((requests.exceptions.SSLError("bad cert"), "certificate"),
                      (requests.exceptions.ConnectTimeout("t"), "timed out"),
                      (requests.exceptions.ConnectionError("refused"), "reach")):
        r = doctor.diagnose(cfg, session=_Session(exc=exc), is_root=True)
        assert _levels(r)["connection"] == "FAIL" and word in " ".join(d for _, n, d in r if n == "connection"), word


def test_clock_from_the_date_header(tmp_path):
    cfg = _cfg(tmp_path)
    off = doctor.diagnose(cfg, session=_Session(_Resp(401, _http_date(time.time() - 4000))), is_root=True)
    assert _levels(off)["clock"] == "FAIL"
    near = doctor.diagnose(cfg, session=_Session(_Resp(401, _http_date(time.time() - 120))), is_root=True)
    assert _levels(near)["clock"] == "WARN"
    assert doctor.exit_code(off) == 1


def test_not_root_is_a_warning_and_state_dir_must_be_writable(tmp_path):
    cfg = _cfg(tmp_path)
    assert _levels(doctor.diagnose(cfg, session=_Session(_Resp()), is_root=False))["user"] == "WARN"
    os.rmdir(str(tmp_path / "state"))
    assert _levels(doctor.diagnose(cfg, session=_Session(_Resp()), is_root=True))["state directory"] == "FAIL"
