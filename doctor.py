"""`sentinel-agent --doctor`: finds what is wrong with an installation (configuration, token file, state directory,
the way to the server, the clock) and says it in plain words. Nothing is sent with the token: the server is only asked
for its front page. Works with a broken configuration, which is when it is needed."""
import os
import re
import sys
import time
import warnings

import state_dir

OK, WARN, FAIL = "OK", "WARN", "FAIL"


def _load(path):
    """(config dict or None, [(level, name, detail)])."""
    out = []
    try:
        import yaml
        with open(path, "r") as f:
            cfg = yaml.safe_load(f)
    except OSError as e:
        return None, [(FAIL, "config", "cannot read %s: %s" % (path, e.strerror or e))]
    except Exception as e:          # a YAML error
        return None, [(FAIL, "config", "%s is not valid YAML: %s" % (path, str(e).splitlines()[0] if str(e) else "error"))]
    if not isinstance(cfg, dict):
        return None, [(FAIL, "config", "%s is not a mapping" % path)]
    api = cfg.get("sentinel_api")
    missing = [k for k in ("url", "token") if not isinstance(api, dict) or not api.get(k)
               and not (k == "url" and api.get("routes") is not None)]
    if missing:
        out.append((FAIL, "config", "missing sentinel_api." + ", sentinel_api.".join(missing)))
        return cfg, out
    out.append((OK, "config", "%s is valid" % path))
    return cfg, out


def _permissions(path):
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        return []
    if mode & 0o004:
        return [(WARN, "config permissions", "%s is readable by everybody (mode %o) and holds the token: chmod 600" % (path, mode))]
    return [(OK, "config permissions", "mode %o" % mode)]


def _server_address(api):
    import sentinel_agent as m
    if m.insecure_http_refused(api):
        return [(FAIL, "server address", "%s is plain HTTP to another machine: the token would travel unencrypted. "
                 "Use https:// or set sentinel_api.allow_insecure_http: true on purpose" % api.get("url"))]
    res = [(OK, "server address", str(api.get("url")))]
    mode = str(api.get("sign_requests", "auto")).lower()
    if mode not in ("off", "auto", "only"):
        res.append((FAIL, "signing", "sign_requests must be off, auto or only (is %r)" % mode))
    pin = api.get("server_cert_sha256")
    if pin not in (None, "") and m.normalize_fingerprint(pin) is None:
        res.append((FAIL, "certificate pin", "server_cert_sha256 is not a SHA-256 fingerprint (64 hex digits)"))
    return res


def _state_dir(cfg):
    state = (cfg.get("agent_core") or {}).get("state_file", "/var/lib/sentinel/state.json")
    d = state_dir.resolve(os.path.dirname(state))
    if not os.path.isdir(d):
        return [(FAIL, "state directory", "%s does not exist (the agent keeps its state and its own token there)" % d)]
    if not os.access(d, os.W_OK):
        return [(FAIL, "state directory", "%s is not writable by this user" % d)]
    own = os.path.join(d, "agent_token")
    note = "its own token is issued" if os.path.exists(own) else "no own token yet (the registration token is used until the first report)"
    return [(OK, "state directory", "%s is writable; %s" % (d, note))]


def _connection(api, session):
    import requests
    verify = api.get("ca_bundle") or api.get("verify_tls", True)
    url = str(api.get("url")).rstrip("/")
    start = time.time()
    try:
        r = session.get(url, timeout=10, verify=verify, allow_redirects=False)
    except requests.exceptions.SSLError as e:
        m = re.search(r"certificate verify failed: ([^()]+)", str(e))
        return [(FAIL, "connection", "the server's certificate is not accepted (%s): use ca_bundle for a private CA, "
                 "or fix the certificate" % (m.group(1).strip() if m else str(e)[:80]))], None
    except requests.exceptions.Timeout:
        return [(FAIL, "connection", "timed out after 10 s: firewall or a wrong address?")], None
    except requests.exceptions.RequestException as e:
        return [(FAIL, "connection", "cannot reach the server (%s): DNS, firewall or a wrong address?" % str(e)[:120])], None
    ms = int((time.time() - start) * 1000)
    level = OK if r.status_code < 500 else WARN
    return [(level, "connection", "the server answers (HTTP %d, %d ms)" % (r.status_code, ms))], r


def _clock(resp):
    from email.utils import parsedate_to_datetime
    date = (getattr(resp, "headers", None) or {}).get("Date")
    if not date:
        return []
    try:
        server = parsedate_to_datetime(date).timestamp()
    except (TypeError, ValueError):
        return []
    off = server - time.time()
    if abs(off) > 300:
        return [(FAIL, "clock", "this machine is %d minutes off the server's time: signed requests are refused. Fix NTP "
                 "(the agent also corrects its signing time by itself from a refusal)" % int(round(abs(off) / 60.0)))]
    if abs(off) > 60:
        return [(WARN, "clock", "about %d s off the server's time" % int(abs(off)))]
    return [(OK, "clock", "agrees with the server (%+d s)" % int(off))]


def diagnose(config_path, session=None, is_root=None):
    """List of (level, name, detail)."""
    if is_root is None:
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    cfg, results = _load(config_path)
    results += _permissions(config_path) if cfg is not None else []
    results.append((OK if is_root else WARN, "user", "root" if is_root else "not root: most checks cannot read what they need"))
    if cfg is not None and isinstance(cfg.get("sentinel_api"), dict) and cfg["sentinel_api"].get("routes") is not None:
        results += _state_dir(cfg)
        results += _routes(cfg["sentinel_api"], session)
    elif cfg is not None and isinstance(cfg.get("sentinel_api"), dict) and cfg["sentinel_api"].get("url"):
        api = cfg["sentinel_api"]
        results += _server_address(api)
        results += _state_dir(cfg)
        if session is not None:
            conn, resp = _connection(api, session)
            results += conn
            if resp is not None:
                results += _clock(resp)
    return results


def _routes(api, session):
    """Every route on its own, with its CA and pin; `session` only says whether to connect (tests pass theirs)."""
    import requests
    import sentinel_agent as m
    problem = m.routes_problem(api)
    if problem:
        return [(FAIL, "routes", problem)]
    res = []
    if str(api.get("sign_requests", "auto")).lower() != "only":
        res.append((WARN, "signing", "routes without sign_requests: only: a relay on the way reads the bearer token"))
    for n, way in enumerate(m.api_routes(api), 1):
        found = _server_address(way)
        if session is not None:
            conn, resp = _connection(way, m.make_session(way) if isinstance(session, requests.Session) else session)
            found += conn + (_clock(resp) if resp is not None else [])
        res += [(level, "route %d %s" % (n, name), detail) for level, name, detail in found]
    return res


def exit_code(results):
    return 1 if any(level == FAIL for level, _, _ in results) else 0


def main(config_path, out=print):
    import requests
    import sentinel_agent as m
    warnings.simplefilter("ignore")       # verify_tls: false is the operator's choice, the report says what it finds
    session = requests.Session()
    try:
        import yaml
        with open(config_path) as f:
            api = (yaml.safe_load(f) or {}).get("sentinel_api") or {}
        pin = m.normalize_fingerprint(api.get("server_cert_sha256"))
        if pin or api.get("source_ip"):
            adapter = m.SessionAdapter(source_address=(api.get("source_ip") or "").strip() or None, fingerprint=pin)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
    except Exception:       # the doctor must run on a broken configuration
        pass
    results = diagnose(config_path, session=session)
    width = max(len(n) for _, n, _ in results)
    for level, name, detail in results:
        out("[%-4s] %-*s  %s" % (level, width, name, detail))
    code = exit_code(results)
    out("")
    out("Problems found." if code else "No problem found.")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/etc/sentinel/agent_config.yaml"))
