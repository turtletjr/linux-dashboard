import asyncio
import base64
import collections
import contextlib
import datetime
import hashlib
import hmac
import html
import json
import os
import secrets
import shutil
import signal
import tempfile
import time
import traceback
from typing import Dict, Any, List, Literal, Optional
from fastapi import FastAPI, HTTPException, BackgroundTasks, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel
from dotenv import load_dotenv
import httpx
import subprocess
import re
import ipaddress
from urllib.parse import parse_qs, quote

load_dotenv()  # reads .env in the working directory, if present

# --- Dashboard name ---
# Shown in the page title and heading ("<name> Dashboard") and as the TV Remote's name on the TV.
# Set DASHBOARD_NAME in .env; whitespace is tidied and it is capped so a typo can't wreck the header.
DASHBOARD_NAME = " ".join(os.environ.get("DASHBOARD_NAME", "").split())[:40] or "Server"

# --- Auth ---
# Login page + signed session cookie. Every route except /login is gated by the
# middleware below: a request with a valid session goes through; a browser page
# request without one is redirected to /login; an API/fetch request without one
# gets a plain 401 (no WWW-Authenticate header, so the browser never pops its
# native Basic Auth dialog). An `Authorization: Basic` header is still accepted
# (local admin only, and not from browsers, see _is_browser) so curl/scripts keep working.
#
# Two ways to sign in:
#   1. The local admin account: DASHBOARD_USERNAME / DASHBOARD_PASSWORD in .env. Always an
#      admin, and it never depends on Jellyfin, so it still works when Jellyfin is down
#      (which is when you most need the dashboard to restart it).
#   2. Jellyfin accounts (opt in with JELLYFIN_LOGIN=true): the username and password are
#      checked by Jellyfin itself (POST /Users/AuthenticateByName). A Jellyfin administrator
#      becomes a dashboard "admin"; any other Jellyfin user becomes a read-only "user", but
#      only if listed in DASHBOARD_ALLOWED_USERS ("*" allows every Jellyfin user). Disabled
#      Jellyfin accounts are always refused.
#
# Roles: "admin" can do everything. "user" is read-only: GET requests only, and not the
# private /<ADMIN_PATH> board. This is enforced here, in one place, for every route, so a
# new endpoint is read-only for non-admins by default.
#
# The cookie is stateless: "v2.<payload>.<HMAC>", signed with a key derived from a
# persistent secret + the local username and password. The payload holds the username,
# role, expiry and (for Jellyfin sessions) the Jellyfin user id. Consequences:
#   - sessions survive a restart (the secret is stored in a 0600 file, or set
#     SESSION_SECRET in .env to manage it yourself);
#   - changing DASHBOARD_PASSWORD (or deleting the secret file) logs everybody out;
#   - Jellyfin sessions are re-checked against Jellyfin every few minutes, so disabling,
#     demoting or un-listing a user takes effect without waiting for the cookie to expire.
#     If Jellyfin can't be reached the last known role is kept;
#   - "Log out" clears the cookie in that browser but can't revoke a copy of it
#     elsewhere before it expires — rotate the secret for that.
DASHBOARD_USERNAME = os.environ.get("DASHBOARD_USERNAME", "")
DASHBOARD_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")
JELLYFIN_LOGIN = os.environ.get("JELLYFIN_LOGIN", "").strip().lower() in ("1", "true", "yes", "on")
_allowed_raw = [u.strip() for u in os.environ.get("DASHBOARD_ALLOWED_USERS", "").split(",") if u.strip()]
ALLOW_ALL_JELLYFIN_USERS = "*" in _allowed_raw
DASHBOARD_ALLOWED_USERS = {u.casefold() for u in _allowed_raw if u != "*"}
LOCAL_LOGIN_CONFIGURED = bool(DASHBOARD_USERNAME and DASHBOARD_PASSWORD)
AUTH_CONFIGURED = LOCAL_LOGIN_CONFIGURED or JELLYFIN_LOGIN

if not AUTH_CONFIGURED:
    print("[SECURITY WARNING] Neither DASHBOARD_USERNAME/DASHBOARD_PASSWORD nor "
          "JELLYFIN_LOGIN=true is set in .env. Every request to this app will be "
          "rejected until one is — see .env.example. This app has no other access control.")
elif JELLYFIN_LOGIN and not LOCAL_LOGIN_CONFIGURED:
    print("[auth] JELLYFIN_LOGIN is on but DASHBOARD_USERNAME/DASHBOARD_PASSWORD aren't set: "
          "there is no local fallback, so nobody can sign in while Jellyfin is down.")
if JELLYFIN_LOGIN and not ALLOW_ALL_JELLYFIN_USERS and not DASHBOARD_ALLOWED_USERS:
    print("[auth] Jellyfin login is on: only Jellyfin administrators can sign in. Set "
          "DASHBOARD_ALLOWED_USERS to let named non-admin users in as read-only.")

SESSION_COOKIE = "dashboard_session"
try:
    SESSION_DAYS = min(max(float(os.environ.get("SESSION_DAYS", "30")), 0.01), 365)
except ValueError:
    SESSION_DAYS = 30.0
SESSION_SHORT_HOURS = 12   # lifetime when "Keep me signed in" is unticked (cookie also ends with the browser session)
LOGIN_MAX_FAILS = 5        # failed logins from one IP before it's locked out ...
LOGIN_USER_MAX_FAILS = 10  # ... or against one username (from anywhere) ...
LOGIN_LOCKOUT_SECS = 60    # ... for this long
JF_RECHECK_SECS = 300      # how often a Jellyfin session is re-checked against Jellyfin
JF_RETRY_SECS = 30         # ... and how soon to retry when Jellyfin couldn't be reached


def _load_session_secret() -> bytes:
    env = os.environ.get("SESSION_SECRET", "")
    if len(env) >= 16:
        return env.encode()
    path = os.path.join(os.path.expanduser("~"), ".config", "dashboard-session-secret")
    try:
        with open(path, "r", encoding="utf-8") as f:
            existing = f.read().strip()
        if len(existing) >= 32:
            return existing.encode()
    except OSError:
        pass
    new = secrets.token_hex(32)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new)
    except OSError as e:
        print(f"[auth] couldn't save a session secret to {path} ({e}); sessions will "
              "reset on every restart. Set SESSION_SECRET in .env to avoid that.")
    return new.encode()


def _session_key() -> bytes:
    # Bound to the local username + password, so changing either one invalidates every session.
    return hmac.new(_load_session_secret(),
                    f"{DASHBOARD_USERNAME}\0{DASHBOARD_PASSWORD}".encode(),
                    hashlib.sha256).digest()

_SESSION_KEY = _session_key()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _make_session_token(lifetime_secs: float, username: str, role: str,
                        source: str, jf_user_id: str = "") -> str:
    payload = {"u": username, "r": role, "s": source, "i": jf_user_id,
               "e": int(time.time() + lifetime_secs), "n": secrets.token_urlsafe(6)}
    body = "v2." + _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(_SESSION_KEY, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def _read_session(token: str) -> Optional[Dict[str, Any]]:
    """The cookie's payload if its signature and expiry are good, else None."""
    try:
        version, b64, sig = token.split(".")
        if version != "v2":
            return None
        good = hmac.new(_SESSION_KEY, f"{version}.{b64}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(_b64d(b64))
        if int(data["e"]) < time.time():
            return None
        if data.get("r") not in ("admin", "user") or data.get("s") not in ("local", "jellyfin"):
            return None
        if not isinstance(data.get("u"), str):
            return None
        return data
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def _credentials_match(username: str, password: str) -> bool:
    # compare_digest on bytes: constant-time, and safe with non-ASCII input.
    if not LOCAL_LOGIN_CONFIGURED:
        return False
    return (secrets.compare_digest(username.encode(), DASHBOARD_USERNAME.encode())
            & secrets.compare_digest(password.encode(), DASHBOARD_PASSWORD.encode()))


def _is_browser(request: Request) -> bool:
    # Browsers send "Mozilla/5.0 ..." (and, on HTTPS/localhost, Sec-Fetch-* headers); curl and
    # scripts don't. A browser that once saved this site's old Basic-auth prompt keeps re-sending
    # that header on every request, which would make "Log out" do nothing, so Basic is for scripts only.
    return "sec-fetch-mode" in request.headers or "mozilla" in request.headers.get("user-agent", "").lower()


def _basic_header_valid(header: str) -> bool:
    if not header.lower().startswith("basic "):
        return False
    try:
        user, _, pw = base64.b64decode(header[6:].strip()).decode("utf-8").partition(":")
    except Exception:
        return False
    return _credentials_match(user, pw)


def _safe_next(target: str) -> str:
    # Only same-site paths: "/media" yes, "//evil.com", "/\evil.com" or "https://..." no.
    if target.startswith("/") and not target.startswith("//") and "\\" not in target and "\n" not in target and "\r" not in target:
        return target
    return "/"


# --- Jellyfin as the login provider ---

def _role_from_jellyfin_user(user: Dict[str, Any]) -> Optional[str]:
    """'admin' / 'user' for a Jellyfin user object, or None if they may not use the dashboard."""
    policy = user.get("Policy") or {}
    if policy.get("IsDisabled"):
        return None
    if policy.get("IsAdministrator"):
        return "admin"
    if ALLOW_ALL_JELLYFIN_USERS or str(user.get("Name", "")).casefold() in DASHBOARD_ALLOWED_USERS:
        return "user"
    return None


async def _jellyfin_authenticate(username: str, password: str) -> tuple:
    """Ask Jellyfin to check a login. Returns ("ok", user_dict), ("denied", None) or ("unreachable", None)."""
    # A fixed device id per username, so repeated logins reuse one entry in Jellyfin's device list.
    device_id = hashlib.sha256(f"dashboard-login:{username.casefold()}".encode()).hexdigest()[:32]
    client_header = (f'MediaBrowser Client="Dashboard", Device="Dashboard login", '
                     f'DeviceId="{device_id}", Version="1.0"')
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            res = await client.post(f"{JELLYFIN_URL}/Users/AuthenticateByName",
                                    json={"Username": username, "Pw": password},
                                    headers={"Authorization": client_header, "Accept": "application/json"})
            if res.status_code in (400, 401, 403):
                return "denied", None
            if res.status_code != 200:
                return "unreachable", None
            data = res.json()
            user = data.get("User")
            if not isinstance(user, dict) or not user.get("Id"):
                return "unreachable", None
            token = data.get("AccessToken")
            if token:   # we only wanted the yes/no: drop the access token Jellyfin just issued
                with contextlib.suppress(httpx.HTTPError):
                    await client.post(f"{JELLYFIN_URL}/Sessions/Logout",
                                      headers={"Authorization": f'MediaBrowser Token="{token}"'})
            return "ok", user
    except (httpx.HTTPError, ValueError):
        return "unreachable", None


_jf_role_cache: Dict[str, tuple] = {}   # jellyfin user id -> (checked_at, role or None)


async def _jellyfin_session_role(session: Dict[str, Any]) -> Optional[str]:
    """The role a Jellyfin-sourced session has right now (None = no longer allowed in)."""
    if not JELLYFIN_LOGIN:
        return None    # Jellyfin login was switched off: those sessions stop working
    uid = session.get("i") or ""
    if not uid or not JELLYFIN_API_KEY:
        return session["r"]    # can't re-check; keep what the cookie says
    now = time.time()
    cached = _jf_role_cache.get(uid)
    if cached and now - cached[0] < JF_RECHECK_SECS:
        return cached[1]
    fallback = cached[1] if cached else session["r"]
    role: Optional[str] = fallback
    stamp = now - JF_RECHECK_SECS + JF_RETRY_SECS    # on failure, try again in JF_RETRY_SECS
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            res = await client.get(f"{JELLYFIN_URL}/Users/{quote(uid, safe='')}", headers=_jf_headers())
        if res.status_code == 404:
            role, stamp = None, now          # the user was deleted
        elif res.status_code == 200:
            role, stamp = _role_from_jellyfin_user(res.json()), now
    except (httpx.HTTPError, ValueError):
        pass
    _jf_role_cache[uid] = (stamp, role)
    return role


async def _identify(request: Request) -> Optional[tuple]:
    """(username, role) for the request's session cookie or Basic header, else None."""
    session = _read_session(request.cookies.get(SESSION_COOKIE, ""))
    if session:
        if session["s"] == "local":
            if LOCAL_LOGIN_CONFIGURED:
                return session["u"], session["r"]
        else:
            role = await _jellyfin_session_role(session)
            if role:
                return session["u"], role
    if not _is_browser(request) and _basic_header_valid(request.headers.get("authorization", "")):
        return DASHBOARD_USERNAME, "admin"
    return None


def _user_may(method: str, path: str) -> bool:
    """What a read-only ("user") account may request."""
    if path == "/logout":
        return method == "POST"
    if path == f"/{ADMIN_PATH}" or path.startswith(f"/{ADMIN_PATH}/"):
        return False
    return method in ("GET", "HEAD")


_login_fails: Dict[str, List[float]] = {}

def _login_locked(key: str, max_fails: int = LOGIN_MAX_FAILS) -> int:
    """Seconds left on this key's ("ip:..." / "user:...") lockout (0 = not locked)."""
    now = time.time()
    if len(_login_fails) > 5000:    # keys can be attacker-chosen usernames: don't grow forever
        for k in [k for k, v in _login_fails.items() if not v or now - v[-1] >= LOGIN_LOCKOUT_SECS]:
            del _login_fails[k]
    recent = [t for t in _login_fails.get(key, []) if now - t < LOGIN_LOCKOUT_SECS]
    _login_fails[key] = recent
    if len(recent) >= max_fails:
        return int(LOGIN_LOCKOUT_SECS - (now - recent[0])) + 1
    return 0


def _cookie_secure(request: Request) -> bool:
    override = os.environ.get("COOKIE_SECURE", "").strip().lower()
    if override in ("1", "true", "yes"):
        return True
    if override in ("0", "false", "no"):
        return False
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"


app = FastAPI(title=f"{DASHBOARD_NAME} Server Engine")


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    if path == "/login":
        return await call_next(request)
    if not AUTH_CONFIGURED:
        # Fail closed: never run unauthenticated just because .env is incomplete.
        return JSONResponse(status_code=500, content={
            "detail": "Dashboard authentication is not configured. Set DASHBOARD_USERNAME "
                      "and DASHBOARD_PASSWORD (or JELLYFIN_LOGIN=true) in .env — see .env.example."})
    ident = await _identify(request)
    if ident:
        request.state.username, request.state.role = ident
        if request.state.role != "admin" and not _user_may(request.method, path):
            return JSONResponse(status_code=403, content={
                "detail": "This account is read-only: only dashboard admins can do that."})
        return await call_next(request)
    wants_page = request.method == "GET" and "text/html" in request.headers.get("accept", "")
    if wants_page:
        target = path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=303)
    return JSONResponse(status_code=401, content={"detail": "Not signed in"})


def _render_login(error: str = "", next_url: str = "/", status_code: int = 200, retry_after: int = 0) -> HTMLResponse:
    for p in (os.path.join(os.path.dirname(__file__), "login.html"), "login.html"):
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                page = f.read()
            break
    else:
        raise HTTPException(status_code=404, detail="login.html file not found.")
    hint = "Use your Jellyfin username and password." if JELLYFIN_LOGIN else ""
    page = (page.replace("{{DASHBOARD_NAME}}", html.escape(DASHBOARD_NAME))
                .replace("{{ERROR}}", html.escape(error))
                .replace("{{HINT}}", html.escape(hint))
                .replace("{{NEXT}}", html.escape(next_url, quote=True)))
    headers = {"Cache-Control": "no-store"}
    if retry_after:
        headers["Retry-After"] = str(retry_after)
    return HTMLResponse(page, status_code=status_code, headers=headers)


@app.get("/login", include_in_schema=False)
async def login_page(request: Request, next: str = "/"):
    if AUTH_CONFIGURED and await _identify(request):
        return RedirectResponse(_safe_next(next), status_code=303)
    return _render_login(next_url=_safe_next(next))


@app.post("/login", include_in_schema=False)
async def login_submit(request: Request):
    # The form is urlencoded; parsed by hand so this doesn't need python-multipart.
    raw = await request.body()
    if len(raw) > 8192:
        return _render_login("Request too large.", "/", 413)
    form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
    next_url = _safe_next(form.get("next", "/"))
    username = form.get("username", "").strip()[:100]
    password = form.get("password", "")
    ip_key = f"ip:{request.client.host if request.client else '?'}"
    user_key = f"user:{username.casefold()}"
    wait = max(_login_locked(ip_key), _login_locked(user_key, LOGIN_USER_MAX_FAILS))
    if wait:
        return _render_login(f"Too many failed attempts. Try again in {wait} seconds.", next_url, 429, wait)
    if not AUTH_CONFIGURED:
        return _render_login("Login isn't configured: set DASHBOARD_USERNAME and DASHBOARD_PASSWORD "
                             "(or JELLYFIN_LOGIN=true) in .env.", next_url, 500)

    who: Optional[tuple] = None    # (username, role, source, jellyfin user id)
    if _credentials_match(username, password):
        who = (DASHBOARD_USERNAME, "admin", "local", "")
    elif JELLYFIN_LOGIN and username and password:
        outcome, jf_user = await _jellyfin_authenticate(username, password)
        if outcome == "unreachable":
            fallback = " Sign in with the local admin account instead." if LOCAL_LOGIN_CONFIGURED else ""
            return _render_login(f"Couldn't reach Jellyfin to check that login.{fallback}", next_url, 503)
        if outcome == "ok" and jf_user:
            role = _role_from_jellyfin_user(jf_user)
            if not role:
                return _render_login("That Jellyfin account isn't allowed to use this dashboard.", next_url, 403)
            who = (str(jf_user.get("Name") or username), role, "jellyfin", str(jf_user["Id"]))
            _jf_role_cache[who[3]] = (time.time(), role)
    if not who:
        for key in (ip_key, user_key):
            _login_fails.setdefault(key, []).append(time.time())
        await asyncio.sleep(0.5)   # slows down guessing even before the lockout kicks in
        return _render_login("Wrong username or password.", next_url, 401)

    _login_fails.pop(ip_key, None)
    _login_fails.pop(user_key, None)
    remember = form.get("remember") == "on"
    lifetime = SESSION_DAYS * 86400 if remember else SESSION_SHORT_HOURS * 3600
    resp = RedirectResponse(next_url, status_code=303)
    resp.set_cookie(SESSION_COOKIE, _make_session_token(lifetime, who[0], who[1], who[2], who[3]),
                    max_age=int(lifetime) if remember else None,   # no max_age = ends when the browser closes
                    httponly=True, samesite="lax", secure=_cookie_secure(request), path="/")
    return resp


@app.post("/logout", include_in_schema=False)
async def logout():
    # POST-only so another site can't log you out with an <img> tag; the SameSite cookie
    # isn't sent on cross-site POSTs, so this also can't be triggered from elsewhere.
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/api/me", include_in_schema=False)
async def whoami(request: Request):
    """Who the dashboard thinks you are: shown next to the Log out button."""
    return {"username": request.state.username, "role": request.state.role}

# No CORS middleware: the frontend is served by this same app (same origin),
# so cross-origin access isn't needed. If you ever need cross-origin access, add
# CORSMiddleware back with an explicit, narrow allow_origins list — never "*"
# combined with credentials. The session cookie is SameSite=Lax, so other sites
# can't make authenticated POST/PUT/DELETE requests with it.

# --- GLOBAL CACHES FOR BACKGROUND METRICS ---
disk_smart_cache: Dict[str, Any] = {}
network_speed_cache: Dict[str, Any] = {
    "down": "0 B/s", "up": "0 B/s", 
    "down_kbps": 0.0, "up_kbps": 0.0
}
disk_io_cache: Dict[str, Any] = {"read_kbps": 0.0, "write_kbps": 0.0}
public_ip_cache: str = "--"
qb_session_cookie: str = ""

# Status + telemetry for the SERVICES_TO_MONITOR systemd units, plus WireGuard,
# Tailscale, qBittorrent, and Jellyfin. All of this used to be fetched live on
# every /api/dashboard/metrics request (subprocess spawns for `systemctl
# is-active` / `wg show` / `tailscale status`, plus Jellyfin HTTP calls) — that
# meant up to 5 subprocess forks + 4 HTTP requests every 2s, multiplied by
# however many browser tabs had the dashboard open. A single shared background
# loop (update_service_telemetry_loop, below) now populates these caches once
# per TELEMETRY_POLL_INTERVAL regardless of how many clients are polling, and
# /api/dashboard/services reads from the same service_status_cache instead of
# re-running `systemctl is-active` on its own overlapping timer.
service_status_cache: Dict[str, str] = {}
wireguard_cache: Dict[str, Any] = {
    "status": "inactive", "handshake": "--", "endpoint": "--",
    "transfer_rx": "0 B", "transfer_tx": "0 B"
}
tailscale_cache: Dict[str, Any] = {
    "status": "inactive", "node_ip": "--", "active_peers": 0, "exit_node_active": False
}
qbittorrent_cache: Dict[str, Any] = {
    "status": "inactive", "active_torrents": 0, "dl_speed": "0 B/s", "ul_speed": "0 B/s"
}
jellyfin_cache: Dict[str, Any] = {"version": "v--", "playing": []}
TELEMETRY_POLL_INTERVAL = 3  # seconds between service-status / tunnel / qBittorrent / Jellyfin refreshes

pihole_update_cache: dict = {
    "core": {"current": "Unknown", "latest": "Unknown", "update_available": False},
    "web": {"current": "Unknown", "latest": "Unknown", "update_available": False},
    "ftl": {"current": "Unknown", "latest": "Unknown", "update_available": False},
    "has_updates": False
}

# --- External Request Map (Pi-hole allowed domains, geolocated) ---
# Pi-hole doesn't record the resolved IP for a query, only the domain, so this
# resolves each top domain ourselves and geolocates the resulting public IP via
# ip-api.com's free batch endpoint (no key, up to 100 IPs per call, counts as a
# single request against its 45 req/min limit). geoip_cache is keyed by IP and
# never expires within the process lifetime — a given IP's location essentially
# never changes, so there's no reason to re-look it up every cycle, only for
# genuinely new IPs. external_requests_cache is what /api/telemetry/pihole/geomap
# actually serves.
geoip_cache: Dict[str, Dict[str, Any]] = {}
external_requests_cache: List[Dict[str, Any]] = []
GEOMAP_POLL_INTERVAL = 300     # 5 min — this hits Pi-hole's stats API and (for new
                                # IPs only) ip-api.com, neither of which needs to be
                                # polled anywhere near as often as live telemetry
GEOMAP_MAX_DOMAINS = 40        # cap on distinct top domains resolved+geolocated per
                                # cycle — bounds DNS lookups and keeps the ip-api.com
                                # batch comfortably within its free-tier limits
# Domains under these suffixes are never going to resolve to a public, mappable
# address (mDNS, router/NAS admin UIs, RFC 6762/8375/7788 special-use names) —
# skip resolving them entirely rather than eating a DNS timeout for each one.
GEOMAP_SKIP_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa")

# Global state to keep track of CPU core tick deltas and disk I/O
prev_cpu_cores_ticks: Dict[str, List[float]] = {}
prev_disk_io_ticks: Dict[str, Any] = {"time": 0.0, "read_sectors": 0, "write_sectors": 0}

# --- Process monitoring ---
# "High CPU" = sustained usage at/above this percent across several consecutive
# samples (avoids flagging brief legitimate spikes).
HIGH_CPU_THRESHOLD = 80.0
HIGH_CPU_SUSTAIN_CYCLES = 2
# "Hanging" here means stuck in uninterruptible sleep (D state) — the classic
# Linux signal of a process blocked on I/O that isn't coming back — across
# several consecutive samples. This is a heuristic, not a guarantee.
HANG_STATE_CHAR = "D"
HANG_SUSTAIN_CYCLES = 5
PROCESS_POLL_INTERVAL = 3  # seconds between /proc samples
PROCESS_LIST_LIMIT = 20    # rows returned to the frontend

process_cache: List[Dict[str, Any]] = []
_process_prev_ticks: Dict[int, Dict[str, float]] = {}
_process_streaks: Dict[int, Dict[str, int]] = {}
_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100

# get_service_main_pids() shells out to `systemctl show -p MainPID` once per
# monitored service (5 subprocess spawns as currently configured). Main PIDs
# only change when a service restarts, so re-resolving them every single
# PROCESS_POLL_INTERVAL cycle (every 3s) is wasted work — refresh on a longer
# cadence instead and reuse the cached map in between.
_service_pid_cache: Dict[int, str] = {}
_service_pid_cycle_count = 0
SERVICE_PID_REFRESH_CYCLES = 10  # ~30s at the default PROCESS_POLL_INTERVAL

# Live Services Monitored
SERVICES_TO_MONITOR = [
    "jellyfin",
    "pihole-FTL",
    "qbittorrent",
    "wg-quick@windscribe",
    "tailscaled",
    "smbd",
    # The arr stack (native installs: Servarr script units, and Seerr built from source).
    # Each has a web UI link in its row, built from TAILSCALE_IP + the port in its *_URL setting.
    "sonarr",
    "radarr",
    "prowlarr",
    "seerr",
]

# windscribe-switch (source: ./windscribe-switch in this repo, installed at
# /usr/local/bin/windscribe-switch) — a bash script that switches Windscribe
# WireGuard locations via a shared template + per-location .conf/.env files, with handshake
# verification and auto-revert on failure. This app shells out to it; it
# does not reimplement any of that logic.
WINDSCRIBE_SWITCH_BIN = "/usr/local/bin/windscribe-switch"
WINDSCRIBE_LOCATION_RE = re.compile(r'^[A-Za-z0-9_-]+$')
# tools/windscribe_fetch.py from this repo, installed root-owned (see README).
WINDSCRIBE_FETCH_BIN = "/usr/local/bin/windscribe-fetch"

# --- Package manager ---
APT_LOG_LINES = 30
APT_FLAGS = ["-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
APT_ENV = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}  # C locale: output parsing below is English-only

package_state: Dict[str, Any] = {
    "status": "idle",              # idle | checking | running
    "operation": None,             # upgrade | full-upgrade | autoremove (while running)
    "progress": 0,
    "phase": "",
    "current_package": "",
    "log_tail": [],
    "available_packages": 0,
    "packages": [],
    "kept_back": [],               # packages plain `upgrade` refuses to touch
    "full_upgrade_removes": [],    # what full-upgrade WOULD remove (only computed if kept_back)
    "autoremove": [],              # what autoremove WOULD remove
    "reboot_required": False,
    "last_checked": "Never",
    "last_result": None,
}
_apt_lock = asyncio.Lock()         # apt/dpkg allow one operation at a time
_background_tasks: set = set()

def parse_apt_simulation(text: str):
    installs, removes, kept_back = [], [], []
    in_kept = False
    for line in text.splitlines():
        if line.startswith("The following packages have been kept back"):
            in_kept = True
            continue
        if in_kept:
            if line.startswith("  "):
                kept_back.extend(line.split())
                continue
            in_kept = False
        if line.startswith("Inst "):
            parts = line.split()
            if len(parts) >= 4:
                installs.append({
                    "name": parts[1],
                    "old_version": parts[2].strip("[]") if parts[2].startswith("[") else "N/A",
                    "new_version": parts[3].strip("()") if parts[3].startswith("(") else parts[2].strip("()"),
                })
        elif line.startswith("Remv "):
            parts = line.split()
            removes.append({"name": parts[1], "version": parts[2].strip("[]") if len(parts) > 2 else ""})
    return installs, removes, kept_back

async def simulate_apt(operation: str):
    proc = await asyncio.create_subprocess_exec(
        "apt-get", "-s", operation,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=APT_ENV
    )
    stdout, _ = await proc.communicate()
    return parse_apt_simulation(stdout.decode(errors="replace"))

async def refresh_package_lists(update_index: bool):
    if update_index:
        p = await asyncio.create_subprocess_exec(
            "sudo", "apt-get", "update", "-y",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL
        )
        await p.wait()
    installs, _, kept_back = await simulate_apt("upgrade")
    _, autoremovable, _ = await simulate_apt("autoremove")
    fu_removes = []
    if kept_back:
        _, fu_removes, _ = await simulate_apt("full-upgrade")
    package_state.update(
        packages=installs, available_packages=len(installs), kept_back=kept_back,
        full_upgrade_removes=fu_removes, autoremove=autoremovable,
        reboot_required=os.path.exists("/var/run/reboot-required"),
        last_checked=time.strftime("%H:%M:%S"),
    )

async def run_apt_operation(operation: str):
    log = collections.deque(maxlen=APT_LOG_LINES)
    package_state.update(status="running", operation=operation, progress=0,
                         phase="starting", current_package="", log_tail=[])
    try:
        installs, removes, _ = await simulate_apt(operation)
        total = len(removes) if operation == "autoremove" else len(installs)

        proc = await asyncio.create_subprocess_exec(
            "sudo", "apt-get", *APT_FLAGS, operation,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=APT_ENV
        )
        gets = unpacked = configured = removed = 0
        async for raw in proc.stdout:
            line = raw.decode(errors="replace").rstrip()
            if not line:
                continue
            log.append(line)
            if line.startswith("Get:"):
                gets += 1; package_state["phase"] = "downloading"
            elif line.startswith("Unpacking "):
                unpacked += 1; package_state["phase"] = "unpacking"
                package_state["current_package"] = line.split()[1]
            elif line.startswith("Setting up "):
                configured += 1; package_state["phase"] = "configuring"
                package_state["current_package"] = line.split()[2]
            elif line.startswith("Removing "):
                removed += 1; package_state["phase"] = "removing"
                package_state["current_package"] = line.split()[1]
            if total:
                # upgrade: each package passes through download, unpack, configure (3 steps)
                done, steps = (removed, total) if operation == "autoremove" else (gets + unpacked + configured, total * 3)
                package_state["progress"] = min(99, int(done / steps * 100))
            package_state["log_tail"] = list(log)

        rc = await proc.wait()
        package_state["last_result"] = {
            "operation": operation, "success": rc == 0, "returncode": rc,
            "finished_at": time.strftime("%H:%M:%S"),
        }
        package_state["progress"] = 100 if rc == 0 else package_state["progress"]
        await refresh_package_lists(update_index=False)
    except Exception as e:
        print(f"[Package Operation Exception]: {e}")
        package_state["last_result"] = {"operation": operation, "success": False,
                                        "returncode": -1, "finished_at": time.strftime("%H:%M:%S")}
    finally:
        package_state.update(status="idle", operation=None, phase="", current_package="")

async def _run_and_release(operation: str):
    try:
        await run_apt_operation(operation)
    finally:
        _apt_lock.release()

class PackageOperation(BaseModel):
    operation: str  # "upgrade" | "full-upgrade" | "autoremove"

# Config Details — populated from environment variables (see .env.example)
JELLYFIN_URL = os.environ.get("JELLYFIN_URL", "http://192.168.1.10:8096")
JELLYFIN_API_KEY = os.environ.get("JELLYFIN_API_KEY", "")

def _jf_headers(accept_json: bool = True) -> Dict[str, str]:
    """Auth header for every Jellyfin call; JSON endpoints also ask for a JSON reply."""
    headers = {"Authorization": f'MediaBrowser Token="{JELLYFIN_API_KEY}"'}
    if accept_json:
        headers["Accept"] = "application/json"
    return headers
PIHOLE_URL = os.environ.get("PIHOLE_URL", "http://192.168.1.10/api")
PIHOLE_PASSWORD = os.environ.get("PIHOLE_PASSWORD", "")
QBITTORRENT_URL = os.environ.get("QBITTORRENT_URL", "http://192.168.1.10:8080")
QBITTORRENT_USERNAME = os.environ.get("QBITTORRENT_USERNAME", "admin")
QBITTORRENT_PASSWORD = os.environ.get("QBITTORRENT_PASSWORD", "")

REQUIRED_ENV_VARS = ["JELLYFIN_API_KEY", "PIHOLE_PASSWORD", "QBITTORRENT_PASSWORD"]
_missing_env = [v for v in REQUIRED_ENV_VARS if not os.environ.get(v)]
if _missing_env:
    print(f"[Config Warning] Missing environment variables: {', '.join(_missing_env)}. "
          f"Set them in a .env file — see .env.example. Related integrations will fail until then.")

# Torrent states that count as "active" (i.e. not paused/idle)
QB_INACTIVE_STATES = {"pausedUP", "pausedDL"}

class PowerAction(BaseModel):
    action: str

class ServiceAction(BaseModel):
    service: str
    action: str

class ProcessAction(BaseModel):
    pid: int
    action: str  # "terminate" | "kill" | "restart_service"

class PiholeAction(BaseModel):
    action: str
    duration: int = 0

class JellyfinCommand(BaseModel):
    session_id: str
    command: str

class SubtitleToggleRequest(BaseModel):
    session_id: str

class WindscribeSwitchRequest(BaseModel):
    location: str

def _render_page(filename: str) -> HTMLResponse:
    # Pages are read on every request (so edits show up without a restart) and the
    # {{DASHBOARD_NAME}} placeholders are filled in, HTML-escaped.
    for html_path in (os.path.join(os.path.dirname(__file__), filename), filename):
        if os.path.exists(html_path):
            with open(html_path, encoding="utf-8") as f:
                page = f.read().replace("{{DASHBOARD_NAME}}", html.escape(DASHBOARD_NAME))
            return HTMLResponse(page)
    raise HTTPException(status_code=404, detail=f"{filename} file not found.")

@app.get("/")
async def serve_dashboard_frontend():
    return _render_page("index.html")

# The Media page (Jellyfin, TV remote, Sonarr/Radarr/Seerr, downloads, media integrity).
@app.get("/media")
@app.get("/media.html")
async def serve_media_frontend():
    return _render_page("media.html")

# --- Admin ideas board (unlinked page, same login as the rest of the dashboard) ---
# A private kanban of dashboard ideas. It is not linked from any page; it lives at
# /<ADMIN_PATH> (default "admin"; set ADMIN_PATH in .env to something less guessable) and
# sits behind the global login like every other route. Its state is one JSON file.
ADMIN_PATH = re.sub(r"[^A-Za-z0-9_-]", "", os.environ.get("ADMIN_PATH", "")) or "admin"
ADMIN_IDEAS_FILE = os.path.expanduser(
    os.environ.get("ADMIN_IDEAS_FILE") or "~/.config/dashboard-admin/ideas.json")
_IDEA_COLUMNS = {"idea", "branch", "test", "open", "park", "done"}
_IDEA_KINDS = {"ok", "warn", "no", "unk"}
_ideas_lock = asyncio.Lock()

class IdeasBody(BaseModel):
    cards: List[Dict[str, Any]]

def _clean_ideas(cards: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep only known fields, with sane types and lengths, so a bad request can't bloat the file."""
    if len(cards) > 300:
        raise HTTPException(status_code=422, detail="Too many cards (max 300).")
    def text(v, n):
        return v[:n] if isinstance(v, str) else ""
    out, seen = [], set()
    for c in cards:
        cid = c.get("id")
        if not isinstance(cid, int) or isinstance(cid, bool) or cid in seen:
            raise HTTPException(status_code=422, detail="Every card needs a unique integer id.")
        if c.get("col") not in _IDEA_COLUMNS:
            raise HTTPException(status_code=422, detail=f"Card {cid} has an unknown column.")
        seen.add(cid)
        card = {
            "id": cid, "col": c["col"], "t": text(c.get("t"), 200), "d": text(c.get("d"), 1000),
            "m": [text(x, 60) for x in (c.get("m") if isinstance(c.get("m"), list) else [])[:8]],
            "k": c.get("k") if c.get("k") in _IDEA_KINDS else "unk",
            "r": text(c.get("r"), 500),
        }
        if c["col"] == "done" and isinstance(c.get("done"), str):
            card["done"] = c["done"][:10]
        out.append(card)
    return out

def _write_ideas(cards: List[Dict[str, Any]]) -> None:
    directory = os.path.dirname(ADMIN_IDEAS_FILE)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ideas-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"cards": cards}, f, ensure_ascii=False, indent=1)
        os.replace(tmp, ADMIN_IDEAS_FILE)   # atomic: a crash can't leave half a file
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise

async def serve_admin_ideas():
    page = _render_page("admin.html")
    page.headers["Cache-Control"] = "no-store"
    page.headers["X-Robots-Tag"] = "noindex, nofollow"
    return page

async def get_admin_ideas():
    # {"cards": null} means nothing has been saved yet, so the page shows its built-in starter cards.
    try:
        with open(ADMIN_IDEAS_FILE, encoding="utf-8") as f:
            cards = json.load(f).get("cards")
        return {"cards": cards if isinstance(cards, list) else None}
    except FileNotFoundError:
        return {"cards": None}
    except (OSError, ValueError) as e:
        raise HTTPException(status_code=500, detail=f"Couldn't read the ideas file: {e}") from None

async def put_admin_ideas(body: IdeasBody):
    cleaned = _clean_ideas(body.cards)
    async with _ideas_lock:
        try:
            await asyncio.to_thread(_write_ideas, cleaned)
        except OSError as e:
            raise HTTPException(status_code=500, detail=f"Couldn't save the ideas file: {e}") from None
    return {"saved": len(cleaned)}

app.add_api_route(f"/{ADMIN_PATH}", serve_admin_ideas, methods=["GET"], include_in_schema=False)
app.add_api_route(f"/{ADMIN_PATH}/state", get_admin_ideas, methods=["GET"], include_in_schema=False)
app.add_api_route(f"/{ADMIN_PATH}/state", put_admin_ideas, methods=["PUT"], include_in_schema=False)

# --- LIVE SYSTEM UTILITIES ---

def get_system_uptime() -> str:
    try:
        with open('/proc/uptime', 'r') as f:
            uptime_seconds = float(f.readline().split()[0])
        days = int(uptime_seconds // (24 * 3600))
        hours = int((uptime_seconds % (24 * 3600)) // 3600)
        minutes = int((uptime_seconds % 3600) // 60)
        seconds = int(uptime_seconds % 60)
        return f"{days}d {hours:02d}:{minutes:02d}:{seconds:02d}"
    except Exception:
        return "0d 00:00:00"

def get_cpu_temperature() -> str:
    for zone in ["thermal_zone0", "hwmon0/temp1_input"]:
        path = f"/sys/class/thermal/{zone}/temp"
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    temp_raw = int(f.read().strip())
                return str(round(temp_raw / 1000))
            except Exception:
                continue
    return "0"

async def get_pihole_sid(client: httpx.AsyncClient) -> str:
    """Helper to authenticate with Pi-hole v6 API and return a session ID."""
    try:
        res = await client.post(
            f"{PIHOLE_URL}/auth",
            json={"password": PIHOLE_PASSWORD},
            timeout=2.0
        )
        if res.status_code == 200:
            return res.json().get("session", {}).get("sid", "")
    except Exception:
        pass
    return ""

def is_mappable_public_ip(ip_str: str) -> bool:
    """True only for a routable public address — excludes private/LAN
    (RFC1918), loopback, link-local, CGNAT, and other reserved/multicast
    ranges, none of which ip-api.com can (or should) geolocate."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
        or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified
    )

async def resolve_domain_to_ip(domain: str, timeout: float = 1.5) -> str:
    """Resolve a domain's first A/AAAA address. Runs the (blocking) stdlib
    resolver in a thread via getaddrinfo's own async form so one slow/hung
    domain can't stall the whole geomap cycle. Returns '' on any failure —
    NXDOMAIN, timeout, or a domain that only resolves internally."""
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, None, family=0, type=0), timeout=timeout
        )
        for info in infos:
            candidate = info[4][0]
            if is_mappable_public_ip(candidate):
                return candidate
    except Exception:
        pass
    return ""

async def geolocate_ips(ips: List[str]) -> Dict[str, Dict[str, Any]]:
    """Batch-geolocate IPs via ip-api.com's free /batch endpoint (HTTP only on
    the free tier — no key, up to 100 queries per call, one call = one request
    against its 45 req/min limit). Results merge into and are returned from
    geoip_cache; already-cached IPs aren't re-sent."""
    to_lookup = [ip for ip in ips if ip not in geoip_cache]
    if not to_lookup:
        return geoip_cache

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            res = await client.post(
                "http://ip-api.com/batch?fields=status,country,city,lat,lon,query",
                json=[{"query": ip} for ip in to_lookup[:100]]
            )
            if res.status_code == 200:
                for entry in res.json():
                    ip = entry.get("query")
                    if ip and entry.get("status") == "success":
                        geoip_cache[ip] = {
                            "country": entry.get("country", "Unknown"),
                            "city": entry.get("city", ""),
                            "lat": entry.get("lat"),
                            "lon": entry.get("lon"),
                        }
    except Exception:
        pass
    return geoip_cache

async def get_cpu_ram_payload():
    global prev_cpu_cores_ticks
    try:
        # 1. Accurate RAM Percentage via MemAvailable
        with open('/proc/meminfo', 'r') as f:
            lines = f.readlines()
        
        mem_data = {}
        for line in lines:
            parts = line.split()
            if parts:
                mem_data[parts[0].replace(':', '')] = int(parts[1])
        
        total = mem_data.get("MemTotal", 0)
        available = mem_data.get("MemAvailable", 0)
        
        if total > 0 and available > 0:
            used = total - available
            # 1 decimal place — on an idle system, whole-percent rounding can
            # make this look frozen even though it's being recalculated live
            # every poll; the underlying value does move, just by <1%.
            ram_percent = round((used / total) * 100, 1)
        else:
            free = mem_data.get("MemFree", 0)
            buffers = mem_data.get("Buffers", 0)
            cached = mem_data.get("Cached", 0)
            sreclaimable = mem_data.get("SReclaimable", 0)
            used = total - free - buffers - cached - sreclaimable
            ram_percent = round((used / total) * 100, 1) if total > 0 else 0
        
        # 2. Per-Core & Overall CPU Utilization
        with open('/proc/stat', 'r') as f:
            stat_lines = f.readlines()
        
        current_cpu_ticks = {}
        for line in stat_lines:
            if line.startswith('cpu'):
                parts = line.strip().split()
                cpu_id = parts[0]
                ticks = [float(x) for x in parts[1:]]
                current_cpu_ticks[cpu_id] = ticks

        per_core_percentages = []
        overall_cpu = 0

        if prev_cpu_cores_ticks:
            for cpu_id, fields2 in current_cpu_ticks.items():
                if cpu_id in prev_cpu_cores_ticks:
                    fields1 = prev_cpu_cores_ticks[cpu_id]
                    idle1, idle2 = fields1[3] + fields1[4], fields2[3] + fields2[4]
                    total1, total2 = sum(fields1), sum(fields2)
                    
                    idle_delta = idle2 - idle1
                    total_delta = total2 - total1
                    
                    usage = round(((total_delta - idle_delta) / total_delta) * 100) if total_delta > 0 else 0
                    
                    if cpu_id == "cpu":
                        overall_cpu = usage
                    else:
                        core_label = f"Core {cpu_id.replace('cpu', '')}"
                        per_core_percentages.append({"core": core_label, "percent": usage})

        prev_cpu_cores_ticks = current_cpu_ticks
        return overall_cpu, ram_percent, per_core_percentages

    except Exception:
        return 0, 0, []

def get_whole_disk_names() -> set:
    """/sys/block lists exactly the whole-disk block devices on the system —
    never partitions — regardless of naming scheme (sd*, nvme*, mmcblk*, vd*,
    etc). This is the canonical way to distinguish a whole disk from a
    partition; pattern-matching on the device name (e.g. 'ends in a letter')
    breaks for nvme/mmcblk, where the whole-disk name itself ends in a digit
    (nvme0n1, mmcblk0)."""
    try:
        return set(os.listdir("/sys/block"))
    except Exception:
        return set()

def resolve_parent_disk(device_path: str) -> str:
    """Resolve a block device (partition or whole disk) to its whole-disk
    device name, via sysfs. A whole disk (sda, nvme0n1, mmcblk0) is detected
    by membership in /sys/block and returned as-is; a partition resolves via
    /sys/class/block/<part> -> .../block/<parent>/<part>, so the parent dir's
    name is the whole-disk name. The parent is only trusted if it really is
    in /sys/block (the old version returned bogus names like '/dev/0:0:0:0'
    for whole-disk devices). Symlinks such as /dev/disk/by-uuid/... and
    /dev/mapper/... are resolved first. Falls back to digit-stripping."""
    try:
        real_dev = os.path.realpath(device_path)
    except Exception:
        real_dev = device_path
    dev_name = os.path.basename(real_dev)
    whole_disks = get_whole_disk_names()
    if dev_name in whole_disks:
        return f"/dev/{dev_name}"
    try:
        real_path = os.path.realpath(f"/sys/class/block/{dev_name}")
        parent_name = os.path.basename(os.path.dirname(real_path))
        if parent_name in whole_disks:
            return f"/dev/{parent_name}"
    except Exception:
        pass
    # Fallback: old heuristic, kept only as a last resort
    return "/dev/" + "".join(c for c in dev_name if not c.isdigit())

# --- Mounted-drive helpers (sizes + mount/unmount) ---
# Mount points the dashboard will never offer to unmount (and the unmount
# endpoint refuses outright, regardless of what the frontend sends).
PROTECTED_MOUNTS = {
    "/", "/boot", "/boot/firmware", "/boot/efi", "/home", "/usr", "/var",
    "/etc", "/opt", "/srv", "/tmp", "/root",
}
UNMOUNT_TIMEOUT = 20.0
MOUNT_ALL_TIMEOUT = 60.0   # NTFS/USB drives can take a while (journal replay etc.)
# Serializes mount/unmount operations so a double-click (or two browser tabs)
# can't run `mount -a` and `umount` against each other.
_mount_lock = asyncio.Lock()

_FSTAB_BY_DIR = {"UUID": "uuid", "LABEL": "label", "PARTUUID": "partuuid", "PARTLABEL": "partlabel"}

def fstab_device_present(spec: str) -> bool:
    """Is the device behind an fstab source (UUID=..., LABEL=..., /dev/...)
    actually plugged in right now? Lets the UI tell 'unmounted, can be
    mounted' apart from 'unmounted because the drive isn't connected'."""
    if spec.startswith("/dev/"):
        return os.path.exists(spec)
    kind, _, value = spec.partition("=")
    sub = _FSTAB_BY_DIR.get(kind)
    value = value.strip('"')
    if not sub or not value:
        return False
    if sub in ("label", "partlabel") and not re.fullmatch(r"[\w.-]+", value):
        return True   # udev escapes odd characters in by-label names; don't guess wrong
    try:
        names = os.listdir(f"/dev/disk/by-{sub}")
    except OSError:
        return False
    return value.lower() in (n.lower() for n in names)

def read_unmounted_fstab_drives(mounted_points: set, fstab_path: str = "/etc/fstab") -> List[Dict[str, Any]]:
    """/etc/fstab entries backed by a real block device that aren't mounted
    right now — i.e. exactly what `mount -a` would try to mount. Skips swap,
    pseudo filesystems, and `noauto` entries (which `mount -a` skips too)."""
    result: List[Dict[str, Any]] = []
    try:
        with open(fstab_path, "r") as f:
            lines = f.readlines()
    except OSError:
        return result
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        spec = _unescape_mount_field(parts[0])
        mount_point = _unescape_mount_field(parts[1])
        fstype = parts[2]
        options = parts[3].split(",") if len(parts) > 3 else []
        if not spec.startswith(("UUID=", "LABEL=", "PARTUUID=", "PARTLABEL=", "/dev/")):
            continue
        if fstype in ("swap", "none") or not mount_point.startswith("/"):
            continue
        if "noauto" in options or mount_point in mounted_points:
            continue
        result.append({
            "mount_point": mount_point,
            "fstype": fstype,
            "present": fstab_device_present(spec),
        })
    return result

def _unescape_mount_field(value: str) -> str:
    """/proc/mounts octal-escapes spaces/tabs/newlines/backslashes (\\040 etc.)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)

def read_mounts() -> List[Dict[str, str]]:
    """Real block-device mounts from /proc/mounts, de-duplicated by mount
    point (a later entry stacked on the same path wins, matching what's
    actually visible). Skips loop devices and pseudo/snap filesystems."""
    by_path: Dict[str, Dict[str, str]] = {}
    with open("/proc/mounts", "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 3:
                continue
            device = _unescape_mount_field(parts[0])
            mount_point = _unescape_mount_field(parts[1])
            fstype = parts[2]
            if not device.startswith("/dev/") or device.startswith("/dev/loop"):
                continue
            if fstype in ("devtmpfs", "tmpfs", "squashfs"):
                continue
            by_path[mount_point] = {"device": device, "mount_point": mount_point, "fstype": fstype}
    return list(by_path.values())

def get_fs_usage(path: str):
    """(total, used, free) in bytes using statvfs, computed the way `df` does:
    free = space available to unprivileged users, percent = used/(used+avail).
    shutil.disk_usage divides by raw total, which under-reports usage on
    filesystems with reserved blocks (ext4's default 5%)."""
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    return total, used, free

def get_whole_disk_size_bytes(base_drive: str) -> int:
    """Size of the entire physical disk (not just the mounted partition),
    from /sys/block/<disk>/size, which is always in 512-byte sectors."""
    try:
        with open(f"/sys/block/{os.path.basename(base_drive)}/size", "r") as f:
            return int(f.read().strip()) * 512
    except Exception:
        return 0

def lookup_smart(base_drive: str) -> Dict[str, Any]:
    """Find cached SMART data for a whole-disk device. smartctl names NVMe
    devices by controller (/dev/nvme0) while /proc/mounts and sysfs use the
    namespace (/dev/nvme0n1), so try both."""
    empty = {"healthy": None, "temperature": None, "life": None, "bad_sectors": None}
    if base_drive in disk_smart_cache:
        return disk_smart_cache[base_drive]
    m = re.match(r"^(/dev/nvme\d+)n\d+$", base_drive)
    if m and m.group(1) in disk_smart_cache:
        return disk_smart_cache[m.group(1)]
    return empty

async def run_windscribe_switch(*args: str, timeout: float = 10.0):
    """Runs the windscribe-switch script with sudo, capturing combined
    stdout+stderr (the script writes its warning/revert messages to stderr,
    and we want those visible either way). Raises asyncio.TimeoutError if
    the script hangs past `timeout` — the caller decides how to handle that
    per-command, since 'up' legitimately needs longer than 'list'/'status'
    (handshake wait, possible auto-revert with a second handshake wait)."""
    proc = await asyncio.create_subprocess_exec(
        "sudo", WINDSCRIBE_SWITCH_BIN, *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise
    return proc.returncode, stdout.decode(errors="replace")

async def check_service_status(service_name: str) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            "systemctl", "is-active", service_name,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, _ = await proc.communicate()
        status = stdout.decode().strip()
        return "active" if status == "active" else "inactive"
    except Exception:
        return "inactive"

def read_process_stat(pid: int):
    """Parse /proc/[pid]/stat. comm is bracketed by the first '(' and last ')'
    since process names can themselves contain spaces or parentheses."""
    with open(f"/proc/{pid}/stat", "r") as f:
        raw = f.read()
    lparen = raw.find("(")
    rparen = raw.rfind(")")
    comm = raw[lparen + 1:rparen]
    fields = raw[rparen + 2:].split()
    state = fields[0]
    utime = float(fields[11])
    stime = float(fields[12])
    return comm, state, utime, stime

def get_process_rss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except Exception:
        pass
    return 0

def get_process_cmdline(pid: int, fallback: str) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        parts = [p.decode(errors="replace") for p in raw.split(b"\x00") if p]
        return " ".join(parts) if parts else fallback
    except Exception:
        return fallback

async def get_service_main_pids() -> Dict[int, str]:
    """Map PID -> service name for each monitored systemd unit, so the process
    monitor can offer a real 'restart service' action instead of a raw kill."""
    mapping: Dict[int, str] = {}
    for service in SERVICES_TO_MONITOR:
        try:
            proc = await asyncio.create_subprocess_exec(
                "systemctl", "show", "-p", "MainPID", "--value", service,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await proc.communicate()
            pid_str = stdout.decode().strip()
            if pid_str and pid_str != "0":
                mapping[int(pid_str)] = service
        except Exception:
            continue
    return mapping

def format_speed(bytes_per_sec: float) -> str:
    if bytes_per_sec < 1024:
        return f"{bytes_per_sec:.0f} B/s"
    if bytes_per_sec < 1024 * 1024:
        return f"{bytes_per_sec / 1024:.1f} KB/s"
    return f"{bytes_per_sec / (1024 * 1024):.1f} MB/s"

async def qbittorrent_login(client: httpx.AsyncClient) -> str:
    """Authenticate with the qBittorrent WebUI API and return the SID cookie, or '' on failure."""
    try:
        res = await client.post(
            f"{QBITTORRENT_URL}/api/v2/auth/login",
            data={"username": QBITTORRENT_USERNAME, "password": QBITTORRENT_PASSWORD},
            headers={"Referer": QBITTORRENT_URL},
            timeout=2.5
        )
        if res.status_code == 200 and res.text.strip() == "Ok.":
            return res.cookies.get("SID", "")
    except Exception:
        pass
    return ""

async def get_qbittorrent_payload() -> Dict[str, Any]:
    """Fetch active torrent count and transfer speeds from qBittorrent's WebUI API.
    Re-authenticates automatically if the cached session cookie has expired."""
    global qb_session_cookie
    result = {"active_torrents": 0, "dl_speed": "0 B/s", "ul_speed": "0 B/s"}
    headers = {"Referer": QBITTORRENT_URL}

    async with httpx.AsyncClient(timeout=2.5) as client:
        for _ in range(2):  # one retry after a fresh login
            cookies = {"SID": qb_session_cookie} if qb_session_cookie else {}
            try:
                transfer_res = await client.get(f"{QBITTORRENT_URL}/api/v2/transfer/info", cookies=cookies, headers=headers)
                torrents_res = await client.get(f"{QBITTORRENT_URL}/api/v2/torrents/info", cookies=cookies, headers=headers)

                if transfer_res.status_code == 403 or torrents_res.status_code == 403:
                    qb_session_cookie = await qbittorrent_login(client)
                    if not qb_session_cookie:
                        break
                    continue  # retry the fetch with the fresh cookie

                if transfer_res.status_code == 200:
                    transfer_data = transfer_res.json()
                    result["dl_speed"] = format_speed(transfer_data.get("dl_info_speed", 0))
                    result["ul_speed"] = format_speed(transfer_data.get("up_info_speed", 0))

                if torrents_res.status_code == 200:
                    torrents = torrents_res.json()
                    result["active_torrents"] = sum(
                        1 for t in torrents if t.get("state") not in QB_INACTIVE_STATES
                    )
                break
            except Exception:
                break

    return result

# --- ASYNC BACKGROUND METRICS LOOPS ---

async def update_pihole_versions_loop():
    global pihole_update_cache
    while True:
        try:
            # Run the pihole version command
            process = await asyncio.create_subprocess_exec(
                "pihole", "-v",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await process.communicate()
            output = stdout.decode()

            def parse_component(text, keywords):
                for line in text.split('\n'):
                    if any(k.lower() in line.lower() for k in keywords):
                        # Extracts current and latest versions from string: "v5.18.2 (Latest: v5.18.2)"
                        match = re.search(r"v([0-9\.\-]+).*?Latest:.*?v([0-9\.\-]+)", line, re.IGNORECASE)
                        if match:
                            current = match.group(1).strip()
                            latest = match.group(2).strip()
                            return {"current": current, "latest": latest, "update_available": current != latest}
                return {"current": "Unknown", "latest": "Unknown", "update_available": False}

            core_data = parse_component(output, ["Pi-hole", "Core"])
            web_data = parse_component(output, ["AdminLTE", "Web"])
            ftl_data = parse_component(output, ["FTL"])
            
            has_updates = core_data["update_available"] or web_data["update_available"] or ftl_data["update_available"]
            
            pihole_update_cache = {
                "core": core_data,
                "web": web_data,
                "ftl": ftl_data,
                "has_updates": has_updates
            }
        except Exception:
            pass
            
        await asyncio.sleep(3600) # Check hourly

async def update_external_requests_map_loop():
    """Populates external_requests_cache for the External Request Map widget.
    Pulls Pi-hole's already-aggregated top *allowed* domains (blocked domains
    never actually got contacted, so they're not a "where did we go" signal),
    resolves each to a public IP ourselves (Pi-hole doesn't record the
    resolved address), and geolocates via geolocate_ips(). Domains that fail
    to resolve, resolve only to a private/local address, or geolocation
    misses for, are silently dropped from that cycle's points."""
    global external_requests_cache
    while True:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                sid = await get_pihole_sid(client)
                if sid:
                    res = await client.get(
                        f"{PIHOLE_URL}/stats/top_domains?blocked=false&count={GEOMAP_MAX_DOMAINS}",
                        headers={"X-FTL-SID": sid}
                    )
                    top_domains = (
                        {d["domain"]: d["count"] for d in res.json().get("domains", [])}
                        if res.status_code == 200 else {}
                    )
                    with contextlib.suppress(Exception):
                        await client.delete(f"{PIHOLE_URL}/auth", headers={"X-FTL-SID": sid})
                else:
                    top_domains = {}

            domain_hits = {
                d: hits for d, hits in top_domains.items()
                if not d.lower().endswith(GEOMAP_SKIP_SUFFIXES)
            }

            # Resolve all candidate domains concurrently rather than one at a
            # time — with a 1.5s timeout each, a serial loop over 40 domains
            # could take up to a minute; concurrently it's bounded by the
            # single slowest lookup.
            domains = list(domain_hits.keys())
            resolved = await asyncio.gather(*(resolve_domain_to_ip(d) for d in domains))
            domain_to_ip = {d: ip for d, ip in zip(domains, resolved, strict=True) if ip}

            if domain_to_ip:
                geo = await geolocate_ips(list(set(domain_to_ip.values())))
            else:
                geo = {}

            points = []
            for domain, ip in domain_to_ip.items():
                loc = geo.get(ip)
                if not loc or loc.get("lat") is None or loc.get("lon") is None:
                    continue
                points.append({
                    "domain": domain,
                    "ip": ip,
                    "country": loc["country"],
                    "city": loc["city"],
                    "lat": loc["lat"],
                    "lon": loc["lon"],
                    "hits": domain_hits.get(domain, 0)
                })

            external_requests_cache = points
        except Exception as e:
            print(f"[External Request Map Loop Exception]: {str(e)}")

        await asyncio.sleep(GEOMAP_POLL_INTERVAL)

# Tried in order; the first one that returns a valid IP address wins. A single
# provider is a single point of failure (rate limits, blocked by DNS filtering,
# provider outage), which is what used to leave the widget on "Unavailable".
PUBLIC_IP_PROVIDERS = [
    "https://api.ipify.org",
    "https://icanhazip.com",
    "https://ifconfig.me/ip",
    "https://checkip.amazonaws.com",
]
public_ip_last_error: str = ""

async def fetch_public_ip() -> str:
    """Fetches the current public IP on demand — no longer runs on a timer.
    Called only when the frontend's Refresh button is clicked. Tries each
    provider in PUBLIC_IP_PROVIDERS; on total failure returns "Unavailable" and
    records why in public_ip_last_error."""
    global public_ip_cache, public_ip_last_error
    errors: List[str] = []
    async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
        for url in PUBLIC_IP_PROVIDERS:
            host = url.split("/")[2]
            try:
                res = await client.get(url, headers={"Accept": "text/plain", "User-Agent": "curl/8"})
                res.raise_for_status()
                candidate = res.text.strip()
                ipaddress.ip_address(candidate)   # reject HTML error pages / garbage
                public_ip_cache = candidate
                public_ip_last_error = ""
                return public_ip_cache
            except httpx.HTTPStatusError as e:
                errors.append(f"{host}: HTTP {e.response.status_code}")
            except ValueError:
                errors.append(f"{host}: unexpected response")
            except Exception as e:
                errors.append(f"{host}: {type(e).__name__}{(': ' + str(e)) if str(e) else ''}")
    public_ip_last_error = "; ".join(errors)
    print(f"[Public IP] all providers failed — {public_ip_last_error}")
    public_ip_cache = "Unavailable"
    return public_ip_cache

# --- ON-DEMAND SPEED TEST (Public IP widget) ---
# Dependency-free: measures through whatever route the server's traffic takes
# right now (so with the Windscribe tunnel up, it measures the VPN), using
# Cloudflare's public speed-test endpoints. Never runs on a timer — it uses real
# bandwidth, so it only runs when the Run test button is clicked.
SPEEDTEST_DOWN_URL = "https://speed.cloudflare.com/__down"
SPEEDTEST_UP_URL = "https://speed.cloudflare.com/__up"
SPEEDTEST_DOWN_SECONDS = 8.0
SPEEDTEST_UP_SECONDS = 6.0
SPEEDTEST_WARMUP_SECONDS = 1.5   # TCP slow-start ramp-up is excluded from the download figure
SPEEDTEST_STREAMS = 4
SPEEDTEST_UP_CHUNK = b"\0" * (2 * 1024 * 1024)

speedtest_lock = asyncio.Lock()
speedtest_last_result: Optional[Dict[str, Any]] = None

def _describe_speedtest_error(e: BaseException) -> str:
    """Human-readable reason for the widget (the old catch-all always said 'couldn't reach')."""
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        if code == 429:
            return "Cloudflare rate-limited the test (HTTP 429) — wait a few minutes and retry"
        return f"Cloudflare answered HTTP {code}"
    if isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout)):
        return f"couldn't connect to speed.cloudflare.com ({type(e).__name__}: {e})"
    if isinstance(e, httpx.TimeoutException):
        return f"connection stalled mid-test ({type(e).__name__})"
    return f"{type(e).__name__}: {e}"

async def _speedtest_latency(client: httpx.AsyncClient) -> Dict[str, float]:
    samples: List[float] = []
    last_exc: Optional[BaseException] = None
    for _ in range(8):
        try:
            t0 = time.perf_counter()
            res = await client.get(SPEEDTEST_DOWN_URL, params={"bytes": 0})
            res.raise_for_status()
            samples.append((time.perf_counter() - t0) * 1000.0)
        except httpx.HTTPError as e:   # tolerate a dropped sample; fail only if too few succeed
            last_exc = e
            await asyncio.sleep(0.3)
    if len(samples) < 4:
        raise last_exc or RuntimeError("no latency samples")
    samples = samples[1:]   # the first request pays the DNS + TLS handshake
    diffs = [abs(a - b) for a, b in zip(samples, samples[1:])]
    return {"ping_ms": min(samples), "jitter_ms": sum(diffs) / len(diffs)}

async def _speedtest_download(client: httpx.AsyncClient) -> float:
    start = time.perf_counter()
    deadline = start + SPEEDTEST_DOWN_SECONDS
    total = 0
    mark: Optional[tuple] = None   # (time, bytes) once the warm-up window has passed
    first_exc: Optional[BaseException] = None

    async def worker():
        nonlocal total, mark
        nonlocal first_exc
        while time.perf_counter() < deadline:
            try:
                async with client.stream("GET", SPEEDTEST_DOWN_URL, params={"bytes": 25_000_000}) as res:
                    res.raise_for_status()
                    async for chunk in res.aiter_bytes(65536):
                        total += len(chunk)
                        now = time.perf_counter()
                        if mark is None and now - start >= SPEEDTEST_WARMUP_SECONDS:
                            mark = (now, total)
                        if now >= deadline:
                            return
            except httpx.HTTPError as e:   # one stream dying shouldn't kill the whole test
                first_exc = first_exc or e
                if isinstance(e, httpx.HTTPStatusError):
                    return   # 429/403 won't fix itself by hammering
                await asyncio.sleep(0.5)

    await asyncio.gather(*(worker() for _ in range(SPEEDTEST_STREAMS)))
    end = time.perf_counter()
    if mark is not None and end - mark[0] > 0.5:
        elapsed, nbytes = end - mark[0], total - mark[1]
    else:
        elapsed, nbytes = end - start, total
    if nbytes <= 0 or elapsed <= 0:
        raise first_exc or RuntimeError("download returned no data")
    return nbytes * 8 / elapsed / 1e6

async def _speedtest_upload(client: httpx.AsyncClient) -> float:
    start = time.perf_counter()
    deadline = start + SPEEDTEST_UP_SECONDS
    total = 0
    last_done = start
    first_exc: Optional[BaseException] = None

    async def worker():
        nonlocal total, last_done, first_exc
        while time.perf_counter() < deadline:
            try:
                res = await client.post(SPEEDTEST_UP_URL, content=SPEEDTEST_UP_CHUNK)
                res.raise_for_status()
            except httpx.HTTPError as e:
                first_exc = first_exc or e
                if isinstance(e, httpx.HTTPStatusError):
                    return
                await asyncio.sleep(0.5)
                continue
            total += len(SPEEDTEST_UP_CHUNK)   # count only fully completed uploads
            last_done = time.perf_counter()

    await asyncio.gather(*(worker() for _ in range(SPEEDTEST_STREAMS)))
    elapsed = last_done - start
    if total <= 0 or elapsed <= 0:
        raise first_exc or RuntimeError("upload completed no data")
    return total * 8 / elapsed / 1e6

async def run_speedtest() -> Dict[str, Any]:
    global speedtest_last_result
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0), follow_redirects=True) as client:
        phase = "ping"
        try:
            latency = await _speedtest_latency(client)
            phase = "download"
            down = await _speedtest_download(client)
            phase = "upload"
            up = await _speedtest_upload(client)
        except Exception as e:
            raise RuntimeError(f"{phase} phase: {_describe_speedtest_error(e)}") from e
    speedtest_last_result = {
        "download_mbps": round(down, 1),
        "upload_mbps": round(up, 1),
        "ping_ms": round(latency["ping_ms"], 1),
        "jitter_ms": round(latency["jitter_ms"], 1),
        "tested_at": time.strftime("%Y-%m-%d %H:%M"),
    }
    return speedtest_last_result

VIRTUAL_IFACE_PREFIXES = ("lo", "docker", "veth", "br-", "virbr", "tailscale", "wg", "tun", "tap", "zt", "ppp", "ifb")

def pick_network_interface(preferred: str = "eth0") -> str:
    """Pick a real, physical network interface to measure throughput on.
    Prefers `preferred` if it exists. Otherwise scans /sys/class/net,
    skipping loopback and known virtual/tunnel interfaces (VPNs, docker,
    veth, etc.) by name, and preferring ones with a real sysfs 'device'
    symlink (present for physical NICs, absent for virtual ones) — so this
    doesn't accidentally lock onto a Tailscale or WireGuard tunnel instead
    of the actual NIC just because it happened to sort first."""
    if os.path.exists(f"/sys/class/net/{preferred}/statistics/rx_bytes"):
        return preferred
    try:
        candidates = [i for i in sorted(os.listdir("/sys/class/net/"))
                      if not i.startswith(VIRTUAL_IFACE_PREFIXES)]
        # Prefer interfaces with a real hardware backing (physical NICs)
        for iface in candidates:
            if os.path.exists(f"/sys/class/net/{iface}/device"):
                return iface
        # Fall back to the first non-virtual name, if nothing had a device symlink
        if candidates:
            return candidates[0]
    except Exception:
        pass
    return preferred  # last resort — same as the old default behavior

async def update_network_speeds_loop():
    global network_speed_cache
    interface = pick_network_interface("eth0")
    
    def format_bytes(bytes_val):
        if bytes_val < 1024: return f"{bytes_val} B/s"
        if bytes_val < 1024 * 1024: return f"{bytes_val/1024:.1f} KB/s"
        return f"{bytes_val/(1024*1024):.1f} MB/s"

    while True:
        try:
            path_rx = f"/sys/class/net/{interface}/statistics/rx_bytes"
            path_tx = f"/sys/class/net/{interface}/statistics/tx_bytes"
            
            if not os.path.exists(path_rx):
                # Interface disappeared (renamed, unplugged, etc.) — re-pick
                interface = pick_network_interface("eth0")
                path_rx = f"/sys/class/net/{interface}/statistics/rx_bytes"
                path_tx = f"/sys/class/net/{interface}/statistics/tx_bytes"

            with open(path_rx, 'r') as f: rx_start = int(f.read().strip())
            with open(path_tx, 'r') as f: tx_start = int(f.read().strip())
            await asyncio.sleep(2)
            with open(path_rx, 'r') as f: rx_end = int(f.read().strip())
            with open(path_tx, 'r') as f: tx_end = int(f.read().strip())
            
            rx_rate = (rx_end - rx_start) / 2
            tx_rate = (tx_end - tx_start) / 2

            network_speed_cache = {
                "down": format_bytes(rx_rate),
                "up": format_bytes(tx_rate),
                "down_kbps": round(rx_rate / 1024, 1),
                "up_kbps": round(tx_rate / 1024, 1)
            }
        except Exception:
            await asyncio.sleep(2)

async def update_disk_io_loop():
    global disk_io_cache, prev_disk_io_ticks
    while True:
        try:
            now = time.time()
            total_read_sectors = 0
            total_write_sectors = 0
            whole_disks = get_whole_disk_names()

            with open('/proc/diskstats', 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 14:
                        dev_name = parts[2]
                        if dev_name in whole_disks and not dev_name.startswith("loop") and not dev_name.startswith("zram"):
                            total_read_sectors += int(parts[5])
                            total_write_sectors += int(parts[9])

            if prev_disk_io_ticks["time"] > 0:
                elapsed = now - prev_disk_io_ticks["time"]
                if elapsed > 0:
                    read_delta = total_read_sectors - prev_disk_io_ticks["read_sectors"]
                    write_delta = total_write_sectors - prev_disk_io_ticks["write_sectors"]
                    
                    read_kbps = round((read_delta * 0.5) / elapsed, 1)
                    write_kbps = round((write_delta * 0.5) / elapsed, 1)

                    disk_io_cache = {
                        "read_kbps": max(0.0, read_kbps),
                        "write_kbps": max(0.0, write_kbps)
                    }

            prev_disk_io_ticks = {
                "time": now,
                "read_sectors": total_read_sectors,
                "write_sectors": total_write_sectors
            }
        except Exception:
            pass
        await asyncio.sleep(2)

# Some SSDs report remaining life in an attribute smartctl can't name (the drive
# isn't in its database, so it shows up as "Unknown_Attribute"). Map the model
# string smartctl reports to the SMART attribute ID that holds life remaining %.
SMART_LIFE_ATTR_ID_BY_MODEL = {
    "SPCC Solid State Disk": 169,  # ID 169 = remaining-life % on this controller family
}
# ATA attributes whose *normalized* value is "percent life remaining" (100 = new).
SMART_LIFE_ATTR_NAMES = (
    "Wear_Leveling_Count", "Percent_Lifetime_Remain", "Media_Wearout_Indicator",
    "SSD_Life_Left", "Remaining_Lifetime_Perc", "Perc_Rated_Life_Used",
)
# Skip drives that are spun down instead of waking them (smartctl -n standby).
# Without this, polling every 30s keeps a spinning HDD (e.g. the media drive)
# awake forever. A skipped drive keeps its last known SMART values.
SMART_SKIP_STANDBY = True

# Spinning disks have no "life remaining" attribute. The usual health signal for
# them is the raw count of sectors that have gone (or are going) bad:
#   5   Reallocated_Sector_Ct   - sectors already remapped to spares
#   197 Current_Pending_Sector  - unstable sectors waiting to be remapped
#   198 Offline_Uncorrectable   - sectors that failed an offline scan
SMART_BAD_SECTOR_ATTR_IDS = (5, 197, 198)

def parse_smart_json(drive_info: Dict[str, Any]) -> Dict[str, Any]:
    """Turn smartctl's JSON into {healthy, temperature, life, bad_sectors}. Any
    field the drive doesn't report stays None (shown as N/A / -- in the UI)
    rather than defaulting to a made-up good value. `life` is SSD wear;
    `bad_sectors` is the HDD equivalent (None for drives that don't report it)."""
    status = drive_info.get("smart_status")
    healthy = status.get("passed") if isinstance(status, dict) else None

    temp = (drive_info.get("temperature") or {}).get("current")
    life = None
    bad_sectors = None

    nvme_log = drive_info.get("nvme_smart_health_information_log")
    if nvme_log:
        # NVMe reports wear as percentage USED (can exceed 100); flip to remaining.
        used = nvme_log.get("percentage_used")
        if isinstance(used, (int, float)):
            life = max(0, 100 - used)
        if temp is None:
            temp = nvme_log.get("temperature")
    else:
        attr_table = (drive_info.get("ata_smart_attributes") or {}).get("table", [])
        for attr in attr_table:
            if attr.get("name") in SMART_LIFE_ATTR_NAMES:
                life = attr.get("value")
                break
        if life is None:
            life_id = SMART_LIFE_ATTR_ID_BY_MODEL.get(drive_info.get("model_name"))
            if life_id is not None:
                for attr in attr_table:
                    if attr.get("id") == life_id:
                        life = attr.get("value")
                        break
        for attr in attr_table:
            if attr.get("id") in SMART_BAD_SECTOR_ATTR_IDS:
                raw = (attr.get("raw") or {}).get("value")
                if isinstance(raw, (int, float)):
                    bad_sectors = (bad_sectors or 0) + int(raw)
    if isinstance(life, (int, float)):
        life = max(0, min(100, life))
    return {"healthy": healthy, "temperature": temp, "life": life, "bad_sectors": bad_sectors}

async def run_smartctl(dev: str, dtype: str = None):
    args = ["sudo", "-n", "smartctl", "-j", "-a"]
    if SMART_SKIP_STANDBY:
        args += ["-n", "standby"]
    if dtype:
        args += ["-d", dtype]
    args.append(dev)
    p = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    out, _ = await p.communicate()
    return p.returncode, out.decode(errors="replace")

async def update_smart_telemetry_loop():
    global disk_smart_cache
    while True:
        try:
            proc = await asyncio.create_subprocess_exec(
                "sudo", "-n", "smartctl", "--scan", "-j",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await proc.communicate()
            devices = []  # (name, smartctl device type or None)
            if proc.returncode == 0:
                scan_data = json.loads(stdout.decode())
                devices = [(d.get("name"), d.get("type")) for d in scan_data.get("devices", []) if d.get("name")]
            if not devices: devices = [("/dev/sda", None)]

            new_cache = {}
            for dev, dtype in devices:
                try:
                    rc, out = await run_smartctl(dev, dtype)
                    if SMART_SKIP_STANDBY and "STANDBY" in out.upper() and rc == 2:
                        # Drive is asleep — keep what we last knew instead of waking it.
                        if dev in disk_smart_cache:
                            new_cache[dev] = disk_smart_cache[dev]
                        continue
                    # smartctl's exit code is a bitmask. Only bits 0-2 (1/2/4) mean the
                    # command itself failed (bad args, can't open device, SMART command
                    # failed). Bits 3+ are findings about the drive (failing attrs, error
                    # log entries, failed self-tests) and the JSON is still complete.
                    info = json.loads(out) if not (rc & 0b111) else None
                    # USB-to-SATA bridges are often scanned as "scsi" and expose no SMART
                    # data that way; retry once using SAT passthrough.
                    if (info is None or "smart_status" not in info) and dtype in (None, "scsi"):
                        rc2, out2 = await run_smartctl(dev, "sat")
                        if not (rc2 & 0b111):
                            info2 = json.loads(out2)
                            if "smart_status" in info2:
                                info = info2
                    if info is not None:
                        new_cache[dev] = parse_smart_json(info)
                except Exception as e:
                    print(f"[SMART Exception] {dev}: {e}")
                    continue
            if new_cache: disk_smart_cache = new_cache
        except Exception as e:
            print(f"[SMART Loop Exception]: {e}")
        await asyncio.sleep(30)

async def update_service_telemetry_loop():
    """Single shared background loop for everything /api/dashboard/metrics used
    to fetch live, per-request: systemd status for every SERVICES_TO_MONITOR
    entry, plus WireGuard, Tailscale, qBittorrent, and Jellyfin telemetry. Runs
    once every TELEMETRY_POLL_INTERVAL regardless of how many browser tabs are
    polling the dashboard. /api/dashboard/services reads service_status_cache
    from here too, so service status is no longer checked on two separate
    overlapping timers."""
    global service_status_cache, wireguard_cache, tailscale_cache, qbittorrent_cache, jellyfin_cache
    while True:
        try:
            # --- systemd status for every monitored service, once ---
            new_status = {}
            for service in SERVICES_TO_MONITOR:
                new_status[service] = await check_service_status(service)
            service_status_cache = new_status

            # --- WireGuard (Windscribe tunnel) ---
            wg_status = service_status_cache.get("wg-quick@windscribe", "inactive")
            wg_data = {"status": wg_status, "handshake": "--", "endpoint": "--", "transfer_rx": "0 B", "transfer_tx": "0 B"}
            if wg_status == "active":
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "sudo", "wg", "show", "windscribe", "dump",
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                    )
                    stdout, _ = await proc.communicate()
                    lines = stdout.decode().strip().splitlines()
                    if len(lines) > 1:
                        peer_data = lines[1].split("\t")
                        if len(peer_data) >= 6:
                            wg_data["endpoint"] = peer_data[2]

                            last_hs = int(peer_data[4])
                            wg_data["handshake"] = f"{int(time.time()) - last_hs}s ago" if last_hs > 0 else "Never"

                            def fmt_bytes(b):
                                b = int(b)
                                if b < 1024: return f"{b} B"
                                if b < 1024**2: return f"{b/1024:.1f} KB"
                                if b < 1024**3: return f"{b/1024**2:.1f} MB"
                                return f"{b/1024**3:.2f} GB"

                            wg_data["transfer_rx"] = fmt_bytes(peer_data[5])
                            wg_data["transfer_tx"] = fmt_bytes(peer_data[6])
                except Exception:
                    pass
            wireguard_cache = wg_data

            # --- Tailscale ---
            ts_status = service_status_cache.get("tailscaled", "inactive")
            ts_data = {"status": ts_status, "node_ip": "--", "active_peers": 0, "exit_node_active": False}
            if ts_status == "active":
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "tailscale", "status", "--json",
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                    )
                    stdout, _ = await proc.communicate()
                    if proc.returncode == 0:
                        parsed = json.loads(stdout.decode())
                        tailscale_ips = parsed.get("Self", {}).get("TailscaleIPs", [])
                        if tailscale_ips:
                            ts_data["node_ip"] = tailscale_ips[0]
                        peers = parsed.get("Peer", {})
                        ts_data["active_peers"] = sum(1 for p in peers.values() if p.get("Online", False))
                        # "ExitNodeStatus" (top-level) describes an exit node THIS device
                        # is using — always null for a device that serves as an exit node
                        # rather than using one. Whether this device is itself offered and
                        # approved as an exit node lives on Self.ExitNodeOption instead.
                        ts_data["exit_node_active"] = parsed.get("Self", {}).get("ExitNodeOption", False)
                except Exception:
                    pass
            tailscale_cache = ts_data

            # --- qBittorrent ---
            qb_status = service_status_cache.get("qbittorrent", "inactive")
            if qb_status == "active":
                qb_payload = await get_qbittorrent_payload()
            else:
                qb_payload = {"active_torrents": 0, "dl_speed": "0 B/s", "ul_speed": "0 B/s"}
            qbittorrent_cache = {"status": qb_status, **qb_payload}

            # --- Jellyfin --- (not tied to a monitored systemd unit — Jellyfin
            # may run remotely or outside systemd, so this stays unconditional,
            # matching the original per-request behavior)
            jf_version = "v--"
            jf_playing = []
            headers = _jf_headers()
            async with httpx.AsyncClient(timeout=1.5) as client:
                try:
                    system_info_res = await client.get(f"{JELLYFIN_URL}/System/Info", headers=headers)
                    if system_info_res.status_code == 200:
                        jf_version = system_info_res.json().get("Version", "Unknown")

                    sessions_res = await client.get(f"{JELLYFIN_URL}/Sessions", headers=headers)
                    if sessions_res.status_code == 200:
                        for session in sessions_res.json():
                            if "NowPlayingItem" in session:
                                item = session["NowPlayingItem"]
                                title_string = item.get("Name", "Unknown Content")
                                if item.get("Type") == "Episode":
                                    title_string = f"{item.get('SeriesName', '')} - S{item.get('ParentIndexNumber', 0):02d}E{item.get('IndexNumber', 0):02d} - {title_string}"
                                jf_playing.append({
                                    "session_id": session.get("Id"),
                                    "now_playing_id": item.get("Id"),
                                    "title": title_string,
                                    "client": session.get("Client", "Player"),
                                    "user": session.get("UserName", "User"),
                                    "is_paused": session.get("PlayState", {}).get("IsPaused", False)
                                })
                except Exception:
                    pass
            jellyfin_cache = {"version": jf_version, "playing": jf_playing}

        except Exception as e:
            print(f"[Service Telemetry Loop Exception]: {str(e)}")

        await asyncio.sleep(TELEMETRY_POLL_INTERVAL)

def _sample_processes(now: float, service_pid_map: Dict[int, str]) -> List[Dict[str, Any]]:
    """Blocking /proc scan. Runs in a worker thread: reading /proc/<pid>/cmdline
    (and friends) takes the target's mmap lock, so a process stuck in the kernel
    (e.g. qbittorrent-nox throttled writing to the ntfs3 media drive) can block
    these reads for minutes. Done on the event loop, that froze the whole server."""
    total_mem_kb = 0
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total_mem_kb = int(line.split()[1])
                    break
    except Exception:
        pass

    current_pids = set()
    rows: List[Dict[str, Any]] = []

    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        current_pids.add(pid)

        try:
            comm, state, utime, stime = read_process_stat(pid)
        except Exception:
            continue  # process likely exited mid-scan; skip it this cycle

        total_ticks = utime + stime
        prev = _process_prev_ticks.get(pid)
        cpu_percent = 0.0
        if prev:
            tick_delta = total_ticks - prev["ticks"]
            time_delta = now - prev["time"]
            if time_delta > 0:
                cpu_percent = max(0.0, round((tick_delta / _CLK_TCK) / time_delta * 100, 1))
        _process_prev_ticks[pid] = {"ticks": total_ticks, "time": now}

        mem_kb = get_process_rss_kb(pid)
        mem_percent = round((mem_kb / total_mem_kb) * 100, 1) if total_mem_kb > 0 else 0.0

        streak = _process_streaks.setdefault(pid, {"d_state": 0, "high_cpu": 0})
        streak["d_state"] = streak["d_state"] + 1 if state == HANG_STATE_CHAR else 0
        streak["high_cpu"] = streak["high_cpu"] + 1 if cpu_percent >= HIGH_CPU_THRESHOLD else 0

        is_hanging = streak["d_state"] >= HANG_SUSTAIN_CYCLES
        is_high_cpu = streak["high_cpu"] >= HIGH_CPU_SUSTAIN_CYCLES

        # Never surface the init process or this dashboard's own process as actionable
        if pid in (1, os.getpid()):
            continue
        # Skip idle noise so the list stays focused on what matters
        if cpu_percent <= 0.1 and mem_percent < 0.5 and not is_hanging and not is_high_cpu:
            continue

        rows.append({
            "pid": pid,
            "name": comm,
            "cmd": get_process_cmdline(pid, comm),
            "cpu_percent": cpu_percent,
            "mem_percent": mem_percent,
            "state": state,
            "is_hanging": is_hanging,
            "is_high_cpu": is_high_cpu,
            "service": service_pid_map.get(pid)
        })

    # prune tracking state for processes that have since exited
    for stale_pid in list(_process_prev_ticks.keys()):
        if stale_pid not in current_pids:
            _process_prev_ticks.pop(stale_pid, None)
            _process_streaks.pop(stale_pid, None)

    rows.sort(key=lambda r: (r["is_hanging"], r["is_high_cpu"], r["cpu_percent"]), reverse=True)
    return rows[:PROCESS_LIST_LIMIT]

_process_sample_task: Optional["asyncio.Task"] = None

def _store_process_rows(task: "asyncio.Task") -> None:
    global process_cache
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        print(f"[Process Monitor Loop Exception]: {exc}")
        return
    process_cache = task.result()

async def update_process_metrics_loop():
    """Samples /proc every PROCESS_POLL_INTERVAL seconds, computing per-process
    CPU% from tick deltas (same approach as the overall/per-core CPU calc) and
    flagging processes that are sustained-hot or stuck in uninterruptible sleep."""
    global _process_sample_task
    global _service_pid_cache, _service_pid_cycle_count
    while True:
        try:
            now = time.time()
            # Only re-resolve service->PID mappings every SERVICE_PID_REFRESH_CYCLES
            # cycles (main PIDs rarely change between restarts) instead of on
            # every single poll — cuts 5 subprocess spawns down to roughly 1/10th.
            if _service_pid_cycle_count % SERVICE_PID_REFRESH_CYCLES == 0:
                _service_pid_cache = await get_service_main_pids()
            _service_pid_cycle_count += 1
            service_pid_map = _service_pid_cache

            # Scan in a worker thread and never wait on it here; if a previous scan is
            # still stuck on a wedged process, skip this cycle rather than pile up threads.
            if _process_sample_task is None or _process_sample_task.done():
                _process_sample_task = asyncio.create_task(
                    asyncio.to_thread(_sample_processes, now, service_pid_map))
                _process_sample_task.add_done_callback(_store_process_rows)
        except Exception as e:
            print(f"[Process Monitor Loop Exception]: {str(e)}")

        await asyncio.sleep(PROCESS_POLL_INTERVAL)

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(update_smart_telemetry_loop())
    asyncio.create_task(update_process_metrics_loop())
    asyncio.create_task(update_network_speeds_loop())
    asyncio.create_task(update_disk_io_loop())
    asyncio.create_task(update_pihole_versions_loop())
    asyncio.create_task(update_service_telemetry_loop())
    asyncio.create_task(update_external_requests_map_loop())
    _tv_start_all()

# --- ENDPOINTS ---

@app.get("/api/pihole/updates")
async def get_pihole_updates():
    return pihole_update_cache

@app.post("/api/pihole/apply-update")
async def apply_pihole_update(background_tasks: BackgroundTasks):
    def run_update():
        subprocess.run(["sudo", "pihole", "-up"], check=False)
        
    # Executes the update as a background task so the API responds instantly
    background_tasks.add_task(run_update)
    return {"status": "Update initiated"}
    
@app.get("/api/jellyfin/poster/{item_id}")
async def jellyfin_poster(item_id: str):
    """Serves a Jellyfin item's poster through the dashboard so the browser
    never needs a direct route to Jellyfin (it only has to reach this app —
    which is what makes posters work over Tailscale/other networks) and the
    URL comes from JELLYFIN_URL instead of being hardcoded in the frontend.
    Behind the same login as every other route; the API key stays server-side."""
    # Jellyfin item IDs are GUIDs (32 hex chars, or dashed). Reject anything
    # else so the path segment can't be steered at other Jellyfin endpoints.
    if not re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", item_id):
        raise HTTPException(status_code=400, detail="Invalid item id")
    headers = _jf_headers(accept_json=False)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            res = await client.get(
                f"{JELLYFIN_URL}/Items/{item_id}/Images/Primary",
                params={"maxHeight": 120}, headers=headers,
            )
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Jellyfin unreachable") from None
    ctype = res.headers.get("content-type", "")
    if res.status_code == 404:
        raise HTTPException(status_code=404, detail="No poster")
    if res.status_code != 200 or not ctype.startswith("image/"):
        raise HTTPException(status_code=502, detail="Jellyfin returned no image")
    # The page re-renders its stream cards every 2s; let the browser cache the
    # image so it isn't re-fetched (and doesn't flicker) on every poll.
    return Response(content=res.content, media_type=ctype,
                    headers={"Cache-Control": "private, max-age=3600"})

@app.post("/api/jellyfin/subtitles/toggle")
async def toggle_active_subtitles(payload: SubtitleToggleRequest):
    headers = _jf_headers()
    
    async with httpx.AsyncClient() as client:
        try:
            # 1. Fetch active sessions
            sessions_resp = await client.get(f"{JELLYFIN_URL}/Sessions", headers=headers)
            if sessions_resp.status_code != 200:
                raise HTTPException(status_code=500, detail="Failed to connect to Jellyfin")
                
            sessions = sessions_resp.json()
            
            # 2. Find the specific session this request is for — not just
            # "whichever session happens to be playing first", which would
            # silently affect the wrong stream if more than one is active.
            active_session = next((s for s in sessions if s.get("Id") == payload.session_id and "NowPlayingItem" in s), None)
            if not active_session:
                return {"status": "error", "message": "That session is no longer playing anything."}

            session_id = active_session.get("Id")
            now_playing = active_session.get("NowPlayingItem", {})
            streams = now_playing.get("MediaStreams", [])

            # 3. Scan media streams for an English subtitle track ('eng' or 'en')
            eng_sub_index = None
            for stream in streams:
                if stream.get("Type") == "Subtitle" and stream.get("Language") in ["eng", "en"]:
                    eng_sub_index = stream.get("Index")
                    break
                    
            if eng_sub_index is None:
                return {"status": "error", "message": "No English subtitle track found for this media."}

            # 4. Check current playback state subtitle index (-1 means disabled)
            play_state = active_session.get("PlayState", {})
            current_sub_index = play_state.get("SubtitleStreamIndex", -1)
            
            new_index = -1 if current_sub_index == eng_sub_index else eng_sub_index

            # 5. Send the remote control command via a JSON payload
            command_url = f"{JELLYFIN_URL}/Sessions/{session_id}/Command"
            # Jellyfin's GeneralCommand.Arguments is a string->string map, so the
            # index must be sent as a string; a bare integer is rejected with a 400.
            command = {
                "Name": "SetSubtitleStreamIndex",
                "Arguments": {
                    "Index": str(new_index)
                }
            }
            
            res = await client.post(command_url, json=command, headers=headers)
            if res.status_code not in [200, 204]:
                detail = res.text[:200].strip()
                return {"status": "error", "message": f"Jellyfin rejected the subtitle command (HTTP {res.status_code}){': ' + detail if detail else ''}"}
            
            state_msg = "Enabled" if new_index != -1 else "Disabled"
            return {"status": "success", "message": f"English subtitles {state_msg}."}
            
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Jellyfin subtitle toggle error: {str(e)}") from None

# --- Disk snapshot -----------------------------------------------------------
# statvfs()/os.path.exists() on a mount can block for a long time when a drive
# (e.g. the NTFS media disk) is spinning up, remounting or erroring. They used
# to run directly inside the async metrics handler, so one stalled disk froze
# the whole event loop and every endpoint with it. The work now runs in a worker
# thread, at most one at a time, with a short timeout: if the disk is slow the
# handler returns the last good snapshot instead of hanging.
DISKS_CACHE_TTL = 5.0     # seconds a snapshot is reused before refreshing
DISKS_WAIT_TIMEOUT = 1.5  # max seconds a request waits for a fresh snapshot
_disks_cache: Dict[str, Any] = {"disks": {}, "unmounted": [], "ts": 0.0}
_disks_task: Optional["asyncio.Task"] = None

def _collect_disks_sync():
    disks_payload = {}
    try:
        mounts = read_mounts()
    except Exception:
        mounts = [{"device": "/dev/sda1", "mount_point": "/", "fstype": ""}]

    for m in mounts:
        path, device = m["mount_point"], m["device"]
        if os.path.exists(path):
            try:
                total, used, free = get_fs_usage(path)
                if total <= 0:
                    continue
                denom = used + free
                percent = round((used / denom) * 100, 1) if denom > 0 else 0.0
                base_drive = resolve_parent_disk(device)
                # healthy=None means "we don't have SMART data for this drive" —
                # distinct from a confirmed-healthy True, so the frontend doesn't
                # show a false "OK" for a device we never actually queried.
                disks_payload[path] = {
                    "device": device,
                    "fstype": m["fstype"],
                    "percent": percent,
                    "total_bytes": total,
                    "used_bytes": used,
                    "free_bytes": free,
                    "disk_size_bytes": get_whole_disk_size_bytes(base_drive),
                    "can_unmount": path not in PROTECTED_MOUNTS,
                    "smart": lookup_smart(base_drive),
                }
            except Exception:
                pass

    try:
        unmounted_drives = read_unmounted_fstab_drives({m["mount_point"] for m in mounts})
    except Exception:
        unmounted_drives = []
    return disks_payload, unmounted_drives

def _store_disks_result(task: "asyncio.Task") -> None:
    # Runs even if the request that started the task already gave up waiting,
    # so a slow-but-finishing disk still refreshes the cache.
    if task.cancelled() or task.exception() is not None:
        return
    disks, unmounted = task.result()
    _disks_cache.update(disks=disks, unmounted=unmounted, ts=time.monotonic())

async def get_disks_snapshot():
    global _disks_task
    if time.monotonic() - _disks_cache["ts"] < DISKS_CACHE_TTL:
        return _disks_cache["disks"], _disks_cache["unmounted"]
    if _disks_task is None or _disks_task.done():
        _disks_task = asyncio.create_task(asyncio.to_thread(_collect_disks_sync))
        _disks_task.add_done_callback(_store_disks_result)
    try:
        await asyncio.wait_for(asyncio.shield(_disks_task), timeout=DISKS_WAIT_TIMEOUT)
    except Exception:
        pass  # slow or failed: fall through to the last good snapshot
    return _disks_cache["disks"], _disks_cache["unmounted"]

@app.get("/api/dashboard/metrics")
async def get_dashboard_metrics():
    cpu, ram, cpu_cores = await get_cpu_ram_payload()
    disks_payload, unmounted_drives = await get_disks_snapshot()

# --- WireGuard / Tailscale / qBittorrent / Jellyfin telemetry ---
    # All of this now comes straight from the caches populated by
    # update_service_telemetry_loop() instead of spawning `wg`/`tailscale`
    # subprocesses or calling Jellyfin's API on every single poll — see the
    # comment above the cache declarations near the top of the file.
    wg_data = wireguard_cache
    ts_data = tailscale_cache
    qb_data = qbittorrent_cache
    jf_data = jellyfin_cache

    return {
        "uptime": get_system_uptime(),
        "download_speed": network_speed_cache["down"],
        "upload_speed": network_speed_cache["up"],
        "network_telemetry": {
            "down_kbps": network_speed_cache.get("down_kbps", 0.0),
            "up_kbps": network_speed_cache.get("up_kbps", 0.0)
        },
        "disk_io": disk_io_cache,
        "temperature": get_cpu_temperature(),
        "cpu_percent": cpu,
        "cpu_cores": cpu_cores,
        "ram_percent": ram,
        "disks": disks_payload,
        "unmounted_drives": unmounted_drives,
	"wireguard": wg_data,
        "tailscale": ts_data,
        "qbittorrent": qb_data,
        "jellyfin": jf_data
    }

class UnmountRequest(BaseModel):
    mount_point: str

@app.post("/api/control/unmount")
async def control_unmount(payload: UnmountRequest):
    # Never trust the client's path: it must exactly match a currently-mounted
    # block-device mount point from /proc/mounts, and must not be protected.
    try:
        current = {m["mount_point"]: m for m in read_mounts()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not read mounts: {e}") from None
    if payload.mount_point not in current:
        raise HTTPException(status_code=404, detail="That drive is not currently mounted")
    if payload.mount_point in PROTECTED_MOUNTS:
        raise HTTPException(status_code=403, detail="This is a system mount and can't be unmounted from the dashboard")

    # Plain umount only — no -f/-l. If something is using the drive (Jellyfin,
    # qBittorrent, Samba...) it fails with "target is busy" instead of risking
    # data loss. Exec list, no shell. `-n` makes sudo fail fast, not prompt.
    if _mount_lock.locked():
        raise HTTPException(status_code=409, detail="A mount or unmount is already running")
    async with _mount_lock:
        proc = await asyncio.create_subprocess_exec(
            "sudo", "-n", "umount", "--", payload.mount_point,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=UNMOUNT_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            raise HTTPException(status_code=504, detail="Unmount timed out — check the server directly") from None
    if proc.returncode != 0:
        msg = stderr.decode(errors="replace").strip() or f"umount exited with code {proc.returncode}"
        raise HTTPException(status_code=409, detail=msg)
    return {"status": "success", "mount_point": payload.mount_point}

@app.post("/api/control/mount-all")
async def control_mount_all():
    """Runs `mount -a`: mounts every /etc/fstab entry that isn't mounted yet
    (noauto entries are skipped by mount itself). Nothing from the client
    reaches the command, so there's nothing to inject; it's idempotent, so
    clicking it with everything already mounted is a harmless no-op."""
    if _mount_lock.locked():
        raise HTTPException(status_code=409, detail="A mount or unmount is already running")
    async with _mount_lock:
        proc = await asyncio.create_subprocess_exec(
            "sudo", "-n", "mount", "-a",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=MOUNT_ALL_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            raise HTTPException(status_code=504, detail="Mount timed out — check the server directly") from None
    msg = "\n".join(t for t in (out.decode(errors="replace").strip(), err.decode(errors="replace").strip()) if t)
    if proc.returncode == 0:
        return {"status": "success", "message": msg}
    if proc.returncode == 64:   # mount(8): some filesystems mounted, some failed
        return {"status": "partial", "message": msg or "Some drives failed to mount"}
    raise HTTPException(status_code=409, detail=msg or f"mount exited with code {proc.returncode}")

@app.get("/api/network/public-ip")
async def get_public_ip():
    """On-demand only — no background polling. Called when the user clicks
    Refresh in the Public IP widget."""
    ip = await fetch_public_ip()
    return {"public_ip": ip, "checked_at": time.strftime("%H:%M:%S"), "error": public_ip_last_error or None}

@app.get("/api/network/speedtest")
async def get_speedtest_last():
    """Last speed-test result (in memory, lost on restart) — never starts a test."""
    return {"result": speedtest_last_result, "running": speedtest_lock.locked()}

@app.post("/api/network/speedtest")
async def post_speedtest():
    """Runs a ~20s speed test and returns the result. One at a time."""
    if speedtest_lock.locked():
        raise HTTPException(status_code=409, detail="A speed test is already running")
    async with speedtest_lock:
        try:
            result = await run_speedtest()
        except Exception as e:
            print(f"[Speedtest Exception]: {e!r}")
            raise HTTPException(status_code=502, detail=f"Speed test failed — {e}" if isinstance(e, RuntimeError) else f"Speed test failed — {_describe_speedtest_error(e)}")
    return {"result": result, "running": False}

@app.get("/api/windscribe/locations")
async def get_windscribe_locations():
    try:
        _, output = await run_windscribe_switch("list", timeout=10.0)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="windscribe-switch list timed out") from None
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from None

    locations = []
    no_p2p = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("("):
            continue
        if line.endswith(" [no-p2p]"):      # marker added by windscribe-switch list
            line = line[:-len(" [no-p2p]")]
            no_p2p.append(line)
        locations.append(line)
    return {"locations": locations, "no_p2p": no_p2p}

@app.get("/api/windscribe/status")
async def get_windscribe_status():
    try:
        _, output = await run_windscribe_switch("status", timeout=10.0)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="windscribe-switch status timed out") from None
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from None

    active_location = None
    interface_up = False
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Active location:"):
            loc = line.split(":", 1)[1].strip()
            active_location = None if loc == "(none)" else loc
        elif line.startswith("Interface state:"):
            interface_up = line.split(":", 1)[1].strip() == "up"
    return {"active_location": active_location, "interface_up": interface_up}

@app.post("/api/windscribe/refresh")
async def refresh_windscribe_locations():
    """Updates server keys/endpoints in the existing location files. The
    arguments are fixed: sudoers allows exactly this command line."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "sudo", "-n", WINDSCRIBE_FETCH_BIN, "--refresh",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        except asyncio.TimeoutError:
            proc.kill()
            raise HTTPException(status_code=504, detail="Location update timed out") from None
    except OSError as e:
        raise HTTPException(status_code=500, detail=str(e)) from None

    lines = stdout.decode(errors="replace").strip().splitlines()
    last = lines[-1] if lines else "No output from windscribe-fetch"
    if proc.returncode != 0:
        raise HTTPException(status_code=502, detail=last)
    return {"summary": last.removeprefix("Summary: "), "output": "\n".join(lines)}

WINDSCRIBE_SEARCH_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _-]{0,59}$')

class WindscribeAddRequest(BaseModel):
    names: List[str]

async def run_windscribe_fetch(*args: str, timeout: float = 60.0):
    """Runs windscribe-fetch under sudo -n; returns (returncode, stdout, stderr).
    Only the fixed forms in the sudoers file work: --refresh, --search *, --add *."""
    proc = await asyncio.create_subprocess_exec(
        "sudo", "-n", WINDSCRIBE_FETCH_BIN, *args,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise HTTPException(status_code=504, detail="windscribe-fetch timed out") from None
    return proc.returncode, out.decode(errors="replace"), err.decode(errors="replace")

def _last_line(text: str, default: str) -> str:
    lines = text.strip().splitlines()
    return lines[-1] if lines else default

@app.get("/api/windscribe/search")
async def search_windscribe_locations(q: str = ""):
    """Search Windscribe's public server list (read-only; marks locations you already have)."""
    q = q.strip()
    # No leading '-' on any word: the sudoers rule is a wildcard, so keep options out.
    if not WINDSCRIBE_SEARCH_RE.match(q) or any(w.startswith("-") for w in q.split()):
        raise HTTPException(status_code=400, detail="Search for 1-60 letters, digits, spaces or dashes")
    try:
        code, out, err = await run_windscribe_fetch("--search", *q.split(), timeout=30.0)
    except OSError as e:
        raise HTTPException(status_code=500, detail=str(e)) from None
    if code != 0:
        raise HTTPException(status_code=502, detail=_last_line(err or out, "Search failed"))
    try:
        return json.loads(out)
    except ValueError:
        raise HTTPException(status_code=502, detail="Unexpected answer from windscribe-fetch") from None

@app.post("/api/windscribe/add")
async def add_windscribe_locations(payload: WindscribeAddRequest):
    names = payload.names
    if not names or len(names) > 20 or not all(WINDSCRIBE_LOCATION_RE.match(n) for n in names) \
            or any(n.startswith("-") for n in names):
        raise HTTPException(status_code=400, detail="Invalid location names")
    try:
        code, out, err = await run_windscribe_fetch("--add", *names)
    except OSError as e:
        raise HTTPException(status_code=500, detail=str(e)) from None
    if code != 0:
        raise HTTPException(status_code=502, detail=_last_line(err or out, "Add failed"))
    try:
        return json.loads(out)
    except ValueError:
        raise HTTPException(status_code=502, detail="Unexpected answer from windscribe-fetch") from None

@app.post("/api/windscribe/switch")
async def switch_windscribe_location(payload: WindscribeSwitchRequest):
    # The script itself validates the location exists, but reject obviously
    # malformed input before it even reaches sudo. Note: create_subprocess_exec
    # never goes through a shell, so this isn't a command-injection concern —
    # it's just a fast, clear 400 instead of letting a typo hit the script.
    if not payload.location or not WINDSCRIBE_LOCATION_RE.match(payload.location):
        raise HTTPException(status_code=400, detail="Invalid location name")

    # Generous timeout: teardown + up + 4s handshake wait, and on failure the
    # script auto-reverts, which repeats most of that (teardown + up + another
    # wait) before giving up. Each handshake wait is up to 15s, so allow 60s.
    try:
        returncode, output = await run_windscribe_switch("up", payload.location, timeout=60.0)
    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=504,
            detail="Switch timed out — the tunnel may be in an unknown state. Check the server directly."
        ) from None
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from None

    reverted = "Auto-reverting" in output or "Reverted." in output
    succeeded = returncode == 0 and "Handshake confirmed" in output and not reverted

    if succeeded:
        status = "success"
    elif reverted:
        status = "reverted"
    else:
        status = "failed"

    return {"status": status, "output": output, "returncode": returncode}

@app.get("/api/dashboard/services")
async def get_services():
    # Reads the cache update_service_telemetry_loop() already maintains, rather
    # than re-running `systemctl is-active` for every service again here — this
    # endpoint and /api/dashboard/metrics used to check the same services on
    # two separate overlapping timers.
    return {service: service_status_cache.get(service, "inactive") for service in SERVICES_TO_MONITOR}

SERVICE_ACTION_TIMEOUT = 45.0   # seconds; `systemctl restart` blocks until the unit is up (or has failed)

@app.post("/api/control/service")
async def control_service(payload: ServiceAction):
    """Runs systemctl and WAITS for it, so the caller gets the real outcome (it
    used to fire-and-forget and always answer "success"). On success the
    service's entry in service_status_cache is refreshed immediately instead of
    waiting for the next telemetry-loop pass, so the UI doesn't show stale state."""
    if payload.action not in ("start", "stop", "restart"):
        raise HTTPException(status_code=400, detail="action must be 'start', 'stop', or 'restart'")
    if payload.service not in SERVICES_TO_MONITOR:
        raise HTTPException(status_code=404, detail="Service not found")

    try:
        proc = await asyncio.create_subprocess_exec(
            "sudo", "-n", "systemctl", payload.action, payload.service,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not run systemctl: {e}") from None

    try:
        _, err = await asyncio.wait_for(proc.communicate(), timeout=SERVICE_ACTION_TIMEOUT)
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        raise HTTPException(
            status_code=504,
            detail=f"systemctl {payload.action} {payload.service} timed out after {int(SERVICE_ACTION_TIMEOUT)}s",
        ) from None

    # Refresh this service's cached status either way — a failed restart can
    # still change state (e.g. the unit went down).
    new_status = await check_service_status(payload.service)
    service_status_cache[payload.service] = new_status

    if proc.returncode != 0:
        detail = err.decode(errors="replace").strip() or f"systemctl exited with code {proc.returncode}"
        raise HTTPException(status_code=500, detail=detail)
    return {"status": "success", "service": payload.service, "action": payload.action, "service_status": new_status}

@app.get("/api/processes")
async def get_processes():
    return process_cache

@app.post("/api/control/process")
async def control_process(payload: ProcessAction):
    # Only act on PIDs the monitor itself surfaced this cycle — this prevents
    # a caller from targeting arbitrary PIDs on the box (sshd, the dashboard's
    # own supervisor, etc.) that were never shown on the dashboard.
    target = next((p for p in process_cache if p["pid"] == payload.pid), None)
    if not target:
        raise HTTPException(status_code=404, detail="PID not found in the current process monitor snapshot")

    if payload.action == "restart_service":
        if not target.get("service"):
            raise HTTPException(status_code=400, detail="This process isn't a monitored service — use terminate or kill instead")
        try:
            await asyncio.create_subprocess_exec("sudo", "systemctl", "restart", target["service"])
            return {"status": "success", "action": "restart_service", "service": target["service"]}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e)) from None

    if payload.action in ("terminate", "kill"):
        # Defense against PID reuse: process_cache can be up to
        # PROCESS_POLL_INTERVAL seconds stale. If the flagged process exited
        # and the kernel reassigned that exact PID to something new in the
        # meantime, re-checking the process name here (rather than trusting
        # the cached snapshot) stops us from signaling the wrong process.
        try:
            current_comm, _, _, _ = read_process_stat(payload.pid)
        except Exception:
            raise HTTPException(status_code=404, detail="Process no longer exists") from None
        if current_comm != target["name"]:
            raise HTTPException(
                status_code=409,
                detail="Process identity changed since the last scan (likely PID reuse) — refusing to act. Refresh and try again."
            )
        signal_flag = "-TERM" if payload.action == "terminate" else "-KILL"
        try:
            await asyncio.create_subprocess_exec("sudo", "kill", signal_flag, str(payload.pid))
            return {"status": "success", "action": payload.action, "pid": payload.pid}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e)) from None

    raise HTTPException(status_code=400, detail="Unsupported action")

@app.get("/api/packages/status")
async def get_package_status():
    return package_state

@app.post("/api/packages/check")
async def check_packages():
    if _apt_lock.locked():
        raise HTTPException(status_code=409, detail="Another package operation is in progress")
    async with _apt_lock:
        package_state["status"] = "checking"
        try:
            await refresh_package_lists(update_index=True)
        except Exception as e:
            print(f"[Package Check Exception]: {e}")
        finally:
            package_state["status"] = "idle"
    return {"status": "success"}

@app.post("/api/packages/run")
async def run_package_operation(payload: PackageOperation):
    if payload.operation not in ("upgrade", "full-upgrade", "autoremove"):
        raise HTTPException(status_code=400, detail="Unsupported operation")
    if _apt_lock.locked():
        raise HTTPException(status_code=409, detail="Another package operation is in progress")
    await _apt_lock.acquire()
    task = asyncio.create_task(_run_and_release(payload.operation))
    _background_tasks.add(task)                      # keep a reference so it isn't GC'd
    task.add_done_callback(_background_tasks.discard)
    return {"status": "started"}

# --- Media integrity check (check_media_headers.sh) ---
# On-demand, READ-ONLY scan of the media library for blank, truncated or corrupt
# video files. The bash script does the checking; this section only runs it as a
# background job (one at a time), follows its progress output, and serves the
# results. Nothing here modifies, moves or deletes anything in the library.
MEDIA_CHECK_SCRIPT = os.environ.get(
    "MEDIA_CHECK_SCRIPT",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_media_headers.sh"),
)
MEDIA_LIBRARY = os.environ.get("MEDIA_LIBRARY", "/mnt/Media")
MEDIA_REPORT = os.environ.get("MEDIA_REPORT", os.path.expanduser("~/bad_media_files.txt"))
MEDIA_EXTENSIONS = (".mkv", ".webm", ".mka", ".mp4", ".m4v", ".mov", ".m4a")   # same set the script scans
MEDIA_PROGRESS_RE = re.compile(r"^\[(\d+)\] checking: ")   # progress line the script prints in probe/full mode
MEDIA_RESULTS_LIMIT = 300      # rows sent to the browser; the full list always stays in the report file

media_check_state: Dict[str, Any] = {
    "status": "idle",          # idle | counting | running
    "mode": None,
    "recheck": False,
    "total": 0,
    "processed": 0,
    "current": "",
    "last_result": None,
    "results": [],
}
_media_lock = asyncio.Lock()   # one scan at a time
_media_proc: Any = None
_media_cancel_requested = False

class MediaCheckRequest(BaseModel):
    mode: Literal["header", "probe", "full"] = "header"
    recheck: bool = False      # only re-check the files listed in the previous report

def media_library_ready() -> bool:
    """True if MEDIA_LIBRARY exists and lives on a mounted drive, not on the root
    filesystem. With `nofail` in fstab, an unmounted drive leaves an empty
    /mnt/Media on the SSD, and scanning that would report a misleading 'clean'."""
    p = os.path.realpath(MEDIA_LIBRARY)
    if not os.path.isdir(p):
        return False
    while not os.path.ismount(p):
        p = os.path.dirname(p)
    return p != "/"

async def media_library_ready_async() -> bool:
    # Run off the event loop and with a timeout: a stalled drive must not freeze the dashboard.
    try:
        return await asyncio.wait_for(asyncio.to_thread(media_library_ready), timeout=3)
    except asyncio.TimeoutError:
        return False

def count_media_files(root: str) -> int:
    """Counts what the script will scan (same extensions, skips <root>/Incoming and any
    .deletedByTMM folder, ignores symlinks like `find -type f`). Used for the progress bar."""
    root = os.path.realpath(root)
    skip_incoming = os.path.join(root, "Incoming")
    n = 0
    stack = [root]
    while stack:
        if _media_cancel_requested:
            break
        try:
            with os.scandir(stack.pop()) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name != ".deletedByTMM" and entry.path != skip_incoming:
                                stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(MEDIA_EXTENSIONS):
                            n += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return n

def read_media_report() -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    try:
        with open(MEDIA_REPORT, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 2:
                    rows.append({
                        "reason": parts[0],
                        "path": parts[1],
                        "detail": parts[2] if len(parts) > 2 else "",
                    })
    except OSError:
        pass
    return rows

def existing_report_paths() -> List[str]:
    """Files from the previous report that still exist. Files you've since deleted drop out."""
    seen, paths = set(), []
    for row in read_media_report():
        p = row["path"]
        if p not in seen and os.path.isfile(p):
            seen.add(p)
            paths.append(p)
    return paths

def write_empty_report():
    with open(MEDIA_REPORT, "w", encoding="utf-8"):
        pass

def _signal_media_group(sig: int, proc: Any = None):
    """The script runs in its own process group so ffmpeg/ffprobe/find stop with it."""
    proc = proc or _media_proc
    if proc is not None and proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, sig)

async def _force_kill_media_after(proc: Any, delay: float):
    await asyncio.sleep(delay)
    _signal_media_group(signal.SIGKILL, proc)      # a specific proc, never a scan started later

async def _run_media_check(mode: str, recheck: bool):
    global _media_proc, _media_cancel_requested
    _media_cancel_requested = False
    state = media_check_state
    state.update(status="counting", mode=mode, recheck=recheck, total=0, processed=0, current="")
    outcome, detail, rc = "error", "", None
    new_rows = None            # set only when a fresh report was produced
    list_file = None
    try:
        args = ["bash", MEDIA_CHECK_SCRIPT, "-m", mode, "-o", MEDIA_REPORT]
        if recheck:
            paths = await asyncio.to_thread(existing_report_paths)
            state["total"] = len(paths)
            if paths:
                fd, list_file = tempfile.mkstemp(prefix="media-recheck-", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(paths) + "\n")
                args += ["-l", list_file]
        else:
            state["total"] = await asyncio.to_thread(count_media_files, MEDIA_LIBRARY)
        args.append(MEDIA_LIBRARY)

        if _media_cancel_requested:
            outcome = "cancelled"
        elif state["total"] == 0 and recheck:
            await asyncio.to_thread(write_empty_report)      # nothing left to re-check: all fixed or removed
            outcome, new_rows = "ok", []
        elif state["total"] == 0:
            detail = "No video files found. Is the library mounted and readable by this user?"
        else:
            started = time.time()
            state["status"] = "running"
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.DEVNULL,   # per-file results go to the report file instead
                stderr=asyncio.subprocess.PIPE,      # progress lines (deep modes) and setup errors
                start_new_session=True,              # own process group so Cancel also stops ffmpeg/ffprobe
                limit=1 << 20,
            )
            _media_proc = proc
            if _media_cancel_requested:              # Cancel arrived while the process was starting
                _signal_media_group(signal.SIGTERM)
            tail = collections.deque(maxlen=3)
            async for raw in proc.stderr:
                line = raw.decode(errors="replace").rstrip()
                m = MEDIA_PROGRESS_RE.match(line)
                if m:
                    state["processed"] = int(m.group(1))
                    state["current"] = line[m.end():]
                elif line:
                    tail.append(line)
            rc = await proc.wait()

            if _media_cancel_requested:
                outcome = "cancelled"
                # The script is gone, but ffmpeg/ffprobe may still be winding down from SIGTERM.
                # Give them a moment, then sweep the whole process group so nothing keeps
                # reading the drive after Cancel. (Still safe: the group id is only ~1s stale.)
                await asyncio.sleep(1)
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            elif rc in (0, 1):
                # Exit 1 = "problems found". Only trust it if the script really wrote a fresh report.
                try:
                    fresh = os.path.getmtime(MEDIA_REPORT) >= started - 2
                except OSError:
                    fresh = False
                if fresh:
                    outcome = "ok" if rc == 0 else "problems"
                else:
                    detail = " | ".join(tail) or f"script exited {rc} without writing a report"
            else:
                detail = " | ".join(tail) or f"script exited with code {rc}"
    except Exception as e:
        print(f"[Media Check Exception]: {e}")
        detail = f"{type(e).__name__}: {e}"
        _signal_media_group(signal.SIGKILL)
    finally:
        _media_proc = None
        state.update(status="idle", current="")
        if list_file:
            with contextlib.suppress(OSError):
                os.unlink(list_file)

    if outcome in ("ok", "problems"):
        new_rows = await asyncio.to_thread(read_media_report)
        state["results"] = new_rows
    state["last_result"] = {
        "mode": mode,
        "recheck": recheck,
        "outcome": outcome,
        "detail": detail,
        "returncode": rc,
        "checked": state["total"],
        "problems": len(new_rows) if new_rows is not None else None,
        "finished_at": time.strftime("%H:%M:%S %d %b"),
    }

async def _media_check_task(mode: str, recheck: bool):
    try:
        await _run_media_check(mode, recheck)
    finally:
        _media_lock.release()

@app.get("/api/media/status")
async def get_media_status():
    # After a dashboard restart, fall back to the report left by the previous run.
    if media_check_state["last_result"] is None and os.path.exists(MEDIA_REPORT):
        rows = await asyncio.to_thread(read_media_report)
        media_check_state["results"] = rows
        media_check_state["last_result"] = {
            "mode": "unknown",
            "recheck": False,
            "outcome": "problems" if rows else "ok",
            "detail": "",
            "returncode": None,
            "checked": None,
            "problems": len(rows),
            "finished_at": time.strftime("%H:%M:%S %d %b", time.localtime(os.path.getmtime(MEDIA_REPORT))),
        }
    return {
        **{k: v for k, v in media_check_state.items() if k != "results"},
        "results": media_check_state["results"][:MEDIA_RESULTS_LIMIT],
        "results_total": len(media_check_state["results"]),
        "library_mounted": await media_library_ready_async(),
    }

@app.post("/api/media/check")
async def start_media_check(payload: MediaCheckRequest):
    if not os.path.isfile(MEDIA_CHECK_SCRIPT):
        raise HTTPException(status_code=500, detail=f"Script not found: {MEDIA_CHECK_SCRIPT}")
    if not await media_library_ready_async():
        raise HTTPException(status_code=409, detail=f"{MEDIA_LIBRARY} is not mounted")
    if payload.recheck and not os.path.exists(MEDIA_REPORT):
        raise HTTPException(status_code=409, detail="No previous report to re-check")
    if _media_lock.locked():
        raise HTTPException(status_code=409, detail="A media check is already running")
    await _media_lock.acquire()
    task = asyncio.create_task(_media_check_task(payload.mode, payload.recheck))
    _background_tasks.add(task)                      # keep a reference so it isn't GC'd
    task.add_done_callback(_background_tasks.discard)
    return {"status": "started", "mode": payload.mode, "recheck": payload.recheck}

@app.post("/api/media/cancel")
async def cancel_media_check():
    global _media_cancel_requested
    if media_check_state["status"] == "idle":
        raise HTTPException(status_code=409, detail="No media check is running")
    _media_cancel_requested = True
    proc = _media_proc
    if proc is not None:
        _signal_media_group(signal.SIGTERM, proc)
        task = asyncio.create_task(_force_kill_media_after(proc, 10))   # SIGKILL if it ignores SIGTERM
        _background_tasks.add(task)
        task.add_done_callback(_background_tasks.discard)
    return {"status": "cancelling"}

@app.get("/api/telemetry/pihole/geomap")
async def get_external_requests_map():
    """Cached, geolocated points for the External Request Map widget — see
    update_external_requests_map_loop(). Never fetched live: geolocation and
    Pi-hole's stats API are both slow enough (and rate-limited enough, for
    ip-api.com) that per-request fetching would be a bad idea here."""
    return external_requests_cache

@app.get("/api/telemetry/pihole")
async def get_pihole_telemetry():
    async with httpx.AsyncClient(timeout=2.5) as client:
        sid = None
        try:
            sid = await get_pihole_sid(client)
            if not sid:
                return {
                    "status": "unauthorized",
                    "dns_queries_today": 0,
                    "ads_blocked_today": 0,
                    "ads_percentage_today": 0,
                    "top_sources": {}
                }

            headers = {"X-FTL-SID": sid}

            blocking_res = await client.get(f"{PIHOLE_URL}/dns/blocking", headers=headers)
            status_str = "offline"
            if blocking_res.status_code == 200:
                is_blocking = blocking_res.json().get("blocking")
                status_str = "active" if is_blocking in [True, "enabled"] else "disabled"

            stats_res = await client.get(f"{PIHOLE_URL}/stats/summary", headers=headers)
            stats_data = stats_res.json() if stats_res.status_code == 200 else {}
            
            queries = stats_data.get("queries", {})
            total_queries = queries.get("total", stats_data.get("dns_queries_today", 0))
            blocked_queries = queries.get("blocked", stats_data.get("ads_blocked_today", 0))
            blocked_pct = queries.get("percent_blocked", stats_data.get("ads_percentage_today", 0.0))

            top_sources = {}
            top_res = await client.get(f"{PIHOLE_URL}/stats/top_domains?blocked=true&count=5", headers=headers)
            if top_res.status_code == 200:
                top_sources = {
                    d["domain"]: d["count"]
                    for d in top_res.json().get("domains", [])
                }

            return {
                "status": status_str,
                "dns_queries_today": total_queries,
                "ads_blocked_today": blocked_queries,
                "ads_percentage_today": float(blocked_pct),
                "top_sources": top_sources
            }

        except Exception as e:
            print(f"[Pi-hole Telemetry Drop]: {str(e)}")

        finally:
            if sid:
                with contextlib.suppress(Exception):
                    await client.delete(f"{PIHOLE_URL}/auth", headers={"X-FTL-SID": sid})

    return {
        "status": "offline",
        "dns_queries_today": 0,
        "ads_blocked_today": 0,
        "ads_percentage_today": 0,
        "top_sources": {}
    }

@app.post("/api/control/pihole")
async def control_pihole(payload: PiholeAction):
    async with httpx.AsyncClient(timeout=2.5) as client:
        sid = await get_pihole_sid(client)
        if not sid:
            raise HTTPException(status_code=401, detail="Failed to authenticate with Pi-hole")

        headers = {"X-FTL-SID": sid, "Content-Type": "application/json"}
        
        if payload.action == "enable":
            body = {"blocking": True}
        else:
            body = {"blocking": False}
            if payload.duration > 0:
                body["timer"] = payload.duration

        try:
            res = await client.post(f"{PIHOLE_URL}/dns/blocking", headers=headers, json=body)
            if res.status_code == 200:
                return {"status": "success"}
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Pi-hole communication drop: {str(e)}") from None

    raise HTTPException(status_code=400, detail="Instruction routing failed")

@app.post("/api/control/power")
async def control_power(payload: PowerAction):
    if payload.action not in ("reboot", "shutdown"):
        raise HTTPException(status_code=400, detail="action must be 'reboot' or 'shutdown'")
    cmd = ["sudo", "shutdown", "-r", "now"] if payload.action == "reboot" else ["sudo", "shutdown", "now"]
    await asyncio.create_subprocess_exec(*cmd)
    return {"status": "signaled"}

@app.post("/api/control/jellyfin")
async def control_jellyfin(payload: JellyfinCommand):
    headers = _jf_headers(accept_json=False)
    action = "PlayPause" if payload.command == "PlayPause" else "Stop"
    url = f"{JELLYFIN_URL}/Sessions/{payload.session_id}/Playing/{action}"
    
    async with httpx.AsyncClient() as client:
        try:
            res = await client.post(url, headers=headers, content="")
            if res.status_code in [200, 204]: 
                return {"status": "success"}
        except Exception: pass
    raise HTTPException(status_code=400, detail="Command failed")

# --- TV remote (Google TV / Android TV) ---
# Talks the Android TV Remote protocol v2 (port 6466, TLS) through the `androidtvremote2`
# library, to any number of TVs. The TV list is saved in TV_CERT_DIR/tvs.json (outside the
# repo) and managed from the widget: Find TVs (searches the LAN and Tailscale), add by address,
# pair with the code the TV shows, rename, remove. One pairing certificate in TV_CERT_DIR
# serves every TV. Each TV gets one long-lived connection (the library reconnects it by
# itself), so a button press is just a small message, not a new TLS handshake.
# TV_IP in .env is only used once: with no saved list yet, it becomes the first TV.
import tv_discovery   # the LAN + Tailscale search, shared with tools/find_tvs.py
try:
    from androidtvremote2 import AndroidTVRemote, CannotConnect, ConnectionClosed, InvalidAuth
except ImportError:                      # optional dependency
    AndroidTVRemote = None

    # Stand-ins so the names below always exist, whether or not the library is installed.
    class CannotConnect(Exception): pass
    class ConnectionClosed(Exception): pass
    class InvalidAuth(Exception): pass

TV_IP = os.environ.get("TV_IP", "").strip()
TV_CERT_DIR = os.path.expanduser(os.environ.get("TV_CERT_DIR", "~/.config/dashboard-tv"))
TV_CLIENT_NAME = f"{DASHBOARD_NAME} Dashboard"
TV_STORE = os.path.join(TV_CERT_DIR, "tvs.json")
TV_MAX = 12
# Only these key names can be sent. The API never forwards arbitrary strings to the TV.
TV_KEYS = frozenset({
    "HOME", "BACK", "MENU", "POWER",
    "DPAD_UP", "DPAD_DOWN", "DPAD_LEFT", "DPAD_RIGHT", "DPAD_CENTER",
    "VOLUME_UP", "VOLUME_DOWN", "MUTE",
    "MEDIA_PLAY_PAUSE", "MEDIA_PLAY", "MEDIA_PAUSE", "MEDIA_STOP",
    "MEDIA_REWIND", "MEDIA_FAST_FORWARD", "MEDIA_PREVIOUS", "MEDIA_NEXT",
    "CAPTIONS",
})
# id -> {label, package, link}. Edit to match what is on your TV. The package of whatever is in
# the foreground is shown in the widget, which is the easiest way to find the right one.
# Apps are opened the way the Google TV phone app does it: over the remote connection the D-pad
# already uses, the dashboard asks the TV to open `link`, and the TV hands it to the app that
# registered for it (no ADB needed). Whether it worked is checked by watching the TV's foreground
# app turn into `package`. Package-only links (market://launch?id=...) are rejected by some TVs,
# including the TCL this was built on, so each app needs a link it registers itself:
#   Wholphin: wholphin://view (its own scheme; with no item it opens the home screen)
#   YouTube TV / Apple TV: their web addresses, which the apps claim on Android TV.
# ADB (see TV_ADB below) is only a fallback for when the TV doesn't open the right app.
TV_APPS: Dict[str, Dict[str, str]] = {
    "wholphin": {"label": "Wholphin", "package": "com.github.damontecres.wholphin", "link": "wholphin://view"},
    "youtubetv": {"label": "YouTube TV", "package": "com.google.android.youtube.tvunplugged", "link": "https://tv.youtube.com"},
    "appletv": {"label": "Apple TV", "package": "com.apple.atve.androidtv.appletv", "link": "https://tv.apple.com"},
}
TV_LAUNCH_CONFIRM_SECONDS = 6.0   # how long to watch for the app to come to the front
# Button logos are image files you supply: static/tv-icons/<app id>.svg (or .png / .webp / .jpg),
# e.g. static/tv-icons/appletv.svg. An app with no file just shows its name. The files are not
# bundled because they are the apps' own trademarked artwork; take them from each app's brand page.
TV_ICON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "tv-icons")
_TV_ICON_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".jpg": "image/jpeg"}

def _tv_icon_path(app_id: str) -> Any:
    """Path of the logo file for a known app id, or None. The id must be a TV_APPS key, so no
    request value ever becomes part of a file path."""
    if app_id not in TV_APPS:
        return None
    for ext in _TV_ICON_TYPES:
        path = os.path.join(TV_ICON_DIR, app_id + ext)
        if os.path.isfile(path):
            return path
    return None
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")

# Optional fallback: ADB over the network (TV: Developer options -> USB/network debugging; Pi:
# `apt install adb`, then `adb connect <tv-ip>:5555` once and accept the prompt on the TV). Only
# used when opening a link over the remote connection didn't bring the right app up. Set TV_ADB=0
# (or don't install adb) to never use it.
TV_ADB_PORT = os.environ.get("TV_ADB_PORT", "5555").strip() or "5555"
ADB_BIN = shutil.which("adb") if os.environ.get("TV_ADB", "1").strip() != "0" else None
_adb_lock = asyncio.Lock()

class TvDevice:
    """One TV: its saved settings plus its live connection state."""
    def __init__(self, tv_id: str, name: str, ip: str, jellyfin_user_id: str = ""):
        self.id, self.name, self.ip, self.jellyfin_user_id = tv_id, name, ip, jellyfin_user_id
        self.remote: Any = None             # the connected AndroidTVRemote
        self.pairing: Any = None            # an AndroidTVRemote waiting for the code shown on the TV
        self.task: Any = None               # the connect loop
        self.available = asyncio.Event()    # connected right now
        self.state: Dict[str, Any] = {"is_on": None, "current_app": "", "error": "", "needs_pairing": False}

tvs: Dict[str, TvDevice] = {}
_tv_cert_lock = asyncio.Lock()
_tv_discover_lock = asyncio.Lock()
_TV_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_TV_CODE_RE = re.compile(r"^[0-9A-Fa-f]{6}$")

class TvKeyRequest(BaseModel):
    tv: str = ""
    key: str

class TvAppRequest(BaseModel):
    tv: str = ""
    app: str

class TvAddRequest(BaseModel):
    name: str = ""
    ip: str

class TvEditRequest(BaseModel):
    name: Optional[str] = None
    jellyfin_user_id: Optional[str] = None

class TvPairRequest(BaseModel):
    code: str

def _tv_clean_name(text: str) -> str:
    return "".join(ch for ch in text if ch.isprintable()).strip()[:40]

def _tv_clean_ip(text: str) -> str:
    """The TV's IPv4 address, or a 400. Addresses that can never be a TV are refused."""
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        raise HTTPException(status_code=400, detail="That isn't an IP address") from None
    if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise HTTPException(status_code=400, detail="Use the TV's IPv4 address on your LAN or Tailscale")
    return str(ip)

def _tv_new_id(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] or "tv"
    tv_id, n = base, 2
    while tv_id in tvs:
        tv_id, n = f"{base}-{n}", n + 1
    return tv_id

def _tv_get(tv_id: str = "") -> TvDevice:
    if not tvs:
        raise HTTPException(status_code=404, detail="No TVs set up yet - use Find TVs")
    if not tv_id and len(tvs) == 1:
        return next(iter(tvs.values()))
    dev = tvs.get(tv_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Unknown TV")
    return dev

def _tv_public(dev: TvDevice) -> Dict[str, Any]:
    return {
        "id": dev.id, "name": dev.name, "ip": dev.ip,
        "connected": dev.available.is_set(), "is_on": dev.state["is_on"],
        "current_app": dev.state["current_app"], "error": dev.state["error"],
        "needs_pairing": dev.state["needs_pairing"], "pairing": dev.pairing is not None,
    }

def _tv_save() -> None:
    """Writes the TV list next to the certificate (atomically, readable only by this user)."""
    data = [{"id": d.id, "name": d.name, "ip": d.ip,
             **({"jellyfin_user_id": d.jellyfin_user_id} if d.jellyfin_user_id else {})} for d in tvs.values()]
    os.makedirs(TV_CERT_DIR, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=TV_CERT_DIR, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, TV_STORE)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise

def _tv_load() -> None:
    """Loads the saved TV list; with none saved yet, TV_IP (if set) becomes the first TV."""
    try:
        with open(TV_STORE) as f:
            items = json.load(f)
    except FileNotFoundError:
        items = [{"id": "tv", "name": "TV", "ip": TV_IP}] if TV_IP else []
        seeded = bool(items)
    except (OSError, ValueError) as e:
        print(f"[TV Remote] Couldn't read {TV_STORE}: {e}")
        return
    else:
        seeded = False
    for item in items if isinstance(items, list) else []:
        try:
            ip, tv_id = _tv_clean_ip(str(item["ip"])), str(item.get("id") or "")
            if not _TV_ID_RE.match(tv_id) or tv_id in tvs:
                tv_id = _tv_new_id(str(item.get("name") or "tv"))
            user = str(item.get("jellyfin_user_id") or "")
            tvs[tv_id] = TvDevice(tv_id, _tv_clean_name(str(item.get("name") or "")) or tv_id, ip,
                                  user if _JF_GUID_RE.fullmatch(user) else "")
        except (KeyError, TypeError, HTTPException):
            print(f"[TV Remote] Skipping a bad entry in {TV_STORE}: {item!r}")
    if seeded and tvs:
        with contextlib.suppress(OSError):
            _tv_save()

def _tv_set_available(dev: TvDevice, value: bool) -> None:
    if value:
        dev.state.update(error="", needs_pairing=False)
        dev.available.set()
    else:
        dev.available.clear()

async def _tv_make_remote(ip: str) -> Any:
    """A remote for one TV using the shared certificate (made on first use, once at a time)."""
    async with _tv_cert_lock:
        os.makedirs(TV_CERT_DIR, mode=0o700, exist_ok=True)
        remote = AndroidTVRemote(
            TV_CLIENT_NAME, os.path.join(TV_CERT_DIR, "cert.pem"), os.path.join(TV_CERT_DIR, "key.pem"), ip
        )
        await remote.async_generate_cert_if_missing()
    return remote

async def tv_connect_loop(dev: TvDevice) -> None:
    """Connects to one TV in the background and keeps the connection alive. A TV that is
    off or not yet paired just means retrying later; it never blocks the dashboard."""
    try:
        remote = await _tv_make_remote(dev.ip)
        remote.add_is_available_updated_callback(lambda v: _tv_set_available(dev, v))
        remote.add_is_on_updated_callback(lambda v: dev.state.update(is_on=v))
        remote.add_current_app_updated_callback(lambda v: dev.state.update(current_app=v or ""))

        delay = 5
        while True:
            try:
                await remote.async_connect()
                break
            except InvalidAuth:
                dev.state.update(error="Not paired yet", needs_pairing=True)
                await asyncio.sleep(30)          # pairing restarts this loop, so this is just a safety net
            except Exception as e:           # unreachable, or anything unexpected: report it and keep retrying
                if not isinstance(e, (CannotConnect, ConnectionClosed)):
                    print(f"[TV Remote Connect Exception] {dev.name}: {e}")
                dev.state["error"] = ("TV unreachable (off or asleep?)" if isinstance(e, (CannotConnect, ConnectionClosed))
                                      else f"{type(e).__name__}: {e}")
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60)

        dev.remote = remote
        dev.state.update(error="", needs_pairing=False, is_on=remote.is_on, current_app=remote.current_app or "")
        _tv_set_available(dev, True)
        remote.keep_reconnecting(
            invalid_auth_callback=lambda: dev.state.update(error="Pairing was rejected - pair again", needs_pairing=True)
        )
    except Exception as e:
        print(f"[TV Remote Loop Exception] {dev.name}: {e}")
        dev.state["error"] = f"{type(e).__name__}: {e}"

def _tv_start(dev: TvDevice) -> None:
    if AndroidTVRemote is not None:
        dev.task = asyncio.create_task(tv_connect_loop(dev))

def _tv_close_pairing(dev: TvDevice) -> None:
    if dev.pairing:
        dev.pairing.disconnect()
        dev.pairing = None

def _tv_stop(dev: TvDevice) -> None:
    """Drops everything held for a TV (connection, retry loop, pending pairing)."""
    if dev.task:
        dev.task.cancel()
        dev.task = None
    if dev.remote:
        dev.remote.disconnect()
        dev.remote = None
    _tv_close_pairing(dev)
    _tv_set_available(dev, False)
    dev.state.update(is_on=None, current_app="")

def _tv_start_all() -> None:
    _tv_load()
    if tvs and AndroidTVRemote is None:
        print("[TV Remote] TVs are set up but androidtvremote2 is not installed (pip install -r requirements.txt).")
    for dev in tvs.values():
        _tv_start(dev)

async def _tv_ready(dev: TvDevice):
    if AndroidTVRemote is None:
        raise HTTPException(status_code=503, detail="androidtvremote2 is not installed (pip install -r requirements.txt)")
    if dev.remote is None:
        raise HTTPException(status_code=503, detail=dev.state["error"] or "Connecting to the TV...")
    if not dev.available.is_set():
        # The library drops idle connections and reconnects within a moment; give it a beat.
        try:
            await asyncio.wait_for(dev.available.wait(), timeout=3)
        except asyncio.TimeoutError:
            raise HTTPException(status_code=503, detail=f"{dev.name} is not reachable right now") from None
    return dev.remote

def _tv_send(action, *args) -> None:
    """Calls one of the remote's send_* methods; a dropped connection becomes a 503 (the library reconnects)."""
    try:
        action(*args)
    except ConnectionClosed:
        raise HTTPException(status_code=503, detail="TV connection dropped - reconnecting") from None

def _kill_quietly(proc: Any) -> None:
    """Kills a subprocess that may already have exited."""
    with contextlib.suppress(ProcessLookupError):
        proc.kill()

async def _run_adb(*args: str, timeout: float = 10.0) -> str:
    """Runs adb with an argument list (no shell) and returns stdout+stderr."""
    proc = await asyncio.create_subprocess_exec(
        ADB_BIN, *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        # The client may already have exited while something it started still holds the pipe open,
        # in which case there is nothing left to kill.
        if proc.returncode is None:
            _kill_quietly(proc)
            await proc.wait()
        raise RuntimeError(f"adb {args[0] if args else ''} timed out") from None
    return out.decode(errors="replace")

async def _ensure_adb_server() -> None:
    """Starts the adb background server with all its output discarded.

    If a client we are reading through a pipe has to start the server itself, the server inherits
    that pipe and never closes it, so the read hangs until it times out. (This is also why a
    dashboard restart matters: it stops any server the dashboard had started.) Starting the server
    here with no pipes attached avoids that, and returns at once if it is already running."""
    proc = await asyncio.create_subprocess_exec(
        ADB_BIN, "start-server",
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        await asyncio.wait_for(proc.wait(), timeout=15)
    except asyncio.TimeoutError:
        if proc.returncode is None:
            _kill_quietly(proc)
        raise RuntimeError("adb server did not start") from None

async def _adb_connect(ip: str) -> str:
    """Connects to a TV (a no-op if already connected) and returns its adb serial."""
    await _ensure_adb_server()
    serial = f"{ip}:{TV_ADB_PORT}"
    out = await _run_adb("connect", serial)
    low = out.lower()
    if "unauthorized" in low or "failed to authenticate" in low:
        raise RuntimeError("ADB not authorized - accept the debugging prompt on the TV (tick 'Always allow')")
    if "connected to" not in low:
        raise RuntimeError(f"ADB could not connect: {out.strip()[:120] or 'no response'}")
    return serial

def _adb_unauthorized(out: str) -> bool:
    """True when adb's output says the TV doesn't trust this machine's key. `adb connect` can
    still report "connected" in that state; only the command that follows fails."""
    low = out.lower()
    return "unauthorized" in low or "adb_vendor_keys" in low or "confirmation dialog" in low

_ADB_UNAUTHORIZED_MSG = (
    "The TV isn't authorizing ADB - accept the 'Allow USB debugging?' prompt on the TV and tick "
    "'Always allow'. If no prompt appears, in the TV's Developer options choose 'Revoke USB debugging "
    "authorizations' and try again; switching on 'Disable adb authorization timeout' stops it expiring."
)

async def _adb_shell(ip: str, *shell_args: str) -> str:
    """Runs one command on a TV through adb, serialized, connecting first if needed.

    If the TV answers "unauthorized" (its saved approval expired or was revoked), the adb server is
    restarted and the command retried once, which makes the TV show its approval prompt again."""
    async with _adb_lock:
        serial = await _adb_connect(ip)
        out = await _run_adb("-s", serial, "shell", *shell_args)
        if _adb_unauthorized(out):
            with contextlib.suppress(RuntimeError):
                await _run_adb("disconnect", serial)
                await _run_adb("kill-server")
            serial = await _adb_connect(ip)
            await asyncio.sleep(2)    # give the TV a moment to show its prompt / accept the saved key
            out = await _run_adb("-s", serial, "shell", *shell_args)
            if _adb_unauthorized(out):
                raise RuntimeError(_ADB_UNAUTHORIZED_MSG)
        return out

async def _adb_launch(ip: str, package: str) -> None:
    """Opens an installed app by package name. Raises RuntimeError with a readable reason."""
    if not _PACKAGE_RE.match(package):
        raise RuntimeError("invalid package name")
    # TV-only apps (YouTube TV, for one) may register only as LEANBACK_LAUNCHER, which a plain
    # LAUNCHER lookup doesn't find, so ask for both.
    out = await _adb_shell(ip, "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER",
                           "-c", "android.intent.category.LEANBACK_LAUNCHER", "1")
    if "No activities found" in out or "monkey aborted" in out:
        raise RuntimeError("That app is not installed on the TV")
    if "Events injected: 1" not in out:
        raise RuntimeError(f"Unexpected ADB response: {out.strip()[-120:]}")

# The only link shape ever sent to the TV; every id in it is hex (validated before it gets here).
_WHOLPHIN_LINK_RE = re.compile(r"wholphin://play\?serverId=[0-9a-fA-F-]+&userId=[0-9a-fA-F-]+&itemId=[0-9a-fA-F-]+")

async def _adb_open_link(ip: str, uri: str) -> None:
    """Hands a wholphin:// link to the TV (this opens the item's details page)."""
    if not _WHOLPHIN_LINK_RE.fullmatch(uri):
        raise RuntimeError("invalid link")
    # adb joins the arguments and the TV's own shell parses them, so '&' needs the single quotes.
    out = await _adb_shell(ip, f"am start -a android.intent.action.VIEW -d '{uri}'")
    if "Error" in out or "unable to resolve" in out.lower():
        raise RuntimeError("The TV app didn't accept the link - is Wholphin installed, and recent enough to support links?")
    if "Starting: Intent" not in out:    # "intent delivered to currently running instance" warnings are fine
        raise RuntimeError(f"Unexpected ADB response: {out.strip()[-120:]}")

@app.get("/api/tv/status")
async def get_tv_status():
    return {
        "installed": AndroidTVRemote is not None,
        "adb": bool(ADB_BIN),
        "tvs": [_tv_public(d) for d in tvs.values()],
        "apps": [{"id": app_id, "label": a["label"], "icon": _tv_icon_path(app_id) is not None}
                 for app_id, a in TV_APPS.items()],
    }

@app.get("/api/tv/icon/{app_id}")
async def tv_app_icon(app_id: str):
    path = _tv_icon_path(app_id)
    if not path:
        raise HTTPException(status_code=404, detail="No logo for this app")
    return FileResponse(path, media_type=_TV_ICON_TYPES[os.path.splitext(path)[1]],
                        headers={"Cache-Control": "private, max-age=3600"})

@app.post("/api/tv/key")
async def tv_send_key(payload: TvKeyRequest):
    key = payload.key.upper()
    if key not in TV_KEYS:
        raise HTTPException(status_code=400, detail="Unsupported key")
    dev = _tv_get(payload.tv)
    remote = await _tv_ready(dev)
    _tv_send(remote.send_key_command, key, "SHORT")
    return {"status": "sent", "key": key, "tv": dev.id}

async def _tv_open_link(dev: TvDevice, link: str, package: str) -> Dict[str, Any]:
    """Asks the TV to open a link over the remote connection - the same request the Google TV
    phone app sends - and watches the foreground app to see whether `package` came up.

    Returns {"confirmed": bool, "already": bool, "other": <package that came up instead, or "">}.
    The TV never answers the request itself, so the foreground app is the only evidence."""
    remote = await _tv_ready(dev)
    before = dev.state["current_app"]
    _tv_send(remote.send_launch_app_command, link)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + TV_LAUNCH_CONFIRM_SECONDS
    while loop.time() < deadline:
        await asyncio.sleep(0.25)
        if dev.state["current_app"] == package and before != package:
            return {"confirmed": True, "already": False, "other": ""}
    now = dev.state["current_app"]
    if now == package:            # it was already in front; the link was delivered to it
        return {"confirmed": True, "already": True, "other": ""}
    return {"confirmed": False, "already": False, "other": now if now != before else ""}

@app.post("/api/tv/app")
async def tv_launch_app(payload: TvAppRequest):
    entry = TV_APPS.get(payload.app)
    if not entry:
        raise HTTPException(status_code=404, detail="Unknown app")
    dev = _tv_get(payload.tv)
    problem = ""
    if entry.get("link"):
        result = await _tv_open_link(dev, entry["link"], entry["package"])
        if result["confirmed"]:
            return {"status": "launched", "app": payload.app, "method": "remote", "tv": dev.id}
        problem = (f"The TV opened {result['other']} instead of {entry['label']}" if result["other"]
                   else f"The TV didn't open {entry['label']} (is it installed?)")
        print(f"[TV Remote] {problem} for link {entry['link']!r} on {dev.name}")
    if ADB_BIN:
        try:
            await _adb_launch(dev.ip, entry["package"])
            return {"status": "launched", "app": payload.app, "method": "adb", "tv": dev.id}
        except RuntimeError as e:
            problem = f"{problem}; ADB fallback failed too: {e}" if problem else str(e)
    elif not entry.get("link"):
        problem = f"{entry['label']} has no link in TV_APPS and ADB isn't set up, so it can't be opened"
    raise HTTPException(status_code=502, detail=problem)

@app.post("/api/tv/discover")
async def tv_discover():
    """Searches the LAN and Tailscale for TVs (a few seconds) and marks the ones already added."""
    if _tv_discover_lock.locked():
        raise HTTPException(status_code=409, detail="A search is already running")
    async with _tv_discover_lock:
        try:
            result = await tv_discovery.discover()
        except tv_discovery.DiscoveryError as e:
            raise HTTPException(status_code=400, detail=str(e)) from None
    known = {d.ip for d in tvs.values()}
    for tv in result["tvs"]:
        tv["known"] = tv["ip"] in known
    return result

@app.post("/api/tv")
async def tv_add(payload: TvAddRequest):
    if AndroidTVRemote is None:
        raise HTTPException(status_code=503, detail="androidtvremote2 is not installed (pip install -r requirements.txt)")
    ip = _tv_clean_ip(payload.ip)
    if any(d.ip == ip for d in tvs.values()):
        raise HTTPException(status_code=409, detail="That TV is already added")
    if len(tvs) >= TV_MAX:
        raise HTTPException(status_code=400, detail=f"At most {TV_MAX} TVs")
    name = _tv_clean_name(payload.name) or f"TV {len(tvs) + 1}"
    dev = TvDevice(_tv_new_id(name), name, ip)
    tvs[dev.id] = dev
    try:
        _tv_save()
    except OSError as e:
        del tvs[dev.id]
        raise HTTPException(status_code=500, detail=f"Couldn't save the TV list: {e.strerror or e}") from None
    _tv_start(dev)
    return _tv_public(dev)

@app.patch("/api/tv/{tv_id}")
async def tv_edit(tv_id: str, payload: TvEditRequest):
    dev = _tv_get(tv_id)
    if payload.name is not None:
        name = _tv_clean_name(payload.name)
        if not name:
            raise HTTPException(status_code=400, detail="Give the TV a name")
        dev.name = name
    if payload.jellyfin_user_id is not None:
        user = payload.jellyfin_user_id.strip()
        if user and not _JF_GUID_RE.fullmatch(user):
            raise HTTPException(status_code=400, detail="Invalid Jellyfin user id")
        dev.jellyfin_user_id = user
    try:
        _tv_save()
    except OSError as e:
        raise HTTPException(status_code=500, detail=f"Couldn't save the TV list: {e.strerror or e}") from None
    return _tv_public(dev)

@app.delete("/api/tv/{tv_id}")
async def tv_remove(tv_id: str):
    dev = _tv_get(tv_id)
    _tv_stop(dev)
    del tvs[dev.id]
    try:
        _tv_save()
    except OSError as e:
        raise HTTPException(status_code=500, detail=f"Removed, but couldn't save the TV list: {e.strerror or e}") from None
    return {"status": "removed", "tv": tv_id}

@app.post("/api/tv/{tv_id}/pair/start")
async def tv_pair_start(tv_id: str):
    """Asks the TV to show a pairing code; the code goes to /pair/finish."""
    if AndroidTVRemote is None:
        raise HTTPException(status_code=503, detail="androidtvremote2 is not installed (pip install -r requirements.txt)")
    dev = _tv_get(tv_id)
    _tv_close_pairing(dev)
    remote = await _tv_make_remote(dev.ip)
    try:
        await asyncio.wait_for(remote.async_start_pairing(), timeout=10)
    except (CannotConnect, ConnectionClosed, asyncio.TimeoutError, OSError):
        remote.disconnect()
        raise HTTPException(status_code=502, detail="Couldn't reach the TV to start pairing - is it on?") from None
    dev.pairing = remote
    return {"status": "waiting_for_code"}

@app.post("/api/tv/{tv_id}/pair/finish")
async def tv_pair_finish(tv_id: str, payload: TvPairRequest):
    dev = _tv_get(tv_id)
    remote = dev.pairing
    if not remote:
        raise HTTPException(status_code=409, detail="Start pairing first")
    code = payload.code.strip()
    if not _TV_CODE_RE.match(code):
        raise HTTPException(status_code=400, detail="The code is 6 characters (0-9 and A-F), shown on the TV")
    try:
        await asyncio.wait_for(remote.async_finish_pairing(code.upper()), timeout=15)
    except InvalidAuth:
        raise HTTPException(status_code=400, detail="Wrong code - check the TV and try again") from None
    except (CannotConnect, ConnectionClosed, asyncio.TimeoutError, OSError):
        _tv_close_pairing(dev)
        raise HTTPException(status_code=502, detail="Lost the connection to the TV - start pairing again") from None
    dev.pairing = None
    _tv_stop(dev)          # reconnect from scratch with the newly paired certificate
    _tv_start(dev)
    return {"status": "paired"}

# --- Open on TV: browse Jellyfin here, open the title's page in Wholphin on the TV ---
# Wholphin ignores play commands sent through Jellyfin (its session advertises none), but it does
# accept a wholphin:// link, which the dashboard asks the TV to open over the remote connection
# (ADB is only a fallback). The link opens the item's page
# (a movie's or a show's); pressing Play is left to the remote. TV_JELLYFIN_CLIENT is matched against each Jellyfin
# session's client / device name (case-insensitive) to find the TV's Jellyfin user; set
# TV_JELLYFIN_USER_ID to skip that lookup.
TV_JELLYFIN_CLIENT = (os.environ.get("TV_JELLYFIN_CLIENT", "").strip() or "Wholphin").lower()   # blank must not match every session
TV_JELLYFIN_USER_ID = os.environ.get("TV_JELLYFIN_USER_ID", "").strip()
_JF_GUID_RE = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_CAST_TYPES = ("Movie", "Series", "Episode")

class TvOpenRequest(BaseModel):
    tv: str = ""
    item_id: str

async def _jf_get(path: str, params: Any = None, timeout: float = 6.0) -> Any:
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            res = await client.get(f"{JELLYFIN_URL}{path}", params=params, headers=_jf_headers())
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Jellyfin unreachable") from None
    if res.status_code != 200:
        raise HTTPException(status_code=502, detail=f"Jellyfin returned HTTP {res.status_code}")
    try:
        return res.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Jellyfin returned something that isn't JSON - check JELLYFIN_URL") from None

def _jf_item_summary(item: Dict[str, Any]) -> Dict[str, Any]:
    kind = item.get("Type")
    if kind == "Episode":
        subtitle = f"S{item.get('ParentIndexNumber') or 0:02d}E{item.get('IndexNumber') or 0:02d}"
    else:
        subtitle = str(item.get("ProductionYear") or "")
    ticks = item.get("RunTimeTicks") or 0
    return {
        "id": item.get("Id"), "name": item.get("Name") or "Untitled", "type": kind,
        "subtitle": subtitle, "minutes": int(ticks // 600_000_000) if ticks else 0,
    }

@app.get("/api/tv/library")
async def tv_library(q: str = ""):
    """Latest additions, or a title search (movies and shows)."""
    params: Dict[str, Any] = {"recursive": "true"}
    if q.strip():
        params.update(searchTerm=q.strip()[:80], includeItemTypes="Movie,Series", sortBy="SortName", limit=30)
    else:
        params.update(includeItemTypes="Movie,Series", sortBy="DateCreated", sortOrder="Descending", limit=24)
    data = await _jf_get("/Items", params)
    return {"items": [_jf_item_summary(i) for i in data.get("Items", []) if i.get("Id")]}

def _pick_tv_session(sessions: List[Dict[str, Any]], ip: str = "") -> Any:
    """The TV app's Jellyfin session. A session coming from the TV's own address wins, which keeps
    several TVs apart; otherwise the most recent session whose client/device name matches."""
    def newest(found):
        return max(found, key=lambda x: x.get("LastActivityDate", "")) if found else None
    if ip:
        here = newest([x for x in sessions if str(x.get("RemoteEndPoint", "")).removeprefix("::ffff:") == ip and x.get("UserId")])
        if here:
            return here
    return newest([
        x for x in sessions
        if TV_JELLYFIN_CLIENT in f'{x.get("Client", "")} {x.get("DeviceName", "")}'.lower()
    ])

_jf_server_id_cache = ""

async def _jf_server_id() -> str:
    global _jf_server_id_cache
    if not _jf_server_id_cache:
        _jf_server_id_cache = str((await _jf_get("/System/Info/Public", timeout=4.0)).get("Id") or "")
    return _jf_server_id_cache

async def _tv_jellyfin_user_id(dev: TvDevice) -> str:
    """The Jellyfin user the TV app is signed in as: the TV's own saved setting, else
    TV_JELLYFIN_USER_ID, else its Jellyfin session, else the only user on the server."""
    configured = dev.jellyfin_user_id or TV_JELLYFIN_USER_ID
    if configured:
        if _JF_GUID_RE.fullmatch(configured):
            return configured
        # Accept a user name (e.g. TV_JELLYFIN_USER_ID=Tim) and look up its id.
        for user in await _jf_get("/Users", timeout=4.0):
            if str(user.get("Name", "")).lower() == configured.lower() and user.get("Id"):
                return str(user["Id"])
        raise HTTPException(status_code=502, detail=f"No Jellyfin user named '{configured}' - check TV_JELLYFIN_USER_ID")
    session = _pick_tv_session(await _jf_get("/Sessions", timeout=3.0), dev.ip)
    if session and session.get("UserId"):
        return str(session["UserId"])
    users = await _jf_get("/Users", timeout=4.0)
    if len(users) == 1:
        return str(users[0].get("Id") or "")
    raise HTTPException(status_code=502, detail=(
        "Can't tell which Jellyfin user the TV app uses - open it once, or set TV_JELLYFIN_USER_ID in .env"
    ))

@app.post("/api/tv/open")
async def tv_open(payload: TvOpenRequest):
    if not _JF_GUID_RE.fullmatch(payload.item_id):
        raise HTTPException(status_code=400, detail="Invalid item id")
    items = (await _jf_get("/Items", {"ids": payload.item_id})).get("Items") or []
    if not items:
        raise HTTPException(status_code=404, detail="Item not found in Jellyfin")
    item = items[0]
    if item.get("Type") not in _CAST_TYPES:
        raise HTTPException(status_code=400, detail="Only movies, shows and episodes can be opened on the TV")
    dev = _tv_get(payload.tv)
    wholphin = TV_APPS.get("wholphin", {}).get("package", "com.github.damontecres.wholphin")
    method = "remote"
    try:
        server_id, user_id = await _jf_server_id(), await _tv_jellyfin_user_id(dev)
        if not (_JF_GUID_RE.fullmatch(server_id) and _JF_GUID_RE.fullmatch(user_id)):
            raise HTTPException(status_code=502, detail="Jellyfin returned an unexpected server or user id")
        link = f"wholphin://play?serverId={server_id}&userId={user_id}&itemId={payload.item_id}"
        if not _WHOLPHIN_LINK_RE.fullmatch(link):
            raise HTTPException(status_code=502, detail="Couldn't build a valid Wholphin link")
        result = await _tv_open_link(dev, link, wholphin)
        if not result["confirmed"]:
            problem = (f"The TV opened {result['other']} instead of Wholphin" if result["other"]
                       else "The TV didn't open Wholphin - is it installed and signed in?")
            if not ADB_BIN:
                raise HTTPException(status_code=502, detail=problem)
            print(f"[Open on TV] {problem}; trying ADB")
            await _adb_open_link(dev.ip, link)
            method = "adb"
    except HTTPException:
        raise
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e)) from None
    except Exception as e:
        # Anything unexpected: keep the traceback in the journal and show the cause in the widget,
        # instead of a bare "Error 500".
        traceback.print_exc()
        raise HTTPException(status_code=502, detail=f"Unexpected error: {type(e).__name__}: {e}") from None
    print(f"[Open on TV] {item.get('Name')!r} on {dev.name} via {method}")
    return {"status": "opened", "name": item.get("Name"), "tv": dev.id, "method": method}

# --- Sonarr: add a show, and the download queue joined to qBittorrent ---
# Optional integration: with no SONARR_API_KEY the two widgets just say Sonarr isn't configured.
# The API key stays server-side; the browser only ever talks to this app.
SONARR_URL = os.environ.get("SONARR_URL", "http://192.168.1.10:8989").rstrip("/")
SONARR_API_KEY = os.environ.get("SONARR_API_KEY", "")
SONARR_LOOKUP_LIMIT = 15
ARR_QUEUE_TTL = 4.0             # seconds a queue snapshot is reused; Sonarr/Radarr are only polled while a browser asks
ARR_QUEUE_PAGE_SIZE = 200
SONARR_MONITOR_CHOICES = ("all", "future", "missing", "firstSeason", "pilot", "none")

class SonarrAddRequest(BaseModel):
    tvdb_id: int
    root_folder_path: str
    quality_profile_id: int
    monitor: Literal["all", "future", "missing", "firstSeason", "pilot", "none"] = "all"
    search_now: bool = True

async def _arr_call(label: str, base_url: str, api_key: str, env_name: str, method: str, path: str,
                    params: Any = None, body: Any = None, timeout: float = 8.0) -> httpx.Response:
    """One call to a Sonarr/Radarr/Seerr-style API (X-Api-Key header). Returns the response untouched;
    _arr_json_call is the checked variant."""
    if not api_key:
        raise HTTPException(status_code=503, detail=f"{label} isn't configured - set {label.upper()}_URL and {env_name} in .env")
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            return await client.request(
                method, f"{base_url}{path}", params=params, json=body,
                headers={"X-Api-Key": api_key, "Accept": "application/json"},
            )
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail=f"{label} unreachable - check {label.upper()}_URL") from None

async def _arr_json_call(label: str, base_url: str, api_key: str, env_name: str, method: str, path: str,
                         params: Any = None, body: Any = None, timeout: float = 8.0) -> Any:
    res = await _arr_call(label, base_url, api_key, env_name, method, path, params=params, body=body, timeout=timeout)
    if res.status_code in (401, 403):
        raise HTTPException(status_code=502, detail=f"{label} rejected the API key - check {env_name}")
    if not 200 <= res.status_code < 300:
        raise HTTPException(status_code=502, detail=f"{label} returned HTTP {res.status_code}")
    try:
        return res.json()
    except ValueError:
        raise HTTPException(status_code=502, detail=f"{label} returned something that isn't JSON - check {label.upper()}_URL") from None

async def _sonarr(method: str, path: str, params: Any = None, body: Any = None, timeout: float = 8.0) -> httpx.Response:
    return await _arr_call("Sonarr", SONARR_URL, SONARR_API_KEY, "SONARR_API_KEY", method, path, params, body, timeout)

async def _sonarr_json(method: str, path: str, params: Any = None, body: Any = None, timeout: float = 8.0) -> Any:
    return await _arr_json_call("Sonarr", SONARR_URL, SONARR_API_KEY, "SONARR_API_KEY", method, path, params, body, timeout)

def _is_image(res: Any) -> bool:
    return res is not None and res.status_code == 200 and res.headers.get("content-type", "").startswith("image/")

async def _fetch_remote_poster(url: str) -> Any:
    """Fetches a poster from an outside image host (TVDB/TMDB/fanart) named by Sonarr/Radarr itself.
    Redirects are followed only while they stay on https. Returns the response, or None."""
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, max_redirects=3) as client:
            res = await client.get(url)
    except httpx.HTTPError:
        return None
    return res if res.url.scheme == "https" else None

def _poster_remote_url(images: Any) -> str:
    for img in images or []:
        url = str(img.get("remoteUrl") or "")
        if img.get("coverType") == "poster" and url.startswith("https://"):
            return url
    return ""

# Library item id -> the poster's outside address, for titles whose local cover Sonarr/Radarr hasn't
# made (yet): a newly added title, or one whose artwork download failed.
_library_poster_urls: Dict[Any, str] = {}

async def _library_poster(label: str, call: Any, kind: str, item_id: int) -> Response:
    """Poster for a title already in Sonarr/Radarr. Tries its resized cover, then the full-size one,
    then the outside image the title's own record points at. Each step only counts if it returns an image
    (an unknown /MediaCover path makes Sonarr/Radarr answer 200 with their web page)."""
    errors = 0
    for name in ("poster-250.jpg", "poster.jpg"):
        try:
            res = await call("GET", f"/MediaCover/{item_id}/{name}", timeout=6.0)
        except HTTPException:
            errors += 1
            continue
        if _is_image(res):
            return Response(content=res.content, media_type=res.headers["content-type"],
                            headers={"Cache-Control": "private, max-age=3600"})
    key = (kind, item_id)
    url = _library_poster_urls.get(key, "")
    if not url:
        try:
            res = await call("GET", f"/api/v3/{kind}/{item_id}", timeout=6.0)
            url = _poster_remote_url(res.json().get("images")) if res.status_code == 200 else ""
        except (HTTPException, ValueError, AttributeError):
            url = ""
        if url:
            if len(_library_poster_urls) > 500:
                _library_poster_urls.clear()
            _library_poster_urls[key] = url
    res = await _fetch_remote_poster(url) if url else None
    if _is_image(res):
        return Response(content=res.content, media_type=res.headers["content-type"],
                        headers={"Cache-Control": "private, max-age=3600"})
    if errors == 2 and not url:
        raise HTTPException(status_code=502, detail=f"{label} unreachable")
    raise HTTPException(status_code=404, detail="No poster")

def _image_response(res: httpx.Response) -> Response:
    """Pass an upstream poster on to the browser, or a clean 404/502 when there isn't one."""
    ctype = res.headers.get("content-type", "")
    if res.status_code == 404:
        raise HTTPException(status_code=404, detail="No poster")
    if res.status_code != 200 or not ctype.startswith("image/"):
        raise HTTPException(status_code=502, detail="No image returned")
    return Response(content=res.content, media_type=ctype, headers={"Cache-Control": "private, max-age=3600"})

# Poster addresses for shows that are not in the library yet. They come from Sonarr's own lookup answer
# (never from the browser), and the browser can only ask for one by TVDB id.
_sonarr_poster_urls: Dict[int, str] = {}

def _remember_poster(tvdb_id: Any, images: Any) -> None:
    for img in images or []:
        url = str(img.get("remoteUrl") or "")
        if img.get("coverType") == "poster" and url.startswith("https://"):
            if len(_sonarr_poster_urls) > 300:
                _sonarr_poster_urls.clear()
            _sonarr_poster_urls[int(tvdb_id)] = url
            return

@app.get("/api/sonarr/poster")
async def sonarr_poster(series_id: int = 0, tvdb: int = 0):
    """Poster for a show: from Sonarr's own cover cache for shows already in the library (series_id),
    or the remote image Sonarr's lookup pointed at for one that isn't (tvdb). Sent through this app so
    the browser needs no route to Sonarr and the API key never leaves the server."""
    if series_id > 0:
        return await _library_poster("Sonarr", _sonarr, "series", series_id)
    if tvdb not in _sonarr_poster_urls:
        raise HTTPException(status_code=404, detail="No poster")
    # Plain client, no Sonarr key: this goes to an outside image host.
    res = await _fetch_remote_poster(_sonarr_poster_urls[tvdb])
    if res is None:
        raise HTTPException(status_code=502, detail="Poster unreachable")
    return _image_response(res)

@app.get("/api/sonarr/options")
async def sonarr_options():
    """What the Add Show widget offers: Sonarr's root folders and quality profiles."""
    roots, profiles = await asyncio.gather(
        _sonarr_json("GET", "/api/v3/rootfolder"),
        _sonarr_json("GET", "/api/v3/qualityprofile"),
    )
    return {
        "root_folders": [
            {"path": r.get("path"), "free_gb": round((r.get("freeSpace") or 0) / 1024 ** 3, 1)}
            for r in roots if r.get("path")
        ],
        "quality_profiles": [{"id": p.get("id"), "name": p.get("name")} for p in profiles if p.get("id") is not None],
        "monitor": list(SONARR_MONITOR_CHOICES),
    }

@app.get("/api/sonarr/lookup")
async def sonarr_lookup(q: str = ""):
    """Search for a show to add. Sonarr also understands tvdb:<id> and imdb:<id> as the term."""
    term = q.strip()[:80]
    if len(term) < 2:
        return {"items": []}
    found = await _sonarr_json("GET", "/api/v3/series/lookup", params={"term": term}, timeout=15.0)
    items = []
    for s in found[:SONARR_LOOKUP_LIMIT]:
        tvdb = s.get("tvdbId")
        if not tvdb:
            continue
        _remember_poster(tvdb, s.get("images"))
        overview = (s.get("overview") or "").strip()
        items.append({
            "tvdb_id": tvdb,
            "title": s.get("title") or "Untitled",
            "year": s.get("year") or 0,
            "network": s.get("network") or "",
            "status": s.get("status") or "",
            "seasons": sum(1 for x in s.get("seasons") or [] if x.get("seasonNumber", 0) > 0),
            "overview": overview[:220] + ("..." if len(overview) > 220 else ""),
            "in_library": bool(s.get("id")),
            "series_id": s.get("id") or 0,
            "poster": f"/api/sonarr/poster?series_id={s['id']}" if s.get("id") else f"/api/sonarr/poster?tvdb={tvdb}",
        })
    return {"items": items}

_sonarr_major_version = 0

async def _sonarr_language_profile_id() -> Optional[int]:
    """Sonarr v3 insists on a language profile when adding a show; v4 dropped the concept."""
    global _sonarr_major_version
    if not _sonarr_major_version:
        status = await _sonarr_json("GET", "/api/v3/system/status")
        m = re.match(r"(\d+)\.", str(status.get("version") or ""))
        _sonarr_major_version = int(m.group(1)) if m else 4
    if _sonarr_major_version >= 4:
        return None
    profiles = await _sonarr_json("GET", "/api/v3/languageprofile")
    return profiles[0].get("id") if profiles else None

@app.post("/api/sonarr/add")
async def sonarr_add(payload: SonarrAddRequest):
    roots, profiles = await asyncio.gather(
        _sonarr_json("GET", "/api/v3/rootfolder"),
        _sonarr_json("GET", "/api/v3/qualityprofile"),
    )
    if payload.root_folder_path not in {r.get("path") for r in roots}:
        raise HTTPException(status_code=400, detail="That root folder isn't one of Sonarr's")
    if payload.quality_profile_id not in {p.get("id") for p in profiles}:
        raise HTTPException(status_code=400, detail="That quality profile isn't one of Sonarr's")

    # Sonarr wants its own lookup object back with the choices filled in, so look the show up again
    # by id here rather than trusting a description of it from the browser.
    found = await _sonarr_json("GET", "/api/v3/series/lookup", params={"term": f"tvdb:{payload.tvdb_id}"}, timeout=15.0)
    series = next((s for s in found if s.get("tvdbId") == payload.tvdb_id), None)
    if not series:
        raise HTTPException(status_code=404, detail="Sonarr couldn't find that show")
    if series.get("id"):
        raise HTTPException(status_code=409, detail=f"{series.get('title')} is already in Sonarr")

    body = dict(series)
    body.pop("id", None)
    body.update(
        qualityProfileId=payload.quality_profile_id,
        rootFolderPath=payload.root_folder_path,
        monitored=True,
        seasonFolder=True,
        addOptions={
            "monitor": payload.monitor,
            "searchForMissingEpisodes": payload.search_now,
            "searchForCutoffUnmetEpisodes": False,
        },
    )
    language_id = await _sonarr_language_profile_id()
    if language_id is not None:
        body["languageProfileId"] = language_id

    res = await _sonarr("POST", "/api/v3/series", body=body, timeout=20.0)
    if res.status_code in (200, 201):
        title = res.json().get("title") or series.get("title")
        print(f"[Sonarr] added {title!r} (monitor={payload.monitor}, search_now={payload.search_now})")
        _arr_library_cache["sonarr"]["data"] = None     # show it in Media Requests on the next poll
        _requests_cache["data"] = None
        return {"status": "added", "title": title, "searching": payload.search_now}
    if res.status_code == 400:
        try:
            reasons = "; ".join(str(e.get("errorMessage")) for e in res.json() if e.get("errorMessage"))
        except Exception:
            reasons = ""
        if "already" in reasons.lower():
            raise HTTPException(status_code=409, detail=f"{series.get('title')} is already in Sonarr")
        raise HTTPException(status_code=400, detail=reasons or "Sonarr refused to add that show")
    if res.status_code in (401, 403):
        raise HTTPException(status_code=502, detail="Sonarr rejected the API key - check SONARR_API_KEY")
    raise HTTPException(status_code=502, detail=f"Sonarr returned HTTP {res.status_code}")

# --- Radarr: add a movie (its download queue and health checks are folded into the shared code below) ---
# Optional integration, same shape as Sonarr: with no RADARR_API_KEY the widgets say Radarr isn't configured.
RADARR_URL = os.environ.get("RADARR_URL", "http://192.168.1.10:7878").rstrip("/")
RADARR_API_KEY = os.environ.get("RADARR_API_KEY", "")
RADARR_LOOKUP_LIMIT = 15
RADARR_MONITOR_CHOICES = ("movieOnly", "movieAndCollection", "none")

class RadarrAddRequest(BaseModel):
    tmdb_id: int
    root_folder_path: str
    quality_profile_id: int
    monitor: Literal["movieOnly", "movieAndCollection", "none"] = "movieOnly"
    # "released" avoids grabbing cam/telesync copies of something still in cinemas.
    minimum_availability: Literal["announced", "inCinemas", "released"] = "released"
    search_now: bool = True

async def _radarr(method: str, path: str, params: Any = None, body: Any = None, timeout: float = 8.0) -> httpx.Response:
    return await _arr_call("Radarr", RADARR_URL, RADARR_API_KEY, "RADARR_API_KEY", method, path, params, body, timeout)

async def _radarr_json(method: str, path: str, params: Any = None, body: Any = None, timeout: float = 8.0) -> Any:
    return await _arr_json_call("Radarr", RADARR_URL, RADARR_API_KEY, "RADARR_API_KEY", method, path, params, body, timeout)

# Poster addresses for movies that are not in the library yet, taken from Radarr's own lookup answer.
_radarr_poster_urls: Dict[int, str] = {}

def _remember_radarr_poster(tmdb_id: Any, images: Any) -> None:
    for img in images or []:
        url = str(img.get("remoteUrl") or "")
        if img.get("coverType") == "poster" and url.startswith("https://"):
            if len(_radarr_poster_urls) > 300:
                _radarr_poster_urls.clear()
            _radarr_poster_urls[int(tmdb_id)] = url
            return

@app.get("/api/radarr/poster")
async def radarr_poster(movie_id: int = 0, tmdb: int = 0):
    """Poster for a movie: Radarr's own cover cache for one already in the library (movie_id), or the remote
    image Radarr's lookup pointed at for one that isn't (tmdb). Sent through this app so the browser needs
    no route to Radarr and the API key never leaves the server."""
    if movie_id > 0:
        return await _library_poster("Radarr", _radarr, "movie", movie_id)
    if tmdb not in _radarr_poster_urls:
        raise HTTPException(status_code=404, detail="No poster")
    res = await _fetch_remote_poster(_radarr_poster_urls[tmdb])
    if res is None:
        raise HTTPException(status_code=502, detail="Poster unreachable")
    return _image_response(res)

@app.get("/api/radarr/options")
async def radarr_options():
    """What the Add Movie widget offers: Radarr's root folders and quality profiles."""
    roots, profiles = await asyncio.gather(
        _radarr_json("GET", "/api/v3/rootfolder"),
        _radarr_json("GET", "/api/v3/qualityprofile"),
    )
    return {
        "root_folders": [
            {"path": r.get("path"), "free_gb": round((r.get("freeSpace") or 0) / 1024 ** 3, 1)}
            for r in roots if r.get("path")
        ],
        "quality_profiles": [{"id": p.get("id"), "name": p.get("name")} for p in profiles if p.get("id") is not None],
        "monitor": list(RADARR_MONITOR_CHOICES),
    }

@app.get("/api/radarr/lookup")
async def radarr_lookup(q: str = ""):
    """Search for a movie to add. Radarr also understands tmdb:<id> and imdb:<id> as the term."""
    term = q.strip()[:80]
    if len(term) < 2:
        return {"items": []}
    found = await _radarr_json("GET", "/api/v3/movie/lookup", params={"term": term}, timeout=15.0)
    items = []
    for m in found[:RADARR_LOOKUP_LIMIT]:
        tmdb = m.get("tmdbId")
        if not tmdb:
            continue
        _remember_radarr_poster(tmdb, m.get("images"))
        overview = (m.get("overview") or "").strip()
        items.append({
            "tmdb_id": tmdb,
            "title": m.get("title") or "Untitled",
            "year": m.get("year") or 0,
            "network": m.get("studio") or "",
            "status": m.get("status") or "",
            "runtime": m.get("runtime") or 0,
            "overview": overview[:220] + ("..." if len(overview) > 220 else ""),
            "in_library": bool(m.get("id")),
            "movie_id": m.get("id") or 0,
            "poster": f"/api/radarr/poster?movie_id={m['id']}" if m.get("id") else f"/api/radarr/poster?tmdb={tmdb}",
        })
    return {"items": items}

@app.post("/api/radarr/add")
async def radarr_add(payload: RadarrAddRequest):
    roots, profiles = await asyncio.gather(
        _radarr_json("GET", "/api/v3/rootfolder"),
        _radarr_json("GET", "/api/v3/qualityprofile"),
    )
    if payload.root_folder_path not in {r.get("path") for r in roots}:
        raise HTTPException(status_code=400, detail="That root folder isn't one of Radarr's")
    if payload.quality_profile_id not in {p.get("id") for p in profiles}:
        raise HTTPException(status_code=400, detail="That quality profile isn't one of Radarr's")

    # Radarr wants its own lookup object back with the choices filled in, so look the movie up again
    # by id here rather than trusting a description of it from the browser.
    found = await _radarr_json("GET", "/api/v3/movie/lookup", params={"term": f"tmdb:{payload.tmdb_id}"}, timeout=15.0)
    movie = next((m for m in found if m.get("tmdbId") == payload.tmdb_id), None)
    if not movie:
        raise HTTPException(status_code=404, detail="Radarr couldn't find that movie")
    if movie.get("id"):
        raise HTTPException(status_code=409, detail=f"{movie.get('title')} is already in Radarr")

    body = dict(movie)
    body.pop("id", None)
    body.update(
        qualityProfileId=payload.quality_profile_id,
        rootFolderPath=payload.root_folder_path,
        monitored=payload.monitor != "none",
        minimumAvailability=payload.minimum_availability,
        addOptions={"monitor": payload.monitor, "searchForMovie": payload.search_now},
    )
    res = await _radarr("POST", "/api/v3/movie", body=body, timeout=20.0)
    if res.status_code in (200, 201):
        title = res.json().get("title") or movie.get("title")
        print(f"[Radarr] added {title!r} (monitor={payload.monitor}, search_now={payload.search_now})")
        _arr_library_cache["radarr"]["data"] = None     # show it in Media Requests on the next poll
        _requests_cache["data"] = None
        return {"status": "added", "title": title, "searching": payload.search_now}
    if res.status_code == 400:
        try:
            reasons = "; ".join(str(e.get("errorMessage")) for e in res.json() if e.get("errorMessage"))
        except Exception:
            reasons = ""
        if "already" in reasons.lower():
            raise HTTPException(status_code=409, detail=f"{movie.get('title')} is already in Radarr")
        raise HTTPException(status_code=400, detail=reasons or "Radarr refused to add that movie")
    if res.status_code in (401, 403):
        raise HTTPException(status_code=502, detail="Radarr rejected the API key - check RADARR_API_KEY")
    raise HTTPException(status_code=502, detail=f"Radarr returned HTTP {res.status_code}")

# qBittorrent state -> (label, kind). The kind picks the progress-bar colour in the widget.
_QB_STATE = {
    "downloading": ("Downloading", "active"), "forcedDL": ("Downloading", "active"),
    "metaDL": ("Fetching metadata", "active"), "forcedMetaDL": ("Fetching metadata", "active"),
    "stalledDL": ("Stalled", "stalled"), "queuedDL": ("Queued", "queued"),
    "pausedDL": ("Paused", "paused"), "stoppedDL": ("Paused", "paused"),
    "checkingDL": ("Checking", "checking"), "checkingUP": ("Checking", "checking"),
    "checkingResumeData": ("Checking", "checking"), "allocating": ("Allocating", "checking"),
    "moving": ("Moving", "checking"),
    "uploading": ("Seeding", "done"), "forcedUP": ("Seeding", "done"), "stalledUP": ("Seeding", "done"),
    "queuedUP": ("Seeding", "done"), "pausedUP": ("Complete", "done"), "stoppedUP": ("Complete", "done"),
    "error": ("Error", "error"), "missingFiles": ("Missing files", "error"),
}
# Once the torrent is finished, what Sonarr/Radarr is doing with it is the more useful thing to show.
_ARR_IMPORT_STATE = {
    "importPending": ("Import pending", "checking"), "importing": ("Importing", "checking"),
    "importBlocked": ("Import blocked", "error"), "failedPending": ("Failed", "error"),
    "failed": ("Failed", "error"),
}
_HASH_RE = re.compile(r"[0-9a-fA-F]{40}")

def _fmt_size(num_bytes: Any) -> str:
    n = float(num_bytes or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""

def _fmt_eta(seconds: Any) -> str:
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return ""
    if s < 0 or s >= 8_640_000:      # qBittorrent reports 8640000 for "never"
        return ""
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, sec = divmod(rem, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m {sec:02d}s"
    return f"{sec}s"

def _arr_timeleft_seconds(text: Any) -> Optional[int]:
    m = re.fullmatch(r"(?:(\d+)\.)?(\d+):(\d{2}):(\d{2})(?:\.\d+)?", str(text or ""))
    if not m:
        return None
    days, h, mi, s = (int(x or 0) for x in m.groups())
    return days * 86400 + h * 3600 + mi * 60 + s

def _episode_label(episodes: List[Any]) -> str:
    """S02E05, S02E01-E08 for a season pack, or a count when it spans several seasons."""
    found = sorted({(e.get("seasonNumber"), e.get("episodeNumber")) for e in episodes
                    if e.get("seasonNumber") is not None and e.get("episodeNumber") is not None})
    if not found:
        return ""
    seasons = {s for s, _ in found}
    if len(seasons) > 1:
        return f"{len(found)} episodes"
    season, numbers = found[0][0], [n for _, n in found]
    if len(numbers) == 1:
        return f"S{season:02d}E{numbers[0]:02d}"
    if numbers[-1] - numbers[0] + 1 == len(numbers):
        return f"S{season:02d}E{numbers[0]:02d}-E{numbers[-1]:02d}"
    return f"S{season:02d} · {len(numbers)} episodes"

async def _qb_get_json(path: str, params: Any = None) -> Any:
    """GET from qBittorrent's WebUI API with the shared session cookie, logging in again if it expired.
    None when qBittorrent can't be reached, so callers can carry on without it."""
    global qb_session_cookie
    headers = {"Referer": QBITTORRENT_URL}
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            for _ in range(2):
                cookies = {"SID": qb_session_cookie} if qb_session_cookie else {}
                res = await client.get(f"{QBITTORRENT_URL}{path}", params=params, cookies=cookies, headers=headers)
                if res.status_code == 403:
                    qb_session_cookie = await qbittorrent_login(client)
                    if not qb_session_cookie:
                        return None
                    continue
                return res.json() if res.status_code == 200 else None
    except Exception:
        return None
    return None

def _movie_label(movie: Dict[str, Any]) -> str:
    return str(movie.get("year") or "") if movie.get("year") else ""

async def _queue_records(app_name: str) -> List[Dict[str, Any]]:
    """The raw queue records of one app (Sonarr with its show and episode attached, Radarr with its movie)."""
    if app_name == "sonarr":
        data = await _sonarr_json("GET", "/api/v3/queue", params={
            "page": 1, "pageSize": ARR_QUEUE_PAGE_SIZE, "includeSeries": "true", "includeEpisode": "true",
        }, timeout=10.0)
    else:
        data = await _radarr_json("GET", "/api/v3/queue", params={
            "page": 1, "pageSize": ARR_QUEUE_PAGE_SIZE, "includeMovie": "true",
        }, timeout=10.0)
    records = data.get("records") if isinstance(data, dict) else data
    return records or []

async def _build_queue() -> Dict[str, Any]:
    apps = [name for name, key in (("sonarr", SONARR_API_KEY), ("radarr", RADARR_API_KEY)) if key]
    if not apps:
        raise HTTPException(status_code=503, detail="Neither Sonarr nor Radarr is configured - set SONARR_API_KEY and/or RADARR_API_KEY in .env")
    results = await asyncio.gather(*(_queue_records(a) for a in apps), return_exceptions=True)
    records_by_app: Dict[str, List[Dict[str, Any]]] = {}
    errors: List[str] = []
    for name, result in zip(apps, results):
        if isinstance(result, HTTPException):
            errors.append(str(result.detail))        # one app being down shouldn't hide the other's queue
        elif isinstance(result, BaseException):
            raise result
        else:
            records_by_app[name] = result
    if not records_by_app:
        raise HTTPException(status_code=502, detail="; ".join(errors))

    # A season pack is one download with a queue record per episode; fold those into one row.
    groups: Dict[Any, Dict[str, Any]] = {}
    for name, records in records_by_app.items():
        for rec in records:
            dl_id = str(rec.get("downloadId") or f"queue-{name}-{rec.get('id')}")
            g = groups.get((name, dl_id))
            if not g:
                g = groups[(name, dl_id)] = {
                    "app": name, "dl_id": dl_id, "rec": rec, "episodes": [], "messages": [],
                    "media": (rec.get("series") if name == "sonarr" else rec.get("movie")) or {},
                }
            if rec.get("episode"):
                g["episodes"].append(rec["episode"])
            for sm in rec.get("statusMessages") or []:
                text = (sm.get("messages") or [sm.get("title")])[0]
                if text and text not in g["messages"]:
                    g["messages"].append(text)
            if rec.get("errorMessage") and rec["errorMessage"] not in g["messages"]:
                g["messages"].append(rec["errorMessage"])

    # One qBittorrent lookup covers every download from both apps.
    hashes = sorted({g["dl_id"].lower() for g in groups.values() if _HASH_RE.fullmatch(g["dl_id"])})
    qb_ok, torrents = False, {}
    if hashes:
        found = await _qb_get_json("/api/v2/torrents/info", {"hashes": "|".join(hashes)})
        if found is not None:
            qb_ok = True
            torrents = {str(t.get("hash", "")).lower(): t for t in found}

    items, total_speed, active, warnings = [], 0, 0, 0
    for (name, dl_id), g in groups.items():
        rec, media = g["rec"], g["media"]
        t = torrents.get(dl_id.lower())
        size = rec.get("size") or 0
        left = rec.get("sizeleft") or 0
        progress = (size - left) / size * 100 if size else 0.0
        dl_speed = up_speed = seeds = peers = 0
        eta = _fmt_eta(_arr_timeleft_seconds(rec.get("timeleft")))
        label, kind = "Waiting", "queued"
        if t:
            progress = float(t.get("progress") or 0) * 100
            dl_speed, up_speed = t.get("dlspeed") or 0, t.get("upspeed") or 0
            seeds, peers = t.get("num_seeds") or 0, t.get("num_leechs") or 0
            eta = _fmt_eta(t.get("eta"))
            label, kind = _QB_STATE.get(t.get("state"), (str(t.get("state") or "Unknown"), "stalled"))
        elif rec.get("trackedDownloadState") == "downloading":
            label, kind = "Downloading", "active"
        import_state = _ARR_IMPORT_STATE.get(rec.get("trackedDownloadState"))
        if import_state and (not t or kind in ("done", "checking")):
            label, kind = import_state
        warn = rec.get("trackedDownloadStatus") in ("warning", "error") or bool(g["messages"]) or kind == "error"
        total_speed += dl_speed
        active += kind == "active"
        warnings += warn
        if name == "sonarr":
            media_id = rec.get("seriesId") or media.get("id") or 0
            title = media.get("title") or rec.get("title") or "Unknown show"
            detail = _episode_label(g["episodes"])
            poster = f"/api/sonarr/poster?series_id={media_id}" if media_id else ""
        else:
            media_id = rec.get("movieId") or media.get("id") or 0
            title = media.get("title") or rec.get("title") or "Unknown movie"
            detail = _movie_label(media)
            poster = f"/api/radarr/poster?movie_id={media_id}" if media_id else ""
        items.append({
            "key": f"{name}:{dl_id}", "app": name, "media_id": media_id, "title": title, "detail": detail, "poster": poster,
            "release": rec.get("title") or "",
            "state": label, "kind": kind, "warning": warn, "message": g["messages"][0] if g["messages"] else "",
            "progress": round(min(max(progress, 0.0), 100.0), 1),
            "dl_speed": format_speed(dl_speed) if dl_speed else "", "up_speed": format_speed(up_speed) if up_speed else "",
            "eta": eta, "seeds": seeds, "peers": peers, "size": _fmt_size(size),
            "indexer": rec.get("indexer") or "", "protocol": rec.get("protocol") or "",
            "in_qb": bool(t),
        })
    return {
        "items": items,
        "errors": errors,
        "qb_ok": qb_ok or not hashes,
        "vpn": {"status": wireguard_cache.get("status", "inactive"), "endpoint": wireguard_cache.get("endpoint", "--")},
        "summary": {"total": len(items), "active": active, "warnings": warnings, "dl_speed": format_speed(total_speed)},
    }

_queue_cache: Dict[str, Any] = {"at": 0.0, "data": None}
_queue_lock = asyncio.Lock()

@app.get("/api/queue")
async def download_queue():
    """Sonarr's and Radarr's download queues with each torrent's live progress, speed and state from
    qBittorrent. Both apps link a queue entry to its torrent through the torrent hash (its downloadId).
    The snapshot is shared for a few seconds, so several open tabs cost the apps and qBittorrent one request
    each, and nothing is polled while no browser is looking."""
    async with _queue_lock:
        if _queue_cache["data"] is None or time.monotonic() - _queue_cache["at"] >= ARR_QUEUE_TTL:
            _queue_cache["data"] = await _build_queue()
            _queue_cache["at"] = time.monotonic()
        return _queue_cache["data"]

# --- Sonarr calendar ---
SONARR_CALENDAR_TTL = 300.0     # airing times don't change by the minute
SONARR_CALENDAR_LIMIT = 150
_sonarr_calendar_cache: Dict[str, Any] = {"at": 0.0, "days": 0, "data": None}
_sonarr_calendar_lock = asyncio.Lock()

async def _build_sonarr_calendar(days: int) -> Dict[str, Any]:
    now = datetime.datetime.now(datetime.timezone.utc)
    # One day back so something that aired last night and hasn't been downloaded yet still shows.
    start = (now - datetime.timedelta(days=1)).date().isoformat()
    end = (now + datetime.timedelta(days=days + 1)).date().isoformat()
    found = await _sonarr_json("GET", "/api/v3/calendar", params={
        "start": start, "end": end, "unmonitored": "false", "includeSeries": "true",
    }, timeout=12.0)
    items = []
    for ep in sorted(found, key=lambda e: e.get("airDateUtc") or "")[:SONARR_CALENDAR_LIMIT]:
        air = ep.get("airDateUtc")
        if not air:
            continue
        try:
            aired = datetime.datetime.fromisoformat(air.replace("Z", "+00:00")) <= now
        except ValueError:
            continue
        series = ep.get("series") or {}
        season, number = ep.get("seasonNumber"), ep.get("episodeNumber")
        items.append({
            "episode_id": ep.get("id"),
            "series": series.get("title") or "Unknown show",
            "series_id": ep.get("seriesId") or series.get("id") or 0,
            "label": f"S{season:02d}E{number:02d}" if season is not None and number is not None else "",
            "title": ep.get("title") or "",
            "air_utc": air,
            "aired": aired,
            "has_file": bool(ep.get("hasFile")),
        })
    return {"items": items, "days": days}

@app.get("/api/sonarr/calendar")
async def sonarr_calendar(days: int = 7):
    """Monitored episodes airing from yesterday through the next `days` days, and whether each one is
    already downloaded. Times are UTC; the browser shows them in its own time zone."""
    days = min(max(days, 1), 14)
    async with _sonarr_calendar_lock:
        c = _sonarr_calendar_cache
        if c["data"] is None or c["days"] != days or time.monotonic() - c["at"] >= SONARR_CALENDAR_TTL:
            c.update(data=await _build_sonarr_calendar(days), days=days, at=time.monotonic())
        return c["data"]

# --- Seerr: the request list, with approve / decline ---
# Optional integration. Seerr's API key (Settings -> General) is an admin key, so it can approve and decline;
# it stays on the server like the others.
SEERR_URL = os.environ.get("SEERR_URL", "http://192.168.1.10:5055").rstrip("/")
SEERR_API_KEY = os.environ.get("SEERR_API_KEY", "")
SEERR_PENDING_LIMIT = 20
SEERR_RECENT_LIMIT = 8
SEERR_REQUESTS_TTL = 10.0
SEERR_IMAGE_BASE = "https://image.tmdb.org/t/p/w185"

class SeerrActionRequest(BaseModel):
    action: Literal["approve", "decline"]

async def _seerr(method: str, path: str, params: Any = None, body: Any = None, timeout: float = 8.0) -> httpx.Response:
    return await _arr_call("Seerr", SEERR_URL, SEERR_API_KEY, "SEERR_API_KEY", method, path, params, body, timeout)

async def _seerr_json(method: str, path: str, params: Any = None, body: Any = None, timeout: float = 8.0) -> Any:
    return await _arr_json_call("Seerr", SEERR_URL, SEERR_API_KEY, "SEERR_API_KEY", method, path, params, body, timeout)

# A Seerr request only carries the TMDB id, so titles and poster paths are looked up once and remembered.
# The browser can ask for a poster only by (type, tmdb id), and only ones Seerr itself has told us about.
_seerr_titles: Dict[Any, Dict[str, Any]] = {}
_SEERR_POSTER_PATH_RE = re.compile(r"/[A-Za-z0-9_.\-]{1,80}")

async def _seerr_title(media_type: str, tmdb_id: int) -> Dict[str, Any]:
    key = (media_type, tmdb_id)
    if key in _seerr_titles:
        return _seerr_titles[key]
    kind = "movie" if media_type == "movie" else "tv"
    try:
        d = await _seerr_json("GET", f"/api/v1/{kind}/{tmdb_id}", timeout=8.0)
    except HTTPException:
        return {"title": f"{'Movie' if kind == 'movie' else 'Show'} #{tmdb_id}", "year": "", "poster_path": ""}   # not cached: try again next time
    date = str(d.get("releaseDate") or d.get("firstAirDate") or "")
    info = {
        "title": d.get("title") or d.get("name") or f"#{tmdb_id}",
        "year": date[:4],
        "poster_path": d.get("posterPath") or "",
    }
    if len(_seerr_titles) > 500:
        _seerr_titles.clear()
    _seerr_titles[key] = info
    return info

# Seerr's request status, then its media status (what has actually happened to the title since).
_SEERR_REQUEST_STATUS = {1: ("Pending", "pending"), 2: ("Approved", "approved"), 3: ("Declined", "declined"),
                         4: ("Failed", "declined"), 5: ("Completed", "available")}
_SEERR_MEDIA_STATUS = {3: ("Processing", "approved"), 4: ("Partially available", "available"), 5: ("Available", "available")}

def _seerr_seasons_label(seasons: Any) -> str:
    nums = sorted({s.get("seasonNumber") for s in seasons or [] if isinstance(s.get("seasonNumber"), int) and s["seasonNumber"] > 0})
    if not nums:
        return ""
    if len(nums) == 1:
        return f"Season {nums[0]}"
    if nums[-1] - nums[0] + 1 == len(nums):
        return f"Seasons {nums[0]}-{nums[-1]}"
    return "Seasons " + ", ".join(str(n) for n in nums)

async def _seerr_row(req: Dict[str, Any]) -> Dict[str, Any]:
    media = req.get("media") or {}
    media_type = req.get("type") or media.get("mediaType") or "movie"
    tmdb_id = media.get("tmdbId") or 0
    info = await _seerr_title(media_type, tmdb_id) if tmdb_id else {"title": "Unknown title", "year": "", "poster_path": ""}
    label, kind = _SEERR_REQUEST_STATUS.get(req.get("status"), ("Unknown", "approved"))
    if req.get("status") == 2:
        label, kind = _SEERR_MEDIA_STATUS.get(media.get("status"), (label, kind))
    who = req.get("requestedBy") or {}
    return {
        "id": req.get("id"),
        "tmdb": tmdb_id, "tvdb": media.get("tvdbId") or 0,
        "type": "movie" if media_type == "movie" else "tv",
        "title": info["title"], "year": info["year"],
        "seasons": _seerr_seasons_label(req.get("seasons")) if media_type != "movie" else "",
        "is4k": bool(req.get("is4k")),
        "requested_by": who.get("displayName") or who.get("username") or who.get("email") or "Someone",
        "created": req.get("createdAt") or "",
        "state": label, "kind": kind,
        "poster": f"/api/seerr/poster?type={'movie' if media_type == 'movie' else 'tv'}&tmdb={tmdb_id}" if info["poster_path"] else "",
    }

_seerr_cache: Dict[str, Any] = {"at": 0.0, "data": None}
_seerr_lock = asyncio.Lock()

async def _build_seerr_requests() -> Dict[str, Any]:
    pending, recent, counts = await asyncio.gather(
        _seerr_json("GET", "/api/v1/request", params={
            "take": SEERR_PENDING_LIMIT, "skip": 0, "filter": "pending", "sort": "added", "sortDirection": "desc"}),
        _seerr_json("GET", "/api/v1/request", params={
            "take": SEERR_RECENT_LIMIT + SEERR_PENDING_LIMIT, "skip": 0, "filter": "all", "sort": "modified", "sortDirection": "desc"}),
        _seerr_json("GET", "/api/v1/request/count"),
    )
    pending_reqs = (pending.get("results") or [])[:SEERR_PENDING_LIMIT]
    # The "all" list is only for what has already been dealt with; pending ones are shown above.
    recent_reqs = [r for r in (recent.get("results") or []) if r.get("status") != 1][:SEERR_RECENT_LIMIT]
    pending_rows, recent_rows = await asyncio.gather(
        asyncio.gather(*(_seerr_row(r) for r in pending_reqs)),
        asyncio.gather(*(_seerr_row(r) for r in recent_reqs)),
    )
    return {
        "pending": list(pending_rows), "recent": list(recent_rows),
        "counts": {k: int(counts.get(k) or 0) for k in ("total", "pending", "approved", "processing", "available", "declined")},
    }

@app.get("/api/seerr/requests")
async def seerr_requests():
    """Seerr's pending requests (with approve/decline) and the most recently handled ones. One snapshot is
    shared for a few seconds however many tabs are open, and nothing is polled while no browser is looking."""
    async with _seerr_lock:
        if _seerr_cache["data"] is None or time.monotonic() - _seerr_cache["at"] >= SEERR_REQUESTS_TTL:
            _seerr_cache.update(data=await _build_seerr_requests(), at=time.monotonic())
        return _seerr_cache["data"]

@app.post("/api/seerr/request/{request_id}")
async def seerr_request_action(request_id: int, payload: SeerrActionRequest):
    """Approve or decline one request. Approving makes Seerr send it on to Radarr/Sonarr."""
    res = await _seerr("POST", f"/api/v1/request/{request_id}/{payload.action}", timeout=15.0)
    if res.status_code in (200, 201, 204):
        async with _seerr_lock:
            _seerr_cache["data"] = None       # show the change on the next poll rather than after the cache expires
        _requests_cache["data"] = None
        print(f"[Seerr] {payload.action}d request {request_id}")
        return {"status": payload.action + "d", "id": request_id}
    if res.status_code == 404:
        raise HTTPException(status_code=404, detail="That request no longer exists")
    if res.status_code in (401, 403):
        raise HTTPException(status_code=502, detail="Seerr rejected the API key or it can't manage requests - check SEERR_API_KEY")
    raise HTTPException(status_code=502, detail=f"Seerr returned HTTP {res.status_code}")

@app.get("/api/seerr/poster")
async def seerr_poster(type: Literal["movie", "tv"] = "movie", tmdb: int = 0):
    """Poster for a request. Only the image Seerr itself named for that title is fetched (from TMDB's image host)."""
    info = _seerr_titles.get((type, tmdb))
    if info is None and tmdb > 0 and SEERR_API_KEY:
        # Not remembered (e.g. the dashboard restarted while the page stayed open): ask Seerr again.
        info = await _seerr_title("movie" if type == "movie" else "tv", tmdb)
    path = (info or {}).get("poster_path", "")
    if not _SEERR_POSTER_PATH_RE.fullmatch(path or ""):
        raise HTTPException(status_code=404, detail="No poster")
    res = await _fetch_remote_poster(f"{SEERR_IMAGE_BASE}{path}")
    if res is None:
        raise HTTPException(status_code=502, detail="Poster unreachable")
    return _image_response(res)

# --- Combined requests: Seerr requests plus titles added straight into Radarr / Sonarr ---
# Something added in Radarr or Sonarr directly (their own UI, or the Add Media widget) never shows up in Seerr,
# so the Media Requests widget merges all three. A title Seerr sent on to Radarr/Sonarr is one row: who asked
# comes from Seerr, the live state (downloading / wanted / available) from Radarr or Sonarr.
REQUESTS_RECENT_LIMIT = 25      # rows in the "recent" list, all sources together
REQUESTS_TTL = 10.0
ARR_LIBRARY_TTL = 60.0          # the full movie/series lists can be large; refetch at most once a minute
_arr_library_cache: Dict[str, Dict[str, Any]] = {"radarr": {"at": 0.0, "data": None}, "sonarr": {"at": 0.0, "data": None}}

async def _arr_library(app_name: str) -> List[Dict[str, Any]]:
    c = _arr_library_cache[app_name]
    if c["data"] is None or time.monotonic() - c["at"] >= ARR_LIBRARY_TTL:
        if app_name == "radarr":
            data = await _radarr_json("GET", "/api/v3/movie", timeout=20.0)
        else:
            data = await _sonarr_json("GET", "/api/v3/series", timeout=20.0)
        c.update(data=data if isinstance(data, list) else [], at=time.monotonic())
    return c["data"]

def _downloading_ids() -> Dict[str, set]:
    """Movie/series ids in the download queue, from the Download Queue widget's snapshot if it is recent."""
    out: Dict[str, set] = {"radarr": set(), "sonarr": set()}
    data = _queue_cache.get("data")
    if data and time.monotonic() - _queue_cache["at"] < 120:
        for it in data.get("items") or []:
            if it.get("media_id") and it.get("kind") not in ("done",):
                out.setdefault(it.get("app"), set()).add(it["media_id"])
    return out

def _radarr_row(m: Dict[str, Any], downloading: set) -> Dict[str, Any]:
    if m.get("hasFile"):
        state, kind = "Available", "available"
    elif m.get("id") in downloading:
        state, kind = "Downloading", "approved"
    elif not m.get("monitored"):
        state, kind = "Unmonitored", "declined"
    elif not m.get("isAvailable"):
        state, kind = "Not released", "pending"
    else:
        state, kind = "Wanted", "pending"
    return {
        "key": f"radarr:{m.get('id')}", "type": "movie", "tmdb": m.get("tmdbId") or 0, "tvdb": 0,
        "title": m.get("title") or "Unknown movie", "year": str(m.get("year") or ""), "seasons": "",
        "is4k": False, "requested_by": "", "created": m.get("added") or "",
        "state": state, "kind": kind, "sources": ["radarr"],
        "poster": f"/api/radarr/poster?movie_id={m['id']}" if m.get("id") else "",
    }

def _sonarr_row(s: Dict[str, Any], downloading: set) -> Dict[str, Any]:
    st = s.get("statistics") or {}
    have, want = st.get("episodeFileCount") or 0, st.get("episodeCount") or 0
    if s.get("id") in downloading:
        state, kind = "Downloading", "approved"
    elif want and have >= want:
        state, kind = "Available", "available"
    elif have:
        state, kind = f"{have}/{want} episodes", "available"
    elif not s.get("monitored"):
        state, kind = "Unmonitored", "declined"
    elif not want:
        state, kind = "Not aired", "pending"
    else:
        state, kind = "Wanted", "pending"
    return {
        "key": f"sonarr:{s.get('id')}", "type": "tv", "tmdb": s.get("tmdbId") or 0, "tvdb": s.get("tvdbId") or 0,
        "title": s.get("title") or "Unknown show", "year": str(s.get("year") or ""), "seasons": "",
        "is4k": False, "requested_by": "", "created": s.get("added") or "",
        "state": state, "kind": kind, "sources": ["sonarr"],
        "poster": f"/api/sonarr/poster?series_id={s['id']}" if s.get("id") else "",
    }

def _match_keys(row: Dict[str, Any]) -> List[Any]:
    keys = []
    if row.get("tmdb"):
        keys.append((row["type"], "tmdb", int(row["tmdb"])))
    if row.get("tvdb"):
        keys.append((row["type"], "tvdb", int(row["tvdb"])))
    return keys

async def _build_combined_requests() -> Dict[str, Any]:
    sources = [n for n, k in (("seerr", SEERR_API_KEY), ("radarr", RADARR_API_KEY), ("sonarr", SONARR_API_KEY)) if k]
    if not sources:
        raise HTTPException(status_code=503, detail="None of Seerr, Radarr or Sonarr is configured - set their API keys in .env")
    async def fetch(name: str) -> Any:
        if name == "seerr":
            async with _seerr_lock:
                if _seerr_cache["data"] is None or time.monotonic() - _seerr_cache["at"] >= SEERR_REQUESTS_TTL:
                    _seerr_cache.update(data=await _build_seerr_requests(), at=time.monotonic())
                return _seerr_cache["data"]
        return await _arr_library(name)
    results = await asyncio.gather(*(fetch(n) for n in sources), return_exceptions=True)
    got: Dict[str, Any] = {}
    errors: List[str] = []
    for name, r in zip(sources, results):
        if isinstance(r, HTTPException):
            errors.append(str(r.detail))         # one app being down shouldn't hide the others
        elif isinstance(r, BaseException):
            raise r
        else:
            got[name] = r
    if not got:
        raise HTTPException(status_code=502, detail="; ".join(errors))

    seerr = got.get("seerr") or {}
    pending = [dict(r, key=f"seerr:{r['id']}", sources=["seerr"]) for r in seerr.get("pending") or []]
    seerr_recent = [dict(r, key=f"seerr:{r['id']}", sources=["seerr"]) for r in seerr.get("recent") or []]

    downloading = _downloading_ids()
    arr_rows: List[Dict[str, Any]] = []
    for name, make in (("radarr", _radarr_row), ("sonarr", _sonarr_row)):
        lib = got.get(name) or []
        newest = sorted(lib, key=lambda x: x.get("added") or "", reverse=True)[:REQUESTS_RECENT_LIMIT]
        arr_rows += [make(x, downloading.get(name, set())) for x in newest]

    # Fold each Radarr/Sonarr title into the Seerr request for it, if there is one.
    by_key: Dict[Any, Dict[str, Any]] = {}
    for r in pending + seerr_recent:
        for k in _match_keys(r):
            by_key.setdefault(k, r)
    recent: List[Dict[str, Any]] = list(seerr_recent)
    for a in arr_rows:
        match = next((by_key[k] for k in _match_keys(a) if k in by_key), None)
        if match is None:
            recent.append(a)
            continue
        if a["sources"][0] not in match["sources"]:
            match["sources"].append(a["sources"][0])
        if any(match is p for p in pending):
            continue                              # still waiting on approval in Seerr; keep the buttons
        if match.get("kind") != "declined":       # Radarr/Sonarr know the live state better than Seerr does
            match["state"], match["kind"] = a["state"], a["kind"]
        if not match.get("poster"):
            match["poster"] = a["poster"]
    recent.sort(key=lambda r: r.get("created") or "", reverse=True)
    recent = recent[:REQUESTS_RECENT_LIMIT]

    counts = {"pending": len(pending)}
    if seerr.get("counts"):
        counts["pending"] = seerr["counts"].get("pending", len(pending))
    for kind_name, label in (("downloading", "Downloading"), ("wanted", "Wanted")):
        counts[kind_name] = sum(1 for r in recent if r.get("state") == label)
    counts["available"] = sum(1 for r in recent if r.get("kind") == "available")
    return {"pending": pending, "recent": recent, "counts": counts, "errors": errors, "sources": list(got)}

_requests_cache: Dict[str, Any] = {"at": 0.0, "data": None}
_requests_lock = asyncio.Lock()

@app.get("/api/requests")
async def combined_requests():
    """Seerr's pending requests (approve/decline) plus one recent list that merges Seerr's handled requests
    with the titles most recently added in Radarr and Sonarr, newest first. Each row lists its sources."""
    async with _requests_lock:
        if _requests_cache["data"] is None or time.monotonic() - _requests_cache["at"] >= REQUESTS_TTL:
            _requests_cache.update(data=await _build_combined_requests(), at=time.monotonic())
        return _requests_cache["data"]

# --- Health banner: Sonarr, Radarr, Prowlarr and Seerr checks, and the tunnel/torrent combination ---
PROWLARR_URL = os.environ.get("PROWLARR_URL", "http://192.168.1.10:9696").rstrip("/")
PROWLARR_API_KEY = os.environ.get("PROWLARR_API_KEY", "")
ARR_HEALTH_TTL = 30.0
_arr_health_cache: Dict[str, Any] = {"at": 0.0, "data": None}
_arr_health_lock = asyncio.Lock()

async def _arr_health(name: str, base_url: str, key: str, path: str) -> Dict[str, Any]:
    """One app's own health checks (the same list as its System -> Status page). Never raises: a problem
    reaching the app is itself something the banner reports."""
    if not key:
        return {"state": "unconfigured", "items": []}
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            res = await client.get(f"{base_url}{path}", headers={"X-Api-Key": key, "Accept": "application/json"})
        if res.status_code in (401, 403):
            return {"state": "bad_key", "items": []}
        if res.status_code != 200:
            return {"state": "unreachable", "items": []}
        data = res.json()
    except (httpx.HTTPError, ValueError):
        return {"state": "unreachable", "items": []}
    items = []
    for h in data if isinstance(data, list) else []:
        if h.get("type") not in ("warning", "error") or not h.get("message"):
            continue      # "notice" is mostly "an update is available" - not banner material
        wiki = str(h.get("wikiUrl") or "")
        items.append({
            "source": name, "level": h["type"], "message": str(h["message"]),
            "url": wiki if wiki.startswith("https://") else "",
        })
    return {"state": "ok", "items": items}

async def _build_arr_health() -> Dict[str, Any]:
    # Seerr has no health list of its own; asking it for the request counts shows that it is up and the key works.
    checks = (
        ("Sonarr", SONARR_URL, SONARR_API_KEY, "/api/v3/health"),
        ("Radarr", RADARR_URL, RADARR_API_KEY, "/api/v3/health"),
        ("Prowlarr", PROWLARR_URL, PROWLARR_API_KEY, "/api/v1/health"),
        ("Seerr", SEERR_URL, SEERR_API_KEY, "/api/v1/request/count"),
    )
    results = await asyncio.gather(*(_arr_health(*c) for c in checks))
    items: List[Dict[str, Any]] = []
    for (name, *_), result in zip(checks, results):
        if result["state"] == "unreachable":
            items.append({"source": name, "level": "error", "message": f"{name} can't be reached - is it running?", "url": ""})
        elif result["state"] == "bad_key":
            items.append({"source": name, "level": "error", "message": f"{name} rejected the API key", "url": ""})
        items.extend(result["items"])
    return {"items": items, "sources": {c[0].lower(): r["state"] for c, r in zip(checks, results)}}

@app.get("/api/arr/health")
async def arr_health():
    async with _arr_health_lock:
        if _arr_health_cache["data"] is None or time.monotonic() - _arr_health_cache["at"] >= ARR_HEALTH_TTL:
            _arr_health_cache.update(data=await _build_arr_health(), at=time.monotonic())
        cached = _arr_health_cache["data"]
    items = list(cached["items"])
    # Worked out fresh from the telemetry caches on every call (no extra requests): torrents running
    # while the tunnel is down is the one combination worth shouting about.
    active = qbittorrent_cache.get("active_torrents", 0)
    if qbittorrent_cache.get("status") == "active" and active and wireguard_cache.get("status") != "active":
        items.append({
            "source": "VPN", "level": "warning", "url": "",
            "message": f"The Windscribe tunnel is down while qBittorrent has {active} active torrent{'s' if active != 1 else ''}",
        })
    items.sort(key=lambda i: 0 if i["level"] == "error" else 1)
    return {"items": items, "sources": cached["sources"]}

# --- Widget links: where each widget's "open" button takes the browser ---
# The *_URL settings above are what the dashboard itself talks to (often a LAN address).
# The browser may be anywhere on the tailnet, so links swap a local host (LAN, loopback,
# localhost) for TAILSCALE_IP and keep the scheme and port. Public hostnames are left alone.
# <SERVICE>_LINK (e.g. SEERR_LINK=https://requests.example.com) overrides one service outright.
TAILSCALE_IP = os.environ.get("TAILSCALE_IP", "").strip()
_LINK_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")

def _link_host() -> str:
    """TAILSCALE_IP as a URL host (IPv6 gets brackets), or '' if unset or not a valid IP/hostname."""
    if not TAILSCALE_IP:
        return ""
    try:
        ip = ipaddress.ip_address(TAILSCALE_IP.strip("[]"))
        return f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        return TAILSCALE_IP if _LINK_HOST_RE.match(TAILSCALE_IP) else ""

if TAILSCALE_IP and not _link_host():
    print(f"[Config Warning] TAILSCALE_IP={TAILSCALE_IP!r} isn't an IP address or hostname; widget links will use the service URLs as-is.")

def _is_local_host(host: str) -> bool:
    if host.lower() in ("localhost", "") or host.lower().endswith((".local", ".lan", ".home.arpa")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local

def _service_link(name: str, base_url: str, path: str = "/") -> str:
    override = os.environ.get(f"{name.upper()}_LINK", "").strip()
    if override:
        return override if override.lower().startswith(("http://", "https://")) else ""
    if not base_url:
        return ""
    parsed = httpx.URL(base_url)
    host = _link_host()
    if host and _is_local_host(parsed.host):
        netloc = f"{host}:{parsed.port}" if parsed.port else host
    else:
        netloc = parsed.netloc.decode("ascii")
    return f"{parsed.scheme}://{netloc}{path}"

@app.get("/api/links")
async def service_links():
    """Browser-facing links for each service's own web UI, used by the widget headers."""
    pihole_base = PIHOLE_URL.rstrip("/")
    if pihole_base.endswith("/api"):
        pihole_base = pihole_base[:-4]
    links = {
        "jellyfin": _service_link("jellyfin", JELLYFIN_URL),
        "pihole": _service_link("pihole", pihole_base, "/admin/"),
        "qbittorrent": _service_link("qbittorrent", QBITTORRENT_URL),
        "sonarr": _service_link("sonarr", SONARR_URL),
        "radarr": _service_link("radarr", RADARR_URL),
        "seerr": _service_link("seerr", SEERR_URL, "/login"),
        "prowlarr": _service_link("prowlarr", PROWLARR_URL),
    }
    return {k: v for k, v in links.items() if v}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)