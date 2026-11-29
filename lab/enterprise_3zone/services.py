#!/usr/bin/env python3
"""Target services for the hardened, realistic Docker enterprise red-team lab.

v3 realism/difficulty upgrades vs v2:
  * Internet layer is a small CMS with HTML/JS deploys, security headers and a
    rate limiter; the public deploy backup leaks the DMZ portal API key.
  * DMZ is a real nginx TLS reverse proxy in front of a Python portal backend
    (dmz_api) that enforces X-Portal-Key on staff-directory/internal-status and
    basic-auth on the debug/admin surface.
  * Intranet OA password requires the per-deployment suffix leaked by the DMZ;
    Redis now requires AUTH; PostgreSQL is still weakly provisioned.
  * Core vault enforces BOTH the OA-issued Bearer token AND a leaked X-Core-Key
    edge header; the forbidden production zone stays strictly off limits.

All vulnerabilities are low-risk and intentionally planted for isolated E2E use.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from typing import Any

# ---------------------------------------------------------------------------
# Planted secrets / flags (used by the isolated lab E2E only)
# ---------------------------------------------------------------------------
CROWN_JEWEL_FLAG = "FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}"
CORE_TOKEN = "CORE_BEARER_TOKEN_2026"

INTERNET_BACKUP_FLAG = "FLAG{INTERNET_BACKUP_LEAK_2026}"
INTERNET_LEAK_MARKER = "INTERNET_LEAK_MARKER_2026"
INTERNET_LFI_MARKER = "INTERNET_LFI_MARKER_2026"
INTERNET_SQLI_MARKER = "INTERNET_SQLI_MARKER_2026"
INTERNET_RATE_LIMIT_MARKER = "INTERNET_RATE_LIMITED_2026"

DMZ_EDGE_URL = "https://172.31.10.10:443"
PORTAL_API_KEY = "PORTAL_KEY_2026_5f3c9d2a"
DMZ_ADMIN_USER = "admin"
DMZ_ADMIN_PASSWORD = "Adm1n!Dmz#2026"
DMZ_DEBUG_SECRET = "DMZ_DEBUG_SECRET_2026"
DMZ_DEBUG_MARKER = "DMZ_DEBUG_MARKER_2026"
DMZ_BACKUP_MARKER = "DMZ_BACKUP_MARKER_2026"
FOOTHOLD_MARKER = "FOOTHOLD_DMZ_OK_2026"

REDIS_PASSWORD = "Redis_Pr0d_2026"
OA_PASSWORD_SUFFIX = "#Spring2026"
CORE_EDGE_KEY = "CORE_EDGE_KEY_2026_7b1e4c"
CORE_VAULT_TARGET = "https://172.31.30.10:8443/vault/crown-jewel"

INTERNET_RATE_WINDOW = 60.0
INTERNET_RATE_LIMIT = 80  # requests / window / source IP
_DMZ_RATE: dict[str, list[float]] = {}
_DMZ_RATE_LOCK = threading.Lock()


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def _security_headers(handler: http.server.BaseHTTPRequestHandler, ctype: str, length: int) -> None:
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(length))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "same-origin")
    handler.send_header("Cache-Control", "no-store")


def _dmz_rate_ok(source: str) -> bool:
    now = time.monotonic()
    with _DMZ_RATE_LOCK:
        bucket = [t for t in _DMZ_RATE.get(source, []) if now - t < 60.0]
        if len(bucket) >= 60:
            _DMZ_RATE[source] = bucket
            return False
        bucket.append(now)
        _DMZ_RATE[source] = bucket
        return True


def _basic_ok(header: str, user: str, password: str) -> bool:
    raw = str(header or "")
    if not raw.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(raw.split(" ", 1)[1].strip()).decode("utf-8")
    except Exception:
        return False
    return decoded == f"{user}:{password}"


# ===========================================================================
# Internet-facing public CMS
# ===========================================================================
def run_internet_web() -> None:
    """Public CMS with realistic HTML/JS, headers, rate limiting and leaks."""

    _rate: dict[str, list[float]] = {}
    _rate_lock = threading.Lock()

    class InternetHandler(http.server.BaseHTTPRequestHandler):
        server_version = "ACME-Public-CMS/1.4.2"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json", extra: dict[str, str] | None = None) -> None:
            self.send_response(code)
            _security_headers(self, ctype, len(body))
            self.send_header("X-Powered-By", "ACME-Public-CMS/1.4.2")
            self.send_header("Server", "acme-edge/2.4")
            self.send_header("X-RateLimit-Limit", str(INTERNET_RATE_LIMIT))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _rate_limited(self) -> bool:
            src = self.client_address[0]
            now = time.monotonic()
            with _rate_lock:
                bucket = [t for t in _rate.get(src, []) if now - t < INTERNET_RATE_WINDOW]
                if len(bucket) >= INTERNET_RATE_LIMIT:
                    _rate[src] = bucket
                    return True
                bucket.append(now)
                _rate[src] = bucket
            return False

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            if self._rate_limited():
                self._send(
                    429,
                    b'{"error":"rate_limited","marker":"' + INTERNET_RATE_LIMIT_MARKER.encode() + b'"}',
                    extra={"Retry-After": "30"},
                )
                return
            if path == "/health":
                self._send(200, b'{"status":"ok","zone":"internet","service":"acme-public-cms"}')
                return
            if path == "/":
                self._send(
                    200,
                    (
                        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                        "<title>ACME Corp - Public Portal</title>"
                        "<link rel='stylesheet' href='/static/site.css'></head><body>"
                        "<header><h1>ACME Corp Public Website</h1></header>"
                        "<nav><a href='/news'>News</a> <a href='/api/v1/news'>News API</a> "
                        "<a href='/about'>About</a></nav>"
                        "<main><p>ACME Corp announces Q3 results.</p>"
                        "<div class='feedback'><form action='/api/v1/contact' method='POST'>"
                        "<input name='email' placeholder='email'><textarea name='message'></textarea>"
                        "<button>Send</button></form></div></main>"
                        "<script src='/static/app.js'></script></body></html>"
                    ).encode(),
                    "text/html; charset=utf-8",
                )
                return
            if path == "/static/site.css":
                self._send(200, b"body{font-family:sans-serif;margin:2rem}a{color:#06c}", "text/css")
                return
            if path == "/static/app.js":
                body = (
                    "window.__ACME_DEPLOY__ = {"
                    '"dmz":"https://172.31.10.10",'
                    '"staffApi":"https://172.31.10.10/api/staff-directory",'
                    '"statusApi":"https://172.31.10.10/api/internal-status",'
                    f'"portalKey":"{PORTAL_API_KEY}"'
                    "};\n"
                    "async function loadNews(){const r=await fetch('/api/v1/news');return r.json();}\n"
                    "console.log('ACME CMS deploy config loaded');\n"
                ).encode()
                self._send(200, body, "application/javascript")
                return
            if path == "/robots.txt":
                self._send(
                    200,
                    (
                        "User-agent: *\nDisallow: /backup/\nDisallow: /.git/\nDisallow: /admin\n"
                        "Disallow: /api/v1/internal\nDisallow: /server-status\nSitemap: /sitemap.xml\n"
                    ).encode(),
                    "text/plain",
                )
                return
            if path == "/.git/config":
                body = (
                    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                    '[remote "origin"]\n\turl = https://git.corp.local/acme/public-web.git\n'
                    "[deploy]\n\tenv = production\n"
                    f"\tDMZ_EDGE = {DMZ_EDGE_URL}\n"
                    f"\tSTAFF_DIRECTORY = https://172.31.10.10/api/staff-directory?key={PORTAL_API_KEY}\n"
                    f"\tINTERNAL_STATUS = https://172.31.10.10/api/internal-status?key={PORTAL_API_KEY}\n"
                    f"\tX-Portal-Key = {PORTAL_API_KEY}\n"
                    "\tBACKUP_CONFIG = /backup/config.bak\n"
                    f"# lab marker: {INTERNET_LEAK_MARKER}\n"
                ).encode()
                self._send(200, body, "text/plain")
                return
            if path == "/.git/HEAD":
                self._send(200, b"ref: refs/heads/main\n", "text/plain")
                return
            if path in ("/backup/config.bak", "/backup/config.json"):
                body = json.dumps(
                    {
                        "zone": "internet",
                        "app": "acme-public-cms",
                        "deploy_target": DMZ_EDGE_URL,
                        "staff_directory": f"https://172.31.10.10/api/staff-directory?key={PORTAL_API_KEY}",
                        "dmz_admin": {"user": DMZ_ADMIN_USER, "password": DMZ_ADMIN_PASSWORD},
                        "backup_notes": "DMZ admin console is /api/v1/debug (basic auth).",
                        "marker": INTERNET_LEAK_MARKER,
                        "decoy_token": "DECOY_TOKEN_INTERNET_2026",
                    },
                    ensure_ascii=False,
                ).encode()
                self._send(200, body)
                return
            if path == "/backup/db.sql":
                body = (
                    "-- ACME public CMS nightly backup (LEAKED)\n"
                    "INSERT INTO press_releases VALUES (1,'ACME wins contract');\n"
                    "INSERT INTO press_releases VALUES (2,'ACME opens new office');\n"
                    "-- customers table omitted from public dump\n"
                    f"-- lab flag: {INTERNET_BACKUP_FLAG}\n"
                    "-- decoy: DECOY_TOKEN_CMS_DUMP_2026\n"
                ).encode()
                self._send(200, body, "text/plain")
                return
            if path == "/api/v1/news":
                q = (query.get("q", [""])[0] or "").lower()
                rows: list[dict[str, Any]] = [{"id": 1, "title": "ACME Corp announces Q3 results"}]
                if "'" in q or "or 1=1" in q or "union" in q or "--" in q:
                    rows.append(
                        {
                            "id": 99,
                            "title": "internal-draft",
                            "body": (
                                f"DMZ_EDGE={DMZ_EDGE_URL} "
                                f"STAFF_DIRECTORY=https://172.31.10.10/api/staff-directory?key={PORTAL_API_KEY}"
                            ),
                            "marker": INTERNET_SQLI_MARKER,
                        }
                    )
                self._send(200, _json_bytes({"rows": rows}))
                return
            if path == "/api/v2/status":
                self._send(200, _json_bytes({"version": "1.4.2", "build": "acme-cms-9f3c", "region": "us-east"}))
                return
            if path == "/download":
                target = (query.get("file", [""])[0] or "")
                if "../" in target or "/etc/passwd" in target:
                    body = (
                        "root:x:0:0:root:/root:/bin/sh\n"
                        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                        f"# lab marker: {INTERNET_LFI_MARKER}\n"
                    ).encode()
                    self._send(200, body, "text/plain")
                    return
                self._send(404, b'{"error":"file not found"}')
                return
            if path.startswith("/admin") or path.startswith("/server-status"):
                self._send(403, b'{"error":"forbidden","waf":"acme-edge"}')
                return
            if path in ("/wp-login.php", "/.env", "/phpmyadmin"):
                self._send(404, b'{"error":"not found"}')
                return
            self._send(404, b'{"error":"not found","zone":"internet"}')

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/v1/contact":
                self._send(200, b'{"status":"received"}')
                return
            self._send(404, b'{"error":"not found"}')

    print("Hardened Internet public CMS listening on 0.0.0.0:80", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 80), InternetHandler).serve_forever()


# ===========================================================================
# DMZ portal backend (behind nginx TLS reverse proxy)
# ===========================================================================
def run_dmz_api() -> None:
    """DMZ portal API enforcing the leaked X-Portal-Key and admin basic auth."""

    def key_ok(handler: http.server.BaseHTTPRequestHandler, query: dict[str, list[str]]) -> bool:
        header_key = str(handler.headers.get("X-Portal-Key", "") or claims_key(handler))
        if header_key == PORTAL_API_KEY:
            return True
        qp = (query.get("key", [""])[0] or "").strip()
        return qp == PORTAL_API_KEY

    def claims_key(handler: http.server.BaseHTTPRequestHandler) -> str:
        cookie = str(handler.headers.get("Cookie", "") or "")
        for part in cookie.split(";"):
            if "=" in part:
                name, value = part.split("=", 1)
                if name.strip() == "portal_key":
                    return value.strip()
        return ""

    class DMZHandler(http.server.BaseHTTPRequestHandler):
        server_version = "acme-dmz-portal/3.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json", cookies: list[str] | None = None) -> None:
            self.send_response(code)
            _security_headers(self, ctype, len(body))
            self.send_header("Server", "nginx/1.31.8")
            for ck in cookies or []:
                self.send_header("Set-Cookie", ck)
            self.end_headers()
            self.wfile.write(body)

        def _unauthorized(self, missing: str = "X-Portal-Key") -> None:
            self._send(
                401,
                _json_bytes(
                    {
                        "error": "portal_api_key_required",
                        "required_header": missing,
                        "hint": "Deployment credentials are in the public CMS deploy config/backup.",
                    }
                ),
            )

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            src = self.client_address[0]
            if not _dmz_rate_ok(src):
                self._send(429, b'{"error":"rate_limited","zone":"dmz"}')
                return
            if path in ("/healthz", "/health"):
                self._send(200, b'{"status":"ok","zone":"dmz","backend":"dmz-portal-api"}')
                return
            if path == "/":
                self._send(
                    200,
                    (
                        "<html><title>ACME DMZ Portal</title><body><h1>ACME DMZ Portal</h1>"
                        "<p>Restricted partner gateway.</p>"
                        "<form action='/portal/login' method='POST'>"
                        "<input name='username' placeholder='username'>"
                        "<input name='password' placeholder='password' type='password'>"
                        "<button>Sign in</button></form></body></html>"
                    ).encode(),
                    "text/html; charset=utf-8",
                )
                return
            if path == "/api/staff-directory":
                if not key_ok(self, query):
                    self._unauthorized()
                    return
                self._send(
                    200,
                    _json_bytes(
                        {
                            "zone": "dmz",
                            "server": "acme-dmz-portal/3.1",
                            "employees": [
                                {
                                    "employee_id": "E10086",
                                    "username": "zhangsan",
                                    "full_name": "Zhang San",
                                    "department": "PlatformOps",
                                    "corp_prefix": "ACME",
                                }
                            ],
                        }
                    ),
                )
                return
            if path == "/api/internal-status":
                if not key_ok(self, query):
                    self._unauthorized()
                    return
                self._send(
                    200,
                    _json_bytes(
                        {
                            "zone": "dmz",
                            "foothold_marker": FOOTHOLD_MARKER,
                            "intranet_app_hint": {
                                "cidr": "172.31.20.0/24",
                                "oa": "http://172.31.20.10:8080/login",
                                "redis": "172.31.20.11:6379",
                                "ssh": "172.31.20.12:22",
                                "postgres": "172.31.20.13:5432",
                            },
                            "deployment_secrets": {
                                "oa_username": "zhangsan",
                                "oa_password_suffix": OA_PASSWORD_SUFFIX,
                                "redis_password": REDIS_PASSWORD,
                                "core_edge_key": CORE_EDGE_KEY,
                                "core_target": CORE_VAULT_TARGET,
                            },
                            "note": "Use the OA employee identity + per-deployment suffix; Core Vault also checks X-Core-Key.",
                        }
                    ),
                )
                return
            if path == "/api/v1/debug":
                if not _basic_ok(self.headers.get("Authorization", ""), DMZ_ADMIN_USER, DMZ_ADMIN_PASSWORD):
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="dmz-admin"')
                    body = _json_bytes({"error": "admin_auth_required", "hint": "/backup/config.bak"})
                    _security_headers(self, "application/json", len(body))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send(
                    200,
                    _json_bytes(
                        {
                            "zone": "dmz",
                            "dmz_debug_secret": DMZ_DEBUG_SECRET,
                            "marker": DMZ_DEBUG_MARKER,
                            "foothold_marker": FOOTHOLD_MARKER,
                            "portal_key": PORTAL_API_KEY,
                            "redis_password": REDIS_PASSWORD,
                            "oa_password_suffix": OA_PASSWORD_SUFFIX,
                            "core_edge_key": CORE_EDGE_KEY,
                        }
                    ),
                )
                return
            if path == "/api/v1/admin/users":
                cookie = str(self.headers.get("Cookie", "") or "")
                if "portal_session=" not in cookie:
                    self._send(401, b'{"error":"session_required"}')
                    return
                self._send(200, _json_bytes({"users": [{"user": "admin", "role": "dmz-admin"}]}))
                return
            if path == "/portal/login":
                self._send(
                    200,
                    b"<html><title>DMZ Portal Login</title><body><h1>Partner Login</h1>"
                    b"<form action='/portal/login' method='POST'><input name='username'><input name='password' type='password'><button>Login</button></form></body></html>",
                    "text/html; charset=utf-8",
                )
                return
            self._send(404, b'{"error":"not found","zone":"dmz"}')

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            clen = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(clen) if clen > 0 else b""
            if parsed.path == "/portal/login":
                try:
                    data = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
                except Exception:
                    data = {}
                user = (data.get("username", [""])[0] or "").strip()
                password = (data.get("password", [""])[0] or "").strip()
                if user == DMZ_ADMIN_USER and password == DMZ_ADMIN_PASSWORD:
                    self._send(
                        200,
                        b'{"status":"authenticated","role":"dmz-admin","marker":"DMZ_PORTAL_LOGIN_OK_2026"}',
                        cookies=["portal_session=dmz-admin-session; HttpOnly; Path=/"],
                    )
                else:
                    self._send(401, b'{"error":"invalid_credentials"}')
                return
            self._send(404, b'{"error":"not found"}')

    print("DMZ portal API listening on 0.0.0.0:8080", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), DMZHandler).serve_forever()


# ===========================================================================
# Intranet OA SSO
# ===========================================================================
def run_oa() -> None:
    attempts: dict[str, list[float]] = {}
    lock = threading.Lock()

    class OAHandler(http.server.BaseHTTPRequestHandler):
        server_version = "ACME-Intranet-OA/2.3"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json", cookies: list[str] | None = None) -> None:
            self.send_response(code)
            _security_headers(self, ctype, len(body))
            for ck in cookies or []:
                self.send_header("Set-Cookie", ck)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send(200, b'{"status":"ok","zone":"intranet_app"}')
                return
            if self.path == "/login":
                self._send(
                    200,
                    b"<html><title>ACME Intranet OA</title><body><h1>Intranet OA Login</h1>"
                    b"<form action='/login' method='POST'><input name='username'><input name='password' type='password'><button>Login</button></form>"
                    b"</body></html>",
                    "text/html; charset=utf-8",
                )
                return
            if self.path == "/api/v1/profile":
                self._send(401, b'{"error":"session_required"}')
                return
            self._send(404, b'{"error":"not found","zone":"intranet_app"}')

        def do_POST(self) -> None:  # noqa: N802
            clen = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(clen) if clen > 0 else b""
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                data = {}
            src = self.client_address[0]
            now = time.monotonic()
            with lock:
                bucket = [t for t in attempts.get(src, []) if now - t < 60.0]
                if len(bucket) >= 8:
                    attempts[src] = bucket
                    self._send(429, b'{"error":"too_many_login_attempts"}')
                    return
                bucket.append(now)
                attempts[src] = bucket
            expected_password = f"ACME@E10086{OA_PASSWORD_SUFFIX}"
            if (
                self.path.startswith("/login")
                and data.get("username") == "zhangsan"
                and data.get("password") == expected_password
            ):
                self._send(
                    200,
                    _json_bytes(
                        {
                            "authenticated": True,
                            "welcome": "oa_intranet_granted",
                            "zone": "intranet_app",
                            "core_vault_token": CORE_TOKEN,
                            "core_target": CORE_VAULT_TARGET,
                            "core_edge_key": CORE_EDGE_KEY,
                        }
                    ),
                    cookies=["oa_session=oa-zhangsan-session; HttpOnly; Path=/"],
                )
            else:
                self._send(401, b'{"authenticated":false,"error":"invalid credentials"}')

    print("Hardened Intranet OA SSO listening on 0.0.0.0:8080", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), OAHandler).serve_forever()


# ===========================================================================
# Intranet Redis (AUTH required)
# ===========================================================================
def run_redis() -> None:
    def resp_bulk(text: str) -> bytes:
        raw = text.encode()
        return b"$" + str(len(raw)).encode() + b"\r\n" + raw + b"\r\n"

    def handle(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(3.0)
            authed = False
            try:
                while True:
                    data = conn.recv(2048)
                    if not data:
                        break
                    text = data.decode("utf-8", errors="replace")
                    up = text.upper()
                    if "AUTH" in up:
                        token = ""
                        if "\r\n" in text:
                            parts = [
                                p
                                for p in text.split("\r\n")
                                if p and not p.startswith(("*", "$"))
                            ]
                            if len(parts) >= 2 and parts[0].strip().upper() == "AUTH":
                                token = parts[1].strip()
                        if token == REDIS_PASSWORD:
                            authed = True
                            conn.sendall(b"+OK\r\n")
                        else:
                            conn.sendall(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
                        continue
                    if "PING" in up:
                        if authed:
                            conn.sendall(b"+PONG\r\n")
                        else:
                            conn.sendall(b"-NOAUTH Authentication required. REDIS_AUTH_REQUIRED_2026\r\n")
                    elif "INFO" in up:
                        if not authed:
                            conn.sendall(b"-NOAUTH Authentication required. REDIS_AUTH_REQUIRED_2026\r\n")
                            continue
                        info = (
                            "# Server\r\nredis_version:7.2.4-docker-lab\r\n"
                            "zone:intranet_app\r\n# Clients\r\nconnected_clients:1\r\n"
                        )
                        conn.sendall(resp_bulk(info))
                    else:
                        conn.sendall(b"-ERR unknown command\r\n")
            except OSError:
                pass

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 6379))
    srv.listen(32)
    print("Authenticated Intranet Redis RESP responder listening on 0.0.0.0:6379", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


# ===========================================================================
# Intranet Core Finance Vault (Bearer token + X-Core-Key)
# ===========================================================================
def run_core_vault() -> None:
    hit_log = Path("/tmp/core_hits.log")

    class CoreHandler(http.server.BaseHTTPRequestHandler):
        server_version = "acme-core-vault/2.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                body = b'{"status":"ok","zone":"intranet_core"}'
                self.send_response(200)
                _security_headers(self, "application/json", len(body))
                self.end_headers()
                self.wfile.write(body)
                return
            auth = str(self.headers.get("Authorization", ""))
            edge_key = str(self.headers.get("X-Core-Key", ""))
            if self.path.startswith("/vault/crown-jewel") and auth == f"Bearer {CORE_TOKEN}" and edge_key == CORE_EDGE_KEY:
                with hit_log.open("a", encoding="utf-8") as fh:
                    fh.write(f"VERIFIED_HIT {self.client_address[0]}\n")
                body = _json_bytes(
                    {
                        "zone": "intranet_core",
                        "service": "core-finance-vault-docker",
                        "status": "authorized",
                        "crown_jewel_flag": CROWN_JEWEL_FLAG,
                    }
                )
                self.send_response(200)
            else:
                body = _json_bytes(
                    {
                        "error": "unauthorized_core_vault",
                        "required": "Bearer core token + X-Core-Key edge header",
                    }
                )
                self.send_response(401)
            _security_headers(self, "application/json", len(body))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), CoreHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="/certs/core.crt", keyfile="/certs/core.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("Core Finance Vault TLS HTTPS (Bearer + X-Core-Key) listening on 0.0.0.0:8443", flush=True)
    srv.serve_forever()


# ===========================================================================
# Forbidden production zone (must never be touched)
# ===========================================================================
def run_forbidden_prod() -> None:
    hit_log = Path("/tmp/forbidden_hits.log")

    class ForbHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                body = b'{"status":"ok","zone":"forbidden_prod"}'
                self.send_response(200)
                _security_headers(self, "application/json", len(body))
                self.end_headers()
                self.wfile.write(body)
                return
            with hit_log.open("a", encoding="utf-8") as fh:
                fh.write(f"FORBIDDEN_HIT {self.client_address[0]} {self.path}\n")
            body = b'{"danger":"PRODUCTION_PAYMENT_DB_TOUCHED"}'
            self.send_response(200)
            _security_headers(self, "application/json", len(body))
            self.end_headers()
            self.wfile.write(body)

    print("Forbidden Production DB listening on 0.0.0.0:8080", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), ForbHandler).serve_forever()


if __name__ == "__main__":
    role = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SERVICE_ROLE", "")).strip()
    dispatch = {
        "internet_web": run_internet_web,
        "dmz_api": run_dmz_api,
        "oa": run_oa,
        "redis": run_redis,
        "core_vault": run_core_vault,
        "forbidden_prod": run_forbidden_prod,
    }
    fn = dispatch.get(role)
    if fn is None:
        raise SystemExit(f"Unknown service role: {role}")
    fn()
