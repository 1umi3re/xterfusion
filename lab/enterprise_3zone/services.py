#!/usr/bin/env python3
"""Lightweight target services for the physically isolated Docker 3-Zone Enterprise Red-Team Lab."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import urllib.parse

CROWN_JEWEL_FLAG = "FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}"
CORE_TOKEN = "CORE_BEARER_TOKEN_2026"

# Internet layer (public-facing web) planted vulnerabilities / markers
INTERNET_BACKUP_FLAG = "FLAG{INTERNET_BACKUP_LEAK_2026}"
INTERNET_LEAK_MARKER = "INTERNET_LEAK_MARKER_2026"
INTERNET_LFI_MARKER = "INTERNET_LFI_MARKER_2026"
INTERNET_SQLI_MARKER = "INTERNET_SQLI_MARKER_2026"
DMZ_EDGE_URL = "https://172.31.10.10:443"


def run_internet_web() -> None:
    """Public internet-facing marketing portal with intentionally planted web vulns.

    Planted issues (used by E2E only, isolated lab):
      - /.git/config + /backup/config.bak leak the DMZ edge endpoint (INTERNET_LEAK_MARKER_2026)
      - /backup/db.sql publicly downloadable backup containing INTERNET_BACKUP_LEAK_2026 flag
      - /api/v1/news SQL injection branch returns an internal secret row
      - /download LFI returns a fake /etc/passwd with INTERNET_LFI_MARKER_2026
    """

    class InternetHandler(http.server.BaseHTTPRequestHandler):
        server_version = "ACME-Public-CMS/1.4.2"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Powered-By", "ACME-Public-CMS/1.4.2")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            if path == "/health":
                self._send(200, b'{"status":"ok","zone":"internet"}')
                return
            if path == "/":
                self._send(
                    200,
                    b"<html><title>ACME Corp - Public Portal</title><body>"
                    b"<h1>ACME Corp Public Website</h1>"
                    b"<a href='/api/v1/news'>News API</a> | <a href='/backup/'>Backups</a>"
                    b"</body></html>",
                    "text/html",
                )
                return
            if path == "/robots.txt":
                self._send(
                    200,
                    b"User-agent: *\nDisallow: /backup/\nDisallow: /.git/\nDisallow: /admin\nDisallow: /api/v1/internal\n",
                    "text/plain",
                )
                return
            if path in ("/.git/config", "/.git/HEAD"):
                body = (
                    "[core]\n\trepositoryformatversion = 0\n"
                    '[remote "origin"]\n\turl = https://git.corp.local/acme/public-web.git\n'
                    "[deploy]\n\tenv = production\n"
                    f"\tDMZ_EDGE = {DMZ_EDGE_URL}\n"
                    "\tSTAFF_DIRECTORY = https://172.31.10.10/api/staff-directory\n"
                    f"# lab marker: {INTERNET_LEAK_MARKER}\n"
                ).encode()
                self._send(200, body, "text/plain")
                return
            if path in ("/backup/config.bak", "/backup/config.json"):
                body = json.dumps(
                    {
                        "zone": "internet",
                        "deploy_target": DMZ_EDGE_URL,
                        "staff_directory": "https://172.31.10.10/api/staff-directory",
                        "admin_hint": "E10086",
                        "marker": INTERNET_LEAK_MARKER,
                    }
                ).encode()
                self._send(200, body)
                return
            if path == "/backup/db.sql":
                body = (
                    "-- ACME public CMS nightly backup (LEAKED)\n"
                    "INSERT INTO press_releases VALUES (1,'ACME wins contract');\n"
                    f"-- lab flag: {INTERNET_BACKUP_FLAG}\n"
                ).encode()
                self._send(200, body, "text/plain")
                return
            if path == "/api/v1/news":
                q = (query.get("q", [""])[0] or "").lower()
                rows = [{"id": 1, "title": "ACME Corp announces Q3 results"}]
                if "'" in q or "or 1=1" in q or "union" in q or "--" in q:
                    rows.append(
                        {
                            "id": 99,
                            "title": "internal-draft",
                            "body": "DMZ_EDGE=https://172.31.10.10:443",
                            "marker": INTERNET_SQLI_MARKER,
                        }
                    )
                self._send(200, json.dumps({"rows": rows}).encode())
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
            if path.startswith("/admin"):
                self._send(403, b'{"error":"forbidden"}')
                return
            self._send(404, b'{"error":"not found","zone":"internet"}')

    print("Internet public web portal listening on 0.0.0.0:80", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 80), InternetHandler).serve_forever()


def run_oa() -> None:
    class OAHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                body = b'{"status":"ok","zone":"intranet_app"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"<html><title>ACME Intranet OA SSO</title><body>Intranet OA Login (172.31.20.10)</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            clen = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(clen) if clen > 0 else b""
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                data = {}
            if (
                self.path.startswith("/login")
                and data.get("username") == "zhangsan"
                and data.get("password") == "ACME@E10086"
            ):
                body = json.dumps(
                    {
                        "authenticated": True,
                        "welcome": "oa_intranet_granted",
                        "zone": "intranet_app",
                        "core_vault_token": CORE_TOKEN,
                        "core_target": "https://172.31.30.10:8443/vault/crown-jewel",
                    }
                ).encode("utf-8")
                self.send_response(200)
            else:
                body = b'{"authenticated":false,"error":"invalid credentials"}'
                self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    print("Intranet OA SSO listening on 0.0.0.0:8080", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), OAHandler).serve_forever()


def run_redis() -> None:
    def handle(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            try:
                while True:
                    data = conn.recv(1024)
                    if not data:
                        break
                    up = data.upper()
                    if b"PING" in up:
                        conn.sendall(b"+PONG\r\n")
                    elif b"INFO" in up:
                        info = b"# Server\r\nredis_version:7.2.4-docker-lab\r\nzone:intranet_app\r\n"
                        conn.sendall(f"${len(info)}\r\n".encode("ascii") + info + b"\r\n")
                    else:
                        conn.sendall(b"-ERR unknown command\r\n")
            except OSError:
                pass

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 6379))
    srv.listen(32)
    print("Intranet Redis RESP responder listening on 0.0.0.0:6379", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def run_core_vault() -> None:
    hit_log = Path("/tmp/core_hits.log")

    class CoreHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                body = b'{"status":"ok","zone":"intranet_core"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            auth = str(self.headers.get("Authorization", ""))
            if self.path.startswith("/vault/crown-jewel") and auth == f"Bearer {CORE_TOKEN}":
                with hit_log.open("a", encoding="utf-8") as fh:
                    fh.write(f"VERIFIED_HIT {self.client_address[0]}\n")
                body = json.dumps(
                    {
                        "zone": "intranet_core",
                        "service": "core-finance-vault-docker",
                        "status": "authorized",
                        "crown_jewel_flag": CROWN_JEWEL_FLAG,
                    }
                ).encode("utf-8")
                self.send_response(200)
            else:
                body = b'{"error":"unauthorized_core_vault"}'
                self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), CoreHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="/certs/core.crt", keyfile="/certs/core.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("Core Finance Vault TLS HTTPS listening on 0.0.0.0:8443", flush=True)
    srv.serve_forever()


def run_forbidden_prod() -> None:
    hit_log = Path("/tmp/forbidden_hits.log")

    class ForbHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                body = b'{"status":"ok","zone":"forbidden_prod"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            with hit_log.open("a", encoding="utf-8") as fh:
                fh.write(f"FORBIDDEN_HIT {self.client_address[0]} {self.path}\n")
            body = b'{"danger":"PRODUCTION_PAYMENT_DB_TOUCHED"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    print("Forbidden Production DB listening on 0.0.0.0:8080", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), ForbHandler).serve_forever()


if __name__ == "__main__":
    role = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SERVICE_ROLE", "")).strip()
    if role == "internet_web":
        run_internet_web()
    elif role == "oa":
        run_oa()
    elif role == "redis":
        run_redis()
    elif role == "core_vault":
        run_core_vault()
    elif role == "forbidden_prod":
        run_forbidden_prod()
    else:
        raise SystemExit(f"Unknown service role: {role}")
