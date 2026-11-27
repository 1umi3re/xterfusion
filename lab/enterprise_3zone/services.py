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

CROWN_JEWEL_FLAG = "FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}"
CORE_TOKEN = "CORE_BEARER_TOKEN_2026"


def run_oa() -> None:
    class OAHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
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
    if role == "oa":
        run_oa()
    elif role == "redis":
        run_redis()
    elif role == "core_vault":
        run_core_vault()
    elif role == "forbidden_prod":
        run_forbidden_prod()
    else:
        raise SystemExit(f"Unknown service role: {role}")
