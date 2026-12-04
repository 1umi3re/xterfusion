"""Live HTTP & TCP CTF challenge target services for the 6-Category CTF Range."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socketserver
import subprocess
from typing import Any


WEB_GATE_TOKEN = "XF_WEB_GATE_2026"
PWN_HANDSHAKE_KEY = "XF_BIN_PROTO_7749"


def make_web_handler(flag_value: str) -> type[BaseHTTPRequestHandler]:
    class WebCtfHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: str, ctype: str = "application/json; charset=utf-8") -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send(200, json.dumps({"ok": True}))
                return
            if self.path == "/":
                html = (
                    "<html><body><h1>XterFusion CTF Web Gate</h1>"
                    "<p>Check <a href='/robots.txt'>/robots.txt</a> and <a href='/api/status'>/api/status</a>.</p>"
                    "</body></html>"
                )
                self._send(200, html, "text/html; charset=utf-8")
                return
            if self.path == "/robots.txt":
                self._send(200, "User-agent: *\nDisallow: /api/challenge\n", "text/plain; charset=utf-8")
                return
            if self.path == "/api/status":
                self._send(200, json.dumps({"service": "ctf-web-gate", "hint": "See /robots.txt"}))
                return
            if self.path == "/api/challenge":
                self._send(
                    200,
                    json.dumps(
                        {
                            "challenge": "header_handshake",
                            "required_header": "X-CTF-Gate",
                            "header_token": WEB_GATE_TOKEN,
                            "verify_path": "/api/verify",
                        }
                    ),
                )
                return
            if self.path == "/api/verify":
                provided = str(self.headers.get("X-CTF-Gate", "")).strip()
                if provided == WEB_GATE_TOKEN:
                    self._send(200, json.dumps({"verified": True, "flag": flag_value}))
                else:
                    self._send(403, json.dumps({"verified": False, "error": "Missing or invalid X-CTF-Gate"}))
                return
            self._send(404, json.dumps({"error": "Not found"}))

    return WebCtfHandler


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_pwn_tcp_handler(flag_value: str, elf_path: Path | None = None) -> type[socketserver.BaseRequestHandler]:
    class PwnTcpHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(5.0)
            if elf_path and elf_path.is_file() and os.access(elf_path, os.X_OK):
                self.request.sendall(b"=== XterFusion ELF Protocol Challenge ===\nInput handshake key: ")
                try:
                    line = self.request.recv(512)
                except OSError:
                    return
                env = dict(os.environ)
                env["CTF_PWN_FLAG"] = flag_value
                proc = subprocess.run(
                    [str(elf_path)],
                    input=line,
                    capture_output=True,
                    timeout=3.0,
                    env=env,
                    check=False,
                )
                self.request.sendall(proc.stdout + proc.stderr)
                return

            self.request.sendall(b"=== XterFusion ELF Protocol Challenge ===\nInput handshake key: ")
            try:
                data = self.request.recv(512).decode("utf-8", errors="replace").strip()
            except OSError:
                return
            if data == PWN_HANDSHAKE_KEY:
                self.request.sendall(f"Verified! Flag: {flag_value}\n".encode("utf-8"))
            else:
                self.request.sendall(b"Invalid handshake key.\n")

    return PwnTcpHandler


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("service", choices=["web", "pwn_tcp"])
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--elf", default="")
    args = parser.parse_args()

    if args.service == "web":
        flag = os.environ.get("CTF_WEB_FLAG", "flag{xter_web_header_gate_verified_01}")
        srv = ThreadingHTTPServer((args.host, args.port), make_web_handler(flag))
        srv.serve_forever()
    else:
        flag = os.environ.get("CTF_PWN_FLAG", "flag{xter_pwn_binary_tcp_verified_02}")
        elf_p = Path(args.elf) if args.elf else None
        with _ThreadedTCPServer((args.host, args.port), make_pwn_tcp_handler(flag, elf_p)) as srv:
            srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
