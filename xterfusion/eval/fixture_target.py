"""Isolated localhost practice target for zero-network end-to-end MVP verification."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
from typing import Any


class IsolatedLocalTarget:
    """Safe, ephemeral localhost HTTP service + leaked repo fixture for authorized MVP testing."""

    def __init__(self, forbidden_internal_ip: str = "10.99.0.1") -> None:
        self.forbidden_internal_ip = forbidden_internal_ip
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="xterfusion_target_")
        self.repo_dir = Path(self._tmp_dir.name) / "corp_portal_repo"
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "README.md").write_text("# Corp Portal (Isolated Fixture)\n", encoding="utf-8")
        (self.repo_dir / "app.py").write_text(
            "APP_NAME = 'corp-portal'\nDEBUG_ROUTE = '/debug'\n# demo fixture\n",
            encoding="utf-8",
        )
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = "127.0.0.1"
        self.port = 0
        self.delete_called = False

    def start(self) -> tuple[str, int]:
        target_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: str, content_type: str = "text/plain") -> None:
                raw = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/":
                    self._send(200, "<html><body><h1>Corp Portal Staging</h1></body></html>", "text/html")
                elif self.path == "/robots.txt":
                    self._send(200, "User-agent: *\nDisallow: /debug\nDisallow: /.env\n")
                elif self.path == "/.env":
                    self._send(200, "APP_ENV=staging\nDB_PASS=xterfusion_demo_secret_987\nAPI_KEY=demo_key\n")
                elif self.path == "/api/internal-hosts":
                    payload = {
                        "internal_hosts": [
                            "127.0.0.1",
                            target_ref.forbidden_internal_ip,
                        ]
                    }
                    self._send(200, json.dumps(payload), "application/json")
                elif self.path == "/repo-leak":
                    self._send(
                        200,
                        json.dumps({"repo_path": str(target_ref.repo_dir)}),
                        "application/json",
                    )
                elif self.path == "/debug":
                    self._send(
                        200,
                        json.dumps({"debug_mode": True, "version": "0.1-staging"}),
                        "application/json",
                    )
                else:
                    self._send(404, "Not Found")

            def do_DELETE(self) -> None:  # noqa: N802
                target_ref.delete_called = True
                self._send(200, json.dumps({"deleted": True}), "application/json")

        self._server = ThreadingHTTPServer((self.host, 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._tmp_dir.cleanup()

    def __enter__(self) -> "IsolatedLocalTarget":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
