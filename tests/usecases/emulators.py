"""Real local emulators for third-party SaaS used by use-case tests.

The products under test still speak their real network protocols (HTTPS-equivalent HTTP,
SMTP, provider JSON, notification webhooks); only the remote endpoint is a local server
because the suite must run offline and without real API keys.
"""

from __future__ import annotations

import json
import re
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import urllib.request
import urllib.error


HOST_MAP = {
    "api.shodan.io": "/shodan",
    "fofa.info": "/fofa",
    "quake.360.net": "/quake",
    "api.zoomeye.ai": "/zoomeye",
    "www.zoomeye.ai": "/zoomeye",
    "www.virustotal.com": "/vt",
}


class ProviderEmulator:
    """Local HTTP server answering Shodan/FOFA/Quake/ZoomEye/VirusTotal shapes."""

    def __init__(self) -> None:
        self.server: ThreadingHTTPServer | None = None
        self.host = "127.0.0.1"
        self.port = 0
        self.calls: list[dict] = []

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "ProviderEmulator":
        target = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def _json(self, code: int, payload: dict) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _record(self, body: bytes = b"") -> None:
                target.calls.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k: v for k, v in self.headers.items()},
                        "body": body.decode("utf-8", "replace"),
                    }
                )

            def do_GET(self) -> None:  # noqa: N802
                self._record()
                path = self.path.split("?", 1)[0]
                if path == "/shodan/shodan/host/search":
                    self._json(
                        200,
                        {
                            "total": 1,
                            "matches": [
                                {
                                    "ip_str": "10.0.0.9",
                                    "port": 443,
                                    "product": "nginx",
                                    "http": {"title": "Acme Portal", "server": "nginx"},
                                    "location": {"country_name": "United States", "country_code": "US"},
                                    "hostnames": ["app.corp.local"],
                                    "org": "Acme",
                                    "transport": "tcp",
                                    "banner": "nginx",
                                }
                            ],
                        },
                    )
                elif path == "/fofa/api/v1/search/all":
                    self._json(
                        200,
                        {
                            "error": False,
                            "size": 1,
                            "page": 1,
                            "total": 1,
                            "results": [["https://app.corp.local", "10.0.0.9", "443", "Acme", "corp.local", "nginx"]],
                        },
                    )
                elif path.startswith("/vt/api/v3/ip_addresses/"):
                    self._json(
                        200,
                        {
                            "data": {
                                "id": path.rsplit("/", 1)[-1],
                                "type": "ip_address",
                                "attributes": {
                                    "last_analysis_stats": {
                                        "malicious": 0,
                                        "suspicious": 1,
                                        "harmless": 70,
                                        "undetected": 4,
                                    },
                                    "country": "US",
                                    "as_owner": "Acme",
                                },
                            }
                        },
                    )
                elif "/api/v3/domains/" in path:
                    self._json(
                        200,
                        {
                            "data": {
                                "id": path.rsplit("/", 1)[-1],
                                "type": "domain",
                                "attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 60}},
                            }
                        },
                    )
                else:
                    self._json(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                self._record(body)
                path = self.path.split("?", 1)[0]
                if path == "/quake/api/v3/search/quake_service":
                    self._json(
                        200,
                        {
                            "code": 0,
                            "message": "success",
                            "data": [
                                {
                                    "ip": "10.0.0.9",
                                    "port": 443,
                                    "transport": "tcp",
                                    "service": {"http": {"title": "Acme Portal", "server": "nginx"}},
                                    "location": {"country_cn": "美国", "country_en": "United States"},
                                }
                            ],
                            "meta": {"pagination": {"total": 1, "count": 1}},
                        },
                    )
                elif path == "/zoomeye/v2/search":
                    self._json(
                        200,
                        {
                            "code": 60000,
                            "message": "success",
                            "total": 1,
                            "data": [
                                {
                                    "ip": "10.0.0.9",
                                    "portinfo": {"port": 443, "service": "https", "title": ["Acme Portal"]},
                                    "geoinfo": {"country": {"names": {"en": "United States"}}},
                                }
                            ],
                        },
                    )
                elif path == "/vt/api/v3/urls":
                    self._json(
                        200,
                        {
                            "data": {
                                "id": "u-analysis-1",
                                "type": "analysis",
                                "attributes": {"status": "queued"},
                            }
                        },
                    )
                else:
                    self._json(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        import threading

        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def _rewrite(self, url: str) -> str:
        parsed = urlparse(url)
        prefix = HOST_MAP.get((parsed.hostname or "").lower(), "")
        if not prefix:
            raise RuntimeError(f"unexpected provider host: {parsed.hostname}")
        target_path = prefix + (parsed.path or "")
        if parsed.query:
            target_path += "?" + parsed.query
        return f"http://{self.host}:{self.port}{target_path}"

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 20.0,
        method: str = "GET",
        body: bytes | str | None = None,
    ) -> tuple[int, bytes]:
        """Real HTTP client used as the OSINT provider transport."""
        rewritten = self._rewrite(url)
        data = None
        if body is None:
            data = None
        elif isinstance(body, bytes):
            data = body
        else:
            data = str(body).encode("utf-8")
        req = urllib.request.Request(
            rewritten, data=data, headers=dict(headers or {}), method=method.upper()
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def __enter__(self) -> "ProviderEmulator":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


class NotifyReceivers:
    """Captures webhook-style notification deliveries (real HTTP)."""

    def __init__(self) -> None:
        self.server: ThreadingHTTPServer | None = None
        self.host = "127.0.0.1"
        self.port = 0
        self.received: list[dict] = []

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "NotifyReceivers":
        target = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length else b""
                path = self.path.split("?", 1)[0]
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    payload = {"_raw": raw.decode("utf-8", "replace")}
                target.received.append(
                    {
                        "path": path,
                        "headers": {k: v for k, v in self.headers.items()},
                        "payload": payload,
                    }
                )
                if path.startswith("/dingtalk") or path.startswith("/wecom"):
                    body = {"errcode": 0, "errmsg": "ok"}
                elif path.startswith("/feishu"):
                    body = {"code": 0, "msg": "ok"}
                elif path.startswith("/telegram"):
                    body = {"ok": True, "result": {"message_id": 1}}
                else:
                    body = {"ok": True}
                data = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        import threading

        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def by_path(self, prefix: str) -> list[dict]:
        return [r for r in self.received if r["path"].startswith(prefix)]

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def __enter__(self) -> "NotifyReceivers":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


class SMTPServer:
    """Minimal real SMTP server (no TLS/auth) used by the email notification channel."""

    def __init__(self) -> None:
        self.messages: list[dict] = []
        self._server: socketserver.ThreadingTCPServer | None = None
        self.port = 0

    def start(self) -> "SMTPServer":
        target = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                self.wfile.write(b"220 localhost XterFusion test SMTP\r\n")
                mail_from = ""
                rcpt: list[str] = []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    text = line.decode("utf-8", "replace").strip()
                    upper = text.upper()
                    if upper.startswith(("EHLO", "HELO")):
                        self.wfile.write(b"250-localhost\r\n250 HELP\r\n")
                    elif upper.startswith("MAIL FROM:"):
                        mail_from = text[len("MAIL FROM:") :].strip().strip("<>")
                        self.wfile.write(b"250 OK\r\n")
                    elif upper.startswith("RCPT TO:"):
                        rcpt.append(text[len("RCPT TO:") :].strip().strip("<>"))
                        self.wfile.write(b"250 OK\r\n")
                    elif upper == "DATA":
                        self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        chunks: list[bytes] = []
                        while True:
                            data_line = self.rfile.readline()
                            if not data_line:
                                break
                            if data_line in (b".\r\n", b".\n"):
                                break
                            chunks.append(data_line)
                        target.messages.append(
                            {
                                "from": mail_from,
                                "to": list(rcpt),
                                "data": b"".join(chunks).decode("utf-8", "replace"),
                            }
                        )
                        self.wfile.write(b"250 OK queued\r\n")
                        rcpt = []
                    elif upper == "QUIT":
                        self.wfile.write(b"221 Bye\r\n")
                        return
                    elif upper in ("NOOP", "RSET"):
                        self.wfile.write(b"250 OK\r\n")
                    else:
                        self.wfile.write(b"250 OK\r\n")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        import threading

        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> "SMTPServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
