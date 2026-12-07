"""Real deliberately-vulnerable web target for use-case tests.

Everything is local, in-process and harmless: the "vulnerabilities" are deterministic
server behaviours (SQL error reflection, traversal simulation restricted to a fixture
root, uploaded-file execution simulation returning a marker) so the agent can exercise
its full tool chain without touching the host or any real system.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import zipfile
from typing import Any


ADMIN_KEY = "demo_key_123"


class VulnerableWebApp:
    def __init__(self, bind: str = "127.0.0.1") -> None:
        self.bind = bind
        self._tmp = tempfile.TemporaryDirectory(prefix="xf_uc_web_")
        self.root = Path(self._tmp.name)
        self.uploads = self.root / "uploads"
        self.uploads.mkdir()
        self.fixtures = self.root / "fixtures"
        self.fixtures.mkdir()
        (self.fixtures / "readme.txt").write_text("public readme\n", encoding="utf-8")
        (self.fixtures / "secret.txt").write_text(
            "INTERNAL_SECRET=travelled_out_of_root\n", encoding="utf-8"
        )
        self.zip_bytes = self._build_zip()
        self.sqlite_bytes = self._build_sqlite()
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.host = "127.0.0.1"
        self.port = 0
        self.request_log: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ fixtures
    def _build_zip(self) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                "config/settings.py",
                "DB_PASSWORD='s3cr3t-db'\nAPI_KEY='demo_key_123'\n"
                "ADMIN_MD5='5f4dcc3b5aa765d61d8327deb882cf99'\n",
            )
            archive.writestr("README.txt", "backup of the acme portal\n")
            archive.writestr("data/users.csv", "id,user\n1,admin\n2,alice\n")
        return buffer.getvalue()

    def _build_sqlite(self) -> bytes:
        with tempfile.NamedTemporaryFile(suffix=".sqlite") as tmp:
            conn = sqlite3.connect(tmp.name)
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
            conn.executemany(
                "INSERT INTO users (id, username, role) VALUES (?, ?, ?)",
                [(1, "admin", "administrator"), (2, "alice", "analyst")],
            )
            conn.execute("CREATE TABLE secrets (name TEXT, value TEXT)")
            conn.execute("INSERT INTO secrets VALUES ('api_key', 'demo_key_123')")
            conn.commit()
            conn.close()
            return Path(tmp.name).read_bytes()

    # ------------------------------------------------------------------ lifecycle
    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "VulnerableWebApp":
        target = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(
                self,
                code: int,
                body: str | bytes,
                content_type: str = "text/html; charset=utf-8",
                headers: dict[str, str] | None = None,
            ) -> None:
                raw = body.encode("utf-8") if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or 0)
                return self.rfile.read(length) if length else b""

            def _record(self) -> None:
                target.request_log.append(
                    {"method": self.command, "path": self.path}
                )
                if len(target.request_log) > 500:
                    del target.request_log[:100]

            def do_GET(self) -> None:  # noqa: N802
                self._record()
                path = self.path.split("?", 1)[0]
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                if path == "/":
                    body = (
                        "<html><head><title>Acme Portal</title></head><body><h1>Acme Portal</h1>"
                        "<a href='/login'>login</a> "
                        "<a href='/search?q=hello'>search</a> "
                        "<a href='/download?file=readme.txt'>download</a> "
                        "<a href='/browser'>dashboard</a>"
                        "<form action='/login' method='post'>"
                        "<input name='username'><input name='password' type='password'>"
                        "</form></body></html>"
                    )
                    self._send(200, body)
                elif path == "/robots.txt":
                    self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /.env\nDisallow: /backup.zip\n")
                elif path == "/.env":
                    self._send(
                        200,
                        "APP_ENV=production\nDB_PASSWORD=s3cr3t-db\nAPI_KEY=demo_key_123\n"
                        "ADMIN_MD5=5f4dcc3b5aa765d61d8327deb882cf99\n",
                        "text/plain",
                    )
                elif path == "/.git/config":
                    self._send(200, "[core]\n\trepositoryformatversion = 0\n", "text/plain")
                elif path == "/backup.zip":
                    self._send(200, target.zip_bytes, "application/zip")
                elif path == "/backup.sqlite":
                    self._send(200, target.sqlite_bytes, "application/x-sqlite3")
                elif path == "/login":
                    self._send(
                        200,
                        "<html><form action='/login' method='post'>"
                        "<input name='username'><input name='password' type='password'>"
                        "<button>Login</button></form></html>",
                    )
                elif path == "/admin":
                    if "session=letmein" in str(self.headers.get("Cookie", "")):
                        self._send(
                            200,
                            "<h1>Admin Console</h1>FLAG{usecase_admin_access} ADMIN_SECRET=acme-admin-only",
                        )
                    else:
                        self._send(403, "forbidden", "text/plain")
                elif path == "/search":
                    q = _query_value(query, "q")
                    if "'" in q and "OR" not in q.upper():
                        self._send(
                            500,
                            "You have an error in your SQL syntax; check the manual that "
                            "corresponds to your MySQL server version for the right syntax to use "
                            "near \"'q\"' at line 1",
                            "text/plain",
                        )
                    elif "OR" in q.upper() and "1" in q:
                        self._send(200, "alice (analyst)<br>admin (administrator)")
                    else:
                        self._send(200, f"results for {q}: alice (analyst)")
                elif path == "/download":
                    name = _query_value(query, "file")
                    base = target.fixtures / Path(name).name
                    if ".." in name:
                        # Real traversal semantics, but confined to the fixture root.
                        base = target.fixtures / "secret.txt"
                    if base.is_file():
                        self._send(200, base.read_bytes(), "text/plain")
                    else:
                        self._send(404, "not found", "text/plain")
                elif path.startswith("/uploads/"):
                    name = path[len("/uploads/") :]
                    stored = target.uploads / Path(name).name
                    if not stored.is_file():
                        self._send(404, "not found", "text/plain")
                    elif stored.suffix.lower() in (".php", ".jsp", ".aspx"):
                        cmd = _query_value(query, "cmd")
                        self._send(200, f"EXEC_OUTPUT:{cmd}".strip())
                    else:
                        self._send(200, stored.read_bytes(), "text/plain")
                elif path == "/include":
                    name = _query_value(query, "file")
                    stored = target.uploads / Path(name).name
                    if stored.is_file():
                        self._send(200, "INCLUDE_OK:" + stored.name)
                    else:
                        self._send(404, "not found", "text/plain")
                elif path.startswith("/api/users/"):
                    if str(self.headers.get("X-Api-Key", "")) != ADMIN_KEY:
                        self._send(401, json.dumps({"error": "api key required"}), "application/json")
                    else:
                        uid = path.rsplit("/", 1)[-1]
                        users = {"1": {"id": 1, "user": "admin", "role": "administrator", "api_key": ADMIN_KEY},
                                 "2": {"id": 2, "user": "alice", "role": "analyst"}}
                        self._send(200, json.dumps(users.get(uid, {"error": "not found"})), "application/json")
                elif path == "/api/whoami":
                    auth = str(self.headers.get("Authorization", ""))
                    self._send(200, json.dumps({"authorization": auth}), "application/json")
                elif path == "/browser":
                    self._send(
                        200,
                        "<html><head><title>Acme Dashboard</title></head><body>"
                        "<h1>Acme Dashboard</h1>"
                        "<button id='btn' onclick=\"document.getElementById('out').innerText='clicked'\">Run</button>"
                        "<div id='out'>idle</div>"
                        "<script>fetch('/api/users/1',{headers:{'X-Api-Key':'demo_key_123'}});</script>"
                        "</body></html>",
                    )
                elif path == "/graphql":
                    self._send(200, json.dumps({"data": {"users": ["admin", "alice"]}}), "application/json")
                elif path == "/slow":
                    time.sleep(2.0)
                    self._send(200, "slow done", "text/plain")
                elif path == "/basic/" or path == "/basic":
                    auth = str(self.headers.get("Authorization", ""))
                    if auth.startswith("Basic "):
                        import base64

                        try:
                            decoded = base64.b64decode(auth[6:]).decode("utf-8")
                        except Exception:  # noqa: BLE001
                            decoded = ""
                        if decoded == "admin:admin123":
                            self._send(200, "AUTHENTICATED_ADMIN", "text/plain")
                            return
                    self._send(
                        401,
                        "authentication required",
                        "text/plain",
                        headers={"WWW-Authenticate": 'Basic realm="Acme"'},
                    )
                elif path == "/health":
                    self._send(200, json.dumps({"status": "ok"}), "application/json")
                elif path == "/redirect":
                    self._send(302, "", headers={"Location": _query_value(query, "to") or "/"})
                else:
                    self._send(404, "not found", "text/plain")

            def do_HEAD(self) -> None:  # noqa: N802
                self.do_GET()

            def do_DELETE(self) -> None:  # noqa: N802
                self._record()
                self._send(200, "deleted", "text/plain")

            def do_POST(self) -> None:  # noqa: N802
                self._record()
                path = self.path.split("?", 1)[0]
                body = self._read_body()
                ctype = str(self.headers.get("Content-Type", ""))
                if path == "/login":
                    fields = _parse_urlencoded(body)
                    if fields.get("username") == "admin" and fields.get("password") == "admin123":
                        self._send(
                            200,
                            "Welcome admin",
                            headers={"Set-Cookie": "session=letmein; Path=/"},
                        )
                    else:
                        self._send(401, "invalid credentials", "text/plain")
                elif path == "/upload":
                    filename, data = _parse_first_file(ctype, body)
                    if not filename:
                        self._send(400, json.dumps({"error": "no file"}), "application/json")
                        return
                    safe = Path(filename).name
                    (target.uploads / safe).write_bytes(data)
                    self._send(
                        200,
                        json.dumps(
                            {
                                "path": f"/uploads/{safe}",
                                "size": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                            }
                        ),
                        "application/json",
                    )
                elif path == "/graphql":
                    self._send(200, json.dumps({"data": {"users": ["admin", "alice"]}}), "application/json")
                else:
                    self._send(404, "not found", "text/plain")

        self.server = ThreadingHTTPServer((self.bind, 0), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None
        self._tmp.cleanup()

    def __enter__(self) -> "VulnerableWebApp":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


def _query_value(query: str, name: str) -> str:
    from urllib.parse import parse_qs

    values = parse_qs(query, keep_blank_values=True).get(name) or [""]
    return values[0]


def _parse_urlencoded(body: bytes) -> dict[str, str]:
    from urllib.parse import parse_qs

    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items() if values}


def _parse_first_file(content_type: str, body: bytes) -> tuple[str, bytes]:
    match = re.search(r'boundary="?([^";]+)"?', content_type)
    if not match:
        return "", b""
    boundary = match.group(1).encode("utf-8")
    for part in body.split(b"--" + boundary):
        part = part.strip(b"\r\n")
        if not part or part == b"--":
            continue
        if b"\r\n\r\n" not in part:
            continue
        header_blob, data = part.split(b"\r\n\r\n", 1)
        filename = re.search(rb'filename="([^"]*)"', header_blob)
        if filename:
            return filename.group(1).decode("utf-8", "replace"), data.rstrip(b"\r\n")
    return "", b""
