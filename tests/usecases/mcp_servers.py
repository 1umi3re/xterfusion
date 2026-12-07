"""Real MCP server processes used by use-case tests.

* ``MCP_STDIO_SCRIPT`` is executed as a real child process over stdio JSON-RPC.
* ``HTTPMCPHandler`` is a real HTTP server implementing streamable MCP (POST JSON-RPC).
Both expose ScopeSentry-shaped ``list_projects``/``list_assets`` tools so the product's
MCP federation + asset sync path is exercised end to end without a real ScopeSentry.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading


MCP_STDIO_SCRIPT = r'''
import json
import sys

ASSETS = [
    {"type": "subdomain", "host": "app.corp.local", "ip": "10.0.0.9", "source": "scopesentry"},
    {"type": "app", "url": "https://app.corp.local", "title": "Acme Portal", "technologies": ["nginx"]},
    {"type": "service", "domain": "app.corp.local", "ip": "10.0.0.9", "port": 443, "service_type": "https", "status": "200"},
]

TOOLS = [
    {"name": "list_projects", "description": "List ScopeSentry projects", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_assets", "description": "List ScopeSentry assets for a project", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "limit": {"type": "integer"}}}},
    {"name": "echo", "description": "Echo text", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "fetch_url", "description": "Fetch an authorized URL", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    method = msg.get("method")
    mid = msg.get("id")
    if method == "notifications/initialized":
        continue
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "usecase-mcp", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "list_projects":
            result = {"content": [{"type": "text", "text": json.dumps({"projects": [{"id": "proj-1", "name": "Acme"}]})}], "isError": False}
        elif name == "list_assets":
            result = {"content": [{"type": "text", "text": json.dumps({"assets": ASSETS, "total": len(ASSETS), "next_cursor": None})}], "isError": False}
        elif name == "echo":
            result = {"content": [{"type": "text", "text": str(args.get("text", ""))}], "isError": False}
        elif name == "fetch_url":
            result = {"content": [{"type": "text", "text": "fetched " + str(args.get("url", ""))}], "isError": False}
        else:
            result = {"content": [{"type": "text", "text": "unknown tool"}], "isError": True}
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown method"}}) + "\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
    sys.stdout.flush()
'''


ASSETS = [
    {"type": "subdomain", "host": "app.corp.local", "ip": "10.0.0.9", "source": "scopesentry"},
    {"type": "app", "url": "https://app.corp.local", "title": "Acme Portal", "technologies": ["nginx"]},
    {"type": "service", "domain": "app.corp.local", "ip": "10.0.0.9", "port": 443, "service_type": "https", "status": "200"},
]

TOOLS = [
    {"name": "list_projects", "description": "List ScopeSentry projects", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_assets", "description": "List ScopeSentry assets", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "limit": {"type": "integer"}}}},
    {"name": "lookup_host", "description": "Look up a host", "inputSchema": {"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]}},
]


class HTTPMCPHandler(BaseHTTPRequestHandler):
    """Real streamable-HTTP MCP endpoint (JSON response mode)."""

    protocol_version = "HTTP/1.1"
    session_id = "usecase-http-session"

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", self.session_id)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            message = json.loads(raw.decode("utf-8"))
        except ValueError:
            self._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}, 400)
            return
        method = message.get("method")
        mid = message.get("id")
        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "usecase-http-mcp", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "list_projects":
                text = json.dumps({"projects": [{"id": "proj-1", "name": "Acme"}]})
            elif name == "list_assets":
                text = json.dumps({"assets": ASSETS, "total": len(ASSETS), "next_cursor": None})
            elif name == "lookup_host":
                text = json.dumps({"host": args.get("host"), "ip": "10.0.0.9", "ports": [443]})
            else:
                self._send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "unknown"}], "isError": True}})
                return
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        else:
            self._send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown method"}})
            return
        self._send({"jsonrpc": "2.0", "id": mid, "result": result})


class HTTPMCPServer:
    def __init__(self) -> None:
        self.server: ThreadingHTTPServer | None = None
        self.host = "127.0.0.1"
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/mcp"

    def start(self) -> "HTTPMCPServer":
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), HTTPMCPHandler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def __enter__(self) -> "HTTPMCPServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
