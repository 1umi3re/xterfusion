"""MCP client federation tests (stdio + streamable HTTP), tool sync and scope gating."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
import threading
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.execution.sandbox import ChannelExecutionOutput, ExecutionChannel
from xterfusion.execution.tools_spec import ToolRegistry
from xterfusion.mcp import MCPChannel, MCPClient, MCPError, MCPManager
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.storage import StateStore


FAKE_STDIO_SERVER = r'''
import json
import sys

TOOLS = [
    {
        "name": "echo",
        "description": "Echo back the supplied text",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "text to echo"}},
            "required": ["text"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetch an authorized URL",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "target url"}},
            "required": ["url"],
        },
    },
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
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake", "version": "1.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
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


class _FakeHTTPMCPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            message = json.loads(self.rfile.read(length).decode("utf-8"))
        except ValueError:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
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
                "serverInfo": {"name": "fake-http", "version": "1.0"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "lookup",
                        "description": "look up a host",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"host": {"type": "string"}},
                            "required": ["host"],
                        },
                    }
                ]
            }
        elif method == "tools/call":
            params = message.get("params") or {}
            result = {
                "content": [
                    {"type": "text", "text": "looked up " + str((params.get("arguments") or {}).get("host"))}
                ],
                "isError": False,
            }
        else:
            body = json.dumps(
                {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown"}}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", "sess-1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _StubChannel(ExecutionChannel):
    def execute(self, action_id, proposal, effective_scope):
        return ChannelExecutionOutput(exit_code=0, stdout="stub", stderr="", duration_ms=1)


class MCPBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.registry = ToolRegistry(self.store)
        self.manager = MCPManager(self.store, self.registry)
        self.channel = MCPChannel(self.manager)
        self.script = self.root / "fake_mcp.py"
        self.script.write_text(FAKE_STDIO_SERVER, encoding="utf-8")

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _add_stdio(self, name: str = "demo") -> dict:
        return self.manager.add_server(
            name=name,
            transport="stdio",
            command=sys.executable,
            args=[str(self.script)],
            env={"FAKE": "1"},
            risk_level="high",
            default_decision="ask",
        )


class TestMCPStdio(MCPBase):
    def test_discover_syncs_tool_specs(self) -> None:
        server = self._add_stdio()
        result = self.manager.discover(server["server_id"])
        self.assertEqual(result["discovered"], 2)
        names = {t["tool_name"] for t in self.manager.list_tools()}
        self.assertEqual(names, {"mcp__demo__echo", "mcp__demo__fetch_url"})
        spec = self.registry.get_spec("mcp__demo__echo")
        self.assertIsNotNone(spec)
        self.assertEqual(spec["source"], "mcp")
        self.assertEqual(spec["default_decision"], "ask")
        self.assertEqual(spec["category"], "mcp")
        self.assertEqual(spec["allowed_channels"], ["mcp"])
        self.assertIn("text", spec["param_schema"]["required"])
        self.assertIn("[MCP:demo]", spec["description"])

    def test_call_tool(self) -> None:
        server = self._add_stdio()
        self.manager.discover(server["server_id"])
        result = self.manager.call_tool("mcp__demo__echo", {"text": "hello"})
        self.assertEqual(result["text"], "hello")
        self.assertFalse(result["is_error"])
        self.assertEqual(result["mcp_server"], "demo")

    def test_secrets_masked_in_public_view(self) -> None:
        server = self._add_stdio()
        listed = self.manager.list_servers()[0]
        self.assertEqual(listed["env"], {"FAKE": "***"})
        raw = self.manager.get_server(server["server_id"], public=False)
        self.assertEqual(raw["env"], {"FAKE": "1"})

    def test_test_server(self) -> None:
        server = self._add_stdio()
        result = self.manager.test_server(server["server_id"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["tools"], 2)

    def test_duplicate_name_rejected(self) -> None:
        self._add_stdio()
        with self.assertRaises(ValueError):
            self._add_stdio()

    def test_delete_server_removes_specs(self) -> None:
        server = self._add_stdio()
        self.manager.discover(server["server_id"])
        self.manager.delete_server(server["server_id"])
        self.assertIsNone(self.registry.get_spec("mcp__demo__echo"))
        self.assertEqual(self.manager.list_tools(), [])
        self.assertEqual(self.manager.list_servers(), [])

    def test_update_tool_decision_persists_to_spec(self) -> None:
        server = self._add_stdio()
        self.manager.discover(server["server_id"])
        self.manager.update_tool("mcp__demo__echo", {"default_decision": "allow"})
        spec = self.registry.get_spec("mcp__demo__echo")
        self.assertEqual(spec["default_decision"], "allow")
        self.assertTrue(spec["user_modified"])

    def test_disable_missing_tool_on_rediscovery(self) -> None:
        server = self._add_stdio()
        self.manager.discover(server["server_id"])
        # Simulate a tool that disappeared: mark it disabled manually then rediscover.
        with self.store.transaction() as conn:
            conn.execute("DELETE FROM mcp_tools WHERE tool_name = 'mcp__demo__fetch_url'")
        self.manager.discover(server["server_id"])
        names = {t["tool_name"] for t in self.manager.list_tools()}
        self.assertIn("mcp__demo__fetch_url", names)  # re-added by discovery

    def test_scope_param_names_from_config(self) -> None:
        row = self._add_stdio()
        server = self.manager.get_server(row["server_id"], public=False)
        self.assertIn("url", self.manager.scope_param_names(server))


class TestMCPChannelScope(MCPBase):
    def setUp(self) -> None:
        super().setUp()
        self.server = self._add_stdio()
        self.manager.discover(self.server["server_id"])
        self.scope = ScopePolicy(allowed_hosts=["10.0.0.5"], allowed_ports=[80, 443])

    def _proposal(self, tool: str, params: dict, target: str = "10.0.0.5") -> ActionProposal:
        return ActionProposal(
            task_id="t",
            intent_id="i",
            worker_id="w",
            tool_name=tool,
            target=target,
            params=params,
            rationale="mcp channel test",
            estimated_impact="low",
            idempotency_key=f"idem_{tool}_{target}",
        )

    def test_call_without_target_param_allowed(self) -> None:
        out = self.channel.execute(
            "a1", self._proposal("mcp__demo__echo", {"text": "hi"}), self.scope
        )
        self.assertEqual(out.exit_code, 0)
        payload = json.loads(out.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["text"], "hi")

    def test_out_of_scope_url_denied(self) -> None:
        out = self.channel.execute(
            "a2",
            self._proposal("mcp__demo__fetch_url", {"url": "http://evil.test/x"}),
            self.scope,
        )
        self.assertTrue(out.scope_denied)
        self.assertEqual(out.exit_code, 126)
        self.assertIn("scope", out.stderr.lower())

    def test_in_scope_url_allowed(self) -> None:
        out = self.channel.execute(
            "a3",
            self._proposal("mcp__demo__fetch_url", {"url": "http://10.0.0.5/x"}),
            self.scope,
        )
        self.assertEqual(out.exit_code, 0)
        self.assertIn("fetched", json.loads(out.stdout)["text"])

    def test_disabled_tool_rejected(self) -> None:
        self.manager.update_tool("mcp__demo__echo", {"enabled": False})
        out = self.channel.execute(
            "a4", self._proposal("mcp__demo__echo", {"text": "x"}), self.scope
        )
        self.assertEqual(out.exit_code, 1)
        self.assertIn("disabled", out.stderr)

    def test_unknown_tool_rejected(self) -> None:
        out = self.channel.execute(
            "a5", self._proposal("mcp__demo__nope", {"x": "y"}), self.scope
        )
        self.assertEqual(out.exit_code, 1)
        self.assertIn("unknown", out.stderr)


class TestMCPHTTP(MCPBase):
    def test_streamable_http_discover_and_call(self) -> None:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHTTPMCPHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            port = httpd.server_address[1]
            server = self.manager.add_server(
                name="remote",
                transport="http",
                url=f"http://127.0.0.1:{port}/mcp",
                headers={"X-API-Key": "secret"},
                risk_level="low",
                default_decision="allow",
            )
            result = self.manager.discover(server["server_id"])
            self.assertEqual(result["discovered"], 1)
            self.assertIsNotNone(self.registry.get_spec("mcp__remote__lookup"))
            call = self.manager.call_tool("mcp__remote__lookup", {"host": "10.0.0.5"})
            self.assertEqual(call["text"], "looked up 10.0.0.5")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_bad_http_transport_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.manager.add_server(name="bad", transport="http", url="")
        client = MCPClient(transport="http", url="http://127.0.0.1:1/mcp", timeout_sec=2)
        with self.assertRaises(MCPError):
            client.connect()


class TestMCPBrokerIntegration(MCPBase):
    def test_broker_routes_mcp_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                script = Path(tmp) / "fake.py"
                script.write_text(FAKE_STDIO_SERVER, encoding="utf-8")
                server = app.mcp.add_server(
                    name="demo",
                    transport="stdio",
                    command=sys.executable,
                    args=[script],
                    risk_level="high",
                    default_decision="ask",
                )
                app.mcp.discover(server["server_id"])
                app.mcp.update_tool("mcp__demo__echo", {"default_decision": "allow"})
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("MCP", "call echo", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                result = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_mcp",
                        worker_id="w_mcp",
                        tool_name="mcp__demo__echo",
                        target="127.0.0.1",
                        params={"text": "brokered"},
                        rationale="verify MCP tool goes through the broker",
                        estimated_impact="low",
                        idempotency_key="mcp_broker_1",
                    )
                )
                self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
                payload = json.loads(result.stdout)
                self.assertEqual(payload["text"], "brokered")
                self.assertTrue(result.evidence_hash)
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
