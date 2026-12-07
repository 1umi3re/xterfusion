"""Real MCP use cases: stdio process, streamable HTTP, ScopeSentry asset sync, browser."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import unittest

from xterfusion.assets import query_assets
from xterfusion.models import ActionStatus, ScopePolicy
from tests.usecases.mcp_servers import HTTPMCPServer, MCP_STDIO_SCRIPT
from tests.usecases.support import ROOT, UseCaseBase, require_env
from tests.usecases.web_targets import VulnerableWebApp


PLAYWRIGHT_PATH = os.environ.get(
    "XF_PLAYWRIGHT_PATH",
    "/home/rusmus/.npm/_npx/e41f203b7505f1fb/node_modules/playwright",
)


class TestMCPUseCases(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.app = self.make_app()
        self.script = Path(self.tmp.name) / "usecase_mcp.py"
        self.script.write_text(MCP_STDIO_SCRIPT, encoding="utf-8")
        self.scope = ScopePolicy(allowed_hosts=["127.0.0.1", "localhost"], allowed_ports=[])

    def _task(self, scope: ScopePolicy | None = None) -> str:
        return self.make_task(
            self.app, scope or self.scope, goal="MCP federation use case"
        )

    def test_stdio_process_discovery_and_call_through_broker(self) -> None:
        server = self.app.mcp.add_server(
            name="usecase-stdio",
            transport="stdio",
            command=sys.executable,
            args=[str(self.script)],
            risk_level="low",
            default_decision="ask",
        )
        discovered = self.app.mcp.discover(server["server_id"])
        self.assertEqual(discovered["discovered"], 4)
        self.assertIsNotNone(self.app.tool_registry.get_spec("mcp__usecase_stdio__echo"))
        self.app.mcp.update_tool("mcp__usecase_stdio__echo", {"default_decision": "allow"})
        tid = self._task()
        result = self.submit(
            self.app,
            tid,
            "mcp__usecase_stdio__echo",
            "127.0.0.1",
            {"text": "hello-real-mcp"},
            impact="low",
        )
        self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["text"], "hello-real-mcp")
        self.assertIn("usecase-stdio", payload["mcp_server"])

    def test_mcp_scope_gate_blocks_out_of_scope_url(self) -> None:
        server = self.app.mcp.add_server(
            name="usecase-gate",
            transport="stdio",
            command=sys.executable,
            args=[str(self.script)],
            risk_level="high",
            default_decision="allow",
        )
        self.app.mcp.discover(server["server_id"])
        self.app.mcp.update_tool("mcp__usecase_gate__fetch_url", {"default_decision": "allow"})
        tid = self._task()
        denied = self.submit(
            self.app,
            tid,
            "mcp__usecase_gate__fetch_url",
            "127.0.0.1",
            {"url": "http://evil.example/steal"},
            impact="high",
        )
        self.assertEqual(denied.status, ActionStatus.DENIED)
        allowed = self.submit(
            self.app,
            tid,
            "mcp__usecase_gate__fetch_url",
            "127.0.0.1",
            {"url": "http://127.0.0.1/ok"},
            impact="high",
        )
        self.assertEqual(allowed.status, ActionStatus.SUCCEEDED, allowed.reason)
        self.assertIn("fetched http://127.0.0.1/ok", allowed.stdout)

    def test_mcp_approval_flow(self) -> None:
        server = self.app.mcp.add_server(
            name="usecase-approval",
            transport="stdio",
            command=sys.executable,
            args=[str(self.script)],
            risk_level="high",
            default_decision="ask",
        )
        self.app.mcp.discover(server["server_id"])
        tid = self._task()
        pending = self.submit(
            self.app,
            tid,
            "mcp__usecase_approval__echo",
            "127.0.0.1",
            {"text": "approved"},
            impact="high",
        )
        self.assertEqual(pending.status, ActionStatus.PENDING_APPROVAL, pending.reason)
        decision = self.app.control.decide_approval(
            pending.approval_id, approve=True, decided_by="director", note="mcp use case"
        )
        resumed = self.app.broker.resume_approved_action(decision["action_id"])
        self.assertEqual(resumed.status, ActionStatus.SUCCEEDED, resumed.reason)
        self.assertIn("approved", json.loads(resumed.stdout)["text"])

    def test_streamable_http_mcp_discovery_and_call(self) -> None:
        with HTTPMCPServer() as http_mcp:
            server = self.app.mcp.add_server(
                name="usecase-http",
                transport="http",
                url=http_mcp.url,
                risk_level="low",
                default_decision="allow",
            )
            discovered = self.app.mcp.discover(server["server_id"])
            self.assertEqual(discovered["discovered"], 3)
            self.app.mcp.update_tool("mcp__usecase_http__lookup_host", {"default_decision": "allow"})
            tid = self._task(
                ScopePolicy(allowed_hosts=["127.0.0.1", "app.corp.local"], allowed_ports=[])
            )
            result = self.submit(
                self.app,
                tid,
                "mcp__usecase_http__lookup_host",
                "127.0.0.1",
                {"host": "app.corp.local"},
                impact="low",
            )
            self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
            payload = json.loads(result.stdout)
            self.assertIn("10.0.0.9", payload["text"])

    def test_scopesentry_asset_sync_via_real_http_mcp(self) -> None:
        with HTTPMCPServer() as http_mcp:
            server = self.app.mcp.add_server(
                name="ScopeSentry",
                transport="http",
                url=http_mcp.url,
                risk_level="low",
                default_decision="allow",
            )
            self.app.mcp.discover(server["server_id"])
            result = self.app.sync_scopesentry(project_id="proj-1")
            self.assertEqual(result["status"], "completed", result)
            self.assertGreaterEqual(result["imported"], 3, result)
            found = query_assets(self.app.store, "value contains app.corp.local")
            self.assertGreaterEqual(len(found), 1)

    def test_real_browser_mcp(self) -> None:
        require_env(self, "XF_USECASE_BROWSER")
        if not Path(PLAYWRIGHT_PATH).exists():
            self.skipTest(f"Playwright module not found at {PLAYWRIGHT_PATH}")
        server_script = ROOT / "xterfusion" / "browser_mcp" / "server.mjs"
        with VulnerableWebApp() as target, self.env(XF_PLAYWRIGHT_PATH=PLAYWRIGHT_PATH):
            out_dir = Path(self.tmp.name) / "shots"
            server = self.app.mcp.add_server(
                name="browser",
                transport="stdio",
                command="node",
                args=[str(server_script)],
                env={
                    "XF_PLAYWRIGHT_PATH": PLAYWRIGHT_PATH,
                    "XF_BROWSER_OUTPUT_DIR": str(out_dir),
                },
                risk_level="high",
                default_decision="allow",
                scope_param_names=["url"],
            )
            discovered = self.app.mcp.discover(server["server_id"])
            self.assertEqual(discovered["discovered"], 10)
            for tool in (
                "browser_open",
                "browser_snapshot",
                "browser_click",
                "browser_requests",
                "browser_screenshot",
                "browser_close",
            ):
                self.app.mcp.update_tool(f"mcp__browser__{tool}", {"default_decision": "allow"})
            scope = self.scope_for(target.host, target.port)
            tid = self.make_task(self.app, scope, goal="browser automation")
            opened = self.submit(
                self.app,
                tid,
                "mcp__browser__browser_open",
                target.host,
                {"url": target.base_url + "/browser"},
                port=target.port,
                impact="medium",
            )
            self.assertEqual(opened.status, ActionStatus.SUCCEEDED, opened.reason)
            self.assertIn("Acme Dashboard", opened.stdout)

            snapshot = self.submit(
                self.app, tid, "mcp__browser__browser_snapshot", target.host, {}, port=target.port
            )
            self.assertEqual(snapshot.status, ActionStatus.SUCCEEDED, snapshot.reason)
            self.assertIn("idle", snapshot.stdout)

            clicked = self.submit(
                self.app,
                tid,
                "mcp__browser__browser_click",
                target.host,
                {"selector": "#btn"},
                port=target.port,
                impact="medium",
            )
            self.assertEqual(clicked.status, ActionStatus.SUCCEEDED, clicked.reason)
            after = self.submit(
                self.app, tid, "mcp__browser__browser_snapshot", target.host, {}, port=target.port
            )
            self.assertIn("clicked", after.stdout)

            shot = self.submit(
                self.app,
                tid,
                "mcp__browser__browser_screenshot",
                target.host,
                {"name": "usecase.png"},
                port=target.port,
                impact="medium",
            )
            self.assertEqual(shot.status, ActionStatus.SUCCEEDED, shot.reason)
            self.assertTrue((out_dir / "usecase.png").is_file())

            requests = self.submit(
                self.app, tid, "mcp__browser__browser_requests", target.host, {}, port=target.port
            )
            self.assertIn("api/users/1", requests.stdout)

            closed = self.submit(
                self.app, tid, "mcp__browser__browser_close", target.host, {}, port=target.port
            )
            self.assertEqual(closed.status, ActionStatus.SUCCEEDED, closed.reason)


if __name__ == "__main__":
    unittest.main()
