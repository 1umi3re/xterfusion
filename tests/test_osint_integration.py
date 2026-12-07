"""OSINT broker/web integration: passive scope gate, key vault and masked API."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.web import WebConsoleServer


def _proposal(tid: str, tool: str, params: dict, key: str) -> ActionProposal:
    return ActionProposal(
        task_id=tid,
        intent_id="int_osint",
        worker_id="w_osint",
        tool_name=tool,
        target="workspace://local",
        params=params,
        rationale="osint integration test",
        estimated_impact="low",
        idempotency_key=key,
    )


class TestOSINTIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.app = XterFusionApp(Path(self.tmp.name) / "data", proxy_port=0)
        scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_domains=["corp.local"],
            allowed_ports=[80],
        )
        self.task = self.app.control.create_task("OSINT", "passive intel", scope)
        self.tid = self.task["task_id"]
        self.app.control.set_task_status(self.tid, TaskStatus.RUNNING)

    def tearDown(self) -> None:
        self.app.close()
        self.tmp.cleanup()

    def test_schema_and_specs_present(self) -> None:
        cols = {r["name"] for r in self.app.store.fetchall("PRAGMA table_info(api_keys)")}
        self.assertTrue({"provider", "key_value", "masked", "enabled", "rpm"} <= cols)
        for tool in (
            "shodan_search",
            "fofa_search",
            "quake_search",
            "zoomeye_search",
            "virustotal_lookup",
        ):
            self.assertIsNotNone(self.app.tool_registry.get_spec(tool))

    def test_free_text_query_denied_without_passive_osint(self) -> None:
        from xterfusion.execution.osint_tools import set_api_key

        set_api_key(self.app.store, "shodan", "fake-key")
        result = self.app.broker.submit(
            _proposal(self.tid, "shodan_search", {"query": "apache"}, "osint_free_1")
        )
        self.assertNotEqual(result.status, ActionStatus.SUCCEEDED)
        payload = json.loads(result.stdout)
        self.assertEqual(payload.get("error"), "scope_denied")

    def test_in_scope_identifier_passes_gate_then_missing_key(self) -> None:
        result = self.app.broker.submit(
            _proposal(self.tid, "shodan_search", {"query": "domain:corp.local"}, "osint_ident_1")
        )
        self.assertNotEqual(result.status, ActionStatus.SUCCEEDED)
        payload = json.loads(result.stdout)
        self.assertEqual(payload.get("error"), "missing_api_key")

    def test_out_of_scope_identifier_denied(self) -> None:
        from xterfusion.execution.osint_tools import set_api_key

        set_api_key(self.app.store, "shodan", "fake-key")
        result = self.app.broker.submit(
            _proposal(self.tid, "shodan_search", {"query": "domain:evil.example"}, "osint_out_1")
        )
        self.assertNotEqual(result.status, ActionStatus.SUCCEEDED)
        payload = json.loads(result.stdout)
        self.assertEqual(payload.get("error"), "scope_denied")

    def test_passive_osint_flag_allows_free_text(self) -> None:
        scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[80],
            allow_passive_osint=True,
        )
        task = self.app.control.create_task("OSINT2", "free text", scope)
        tid = task["task_id"]
        self.app.control.set_task_status(tid, TaskStatus.RUNNING)
        result = self.app.broker.submit(
            _proposal(tid, "shodan_search", {"query": "apache"}, "osint_flag_1")
        )
        payload = json.loads(result.stdout)
        self.assertEqual(payload.get("error"), "missing_api_key")

    def test_api_key_vault_route(self) -> None:
        srv = WebConsoleServer(self.app, host="127.0.0.1", port=0)
        host, port = srv.start(blocking=False)
        try:
            import urllib.request

            base = f"http://{host}:{port}"
            req = urllib.request.Request(
                base + "/api/osint/keys",
                data=json.dumps({"provider": "shodan", "key": "shodan-secret-key-123456", "rpm": 12}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                created = json.loads(resp.read().decode())
            self.assertEqual(created["provider"], "shodan")
            self.assertNotIn("shodan-secret-key-123456", json.dumps(created))
            with urllib.request.urlopen(base + "/api/osint/keys", timeout=10) as resp:
                listed = json.loads(resp.read().decode())
            rows = {r["provider"]: r for r in listed["providers"]}
            self.assertIn("shodan", rows)
            self.assertNotIn("shodan-secret-key-123456", json.dumps(listed))
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
