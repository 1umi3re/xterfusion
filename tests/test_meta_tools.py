"""Tests for catalog meta-tools (tool_search / tool_help) and the compact tool index."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.execution.channels import ChannelRouter
from xterfusion.execution.sandbox import ChannelExecutionOutput, ExecutionChannel
from xterfusion.execution.tools_spec import (
    DEFAULT_TOOL_SPECS,
    META_TOOLS,
    ToolRegistry,
    render_tool_index,
)
from xterfusion.harnesses.base import HarnessContext, build_harness_bridge_prompt
from xterfusion.models import ActionProposal, ActionStatus, ScopePolicy, TaskStatus
from xterfusion.storage import StateStore
from xterfusion.toolpacks import AdapterCatalog, sync_adapters


class _StubChannel(ExecutionChannel):
    def execute(self, action_id, proposal, effective_scope):
        return ChannelExecutionOutput(exit_code=0, stdout="stub", stderr="", duration_ms=1)


def _proposal(tool: str, target: str = "workspace://local", params: dict | None = None) -> ActionProposal:
    return ActionProposal(
        task_id="task_test",
        intent_id="int_test",
        worker_id="worker_test",
        tool_name=tool,
        target=target,
        params=dict(params or {}),
        rationale="catalog meta query",
        estimated_impact="low",
        idempotency_key=f"idem_{tool}_{target}",
        timeout_sec=10.0,
    )


class TestMetaSpecs(unittest.TestCase):
    def test_meta_specs_seeded_and_allowed(self) -> None:
        names = {s["tool_name"] for s in DEFAULT_TOOL_SPECS}
        self.assertTrue({"tool_search", "tool_help"}.issubset(names))
        self.assertTrue({"tool_search", "tool_help"}.issubset(META_TOOLS))
        for spec in DEFAULT_TOOL_SPECS:
            if spec["tool_name"] in META_TOOLS:
                self.assertIn(spec["default_decision"], ("allow", "ask"))
                self.assertIn(spec["risk_level"], ("low", "medium"))
        waive = next(s for s in DEFAULT_TOOL_SPECS if s["tool_name"] == "cleanup_waive")
        self.assertEqual(waive["default_decision"], "ask")
        self.assertEqual(waive["risk_level"], "medium")

    def test_tool_index_is_compact_and_adapter_only(self) -> None:
        index = render_tool_index(
            [
                {"tool_name": "nmap", "category": "network", "risk_level": "medium", "description": "port scan", "source": "adapter", "enabled": True},
                {"tool_name": "http_probe", "category": "web", "risk_level": "low", "description": "builtin", "source": "builtin", "enabled": True},
                {"tool_name": "disabled_tool", "category": "web", "risk_level": "low", "description": "x", "source": "adapter", "enabled": False},
            ]
        )
        self.assertIn("nmap", index)
        self.assertNotIn("http_probe", index)
        self.assertNotIn("disabled_tool", index)
        self.assertLessEqual(len(index), 6000)

    def test_bridge_prompt_contains_index_and_discovery_rule(self) -> None:
        ctx = HarnessContext(
            task_id="t1",
            intent_id="i1",
            worker_id="w1",
            title="recon",
            summary="scan",
            action_kind="recon",
            params={},
            scope_policy=ScopePolicy(allowed_domains=["corp.local"]),
        )
        prompt = build_harness_bridge_prompt(ctx, history=[], turn_index=0, tool_index="- nmap [network/medium]: port scan")
        payload = json.loads(prompt.split("\n", 1)[1])
        self.assertIn("nmap", payload["tool_index"])
        rules = "\n".join(payload["rules"])
        self.assertIn("tool_search", rules)
        self.assertIn("tool_help", rules)
        self.assertIn("tool_search", payload["required_json_response_schema"]["actions"][0]["tool_name"])


class TestChannelRouterMetaTools(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        self.registry = ToolRegistry(self.store)
        self.catalog = AdapterCatalog.load()
        sync_adapters(self.catalog, self.registry, self.store)
        self.router = ChannelRouter(self.store, _StubChannel())

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_tool_search_by_name(self) -> None:
        out = self.router.execute(
            "act_search",
            _proposal("tool_search", params={"query": "nmap"}),
            ScopePolicy(),
        )
        self.assertEqual(out.exit_code, 0)
        payload = json.loads(out.stdout)
        names = [t["tool_name"] for t in payload["tools"]]
        self.assertIn("nmap", names)
        nmap = next(t for t in payload["tools"] if t["tool_name"] == "nmap")
        self.assertNotIn("target", nmap["required"])
        self.assertIn("ports", nmap["optional"])
        self.assertEqual(nmap["source"], "adapter")

    def test_tool_search_by_description_and_category(self) -> None:
        out = self.router.execute(
            "act_search2",
            _proposal("tool_search", params={"query": "sql", "category": "web"}),
            ScopePolicy(),
        )
        payload = json.loads(out.stdout)
        names = [t["tool_name"] for t in payload["tools"]]
        self.assertIn("sqlmap", names)
        self.assertTrue(all(t["category"] == "web" for t in payload["tools"]))

    def test_tool_search_limit(self) -> None:
        out = self.router.execute(
            "act_search3",
            _proposal("tool_search", params={"query": "scan", "limit": 3}),
            ScopePolicy(),
        )
        payload = json.loads(out.stdout)
        self.assertLessEqual(payload["returned"], 3)

    def test_tool_search_requires_query(self) -> None:
        out = self.router.execute(
            "act_search4", _proposal("tool_search", params={}), ScopePolicy()
        )
        self.assertEqual(out.exit_code, 1)
        self.assertIn("query", out.stdout)

    def test_tool_help_full_contract(self) -> None:
        out = self.router.execute(
            "act_help",
            _proposal("tool_help", params={"tool_name": "nmap"}),
            ScopePolicy(),
        )
        payload = json.loads(out.stdout)
        self.assertEqual(payload["tool_name"], "nmap")
        self.assertEqual(payload["allowed_channels"], ["docker"])
        self.assertEqual(payload["execution_mode"], "background")
        self.assertNotIn("target", payload["param_schema"]["required"])
        self.assertIn("ports", payload["param_schema"]["optional"])
        self.assertTrue(payload["install_hint"])

    def test_tool_help_unknown(self) -> None:
        out = self.router.execute(
            "act_help2",
            _proposal("tool_help", params={"tool_name": "does_not_exist"}),
            ScopePolicy(),
        )
        self.assertEqual(out.exit_code, 1)
        self.assertIn("Unknown tool", out.stdout)

    def test_meta_tools_are_listed_by_search(self) -> None:
        out = self.router.execute(
            "act_meta",
            _proposal("tool_search", params={"query": "tool_help"}),
            ScopePolicy(),
        )
        payload = json.loads(out.stdout)
        self.assertIn("tool_help", [t["tool_name"] for t in payload["tools"]])


class TestBrokerMetaBypass(unittest.TestCase):
    def test_meta_tool_runs_without_target_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = XterFusionApp(Path(tmp) / "data", proxy_port=0)
            try:
                scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
                task = app.control.create_task("Meta", "look up tools", scope)
                tid = task["task_id"]
                app.control.set_task_status(tid, TaskStatus.RUNNING)
                result = app.broker.submit(
                    ActionProposal(
                        task_id=tid,
                        intent_id="int_meta",
                        worker_id="w_meta",
                        tool_name="tool_search",
                        # deliberately out-of-scope: meta tools are targetless catalog queries
                        target="workspace://local",
                        params={"query": "nmap"},
                        rationale="discover the nmap adapter",
                        estimated_impact="low",
                        idempotency_key="meta_search_1",
                    )
                )
                self.assertEqual(result.status, ActionStatus.SUCCEEDED, result.reason)
                payload = json.loads(result.stdout)
                self.assertIn("nmap", [t["tool_name"] for t in payload["tools"]])
                self.assertTrue(result.evidence_hash)
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
