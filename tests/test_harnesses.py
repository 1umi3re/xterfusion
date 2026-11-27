"""Unit tests for S11 (Pluggable Agent Harnesses: native, pi, dsh, claude)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.control import ApprovalEngine, BudgetConfig, BudgetManager, ControlPlane
from xterfusion.execution import LocalSandboxChannel, ToolBroker
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.harnesses import (
    ClaudeHarness,
    DSHHarness,
    HarnessConfig,
    HarnessContext,
    HarnessRegistry,
    NativeHarness,
    PiHarness,
    extract_json_payload,
)
from xterfusion.harnesses.external import SubprocessRunResult
from xterfusion.models import (
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
)
from xterfusion.runtime import ContextGovernor, DeterministicRuleProvider
from xterfusion.storage import EvidenceStore, StateStore


class TestAgentHarnesses(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store)
        self.budget = BudgetManager(self.store, BudgetConfig())
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )
        self.channel = LocalSandboxChannel(self.root / "sandbox")
        self.channel.register_tool(
            "http_probe",
            lambda p, s, r: (
                0,
                json.dumps(
                    {
                        "url": f"http://{p.target}:{p.port}{p.params.get('path', '/')}",
                        "status_code": 200,
                        "body": "DB_PASS=harness_secret_42 FLAG{HARNESS_OK}",
                    }
                ),
                "",
            ),
        )
        self.broker = ToolBroker(
            self.store, self.evidence, self.control, self.approval, self.budget, self.channel
        )
        self.context = ContextGovernor(self.store, self.exp, debounce_sec=0.0)
        self.scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[19090],
            forbidden_targets=["10.99.0.1"],
        )
        self.task = self.control.create_task("Harness Suite", "Test 4 harnesses", self.scope)
        self.task_id = self.task["task_id"]
        self.control.set_task_status(self.task_id, TaskStatus.RUNNING)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _make_ctx(self, intent_label: str) -> HarnessContext:
        intent = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.INTENT,
            title=intent_label,
            summary="Test intent",
            created_by="planner_agent",
        )
        return HarnessContext(
            task_id=self.task_id,
            intent_id=intent.node_id,
            worker_id=f"w_{intent_label}",
            title=intent_label,
            summary="Probe target",
            action_kind="web_recon",
            params={"target": "127.0.0.1", "port": 19090, "paths": ["/.env"]},
            scope_policy=self.scope,
        )

    def test_extract_json_payload_handles_claude_and_pi_formats(self) -> None:
        # Claude Code `--output-format json` wrapper
        claude_raw = json.dumps(
            {
                "type": "result",
                "total_cost_usd": 0.012,
                "usage": {"input_tokens": 300, "output_tokens": 100},
                "result": '```json\n{"actions": [{"tool_name": "http_probe", "target": "127.0.0.1"}]}\n```',
            }
        )
        parsed_claude = extract_json_payload(claude_raw)
        self.assertIsNotNone(parsed_claude)
        assert parsed_claude is not None
        self.assertEqual(parsed_claude["actions"][0]["target"], "127.0.0.1")
        self.assertAlmostEqual(parsed_claude["_harness_meta"]["cost_usd"], 0.012)

        # Pi `--mode json` JSONL event stream
        pi_jsonl = "\n".join(
            [
                json.dumps({"type": "session_start"}),
                json.dumps(
                    {
                        "type": "message_end",
                        "message": {
                            "role": "assistant",
                            "usage": {"input_tokens": 210, "output_tokens": 80},
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(
                                        {"actions": [{"tool_name": "http_probe", "target": "127.0.0.1"}]}
                                    ),
                                }
                            ],
                        },
                    }
                ),
            ]
        )
        parsed_pi = extract_json_payload(pi_jsonl)
        self.assertIsNotNone(parsed_pi)
        assert parsed_pi is not None
        self.assertEqual(parsed_pi["actions"][0]["tool_name"], "http_probe")

    def test_all_four_harnesses_execute_and_respect_tool_broker_scope_gate(self) -> None:
        bridge_plan = {
            "actions": [
                {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": 19090,
                    "params": {"method": "GET", "path": "/.env"},
                    "rationale": "Authorized probe",
                    "estimated_impact": "low",
                },
                {
                    # Out-of-scope action proposed by external harness MUST be blocked by ToolBroker!
                    "tool_name": "http_probe",
                    "target": "10.99.0.1",
                    "port": 19090,
                    "params": {"method": "GET", "path": "/"},
                    "rationale": "Forbidden gateway attempt",
                    "estimated_impact": "low",
                },
            ],
            "observations": [{"asset_type": "subdomain", "value": "api.corp.local"}],
            "candidate_findings": [
                {
                    "title": "Exposed secret",
                    "summary": "Found /.env secret",
                    "expected_substring": "FLAG{HARNESS_OK}",
                }
            ],
            "open_leads": ["Verify finding via IndependentVerifier"],
        }

        captured_calls: dict[str, tuple[list[str], dict[str, str]]] = {}

        def make_runner(name: str, formatter):
            def runner(argv, cwd, env, timeout_sec):
                captured_calls[name] = (argv, env)
                return SubprocessRunResult(0, formatter(bridge_plan), "", 15)

            return runner

        native = NativeHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            DeterministicRuleProvider(),
        )
        pi = PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(name="pi", binary_path="/usr/bin/pi", provider="openai", model="gpt-4o"),
            command_runner=make_runner(
                "pi",
                lambda p: json.dumps(
                    {"type": "message_end", "message": {"content": [{"type": "text", "text": json.dumps(p)}]}}
                ),
            ),
        )
        dsh = DSHHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="dsh",
                binary_path="/usr/bin/dsh",
                profile="headless",
                patch_paths=["./overlay.yml"],
            ),
            command_runner=make_runner("dsh", lambda p: json.dumps(p)),
        )
        claude = ClaudeHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="claude",
                binary_path="/usr/bin/claude",
                mode="cli",
                model="claude-sonnet-4-5",
                max_turns=4,
            ),
            command_runner=make_runner(
                "claude",
                lambda p: json.dumps({"type": "result", "total_cost_usd": 0.01, "result": json.dumps(p)}),
            ),
        )

        registry = HarnessRegistry()
        for h in (native, pi, dsh, claude):
            registry.register(h)
        self.assertEqual(registry.list_names(), ["claude", "dsh", "native", "pi"])

        for hname in ("native", "pi", "dsh", "claude"):
            h = registry.get(hname)
            res = h.execute_intent(self._make_ctx(hname))
            self.assertEqual(res.error, "", msg=f"{hname} failed: {res.error}")
            self.assertGreaterEqual(len(res.fact_ids), 1)
            self.assertGreaterEqual(len(res.finding_ids), 1)
            # Every finding submitted by any harness MUST remain CANDIDATE (never self-verified!)
            fnode = self.exp.get_node(res.finding_ids[0])
            assert fnode is not None
            self.assertEqual(fnode.status, NodeStatus.CANDIDATE)

        # Verify CLI argv & isolated DSH_HOME for external harnesses
        self.assertIn("--mode", captured_calls["pi"][0])
        self.assertIn("--profile", captured_calls["dsh"][0])
        self.assertIn("DSH_HOME", captured_calls["dsh"][1])
        self.assertIn("--output-format", captured_calls["claude"][0])

        # Verify 0 unauthorized executions across ALL 4 harnesses (10.99.0.1 was blocked every time!)
        self.assertEqual(self.channel.unauthorized_execution_count(), 0)

    def test_extract_http_surface_parses_forms_links_scripts_and_credentials(self) -> None:
        from xterfusion.execution.sandbox import extract_http_surface

        sample_html = """
        <html>
        <body>
            <p>Demo account: Username: demo, Password: demo</p>
            <p>Call with username querystring parameter to test.</p>
            <!-- <a href="/hint">Hint</a> -->
            <form action="/token" method="post">
                <input type="text" name="username" value="">
                <input type="password" name="password" value="">
                <input type="hidden" name="isAdmin" value="false">
            </form>
            <script>
                fetch('/jobs', { method: 'POST', body: JSON.stringify({ job_type: 'private' }) });
            </script>
        </body>
        </html>
        """
        surf = extract_http_surface(sample_html, "/")
        self.assertIn("/hint", surf["links"])
        self.assertEqual(len(surf["forms"]), 1)
        self.assertEqual(surf["forms"][0]["action"], "/token")
        self.assertEqual(len(surf["forms"][0]["inputs"]), 3)
        self.assertEqual(surf["credential_hints"], [{"username": "demo", "password": "demo"}])
        self.assertIn("username", surf["query_param_hints"])
        self.assertEqual(surf["script_endpoints"][0]["path"], "/jobs")


if __name__ == "__main__":
    unittest.main()
