"""Unit tests for S11 (Pluggable Agent Harnesses: native, pi, dsh, claude)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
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
    HarnessResult,
    NativeHarness,
    PiHarness,
    extract_json_payload,
)
from xterfusion.harnesses.base import (
    SessionPolicy,
    build_harness_bridge_prompt,
    infer_stop_reason,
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
                sdk_python="/usr/bin/python3",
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

        turn_rows = self.store.fetchall(
            "SELECT * FROM harness_turns WHERE task_id=?", (self.task_id,)
        )
        self.assertGreaterEqual(len(turn_rows), 3)

        # Verify CLI argv & isolated DSH_HOME for external harnesses
        self.assertIn("--mode", captured_calls["pi"][0])
        self.assertIn("dsh_sdk_bridge.py", " ".join(captured_calls["dsh"][0]))
        self.assertIn("--session-id", captured_calls["dsh"][0])
        self.assertIn("DSH_HOME", captured_calls["dsh"][1])
        self.assertIn("--output-format", captured_calls["claude"][0])

        # Verify 0 unauthorized executions across ALL 4 harnesses (10.99.0.1 was blocked every time!)
        self.assertEqual(self.channel.unauthorized_execution_count(), 0)

    def test_pi_session_command_and_prompt_delta(self) -> None:
        harness = PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="pi",
                binary_path="/usr/bin/pi",
                provider="openai",
                model="gpt-4o",
                session_mode="intent",
            ),
        )
        ctx = self._make_ctx("session")
        cmd1 = harness.build_command("/usr/bin/pi", "first", ctx)
        cmd2 = harness.build_command("/usr/bin/pi", "second", ctx)
        self.assertIn("--session-id", cmd1)
        self.assertIn("--session-dir", cmd1)
        self.assertNotIn("--no-session", cmd1)
        self.assertEqual(
            cmd1[cmd1.index("--session-id") + 1],
            cmd2[cmd2.index("--session-id") + 1],
        )
        harness.config.session_mode = "stateless"
        cmd3 = harness.build_command("/usr/bin/pi", "third", ctx)
        self.assertIn("--no-session", cmd3)
        self.assertNotIn("--session-id", cmd3)

    def test_dsh_sdk_profile_uses_binding_without_key_on_disk(self) -> None:
        from xterfusion.harnesses.model_binding import HarnessModelBinding

        binding = HarnessModelBinding(
            profile_id="dsh-bind",
            provider_format="openai",
            model_id="deepseek/deepseek-v4.1-flash",
            base_url="https://zenmux.ai/api/v1",
            api_key="secret-dsh",
            context_window=200_000,
        )
        harness = DSHHarness(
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
                profile="sdk",
                sdk_python="/usr/bin/python3",
                model_binding=binding,
            ),
        )
        env = harness.build_env(self._make_ctx("dsh-bind"))
        self.assertEqual(env["ZENMUX_API_KEY"], "secret-dsh")
        self.assertEqual(env["DSH_HOME"], str(self.root / "sandbox" / ".dsh_home"))
        profile = self.root / "sandbox" / ".dsh_home" / "profiles" / "sdk"
        patch = (profile / "cordis.patch.yml").read_text()
        self.assertIn("deepseek/deepseek-v4.1-flash", patch)
        self.assertIn("ZENMUX_API_KEY", patch)
        self.assertNotIn("secret-dsh", patch)
        self.assertTrue((profile / "package.json").is_file())
        self.assertIn("dsh-sdk-app", (profile / "package.json").read_text())

    def test_claude_anthropic_binding_env_and_model(self) -> None:
        from xterfusion.harnesses.model_binding import HarnessModelBinding

        binding = HarnessModelBinding(
            profile_id="anth",
            provider_format="anthropic",
            model_id="claude-bound",
            base_url="https://anthropic.example",
            api_key="secret-anth",
            context_window=200_000,
        )
        harness = ClaudeHarness(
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
                session_mode="stateless",
                model_binding=binding,
            ),
        )
        ctx = self._make_ctx("claude-binding")
        env = harness.build_env(ctx)
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://anthropic.example")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "secret-anth")
        cmd = harness.build_command("/usr/bin/claude", "x", ctx)
        self.assertIn("--model", cmd)
        self.assertEqual(cmd[cmd.index("--model") + 1], "claude-bound")

    def test_claude_session_id_then_resume(self) -> None:
        harness = ClaudeHarness(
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
                session_mode="intent",
            ),
        )
        ctx = self._make_ctx("claude-session")
        ctx.session_turn = 0
        first = harness.build_command("/usr/bin/claude", "first", ctx)
        ctx.session_turn = 1
        second = harness.build_command("/usr/bin/claude", "second", ctx)
        self.assertIn("--session-id", first)
        self.assertNotIn("--resume", first)
        self.assertIn("--resume", second)

    def test_pi_cleanup_session_removes_matching_files(self) -> None:
        harness = PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="pi",
                binary_path="/usr/bin/pi",
                provider="openai",
                model="gpt-4o",
                session_mode="intent",
            ),
        )
        ctx = self._make_ctx("cleanup")
        sid = harness.session_id(ctx)
        session_dir = harness.session_dir()
        matching = session_dir / f"2026-01-01T00-00-00-000Z_{sid}.jsonl"
        other = session_dir / "other-session.jsonl"
        matching.write_text("{}")
        other.write_text("{}")
        harness.cleanup_session(ctx)
        self.assertFalse(matching.exists())
        self.assertTrue(other.exists())

    def test_bridge_enforces_task_action_limit_across_intents(self) -> None:
        plan = {
            "actions": [
                {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": 19090,
                    "params": {"method": "GET", "path": "/task-cap"},
                    "rationale": "Task cap probe",
                    "estimated_impact": "low",
                }
            ]
        }

        def runner(argv, cwd, env, timeout_sec):
            return SubprocessRunResult(0, json.dumps(plan), "", 1)

        harness = PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="pi",
                binary_path="/usr/bin/pi",
                provider="openai",
                model="gpt-4o",
                max_turns=1,
                max_actions_per_turn=8,
                max_actions_per_intent=20,
                max_actions_per_task=1,
                max_time_sec=5,
                timeout_sec=5,
            ),
            command_runner=runner,
        )
        ctx1 = self._make_ctx("taskcap-1")
        ctx1.params["paths"] = []
        first = harness.execute_intent(ctx1)
        self.assertEqual(len(first.completed_steps), 1)
        ctx2 = self._make_ctx("taskcap-2")
        ctx2.params["paths"] = []
        second = harness.execute_intent(ctx2)
        self.assertEqual(second.completed_steps, [])
        rows = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='harness_action_limit'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(rows), 1)

    def test_bridge_deduplicates_repeated_action_fingerprint(self) -> None:
        one = {
            "tool_name": "http_probe",
            "target": "127.0.0.1",
            "port": 19090,
            "params": {"method": "GET", "path": "/same"},
            "rationale": "Repeated probe",
            "estimated_impact": "low",
        }
        plan = {"actions": [dict(one) for _ in range(4)]}

        def runner(argv, cwd, env, timeout_sec):
            return SubprocessRunResult(0, json.dumps(plan), "", 1)

        harness = PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="pi",
                binary_path="/usr/bin/pi",
                provider="openai",
                model="gpt-4o",
                max_turns=1,
                max_actions_per_turn=8,
                max_actions_per_intent=20,
                max_time_sec=5,
                timeout_sec=5,
            ),
            command_runner=runner,
        )
        ctx = self._make_ctx("dedup")
        ctx.params["paths"] = []
        res = harness.execute_intent(ctx)
        self.assertEqual(res.error, "")
        self.assertEqual(len(res.completed_steps), 2)
        rows = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='harness_duplicate_action_skipped'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(rows), 1)

    def test_bridge_enforces_action_budget_per_turn_and_intent(self) -> None:
        plan = {
            "actions": [
                {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": 19090,
                    "params": {"method": "GET", "path": f"/probe-{i}"},
                    "rationale": "Authorized budget probe",
                    "estimated_impact": "low",
                }
                for i in range(8)
            ]
        }

        def runner(argv, cwd, env, timeout_sec):
            return SubprocessRunResult(0, json.dumps(plan), "", 1)

        harness = PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=HarnessConfig(
                name="pi",
                binary_path="/usr/bin/pi",
                model="gpt-4o",
                provider="openai",
                max_turns=4,
                max_actions_per_turn=2,
                max_actions_per_intent=3,
                max_time_sec=5,
                timeout_sec=5,
            ),
            command_runner=runner,
        )
        res = harness.execute_intent(self._make_ctx("budget"))
        self.assertEqual(res.error, "")
        self.assertEqual(len(res.completed_steps), 3)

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

    def test_extract_http_surface_keeps_visible_text_comments_and_chinese_test_credentials(self) -> None:
        from xterfusion.execution.sandbox import extract_http_surface

        html = '''
        <html><head><title>登录</title></head><body>
          <p>测试账号: employee / employee123</p>
          <!-- TODO: admin approval API /api/approve.php is temporarily open -->
        </body></html>
        '''
        surf = extract_http_surface(html, "/login.php")
        self.assertEqual(surf["title"], "登录")
        self.assertEqual(
            surf["credential_hints"], [{"username": "employee", "password": "employee123"}]
        )
        self.assertIn("admin approval API", surf["comments"][0])
        self.assertIn("/api/approve.php", surf["api_endpoints"])
        self.assertIn("测试账号", surf["visible_text"])

    def test_pi_fallback_model_registered_and_selectable(self) -> None:
        import json
        import tempfile
        from pathlib import Path as _Path

        from xterfusion.harnesses.model_binding import HarnessModelBinding

        binding = HarnessModelBinding(
            profile_id="fallback",
            provider_format="openai",
            model_id="primary/model",
            base_url="https://zenmux.ai/api/v1",
            api_key="secret",
            context_window=128_000,
        )
        with tempfile.TemporaryDirectory() as td:
            agent = _Path(td) / ".pi" / "agent"
            agent.mkdir(parents=True)
            PiHarness._apply_pi_provider(agent, binding, "fallback/model")
            models = json.loads((agent / "models.json").read_text())
            ids = [m["id"] for m in models["providers"]["zenmux"]["models"]]
            self.assertEqual(ids, ["primary/model", "fallback/model"])

            harness = PiHarness(
                self.store,
                self.assets,
                self.exp,
                self.broker,
                self.budget,
                self.context,
                self.root / "sandbox",
                config=HarnessConfig(
                    name="pi",
                    binary_path="/usr/bin/pi",
                    provider="openai",
                    model="primary/model",
                    fallback_model="fallback/model",
                    session_mode="stateless",
                ),
            )
            harness.config.model_binding = binding
            ctx = self._make_ctx("fallback")
            ctx.model_override = "fallback/model"
            cmd = harness.build_command("/usr/bin/pi", "x", ctx)
            self.assertEqual(cmd[cmd.index("--model") + 1], "fallback/model")

    def test_pi_zenmux_api_key_provider_is_registered_without_oauth(self) -> None:
        import json
        import tempfile
        from pathlib import Path as _Path

        from xterfusion.harnesses.external import PiHarness

        with tempfile.TemporaryDirectory() as td:
            agent = _Path(td) / ".pi" / "agent"
            agent.mkdir(parents=True)
            (agent / "settings.json").write_text(
                json.dumps(
                    {
                        "defaultProvider": "zai",
                        "packages": [
                            {"source": "npm:@zenmux/pi-zenmux-oauth"},
                            {"source": "npm:keep-me"},
                        ],
                    }
                )
            )
            (agent / "models.json").write_text(
                json.dumps({"providers": {"zai": {"baseUrl": "https://example.invalid"}}})
            )
            (agent / "auth.json").write_text(
                json.dumps(
                    {
                        "zenmux": {"type": "oauth", "access": "stale"},
                        "zai-coding-cn": {"type": "api_key", "key": "keep"},
                    }
                )
            )

            PiHarness._apply_zenmux_api_provider(agent)

            models = json.loads((agent / "models.json").read_text())
            provider = models["providers"]["zenmux"]
            self.assertEqual(provider["baseUrl"], "https://zenmux.ai/api/v1")
            self.assertEqual(provider["api"], "openai-completions")
            self.assertEqual(provider["apiKey"], "${XTERFUSION_HARNESS_API_KEY}")
            self.assertEqual(
                [m["id"] for m in provider["models"]],
                ["deepseek/deepseek-v4.1-flash"],
            )
            model_cfg = provider["models"][0]
            self.assertEqual(model_cfg["contextWindow"], 200_000)
            self.assertNotEqual(model_cfg["maxTokens"], 8192)
            self.assertEqual(model_cfg["maxTokens"], 200_000)
            settings = json.loads((agent / "settings.json").read_text())
            self.assertEqual(settings["defaultProvider"], "zenmux")
            self.assertEqual(settings["defaultModel"], "deepseek/deepseek-v4.1-flash")
            self.assertEqual(settings["packages"], [{"source": "npm:keep-me"}])
            auth = json.loads((agent / "auth.json").read_text())
            self.assertNotIn("zenmux", auth)
            self.assertIn("zai-coding-cn", auth)

    def test_harness_model_binding_context_floor_and_pi_translation(self) -> None:
        import json
        import tempfile
        from pathlib import Path as _Path

        from xterfusion.harnesses.model_binding import HarnessModelBinding

        row = {
            "profile_id": "p1",
            "provider_format": "openai",
            "model_id": "test/model",
            "base_url": "https://zenmux.ai/api/v1",
            "context_window_k": 64,
            "thinking_mode": "enabled",
            "thinking_effort": "low",
        }
        binding = HarnessModelBinding.from_profile_row(row, "secret-key", "profile")
        self.assertEqual(binding.context_window, 128_000)
        self.assertIsNone(binding.max_output_tokens)
        self.assertNotIn("secret-key", repr(binding))
        self.assertTrue(binding.has_credentials)

        known = HarnessModelBinding.from_profile_row(
            {
                "profile_id": "p2",
                "provider_format": "openai",
                "model_id": "deepseek/deepseek-v4.1-flash",
                "base_url": "https://zenmux.ai/api/v1",
                "context_window_k": 200,
            },
            "secret-key",
            "profile",
        )
        self.assertGreater(known.cost_input_per_million, 0)
        self.assertGreater(known.cost_output_per_million, 0)
        self.assertEqual(known.cost_source, "model_catalog")

        with tempfile.TemporaryDirectory() as td:
            agent = _Path(td) / ".pi" / "agent"
            agent.mkdir(parents=True)
            PiHarness._apply_pi_provider(agent, binding)
            models = json.loads((agent / "models.json").read_text())
            cfg = models["providers"]["zenmux"]["models"][0]
            self.assertEqual(cfg["id"], "test/model")
            self.assertEqual(cfg["contextWindow"], 128_000)
            self.assertEqual(cfg["maxTokens"], 128_000)
            self.assertNotEqual(cfg["maxTokens"], 8192)
            self.assertEqual(
                models["providers"]["zenmux"]["apiKey"],
                "${XTERFUSION_HARNESS_API_KEY}",
            )

    def test_decode_http_body_handles_gzip_json(self) -> None:
        import gzip
        import json

        from xterfusion.execution.sandbox import _decode_http_body

        payload = json.dumps({"vertices": [{"id": "1", "flag": "flag{compressed}"}]}).encode()
        decoded = _decode_http_body(
            gzip.compress(payload),
            {"Content-Encoding": "gzip", "Content-Type": "application/json; charset=utf-8"},
        )
        self.assertIn("flag{compressed}", decoded)
        self.assertNotIn("\ufffd", decoded)



    # ------------------------------------------------ reliability & budget API
    def _make_pi(self, *, config: HarnessConfig | None = None, runner=None) -> PiHarness:
        cfg = config or HarnessConfig(
            name="pi",
            binary_path="/usr/bin/pi",
            provider="openai",
            model="gpt-4o",
            max_turns=1,
            max_actions_per_turn=8,
            max_actions_per_intent=20,
            max_time_sec=60,
            timeout_sec=5,
            transient_retry_base_delay_sec=0.0,
        )
        return PiHarness(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.root / "sandbox",
            config=cfg,
            command_runner=runner,
        )

    def _plan_result(self, path: str = "/budget") -> str:
        return json.dumps(
            {
                "actions": [
                    {
                        "tool_name": "http_probe",
                        "target": "127.0.0.1",
                        "port": 19090,
                        "params": {"method": "GET", "path": path},
                        "rationale": "budget test probe",
                        "estimated_impact": "low",
                    }
                ]
            }
        )

    def test_effective_command_timeout_adaptive_and_clamped(self) -> None:
        harness = self._make_pi(
            config=HarnessConfig(
                name="pi",
                binary_path="/usr/bin/pi",
                max_actions_per_turn=8,
                max_actions_per_intent=20,
                timeout_sec=60,
            )
        )
        ctx = self._make_ctx("timeout-adapt")
        self.assertEqual(harness._effective_command_timeout(ctx, 1000.0, 0), 156.0)
        self.assertEqual(harness._effective_command_timeout(ctx, 20.0, 0), 20.0)
        self.assertLessEqual(harness._effective_command_timeout(ctx, 1000.0, 1), 180.0)
        self.assertGreater(
            harness._effective_command_timeout(ctx, 1000.0, 1),
            harness._effective_command_timeout(ctx, 1000.0, 0),
        )
        self.assertGreaterEqual(harness._effective_command_timeout(ctx, 1000.0, 0), 60.0)

    def test_bridge_retries_transient_ssl_failure_same_session(self) -> None:
        calls: list[list[str]] = []
        sleeps: list[float] = []

        def runner(argv, cwd, env, timeout_sec):
            calls.append(list(argv))
            if len(calls) == 1:
                return SubprocessRunResult(1, "", "SSL: UNEXPECTED_EOF_WHILE_READING", 1)
            return SubprocessRunResult(0, self._plan_result(), "", 1)

        harness = self._make_pi(runner=runner)
        harness.sleeper = lambda delay: sleeps.append(delay)
        ctx = self._make_ctx("retry-ssl")
        ctx.params["paths"] = []
        result = harness.execute_intent(ctx)
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(result.stop_reason, "hard_error")
        self.assertGreaterEqual(result.retry_count, 1)
        # same Pi session id on retry
        sid_a = calls[0][calls[0].index("--session-id") + 1]
        sid_b = calls[1][calls[1].index("--session-id") + 1]
        self.assertEqual(sid_a, sid_b)
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='harness_transient_retry'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)

    def test_bridge_does_not_retry_terminal_failure(self) -> None:
        calls = {"n": 0}

        def runner(argv, cwd, env, timeout_sec):
            calls["n"] += 1
            return SubprocessRunResult(1, "", "unknown option --bogus", 1)

        harness = self._make_pi(runner=runner)
        harness.sleeper = lambda delay: None
        ctx = self._make_ctx("retry-terminal")
        ctx.params["paths"] = []
        result = harness.execute_intent(ctx)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(result.stop_reason, "hard_error")

    def test_bridge_timeout_retried_once_with_larger_timeout(self) -> None:
        timeouts: list[float] = []

        def runner(argv, cwd, env, timeout_sec):
            timeouts.append(float(timeout_sec))
            if len(timeouts) == 1:
                raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout_sec)
            return SubprocessRunResult(0, self._plan_result(), "", 1)

        harness = self._make_pi(runner=runner)
        harness.sleeper = lambda delay: None
        ctx = self._make_ctx("retry-timeout")
        ctx.params["paths"] = []
        result = harness.execute_intent(ctx)
        self.assertEqual(len(timeouts), 2)
        self.assertGreater(timeouts[1], timeouts[0])
        self.assertNotEqual(result.stop_reason, "timeout")

    def test_prompt_exposes_remaining_budget(self) -> None:
        ctx = self._make_ctx("prompt-budget")
        ctx.remaining_budget = {
            "remaining_actions": 3,
            "remaining_wall_sec": 42.0,
            "exhausted": False,
        }
        prompt = build_harness_bridge_prompt(ctx, history=[])
        self.assertIn("remaining_budget", prompt)
        self.assertIn('"remaining_actions": 3', prompt)
        self.assertIn("do not plan more actions than remain", prompt)

    def test_stop_reason_inference_legacy_and_budget(self) -> None:
        legacy_error = HarnessResult(harness_name="pi", intent_id="i", worker_id="w", error="boom")
        self.assertEqual(infer_stop_reason(legacy_error), "hard_error")
        silent = HarnessResult(harness_name="pi", intent_id="i", worker_id="w")
        self.assertEqual(infer_stop_reason(silent), "unknown")
        budget = HarnessResult(
            harness_name="pi", intent_id="i", worker_id="w", stop_reason="budget_exhausted"
        )
        self.assertEqual(infer_stop_reason(budget), "budget_exhausted")

    def test_session_policy_recommends_task_for_multi_flag_ctf(self) -> None:
        multi = {"parsed_goal": {"ctf_meta": {"is_tsecbench_task": True, "flag_count": 4}}}
        single = {"parsed_goal": {"ctf_meta": {"is_tsecbench_task": True, "flag_count": 1}}}
        self.assertEqual(SessionPolicy.recommend(multi).mode, "task")
        self.assertEqual(SessionPolicy.recommend(single).mode, "intent")
        self.assertEqual(SessionPolicy.recommend(None).mode, "intent")

    def test_task_session_mode_reuses_session_across_intents(self) -> None:
        harness = self._make_pi(config=HarnessConfig(name="pi", binary_path="/usr/bin/pi", session_mode="intent"))
        ctx1 = self._make_ctx("sess-task-1")
        ctx2 = self._make_ctx("sess-task-2")
        intent_ids = {harness.session_id(ctx1), harness.session_id(ctx2)}
        self.assertEqual(len(intent_ids), 2)  # intent mode is per intent
        ctx1.session_mode_override = "task"
        ctx2.session_mode_override = "task"
        self.assertEqual(harness.session_id(ctx1), harness.session_id(ctx2))
        self.assertEqual(harness.session_id(ctx1), f"xf-{self.task_id}")

    def test_bridge_retry_reuses_claude_resume_command(self) -> None:
        calls: list[list[str]] = []

        def runner(argv, cwd, env, timeout_sec):
            calls.append(list(argv))
            if len(calls) == 1:
                return SubprocessRunResult(1, "", "RemoteDisconnected: Remote end closed", 1)
            return SubprocessRunResult(0, self._plan_result("/claude"), "", 1)

        harness = ClaudeHarness(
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
                max_turns=1,
                max_actions_per_turn=8,
                max_actions_per_intent=20,
                max_time_sec=60,
                timeout_sec=5,
                transient_retry_base_delay_sec=0.0,
            ),
            command_runner=runner,
        )
        harness.sleeper = lambda delay: None
        ctx = self._make_ctx("claude-retry")
        ctx.params["paths"] = []
        harness.execute_intent(ctx)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])  # same session/turn command reused on retry



    # ------------------------------------------------ focused evidence fixtures
    def test_a07_style_fallback_cannot_exceed_task_action_cap(self) -> None:
        """Regression for the observed 107 action rows: every intent/fallback shares the cap."""
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET max_actions = 4, actions_used = 0 WHERE task_id=?",
            (self.task_id,),
        )

        calls = {"n": 0}

        def runner(argv, cwd, env, timeout_sec):
            calls["n"] += 1
            return SubprocessRunResult(
                0,
                json.dumps(
                    {
                        "actions": [
                            {
                                "tool_name": "http_probe",
                                "target": "127.0.0.1",
                                "port": 19090,
                                "params": {"method": "GET", "path": f"/cap-{calls['n']}-{idx}"},
                                "rationale": "cap regression",
                                "estimated_impact": "low",
                            }
                            for idx in range(3)
                        ]
                    }
                ),
                "",
                1,
            )

        harness = self._make_pi(runner=runner)
        total_admitted = 0
        for intent_idx in range(3):
            ctx = self._make_ctx(f"a07-style-cap-{intent_idx}")
            ctx.params["paths"] = []
            harness.execute_intent(ctx)
            snapshot = self.budget.snapshot(self.task_id)
            total_admitted = snapshot.actions_used
            if snapshot.remaining_actions == 0:
                break
        # a-07 had 107 rows (100 succeeded + 7 denied); the ledger admits exactly its cap.
        self.assertEqual(total_admitted, 4)
        rows = self.store.fetchall("SELECT status FROM actions WHERE task_id=?", (self.task_id,))
        admitted = [r for r in rows if r["status"] != "denied"]
        self.assertEqual(len(admitted), 4)
        snapshot = self.budget.snapshot(self.task_id)
        self.assertTrue(snapshot.exhausted)
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='budget_exhausted'",
            (self.task_id,),
        )
        self.assertEqual(len(audits), 1)

    def test_b02_style_wall_exhaustion_is_positive_and_stops_immediately(self) -> None:
        import time as _time

        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET started_epoch = ? WHERE task_id=?",
            (_time.time() - 610.0, self.task_id),
        )
        calls = {"n": 0}

        def runner(argv, cwd, env, timeout_sec):
            calls["n"] += 1
            return SubprocessRunResult(0, self._plan_result(), "", 1)

        harness = self._make_pi(runner=runner)
        ctx = self._make_ctx("b02-style-wall")
        ctx.params["paths"] = []
        result = harness.execute_intent(ctx)
        self.assertEqual(result.stop_reason, "budget_exhausted")
        self.assertEqual(calls["n"], 0)  # no subprocess launched once wall is spent
        rows = self.store.fetchall("SELECT status FROM actions WHERE task_id=?", (self.task_id,))
        self.assertEqual([r for r in rows if r["status"] != "denied"], [])
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='budget_exhausted'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)
        payload = json.loads(audits[-1]["payload_json"])
        self.assertEqual(payload["dimension"], "wall_time")
        self.assertGreaterEqual(float(payload["elapsed_sec"]), 600.0)
        time_limit_events = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='harness_time_limit'",
            (self.task_id,),
        )
        for event in time_limit_events:
            self.assertGreaterEqual(float(json.loads(event["payload_json"])["max_time_sec"]), 0.0)


if __name__ == "__main__":
    unittest.main()
