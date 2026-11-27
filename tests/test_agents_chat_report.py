"""Regression tests: runtime-effective Agent configs, real LLM chat, task report export.

These pin the "every tab/function must really do something" contract:
- Editing a builtin Agent prompt/tool allow-list changes the next runtime LLM call.
- The chat tab performs a real provider call grounded in live context and stores
  thinking/token/cost metadata (no canned template replies).
- The task report is generated deterministically from dual-graph + SHA-256 evidence
  + audit chain and is downloadable as JSON/Markdown/HTML.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.eval.task_report import TaskReportBuilder
from xterfusion.harnesses.base import HarnessContext
from xterfusion.models import (
    EvidenceStrength,
    EvidenceMeta,
    ExplorationNodeType,
    ModelTier,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
    utc_now_iso,
)
from xterfusion.runtime.llm import LLMProvider, LLMResponse


class _RecordingProvider(LLMProvider):
    """Captures prompts and returns schema-valid JSON per role."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def complete_json(self, role, system_prompt, user_payload, tier=ModelTier.STANDARD):
        self.calls.append({"role": role, "system_prompt": system_prompt, "payload": user_payload})
        if role == "goal_agent":
            scope = (user_payload or {}).get("scope") or {}
            target = (scope.get("allowed_hosts") or ["127.0.0.1"])[0]
            port = (scope.get("allowed_ports") or [80])[0]
            parsed = {
                "objective": "recording-provider objective",
                "success_criteria": ["map"],
                "initial_todos": [
                    {
                        "key": "recon",
                        "title": "Map surface",
                        "intent_template": {
                            "action_kind": "web_recon",
                            "target": target,
                            "port": port,
                            "paths": ["/"],
                        },
                    }
                ],
            }
        elif role == "planner_agent":
            parsed = {"intents": []}
        else:
            parsed = {"done": True, "actions": []}
        return LLMResponse(
            content=json.dumps(parsed),
            parsed_json=parsed,
            model_name="recording-model",
            tier=tier,
            tokens_in=11,
            tokens_out=7,
            cost_usd=0.0,
            duration_ms=2,
        )


class _ChatStubHandler(BaseHTTPRequestHandler):
    requests: list[dict] = []

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).requests.append(body)
        content = "STUB-CHAT-REPLY: grounded answer about the live context."
        payload = {
            "choices": [{"message": {"content": content, "reasoning": "stub reasoning chain"}}],
            "usage": {"prompt_tokens": 21, "completion_tokens": 9},
            "model": body.get("model", "stub-model"),
            "usage_cost": 0.0001,
        }
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class _ChatStubServer:
    def __init__(self) -> None:
        _ChatStubHandler.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _ChatStubHandler)
        self.host, self.port = self.server.server_address
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


class AgentRuntimeConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_agent_runtime_")
        self.provider = _RecordingProvider()
        self.app = XterFusionApp(
            Path(self.tmp.name) / "data",
            harness_name="native",
            llm_provider=self.provider,
            proxy_port=0,
        )

    def tearDown(self) -> None:
        self.app.close()
        self.tmp.cleanup()

    def test_edited_goal_agent_prompt_reaches_runtime_llm_call(self) -> None:
        agent = self.app.agent_config.get("goals")
        self.assertIsNotNone(agent)
        marker = "RUNTIME-PROMPT-MARKER: only authorized localhost scope."
        self.app.agent_config.update(agent["agent_id"], {"system_prompt": marker})

        task = self.app.control.create_task(
            name="Prompt runtime test",
            raw_goal="Authorized localhost goal-probe validation.",
            scope=ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[8099]),
        )
        self.app.goal_agent.decompose(task["task_id"])
        goal_calls = [c for c in self.provider.calls if c["role"] == "goal_agent"]
        self.assertTrue(goal_calls)
        self.assertIn(marker, goal_calls[-1]["system_prompt"])

        # Reset restores the canonical default prompt (not the edited marker).
        self.app.agent_config.reset(agent["agent_id"])
        task2 = self.app.control.create_task(
            name="Prompt reset test",
            raw_goal="Authorized localhost goal-probe validation #2.",
            scope=ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[8099]),
        )
        self.app.goal_agent.decompose(task2["task_id"])
        goal_calls = [c for c in self.provider.calls if c["role"] == "goal_agent"]
        self.assertNotIn(marker, goal_calls[-1]["system_prompt"])

    def test_worker_tool_allowlist_blocks_dispatch(self) -> None:
        worker_agent = self.app.agent_config.get("worker")
        self.assertEqual(worker_agent["tools"], ["*"])
        self.app.agent_config.update(worker_agent["agent_id"], {"tools": ["http_probe"]})

        task = self.app.control.create_task(
            name="Allowlist test",
            raw_goal="Authorized localhost tool allowlist validation.",
            scope=ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[8099]),
        )
        self.app.control.set_task_status(
            task["task_id"], TaskStatus.RUNNING, reason="test", actor="test"
        )
        harness = self.app.harnesses.get("native")
        ctx = HarnessContext(
            task_id=task["task_id"],
            intent_id="intent_allowlist",
            worker_id="worker_allowlist",
            title="Allowlist probe",
            summary="Allowlist probe",
            action_kind="web_recon",
            params={"target": "127.0.0.1", "port": 8099},
            scope_policy=task["scope"],
        )
        out = harness._apply_structured_plan(
            ctx,
            {
                "actions": [
                    {
                        "tool_name": "dns_enum",
                        "target": "127.0.0.1",
                        "params": {"candidates": ["a.local"]},
                        "rationale": "blocked by agent allowlist",
                    }
                ]
            },
        )
        self.assertIn("blocked_by_agent_policy", " ".join(out["completed_steps"]))
        blocked_events = [
            e
            for e in self.app.store.get_audit_events(task["task_id"], limit=50)
            if e["event_type"] == "action_blocked_agent_tool_policy"
        ]
        self.assertTrue(blocked_events)

        # Wildcard allows the same tool through the broker gate (it may still be
        # rejected by scope/approval, but it must no longer be blocked by policy).
        self.app.agent_config.update(worker_agent["agent_id"], {"tools": ["*"]})
        out2 = harness._apply_structured_plan(
            ctx,
            {
                "actions": [
                    {
                        "tool_name": "dns_enum",
                        "target": "127.0.0.1",
                        "params": {"candidates": ["a.local"]},
                        "rationale": "allowed by wildcard allowlist",
                    }
                ]
            },
        )
        self.assertNotIn("blocked_by_agent_policy", " ".join(out2["completed_steps"]))


class ChatAndReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_chat_runtime_")
        self.stub = _ChatStubServer()
        self.app = XterFusionApp(
            Path(self.tmp.name) / "data", harness_name="native", proxy_port=0
        )
        self.profile_id = self._activate_stub_profile("stub-chat-model")

    def tearDown(self) -> None:
        try:
            self.app.close()
        finally:
            self.stub.stop()
            self.tmp.cleanup()

    def _activate_stub_profile(self, model_id: str) -> str:
        now = utc_now_iso()
        profile_id = "llm_stub_chat"
        with self.app.store.transaction() as conn:
            conn.execute("UPDATE llm_profiles SET is_active = 0")
            conn.execute(
                """
                INSERT INTO llm_profiles
                (profile_id, name, provider_format, model_id, base_url, proxy_url, api_key,
                 api_key_masked, rate_limit_rps, rate_limit_rpm, context_window_k,
                 thinking_mode, thinking_effort, is_active, created_at, updated_at)
                VALUES (?, 'Stub Chat', 'openai', ?, ?, '', 'sk-chat-stub-key', 'sk-cha...-key',
                        0, 0, 128, 'disabled', 'low', 1, ?, ?)
                """,
                (profile_id, model_id, self.stub.base_url, now, now),
            )
        self.app.reload_llm_runtime()
        return profile_id

    def test_chat_calls_real_provider_with_agent_prompt_and_context(self) -> None:
        created = self.app.chat.create_session(
            title="Chat runtime test", agent_slug="mainagent", model_name="stub-chat-model"
        )
        session_id = created["session_id"]
        marker = "CHAT-AGENT-MARKER: answer in Chinese with evidence."
        agent = self.app.agent_config.get("mainagent")
        self.app.agent_config.update(agent["agent_id"], {"system_prompt": marker})

        result = self.app.chat.send_message(session_id, "当前任务与发现概览？")
        self.assertTrue(result["reply"]["ok"], result["reply"])
        assistant = result["messages"][-1]
        self.assertEqual(assistant["role"], "assistant")
        self.assertIn("STUB-CHAT-REPLY", assistant["content"])
        self.assertEqual(assistant["model_name"], "stub-chat-model")
        self.assertEqual(assistant["tokens_in"], 21)
        self.assertEqual(assistant["tokens_out"], 9)
        self.assertIn("stub reasoning chain", assistant["thinking"])
        self.assertTrue(_ChatStubHandler.requests)

        request = _ChatStubHandler.requests[-1]
        system_text = request["messages"][0]["content"]
        self.assertIn(marker, system_text)
        self.assertIn("runtime_context", system_text)
        self.assertIn("tasks_summary", system_text)
        self.assertEqual(request["model"], "stub-chat-model")

        audit_events = [
            e
            for e in self.app.store.get_audit_events("global_system", limit=50)
            if e["event_type"] == "chat_llm_call"
        ]
        self.assertTrue(audit_events)
        self.assertEqual(audit_events[-1]["payload"]["model_name"], "stub-chat-model")

    def test_chat_session_selector_patch_changes_agent_and_model(self) -> None:
        created = self.app.chat.create_session(
            title="Selector test", agent_slug="mainagent", model_name="stub-chat-model"
        )
        updated = self.app.chat.update_session(
            created["session_id"],
            {"agent_slug": "verifier", "model_name": "stub-chat-model"},
        )
        self.assertEqual(updated["agent_slug"], "verifier")
        with self.assertRaises(ValueError):
            self.app.chat.update_session(created["session_id"], {"model_name": "no-such-model"})

    def test_task_report_contains_evidence_and_audit_chain(self) -> None:
        task = self.app.control.create_task(
            name="Report evidence test",
            raw_goal="Authorized localhost report evidence validation.",
            scope=ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[8099]),
        )
        tid = task["task_id"]
        sha = self.app.evidence.put_json(
            task_id=tid,
            obj={"probe": "/", "status": 200, "body": "ok"},
            source="http_probe",
        )
        self.app.exploration.add_node(
            task_id=tid,
            node_type=ExplorationNodeType.FINDING,
            title="Exposed configuration endpoint",
            summary="GET /.env returned secrets during authorized test.",
            status=NodeStatus.VERIFIED,
            created_by="verifier_test",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="Secrets rotated",
                evidence_hashes=[sha],
            ),
            payload={"severity": "high", "vuln_type": "Exposed Secrets"},
        )
        data = TaskReportBuilder.build_json(self.app, tid)
        self.assertEqual(data["task"]["task_id"], tid)
        self.assertTrue(data["audit_chain"]["valid"])
        self.assertGreaterEqual(len(data["findings"]), 1)
        self.assertEqual(data["evidence"][0]["sha256"], sha)
        self.assertTrue(data["evidence"][0]["integrity_ok"])

        markdown = TaskReportBuilder.build_markdown(self.app, tid)
        self.assertIn("Exposed configuration endpoint", markdown)
        self.assertIn(sha[:24], markdown)
        self.assertIn("审计链", markdown)
        html_report = TaskReportBuilder.build_html(self.app, tid)
        self.assertIn("<!DOCTYPE html>", html_report)
        self.assertIn("Exposed configuration endpoint", html_report)
        self.assertIn(sha[:32], html_report)


if __name__ == "__main__":
    unittest.main()
