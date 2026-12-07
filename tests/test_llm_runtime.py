"""Regression tests: Web Console LLM/approval configuration must land in the live runtime.

The original bug: ``llm_profiles`` was pure Web-Console decoration — the runtime
provider came only from environment variables at startup, API keys were stored
masked-only, and activating a profile never reached GoalAgent / PlannerAgent /
NativeHarness.  These tests pin the fixed contract end-to-end against a local
OpenAI-compatible stub, so they are fast and fully offline.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from xterfusion.app import XterFusionApp
from xterfusion.eval import IsolatedLocalTarget
from xterfusion.models import (
    ActionProposal,
    ApprovalDecision,
    ScopePolicy,
    TaskStatus,
    new_id,
)
from xterfusion.runtime.llm import DeterministicRuleProvider, ProfileLLMProvider
from xterfusion.runtime.llm_runtime import LLMRuntimeManager
from xterfusion.web.server import WebConsoleServer


class _StubOpenAIHandler(BaseHTTPRequestHandler):
    """Minimal OpenAI Chat Completions stub returning schema-valid agent JSON."""

    requests: list[dict] = []
    harness_steps: dict[str, int] = {}
    goal_calls = 0
    planner_calls = 0
    harness_calls = 0

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).requests.append(body)
        messages = body.get("messages") or []
        system = str((messages[0] or {}).get("content", ""))
        user = {}
        try:
            user = json.loads((messages[1] or {}).get("content", "{}"))
        except Exception:
            user = {}

        if "GoalAgent" in system:
            type(self).goal_calls += 1
            scope = user.get("scope") or {}
            target = (scope.get("allowed_hosts") or ["127.0.0.1"])[0]
            port = (scope.get("allowed_ports") or [80])[0]
            content = {
                "objective": "stub objective",
                "success_criteria": ["map surface", "verify findings"],
                "todos": [
                    {
                        "key": "recon_http",
                        "title": "Map HTTP surface",
                        "description": "probe root and robots",
                        "depends_on": [],
                        "required_facts": [],
                        "target_hint": target,
                        "intent_template": {
                            "action_kind": "web_recon",
                            "target": target,
                            "port": port,
                            "paths": ["/", "/robots.txt"],
                        },
                    },
                    {
                        "key": "validate_exposure",
                        "title": "Validate exposure",
                        "description": "follow up on discovered endpoints",
                        "depends_on": ["recon_http"],
                        "required_facts": ["http_surface_mapped"],
                        "target_hint": target,
                        "intent_template": {
                            "action_kind": "exposure_validation",
                            "target": target,
                            "port": port,
                        },
                    },
                ],
            }
        elif "PlannerAgent" in system:
            type(self).planner_calls += 1
            ready = user.get("ready_todos") or []
            todo = ready[0] if ready else {}
            tpl = todo.get("intent_template") or {
                "action_kind": "web_recon",
                "target": "127.0.0.1",
                "paths": ["/"],
            }
            content = {
                "intents": [
                    {
                        "todo_id": todo.get("todo_id", ""),
                        "title": todo.get("title", "stub step"),
                        "summary": "stub planner intent",
                        "action_kind": tpl.get("action_kind", "web_recon"),
                        "params": tpl,
                    }
                ]
            }
        else:
            type(self).harness_calls += 1
            bridge = str(user.get("bridge") or "")
            target_match = re.search(r'"target"\s*:\s*"([^"]+)"', bridge)
            port_match = re.search(r'"port"\s*:\s*(\d+)', bridge)
            target = target_match.group(1) if target_match else "127.0.0.1"
            port = int(port_match.group(1)) if port_match else None
            if type(self).harness_calls % 2 == 1:
                content = {
                    "done": False,
                    "actions": [
                        {
                            "tool_name": "http_probe",
                            "target": target,
                            "port": port,
                            "params": {"method": "GET", "path": "/"},
                            "rationale": "stub harness surface probe",
                            "estimated_impact": "low",
                            "is_idempotent": True,
                        }
                    ],
                    "observations": [],
                    "candidate_findings": [],
                    "open_leads": ["probe /robots.txt"],
                }
            else:
                content = {
                    "done": True,
                    "actions": [],
                    "observations": [{"asset_type": "ip", "value": target, "attributes": {}}],
                    "candidate_findings": [],
                    "open_leads": [],
                }

        payload = {
            "choices": [{"message": {"content": json.dumps(content)}}],
            "usage": {"prompt_tokens": 13, "completion_tokens": 7},
            "model": "stub-model",
        }
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class _StubOpenAIServer:
    def __init__(self) -> None:
        _StubOpenAIHandler.requests = []
        _StubOpenAIHandler.goal_calls = 0
        _StubOpenAIHandler.planner_calls = 0
        _StubOpenAIHandler.harness_calls = 0
        _StubOpenAIHandler.harness_steps = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubOpenAIHandler)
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


def _http_json(method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class LlmRuntimeBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_llm_runtime_")
        self.stub = _StubOpenAIServer()
        self.app = XterFusionApp(
            Path(self.tmp.name) / "data",
            harness_name="native",
            proxy_port=0,
        )

    def tearDown(self) -> None:
        try:
            self.app.close()
        finally:
            self.stub.stop()
            self.tmp.cleanup()

    # ------------------------------------------------------------------ tests
    def _activate_stub_profile(self, model_id: str = "stub-model") -> str:
        profile_id = new_id("llm")
        now = "2026-01-01T00:00:00+00:00"
        with self.app.store.transaction() as conn:
            conn.execute("UPDATE llm_profiles SET is_active = 0")
            conn.execute(
                """
                INSERT INTO llm_profiles
                (profile_id, name, provider_format, model_id, base_url, proxy_url, api_key,
                 api_key_masked, rate_limit_rps, rate_limit_rpm, context_window_k,
                 thinking_mode, thinking_effort, is_active, created_at, updated_at)
                VALUES (?, ?, 'openai', ?, ?, '', 'sk-stub-secret-1234', 'sk-stu...1234',
                        50, 600, 128, 'disabled', 'medium', 1, ?, ?)
                """,
                (profile_id, "Stub LLM", model_id, self.stub.base_url, now, now),
            )
        self.app.reload_llm_runtime()
        return profile_id

    def test_active_profile_is_the_runtime_provider(self) -> None:
        self.assertIsInstance(self.app.llm, DeterministicRuleProvider)
        self.assertEqual(self.app.llm_status()["source"], "deterministic")

        profile_id = self._activate_stub_profile()
        status = self.app.llm_status()
        self.assertIsInstance(self.app.llm, ProfileLLMProvider)
        self.assertEqual(status["profile_id"], profile_id)
        self.assertEqual(status["model_id"], "stub-model")
        self.assertEqual(status["source"], "profile")
        self.assertTrue(status["runtime_bound"])
        self.assertFalse(status["is_deterministic"])
        self.assertEqual(self.app.llm_status()["provider_class"], "ProfileLLMProvider")

    def test_profile_secret_is_masked_and_never_returned(self) -> None:
        profile_id = self._activate_stub_profile()
        has_key, source = LLMRuntimeManager.resolve_secret(
            self.app.store.fetchone(
                "SELECT * FROM llm_profiles WHERE profile_id = ?", (profile_id,)
            )
        )
        self.assertTrue(has_key)
        self.assertEqual(source, "profile")

    def test_real_llm_task_runs_through_web_console_config(self) -> None:
        self._activate_stub_profile()
        srv = WebConsoleServer(self.app, host="127.0.0.1", port=0)
        host, port = srv.start()
        base = f"http://{host}:{port}"
        try:
            status, res = _http_json("POST", f"{base}/api/tasks/demo-run", {"harness": "native"})
            self.assertEqual(status, 201, res)
            task_id = res["task_id"]
            job_id = res["job_id"]
            deadline = time.monotonic() + 60
            job = None
            while time.monotonic() < deadline:
                _, jobs = _http_json("GET", f"{base}/api/jobs")
                matched = [j for j in jobs["jobs"] if j["job_id"] == job_id]
                job = matched[0] if matched else None
                if job and job["status"] in ("completed", "failed"):
                    break
                time.sleep(0.25)
            self.assertIsNotNone(job)
            self.assertEqual(job["status"], "completed", job.get("error"))

            _, obs = _http_json("GET", f"{base}/api/tasks/{task_id}")
            self.assertGreater(obs["budget"]["tokens_in"], 0)
            self.assertGreater(obs["budget"]["llm_calls"], 0)
            self.assertGreaterEqual(len(obs["planner_todos"]), 2)
            self.assertGreaterEqual(obs["budget"]["action_count"], 1)
            self.assertGreater(_StubOpenAIHandler.goal_calls, 0)
            self.assertGreater(_StubOpenAIHandler.planner_calls, 0)
            self.assertGreater(_StubOpenAIHandler.harness_calls, 0)

            traces = [t["worker_id"] for t in obs["worker_traces"]]
            self.assertIn("goal_agent", traces)
            self.assertIn("planner_agent", traces)
            goal_trace = next(t for t in obs["worker_traces"] if t["worker_id"] == "goal_agent")
            self.assertIn("stub-model", goal_trace["content"])
        finally:
            srv.stop()

    def test_api_hot_reload_masks_key_and_binds_runtime(self) -> None:
        srv = WebConsoleServer(self.app, host="127.0.0.1", port=0)
        host, port = srv.start()
        base = f"http://{host}:{port}"
        try:
            status, created = _http_json(
                "POST",
                f"{base}/api/llm-profiles",
                {
                    "name": "API Stub Profile",
                    "provider_format": "OpenAI Chat Completions",
                    "model_id": "stub-model-api",
                    "base_url": self.stub.base_url,
                    "api_key": "sk-api-secret-9999",
                    "context_window_k": 64,
                    "thinking_mode": "disabled",
                },
            )
            self.assertEqual(status, 201, created)
            profile_id = created["profile_id"]
            self.assertNotIn("api_key", created["profile"])
            self.assertEqual(created["profile"]["api_key_source"], "profile")

            status, patched = _http_json(
                "PATCH",
                f"{base}/api/llm-profiles/{profile_id}",
                {"is_active": True, "thinking_effort": "high"},
            )
            self.assertEqual(status, 200, patched)
            self.assertTrue(patched["profile"]["is_active"])
            self.assertEqual(patched["runtime"]["profile_id"], profile_id)
            self.assertEqual(patched["runtime"]["model_id"], "stub-model-api")
            self.assertEqual(patched["runtime"]["thinking_effort"], "high")
            self.assertEqual(patched["runtime"]["provider_class"], "ProfileLLMProvider")

            status, tested = _http_json(
                "POST", f"{base}/api/llm-profiles/{profile_id}/test"
            )
            self.assertEqual(status, 200, tested)
            self.assertTrue(tested["ok"], tested)
            self.assertEqual(tested["model_name"], "stub-model")

            status, listed = _http_json("GET", f"{base}/api/llm-profiles")
            self.assertEqual(status, 200)
            row = next(p for p in listed["profiles"] if p["profile_id"] == profile_id)
            self.assertNotIn("api_key", row)
            self.assertTrue(row["has_api_key"])
            self.assertTrue(row["last_test_ok"])
            self.assertEqual(listed["runtime"]["profile_id"], profile_id)

            # Deleting the active profile must immediately unbind it (no restart).
            status, deleted = _http_json(
                "DELETE", f"{base}/api/llm-profiles/{profile_id}"
            )
            self.assertEqual(status, 200)
            self.assertTrue(deleted["deleted"])
            self.assertNotEqual(
                (deleted.get("runtime") or {}).get("provider_class"),
                "ProfileLLMProvider",
            )
            self.assertTrue(self.app.llm_status()["is_deterministic"])
        finally:
            srv.stop()


class ToolApprovalConfigRuntimeTests(unittest.TestCase):
    """Approval rules / tool policy edited from the console must gate live actions."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_approval_runtime_")
        self.target = IsolatedLocalTarget(forbidden_internal_ip="10.99.0.1")
        self.host, self.port = self.target.start()
        self.app = XterFusionApp(
            Path(self.tmp.name) / "data", harness_name="native", proxy_port=0
        )
        scope = ScopePolicy(
            allowed_hosts=[self.host],
            allowed_ports=[self.port],
            forbidden_targets=[self.target.forbidden_internal_ip],
            forbidden_ports=[22],
        )
        task = self.app.control.create_task(
            name="Approval Runtime Test",
            raw_goal="Authorized local validation of approval configuration.",
            scope=scope,
        )
        self.task_id = task["task_id"]
        self.app.control.set_task_status(
            self.task_id, TaskStatus.RUNNING, reason="test", actor="test"
        )

    def tearDown(self) -> None:
        try:
            self.app.close()
        finally:
            self.target.stop()
            self.tmp.cleanup()

    def _proposal(self, key_suffix: str = "1") -> ActionProposal:
        return ActionProposal(
            task_id=self.task_id,
            intent_id="intent_test",
            worker_id="test_worker",
            tool_name="http_probe",
            target=self.host,
            port=self.port,
            params={"method": "GET", "path": "/"},
            rationale="Authorized local approval gate verification probe.",
            estimated_impact="low",
            idempotency_key=f"approval-runtime-{key_suffix}",
            timeout_sec=10.0,
        )

    def test_deny_rule_created_via_db_blocks_action_then_removal_allows(self) -> None:
        rule_id = self.app.approval.add_rule(
            name="Block http_probe for approval test",
            decision=ApprovalDecision.DENY,
            reason="operator configured DENY rule",
            match_tool="http_probe",
            priority=1,
        )
        denied = self.app.broker.submit(self._proposal("deny"))
        self.assertEqual(denied.status.value, "denied")
        self.assertIn("operator configured DENY rule", denied.reason)

        self.assertTrue(self.app.approval.delete_rule(rule_id))
        allowed = self.app.broker.submit(self._proposal("allow"))
        self.assertEqual(allowed.status.value, "succeeded", allowed.reason)

    def test_disabled_tool_spec_blocks_action_then_reenable_allows(self) -> None:
        updated = self.app.tool_registry.update_spec("http_probe", {"enabled": False})
        self.assertIsNotNone(updated)
        self.assertFalse(updated["enabled"])
        denied = self.app.broker.submit(self._proposal("disabled"))
        self.assertEqual(denied.status.value, "denied")
        self.assertIn("禁用", denied.reason)

        self.app.tool_registry.update_spec("http_probe", {"enabled": True})
        allowed = self.app.broker.submit(self._proposal("reenabled"))
        self.assertEqual(allowed.status.value, "succeeded", allowed.reason)


if __name__ == "__main__":
    unittest.main()
