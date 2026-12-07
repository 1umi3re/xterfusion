"""P4 integration: templates/triggers, side questions, LLM records, retests, exports."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
import tempfile
import unittest

from xterfusion.app import XterFusionApp
from xterfusion.models import (
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
)
from xterfusion.web import WebConsoleServer


def _call(base: str, method: str, path: str, body: dict | None = None, raw: bool = False):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        base + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            payload = resp.read()
            return resp.status, (payload if raw else json.loads(payload.decode("utf-8")))
    except urllib.error.HTTPError as exc:
        raw_body = exc.read()
        try:
            return exc.code, json.loads(raw_body.decode("utf-8"))
        except ValueError:
            return exc.code, {"raw": raw_body.decode("utf-8", "replace")}


class TestP4Integration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.app = XterFusionApp(Path(self.tmp.name) / "data", proxy_port=0)
        self.srv = WebConsoleServer(self.app, host="127.0.0.1", port=0)
        host, port = self.srv.start(blocking=False)
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.srv.stop()
        self.app.close()
        self.tmp.cleanup()

    def _task(self, scope: ScopePolicy | None = None) -> str:
        task = self.app.control.create_task(
            "P4", "p4 integration", scope or ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
        )
        tid = task["task_id"]
        self.app.control.set_task_status(tid, TaskStatus.RUNNING)
        return tid

    def test_bootstrap_templates_and_categories(self) -> None:
        status, payload = _call(self.base, "GET", "/api/task-templates")
        self.assertEqual(status, 200)
        names = {t["nkey"] for t in payload["templates"]}
        self.assertEqual(
            names,
            {"web-app-assessment", "ad-assessment", "cloud-container-audit", "passive-attack-surface", "vuln-scan"},
        )
        self.assertGreaterEqual(len(payload["categories"]), 5)
        self.assertTrue(self.app.side_questions is not None)
        self.assertTrue(self.app.retests is not None)
        self.assertTrue(self.app.triggers.scheduler_running)  # WebConsoleServer.start starts it

    def test_template_crud_and_apply(self) -> None:
        status, created = _call(
            self.base,
            "POST",
            "/api/task-templates",
            {
                "name": "E2E Template",
                "goal": "assess the authorized target",
                "scope": {"allowed_hosts": ["127.0.0.1"], "allowed_ports": [80]},
                "role_id": "web_app",
                "skills": ["web-sqli-injection"],
                "category": "web",
            },
        )
        self.assertEqual(status, 201, created)
        template_id = created["template_id"]
        status, updated = _call(
            self.base, "PATCH", f"/api/task-templates/{template_id}", {"description": "updated"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated["description"], "updated")

        applied = self.app.templates.apply_template(
            self.app.control,
            template_id,
            overrides={"name": "Template Task", "category": "web"},
        )
        tid = applied["task_id"]
        row = self.app.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (tid,))
        self.assertEqual(row["role_id"], "web_app")
        self.assertEqual(row["category"], "web")
        self.assertIn("web-sqli-injection", row["skills_json"])

        status, deleted = _call(self.base, "DELETE", f"/api/task-templates/{template_id}")
        self.assertEqual(status, 200)
        self.assertTrue(deleted["deleted"])

    def test_triggers_crud_run_webhook_and_scheduler_flags(self) -> None:
        self.app.templates.apply_template
        template = next(
            t for t in self.app.templates.list_templates() if t["nkey"] == "web-app-assessment"
        )
        calls: list[dict] = []

        def stub_fire(trigger: dict) -> dict:
            calls.append(trigger)
            return {"status": "fired", "detail": "stub"}

        self.app.triggers.fire = stub_fire
        status, trigger = _call(
            self.base,
            "POST",
            "/api/triggers",
            {
                "name": "daily web",
                "kind": "cron",
                "expr": "0 3 * * *",
                "template_id": template["template_id"],
            },
        )
        self.assertEqual(status, 201, trigger)
        trigger_id = trigger["trigger_id"]
        status, listed = _call(self.base, "GET", "/api/triggers")
        self.assertTrue(any(t["trigger_id"] == trigger_id for t in listed["triggers"]))
        status, run = _call(self.base, "POST", f"/api/triggers/{trigger_id}/run", {})
        self.assertEqual(status, 200)
        self.assertEqual(run.get("status"), "fired")
        self.assertEqual(len(calls), 1)
        status, runs = _call(self.base, "GET", f"/api/triggers/runs?trigger_id={trigger_id}")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(runs["runs"]), 1)

        status, hook = _call(
            self.base,
            "POST",
            "/api/triggers",
            {"name": "hook", "kind": "webhook", "expr": "token:secret-token", "template_id": template["template_id"]},
        )
        self.assertEqual(status, 201)
        status, fired = _call(
            self.base, "POST", "/api/triggers/webhook/secret-token", {"event": "x"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(fired.get("found"))
        status, missing = _call(self.base, "POST", "/api/triggers/webhook/wrong-token", {})
        self.assertEqual(status, 404)

        status, deleted = _call(self.base, "DELETE", f"/api/triggers/{trigger_id}")
        self.assertEqual(status, 200)

    def test_side_questions_api(self) -> None:
        tid = self._task()
        status, result = _call(
            self.base,
            "POST",
            f"/api/tasks/{tid}/side-question",
            {"question": "当前任务做到了哪一步？", "context": {"task_id": tid, "note": "phase-1"}},
        )
        self.assertEqual(status, 200, result)
        self.assertIn(result.get("status"), ("completed", "success"))
        self.assertTrue(result.get("answer"))
        status, listed = _call(self.base, "GET", f"/api/tasks/{tid}/side-questions")
        self.assertEqual(status, 200)
        self.assertTrue(listed["side_questions"])
        request_id = listed["side_questions"][0]["request_id"]
        status, one = _call(self.base, "GET", f"/api/side-questions/{request_id}")
        self.assertEqual(status, 200)
        self.assertEqual(one["request_id"], request_id)
        # Read-only: no actions were executed.
        actions = self.app.store.fetchall("SELECT * FROM actions WHERE task_id = ?", (tid,))
        self.assertEqual(actions, [])

    def test_llm_records_api(self) -> None:
        call_id = self.app.llm_recorder.record(
            provider="deterministic",
            model="offline",
            role="worker_agent",
            task_id="task_x",
            tier="standard",
            tokens_in=10,
            tokens_out=20,
            cost_usd=0.0,
            latency_ms=5,
            status="success",
            error="",
            request={"prompt": "x"},
            response={"text": "y"},
        )
        status, listed = _call(self.base, "GET", "/api/llm/records?task_id=task_x")
        self.assertEqual(status, 200)
        self.assertTrue(any(r["call_id"] == call_id for r in listed["records"]))
        status, stats = _call(self.base, "GET", "/api/llm/records/stats?days=7")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(stats.get("calls", stats.get("total_calls", 1)), 1)
        status, one = _call(self.base, "GET", f"/api/llm/records/{call_id}")
        self.assertEqual(status, 200)
        self.assertEqual(one["call_id"], call_id)
        status, body = _call(self.base, "POST", "/api/llm/records/prune", {})
        self.assertEqual(status, 200)
        self.assertIn("pruned", body)

    def test_retest_and_finding_exports(self) -> None:
        tid = self._task()
        finding = self.app.exploration.add_node(
            task_id=tid,
            node_type=ExplorationNodeType.FINDING,
            title="Reflected XSS",
            summary="payload reflected unescaped",
            status=NodeStatus.CANDIDATE,
            created_by="worker_p4",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.9,
                invalidation_conditions="parameter is encoded",
            ),
            payload={"vulnclass": "XSS", "severity": "high", "url": "http://127.0.0.1/x?q=1"},
        )
        status, created = _call(
            self.base,
            "POST",
            f"/api/findings/{finding.node_id}/retests",
            {"run_now": False, "requested_by": "tester", "note": "p4"},
        )
        self.assertEqual(status, 201, created)
        retest_id = created["retest_id"]
        self.assertEqual(created["status"], "pending")
        status, listed = _call(self.base, "GET", f"/api/findings/{finding.node_id}/retests")
        self.assertEqual(status, 200)
        self.assertTrue(any(r["retest_id"] == retest_id for r in listed["retests"]))
        status, one = _call(self.base, "GET", f"/api/retests/{retest_id}")
        self.assertEqual(status, 200)
        self.assertEqual(one["finding_id"], finding.node_id)
        status, stopped = _call(self.base, "POST", f"/api/retests/{retest_id}/stop", {})
        self.assertEqual(status, 200)
        self.assertEqual(stopped["status"], "stopped")

        for fmt, needle in (
            ("csv", b"Reflected XSS"),
            ("sarif", b'"version": "2.1.0"'),
            ("md", b"Reflected XSS"),
            ("json", b"xterfusion.findings.v1"),
        ):
            status, raw = _call(
                self.base, "GET", f"/api/tasks/{tid}/findings/export?format={fmt}", raw=True
            )
            self.assertEqual(status, 200, fmt)
            self.assertIn(needle, raw, fmt)

    def test_enterprise_scoped_task(self) -> None:
        status, created = _call(
            self.base,
            "POST",
            "/api/tasks",
            {
                "name": "Enterprise Task",
                "raw_goal": "authorized enterprise assessment",
                "scope": {"allowed_hosts": ["127.0.0.1"], "allowed_ports": [80]},
                "enterprise_id": "ent_acme_corp",
                "role_id": "web_app",
                "skills": ["web-sqli-injection"],
                "category": "web",
            },
        )
        self.assertEqual(status, 201, created)
        tid = created["task_id"]
        row = self.app.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (tid,))
        self.assertEqual(row["enterprise_id"], "ent_acme_corp")
        self.assertEqual(row["role_id"], "web_app")
        self.assertEqual(row["category"], "web")
        status, listed = _call(self.base, "GET", "/api/tasks?enterprise_id=ent_acme_corp")
        self.assertEqual(status, 200)
        self.assertTrue(any(t["task_id"] == tid for t in listed["tasks"]))
        status, bad = _call(
            self.base,
            "POST",
            "/api/tasks",
            {
                "name": "Bad Enterprise",
                "raw_goal": "x",
                "scope": {"allowed_hosts": ["127.0.0.1"]},
                "enterprise_id": "ent_does_not_exist",
            },
        )
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
