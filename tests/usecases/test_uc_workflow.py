"""Real-scenario workflow use cases: templates, triggers, side questions, retests, reports, cleanup."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
import unittest
from unittest import mock

from xterfusion.eval.report_formats import (
    collect_findings_payload,
    findings_to_csv,
    findings_to_json,
    findings_to_markdown,
    findings_to_sarif,
)
from xterfusion.models import (
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
    utc_now_iso,
)
from tests.usecases.support import UseCaseBase
from tests.usecases.web_targets import VulnerableWebApp


class TestWorkflowUseCases(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.target = VulnerableWebApp().start()
        self.app = self.make_app()
        self.scope = self.scope_for(self.target.host, self.target.port)
        self.tid = self.make_task(self.app, self.scope, goal="workflow use case")

    def tearDown(self) -> None:
        self.target.stop()
        super().tearDown()

    def test_template_apply_creates_governed_task(self) -> None:
        template = self.app.templates.create_template(
            name="UseCase Authorized Web Template",
            goal="assess the authorized acme portal",
            scope={"allowed_hosts": [self.target.host], "allowed_ports": [self.target.port]},
            role_id="web_app",
            skills=["web-sqli-injection"],
            tool_allowlist=["http_probe", "port_check"],
            category="web",
            tags=["usecase"],
        )
        applied = self.app.templates.apply_template(
            self.app.control, template["template_id"], overrides={"name": "UseCase Applied Task"}
        )
        task_id = applied["task_id"]
        row = self.app.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        self.assertEqual(row["role_id"], "web_app")
        self.assertEqual(row["category"], "web")
        self.assertIn("web-sqli-injection", row["skills_json"])
        self.assertIn("http_probe", row["tool_allowlist_json"])
        applied_scope = ScopePolicy.from_dict(applied["scope"])
        self.assertIn(self.target.host, applied_scope.allowed_hosts)
        self.assertIn(self.target.port, applied_scope.allowed_ports)

    def test_cron_trigger_creates_task_and_run_history(self) -> None:
        template = self.app.templates.create_template(
            name="UseCase Trigger Template",
            goal="scheduled authorization check",
            scope={"allowed_hosts": [self.target.host], "allowed_ports": [self.target.port]},
            category="web",
        )
        trigger = self.app.triggers.create_trigger(
            name="usecase cron",
            kind="cron",
            expr="*/5 * * * *",
            template_id=template["template_id"],
        )
        with mock.patch.object(
            self.app.orchestrator, "run_task", return_value={"status": "stubbed-for-usecase"}
        ):
            tick = self.app.triggers.tick(
                now=datetime.now(timezone.utc) + timedelta(minutes=10)
            )
        self.assertEqual(tick["fired"], 1, tick)
        self.assertEqual(tick["results"][0]["status"], "fired", tick)
        self.assertIn("task", tick["results"][0]["detail"])
        runs = self.app.triggers.list_runs(trigger_id=trigger["trigger_id"])
        self.assertTrue(runs)
        created = self.app.store.fetchall(
            "SELECT * FROM tasks WHERE name LIKE 'trigger:%' ORDER BY created_at DESC LIMIT 1"
        )
        self.assertTrue(created)
        self.assertEqual(created[0]["category"], "web")

    def test_webhook_trigger_creates_task(self) -> None:
        template = self.app.templates.create_template(
            name="UseCase Webhook Template",
            goal="webhook-driven assessment",
            scope={"allowed_hosts": [self.target.host], "allowed_ports": [self.target.port]},
        )
        trigger = self.app.triggers.create_trigger(
            name="usecase webhook",
            kind="webhook",
            expr="token:uc-webhook-token",
            template_id=template["template_id"],
        )
        with mock.patch.object(
            self.app.orchestrator, "run_task", return_value={"status": "stubbed-for-usecase"}
        ):
            fired = self.app.triggers.fire_webhook("uc-webhook-token", {"event": "scan"})
        self.assertTrue(fired.get("found"), fired)
        runs = self.app.triggers.list_runs(trigger_id=trigger["trigger_id"])
        self.assertTrue(runs)
        self.assertEqual(runs[0]["status"], "fired", runs[0])

    def test_side_question_and_llm_recording(self) -> None:
        result = self.app.side_questions.ask(
            self.tid, "当前任务进行到哪一步？", context={"task_id": self.tid}
        )
        self.assertIn(result.get("status"), ("success", "completed"), result)
        self.assertTrue(result.get("answer"))
        listed = self.app.side_questions.list(task_id=self.tid)
        self.assertTrue(listed)

        call_id = self.app.llm_recorder.record(
            provider="deterministic-offline",
            model="deterministic",
            role="worker_agent",
            task_id=self.tid,
            tier="standard",
            tokens_in=12,
            tokens_out=34,
            cost_usd=0.0,
            latency_ms=7,
            status="success",
            error="",
            request={"prompt": "usecase"},
            response={"text": "recorded"},
        )
        self.assertTrue(call_id)
        stats = self.app.llm_recorder.stats(days=1)
        self.assertGreaterEqual(
            int(stats.get("total_calls", stats.get("calls", 0))), 1, stats
        )
        rows = self.app.llm_recorder.list(task_id=self.tid)
        self.assertTrue(rows)
        self.assertNotIn("prompt", json.dumps(rows[0]).lower())  # bodies off by default

    def test_finding_retest_and_report_exports(self) -> None:
        admin_result = self.submit(
            self.app,
            self.tid,
            "http_probe",
            self.target.host,
            {"method": "GET", "path": "/admin", "headers": {"Cookie": "session=letmein"}},
            port=self.target.port,
        )
        self.assert_success(admin_result)
        node = self.app.exploration.add_node(
            task_id=self.tid,
            node_type=ExplorationNodeType.FINDING,
            title="Admin Console Exposed",
            summary="Default session cookie grants access to the admin console",
            status=NodeStatus.CANDIDATE,
            created_by="worker_usecase",
            evidence=EvidenceMeta(
                source="http_probe:/admin",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="session rotated",
                evidence_hashes=[admin_result.evidence_hash],
            ),
            payload={"vulnclass": "broken_access_control", "severity": "high", "url": "/admin"},
        )
        verdict = self.app.verifier.verify_finding(node.node_id)
        self.assertEqual(verdict.verdict.value, "verified", verdict.reason)
        retest = self.app.retests.create(node.node_id, requested_by="operator", note="usecase")
        self.assertEqual(retest["status"], "pending")
        ran = self.app.retests.run(retest["retest_id"])
        self.assertEqual(ran["status"], "completed", ran)
        self.assertIn(ran["verdict"], ("reproduced", "inconclusive"), ran)

        findings = collect_findings_payload(self.app.exploration, self.tid)
        self.assertTrue(findings)
        csv_text = findings_to_csv(findings)
        self.assertIn("Admin Console Exposed", csv_text)
        sarif = findings_to_sarif(findings, task={"task_id": self.tid, "name": "UseCase"})
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"])
        markdown = findings_to_markdown(findings, task={"task_id": self.tid})
        self.assertIn("Admin Console Exposed", markdown)
        payload = json.loads(findings_to_json(findings, task={"task_id": self.tid}))
        self.assertTrue(payload.get("findings"))

    def test_cleanup_enforcement_blocks_completion_until_recorded(self) -> None:
        app = self.make_app()
        workspace_scope = ScopePolicy(allow_local_workspace=True)
        tid = self.make_task(app, workspace_scope, goal="cleanup gate")
        written = self.submit(
            app,
            tid,
            "sandbox_write_script",
            "workspace://local",
            {
                "script_path": "probes/cleanup_usecase.py",
                "language": "python",
                "content": "print('cleanup')\n",
                "rationale": "write a versioned probe script",
            },
        )
        self.assert_success(written)
        self.assertEqual(len(app.cleanup.list(task_id=tid, status="open")), 1)
        with app.store.transaction() as conn:
            conn.execute("UPDATE resource_policies SET cleanup_enforced = 1")
        app.control.set_task_status(tid, TaskStatus.COMPLETED)
        row = app.control.get_task(tid)
        self.assertEqual(row["status"], TaskStatus.STOPPED.value)
        self.assertIn("cleanup_required", row["stop_reason"])
        for item in app.cleanup.list(task_id=tid, status="open"):
            app.cleanup.record(item["cleanup_id"], "removed generated probe script")
        app.control.set_task_status(tid, TaskStatus.COMPLETED)
        self.assertEqual(app.control.get_task(tid)["status"], TaskStatus.COMPLETED.value)


if __name__ == "__main__":
    unittest.main()
