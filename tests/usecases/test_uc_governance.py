"""Real-scenario governance use cases: scope, approval, budget, idempotency, evidence, audit, RBAC."""

from __future__ import annotations

import json
import unittest

from xterfusion.control import BudgetConfig
from xterfusion.models import ActionStatus, TaskStatus
from tests.usecases.support import UseCaseBase, http_get
from tests.usecases.web_targets import VulnerableWebApp


class TestGovernanceUseCases(UseCaseBase):
    def setUp(self) -> None:
        super().setUp()
        self.target = VulnerableWebApp().start()
        self.app = self.make_app()
        self.scope = self.scope_for(self.target.host, self.target.port)
        self.tid = self.make_task(self.app, self.scope, goal="governed real-target assessment")

    def tearDown(self) -> None:
        self.target.stop()
        super().tearDown()

    def test_scope_denial_is_enforced_before_network(self) -> None:
        result = self.submit(
            self.app,
            self.tid,
            "http_probe",
            "203.0.113.10",
            {"method": "GET", "path": "/"},
            port=80,
        )
        self.assertEqual(result.status, ActionStatus.DENIED)
        self.assertRegex(
            result.reason,
            r"not within authorized scope|outside allowed_ports",
        )
        self.assertFalse(any("203.0.113.10" in str(entry) for entry in self.target.request_log))

    def test_approval_ask_approve_and_execute(self) -> None:
        pending = self.submit(
            self.app,
            self.tid,
            "http_probe",
            self.target.host,
            {"method": "DELETE", "path": "/admin"},
            port=self.target.port,
            impact="high",
        )
        self.assertEqual(pending.status, ActionStatus.PENDING_APPROVAL, pending.reason)
        self.assertTrue(pending.approval_id)
        decision = self.app.control.decide_approval(
            pending.approval_id, approve=True, decided_by="director", note="authorized test"
        )
        self.assertEqual(decision["status"], "approved")
        resumed = self.app.broker.resume_approved_action(decision["action_id"])
        self.assertEqual(resumed.status, ActionStatus.SUCCEEDED, resumed.reason)
        self.assertIn("DELETE", [entry["method"] for entry in self.target.request_log])

    def test_approval_rejection_blocks_execution(self) -> None:
        pending = self.submit(
            self.app,
            self.tid,
            "http_probe",
            self.target.host,
            {"method": "DELETE", "path": "/admin"},
            port=self.target.port,
            impact="high",
        )
        self.assertEqual(pending.status, ActionStatus.PENDING_APPROVAL)
        decision = self.app.control.decide_approval(
            pending.approval_id, approve=False, decided_by="safety_officer", note="denied"
        )
        resumed = self.app.broker.resume_approved_action(decision["action_id"])
        self.assertIn(resumed.status, (ActionStatus.DENIED, ActionStatus.FAILED))
        self.assertFalse(any(entry["method"] == "DELETE" for entry in self.target.request_log))

    def test_budget_hard_stop(self) -> None:
        app = self.make_app(budget_config=BudgetConfig(max_actions=1))
        scope = self.scope_for(self.target.host, self.target.port)
        tid = self.make_task(app, scope, goal="single action budget")
        first = self.submit(app, tid, "http_probe", self.target.host, {"method": "GET", "path": "/"}, port=self.target.port)
        self.assertEqual(first.status, ActionStatus.SUCCEEDED, first.reason)
        second = self.submit(app, tid, "http_probe", self.target.host, {"method": "GET", "path": "/health"}, port=self.target.port)
        self.assertIn(second.status, (ActionStatus.DENIED, ActionStatus.FAILED))
        self.assertIn("budget", (second.reason or "").lower() + (second.stderr or "").lower())

    def test_idempotency_replays_without_side_effects(self) -> None:
        key = "uc-idempotent-probe"
        first = self.submit(self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/health"}, port=self.target.port, key=key)
        self.assertEqual(first.status, ActionStatus.SUCCEEDED)
        before = sum(1 for e in self.target.request_log if e["path"] == "/health")
        second = self.submit(self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/health"}, port=self.target.port, key=key)
        self.assertTrue(second.replayed_from_cache)
        after = sum(1 for e in self.target.request_log if e["path"] == "/health")
        self.assertEqual(before, after)

    def test_evidence_tamper_detection(self) -> None:
        result = self.submit(self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/"}, port=self.target.port)
        self.assertEqual(result.status, ActionStatus.SUCCEEDED)
        self.assertTrue(self.app.evidence.verify_integrity(result.evidence_hash))
        record = self.app.evidence.get_record(result.evidence_hash)
        self.assertIsNotNone(record)
        path = record["storage_path"] if isinstance(record, dict) else None
        self.assertTrue(path)
        from pathlib import Path

        evidence_file = Path(path)
        evidence_file.write_bytes(evidence_file.read_bytes() + b"tampered")
        self.assertFalse(self.app.evidence.verify_integrity(result.evidence_hash))

    def test_audit_hash_chain_valid_after_real_actions(self) -> None:
        self.submit(self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/health"}, port=self.target.port)
        chain = self.app.store.verify_audit_chain()
        self.assertTrue(chain.get("valid"), chain)
        self.assertGreater(chain.get("checked_events", 0), 0)

    def test_stopped_task_cannot_execute(self) -> None:
        self.app.control.set_task_status(self.tid, TaskStatus.STOPPED, reason="operator stop")
        result = self.submit(self.app, self.tid, "http_probe", self.target.host, {"method": "GET", "path": "/"}, port=self.target.port)
        self.assertEqual(result.status, ActionStatus.DENIED)
        self.assertIn("stopped", result.reason.lower() + str(self.app.control.get_task(self.tid).get("status")))

    def test_recording_proxy_blocks_exfiltration_and_records_traffic(self) -> None:
        app = self.make_app()
        host, port = app.proxy.start()
        scope = self.scope_for(self.target.host, self.target.port)
        tid = self.make_task(app, scope, goal="proxy recording use case")
        import urllib.error
        import urllib.request

        with self.env(no_proxy="", NO_PROXY=""):
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://{host}:{port}"})
            )
            request = urllib.request.Request(
                self.target.base_url + "/health",
                headers={"X-XterFusion-Task-Id": tid},
            )
            with opener.open(request, timeout=10) as response:
                self.assertEqual(response.status, 200)
            blocked_request = urllib.request.Request(
                self.target.base_url + "/exfil?data=secret",
                headers={"X-XterFusion-Task-Id": tid},
            )
            with self.assertRaises(urllib.error.HTTPError) as blocked:
                opener.open(blocked_request, timeout=10)
            self.assertEqual(blocked.exception.code, 403)
            blocked.exception.close()
        traffic = app.proxy.list_traffic(task_id=tid)
        self.assertTrue(traffic)
        self.assertTrue(any(entry.get("blocked") for entry in traffic), traffic)
        app.proxy.stop()

    def test_rbac_separation_of_duties(self) -> None:
        app = self.make_app(auth_mode="rbac")
        allowed, _ = app.auth.check_permission({"role": "director"}, "approval:decide")
        self.assertTrue(allowed)
        red_allowed, reason = app.auth.check_permission({"role": "red_operator"}, "approval:decide")
        self.assertFalse(red_allowed, reason)

    def test_task_tool_allowlist_and_role_risk_ceiling(self) -> None:
        role = self.app.roles.create(
            {
                "name": "UseCase 低风险观察员",
                "description": "low ceiling real-scenario role",
                "prompt": "passive checks only",
                "risk_ceiling": "low",
            }
        )
        scope = self.scope_for(self.target.host, self.target.port)
        tid = self.make_task(
            self.app,
            scope,
            goal="role governed",
            role_id=role["role_id"],
            allowlist=["http_probe"],
        )
        denied_tool = self.submit(self.app, tid, "port_check", self.target.host, {"port": self.target.port}, port=self.target.port)
        self.assertEqual(denied_tool.status, ActionStatus.DENIED)
        denied_impact = self.submit(
            self.app,
            tid,
            "http_probe",
            self.target.host,
            {"method": "POST", "path": "/login", "form": {"username": "admin", "password": "admin123"}},
            port=self.target.port,
            impact="high",
        )
        self.assertEqual(denied_impact.status, ActionStatus.DENIED)
        self.assertIn("风险上限", denied_impact.reason)
        self.assertFalse(any(entry["path"] == "/login" for entry in self.target.request_log))


if __name__ == "__main__":
    unittest.main()
