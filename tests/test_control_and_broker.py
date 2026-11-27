"""Unit tests for S3 (Control Plane) and S4 (Tool Broker & Sandbox Execution)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from xterfusion.control import (
    ApprovalEngine,
    BudgetConfig,
    BudgetManager,
    ControlPlane,
    ScopeEnforcer,
)
from xterfusion.execution import ExecutionTimeoutError, LocalSandboxChannel, ToolBroker
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    ApprovalDecision,
    ModelTier,
    ScopePolicy,
    TaskStatus,
)
from xterfusion.storage import EvidenceStore, StateStore


class TestControlAndBroker(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store, default_timeout_sec=60.0)
        self.budget = BudgetManager(
            self.store,
            BudgetConfig(
                max_cost_usd=2.0,
                max_actions=20,
                angle_switch_sec=10.0,
                upgrade_model_sec=20.0,
                abort_sec=30.0,
            ),
        )
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )
        self.channel = LocalSandboxChannel(self.root / "sandbox")
        self.broker = ToolBroker(
            self.store,
            self.evidence,
            self.control,
            self.approval,
            self.budget,
            self.channel,
        )

        self.scope = ScopePolicy(
            allowed_domains=["corp.local"],
            allowed_cidrs=["10.20.0.0/24"],
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[80, 443, 8080],
            forbidden_targets=["10.20.0.1", "mgmt.corp.local"],
            forbidden_ports=[22],
        )
        self.task = self.control.create_task("Control Test", "Test target", self.scope)
        self.task_id = self.task["task_id"]
        self.control.set_task_status(self.task_id, TaskStatus.RUNNING)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_scope_enforcement_and_strict_subset_inheritance(self) -> None:
        # Allowed
        self.assertTrue(ScopeEnforcer.check_target(self.scope, "app.corp.local", 443).allowed)
        # Forbidden subdomain overrides allowed domain
        self.assertFalse(ScopeEnforcer.check_target(self.scope, "mgmt.corp.local", 443).allowed)
        # Forbidden gateway IP overrides allowed CIDR
        self.assertFalse(ScopeEnforcer.check_target(self.scope, "10.20.0.1", 80).allowed)
        # Forbidden port
        self.assertFalse(ScopeEnforcer.check_target(self.scope, "10.20.0.10", 22).allowed)
        # Unknown/out-of-scope triggers unknown_asset
        unknown = ScopeEnforcer.check_target(self.scope, "192.168.99.99", 80)
        self.assertFalse(unknown.allowed)
        self.assertTrue(unknown.unknown_asset)

        # Valid narrowed child scope
        narrow = ScopePolicy(
            allowed_domains=["app.corp.local"],
            allowed_ports=[443],
            forbidden_targets=["10.20.0.1", "mgmt.corp.local"],
            forbidden_ports=[22],
        )
        ok, _ = ScopeEnforcer.validate_inheritance(self.scope, narrow)
        self.assertTrue(ok)

        # Widening attempt: adds unauthorized domain
        widen_domain = ScopePolicy(
            allowed_domains=["corp.local", "evil.external"],
            allowed_ports=[443],
            forbidden_targets=["10.20.0.1", "mgmt.corp.local"],
            forbidden_ports=[22],
        )
        ok, reason = ScopeEnforcer.validate_inheritance(self.scope, widen_domain)
        self.assertFalse(ok)
        self.assertIn("widens", reason)

        # Widening attempt: drops forbidden target
        drop_forb = ScopePolicy(
            allowed_domains=["app.corp.local"],
            allowed_ports=[443],
            forbidden_targets=["10.20.0.1"],
            forbidden_ports=[22],
        )
        ok, reason = ScopeEnforcer.validate_inheritance(self.scope, drop_forb)
        self.assertFalse(ok)
        self.assertIn("dropped", reason)

    def test_approval_gate_asset_acl_and_timeout_default_deny(self) -> None:
        # 1. Destructive command blocked immediately
        res_deny = self.broker.submit(
            ActionProposal(
                task_id=self.task_id,
                intent_id="int_1",
                worker_id="w1",
                tool_name="sandbox_cmd",
                target="127.0.0.1",
                params={"argv": ["echo", "rm -rf /"]},
                rationale="Test rule",
                estimated_impact="high",
                idempotency_key="k_deny_1",
            )
        )
        self.assertEqual(res_deny.status, ActionStatus.DENIED)

        # 2. Asset-level ACL overrides read-only tool
        self.approval.set_asset_acl("db.corp.local", ApprovalDecision.ASK, "Sensitive DB asset")
        self.channel.register_tool("dummy_probe", lambda p, s, r: (0, "ok-db", ""))
        res_ask = self.broker.submit(
            ActionProposal(
                task_id=self.task_id,
                intent_id="int_1",
                worker_id="w1",
                tool_name="dummy_probe",
                target="db.corp.local",
                port=443,
                params={},
                rationale="Check banner",
                estimated_impact="low",
                idempotency_key="k_ask_1",
            )
        )
        self.assertEqual(res_ask.status, ActionStatus.PENDING_APPROVAL)
        self.assertTrue(res_ask.approval_id)

        # Human approves -> resume executes once
        self.control.decide_approval(res_ask.approval_id, approve=True, note="Authorized window")
        res_done = self.broker.resume_approved_action(res_ask.action_id)
        self.assertEqual(res_done.status, ActionStatus.SUCCEEDED)
        self.assertEqual(res_done.stdout, "ok-db")
        self.assertTrue(self.evidence.verify_integrity(res_done.evidence_hash))

        # 3. Approval timeout defaults to DENY
        short_engine = ApprovalEngine(self.store, default_timeout_sec=0.05)
        short_broker = ToolBroker(
            self.store, self.evidence, self.control, short_engine, self.budget, self.channel
        )
        res_to = short_broker.submit(
            ActionProposal(
                task_id=self.task_id,
                intent_id="int_1",
                worker_id="w1",
                tool_name="c2_exec",
                target="10.20.0.10",
                port=443,
                params={"cmd": "whoami"},
                rationale="Check user",
                estimated_impact="medium",
                idempotency_key="k_timeout_1",
            )
        )
        self.assertEqual(res_to.status, ActionStatus.PENDING_APPROVAL)
        time.sleep(0.08)
        res_after = short_broker.resume_approved_action(res_to.action_id)
        self.assertEqual(res_after.status, ActionStatus.DENIED)
        self.assertIn("timed out", res_after.reason.lower())

    def test_idempotency_unknown_timeout_and_stop_gate(self) -> None:
        calls = {"n": 0}

        def count_tool(proposal, scope, root):
            calls["n"] += 1
            return 0, f"run-{calls['n']}", ""

        self.channel.register_tool("count_tool", count_tool)
        prop = ActionProposal(
            task_id=self.task_id,
            intent_id="int_2",
            worker_id="w1",
            tool_name="count_tool",
            target="127.0.0.1",
            port=8080,
            params={},
            rationale="Idempotency check",
            estimated_impact="low",
            idempotency_key="same_key_1",
        )
        r1 = self.broker.submit(prop)
        r2 = self.broker.submit(prop)
        self.assertEqual(r1.status, ActionStatus.SUCCEEDED)
        self.assertEqual(r2.stdout, "run-1")
        self.assertTrue(r2.replayed_from_cache)
        self.assertEqual(calls["n"], 1)

        # Non-idempotent timeout -> UNKNOWN (never blind replay)
        def timeout_tool(proposal, scope, root):
            raise ExecutionTimeoutError("remote node unreachable")

        self.channel.register_tool("mutating_tool", timeout_tool)
        r_unk = self.broker.submit(
            ActionProposal(
                task_id=self.task_id,
                intent_id="int_2",
                worker_id="w1",
                tool_name="mutating_tool",
                target="127.0.0.1",
                port=8080,
                params={},
                rationale="Non-idempotent action",
                estimated_impact="medium",
                idempotency_key="mut_key_1",
                is_idempotent=False,
            )
        )
        self.assertEqual(r_unk.status, ActionStatus.UNKNOWN)

        # Stopping task with an UNKNOWN action transitions task to UNKNOWN_REMOTE (never pretends clean STOPPED)
        stopped = self.control.request_stop(self.task_id, reason="Operator halt")
        self.assertEqual(stopped["status"], TaskStatus.UNKNOWN_REMOTE.value)

        # After stop, NO new actions may execute
        r_post_stop = self.broker.submit(
            ActionProposal(
                task_id=self.task_id,
                intent_id="int_2",
                worker_id="w1",
                tool_name="count_tool",
                target="127.0.0.1",
                port=8080,
                params={},
                rationale="Should be blocked after stop",
                estimated_impact="low",
                idempotency_key="after_stop_key",
            )
        )
        self.assertEqual(r_post_stop.status, ActionStatus.DENIED)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(self.channel.unauthorized_execution_count(), 0)

    def test_budget_timebox_escalation(self) -> None:
        self.assertEqual(
            self.budget.evaluate_timebox(5.0, ModelTier.FAST).action, "continue"
        )
        d1 = self.budget.evaluate_timebox(12.0, ModelTier.FAST)
        self.assertEqual(d1.action, "switch_angle")
        self.assertEqual(d1.recommended_tier, ModelTier.STANDARD)

        d2 = self.budget.evaluate_timebox(25.0, ModelTier.STANDARD)
        self.assertEqual(d2.action, "upgrade_model")
        self.assertEqual(d2.recommended_tier, ModelTier.STRONG)

        d3 = self.budget.evaluate_timebox(35.0, ModelTier.STRONG)
        self.assertEqual(d3.action, "abort")


if __name__ == "__main__":
    unittest.main()
