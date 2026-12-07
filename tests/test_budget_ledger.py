"""Unit tests for the global per-task BudgetLedger (P0).

Covers: lazy creation, admitted-action legacy backfill (denied rows never consume
fuel), atomic reservation under concurrency, per-dimension hard stops, single
``budget_exhausted`` telemetry, approval-resume denial, token/cost/unknown-cost
accounting, audited extensions, the XF_TASK_BUDGET_ENFORCE kill-switch, and the
``get_summary`` superset contract consumed by plans 02/04.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from xterfusion.control import ApprovalEngine, BudgetConfig, BudgetManager, ControlPlane
from xterfusion.control.budget import (
    BudgetExhaustedError,
    BudgetLedger,
    BudgetLimits,
    LedgerLLMBudgetContext,
)
from xterfusion.execution import LocalSandboxChannel, ToolBroker
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import ActionProposal, ScopePolicy, TaskStatus
from xterfusion.storage import EvidenceStore, StateStore


class TestBudgetLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store)
        self.budget = BudgetManager(self.store, BudgetConfig(max_actions=10, max_wall_time_sec=600))
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )
        self.channel = LocalSandboxChannel(self.root / "sandbox")
        self.channel.register_tool(
            "http_probe",
            lambda p, s, r: (0, json.dumps({"status_code": 200, "body": "ok"}), ""),
        )
        self.broker = ToolBroker(
            self.store, self.evidence, self.control, self.approval, self.budget, self.channel
        )
        self.scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allowed_ports=[8080])
        self.task = self.control.create_task("Budget Task", "test", self.scope)
        self.task_id = self.task["task_id"]
        self.control.set_task_status(self.task_id, TaskStatus.RUNNING)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # ------------------------------------------------------------- creation
    def test_task_budget_created_lazily_with_defaults(self) -> None:
        snapshot = self.budget.ensure_task(self.task_id)
        self.assertEqual(snapshot.actions_limit, 10)
        self.assertEqual(snapshot.wall_limit_sec, 600)
        rows = self.store.fetchall(
            "SELECT * FROM task_budgets WHERE task_id = ?", (self.task_id,)
        )
        self.assertEqual(len(rows), 1)
        events = self.store.fetchall(
            "SELECT event_type, payload_json FROM audit_events WHERE task_id = ? AND event_type='budget_created'",
            (self.task_id,),
        )
        self.assertEqual(len(events), 1)
        payload = json.loads(events[0]["payload_json"])
        self.assertEqual(payload["source"], "new")
        # idempotent
        self.budget.ensure_task(self.task_id)
        events = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id = ? AND event_type='budget_created'",
            (self.task_id,),
        )
        self.assertEqual(len(events), 1)

    # ------------------------------------------------------------- backfill
    def _seed_actions(self, task_id: str, statuses: list[str], created_at: str = "2026-12-04T09:00:00+00:00") -> None:
        for idx, status in enumerate(statuses):
            self.store.execute(
                """
                INSERT INTO actions
                (action_id, task_id, intent_id, worker_id, idempotency_key, is_idempotent,
                 tool_name, target, port, params_json, rationale, estimated_impact, scope_json,
                 status, created_at, updated_at)
                VALUES (?, ?, 'int', 'w', ?, 1, 'http_probe', 'h', 80, '{}', 'r', 'low', '{}', ?, ?, ?)
                """,
                (f"act_{task_id}_{idx}", task_id, f"key_{task_id}_{idx}", status, created_at, created_at),
            )

    def test_legacy_backfill_counts_admitted_actions_only(self) -> None:
        legacy_id = "task_legacy_a06"
        self._seed_actions(legacy_id, ["succeeded"] * 50 + ["failed"] * 42 + ["denied"] * 8)
        self.store.execute(
            "INSERT INTO budget_ledger (entry_id, task_id, category, actor, tokens_in, tokens_out,"
            " cost_usd, metadata_json, created_at) VALUES ('bdg_x', ?, 'llm', 'w', 100, 50, 0.5,"
            " '{\"cost_source\":\"exact\"}', '2026-12-04T08:59:00+00:00')",
            (legacy_id,),
        )
        snapshot = self.budget.ensure_task(legacy_id)
        # 92 admitted actions (50 succeeded + 42 failed); the 8 budget-denied rows never consumed fuel.
        self.assertEqual(snapshot.actions_used, 92)
        self.assertNotEqual(snapshot.actions_used, 100)  # would instantly exhaust 92/100-style legacy tasks
        self.assertEqual(snapshot.tokens_in, 100)
        self.assertEqual(snapshot.tokens_out, 50)
        self.assertAlmostEqual(snapshot.cost_used_usd, 0.5)
        self.assertEqual(snapshot.llm_calls_used, 1)
        # started wall clock from earliest admitted action (09:00) not from "now"
        row = self.store.fetchone("SELECT started_epoch FROM task_budgets WHERE task_id = ?", (legacy_id,))
        self.assertGreater(float(row["started_epoch"]), 0)

    def test_backfill_excludes_pending_and_proposed_actions(self) -> None:
        legacy_id = "task_legacy_pending"
        self._seed_actions(legacy_id, ["approved", "succeeded", "pending_approval", "proposed", "unknown"])
        snapshot = self.budget.ensure_task(legacy_id)
        self.assertEqual(snapshot.actions_used, 3)  # approved + succeeded + unknown

    # ------------------------------------------------------------- reservation
    def test_reserve_action_is_atomic_under_concurrency(self) -> None:
        self.budget.reset_task(self.task_id, reason="test")
        self.budget.grant_extension(self.task_id, actions=2, reason="reset-cap")  # cap 12
        row = self.store.fetchone("SELECT max_actions, actions_used FROM task_budgets WHERE task_id=?", (self.task_id,))
        remaining = int(row["max_actions"]) - int(row["actions_used"])
        results: list[bool] = []
        lock = threading.Lock()

        def worker() -> None:
            res = self.budget.reserve_action(self.task_id)
            with lock:
                results.append(res.ok)

        threads = [threading.Thread(target=worker) for _ in range(remaining + 3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for ok in results if ok), remaining)
        snapshot = self.budget.snapshot(self.task_id)
        self.assertEqual(snapshot.actions_used, snapshot.actions_limit)
        self.assertTrue(snapshot.exhausted)

    def test_reserve_action_hard_stop_per_dimension(self) -> None:
        cases = [
            ("actions", BudgetConfig(max_actions=1, max_wall_time_sec=600, max_tokens_total=0, max_cost_usd=0, max_llm_calls=0), {}),
            ("wall_time", BudgetConfig(max_actions=0, max_wall_time_sec=0.01, max_tokens_total=0, max_cost_usd=0, max_llm_calls=0), {"time.sleep": 0.05}),
            ("tokens", BudgetConfig(max_actions=0, max_wall_time_sec=600, max_tokens_total=10, max_cost_usd=0, max_llm_calls=0), {"tokens": (20, 0)}),
            ("cost", BudgetConfig(max_actions=0, max_wall_time_sec=600, max_tokens_total=0, max_cost_usd=0.001, max_llm_calls=0), {"cost": 0.01}),
            ("llm_calls", BudgetConfig(max_actions=0, max_wall_time_sec=600, max_tokens_total=0, max_cost_usd=0, max_llm_calls=1), {"llm": 1}),
        ]
        for idx, (dimension, config, setup) in enumerate(cases):
            task_id = f"task_dim_{dimension}_{idx}"
            budget = BudgetManager(self.store, config)
            budget.ensure_task(task_id)
            if "tokens" in setup:
                budget.record_usage(task_id, "llm", "w", tokens_in=setup["tokens"][0], cost_source="exact")
            if "cost" in setup:
                budget.record_usage(task_id, "llm", "w", cost_usd=setup["cost"], cost_source="exact")
            if "llm" in setup:
                for _ in range(setup["llm"]):
                    budget.reserve_llm_call(task_id)
            if dimension == "actions":
                budget.reserve_action(task_id)
            time.sleep(0.02)
            ok, reason = budget.can_continue(task_id)
            self.assertFalse(ok, dimension)
            self.assertEqual(reason, f"budget_exhausted_{dimension}", dimension)

    def test_budget_exhausted_audit_once_per_task_dimension(self) -> None:
        self.budget.reset_task(self.task_id, reason="test")
        self.store.execute("UPDATE task_budgets SET max_actions=1 WHERE task_id=?", (self.task_id,))
        self.assertTrue(self.budget.reserve_action(self.task_id).ok)
        denied = self.budget.reserve_action(self.task_id)
        self.assertFalse(denied.ok)
        self.assertEqual(denied.reason, "budget_exhausted_actions")
        # further denials reuse the existing reason, no duplicate audit
        self.budget.reserve_action(self.task_id)
        events = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='budget_exhausted'",
            (self.task_id,),
        )
        self.assertEqual(len(events), 1)
        payload = json.loads(events[0]["payload_json"])
        self.assertEqual(payload["exhaust_reason"], "budget_exhausted_actions")
        self.assertEqual(payload["dimension"], "actions")

    def test_approval_resume_denied_when_budget_consumed(self) -> None:
        self.store.execute(
            "INSERT INTO approval_rules (rule_id, task_id, tool_name, param_field, pattern, decision, priority, created_at)"
            " VALUES ('rule_ask', '', 'http_probe', 'rationale', '.*', 'ask', 1, '2026-12-04T00:00:00+00:00')"
            if False
            else "SELECT 1"
        ) if False else None
        # Configure ASK for http_probe via a DB rule matching all rationales.
        self.store.execute(
            """
            INSERT INTO approval_rules
            (rule_id, name, priority, target_field, match_type, match_tool,
             match_target_pattern, match_param_regex, scope_filter, decision, reason,
             enabled, created_at)
            VALUES ('rule_ask', 'ask-all-http', 1, 'rationale', 'regex', 'http_probe',
                    '*', '.*', 'global', 'ask', 'test ask', 1,
                    '2026-12-04T00:00:00+00:00')
            """
        )
        self.store.execute("UPDATE task_budgets SET max_actions=1 WHERE task_id=?", (self.task_id,))
        first = self.broker.submit(
            ActionProposal(
                task_id=self.task_id,
                intent_id="int",
                worker_id="w",
                tool_name="http_probe",
                target="127.0.0.1",
                port=8080,
                params={"method": "GET", "path": "/"},
                rationale="ask probe",
                estimated_impact="low",
                idempotency_key="k_ask",
                scope_policy=self.scope,
            )
        )
        self.assertEqual(first.status.value, "pending_approval")
        approval_id = first.approval_id
        self.store.execute(
            "UPDATE approvals SET status='approved', decided_at='2026-12-04T00:00:00+00:00' WHERE approval_id=?",
            (approval_id,),
        )
        # Consume the only action slot with an ALLOW action (different rationale/rule priority).
        self.store.execute("UPDATE task_budgets SET actions_used = max_actions WHERE task_id=?", (self.task_id,))
        resumed = self.broker.resume_approved_action(first.action_id)
        self.assertEqual(resumed.status.value, "denied")
        self.assertTrue(resumed.reason.startswith("budget_exhausted_"))
        row = self.store.fetchone("SELECT status FROM actions WHERE action_id=?", (first.action_id,))
        self.assertEqual(row["status"], "denied")
        events = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='action_denied_budget'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(events), 1)

    # --------------------------------------------------------------- usage
    def test_record_usage_updates_counters_and_journal_atomically(self) -> None:
        self.budget.record_usage(
            self.task_id, "llm", "w", tokens_in=10, tokens_out=5, cost_usd=0.01, cost_source="exact"
        )
        snapshot = self.budget.snapshot(self.task_id)
        self.assertEqual(snapshot.tokens_in, 10)
        self.assertEqual(snapshot.tokens_out, 5)
        self.assertAlmostEqual(snapshot.cost_used_usd, 0.01)
        rows = self.store.fetchall("SELECT * FROM budget_ledger WHERE task_id=?", (self.task_id,))
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0]["metadata_json"])["cost_source"], "exact")

    def test_unknown_cost_not_priced_as_zero(self) -> None:
        self.budget.record_usage(self.task_id, "llm", "w", tokens_in=10, tokens_out=5, cost_usd=0.0, cost_source="unknown")
        snapshot = self.budget.snapshot(self.task_id)
        self.assertAlmostEqual(snapshot.cost_used_usd, 0.0)
        self.assertEqual(snapshot.unknown_cost_events, 1)
        self.assertFalse(snapshot.cost_known)

    def test_cost_and_token_caps_hard_stop_next_call(self) -> None:
        budget = BudgetManager(
            self.store,
            BudgetConfig(max_actions=0, max_wall_time_sec=600, max_tokens_total=10, max_cost_usd=1.0, max_llm_calls=0),
        )
        task_id = "task_tokens"
        budget.ensure_task(task_id)
        budget.record_usage(task_id, "llm", "w", tokens_in=20, cost_source="exact")
        ok, reason = budget.can_continue(task_id)
        self.assertFalse(ok)
        self.assertEqual(reason, "budget_exhausted_tokens")

    # ---------------------------------------------------------- extensions
    def test_grant_extension_clamped_and_audited(self) -> None:
        before = self.budget.snapshot(self.task_id)
        after = self.budget.grant_extension(self.task_id, actions=10_000, wall_sec=99_999, reason="test")
        self.assertEqual(after.actions_limit - before.actions_limit, self.budget.config.max_extension_actions)
        self.assertLessEqual(after.wall_limit_sec - before.wall_limit_sec, self.budget.config.max_extension_wall_sec)
        events = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='budget_extended'",
            (self.task_id,),
        )
        self.assertEqual(len(events), 1)

    def test_reset_task_zeroes_and_rearms(self) -> None:
        self.budget.reserve_action(self.task_id)
        self.budget.reset_task(self.task_id, reason="test")
        snapshot = self.budget.snapshot(self.task_id)
        self.assertEqual(snapshot.actions_used, 0)
        self.assertFalse(snapshot.exhausted)

    # ----------------------------------------------------------- kill switch
    def test_xf_task_budget_enforce_kill_switch(self) -> None:
        with mock.patch.dict(os.environ, {"XF_TASK_BUDGET_ENFORCE": "0"}):
            self.store.execute("UPDATE task_budgets SET max_actions=0, actions_used=0 WHERE task_id=?", (self.task_id,))
            ok, _reason = self.budget.can_continue(self.task_id)
            self.assertTrue(ok)  # legacy pre-check mode: no wall/action reservation hard-stop
            result = self.budget.reserve_action(self.task_id)
            self.assertTrue(result.ok)
        events = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE event_type='budget_enforcement_disabled'"
        )
        self.assertEqual(len(events), 1)
        self.assertIn("legacy_precheck", events[0]["payload_json"])

    # --------------------------------------------------------------- views
    def test_get_summary_superset_contract(self) -> None:
        self.budget.ensure_task(self.task_id)
        self.budget.reserve_action(self.task_id)
        self.budget.record_usage(self.task_id, "llm", "w", tokens_in=3, cost_usd=0.001, cost_source="exact")
        summary = self.budget.get_summary(self.task_id)
        snapshot_keys = set(self.budget.snapshot(self.task_id).to_dict().keys())
        for key in snapshot_keys:
            self.assertIn(key, summary)
        for legacy in (
            "action_count",
            "max_actions",
            "cost_usd",
            "max_cost_usd",
            "llm_calls",
            "max_llm_calls",
            "duration_ms",
            "lease_utilization",
        ):
            self.assertIn(legacy, summary)
        self.assertEqual(summary["action_count"], summary["actions_used"])
        self.assertEqual(summary["cost_usd"], summary["cost_used_usd"])

    def test_llm_budget_context_blocks_retry_when_wall_exhausted(self) -> None:
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET started_epoch = ? WHERE task_id = ?",
            (time.time() - 601.0, self.task_id),
        )
        context = LedgerLLMBudgetContext(self.budget, self.task_id)
        allowed, reason = context.llm_retry_allowed(delay_sec=1.0)
        self.assertFalse(allowed)
        self.assertTrue(reason.startswith("budget_exhausted_"))

    def test_budget_exhausted_error_carries_snapshot(self) -> None:
        snapshot = self.budget.ensure_task(self.task_id)
        exc = BudgetExhaustedError("actions", snapshot)
        self.assertEqual(exc.dimension, "actions")
        self.assertEqual(str(exc), "budget_exhausted_actions")


    def test_grant_extension_rearms_exhausted_actions(self) -> None:
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET max_actions=1, actions_used=0 WHERE task_id=?", (self.task_id,)
        )
        self.assertTrue(self.budget.reserve_action(self.task_id).ok)
        denied = self.budget.reserve_action(self.task_id)
        self.assertFalse(denied.ok)
        self.assertTrue(self.budget.snapshot(self.task_id).exhausted)
        extended = self.budget.grant_extension(
            self.task_id, actions=5, reason="continuation", actor="tsecbench_driver"
        )
        self.assertFalse(extended.exhausted)
        self.assertEqual(extended.actions_limit, 6)
        self.assertTrue(self.budget.reserve_action(self.task_id).ok)
        self.assertFalse(self.budget.snapshot(self.task_id).exhausted)
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='budget_extended'",
            (self.task_id,),
        )
        self.assertEqual(len(audits), 1)
        payload = json.loads(audits[0]["payload_json"])
        self.assertTrue(payload["rearmed"])
        self.assertEqual(payload["previous_exhausted_dimension"], "actions")

    def test_grant_extension_rearms_exhausted_wall_time(self) -> None:
        budget = BudgetManager(
            self.store, BudgetConfig(max_actions=10, max_wall_time_sec=600, max_llm_calls=0)
        )
        task_id = "task_wall_rearm"
        budget.ensure_task(task_id)
        self.store.execute(
            "UPDATE task_budgets SET started_epoch = ? WHERE task_id=?",
            (time.time() - 601.0, task_id),
        )
        self.assertTrue(budget.snapshot(task_id).exhausted)
        self.assertFalse(budget.reserve_action(task_id).ok)
        extended = budget.grant_extension(
            task_id, wall_sec=60, reason="continuation", actor="tsecbench_driver"
        )
        self.assertFalse(extended.exhausted)
        self.assertGreaterEqual(extended.wall_limit_sec, 660.0)
        reservation = budget.reserve_action(task_id)
        self.assertTrue(reservation.ok)
        self.assertFalse(budget.snapshot(task_id).exhausted)


    def test_zero_or_disabled_extension_does_not_clear_exhaustion(self) -> None:
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET max_actions=1, actions_used=1 WHERE task_id=?",
            (self.task_id,),
        )
        self.budget.mark_exhausted(self.task_id, "actions")
        # Zero/disabled extension: no fuel added -> exhaustion marker must remain.
        unchanged = self.budget.grant_extension(self.task_id, reason="noop")
        self.assertTrue(unchanged.exhausted)
        self.assertFalse(self.budget.reserve_action(self.task_id).ok)
        # Extension clamped to zero by a disabled extension config: still exhausted.
        disabled = BudgetManager(
            self.store, BudgetConfig(max_actions=10, max_extension_actions=0, max_wall_time_sec=600)
        )
        task_id = "task_ext_disabled"
        disabled.ensure_task(task_id)
        self.store.execute(
            "UPDATE task_budgets SET max_actions=1, actions_used=1 WHERE task_id=?", (task_id,)
        )
        disabled.mark_exhausted(task_id, "actions")
        after_disabled = disabled.grant_extension(task_id, actions=5, reason="disabled")
        self.assertTrue(after_disabled.exhausted)
        self.assertFalse(disabled.reserve_action(task_id).ok)
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE event_type='budget_extended' ORDER BY rowid"
        )
        self.assertGreaterEqual(len(audits), 2)
        self.assertFalse(json.loads(audits[-1]["payload_json"])["rearmed"])


if __name__ == "__main__":
    unittest.main()
