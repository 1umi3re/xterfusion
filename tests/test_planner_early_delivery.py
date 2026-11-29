"""Regression: a verified early-stage flag must not skip remaining goal todos.

Real WebUI lab dispatch exposed this: the pi agent verified an Internet-layer
backup flag, and PlannerAgent's "early delivery" shortcut marked the pending
DMZ-validation todo as SKIPPED, so the task completed before requesting Stage
Gate #1. Remaining pending todos must be planned/dispatched instead.
"""

from __future__ import annotations

import json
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
    TodoStatus,
    new_id,
    utc_now_iso,
)


class PlannerEarlyDeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="xf_planner_early_")
        self.app = XterFusionApp(
            Path(self.tmp.name) / "data", harness_name="native", proxy_port=0
        )
        self.task = self.app.control.create_task(
            name="Early delivery regression",
            raw_goal="Authorized multi-stage assessment: internet -> DMZ -> intranet.",
            scope=ScopePolicy(
                allowed_hosts=["172.31.1.10", "172.31.10.10"],
                allowed_ports=[80, 443],
            ),
        )
        self.task_id = self.task["task_id"]

    def tearDown(self) -> None:
        self.app.close()
        self.tmp.cleanup()

    def _seed_internet_stage_done(self) -> str:
        self.app.exploration.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FACT,
            title="[pi] http_probe GET /",
            summary="Internet public portal mapped",
            created_by="worker_test",
            status=NodeStatus.COMPLETED,
            payload={"fact_tags": ["http_surface_mapped", "harness_pi_executed"]},
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.9,
                invalidation_conditions="Target changes",
                evidence_hashes=["sha_fact_internet"],
            ),
        )
        self.app.exploration.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="Internet backup flag",
            summary="Public backup exposed an early-stage flag.",
            created_by="verifier_test",
            status=NodeStatus.VERIFIED,
            payload={"captured_flag": "FLAG{INTERNET_BACKUP_LEAK_2026}", "severity": "high"},
            evidence=EvidenceMeta(
                source="verifier:reprobe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="Backup removed",
                evidence_hashes=["sha_finding_internet"],
            ),
        )
        todo_id = new_id("todo")
        now = utc_now_iso()
        with self.app.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO planner_todos
                (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                 target_hint, intent_template_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, '[]', ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    todo_id,
                    self.task_id,
                    "Validate leaked DMZ edge exposure",
                    "Validate https://172.31.10.10:443 and capture intranet hints for a Stage Gate.",
                    json.dumps(["http_surface_mapped"]),
                    "172.31.10.10",
                    json.dumps(
                        {
                            "action_kind": "web_recon",
                            "target": "172.31.10.10",
                            "port": 443,
                            "paths": ["/", "/api/internal-status"],
                        }
                    ),
                    now,
                    now,
                ),
            )
        return todo_id

    def test_verified_early_flag_does_not_skip_pending_goal_todo(self) -> None:
        todo_id = self._seed_internet_stage_done()
        intents = self.app.planner_agent.wakeup_and_plan(self.task_id)
        self.assertTrue(intents, "Planner should dispatch the pending DMZ todo, not early-deliver")
        todos = self.app.planner_agent.list_todos(self.task_id)
        pending = next(t for t in todos if t["todo_id"] == todo_id)
        self.assertEqual(
            pending["status"],
            TodoStatus.DISPATCHED.value,
            f"DMZ todo must be dispatched, got status={pending['status']}",
        )
        audit = self.app.store.get_audit_events(self.task_id, limit=50)
        self.assertFalse(
            any(e["event_type"] == "planner_early_delivery_zero_intent" for e in audit),
            "early-delivery shortcut must not fire while pending goal todos exist",
        )

    def test_unmet_llm_invented_required_fact_is_relaxed_instead_of_deadlocking(self) -> None:
        now = utc_now_iso()
        done_id = new_id("todo")
        pending_id = new_id("todo")
        with self.app.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO planner_todos
                (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                 target_hint, intent_template_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, '[]', '[]', ?, ?, 'done', ?, ?)
                """,
                (
                    done_id,
                    self.task_id,
                    "Internet recon",
                    "Done recon.",
                    "172.31.1.10",
                    json.dumps({"action_kind": "web_recon", "target": "172.31.1.10", "port": 80}),
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO planner_todos
                (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                 target_hint, intent_template_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    pending_id,
                    self.task_id,
                    "Map DMZ edge",
                    "LLM invented a fact tag that no harness emits.",
                    json.dumps([done_id]),
                    json.dumps(["public_portal_flag_verified", "dmz_intranet_disclosed", "made_up_fact_xyz"]),
                    "172.31.10.10",
                    json.dumps({"action_kind": "web_recon", "target": "172.31.10.10", "port": 443}),
                    now,
                    now,
                ),
            )
        intents = self.app.planner_agent.wakeup_and_plan(self.task_id)
        self.assertTrue(intents, "Planner must relax unmet required_facts and dispatch the todo")
        todos = self.app.planner_agent.list_todos(self.task_id)
        pending = next(t for t in todos if t["todo_id"] == pending_id)
        self.assertEqual(pending["status"], TodoStatus.DISPATCHED.value)
        self.assertEqual(pending["required_facts"], [])
        audit = self.app.store.get_audit_events(self.task_id, limit=50)
        self.assertTrue(
            any(e["event_type"] == "planner_relaxed_unmet_required_facts" for e in audit),
            "relaxation must be audited",
        )


if __name__ == "__main__":
    unittest.main()
