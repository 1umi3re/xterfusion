"""Main Orchestrator loop with checkpointing, crash recovery, and timeout settlement (M1-M3)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import time
from typing import Any

from xterfusion.control.budget import BudgetManager
from xterfusion.control.controller import ControlPlane
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import (
    ExplorationNodeType,
    ModelTier,
    NodeStatus,
    TaskStatus,
    new_id,
    utc_now_iso,
)
from xterfusion.runtime.agents import GoalAgent, PlannerAgent, WorkerAgent
from xterfusion.runtime.context import ContextGovernor
from xterfusion.storage.db import StateStore
from xterfusion.verifier import IndependentVerifier


class Orchestrator:
    """Drives Goal -> Planner -> Worker -> Verifier cycles with durable checkpoints."""

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph,
        exploration_graph: ExplorationGraph,
        coverage: CoverageCalculator,
        control_plane: ControlPlane,
        budget_manager: BudgetManager,
        context: ContextGovernor,
        goal_agent: GoalAgent,
        planner_agent: PlannerAgent,
        worker_agent: WorkerAgent,
        verifier: IndependentVerifier,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.coverage = coverage
        self.control_plane = control_plane
        self.budget_manager = budget_manager
        self.context = context
        self.goal_agent = goal_agent
        self.planner_agent = planner_agent
        self.worker_agent = worker_agent
        self.verifier = verifier

    def save_checkpoint(self, task_id: str, phase: str, state: dict[str, Any]) -> str:
        cp_id = new_id("chk")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO checkpoints (checkpoint_id, task_id, phase, state_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (cp_id, task_id, phase, json.dumps(state, ensure_ascii=False), utc_now_iso()),
            )
        return cp_id

    def get_latest_checkpoint(self, task_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            """
            SELECT * FROM checkpoints
            WHERE task_id = ?
            ORDER BY created_at DESC, rowid DESC
            LIMIT 1
            """,
            (task_id,),
        )
        if not row:
            return None
        row["state"] = json.loads(row.pop("state_json"))
        return row

    def run_task(
        self,
        task_id: str,
        max_rounds: int = 8,
        simulate_crash_after_round: int | None = None,
        max_parallel_workers: int = 1,
    ) -> dict[str, Any]:
        """Execute or resume a task from its last persisted checkpoint."""
        task = self.control_plane.get_task(task_id)
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")

        t_start = time.monotonic()
        current_tier = ModelTier.FAST
        last_cp = self.get_latest_checkpoint(task_id)
        start_round = int(last_cp["state"].get("round", 0)) if last_cp else 0

        if task["status"] in (TaskStatus.PENDING.value, TaskStatus.PAUSED.value, TaskStatus.RUNNING.value):
            self.control_plane.set_task_status(task_id, TaskStatus.RUNNING, actor="orchestrator")

        # Step 1: Decompose goal only if GOAL node does not yet exist (idempotent resume!)
        existing_goals = self.exploration_graph.list_nodes(task_id, ExplorationNodeType.GOAL)
        if not existing_goals:
            self.goal_agent.decompose(task_id, tier=ModelTier.STANDARD)
            self.save_checkpoint(task_id, "goal_decomposed", {"round": 0})

        rounds_executed = 0
        verifications: list[dict[str, Any]] = []
        zero_intent_wakeups = 0

        for rnd in range(start_round + 1, start_round + max_rounds + 1):
            allowed, gate_reason = self.control_plane.is_execution_allowed(task_id)
            if not allowed:
                self.save_checkpoint(
                    task_id,
                    "halted_by_gate",
                    {"round": rnd - 1, "reason": gate_reason},
                )
                break

            elapsed = time.monotonic() - t_start
            esc = self.budget_manager.evaluate_timebox(elapsed, current_tier)
            current_tier = esc.recommended_tier
            if esc.action == "abort":
                settled = self._settle_timeout_handoff(task_id, elapsed, esc.reason)
                self.store.record_audit(
                    task_id=task_id,
                    actor="orchestrator",
                    event_type="timebox_abort_settlement",
                    payload={
                        "elapsed_sec": elapsed,
                        "reason": esc.reason,
                        "settled_summary_node_id": settled["summary_node_id"],
                        "persisted_facts_count": settled["persisted_facts_count"],
                    },
                )
                break

            # Resume any OPEN/IN_PROGRESS intents left over from a crash before asking Planner
            open_intents = [
                n
                for n in self.exploration_graph.list_nodes(task_id, ExplorationNodeType.INTENT)
                if n.status in (NodeStatus.OPEN, NodeStatus.IN_PROGRESS)
            ]
            if not open_intents:
                if self.context.should_wake_planner(task_id, force=True):
                    open_intents = self.planner_agent.wakeup_and_plan(task_id, tier=current_tier)
                if not open_intents:
                    zero_intent_wakeups += 1
                    break

            if max_parallel_workers > 1 and len(open_intents) > 1:
                workers_n = min(max_parallel_workers, len(open_intents), 4)
                with ThreadPoolExecutor(max_workers=workers_n) as pool:
                    fut_map = {
                        pool.submit(self.worker_agent.execute_intent, intent): intent
                        for intent in open_intents
                    }
                    for fut in as_completed(fut_map):
                        outcome = fut.result()
                        for fid in outcome["finding_ids"]:
                            v = self.verifier.verify_finding(fid)
                            verifications.append(
                                {
                                    "finding_id": v.finding_id,
                                    "verdict": v.verdict.value,
                                    "reason": v.reason,
                                    "verifier_session_id": v.verifier_session_id,
                                }
                            )
            else:
                for intent in open_intents:
                    ok_now, _ = self.control_plane.is_execution_allowed(task_id)
                    if not ok_now:
                        break
                    outcome = self.worker_agent.execute_intent(intent)
                    for fid in outcome["finding_ids"]:
                        v = self.verifier.verify_finding(fid)
                        verifications.append(
                            {
                                "finding_id": v.finding_id,
                                "verdict": v.verdict.value,
                                "reason": v.reason,
                                "verifier_session_id": v.verifier_session_id,
                            }
                        )

            # Verify any other pending CANDIDATE findings
            for cand in self.exploration_graph.list_nodes(
                task_id, ExplorationNodeType.FINDING, NodeStatus.CANDIDATE
            ):
                v = self.verifier.verify_finding(cand.node_id)
                verifications.append(
                    {
                        "finding_id": v.finding_id,
                        "verdict": v.verdict.value,
                        "reason": v.reason,
                        "verifier_session_id": v.verifier_session_id,
                    }
                )

            # Layer-2 Context Governance: compress cold facts when graph grows
            self.context.compress_cold_nodes(task_id)
            rounds_executed += 1
            self.save_checkpoint(
                task_id,
                "round_completed",
                {"round": rnd, "tier": current_tier.value},
            )

            if simulate_crash_after_round is not None and rounds_executed >= simulate_crash_after_round:
                # Simulated abrupt interruption leaving SQLite checkpoint intact for recovery test
                return {
                    "task_id": task_id,
                    "status": "interrupted_for_recovery_test",
                    "rounds_executed": rounds_executed,
                    "checkpoint": self.get_latest_checkpoint(task_id),
                }

        # Finalize task status cleanly if still RUNNING
        final_task = self.control_plane.get_task(task_id)
        if final_task and final_task["status"] == TaskStatus.RUNNING.value:
            self.control_plane.set_task_status(
                task_id, TaskStatus.COMPLETED, reason="All actionable intents settled.", actor="orchestrator"
            )
            # Save a reusable transfer brief (directions only, verify-first)
            self.context.save_transfer_brief(
                source_task_id=task_id,
                target_signature=final_task["name"],
                entry_points=["/", "/.env", "/api/internal-hosts", "/repo-leak"],
                techniques=["http_probe", "repo_inspect", "scoped_internal_port_check"],
                caveats=["Verify every endpoint independently; stop immediately on unknown internal IPs."],
            )

        observed = self.control_plane.observe(task_id)
        return {
            "task_id": task_id,
            "status": observed["task"]["status"],
            "rounds_executed": rounds_executed,
            "zero_intent_wakeups": zero_intent_wakeups,
            "verifications": verifications,
            "coverage": observed["coverage"],
            "structural_metrics": observed["structural_metrics"],
            "budget": observed["budget"],
        }

    def _settle_timeout_handoff(
        self,
        task_id: str,
        elapsed_sec: float,
        reason: str,
    ) -> dict[str, Any]:
        """Persist a <=150-line timeout settlement handoff node so partial progress is never lost (§2.1, P5, M2)."""
        facts = self.exploration_graph.list_nodes(task_id, ExplorationNodeType.FACT)
        todos = self.planner_agent.list_todos(task_id)
        pending_titles = [t["title"] for t in todos if t["status"] == "pending"]
        completed_steps = [f"[{f.node_id}] {f.title}" for f in facts[-25:]]
        handoff_text = self.context.build_handoff_summary(
            intent_id="timeout_settlement",
            worker_id="orchestrator_timebox",
            completed_steps=completed_steps,
            open_leads=pending_titles,
            fact_ids=[f.node_id for f in facts],
            max_lines=150,
        )
        summary_node = self.exploration_graph.add_node(
            task_id=task_id,
            node_type=ExplorationNodeType.SUMMARY,
            title=f"Timeout Settlement Handoff ({len(facts)} facts preserved)",
            summary=handoff_text[:1500],
            created_by="orchestrator",
            status=NodeStatus.COMPLETED,
            payload={
                "settlement_type": "timebox_abort",
                "elapsed_sec": round(elapsed_sec, 3),
                "reason": reason,
                "persisted_fact_ids": [f.node_id for f in facts],
                "handoff_line_count": len(handoff_text.splitlines()),
            },
        )
        return {
            "summary_node_id": summary_node.node_id,
            "persisted_facts_count": len(facts),
            "handoff_line_count": len(handoff_text.splitlines()),
        }
