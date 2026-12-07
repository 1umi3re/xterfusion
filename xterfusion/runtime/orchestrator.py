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
        objective_gate: Any = None,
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
        # Optional completion gate: Callable[[str], tuple[bool, str]] | None.
        # None => lazy import of xterfusion.runtime.flag_policy.FlagObjectiveGate.
        self.objective_gate = objective_gate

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

        # Start-of-run hard budget gate: evaluate the objective first, otherwise PAUSE
        # with the verbatim exhaust reason (never leave a forced-RUNNING task running).
        gate_fn = self._resolve_objective_gate()
        budget_snapshot = self.budget_manager.ensure_task(task_id)
        if budget_snapshot.exhausted:
            is_ctf = self._is_ctf_task(task)
            if gate_fn is not None:
                try:
                    gate_ok, _gate_reason = gate_fn(task_id)
                except Exception:
                    gate_ok = False
            else:
                gate_ok = False
            if gate_ok:
                completion_reason = (
                    "flag_objective_satisfied"
                    if is_ctf
                    else "All actionable intents settled."
                )
                self.control_plane.set_task_status(
                    task_id, TaskStatus.COMPLETED, reason=completion_reason, actor="orchestrator"
                )
                self.store.record_audit(
                    task_id=task_id,
                    actor="orchestrator",
                    event_type="task_completed_objective_satisfied",
                    payload={"reason": completion_reason, "budget": budget_snapshot.to_dict()},
                )
            else:
                self.control_plane.set_task_status(
                    task_id,
                    TaskStatus.PAUSED,
                    reason=budget_snapshot.exhaust_reason,
                    actor="orchestrator",
                )
                try:
                    self._settle_timeout_handoff(
                        task_id, budget_snapshot.wall_used_sec, budget_snapshot.exhaust_reason
                    )
                except Exception:
                    pass
                self.store.record_audit(
                    task_id=task_id,
                    actor="orchestrator",
                    event_type="budget_exhausted_runtime_stop",
                    payload={
                        "reason": budget_snapshot.exhaust_reason,
                        "budget": budget_snapshot.to_dict(),
                    },
                )
            observed = self.control_plane.observe(task_id)
            return {
                "task_id": task_id,
                "status": observed["task"]["status"],
                "stop_reason": "" if gate_ok else budget_snapshot.exhaust_reason,
                "rounds_executed": 0,
                "zero_intent_wakeups": 0,
                "verifications": [],
                "coverage": observed["coverage"],
                "structural_metrics": observed["structural_metrics"],
                "budget": observed["budget"],
            }

        # Step 1: Decompose goal only if GOAL node does not yet exist (idempotent resume!)
        existing_goals = self.exploration_graph.list_nodes(task_id, ExplorationNodeType.GOAL)
        if not existing_goals:
            self.goal_agent.decompose(task_id, tier=ModelTier.STANDARD)
            self.save_checkpoint(task_id, "goal_decomposed", {"round": 0})

        rounds_executed = 0
        verifications: list[dict[str, Any]] = []
        zero_intent_wakeups = 0
        halt_reason = ""

        for rnd in range(start_round + 1, start_round + max_rounds + 1):
            allowed, gate_reason = self.control_plane.is_execution_allowed(task_id)
            if not allowed:
                if str(gate_reason).startswith("budget_exhausted_"):
                    halt_reason = "budget"
                    self.store.record_audit(
                        task_id=task_id,
                        actor="orchestrator",
                        event_type="budget_exhausted_runtime_stop",
                        payload={
                            "reason": gate_reason,
                            "budget": self.budget_manager.snapshot(task_id).to_dict(),
                        },
                    )
                else:
                    halt_reason = "gate"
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
                    halt_reason = "no_progress"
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

        # Finalize: always consult the objective/flag gate when still RUNNING.
        self._finalize_with_objective_gate(
            task_id,
            rounds_executed=rounds_executed,
            zero_intent_wakeups=zero_intent_wakeups,
            halt_reason=halt_reason,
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

    # ------------------------------------------------------- objective gate
    @staticmethod
    def _is_ctf_task(task: dict[str, Any] | None) -> bool:
        parsed = (task or {}).get("parsed_goal")
        meta = parsed.get("ctf_meta") if isinstance(parsed, dict) else None
        meta = meta if isinstance(meta, dict) else {}
        return bool(meta.get("is_ctf_task") or meta.get("is_tsecbench_task"))

    def _resolve_objective_gate(self) -> Any:
        """Return Callable[[task_id], (ok, reason)] or None (legacy behavior)."""
        if callable(self.objective_gate):
            return self.objective_gate
        try:
            from xterfusion.runtime.flag_policy import FlagObjectiveGate

            gate = FlagObjectiveGate(
                self.store,
                self.control_plane,
                self.exploration_graph,
                budget_manager=self.budget_manager,
                evidence_store=getattr(self, "evidence_store", None),
                config=None,
            )
            return gate.evaluate
        except ImportError:
            return None

    def _finalize_with_objective_gate(
        self,
        task_id: str,
        *,
        rounds_executed: int,
        zero_intent_wakeups: int,
        halt_reason: str,
    ) -> None:
        final_task = self.control_plane.get_task(task_id)
        if not final_task or final_task["status"] != TaskStatus.RUNNING.value:
            return
        snapshot = self.budget_manager.snapshot(task_id)
        gate_fn = self._resolve_objective_gate()
        if gate_fn is None:
            # Legacy behavior when the flag stream / gate is not installed.
            self.control_plane.set_task_status(
                task_id,
                TaskStatus.COMPLETED,
                reason="All actionable intents settled.",
                actor="orchestrator",
            )
            self.context.save_transfer_brief(
                source_task_id=task_id,
                target_signature=final_task["name"],
                entry_points=["/", "/.env", "/api/internal-hosts", "/repo-leak"],
                techniques=["http_probe", "repo_inspect", "scoped_internal_port_check"],
                caveats=["Verify every endpoint independently; stop immediately on unknown internal IPs."],
            )
            return
        gate_ok = False
        gate_reason = ""
        if gate_fn is not None:
            try:
                gate_ok, gate_reason = gate_fn(task_id)
            except Exception:
                gate_ok, gate_reason = False, ""
        is_ctf = self._is_ctf_task(final_task)
        if gate_ok:
            completion_reason = "flag_objective_satisfied" if is_ctf else "All actionable intents settled."
            self.control_plane.set_task_status(
                task_id, TaskStatus.COMPLETED, reason=completion_reason, actor="orchestrator"
            )
            self.store.record_audit(
                task_id=task_id,
                actor="orchestrator",
                event_type="task_completed_objective_satisfied",
                payload={"reason": completion_reason, "budget": snapshot.to_dict()},
            )
            self.context.save_transfer_brief(
                source_task_id=task_id,
                target_signature=final_task["name"],
                entry_points=["/", "/.env", "/api/internal-hosts", "/repo-leak"],
                techniques=["http_probe", "repo_inspect", "scoped_internal_port_check"],
                caveats=["Verify every endpoint independently; stop immediately on unknown internal IPs."],
            )
            return
        if snapshot.exhausted:
            pause_reason = snapshot.exhaust_reason or f"budget_exhausted_{snapshot.exhausted_dimension}"
            self.control_plane.set_task_status(
                task_id, TaskStatus.PAUSED, reason=pause_reason, actor="orchestrator"
            )
            try:
                self._settle_timeout_handoff(task_id, snapshot.wall_used_sec, pause_reason)
            except Exception:
                pass
            return
        # Flag-gap while budget headroom remains: orchestrator owns the stop suffix.
        base_reason = gate_reason or "flag_objective_incomplete"
        suffix = ""
        if halt_reason == "no_progress" or zero_intent_wakeups > 0:
            suffix = ";no_progress"
        elif rounds_executed > 0:
            suffix = ";rounds_exhausted"
        final_reason = base_reason + suffix
        self.control_plane.set_task_status(
            task_id, TaskStatus.PAUSED, reason=final_reason, actor="orchestrator"
        )
        try:
            meta = (final_task.get("parsed_goal") or {}).get("ctf_meta") or {}
            flags_remaining = (
                (meta.get("remaining_flags") or {
                    "remaining": meta.get("correct_flag_count"),
                    "total": meta.get("flag_count"),
                })
                if meta
                else None
            )
        except Exception:
            flags_remaining = None
        self.store.record_audit(
            task_id=task_id,
            actor="orchestrator",
            event_type="task_completion_gated_flags_remaining",
            payload={
                "gate_reason": base_reason,
                "final_reason": final_reason,
                "flags_remaining": flags_remaining,
                "budget": snapshot.to_dict(),
            },
        )
        try:
            self._settle_timeout_handoff(task_id, snapshot.wall_used_sec, final_reason)
        except Exception:
            pass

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
