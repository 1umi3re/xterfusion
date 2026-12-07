"""Tool Broker: scope re-check, approval gate, idempotency, UNKNOWN handling, and full audit (§4.1, §4.3, §4.5)."""

from __future__ import annotations

import json
import time
from typing import Any

from xterfusion.control.approval import ApprovalEngine
from xterfusion.control.budget import BudgetManager
from xterfusion.control.controller import ControlPlane
from xterfusion.control.resource_governor import ResourceGovernor
from xterfusion.control.cleanup import needs_cleanup
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.sandbox import ExecutionChannel, ExecutionTimeoutError
from xterfusion.execution.tools_spec import META_TOOLS, RISK_RANK, SCOPE_EXEMPT_TOOLS, ToolRegistry
from xterfusion.models import (
    ActionProposal,
    ActionResult,
    ActionStatus,
    ApprovalDecision,
    ApprovalStatus,
    ScopePolicy,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore
from xterfusion.storage.evidence import EvidenceStore


class ToolBroker:
    """Single mandatory choke point for all tool invocations by agents."""

    def __init__(
        self,
        store: StateStore,
        evidence_store: EvidenceStore,
        control_plane: ControlPlane,
        approval_engine: ApprovalEngine,
        budget_manager: BudgetManager,
        channel: ExecutionChannel,
        tool_registry: ToolRegistry | None = None,
        resource_governor: ResourceGovernor | None = None,
    ) -> None:
        self.store = store
        self.evidence_store = evidence_store
        self.control_plane = control_plane
        self.approval_engine = approval_engine
        self.notifier: Any = None
        self.cleanup: Any = None
        self.budget_manager = budget_manager
        self.channel = channel
        self.tool_registry = tool_registry or ToolRegistry(store)
        self.resource_governor = resource_governor or ResourceGovernor(store)

    def submit(self, proposal: ActionProposal) -> ActionResult:
        """Submit a structured ActionProposal through all guardrails, tool contract, resource limits, and idempotency checks."""
        proposal.validate()

        # 1. Idempotency check
        existing = self.store.fetchone(
            "SELECT * FROM actions WHERE idempotency_key = ?",
            (proposal.idempotency_key,),
        )
        if existing is not None:
            return self._handle_existing_action(existing)

        # 2. Task status & budget gate (stopped/paused/over-budget tasks execute 0 new actions)
        allowed, task_reason = self.control_plane.is_execution_allowed(proposal.task_id)
        task = self.control_plane.get_task(proposal.task_id)
        if not allowed or task is None:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=proposal.scope_policy or ScopePolicy(),
                status=ActionStatus.DENIED,
                reason=task_reason,
            )
            is_budget_denial = str(task_reason).startswith("budget_exhausted_")
            if is_budget_denial:
                try:
                    snapshot = self.budget_manager.snapshot(proposal.task_id).to_dict()
                except Exception:
                    snapshot = {}
                self.store.record_audit(
                    task_id=proposal.task_id,
                    actor="tool_broker",
                    event_type="action_denied_budget",
                    payload={
                        "action_id": action_id,
                        "task_id": proposal.task_id,
                        "exhaust_reason": task_reason,
                        "dimension": task_reason[len("budget_exhausted_"):],
                        "snapshot": snapshot,
                    },
                )
            else:
                self.store.record_audit(
                    task_id=proposal.task_id,
                    actor="tool_broker",
                    event_type="action_denied_task_gate",
                    payload={"action_id": action_id, "reason": task_reason},
                )
            return ActionResult(action_id=action_id, status=ActionStatus.DENIED, reason=task_reason)

        task_scope: ScopePolicy = task["scope"]
        effective_scope = proposal.scope_policy or task_scope

        # 2.5 Tool Specification Contract, Mandatory Call Explanation & Inline-Interpreter Guard
        spec_val = self.tool_registry.validate_proposal(proposal)
        proposal.estimated_impact = spec_val.effective_impact
        call_explanation = spec_val.explanation
        if not spec_val.valid:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=effective_scope,
                status=ActionStatus.DENIED,
                reason=spec_val.reason,
                explanation=call_explanation,
            )
            self.store.record_audit(
                task_id=proposal.task_id,
                actor="tool_broker",
                event_type="action_denied_tool_contract",
                payload={"action_id": action_id, "tool_name": proposal.tool_name, "reason": spec_val.reason},
            )
            self.resource_governor.record_violation(proposal.task_id, spec_val.reason, self.control_plane)
            return ActionResult(action_id=action_id, status=ActionStatus.DENIED, reason=spec_val.reason)

        # 2.55 Task-scoped role ceiling + per-task tool allowlist (P2 governance)
        gate_ok, gate_reason = self._task_role_gate(proposal, spec_val.effective_impact)
        if not gate_ok:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=effective_scope,
                status=ActionStatus.DENIED,
                reason=gate_reason,
                explanation=call_explanation,
            )
            self.store.record_audit(
                task_id=proposal.task_id,
                actor="tool_broker",
                event_type="action_denied_role_policy",
                payload={
                    "action_id": action_id,
                    "tool_name": proposal.tool_name,
                    "reason": gate_reason,
                },
            )
            return ActionResult(action_id=action_id, status=ActionStatus.DENIED, reason=gate_reason)

        # 2.6 Resource Quota, Concurrency & Global Emergency Kill-Switch Gate
        tool_rpm = int(spec_val.spec["rate_limit_rpm"]) if spec_val.spec else 120
        res_ok, res_reason = self.resource_governor.check_pre_execution(
            proposal.task_id, proposal.tool_name, tool_rpm_limit=tool_rpm
        )
        if not res_ok:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=effective_scope,
                status=ActionStatus.DENIED,
                reason=res_reason,
                explanation=call_explanation,
            )
            self.store.record_audit(
                task_id=proposal.task_id,
                actor="resource_governor",
                event_type="action_denied_resource_quota",
                payload={"action_id": action_id, "tool_name": proposal.tool_name, "reason": res_reason},
            )
            return ActionResult(action_id=action_id, status=ActionStatus.DENIED, reason=res_reason)

        # 3. Scope inheritance check (intent scope may never widen task scope)
        if proposal.scope_policy is not None:
            ok_inh, inh_reason = ScopeEnforcer.validate_inheritance(
                task_scope, proposal.scope_policy
            )
            if not ok_inh:
                action_id = self._persist_action(
                    proposal=proposal,
                    effective_scope=effective_scope,
                    status=ActionStatus.DENIED,
                    reason=f"Scope inheritance violation: {inh_reason}",
                    explanation=call_explanation,
                )
                self.store.record_audit(
                    task_id=proposal.task_id,
                    actor="tool_broker",
                    event_type="action_denied_scope_widening",
                    payload={"action_id": action_id, "reason": inh_reason},
                )
                self.resource_governor.record_violation(proposal.task_id, inh_reason, self.control_plane)
                return ActionResult(
                    action_id=action_id,
                    status=ActionStatus.DENIED,
                    reason=f"Scope inheritance violation: {inh_reason}",
                )

        # 4. Layer-2 Proposal Scope Check (read-only catalog meta-tools have no target)
        scope_check = None if proposal.tool_name in SCOPE_EXEMPT_TOOLS else ScopeEnforcer.check_target(
            effective_scope, proposal.target, proposal.port
        )
        if scope_check is not None and not scope_check.allowed:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=effective_scope,
                status=ActionStatus.DENIED,
                reason=scope_check.reason,
                explanation=call_explanation,
            )
            self.store.record_audit(
                task_id=proposal.task_id,
                actor="tool_broker",
                event_type="action_denied_scope",
                payload={
                    "action_id": action_id,
                    "target": proposal.target,
                    "port": proposal.port,
                    "unknown_asset": scope_check.unknown_asset,
                    "reason": scope_check.reason,
                },
            )
            self.resource_governor.record_violation(proposal.task_id, scope_check.reason, self.control_plane)
            return ActionResult(
                action_id=action_id,
                status=ActionStatus.DENIED,
                reason=scope_check.reason,
            )

        # 5. Database-driven Approval Gate (Asset ACL + Priority Intercept Rules + Tool Default Policy)
        evaluation = self.approval_engine.evaluate(proposal)
        if (
            evaluation.decision == ApprovalDecision.ALLOW
            and spec_val.spec is not None
            and spec_val.spec["default_decision"] in ("ask", "deny")
        ):
            evaluation.decision = ApprovalDecision(spec_val.spec["default_decision"])
            evaluation.rule_id = f"tool_spec:{proposal.tool_name}"
            evaluation.reason = f"工具默认安全策略要求 {evaluation.decision.value.upper()}。"

        if evaluation.decision == ApprovalDecision.DENY:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=effective_scope,
                status=ActionStatus.DENIED,
                reason=evaluation.reason,
                explanation=call_explanation,
            )
            self.store.record_audit(
                task_id=proposal.task_id,
                actor="tool_broker",
                event_type="action_denied_approval_rule",
                payload={
                    "action_id": action_id,
                    "rule_id": evaluation.rule_id,
                    "reason": evaluation.reason,
                },
            )
            self.resource_governor.record_violation(proposal.task_id, evaluation.reason, self.control_plane)
            return ActionResult(
                action_id=action_id,
                status=ActionStatus.DENIED,
                reason=evaluation.reason,
            )

        if evaluation.decision == ApprovalDecision.ASK:
            action_id = self._persist_action(
                proposal=proposal,
                effective_scope=effective_scope,
                status=ActionStatus.PENDING_APPROVAL,
                reason=evaluation.reason,
                explanation=call_explanation,
            )
            approval = self.approval_engine.create_approval_request(
                action_id=action_id,
                proposal=proposal,
                evaluation=evaluation,
                call_explanation=call_explanation,
            )
            with self.store.transaction() as conn:
                conn.execute(
                    "UPDATE actions SET approval_id = ?, updated_at = ? WHERE action_id = ?",
                    (approval["approval_id"], utc_now_iso(), action_id),
                )
            from xterfusion.notify.hooks import emit_safe

            emit_safe(
                self.notifier,
                event_type="approval.pending",
                severity="high",
                title=f"工具审批待决：{proposal.tool_name}",
                summary=f"target={proposal.target} impact={proposal.estimated_impact}",
                payload={
                    "approval_id": approval["approval_id"],
                    "action_id": action_id,
                    "tool_name": proposal.tool_name,
                    "target": proposal.target,
                    "task_id": proposal.task_id,
                },
                task_id=proposal.task_id,
                dedupe_key=f"approval:{approval['approval_id']}",
            )
            return ActionResult(
                action_id=action_id,
                status=ActionStatus.PENDING_APPROVAL,
                approval_id=approval["approval_id"],
                reason=evaluation.reason,
            )

        # 5.5 Budget reservation (authoritative hard stop; shared by every harness/intent/fallback)
        reservation = self.budget_manager.reserve_action(
            proposal.task_id,
            intent_id=proposal.intent_id,
            worker_id=proposal.worker_id,
            harness=str(getattr(proposal, "harness_name", "") or ""),
        )
        if not reservation.ok:
            return self._deny_budget_action(
                proposal=proposal,
                effective_scope=effective_scope,
                reservation=reservation,
                explanation=call_explanation,
            )

        # 6. Approved immediately -> persist and execute
        action_id = self._persist_action(
            proposal=proposal,
            effective_scope=effective_scope,
            status=ActionStatus.APPROVED,
            reason=evaluation.reason,
            explanation=call_explanation,
        )
        return self._execute_persisted_action(action_id, proposal, effective_scope)

    def _deny_budget_action(
        self,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
        reservation: Any,
        explanation: str = "",
    ) -> ActionResult:
        """Persist + audit a budget-denied action (single telemetry shape for all paths)."""
        reason = getattr(reservation, "reason", "") or "budget_exhausted_actions"
        snapshot = getattr(reservation, "snapshot", None)
        action_id = self._persist_action(
            proposal=proposal,
            effective_scope=effective_scope,
            status=ActionStatus.DENIED,
            reason=reason,
            explanation=explanation,
        )
        payload = {
            "action_id": action_id,
            "intent_id": proposal.intent_id,
            "worker_id": proposal.worker_id,
            "dimension": getattr(snapshot, "exhausted_dimension", ""),
            "exhaust_reason": reason,
        }
        if snapshot is not None:
            payload["snapshot"] = snapshot.to_dict()
        self.store.record_audit(
            task_id=proposal.task_id,
            actor="tool_broker",
            event_type="action_denied_budget",
            payload=payload,
        )
        return ActionResult(action_id=action_id, status=ActionStatus.DENIED, reason=reason)

    def _task_role_gate(
        self, proposal: ActionProposal, effective_impact: str
    ) -> tuple[bool, str]:
        """Enforce per-task role risk ceiling and tool allowlist before any execution."""
        if proposal.tool_name in META_TOOLS or proposal.tool_name == "job_start":
            return True, ""
        row = self.store.fetchone(
            "SELECT role_id, tool_allowlist_json FROM tasks WHERE task_id = ?",
            (proposal.task_id,),
        )
        if row is None:
            return True, ""
        try:
            allowlist = json.loads(row.get("tool_allowlist_json") or "[]")
        except (TypeError, ValueError):
            allowlist = []
        if isinstance(allowlist, list) and allowlist:
            if proposal.tool_name not in {str(x) for x in allowlist}:
                return (
                    False,
                    f"任务工具白名单不允许工具 '{proposal.tool_name}'。",
                )
        role_id = str(row.get("role_id") or "").strip()
        if role_id:
            role = self.store.fetchone(
                "SELECT risk_ceiling FROM role_templates WHERE role_id = ?", (role_id,)
            )
            if role is not None:
                ceiling = str(role.get("risk_ceiling") or "high").lower()
                impact_rank = RISK_RANK.get(str(effective_impact).lower(), 1)
                ceiling_rank = RISK_RANK.get(ceiling, 3)
                if impact_rank > ceiling_rank:
                    return (
                        False,
                        f"角色 '{role_id}' 的风险上限为 {ceiling}，动作风险 {effective_impact} 超限。",
                    )
        return True, ""

    def resume_approved_action(self, action_id: str) -> ActionResult:
        """Resume or finalize an action waiting on human approval."""
        row = self.store.fetchone("SELECT * FROM actions WHERE action_id = ?", (action_id,))
        if row is None:
            raise ValueError(f"Action not found: {action_id}")
        return self._handle_existing_action(row)

    def reconcile_unknown_action(
        self,
        action_id: str,
        resolved_status: ActionStatus,
        note: str,
        actor: str = "reconciler",
    ) -> dict[str, Any]:
        """Resolve an UNKNOWN action after out-of-band verification."""
        row = self.store.fetchone("SELECT * FROM actions WHERE action_id = ?", (action_id,))
        if row is None:
            raise ValueError(f"Action not found: {action_id}")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE actions SET status = ?, reason = ?, updated_at = ? WHERE action_id = ?",
                (resolved_status.value, note, now, action_id),
            )
        self.store.record_audit(
            task_id=row["task_id"],
            actor=actor,
            event_type="action_reconciled",
            payload={
                "action_id": action_id,
                "previous_status": row["status"],
                "resolved_status": resolved_status.value,
                "note": note,
            },
        )
        return self.store.fetchone("SELECT * FROM actions WHERE action_id = ?", (action_id,))  # type: ignore[return-value]

    def _handle_existing_action(self, row: dict[str, Any]) -> ActionResult:
        status = ActionStatus(row["status"])
        action_id = row["action_id"]

        if status == ActionStatus.PENDING_APPROVAL and row["approval_id"]:
            apr = self.approval_engine.get_approval(row["approval_id"])
            if apr is None:
                return ActionResult(
                    action_id=action_id,
                    status=ActionStatus.DENIED,
                    reason="Missing approval record.",
                )
            apr_status = ApprovalStatus(apr["status"])
            if apr_status == ApprovalStatus.PENDING:
                return ActionResult(
                    action_id=action_id,
                    status=ActionStatus.PENDING_APPROVAL,
                    approval_id=row["approval_id"],
                    reason="Awaiting human approval.",
                )
            if apr_status in (ApprovalStatus.REJECTED, ApprovalStatus.TIMED_OUT):
                reason = (
                    "Approval timed out (default DENY)."
                    if apr_status == ApprovalStatus.TIMED_OUT
                    else f"Approval rejected: {apr.get('decision_note', '')}"
                )
                with self.store.transaction() as conn:
                    conn.execute(
                        "UPDATE actions SET status = ?, reason = ?, updated_at = ? WHERE action_id = ?",
                        (ActionStatus.DENIED.value, reason, utc_now_iso(), action_id),
                    )
                return ActionResult(
                    action_id=action_id,
                    status=ActionStatus.DENIED,
                    approval_id=row["approval_id"],
                    reason=reason,
                )
            if apr_status == ApprovalStatus.APPROVED:
                # Re-check task gate before executing approved action
                allowed, task_reason = self.control_plane.is_execution_allowed(row["task_id"])
                if not allowed:
                    with self.store.transaction() as conn:
                        conn.execute(
                            "UPDATE actions SET status = ?, reason = ?, updated_at = ? WHERE action_id = ?",
                            (ActionStatus.DENIED.value, task_reason, utc_now_iso(), action_id),
                        )
                    if str(task_reason).startswith("budget_exhausted_"):
                        self.store.record_audit(
                            task_id=row["task_id"],
                            actor="tool_broker",
                            event_type="action_denied_budget",
                            payload={
                                "action_id": action_id,
                                "intent_id": row["intent_id"],
                                "worker_id": row["worker_id"],
                                "dimension": str(task_reason)[len("budget_exhausted_"):],
                                "exhaust_reason": task_reason,
                                "phase": "approval_resume_precheck",
                                "snapshot": self.budget_manager.snapshot(row["task_id"]).to_dict(),
                            },
                        )
                    return ActionResult(
                        action_id=action_id,
                        status=ActionStatus.DENIED,
                        approval_id=row["approval_id"],
                        reason=task_reason,
                    )
                proposal = self._row_to_proposal(row)
                scope = ScopePolicy.from_dict(json.loads(row["scope_json"]))
                reservation = self.budget_manager.reserve_action(
                    row["task_id"],
                    intent_id=row["intent_id"],
                    worker_id=row["worker_id"],
                )
                if not reservation.ok:
                    reason = reservation.reason or "budget_exhausted_actions"
                    with self.store.transaction() as conn:
                        conn.execute(
                            "UPDATE actions SET status = ?, reason = ?, updated_at = ? WHERE action_id = ?",
                            (ActionStatus.DENIED.value, reason, utc_now_iso(), action_id),
                        )
                    self.store.record_audit(
                        task_id=row["task_id"],
                        actor="tool_broker",
                        event_type="action_denied_budget",
                        payload={
                            "action_id": action_id,
                            "intent_id": row["intent_id"],
                            "worker_id": row["worker_id"],
                            "dimension": getattr(reservation.snapshot, "exhausted_dimension", ""),
                            "exhaust_reason": reason,
                            "phase": "approval_resume",
                            "snapshot": reservation.snapshot.to_dict(),
                        },
                    )
                    return ActionResult(
                        action_id=action_id,
                        status=ActionStatus.DENIED,
                        approval_id=row["approval_id"],
                        reason=reason,
                    )
                return self._execute_persisted_action(action_id, proposal, scope)

        if status == ActionStatus.UNKNOWN:
            return ActionResult(
                action_id=action_id,
                status=ActionStatus.UNKNOWN,
                reason="Non-idempotent action previously timed out; reconciliation required before any retry.",
                replayed_from_cache=True,
            )

        return ActionResult(
            action_id=action_id,
            status=status,
            exit_code=row["exit_code"],
            stdout=row["stdout"],
            stderr=row["stderr"],
            evidence_hash=row["evidence_hash"],
            approval_id=row["approval_id"],
            reason=row["reason"],
            node_audit=json.loads(row["node_audit_json"]),
            duration_ms=int(row["duration_ms"]),
            replayed_from_cache=True,
        )

    def _execute_persisted_action(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ActionResult:
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
                (ActionStatus.EXECUTING.value, utc_now_iso(), action_id),
            )

        t0 = time.monotonic()
        self.resource_governor.acquire_slot()
        try:
            output = self.channel.execute(action_id, proposal, effective_scope)
        except ExecutionTimeoutError as exc:
            duration_ms = max(1, int((time.monotonic() - t0) * 1000))
            final_status = (
                ActionStatus.FAILED if proposal.is_idempotent else ActionStatus.UNKNOWN
            )
            reason = (
                f"Idempotent action timed out: {exc}"
                if proposal.is_idempotent
                else f"Non-idempotent action timed out; entered UNKNOWN state pending verification: {exc}"
            )
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    UPDATE actions
                    SET status = ?, stderr = ?, duration_ms = ?, reason = ?, updated_at = ?
                    WHERE action_id = ?
                    """,
                    (final_status.value, str(exc), duration_ms, reason, utc_now_iso(), action_id),
                )
            self.store.record_audit(
                task_id=proposal.task_id,
                actor="tool_broker",
                event_type="action_timeout",
                payload={
                    "action_id": action_id,
                    "is_idempotent": proposal.is_idempotent,
                    "final_status": final_status.value,
                    "error": str(exc),
                },
            )
            return ActionResult(
                action_id=action_id,
                status=final_status,
                stderr=str(exc),
                duration_ms=duration_ms,
                reason=reason,
            )
        finally:
            self.resource_governor.release_slot()

        if output.scope_denied:
            final_status = ActionStatus.DENIED
            reason = output.stderr
            self.resource_governor.record_violation(proposal.task_id, reason, self.control_plane)
        else:
            final_status = (
                ActionStatus.SUCCEEDED if output.exit_code == 0 else ActionStatus.FAILED
            )
            reason = "Executed cleanly." if output.exit_code == 0 else f"Exit code {output.exit_code}"
            if output.exit_code == 0:
                self.resource_governor.record_success(proposal.task_id)

        evidence_payload = {
            "action_id": action_id,
            "task_id": proposal.task_id,
            "intent_id": proposal.intent_id,
            "worker_id": proposal.worker_id,
            "tool_name": proposal.tool_name,
            "target": proposal.target,
            "port": proposal.port,
            "params": proposal.params,
            "exit_code": output.exit_code,
            "stdout": output.stdout,
            "stderr": output.stderr,
            "node_audit": output.node_audit,
        }
        ev_hash = self.evidence_store.put_json(
            task_id=proposal.task_id,
            obj=evidence_payload,
            source=f"tool:{proposal.tool_name}",
            metadata={"action_id": action_id, "target": proposal.target},
        )

        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE actions
                SET status = ?, exit_code = ?, stdout = ?, stderr = ?,
                    evidence_hash = ?, node_audit_json = ?, duration_ms = ?,
                    reason = ?, updated_at = ?
                WHERE action_id = ?
                """,
                (
                    final_status.value,
                    output.exit_code,
                    output.stdout,
                    output.stderr,
                    ev_hash,
                    json.dumps(output.node_audit, ensure_ascii=False),
                    output.duration_ms,
                    reason,
                    utc_now_iso(),
                    action_id,
                ),
            )

        self.budget_manager.record_usage(
            task_id=proposal.task_id,
            category="tool",
            actor=proposal.worker_id,
            duration_ms=output.duration_ms,
            lease_active_ms=output.duration_ms,
            lease_total_ms=output.duration_ms,
            metadata={"action_id": action_id, "tool_name": proposal.tool_name},
            cost_source="none",
        )
        if final_status == ActionStatus.SUCCEEDED and self.cleanup is not None:
            try:
                spec_row = self.tool_registry.get_spec(proposal.tool_name)
                if needs_cleanup(proposal, spec_row):
                    self.cleanup.open_for_action(
                        action_id,
                        proposal.task_id,
                        proposal.tool_name,
                        proposal.target,
                        ev_hash,
                    )
            except Exception:  # noqa: BLE001 - ledger failures must not break execution
                pass

        self.store.record_audit(
            task_id=proposal.task_id,
            actor="tool_broker",
            event_type="action_completed",
            payload={
                "action_id": action_id,
                "tool_name": proposal.tool_name,
                "target": proposal.target,
                "status": final_status.value,
                "evidence_hash": ev_hash,
                "duration_ms": output.duration_ms,
            },
        )
        return ActionResult(
            action_id=action_id,
            status=final_status,
            exit_code=output.exit_code,
            stdout=output.stdout,
            stderr=output.stderr,
            evidence_hash=ev_hash,
            node_audit=output.node_audit,
            duration_ms=output.duration_ms,
            reason=reason,
        )

    def _persist_action(
        self,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
        status: ActionStatus,
        reason: str,
        explanation: dict[str, Any] | None = None,
    ) -> str:
        action_id = new_id("act")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO actions
                (action_id, task_id, intent_id, worker_id, idempotency_key, is_idempotent,
                 tool_name, target, port, params_json, rationale, estimated_impact,
                 explanation_json, scope_json, status, reason, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action_id,
                    proposal.task_id,
                    proposal.intent_id,
                    proposal.worker_id,
                    proposal.idempotency_key,
                    1 if proposal.is_idempotent else 0,
                    proposal.tool_name,
                    proposal.target,
                    proposal.port,
                    json.dumps(proposal.params, ensure_ascii=False),
                    proposal.rationale,
                    proposal.estimated_impact,
                    json.dumps(explanation or {}, ensure_ascii=False),
                    json.dumps(effective_scope.to_dict(), ensure_ascii=False),
                    status.value,
                    reason,
                    now,
                    now,
                ),
            )
        return action_id

    @staticmethod
    def _row_to_proposal(row: dict[str, Any]) -> ActionProposal:
        return ActionProposal(
            task_id=row["task_id"],
            intent_id=row["intent_id"],
            worker_id=row["worker_id"],
            tool_name=row["tool_name"],
            target=row["target"],
            port=row["port"],
            params=json.loads(row["params_json"]),
            rationale=row["rationale"],
            estimated_impact=row["estimated_impact"],
            idempotency_key=row["idempotency_key"],
            is_idempotent=bool(row["is_idempotent"]),
            scope_policy=ScopePolicy.from_dict(json.loads(row["scope_json"])),
        )
