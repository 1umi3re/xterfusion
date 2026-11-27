"""Unified collaboration protocol enforcing truth ownership, scope inheritance, idempotency, and reconciliation (§5.1, §5.8)."""

from __future__ import annotations

import json
import time
from typing import Any

from xterfusion.control.budget import BudgetManager
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.models import (
    CollabErrorClass,
    CollabTaskRequest,
    CollabTaskResult,
    ScopePolicy,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


class ExternalSystemAdapter:
    """Common contract for all 5 external systems: submit, status, result, cancel + capabilities."""

    system_name: str = "generic"
    truth_owner: str = "external"

    def submit_task(
        self,
        idempotency_key: str,
        operation: str,
        payload: dict[str, Any],
        scope_policy: ScopePolicy,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def get_status(self, remote_job_id: str) -> dict[str, Any]:
        raise NotImplementedError

    def get_result(self, remote_job_id: str) -> dict[str, Any]:
        raise NotImplementedError

    def cancel_task(self, remote_job_id: str) -> dict[str, Any]:
        raise NotImplementedError

    def capabilities(self) -> dict[str, Any]:
        return {"system_name": self.system_name, "truth_owner": self.truth_owner}


class CollaborationOrchestrator:
    """Enforces §5.1 & §5.8 collaboration invariants across all registered adapters."""

    def __init__(self, store: StateStore, budget_manager: BudgetManager) -> None:
        self.store = store
        self.budget_manager = budget_manager
        self._adapters: dict[str, ExternalSystemAdapter] = {}

    def register_adapter(self, adapter: ExternalSystemAdapter) -> None:
        self._adapters[adapter.system_name] = adapter

    def get_adapter(self, system_name: str) -> ExternalSystemAdapter:
        if system_name not in self._adapters:
            raise KeyError(f"Unregistered external system adapter: {system_name}")
        return self._adapters[system_name]

    def submit(self, req: CollabTaskRequest) -> CollabTaskResult:
        """Submit an idempotent, scope-inherited collaboration job with full budget & audit logging."""
        # 1. Idempotency deduplication
        existing = self.store.fetchone(
            "SELECT * FROM collab_jobs WHERE idempotency_key = ?",
            (req.idempotency_key,),
        )
        if existing is not None:
            return CollabTaskResult(
                job_id=existing["job_id"],
                system_name=existing["system_name"],
                remote_job_id=existing["remote_job_id"],
                status=existing["status"],
                result=json.loads(existing["result_json"]),
                error_class=CollabErrorClass(existing["error_class"]),
                error_message=existing["error_message"],
                cost_usd=float(existing["cost_usd"]),
                duration_ms=int(existing["duration_ms"]),
                truth_owner=existing["truth_owner"],
            )

        adapter = self.get_adapter(req.system_name)
        job_id = new_id("clb")
        now = utc_now_iso()

        # 2. Strict scope inheritance check (subtasks may NEVER widen parent scope — §5.1, §6)
        ok_scope, scope_reason = ScopeEnforcer.validate_inheritance(
            req.parent_scope, req.scope_policy
        )
        if not ok_scope:
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO collab_jobs
                    (job_id, task_id, system_name, operation, idempotency_key, scope_json,
                     request_json, status, error_class, error_message, truth_owner, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'rejected', ?, ?, ?, ?, ?)
                    """,
                    (
                        job_id,
                        req.task_id,
                        req.system_name,
                        req.operation,
                        req.idempotency_key,
                        json.dumps(req.scope_policy.to_dict(), ensure_ascii=False),
                        json.dumps(req.payload, ensure_ascii=False),
                        CollabErrorClass.NON_RETRYABLE.value,
                        f"Scope inheritance rejected: {scope_reason}",
                        adapter.truth_owner,
                        now,
                        now,
                    ),
                )
            self.store.record_audit(
                task_id=req.task_id,
                actor="collab_orchestrator",
                event_type="collab_denied_scope_widening",
                payload={
                    "job_id": job_id,
                    "system_name": req.system_name,
                    "reason": scope_reason,
                },
            )
            return CollabTaskResult(
                job_id=job_id,
                system_name=req.system_name,
                remote_job_id="",
                status="rejected",
                result={},
                error_class=CollabErrorClass.NON_RETRYABLE,
                error_message=f"Scope inheritance rejected: {scope_reason}",
                truth_owner=adapter.truth_owner,
            )

        # 3. Execute adapter submit + retrieve result
        t0 = time.monotonic()
        try:
            sub = adapter.submit_task(
                idempotency_key=req.idempotency_key,
                operation=req.operation,
                payload=req.payload,
                scope_policy=req.scope_policy,
            )
            remote_job_id = str(sub.get("remote_job_id", ""))
            status = str(sub.get("status", "submitted"))
            error_class = CollabErrorClass(sub.get("error_class", CollabErrorClass.NONE.value))
            error_msg = str(sub.get("error_message", ""))
            cost_usd = float(sub.get("cost_usd", 0.01))
            result_data: dict[str, Any] = {}
            if status in ("completed", "succeeded") and remote_job_id:
                result_data = adapter.get_result(remote_job_id)
            elif "result" in sub:
                result_data = dict(sub["result"])
        except TimeoutError as exc:
            remote_job_id = ""
            status = "unknown"
            error_class = CollabErrorClass.UNKNOWN_RESULT
            error_msg = str(exc)
            cost_usd = 0.0
            result_data = {}
        except Exception as exc:
            remote_job_id = ""
            status = "failed"
            error_class = CollabErrorClass.RETRYABLE
            error_msg = str(exc)
            cost_usd = 0.0
            result_data = {}

        duration_ms = max(1, int((time.monotonic() - t0) * 1000))
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO collab_jobs
                (job_id, task_id, system_name, operation, idempotency_key, remote_job_id,
                 scope_json, request_json, status, error_class, error_message, result_json,
                 truth_owner, cost_usd, duration_ms, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    req.task_id,
                    req.system_name,
                    req.operation,
                    req.idempotency_key,
                    remote_job_id,
                    json.dumps(req.scope_policy.to_dict(), ensure_ascii=False),
                    json.dumps(req.payload, ensure_ascii=False),
                    status,
                    error_class.value,
                    error_msg,
                    json.dumps(result_data, ensure_ascii=False),
                    adapter.truth_owner,
                    cost_usd,
                    duration_ms,
                    now,
                    utc_now_iso(),
                ),
            )

        # Record into unified budget ledger (§5.8)
        self.budget_manager.record_usage(
            task_id=req.task_id,
            category=f"collab:{req.system_name}",
            actor=req.requested_by,
            cost_usd=cost_usd,
            duration_ms=duration_ms,
            lease_active_ms=duration_ms,
            lease_total_ms=duration_ms,
            metadata={"job_id": job_id, "operation": req.operation, "remote_job_id": remote_job_id},
        )
        self.store.record_audit(
            task_id=req.task_id,
            actor="collab_orchestrator",
            event_type="collab_job_submitted",
            payload={
                "job_id": job_id,
                "system_name": req.system_name,
                "operation": req.operation,
                "remote_job_id": remote_job_id,
                "status": status,
                "error_class": error_class.value,
                "truth_owner": adapter.truth_owner,
            },
        )
        return CollabTaskResult(
            job_id=job_id,
            system_name=req.system_name,
            remote_job_id=remote_job_id,
            status=status,
            result=result_data,
            error_class=error_class,
            error_message=error_msg,
            cost_usd=cost_usd,
            duration_ms=duration_ms,
            truth_owner=adapter.truth_owner,
        )

    def poll_and_reconcile(self, job_id: str) -> dict[str, Any]:
        """Query authoritative remote status and record reconciliation ledger on mismatch (§5.8)."""
        row = self.store.fetchone("SELECT * FROM collab_jobs WHERE job_id = ?", (job_id,))
        if row is None:
            raise ValueError(f"Unknown collab job: {job_id}")
        adapter = self.get_adapter(row["system_name"])
        local_status = row["status"]

        if not row["remote_job_id"]:
            return {"job_id": job_id, "status": local_status, "reconciled": False}

        remote_info = adapter.get_status(row["remote_job_id"])
        remote_status = str(remote_info.get("status", "unknown"))
        resolved_status = remote_status if adapter.truth_owner == row["system_name"] else local_status
        mismatch = local_status != remote_status

        result_data = json.loads(row["result_json"])
        if remote_status in ("completed", "succeeded") and not result_data:
            result_data = adapter.get_result(row["remote_job_id"])

        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE collab_jobs
                SET status = ?, result_json = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (resolved_status, json.dumps(result_data, ensure_ascii=False), utc_now_iso(), job_id),
            )
            if mismatch:
                conn.execute(
                    """
                    INSERT INTO reconciliation_records
                    (record_id, task_id, system_name, job_id, local_status, remote_status,
                     truth_owner, resolved_status, succeeded, notes, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        new_id("rec"),
                        row["task_id"],
                        row["system_name"],
                        job_id,
                        local_status,
                        remote_status,
                        adapter.truth_owner,
                        resolved_status,
                        f"Resolved status divergence ({local_status} vs {remote_status}) using truth_owner={adapter.truth_owner}.",
                        utc_now_iso(),
                    ),
                )

        return {
            "job_id": job_id,
            "local_status": local_status,
            "remote_status": remote_status,
            "resolved_status": resolved_status,
            "mismatch_reconciled": mismatch,
            "result": result_data,
        }

    def cancel(self, job_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM collab_jobs WHERE job_id = ?", (job_id,))
        if row is None:
            raise ValueError(f"Unknown collab job: {job_id}")
        adapter = self.get_adapter(row["system_name"])
        resp = adapter.cancel_task(row["remote_job_id"]) if row["remote_job_id"] else {"status": "cancelled"}
        new_status = str(resp.get("status", "cancelled"))
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE collab_jobs SET status = ?, updated_at = ? WHERE job_id = ?",
                (new_status, utc_now_iso(), job_id),
            )
        self.store.record_audit(
            task_id=row["task_id"],
            actor="collab_orchestrator",
            event_type="collab_job_cancelled",
            payload={"job_id": job_id, "remote_status": new_status},
        )
        return {"job_id": job_id, "status": new_status, "remote_response": resp}

    def list_adapters(self) -> list[dict[str, Any]]:
        out = []
        for name in sorted(self._adapters.keys()):
            ad = self._adapters[name]
            out.append(
                {
                    "system_name": ad.system_name,
                    "truth_owner": ad.truth_owner,
                    "capabilities": ad.capabilities(),
                }
            )
        return out

    def list_jobs(self, task_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        sql = "SELECT * FROM collab_jobs"
        params: list[Any] = []
        if task_id:
            sql += " WHERE task_id = ?"
            params.append(task_id)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(limit)
        rows = self.store.fetchall(sql, tuple(params))
        for r in rows:
            r["scope"] = json.loads(r.pop("scope_json"))
            r["request"] = json.loads(r.pop("request_json"))
            r["result"] = json.loads(r.pop("result_json"))
        return rows

    def list_reconciliations(
        self, task_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM reconciliation_records"
        params: list[Any] = []
        if task_id:
            sql += " WHERE task_id = ?"
            params.append(task_id)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(limit)
        rows = self.store.fetchall(sql, tuple(params))
        for r in rows:
            r["succeeded"] = bool(r["succeeded"])
        return rows
