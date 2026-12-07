"""Background jobs for long-running tool actions.

``job_start`` wraps a normal ActionProposal submitted through the existing ToolBroker in a
worker thread, so Scope / approval / budget / evidence / UNKNOWN handling are unchanged.
The agent gets a ``job_id`` immediately and polls ``job_status`` / ``job_wait``; approvals
that suspend the child action surface as ``pending_approval`` and are reconciled from the
``actions`` table on every status poll.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import threading
import time
from typing import Any

from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    new_id,
    utc_now_iso,
)


JOB_TOOLS = frozenset({"job_start", "job_status", "job_wait", "job_cancel"})
TERMINAL_JOB_STATES = frozenset(
    {"completed", "failed", "denied", "cancelled", "unknown", "orphaned"}
)
JOB_TOOL_DENY = JOB_TOOLS | {"tool_search", "tool_help"}

_ACTION_TO_JOB = {
    ActionStatus.SUCCEEDED.value: "completed",
    ActionStatus.FAILED.value: "failed",
    ActionStatus.DENIED.value: "denied",
    ActionStatus.PENDING_APPROVAL.value: "pending_approval",
    ActionStatus.UNKNOWN.value: "unknown",
    ActionStatus.CANCELLED.value: "cancelled",
    ActionStatus.PROPOSED.value: "pending",
    ActionStatus.APPROVED.value: "pending",
    ActionStatus.EXECUTING.value: "running",
}


class AsyncJobManager:
    """Persisted async job queue wrapping ToolBroker submissions."""

    def __init__(
        self,
        store: Any,
        broker: Any,
        *,
        max_workers: int = 4,
        max_per_task: int = 2,
        result_stdout_cap: int = 16384,
    ) -> None:
        self.store = store
        self.broker = broker
        self.max_per_task = max(1, int(max_per_task))
        self.result_stdout_cap = int(result_stdout_cap)
        self._executor = ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="xf-job")
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ start
    def start(
        self,
        *,
        task_id: str,
        intent_id: str,
        worker_id: str,
        tool_name: str,
        target: str,
        params: dict[str, Any] | None = None,
        port: int | None = None,
        rationale: str = "",
        estimated_impact: str = "medium",
        timeout_sec: float = 600.0,
    ) -> dict[str, Any]:
        tool_name = str(tool_name or "").strip()
        if not tool_name:
            raise ValueError("tool_name is required")
        if tool_name in JOB_TOOL_DENY:
            raise ValueError(f"'{tool_name}' cannot be started as an async job")
        registry = getattr(self.broker, "tool_registry", None)
        if registry is not None:
            spec = registry.get_spec(tool_name)
            if spec is None:
                raise ValueError(f"unknown tool '{tool_name}'")
            if not spec.get("enabled"):
                raise ValueError(f"tool '{tool_name}' is disabled")
        active = self.store.fetchone(
            "SELECT COUNT(*) AS c FROM async_jobs WHERE task_id = ? AND status IN ('pending','running')",
            (task_id,),
        )
        if active and int(active["c"]) >= self.max_per_task:
            raise ValueError(
                f"task already has {int(active['c'])} active async job(s) (max {self.max_per_task})"
            )
        job_id = new_id("job")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO async_jobs
                (job_id, task_id, action_id, tool_name, target, params_json, status,
                 exit_code, result_json, error, created_at, started_at, finished_at, updated_at)
                VALUES (?, ?, '', ?, ?, ?, 'pending', NULL, '{}', '', ?, '', '', ?)
                """,
                (
                    job_id,
                    task_id,
                    tool_name,
                    target,
                    json.dumps(dict(params or {}), ensure_ascii=False),
                    now,
                    now,
                ),
            )
        self.store.record_audit(
            task_id=task_id,
            actor="async_jobs",
            event_type="async_job_created",
            payload={"job_id": job_id, "tool_name": tool_name, "target": target},
        )
        child = ActionProposal(
            task_id=task_id,
            intent_id=intent_id,
            worker_id=f"{worker_id}:job",
            tool_name=tool_name,
            target=target,
            port=port,
            params=dict(params or {}),
            rationale=(rationale or f"async job for {tool_name}").strip(),
            estimated_impact=str(estimated_impact or "medium").strip().lower(),
            idempotency_key=f"{job_id}:{tool_name}:{target}"[:240],
            timeout_sec=max(1.0, float(timeout_sec or 600.0)),
        )
        self._executor.submit(self._run, job_id, child)
        return self.status(job_id) or {"job_id": job_id, "status": "pending"}

    # ------------------------------------------------------------------ run
    def _run(self, job_id: str, proposal: ActionProposal) -> None:
        started = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE async_jobs SET status = 'running', started_at = ?, updated_at = ? WHERE job_id = ?",
                (started, started, job_id),
            )
        try:
            result = self.broker.submit(proposal)
            status = _ACTION_TO_JOB.get(
                getattr(result.status, "value", str(result.status)), "failed"
            )
            payload = {
                "status": status,
                "action_id": result.action_id,
                "action_status": getattr(result.status, "value", str(result.status)),
                "exit_code": result.exit_code,
                "stdout": (result.stdout or "")[: self.result_stdout_cap],
                "stderr": (result.stderr or "")[:4000],
                "evidence_hash": result.evidence_hash,
                "approval_id": result.approval_id,
                "reason": result.reason,
                "replayed_from_cache": result.replayed_from_cache,
            }
            error = "" if status in ("completed", "pending_approval") else (result.reason or status)
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            payload = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:800]}
            error = payload["error"]
        finished = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE async_jobs
                SET status = ?, action_id = ?, exit_code = ?, result_json = ?, error = ?,
                    finished_at = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (
                    status,
                    payload.get("action_id", "") or "",
                    payload.get("exit_code"),
                    json.dumps(payload, ensure_ascii=False),
                    error[:2000],
                    finished,
                    finished,
                    job_id,
                ),
            )
        self.store.record_audit(
            task_id=proposal.task_id,
            actor="async_jobs",
            event_type="async_job_finished",
            payload={
                "job_id": job_id,
                "status": status,
                "tool_name": proposal.tool_name,
                "exit_code": payload.get("exit_code"),
            },
        )

    # ------------------------------------------------------------------ read
    def get(self, job_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM async_jobs WHERE job_id = ?", (job_id,))
        return self._hydrate(row) if row else None

    def list(self, task_id: str = "", limit: int = 50) -> list[dict[str, Any]]:
        if task_id:
            rows = self.store.fetchall(
                "SELECT * FROM async_jobs WHERE task_id = ? ORDER BY created_at DESC LIMIT ?",
                (task_id, max(1, int(limit))),
            )
        else:
            rows = self.store.fetchall(
                "SELECT * FROM async_jobs ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit)),),
            )
        return [self._hydrate(r) for r in rows]  # type: ignore[misc]

    def status(self, job_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM async_jobs WHERE job_id = ?", (job_id,))
        if row is None:
            return None
        # Reconcile with the authoritative actions row (approval resume, crash, etc.).
        if row.get("action_id") and row.get("status") not in TERMINAL_JOB_STATES:
            act = self.store.fetchone(
                "SELECT status, exit_code, reason, evidence_hash, approval_id, stdout, stderr "
                "FROM actions WHERE action_id = ?",
                (row["action_id"],),
            )
            if act is not None:
                mapped = _ACTION_TO_JOB.get(str(act["status"]), str(row.get("status")))
                if mapped != row.get("status"):
                    with self.store.transaction() as conn:
                        conn.execute(
                            "UPDATE async_jobs SET status = ?, exit_code = ?, updated_at = ? WHERE job_id = ?",
                            (mapped, act.get("exit_code"), utc_now_iso(), job_id),
                        )
                    row = self.store.fetchone(
                        "SELECT * FROM async_jobs WHERE job_id = ?", (job_id,)
                    ) or row
        return self._hydrate(row)  # type: ignore[arg-type]

    def wait(self, job_id: str, timeout_sec: float = 30.0, poll_sec: float = 0.25) -> dict[str, Any] | None:
        deadline = time.monotonic() + max(0.5, min(60.0, float(timeout_sec or 30.0)))
        last = self.status(job_id)
        while last is not None and last.get("status") not in TERMINAL_JOB_STATES:
            if time.monotonic() >= deadline:
                last["timed_out"] = True
                return last
            time.sleep(poll_sec)
            last = self.status(job_id)
        return last

    def cancel(self, job_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM async_jobs WHERE job_id = ?", (job_id,))
        if row is None:
            return {"cancelled": False, "error": "unknown job"}
        status = str(row.get("status"))
        if status in TERMINAL_JOB_STATES:
            return {"cancelled": False, "status": status, "error": "job already finished"}
        if status == "running":
            return {
                "cancelled": False,
                "status": status,
                "error": "job is already executing; wait for timeout or stop the task",
            }
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE async_jobs SET status = 'cancelled', error = 'cancelled before start', "
                "finished_at = ?, updated_at = ? WHERE job_id = ?",
                (utc_now_iso(), utc_now_iso(), job_id),
            )
        return {"cancelled": True, "status": "cancelled", "job_id": job_id}

    def reconcile_orphans(self) -> int:
        """Mark pending/running rows left over from a previous process as orphaned."""
        rows = self.store.fetchall(
            "SELECT job_id, task_id FROM async_jobs WHERE status IN ('pending','running')"
        )
        now = utc_now_iso()
        with self.store.transaction() as conn:
            for row in rows:
                conn.execute(
                    "UPDATE async_jobs SET status = 'orphaned', error = 'process restart', "
                    "updated_at = ? WHERE job_id = ?",
                    (now, row["job_id"]),
                )
        for row in rows:
            self.store.record_audit(
                task_id=str(row["task_id"]),
                actor="async_jobs",
                event_type="async_job_orphaned",
                payload={"job_id": row["job_id"]},
            )
        return len(rows)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        data = dict(row)
        try:
            data["result"] = json.loads(data.pop("result_json", "{}") or "{}")
        except (TypeError, ValueError):
            data["result"] = {}
        try:
            data["params"] = json.loads(data.pop("params_json", "{}") or "{}")
        except (TypeError, ValueError):
            data["params"] = {}
        data["terminal"] = data.get("status") in TERMINAL_JOB_STATES
        return data
