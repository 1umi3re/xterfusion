"""Cleanup ledger for actions that may leave state on the target/workspace.

Actions whose ToolSpec declares ``require_cleanup_on_write`` (uploads, extracted
archives, generated payloads, WebShell registrations, non-GET HTTP mutations, adapter
artifacts) create an OPEN ledger entry when they succeed.  Operators (or the agent via
``cleanup_record``) close it; ``cleanup_waive`` records an explicit accepted risk.

When ``resource_policies.cleanup_enforced = 1`` a task cannot reach COMPLETED while open
entries remain: :meth:`ControlPlane.set_task_status` downgrades the transition to STOPPED
with a ``cleanup_required`` reason.
"""

from __future__ import annotations

from typing import Any

from xterfusion.models import new_id, utc_now_iso


CLEANUP_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cleanup_ledger (
    cleanup_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL UNIQUE,
    tool_name TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    note TEXT NOT NULL DEFAULT '',
    evidence_hash TEXT NOT NULL DEFAULT '',
    waived_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cleanup_task_status ON cleanup_ledger(task_id, status);
"""


class CleanupLedger:
    def __init__(self, store: Any) -> None:
        self.store = store
        self.ensure_schema()

    def ensure_schema(self) -> None:
        with self.store.transaction() as conn:
            for statement in [s.strip() for s in CLEANUP_SCHEMA_SQL.split(";") if s.strip()]:
                conn.execute(statement)

    def open_for_action(
        self,
        action_id: str,
        task_id: str,
        tool_name: str,
        target: str = "",
        evidence_hash: str = "",
    ) -> dict[str, Any] | None:
        existing = self.store.fetchone(
            "SELECT * FROM cleanup_ledger WHERE action_id = ?", (action_id,)
        )
        if existing is not None:
            return self._hydrate(existing)
        cleanup_id = new_id("clean")
        now = utc_now_iso()
        try:
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO cleanup_ledger
                    (cleanup_id, task_id, action_id, tool_name, target, status, note,
                     evidence_hash, waived_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'open', '', ?, '', ?, ?)
                    """,
                    (cleanup_id, task_id, action_id, tool_name, target, evidence_hash, now, now),
                )
        except Exception:  # noqa: BLE001 - UNIQUE race or schema issue: never break execution
            return self.get_by_action(action_id)
        return self.get(cleanup_id)

    def get(self, cleanup_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM cleanup_ledger WHERE cleanup_id = ?", (cleanup_id,)
        )
        return self._hydrate(row) if row else None

    def get_by_action(self, action_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM cleanup_ledger WHERE action_id = ?", (action_id,)
        )
        return self._hydrate(row) if row else None

    def list(self, task_id: str = "", status: str = "", limit: int = 100) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM cleanup_ledger"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, cleanup_id DESC LIMIT ?"
        params.append(max(1, min(500, int(limit))))
        return [self._hydrate(r) or r for r in self.store.fetchall(sql, tuple(params))]

    def open_count(self, task_id: str) -> int:
        row = self.store.fetchone(
            "SELECT COUNT(*) AS c FROM cleanup_ledger WHERE task_id = ? AND status = 'open'",
            (task_id,),
        )
        return int((row or {}).get("c") or 0)

    def record(
        self, cleanup_id: str, note: str, evidence_hash: str = "", actor: str = "operator"
    ) -> dict[str, Any] | None:
        row = self.get(cleanup_id)
        if row is None:
            return None
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE cleanup_ledger SET status = 'cleaned', note = ?, evidence_hash = ?, "
                "updated_at = ? WHERE cleanup_id = ?",
                (str(note)[:2000], str(evidence_hash or row.get("evidence_hash") or ""), now, cleanup_id),
            )
        self.store.record_audit(
            task_id=row["task_id"],
            actor=actor,
            event_type="cleanup_recorded",
            payload={"cleanup_id": cleanup_id, "note": str(note)[:500]},
        )
        return self.get(cleanup_id)

    def waive(self, cleanup_id: str, reason: str, actor: str = "operator") -> dict[str, Any] | None:
        row = self.get(cleanup_id)
        if row is None:
            return None
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE cleanup_ledger SET status = 'waived', note = ?, waived_by = ?, "
                "updated_at = ? WHERE cleanup_id = ?",
                (str(reason)[:2000], str(actor)[:100], now, cleanup_id),
            )
        self.store.record_audit(
            task_id=row["task_id"],
            actor=actor,
            event_type="cleanup_waived",
            payload={"cleanup_id": cleanup_id, "reason": str(reason)[:500]},
        )
        return self.get(cleanup_id)

    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        return dict(row)


# Tools whose successful execution can leave state that must be tracked.
CLEANUP_BUILTIN_TOOLS = frozenset(
    {
        "sandbox_write_script",
        "sandbox_cmd",
        "archive_extract",
        "upload_exec",
        "outbound_transfer",
        "webshell_add",
        "webshell_file",
    }
)


def needs_cleanup(proposal: Any, spec: dict[str, Any] | None) -> bool:
    """Decide whether a successful action should create an OPEN cleanup entry."""
    if not spec or not spec.get("require_cleanup_on_write"):
        return False
    tool = str(getattr(proposal, "tool_name", ""))
    if str(spec.get("source", "builtin")) == "adapter":
        return True
    if tool == "http_probe":
        method = str((proposal.params or {}).get("method", "GET")).upper()
        return method not in ("GET", "HEAD", "OPTIONS")
    return tool in CLEANUP_BUILTIN_TOOLS
