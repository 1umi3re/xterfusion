"""Persistent schema for post-remediation finding retests.

The retest table is intentionally separate from ``exploration_nodes``: a finding
may be retested many times over the life of a task (fix deployed, rollback,
remediation attempt again), and each attempt must keep its own immutable
snapshot of the finding as it looked when the retest was requested.

``finding_retests`` rows are owned by :class:`xterfusion.retest.RetestService`.
The partial unique index is the database-level guarantee that a finding can
never have two active (``pending`` or ``running``) retests at the same time.
"""

from __future__ import annotations

from xterfusion.storage.db import StateStore


RETEST_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS finding_retests (
    retest_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    requested_by TEXT NOT NULL DEFAULT 'operator',
    status TEXT NOT NULL DEFAULT 'pending',
    verdict TEXT NOT NULL DEFAULT '',
    snapshot_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    conversation_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_retests_active
ON finding_retests(finding_id)
WHERE status IN ('pending', 'running');

CREATE INDEX IF NOT EXISTS idx_finding_retests_finding
ON finding_retests(finding_id, created_at);

CREATE INDEX IF NOT EXISTS idx_finding_retests_status
ON finding_retests(status, created_at);
"""

#: Column order of ``finding_retests`` (kept next to the DDL for introspection).
RETEST_COLUMNS: tuple[str, ...] = (
    "retest_id",
    "finding_id",
    "task_id",
    "requested_by",
    "status",
    "verdict",
    "snapshot_json",
    "result_json",
    "conversation_id",
    "created_at",
    "started_at",
    "finished_at",
)


def ensure_retest_schema(store: StateStore) -> None:
    """Create the ``finding_retests`` table and indexes if missing (idempotent).

    Safe to call on every service construction and on every request: all
    statements are ``IF NOT EXISTS`` and run in a single transaction so two
    concurrent ``RetestService`` instances cannot observe a half-created schema.
    """
    with store.transaction() as conn:
        for raw_statement in RETEST_SCHEMA_SQL.split(";"):
            statement = raw_statement.strip()
            if statement:
                conn.execute(statement)
