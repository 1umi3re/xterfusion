"""Workflow schema: task categories, task templates, triggers and trigger run history.

The workflow subsystem is additive by design.  It owns four tables whose names are
domain-oriented rather than subsystem-prefixed (``task_categories``,
``task_templates``, ``triggers`` and ``trigger_runs``) and it never alters tables
owned by another subsystem, so it can be enabled on any existing state database.
Every statement is ``IF NOT EXISTS`` based, which makes
:func:`ensure_workflow_schema` safe to call on every application start.

Statements are executed one by one inside a :class:`~xterfusion.storage.db.StateStore`
transaction (``executescript`` would implicitly commit and break the transaction),
mirroring the convention used by the notification subsystem.
"""

from __future__ import annotations

from xterfusion.storage.db import StateStore


WORKFLOW_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS task_categories (
    category_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    nkey TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_templates (
    template_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    nkey TEXT NOT NULL UNIQUE,
    goal TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL DEFAULT '{}',
    role_id TEXT NOT NULL DEFAULT '',
    skills_json TEXT NOT NULL DEFAULT '[]',
    tool_allowlist_json TEXT NOT NULL DEFAULT '[]',
    budget_json TEXT NOT NULL DEFAULT '{}',
    category TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_templates_category
ON task_templates(category);

CREATE INDEX IF NOT EXISTS idx_task_templates_enabled
ON task_templates(enabled);

CREATE TABLE IF NOT EXISTS triggers (
    trigger_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    expr TEXT NOT NULL DEFAULT '',
    template_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at TEXT NOT NULL DEFAULT '',
    watermark_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_triggers_due
ON triggers(enabled, next_run_at);

CREATE INDEX IF NOT EXISTS idx_triggers_kind
ON triggers(kind);

CREATE TABLE IF NOT EXISTS trigger_runs (
    run_id TEXT PRIMARY KEY,
    trigger_id TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trigger_runs_trigger
ON trigger_runs(trigger_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_trigger_runs_started
ON trigger_runs(started_at DESC);
"""

#: Individual DDL statements (``;``-split) executed in order by the helper below.
WORKFLOW_SCHEMA_STATEMENTS: tuple[str, ...] = tuple(
    statement.strip() for statement in WORKFLOW_SCHEMA_SQL.split(";") if statement.strip()
)


def ensure_workflow_schema(store: StateStore) -> None:
    """Create the workflow tables/indexes if they do not exist (idempotent)."""
    with store.transaction() as conn:
        for statement in WORKFLOW_SCHEMA_STATEMENTS:
            conn.execute(statement)
