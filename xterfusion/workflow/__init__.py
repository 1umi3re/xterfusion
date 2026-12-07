"""Workflow subsystem: reusable task templates and scheduled/event-driven triggers.

The workflow layer sits between the operator-facing API and the Control Plane.  It
owns four SQLite tables (see :mod:`xterfusion.workflow.schema`) and exposes two
services:

``TemplateService(store)``
    CRUD for ``task_categories`` / ``task_templates`` and
    :meth:`~TemplateService.apply_template`, which creates a task through
    ``ControlPlane.create_task`` and enriches it with the template's role, skills,
    tool allow-list and category.  ``nkey`` values are normalized slugs derived from
    the human name, suitable for URLs and API routes.

``TriggerService(store, fire, now_fn=None)``
    CRUD for ``triggers`` plus a firing engine: cron schedules (5-field, UTC,
    Sunday = 0/7), fixed intervals (``30s``/``5m``/``1h``/``1d``), token webhooks and
    deduplicated events.  :meth:`~TriggerService.tick` fires due triggers and records
    ``trigger_runs``; :meth:`~TriggerService.start_scheduler` runs tick in a daemon
    thread and is never started automatically.

Typical wiring in an application bootstrap (the integration layer calls this)::

    from xterfusion.storage.db import StateStore
    from xterfusion.workflow import TemplateService, TriggerService
    from xterfusion.workflow import normalize_nkey, parse_cron, next_run

    store = StateStore("state.sqlite")
    templates = TemplateService(store)
    templates.ensure_schema()
    triggers = TriggerService(store, fire=my_runner)   # my_runner(trigger) -> dict
    triggers.ensure_schema()
    triggers.start_scheduler(interval_sec=30)

The package performs no network I/O and starts no threads at import time; the clock
used by triggers is injectable (``now_fn``) and ``tick(now=...)`` accepts an explicit
timestamp, which keeps scheduling deterministic in tests.
"""

from __future__ import annotations

from .schema import (
    WORKFLOW_SCHEMA_SQL,
    WORKFLOW_SCHEMA_STATEMENTS,
    ensure_workflow_schema,
)
from .templates import MAX_NKEY_LEN, TemplateService, normalize_nkey
from .triggers import (
    DEFAULT_SCHEDULER_INTERVAL_SEC,
    TRIGGER_KINDS,
    CronError,
    CronSchedule,
    TriggerService,
    compute_next_run,
    next_run,
    parse_cron,
    parse_interval,
)

__all__ = [
    # schema
    "WORKFLOW_SCHEMA_SQL",
    "WORKFLOW_SCHEMA_STATEMENTS",
    "ensure_workflow_schema",
    # templates
    "MAX_NKEY_LEN",
    "TemplateService",
    "normalize_nkey",
    # triggers
    "DEFAULT_SCHEDULER_INTERVAL_SEC",
    "TRIGGER_KINDS",
    "CronError",
    "CronSchedule",
    "TriggerService",
    "compute_next_run",
    "next_run",
    "parse_cron",
    "parse_interval",
]
