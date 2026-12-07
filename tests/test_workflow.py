"""Unit tests for the workflow subsystem (schema, templates, cron, triggers, scheduler).

Everything runs against a temporary SQLite ``StateStore``.  Trigger firing uses an
injected fake callback and an injectable fake clock, so scheduling assertions are
deterministic; the only threading involved is the explicit scheduler start/stop test.
No network access is performed.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import time
import unittest

from xterfusion.models import ScopePolicy, new_id, utc_now_iso
from xterfusion.storage.db import StateStore
from xterfusion.workflow import (
    CronError,
    TemplateService,
    TriggerService,
    WORKFLOW_SCHEMA_SQL,
    WORKFLOW_SCHEMA_STATEMENTS,
    compute_next_run,
    ensure_workflow_schema,
    next_run,
    normalize_nkey,
    parse_cron,
    parse_interval,
)


UTC = timezone.utc
EXPECTED_TABLES = {"task_categories", "task_templates", "triggers", "trigger_runs"}


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------
class _FakeClock:
    """Controllable ISO-8601 clock for the injectable ``now_fn`` hook."""

    def __init__(self, start: str = "2026-01-01T00:00:00+00:00") -> None:
        self.current = datetime.fromisoformat(start)

    def now(self) -> str:
        return self.current.isoformat()

    def set(self, value: str) -> None:
        self.current = datetime.fromisoformat(value)

    def advance(self, seconds: float) -> None:
        self.current = self.current + timedelta(seconds=seconds)


class _FakeControl:
    """Records ``create_task`` calls and persists a minimal real task row."""

    def __init__(self, store: StateStore) -> None:
        self.store = store
        self.calls: list[dict[str, object]] = []

    def create_task(self, name: str, raw_goal: str, scope: ScopePolicy) -> dict[str, object]:
        task_id = new_id("task")
        now = utc_now_iso()
        self.calls.append(
            {"task_id": task_id, "name": name, "raw_goal": raw_goal, "scope": scope}
        )
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO tasks "
                "(task_id, name, raw_goal, parsed_goal_json, scope_json, status, "
                "created_at, updated_at) "
                "VALUES (?, ?, ?, '{}', ?, 'pending', ?, ?)",
                (
                    task_id,
                    name,
                    raw_goal,
                    json.dumps(scope.to_dict(), ensure_ascii=False),
                    now,
                    now,
                ),
            )
        return {"task_id": task_id, "name": name, "raw_goal": raw_goal}


class _FakeFire:
    """Injectable ``fire`` callback: records triggers, raises for configured ids."""

    def __init__(self, failures: set[str] | None = None) -> None:
        self.calls: list[dict[str, object]] = []
        self.failures = set(failures or ())

    def __call__(self, trigger: dict[str, object]) -> dict[str, str]:
        self.calls.append(trigger)
        if str(trigger.get("trigger_id")) in self.failures:
            raise RuntimeError(f"boom from fake fire for {trigger.get('trigger_id')}")
        return {"status": "succeeded", "detail": f"fired {trigger.get('name')}"}


def _table_columns(store: StateStore, table: str) -> set[str]:
    return {str(row["name"]) for row in store.fetchall(f"PRAGMA table_info({table})")}


def _ensure_task_category_column(store: StateStore) -> bool:
    """Add ``tasks.category`` when absent (the current core schema does not have it).

    ``apply_template`` writes the category only when the tasks schema provides the
    column, so this fixture emulates the category-extended schema.  Returns True when
    the column had to be added.
    """
    if "category" in _table_columns(store, "tasks"):
        return False
    store.execute("ALTER TABLE tasks ADD COLUMN category TEXT NOT NULL DEFAULT ''")
    return True


class _WorkflowTestBase(unittest.TestCase):
    """Shared temporary StateStore; every test starts from an empty database."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = StateStore(Path(self.tmp.name) / "state.sqlite")
        self.addCleanup(self.store.close)


# ---------------------------------------------------------------------------
# schema
# ---------------------------------------------------------------------------
class WorkflowSchemaTests(_WorkflowTestBase):
    def test_ensure_schema_is_idempotent(self) -> None:
        ensure_workflow_schema(self.store)
        ensure_workflow_schema(self.store)  # second call must be a no-op
        ensure_workflow_schema(self.store)
        tables = {
            str(row["name"])
            for row in self.store.fetchall(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        self.assertTrue(EXPECTED_TABLES <= tables, tables)
        self.assertTrue(WORKFLOW_SCHEMA_SQL.strip())
        self.assertGreaterEqual(len(WORKFLOW_SCHEMA_STATEMENTS), 4)

    def test_expected_columns(self) -> None:
        ensure_workflow_schema(self.store)
        self.assertEqual(
            _table_columns(self.store, "task_categories"),
            {"category_id", "name", "nkey", "created_at"},
        )
        self.assertEqual(
            _table_columns(self.store, "task_templates"),
            {
                "template_id",
                "name",
                "description",
                "nkey",
                "goal",
                "scope_json",
                "role_id",
                "skills_json",
                "tool_allowlist_json",
                "budget_json",
                "category",
                "tags_json",
                "enabled",
                "created_at",
                "updated_at",
            },
        )
        self.assertEqual(
            _table_columns(self.store, "triggers"),
            {
                "trigger_id",
                "name",
                "kind",
                "expr",
                "template_id",
                "agent_id",
                "enabled",
                "next_run_at",
                "watermark_json",
                "created_at",
                "updated_at",
            },
        )
        self.assertEqual(
            _table_columns(self.store, "trigger_runs"),
            {"run_id", "trigger_id", "status", "detail", "started_at", "finished_at"},
        )

    def test_nkey_uniqueness_enforced_by_schema(self) -> None:
        ensure_workflow_schema(self.store)
        self.store.execute(
            "INSERT INTO task_categories (category_id, name, nkey, created_at) "
            "VALUES ('c1', 'Recon', 'recon', 'now')"
        )
        with self.assertRaises(Exception):
            self.store.execute(
                "INSERT INTO task_categories (category_id, name, nkey, created_at) "
                "VALUES ('c2', 'Recon Two', 'recon', 'now')"
            )


# ---------------------------------------------------------------------------
# templates and categories
# ---------------------------------------------------------------------------
class TemplateServiceTests(_WorkflowTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.templates = TemplateService(self.store)
        self.templates.ensure_schema()

    # -- helpers ---------------------------------------------------------
    def _make_template(self, **overrides: object) -> dict[str, object]:
        params: dict[str, object] = {
            "name": "Web App Assessment",
            "goal": "Assess the web application",
            "description": "Reusable web assessment blueprint",
            "scope": {"allowed_hosts": ["app.test"], "allowed_ports": [443]},
            "role_id": "analyst",
            "skills": ["web"],
            "tool_allowlist": ["http_probe"],
            "budget": {"max_actions": 25},
            "category": "",
            "tags": ["web", "external"],
        }
        params.update(overrides)
        return self.templates.create_template(**params)  # type: ignore[arg-type]

    # -- nkey ------------------------------------------------------------
    def test_normalize_nkey(self) -> None:
        self.assertEqual(normalize_nkey("My Recon Tasks!"), "my-recon-tasks")
        self.assertEqual(normalize_nkey("  API_Web  "), "api-web")
        self.assertEqual(normalize_nkey("v2.0 scan"), "v2-0-scan")
        with self.assertRaises(ValueError):
            normalize_nkey("!!!")
        self.assertEqual(len(normalize_nkey("x" * 200)), 64)

    # -- categories ------------------------------------------------------
    def test_category_crud_and_nkey(self) -> None:
        category = self.templates.create_category("Recon & Scanning")
        self.assertTrue(str(category["category_id"]).startswith("tcat"))
        self.assertEqual(category["nkey"], "recon-scanning")
        self.assertEqual(category["name"], "Recon & Scanning")
        self.assertTrue(category["created_at"])

        self.assertEqual(self.templates.get_category(category["category_id"]), category)
        self.assertEqual(self.templates.get_category("recon-scanning"), category)

        with self.assertRaises(ValueError) as ctx:
            self.templates.create_category("recon scanning")
        self.assertIn("recon-scanning", str(ctx.exception))

        other = self.templates.create_category("Exploitation")
        self.assertEqual([c["nkey"] for c in self.templates.list_categories()],
                         ["exploitation", "recon-scanning"])

        renamed = self.templates.update_category("recon-scanning", "Recon Discovery")
        self.assertEqual(renamed["nkey"], "recon-discovery")
        self.assertIsNone(self.templates.get_category("recon-scanning"))
        self.assertEqual(self.templates.get_category("recon-discovery"), renamed)

        self.assertTrue(self.templates.delete_category("exploitation"))
        self.assertFalse(self.templates.delete_category("exploitation"))
        with self.assertRaises(ValueError):
            self.templates.update_category("missing", "Nope")

    def test_category_rename_follows_templates_and_delete_guard(self) -> None:
        category = self.templates.create_category("Recon")
        template = self._make_template(name="Bound Template", category="recon")
        self.assertEqual(template["category"], "recon")

        self.templates.update_category("recon", "Reconnaissance")
        refreshed = self.templates.get_template(str(template["template_id"]))
        assert refreshed is not None
        self.assertEqual(refreshed["category"], "reconnaissance")

        with self.assertRaises(ValueError):
            self.templates.delete_category("reconnaissance")
        self.assertTrue(self.templates.delete_template(str(template["template_id"])))
        self.assertTrue(self.templates.delete_category("reconnaissance"))

    # -- template CRUD ---------------------------------------------------
    def test_template_crud_and_nkey(self) -> None:
        category = self.templates.create_category("Web")
        template = self._make_template(category="web")
        template_id = str(template["template_id"])
        self.assertTrue(template_id.startswith("tmpl"))
        self.assertEqual(template["nkey"], "web-app-assessment")
        self.assertEqual(template["category"], category["nkey"])
        self.assertEqual(template["scope"]["allowed_hosts"], ["app.test"])
        self.assertEqual(template["skills"], ["web"])
        self.assertEqual(template["tool_allowlist"], ["http_probe"])
        self.assertEqual(template["budget"], {"max_actions": 25})
        self.assertEqual(template["tags"], ["web", "external"])
        self.assertTrue(template["enabled"])

        self.assertEqual(self.templates.get_template("web-app-assessment"), template)
        self.assertEqual(len(self.templates.list_templates()), 1)
        self.assertEqual(len(self.templates.list_templates(category="web")), 1)
        self.assertEqual(len(self.templates.list_templates(category="missing")), 0)

        renamed = self.templates.update_template(template_id, name="Web App Retest")
        self.assertEqual(renamed["nkey"], "web-app-retest")
        self.assertIsNone(self.templates.get_template("web-app-assessment"))
        self.assertEqual(self.templates.get_template("web-app-retest"), renamed)

        updated = self.templates.update_template(
            template_id,
            goal="Retest goal",
            role_id="",
            skills=["web", "retest"],
            tool_allowlist=["http_probe", "port_check"],
            budget={"max_actions": 5},
            tags=["retest"],
            enabled=False,
        )
        self.assertEqual(updated["goal"], "Retest goal")
        self.assertEqual(updated["skills"], ["web", "retest"])
        self.assertEqual(updated["tool_allowlist"], ["http_probe", "port_check"])
        self.assertEqual(updated["budget"], {"max_actions": 5})
        self.assertEqual(updated["tags"], ["retest"])
        self.assertFalse(updated["enabled"])
        self.assertEqual(len(self.templates.list_templates(enabled_only=True)), 0)

        self.assertTrue(self.templates.delete_template(template_id))
        self.assertIsNone(self.templates.get_template(template_id))
        self.assertFalse(self.templates.delete_template(template_id))
        with self.assertRaises(ValueError):
            self.templates.update_template(template_id, name="Ghost")

    def test_template_duplicate_nkey_and_invalid_scope(self) -> None:
        self._make_template(name="API Test")
        with self.assertRaises(ValueError) as ctx:
            self._make_template(name="Api Test!")
        self.assertIn("api-test", str(ctx.exception))
        with self.assertRaises(ValueError) as scope_ctx:
            self._make_template(name="Bad Scope", scope={"allowed_ports": ["nope"]})
        self.assertIn("scope", str(scope_ctx.exception))
        with self.assertRaises(ValueError):
            self.templates.create_template(name="   ")

    def test_template_unknown_role_rejected_when_roles_schema_exists(self) -> None:
        # Without the roles table the reference check is intentionally loose.
        loose = self._make_template(name="Loose Role", role_id="analyst")
        self.assertEqual(loose["role_id"], "analyst")

        self.store.execute("CREATE TABLE role_templates (role_id TEXT PRIMARY KEY)")
        with self.assertRaises(ValueError) as ctx:
            self._make_template(name="Ghost Role", role_id="ghost")
        self.assertIn("role_id", str(ctx.exception))
        self.store.execute("INSERT INTO role_templates (role_id) VALUES ('analyst')")
        strict = self._make_template(name="Strict Role", role_id="analyst")
        self.assertEqual(strict["role_id"], "analyst")

    def test_template_delete_blocked_by_trigger(self) -> None:
        template = self._make_template(name="Triggered Template")
        triggers = TriggerService(self.store, _FakeFire())
        triggers.ensure_schema()
        trigger = triggers.create_trigger(
            "nightly",
            "cron",
            "0 0 * * *",
            template_id=str(template["template_id"]),
        )
        with self.assertRaises(ValueError):
            self.templates.delete_template(str(template["template_id"]))
        self.assertTrue(triggers.delete_trigger(str(trigger["trigger_id"])))
        self.assertTrue(self.templates.delete_template(str(template["template_id"])))

    # -- apply_template --------------------------------------------------
    def test_apply_template_creates_and_enriches_task(self) -> None:
        _ensure_task_category_column(self.store)
        category = self.templates.create_category("Web")
        template = self._make_template(category=category["nkey"])
        control = _FakeControl(self.store)

        result = self.templates.apply_template(control, str(template["nkey"]))

        self.assertEqual(len(control.calls), 1)
        call = control.calls[0]
        self.assertEqual(call["name"], "Web App Assessment")
        self.assertEqual(call["raw_goal"], "Assess the web application")
        self.assertIsInstance(call["scope"], ScopePolicy)
        self.assertEqual(call["scope"].allowed_hosts, ["app.test"])
        self.assertEqual(call["scope"].allowed_ports, [443])

        task_id = str(result["task_id"])
        self.assertEqual(result["template_id"], template["template_id"])
        self.assertEqual(result["template_nkey"], "web-app-assessment")
        self.assertIsInstance(result["scope"], dict)
        self.assertEqual(result["scope"]["allowed_hosts"], ["app.test"])
        self.assertEqual(result["role_id"], "analyst")
        self.assertEqual(result["skills"], ["web"])
        self.assertEqual(result["tool_allowlist"], ["http_probe"])

        row = self.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        assert row is not None
        self.assertEqual(row["role_id"], "analyst")
        self.assertEqual(json.loads(row["skills_json"]), ["web"])
        self.assertEqual(json.loads(row["tool_allowlist_json"]), ["http_probe"])
        self.assertEqual(row["category"], "web")

    def test_apply_template_overrides_and_task_name(self) -> None:
        self.templates.create_category("Web")
        template = self._make_template(name="Base Template", category="web")
        control = _FakeControl(self.store)

        result = self.templates.apply_template(
            control,
            str(template["template_id"]),
            overrides={
                "name": "Ignored Override Name",
                "goal": "Override goal",
                "scope": {"allowed_hosts": ["override.test"], "allowed_ports": [8443]},
                "role_id": "operator",
                "skills": ["web", "retest"],
                "tool_allowlist": [],
                "tags": ["override"],
                "budget": {"max_actions": 3},
            },
            task_name="Explicit Task Name",
        )

        call = control.calls[0]
        self.assertEqual(call["name"], "Explicit Task Name")
        self.assertEqual(call["raw_goal"], "Override goal")
        self.assertEqual(call["scope"].allowed_hosts, ["override.test"])
        self.assertEqual(call["scope"].allowed_ports, [8443])
        self.assertEqual(result["role_id"], "operator")
        self.assertEqual(result["skills"], ["web", "retest"])
        self.assertEqual(result["tool_allowlist"], [])
        self.assertEqual(result["tags"], ["override"])
        row = self.store.fetchone(
            "SELECT * FROM tasks WHERE task_id = ?", (str(result["task_id"]),)
        )
        assert row is not None
        self.assertEqual(row["role_id"], "operator")
        self.assertEqual(json.loads(row["skills_json"]), ["web", "retest"])
        self.assertEqual(json.loads(row["tool_allowlist_json"]), [])

    def test_apply_template_rejects_bad_inputs_before_creating(self) -> None:
        self.templates.create_category("Web")
        template = self._make_template(category="web")
        template_id = str(template["template_id"])
        control = _FakeControl(self.store)

        with self.assertRaises(ValueError):
            self.templates.apply_template(control, "missing-template")
        with self.assertRaises(ValueError) as ctx:
            self.templates.apply_template(control, template_id, overrides={"bogus": 1})
        self.assertIn("bogus", str(ctx.exception))

        self.templates.update_template(template_id, enabled=False)
        with self.assertRaises(ValueError) as disabled_ctx:
            self.templates.apply_template(control, template_id)
        self.assertIn("disabled", str(disabled_ctx.exception))
        self.assertEqual(control.calls, [])

    def test_apply_template_unknown_role_override_is_rejected(self) -> None:
        self.store.execute("CREATE TABLE role_templates (role_id TEXT PRIMARY KEY)")
        self.store.execute("INSERT INTO role_templates (role_id) VALUES ('analyst')")
        template = self._make_template(name="Role Template", role_id="analyst")
        control = _FakeControl(self.store)
        with self.assertRaises(ValueError):
            self.templates.apply_template(
                control, str(template["template_id"]), overrides={"role_id": "ghost"}
            )
        self.assertEqual(control.calls, [])
        # The role inherited from the template is accepted.
        self.templates.apply_template(control, str(template["template_id"]))
        self.assertEqual(len(control.calls), 1)


# ---------------------------------------------------------------------------
# cron parsing / next_run
# ---------------------------------------------------------------------------
class CronScheduleTests(unittest.TestCase):
    def test_parse_fields(self) -> None:
        schedule = parse_cron("*/15 9-17 1,15 * 1-5")
        self.assertEqual(schedule.minutes, frozenset({0, 15, 30, 45}))
        self.assertEqual(schedule.hours, frozenset(range(9, 18)))
        self.assertEqual(schedule.days_of_month, frozenset({1, 15}))
        self.assertEqual(schedule.months, frozenset(range(1, 13)))
        self.assertEqual(schedule.days_of_week, frozenset({1, 2, 3, 4, 5}))
        self.assertTrue(schedule.dom_restricted)
        self.assertTrue(schedule.dow_restricted)
        self.assertEqual(schedule.to_dict()["expr"], "*/15 9-17 1,15 * 1-5")

        wildcard = parse_cron("0 0 * * *")
        self.assertFalse(wildcard.dom_restricted)
        self.assertFalse(wildcard.dow_restricted)

        stepped_range = parse_cron("5-25/10 * * * *")
        self.assertEqual(stepped_range.minutes, frozenset({5, 15, 25}))

    def test_sunday_zero_and_seven_alias(self) -> None:
        self.assertEqual(parse_cron("0 0 * * 0").days_of_week, frozenset({0}))
        self.assertEqual(parse_cron("0 0 * * 7").days_of_week, frozenset({0}))
        self.assertEqual(parse_cron("0 0 * * 0,7").days_of_week, frozenset({0}))
        self.assertEqual(parse_cron("0 0 * * 5-7").days_of_week, frozenset({5, 6, 0}))

    def test_invalid_expressions_raise_actionable_errors(self) -> None:
        invalid = [
            "",
            "   ",
            "* * * *",
            "0 0 1 1 1 2026",
            "61 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "nope * * * *",
            "*/0 * * * *",
            "5-2 * * * *",
            "1,,2 * * * *",
            "5/2 * * * *",
        ]
        for expr in invalid:
            with self.subTest(expr=expr):
                with self.assertRaises(CronError):
                    parse_cron(expr)
        with self.assertRaises(ValueError) as ctx:
            parse_cron("61 * * * *")
        message = str(ctx.exception)
        self.assertIn("minute", message)
        self.assertIn("out of range", message)

    def test_next_run_day_rollover(self) -> None:
        result = next_run("0 0 * * *", "2026-01-01T12:00:00+00:00")
        self.assertEqual(result, datetime(2026, 1, 2, 0, 0, tzinfo=UTC))

    def test_next_run_strictly_after_from(self) -> None:
        # Starting exactly on a match must skip to the following occurrence.
        result = next_run("0 0 * * *", "2026-01-01T00:00:00+00:00")
        self.assertEqual(result, datetime(2026, 1, 2, 0, 0, tzinfo=UTC))

    def test_next_run_month_boundary(self) -> None:
        result = next_run("30 23 1 * *", "2026-01-15T00:00:00+00:00")
        self.assertEqual(result, datetime(2026, 2, 1, 23, 30, tzinfo=UTC))

    def test_next_run_sunday_zero(self) -> None:
        # 2026-01-05 is a Monday; the next Sunday at 09:00 is 2026-01-11.
        result = next_run("0 9 * * 0", "2026-01-05T10:00:00+00:00")
        self.assertEqual(result, datetime(2026, 1, 11, 9, 0, tzinfo=UTC))
        self.assertEqual(result.isoweekday(), 7)
        self.assertEqual(
            next_run("0 9 * * 7", "2026-01-05T10:00:00+00:00"),
            datetime(2026, 1, 11, 9, 0, tzinfo=UTC),
        )

    def test_next_run_dom_and_dow_use_or_semantics(self) -> None:
        # Both day fields restricted: first day-of-month OR matching weekday.
        result = next_run("0 0 1 * 1", "2026-01-02T00:00:00+00:00")
        self.assertEqual(result, datetime(2026, 1, 5, 0, 0, tzinfo=UTC))
        self.assertEqual(result.isoweekday(), 1)

    def test_next_run_accepts_naive_and_zulu_timestamps(self) -> None:
        naive = next_run("0 6 * * *", "2026-01-01T12:00:00")
        zulu = next_run("0 6 * * *", "2026-01-01T12:00:00Z")
        self.assertEqual(naive, datetime(2026, 1, 2, 6, 0, tzinfo=UTC))
        self.assertEqual(naive, zulu)
        self.assertEqual(naive.tzinfo, UTC)

    def test_parse_cron_accepts_schedule_object_for_next_run(self) -> None:
        schedule = parse_cron("*/10 * * * *")
        result = next_run(schedule, datetime(2026, 1, 1, 0, 5, tzinfo=UTC))
        self.assertEqual(result, datetime(2026, 1, 1, 0, 10, tzinfo=UTC))
        self.assertTrue(schedule.matches(datetime(2026, 1, 1, 0, 20, tzinfo=UTC)))
        self.assertFalse(schedule.matches(datetime(2026, 1, 1, 0, 25, tzinfo=UTC)))

    def test_impossible_calendar_schedule_raises(self) -> None:
        with self.assertRaises(CronError):
            next_run("0 0 30 2 *", "2026-01-01T00:00:00+00:00")

    def test_compute_next_run(self) -> None:
        self.assertEqual(
            compute_next_run("cron", "0 0 * * *", "2026-01-01T12:00:00+00:00"),
            "2026-01-02T00:00:00+00:00",
        )
        self.assertEqual(
            compute_next_run("interval", "5m", "2026-01-01T00:00:00+00:00"),
            "2026-01-01T00:05:00+00:00",
        )
        self.assertEqual(compute_next_run("webhook", "token", "2026-01-01T00:00:00+00:00"), "")
        self.assertEqual(compute_next_run("event", "task.completed"), "")


class IntervalTests(unittest.TestCase):
    def test_parse_interval(self) -> None:
        self.assertEqual(parse_interval("30s"), 30)
        self.assertEqual(parse_interval("5m"), 300)
        self.assertEqual(parse_interval("1h"), 3600)
        self.assertEqual(parse_interval("1d"), 86400)
        self.assertEqual(parse_interval(" 15M "), 900)

    def test_parse_interval_rejects_invalid(self) -> None:
        for expr in ("", "5", "5x", "0s", "-5m", "1.5h", "m", "s30"):
            with self.subTest(expr=expr):
                with self.assertRaises(ValueError):
                    parse_interval(expr)


# ---------------------------------------------------------------------------
# trigger service
# ---------------------------------------------------------------------------
class TriggerServiceTests(_WorkflowTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.clock = _FakeClock()
        self.fire = _FakeFire()
        self.triggers = TriggerService(self.store, self.fire, now_fn=self.clock.now)
        self.templates = TemplateService(self.store)
        self.templates.ensure_schema()
        self.triggers.ensure_schema()

    def _cron(self, expr: str = "* * * * *", name: str = "cron") -> dict[str, object]:
        return self.triggers.create_trigger(name, "cron", expr)

    # -- CRUD ------------------------------------------------------------
    def test_trigger_crud_and_next_run(self) -> None:
        trigger = self.triggers.create_trigger("nightly", "cron", "0 0 * * *")
        trigger_id = str(trigger["trigger_id"])
        self.assertTrue(trigger_id.startswith("trg"))
        self.assertEqual(trigger["kind"], "cron")
        self.assertEqual(trigger["expr"], "0 0 * * *")
        self.assertTrue(trigger["enabled"])
        self.assertEqual(trigger["next_run_at"], "2026-01-02T00:00:00+00:00")

        interval = self.triggers.create_trigger("poll", "interval", "5m")
        self.assertEqual(interval["next_run_at"], "2026-01-01T00:05:00+00:00")
        webhook = self.triggers.create_trigger("hook", "webhook", "deploy-done")
        self.assertEqual(webhook["next_run_at"], "")
        event = self.triggers.create_trigger("on-complete", "event", "task.completed")
        self.assertEqual(event["next_run_at"], "")

        self.assertEqual(len(self.triggers.list_triggers()), 4)
        self.assertEqual(len(self.triggers.list_triggers(kind="cron")), 1)
        self.assertEqual(self.triggers.get_trigger(trigger_id), trigger)

        updated = self.triggers.update_trigger(trigger_id, name="nightly v2", expr="*/30 * * * *")
        self.assertEqual(updated["name"], "nightly v2")
        self.assertEqual(updated["next_run_at"], "2026-01-01T00:30:00+00:00")

        disabled = self.triggers.update_trigger(trigger_id, enabled=False)
        self.assertFalse(disabled["enabled"])
        self.assertEqual(disabled["next_run_at"], "2026-01-01T00:30:00+00:00")
        self.assertEqual(len(self.triggers.list_triggers(enabled_only=True)), 3)

        enabled = self.triggers.update_trigger(trigger_id, enabled=True)
        self.assertTrue(enabled["enabled"])
        self.assertEqual(enabled["next_run_at"], "2026-01-01T00:30:00+00:00")

        self.assertTrue(self.triggers.delete_trigger(trigger_id))
        self.assertFalse(self.triggers.delete_trigger(trigger_id))
        self.assertIsNone(self.triggers.get_trigger(trigger_id))
        with self.assertRaises(ValueError):
            self.triggers.update_trigger(trigger_id, name="ghost")

    def test_create_trigger_validation(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            self.triggers.create_trigger("bad", "unknown-kind", "x")
        self.assertIn("cron", str(ctx.exception))
        with self.assertRaises(ValueError):
            self.triggers.create_trigger("", "cron", "* * * * *")
        with self.assertRaises(CronError):
            self.triggers.create_trigger("bad-cron", "cron", "every minute")
        with self.assertRaises(ValueError):
            self.triggers.create_trigger("bad-interval", "interval", "5")
        with self.assertRaises(ValueError):
            self.triggers.create_trigger("empty-hook", "webhook", "")
        with self.assertRaises(ValueError):
            self.triggers.create_trigger("bad-template", "cron", "* * * * *",
                                         template_id="missing-template")

        self.triggers.create_trigger("hook", "webhook", "deploy-done")
        with self.assertRaises(ValueError) as dup_ctx:
            self.triggers.create_trigger("hook-two", "webhook", "deploy-done")
        self.assertIn("deploy-done", str(dup_ctx.exception))
        with self.assertRaises(ValueError):
            self.triggers.create_trigger("hook-three", "webhook", "token:deploy-done")

    def test_trigger_template_reference_resolves_nkey(self) -> None:
        template = self.templates.create_template(
            name="Nightly Scan", goal="scan", scope={"allowed_hosts": ["app.test"]}
        )
        trigger = self.triggers.create_trigger(
            "nightly", "cron", "0 0 * * *", template_id="nightly-scan"
        )
        self.assertEqual(trigger["template_id"], template["template_id"])

    # -- tick ------------------------------------------------------------
    def test_tick_fires_only_due_triggers(self) -> None:
        cron = self._cron("* * * * *", name="every-minute")
        interval = self.triggers.create_trigger("five-min", "interval", "5m")
        webhook = self.triggers.create_trigger("hook", "webhook", "deploy-done")
        event = self.triggers.create_trigger("event", "event", "task.completed")

        early = self.triggers.tick(now="2026-01-01T00:00:30+00:00")
        self.assertEqual(early["fired"], 0)
        self.assertEqual(early["due"], [])

        first = self.triggers.tick(now="2026-01-01T00:01:00+00:00")
        self.assertEqual(first["fired"], 1)
        self.assertEqual(first["due"], [cron["trigger_id"]])
        self.assertEqual(first["succeeded"], 1)
        self.assertEqual(first["failed"], 0)
        self.assertEqual(first["results"][0]["next_run_at"], "2026-01-01T00:02:00+00:00")
        self.assertEqual(len(self.fire.calls), 1)
        self.assertEqual(self.fire.calls[0]["kind"], "cron")

        again = self.triggers.tick(now="2026-01-01T00:01:00+00:00")
        self.assertEqual(again["fired"], 0)

        # At 00:05 both the catch-up cron run and the interval are due.
        later = self.triggers.tick(now="2026-01-01T00:05:00+00:00")
        self.assertEqual(
            set(later["due"]),
            {str(cron["trigger_id"]), str(interval["trigger_id"])},
        )
        self.assertEqual(later["fired"], 2)
        by_id = {result["trigger_id"]: result for result in later["results"]}
        self.assertEqual(by_id[str(cron["trigger_id"])]["next_run_at"],
                         "2026-01-01T00:06:00+00:00")
        self.assertEqual(by_id[str(interval["trigger_id"])]["next_run_at"],
                         "2026-01-01T00:10:00+00:00")

        runs = self.triggers.list_runs(str(cron["trigger_id"]))
        self.assertEqual(len(runs), 2)
        self.assertEqual({run["status"] for run in runs}, {"succeeded"})
        self.assertIn("fired every-minute", runs[0]["detail"])

        # Webhook/event triggers are never picked up by tick.
        self.assertEqual(self.triggers.get_trigger(str(webhook["trigger_id"]))["next_run_at"], "")
        self.assertEqual(self.triggers.get_trigger(str(event["trigger_id"]))["next_run_at"], "")
        self.assertNotIn(str(webhook["trigger_id"]), first["due"])
        self.assertNotIn(str(event["trigger_id"]), later["due"])

    def test_tick_records_disabled_trigger_never_fires(self) -> None:
        trigger = self._cron("* * * * *")
        self.triggers.update_trigger(str(trigger["trigger_id"]), enabled=False)
        summary = self.triggers.tick(now="2026-01-01T00:10:00+00:00")
        self.assertEqual(summary["fired"], 0)
        self.assertEqual(self.fire.calls, [])

    def test_tick_failure_isolation(self) -> None:
        good = self._cron("* * * * *", name="good")
        bad = self._cron("* * * * *", name="bad")
        self.fire.failures.add(str(bad["trigger_id"]))

        summary = self.triggers.tick(now="2026-01-01T00:01:00+00:00")

        self.assertEqual(summary["fired"], 2)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["succeeded"], 1)
        by_id = {result["trigger_id"]: result for result in summary["results"]}
        self.assertEqual(by_id[str(good["trigger_id"])]["status"], "succeeded")
        self.assertEqual(by_id[str(bad["trigger_id"])]["status"], "failed")
        self.assertIn("boom", by_id[str(bad["trigger_id"])]["detail"])
        # A failing trigger still has its schedule advanced rather than retried forever.
        bad_row = self.triggers.get_trigger(str(bad["trigger_id"]))
        assert bad_row is not None
        self.assertEqual(bad_row["next_run_at"], "2026-01-01T00:02:00+00:00")
        self.assertEqual(len(self.triggers.list_runs()), 2)
        failed_runs = self.triggers.list_runs(str(bad["trigger_id"]))
        self.assertEqual(failed_runs[0]["status"], "failed")

    def test_tick_ignores_corrupt_next_run_and_keeps_going(self) -> None:
        trigger = self._cron("* * * * *")
        self.store.execute(
            "UPDATE triggers SET next_run_at = 'not-a-date' WHERE trigger_id = ?",
            (str(trigger["trigger_id"]),),
        )
        summary = self.triggers.tick(now="2026-01-05T00:00:00+00:00")
        self.assertEqual(summary["fired"], 0)
        self.assertEqual(len(summary["invalid_next_run"]), 1)

    def test_tick_requires_fire_callback(self) -> None:
        service = TriggerService(self.store, None)
        with self.assertRaises(RuntimeError):
            service.tick()
        with self.assertRaises(RuntimeError):
            service.fire_webhook("token")
        with self.assertRaises(RuntimeError):
            service.fire_event("event")
        with self.assertRaises(RuntimeError):
            service.start_scheduler()

    def test_fire_trigger_manually(self) -> None:
        trigger = self._cron("* * * * *", name="manual")
        trigger_id = str(trigger["trigger_id"])
        self.clock.set("2026-01-01T00:01:30+00:00")
        result = self.triggers.fire_trigger(trigger_id, {"reason": "operator"})
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(self.fire.calls[-1]["payload"], {"reason": "operator"})
        self.assertEqual(len(self.triggers.list_runs(trigger_id)), 1)
        refreshed = self.triggers.get_trigger(trigger_id)
        assert refreshed is not None
        self.assertEqual(refreshed["next_run_at"], "2026-01-01T00:02:00+00:00")
        with self.assertRaises(ValueError):
            self.triggers.fire_trigger("missing-trigger")
        self.triggers.update_trigger(trigger_id, enabled=False)
        with self.assertRaises(ValueError):
            self.triggers.fire_trigger(trigger_id)

    # -- webhooks --------------------------------------------------------
    def test_webhook_token_firing(self) -> None:
        hook = self.triggers.create_trigger("hook", "webhook", "deploy-done")
        result = self.triggers.fire_webhook("deploy-done", {"sha": "abc123"})
        self.assertTrue(result["found"])
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["trigger_id"], hook["trigger_id"])
        self.assertEqual(self.fire.calls[-1]["payload"], {"sha": "abc123"})
        self.assertEqual(self.triggers.get_trigger(str(hook["trigger_id"]))["next_run_at"], "")

        runs = self.triggers.list_runs(str(hook["trigger_id"]))
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "succeeded")

        missing = self.triggers.fire_webhook("nope-token")
        self.assertFalse(missing["found"])
        self.assertEqual(missing["status"], "ignored")
        self.assertEqual(len(self.triggers.list_runs()), 1)

    def test_webhook_token_prefix_and_disabled(self) -> None:
        prefixed = self.triggers.create_trigger("hook", "webhook", "token:nightly-report")
        fired = self.triggers.fire_webhook("nightly-report", {"n": 1})
        self.assertTrue(fired["found"])
        self.assertEqual(fired["trigger_id"], prefixed["trigger_id"])

        self.triggers.update_trigger(str(prefixed["trigger_id"]), enabled=False)
        ignored = self.triggers.fire_webhook("nightly-report")
        self.assertFalse(ignored["found"])
        self.assertEqual(len(self.fire.calls), 1)

    # -- events ----------------------------------------------------------
    def test_event_watermark_dedupes_identical_deliveries(self) -> None:
        trigger = self.triggers.create_trigger("on-complete", "event", "task.completed")
        trigger_id = str(trigger["trigger_id"])

        first = self.triggers.fire_event("task.completed", {"task_id": "t1"})
        self.assertEqual(first["matched"], 1)
        self.assertEqual(first["fired"], 1)
        self.assertEqual(first["skipped"], 0)
        self.assertEqual(first["results"][0]["status"], "succeeded")
        self.assertEqual(self.fire.calls[-1]["payload"], {"task_id": "t1"})

        duplicate = self.triggers.fire_event("task.completed", {"task_id": "t1"})
        self.assertEqual(duplicate["fired"], 0)
        self.assertEqual(duplicate["skipped"], 1)
        self.assertEqual(duplicate["results"][0]["status"], "skipped")
        self.assertEqual(len(self.triggers.list_runs(trigger_id)), 1)

        different = self.triggers.fire_event("task.completed", {"task_id": "t2"})
        self.assertEqual(different["fired"], 1)
        self.assertEqual(len(self.triggers.list_runs(trigger_id)), 2)

        watermark = self.triggers.get_trigger(trigger_id)["watermark"]
        self.assertEqual(watermark["event_type"], "task.completed")
        self.assertEqual(len(watermark["fingerprint"]), 64)

        unrelated = self.triggers.fire_event("task.failed", {"task_id": "t1"})
        self.assertEqual(unrelated["matched"], 0)
        self.assertEqual(unrelated["fired"], 0)

    def test_event_wildcard_matching(self) -> None:
        wildcard = self.triggers.create_trigger("all-events", "event", "*")
        prefix = self.triggers.create_trigger("task-events", "event", "task.*")
        summary = self.triggers.fire_event("task.completed", {"task_id": "t1"})
        self.assertEqual(summary["matched"], 2)
        self.assertEqual(summary["fired"], 2)
        fired_ids = {result["trigger_id"] for result in summary["results"]}
        self.assertEqual(
            fired_ids, {str(wildcard["trigger_id"]), str(prefix["trigger_id"])}
        )
        unrelated = self.triggers.fire_event("asset.discovered")
        self.assertEqual(unrelated["matched"], 1)
        self.assertEqual(unrelated["results"][0]["trigger_id"], wildcard["trigger_id"])


# ---------------------------------------------------------------------------
# scheduler
# ---------------------------------------------------------------------------
class SchedulerTests(_WorkflowTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.clock = _FakeClock()
        self.fire = _FakeFire()
        self.triggers = TriggerService(self.store, self.fire, now_fn=self.clock.now)
        self.triggers.ensure_schema()
        self.addCleanup(self.triggers.stop_scheduler)

    def _wait_for(self, predicate, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.01)
        return predicate()

    def test_scheduler_is_not_started_automatically(self) -> None:
        self.assertFalse(self.triggers.scheduler_running)
        self.assertEqual(
            self.triggers.stop_scheduler(), {"stopped": False, "running": False}
        )

    def test_scheduler_fires_due_triggers_and_stops(self) -> None:
        trigger = self.triggers.create_trigger("every-minute", "cron", "* * * * *")
        self.clock.set("2026-01-01T00:02:00+00:00")
        self.assertFalse(self.triggers.scheduler_running)

        started = self.triggers.start_scheduler(interval_sec=0.02)
        self.assertTrue(started["started"])
        self.assertTrue(started["running"])
        self.assertTrue(self.triggers.scheduler_running)

        self.assertTrue(self._wait_for(lambda: len(self.fire.calls) >= 1))
        self.assertEqual(self.fire.calls[0]["trigger_id"], trigger["trigger_id"])

        again = self.triggers.start_scheduler(interval_sec=0.02)
        self.assertFalse(again["started"])
        self.assertTrue(again["running"])

        stopped = self.triggers.stop_scheduler()
        self.assertTrue(stopped["stopped"])
        self.assertFalse(stopped["running"])
        self.assertFalse(self.triggers.scheduler_running)
        self.assertEqual(self.triggers.stop_scheduler(), {"stopped": False, "running": False})

        count = len(self.fire.calls)
        time.sleep(0.1)
        self.assertEqual(len(self.fire.calls), count)
        runs = self.triggers.list_runs(str(trigger["trigger_id"]))
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "succeeded")

    def test_scheduler_rejects_invalid_interval(self) -> None:
        for bad in (0, -1, "abc", None):
            with self.subTest(interval=bad):
                with self.assertRaises(ValueError):
                    self.triggers.start_scheduler(interval_sec=bad)  # type: ignore[arg-type]
        self.assertFalse(self.triggers.scheduler_running)


if __name__ == "__main__":
    unittest.main()
