"""Scheduled/workflow triggers: cron schedules, interval timers, webhooks and events.

The trigger subsystem owns the ``triggers`` and ``trigger_runs`` tables and never
executes tasks itself: an injected ``fire(trigger) -> {"status", "detail"}`` callback
does the work (typically creating a task from a template).  This keeps the subsystem
free of Control-Plane imports and trivially testable.

Supported trigger kinds
-----------------------
``cron``
    5-field expression ``min hour day-of-month month day-of-week`` (UTC).  Fields
    accept ``*``, numbers, ranges ``a-b``, steps ``*/n`` / ``a-b/n`` and lists
    ``a,b``.  Day-of-week uses cron convention: Sunday is both ``0`` and ``7``.
``interval``
    Fixed delay expression such as ``30s``, ``5m``, ``1h`` or ``1d``.
``webhook``
    External token delivery through :meth:`TriggerService.fire_webhook`.
``event``
    In-process/bus event delivery through :meth:`TriggerService.fire_event`; the
    expression is the event type, ``*`` or a shell-style wildcard such as
    ``task.*``.  A fingerprint watermark prevents re-firing an identical event.

Scheduling
----------
:meth:`TriggerService.tick` fires every enabled trigger whose ``next_run_at`` is due,
records a ``trigger_runs`` row per attempt, advances ``next_run_at`` for cron/interval
triggers (clearing it for webhook/event triggers) and isolates per-trigger failures.
:meth:`TriggerService.start_scheduler` runs ``tick`` on a daemon thread; it is never
started automatically.  The clock is injectable via ``now_fn`` and ``tick(now=...)`` so
tests can run fully deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fnmatch
import hashlib
import json
import re
import threading
from typing import Any, Callable

from xterfusion.models import new_id, utc_now_iso
from xterfusion.storage.db import StateStore

from .schema import ensure_workflow_schema


#: Trigger kinds understood by :class:`TriggerService`.
TRIGGER_KINDS: tuple[str, ...] = ("cron", "interval", "webhook", "event")

#: Default scheduler polling interval (seconds).
DEFAULT_SCHEDULER_INTERVAL_SEC = 30.0

#: Statuses a ``fire`` callback may return that count as a successful run.
_SUCCESS_STATUSES: frozenset[str] = frozenset({"succeeded", "success", "ok", "completed"})

#: How far ahead :func:`next_run` searches for a (possibly rare) cron occurrence.
_MAX_SEARCH_DAYS = 366 * 9

_CRON_FIELD_SPECS: tuple[tuple[str, int, int], ...] = (
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day-of-month", 1, 31),
    ("month", 1, 12),
    ("day-of-week", 0, 7),
)
_CRON_STEP_RE = re.compile(r"^(?P<base>\*|\d+-\d+)/(?P<step>\d+)$")
_CRON_RANGE_RE = re.compile(r"^(?P<start>\d+)-(?P<end>\d+)$")
_CRON_NUMBER_RE = re.compile(r"^\d+$")

_INTERVAL_RE = re.compile(r"^(?P<value>\d+)\s*(?P<unit>[smhd])$")
_INTERVAL_UNIT_SECONDS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_INTERVAL_HINT = "expected a positive integer with a unit, e.g. '30s', '5m', '1h' or '1d'"

_EXPR_HINT: dict[str, str] = {
    "cron": "e.g. '*/15 * * * *' (minute hour day-of-month month day-of-week, UTC)",
    "interval": _INTERVAL_HINT,
    "webhook": "a non-empty token, optionally prefixed with 'token:'",
    "event": "an event type, '*' or a wildcard pattern such as 'task.*'",
}


class CronError(ValueError):
    """Raised for invalid cron expressions or schedules that never occur."""


# ---------------------------------------------------------------------------
# cron parsing and evaluation
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CronSchedule:
    """Parsed 5-field cron expression (UTC, Sunday = 0 and 7)."""

    expr: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]
    dom_restricted: bool = False
    dow_restricted: bool = False

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe representation (sorted lists) for API/UI serialization."""
        return {
            "expr": self.expr,
            "minutes": sorted(self.minutes),
            "hours": sorted(self.hours),
            "days_of_month": sorted(self.days_of_month),
            "months": sorted(self.months),
            "days_of_week": sorted(self.days_of_week),
            "dom_restricted": self.dom_restricted,
            "dow_restricted": self.dow_restricted,
        }

    def _day_matches(self, moment: datetime) -> bool:
        dom_match = moment.day in self.days_of_month
        dow_match = moment.isoweekday() % 7 in self.days_of_week
        # Standard (Vixie) cron semantics: when both day fields are restricted the
        # expression matches when EITHER matches; otherwise the restricted one rules.
        if self.dom_restricted and self.dow_restricted:
            return dom_match or dow_match
        if self.dom_restricted:
            return dom_match
        if self.dow_restricted:
            return dow_match
        return True

    def matches(self, moment: datetime | str) -> bool:
        """True when *moment* falls on a matching minute (seconds are ignored)."""
        current = _parse_datetime(moment, "moment")
        return (
            current.month in self.months
            and self._day_matches(current)
            and current.hour in self.hours
            and current.minute in self.minutes
        )

    def next_after(self, moment: datetime | str) -> datetime:
        """Return the first matching aware-UTC datetime strictly after *moment*."""
        start = _parse_datetime(moment, "moment")
        current = start.replace(second=0, microsecond=0) + timedelta(minutes=1)
        limit = current + timedelta(days=_MAX_SEARCH_DAYS)
        while current <= limit:
            if current.month not in self.months:
                current = _next_month_start(current)
                continue
            if not self._day_matches(current):
                current = _next_day_start(current)
                continue
            if current.hour not in self.hours:
                current = current.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
                continue
            if current.minute not in self.minutes:
                current = current.replace(second=0, microsecond=0) + timedelta(minutes=1)
                continue
            return current
        raise CronError(
            f"cron expression {self.expr!r} never matches a real calendar date within "
            f"{_MAX_SEARCH_DAYS} days (impossible day/month combination?)"
        )


def _next_day_start(moment: datetime) -> datetime:
    return moment.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)


def _next_month_start(moment: datetime) -> datetime:
    first = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if first.month == 12:
        return first.replace(year=first.year + 1, month=1)
    return first.replace(month=first.month + 1)


def _parse_cron_field(
    text: str, label: str, low: int, high: int, expr: str
) -> tuple[frozenset[int], bool]:
    """Parse one cron field, returning its value set and whether it was restricted."""
    if text == "*":
        return frozenset(range(low, high + 1)), False
    if not text:
        raise CronError(
            f"invalid cron expression {expr!r}: {label} field is empty; expected '*', a "
            f"number, a range 'a-b', a step '*/n'/'a-b/n' or a list 'a,b' (range {low}-{high})"
        )
    values: set[int] = set()
    for raw_part in text.split(","):
        part = raw_part.strip()
        if not part:
            raise CronError(
                f"invalid cron expression {expr!r}: empty list item in {label} field "
                f"({text!r}); expected a list like '1,5,10'"
            )
        step = 1
        if "/" in part:
            match = _CRON_STEP_RE.match(part)
            if match is None:
                raise CronError(
                    f"invalid cron expression {expr!r}: bad step syntax {part!r} in {label} "
                    f"field; step must be '*/n' or 'a-b/n'"
                )
            step = int(match.group("step"))
            if step <= 0:
                raise CronError(
                    f"invalid cron expression {expr!r}: step must be positive in {label} "
                    f"field, got {step}"
                )
            base = match.group("base")
            if base == "*":
                start, end = low, high
            else:
                start, end = (int(part_value) for part_value in base.split("-"))
        elif _CRON_RANGE_RE.match(part):
            start, end = (int(part_value) for part_value in part.split("-"))
        elif _CRON_NUMBER_RE.match(part):
            start = end = int(part)
        else:
            raise CronError(
                f"invalid cron expression {expr!r}: cannot parse {part!r} in {label} field; "
                f"expected '*', a number, a range 'a-b', a step '*/n'/'a-b/n' or a list 'a,b'"
            )
        if start < low or end > high:
            raise CronError(
                f"invalid cron expression {expr!r}: {label} value {part!r} is out of range "
                f"{low}-{high}"
            )
        if start > end:
            raise CronError(
                f"invalid cron expression {expr!r}: {label} range {part!r} is reversed "
                f"(start must be <= end)"
            )
        values.update(range(start, end + 1, step))
    return frozenset(values), True


def parse_cron(expr: str) -> CronSchedule:
    """Parse a 5-field cron expression, raising :class:`CronError` when invalid.

    Fields: ``minute hour day-of-month month day-of-week``.  Each field accepts ``*``,
    numbers, ranges ``a-b``, steps ``*/n`` / ``a-b/n`` and comma-separated lists.
    Sunday is ``0`` (``7`` is accepted as an alias); the schedule is evaluated in UTC.
    """
    text = str(expr or "").strip()
    if not text:
        raise CronError(
            "cron expression is empty; expected 5 fields 'min hour day-of-month month "
            "day-of-week' (e.g. '*/15 * * * *')"
        )
    fields = text.split()
    if len(fields) != 5:
        raise CronError(
            f"invalid cron expression {expr!r}: got {len(fields)} field(s), expected exactly "
            "5 ('min hour day-of-month month day-of-week')"
        )
    minutes, _ = _parse_cron_field(fields[0], "minute", 0, 59, text)
    hours, _ = _parse_cron_field(fields[1], "hour", 0, 23, text)
    days_of_month, dom_restricted = _parse_cron_field(
        fields[2], "day-of-month", 1, 31, text
    )
    months, _ = _parse_cron_field(fields[3], "month", 1, 12, text)
    days_of_week, dow_restricted = _parse_cron_field(
        fields[4], "day-of-week", 0, 7, text
    )
    # Normalize 7 -> 0 so both Sunday spellings share one representation.
    normalized_dow = frozenset(value % 7 for value in days_of_week)
    return CronSchedule(
        expr=text,
        minutes=minutes,
        hours=hours,
        days_of_month=days_of_month,
        months=months,
        days_of_week=normalized_dow,
        dom_restricted=dom_restricted,
        dow_restricted=dow_restricted,
    )


def next_run(expr: str | CronSchedule, from_dt: datetime | str | None = None) -> datetime:
    """Return the next aware-UTC occurrence of *expr* strictly after *from_dt*.

    ``from_dt`` defaults to ``datetime.now(timezone.utc)``; ``Z`` suffixes and naive
    datetimes (treated as UTC) are accepted.
    """
    schedule = expr if isinstance(expr, CronSchedule) else parse_cron(expr)
    start = datetime.now(timezone.utc) if from_dt is None else _parse_datetime(from_dt, "from_dt")
    return schedule.next_after(start)


# ---------------------------------------------------------------------------
# interval parsing
# ---------------------------------------------------------------------------
def parse_interval(expr: str) -> int:
    """Parse an interval expression (``"30s"``, ``"5m"``, ``"1h"``, ``"1d"``) into seconds."""
    text = str(expr or "").strip().lower()
    if not text:
        raise ValueError(f"interval expression is empty; {_INTERVAL_HINT}")
    match = _INTERVAL_RE.match(text)
    if match is None:
        raise ValueError(f"invalid interval {expr!r}; {_INTERVAL_HINT}")
    value = int(match.group("value"))
    if value <= 0:
        raise ValueError(f"invalid interval {expr!r}; the value must be positive")
    return value * _INTERVAL_UNIT_SECONDS[match.group("unit")]


# ---------------------------------------------------------------------------
# shared timestamp helpers
# ---------------------------------------------------------------------------
def _parse_datetime(value: Any, label: str = "timestamp") -> datetime:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"{label} is empty; expected an ISO-8601 timestamp")
        if text.endswith("Z") or text.endswith("z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(
                f"{label} {value!r} is not a valid ISO-8601 timestamp: {exc}"
            ) from exc
    else:
        raise ValueError(
            f"{label} must be a datetime or ISO-8601 string, got {type(value).__name__}"
        )
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _utc_iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _safe_datetime(value: Any) -> datetime | None:
    try:
        return _parse_datetime(value)
    except (TypeError, ValueError):
        return None


def _webhook_token(expr: Any) -> str:
    text = str(expr or "").strip()
    if text.startswith("token:"):
        return text[len("token:") :].strip()
    return text


def _event_matches(expr: Any, event_type: str) -> bool:
    pattern = str(expr or "").strip()
    if not pattern:
        return False
    return pattern == event_type or fnmatch.fnmatchcase(event_type, pattern)


def _event_fingerprint(event_type: str, payload: Any) -> str:
    material = json.dumps(
        {"event_type": event_type, "payload": payload},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _dump_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _safe_dict(raw: Any) -> dict[str, Any]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    try:
        decoded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return dict(decoded) if isinstance(decoded, dict) else {}


def compute_next_run(
    kind: str, expr: str, from_dt: datetime | str | None = None
) -> str:
    """Return the next ISO-8601 UTC run timestamp for a cron/interval trigger.

    Webhook/event triggers are externally driven and return ``""``.
    """
    normalized = str(kind or "").strip().lower()
    start = (
        datetime.now(timezone.utc)
        if from_dt is None
        else _parse_datetime(from_dt, "from_dt")
    )
    if normalized == "cron":
        return _utc_iso(next_run(expr, start))
    if normalized == "interval":
        return _utc_iso(start + timedelta(seconds=parse_interval(expr)))
    return ""


# ---------------------------------------------------------------------------
# service
# ---------------------------------------------------------------------------
class TriggerService:
    """Trigger catalogue, firing engine, run history and optional daemon scheduler."""

    def __init__(
        self,
        store: StateStore,
        fire: Callable[[dict[str, Any]], dict[str, Any]] | None,
        *,
        now_fn: Callable[[], str] | None = None,
    ) -> None:
        self.store = store
        self.fire = fire
        self._now_fn = now_fn or utc_now_iso
        self._tick_lock = threading.Lock()
        self._scheduler_lock = threading.Lock()
        self._scheduler_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._scheduler_interval = DEFAULT_SCHEDULER_INTERVAL_SEC
        self.last_tick: dict[str, Any] | None = None
        self.last_scheduler_error = ""

    # ------------------------------------------------------------------ schema
    def ensure_schema(self) -> None:
        """Create the workflow tables if needed (idempotent)."""
        ensure_workflow_schema(self.store)

    # ----------------------------------------------------------------- helpers
    def _now(self) -> datetime:
        value = self._now_fn()
        return _parse_datetime(value, "now_fn()")

    def _table_exists(self, table: str) -> bool:
        row = self.store.fetchone(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        )
        return row is not None

    def _resolve_template_ref(self, template_id: Any) -> str:
        """Loose template reference check (id or nkey); canonicalizes to ``template_id``."""
        text = str(template_id or "").strip()
        if not text:
            return ""
        if not self._table_exists("task_templates"):
            return text
        row = self.store.fetchone(
            "SELECT template_id FROM task_templates WHERE template_id = ? OR nkey = ? LIMIT 1",
            (text, text),
        )
        if row is None:
            raise ValueError(
                f"unknown template_id {text!r}; create it with "
                "TemplateService.create_template() first or leave template_id blank"
            )
        return str(row["template_id"])

    @staticmethod
    def _normalize_kind(kind: Any) -> str:
        text = str(kind or "").strip().lower()
        if text not in TRIGGER_KINDS:
            raise ValueError(
                f"unknown trigger kind {kind!r}; expected one of {', '.join(TRIGGER_KINDS)}"
            )
        return text

    @staticmethod
    def _validate_expr(kind: str, expr: Any) -> str:
        text = str(expr or "").strip()
        hint = _EXPR_HINT[kind]
        if not text:
            raise ValueError(f"{kind} trigger requires a non-empty expr ({hint})")
        if kind == "cron":
            parse_cron(text)
            return text
        if kind == "interval":
            parse_interval(text)
            return text
        if kind == "webhook":
            if not _webhook_token(text):
                raise ValueError(f"webhook trigger expr must be a non-empty token ({hint})")
            return text
        return text

    def _assert_webhook_token_free(self, expr: str, own_id: str = "") -> None:
        token = _webhook_token(expr)
        rows = self.store.fetchall(
            "SELECT trigger_id, expr FROM triggers WHERE kind = 'webhook'"
        )
        for row in rows:
            if str(row["trigger_id"]) == own_id:
                continue
            if _webhook_token(row["expr"]) == token:
                raise ValueError(
                    f"webhook token {token!r} is already used by trigger "
                    f"{row['trigger_id']!r}; choose a unique token"
                )

    def _next_run_at(self, kind: str, expr: str, from_dt: datetime) -> str:
        return compute_next_run(kind, expr, from_dt)

    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        trigger = dict(row)
        trigger["enabled"] = bool(trigger.get("enabled", 1))
        trigger["watermark"] = _safe_dict(trigger.pop("watermark_json", "{}"))
        trigger["next_run_at"] = str(trigger.get("next_run_at") or "")
        return trigger

    # ------------------------------------------------------------------- reads
    def get_trigger(self, trigger_id: str) -> dict[str, Any] | None:
        """Fetch one trigger by id (hydrated: ``enabled`` bool, ``watermark`` dict)."""
        text = str(trigger_id or "").strip()
        if not text:
            return None
        row = self.store.fetchone("SELECT * FROM triggers WHERE trigger_id = ?", (text,))
        return self._hydrate(row) if row is not None else None

    def list_triggers(
        self, enabled_only: bool = False, kind: str = ""
    ) -> list[dict[str, Any]]:
        """List triggers ordered by creation time, optionally filtered."""
        clauses: list[str] = []
        params: list[Any] = []
        if enabled_only:
            clauses.append("enabled = 1")
        normalized_kind = str(kind or "").strip().lower()
        if normalized_kind:
            clauses.append("kind = ?")
            params.append(normalized_kind)
        sql = "SELECT * FROM triggers"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at ASC, trigger_id ASC"
        return [self._hydrate(row) for row in self.store.fetchall(sql, tuple(params))]

    def list_runs(self, trigger_id: str = "", limit: int = 50) -> list[dict[str, Any]]:
        """List recorded runs, newest first (optionally for one trigger)."""
        try:
            bounded = max(1, min(1000, int(limit)))
        except (TypeError, ValueError):
            bounded = 50
        text = str(trigger_id or "").strip()
        if text:
            rows = self.store.fetchall(
                "SELECT * FROM trigger_runs WHERE trigger_id = ? "
                "ORDER BY started_at DESC, run_id DESC LIMIT ?",
                (text, bounded),
            )
        else:
            rows = self.store.fetchall(
                "SELECT * FROM trigger_runs ORDER BY started_at DESC, run_id DESC LIMIT ?",
                (bounded,),
            )
        return [dict(row) for row in rows]

    # -------------------------------------------------------------------- CRUD
    def create_trigger(
        self,
        name: str,
        kind: str,
        expr: str = "",
        template_id: str = "",
        agent_id: str = "",
        enabled: bool = True,
        trigger_id: str = "",
    ) -> dict[str, Any]:
        """Create a trigger; ``next_run_at`` is computed now for cron/interval only."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("trigger name is required and must not be blank")
        clean_kind = self._normalize_kind(kind)
        clean_expr = self._validate_expr(clean_kind, expr)
        clean_template = self._resolve_template_ref(template_id)
        if clean_kind == "webhook":
            self._assert_webhook_token_free(clean_expr)
        tid = str(trigger_id or "").strip() or new_id("trg")
        now_dt = self._now()
        now = _utc_iso(now_dt)
        next_run_at = self._next_run_at(clean_kind, clean_expr, now_dt)
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO triggers
                (trigger_id, name, kind, expr, template_id, agent_id, enabled,
                 next_run_at, watermark_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)
                """,
                (
                    tid,
                    clean_name,
                    clean_kind,
                    clean_expr,
                    clean_template,
                    str(agent_id or "").strip(),
                    1 if enabled else 0,
                    next_run_at,
                    now,
                    now,
                ),
            )
        created = self.get_trigger(tid)
        if created is None:  # pragma: no cover - defensive
            raise ValueError(f"failed to read back trigger {tid!r}")
        return created

    def update_trigger(
        self,
        trigger_id: str,
        name: str | None = None,
        kind: str | None = None,
        expr: str | None = None,
        template_id: str | None = None,
        agent_id: str | None = None,
        enabled: bool | None = None,
        next_run_at: str | None = None,
    ) -> dict[str, Any]:
        """Update a trigger partially; ``None`` means "leave unchanged"."""
        current = self.get_trigger(trigger_id)
        if current is None:
            raise ValueError(f"unknown trigger {trigger_id!r}")
        tid = str(current["trigger_id"])
        new_kind = self._normalize_kind(kind) if kind is not None else str(current["kind"])
        candidate_expr = expr if expr is not None else current["expr"]
        new_expr = self._validate_expr(new_kind, candidate_expr)
        new_name = (
            str(name or "").strip() if name is not None else str(current["name"])
        )
        if not new_name:
            raise ValueError("trigger name is required and must not be blank")
        new_template = (
            self._resolve_template_ref(template_id)
            if template_id is not None
            else str(current["template_id"])
        )
        new_agent = (
            str(agent_id or "").strip() if agent_id is not None else str(current["agent_id"])
        )
        new_enabled = bool(current["enabled"]) if enabled is None else bool(enabled)
        if new_kind == "webhook":
            self._assert_webhook_token_free(new_expr, own_id=tid)

        now_dt = self._now()
        now = _utc_iso(now_dt)
        shape_changed = new_kind != current["kind"] or new_expr != current["expr"]
        if new_kind in ("cron", "interval"):
            if next_run_at is not None:
                text = str(next_run_at).strip()
                computed = _utc_iso(_parse_datetime(text, "next_run_at")) if text else ""
            elif (
                shape_changed
                or not current["next_run_at"]
                or (new_enabled and not current["enabled"])
            ):
                computed = self._next_run_at(new_kind, new_expr, now_dt)
            else:
                computed = str(current["next_run_at"])
        else:
            computed = ""

        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE triggers
                SET name = ?, kind = ?, expr = ?, template_id = ?, agent_id = ?,
                    enabled = ?, next_run_at = ?, updated_at = ?
                WHERE trigger_id = ?
                """,
                (
                    new_name,
                    new_kind,
                    new_expr,
                    new_template,
                    new_agent,
                    1 if new_enabled else 0,
                    computed,
                    now,
                    tid,
                ),
            )
        updated = self.get_trigger(tid)
        if updated is None:  # pragma: no cover - defensive
            raise ValueError(f"trigger {tid!r} disappeared during update")
        return updated

    def delete_trigger(self, trigger_id: str) -> bool:
        """Delete a trigger; its run history is retained for audit."""
        text = str(trigger_id or "").strip()
        if not text:
            return False
        with self.store.transaction() as conn:
            cursor = conn.execute("DELETE FROM triggers WHERE trigger_id = ?", (text,))
        return cursor.rowcount > 0

    # ---------------------------------------------------------------- firing
    def _execute(
        self,
        row: dict[str, Any],
        now_dt: datetime,
        *,
        payload: Any = None,
        watermark: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fire one trigger, record a run and persist its next schedule atomically."""
        trigger = self._hydrate(row)
        if payload is not None:
            trigger["payload"] = payload
        started_at = _utc_iso(now_dt)
        status = "succeeded"
        detail = ""
        try:
            outcome = self.fire(dict(trigger))
            if isinstance(outcome, dict):
                status = str(outcome.get("status") or "succeeded").strip() or "succeeded"
                detail = str(outcome.get("detail") or "")
            elif outcome is not None:
                detail = str(outcome)
        except Exception as exc:  # noqa: BLE001 - one trigger must not abort a tick
            status = "failed"
            detail = str(exc) or type(exc).__name__
        finished_at = _utc_iso(now_dt)
        next_run_at = self._next_run_at(trigger["kind"], trigger["expr"], now_dt)
        watermark_data = dict(trigger.get("watermark") or {})
        if watermark:
            watermark_data.update(watermark)
        run_id = new_id("wrun")
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE triggers SET next_run_at = ?, watermark_json = ?, updated_at = ? "
                "WHERE trigger_id = ?",
                (next_run_at, _dump_json(watermark_data), finished_at, trigger["trigger_id"]),
            )
            conn.execute(
                "INSERT INTO trigger_runs "
                "(run_id, trigger_id, status, detail, started_at, finished_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, trigger["trigger_id"], status, detail, started_at, finished_at),
            )
        return {
            "trigger_id": trigger["trigger_id"],
            "trigger_name": trigger["name"],
            "kind": trigger["kind"],
            "run_id": run_id,
            "status": status,
            "detail": detail,
            "started_at": started_at,
            "finished_at": finished_at,
            "next_run_at": next_run_at,
        }

    def tick(self, now: datetime | str | None = None) -> dict[str, Any]:
        """Fire every enabled trigger due at *now* and advance their schedules.

        Per-trigger exceptions are recorded as ``failed`` runs and never abort the
        tick.  ``now`` accepts a datetime or ISO-8601 string (defaults to the
        configured clock).  Returns a summary with ``due`` trigger ids and the
        per-trigger ``results``.
        """
        if self.fire is None:
            raise RuntimeError("TriggerService requires a fire callback before ticking")
        now_dt = self._now() if now is None else _parse_datetime(now, "now")
        with self._tick_lock:
            rows = self.store.fetchall(
                "SELECT * FROM triggers WHERE enabled = 1 AND next_run_at != ''"
            )
            due: list[tuple[datetime, dict[str, Any]]] = []
            invalid: list[dict[str, Any]] = []
            for row in rows:
                run_at = _safe_datetime(row.get("next_run_at"))
                if run_at is None:
                    invalid.append(
                        {
                            "trigger_id": row.get("trigger_id", ""),
                            "next_run_at": row.get("next_run_at", ""),
                            "error": "next_run_at is not a valid ISO-8601 timestamp",
                        }
                    )
                    continue
                if run_at <= now_dt:
                    due.append((run_at, row))
            due.sort(key=lambda item: (item[0], str(item[1].get("trigger_id", ""))))
            results = [self._execute(row, now_dt) for _, row in due]
            summary = {
                "now": _utc_iso(now_dt),
                "due": [str(row.get("trigger_id", "")) for _, row in due],
                "fired": len(results),
                "succeeded": sum(1 for result in results if result["status"] in _SUCCESS_STATUSES),
                "failed": sum(1 for result in results if result["status"] == "failed"),
                "results": results,
                "invalid_next_run": invalid,
            }
            self.last_tick = summary
            return summary

    def fire_trigger(self, trigger_id: str, payload: Any = None) -> dict[str, Any]:
        """Manually fire one trigger now (records a run and advances its schedule).

        This is the "run now" path for the operator console; unlike :meth:`tick` it
        accepts disabled triggers only after they are enabled and works for webhook and
        event triggers without needing their token/event type.
        """
        if self.fire is None:
            raise RuntimeError("TriggerService requires a fire callback to fire triggers")
        trigger = self.get_trigger(trigger_id)
        if trigger is None:
            raise ValueError(f"unknown trigger {trigger_id!r}")
        if not trigger["enabled"]:
            raise ValueError(
                f"trigger {trigger['name']!r} is disabled; enable it before firing"
            )
        row = self.store.fetchone(
            "SELECT * FROM triggers WHERE trigger_id = ?", (str(trigger["trigger_id"]),)
        )
        if row is None:  # pragma: no cover - defensive against concurrent deletion
            raise ValueError(f"trigger {trigger_id!r} disappeared during fire")
        return self._execute(row, self._now(), payload=payload if payload is not None else {})

    def fire_webhook(self, token: str, payload: Any = None) -> dict[str, Any]:
        """Fire the enabled ``webhook`` trigger matching *token* (``token:`` prefix ok)."""
        if self.fire is None:
            raise RuntimeError("TriggerService requires a fire callback to fire webhooks")
        token_text = str(token or "").strip()
        if not token_text:
            raise ValueError("webhook token is required and must not be blank")
        rows = self.store.fetchall(
            "SELECT * FROM triggers WHERE kind = 'webhook' AND enabled = 1 "
            "ORDER BY created_at ASC, trigger_id ASC"
        )
        matches = [row for row in rows if _webhook_token(row["expr"]) == token_text]
        if not matches:
            return {
                "found": False,
                "token": token_text,
                "matched": 0,
                "trigger_id": "",
                "run_id": "",
                "status": "ignored",
                "detail": f"no enabled webhook trigger matches token {token_text!r}",
                "next_run_at": "",
            }
        payload_data = payload if payload is not None else {}
        result = self._execute(matches[0], self._now(), payload=payload_data)
        result.update({"found": True, "token": token_text, "matched": len(matches)})
        return result

    def fire_event(self, event_type: str, payload: Any = None) -> dict[str, Any]:
        """Fire enabled ``event`` triggers matching *event_type*, deduped by watermark.

        The last event fingerprint is stored in ``watermark_json`` per trigger, so an
        identical ``(event_type, payload)`` delivery is skipped instead of re-fired.
        Returns a summary with ``matched``/``fired``/``skipped`` and per-trigger results.
        """
        if self.fire is None:
            raise RuntimeError("TriggerService requires a fire callback to fire events")
        event_text = str(event_type or "").strip()
        if not event_text:
            raise ValueError("event_type is required and must not be blank")
        payload_data = payload if payload is not None else {}
        fingerprint = _event_fingerprint(event_text, payload_data)
        rows = self.store.fetchall(
            "SELECT * FROM triggers WHERE kind = 'event' AND enabled = 1 "
            "ORDER BY created_at ASC, trigger_id ASC"
        )
        matched = [row for row in rows if _event_matches(row.get("expr"), event_text)]
        if not matched:
            return {
                "event_type": event_text,
                "payload": payload_data,
                "matched": 0,
                "fired": 0,
                "skipped": 0,
                "results": [],
                "detail": f"no enabled event trigger matches {event_text!r}",
            }
        now_dt = self._now()
        results: list[dict[str, Any]] = []
        skipped = 0
        for row in matched:
            watermark = _safe_dict(row.get("watermark_json"))
            if (
                watermark.get("fingerprint") == fingerprint
                and watermark.get("event_type") == event_text
            ):
                skipped += 1
                results.append(
                    {
                        "trigger_id": str(row.get("trigger_id", "")),
                        "trigger_name": str(row.get("name", "")),
                        "kind": "event",
                        "run_id": "",
                        "status": "skipped",
                        "detail": (
                            f"duplicate event fingerprint {fingerprint[:12]}…; watermark "
                            "unchanged"
                        ),
                        "next_run_at": "",
                    }
                )
                continue
            results.append(
                self._execute(
                    row,
                    now_dt,
                    payload=payload_data,
                    watermark={
                        "fingerprint": fingerprint,
                        "event_type": event_text,
                        "at": _utc_iso(now_dt),
                    },
                )
            )
        return {
            "event_type": event_text,
            "payload": payload_data,
            "matched": len(matched),
            "fired": len(results) - skipped,
            "skipped": skipped,
            "results": results,
        }

    # ------------------------------------------------------------ scheduler
    @property
    def scheduler_running(self) -> bool:
        """True while the background scheduler thread is alive."""
        thread = self._scheduler_thread
        return thread is not None and thread.is_alive()

    def start_scheduler(
        self, interval_sec: float = DEFAULT_SCHEDULER_INTERVAL_SEC
    ) -> dict[str, Any]:
        """Start the daemon tick loop (never started automatically)."""
        if self.fire is None:
            raise RuntimeError("TriggerService requires a fire callback to start the scheduler")
        try:
            interval = float(interval_sec)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"interval_sec must be a positive number, got {interval_sec!r}"
            ) from exc
        if interval <= 0:
            raise ValueError(f"interval_sec must be positive, got {interval_sec!r}")
        with self._scheduler_lock:
            if self._scheduler_thread is not None and self._scheduler_thread.is_alive():
                return {
                    "started": False,
                    "running": True,
                    "interval_sec": self._scheduler_interval,
                }
            self._stop_event.clear()
            self._scheduler_interval = interval

            def _loop() -> None:
                while not self._stop_event.wait(self._scheduler_interval):
                    try:
                        self.tick()
                        self.last_scheduler_error = ""
                    except Exception as exc:  # noqa: BLE001 - a failing tick must not kill the loop
                        self.last_scheduler_error = f"{type(exc).__name__}: {exc}"

            thread = threading.Thread(
                target=_loop, name="xf-workflow-scheduler", daemon=True
            )
            self._scheduler_thread = thread
            thread.start()
            return {"started": True, "running": True, "interval_sec": interval}

    def stop_scheduler(self) -> dict[str, Any]:
        """Stop the background tick loop (idempotent)."""
        with self._scheduler_lock:
            thread = self._scheduler_thread
            self._stop_event.set()
            self._scheduler_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        return {"stopped": thread is not None, "running": self.scheduler_running}


__all__ = [
    "CronError",
    "CronSchedule",
    "DEFAULT_SCHEDULER_INTERVAL_SEC",
    "TRIGGER_KINDS",
    "TriggerService",
    "compute_next_run",
    "next_run",
    "parse_cron",
    "parse_interval",
]
