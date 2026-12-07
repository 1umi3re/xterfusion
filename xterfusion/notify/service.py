"""Notification service: durable event store, channel fan-out and retrying dispatcher.

The service owns the three notification tables, validates channel configuration
through :mod:`xterfusion.notify.channels`, persists every event before fanning it
out to matching enabled channels, and delivers pending rows with bounded retries.

Concurrency: ``emit`` writes the event and its delivery rows in one transaction.
``dispatch_pending`` claims due rows inside a transaction (status ``sending`` plus a
short lease) and performs the network I/O outside of it, so two dispatchers cannot
deliver the same row while a crashed dispatcher's rows are recovered after the
lease expires.

Testability: the clock is injectable.  Pass ``now_fn`` to the constructor (a
zero-arg callable returning an ISO-8601 string) and/or call
``dispatch_pending(now=...)`` with an explicit timestamp.  The default is
``xterfusion.models.utc_now_iso``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import sqlite3
import threading
from typing import Any, Callable

from xterfusion.models import ValidationError, new_id, utc_now_iso
from xterfusion.storage.db import StateStore

from . import render
from .channels import (
    CHANNEL_KINDS,
    ChannelConfigError,
    ChannelError,
    PermanentError,
    get_channel_spec,
    is_channel_kind,
    mask_config_for_kind,
    prepare_config_update,
    validate_config,
)


SEVERITY_ORDER: tuple[str, ...] = render.SEVERITY_ORDER
SEVERITY_RANK: dict[str, int] = render.SEVERITY_RANK

MAX_DELIVERY_ATTEMPTS = 3
# Backoff for each failed attempt; the third failure is terminal (attempts >= 3).
RETRY_BACKOFF_SECONDS: tuple[int, ...] = (1, 5, 30)
DELIVERY_LEASE_SECONDS = 90
DISABLED_CHANNEL_DEFER_SECONDS = 60
DEFAULT_DISPATCH_INTERVAL_SEC = 3.0

NOTIFICATION_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS notification_channels (
    channel_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    min_severity TEXT NOT NULL DEFAULT 'info',
    event_filter_json TEXT NOT NULL DEFAULT '[]',
    rate_per_min INTEGER NOT NULL DEFAULT 0,
    digest INTEGER NOT NULL DEFAULT 0,
    last_sent_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notification_channels_enabled
ON notification_channels(enabled);

CREATE TABLE IF NOT EXISTS notification_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    task_id TEXT NOT NULL DEFAULT '',
    asset_ids_json TEXT NOT NULL DEFAULT '[]',
    dedupe_key TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_notification_events_dedupe
ON notification_events(dedupe_key) WHERE dedupe_key <> '';

CREATE INDEX IF NOT EXISTS idx_notification_events_created
ON notification_events(created_at);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    sent_at TEXT NOT NULL DEFAULT '',
    kept_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due
ON notification_deliveries(status, next_attempt_at);

CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel
ON notification_deliveries(channel_id, created_at);

CREATE INDEX IF NOT EXISTS idx_notification_deliveries_event
ON notification_deliveries(event_id);
"""


def _parse_iso(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime (``None`` on failure)."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso_add_seconds(base_iso: Any, seconds: float) -> str:
    """Return *base_iso* advanced by *seconds* (empty string when unparseable)."""
    base = _parse_iso(base_iso)
    if base is None:
        return ""
    return (base + timedelta(seconds=float(seconds))).isoformat()


def _loads_dict(raw: Any) -> dict[str, Any]:
    try:
        decoded = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


def _loads_list(raw: Any) -> list[str]:
    try:
        decoded = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(decoded, list):
        return []
    return [str(item) for item in decoded]


def _json_dumps(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )


def _dump_json(value: Any) -> str:
    """Serialize a payload defensively: a malformed payload must never block emit."""
    try:
        return _json_dumps(value)
    except (TypeError, ValueError):
        return json.dumps(
            {"_unserializable_payload": True},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )


def _dump_config(config: Any) -> str:
    """Serialize a channel config strictly; reject values that would not round-trip."""
    try:
        return json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValidationError("渠道配置必须是 JSON 可序列化对象") from exc


@dataclass
class NotificationEvent:
    """A notification-worthy domain event (approval, stage gate, task, finding, ...)."""

    event_type: str
    severity: str = "info"
    title: str = ""
    summary: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    task_id: str = ""
    asset_ids: list[str] = field(default_factory=list)
    dedupe_key: str = ""

    def __post_init__(self) -> None:
        self.event_type = str(self.event_type or "").strip()
        self.severity = str(self.severity or "info").strip().lower() or "info"
        self.title = str(self.title or "")
        self.summary = str(self.summary or "")
        if not isinstance(self.payload, dict):
            self.payload = {}
        if isinstance(self.asset_ids, tuple):
            self.asset_ids = list(self.asset_ids)
        elif not isinstance(self.asset_ids, list):
            self.asset_ids = []
        self.dedupe_key = str(self.dedupe_key or "").strip()


class NotificationService:
    """Durable notification channel configuration, event fan-out and delivery."""

    def __init__(
        self,
        store: StateStore,
        *,
        now_fn: Callable[[], str] | None = None,
    ) -> None:
        self.store = store
        self._now_fn = now_fn
        self._dispatch_lock = threading.Lock()
        self._dispatcher_lock = threading.Lock()
        self._dispatcher_thread: threading.Thread | None = None
        self._dispatcher_interval = DEFAULT_DISPATCH_INTERVAL_SEC
        self._stop_event = threading.Event()
        self._last_dispatch_at = ""
        self.ensure_schema()

    # ------------------------------------------------------------------
    # clock
    # ------------------------------------------------------------------

    def _now(self) -> str:
        """Return the current ISO-8601 timestamp (injectable clock)."""
        if self._now_fn is not None:
            return self._now_fn()
        return utc_now_iso()

    # ------------------------------------------------------------------
    # schema
    # ------------------------------------------------------------------

    def ensure_schema(self) -> None:
        """Create the notification tables/indexes if they do not exist (idempotent)."""
        statements = [statement.strip() for statement in NOTIFICATION_SCHEMA_SQL.split(";")]
        with self.store.transaction() as conn:
            for statement in statements:
                if statement:
                    conn.execute(statement)

    # ------------------------------------------------------------------
    # channel CRUD
    # ------------------------------------------------------------------

    def _channel_to_public(self, row: dict[str, Any], public: bool) -> dict[str, Any]:
        config = _loads_dict(row.get("config_json"))
        if public:
            config = mask_config_for_kind(str(row.get("kind", "")), config)
        return {
            "channel_id": str(row["channel_id"]),
            "kind": str(row["kind"]),
            "name": str(row["name"]),
            "config": config,
            "enabled": bool(row["enabled"]),
            "min_severity": str(row["min_severity"]),
            "event_filter": _loads_list(row.get("event_filter_json")),
            "rate_per_min": int(row.get("rate_per_min") or 0),
            "digest": bool(row.get("digest")),
            "last_sent_at": str(row.get("last_sent_at") or ""),
            "created_at": str(row.get("created_at") or ""),
            "updated_at": str(row.get("updated_at") or ""),
        }

    @staticmethod
    def _normalize_name(name: Any) -> str:
        text = str(name or "").strip()
        if not text:
            raise ValidationError("通知渠道名称不能为空")
        if len(text) > 120:
            raise ValidationError("通知渠道名称不能超过 120 个字符")
        return text

    @staticmethod
    def _normalize_min_severity(value: Any) -> str:
        text = str(value or "info").strip().lower()
        if text not in render.SEVERITY_RANK:
            valid = ", ".join(render.SEVERITY_ORDER)
            raise ValidationError(f"min_severity 无效: {value!r}（可选: {valid}）")
        return text

    @staticmethod
    def _normalize_event_filter(value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, (list, tuple)):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValidationError("event_filter 必须是事件类型字符串列表")

    @staticmethod
    def _coerce_rate(value: Any) -> int:
        if isinstance(value, bool) or value is None:
            raise ValidationError("rate_per_min 必须是非负整数")
        try:
            rate = int(value)
        except (TypeError, ValueError) as exc:
            raise ValidationError("rate_per_min 必须是非负整数") from exc
        if rate < 0 or rate > 100_000:
            raise ValidationError("rate_per_min 必须在 0 到 100000 之间（0 表示不限流）")
        return rate

    def add_channel(
        self,
        kind: str,
        name: str,
        config: dict[str, Any],
        enabled: bool = True,
        min_severity: str = "info",
        event_filter: Any = None,
        rate_per_min: int | None = 0,
        digest: bool = False,
    ) -> dict[str, Any]:
        """Validate and persist a notification channel; returns its public (masked) form."""
        kind_key = str(kind or "").strip().lower()
        if not is_channel_kind(kind_key):
            raise ValidationError(
                f"不支持的通知渠道类型: {kind!r}（可选: {', '.join(CHANNEL_KINDS)}）"
            )
        normalized_name = self._normalize_name(name)
        if not isinstance(config, dict):
            raise ValidationError("config 必须是 JSON 对象")
        try:
            validate_config(kind_key, config)
        except ChannelConfigError as exc:
            raise ValidationError(str(exc)) from exc
        severity = self._normalize_min_severity(min_severity)
        event_types = self._normalize_event_filter(event_filter)
        if rate_per_min is None:
            rate = get_channel_spec(kind_key).default_rate_per_min()
        else:
            rate = self._coerce_rate(rate_per_min)

        channel_id = new_id("nch")
        now = self._now()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO notification_channels
                (channel_id, kind, name, config_json, enabled, min_severity,
                 event_filter_json, rate_per_min, digest, last_sent_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                """,
                (
                    channel_id,
                    kind_key,
                    normalized_name,
                    _dump_config(config),
                    1 if enabled else 0,
                    severity,
                    _dump_json(event_types),
                    rate,
                    1 if digest else 0,
                    now,
                    now,
                ),
            )
        row = self.store.fetchone(
            "SELECT * FROM notification_channels WHERE channel_id = ?", (channel_id,)
        )
        assert row is not None  # just inserted inside our own transaction
        return self._channel_to_public(row, public=True)

    def get_channel(self, channel_id: str, public: bool = True) -> dict[str, Any] | None:
        """Return one channel (public = credentials masked) or ``None``."""
        row = self.store.fetchone(
            "SELECT * FROM notification_channels WHERE channel_id = ?", (str(channel_id),)
        )
        return self._channel_to_public(row, public=public) if row is not None else None

    def list_channels(self, public: bool = True) -> list[dict[str, Any]]:
        """List channels in creation order."""
        rows = self.store.fetchall(
            "SELECT * FROM notification_channels ORDER BY created_at ASC, rowid ASC"
        )
        return [self._channel_to_public(row, public=public) for row in rows]

    def update_channel(self, channel_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        """Apply a partial update; config patches go through the destination-change rule."""
        if not isinstance(patch, dict):
            raise ValidationError("patch 必须是 JSON 对象")
        row = self.store.fetchone(
            "SELECT * FROM notification_channels WHERE channel_id = ?", (str(channel_id),)
        )
        if row is None:
            raise ValidationError(f"通知渠道不存在: {channel_id}")
        kind = str(row["kind"])
        allowed_fields = {
            "kind",
            "name",
            "config",
            "enabled",
            "min_severity",
            "event_filter",
            "rate_per_min",
            "digest",
        }
        unknown = sorted(set(patch) - allowed_fields)
        if unknown:
            raise ValidationError(f"不支持更新的字段: {', '.join(unknown)}")
        if "kind" in patch and str(patch["kind"] or "").strip().lower() != kind:
            raise ValidationError("不允许修改通知渠道类型 kind")

        updates: dict[str, Any] = {}
        if "name" in patch:
            updates["name"] = self._normalize_name(patch["name"])
        if "min_severity" in patch:
            updates["min_severity"] = self._normalize_min_severity(patch["min_severity"])
        if "event_filter" in patch:
            updates["event_filter_json"] = _dump_json(
                self._normalize_event_filter(patch["event_filter"])
            )
        if "enabled" in patch:
            updates["enabled"] = 1 if patch["enabled"] else 0
        if "digest" in patch:
            updates["digest"] = 1 if patch["digest"] else 0
        if "rate_per_min" in patch:
            if patch["rate_per_min"] is None:
                updates["rate_per_min"] = get_channel_spec(kind).default_rate_per_min()
            else:
                updates["rate_per_min"] = self._coerce_rate(patch["rate_per_min"])
        if "config" in patch:
            config_patch = patch["config"]
            if not isinstance(config_patch, dict):
                raise ValidationError("config 必须是 JSON 对象")
            try:
                merged = prepare_config_update(
                    kind, _loads_dict(row["config_json"]), config_patch
                )
            except ChannelConfigError as exc:
                raise ValidationError(str(exc)) from exc
            updates["config_json"] = _dump_config(merged)

        if updates:
            updates["updated_at"] = self._now()
            assignments = ", ".join(f"{column} = ?" for column in updates)
            with self.store.transaction() as conn:
                conn.execute(
                    f"UPDATE notification_channels SET {assignments} WHERE channel_id = ?",
                    (*updates.values(), str(channel_id)),
                )
        updated = self.store.fetchone(
            "SELECT * FROM notification_channels WHERE channel_id = ?", (str(channel_id),)
        )
        assert updated is not None
        return self._channel_to_public(updated, public=True)

    def delete_channel(self, channel_id: str) -> bool:
        """Delete a channel definition; historical events/deliveries are retained."""
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM notification_channels WHERE channel_id = ?", (str(channel_id),)
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # events and fan-out
    # ------------------------------------------------------------------

    def emit(self, event: NotificationEvent) -> dict[str, Any]:
        """Persist an event and fan out one pending delivery per matching channel.

        Deduplication: when ``dedupe_key`` is non-empty and an event with that key
        already exists, the existing event is returned and no new deliveries are
        created (the caller may safely retry an idempotent emit).
        """
        if not isinstance(event, NotificationEvent):
            raise ValidationError("emit 需要 NotificationEvent 实例")
        event_type = str(event.event_type or "").strip()
        if not event_type:
            raise ValidationError("notification event_type 不能为空")
        severity = str(event.severity or "info").strip().lower() or "info"
        title = str(event.title or "").strip() or event_type
        summary = str(event.summary or "")
        payload = event.payload if isinstance(event.payload, dict) else {}
        task_id = str(event.task_id or "")
        asset_ids = (
            [str(asset) for asset in event.asset_ids]
            if isinstance(event.asset_ids, (list, tuple))
            else []
        )
        dedupe_key = str(event.dedupe_key or "").strip()
        now = self._now()
        event_id = ""

        with self.store.transaction() as conn:
            if dedupe_key:
                existing = conn.execute(
                    "SELECT event_id, event_type, severity FROM notification_events WHERE dedupe_key = ?",
                    (dedupe_key,),
                ).fetchone()
                if existing is not None:
                    return {
                        "event_id": str(existing["event_id"]),
                        "event_type": str(existing["event_type"]),
                        "severity": str(existing["severity"]),
                        "duplicated": True,
                        "deliveries_created": 0,
                        "channels_matched": 0,
                    }
            event_id = new_id("nevt")
            try:
                conn.execute(
                    """
                    INSERT INTO notification_events
                    (event_id, event_type, severity, title, summary, payload_json,
                     task_id, asset_ids_json, dedupe_key, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        event_type,
                        severity,
                        title,
                        summary,
                        _dump_json(payload),
                        task_id,
                        _dump_json(asset_ids),
                        dedupe_key,
                        now,
                    ),
                )
            except sqlite3.IntegrityError:
                # Concurrent emitter won the unique dedupe index race.
                existing = conn.execute(
                    "SELECT event_id, event_type, severity FROM notification_events WHERE dedupe_key = ?",
                    (dedupe_key,),
                ).fetchone()
                if existing is None:  # pragma: no cover - unique index violated otherwise
                    raise
                return {
                    "event_id": str(existing["event_id"]),
                    "event_type": str(existing["event_type"]),
                    "severity": str(existing["severity"]),
                    "duplicated": True,
                    "deliveries_created": 0,
                    "channels_matched": 0,
                }
            matched = self._fan_out(conn, event_id, event_type, severity, now)

        return {
            "event_id": event_id,
            "event_type": event_type,
            "severity": severity,
            "duplicated": False,
            "deliveries_created": matched,
            "channels_matched": matched,
        }

    def _fan_out(
        self,
        conn: sqlite3.Connection,
        event_id: str,
        event_type: str,
        severity: str,
        now: str,
    ) -> int:
        """Insert one pending delivery for each enabled channel matching the event."""
        rows = conn.execute(
            "SELECT channel_id, min_severity, event_filter_json "
            "FROM notification_channels WHERE enabled = 1"
        ).fetchall()
        event_rank = render.severity_rank(severity)
        created = 0
        for row in rows:
            min_severity = str(row["min_severity"] or "info")
            if event_rank < render.severity_rank(min_severity):
                continue
            event_types = _loads_list(row["event_filter_json"])
            if event_types and "*" not in event_types and event_type not in event_types:
                continue
            conn.execute(
                """
                INSERT INTO notification_deliveries
                (delivery_id, event_id, channel_id, status, attempts, next_attempt_at,
                 last_error, sent_at, kept_count, created_at, updated_at)
                VALUES (?, ?, ?, 'pending', 0, ?, '', '', 0, ?, ?)
                """,
                (new_id("ndel"), event_id, str(row["channel_id"]), now, now, now),
            )
            created += 1
        return created

    @staticmethod
    def _event_from_row(row: dict[str, Any]) -> NotificationEvent:
        return NotificationEvent(
            event_type=str(row["event_type"]),
            severity=str(row["severity"]),
            title=str(row["title"]),
            summary=str(row["summary"] or ""),
            payload=_loads_dict(row["payload_json"]),
            task_id=str(row["task_id"] or ""),
            asset_ids=_loads_list(row["asset_ids_json"]),
            dedupe_key=str(row["dedupe_key"] or ""),
        )

    # ------------------------------------------------------------------
    # delivery
    # ------------------------------------------------------------------

    def dispatch_pending(self, limit: int = 20, now: str | None = None) -> dict[str, Any]:
        """Claim and deliver due notification deliveries.

        Returns counts plus a bounded ``errors`` list.  Safe to call concurrently:
        rows are claimed inside a transaction, so each delivery is attempted by at
        most one dispatcher.
        """
        try:
            limit_int = int(limit)
        except (TypeError, ValueError):
            limit_int = 20
        limit_int = max(1, min(limit_int, 200))
        now_iso = str(now) if now else self._now()
        now_dt = _parse_iso(now_iso) or datetime.now(timezone.utc)

        counts: dict[str, Any] = {
            "claimed": 0,
            "sent": 0,
            "failed": 0,
            "retried": 0,
            "rate_limited": 0,
            "deferred": 0,
            "errors": [],
        }
        with self._dispatch_lock:
            claimed = self._claim_due(limit_int, now_iso, now_dt)
            counts["claimed"] = len(claimed)
            for row in claimed:
                outcome, error = self._deliver_claimed(row, now_iso, now_dt)
                if outcome in counts:
                    counts[outcome] += 1
                if error:
                    counts["errors"].append(
                        {
                            "delivery_id": str(row["delivery_id"]),
                            "channel_id": str(row["channel_id"]),
                            "error": error,
                        }
                    )
            self._last_dispatch_at = now_iso
        return counts

    def _claim_due(
        self, limit: int, now_iso: str, now_dt: datetime
    ) -> list[dict[str, Any]]:
        """Claim up to *limit* due deliveries, recovering expired ``sending`` leases."""
        claimed: list[dict[str, Any]] = []
        lease_until = _iso_add_seconds(now_iso, DELIVERY_LEASE_SECONDS) or now_iso
        with self.store.transaction() as conn:
            stale = conn.execute(
                "SELECT delivery_id, next_attempt_at FROM notification_deliveries "
                "WHERE status = 'sending'"
            ).fetchall()
            for row in stale:
                next_dt = _parse_iso(row["next_attempt_at"])
                if next_dt is not None and next_dt <= now_dt:
                    conn.execute(
                        "UPDATE notification_deliveries SET status = 'pending', "
                        "next_attempt_at = ?, updated_at = ? "
                        "WHERE delivery_id = ? AND status = 'sending'",
                        (now_iso, now_iso, row["delivery_id"]),
                    )
            candidates = conn.execute(
                "SELECT * FROM notification_deliveries "
                "WHERE status = 'pending' AND attempts < ? "
                "ORDER BY next_attempt_at ASC, created_at ASC, rowid ASC LIMIT ?",
                (MAX_DELIVERY_ATTEMPTS, max(limit * 8, limit)),
            ).fetchall()
            for row in candidates:
                if len(claimed) >= limit:
                    break
                next_dt = _parse_iso(row["next_attempt_at"])
                if next_dt is None or next_dt > now_dt:
                    continue
                cursor = conn.execute(
                    "UPDATE notification_deliveries SET status = 'sending', "
                    "next_attempt_at = ?, updated_at = ? "
                    "WHERE delivery_id = ? AND status = 'pending' "
                    "AND attempts = ?",
                    (lease_until, now_iso, row["delivery_id"], row["attempts"]),
                )
                if cursor.rowcount == 1:
                    claimed.append(dict(row))
        return claimed

    def _deliver_claimed(
        self, row: dict[str, Any], now_iso: str, now_dt: datetime
    ) -> tuple[str, str]:
        """Deliver one claimed row; returns ``(outcome, error_message)``."""
        delivery_id = str(row["delivery_id"])
        channel_id = str(row["channel_id"])
        channel = self.store.fetchone(
            "SELECT * FROM notification_channels WHERE channel_id = ?", (channel_id,)
        )
        if channel is None:
            error = "通知渠道已不存在"
            self._finish_failure(row, error, permanent=True, now_iso=now_iso)
            return "failed", error
        if not bool(channel["enabled"]):
            next_attempt = _iso_add_seconds(now_iso, DISABLED_CHANNEL_DEFER_SECONDS) or now_iso
            self._defer(row, next_attempt, now_iso)
            return "deferred", ""

        rate = int(channel["rate_per_min"] or 0)
        last_sent_at = str(channel["last_sent_at"] or "")
        if rate > 0 and last_sent_at:
            last_dt = _parse_iso(last_sent_at)
            if last_dt is not None:
                interval = 60.0 / float(rate)
                if (now_dt - last_dt).total_seconds() < interval:
                    due = _iso_add_seconds(last_sent_at, interval) or now_iso
                    self._defer(row, due, now_iso)
                    return "rate_limited", ""

        event_row = self.store.fetchone(
            "SELECT * FROM notification_events WHERE event_id = ?", (str(row["event_id"]),)
        )
        if event_row is None:
            error = "通知事件已不存在"
            self._finish_failure(row, error, permanent=True, now_iso=now_iso)
            return "failed", error

        kind = str(channel["kind"] or "").strip().lower()
        config = _loads_dict(channel["config_json"])
        event = self._event_from_row(event_row)
        try:
            spec = get_channel_spec(kind)
            rendered = render.render_event(event, spec.kind)
            kept, error = spec.send(config, rendered)
        except PermanentError as exc:
            message = render.redact_secrets(str(exc)) or "永久失败"
            self._finish_failure(row, message, permanent=True, now_iso=now_iso)
            return "failed", message
        except ChannelConfigError as exc:
            message = render.redact_secrets(str(exc)) or "渠道配置无效"
            self._finish_failure(row, message, permanent=True, now_iso=now_iso)
            return "failed", message
        except ChannelError as exc:
            message = render.redact_secrets(str(exc)) or "投递失败"
            outcome = self._finish_failure(row, message, permanent=False, now_iso=now_iso)
            return outcome, message
        except Exception as exc:  # noqa: BLE001 - bounded retries, then terminal failure
            message = f"内部错误: {render.redact_secrets(str(exc))}"[:500]
            outcome = self._finish_failure(row, message, permanent=False, now_iso=now_iso)
            return outcome, message

        if error:
            message = render.redact_secrets(str(error))[:500] or "投递失败"
            outcome = self._finish_failure(row, message, permanent=False, now_iso=now_iso)
            return outcome, message

        self._finish_success(row, int(kept or 1), now_iso)
        return "sent", ""

    def _finish_success(self, row: dict[str, Any], kept: int, now_iso: str) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE notification_deliveries SET status = 'sent', "
                "attempts = attempts + 1, sent_at = ?, kept_count = ?, last_error = '', "
                "next_attempt_at = ?, updated_at = ? WHERE delivery_id = ?",
                (now_iso, max(0, kept), now_iso, now_iso, str(row["delivery_id"])),
            )
            conn.execute(
                "UPDATE notification_channels SET last_sent_at = ?, updated_at = ? "
                "WHERE channel_id = ?",
                (now_iso, now_iso, str(row["channel_id"])),
            )

    def _finish_failure(
        self, row: dict[str, Any], error: str, *, permanent: bool, now_iso: str
    ) -> str:
        """Record a failed attempt; returns ``"failed"`` (terminal) or ``"retried"``."""
        attempts = int(row["attempts"] or 0) + 1
        error_text = (render.redact_secrets(str(error or "投递失败")) or "投递失败")[:1000]
        if permanent or attempts >= MAX_DELIVERY_ATTEMPTS:
            status = "failed"
            next_attempt = now_iso
        else:
            backoff = RETRY_BACKOFF_SECONDS[min(attempts - 1, len(RETRY_BACKOFF_SECONDS) - 1)]
            status = "pending"
            next_attempt = _iso_add_seconds(now_iso, backoff) or now_iso
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE notification_deliveries SET status = ?, attempts = ?, "
                "next_attempt_at = ?, last_error = ?, updated_at = ? WHERE delivery_id = ?",
                (
                    status,
                    attempts,
                    next_attempt,
                    error_text,
                    now_iso,
                    str(row["delivery_id"]),
                ),
            )
        return "failed" if status == "failed" else "retried"

    def _defer(self, row: dict[str, Any], next_attempt_at: str, now_iso: str) -> None:
        """Return a claimed row to pending without consuming a retry attempt."""
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE notification_deliveries SET status = 'pending', "
                "next_attempt_at = ?, updated_at = ? WHERE delivery_id = ?",
                (next_attempt_at, now_iso, str(row["delivery_id"])),
            )

    # ------------------------------------------------------------------
    # test / inspection
    # ------------------------------------------------------------------

    def test_channel(self, channel_id: str) -> dict[str, Any]:
        """Send a sample message through one configured channel (bypasses filters)."""
        row = self.store.fetchone(
            "SELECT * FROM notification_channels WHERE channel_id = ?", (str(channel_id),)
        )
        if row is None:
            return {
                "ok": False,
                "error": f"通知渠道不存在: {channel_id}",
                "kept": 0,
                "channel_id": str(channel_id),
            }
        kind = str(row["kind"])
        config = _loads_dict(row["config_json"])
        event = NotificationEvent(
            event_type="channel_test",
            severity="info",
            title="XterFusion 通知渠道测试",
            summary="这是一条测试消息，用于验证渠道配置与网络连通性。",
            payload={"channel_id": str(channel_id), "kind": kind, "test": True},
        )
        try:
            spec = get_channel_spec(kind)
            rendered = render.render_event(event, spec.kind)
            kept, error = spec.send(config, rendered)
        except (PermanentError, ChannelError, ChannelConfigError) as exc:
            return {
                "ok": False,
                "error": render.redact_secrets(str(exc))[:500],
                "kept": 0,
                "channel_id": str(channel_id),
            }
        except Exception as exc:  # noqa: BLE001 - report, never raise on test send
            return {
                "ok": False,
                "error": f"内部错误: {render.redact_secrets(str(exc))}"[:500],
                "kept": 0,
                "channel_id": str(channel_id),
            }
        if error:
            return {
                "ok": False,
                "error": render.redact_secrets(str(error))[:500],
                "kept": 0,
                "channel_id": str(channel_id),
            }
        return {"ok": True, "error": "", "kept": int(kept or 1), "channel_id": str(channel_id)}

    def list_deliveries(
        self, channel_id: str = "", status: str = "", limit: int = 50
    ) -> list[dict[str, Any]]:
        """List deliveries (newest first) with channel/event context for the UI."""
        try:
            limit_int = int(limit)
        except (TypeError, ValueError):
            limit_int = 50
        limit_int = max(1, min(limit_int, 500))
        clauses = ["1 = 1"]
        params: list[Any] = []
        if channel_id:
            clauses.append("d.channel_id = ?")
            params.append(str(channel_id))
        if status:
            clauses.append("d.status = ?")
            params.append(str(status))
        sql = (
            "SELECT d.*, c.kind AS channel_kind, c.name AS channel_name, "
            "e.event_type AS event_type, e.severity AS severity, e.title AS event_title "
            "FROM notification_deliveries d "
            "LEFT JOIN notification_channels c ON c.channel_id = d.channel_id "
            "LEFT JOIN notification_events e ON e.event_id = d.event_id "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY d.created_at DESC, d.rowid DESC LIMIT ?"
        )
        rows = self.store.fetchall(sql, (*params, limit_int))
        return [
            {
                "delivery_id": str(row["delivery_id"]),
                "event_id": str(row["event_id"]),
                "channel_id": str(row["channel_id"]),
                "channel_kind": str(row.get("channel_kind") or ""),
                "channel_name": str(row.get("channel_name") or ""),
                "event_type": str(row.get("event_type") or ""),
                "severity": str(row.get("severity") or ""),
                "event_title": str(row.get("event_title") or ""),
                "status": str(row["status"]),
                "attempts": int(row["attempts"] or 0),
                "next_attempt_at": str(row["next_attempt_at"] or ""),
                "last_error": str(row["last_error"] or ""),
                "sent_at": str(row["sent_at"] or ""),
                "kept_count": int(row["kept_count"] or 0),
                "created_at": str(row["created_at"] or ""),
                "updated_at": str(row["updated_at"] or ""),
            }
            for row in rows
        ]

    def list_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """List persisted notification events (newest first)."""
        try:
            limit_int = int(limit)
        except (TypeError, ValueError):
            limit_int = 50
        limit_int = max(1, min(limit_int, 500))
        rows = self.store.fetchall(
            "SELECT * FROM notification_events ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (limit_int,),
        )
        return [
            {
                "event_id": str(row["event_id"]),
                "event_type": str(row["event_type"]),
                "severity": str(row["severity"]),
                "title": str(row["title"]),
                "summary": str(row["summary"] or ""),
                "payload": _loads_dict(row["payload_json"]),
                "task_id": str(row["task_id"] or ""),
                "asset_ids": _loads_list(row["asset_ids_json"]),
                "dedupe_key": str(row["dedupe_key"] or ""),
                "created_at": str(row["created_at"] or ""),
            }
            for row in rows
        ]

    def stats(self) -> dict[str, Any]:
        """Return aggregate counters for the notification subsystem."""
        channel_rows = self.store.fetchall(
            "SELECT enabled, digest, COUNT(*) AS count FROM notification_channels "
            "GROUP BY enabled, digest"
        )
        channels_total = sum(int(row["count"]) for row in channel_rows)
        channels_enabled = sum(int(row["count"]) for row in channel_rows if row["enabled"])
        channels_digest = sum(int(row["count"]) for row in channel_rows if row["digest"])
        events_total = int(
            (self.store.fetchone("SELECT COUNT(*) AS count FROM notification_events") or {}).get(
                "count", 0
            )
        )
        delivery_rows = self.store.fetchall(
            "SELECT status, COUNT(*) AS count FROM notification_deliveries GROUP BY status"
        )
        status_counts = {str(row["status"]): int(row["count"]) for row in delivery_rows}
        deliveries_total = sum(status_counts.values())
        now_dt = _parse_iso(self._now()) or datetime.now(timezone.utc)
        pending_rows = self.store.fetchall(
            "SELECT next_attempt_at FROM notification_deliveries "
            "WHERE status = 'pending' AND attempts < ?",
            (MAX_DELIVERY_ATTEMPTS,),
        )
        pending_due = 0
        for row in pending_rows:
            next_dt = _parse_iso(row["next_attempt_at"])
            if next_dt is not None and next_dt <= now_dt:
                pending_due += 1
        return {
            "channels_total": channels_total,
            "channels_enabled": channels_enabled,
            "channels_digest": channels_digest,
            "events_total": events_total,
            "deliveries_total": deliveries_total,
            "delivery_status_counts": status_counts,
            "pending_due": pending_due,
            "dispatcher_running": self.dispatcher_running,
            "last_dispatch_at": self._last_dispatch_at,
        }

    def flush_digest(self) -> dict[str, Any]:
        """Digest aggregation is intentionally not implemented in this MVP.

        Digest channels still receive one delivery row per event (see ``emit``);
        this method only reports the current digest-channel count so callers can
        surface the limitation instead of silently dropping notifications.
        """
        rows = self.store.fetchall(
            "SELECT channel_id FROM notification_channels WHERE digest = 1 AND enabled = 1"
        )
        return {
            "implemented": False,
            "flushed": 0,
            "digest_channels": len(rows),
            "note": "digest aggregation not implemented; each event is delivered per-event",
        }

    # ------------------------------------------------------------------
    # background dispatcher
    # ------------------------------------------------------------------

    @property
    def dispatcher_running(self) -> bool:
        """True when the background dispatcher thread is alive."""
        thread = self._dispatcher_thread
        return thread is not None and thread.is_alive()

    def start_dispatcher(self, interval_sec: float = DEFAULT_DISPATCH_INTERVAL_SEC) -> dict[str, Any]:
        """Start the daemon dispatcher loop (never started automatically)."""
        try:
            interval = float(interval_sec)
        except (TypeError, ValueError):
            interval = DEFAULT_DISPATCH_INTERVAL_SEC
        if interval <= 0:
            interval = 0.1
        with self._dispatcher_lock:
            if self._dispatcher_thread is not None and self._dispatcher_thread.is_alive():
                return {
                    "started": False,
                    "running": True,
                    "interval_sec": self._dispatcher_interval,
                }
            self._stop_event.clear()
            self._dispatcher_interval = interval

            def _loop() -> None:
                while not self._stop_event.wait(self._dispatcher_interval):
                    try:
                        self.dispatch_pending()
                    except Exception:  # noqa: BLE001 - a failing tick must not kill the loop
                        continue

            thread = threading.Thread(
                target=_loop, name="xf-notify-dispatcher", daemon=True
            )
            self._dispatcher_thread = thread
            thread.start()
            return {"started": True, "running": True, "interval_sec": interval}

    def stop_dispatcher(self) -> dict[str, Any]:
        """Stop the background dispatcher thread (idempotent)."""
        with self._dispatcher_lock:
            thread = self._dispatcher_thread
            self._stop_event.set()
            self._dispatcher_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        return {"stopped": thread is not None, "running": self.dispatcher_running}
