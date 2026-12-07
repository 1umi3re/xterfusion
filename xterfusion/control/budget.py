"""Budget ledger, resource tiering, and timebox escalation discipline (§2.1, §2.3).

The ledger is the single, DB-backed source of truth for per-task consumption:
actions, wall time, tokens, cost and LLM calls.  Pi/DSH/Claude, the native
harness, native fallback, verifier probes, continuation rounds and every intent
share one ``task_budgets`` row per ``task_id``; ``ToolBroker.submit`` reserves
actions atomically against it, so no harness-local counter can bypass it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import json
import os
import time
from typing import Any

from xterfusion.models import ModelTier, new_id, utc_now_iso
from xterfusion.storage.db import StateStore


#: Priority order used when multiple dimensions are exhausted at the same time.
EXHAUSTION_DIMENSIONS = ("wall_time", "actions", "llm_calls", "tokens", "cost")

#: ``actions`` statuses that consumed (or at least admitted) budget.  ``denied``
#: proposals never reserve fuel, so they must not be counted by legacy backfill.
_ADMITTED_ACTION_STATUSES = ("approved", "executing", "succeeded", "failed", "unknown")

_ENFORCE_ENV = "XF_TASK_BUDGET_ENFORCE"


def budget_enforcement_enabled() -> bool:
    """False only for the explicit operator kill-switch (rollback path)."""
    raw = os.environ.get(_ENFORCE_ENV, "1").strip().lower()
    return raw not in ("0", "false", "no", "off", "disabled")


def _now_epoch() -> float:
    return time.time()


def _parse_epoch(value: str | None) -> float:
    if not value:
        return 0.0
    text = str(value).strip()
    if not text:
        return 0.0
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except (ValueError, OSError):
        return 0.0


@dataclass(frozen=True)
class BudgetLimits:
    """Immutable snapshot of a task's hard caps."""

    max_actions: int = 100
    max_wall_time_sec: float = 600.0
    max_tokens_total: int = 2_000_000
    max_cost_usd: float = 5.0
    max_llm_calls: int = 80
    max_transient_retries: int = 20

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_actions": int(self.max_actions),
            "max_wall_time_sec": float(self.max_wall_time_sec),
            "max_tokens_total": int(self.max_tokens_total),
            "max_cost_usd": float(self.max_cost_usd),
            "max_llm_calls": int(self.max_llm_calls),
            "max_transient_retries": int(self.max_transient_retries),
        }


@dataclass
class BudgetConfig:
    """Explicit budget and timebox discipline (defaults follow §2.1 sapper-v2 timing)."""

    max_cost_usd: float = 5.0
    max_actions: int = 100
    max_llm_calls: int = 80
    angle_switch_sec: float = 600.0      # 10 min -> switch angle
    upgrade_model_sec: float = 1200.0    # 20 min -> upgrade model tier
    abort_sec: float = 1800.0            # 30 min -> abort & settle
    early_fact_window_sec: float = 180.0 # warn if no new fact written in window
    handoff_context_ratio: float = 0.85  # 85% context -> write <=150-line handoff
    # ---------------------------------------------------------------- task caps
    max_tokens_total: int = 2_000_000        # tokens_in + tokens_out; 0 = unlimited
    max_wall_time_sec: float = 600.0         # task-scope wall clock; replaces per-harness deadline
    max_transient_retries_per_task: int = 20 # task-scope retry fuel
    max_extension_actions: int = 200         # hard ceiling for grant_extension
    max_extension_wall_sec: float = 1800.0

    def limits(self) -> BudgetLimits:
        return BudgetLimits(
            max_actions=max(0, int(self.max_actions)),
            max_wall_time_sec=float(self.max_wall_time_sec),
            max_tokens_total=max(0, int(self.max_tokens_total)),
            max_cost_usd=float(self.max_cost_usd),
            max_llm_calls=max(0, int(self.max_llm_calls)),
            max_transient_retries=max(0, int(self.max_transient_retries_per_task)),
        )


@dataclass(frozen=True)
class BudgetSnapshot:
    """Point-in-time view of one task's budget (value object; ``remaining_*`` are properties)."""

    task_id: str
    limits: BudgetLimits
    actions_used: int = 0
    wall_used_sec: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_used_usd: float = 0.0
    llm_calls_used: int = 0
    transient_retries_used: int = 0
    unknown_cost_events: int = 0
    started_at: str = ""
    exhausted: bool = False
    exhausted_at: str = ""
    exhausted_dimension: str = ""
    exhaust_reason: str = ""
    cost_known: bool = True

    # ------------------------------------------------------------- properties
    @property
    def actions_limit(self) -> int:
        return int(self.limits.max_actions)

    @property
    def wall_limit_sec(self) -> float:
        return float(self.limits.max_wall_time_sec)

    @property
    def tokens_limit(self) -> int:
        return int(self.limits.max_tokens_total)

    @property
    def cost_limit_usd(self) -> float:
        return float(self.limits.max_cost_usd)

    @property
    def llm_calls_limit(self) -> int:
        return int(self.limits.max_llm_calls)

    @property
    def transient_retries_limit(self) -> int:
        return int(self.limits.max_transient_retries)

    @property
    def tokens_total(self) -> int:
        return int(self.tokens_in) + int(self.tokens_out)

    @property
    def remaining_actions(self) -> int:
        if self.actions_limit <= 0:
            return 10**9
        return max(0, self.actions_limit - int(self.actions_used))

    @property
    def remaining_wall_sec(self) -> float:
        if self.wall_limit_sec <= 0:
            return 10**9
        return max(0.0, self.wall_limit_sec - float(self.wall_used_sec))

    @property
    def remaining_tokens(self) -> int:
        if self.tokens_limit <= 0:
            return 10**9
        return max(0, self.tokens_limit - self.tokens_total)

    @property
    def remaining_cost_usd(self) -> float:
        if self.cost_limit_usd <= 0:
            return 10**9
        return max(0.0, self.cost_limit_usd - float(self.cost_used_usd))

    @property
    def remaining_llm_calls(self) -> int:
        if self.llm_calls_limit <= 0:
            return 10**9
        return max(0, self.llm_calls_limit - int(self.llm_calls_used))

    def to_dict(self) -> dict[str, Any]:
        """Stable serialized contract consumed by plans 02/04 and the bridge prompt."""
        return {
            "task_id": self.task_id,
            "actions_used": int(self.actions_used),
            "actions_limit": self.actions_limit,
            "remaining_actions": self.remaining_actions,
            "wall_used_sec": round(float(self.wall_used_sec), 3),
            "wall_limit_sec": float(self.wall_limit_sec),
            "remaining_wall_sec": round(self.remaining_wall_sec, 3),
            "tokens_in": int(self.tokens_in),
            "tokens_out": int(self.tokens_out),
            "tokens_limit": self.tokens_limit,
            "remaining_tokens": self.remaining_tokens,
            "cost_used_usd": round(float(self.cost_used_usd), 6),
            "cost_limit_usd": self.cost_limit_usd,
            "remaining_cost_usd": round(self.remaining_cost_usd, 6),
            "cost_known": bool(self.cost_known),
            "unknown_cost_events": int(self.unknown_cost_events),
            "llm_calls_used": int(self.llm_calls_used),
            "llm_calls_limit": self.llm_calls_limit,
            "remaining_llm_calls": self.remaining_llm_calls,
            "started_at": self.started_at,
            "exhausted": bool(self.exhausted),
            "exhausted_at": self.exhausted_at,
            "exhausted_dimension": self.exhausted_dimension,
            "exhaust_reason": self.exhaust_reason,
        }


@dataclass(frozen=True)
class ActionReservation:
    """Result of an atomic budget reservation attempt."""

    ok: bool
    reason: str
    snapshot: BudgetSnapshot


@dataclass
class EscalationDecision:
    action: str  # continue | switch_angle | upgrade_model | abort
    recommended_tier: ModelTier
    reason: str


class LedgerLLMBudgetContext:
    """Small adapter handed to LLM providers so retries respect the task budget."""

    def __init__(self, ledger: "BudgetLedger", task_id: str, actor: str = "") -> None:
        self.ledger = ledger
        self.task_id = task_id
        self.actor = actor

    def llm_retry_allowed(self, *, delay_sec: float) -> tuple[bool, str]:
        snapshot = self.ledger.snapshot(self.task_id)
        if snapshot.exhausted:
            return False, snapshot.exhaust_reason or "budget_exhausted"
        if snapshot.remaining_wall_sec <= float(delay_sec) + 5.0:
            return False, "budget_exhausted_wall_time"
        if (
            snapshot.transient_retries_limit > 0
            and snapshot.transient_retries_used >= snapshot.transient_retries_limit
        ):
            return False, "transient_retries_exhausted"
        return True, ""

    def record_retry(self, *, kind: str, error_class: str = "", actor: str = "") -> bool:
        return self.ledger.record_retry(
            self.task_id, kind=kind, error_class=error_class, actor=actor or self.actor
        )


class BudgetExhaustedError(RuntimeError):
    """Raised when a caller cannot continue because a hard budget dimension is spent."""

    def __init__(self, dimension: str, snapshot: BudgetSnapshot) -> None:
        self.dimension = dimension or "unknown"
        self.snapshot = snapshot
        super().__init__(f"budget_exhausted_{self.dimension}")


class BudgetLedger:
    """Tracks token/cost/action/wall/lease accounting and enforces tiering & timeboxes."""

    def __init__(self, store: StateStore, config: BudgetConfig | None = None) -> None:
        self.store = store
        self.config = config or BudgetConfig()
        self._disabled_audited = False

    # ------------------------------------------------------------- properties
    @property
    def enforce(self) -> bool:
        return budget_enforcement_enabled()

    def limits(self) -> BudgetLimits:
        return self.config.limits()

    def _maybe_audit_disabled(self) -> None:
        if self.enforce or self._disabled_audited:
            return
        self._disabled_audited = True
        try:
            self.store.record_audit(
                task_id="global_system",
                actor="budget_ledger",
                event_type="budget_enforcement_disabled",
                payload={
                    "env_var": _ENFORCE_ENV,
                    "mode": "legacy_precheck",
                    "detail": "Broker reservation hard-stop disabled; legacy pre-check counters are used. Caps cannot be extended.",
                },
            )
        except Exception:
            pass

    # ------------------------------------------------------------- row helpers
    def _fetch_row(self, task_id: str) -> dict[str, Any] | None:
        return self.store.fetchone("SELECT * FROM task_budgets WHERE task_id = ?", (task_id,))

    def _resolved_limits(
        self,
        limits: BudgetLimits | None = None,
        *,
        max_actions_override: int | None = None,
        max_wall_override: float | None = None,
    ) -> BudgetLimits:
        base = limits or self.config.limits()
        actions = base.max_actions
        if max_actions_override is not None and int(max_actions_override) > 0:
            if actions > 0:
                actions = max(0, min(actions, int(max_actions_override)))
            else:
                actions = int(max_actions_override)
        wall = base.max_wall_time_sec
        if max_wall_override is not None and float(max_wall_override) > 0:
            if wall > 0:
                wall = min(wall, float(max_wall_override))
            else:
                wall = float(max_wall_override)
        return BudgetLimits(
            max_actions=actions,
            max_wall_time_sec=wall,
            max_tokens_total=base.max_tokens_total,
            max_cost_usd=base.max_cost_usd,
            max_llm_calls=base.max_llm_calls,
            max_transient_retries=base.max_transient_retries,
        )

    def ensure_task(
        self,
        task_id: str,
        *,
        limits: BudgetLimits | None = None,
        max_actions_override: int | None = None,
        max_wall_override: float | None = None,
    ) -> BudgetSnapshot:
        """Create the row idempotently; legacy rows are backfilled from existing state."""
        if not task_id:
            return BudgetSnapshot(task_id="", limits=self.limits())
        row = self._fetch_row(task_id)
        if row is None:
            resolved = self._resolved_limits(
                limits,
                max_actions_override=max_actions_override,
                max_wall_override=max_wall_override,
            )
            now = utc_now_iso()
            with self.store.transaction() as conn:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO task_budgets
                    (task_id, max_actions, max_wall_time_sec, max_tokens_total, max_cost_usd,
                     max_llm_calls, max_transient_retries, started_epoch, started_at,
                     created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task_id,
                        int(resolved.max_actions),
                        float(resolved.max_wall_time_sec),
                        int(resolved.max_tokens_total),
                        float(resolved.max_cost_usd),
                        int(resolved.max_llm_calls),
                        int(resolved.max_transient_retries),
                        _now_epoch(),
                        now,
                        now,
                        now,
                    ),
                )
                inserted = cur.rowcount == 1
            if inserted:
                self._backfill_task(task_id)
                self.store.record_audit(
                    task_id=task_id,
                    actor="budget_ledger",
                    event_type="budget_created",
                    payload={
                        "source": "new" if self._has_usage_rows(task_id) is False else "backfill",
                        "limits": resolved.to_dict(),
                        "started_at": now,
                    },
                )
            row = self._fetch_row(task_id) or {}
        else:
            # Tighten-only overrides from legacy HarnessConfig fields.
            self._apply_tightening(task_id, row, max_actions_override, max_wall_override)
            row = self._fetch_row(task_id) or row
        snapshot = self._snapshot_from_row(task_id, row)
        if snapshot.exhausted and not row.get("exhausted_at"):
            snapshot = self.mark_exhausted(
                task_id,
                snapshot.exhausted_dimension,
                detail="detected on ensure_task",
            )
        return snapshot

    def _has_usage_rows(self, task_id: str) -> bool:
        row = self.store.fetchone(
            "SELECT 1 AS x FROM budget_ledger WHERE task_id = ? LIMIT 1", (task_id,)
        )
        if row:
            return True
        row = self.store.fetchone(
            "SELECT 1 AS x FROM actions WHERE task_id = ? LIMIT 1", (task_id,)
        )
        return bool(row)

    def _apply_tightening(
        self,
        task_id: str,
        row: dict[str, Any],
        max_actions_override: int | None,
        max_wall_override: float | None,
    ) -> None:
        updates: list[tuple[str, Any]] = []
        if max_actions_override is not None and int(max_actions_override) > 0:
            if int(max_actions_override) < int(row.get("max_actions") or 0) or int(row.get("max_actions") or 0) <= 0:
                updates.append(("max_actions", int(max_actions_override)))
        if max_wall_override is not None and float(max_wall_override) > 0:
            current_wall = float(row.get("max_wall_time_sec") or 0.0)
            if current_wall <= 0 or float(max_wall_override) < current_wall:
                updates.append(("max_wall_time_sec", float(max_wall_override)))
        if not updates:
            return
        assignments = ", ".join(f"{name} = ?" for name, _ in updates)
        params = tuple(value for _, value in updates) + (utc_now_iso(), task_id)
        with self.store.transaction() as conn:
            conn.execute(
                f"UPDATE task_budgets SET {assignments}, updated_at = ? WHERE task_id = ?",
                params,
            )

    def _backfill_task(self, task_id: str) -> None:
        """Backfill a legacy task from admitted actions + budget ledger (never denied rows)."""
        placeholders = ",".join("?" for _ in _ADMITTED_ACTION_STATUSES)
        action_row = self.store.fetchone(
            f"SELECT COUNT(*) AS cnt, MIN(created_at) AS first_at FROM actions "
            f"WHERE task_id = ? AND status IN ({placeholders})",
            (task_id, *_ADMITTED_ACTION_STATUSES),
        )
        ledger_row = self.store.fetchone(
            "SELECT COALESCE(SUM(tokens_in),0) AS tin, COALESCE(SUM(tokens_out),0) AS tout, "
            "COALESCE(SUM(cost_usd),0.0) AS cost, MIN(created_at) AS first_at "
            "FROM budget_ledger WHERE task_id = ?",
            (task_id,),
        )
        llm_row = self.store.fetchone(
            "SELECT COUNT(*) AS cnt FROM budget_ledger WHERE task_id = ? AND category = 'llm'",
            (task_id,),
        )
        unknown_row = self.store.fetchone(
            "SELECT COUNT(*) AS cnt FROM budget_ledger WHERE task_id = ? "
            "AND metadata_json LIKE '%\"cost_source\":\"unknown\"%'",
            (task_id,),
        )
        actions_used = int(action_row["cnt"]) if action_row else 0
        tokens_in = int(ledger_row["tin"]) if ledger_row else 0
        tokens_out = int(ledger_row["tout"]) if ledger_row else 0
        cost_used = float(ledger_row["cost"]) if ledger_row else 0.0
        llm_calls = int(llm_row["cnt"]) if llm_row else 0
        unknown_events = int(unknown_row["cnt"]) if unknown_row else 0
        candidates = [
            _parse_epoch((action_row or {}).get("first_at")),
            _parse_epoch((ledger_row or {}).get("first_at")),
        ]
        started = min((value for value in candidates if value > 0), default=_now_epoch())
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE task_budgets
                   SET actions_used = ?, tokens_in_used = ?, tokens_out_used = ?,
                       cost_used_usd = ?, llm_calls_used = ?, unknown_cost_events = ?,
                       started_epoch = ?, updated_at = ?
                 WHERE task_id = ?
                """,
                (
                    actions_used,
                    tokens_in,
                    tokens_out,
                    cost_used,
                    llm_calls,
                    unknown_events,
                    float(started),
                    now,
                    task_id,
                ),
            )

    def _derived_dimension(self, row: dict[str, Any], wall_used: float) -> str:
        """First exceeded dimension in the documented priority order ("" if none)."""
        max_wall = float(row.get("max_wall_time_sec") or 0.0)
        if max_wall > 0 and wall_used >= max_wall:
            return "wall_time"
        max_actions = int(row.get("max_actions") or 0)
        if max_actions > 0 and int(row.get("actions_used") or 0) >= max_actions:
            return "actions"
        max_llm = int(row.get("max_llm_calls") or 0)
        if max_llm > 0 and int(row.get("llm_calls_used") or 0) >= max_llm:
            return "llm_calls"
        max_tokens = int(row.get("max_tokens_total") or 0)
        if max_tokens > 0:
            used_tokens = int(row.get("tokens_in_used") or 0) + int(row.get("tokens_out_used") or 0)
            if used_tokens >= max_tokens:
                return "tokens"
        max_cost = float(row.get("max_cost_usd") or 0.0)
        if max_cost > 0 and float(row.get("cost_used_usd") or 0.0) >= max_cost:
            return "cost"
        return ""

    def _snapshot_from_row(self, task_id: str, row: dict[str, Any]) -> BudgetSnapshot:
        started_epoch = float(row.get("started_epoch") or 0.0)
        wall_used = max(0.0, _now_epoch() - started_epoch) if started_epoch > 0 else 0.0
        row_dim = str(row.get("exhausted_dimension") or "")
        derived = row_dim or self._derived_dimension(row, wall_used)
        limits = BudgetLimits(
            max_actions=int(row.get("max_actions") or 0),
            max_wall_time_sec=float(row.get("max_wall_time_sec") or 0.0),
            max_tokens_total=int(row.get("max_tokens_total") or 0),
            max_cost_usd=float(row.get("max_cost_usd") or 0.0),
            max_llm_calls=int(row.get("max_llm_calls") or 0),
            max_transient_retries=int(row.get("max_transient_retries") or 0),
        )
        tokens_in = int(row.get("tokens_in_used") or 0)
        tokens_out = int(row.get("tokens_out_used") or 0)
        unknown_events = int(row.get("unknown_cost_events") or 0)
        exhausted = bool(row.get("exhausted_at")) or bool(derived)
        return BudgetSnapshot(
            task_id=task_id,
            limits=limits,
            actions_used=int(row.get("actions_used") or 0),
            wall_used_sec=wall_used,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_used_usd=float(row.get("cost_used_usd") or 0.0),
            llm_calls_used=int(row.get("llm_calls_used") or 0),
            transient_retries_used=int(row.get("transient_retries_used") or 0),
            unknown_cost_events=unknown_events,
            started_at=str(row.get("started_at") or ""),
            exhausted=exhausted,
            exhausted_at=str(row.get("exhausted_at") or ""),
            exhausted_dimension=derived,
            exhaust_reason=(
                str(row.get("exhaust_reason") or "")
                or (f"budget_exhausted_{derived}" if derived else "")
            ),
            cost_known=unknown_events == 0,
        )

    # --------------------------------------------------------------- read API
    def snapshot(self, task_id: str) -> BudgetSnapshot:
        row = self._fetch_row(task_id)
        if row is None:
            return self.ensure_task(task_id)
        snapshot = self._snapshot_from_row(task_id, row)
        if snapshot.exhausted and not str(row.get("exhausted_at") or ""):
            # Persist the detection (and its single telemetry event) on first observation.
            snapshot = self.mark_exhausted(task_id, snapshot.exhausted_dimension)
        return snapshot

    def can_continue(self, task_id: str) -> tuple[bool, str]:
        """Read-only-ish gate: (True, "") while fuel remains; never increments usage."""
        self._maybe_audit_disabled()
        snapshot = self.snapshot(task_id)
        if snapshot.exhausted:
            return False, snapshot.exhaust_reason or f"budget_exhausted_{snapshot.exhausted_dimension}"
        return True, ""

    def check_budget_available(self, task_id: str) -> tuple[bool, str]:
        """Legacy name kept for ControlPlane/broker compatibility."""
        return self.can_continue(task_id)

    def mark_exhausted(
        self,
        task_id: str,
        dimension: str,
        *,
        intent_id: str = "",
        worker_id: str = "",
        harness: str = "",
        detail: str = "",
    ) -> BudgetSnapshot:
        dimension = dimension or self._derived_dimension(self._fetch_row(task_id) or {}, 0.0) or "budget"
        reason = f"budget_exhausted_{dimension}"
        now = utc_now_iso()
        row = self._fetch_row(task_id) or {}
        wall_used = max(0.0, _now_epoch() - float(row.get("started_epoch") or 0.0)) if float(row.get("started_epoch") or 0.0) > 0 else 0.0
        with self.store.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE task_budgets
                   SET exhausted_at = ?, exhausted_dimension = ?, exhaust_reason = ?, updated_at = ?
                 WHERE task_id = ? AND exhausted_at = ''
                """,
                (now, dimension, reason, now, task_id),
            )
            first = cur.rowcount == 1
        row = self._fetch_row(task_id) or row
        snapshot = self._snapshot_from_row(task_id, row)
        if first:
            payload = snapshot.to_dict()
            payload.update(
                {
                    "dimension": dimension,
                    "exhaust_reason": reason,
                    "elapsed_sec": round(wall_used, 3),
                    "intent_id": intent_id,
                    "worker_id": worker_id,
                    "harness": harness,
                    "detail": detail,
                }
            )
            self.store.record_audit(
                task_id=task_id,
                actor="budget_ledger",
                event_type="budget_exhausted",
                payload=payload,
            )
        return snapshot

    # ------------------------------------------------------------ reservation
    def reserve_action(
        self,
        task_id: str,
        *,
        intent_id: str = "",
        worker_id: str = "",
        harness: str = "",
    ) -> ActionReservation:
        """Atomically admit one action. Rowcount==0 means a hard cap is spent."""
        self._maybe_audit_disabled()
        self.ensure_task(task_id)
        if not self.enforce:
            return ActionReservation(ok=True, reason="", snapshot=self.snapshot(task_id))
        now = utc_now_iso()
        now_epoch = _now_epoch()
        with self.store.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE task_budgets
                   SET actions_used = actions_used + 1, updated_at = ?
                 WHERE task_id = ?
                   AND exhausted_at = ''
                   AND (max_actions <= 0 OR actions_used < max_actions)
                   AND (max_llm_calls <= 0 OR llm_calls_used < max_llm_calls)
                   AND (max_tokens_total <= 0
                        OR tokens_in_used + tokens_out_used < max_tokens_total)
                   AND (max_cost_usd <= 0 OR cost_used_usd < max_cost_usd)
                   AND (max_wall_time_sec <= 0
                        OR started_epoch + max_wall_time_sec > ?)
                """,
                (now, task_id, now_epoch),
            )
            ok = cur.rowcount == 1
        snapshot = self.snapshot(task_id)
        if not ok:
            dimension = self._derived_dimension(self._fetch_row(task_id) or {}, snapshot.wall_used_sec)
            snapshot = self.mark_exhausted(
                task_id,
                dimension or "actions",
                intent_id=intent_id,
                worker_id=worker_id,
                harness=harness,
                detail="reserve_action denied",
            )
            return ActionReservation(ok=False, reason=snapshot.exhaust_reason, snapshot=snapshot)
        return ActionReservation(ok=True, reason="", snapshot=snapshot)

    def reserve_llm_call(
        self, task_id: str, *, actor: str = "", harness: str = ""
    ) -> ActionReservation:
        """Atomically admit one logical LLM call (wall/cost/token pre-check included)."""
        self._maybe_audit_disabled()
        self.ensure_task(task_id)
        if not self.enforce:
            return ActionReservation(ok=True, reason="", snapshot=self.snapshot(task_id))
        now = utc_now_iso()
        now_epoch = _now_epoch()
        with self.store.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE task_budgets
                   SET llm_calls_used = llm_calls_used + 1, updated_at = ?
                 WHERE task_id = ?
                   AND exhausted_at = ''
                   AND (max_llm_calls <= 0 OR llm_calls_used < max_llm_calls)
                   AND (max_tokens_total <= 0
                        OR tokens_in_used + tokens_out_used < max_tokens_total)
                   AND (max_cost_usd <= 0 OR cost_used_usd < max_cost_usd)
                   AND (max_wall_time_sec <= 0
                        OR started_epoch + max_wall_time_sec > ?)
                """,
                (now, task_id, now_epoch),
            )
            ok = cur.rowcount == 1
        snapshot = self.snapshot(task_id)
        if not ok:
            dimension = self._derived_dimension(self._fetch_row(task_id) or {}, snapshot.wall_used_sec)
            snapshot = self.mark_exhausted(
                task_id,
                dimension or "llm_calls",
                harness=harness,
                detail=f"reserve_llm_call denied for {actor}",
            )
            return ActionReservation(ok=False, reason=snapshot.exhaust_reason, snapshot=snapshot)
        return ActionReservation(ok=True, reason="", snapshot=snapshot)

    def llm_budget_context(self, task_id: str, actor: str = "") -> "LedgerLLMBudgetContext":
        return LedgerLLMBudgetContext(self, task_id, actor)

    def record_retry(
        self,
        task_id: str,
        *,
        kind: str,
        error_class: str = "",
        actor: str = "",
    ) -> bool:
        """Account one transient retry; returns False when the retry fuel is spent."""
        if not task_id:
            return True
        self.ensure_task(task_id)
        with self.store.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE task_budgets
                   SET transient_retries_used = transient_retries_used + 1, updated_at = ?
                 WHERE task_id = ?
                   AND (max_transient_retries <= 0
                        OR transient_retries_used < max_transient_retries)
                """,
                (utc_now_iso(), task_id),
            )
            allowed = cur.rowcount == 1
        self.store.record_audit(
            task_id=task_id,
            actor=actor or "budget_ledger",
            event_type="harness_transient_retry" if kind == "subprocess" else "llm_transient_retry",
            payload={"kind": kind, "error_class": error_class, "allowed": allowed},
        )
        return allowed

    # -------------------------------------------------------------- recording
    def record_usage(
        self,
        task_id: str,
        category: str,
        actor: str,
        model_tier: ModelTier | None = None,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        duration_ms: int = 0,
        lease_active_ms: int = 0,
        lease_total_ms: int = 0,
        metadata: dict[str, Any] | None = None,
        *,
        cost_source: str = "unknown",
        count_llm_call: bool = False,
    ) -> str:
        entry_id = new_id("bdg")
        self.ensure_task(task_id)
        metadata = dict(metadata or {})
        if "cost_source" not in metadata:
            metadata["cost_source"] = cost_source
        if cost_source == "unknown" and float(cost_usd) <= 0.0:
            known_cost = 0.0
            unknown_inc = 1
        else:
            known_cost = float(cost_usd)
            unknown_inc = 0
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO budget_ledger
                (entry_id, task_id, category, actor, model_tier, tokens_in, tokens_out,
                 cost_usd, duration_ms, lease_active_ms, lease_total_ms, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    task_id,
                    category,
                    actor,
                    model_tier.value if model_tier else "",
                    int(tokens_in),
                    int(tokens_out),
                    float(cost_usd),
                    int(duration_ms),
                    int(lease_active_ms),
                    int(lease_total_ms),
                    json.dumps(metadata, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
            conn.execute(
                """
                UPDATE task_budgets
                   SET tokens_in_used = tokens_in_used + ?,
                       tokens_out_used = tokens_out_used + ?,
                       cost_used_usd = cost_used_usd + ?,
                       unknown_cost_events = unknown_cost_events + ?,
                       llm_calls_used = llm_calls_used + ?,
                       updated_at = ?
                 WHERE task_id = ?
                """,
                (
                    int(tokens_in),
                    int(tokens_out),
                    known_cost,
                    unknown_inc,
                    1 if count_llm_call else 0,
                    utc_now_iso(),
                    task_id,
                ),
            )
        # Enforce after recording: one call/turn may overshoot; the next one is denied.
        if self.enforce:
            row = self._fetch_row(task_id) or {}
            snapshot = self._snapshot_from_row(task_id, row)
            if snapshot.exhausted and not str(row.get("exhausted_at") or ""):
                self.mark_exhausted(task_id, snapshot.exhausted_dimension, detail="post-record cap check")
        return entry_id

    # ------------------------------------------------------------- extensions
    def grant_extension(
        self,
        task_id: str,
        *,
        actions: int | None = None,
        wall_sec: float | None = None,
        tokens: int | None = None,
        cost_usd: float | None = None,
        reason: str = "",
        actor: str = "operator",
    ) -> BudgetSnapshot:
        self.ensure_task(task_id)
        row = self._fetch_row(task_id) or {}
        add_actions = max(0, min(int(actions or 0), int(self.config.max_extension_actions)))
        add_wall = max(0.0, min(float(wall_sec or 0.0), float(self.config.max_extension_wall_sec)))
        add_tokens = max(0, int(tokens or 0))
        add_cost = max(0.0, float(cost_usd or 0.0))
        now = utc_now_iso()
        # Adding fuel is the only sanctioned way to give an exhausted task a second
        # wind: clear the exhaustion marker in the same transaction so reserve /
        # can_continue work again (reset_task remains the only usage-zeroing path).
        # If the extension is still below current usage, the next snapshot honestly
        # re-derives and re-marks the exhausted dimension.
        added_fuel = bool(add_actions or add_wall or add_tokens or add_cost)
        previous_dimension = str(row.get("exhausted_dimension") or "")
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE task_budgets
                   SET max_actions = max_actions + ?,
                       max_wall_time_sec = CASE WHEN max_wall_time_sec <= 0 THEN max_wall_time_sec
                                                ELSE max_wall_time_sec + ? END,
                       max_tokens_total = CASE WHEN max_tokens_total <= 0 THEN max_tokens_total
                                               ELSE max_tokens_total + ? END,
                       max_cost_usd = max_cost_usd + ?,
                       exhausted_at = CASE WHEN ? = 1 THEN '' ELSE exhausted_at END,
                       exhausted_dimension = CASE WHEN ? = 1 THEN '' ELSE exhausted_dimension END,
                       exhaust_reason = CASE WHEN ? = 1 THEN '' ELSE exhaust_reason END,
                       updated_at = ?
                 WHERE task_id = ?
                """,
                (
                    add_actions,
                    add_wall,
                    add_tokens,
                    add_cost,
                    1 if added_fuel else 0,
                    1 if added_fuel else 0,
                    1 if added_fuel else 0,
                    now,
                    task_id,
                ),
            )
        self.store.record_audit(
            task_id=task_id,
            actor=actor,
            event_type="budget_extended",
            payload={
                "actions": add_actions,
                "wall_sec": add_wall,
                "tokens": add_tokens,
                "cost_usd": add_cost,
                "reason": reason,
                "rearmed": added_fuel,
                "previous_exhausted_dimension": previous_dimension,
                "clamped_by": {
                    "max_extension_actions": self.config.max_extension_actions,
                    "max_extension_wall_sec": self.config.max_extension_wall_sec,
                },
            },
        )
        return self.snapshot(task_id)

    def reset_task(
        self, task_id: str, *, reason: str = "", actor: str = "operator"
    ) -> BudgetSnapshot:
        self.ensure_task(task_id)
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE task_budgets
                   SET actions_used = 0, tokens_in_used = 0, tokens_out_used = 0,
                       cost_used_usd = 0.0, llm_calls_used = 0, transient_retries_used = 0,
                       unknown_cost_events = 0, started_epoch = ?, started_at = ?,
                       exhausted_at = '', exhausted_dimension = '', exhaust_reason = '',
                       updated_at = ?
                 WHERE task_id = ?
                """,
                (_now_epoch(), now, now, task_id),
            )
        self.store.record_audit(
            task_id=task_id,
            actor=actor,
            event_type="budget_reset",
            payload={"reason": reason},
        )
        return self.snapshot(task_id)

    # ------------------------------------------------------------ legacy views
    def get_summary(self, task_id: str) -> dict[str, Any]:
        snapshot = self.ensure_task(task_id)
        row = self._fetch_row(task_id) or {}
        ledger = self.store.fetchone(
            """
            SELECT COALESCE(SUM(duration_ms), 0) AS duration_ms,
                   COALESCE(SUM(lease_active_ms), 0) AS lease_active_ms,
                   COALESCE(SUM(lease_total_ms), 0) AS lease_total_ms
            FROM budget_ledger WHERE task_id = ?
            """,
            (task_id,),
        ) or {}
        active_ms = int(ledger.get("lease_active_ms") or 0)
        total_ms = int(ledger.get("lease_total_ms") or 0)
        summary = snapshot.to_dict()
        summary.update(
            {
                # legacy keys (unchanged consumers: web/server.py, frontend types, tests)
                "tokens_in": snapshot.tokens_in,
                "tokens_out": snapshot.tokens_out,
                "cost_usd": snapshot.cost_used_usd,
                "max_cost_usd": snapshot.cost_limit_usd,
                "action_count": snapshot.actions_used,
                "max_actions": snapshot.actions_limit,
                "llm_calls": snapshot.llm_calls_used,
                "max_llm_calls": snapshot.llm_calls_limit,
                "duration_ms": int(ledger.get("duration_ms") or 0),
                "lease_utilization": round(active_ms / total_ms, 4) if total_ms > 0 else 1.0,
                # aligned extras
                "tokens_total": snapshot.tokens_total,
                "max_tokens_total": snapshot.tokens_limit,
                "wall_time_sec": round(snapshot.wall_used_sec, 3),
                "max_wall_time_sec": snapshot.wall_limit_sec,
            }
        )
        return summary

    # --------------------------------------------------------------- timeboxes
    def evaluate_timebox(
        self,
        elapsed_sec: float,
        current_tier: ModelTier,
        stagnant_sec: float = 0.0,
    ) -> EscalationDecision:
        """Apply §2.1 staged escalation: switch angle -> upgrade model -> abort."""
        if elapsed_sec >= self.config.abort_sec:
            return EscalationDecision(
                action="abort",
                recommended_tier=current_tier,
                reason=f"Elapsed {elapsed_sec:.1f}s reached abort threshold ({self.config.abort_sec}s).",
            )
        if elapsed_sec >= self.config.upgrade_model_sec:
            next_tier = (
                ModelTier.STRONG
                if current_tier != ModelTier.STRONG
                else ModelTier.STRONG
            )
            return EscalationDecision(
                action="upgrade_model",
                recommended_tier=next_tier,
                reason=f"Elapsed {elapsed_sec:.1f}s reached model-upgrade threshold ({self.config.upgrade_model_sec}s).",
            )
        if elapsed_sec >= self.config.angle_switch_sec or stagnant_sec >= self.config.early_fact_window_sec:
            next_tier = (
                ModelTier.STANDARD
                if current_tier == ModelTier.FAST
                else current_tier
            )
            return EscalationDecision(
                action="switch_angle",
                recommended_tier=next_tier,
                reason=(
                    f"Elapsed {elapsed_sec:.1f}s / stagnant {stagnant_sec:.1f}s triggered angle switch."
                ),
            )
        return EscalationDecision(
            action="continue",
            recommended_tier=current_tier,
            reason="Within timebox.",
        )


# Backward-compatible public name (existing imports: app.py, tests, broker, agents...).
BudgetManager = BudgetLedger

__all__ = [
    "ActionReservation",
    "BudgetConfig",
    "BudgetExhaustedError",
    "BudgetLedger",
    "BudgetLimits",
    "BudgetManager",
    "BudgetSnapshot",
    "EscalationDecision",
    "EXHAUSTION_DIMENSIONS",
    "LedgerLLMBudgetContext",
    "budget_enforcement_enabled",
]
