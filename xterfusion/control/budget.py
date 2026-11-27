"""Budget ledger, resource tiering, and timebox escalation discipline (§2.1, §2.3)."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from xterfusion.models import ModelTier, new_id, utc_now_iso
from xterfusion.storage.db import StateStore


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


@dataclass
class EscalationDecision:
    action: str  # continue | switch_angle | upgrade_model | abort
    recommended_tier: ModelTier
    reason: str


class BudgetManager:
    """Tracks token/cost/action/lease accounting and enforces tiering & timeboxes."""

    def __init__(self, store: StateStore, config: BudgetConfig | None = None) -> None:
        self.store = store
        self.config = config or BudgetConfig()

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
    ) -> str:
        entry_id = new_id("bdg")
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
                    tokens_in,
                    tokens_out,
                    float(cost_usd),
                    int(duration_ms),
                    int(lease_active_ms),
                    int(lease_total_ms),
                    json.dumps(metadata or {}, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
        return entry_id

    def get_summary(self, task_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            """
            SELECT COUNT(*) AS entries,
                   COALESCE(SUM(tokens_in), 0) AS tokens_in,
                   COALESCE(SUM(tokens_out), 0) AS tokens_out,
                   COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                   COALESCE(SUM(duration_ms), 0) AS duration_ms,
                   COALESCE(SUM(lease_active_ms), 0) AS lease_active_ms,
                   COALESCE(SUM(lease_total_ms), 0) AS lease_total_ms
            FROM budget_ledger
            WHERE task_id = ?
            """,
            (task_id,),
        )
        act_row = self.store.fetchone(
            "SELECT COUNT(*) AS cnt FROM actions WHERE task_id = ?", (task_id,)
        )
        llm_row = self.store.fetchone(
            "SELECT COUNT(*) AS cnt FROM budget_ledger WHERE task_id = ? AND category = 'llm'",
            (task_id,),
        )
        cost_usd = round(float(row["cost_usd"]) if row else 0.0, 6)
        action_count = int(act_row["cnt"]) if act_row else 0
        llm_calls = int(llm_row["cnt"]) if llm_row else 0
        active_ms = int(row["lease_active_ms"]) if row else 0
        total_ms = int(row["lease_total_ms"]) if row else 0
        return {
            "task_id": task_id,
            "tokens_in": int(row["tokens_in"]) if row else 0,
            "tokens_out": int(row["tokens_out"]) if row else 0,
            "cost_usd": cost_usd,
            "max_cost_usd": self.config.max_cost_usd,
            "action_count": action_count,
            "max_actions": self.config.max_actions,
            "llm_calls": llm_calls,
            "max_llm_calls": self.config.max_llm_calls,
            "duration_ms": int(row["duration_ms"]) if row else 0,
            "lease_utilization": round(active_ms / total_ms, 4) if total_ms > 0 else 1.0,
        }

    def check_budget_available(self, task_id: str) -> tuple[bool, str]:
        summary = self.get_summary(task_id)
        if summary["cost_usd"] >= self.config.max_cost_usd:
            return False, f"Cost budget exhausted ({summary['cost_usd']} >= {self.config.max_cost_usd})."
        if summary["action_count"] >= self.config.max_actions:
            return False, f"Action budget exhausted ({summary['action_count']} >= {self.config.max_actions})."
        if summary["llm_calls"] >= self.config.max_llm_calls:
            return False, f"LLM call budget exhausted ({summary['llm_calls']} >= {self.config.max_llm_calls})."
        return True, "Budget available."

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
