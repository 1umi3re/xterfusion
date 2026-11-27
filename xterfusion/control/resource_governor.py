"""Four-dimensional Resource Governor, Concurrency Cap, Circuit Breaker, and Global Kill-Switch."""

from __future__ import annotations

import threading
import time
from typing import Any

from xterfusion.models import TaskStatus, utc_now_iso
from xterfusion.storage.db import StateStore


DEFAULT_RESOURCE_POLICY: dict[str, Any] = {
    "policy_id": "global_default",
    "max_concurrent_actions": 4,
    "max_actions_per_task": 100,
    "max_http_rps": 20.0,
    "max_traffic_mb_per_task": 50.0,
    "max_cost_usd_per_task": 5.0,
    "max_script_timeout_sec": 30.0,
    "max_cred_attempts_per_account": 3,
    "circuit_breaker_threshold": 5,
    "circuit_breaker_enabled": True,
    "emergency_stopped": False,
}


class ResourceGovernor:
    """Enforces compute/network/cost quotas, automatic violation circuit-breaking, and global kill-switch."""

    def __init__(self, store: StateStore) -> None:
        self.store = store
        self._lock = threading.RLock()
        self._active_actions = 0
        self._violation_counts: dict[str, int] = {}
        self._tool_call_windows: dict[str, list[float]] = {}
        self._seed_default()

    def _seed_default(self) -> None:
        now = utc_now_iso()
        p = DEFAULT_RESOURCE_POLICY
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO resource_policies
                (policy_id, max_concurrent_actions, max_actions_per_task, max_http_rps,
                 max_traffic_mb_per_task, max_cost_usd_per_task, max_script_timeout_sec,
                 max_cred_attempts_per_account, circuit_breaker_threshold,
                 circuit_breaker_enabled, emergency_stopped, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    p["policy_id"],
                    p["max_concurrent_actions"],
                    p["max_actions_per_task"],
                    p["max_http_rps"],
                    p["max_traffic_mb_per_task"],
                    p["max_cost_usd_per_task"],
                    p["max_script_timeout_sec"],
                    p["max_cred_attempts_per_account"],
                    p["circuit_breaker_threshold"],
                    1 if p["circuit_breaker_enabled"] else 0,
                    0,
                    now,
                ),
            )

    def get_policy(self) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM resource_policies WHERE policy_id = 'global_default'"
        )
        if not row:
            return dict(DEFAULT_RESOURCE_POLICY)
        return {
            "policy_id": row["policy_id"],
            "max_concurrent_actions": int(row["max_concurrent_actions"]),
            "max_actions_per_task": int(row["max_actions_per_task"]),
            "max_http_rps": float(row["max_http_rps"]),
            "max_traffic_mb_per_task": float(row["max_traffic_mb_per_task"]),
            "max_cost_usd_per_task": float(row["max_cost_usd_per_task"]),
            "max_script_timeout_sec": float(row["max_script_timeout_sec"]),
            "max_cred_attempts_per_account": int(row.get("max_cred_attempts_per_account", 3)),
            "circuit_breaker_threshold": int(row["circuit_breaker_threshold"]),
            "circuit_breaker_enabled": bool(row["circuit_breaker_enabled"]),
            "emergency_stopped": bool(row["emergency_stopped"]),
            "active_actions": self._active_actions,
            "updated_at": row["updated_at"],
        }

    def update_policy(self, patch: dict[str, Any]) -> dict[str, Any]:
        cur = self.get_policy()
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE resource_policies
                SET max_concurrent_actions = ?, max_actions_per_task = ?,
                    max_http_rps = ?, max_traffic_mb_per_task = ?,
                    max_cost_usd_per_task = ?, max_script_timeout_sec = ?,
                    max_cred_attempts_per_account = ?,
                    circuit_breaker_threshold = ?, circuit_breaker_enabled = ?,
                    emergency_stopped = ?, updated_at = ?
                WHERE policy_id = 'global_default'
                """,
                (
                    max(1, int(patch.get("max_concurrent_actions", cur["max_concurrent_actions"]))),
                    max(1, int(patch.get("max_actions_per_task", cur["max_actions_per_task"]))),
                    max(1.0, float(patch.get("max_http_rps", cur["max_http_rps"]))),
                    max(1.0, float(patch.get("max_traffic_mb_per_task", cur["max_traffic_mb_per_task"]))),
                    max(0.1, float(patch.get("max_cost_usd_per_task", cur["max_cost_usd_per_task"]))),
                    max(1.0, float(patch.get("max_script_timeout_sec", cur["max_script_timeout_sec"]))),
                    max(1, min(20, int(patch.get("max_cred_attempts_per_account", cur["max_cred_attempts_per_account"])))),
                    max(1, int(patch.get("circuit_breaker_threshold", cur["circuit_breaker_threshold"]))),
                    1 if patch.get("circuit_breaker_enabled", cur["circuit_breaker_enabled"]) else 0,
                    1 if patch.get("emergency_stopped", cur["emergency_stopped"]) else 0,
                    now,
                ),
            )
        return self.get_policy()

    def check_pre_execution(
        self,
        task_id: str,
        tool_name: str,
        tool_rpm_limit: int = 120,
    ) -> tuple[bool, str]:
        pol = self.get_policy()
        if pol["emergency_stopped"]:
            return False, "全局紧急制动 (Emergency Kill-Switch) 已激活，所有工具执行已暂停。"

        with self._lock:
            if self._active_actions >= pol["max_concurrent_actions"]:
                return (
                    False,
                    f"全局并发动作数达到上限 ({self._active_actions}/{pol['max_concurrent_actions']})。",
                )

            # Per-tool RPM check
            now = time.monotonic()
            win_key = f"{task_id}:{tool_name}"
            ts_list = self._tool_call_windows.setdefault(win_key, [])
            cutoff = now - 60.0
            ts_list[:] = [t for t in ts_list if t >= cutoff]
            if tool_rpm_limit > 0 and len(ts_list) >= tool_rpm_limit:
                return (
                    False,
                    f"工具 {tool_name} 触发每分钟速率限制 ({len(ts_list)}/{tool_rpm_limit} RPM)。",
                )
            ts_list.append(now)

        # Check task cumulative proxy traffic bytes
        t_row = self.store.fetchone(
            "SELECT COALESCE(SUM(request_bytes + response_bytes), 0) AS total_b FROM proxy_traffic WHERE task_id = ?",
            (task_id,),
        )
        used_mb = (int(t_row["total_b"]) if t_row else 0) / (1024 * 1024)
        if used_mb >= pol["max_traffic_mb_per_task"]:
            return (
                False,
                f"任务累计流量达到上限 ({used_mb:.2f} MB >= {pol['max_traffic_mb_per_task']} MB)。",
            )

        return True, "Resource quotas satisfied."

    def acquire_slot(self) -> None:
        with self._lock:
            self._active_actions += 1

    def release_slot(self) -> None:
        with self._lock:
            self._active_actions = max(0, self._active_actions - 1)

    def record_success(self, task_id: str) -> None:
        with self._lock:
            self._violation_counts[task_id] = 0

    def record_violation(self, task_id: str, reason: str, control_plane: Any = None) -> bool:
        """
        Increment consecutive violation counter for a task.
        If threshold is reached, trip the Circuit Breaker and pause the task.
        Returns True if circuit breaker tripped.
        """
        pol = self.get_policy()
        if not pol["circuit_breaker_enabled"]:
            return False
        with self._lock:
            cnt = self._violation_counts.get(task_id, 0) + 1
            self._violation_counts[task_id] = cnt
            threshold = pol["circuit_breaker_threshold"]

        if cnt >= threshold:
            msg = (
                f"自动熔断触发 (Circuit Breaker): 任务连续触发 {cnt} 次安全违规拦截 "
                f"(阈值={threshold})，最新原因: {reason}"
            )
            if control_plane is not None:
                try:
                    control_plane.set_task_status(
                        task_id,
                        TaskStatus.PAUSED,
                        reason=msg,
                        actor="resource_governor",
                    )
                except Exception:
                    pass
            self.store.record_audit(
                task_id=task_id,
                actor="resource_governor",
                event_type="circuit_breaker_tripped",
                payload={"consecutive_violations": cnt, "threshold": threshold, "reason": reason},
            )
            return True
        return False

    def emergency_stop_all(
        self,
        control_plane: Any,
        proxy: Any = None,
        channel_router: Any = None,
        active: bool = True,
    ) -> dict[str, Any]:
        """Activate or release the Global Emergency Kill-Switch across control plane, proxy, and all managed nodes."""
        self.update_policy({"emergency_stopped": active})
        paused_tasks: list[str] = []
        frozen_nodes: list[str] = []
        if proxy is not None:
            proxy.configure({"egress_frozen": active})
        if channel_router is not None and hasattr(channel_router, "freeze_all_nodes"):
            frozen_nodes = channel_router.freeze_all_nodes(frozen=active)
        if active:
            for t in control_plane.list_tasks():
                if t["status"] == TaskStatus.RUNNING.value:
                    control_plane.set_task_status(
                        t["task_id"],
                        TaskStatus.PAUSED,
                        reason="全局紧急制动 (Emergency Kill-Switch) 已触发，任务已冻结。",
                        actor="emergency_kill_switch",
                    )
                    paused_tasks.append(t["task_id"])
            self.store.record_audit(
                task_id="global_system",
                actor="emergency_kill_switch",
                event_type="emergency_stop_activated",
                payload={"paused_tasks": paused_tasks, "frozen_nodes": frozen_nodes},
            )
        else:
            self.store.record_audit(
                task_id="global_system",
                actor="emergency_kill_switch",
                event_type="emergency_stop_released",
                payload={"unfrozen_nodes": frozen_nodes},
            )
        return {
            "emergency_stopped": active,
            "paused_tasks": paused_tasks,
            "frozen_nodes": frozen_nodes,
            "policy": self.get_policy(),
        }
