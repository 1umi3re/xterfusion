"""Control Plane: task lifecycle, explicit stop states, and 3-action Human-in-the-Loop (§2.3, §4.1)."""

from __future__ import annotations

import json
from typing import Any

from xterfusion.control.approval import ApprovalEngine
from xterfusion.control.budget import BudgetManager
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.graphs.coverage import default_asset_in_scope
from xterfusion.models import (
    ActionStatus,
    ApprovalStatus,
    ScopePolicy,
    TaskStatus,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


class ControlPlane:
    """Manages task lifecycle, authorization scope, human Observe/Steer/Approve, and safe stopping."""

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph,
        exploration_graph: ExplorationGraph,
        coverage: CoverageCalculator,
        approval_engine: ApprovalEngine,
        budget_manager: BudgetManager,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.coverage = coverage
        self.approval_engine = approval_engine
        self.budget_manager = budget_manager
        self.notifier: Any = None

    def create_task(
        self,
        name: str,
        raw_goal: str,
        scope: ScopePolicy,
        task_id: str | None = None,
        budget_limits: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        tid = task_id or new_id("task")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tasks
                (task_id, name, raw_goal, parsed_goal_json, scope_json, status, created_at, updated_at)
                VALUES (?, ?, ?, '{}', ?, ?, ?, ?)
                """,
                (
                    tid,
                    name,
                    raw_goal,
                    json.dumps(scope.to_dict(), ensure_ascii=False),
                    TaskStatus.PENDING.value,
                    now,
                    now,
                ),
            )
        if budget_limits:
            try:
                from xterfusion.control.budget import BudgetLimits

                defaults = self.budget_manager.limits()
                resolved = BudgetLimits(
                    max_actions=int(budget_limits.get("max_actions", defaults.max_actions)),
                    max_wall_time_sec=float(
                        budget_limits.get("max_wall_time_sec", defaults.max_wall_time_sec)
                    ),
                    max_tokens_total=int(
                        budget_limits.get("max_tokens_total", defaults.max_tokens_total)
                    ),
                    max_cost_usd=float(budget_limits.get("max_cost_usd", defaults.max_cost_usd)),
                    max_llm_calls=int(
                        budget_limits.get("max_llm_calls", defaults.max_llm_calls)
                    ),
                    max_transient_retries=int(
                        budget_limits.get(
                            "max_transient_retries", defaults.max_transient_retries
                        )
                    ),
                )
                self.budget_manager.ensure_task(tid, limits=resolved)
            except Exception:
                pass
        self.store.record_audit(
            task_id=tid,
            actor="control_plane",
            event_type="task_created",
            payload={"name": name, "scope": scope.to_dict()},
        )
        return self.get_task(tid)  # type: ignore[return-value]

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        if not row:
            return None
        row["scope"] = ScopePolicy.from_dict(json.loads(row.pop("scope_json")))
        row["parsed_goal"] = json.loads(row.pop("parsed_goal_json"))
        return row

    def list_tasks(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT task_id FROM tasks ORDER BY created_at DESC")
        return [self.get_task(r["task_id"]) for r in rows if self.get_task(r["task_id"])]  # type: ignore[misc]

    def set_parsed_goal(self, task_id: str, parsed_goal: dict[str, Any], refined_scope: ScopePolicy | None = None) -> None:
        now = utc_now_iso()
        with self.store.transaction() as conn:
            if refined_scope is not None:
                conn.execute(
                    """
                    UPDATE tasks
                    SET parsed_goal_json = ?, scope_json = ?, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (
                        json.dumps(parsed_goal, ensure_ascii=False),
                        json.dumps(refined_scope.to_dict(), ensure_ascii=False),
                        now,
                        task_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE tasks
                    SET parsed_goal_json = ?, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (json.dumps(parsed_goal, ensure_ascii=False), now, task_id),
                )

    def set_task_status(
        self,
        task_id: str,
        status: TaskStatus,
        reason: str = "",
        actor: str = "control_plane",
    ) -> dict[str, Any]:
        if status == TaskStatus.COMPLETED:
            try:
                policy = self.store.fetchone(
                    "SELECT cleanup_enforced FROM resource_policies LIMIT 1"
                )
                if policy is not None and bool(policy.get("cleanup_enforced")):
                    from xterfusion.control.cleanup import CleanupLedger

                    open_count = CleanupLedger(self.store).open_count(task_id)
                    if open_count:
                        prefix = (
                            f"cleanup_required: {open_count} open cleanup item(s); "
                            "record or waive before completion."
                        )
                        reason = f"{prefix} {reason}".strip()
                        status = TaskStatus.STOPPED
            except Exception:  # noqa: BLE001 - gate must never break status handling
                pass
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE tasks
                SET status = ?, stop_reason = CASE WHEN ? != '' THEN ? ELSE stop_reason END,
                    updated_at = ?
                WHERE task_id = ?
                """,
                (status.value, reason, reason, now, task_id),
            )
        self.store.record_audit(
            task_id=task_id,
            actor=actor,
            event_type="task_status_changed",
            payload={"status": status.value, "reason": reason},
        )
        if status.value in ("completed", "failed", "stopped"):
            from xterfusion.notify.hooks import emit_safe

            emit_safe(
                getattr(self, "notifier", None),
                event_type=f"task.{status.value}",
                severity="medium" if status.value == "completed" else "high",
                title=f"任务{status.value}：{task_id}",
                summary=reason[:500],
                payload={"task_id": task_id, "status": status.value, "reason": reason},
                task_id=task_id,
                dedupe_key=f"task:{task_id}:{status.value}",
            )
        return self.get_task(task_id)  # type: ignore[return-value]

    def is_execution_allowed(self, task_id: str) -> tuple[bool, str]:
        """Release gate (§6): stopped/stopping/unknown_remote tasks may never authorize new actions."""
        task = self.get_task(task_id)
        if task is None:
            return False, f"Unknown task_id: {task_id}"
        status = TaskStatus(task["status"])
        if status in (
            TaskStatus.STOPPING,
            TaskStatus.STOPPED,
            TaskStatus.UNKNOWN_REMOTE,
            TaskStatus.PAUSED,
            TaskStatus.FAILED,
        ):
            return False, f"Task {task_id} is in state '{status.value}'; new actions are forbidden."
        ok, reason = self.budget_manager.check_budget_available(task_id)
        if not ok:
            return False, reason
        return True, "Task active."

    def request_stop(
        self,
        task_id: str,
        reason: str = "Requested by operator",
        actor: str = "human_operator",
    ) -> dict[str, Any]:
        """Explicit stop state machine: unknown remote actions prevent claiming clean STOPPED (§6)."""
        self.set_task_status(task_id, TaskStatus.STOPPING, reason=reason, actor=actor)

        unknown_actions = self.store.fetchall(
            "SELECT action_id FROM actions WHERE task_id = ? AND status = ?",
            (task_id, ActionStatus.UNKNOWN.value),
        )
        unknown_collabs = self.store.fetchall(
            "SELECT job_id FROM collab_jobs WHERE task_id = ? AND (status = 'unknown' OR error_class = 'unknown_result')",
            (task_id,),
        )
        if unknown_actions or unknown_collabs:
            return self.set_task_status(
                task_id,
                TaskStatus.UNKNOWN_REMOTE,
                reason=(
                    f"{reason} (Unresolved remote state: {len(unknown_actions)} actions, "
                    f"{len(unknown_collabs)} collab jobs)"
                ),
                actor="control_plane",
            )
        return self.set_task_status(task_id, TaskStatus.STOPPED, reason=reason, actor="control_plane")

    # --- Human-in-the-Loop Action 1: Observe ---
    def observe(self, task_id: str) -> dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        scope: ScopePolicy = task["scope"]
        exp_snap = self.exploration_graph.snapshot(task_id)
        anchored_ids = {a["asset_id"] for a in exp_snap["anchors"]}
        scoped_records = [
            a
            for a in self.asset_graph.list_assets()
            if a.asset_id in anchored_ids or default_asset_in_scope(a, scope)
        ]
        scoped_id_set = {a.asset_id for a in scoped_records}
        full_asset_snap = self.asset_graph.snapshot()
        scoped_assets = [
            a
            for a in full_asset_snap["assets"]
            if a["asset_id"] in scoped_id_set
        ]
        scoped_relations = [
            rel
            for rel in full_asset_snap["relations"]
            if rel["parent_asset_id"] in scoped_id_set and rel["child_asset_id"] in scoped_id_set
        ]
        task_asset_graph = {
            "version": full_asset_snap["version"],
            "asset_count": len(scoped_assets),
            "assets": scoped_assets,
            "relations": scoped_relations,
        }
        return {
            "task": {
                "task_id": task["task_id"],
                "name": task["name"],
                "raw_goal": task["raw_goal"],
                "parsed_goal": task["parsed_goal"],
                "status": task["status"],
                "stop_reason": task["stop_reason"],
                "scope": scope.to_dict(),
                "created_at": task["created_at"],
                "updated_at": task["updated_at"],
            },
            "coverage": self.coverage.compute_coverage(task_id, scope),
            "structural_metrics": self.coverage.compute_structural_metrics(task_id, scope),
            "budget": self.budget_manager.get_summary(task_id),
            "pending_approvals": self.approval_engine.list_approvals(
                task_id=task_id, status=ApprovalStatus.PENDING
            ),
            "asset_graph": task_asset_graph,
            "exploration_graph": exp_snap,
            "recent_audit_events": self.store.get_audit_events(task_id, limit=80),
            "human_hints": self.list_hints(task_id),
            "planner_todos": self._list_todos(task_id),
            "actions": self._list_actions(task_id),
            "worker_traces": self._list_traces(task_id),
            "http_traffic": self._list_http_traffic(task_id),
            "all_approvals": self.approval_engine.list_approvals(task_id=task_id),
        }

    def delete_task(self, task_id: str) -> bool:
        task = self.get_task(task_id)
        if task is None:
            return False
        with self.store.transaction() as conn:
            # Note: audit_events is an immutable append-only SHA-256 hash chain and must never be deleted
            for tbl in (
                "anchors",
                "exploration_edges",
                "exploration_nodes",
                "planner_todos",
                "approvals",
                "actions",
                "evidence",
                "worker_traces",
                "budget_ledger",
                "task_budgets",
                "human_hints",
                "collab_jobs",
                "reconciliation_records",
                "checkpoints",
            ):
                conn.execute(f"DELETE FROM {tbl} WHERE task_id = ?", (task_id,))
            conn.execute("DELETE FROM tasks WHERE task_id = ?", (task_id,))
        self.store.record_audit(
            task_id=task_id,
            actor="control_plane",
            event_type="task_deleted",
            payload={"name": task.get("name", ""), "deleted_task_id": task_id},
        )
        return True

    def _list_traces(self, task_id: str, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            """
            SELECT trace_id, task_id, intent_id, worker_id, step_index, summary, content, created_at
            FROM worker_traces
            WHERE task_id = ?
            ORDER BY created_at ASC, rowid ASC
            LIMIT ?
            """,
            (task_id, limit),
        )
        for r in rows:
            raw_c = r.get("content", "")
            parsed_c = None
            if isinstance(raw_c, str) and raw_c.strip().startswith("{"):
                try:
                    parsed_c = json.loads(raw_c)
                except json.JSONDecodeError:
                    parsed_c = None
            r["parsed"] = parsed_c
            if isinstance(parsed_c, dict) and parsed_c.get("trace_type"):
                r["trace_type"] = parsed_c["trace_type"]
            elif str(r.get("summary", "")).startswith("[thinking]"):
                r["trace_type"] = "thinking"
            elif str(r.get("summary", "")).startswith("[tool_result]"):
                r["trace_type"] = "tool_result"
            else:
                r["trace_type"] = "tool_use"
        return rows

    def _list_http_traffic(self, task_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql = """
            SELECT a.action_id, a.task_id, a.intent_id, a.worker_id, a.tool_name,
                   a.target, a.port, a.params_json, a.rationale, a.status,
                   a.stdout, a.evidence_hash, a.duration_ms, a.created_at,
                   t.name AS task_name
            FROM actions a
            LEFT JOIN tasks t ON a.task_id = t.task_id
            WHERE a.tool_name = 'http_probe'
        """
        params: list[Any] = []
        if task_id:
            sql += " AND a.task_id = ?"
            params.append(task_id)
        sql += " ORDER BY a.created_at DESC, a.rowid DESC LIMIT ?"
        params.append(limit)
        rows = self.store.fetchall(sql, tuple(params))
        traffic: list[dict[str, Any]] = []
        for r in rows:
            req_params = {}
            try:
                req_params = json.loads(r["params_json"]) if r["params_json"] else {}
            except json.JSONDecodeError:
                req_params = {}
            resp_obj: dict[str, Any] = {}
            if r["stdout"]:
                try:
                    resp_obj = json.loads(r["stdout"])
                except json.JSONDecodeError:
                    resp_obj = {}
            method = str(resp_obj.get("method") or req_params.get("method", "GET")).upper()
            path = str(req_params.get("path", "/"))
            from xterfusion.control.scope import extract_host_port

            parsed_host, parsed_port = extract_host_port(str(r["target"]), r["port"])
            eff_port = parsed_port or r["port"]
            port_part = f":{eff_port}" if eff_port else ""
            if str(r["target"]).startswith(("http://", "https://")):
                fallback_url = str(r["target"])
            else:
                fallback_url = f"http://{parsed_host}{port_part}{path}"
            url = str(resp_obj.get("url") or fallback_url)
            headers = resp_obj.get("headers") if isinstance(resp_obj.get("headers"), dict) else {}
            ctype = "text/plain"
            for hk, hv in headers.items():
                if hk.lower() == "content-type":
                    ctype = str(hv).split(";")[0].strip()
                    break
            body_text = str(resp_obj.get("body", ""))
            traffic.append(
                {
                    "action_id": r["action_id"],
                    "task_id": r["task_id"],
                    "task_name": r["task_name"] or r["task_id"],
                    "intent_id": r["intent_id"],
                    "worker_id": r["worker_id"],
                    "host": f"{parsed_host}{port_part}",
                    "target": r["target"],
                    "port": r["port"],
                    "method": method,
                    "path": path,
                    "url": url,
                    "final_url": str(resp_obj.get("final_url", url)),
                    "status_code": int(resp_obj.get("status_code", 0)),
                    "action_status": r["status"],
                    "content_type": ctype,
                    "response_bytes": len(body_text.encode("utf-8")),
                    "duration_ms": int(r["duration_ms"] or 0),
                    "rationale": r["rationale"],
                    "request_params": req_params,
                    "response_headers": headers,
                    "set_cookies": resp_obj.get("set_cookies", {}),
                    "active_cookies": resp_obj.get("active_cookies", {}),
                    "redirect_chain": resp_obj.get("redirect_chain", []),
                    "surface": resp_obj.get("surface", {}),
                    "body_preview": body_text[:2000],
                    "evidence_hash": r["evidence_hash"],
                    "created_at": r["created_at"],
                }
            )
        # Also merge direct proxy_traffic records (including proxy-blocked requests)
        p_sql = """
            SELECT p.*, t.name AS task_name
            FROM proxy_traffic p
            LEFT JOIN tasks t ON p.task_id = t.task_id
            WHERE 1=1
        """
        p_params: list[Any] = []
        if task_id:
            p_sql += " AND p.task_id = ?"
            p_params.append(task_id)
        p_sql += " ORDER BY p.created_at DESC, p.rowid DESC LIMIT ?"
        p_params.append(limit)
        p_rows = self.store.fetchall(p_sql, tuple(p_params))
        seen_action_ids = {t["action_id"] for t in traffic if t.get("action_id")}
        for pr in p_rows:
            if pr["action_id"] and pr["action_id"] in seen_action_ids and not pr["blocked"]:
                continue
            traffic.append(
                {
                    "action_id": pr["traffic_id"],
                    "task_id": pr["task_id"],
                    "task_name": pr["task_name"] or (pr["task_id"] or "Global Proxy :8788"),
                    "intent_id": "proxy",
                    "worker_id": pr["source"],
                    "host": pr["host"],
                    "target": pr["host"],
                    "port": pr["port"],
                    "method": pr["method"],
                    "path": pr["path"],
                    "url": pr["url"],
                    "final_url": pr["url"],
                    "status_code": int(pr["status_code"]),
                    "action_status": "blocked" if pr["blocked"] else "succeeded",
                    "blocked": bool(pr["blocked"]),
                    "block_reason": pr["block_reason"],
                    "matched_rule_id": pr["matched_rule_id"],
                    "source": pr["source"],
                    "content_type": pr["content_type"],
                    "response_bytes": int(pr["response_bytes"]),
                    "duration_ms": int(pr["duration_ms"]),
                    "rationale": pr["block_reason"] if pr["blocked"] else f"Recorded via {pr['source']}",
                    "request_params": {
                        "headers": json.loads(pr["request_headers_json"] or "{}"),
                        "body": pr["request_body_preview"],
                    },
                    "response_headers": json.loads(pr["response_headers_json"] or "{}"),
                    "set_cookies": {},
                    "active_cookies": {},
                    "redirect_chain": [],
                    "surface": {},
                    "body_preview": pr["response_body_preview"],
                    "evidence_hash": pr["evidence_hash"],
                    "created_at": pr["created_at"],
                }
            )
        traffic.sort(key=lambda x: x["created_at"], reverse=True)
        return traffic[:limit]

    def global_overview(self) -> dict[str, Any]:
        """Compute cross-task dashboard, findings, traffic, token usage, and activity stream."""
        tasks = self.list_tasks()
        running_cnt = sum(1 for t in tasks if t["status"] == TaskStatus.RUNNING.value)
        paused_cnt = sum(1 for t in tasks if t["status"] == TaskStatus.PAUSED.value)
        completed_cnt = sum(1 for t in tasks if t["status"] == TaskStatus.COMPLETED.value)

        # Global findings across all tasks
        f_rows = self.store.fetchall(
            """
            SELECT n.*, t.name AS task_name
            FROM exploration_nodes n
            LEFT JOIN tasks t ON n.task_id = t.task_id
            WHERE n.node_type = 'finding'
            ORDER BY n.created_at DESC, n.rowid DESC
            """
        )
        all_findings: list[dict[str, Any]] = []
        high_cnt = 0
        med_cnt = 0
        low_cnt = 0
        tasks_with_findings: set[str] = set()
        for r in f_rows:
            payload = json.loads(r["payload_json"]) if r["payload_json"] else {}
            ev = json.loads(r["evidence_json"]) if r["evidence_json"] else None
            sev = str(payload.get("severity", "")).lower()
            if sev not in ("high", "medium", "low"):
                sev = "high" if payload.get("captured_flag") or r["status"] == "verified" else "medium"
            vtype = str(payload.get("vuln_type", ""))
            if not vtype:
                title_l = r["title"].lower()
                if "sql" in title_l:
                    vtype = "SQL Injection"
                elif "idor" in title_l:
                    vtype = "IDOR"
                elif "ssti" in title_l or "jinja" in title_l:
                    vtype = "SSTI"
                elif "xxe" in title_l:
                    vtype = "XXE"
                elif "lfi" in title_l or "upload" in title_l:
                    vtype = "File Upload / LFI"
                elif ".env" in title_l or "secret" in title_l:
                    vtype = "Exposed Secrets"
                else:
                    vtype = "Security Exposure"
            if sev == "high":
                high_cnt += 1
            elif sev == "medium":
                med_cnt += 1
            else:
                low_cnt += 1
            tasks_with_findings.add(r["task_id"])
            all_findings.append(
                {
                    "node_id": r["node_id"],
                    "task_id": r["task_id"],
                    "task_name": r["task_name"] or r["task_id"],
                    "title": r["title"],
                    "summary": r["summary"],
                    "status": r["status"],
                    "severity": sev,
                    "vuln_type": vtype,
                    "captured_flag": payload.get("captured_flag", ""),
                    "url": payload.get("url", ""),
                    "verification_probe": payload.get("verification_probe"),
                    "evidence": ev,
                    "created_by": r["created_by"],
                    "created_at": r["created_at"],
                }
            )

        # Global assets summary
        assets = self.asset_graph.list_assets()
        asset_counts: dict[str, int] = {}
        for a in assets:
            asset_counts[a.asset_type.value] = asset_counts.get(a.asset_type.value, 0) + 1
        ent_cnt = self.store.fetchone("SELECT COUNT(*) AS c FROM enterprises")

        # Global traffic
        traffic = self._list_http_traffic(task_id=None, limit=250)

        # Global token & cost usage
        b_row = self.store.fetchone(
            """
            SELECT COALESCE(SUM(tokens_in), 0) AS tin,
                   COALESCE(SUM(tokens_out), 0) AS tout,
                   COALESCE(SUM(cost_usd), 0.0) AS cost
            FROM budget_ledger
            """
        )
        by_task_rows = self.store.fetchall(
            """
            SELECT b.task_id, t.name AS task_name,
                   COALESCE(SUM(b.tokens_in), 0) AS tokens_in,
                   COALESCE(SUM(b.tokens_out), 0) AS tokens_out,
                   COALESCE(SUM(b.cost_usd), 0.0) AS cost_usd
            FROM budget_ledger b
            LEFT JOIN tasks t ON b.task_id = t.task_id
            GROUP BY b.task_id
            ORDER BY MAX(b.created_at) DESC
            LIMIT 16
            """
        )

        # Activity stream (recent traces + audit events)
        tr_rows = self.store.fetchall(
            """
            SELECT w.*, t.name AS task_name
            FROM worker_traces w
            LEFT JOIN tasks t ON w.task_id = t.task_id
            ORDER BY w.created_at DESC, w.rowid DESC
            LIMIT 80
            """
        )
        activity_stream: list[dict[str, Any]] = []
        for tr in tr_rows:
            s = str(tr["summary"])
            kind = "tool_result"
            if s.startswith("[thinking]"):
                kind = "thinking"
            elif s.startswith("[tool_result]"):
                kind = "tool_result"
            elif "finding" in s.lower() or "flag" in s.lower():
                kind = "result"
            else:
                kind = "tool_use"
            activity_stream.append(
                {
                    "id": tr["trace_id"],
                    "task_id": tr["task_id"],
                    "task_name": tr["task_name"] or tr["task_id"],
                    "actor": tr["worker_id"],
                    "kind": kind,
                    "summary": s,
                    "created_at": tr["created_at"],
                }
            )

        return {
            "tasks_summary": {
                "total": len(tasks),
                "running": running_cnt,
                "paused": paused_cnt,
                "completed": completed_cnt,
            },
            "findings_summary": {
                "total": len(all_findings),
                "high": high_cnt,
                "medium": med_cnt,
                "low": low_cnt,
                "tasks_count": len(tasks_with_findings),
            },
            "assets_summary": {
                "total": len(assets),
                "enterprises": int(ent_cnt["c"]) if ent_cnt else 0,
                "by_type": asset_counts,
            },
            "traffic_summary": {
                "total": len(traffic),
                "recording": True,
            },
            "token_summary": {
                "tokens_in": int(b_row["tin"]) if b_row else 0,
                "tokens_out": int(b_row["tout"]) if b_row else 0,
                "total_tokens": (int(b_row["tin"]) + int(b_row["tout"])) if b_row else 0,
                "cost_usd": round(float(b_row["cost"]) if b_row else 0.0, 6),
                "by_task": by_task_rows,
            },
            "findings": all_findings,
            "traffic": traffic[:120],
            "activity_stream": activity_stream,
        }

    def _list_todos(self, task_id: str) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT * FROM planner_todos WHERE task_id = ? ORDER BY created_at ASC, rowid ASC",
            (task_id,),
        )
        out = []
        for r in rows:
            out.append(
                {
                    "todo_id": r["todo_id"],
                    "title": r["title"],
                    "description": r["description"],
                    "depends_on": json.loads(r["depends_on_json"]),
                    "required_facts": json.loads(r["required_facts_json"]),
                    "target_hint": r["target_hint"],
                    "status": r["status"],
                    "dispatched_intent_id": r["dispatched_intent_id"],
                    "updated_at": r["updated_at"],
                }
            )
        return out

    def _list_actions(self, task_id: str, limit: int = 80) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            """
            SELECT action_id, intent_id, worker_id, tool_name, target, port, status,
                   approval_id, exit_code, evidence_hash, duration_ms, reason,
                   created_at, updated_at
            FROM actions
            WHERE task_id = ?
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
            """,
            (task_id, limit),
        )
        return rows

    # --- Human-in-the-Loop Action 2: Steer ---
    def steer(
        self,
        task_id: str,
        hint_text: str,
        author: str = "human_operator",
    ) -> dict[str, Any]:
        hint_id = new_id("hint")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO human_hints (hint_id, task_id, author, hint_text, consumed, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (hint_id, task_id, author, hint_text, now),
            )
        self.store.record_audit(
            task_id=task_id,
            actor=author,
            event_type="human_steer_hint",
            payload={"hint_id": hint_id, "hint_text": hint_text},
        )
        return {
            "hint_id": hint_id,
            "task_id": task_id,
            "author": author,
            "hint_text": hint_text,
            "consumed": False,
            "created_at": now,
        }

    def list_hints(self, task_id: str, unconsumed_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM human_hints WHERE task_id = ?"
        if unconsumed_only:
            sql += " AND consumed = 0"
        sql += " ORDER BY created_at ASC"
        rows = self.store.fetchall(sql, (task_id,))
        for r in rows:
            r["consumed"] = bool(r["consumed"])
        return rows

    def mark_hints_consumed(self, hint_ids: list[str]) -> None:
        if not hint_ids:
            return
        with self.store.transaction() as conn:
            for hid in hint_ids:
                conn.execute("UPDATE human_hints SET consumed = 1 WHERE hint_id = ?", (hid,))

    # --- Human-in-the-Loop Action 3: Approve / Reject ---
    def decide_approval(
        self,
        approval_id: str,
        approve: bool,
        decided_by: str = "human_operator",
        note: str = "",
        mode: str = "",
        edited_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.approval_engine.decide(
            approval_id=approval_id,
            approve=approve,
            decided_by=decided_by,
            note=note,
            mode=mode,
            edited_params=edited_params,
        )
