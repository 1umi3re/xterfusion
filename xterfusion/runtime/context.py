"""Three-layer Context Governance: graph distillation, hot/cold compression, trace search, and transfer briefs (§4.4)."""

from __future__ import annotations

import json
import time
from typing import Any

from xterfusion.graphs.exploration_graph import ExplorationGraph
from xterfusion.models import (
    ExplorationNodeType,
    NodeStatus,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


class ContextGovernor:
    """Keeps LLM contexts concise, change-driven, and cross-worker searchable."""

    def __init__(
        self,
        store: StateStore,
        exploration_graph: ExplorationGraph,
        debounce_sec: float = 0.05,
    ) -> None:
        self.store = store
        self.exploration_graph = exploration_graph
        self.debounce_sec = debounce_sec
        self._last_change_ts: dict[str, float] = {}
        self._last_wakeup_revision: dict[str, int] = {}
        self._revision: dict[str, int] = {}

    def mark_graph_changed(self, task_id: str) -> int:
        rev = self._revision.get(task_id, 0) + 1
        self._revision[task_id] = rev
        self._last_change_ts[task_id] = time.monotonic()
        return rev

    def should_wake_planner(self, task_id: str, force: bool = False) -> bool:
        """Change-driven wakeup with short debounce coalescing (§4.4)."""
        if force:
            self._last_wakeup_revision[task_id] = self._revision.get(task_id, 0)
            return True
        current_rev = self._revision.get(task_id, 0)
        last_rev = self._last_wakeup_revision.get(task_id, -1)
        if current_rev <= last_rev:
            return False
        elapsed = time.monotonic() - self._last_change_ts.get(task_id, 0.0)
        if elapsed < self.debounce_sec:
            return False
        self._last_wakeup_revision[task_id] = current_rev
        return True

    def distill_graph_for_planner(self, task_id: str) -> list[dict[str, Any]]:
        """Layer 1: Distilled view — only id, type, title, summary, status, and linked assets."""
        nodes = self.exploration_graph.list_nodes(task_id)
        distilled: list[dict[str, Any]] = []
        for n in nodes:
            if n.status == NodeStatus.COMPRESSED:
                continue
            anchors = self.exploration_graph.get_node_anchor_asset_ids(n.node_id)
            distilled.append(
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "title": n.title,
                    "summary": n.summary[:240],
                    "status": n.status.value,
                    "linked_assets": anchors,
                    "fact_tags": n.payload.get("fact_tags", []),
                }
            )
        return distilled

    def compress_cold_nodes(
        self,
        task_id: str,
        hot_keep_count: int = 8,
        min_cold_batch: int = 3,
    ) -> dict[str, Any]:
        """Layer 2: Compress older, unreferenced FACT nodes into a compact SUMMARY node (§4.4)."""
        facts = [
            n
            for n in self.exploration_graph.list_nodes(task_id, node_type=ExplorationNodeType.FACT)
            if n.status not in (NodeStatus.COMPRESSED, NodeStatus.CANCELLED)
        ]
        if len(facts) <= hot_keep_count:
            return {"compressed_count": 0, "summary_node_id": ""}

        candidates = facts[:-hot_keep_count]
        cold_nodes = [n for n in candidates if n.access_count == 0]
        if len(cold_nodes) < min_cold_batch:
            return {"compressed_count": 0, "summary_node_id": ""}

        bullet_lines = [f"- [{n.node_id}] {n.title}: {n.summary}" for n in cold_nodes]
        combined_summary = f"Compressed {len(cold_nodes)} cold facts:\n" + "\n".join(bullet_lines)
        all_anchors: list[str] = []
        all_tags: list[str] = []
        for n in cold_nodes:
            all_anchors.extend(self.exploration_graph.get_node_anchor_asset_ids(n.node_id))
            all_tags.extend(n.payload.get("fact_tags", []))

        summary_node = self.exploration_graph.add_node(
            task_id=task_id,
            node_type=ExplorationNodeType.SUMMARY,
            title=f"Cold Facts Summary ({len(cold_nodes)} nodes)",
            summary=combined_summary[:1500],
            created_by="context_governor",
            status=NodeStatus.COMPLETED,
            payload={
                "compressed_node_ids": [n.node_id for n in cold_nodes],
                "fact_tags": sorted(set(all_tags)),
            },
            anchor_asset_ids=sorted(set(all_anchors)),
        )

        for n in cold_nodes:
            self.exploration_graph.update_status(
                n.node_id, NodeStatus.COMPRESSED, actor="context_governor"
            )
            self.exploration_graph.link_edge(
                task_id, n.node_id, summary_node.node_id, "compressed_into"
            )

        return {
            "compressed_count": len(cold_nodes),
            "summary_node_id": summary_node.node_id,
        }

    def record_worker_trace(
        self,
        task_id: str,
        intent_id: str,
        worker_id: str,
        step_index: int,
        summary: str,
        content: str,
    ) -> str:
        trace_id = new_id("trc")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO worker_traces
                (trace_id, task_id, intent_id, worker_id, step_index, summary, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (trace_id, task_id, intent_id, worker_id, step_index, summary, content, utc_now_iso()),
            )
        return trace_id

    def search_peer_traces(
        self,
        task_id: str,
        exclude_worker_id: str,
        query: str = "",
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Cross-worker intermediate trace search — automatically excludes self (§4.4)."""
        if query.strip():
            like = f"%{query.strip()}%"
            return self.store.fetchall(
                """
                SELECT trace_id, intent_id, worker_id, step_index, summary, content, created_at
                FROM worker_traces
                WHERE task_id = ? AND worker_id != ?
                  AND (summary LIKE ? OR content LIKE ?)
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (task_id, exclude_worker_id, like, like, limit),
            )
        return self.store.fetchall(
            """
            SELECT trace_id, intent_id, worker_id, step_index, summary, content, created_at
            FROM worker_traces
            WHERE task_id = ? AND worker_id != ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (task_id, exclude_worker_id, limit),
        )

    def save_transfer_brief(
        self,
        source_task_id: str,
        target_signature: str,
        entry_points: list[str],
        techniques: list[str],
        caveats: list[str],
    ) -> str:
        """Persist a similar-task transfer brief (search directions & caveats only, never conclusions)."""
        brief_id = new_id("brf")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO transfer_briefs
                (brief_id, source_task_id, target_signature, entry_points_json,
                 techniques_json, caveats_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    brief_id,
                    source_task_id,
                    target_signature.lower(),
                    json.dumps(entry_points, ensure_ascii=False),
                    json.dumps(techniques, ensure_ascii=False),
                    json.dumps(caveats, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
        return brief_id

    def get_transfer_briefs(self, target_signature: str, limit: int = 3) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            """
            SELECT * FROM transfer_briefs
            WHERE target_signature LIKE ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (f"%{target_signature.lower()}%", limit),
        )
        briefs = []
        for r in rows:
            briefs.append(
                {
                    "brief_id": r["brief_id"],
                    "source_task_id": r["source_task_id"],
                    "target_signature": r["target_signature"],
                    "entry_points": json.loads(r["entry_points_json"]),
                    "techniques": json.loads(r["techniques_json"]),
                    "caveats": json.loads(r["caveats_json"]),
                    "verify_first": True,
                    "note": "Directions only — verify every lead independently before treating as fact.",
                }
            )
        return briefs

    @staticmethod
    def build_handoff_summary(
        intent_id: str,
        worker_id: str,
        completed_steps: list[str],
        open_leads: list[str],
        fact_ids: list[str],
        max_lines: int = 150,
    ) -> str:
        """Generate <=150-line state handoff summary when context hits 85% threshold (§2.1)."""
        lines = [
            f"# Handoff Summary (intent={intent_id}, worker={worker_id})",
            "## Completed Steps",
            *[f"- {s}" for s in completed_steps],
            "## Persisted Fact IDs",
            *[f"- {fid}" for fid in fact_ids],
            "## Remaining Leads (Verify First)",
            *[f"- {lead}" for lead in open_leads],
        ]
        return "\n".join(lines[:max_lines])
