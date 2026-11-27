"""Per-task Exploration Graph with mandatory evidence validation, lineage, and anchors (§4.2, §4.3)."""

from __future__ import annotations

import json
from typing import Any

from xterfusion.models import (
    EvidenceMeta,
    ExplorationNode,
    ExplorationNodeType,
    NodeStatus,
    ValidationError,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


class ExplorationGraph:
    """Task-scoped graph of Goals, Intents, Facts, Findings, SummaryNodes, Lineage, and Anchors."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    def add_node(
        self,
        task_id: str,
        node_type: ExplorationNodeType,
        title: str,
        summary: str,
        created_by: str,
        status: NodeStatus | None = None,
        payload: dict[str, Any] | None = None,
        evidence: EvidenceMeta | None = None,
        parent_node_ids: list[str] | None = None,
        edge_type: str = "derived_from",
        anchor_asset_ids: list[str] | None = None,
        anchor_type: str = "tested",
    ) -> ExplorationNode:
        """Create an exploration node while enforcing evidence and role invariants."""
        if node_type == ExplorationNodeType.FINDING:
            # Workers / planners cannot self-certify a Finding as VERIFIED (§4.3)
            if status is None:
                status = NodeStatus.CANDIDATE
            elif status == NodeStatus.VERIFIED and not created_by.startswith("verifier"):
                raise ValidationError(
                    "Workers cannot self-mark Findings as VERIFIED; submit as CANDIDATE for Independent Verifier."
                )
        elif status is None:
            status = NodeStatus.OPEN

        require_exclusion = status in (NodeStatus.EXCLUDED, NodeStatus.DISPROVED)
        if node_type in (ExplorationNodeType.FACT, ExplorationNodeType.FINDING):
            if evidence is None:
                raise ValidationError(
                    f"{node_type.value} node requires mandatory EvidenceMeta (source, strength, confidence, invalidation_conditions)."
                )
            evidence.validate(require_exclusion_basis=require_exclusion)
        elif require_exclusion:
            if evidence is None:
                raise ValidationError("Excluded/disproved status requires EvidenceMeta with basis.")
            evidence.validate(require_exclusion_basis=True)

        node_id = new_id(node_type.value[:3])
        now = utc_now_iso()
        payload_data = payload or {}
        evidence_json = json.dumps(evidence.to_dict(), ensure_ascii=False) if evidence else None

        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO exploration_nodes
                (node_id, task_id, node_type, title, summary, status, payload_json,
                 evidence_json, created_by, access_count, last_accessed_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    node_id,
                    task_id,
                    node_type.value,
                    title,
                    summary,
                    status.value,
                    json.dumps(payload_data, ensure_ascii=False),
                    evidence_json,
                    created_by,
                    now,
                    now,
                    now,
                ),
            )
            for pid in parent_node_ids or []:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO exploration_edges
                    (edge_id, task_id, src_node_id, dst_node_id, edge_type, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (new_id("edg"), task_id, pid, node_id, edge_type, now),
                )
            for aid in anchor_asset_ids or []:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO anchors
                    (anchor_id, task_id, node_id, asset_id, anchor_type, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (new_id("anc"), task_id, node_id, aid, anchor_type, now),
                )

        self.store.record_audit(
            task_id=task_id,
            actor=created_by,
            event_type="exploration_node_added",
            payload={
                "node_id": node_id,
                "node_type": node_type.value,
                "status": status.value,
                "title": title,
                "anchors": anchor_asset_ids or [],
            },
        )
        return self.get_node(node_id)  # type: ignore[return-value]

    def update_status(
        self,
        node_id: str,
        new_status: NodeStatus,
        actor: str,
        evidence: EvidenceMeta | None = None,
        extra_payload: dict[str, Any] | None = None,
    ) -> ExplorationNode:
        node = self.get_node(node_id)
        if node is None:
            raise ValidationError(f"Unknown exploration node: {node_id}")

        if (
            node.node_type == ExplorationNodeType.FINDING
            and new_status == NodeStatus.VERIFIED
            and not actor.startswith("verifier")
        ):
            raise ValidationError("Only Independent Verifier may transition a Finding to VERIFIED.")

        effective_evidence = evidence or node.evidence
        if new_status in (NodeStatus.EXCLUDED, NodeStatus.DISPROVED):
            if effective_evidence is None:
                raise ValidationError(
                    "Transitioning to EXCLUDED/DISPROVED requires EvidenceMeta with exclusion_basis."
                )
            effective_evidence.validate(require_exclusion_basis=True)

        merged_payload = dict(node.payload)
        if extra_payload:
            merged_payload.update(extra_payload)

        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE exploration_nodes
                SET status = ?, payload_json = ?, evidence_json = ?, updated_at = ?
                WHERE node_id = ?
                """,
                (
                    new_status.value,
                    json.dumps(merged_payload, ensure_ascii=False),
                    json.dumps(effective_evidence.to_dict(), ensure_ascii=False)
                    if effective_evidence
                    else None,
                    now,
                    node_id,
                ),
            )

        self.store.record_audit(
            task_id=node.task_id,
            actor=actor,
            event_type="exploration_node_status_updated",
            payload={
                "node_id": node_id,
                "old_status": node.status.value,
                "new_status": new_status.value,
            },
        )
        return self.get_node(node_id)  # type: ignore[return-value]

    def link_edge(
        self,
        task_id: str,
        src_node_id: str,
        dst_node_id: str,
        edge_type: str,
    ) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO exploration_edges
                (edge_id, task_id, src_node_id, dst_node_id, edge_type, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (new_id("edg"), task_id, src_node_id, dst_node_id, edge_type, utc_now_iso()),
            )

    def link_anchor(
        self,
        task_id: str,
        node_id: str,
        asset_id: str,
        anchor_type: str = "tested",
    ) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO anchors
                (anchor_id, task_id, node_id, asset_id, anchor_type, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (new_id("anc"), task_id, node_id, asset_id, anchor_type, utc_now_iso()),
            )

    def touch_node(self, node_id: str) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE exploration_nodes
                SET access_count = access_count + 1, last_accessed_at = ?
                WHERE node_id = ?
                """,
                (utc_now_iso(), node_id),
            )

    def get_node(self, node_id: str) -> ExplorationNode | None:
        row = self.store.fetchone(
            "SELECT * FROM exploration_nodes WHERE node_id = ?", (node_id,)
        )
        return self._row_to_node(row) if row else None

    def list_nodes(
        self,
        task_id: str,
        node_type: ExplorationNodeType | None = None,
        status: NodeStatus | None = None,
    ) -> list[ExplorationNode]:
        sql = "SELECT * FROM exploration_nodes WHERE task_id = ?"
        params: list[Any] = [task_id]
        if node_type is not None:
            sql += " AND node_type = ?"
            params.append(node_type.value)
        if status is not None:
            sql += " AND status = ?"
            params.append(status.value)
        sql += " ORDER BY created_at ASC, rowid ASC"
        return [self._row_to_node(r) for r in self.store.fetchall(sql, tuple(params))]

    def list_edges(self, task_id: str) -> list[dict[str, Any]]:
        return self.store.fetchall(
            "SELECT * FROM exploration_edges WHERE task_id = ? ORDER BY created_at ASC",
            (task_id,),
        )

    def list_anchors(self, task_id: str) -> list[dict[str, Any]]:
        return self.store.fetchall(
            "SELECT * FROM anchors WHERE task_id = ? ORDER BY created_at ASC",
            (task_id,),
        )

    def get_node_anchor_asset_ids(self, node_id: str) -> list[str]:
        rows = self.store.fetchall(
            "SELECT asset_id FROM anchors WHERE node_id = ?", (node_id,)
        )
        return [r["asset_id"] for r in rows]

    def snapshot(self, task_id: str) -> dict[str, Any]:
        nodes = self.list_nodes(task_id)
        return {
            "task_id": task_id,
            "node_count": len(nodes),
            "nodes": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "title": n.title,
                    "summary": n.summary,
                    "status": n.status.value,
                    "created_by": n.created_by,
                    "evidence": n.evidence.to_dict() if n.evidence else None,
                    "payload": n.payload,
                    "access_count": n.access_count,
                }
                for n in nodes
            ],
            "edges": self.list_edges(task_id),
            "anchors": self.list_anchors(task_id),
        }

    @staticmethod
    def _row_to_node(row: dict[str, Any]) -> ExplorationNode:
        ev = json.loads(row["evidence_json"]) if row["evidence_json"] else None
        return ExplorationNode(
            node_id=row["node_id"],
            task_id=row["task_id"],
            node_type=ExplorationNodeType(row["node_type"]),
            title=row["title"],
            summary=row["summary"],
            status=NodeStatus(row["status"]),
            payload=json.loads(row["payload_json"]),
            evidence=EvidenceMeta.from_dict(ev) if ev else None,
            created_by=row["created_by"],
            access_count=int(row["access_count"]),
            last_accessed_at=row["last_accessed_at"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
