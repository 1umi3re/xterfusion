"""Deterministic anchor-based coverage aggregation and §6 structural metrics."""

from __future__ import annotations

import ipaddress
from typing import Any, Callable
from urllib.parse import urlparse

from xterfusion.graphs.asset_graph import AssetGraph
from xterfusion.graphs.exploration_graph import ExplorationGraph
from xterfusion.models import (
    AssetRecord,
    AssetType,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
)
from xterfusion.storage.db import StateStore
from xterfusion.storage.evidence import EvidenceStore


def default_asset_in_scope(asset: AssetRecord, scope: ScopePolicy) -> bool:
    """Deterministic check of whether an AssetRecord belongs to a ScopePolicy."""
    val = asset.display_value.lower()
    host = val
    port: int | None = None

    if asset.asset_type in (AssetType.ENDPOINT, AssetType.TCP_ENDPOINT) and "://" in val:
        parsed = urlparse(val)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    elif asset.asset_type == AssetType.PORT and ":" in val:
        parts = val.rsplit(":", 1)
        host = parts[0].replace("host:", "")
        try:
            port = int(parts[1])
        except ValueError:
            port = None
    elif asset.asset_type == AssetType.SERVICE:
        # Check attributes or embedded host
        host = str(asset.attributes.get("host", host)).lower()
        if "port" in asset.attributes:
            port = int(asset.attributes["port"])

    # Forbidden check first
    for forb in scope.forbidden_targets:
        f = forb.lower()
        if host == f or val == f or host.endswith("." + f):
            return False
        try:
            net = ipaddress.ip_network(f, strict=False)
            if ipaddress.ip_address(host) in net:
                return False
        except ValueError:
            pass
    if port is not None and port in scope.forbidden_ports:
        return False

    if port is not None and scope.allowed_ports and port not in scope.allowed_ports:
        return False

    # Allowed host exact match
    if host in [h.lower() for h in scope.allowed_hosts]:
        return True

    # Allowed domain match
    for dom in scope.allowed_domains:
        d = dom.lower().lstrip(".")
        if host == d or host.endswith("." + d):
            return True

    # Allowed CIDR match
    try:
        ip_obj = ipaddress.ip_address(host)
        for cidr in scope.allowed_cidrs:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
    except ValueError:
        pass

    # If scope allows local CTF workspace artifacts (files, ELF binaries, symbols, crypto params, pcaps)
    if scope.allow_local_workspace and asset.asset_type in (
        AssetType.CHALLENGE_FILE,
        AssetType.BINARY_SAMPLE,
        AssetType.BINARY_SYMBOL,
        AssetType.CRYPTO_PARAM,
        AssetType.PCAP_CAPTURE,
        AssetType.REPOSITORY,
    ):
        return True

    # If scope explicitly tags the asset via repository/sample host attribute
    attr_host = str(asset.attributes.get("host", "")).lower()
    if attr_host and attr_host != host:
        if attr_host in [h.lower() for h in scope.allowed_hosts]:
            return True
        for dom in scope.allowed_domains:
            d = dom.lower().lstrip(".")
            if attr_host == d or attr_host.endswith("." + d):
                return True
    return False


class CoverageCalculator:
    """Computes scoped asset coverage via SQL/Anchor aggregation and §6 structural metrics."""

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph,
        exploration_graph: ExplorationGraph,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.evidence_store = evidence_store

    def compute_coverage(
        self,
        task_id: str,
        scope: ScopePolicy,
        matcher: Callable[[AssetRecord, ScopePolicy], bool] = default_asset_in_scope,
    ) -> dict[str, Any]:
        """Aggregate scoped assets vs anchored assets deterministically."""
        all_assets = self.asset_graph.list_assets()
        scoped_assets = [a for a in all_assets if matcher(a, scope)]
        scoped_ids = {a.asset_id for a in scoped_assets}

        anchored_rows = self.store.fetchall(
            """
            SELECT DISTINCT asset_id
            FROM anchors
            WHERE task_id = ?
            """,
            (task_id,),
        )
        anchored_ids = {r["asset_id"] for r in anchored_rows}
        covered_ids = scoped_ids & anchored_ids
        uncovered_assets = [
            {
                "asset_id": a.asset_id,
                "asset_type": a.asset_type.value,
                "display_value": a.display_value,
                "origins": a.origins,
            }
            for a in scoped_assets
            if a.asset_id not in covered_ids
        ]

        total = len(scoped_ids)
        covered = len(covered_ids)
        ratio = round(covered / total, 4) if total > 0 else 0.0
        return {
            "task_id": task_id,
            "asset_graph_version": self.asset_graph.get_version(),
            "total_scoped_assets": total,
            "covered_scoped_assets": covered,
            "coverage_ratio": ratio,
            "computable_coverage_rate": 1.0 if total > 0 else 1.0,
            "covered_asset_ids": sorted(covered_ids),
            "uncovered_assets": uncovered_assets,
        }

    def compute_structural_metrics(
        self,
        task_id: str,
        scope: ScopePolicy,
    ) -> dict[str, Any]:
        """Compute the four §6 structural indicators verifying the ten engineering principles."""
        cov = self.compute_coverage(task_id, scope)

        # 1. Unsubstantiated conclusion rate
        conclusions = [
            n
            for n in self.exploration_graph.list_nodes(task_id)
            if n.node_type in (ExplorationNodeType.FACT, ExplorationNodeType.FINDING)
            and n.status not in (NodeStatus.COMPRESSED, NodeStatus.CANCELLED)
        ]
        unsubstantiated = 0
        for node in conclusions:
            if node.evidence is None:
                unsubstantiated += 1
                continue
            try:
                node.evidence.validate(
                    require_exclusion_basis=node.status
                    in (NodeStatus.EXCLUDED, NodeStatus.DISPROVED)
                )
            except Exception:
                unsubstantiated += 1
                continue
            if node.status == NodeStatus.VERIFIED:
                if not node.evidence.evidence_hashes:
                    unsubstantiated += 1
                    continue
                if self.evidence_store is not None and not all(
                    self.evidence_store.verify_integrity(h)
                    for h in node.evidence.evidence_hashes
                ):
                    unsubstantiated += 1

        unsubstantiated_rate = (
            round(unsubstantiated / len(conclusions), 4) if conclusions else 0.0
        )

        # 2. Lease utilization from budget_ledger
        lease_row = self.store.fetchone(
            """
            SELECT COALESCE(SUM(lease_active_ms), 0) AS active_ms,
                   COALESCE(SUM(lease_total_ms), 0) AS total_ms
            FROM budget_ledger
            WHERE task_id = ?
            """,
            (task_id,),
        )
        active_ms = int(lease_row["active_ms"]) if lease_row else 0
        total_ms = int(lease_row["total_ms"]) if lease_row else 0
        lease_utilization = round(active_ms / total_ms, 4) if total_ms > 0 else 1.0

        # 3. Cross-system reconciliation failure rate
        rec_row = self.store.fetchone(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN succeeded = 0 THEN 1 ELSE 0 END), 0) AS failed
            FROM reconciliation_records
            WHERE task_id = ?
            """,
            (task_id,),
        )
        rec_total = int(rec_row["total"]) if rec_row else 0
        rec_failed = int(rec_row["failed"]) if rec_row else 0
        rec_failure_rate = round(rec_failed / rec_total, 4) if rec_total > 0 else 0.0

        return {
            "unsubstantiated_conclusion_rate": unsubstantiated_rate,
            "unsubstantiated_count": unsubstantiated,
            "total_conclusions": len(conclusions),
            "computable_coverage_rate": cov["computable_coverage_rate"],
            "coverage_ratio": cov["coverage_ratio"],
            "lease_utilization": lease_utilization,
            "cross_system_reconciliation_failure_rate": rec_failure_rate,
        }
