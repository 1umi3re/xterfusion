"""Unit tests for S1 (storage & evidence) and S2 (dual-graph state & coverage)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    ValidationError,
    utc_now_iso,
)
from xterfusion.storage import EvidenceStore, StateStore


class TestStorageAndDualGraphs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)

        now = utc_now_iso()
        self.task_id = "task_test_01"
        self.scope = ScopePolicy(
            allowed_domains=["corp.local"],
            allowed_cidrs=["10.10.0.0/24"],
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[80, 443, 8080],
            forbidden_targets=["10.10.0.1", "mgmt.corp.local"],
        )
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tasks (task_id, name, raw_goal, scope_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.task_id,
                    "Test Task",
                    "Test corp.local",
                    json.dumps(self.scope.to_dict()),
                    "running",
                    now,
                    now,
                ),
            )

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_content_addressed_evidence_integrity(self) -> None:
        h1 = self.evidence.put_text(self.task_id, "HTTP/1.1 200 OK\nServer: demo", source="http_probe")
        h2 = self.evidence.put_text(self.task_id, "HTTP/1.1 200 OK\nServer: demo", source="http_probe")
        self.assertEqual(h1, h2)
        self.assertTrue(self.evidence.verify_integrity(h1))
        self.assertIn("200 OK", self.evidence.get_text(h1) or "")

        # Tamper detection
        rec = self.evidence.get_record(h1)
        assert rec is not None
        Path(rec["storage_path"]).write_text("tampered", encoding="utf-8")
        self.assertFalse(self.evidence.verify_integrity(h1))

    def test_asset_graph_deterministic_dedup_and_external_internal_merge(self) -> None:
        # External import from iEASM
        a1 = self.assets.ingest_observation(
            AssetObservation(
                asset_type=AssetType.SUBDOMAIN,
                value="API.Corp.Local.",
                origin=AssetOrigin.EXTERNAL_IMPORT,
                owner="team-web",
                source_ref="ieasm:v1",
            ),
            task_id=self.task_id,
        )
        # Parent domain corp.local should be auto-created
        parent = self.assets.find_by_canonical_key("domain:corp.local")
        self.assertIsNotNone(parent)

        # Same host observed externally as IP and internally as INTERNAL_HOST -> merges into ONE row
        ext_ip = self.assets.ingest_observation(
            AssetObservation(
                asset_type=AssetType.IP,
                value="10.10.0.20",
                origin=AssetOrigin.EXTERNAL_IMPORT,
                owner="edge-net",
            ),
            task_id=self.task_id,
        )
        int_host = self.assets.ingest_observation(
            AssetObservation(
                asset_type=AssetType.INTERNAL_HOST,
                value="10.10.0.20",
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                attributes={"role": "app-backend"},
            ),
            task_id=self.task_id,
        )
        self.assertEqual(ext_ip.asset_id, int_host.asset_id)
        self.assertEqual(
            set(int_host.origins),
            {AssetOrigin.EXTERNAL_IMPORT.value, AssetOrigin.INTERNAL_DISCOVERY.value},
        )
        self.assertEqual(int_host.owner, "edge-net")
        self.assertEqual(int_host.attributes.get("role"), "app-backend")
        self.assertGreater(int_host.version, ext_ip.version)

        # Duplicate normalized subdomain merges cleanly
        a2 = self.assets.ingest_observation(
            AssetObservation(
                asset_type=AssetType.SUBDOMAIN,
                value="https://api.corp.local/health",
                origin=AssetOrigin.INTERNAL_DISCOVERY,
            ),
            task_id=self.task_id,
        )
        self.assertEqual(a1.asset_id, a2.asset_id)

    def test_exploration_graph_evidence_and_role_invariants(self) -> None:
        # Fact without evidence must fail
        with self.assertRaises(ValidationError):
            self.exp.add_node(
                task_id=self.task_id,
                node_type=ExplorationNodeType.FACT,
                title="Missing evidence",
                summary="Should fail",
                created_by="worker_1",
                evidence=None,
            )

        # Excluded without exclusion_basis must fail
        with self.assertRaises(ValidationError):
            self.exp.add_node(
                task_id=self.task_id,
                node_type=ExplorationNodeType.FACT,
                title="Excluded without reason",
                summary="Should fail",
                created_by="worker_1",
                status=NodeStatus.EXCLUDED,
                evidence=EvidenceMeta(
                    source="http_probe",
                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                    confidence=0.8,
                    invalidation_conditions="Service config changes",
                ),
            )

        # Worker cannot self-mark Finding as VERIFIED
        ev_hash = self.evidence.put_text(self.task_id, "proof", source="probe")
        ev = EvidenceMeta(
            source="http_probe",
            strength=EvidenceStrength.DIRECT_OBSERVATION,
            confidence=0.9,
            invalidation_conditions="Endpoint patched",
            evidence_hashes=[ev_hash],
        )
        with self.assertRaises(ValidationError):
            self.exp.add_node(
                task_id=self.task_id,
                node_type=ExplorationNodeType.FINDING,
                title="SQLi",
                summary="Worker tries self-verify",
                created_by="worker_1",
                status=NodeStatus.VERIFIED,
                evidence=ev,
            )

        # Valid candidate finding -> verifier upgrades to VERIFIED
        finding = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="Leaked .env",
            summary="Sensitive file exposed",
            created_by="worker_1",
            evidence=ev,
        )
        self.assertEqual(finding.status, NodeStatus.CANDIDATE)
        verified = self.exp.update_status(finding.node_id, NodeStatus.VERIFIED, actor="verifier_1")
        self.assertEqual(verified.status, NodeStatus.VERIFIED)

    def test_anchor_based_coverage_and_structural_metrics(self) -> None:
        # Ingest 2 scoped assets and 1 forbidden asset
        a1 = self.assets.ingest_observation(
            AssetObservation(AssetType.IP, "10.10.0.10", AssetOrigin.EXTERNAL_IMPORT),
            task_id=self.task_id,
        )
        a2 = self.assets.ingest_observation(
            AssetObservation(AssetType.IP, "10.10.0.11", AssetOrigin.INTERNAL_DISCOVERY),
            task_id=self.task_id,
        )
        # Forbidden gateway should NOT count toward scoped assets
        self.assets.ingest_observation(
            AssetObservation(AssetType.IP, "10.10.0.1", AssetOrigin.INTERNAL_DISCOVERY),
            task_id=self.task_id,
        )

        ev_hash = self.evidence.put_text(self.task_id, "banner: nginx", source="port_check")
        self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FACT,
            title="Host 10.10.0.10 probed",
            summary="HTTP banner retrieved",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="port_check",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="Service restarted",
                evidence_hashes=[ev_hash],
            ),
            anchor_asset_ids=[a1.asset_id],
        )

        cov = self.cov.compute_coverage(self.task_id, self.scope)
        self.assertEqual(cov["total_scoped_assets"], 2)
        self.assertEqual(cov["covered_scoped_assets"], 1)
        self.assertAlmostEqual(cov["coverage_ratio"], 0.5)
        self.assertEqual(cov["uncovered_assets"][0]["asset_id"], a2.asset_id)

        metrics = self.cov.compute_structural_metrics(self.task_id, self.scope)
        self.assertEqual(metrics["unsubstantiated_conclusion_rate"], 0.0)
        self.assertEqual(metrics["computable_coverage_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()
