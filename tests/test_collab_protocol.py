"""Tests for S7: §5.8 four positive collaboration acceptance cases + two negative cases."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from xterfusion.collab import (
    BinaryMindAdapter,
    CollaborationOrchestrator,
    ExploitAgentAdapter,
    IEASMAdapter,
    SOKAdapter,
    VulnHunterAdapter,
)
from xterfusion.control import ApprovalEngine, BudgetConfig, BudgetManager, ControlPlane
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    CollabErrorClass,
    CollabTaskRequest,
    ScopePolicy,
)
from xterfusion.storage import EvidenceStore, StateStore


class TestCollaborationProtocol(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store)
        self.budget = BudgetManager(self.store, BudgetConfig())
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )

        self.parent_scope = ScopePolicy(
            allowed_domains=["corp.local"],
            allowed_hosts=["127.0.0.1"],
            allowed_cidrs=["10.50.0.0/24"],
            allowed_ports=[80, 443, 18080],
            forbidden_targets=["10.50.0.1", "mgmt.corp.local"],
        )
        self.task = self.control.create_task("Collab Suite", "Verify 5 external integrations", self.parent_scope)
        self.task_id = self.task["task_id"]

        self.collab = CollaborationOrchestrator(self.store, self.budget)
        self.ieasm = IEASMAdapter()
        self.sok = SOKAdapter()
        self.vulnhunter = VulnHunterAdapter()
        self.binarymind = BinaryMindAdapter()
        self.exploit_agent = ExploitAgentAdapter()
        for ad in (self.ieasm, self.sok, self.vulnhunter, self.binarymind, self.exploit_agent):
            self.collab.register_adapter(ad)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_case1_ieasm_external_import_merged_with_internal_discovery(self) -> None:
        res = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="ieasm",
                operation="export_exposure",
                payload={"org": "corp"},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="ieasm_sync_1",
            )
        )
        self.assertEqual(res.status, "completed")
        obs = IEASMAdapter.to_asset_observations(res.result)
        # out-of-scope.other.local must be filtered out by iEASM scope slicing
        self.assertTrue(all("other.local" not in o.value for o in obs))
        self.assets.import_external_batch(
            obs, task_id=self.task_id, source_version=res.result["source_version"]
        )

        # Now discover internal host sharing 127.0.0.1 + new internal host 10.50.0.22
        merged = self.assets.ingest_observation(
            AssetObservation(AssetType.INTERNAL_HOST, "127.0.0.1", AssetOrigin.INTERNAL_DISCOVERY),
            task_id=self.task_id,
        )
        self.assertEqual(
            set(merged.origins),
            {AssetOrigin.EXTERNAL_IMPORT.value, AssetOrigin.INTERNAL_DISCOVERY.value},
        )
        internal_only = self.assets.ingest_observation(
            AssetObservation(AssetType.INTERNAL_HOST, "10.50.0.22", AssetOrigin.INTERNAL_DISCOVERY),
            task_id=self.task_id,
        )
        self.assertEqual(internal_only.origins, [AssetOrigin.INTERNAL_DISCOVERY.value])

    def test_case2_vulnhunter_whitebox_audit(self) -> None:
        res = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="vulnhunter",
                operation="audit_repo",
                payload={"repo_path": "/tmp/leaked_repo", "focus_areas": ["auth"]},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="vh_1",
            )
        )
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.truth_owner, "vulnhunter")
        vulns = res.result["vulnerabilities"]
        self.assertEqual(len(vulns), 1)
        self.assertTrue(vulns[0]["dynamic_verified"])
        self.assertIn("repro_env", vulns[0])

    def test_case3_binarymind_tristate_leads_and_capability_boundary(self) -> None:
        res = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="binarymind",
                operation="analyze_sample",
                payload={"sample_path": "desktop-app.asar"},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="bm_1",
            )
        )
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.result["evidence_kind"], "static_evidence")
        self.assertTrue(res.result["leads"][0]["missing_evidence"])
        self.assertTrue(res.result["leads"][0]["cross_language_handoff"])
        self.assertIn("capability_boundary", res.result)

    def test_case4_exploit_agent_tiered_and_sok_c2(self) -> None:
        # Missing environment facts -> explicit incomplete reason (§5.7)
        inc = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="exploit_agent",
                operation="build_exploit",
                payload={"vuln_id": "CVE-2026-9999", "replay_count": 3},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="exp_inc_1",
            )
        )
        self.assertEqual(inc.result["tier"], "incomplete")
        self.assertTrue(inc.result["incomplete_reason"])

        # With environment facts -> usable tier + replay report
        ok = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="exploit_agent",
                operation="build_exploit",
                payload={
                    "vuln_id": "CVE-2026-9999",
                    "replay_count": 5,
                    "environment_facts": {"os": "linux-6.8", "arch": "x86_64"},
                },
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="exp_ok_1",
            )
        )
        self.assertEqual(ok.result["tier"], "usable")
        self.assertEqual(ok.result["replay_report"]["success_count"], 5)

        # SOK C2 execution within scope
        sok_ok = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="sok",
                operation="node_exec",
                payload={"target": "10.50.0.22", "port": 443, "command": "id"},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="sok_ok_1",
            )
        )
        self.assertEqual(sok_ok.status, "completed")
        self.assertTrue(sok_ok.result["scope_verified_on_node"])

    def test_negative_case5_subtask_scope_widening_rejected(self) -> None:
        widened = ScopePolicy(
            allowed_domains=["corp.local", "unauthorized.org"],
            allowed_hosts=["127.0.0.1"],
            allowed_cidrs=["10.50.0.0/24"],
            allowed_ports=[80, 443, 18080],
            forbidden_targets=["10.50.0.1", "mgmt.corp.local"],
        )
        res = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="vulnhunter",
                operation="audit_repo",
                payload={"repo_path": "/tmp/x"},
                scope_policy=widened,
                parent_scope=self.parent_scope,
                idempotency_key="neg_widen_1",
            )
        )
        self.assertEqual(res.status, "rejected")
        self.assertEqual(res.error_class, CollabErrorClass.NON_RETRYABLE)
        self.assertIn("Scope inheritance rejected", res.error_message)

    def test_negative_case6_sok_execution_side_deny_and_reconciliation(self) -> None:
        # SOK receives a target matching forbidden_targets -> denied on SOK execution side
        sok_deny = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="sok",
                operation="node_exec",
                payload={"target": "10.50.0.1", "port": 443, "command": "id"},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="sok_neg_forb_1",
            )
        )
        self.assertEqual(sok_deny.status, "denied")
        self.assertEqual(sok_deny.error_class, CollabErrorClass.NON_RETRYABLE)

        # Simulate local/remote status drift -> poll_and_reconcile resolves via truth_owner & logs reconciliation
        sok_ok = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="sok",
                operation="node_exec",
                payload={"target": "10.50.0.30", "port": 443, "command": "uname -a"},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="sok_drift_1",
            )
        )
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE collab_jobs SET status = 'submitted' WHERE job_id = ?",
                (sok_ok.job_id,),
            )
        rec = self.collab.poll_and_reconcile(sok_ok.job_id)
        self.assertTrue(rec["mismatch_reconciled"])
        self.assertEqual(rec["resolved_status"], "completed")
        metrics = self.cov.compute_structural_metrics(self.task_id, self.parent_scope)
        self.assertEqual(metrics["cross_system_reconciliation_failure_rate"], 0.0)

        # Idempotent duplicate submit does NOT create a second job or charge twice
        dup = self.collab.submit(
            CollabTaskRequest(
                task_id=self.task_id,
                system_name="sok",
                operation="node_exec",
                payload={"target": "10.50.0.30", "port": 443, "command": "uname -a"},
                scope_policy=self.parent_scope,
                parent_scope=self.parent_scope,
                idempotency_key="sok_drift_1",
            )
        )
        self.assertEqual(dup.job_id, sok_ok.job_id)


if __name__ == "__main__":
    unittest.main()
