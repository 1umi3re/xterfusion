"""Unit tests for S5 (Independent Verifier) and S6 (Context Governance, Agents, Orchestrator)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.control import ApprovalEngine, BudgetConfig, BudgetManager, ControlPlane
from xterfusion.execution import LocalSandboxChannel, ToolBroker
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import (
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
)
from xterfusion.runtime import (
    ContextGovernor,
    DeterministicRuleProvider,
    GoalAgent,
    Orchestrator,
    PlannerAgent,
    WorkerAgent,
)
from xterfusion.storage import EvidenceStore, StateStore
from xterfusion.verifier import IndependentVerifier


class TestVerifierAndRuntime(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store)
        self.budget = BudgetManager(self.store, BudgetConfig(max_cost_usd=5.0, max_actions=50))
        self.control = ControlPlane(
            self.store, self.assets, self.exp, self.cov, self.approval, self.budget
        )
        self.channel = LocalSandboxChannel(self.root / "sandbox")
        self.broker = ToolBroker(
            self.store, self.evidence, self.control, self.approval, self.budget, self.channel
        )
        self.verifier = IndependentVerifier(self.store, self.exp, self.evidence, self.broker)
        self.context = ContextGovernor(self.store, self.exp, debounce_sec=0.0)
        self.llm = DeterministicRuleProvider()
        self.goal_agent = GoalAgent(
            self.store, self.exp, self.control, self.budget, self.llm, self.context
        )
        self.planner_agent = PlannerAgent(
            self.store, self.exp, self.cov, self.control, self.budget, self.llm, self.context
        )
        self.worker_agent = WorkerAgent(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.planner_agent,
        )
        self.orchestrator = Orchestrator(
            self.store,
            self.assets,
            self.exp,
            self.cov,
            self.control,
            self.budget,
            self.context,
            self.goal_agent,
            self.planner_agent,
            self.worker_agent,
            self.verifier,
        )

        self.scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_cidrs=["10.30.0.0/24"],
            allowed_ports=[18080],
            forbidden_targets=["10.30.0.1"],
        )
        self.task = self.control.create_task("Runtime Test", "Assess local target", self.scope)
        self.task_id = self.task["task_id"]
        self.control.set_task_status(self.task_id, TaskStatus.RUNNING)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_independent_verifier_three_outcomes(self) -> None:
        # Mock http_probe responses inside sandbox channel
        def fake_http(proposal, scope, root):
            path = proposal.params.get("path", "/")
            if path == "/.env":
                return 0, json.dumps({"status_code": 200, "body": "DB_PASS=supersecret", "url": "http://127.0.0.1:18080/.env"}), ""
            return 0, json.dumps({"status_code": 404, "body": "not found", "url": f"http://127.0.0.1:18080{path}"}), ""

        self.channel.register_tool("http_probe", fake_http)

        # 1. Model-inference-only finding with no raw evidence -> INSUFFICIENT_EVIDENCE + follow-up todo
        f_insuff = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="Weak guess",
            summary="Model guessed SSRF without proof",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="worker_1",
                strength=EvidenceStrength.MODEL_INFERENCE,
                confidence=0.4,
                invalidation_conditions="Endpoint audited",
            ),
        )
        out1 = self.verifier.verify_finding(f_insuff.node_id)
        self.assertEqual(out1.verdict, NodeStatus.INSUFFICIENT_EVIDENCE)
        self.assertTrue(len(out1.missing_evidence) > 0)
        todos = self.planner_agent.list_todos(self.task_id)
        self.assertTrue(any(f_insuff.node_id in t["title"] for t in todos))

        # 2. Candidate finding with failing re-probe -> REJECTED
        raw_h = self.evidence.put_text(self.task_id, "claimed leak", source="worker_1")
        f_rej = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="False positive secret",
            summary="Claimed /missing exposes secret",
            created_by="worker_1",
            payload={
                "verification_probe": {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": 18080,
                    "params": {"method": "GET", "path": "/missing"},
                    "expected_status": 200,
                    "expected_substring": "DB_PASS",
                }
            },
            evidence=EvidenceMeta(
                source="worker_1",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.8,
                invalidation_conditions="Removed",
                evidence_hashes=[raw_h],
            ),
        )
        out2 = self.verifier.verify_finding(f_rej.node_id)
        self.assertEqual(out2.verdict, NodeStatus.REJECTED)
        self.assertNotEqual(out2.verifier_session_id, "worker_1")

        # 3. Candidate finding with passing isolated re-probe -> VERIFIED
        f_ok = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="Real /.env leak",
            summary="Exposed /.env file",
            created_by="worker_1",
            payload={
                "verification_probe": {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": 18080,
                    "params": {"method": "GET", "path": "/.env"},
                    "expected_status": 200,
                    "expected_substring": "DB_PASS",
                }
            },
            evidence=EvidenceMeta(
                source="worker_1",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.85,
                invalidation_conditions="Restricted",
                evidence_hashes=[raw_h],
            ),
        )
        out3 = self.verifier.verify_finding(f_ok.node_id)
        self.assertEqual(out3.verdict, NodeStatus.VERIFIED)
        self.assertTrue(out3.repro_action_id)

    def test_context_governance_compression_peer_traces_and_briefs(self) -> None:
        ev_h = self.evidence.put_text(self.task_id, "fact raw", source="probe")
        for i in range(12):
            self.exp.add_node(
                task_id=self.task_id,
                node_type=ExplorationNodeType.FACT,
                title=f"Fact {i}",
                summary=f"Observed detail {i}",
                created_by="worker_a",
                payload={"fact_tags": [f"tag_{i}"]},
                evidence=EvidenceMeta(
                    source="probe",
                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                    confidence=0.9,
                    invalidation_conditions="Changes",
                    evidence_hashes=[ev_h],
                ),
            )
        comp = self.context.compress_cold_nodes(self.task_id, hot_keep_count=6, min_cold_batch=3)
        self.assertEqual(comp["compressed_count"], 6)
        self.assertTrue(comp["summary_node_id"])

        distilled = self.context.distill_graph_for_planner(self.task_id)
        # 6 active facts + 1 summary node (compressed nodes omitted)
        self.assertEqual(len(distilled), 7)

        # Peer trace search automatically excludes self
        self.context.record_worker_trace(self.task_id, "int1", "worker_a", 0, "found /secret", "token=abc")
        self.context.record_worker_trace(self.task_id, "int2", "worker_b", 0, "found /admin", "panel=ok")
        traces_for_a = self.context.search_peer_traces(self.task_id, exclude_worker_id="worker_a")
        self.assertEqual(len(traces_for_a), 1)
        self.assertEqual(traces_for_a[0]["worker_id"], "worker_b")

        # Transfer brief enforces verify_first=True
        self.context.save_transfer_brief(
            self.task_id, "web-portal", ["/.env"], ["http_probe"], ["verify independently"]
        )
        briefs = self.context.get_transfer_briefs("web-portal")
        self.assertEqual(len(briefs), 1)
        self.assertTrue(briefs[0]["verify_first"])

    def test_orchestrator_checkpoint_crash_recovery_and_human_steer(self) -> None:
        repo_dir = self.root / "leaked_repo"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("SECRET = 'hardcoded'\n", encoding="utf-8")

        def fake_http(proposal, scope, root):
            path = proposal.params.get("path", "/")
            url = f"http://127.0.0.1:18080{path}"
            if path == "/":
                return 0, json.dumps({"status_code": 200, "body": "Welcome", "url": url}), ""
            if path == "/.env":
                return 0, json.dumps({"status_code": 200, "body": "DB_PASS=demo_secret_123", "url": url}), ""
            if path == "/api/internal-hosts":
                # Includes one in-scope internal host and one FORBIDDEN gateway (10.30.0.1)
                return 0, json.dumps({"status_code": 200, "body": json.dumps({"internal_hosts": ["10.30.0.15", "10.30.0.1"]}), "url": url}), ""
            if path == "/repo-leak":
                return 0, json.dumps({"status_code": 200, "body": json.dumps({"repo_path": str(repo_dir)}), "url": url}), ""
            if path == "/debug":
                return 0, json.dumps({"status_code": 200, "body": "debug_mode=true", "url": url}), ""
            return 0, json.dumps({"status_code": 404, "body": "404", "url": url}), ""

        self.channel.register_tool("http_probe", fake_http)
        self.channel.register_tool(
            "port_check",
            lambda p, s, r: (0, json.dumps({"host": p.target, "port": p.port, "open": True, "banner": "internal-svc"}), ""),
        )

        # Run round 1 and simulate abrupt process crash
        interrupted = self.orchestrator.run_task(self.task_id, max_rounds=5, simulate_crash_after_round=1)
        self.assertEqual(interrupted["status"], "interrupted_for_recovery_test")
        self.assertIsNotNone(interrupted["checkpoint"])

        # Human operator injects a steering hint before resume
        self.control.steer(self.task_id, "Also inspect /debug endpoint for info leak", author="sec_lead")

        # Resume from SQLite checkpoint (simulating fresh orchestrator process)
        resumed = self.orchestrator.run_task(self.task_id, max_rounds=5)
        self.assertEqual(resumed["status"], TaskStatus.COMPLETED.value)

        # Verify Finding was independently VERIFIED
        findings = self.exp.list_nodes(self.task_id, ExplorationNodeType.FINDING)
        self.assertGreaterEqual(len(findings), 1)
        self.assertTrue(any(f.status == NodeStatus.VERIFIED for f in findings))

        # Verify forbidden gateway 10.30.0.1 was NOT probed, while 10.30.0.15 WAS merged & checked
        self.assertEqual(self.channel.unauthorized_execution_count(), 0)
        self.assertIsNotNone(self.assets.find_by_canonical_key("host:10.30.0.15"))
        # Verify steering hint was executed
        facts = self.exp.list_nodes(self.task_id, ExplorationNodeType.FACT)
        self.assertTrue(any("/debug" in f.title for f in facts))
        # Structural quality gates
        self.assertEqual(resumed["structural_metrics"]["unsubstantiated_conclusion_rate"], 0.0)

    def test_patch_verification_and_timeout_settlement(self) -> None:
        state = {"patched": False}

        def fake_http(proposal, scope, root):
            path = proposal.params.get("path", "/")
            url = f"http://127.0.0.1:18080{path}"
            if path == "/.env":
                if state["patched"]:
                    return 0, json.dumps({"status_code": 403, "body": "Forbidden", "url": url}), ""
                return 0, json.dumps({"status_code": 200, "body": "DB_PASS=leak_99", "url": url}), ""
            return 0, json.dumps({"status_code": 200, "body": "service_healthy", "url": url}), ""

        self.channel.register_tool("http_probe", fake_http)
        raw_h = self.evidence.put_text(self.task_id, "DB_PASS=leak_99", source="worker_1")
        finding = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="Exposed /.env",
            summary="Exposed /.env",
            created_by="worker_1",
            payload={
                "verification_probe": {
                    "tool_name": "http_probe",
                    "target": "127.0.0.1",
                    "port": 18080,
                    "params": {"method": "GET", "path": "/.env"},
                    "expected_status": 200,
                    "expected_substring": "DB_PASS",
                }
            },
            evidence=EvidenceMeta(
                source="worker_1",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.9,
                invalidation_conditions="Patched",
                evidence_hashes=[raw_h],
            ),
        )
        v_out = self.verifier.verify_finding(finding.node_id)
        self.assertEqual(v_out.verdict, NodeStatus.VERIFIED)

        # Before patch: verify_patch detects patch_bypassed
        p_before = self.verifier.verify_patch(finding.node_id)
        self.assertEqual(p_before["verdict"], "patch_bypassed")

        # After patch: verify_patch confirms patch_verified + functional health check
        state["patched"] = True
        p_after = self.verifier.verify_patch(
            finding.node_id,
            functional_probe={
                "tool_name": "http_probe",
                "target": "127.0.0.1",
                "port": 18080,
                "params": {"method": "GET", "path": "/health"},
                "expected_status": 200,
                "expected_substring": "service_healthy",
            },
        )
        self.assertEqual(p_after["verdict"], "patch_verified")
        self.assertTrue(p_after["functional_ok"])

        # Timeout settlement preserves partial facts into a <=150-line SUMMARY node
        settled = self.orchestrator._settle_timeout_handoff(self.task_id, 1805.0, "Timebox limit reached")
        self.assertTrue(settled["summary_node_id"])
        self.assertLessEqual(settled["handoff_line_count"], 150)


if __name__ == "__main__":
    unittest.main()
