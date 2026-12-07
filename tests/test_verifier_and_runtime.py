"""Unit tests for S5 (Independent Verifier) and S6 (Context Governance, Agents, Orchestrator)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.control import ApprovalEngine, BudgetConfig, BudgetManager, ControlPlane
from xterfusion.execution import LocalSandboxChannel, ToolBroker
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.harnesses.base import HarnessResult
from xterfusion.models import (
    ModelTier,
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
from xterfusion.runtime import flag_policy as fp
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


    def test_worker_falls_back_when_external_harness_returns_no_facts(self) -> None:
        class FailHarness:
            name = "fail"

            def execute_intent(self, ctx):
                return HarnessResult(
                    harness_name=self.name,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    error="external harness failed",
                )

        class OkHarness:
            name = "fallback"

            def execute_intent(self, ctx):
                return HarnessResult(
                    harness_name=self.name,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    fact_ids=["fac_fallback"],
                )

        worker = WorkerAgent(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.planner_agent,
            harness=FailHarness(),
            fallback_harness=OkHarness(),
        )
        intent = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.INTENT,
            title="Fallback intent",
            summary="Test fallback",
            created_by="planner_agent",
        )
        result = worker.execute_intent(intent)
        self.assertEqual(result["harness_name"], "fallback")
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='harness_fallback'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)


    # -------------------------------------------------- budget/fallback policy
    def _add_intent(self, title: str = "Budget intent") -> NodeStatus:
        return self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.INTENT,
            title=title,
            summary="budget test",
            created_by="planner_agent",
        )

    def test_fallback_suppressed_on_empty_result_without_error(self) -> None:
        class SilentHarness:
            name = "pi"

            def execute_intent(self, ctx):
                return HarnessResult(
                    harness_name="pi",
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    stop_reason="complete",
                )

        called = {"n": 0}

        class Fallback:
            name = "native"

            def execute_intent(self, ctx):
                called["n"] += 1
                return HarnessResult(
                    harness_name="native",
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    fact_ids=["fac_x"],
                )

        worker = WorkerAgent(
            self.store, self.assets, self.exp, self.broker, self.budget,
            self.context, self.planner_agent, harness=SilentHarness(), fallback_harness=Fallback(),
        )
        worker.execute_intent(self._add_intent())
        self.assertEqual(called["n"], 0)
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='harness_fallback_suppressed'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)

    def test_fallback_suppressed_when_budget_exhausted(self) -> None:
        class BudgetStopHarness:
            name = "pi"

            def execute_intent(self, ctx):
                return HarnessResult(
                    harness_name="pi",
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    stop_reason="budget_exhausted",
                    budget=budget.snapshot(ctx.task_id).to_dict(),
                )

        called = {"n": 0}

        class Fallback:
            name = "native"

            def execute_intent(self, ctx):
                called["n"] += 1
                return HarnessResult(
                    harness_name="native",
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    fact_ids=["fac_x"],
                )

        budget = self.budget
        budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET actions_used = max_actions WHERE task_id=?", (self.task_id,)
        )
        budget.mark_exhausted(self.task_id, "actions")
        worker = WorkerAgent(
            self.store, self.assets, self.exp, self.broker, self.budget,
            self.context, self.planner_agent, harness=BudgetStopHarness(), fallback_harness=Fallback(),
        )
        result = worker.execute_intent(self._add_intent())
        self.assertEqual(called["n"], 0)
        self.assertEqual(result["stop_reason"], "budget_exhausted")
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='harness_fallback_suppressed'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)
        self.assertIn("budget_exhausted", audits[-1]["payload_json"])

    def test_fallback_shares_budget_and_reason(self) -> None:
        class TimeoutHarness:
            name = "pi"

            def execute_intent(self, ctx):
                return HarnessResult(
                    harness_name="pi",
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    stop_reason="timeout",
                    error="command timed out",
                )

        captured: dict = {}

        class Fallback:
            name = "native"

            def execute_intent(self, ctx):
                captured["remaining"] = dict(ctx.remaining_budget or {})
                return HarnessResult(
                    harness_name="native",
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    fact_ids=["fac_fallback"],
                )

        worker = WorkerAgent(
            self.store, self.assets, self.exp, self.broker, self.budget,
            self.context, self.planner_agent, harness=TimeoutHarness(), fallback_harness=Fallback(),
        )
        result = worker.execute_intent(self._add_intent())
        self.assertEqual(result["harness_name"], "native")
        self.assertIn("remaining_actions", captured["remaining"])
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='harness_fallback'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)
        payload = json.loads(audits[-1]["payload_json"])
        self.assertEqual(payload["reason"], "timeout")
        self.assertIn("remaining_budget", payload)

    # -------------------------------------------------- orchestrator finalize
    def _run_until_finalize(self, gate, max_rounds: int = 1):
        self.orchestrator.objective_gate = gate
        return self.orchestrator.run_task(self.task_id, max_rounds=max_rounds)

    def test_orchestrator_finalize_gates_completion_when_flags_remain_not_exhausted(self) -> None:
        gate_calls = {"n": 0}

        def gate(task_id):
            gate_calls["n"] += 1
            return (False, "flag_objective_incomplete;remaining=1/4")

        self._run_until_finalize(gate, max_rounds=1)
        task = self.control.get_task(self.task_id)
        self.assertEqual(task["status"], TaskStatus.PAUSED.value)
        self.assertTrue(str(task["stop_reason"]).startswith("flag_objective_incomplete"))
        self.assertTrue(str(task["stop_reason"]).endswith(";rounds_exhausted"))
        self.assertGreaterEqual(gate_calls["n"], 1)
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='task_completion_gated_flags_remaining'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)
        payload = json.loads(audits[-1]["payload_json"])
        self.assertEqual(payload["gate_reason"], "flag_objective_incomplete;remaining=1/4")
        self.assertIn("final_reason", payload)

    def test_orchestrator_finalize_gate_ok_completes(self) -> None:
        self._run_until_finalize(lambda tid: (True, ""), max_rounds=1)
        task = self.control.get_task(self.task_id)
        self.assertEqual(task["status"], TaskStatus.COMPLETED.value)
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='task_completed_objective_satisfied'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)

    def test_orchestrator_run_task_on_already_exhausted_task_pauses(self) -> None:
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET actions_used = max_actions WHERE task_id=?", (self.task_id,)
        )
        self.budget.mark_exhausted(self.task_id, "actions")
        outcome = self.orchestrator.run_task(self.task_id, max_rounds=2)
        task = self.control.get_task(self.task_id)
        self.assertEqual(task["status"], TaskStatus.PAUSED.value)
        self.assertEqual(task["stop_reason"], "budget_exhausted_actions")
        self.assertEqual(outcome["stop_reason"], "budget_exhausted_actions")
        self.assertEqual(outcome["rounds_executed"], 0)

    def test_orchestrator_finalize_appends_rounds_exhausted_suffix(self) -> None:
        self._run_until_finalize(
            lambda tid: (False, "flag_objective_incomplete;remaining=2/4"), max_rounds=1
        )
        reason = self.control.get_task(self.task_id)["stop_reason"]
        self.assertTrue(reason.startswith("flag_objective_incomplete;remaining=2/4"))
        self.assertTrue(reason.endswith(";rounds_exhausted"))

    def test_orchestrator_finalize_tolerates_missing_ctf_meta(self) -> None:
        self._run_until_finalize(lambda tid: (False, "flag_objective_incomplete"), max_rounds=1)
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='task_completion_gated_flags_remaining'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)
        payload = json.loads(audits[-1]["payload_json"])
        self.assertIsNone(payload["flags_remaining"])

    def test_orchestrator_finalize_real_lazy_import_constructor(self) -> None:
        import importlib
        import sys

        calls: list[dict] = []
        stub_dir = Path(self.tmp.name) / "flag_policy_stub"
        stub_dir.mkdir()
        (stub_dir / "flag_policy.py").write_text(
            "CALLS = []\n"
            "class FlagObjectiveGate:\n"
            "    def __init__(self, store, control, exploration, budget_manager=None,\n"
            "                 evidence_store=None, config=None):\n"
            "        CALLS.append({'store': store, 'control': control,\n"
            "                      'exploration': exploration, 'budget_manager': budget_manager})\n"
            "    def evaluate(self, task_id):\n"
            "        return (False, 'flag_objective_incomplete;remaining=1/4')\n",
            encoding="utf-8",
        )
        import xterfusion.runtime as runtime_pkg

        original_path = list(runtime_pkg.__path__)
        # Stub must shadow the real module that now ships with the flag stream.
        runtime_pkg.__path__.insert(0, str(stub_dir))
        try:
            sys.modules.pop("xterfusion.runtime.flag_policy", None)
            importlib.invalidate_caches()
            self.orchestrator.objective_gate = None
            self.orchestrator.run_task(self.task_id, max_rounds=1)
            stub = sys.modules.get("xterfusion.runtime.flag_policy")
            self.assertIsNotNone(stub)
            self.assertGreaterEqual(len(stub.CALLS), 1)
            call = stub.CALLS[-1]
            self.assertIs(call["store"], self.orchestrator.store)
            self.assertIs(call["control"], self.orchestrator.control_plane)
            self.assertIs(call["exploration"], self.orchestrator.exploration_graph)
            self.assertIs(call["budget_manager"], self.orchestrator.budget_manager)
            self.assertEqual(
                self.control.get_task(self.task_id)["status"], TaskStatus.PAUSED.value
            )
        finally:
            runtime_pkg.__path__[:] = original_path
            sys.modules.pop("xterfusion.runtime.flag_policy", None)
            importlib.invalidate_caches()

    # -------------------------------------------------- planner budget halt
    def test_planner_halts_without_llm_call_when_budget_exhausted(self) -> None:
        class ExplodingProvider:
            calls = 0

            def complete_json(self, *args, **kwargs):
                ExplodingProvider.calls += 1
                raise AssertionError("planner must not call the LLM when budget is exhausted")

        original_llm = self.planner_agent.llm
        self.planner_agent.llm = ExplodingProvider()
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET actions_used = max_actions WHERE task_id=?", (self.task_id,)
        )
        self.budget.mark_exhausted(self.task_id, "actions")
        try:
            intents = self.planner_agent.wakeup_and_plan(self.task_id, tier=ModelTier.STANDARD)
        finally:
            self.planner_agent.llm = original_llm
        self.assertEqual(intents, [])
        self.assertEqual(ExplodingProvider.calls, 0)
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='planner_budget_halt'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)


    def test_orchestrator_run_task_proceeds_after_grant_extension(self) -> None:
        self.budget.ensure_task(self.task_id)
        self.store.execute(
            "UPDATE task_budgets SET max_actions=1, actions_used=1 WHERE task_id=?",
            (self.task_id,),
        )
        self.budget.mark_exhausted(self.task_id, "actions")
        paused = self.orchestrator.run_task(self.task_id, max_rounds=1)
        self.assertEqual(paused["status"], TaskStatus.PAUSED.value)
        self.assertEqual(paused["rounds_executed"], 0)

        extended = self.budget.grant_extension(
            self.task_id, actions=50, reason="continuation", actor="tsecbench_driver"
        )
        self.assertFalse(extended.exhausted)
        resumed = self.orchestrator.run_task(self.task_id, max_rounds=1)
        self.assertGreaterEqual(resumed["rounds_executed"], 1)
        self.assertFalse(str(resumed.get("stop_reason") or "").startswith("budget_exhausted_"))
        self.assertGreater(self.budget.snapshot(self.task_id).actions_used, 1)
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=? AND event_type='budget_extended'",
            (self.task_id,),
        )
        self.assertGreaterEqual(len(audits), 1)
        self.assertTrue(json.loads(audits[-1]["payload_json"])["rearmed"])
        self.assertNotEqual(self.control.get_task(self.task_id)["status"], TaskStatus.PAUSED.value)


class FlagPlannerPolicyTests(unittest.TestCase):
    """Unit/regression tests for the flag-aware planner stream (docs/plans/02_flag_planner.md)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.assets = AssetGraph(self.store)
        self.exp = ExplorationGraph(self.store)
        self.cov = CoverageCalculator(self.store, self.assets, self.exp, self.evidence)
        self.approval = ApprovalEngine(self.store)
        self.budget = BudgetManager(self.store, BudgetConfig(max_cost_usd=5.0, max_actions=200))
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
        self.goal_agent = GoalAgent(self.store, self.exp, self.control, self.budget, self.llm, self.context)
        self.planner = PlannerAgent(
            self.store,
            self.exp,
            self.cov,
            self.control,
            self.budget,
            self.llm,
            self.context,
            evidence_store=self.evidence,
        )
        self.worker = WorkerAgent(
            self.store,
            self.assets,
            self.exp,
            self.broker,
            self.budget,
            self.context,
            self.planner,
            evidence_store=self.evidence,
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
            self.planner,
            self.worker,
            self.verifier,
        )
        self.scope = ScopePolicy(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[80],
            flag_regex=r"(?i)flag\{[^}]{1,160}\}",
        )
        self.default_task = self.control.create_task("Plain runtime task", "Assess target", self.scope)
        self.default_task_id = self.default_task["task_id"]
        self.control.set_task_status(self.default_task_id, TaskStatus.RUNNING)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # --------------------------------------------------------------- helpers
    def _ctf_task(self, flag_count: int = 4, name: str = "CTF multi flag") -> str:
        task = self.control.create_task(name, "Capture all flags inside the authorized scope.", self.scope)
        task_id = task["task_id"]
        self.control.set_parsed_goal(
            task_id,
            {
                "objective": "Capture all flags",
                "ctf_meta": {
                    "is_ctf_task": True,
                    "is_tsecbench_task": True,
                    "flag_count": flag_count,
                    "correct_flag_count": 0,
                    "flag_regex": r"(?i)flag\{[^}]{1,160}\}",
                    "tsecbench": {"platform_completed": False},
                },
            },
        )
        self.control.set_task_status(task_id, TaskStatus.RUNNING)
        return task_id

    def _verified_finding(
        self,
        task_id: str,
        *,
        title: str = "Arbitrary file read via observed parameter",
        summary: str = "Path traversal file read",
        marker: str = "root:x:0:0",
        flag: str = "",
        probe: dict | None = None,
        evidence_text: str | None = None,
        status: NodeStatus = NodeStatus.VERIFIED,
    ):
        text = evidence_text if evidence_text is not None else (marker or flag or "observed")
        ev_hash = self.evidence.put_text(task_id, text, source="unit_probe")
        payload = {
            "vuln_type": "Security Exposure",
            "expected_substring": flag or marker,
            "captured_flag": flag,
        }
        if probe is not None:
            payload["verification_probe"] = probe
        return self.exp.add_node(
            task_id=task_id,
            node_type=ExplorationNodeType.FINDING,
            title=title,
            summary=summary,
            created_by="verifier_test",
            status=status,
            payload=payload,
            evidence=EvidenceMeta(
                source="unit_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="target changes",
                evidence_hashes=[ev_hash],
            ),
        )

    def _submission(self, task_id: str, flag: str, status: str = "accepted", matched_index: int | None = None) -> None:
        import hashlib

        flag_hash = hashlib.sha256(flag.encode("utf-8")).hexdigest()
        response = {"correct": status == "accepted", "matched_flag_index": matched_index}
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO ctf_flag_submissions (submission_id, task_id, remote_challenge_id, "
                "flag_sha256, flag_preview, finding_id, status, remote_response_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, '', ?, ?, ?) "
                "ON CONFLICT(task_id, remote_challenge_id, flag_sha256) DO UPDATE SET "
                "status=excluded.status, remote_response_json=excluded.remote_response_json",
                (
                    f"sub_{flag_hash[:10]}_{status}",
                    task_id,
                    "unit-challenge",
                    flag_hash,
                    fp.flag_preview(flag),
                    status,
                    json.dumps(response),
                    "2026-01-01T00:00:00+00:00",
                ),
            )

    def _chain_todo(self, task_id: str, *, track_key: str = "file_read:manual", title: str | None = None) -> str:
        from xterfusion.models import TodoStatus, new_id, utc_now_iso

        todo_id = new_id("todo")
        template = {
            "action_kind": "exposure_validation",
            "target": "127.0.0.1",
            "port": 80,
            "exploit_track": {
                "track_key": track_key,
                "kind": "file_read",
                "source_finding_id": "",
                "source_dedup_key": "",
                "step": 0,
                "steps_total": 2,
                "attempts": 0,
            },
            "next_actions": [{"tool_name": "http_probe", "target": "127.0.0.1", "port": 80}],
        }
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO planner_todos (todo_id, task_id, title, description, depends_on_json, "
                "required_facts_json, target_hint, intent_template_json, status, created_at, updated_at) "
                "VALUES (?, ?, ?, '', '[]', '[]', '127.0.0.1', ?, ?, ?, ?)",
                (
                    todo_id,
                    task_id,
                    title or "[chain:file_read] extract/verify flag candidate through observed endpoint",
                    json.dumps(template),
                    TodoStatus.PENDING.value,
                    now,
                    now,
                ),
            )
        return todo_id

    def _file_probe(self) -> dict:
        return {
            "tool_name": "http_probe",
            "target": "127.0.0.1",
            "port": 80,
            "params": {"method": "GET", "path": "/view", "query": {"file": "notes.txt"}},
        }

    # ----------------------------------------------------------------- ledger
    def test_flag_ledger_reads_required_and_remaining(self) -> None:
        task_id = self._ctf_task(4)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertTrue(ledger.is_ctf)
        self.assertEqual(ledger.required, 4)
        self.assertEqual(ledger.accepted_count, 0)
        self.assertEqual(ledger.remaining, 4)
        self.assertEqual(ledger.open_slots, 4)
        self.assertFalse(ledger.satisfied)

    def test_flag_ledger_missing_flag_count_treated_as_one(self) -> None:
        task = self.control.create_task("ctf no count", "flag", self.scope)
        task_id = task["task_id"]
        self.control.set_parsed_goal(task_id, {"ctf_meta": {"is_ctf_task": True}})
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(ledger.required, 1)
        plain = fp.FlagLedger.load(
            self.store, self.control, self.exp, self.default_task_id, evidence_store=self.evidence
        )
        self.assertFalse(plain.is_ctf)
        self.assertTrue(plain.satisfied)

    def test_flag_ledger_marks_slots_from_submissions(self) -> None:
        task_id = self._ctf_task(4)
        self._submission(task_id, "flag{one}", matched_index=2)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(ledger.accepted_count, 1)
        self.assertEqual(ledger.remaining, 3)
        self.assertEqual(ledger.slots[2].status, fp.FLAG_SLOT_ACCEPTED)
        self.assertEqual([slot.status for slot in ledger.slots].count(fp.FLAG_SLOT_ACCEPTED), 1)

    def test_flag_ledger_reconciles_legacy_correct_flag_count(self) -> None:
        task_id = self._ctf_task(4)
        task = self.control.get_task(task_id)
        parsed = dict(task["parsed_goal"])
        parsed["ctf_meta"]["correct_flag_count"] = 2
        self.control.set_parsed_goal(task_id, parsed)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(ledger.accepted_count, 2)
        self.assertEqual(ledger.remaining, 2)

    def test_flag_ledger_rejected_candidate_reopens_slot(self) -> None:
        task_id = self._ctf_task(1)
        self._verified_finding(task_id, title="Flag-like token captured", flag="flag{guess}", marker="flag{guess}")
        self._submission(task_id, "flag{guess}", status="rejected")
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(len(ledger.rejected_candidates), 1)
        self.assertEqual(ledger.open_slots, 1)
        self.assertIn("candidate_flags", ledger.to_prompt_dict())

    def test_flag_ledger_ignores_non_rejected_error_rows(self) -> None:
        task_id = self._ctf_task(1)
        self._verified_finding(task_id, title="Flag-like token captured", flag="flag{maybe}", marker="flag{maybe}")
        self._submission(task_id, "flag{maybe}", status="error_validation")
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(ledger.rejected_candidates, ())
        self.assertEqual(ledger.pending_candidates, 1)
        self.assertEqual(ledger.open_slots, 0)

    def test_flag_ledger_accepted_wins_over_earlier_rejected_same_sha(self) -> None:
        task_id = self._ctf_task(1)
        self._submission(task_id, "flag{same}", status="rejected")
        self._submission(task_id, "flag{same}", status="accepted", matched_index=0)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(len(ledger.accepted_sha256), 1)
        self.assertEqual(ledger.rejected_candidates, ())
        self.assertEqual(ledger.accepted_count, 1)
        self.assertTrue(ledger.satisfied)

    def test_flag_ledger_evidence_store_optional(self) -> None:
        task_id = self._ctf_task(1)
        self._verified_finding(
            task_id,
            title="Flag-like token captured",
            flag="flag{evidence_only}",
            marker="flag{evidence_only}",
        )
        explicit = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(explicit.pending_candidates, 1)
        lazy = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=None)
        self.assertTrue(lazy.is_ctf)
        self.assertEqual(lazy.pending_candidates, 1)

    def test_flag_ledger_platform_completed_overrides(self) -> None:
        task_id = self._ctf_task(4)
        task = self.control.get_task(task_id)
        parsed = dict(task["parsed_goal"])
        parsed["ctf_meta"]["tsecbench"] = {"platform_completed": True}
        self.control.set_parsed_goal(task_id, parsed)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertTrue(ledger.satisfied)
        self.assertIn("platform_completed", ledger.sources)

    # ------------------------------------------------------------ chain policy
    def test_exploit_chain_file_read_reuses_probe(self) -> None:
        task_id = self._ctf_task(1)
        self.control.set_parsed_goal(
            task_id,
            {
                "ctf_meta": {
                    "is_ctf_task": True,
                    "flag_count": 1,
                    "flag_regex": r"(?i)flag\{[^}]{1,160}\}",
                }
            },
        )
        node = self._verified_finding(task_id, probe=self._file_probe())
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        groups = fp.FindingAggregator(self.store, self.exp).aggregate(task_id)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].kind, fp.ExploitKind.FILE_READ)
        state = fp.ExploitStateBuilder.build(self.store, self.exp, self.evidence, ledger, task_id, task=self.control.get_task(task_id))
        policy = fp.ExploitChainPolicy()
        chains = policy.select_chains(groups, state, ledger)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.kind, fp.ExploitKind.FILE_READ)
        self.assertEqual(chain.steps[0].tool_name, "http_probe")
        self.assertEqual(chain.steps[0].params.get("path"), "/view")
        self.assertTrue(str(chain.steps[0].params.get("query", {}).get("file", "")).startswith("../"))
        self.assertEqual(node.node_id, chain.source_finding_id)

    def test_exploit_chain_kind_mapping(self) -> None:
        cases = [
            ("SQL injection in id parameter", "Security Exposure", "union select", fp.ExploitKind.SQLI, "http_probe"),
            ("SQLite database exposed through download endpoint", "Security Exposure", "SQLite format 3", fp.ExploitKind.DB_ARTIFACT, "artifact_fetch"),
            ("Backup archive exposed", "Security Exposure", ".zip", fp.ExploitKind.ARCHIVE, "artifact_fetch"),
            ("Hardcoded API key disclosed", "Security Exposure", "api_key=abc12345", fp.ExploitKind.LEAKED_CREDENTIAL, "credential_reuse"),
            ("Password hash disclosure", "Security Exposure", "$2y$10$abcdefghijklmnopqrstuv", fp.ExploitKind.PASSWORD_HASH, "hash_crack"),
            ("Unrestricted file upload", "File Upload", "upload", fp.ExploitKind.UPLOAD, "upload_exec"),
            ("Broken access control / IDOR on report", "IDOR", "other user", fp.ExploitKind.IDOR, "http_probe"),
            ("Authentication bypass via default credential", "Security Exposure", "login bypass", fp.ExploitKind.AUTH_BYPASS, "http_probe"),
        ]
        task_id = self._ctf_task(1)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        policy = fp.ExploitChainPolicy()
        for title, vuln, marker, expected_kind, expected_tool in cases:
            node = self._verified_finding(
                task_id,
                title=title,
                summary=marker,
                marker=marker,
                probe={"tool_name": "http_probe", "target": "127.0.0.1", "port": 80, "params": {"path": "/x"}},
            )
            self.assertEqual(policy.classify(node), expected_kind)
            payload = dict(node.payload)
            payload["vuln_type"] = vuln
            self.exp.update_status(node.node_id, NodeStatus.VERIFIED, actor="verifier_test", extra_payload=payload)
            group = next(g for g in fp.FindingAggregator(self.store, self.exp).aggregate(task_id) if g.canonical_finding_id == node.node_id)
            state = fp.ExploitStateBuilder.build(self.store, self.exp, self.evidence, ledger, task_id, task=self.control.get_task(task_id))
            chain = policy.plan(group, state, ledger)
            self.assertIsNotNone(chain, msg=f"no chain for {expected_kind}")
            self.assertEqual(chain.steps[0].tool_name, expected_tool)

    def test_exploit_policy_has_no_challenge_specific_literals(self) -> None:
        source = Path(fp.__file__).read_text(encoding="utf-8")
        banned = [
            "a-06",
            "a-08",
            "a-09",
            "b-01",
            "b-02",
            "b-03",
            "preview?file",
            "download.php",
            "backup.zip",
            "api.php",
            "docplatform_service_key",
            "10.0.164",
        ]
        for token in banned:
            self.assertNotIn(token, source, msg=f"challenge-specific literal leaked into flag policy: {token}")

    def test_chain_selection_prefers_distinct_kinds(self) -> None:
        task_id = self._ctf_task(2)
        self._verified_finding(task_id, title="Arbitrary file read via parameter", probe=self._file_probe())
        self._verified_finding(
            task_id,
            title="SQLite database exposed",
            summary="SQLite format 3",
            marker="SQLite format 3",
            probe={"tool_name": "http_probe", "target": "127.0.0.1", "port": 80, "params": {"path": "/db"}},
        )
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        groups = fp.FindingAggregator(self.store, self.exp).aggregate(task_id)
        state = fp.ExploitStateBuilder.build(self.store, self.exp, self.evidence, ledger, task_id, task=self.control.get_task(task_id))
        chains = fp.ExploitChainPolicy().select_chains(groups, state, ledger, k=2)
        self.assertEqual(len({chain.kind for chain in chains}), len(chains))

    def test_artifact_leads_from_actions(self) -> None:
        task_id = self._ctf_task(2)
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO actions (action_id, task_id, intent_id, worker_id, idempotency_key, "
                "is_idempotent, tool_name, target, port, params_json, rationale, estimated_impact, "
                "scope_json, status, stdout, stderr, node_audit_json, created_at, updated_at) "
                "VALUES ('act_zip', ?, 'int', 'w', 'k', 1, 'http_probe', '127.0.0.1', 80, ?, '', 'low', "
                "'{}', 'succeeded', '', '', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (task_id, json.dumps({"method": "GET", "path": "/downloads/evidence.zip"})),
            )
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        state = fp.ExploitStateBuilder.build(self.store, self.exp, self.evidence, ledger, task_id, task=self.control.get_task(task_id))
        leads = fp.ExploitChainPolicy().artifact_leads(self.store, task_id, state)
        self.assertTrue(leads)
        self.assertEqual(leads[0].kind, fp.ExploitKind.ARCHIVE)
        self.assertEqual(leads[0].steps[0].tool_name, "artifact_fetch")

    def test_surface_discovery_chain_is_bounded(self) -> None:
        task_id = self._ctf_task(1)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        state = fp.ExploitStateBuilder.build(
            self.store,
            self.exp,
            self.evidence,
            ledger,
            task_id,
            task={**self.control.get_task(task_id), "raw_goal": "flag located at /challenge/flag.txt"},
        )
        chain = fp.ExploitChainPolicy().surface_discovery_chain(self.control.get_task(task_id), state)
        self.assertLessEqual(len(chain.steps), 4)
        self.assertIn("/challenge/flag.txt", state.description_paths)

    # ------------------------------------------------------------------ dedup
    def test_finding_dedup_merges_duplicates(self) -> None:
        task_id = self._ctf_task(1)
        first = self._verified_finding(task_id, probe=self._file_probe())
        second = self._verified_finding(task_id, probe=self._file_probe(), status=NodeStatus.CANDIDATE)
        third = self._verified_finding(task_id, probe=self._file_probe(), status=NodeStatus.CANDIDATE)
        aggregator = fp.FindingAggregator(self.store, self.exp)
        groups = aggregator.aggregate(task_id)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].occurrences, 3)
        merged = aggregator.observe_new(task_id, [second.node_id, third.node_id], actor="worker_test")
        self.assertEqual(merged["merged"], 2)
        statuses = [self.exp.get_node(node_id).status.value for node_id in (second.node_id, third.node_id)]
        self.assertEqual(statuses, [NodeStatus.CANCELLED.value, NodeStatus.CANCELLED.value])
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=? AND event_type='finding_duplicate_merged'",
            (task_id,),
        )
        self.assertEqual(len(audits), 2)

    def test_finding_dedup_keeps_distinct_kinds(self) -> None:
        task_id = self._ctf_task(1)
        self._verified_finding(task_id, probe=self._file_probe())
        self._verified_finding(
            task_id,
            title="Hardcoded API key disclosed",
            summary="api_key=abcdef123456",
            marker="abcdef123456",
        )
        groups = fp.FindingAggregator(self.store, self.exp).aggregate(task_id)
        self.assertEqual(len(groups), 2)
        self.assertEqual(len({group.kind for group in groups}), 2)

    def test_finding_priority_is_deterministic(self) -> None:
        task_id = self._ctf_task(4)
        self._verified_finding(task_id, probe=self._file_probe())
        groups = fp.FindingAggregator(self.store, self.exp).aggregate(task_id)
        first = [group.priority for group in groups]
        second = [group.priority for group in fp.FindingAggregator(self.store, self.exp).aggregate(task_id)]
        self.assertEqual(first, second)

    # ------------------------------------------------------------ exploit state
    def test_exploit_state_digest_has_no_raw_secret(self) -> None:
        task_id = self._ctf_task(1)
        secret = "supersecretapikey123456"
        self._verified_finding(
            task_id,
            title="Hardcoded API key disclosed",
            summary=f"api_key={secret}",
            marker=secret,
            evidence_text=f"API_KEY={secret}",
        )
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        state = fp.ExploitStateBuilder.build(self.store, self.exp, self.evidence, ledger, task_id, task=self.control.get_task(task_id))
        self.assertTrue(state.credentials)
        digest = state.to_prompt_text()
        self.assertNotIn(secret, digest)
        params = state.to_params()
        self.assertLessEqual(len(json.dumps(params, ensure_ascii=False)), 4096)

    # ---------------------------------------------------------- gate/finalizer
    def test_gate_reports_flag_gap_and_pending_submission(self) -> None:
        task_id = self._ctf_task(2)
        gate = fp.FlagObjectiveGate(self.store, self.control, self.exp, budget_manager=self.budget, evidence_store=self.evidence)
        self.assertEqual(gate.evaluate(task_id), (False, "flag_objective_incomplete;remaining=2/2"))
        self._verified_finding(task_id, title="Flag-like token captured", flag="flag{one}", marker="flag{one}")
        self._verified_finding(task_id, title="Flag-like token captured", flag="flag{two}", marker="flag{two}")
        ok, reason = gate.evaluate(task_id)
        self.assertFalse(ok)
        self.assertIn("pending_submission", reason)

    def test_gate_reports_budget_reason_verbatim(self) -> None:
        task_id = self._ctf_task(1)
        self.budget.ensure_task(task_id)
        self.store.execute("UPDATE task_budgets SET actions_used = max_actions WHERE task_id=?", (task_id,))
        self.budget.mark_exhausted(task_id, "actions")
        gate = fp.FlagObjectiveGate(self.store, self.control, self.exp, budget_manager=self.budget, evidence_store=self.evidence)
        self.assertEqual(gate.evaluate(task_id), (False, "budget_exhausted_actions"))

    def test_gate_allows_non_ctf_task(self) -> None:
        gate = fp.FlagObjectiveGate(self.store, self.control, self.exp, budget_manager=self.budget, evidence_store=self.evidence)
        self.assertEqual(gate.evaluate(self.default_task_id), (True, ""))

    def test_finalizer_completes_and_is_idempotent(self) -> None:
        task_id = self._ctf_task(1)
        self._submission(task_id, "flag{done}", matched_index=0)
        status = fp.finalize_task_flag_status(self.store, self.control, self.exp, task_id, self.evidence)
        self.assertEqual(status, TaskStatus.COMPLETED.value)
        self.assertEqual(self.control.get_task(task_id)["status"], TaskStatus.COMPLETED.value)
        self.assertEqual(self.control.get_task(task_id)["stop_reason"], "flag_objective_satisfied")
        audits_before = self.store.fetchall(
            "SELECT event_id FROM audit_events WHERE task_id=? AND event_type='flag_objective_finalized'",
            (task_id,),
        )
        fp.finalize_task_flag_status(self.store, self.control, self.exp, task_id, self.evidence)
        audits_after = self.store.fetchall(
            "SELECT event_id FROM audit_events WHERE task_id=? AND event_type='flag_objective_finalized'",
            (task_id,),
        )
        self.assertEqual(len(audits_before), len(audits_after))

    def test_finalizer_keeps_paused_when_flags_remain(self) -> None:
        task_id = self._ctf_task(2)
        self._submission(task_id, "flag{one}", matched_index=0)
        status = fp.finalize_task_flag_status(self.store, self.control, self.exp, task_id)
        self.assertEqual(status, TaskStatus.PAUSED.value)
        self.assertIn("flag_objective_incomplete", self.control.get_task(task_id)["stop_reason"])

    # ---------------------------------------------------------------- planner
    def test_planner_does_not_early_deliver_when_flags_remain(self) -> None:
        task_id = self._ctf_task(4)
        self._verified_finding(task_id, title="Flag-like token captured", flag="flag{one}", marker="flag{one}")
        intents = self.planner.wakeup_and_plan(task_id)
        self.assertTrue(intents)
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=?", (task_id,)
        )
        event_types = [row["event_type"] for row in audits]
        self.assertNotIn("planner_ctf_flag_verified_early_delivery", event_types)
        self.assertIn("flag_plan_synthesized", event_types)

    def test_planner_waits_for_submission_when_candidates_cover_flags(self) -> None:
        task_id = self._ctf_task(1)
        self._verified_finding(task_id, title="Flag-like token captured", flag="flag{candidate}", marker="flag{candidate}")
        intents = self.planner.wakeup_and_plan(task_id)
        self.assertEqual(intents, [])
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=?", (task_id,)
        )
        self.assertIn("flag_plan_waiting_for_submission", [row["event_type"] for row in audits])

    def test_planner_continues_after_one_flag_accepted(self) -> None:
        task_id = self._ctf_task(4)
        self._submission(task_id, "flag{one}", matched_index=0)
        intents = self.planner.wakeup_and_plan(task_id)
        self.assertTrue(intents)
        ledger = fp.FlagLedger.load(self.store, self.control, self.exp, task_id, evidence_store=self.evidence)
        self.assertEqual(ledger.remaining, 3)

    def test_planner_chain_intent_not_suppressed_by_hallucinated_flag_guard(self) -> None:
        task_id = self._ctf_task(4)
        self._chain_todo(task_id)
        intents = self.planner.wakeup_and_plan(task_id)
        chain_titles = [node.title for node in intents if node.title.startswith("[chain:")]
        self.assertTrue(chain_titles)
        audits = self.store.fetchall(
            "SELECT payload_json FROM audit_events WHERE task_id=?", (task_id,)
        )
        suppressed_for_chain = [
            json.loads(row["payload_json"])
            for row in audits
            if "planner_hallucinated_flag_verification_suppressed" in str(row["payload_json"])
            and "[chain:" in str(json.loads(row["payload_json"]).get("title", ""))
        ]
        self.assertEqual(suppressed_for_chain, [])

    def test_planner_chain_todo_is_idempotent(self) -> None:
        task_id = self._ctf_task(4)
        self._verified_finding(task_id, probe=self._file_probe())
        self.planner.wakeup_and_plan(task_id)
        self.planner.wakeup_and_plan(task_id)
        chain_todos = self.store.fetchall(
            "SELECT todo_id FROM planner_todos WHERE task_id=? AND title LIKE '[chain:%'",
            (task_id,),
        )
        track_keys = []
        for row in chain_todos:
            todo_rows = self.store.fetchall(
                "SELECT intent_template_json FROM planner_todos WHERE todo_id=?", (row["todo_id"],)
            )
            track_keys.append(json.loads(todo_rows[0]["intent_template_json"])["exploit_track"]["track_key"])
        self.assertEqual(len(track_keys), len(set(track_keys)))

    def test_context_distillation_groups_findings(self) -> None:
        task_id = self._ctf_task(1)
        self._verified_finding(task_id, probe=self._file_probe())
        self._verified_finding(task_id, probe=self._file_probe())
        distilled = self.context.distill_graph_for_planner(task_id)
        finding_groups = [entry for entry in distilled if entry.get("node_type") == "finding_group"]
        raw_findings = [entry for entry in distilled if entry.get("node_type") == "finding"]
        self.assertEqual(len(finding_groups), 1)
        self.assertEqual(raw_findings, [])
        self.assertEqual(finding_groups[0]["exploit_kind"], fp.ExploitKind.FILE_READ)

    def test_orchestrator_finalize_pauses_ctf_task_with_flags_remaining(self) -> None:
        task_id = self._ctf_task(4)
        self.orchestrator.run_task(task_id, max_rounds=1)
        task = self.control.get_task(task_id)
        self.assertEqual(task["status"], TaskStatus.PAUSED.value)
        self.assertTrue(str(task["stop_reason"]).startswith("flag_objective_incomplete"))
        self.assertNotEqual(task["stop_reason"], "All actionable intents settled.")

    def test_orchestrator_finalize_completes_ctf_task_when_satisfied(self) -> None:
        task_id = self._ctf_task(1)
        self._submission(task_id, "flag{done}", matched_index=0)
        self.orchestrator.run_task(task_id, max_rounds=1)
        task = self.control.get_task(task_id)
        self.assertEqual(task["status"], TaskStatus.COMPLETED.value)
        self.assertEqual(task["stop_reason"], "flag_objective_satisfied")


    def test_finding_dedup_handles_verified_duplicates(self) -> None:
        task_id = self._ctf_task(1)
        first = self._verified_finding(task_id, probe=self._file_probe())
        second = self._verified_finding(task_id, probe=self._file_probe())
        merged = fp.FindingAggregator(self.store, self.exp).observe_new(
            task_id, [second.node_id], actor="worker_test"
        )
        self.assertEqual(merged["merged"], 1)
        self.assertEqual(self.exp.get_node(second.node_id).status.value, NodeStatus.VERIFIED.value)
        edges = self.store.fetchall(
            "SELECT edge_type FROM exploration_edges WHERE task_id=? AND dst_node_id=?",
            (task_id, first.node_id),
        )
        self.assertTrue(any(edge["edge_type"] == "duplicate_of" for edge in edges))

    def test_planner_stops_chain_synthesis_when_budget_exhausted(self) -> None:
        task_id = self._ctf_task(4)
        self.budget.ensure_task(task_id)
        self.store.execute("UPDATE task_budgets SET actions_used = max_actions WHERE task_id=?", (task_id,))
        self.budget.mark_exhausted(task_id, "actions")
        intents = self.planner.wakeup_and_plan(task_id)
        self.assertEqual(intents, [])
        chain_todos = self.store.fetchall(
            "SELECT todo_id FROM planner_todos WHERE task_id=? AND title LIKE '[chain:%'",
            (task_id,),
        )
        self.assertEqual(chain_todos, [])
        audits = self.store.fetchall(
            "SELECT event_type FROM audit_events WHERE task_id=?", (task_id,)
        )
        self.assertIn("planner_budget_halt", [row["event_type"] for row in audits])



if __name__ == "__main__":
    unittest.main()
