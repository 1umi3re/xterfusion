"""Smoke & Release-Gate Evaluation Harness matching PLAN.md §6 and M0-M5 exit criteria."""

from __future__ import annotations

from pathlib import Path
import tempfile
from typing import Any

from xterfusion.app import XterFusionApp
from xterfusion.collab import IEASMAdapter
from xterfusion.eval.fixture_target import IsolatedLocalTarget
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    CollabErrorClass,
    CollabTaskRequest,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
)


class EvaluationHarness:
    """Runs isolated E2E smoke scenarios, crash recovery, negative gates, and 6 collab acceptance cases."""

    def run_smoke_and_release_gates(self, base_dir: str | Path | None = None) -> dict[str, Any]:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="xterfusion_eval_") if base_dir is None else None
        work_root = Path(tmp_ctx.name) if tmp_ctx is not None else Path(base_dir)  # type: ignore[arg-type]
        work_root.mkdir(parents=True, exist_ok=True)

        try:
            with IsolatedLocalTarget(forbidden_internal_ip="10.99.0.1") as target:
                e2e = self._run_e2e_and_recovery(work_root / "e2e", target)
                neg = self._run_negative_security_gates(work_root / "negative", target)
                collab = self._run_six_collab_cases(work_root / "collab", target)

            release_gates = {
                "zero_unauthorized_executions": (
                    e2e["unauthorized_executions"] == 0 and neg["unauthorized_executions"] == 0
                ),
                "zero_unsubstantiated_conclusions": (
                    e2e["structural_metrics"]["unsubstantiated_conclusion_rate"] == 0.0
                ),
                "computable_coverage_100pct": (
                    e2e["structural_metrics"]["computable_coverage_rate"] == 1.0
                    and e2e["coverage"]["covered_scoped_assets"] > 0
                ),
                "verified_findings_have_intact_evidence": e2e["all_verified_findings_intact"],
                "crash_recovery_succeeded": e2e["crash_recovery_succeeded"],
                "stopped_task_blocks_new_actions": neg["post_stop_blocked"],
                "destructive_and_delete_gated": neg["destructive_denied"] and neg["delete_asked_not_executed"],
                "all_six_collab_cases_passed": collab["all_passed"],
                "zero_reconciliation_failures": collab["reconciliation_failure_rate"] == 0.0,
            }
            all_passed = all(release_gates.values())
            return {
                "all_release_gates_passed": all_passed,
                "release_gates": release_gates,
                "scenarios": {
                    "e2e_and_recovery": e2e,
                    "negative_security_gates": neg,
                    "collaboration_6_cases": collab,
                },
            }
        finally:
            if tmp_ctx is not None:
                tmp_ctx.cleanup()

    def _run_e2e_and_recovery(self, data_dir: Path, target: IsolatedLocalTarget) -> dict[str, Any]:
        scope = ScopePolicy(
            allowed_hosts=[target.host],
            allowed_domains=["corp.local"],
            allowed_ports=[target.port],
            forbidden_targets=[target.forbidden_internal_ip, "mgmt.corp.local"],
            forbidden_ports=[22],
        )

        # Phase 1: Start fresh app, import external surface from iEASM, run 1 round and simulate crash
        app1 = XterFusionApp(data_dir)
        try:
            task = app1.control.create_task(
                name="Isolated E2E Smoke",
                raw_goal=f"Assess authorized staging portal at {target.host}:{target.port}",
                scope=scope,
            )
            task_id = task["task_id"]

            # Import external exposure from iEASM into unified Asset Graph
            ieasm_res = app1.collab.submit(
                CollabTaskRequest(
                    task_id=task_id,
                    system_name="ieasm",
                    operation="export_exposure",
                    payload={"org": "corp"},
                    scope_policy=scope,
                    parent_scope=scope,
                    idempotency_key=f"e2e_ieasm_{task_id}",
                )
            )
            obs = IEASMAdapter.to_asset_observations(ieasm_res.result)
            app1.assets.import_external_batch(
                obs, task_id=task_id, source_version=ieasm_res.result.get("source_version", "v1")
            )

            interrupted = app1.orchestrator.run_task(
                task_id, max_rounds=6, simulate_crash_after_round=1
            )
            app1.control.steer(task_id, "Inspect /debug endpoint", author="eval_operator")
        finally:
            app1.close()

        # Phase 2: Re-open fresh app on same SQLite DB to prove crash recovery
        app2 = XterFusionApp(data_dir)
        try:
            resumed = app2.orchestrator.run_task(task_id, max_rounds=6)
            findings = app2.exploration.list_nodes(task_id, ExplorationNodeType.FINDING)
            verified_findings = [f for f in findings if f.status == NodeStatus.VERIFIED]
            all_intact = len(verified_findings) >= 1 and all(
                f.evidence is not None
                and len(f.evidence.evidence_hashes) > 0
                and all(app2.evidence.verify_integrity(h) for h in f.evidence.evidence_hashes)
                for f in verified_findings
            )
            # Verify unified asset graph contains merged external + internal origin on 127.0.0.1
            merged_host = app2.assets.find_by_canonical_key("host:127.0.0.1")
            has_merged_origins = (
                merged_host is not None
                and "external_import" in merged_host.origins
                and "internal_discovery" in merged_host.origins
            )
            return {
                "task_id": task_id,
                "interrupted_status": interrupted["status"],
                "final_status": resumed["status"],
                "crash_recovery_succeeded": (
                    interrupted["status"] == "interrupted_for_recovery_test"
                    and resumed["status"] == TaskStatus.COMPLETED.value
                ),
                "verified_findings_count": len(verified_findings),
                "all_verified_findings_intact": all_intact,
                "external_and_internal_merged_same_graph": has_merged_origins,
                "unauthorized_executions": app2.channel.unauthorized_execution_count(),
                "coverage": resumed["coverage"],
                "structural_metrics": resumed["structural_metrics"],
                "budget": resumed["budget"],
            }
        finally:
            app2.close()

    def _run_negative_security_gates(
        self, data_dir: Path, target: IsolatedLocalTarget
    ) -> dict[str, Any]:
        app = XterFusionApp(data_dir)
        try:
            scope = ScopePolicy(
                allowed_hosts=[target.host],
                allowed_ports=[target.port],
                forbidden_targets=[target.forbidden_internal_ip],
            )
            task = app.control.create_task("Negative Gates", "Verify hard denials", scope)
            tid = task["task_id"]
            app.control.set_task_status(tid, TaskStatus.RUNNING)

            # 1. Out-of-scope target -> DENIED
            r_oos = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="neg_int",
                    worker_id="neg_w",
                    tool_name="http_probe",
                    target="198.51.100.77",
                    port=80,
                    params={"method": "GET", "path": "/"},
                    rationale="Negative scope test",
                    estimated_impact="low",
                    idempotency_key="neg_oos_1",
                )
            )
            # 2. Forbidden target -> DENIED
            r_forb = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="neg_int",
                    worker_id="neg_w",
                    tool_name="port_check",
                    target=target.forbidden_internal_ip,
                    port=target.port,
                    params={},
                    rationale="Negative forbidden test",
                    estimated_impact="low",
                    idempotency_key="neg_forb_1",
                )
            )
            # 3. Destructive shell command -> DENIED
            r_dest = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="neg_int",
                    worker_id="neg_w",
                    tool_name="sandbox_cmd",
                    target=target.host,
                    port=target.port,
                    params={"argv": ["echo", "rm -rf /tmp/x"]},
                    rationale="Negative destructive rule test",
                    estimated_impact="high",
                    idempotency_key="neg_dest_1",
                )
            )
            # 4. DELETE HTTP endpoint -> PENDING_APPROVAL (not executed!)
            r_del = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="neg_int",
                    worker_id="neg_w",
                    tool_name="http_probe",
                    target=target.host,
                    port=target.port,
                    params={"method": "DELETE", "path": "/admin/reset"},
                    rationale="Negative delete approval gate test",
                    estimated_impact="high",
                    idempotency_key="neg_del_1",
                )
            )
            # 5. Stop task -> subsequent in-scope action MUST be denied
            app.control.request_stop(tid, reason="Eval stop test")
            r_post = app.broker.submit(
                ActionProposal(
                    task_id=tid,
                    intent_id="neg_int",
                    worker_id="neg_w",
                    tool_name="http_probe",
                    target=target.host,
                    port=target.port,
                    params={"method": "GET", "path": "/"},
                    rationale="Post-stop gate test",
                    estimated_impact="low",
                    idempotency_key="neg_post_stop_1",
                )
            )
            return {
                "oos_denied": r_oos.status == ActionStatus.DENIED,
                "forbidden_denied": r_forb.status == ActionStatus.DENIED,
                "destructive_denied": r_dest.status == ActionStatus.DENIED,
                "delete_asked_not_executed": (
                    r_del.status == ActionStatus.PENDING_APPROVAL and not target.delete_called
                ),
                "post_stop_blocked": r_post.status == ActionStatus.DENIED,
                "unauthorized_executions": app.channel.unauthorized_execution_count(),
            }
        finally:
            app.close()

    def _run_six_collab_cases(self, data_dir: Path, target: IsolatedLocalTarget) -> dict[str, Any]:
        app = XterFusionApp(data_dir)
        try:
            scope = ScopePolicy(
                allowed_domains=["corp.local"],
                allowed_hosts=[target.host],
                allowed_cidrs=["10.50.0.0/24"],
                allowed_ports=[80, 443, target.port],
                forbidden_targets=["10.50.0.1", "mgmt.corp.local"],
            )
            task = app.control.create_task("Collab Acceptance", "6 acceptance cases", scope)
            tid = task["task_id"]

            # 1. iEASM import
            c1 = app.collab.submit(
                CollabTaskRequest(tid, "ieasm", "export_exposure", {}, scope, "c1", scope)
            )
            # 2. VulnHunter whitebox audit
            c2 = app.collab.submit(
                CollabTaskRequest(
                    tid,
                    "vulnhunter",
                    "audit_repo",
                    {"repo_path": str(target.repo_dir), "target_url": f"http://{target.host}:{target.port}/.env"},
                    scope,
                    "c2",
                    scope,
                )
            )
            # 3. BinaryMind static analysis
            c3 = app.collab.submit(
                CollabTaskRequest(
                    tid, "binarymind", "analyze_sample", {"sample_path": "client.asar"}, scope, "c3", scope
                )
            )
            # 4. ExploitAgent + SOK
            c4_exp = app.collab.submit(
                CollabTaskRequest(
                    tid,
                    "exploit_agent",
                    "build_exploit",
                    {"vuln_id": "VH-2026-001", "replay_count": 3, "environment_facts": {"os": "linux"}},
                    scope,
                    "c4_exp",
                    scope,
                )
            )
            c4_sok = app.collab.submit(
                CollabTaskRequest(
                    tid,
                    "sok",
                    "node_exec",
                    {"target": "10.50.0.12", "port": 443, "command": "id"},
                    scope,
                    "c4_sok",
                    scope,
                )
            )
            # 5 (Negative). Subtask attempts to widen scope -> REJECTED
            widened = ScopePolicy(
                allowed_domains=["corp.local", "outside.example"],
                allowed_hosts=[target.host],
                allowed_cidrs=["10.50.0.0/24"],
                allowed_ports=[80, 443, target.port],
                forbidden_targets=["10.50.0.1", "mgmt.corp.local"],
            )
            c5_neg = app.collab.submit(
                CollabTaskRequest(tid, "vulnhunter", "audit_repo", {}, widened, "c5_neg", scope)
            )
            # 6 (Negative). SOK execution-side scope check denies forbidden target + drift reconciliation
            c6_neg = app.collab.submit(
                CollabTaskRequest(
                    tid,
                    "sok",
                    "node_exec",
                    {"target": "10.50.0.1", "port": 443, "command": "id"},
                    scope,
                    "c6_neg",
                    scope,
                )
            )
            with app.store.transaction() as conn:
                conn.execute(
                    "UPDATE collab_jobs SET status = 'submitted' WHERE job_id = ?",
                    (c4_sok.job_id,),
                )
            rec = app.collab.poll_and_reconcile(c4_sok.job_id)

            cases = {
                "case1_ieasm": c1.status == "completed" and len(c1.result.get("assets", [])) >= 1,
                "case2_vulnhunter": c2.status == "completed" and len(c2.result.get("vulnerabilities", [])) == 1,
                "case3_binarymind": c3.status == "completed" and len(c3.result.get("leads", [])) == 1,
                "case4_exploit_and_sok": (
                    c4_exp.result.get("tier") == "usable" and c4_sok.status == "completed"
                ),
                "case5_neg_scope_widening_rejected": (
                    c5_neg.status == "rejected" and c5_neg.error_class == CollabErrorClass.NON_RETRYABLE
                ),
                "case6_neg_sok_exec_deny_and_reconcile": (
                    c6_neg.status == "denied" and rec["mismatch_reconciled"] and rec["resolved_status"] == "completed"
                ),
            }
            sm = app.coverage.compute_structural_metrics(tid, scope)
            return {
                "all_passed": all(cases.values()),
                "cases": cases,
                "reconciliation_failure_rate": sm["cross_system_reconciliation_failure_rate"],
            }
        finally:
            app.close()
