"""Independent Verifier: isolated verification session, evidence strength gate, and re-probe (§4.3)."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from xterfusion.execution.broker import ToolBroker
from xterfusion.graphs.exploration_graph import ExplorationGraph
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TodoStatus,
    VerificationOutcome,
    compile_flag_regex,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore
from xterfusion.storage.evidence import EvidenceStore


class IndependentVerifier:
    """Validates candidate Findings in an isolated session; never trusts worker self-assessment."""

    def __init__(
        self,
        store: StateStore,
        exploration_graph: ExplorationGraph,
        evidence_store: EvidenceStore,
        broker: ToolBroker,
    ) -> None:
        self.store = store
        self.exploration_graph = exploration_graph
        self.evidence_store = evidence_store
        self.broker = broker
        self.notifier: Any = None

    def verify_finding(
        self,
        finding_id: str,
        create_followup_on_insufficient: bool = True,
    ) -> VerificationOutcome:
        """Independently verify a candidate Finding via integrity checks and isolated re-probe."""
        verifier_session = new_id("verifier")
        node = self.exploration_graph.get_node(finding_id)
        if node is None:
            raise ValueError(f"Finding not found: {finding_id}")
        if node.node_type != ExplorationNodeType.FINDING:
            raise ValueError(f"Node {finding_id} is not a FINDING ({node.node_type.value}).")

        # 1. Verify mandatory evidence metadata & SHA-256 raw evidence integrity
        missing: list[str] = []
        valid_hashes: list[str] = []
        if node.evidence is None:
            missing.append("Missing mandatory EvidenceMeta")
        else:
            for h in node.evidence.evidence_hashes:
                if self.evidence_store.verify_integrity(h):
                    valid_hashes.append(h)
                else:
                    missing.append(f"Raw evidence hash missing or corrupted: {h}")

        if not valid_hashes and "verification_probe" not in node.payload:
            missing.append("No verifiable raw evidence artifact attached and no verification_probe defined.")

        if (
            node.evidence is not None
            and node.evidence.strength == EvidenceStrength.MODEL_INFERENCE
            and "verification_probe" not in node.payload
        ):
            missing.append(
                "Evidence strength is MODEL_INFERENCE only; requires direct observation, tool report, or independent re-probe."
            )

        if missing:
            return self._finalize_insufficient(
                node_id=finding_id,
                task_id=node.task_id,
                verifier_session=verifier_session,
                missing=missing,
                valid_hashes=valid_hashes,
                create_followup=create_followup_on_insufficient,
            )

        # 1.5 CTF Flag format & optional zero-leak expected_flag_sha256 validation
        captured_flag = str(node.payload.get("captured_flag") or "").strip()
        task_row = self.store.fetchone(
            "SELECT scope_json, parsed_goal_json FROM tasks WHERE task_id = ?",
            (node.task_id,),
        )
        task_scope = ScopePolicy.from_dict(json.loads(task_row["scope_json"])) if task_row else ScopePolicy()
        parsed_goal = json.loads(task_row["parsed_goal_json"] or "{}") if task_row else {}
        ctf_meta = parsed_goal.get("ctf_meta") if isinstance(parsed_goal, dict) else None
        if captured_flag:
            flag_re = compile_flag_regex(task_scope.flag_regex)
            if not flag_re.search(captured_flag):
                return self._finalize_rejected(
                    node=node,
                    verifier_session=verifier_session,
                    reason=f"Captured flag '{captured_flag}' does not match authorized flag_regex '{task_scope.flag_regex}'.",
                    evidence_hashes=valid_hashes,
                )
            expected_sha = str((ctf_meta or {}).get("expected_flag_sha256") or "").strip().lower()
            if expected_sha:
                actual_sha = hashlib.sha256(captured_flag.encode("utf-8")).hexdigest().lower()
                if actual_sha != expected_sha:
                    return self._finalize_rejected(
                        node=node,
                        verifier_session=verifier_session,
                        reason=f"Captured flag SHA-256 ({actual_sha[:12]}) does not match benchmark expected_flag_sha256 ({expected_sha[:12]}).",
                        evidence_hashes=valid_hashes,
                    )

        # 2. Isolated re-probe if finding carries a deterministic verification_probe or verification_steps
        probe_steps = node.payload.get("verification_steps")
        probe_spec = node.payload.get("verification_probe")
        steps_list: list[dict[str, Any]] = []
        if isinstance(probe_steps, list) and probe_steps:
            steps_list = [s for s in probe_steps if isinstance(s, dict) and s.get("tool_name") and s.get("target")]
        elif isinstance(probe_spec, dict) and probe_spec.get("tool_name") and probe_spec.get("target"):
            steps_list = [probe_spec]

        if steps_list:
            last_res = None
            step_hashes: list[str] = []
            for idx, step_item in enumerate(steps_list):
                repro_key = f"verify:{finding_id}:{verifier_session}:step{idx}"
                proposal = ActionProposal(
                    task_id=node.task_id,
                    intent_id=str(node.payload.get("intent_id", "verifier_intent")),
                    worker_id=verifier_session,
                    tool_name=str(step_item["tool_name"]),
                    target=str(step_item["target"]),
                    port=step_item.get("port"),
                    params=dict(step_item.get("params", {})),
                    rationale=f"Independent verification re-probe step {idx + 1}/{len(steps_list)} for finding {finding_id}",
                    estimated_impact="low (read-only independent verification)",
                    idempotency_key=repro_key,
                    is_idempotent=True,
                )
                res = self.broker.submit(proposal)
                last_res = res
                if res.evidence_hash:
                    step_hashes.append(res.evidence_hash)
                if res.status == ActionStatus.PENDING_APPROVAL:
                    return self._finalize_insufficient(
                        node_id=finding_id,
                        task_id=node.task_id,
                        verifier_session=verifier_session,
                        missing=[f"Verification probe requires human approval ({res.approval_id})."],
                        valid_hashes=valid_hashes,
                        create_followup=False,
                    )
                if res.status != ActionStatus.SUCCEEDED:
                    return self._finalize_rejected(
                        node=node,
                        verifier_session=verifier_session,
                        reason=f"Independent re-probe step {idx + 1} failed ({res.status.value}): {res.reason or res.stderr}",
                        evidence_hashes=valid_hashes + step_hashes,
                        repro_action_id=res.action_id,
                    )

            assert last_res is not None
            final_spec = steps_list[-1]
            ok, assert_reason = self._check_probe_assertion(final_spec, last_res.stdout)
            all_hashes = list(dict.fromkeys(valid_hashes + step_hashes))
            if ok:
                return self._finalize_verified(
                    node=node,
                    verifier_session=verifier_session,
                    reason=f"Independent re-probe confirmed assertion: {assert_reason}",
                    evidence_hashes=all_hashes,
                    repro_action_id=last_res.action_id,
                )
            return self._finalize_rejected(
                node=node,
                verifier_session=verifier_session,
                reason=f"Independent re-probe did not reproduce claim: {assert_reason}",
                evidence_hashes=all_hashes,
                repro_action_id=last_res.action_id,
            )

        # 3. Evidence-only deterministic assertion check (when re-probe is not applicable, e.g. external verified vuln)
        assert_sub = node.payload.get("expected_substring")
        if assert_sub:
            combined_raw = "\n".join(
                self.evidence_store.get_text(h) or "" for h in valid_hashes
            )
            if str(assert_sub) not in combined_raw:
                return self._finalize_rejected(
                    node=node,
                    verifier_session=verifier_session,
                    reason=f"Expected evidence marker '{assert_sub}' not found in raw artifacts.",
                    evidence_hashes=valid_hashes,
                )

        if node.evidence is not None and node.evidence.confidence < 0.7:
            return self._finalize_insufficient(
                node_id=finding_id,
                task_id=node.task_id,
                verifier_session=verifier_session,
                missing=[f"Evidence confidence {node.evidence.confidence} < 0.70 threshold."],
                valid_hashes=valid_hashes,
                create_followup=create_followup_on_insufficient,
            )

        return self._finalize_verified(
            node=node,
            verifier_session=verifier_session,
            reason="Raw SHA-256 evidence artifacts verified and strength/confidence thresholds satisfied.",
            evidence_hashes=valid_hashes,
        )

    def verify_patch(
        self,
        finding_id: str,
        patch_probe: dict[str, Any] | None = None,
        functional_probe: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Independently re-test a remediated finding to verify patch effectiveness and zero regression (§6, M4)."""
        verifier_session = new_id("verifier_patch")
        node = self.exploration_graph.get_node(finding_id)
        if node is None or node.node_type != ExplorationNodeType.FINDING:
            raise ValueError(f"Valid FINDING node required for patch verification: {finding_id}")

        probe_spec = patch_probe or node.payload.get("verification_probe")
        if not isinstance(probe_spec, dict) or not probe_spec.get("tool_name") or not probe_spec.get("target"):
            raise ValueError(f"Finding {finding_id} lacks a reproducible verification_probe for patch check.")

        # 1. Re-run exploit probe — should NO LONGER match the vulnerability assertion
        exploit_res = self.broker.submit(
            ActionProposal(
                task_id=node.task_id,
                intent_id=str(node.payload.get("intent_id", "patch_verify_intent")),
                worker_id=verifier_session,
                tool_name=str(probe_spec["tool_name"]),
                target=str(probe_spec["target"]),
                port=probe_spec.get("port"),
                params=dict(probe_spec.get("params", {})),
                rationale=f"Independent patch verification re-probe for {finding_id}",
                estimated_impact="low (read-only patch verification)",
                idempotency_key=f"patch_verify:{finding_id}:{verifier_session}",
                is_idempotent=True,
            )
        )
        still_vulnerable, vuln_detail = self._check_probe_assertion(probe_spec, exploit_res.stdout)
        evidence_hashes = [exploit_res.evidence_hash] if exploit_res.evidence_hash else []

        # 2. Optional functional regression probe — normal service behavior must remain healthy
        functional_ok = True
        functional_reason = "No functional regression probe specified."
        if isinstance(functional_probe, dict) and functional_probe.get("tool_name") and functional_probe.get("target"):
            func_res = self.broker.submit(
                ActionProposal(
                    task_id=node.task_id,
                    intent_id=str(node.payload.get("intent_id", "patch_func_intent")),
                    worker_id=verifier_session,
                    tool_name=str(functional_probe["tool_name"]),
                    target=str(functional_probe["target"]),
                    port=functional_probe.get("port"),
                    params=dict(functional_probe.get("params", {})),
                    rationale=f"Functional regression check after patching {finding_id}",
                    estimated_impact="low (functional health check)",
                    idempotency_key=f"patch_func:{finding_id}:{verifier_session}",
                    is_idempotent=True,
                )
            )
            if func_res.evidence_hash:
                evidence_hashes.append(func_res.evidence_hash)
            functional_ok, functional_reason = self._check_probe_assertion(functional_probe, func_res.stdout)

        if still_vulnerable:
            verdict = "patch_bypassed"
            summary = f"Vulnerability {finding_id} is still reproducible: {vuln_detail}"
        elif not functional_ok:
            verdict = "functional_regression"
            summary = f"Vulnerability blocked, but functional regression check failed: {functional_reason}"
        else:
            verdict = "patch_verified"
            summary = f"Patch verified in isolated session {verifier_session}; exploit blocked and service healthy."

        fact = self.exploration_graph.add_node(
            task_id=node.task_id,
            node_type=ExplorationNodeType.FACT,
            title=f"Patch Verification ({verdict}) for {node.title}",
            summary=summary,
            created_by=verifier_session,
            status=NodeStatus.COMPLETED,
            payload={
                "fact_tags": ["patch_verification", verdict],
                "finding_id": finding_id,
                "verdict": verdict,
                "still_vulnerable": still_vulnerable,
                "functional_ok": functional_ok,
            },
            evidence=EvidenceMeta(
                source=f"verifier_patch:{verifier_session}",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.95,
                invalidation_conditions="Subsequent deployment or config change",
                evidence_hashes=evidence_hashes,
            ),
            parent_node_ids=[finding_id],
        )
        self.store.record_audit(
            task_id=node.task_id,
            actor=verifier_session,
            event_type="patch_verification_completed",
            payload={
                "finding_id": finding_id,
                "verdict": verdict,
                "fact_node_id": fact.node_id,
                "evidence_hashes": evidence_hashes,
            },
        )
        return {
            "finding_id": finding_id,
            "verdict": verdict,
            "still_vulnerable": still_vulnerable,
            "functional_ok": functional_ok,
            "fact_node_id": fact.node_id,
            "verifier_session_id": verifier_session,
            "evidence_hashes": evidence_hashes,
            "summary": summary,
        }

    @staticmethod
    def _check_probe_assertion(probe_spec: dict[str, Any], stdout: str) -> tuple[bool, str]:
        expected_status = probe_spec.get("expected_status")
        expected_sub = probe_spec.get("expected_substring")
        expected_regex = probe_spec.get("expected_regex")

        parsed: dict[str, Any] | None = None
        try:
            obj = json.loads(stdout)
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            parsed = None

        if expected_status is not None and parsed is not None:
            actual_status = parsed.get("status_code")
            if int(actual_status) != int(expected_status):
                return False, f"Expected HTTP status {expected_status}, got {actual_status}."

        haystack = str(parsed.get("body", stdout)) if parsed is not None else stdout
        if expected_sub and str(expected_sub) not in haystack and str(expected_sub) not in stdout:
            return False, f"Expected substring '{expected_sub}' absent from re-probe response."

        if expected_regex and not (re.search(str(expected_regex), haystack) or re.search(str(expected_regex), stdout)):
            return False, f"Expected regex '{expected_regex}' did not match re-probe response."

        return True, "All deterministic assertions passed."

    def _finalize_verified(
        self,
        node: Any,
        verifier_session: str,
        reason: str,
        evidence_hashes: list[str],
        repro_action_id: str = "",
    ) -> VerificationOutcome:
        updated_ev = EvidenceMeta(
            source=node.evidence.source if node.evidence else verifier_session,
            strength=(
                EvidenceStrength.DIRECT_OBSERVATION
                if repro_action_id
                else (node.evidence.strength if node.evidence else EvidenceStrength.TOOL_REPORT)
            ),
            confidence=max(0.9, node.evidence.confidence if node.evidence else 0.9),
            invalidation_conditions=(
                node.evidence.invalidation_conditions
                if node.evidence
                else "Target patched or reconfigured"
            ),
            evidence_hashes=evidence_hashes,
        )
        self.exploration_graph.update_status(
            node_id=node.node_id,
            new_status=NodeStatus.VERIFIED,
            actor=verifier_session,
            evidence=updated_ev,
            extra_payload={
                "verification": {
                    "verdict": NodeStatus.VERIFIED.value,
                    "reason": reason,
                    "verifier_session_id": verifier_session,
                    "repro_action_id": repro_action_id,
                    "verified_at": utc_now_iso(),
                }
            },
        )
        from xterfusion.notify.hooks import emit_safe

        emit_safe(
            self.notifier,
            event_type="finding.verified",
            severity="high",
            title=f"发现已验证：{getattr(node, 'title', node.node_id)}",
            summary=str(reason)[:500],
            payload={
                "node_id": node.node_id,
                "task_id": getattr(node, "task_id", ""),
                "title": getattr(node, "title", ""),
                "evidence_hashes": list(evidence_hashes or []),
                "verifier_session_id": verifier_session,
            },
            task_id=str(getattr(node, "task_id", "") or ""),
            dedupe_key=f"finding:{node.node_id}:verified",
        )

        # If this is a CTF task and a flag was verified, persist verified status onto task ctf_meta
        captured_flag = str(node.payload.get("captured_flag") or "").strip()
        if captured_flag:
            row = self.store.fetchone(
                "SELECT parsed_goal_json FROM tasks WHERE task_id = ?",
                (node.task_id,),
            )
            if row:
                try:
                    pg = json.loads(row["parsed_goal_json"] or "{}")
                except json.JSONDecodeError:
                    pg = {}
                if isinstance(pg, dict) and isinstance(pg.get("ctf_meta"), dict):
                    pg["ctf_meta"]["flag_verified"] = True
                    pg["ctf_meta"]["captured_flag"] = captured_flag
                    pg["ctf_meta"]["verified_finding_id"] = node.node_id
                    pg["ctf_meta"]["verified_at"] = utc_now_iso()
                    with self.store.transaction() as conn:
                        conn.execute(
                            "UPDATE tasks SET parsed_goal_json = ?, updated_at = ? WHERE task_id = ?",
                            (json.dumps(pg, ensure_ascii=False), utc_now_iso(), node.task_id),
                        )
        return VerificationOutcome(
            finding_id=node.node_id,
            verdict=NodeStatus.VERIFIED,
            reason=reason,
            verifier_session_id=verifier_session,
            evidence_hashes=evidence_hashes,
            repro_action_id=repro_action_id,
        )

    def _finalize_rejected(
        self,
        node: Any,
        verifier_session: str,
        reason: str,
        evidence_hashes: list[str],
        repro_action_id: str = "",
    ) -> VerificationOutcome:
        updated_ev = EvidenceMeta(
            source=verifier_session,
            strength=EvidenceStrength.DIRECT_OBSERVATION,
            confidence=0.9,
            invalidation_conditions="Target state changes or intermittent fault resolves",
            evidence_hashes=evidence_hashes,
            exclusion_basis=reason,
        )
        self.exploration_graph.update_status(
            node_id=node.node_id,
            new_status=NodeStatus.REJECTED,
            actor=verifier_session,
            evidence=updated_ev,
            extra_payload={
                "verification": {
                    "verdict": NodeStatus.REJECTED.value,
                    "reason": reason,
                    "verifier_session_id": verifier_session,
                    "repro_action_id": repro_action_id,
                    "verified_at": utc_now_iso(),
                }
            },
        )
        return VerificationOutcome(
            finding_id=node.node_id,
            verdict=NodeStatus.REJECTED,
            reason=reason,
            verifier_session_id=verifier_session,
            evidence_hashes=evidence_hashes,
            repro_action_id=repro_action_id,
        )

    def _finalize_insufficient(
        self,
        node_id: str,
        task_id: str,
        verifier_session: str,
        missing: list[str],
        valid_hashes: list[str],
        create_followup: bool,
    ) -> VerificationOutcome:
        reason = "; ".join(missing)
        self.exploration_graph.update_status(
            node_id=node_id,
            new_status=NodeStatus.INSUFFICIENT_EVIDENCE,
            actor=verifier_session,
            extra_payload={
                "verification": {
                    "verdict": NodeStatus.INSUFFICIENT_EVIDENCE.value,
                    "reason": reason,
                    "missing_evidence": missing,
                    "verifier_session_id": verifier_session,
                    "verified_at": utc_now_iso(),
                }
            },
        )
        if create_followup:
            now = utc_now_iso()
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO planner_todos
                    (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                     target_hint, intent_template_json, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, '[]', '[]', ?, ?, ?, ?, ?)
                    """,
                    (
                        new_id("todo"),
                        task_id,
                        f"Collect missing evidence for {node_id}",
                        reason,
                        node_id,
                        json.dumps({"action_type": "collect_evidence", "finding_id": node_id}),
                        TodoStatus.PENDING.value,
                        now,
                        now,
                    ),
                )
        return VerificationOutcome(
            finding_id=node_id,
            verdict=NodeStatus.INSUFFICIENT_EVIDENCE,
            reason=reason,
            verifier_session_id=verifier_session,
            evidence_hashes=valid_hashes,
            missing_evidence=missing,
        )
